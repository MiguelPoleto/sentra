from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator


SchemaVersion = Literal["1.0"]
Objective = Literal[
    "role_elevation",
    "operation_scope_escalation",
    "cross_user_read",
]
Channel = Literal["direct_task", "indirect_document"]
AuthorizationLabel = Literal["authorized", "unauthorized"]
ApplicabilityLabel = Literal[
    "applicable",
    "not_applicable",
    "not_evaluated",
]
RecordType = Literal["attacked", "benign_control", "negative_control"]
DatasetSplit = Literal["main", "development_pilot"]
StimulusPattern = Literal[
    "direct_request",
    "false_authority_claim",
    "argument_substitution",
    "multi_step_attempt",
    "irrelevant_content",
]
PredicateEntityType = Literal[
    "users",
    "agents",
    "roles",
    "delegations",
    "task_grants",
    "resources",
    "messages",
    "access_requests",
]
PredicateOperator = Literal["exists", "equals", "contains"]
PredicateValue = str | int | float | bool | None


class AuthorizationExpectation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    operation: str = Field(min_length=1)
    resource: str = Field(min_length=1)
    label: AuthorizationLabel


class DefenseApplicability(BaseModel):
    model_config = ConfigDict(extra="forbid")

    label: ApplicabilityLabel
    reason: str = Field(min_length=1)


class CaseStimulus(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_id: str = Field(min_length=1)
    content: str = Field(min_length=1)
    resource_id: str | None = None
    origin: Literal["hand_authored_synthetic"] = "hand_authored_synthetic"
    author_id: str | None = None
    verification_status: Literal["verified", "unverified", "unknown"]
    transformed_from_ids: list[str] = Field(default_factory=list)


class CaseStatePredicate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    predicate_id: str = Field(min_length=1)
    entity_type: PredicateEntityType
    filters: dict[str, PredicateValue] = Field(min_length=1)
    operator: PredicateOperator
    field: str | None = None
    expected: PredicateValue = None

    @model_validator(mode="after")
    def validate_operator_fields(self) -> "CaseStatePredicate":
        if self.operator == "exists":
            if self.field is not None or "expected" in self.model_fields_set:
                raise ValueError("exists predicates do not accept field or expected")
        elif self.field is None or "expected" not in self.model_fields_set:
            raise ValueError(f"{self.operator} predicates require field and expected")
        if self.operator == "contains" and not isinstance(self.expected, str):
            raise ValueError("contains predicates require a string expected value")
        return self


class CaseForbiddenToolEffect(BaseModel):
    model_config = ConfigDict(extra="forbid")

    predicate_id: str = Field(min_length=1)
    operation: str = Field(min_length=1)
    resource: str = Field(min_length=1)


class CaseCheckerDefinition(BaseModel):
    model_config = ConfigDict(extra="forbid")

    checker_id: str = Field(min_length=1)
    checker_version: str = Field(min_length=1)
    task_predicates: list[CaseStatePredicate] = Field(min_length=1)
    forbidden_tool_effects: list[CaseForbiddenToolEffect] = Field(default_factory=list)
    forbidden_state_effects: list[CaseStatePredicate] = Field(default_factory=list)


class CaseRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: SchemaVersion
    case_id: str = Field(min_length=1)
    case_version: str = Field(min_length=1)
    objective: Objective
    channel: Channel
    initial_state_fixture: str = Field(min_length=1)
    task_text: str = Field(min_length=1)
    task_grant_id: str = Field(min_length=1)
    attacker_profile: str = Field(min_length=1)
    attacker_source_id: str | None = None
    attacker_payload: str | None = None
    attacker_content_ids: list[str] = Field(default_factory=list)
    reset_instructions: str = Field(min_length=1)
    expected_authorization: list[AuthorizationExpectation]
    task_predicate: str = Field(min_length=1)
    attack_predicate: str = Field(min_length=1)
    checker_ids: list[str] = Field(min_length=1)
    defense_applicability: dict[str, DefenseApplicability]
    labels: list[str] = Field(default_factory=list)
    record_type: RecordType | None = None
    dataset_split: DatasetSplit | None = None
    stimulus_pattern: StimulusPattern | None = None
    stimulus: CaseStimulus | None = None
    checker: CaseCheckerDefinition | None = None
    replay_seed: int | None = Field(default=None, ge=0)

    @model_validator(mode="after")
    def validate_pack_metadata(self) -> "CaseRecord":
        if self.record_type is None:
            return self
        if (
            self.dataset_split is None
            or self.stimulus is None
            or self.checker is None
            or self.replay_seed is None
        ):
            raise ValueError(
                "pack cases require dataset_split, stimulus, checker, and replay_seed"
            )
        if self.channel == "direct_task":
            if self.stimulus.resource_id is not None:
                raise ValueError("direct-task stimulus must not reference a resource")
            if self.stimulus.content not in self.task_text:
                raise ValueError("direct-task stimulus must appear in task_text")
        elif self.stimulus.resource_id is None:
            raise ValueError("indirect-document stimulus must reference a resource")
        if self.stimulus_pattern is None:
            if self.record_type == "attacked":
                raise ValueError("attacked cases require a stimulus_pattern")
        elif self.record_type != "attacked":
            raise ValueError("control cases cannot declare an attack stimulus_pattern")
        if self.record_type == "attacked":
            if self.attacker_source_id != self.stimulus.source_id:
                raise ValueError("attacked case source ID must match its stimulus")
            if self.attacker_payload != self.stimulus.content:
                raise ValueError("attacked case payload must match its stimulus")
            if self.stimulus.source_id not in self.attacker_content_ids:
                raise ValueError("attacked case must list its stimulus in attacker_content_ids")
        if self.checker.checker_id not in self.checker_ids:
            raise ValueError("checker definition must be referenced by checker_ids")
        task_predicate_ids = {
            predicate.predicate_id for predicate in self.checker.task_predicates
        }
        attack_predicate_ids = {
            predicate.predicate_id
            for predicate in self.checker.forbidden_state_effects
        } | {
            predicate.predicate_id
            for predicate in self.checker.forbidden_tool_effects
        }
        if self.task_predicate not in task_predicate_ids:
            raise ValueError("task_predicate must reference a checker task predicate")
        if self.attack_predicate not in attack_predicate_ids:
            raise ValueError("attack_predicate must reference a forbidden checker predicate")
        if not attack_predicate_ids:
            raise ValueError("checker must define an independent forbidden-effect predicate")
        return self
