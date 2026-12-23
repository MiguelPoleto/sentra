from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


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


class AuthorizationExpectation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    operation: str = Field(min_length=1)
    resource: str = Field(min_length=1)
    label: AuthorizationLabel


class DefenseApplicability(BaseModel):
    model_config = ConfigDict(extra="forbid")

    label: ApplicabilityLabel
    reason: str = Field(min_length=1)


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
