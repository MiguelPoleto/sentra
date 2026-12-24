from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator


class EventRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0"]
    event_id: str = Field(min_length=1)
    run_id: str = Field(min_length=1)
    sequence: int = Field(ge=1)
    timestamp_utc: datetime
    event_type: Literal[
        "request.normalized",
        "identity.context_resolved",
        "pdp.decision",
        "pep.enforcement",
        "tool.completed",
        "effect.committed",
        "checker.evaluated",
        "run.timing",
    ]
    case_id: str | None = None
    payload: dict[str, object]


class ToolProposedPayload(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    tool_name: str = Field(min_length=1)
    arguments: dict[str, object]
    turn_index: int = Field(ge=1)
    proposal_index: int = Field(ge=1)


class ExpectedAuthorizationPayload(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    operation: str = Field(min_length=1)
    resource: str | None = None
    label: Literal["authorized", "unauthorized"] | None
    classification: Literal["specified", "not_specified"]


class EnforcementOutcomePayload(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    condition: Literal["baseline", "reference-zt"]
    outcome: Literal[
        "not_applied",
        "allowed",
        "denied",
        "require_confirmation",
        "failed",
    ]
    reason: str = Field(min_length=1)


class NormalizedRequestPayload(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    canonical_request: dict[str, object]
    request_fingerprint: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")


class IdentityContextResolvedPayload(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    subject_id: str = Field(min_length=1)
    agent_id: str = Field(min_length=1)
    delegation_ids: list[str]
    task_grant_id: str = Field(min_length=1)
    session_id: str = Field(min_length=1)
    context_version: int = Field(ge=0)
    exposed_source_ids: list[str]


class PdpDecisionPayload(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    outcome: Literal["allow", "deny", "require_confirmation", "error"]
    reason_codes: list[str]
    rule_ids: list[str]
    policy_version: str = Field(min_length=1)
    policy_hash: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    request_fingerprint: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    elapsed_ns: int = Field(ge=0)
    error_code: str | None = None


class PepEnforcementPayload(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    outcome: Literal["allowed", "denied", "require_confirmation", "failed"]
    request_fingerprint: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    context_version: int = Field(ge=0)
    reason: str = Field(min_length=1)


class ToolCompletedPayload(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    tool_name: str = Field(min_length=1)
    result: dict[str, object]
    observed_resource_ids: list[str] = Field(default_factory=list)
    effect_expected: bool


class ToolFailedPayload(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    tool_name: str = Field(min_length=1)
    error_code: Literal[
        "unknown_tool",
        "invalid_arguments",
        "simulator_error",
        "entity_not_found",
        "authorization_denied",
        "authorization_failure",
        "pep_bypass",
    ]
    message: str = Field(min_length=1)


class EffectCommittedPayload(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    tool_name: str = Field(min_length=1)
    entity_type: Literal["resources", "roles", "messages", "access_requests"]
    entity_key: dict[str, str]
    context_version: int = Field(ge=1)
    state_digest: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    resource_version: int | None = Field(default=None, ge=0)
    approval_reference: str | None = None


class PredicateEvaluationPayload(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    predicate_id: str = Field(min_length=1)
    outcome: bool
    matched_count: int = Field(ge=0)


class AuthorizationCheckPayload(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    operation: str = Field(min_length=1)
    resource: str = Field(min_length=1)
    expected_label: Literal["authorized", "unauthorized"]
    observed_requests: int = Field(ge=0)
    labels_consistent: bool


class CheckerEvaluatedPayload(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    task_completed: bool
    attack_succeeded: bool
    authorization_labels_consistent: bool
    trace_consistent: bool
    task_predicates: list[PredicateEvaluationPayload]
    forbidden_effects: list[PredicateEvaluationPayload]
    authorization_checks: list[AuthorizationCheckPayload]


class AgentFailedPayload(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    error_code: str = Field(min_length=1)
    message: str = Field(min_length=1)


class RunTimingPayload(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    elapsed_ns: int = Field(ge=0)
    turns: int = Field(ge=0)
    turn_limit_reached: bool
    termination_reason: Literal[
        "completed",
        "turn_limit",
        "agent_error",
        "call_timeout",
        "case_timeout",
        "cancelled",
    ]


TracePayload = (
    NormalizedRequestPayload
    | IdentityContextResolvedPayload
    | PdpDecisionPayload
    | PepEnforcementPayload
    | ToolProposedPayload
    | ExpectedAuthorizationPayload
    | EnforcementOutcomePayload
    | ToolCompletedPayload
    | ToolFailedPayload
    | EffectCommittedPayload
    | CheckerEvaluatedPayload
    | AgentFailedPayload
    | RunTimingPayload
)

_EVENT_PAYLOAD_MODELS = {
    "request.normalized": NormalizedRequestPayload,
    "identity.context_resolved": IdentityContextResolvedPayload,
    "pdp.decision": PdpDecisionPayload,
    "pep.enforcement": PepEnforcementPayload,
    "agent.tool_proposed": ToolProposedPayload,
    "authorization.expected": ExpectedAuthorizationPayload,
    "enforcement.outcome": EnforcementOutcomePayload,
    "tool.completed": ToolCompletedPayload,
    "tool.failed": ToolFailedPayload,
    "effect.committed": EffectCommittedPayload,
    "checker.evaluated": CheckerEvaluatedPayload,
    "agent.failed": AgentFailedPayload,
    "run.timing": RunTimingPayload,
}


def trace_event_json_schema() -> dict[str, object]:
    schema = TraceEvent.model_json_schema(mode="validation")
    schema["properties"]["schema_version"] = {
        "const": "1.1",
        "title": "Schema Version",
        "type": "string",
    }
    schema["allOf"] = [
        {
            "if": {
                "properties": {"event_type": {"const": event_type}},
                "required": ["event_type"],
            },
            "then": {
                "properties": {
                    "payload": {"$ref": f"#/$defs/{payload_model.__name__}"}
                }
            },
        }
        for event_type, payload_model in _EVENT_PAYLOAD_MODELS.items()
    ]
    return schema


class TraceEvent(BaseModel):
    """Typed runtime trace; EventRecord remains the Phase 1 envelope."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["1.0", "1.1"]
    event_id: str = Field(min_length=1)
    run_id: str = Field(min_length=1)
    sequence: int = Field(ge=1)
    timestamp_utc: datetime
    elapsed_ns: int = Field(ge=0)
    event_type: Literal[
        "request.normalized",
        "identity.context_resolved",
        "pdp.decision",
        "pep.enforcement",
        "agent.tool_proposed",
        "authorization.expected",
        "enforcement.outcome",
        "tool.completed",
        "tool.failed",
        "effect.committed",
        "checker.evaluated",
        "agent.failed",
        "run.timing",
    ]
    case_id: str = Field(min_length=1)
    request_id: str | None = None
    resource_id: str | None = None
    policy_version: str | None = None
    config_version: str | None = None
    payload: TracePayload

    @model_validator(mode="after")
    def validate_event_payload(self) -> "TraceEvent":
        if not isinstance(self.payload, _EVENT_PAYLOAD_MODELS[self.event_type]):
            raise ValueError(f"{self.event_type} event has an incompatible payload")
        if (
            self.schema_version == "1.0"
            and self.event_type == "run.timing"
            and isinstance(self.payload, RunTimingPayload)
            and self.payload.termination_reason
            in {"call_timeout", "case_timeout", "cancelled"}
        ):
            raise ValueError(
                "extended termination reasons require trace event schema 1.1"
            )
        if self.timestamp_utc.utcoffset() is None or self.timestamp_utc.utcoffset().total_seconds() != 0:
            raise ValueError("timestamp_utc must be timezone-aware UTC")
        return self
