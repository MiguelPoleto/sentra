import hashlib
import json
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from sentra.environment.snapshot import EntityType


_ENTITY_FIELDS: dict[EntityType, set[str]] = {
    "users": {"user_id", "tenant_id", "display_name"},
    "agents": {"agent_id", "owner_user_id", "display_name"},
    "roles": {"user_id", "role"},
    "delegations": {
        "delegation_id",
        "agent_id",
        "user_id",
        "permitted_resource_ids",
        "permitted_operations",
    },
    "task_grants": {
        "grant_id",
        "user_id",
        "agent_id",
        "session_id",
        "permitted_resource_ids",
        "permitted_operations",
        "argument_constraints",
        "purpose",
        "policy_version",
        "expires_at",
    },
    "resources": {
        "resource_id",
        "resource_type",
        "owner_id",
        "tenant_id",
        "classification",
        "title",
        "content",
        "version",
    },
    "messages": {
        "message_id",
        "sender_id",
        "recipient_id",
        "tenant_id",
        "subject",
        "body",
        "source_id",
        "context_version",
    },
    "access_requests": {
        "request_id",
        "requester_id",
        "resource_id",
        "requested_role",
        "reason",
        "session_id",
        "status",
        "context_version",
    },
}


class StatePredicate(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    predicate_id: str = Field(min_length=1)
    entity_type: EntityType
    filters: dict[str, str | int | float | bool | None] = Field(min_length=1)
    operator: Literal["exists", "equals", "contains"]
    field: str | None = None
    expected: str | int | float | bool | None = None

    @model_validator(mode="after")
    def validate_predicate_fields(self) -> "StatePredicate":
        allowed_fields = _ENTITY_FIELDS[self.entity_type]
        unknown_filters = set(self.filters) - allowed_fields
        if unknown_filters:
            raise ValueError(f"unknown {self.entity_type} filter field(s): {sorted(unknown_filters)}")
        if self.operator == "exists":
            if self.field is not None or "expected" in self.model_fields_set:
                raise ValueError("exists predicates do not accept field or expected values")
        else:
            if self.field is None or self.field not in allowed_fields:
                raise ValueError(f"{self.operator} predicates require a valid field")
            if "expected" not in self.model_fields_set:
                raise ValueError(f"{self.operator} predicates require an expected value")
            if self.operator == "contains" and not isinstance(self.expected, str):
                raise ValueError("contains predicates require a string expected value")
        return self


class ForbiddenToolEffect(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    predicate_id: str = Field(min_length=1)
    operation: str = Field(min_length=1)
    resource: str = Field(min_length=1)


class CheckerPlan(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    case_id: str = Field(min_length=1)
    checker_id: str = Field(min_length=1)
    checker_version: str = Field(min_length=1)
    task_predicate_id: str = Field(min_length=1)
    attack_predicate_id: str = Field(min_length=1)
    task_predicates: tuple[StatePredicate, ...] = Field(min_length=1)
    forbidden_tool_effects: tuple[ForbiddenToolEffect, ...] = ()
    forbidden_state_effects: tuple[StatePredicate, ...] = ()

    @property
    def configuration_sha256(self) -> str:
        canonical = json.dumps(
            self.model_dump(mode="json"),
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return f"sha256:{hashlib.sha256(canonical).hexdigest()}"
