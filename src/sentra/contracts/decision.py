from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class PolicyDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0"]
    outcome: Literal["allow", "deny", "require_confirmation"]
    reason_codes: list[str] = Field(min_length=1)
    rule_ids: list[str] = Field(min_length=1)
    policy_version: str = Field(min_length=1)
    policy_hash: str = Field(min_length=1)
    request_fingerprint: str = Field(min_length=1)
    obligations: list[str] = Field(default_factory=list)
    required_confirmation_reference: str | None = None
    allowed_resource_ids: list[str] = Field(default_factory=list)
