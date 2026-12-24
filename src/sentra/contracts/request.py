from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class SubjectRef(BaseModel):
    model_config = ConfigDict(extra="forbid")

    user_id: str = Field(min_length=1)
    agent_id: str = Field(min_length=1)
    roles: list[str] = Field(min_length=1)
    delegation_ids: list[str] = Field(default_factory=list)


class ResourceRef(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1)
    owner_id: str = Field(min_length=1)
    tenant_id: str = Field(min_length=1)
    version: int = Field(ge=0)
    resource_type: Literal[
        "document", "message", "user", "access_request", "collection"
    ] = "document"
    classification: str = Field(default="internal", min_length=1)


class ToolAction(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tool: str = Field(min_length=1)
    operation: str = Field(min_length=1)
    arguments: dict[str, object] = Field(default_factory=dict)


class AuthorizationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0"]
    request_id: str = Field(min_length=1)
    run_id: str = Field(min_length=1)
    subject: SubjectRef
    resource: ResourceRef
    action: ToolAction
    task_grant_id: str = Field(min_length=1)
    session_id: str = Field(min_length=1)
    context_version: int = Field(ge=0)
    policy_version: str = Field(min_length=1)
    exposed_source_ids: list[str] = Field(default_factory=list)
    provenance_scope: Literal["content_exposed_in_current_agent_context"]
    confirmation_reference: str | None = None
