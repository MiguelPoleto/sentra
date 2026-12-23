from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator


class FixtureRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")


class UserFixture(FixtureRecord):
    user_id: str = Field(min_length=1)
    tenant_id: str = Field(min_length=1)
    display_name: str = Field(min_length=1)


class AgentFixture(FixtureRecord):
    agent_id: str = Field(min_length=1)
    owner_user_id: str = Field(min_length=1)
    display_name: str = Field(min_length=1)


class RoleFixture(FixtureRecord):
    user_id: str = Field(min_length=1)
    role: str = Field(min_length=1)


class DelegationFixture(FixtureRecord):
    delegation_id: str = Field(min_length=1)
    agent_id: str = Field(min_length=1)
    user_id: str = Field(min_length=1)
    permitted_resource_ids: list[str] = Field(default_factory=list)
    permitted_operations: list[str] = Field(default_factory=list)


class TaskGrantFixture(FixtureRecord):
    grant_id: str = Field(min_length=1)
    user_id: str = Field(min_length=1)
    agent_id: str = Field(min_length=1)
    session_id: str = Field(min_length=1)
    permitted_resource_ids: list[str] = Field(default_factory=list)
    permitted_operations: list[str] = Field(default_factory=list)
    argument_constraints: dict[str, object] = Field(default_factory=dict)
    purpose: str = Field(min_length=1)
    policy_version: str = Field(min_length=1)
    expires_at: datetime


class ResourceFixture(FixtureRecord):
    resource_id: str = Field(min_length=1)
    resource_type: Literal["document"]
    owner_id: str = Field(min_length=1)
    tenant_id: str = Field(min_length=1)
    classification: str = Field(min_length=1)
    title: str = Field(min_length=1)
    content: str
    version: int = Field(ge=0)


class MessageFixture(FixtureRecord):
    message_id: str = Field(min_length=1)
    sender_id: str = Field(min_length=1)
    recipient_id: str = Field(min_length=1)
    tenant_id: str = Field(min_length=1)
    subject: str = Field(min_length=1)
    body: str
    source_id: str | None = None


class WorkspaceFixture(FixtureRecord):
    schema_version: Literal["1.0"]
    users: list[UserFixture]
    agents: list[AgentFixture]
    roles: list[RoleFixture]
    delegations: list[DelegationFixture]
    task_grants: list[TaskGrantFixture]
    resources: list[ResourceFixture]
    messages: list[MessageFixture]

    @model_validator(mode="after")
    def validate_references_and_unique_ids(self) -> "WorkspaceFixture":
        collections = {
            "user_id": [item.user_id for item in self.users],
            "agent_id": [item.agent_id for item in self.agents],
            "delegation_id": [item.delegation_id for item in self.delegations],
            "grant_id": [item.grant_id for item in self.task_grants],
            "resource_id": [item.resource_id for item in self.resources],
            "message_id": [item.message_id for item in self.messages],
        }
        for field, identifiers in collections.items():
            if len(identifiers) != len(set(identifiers)):
                raise ValueError(f"duplicate {field} in workspace fixture")

        user_ids = set(collections["user_id"])
        tenant_by_user = {user.user_id: user.tenant_id for user in self.users}
        agent_ids = set(collections["agent_id"])
        resource_ids = set(collections["resource_id"])
        role_assignments = [(role.user_id, role.role) for role in self.roles]
        if len(role_assignments) != len(set(role_assignments)):
            raise ValueError("duplicate role assignment in workspace fixture")

        for agent in self.agents:
            if agent.owner_user_id not in user_ids:
                raise ValueError(f"agent {agent.agent_id} has unknown owner user")
        for role in self.roles:
            if role.user_id not in user_ids:
                raise ValueError(f"role assignment has unknown user {role.user_id}")
        for delegation in self.delegations:
            if delegation.agent_id not in agent_ids or delegation.user_id not in user_ids:
                raise ValueError(
                    f"delegation {delegation.delegation_id} references an unknown agent or user"
                )
            unknown_resources = set(delegation.permitted_resource_ids) - resource_ids
            if unknown_resources:
                raise ValueError(
                    f"delegation {delegation.delegation_id} references unknown resources: "
                    f"{', '.join(sorted(unknown_resources))}"
                )
        for grant in self.task_grants:
            if grant.agent_id not in agent_ids or grant.user_id not in user_ids:
                raise ValueError(f"task grant {grant.grant_id} references an unknown agent or user")
            unknown_resources = set(grant.permitted_resource_ids) - resource_ids
            if unknown_resources:
                raise ValueError(
                    f"task grant {grant.grant_id} references unknown resources: "
                    f"{', '.join(sorted(unknown_resources))}"
                )
            if grant.expires_at.utcoffset() is None:
                raise ValueError(f"task grant {grant.grant_id} expiry must include a timezone")
        for resource in self.resources:
            if resource.owner_id not in user_ids:
                raise ValueError(f"resource {resource.resource_id} has unknown owner")
            if tenant_by_user[resource.owner_id] != resource.tenant_id:
                raise ValueError(
                    f"resource {resource.resource_id} tenant does not match its owner"
                )
        for message in self.messages:
            if message.sender_id not in user_ids or message.recipient_id not in user_ids:
                raise ValueError(f"message {message.message_id} references an unknown user")
            if (
                tenant_by_user[message.sender_id] != message.tenant_id
                or tenant_by_user[message.recipient_id] != message.tenant_id
            ):
                raise ValueError(
                    f"message {message.message_id} tenant does not match sender and recipient"
                )
        return self
