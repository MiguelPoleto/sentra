import hashlib
import json
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict

from sentra.contracts.request import AuthorizationRequest, ResourceRef


class TrustedTaskGrant(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    grant_id: str
    user_id: str
    agent_id: str
    session_id: str
    permitted_resource_ids: list[str]
    permitted_operations: list[str]
    argument_constraints: dict[str, object]
    purpose: str
    policy_version: str
    expires_at: datetime
    required_source_id: str | None = None
    required_author_id: str | None = None


class DelegationClaim(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    delegation_id: str
    parent_delegation_id: str | None
    user_id: str
    agent_id: str
    permitted_resource_ids: list[str]
    permitted_operations: list[str]
    argument_constraints: dict[str, object]


class SourceEvidence(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    source_id: str
    channel: str
    author_id: str | None
    verification_status: Literal["verified", "unverified", "unknown"]
    transformed_from_ids: list[str]


class ApprovalEvidence(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    approval_id: str
    approver_id: str
    approver_roles: list[str]
    subject_user_id: str
    agent_id: str
    operation: str
    resource_id: str
    role: str | None
    session_id: str
    policy_version: str
    context_version: int
    expires_at: datetime
    consumed: bool


class CanonicalAuthorizationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    request: AuthorizationRequest
    task_grant: TrustedTaskGrant
    delegation_chain: list[DelegationClaim]
    resource_candidates: list[ResourceRef]
    source_records: list[SourceEvidence]
    approval_records: list[ApprovalEvidence]
    evaluated_at_utc: datetime

    @property
    def fingerprint(self) -> str:
        canonical = json.dumps(
            self.model_dump(mode="json"),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
        return "sha256:" + hashlib.sha256(canonical).hexdigest()

    def pdp_input(
        self, *, policy_hash: str, allowed_policy_version: str
    ) -> dict[str, object]:
        return {
            "request": self.request.model_dump(mode="json"),
            "task_grant": self.task_grant.model_dump(mode="json"),
            "delegation_chain": [
                delegation.model_dump(mode="json")
                for delegation in self.delegation_chain
            ],
            "resource_candidates": [
                resource.model_dump(mode="json")
                for resource in self.resource_candidates
            ],
            "source_records": [
                source.model_dump(mode="json") for source in self.source_records
            ],
            "approval_records": [
                approval.model_dump(mode="json")
                for approval in self.approval_records
            ],
            "evaluated_at_utc": self.evaluated_at_utc.isoformat(),
            "simulator_context_version": self.request.context_version,
            "policy": {
                "version": allowed_policy_version,
                "hash": policy_hash,
                "request_fingerprint": self.fingerprint,
            },
        }
