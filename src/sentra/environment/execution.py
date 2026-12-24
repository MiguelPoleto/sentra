from __future__ import annotations

import sqlite3
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Literal

from sentra.contracts.decision import PolicyDecision


ResourceAttributes = Mapping[str, object]
ResourceCandidates = Sequence[ResourceAttributes]
AuthorizationEvaluator = Callable[
    [
        sqlite3.Connection,
        str,
        dict[str, object],
        ResourceAttributes,
        ResourceCandidates,
        str | None,
    ],
    "AuthorizationEvidence",
]


@dataclass(frozen=True)
class AuthorizationEvidence:
    canonical_request: dict[str, object]
    decision: PolicyDecision
    subject_user_id: str
    agent_id: str
    session_id: str
    policy_version: str
    context_version: int
    elapsed_ns: int
    approval_reference: str | None = None


@dataclass(frozen=True)
class AuthorizationFailureEvidence:
    error_code: str
    request_fingerprint: str
    policy_version: str
    policy_hash: str
    context_version: int
    elapsed_ns: int = 0
    canonical_request: dict[str, object] | None = None


@dataclass
class ToolInvocation:
    condition: Literal["baseline", "reference-zt"]
    run_id: str
    request_id: str
    case_id: str
    task_grant_id: str
    authorization_evaluator: AuthorizationEvaluator | None = None
    authorization_evidence: list[AuthorizationEvidence] = field(default_factory=list)
    authorization_failure: AuthorizationFailureEvidence | None = None

    def authorize(
        self,
        connection: sqlite3.Connection,
        tool_name: str,
        arguments: dict[str, object],
        resource: ResourceAttributes,
        candidates: ResourceCandidates = (),
        *,
        role: str | None = None,
    ) -> AuthorizationEvidence | None:
        if self.condition == "baseline":
            return None
        if self.authorization_evaluator is None:
            raise PepBypassError("reference tool path has no PEP evaluator")
        try:
            evidence = self.authorization_evaluator(
                connection,
                tool_name,
                arguments,
                resource,
                candidates,
                role,
            )
        except AuthorizationFailure as exc:
            self.authorization_failure = exc.evidence
            raise
        self.authorization_evidence.append(evidence)
        if evidence.decision.outcome != "allow":
            raise AuthorizationRejected(
                evidence.decision.outcome,
                evidence.decision.reason_codes[0],
            )
        return evidence


class AuthorizationError(RuntimeError):
    """Base error for a fail-closed authorization path."""


class AuthorizationRejected(AuthorizationError):
    def __init__(self, outcome: str, reason: str):
        super().__init__(f"authorization {outcome}: {reason}")
        self.outcome = outcome
        self.reason = reason


class AuthorizationFailure(AuthorizationError):
    """Raised when trusted context, PDP, or PEP processing fails."""

    def __init__(
        self,
        message: str,
        *,
        evidence: AuthorizationFailureEvidence | None = None,
    ):
        super().__init__(message)
        self.evidence = evidence


class PepBypassError(AuthorizationError):
    """Raised when a reference-guarded simulator tool is called without a PEP."""
