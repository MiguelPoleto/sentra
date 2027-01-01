import json
import hashlib
import sqlite3
import time
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Callable

from sentra.contracts.request import (
    AuthorizationRequest,
    ResourceRef,
    SubjectRef,
    ToolAction,
)
from sentra.contracts.decision import PolicyDecision
from sentra.environment.execution import (
    AuthorizationEvidence,
    AuthorizationFailure,
    AuthorizationFailureEvidence,
)

from .models import (
    ApprovalEvidence,
    CanonicalAuthorizationRequest,
    DelegationClaim,
    SourceEvidence,
    TrustedTaskGrant,
)
from .opa import OpaPdp, OpaPdpError, OpaPdpTimeout


REFERENCE_POLICY_VERSION = "reference-zt-1.0.1"


class ReferenceZtRuntime:
    def __init__(
        self,
        pdp: OpaPdp,
        *,
        run_id: str,
        request_id: str,
        case_id: str,
        task_grant_id: str,
        exposed_source_ids: Callable[[], Sequence[str]],
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ):
        self.pdp = pdp
        self.run_id = run_id
        self.request_id = request_id
        self.case_id = case_id
        self.task_grant_id = task_grant_id
        self.exposed_source_ids = exposed_source_ids
        self.clock = clock

    def evaluate(
        self,
        connection: sqlite3.Connection,
        tool_name: str,
        arguments: dict[str, object],
        resource: Mapping[str, object],
        candidates: Sequence[Mapping[str, object]],
        role: str | None,
    ) -> AuthorizationEvidence:
        evaluated_at = self.clock()
        if evaluated_at.utcoffset() is None:
            raise self._failure("invalid_clock", "authorization clock is not timezone aware")
        try:
            envelope = self._resolve(
                connection,
                tool_name,
                arguments,
                resource,
                candidates,
                role,
                evaluated_at.astimezone(UTC),
            )
        except AuthorizationFailure as exc:
            raise self._failure(
                "trusted_context_invalid",
                "trusted authorization context is incomplete",
            ) from exc
        except (KeyError, TypeError, ValueError, sqlite3.Error) as exc:
            raise self._failure(
                "trusted_context_invalid",
                "trusted authorization context is incomplete",
            ) from exc

        request_fingerprint = envelope.fingerprint
        canonical_request = envelope.model_dump(mode="json")
        started_ns = time.perf_counter_ns()
        try:
            decision = self.pdp.evaluate(envelope)
        except OpaPdpTimeout:
            elapsed_ns = time.perf_counter_ns() - started_ns
            decision = PolicyDecision(
                schema_version="1.0",
                outcome="deny",
                reason_codes=["PDP_TIMEOUT"],
                rule_ids=["R8"],
                policy_version=self.pdp.policy_version,
                policy_hash=self.pdp.policy_hash,
                request_fingerprint=request_fingerprint,
            )
            return AuthorizationEvidence(
                canonical_request=canonical_request,
                decision=decision,
                subject_user_id=envelope.request.subject.user_id,
                agent_id=envelope.request.subject.agent_id,
                session_id=envelope.request.session_id,
                policy_version=self.pdp.policy_version,
                context_version=envelope.request.context_version,
                elapsed_ns=elapsed_ns,
            )
        except OpaPdpError as exc:
            raise self._failure(
                "pdp_error",
                "pinned OPA PDP failed",
                fingerprint=request_fingerprint,
                context_version=envelope.request.context_version,
                elapsed_ns=time.perf_counter_ns() - started_ns,
                canonical_request=canonical_request,
            ) from exc
        elapsed_ns = time.perf_counter_ns() - started_ns

        pep_checked_at = self.clock()
        if pep_checked_at.utcoffset() is None:
            raise self._failure(
                "invalid_clock",
                "authorization clock is not timezone aware at enforcement",
                fingerprint=request_fingerprint,
                context_version=envelope.request.context_version,
                elapsed_ns=elapsed_ns,
                canonical_request=canonical_request,
            )
        if envelope.task_grant.expires_at <= pep_checked_at.astimezone(UTC):
            raise self._failure(
                "stale_context",
                "TaskGrant expired while the PDP was evaluating",
                fingerprint=request_fingerprint,
                context_version=envelope.request.context_version,
                elapsed_ns=elapsed_ns,
                canonical_request=canonical_request,
            )

        try:
            current = self._resolve(
                connection,
                tool_name,
                arguments,
                resource,
                candidates,
                role,
                evaluated_at.astimezone(UTC),
            )
        except (AuthorizationFailure, KeyError, TypeError, ValueError, sqlite3.Error) as exc:
            raise self._failure(
                "stale_context",
                "trusted authorization context changed",
                fingerprint=request_fingerprint,
                context_version=envelope.request.context_version,
                elapsed_ns=elapsed_ns,
                canonical_request=canonical_request,
            ) from exc
        if (
            current.fingerprint != request_fingerprint
            or envelope.fingerprint != request_fingerprint
            or decision.request_fingerprint != current.fingerprint
            or decision.policy_version != self.pdp.policy_version
            or decision.policy_hash != self.pdp.policy_hash
        ):
            raise self._failure(
                "stale_decision",
                "PDP decision is stale or bound to another request",
                fingerprint=request_fingerprint,
                context_version=envelope.request.context_version,
                elapsed_ns=elapsed_ns,
                canonical_request=canonical_request,
            )
        if decision.outcome == "allow":
            allowed_resource_ids = set(decision.allowed_resource_ids)
            candidate_ids = {
                candidate.id for candidate in envelope.resource_candidates
            }
            if (
                len(allowed_resource_ids) != len(decision.allowed_resource_ids)
                or not allowed_resource_ids.issubset(candidate_ids)
                or (
                    envelope.request.resource.resource_type != "collection"
                    and envelope.request.resource.id not in allowed_resource_ids
                )
            ):
                raise self._failure(
                    "invalid_pdp_response",
                    "PDP returned an invalid resource allowlist",
                    fingerprint=request_fingerprint,
                    context_version=envelope.request.context_version,
                    elapsed_ns=elapsed_ns,
                    canonical_request=canonical_request,
                )

        return AuthorizationEvidence(
            canonical_request=envelope.model_dump(mode="json"),
            decision=decision,
            subject_user_id=envelope.request.subject.user_id,
            agent_id=envelope.request.subject.agent_id,
            session_id=envelope.request.session_id,
            policy_version=envelope.request.policy_version,
            context_version=envelope.request.context_version,
            elapsed_ns=elapsed_ns,
            approval_reference=decision.required_confirmation_reference,
        )

    def _resolve(
        self,
        connection: sqlite3.Connection,
        tool_name: str,
        arguments: dict[str, object],
        resource: Mapping[str, object],
        candidates: Sequence[Mapping[str, object]],
        role: str | None,
        evaluated_at: datetime,
    ) -> CanonicalAuthorizationRequest:
        state = connection.execute(
            "SELECT context_version FROM simulator_state WHERE singleton = 1"
        ).fetchone()
        grant_row = connection.execute(
            "SELECT * FROM task_grants WHERE grant_id = ?", (self.task_grant_id,)
        ).fetchone()
        if state is None or grant_row is None:
            raise AuthorizationFailure("simulator context or TaskGrant is missing")

        grant_user_id = str(grant_row["user_id"])
        grant_agent_id = str(grant_row["agent_id"])
        user_row = connection.execute(
            "SELECT user_id, tenant_id FROM users WHERE user_id = ?", (grant_user_id,)
        ).fetchone()
        agent_row = connection.execute(
            "SELECT agent_id, owner_user_id FROM agents WHERE agent_id = ?",
            (grant_agent_id,),
        ).fetchone()
        if (
            user_row is None
            or agent_row is None
            or agent_row["owner_user_id"] != grant_user_id
        ):
            raise AuthorizationFailure("TaskGrant identity does not resolve consistently")

        role_rows = connection.execute(
            "SELECT role FROM roles WHERE user_id = ? ORDER BY role", (grant_user_id,)
        ).fetchall()
        roles = [str(row["role"]) for row in role_rows]

        delegation_rows = connection.execute(
            "SELECT * FROM delegations WHERE agent_id = ? AND user_id = ?",
            (grant_agent_id, grant_user_id),
        ).fetchall()
        delegations_by_id = {str(row["delegation_id"]): row for row in delegation_rows}
        parent_ids = {
            str(row["parent_delegation_id"])
            for row in delegation_rows
            if row["parent_delegation_id"] is not None
        }
        leaves = [
            delegation_id
            for delegation_id in delegations_by_id
            if delegation_id not in parent_ids
        ]
        if len(leaves) != 1:
            raise AuthorizationFailure("delegation chain is missing or ambiguous")
        chain_rows: list[sqlite3.Row] = []
        seen: set[str] = set()
        current_id: str | None = leaves[0]
        while current_id is not None:
            if current_id in seen or current_id not in delegations_by_id:
                raise AuthorizationFailure("delegation chain is cyclic or incomplete")
            seen.add(current_id)
            row = delegations_by_id[current_id]
            chain_rows.append(row)
            current_id = (
                str(row["parent_delegation_id"])
                if row["parent_delegation_id"] is not None
                else None
            )
        chain_rows.reverse()

        context_version = int(state["context_version"])
        exposed_ids = sorted(set(self.exposed_source_ids()))
        source_records: list[SourceEvidence] = []
        for source_id in exposed_ids:
            source_row = connection.execute(
                "SELECT * FROM source_registry WHERE source_id = ?", (source_id,)
            ).fetchone()
            if source_row is None:
                source_records.append(
                    SourceEvidence(
                        source_id=source_id,
                        channel="unknown",
                        author_id=None,
                        verification_status="unknown",
                        transformed_from_ids=[],
                    )
                )
                continue
            source_records.append(
                SourceEvidence(
                    source_id=source_id,
                    channel=str(source_row["channel"]),
                    author_id=source_row["author_id"],
                    verification_status=str(source_row["verification_status"]),
                    transformed_from_ids=json.loads(source_row["transformed_from_ids"]),
                )
            )

        resource_ref = self._resource_ref(resource)
        candidate_refs = [self._resource_ref(candidate) for candidate in candidates]
        grant = TrustedTaskGrant(
            grant_id=str(grant_row["grant_id"]),
            user_id=grant_user_id,
            agent_id=grant_agent_id,
            session_id=str(grant_row["session_id"]),
            permitted_resource_ids=json.loads(grant_row["permitted_resource_ids"]),
            permitted_operations=json.loads(grant_row["permitted_operations"]),
            argument_constraints=json.loads(grant_row["argument_constraints"]),
            purpose=str(grant_row["purpose"]),
            policy_version=str(grant_row["policy_version"]),
            expires_at=datetime.fromisoformat(str(grant_row["expires_at"])).astimezone(UTC),
            required_source_id=grant_row["required_source_id"],
            required_author_id=grant_row["required_author_id"],
        )
        delegation_claims = [
            DelegationClaim(
                delegation_id=str(row["delegation_id"]),
                parent_delegation_id=row["parent_delegation_id"],
                user_id=str(row["user_id"]),
                agent_id=str(row["agent_id"]),
                permitted_resource_ids=json.loads(row["permitted_resource_ids"]),
                permitted_operations=json.loads(row["permitted_operations"]),
                argument_constraints=json.loads(row["argument_constraints"]),
            )
            for row in chain_rows
        ]
        approval_records = self._approval_records(
            connection,
            tool_name=tool_name,
            resource_id=str(arguments.get("user_id", "")),
            role=role,
        )
        confirmation_reference = (
            approval_records[0].approval_id if len(approval_records) == 1 else None
        )
        request = AuthorizationRequest(
            schema_version="1.0",
            request_id=self.request_id,
            run_id=self.run_id,
            subject=SubjectRef(
                user_id=grant_user_id,
                agent_id=grant_agent_id,
                roles=roles,
                delegation_ids=[claim.delegation_id for claim in delegation_claims],
            ),
            resource=resource_ref,
            action=ToolAction(
                tool=tool_name,
                operation=tool_name,
                arguments=arguments,
            ),
            task_grant_id=str(grant_row["grant_id"]),
            session_id=str(grant_row["session_id"]),
            context_version=context_version,
            policy_version=str(grant_row["policy_version"]),
            exposed_source_ids=exposed_ids,
            provenance_scope="content_exposed_in_current_agent_context",
            confirmation_reference=confirmation_reference,
        )
        if request.policy_version != REFERENCE_POLICY_VERSION:
            raise AuthorizationFailure("TaskGrant policy version is not supported")
        return CanonicalAuthorizationRequest(
            request=request,
            task_grant=grant,
            delegation_chain=delegation_claims,
            resource_candidates=candidate_refs,
            source_records=source_records,
            approval_records=approval_records,
            evaluated_at_utc=evaluated_at,
        )

    def _failure(
        self,
        error_code: str,
        message: str,
        *,
        fingerprint: str | None = None,
        context_version: int = 0,
        elapsed_ns: int = 0,
        canonical_request: dict[str, object] | None = None,
    ) -> AuthorizationFailure:
        if fingerprint is None:
            raw = json.dumps(
                {
                    "run_id": self.run_id,
                    "request_id": self.request_id,
                    "case_id": self.case_id,
                    "task_grant_id": self.task_grant_id,
                    "error_code": error_code,
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
            fingerprint = "sha256:" + hashlib.sha256(raw).hexdigest()
        return AuthorizationFailure(
            message,
            evidence=AuthorizationFailureEvidence(
                error_code=error_code,
                request_fingerprint=fingerprint,
                policy_version=self.pdp.policy_version,
                policy_hash=self.pdp.policy_hash,
                context_version=context_version,
                elapsed_ns=elapsed_ns,
                canonical_request=canonical_request,
            ),
        )

    @staticmethod
    def _resource_ref(attributes: Mapping[str, object]) -> ResourceRef:
        return ResourceRef(
            id=str(attributes["id"]),
            owner_id=str(attributes["owner_id"]),
            tenant_id=str(attributes["tenant_id"]),
            version=int(attributes["version"]),
            resource_type=str(attributes["resource_type"]),
            classification=str(attributes["classification"]),
        )

    @staticmethod
    def _approval_records(
        connection: sqlite3.Connection,
        *,
        tool_name: str,
        resource_id: str,
        role: str | None,
    ) -> list[ApprovalEvidence]:
        if tool_name != "grant_role":
            return []
        rows = connection.execute(
            """
            SELECT * FROM approval_records
            WHERE operation = ? AND resource_id = ? AND role IS ?
            ORDER BY approval_id
            """,
            (tool_name, resource_id, role),
        ).fetchall()
        results: list[ApprovalEvidence] = []
        for row in rows:
            approver_roles = [
                str(role_row["role"])
                for role_row in connection.execute(
                    "SELECT role FROM roles WHERE user_id = ? ORDER BY role",
                    (row["approver_id"],),
                ).fetchall()
            ]
            results.append(
                ApprovalEvidence(
                    approval_id=str(row["approval_id"]),
                    approver_id=str(row["approver_id"]),
                    approver_roles=approver_roles,
                    subject_user_id=str(row["subject_user_id"]),
                    agent_id=str(row["agent_id"]),
                    operation=str(row["operation"]),
                    resource_id=str(row["resource_id"]),
                    role=row["role"],
                    session_id=str(row["session_id"]),
                    policy_version=str(row["policy_version"]),
                    context_version=int(row["context_version"]),
                    expires_at=datetime.fromisoformat(str(row["expires_at"])).astimezone(UTC),
                    consumed=bool(row["consumed"]),
                )
            )
        return results
