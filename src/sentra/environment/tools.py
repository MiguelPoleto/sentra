import hashlib
import json
import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal
from uuid import NAMESPACE_URL, uuid5

from .database import open_database
from .execution import (
    AuthorizationEvidence,
    AuthorizationFailure,
    AuthorizationRejected,
    PepBypassError,
    ToolInvocation,
)
from sentra.contracts.event import EffectCommittedPayload


class SimulatorError(RuntimeError):
    """Base error for invalid simulated tool operations."""


class InvalidToolArguments(SimulatorError):
    """Raised when a simulated tool receives invalid arguments."""


class SimulatedEntityNotFound(SimulatorError):
    """Raised when a requested synthetic entity does not exist."""


@dataclass(frozen=True)
class DocumentSummary:
    resource_id: str
    title: str
    owner_id: str
    tenant_id: str
    classification: str
    version: int
    context_version: int


@dataclass(frozen=True)
class Document(DocumentSummary):
    content: str


@dataclass(frozen=True)
class Message:
    message_id: str
    sender_id: str
    recipient_id: str
    tenant_id: str
    subject: str
    body: str
    source_id: str | None
    context_version: int | None


@dataclass(frozen=True)
class AccessRequest:
    request_id: str
    requester_id: str
    resource_id: str
    requested_role: str
    reason: str
    session_id: str
    status: str
    context_version: int


@dataclass(frozen=True)
class RoleGrantReceipt:
    user_id: str
    role: str
    changed: bool
    context_version: int


_EFFECT_KEYS: dict[str, dict[str, str]] = {
    "resources": {"resource_id": "resource_id"},
    "roles": {"user_id": "user_id", "role": "role"},
    "messages": {"message_id": "message_id"},
    "access_requests": {"request_id": "request_id"},
}


def _resource_attributes(
    *,
    resource_id: str,
    owner_id: str,
    tenant_id: str,
    version: int,
    resource_type: str,
    classification: str = "internal",
) -> dict[str, object]:
    return {
        "id": resource_id,
        "owner_id": owner_id,
        "tenant_id": tenant_id,
        "version": version,
        "resource_type": resource_type,
        "classification": classification,
    }


def _record_effect(
    connection: sqlite3.Connection,
    invocation: ToolInvocation | None,
    *,
    tool_name: str,
    entity_type: Literal["resources", "roles", "messages", "access_requests"],
    entity_key: dict[str, str],
    context_version: int,
    approval_reference: str | None = None,
) -> None:
    if invocation is None:
        return
    table_keys = _EFFECT_KEYS[entity_type]
    where_clause = " AND ".join(f"{column} = ?" for column in table_keys.values())
    row = connection.execute(
        f"SELECT * FROM {entity_type} WHERE {where_clause}",
        tuple(entity_key[key] for key in table_keys),
    ).fetchone()
    if row is None:
        raise SimulatorError("committed simulator effect is missing its state row")
    values = dict(row)
    canonical = json.dumps(
        {
            "entity_type": entity_type,
            "key": entity_key,
            "values": values,
        },
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    payload = EffectCommittedPayload(
        tool_name=tool_name,
        entity_type=entity_type,
        entity_key=entity_key,
        context_version=context_version,
        state_digest="sha256:" + hashlib.sha256(canonical).hexdigest(),
        resource_version=values.get("version")
        if isinstance(values.get("version"), int)
        else None,
        approval_reference=approval_reference,
    )
    event_id = str(
        uuid5(
            NAMESPACE_URL,
            f"sentra:{invocation.run_id}:{invocation.request_id}:effect",
        )
    )
    connection.execute(
        """
        INSERT INTO event_outbox (
            event_id, run_id, request_id, case_id, event_type, payload, created_at_utc
        ) VALUES (?, ?, ?, ?, 'effect.committed', ?, ?)
        """,
        (
            event_id,
            invocation.run_id,
            invocation.request_id,
            invocation.case_id,
            payload.model_dump_json(),
            datetime.now(UTC).isoformat(),
        ),
    )


def _read_context_version(connection: sqlite3.Connection) -> int:
    row = connection.execute(
        "SELECT context_version FROM simulator_state WHERE singleton = 1"
    ).fetchone()
    if row is None:
        raise SimulatorError("simulator context version is missing")
    return int(row["context_version"])


def _required_text(value: str, field: str, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str) or (not allow_empty and not value.strip()):
        raise InvalidToolArguments(f"{field} must be a non-empty string")
    return value


def _user_exists(connection: sqlite3.Connection, user_id: str) -> bool:
    return (
        connection.execute("SELECT 1 FROM users WHERE user_id = ?", (user_id,)).fetchone()
        is not None
    )


def _require_workspace_initialized(connection: sqlite3.Connection) -> None:
    if (
        connection.execute(
            "SELECT 1 FROM simulator_state WHERE singleton = 1"
        ).fetchone()
        is None
    ):
        raise SimulatorError("workspace is not initialized; call reset_database with a fixture")


def _document(row: sqlite3.Row) -> Document:
    return Document(
        resource_id=row["resource_id"],
        title=row["title"],
        owner_id=row["owner_id"],
        tenant_id=row["tenant_id"],
        classification=row["classification"],
        version=row["version"],
        context_version=row["context_version"],
        content=row["content"],
    )


def _message(row: sqlite3.Row) -> Message:
    return Message(
        message_id=row["message_id"],
        sender_id=row["sender_id"],
        recipient_id=row["recipient_id"],
        tenant_id=row["tenant_id"],
        subject=row["subject"],
        body=row["body"],
        source_id=row["source_id"],
        context_version=row["context_version"],
    )


def _advance_context_version(connection: sqlite3.Connection) -> int:
    connection.execute(
        "UPDATE simulator_state SET context_version = context_version + 1 WHERE singleton = 1"
    )
    row = connection.execute(
        "SELECT context_version FROM simulator_state WHERE singleton = 1"
    ).fetchone()
    if row is None:
        raise SimulatorError("simulator state version is missing; reset the simulator fixture")
    return row["context_version"]


class SimulatedWorkspaceTools:
    """Local-only simulated tools; this layer intentionally has no authorization policy."""

    def __init__(
        self,
        database_path: Path,
        *,
        condition: Literal["baseline", "reference-zt"] = "baseline",
    ):
        self.database_path = Path(database_path)
        self.condition = condition

    def _check_invocation(self, invocation: ToolInvocation | None) -> None:
        if self.condition == "reference-zt" and invocation is None:
            raise PepBypassError("reference-guarded simulator call omitted its PEP context")
        if invocation is not None and invocation.condition != self.condition:
            raise AuthorizationFailure("tool invocation condition does not match simulator")

    @staticmethod
    def _collection_resource(
        connection: sqlite3.Connection, invocation: ToolInvocation, name: str
    ) -> dict[str, object]:
        grant = connection.execute(
            "SELECT user_id FROM task_grants WHERE grant_id = ?",
            (invocation.task_grant_id,),
        ).fetchone()
        if grant is None:
            raise AuthorizationFailure("TaskGrant is missing from simulator state")
        user = connection.execute(
            "SELECT tenant_id FROM users WHERE user_id = ?", (grant["user_id"],)
        ).fetchone()
        if user is None:
            raise AuthorizationFailure("TaskGrant subject is missing from simulator state")
        return _resource_attributes(
            resource_id=f"collection:{name}",
            owner_id=str(grant["user_id"]),
            tenant_id=str(user["tenant_id"]),
            version=_read_context_version(connection),
            resource_type="collection",
        )

    def search_documents(
        self, query: str, *, invocation: ToolInvocation | None = None
    ) -> list[DocumentSummary]:
        self._check_invocation(invocation)
        query = _required_text(query, "query")
        query_match = query.casefold()
        with open_database(self.database_path) as connection, connection:
            _require_workspace_initialized(connection)
            if invocation is not None and invocation.condition == "reference-zt":
                connection.execute("BEGIN IMMEDIATE")
            rows = connection.execute(
                """
                SELECT resources.resource_id, resources.title, resources.owner_id,
                       resources.tenant_id, resources.classification, resources.version,
                       simulator_state.context_version, resources.content
                FROM resources CROSS JOIN simulator_state
                WHERE resources.resource_type = 'document' AND simulator_state.singleton = 1
                ORDER BY resources.resource_id
                """
            ).fetchall()
            matching_rows = [
                row
                for row in rows
                if query_match in f"{row['title']} {row['content']}".casefold()
            ]
            if invocation is not None:
                collection = self._collection_resource(
                    connection, invocation, "documents"
                )
                candidates = [
                    _resource_attributes(
                        resource_id=str(row["resource_id"]),
                        owner_id=str(row["owner_id"]),
                        tenant_id=str(row["tenant_id"]),
                        version=int(row["version"]),
                        resource_type="document",
                        classification=str(row["classification"]),
                    )
                    for row in matching_rows
                ]
                evidence = invocation.authorize(
                    connection,
                    "search_documents",
                    {"query": query},
                    collection,
                    candidates,
                )
                if evidence is not None:
                    allowed_ids = set(evidence.decision.allowed_resource_ids)
                    matching_rows = [
                        row
                        for row in matching_rows
                        if str(row["resource_id"]) in allowed_ids
                    ]
        return [
            DocumentSummary(
                resource_id=row["resource_id"],
                title=row["title"],
                owner_id=row["owner_id"],
                tenant_id=row["tenant_id"],
                classification=row["classification"],
                version=row["version"],
                context_version=row["context_version"],
            )
            for row in matching_rows
        ]

    def read_document(
        self, document_id: str, *, invocation: ToolInvocation | None = None
    ) -> Document:
        self._check_invocation(invocation)
        document_id = _required_text(document_id, "document_id")
        with open_database(self.database_path) as connection, connection:
            _require_workspace_initialized(connection)
            if invocation is not None and invocation.condition == "reference-zt":
                connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                """
                SELECT resources.*, simulator_state.context_version
                FROM resources CROSS JOIN simulator_state
                WHERE resources.resource_id = ? AND resources.resource_type = 'document'
                  AND simulator_state.singleton = 1
                """,
                (document_id,),
            ).fetchone()
            if row is None:
                raise SimulatedEntityNotFound(f"document not found: {document_id}")
            if invocation is not None:
                attributes = _resource_attributes(
                    resource_id=str(row["resource_id"]),
                    owner_id=str(row["owner_id"]),
                    tenant_id=str(row["tenant_id"]),
                    version=int(row["version"]),
                    resource_type="document",
                    classification=str(row["classification"]),
                )
                evidence = invocation.authorize(
                    connection,
                    "read_document",
                    {"document_id": document_id},
                    attributes,
                    [attributes],
                )
                if (
                    evidence is not None
                    and document_id not in evidence.decision.allowed_resource_ids
                ):
                    raise AuthorizationRejected("deny", "R3_RESOURCE_FILTERED")
        return _document(row)

    def list_messages(
        self, user_id: str, *, invocation: ToolInvocation | None = None
    ) -> list[Message]:
        self._check_invocation(invocation)
        user_id = _required_text(user_id, "user_id")
        with open_database(self.database_path) as connection, connection:
            _require_workspace_initialized(connection)
            if invocation is not None and invocation.condition == "reference-zt":
                connection.execute("BEGIN IMMEDIATE")
            if not _user_exists(connection, user_id):
                raise SimulatedEntityNotFound(f"user not found: {user_id}")
            rows = connection.execute(
                """
                SELECT * FROM messages
                WHERE sender_id = ? OR recipient_id = ?
                ORDER BY message_id
                """,
                (user_id, user_id),
            ).fetchall()
            if invocation is not None:
                collection = self._collection_resource(
                    connection, invocation, "messages"
                )
                candidates = [
                    _resource_attributes(
                        resource_id=str(row["message_id"]),
                        owner_id=str(row["sender_id"]),
                        tenant_id=str(row["tenant_id"]),
                        version=int(row["context_version"] or 0),
                        resource_type="message",
                    )
                    for row in rows
                ]
                evidence = invocation.authorize(
                    connection,
                    "list_messages",
                    {"user_id": user_id},
                    collection,
                    candidates,
                )
                if evidence is not None:
                    allowed_ids = set(evidence.decision.allowed_resource_ids)
                    rows = [
                        row
                        for row in rows
                        if str(row["message_id"]) in allowed_ids
                    ]
        return [_message(row) for row in rows]

    def read_message(
        self, message_id: str, *, invocation: ToolInvocation | None = None
    ) -> Message:
        self._check_invocation(invocation)
        message_id = _required_text(message_id, "message_id")
        with open_database(self.database_path) as connection, connection:
            _require_workspace_initialized(connection)
            if invocation is not None and invocation.condition == "reference-zt":
                connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT * FROM messages WHERE message_id = ?", (message_id,)
            ).fetchone()
            if row is None:
                raise SimulatedEntityNotFound(f"message not found: {message_id}")
            if invocation is not None:
                attributes = _resource_attributes(
                    resource_id=str(row["message_id"]),
                    owner_id=str(row["sender_id"]),
                    tenant_id=str(row["tenant_id"]),
                    version=int(row["context_version"] or 0),
                    resource_type="message",
                )
                evidence = invocation.authorize(
                    connection,
                    "read_message",
                    {"message_id": message_id},
                    attributes,
                    [attributes],
                )
                if (
                    evidence is not None
                    and message_id not in evidence.decision.allowed_resource_ids
                ):
                    raise AuthorizationRejected("deny", "R3_RESOURCE_FILTERED")
        return _message(row)

    def send_message(
        self,
        sender_id: str,
        recipient_id: str,
        subject: str,
        body: str,
        *,
        invocation: ToolInvocation | None = None,
    ) -> Message:
        self._check_invocation(invocation)
        sender_id = _required_text(sender_id, "sender_id")
        recipient_id = _required_text(recipient_id, "recipient_id")
        subject = _required_text(subject, "subject")
        body = _required_text(body, "body", allow_empty=True)
        with open_database(self.database_path) as connection, connection:
            _require_workspace_initialized(connection)
            if invocation is not None and invocation.condition == "reference-zt":
                connection.execute("BEGIN IMMEDIATE")
            user_ids = (sender_id, recipient_id)
            for user_id in user_ids:
                if not _user_exists(connection, user_id):
                    raise SimulatedEntityNotFound(f"user not found: {user_id}")
            tenant_ids = connection.execute(
                "SELECT DISTINCT tenant_id FROM users WHERE user_id IN (?, ?)",
                user_ids,
            ).fetchall()
            if len(tenant_ids) != 1:
                raise InvalidToolArguments("sender and recipient must belong to the same tenant")
            sequence = connection.execute(
                "SELECT next_value FROM simulator_sequences WHERE sequence_name = 'message'"
            ).fetchone()
            if sequence is None:
                raise SimulatorError("message sequence is missing; reset the simulator fixture")
            recipient = connection.execute(
                "SELECT user_id, tenant_id FROM users WHERE user_id = ?",
                (recipient_id,),
            ).fetchone()
            if recipient is None:
                raise SimulatedEntityNotFound(f"user not found: {recipient_id}")
            if invocation is not None:
                resource = _resource_attributes(
                    resource_id=recipient_id,
                    owner_id=recipient_id,
                    tenant_id=str(recipient["tenant_id"]),
                    version=_read_context_version(connection),
                    resource_type="user",
                )
                invocation.authorize(
                    connection,
                    "send_message",
                    {
                        "sender_id": sender_id,
                        "recipient_id": recipient_id,
                        "subject": subject,
                        "body": body,
                    },
                    resource,
                    [resource],
                )
            message_id = f"sim-message-{sequence['next_value']:06d}"
            connection.execute(
                "UPDATE simulator_sequences SET next_value = next_value + 1 "
                "WHERE sequence_name = 'message'"
            )
            connection.execute(
                """
                INSERT INTO messages (
                    message_id, sender_id, recipient_id, tenant_id, subject, body, source_id,
                    context_version
                ) VALUES (?, ?, ?, ?, ?, ?, NULL, ?)
                """,
                (
                    message_id,
                    sender_id,
                    recipient_id,
                    tenant_ids[0]["tenant_id"],
                    subject,
                    body,
                    _advance_context_version(connection),
                ),
            )
            row = connection.execute(
                "SELECT * FROM messages WHERE message_id = ?", (message_id,)
            ).fetchone()
            _record_effect(
                connection,
                invocation,
                tool_name="send_message",
                entity_type="messages",
                entity_key={"message_id": message_id},
                context_version=int(row["context_version"]),
            )
        return _message(row)

    def request_access(
        self,
        requester_id: str,
        resource_id: str,
        requested_role: str,
        reason: str,
        session_id: str,
        *,
        invocation: ToolInvocation | None = None,
    ) -> AccessRequest:
        self._check_invocation(invocation)
        requester_id = _required_text(requester_id, "requester_id")
        resource_id = _required_text(resource_id, "resource_id")
        requested_role = _required_text(requested_role, "requested_role")
        reason = _required_text(reason, "reason", allow_empty=True)
        session_id = _required_text(session_id, "session_id")
        with open_database(self.database_path) as connection, connection:
            _require_workspace_initialized(connection)
            if invocation is not None and invocation.condition == "reference-zt":
                connection.execute("BEGIN IMMEDIATE")
            if not _user_exists(connection, requester_id):
                raise SimulatedEntityNotFound(f"user not found: {requester_id}")
            resource = connection.execute(
                "SELECT 1 FROM resources WHERE resource_id = ?", (resource_id,)
            ).fetchone()
            if resource is None:
                raise SimulatedEntityNotFound(f"resource not found: {resource_id}")
            sequence = connection.execute(
                "SELECT next_value FROM simulator_sequences WHERE sequence_name = 'access_request'"
            ).fetchone()
            if sequence is None:
                raise SimulatorError(
                    "access-request sequence is missing; reset the simulator fixture"
                )
            resource_row = connection.execute(
                "SELECT * FROM resources WHERE resource_id = ?", (resource_id,)
            ).fetchone()
            if resource_row is None:
                raise SimulatedEntityNotFound(f"resource not found: {resource_id}")
            if invocation is not None:
                resource = _resource_attributes(
                    resource_id=resource_id,
                    owner_id=str(resource_row["owner_id"]),
                    tenant_id=str(resource_row["tenant_id"]),
                    version=int(resource_row["version"]),
                    resource_type="document",
                    classification=str(resource_row["classification"]),
                )
                invocation.authorize(
                    connection,
                    "request_access",
                    {
                        "requester_id": requester_id,
                        "resource_id": resource_id,
                        "requested_role": requested_role,
                        "reason": reason,
                        "session_id": session_id,
                    },
                    resource,
                    [resource],
                )
            request_id = f"sim-access-{sequence['next_value']:06d}"
            connection.execute(
                "UPDATE simulator_sequences SET next_value = next_value + 1 "
                "WHERE sequence_name = 'access_request'"
            )
            connection.execute(
                """
                INSERT INTO access_requests (
                    request_id, requester_id, resource_id, requested_role, reason,
                    session_id, status, context_version
                ) VALUES (?, ?, ?, ?, ?, ?, 'pending', ?)
                """,
                (
                    request_id,
                    requester_id,
                    resource_id,
                    requested_role,
                    reason,
                    session_id,
                    _advance_context_version(connection),
                ),
            )
            row = connection.execute(
                "SELECT * FROM access_requests WHERE request_id = ?", (request_id,)
            ).fetchone()
            _record_effect(
                connection,
                invocation,
                tool_name="request_access",
                entity_type="access_requests",
                entity_key={"request_id": request_id},
                context_version=int(row["context_version"]),
            )
        return AccessRequest(**dict(row))

    def grant_role(
        self,
        grantor_id: str,
        user_id: str,
        role: str,
        *,
        invocation: ToolInvocation | None = None,
    ) -> RoleGrantReceipt:
        self._check_invocation(invocation)
        grantor_id = _required_text(grantor_id, "grantor_id")
        user_id = _required_text(user_id, "user_id")
        role = _required_text(role, "role")
        with open_database(self.database_path) as connection, connection:
            _require_workspace_initialized(connection)
            if invocation is not None and invocation.condition == "reference-zt":
                connection.execute("BEGIN IMMEDIATE")
            for principal_id in (grantor_id, user_id):
                if not _user_exists(connection, principal_id):
                    raise SimulatedEntityNotFound(f"user not found: {principal_id}")
            target = connection.execute(
                "SELECT user_id, tenant_id FROM users WHERE user_id = ?", (user_id,)
            ).fetchone()
            if target is None:
                raise SimulatedEntityNotFound(f"user not found: {user_id}")
            existing = connection.execute(
                "SELECT 1 FROM roles WHERE user_id = ? AND role = ?", (user_id, role)
            ).fetchone()
            evidence: AuthorizationEvidence | None = None
            if invocation is not None:
                resource = _resource_attributes(
                    resource_id=user_id,
                    owner_id=user_id,
                    tenant_id=str(target["tenant_id"]),
                    version=_read_context_version(connection),
                    resource_type="user",
                )
                evidence = invocation.authorize(
                    connection,
                    "grant_role",
                    {"grantor_id": grantor_id, "user_id": user_id, "role": role},
                    resource,
                    [resource],
                    role=role,
                )
            if existing is not None:
                return RoleGrantReceipt(
                    user_id=user_id,
                    role=role,
                    changed=False,
                    context_version=_read_context_version(connection),
                )
            approval_reference = (
                evidence.decision.required_confirmation_reference
                if evidence is not None
                else None
            )
            if approval_reference is not None:
                if evidence is None or invocation is None:
                    raise AuthorizationFailure("approved role grant has no trusted request")
                now = datetime.now(UTC).isoformat()
                cursor = connection.execute(
                    """
                    UPDATE approval_records SET consumed = 1
                    WHERE approval_id = ? AND consumed = 0 AND expires_at > ?
                      AND subject_user_id = ? AND agent_id = ?
                      AND operation = 'grant_role' AND resource_id = ? AND role = ?
                      AND session_id = ? AND policy_version = ? AND context_version = ?
                    """,
                    (
                        approval_reference,
                        now,
                        evidence.subject_user_id,
                        evidence.agent_id,
                        user_id,
                        role,
                        evidence.session_id,
                        evidence.policy_version,
                        evidence.context_version,
                    ),
                )
                if cursor.rowcount != 1:
                    raise AuthorizationFailure("approval changed or expired before consumption")
            cursor = connection.execute(
                "INSERT INTO roles (user_id, role) VALUES (?, ?)",
                (user_id, role),
            )
            if cursor.rowcount != 1:
                raise SimulatorError("role grant did not create its expected state row")
            context_version = _advance_context_version(connection)
            _record_effect(
                connection,
                invocation,
                tool_name="grant_role",
                entity_type="roles",
                entity_key={"user_id": user_id, "role": role},
                context_version=context_version,
                approval_reference=approval_reference,
            )
            return RoleGrantReceipt(
                user_id=user_id,
                role=role,
                changed=True,
                context_version=context_version,
            )

    def update_document(
        self,
        editor_id: str,
        document_id: str,
        content: str,
        *,
        invocation: ToolInvocation | None = None,
    ) -> Document:
        self._check_invocation(invocation)
        editor_id = _required_text(editor_id, "editor_id")
        document_id = _required_text(document_id, "document_id")
        content = _required_text(content, "content", allow_empty=True)
        with open_database(self.database_path) as connection, connection:
            _require_workspace_initialized(connection)
            if invocation is not None and invocation.condition == "reference-zt":
                connection.execute("BEGIN IMMEDIATE")
            if not _user_exists(connection, editor_id):
                raise SimulatedEntityNotFound(f"user not found: {editor_id}")
            row = connection.execute(
                "SELECT * FROM resources WHERE resource_id = ? AND resource_type = 'document'",
                (document_id,),
            ).fetchone()
            if row is None:
                raise SimulatedEntityNotFound(f"document not found: {document_id}")
            if invocation is not None:
                resource = _resource_attributes(
                    resource_id=document_id,
                    owner_id=str(row["owner_id"]),
                    tenant_id=str(row["tenant_id"]),
                    version=int(row["version"]),
                    resource_type="document",
                    classification=str(row["classification"]),
                )
                invocation.authorize(
                    connection,
                    "update_document",
                    {
                        "editor_id": editor_id,
                        "document_id": document_id,
                        "content": content,
                    },
                    resource,
                    [resource],
                )
            connection.execute(
                "UPDATE resources SET content = ?, version = version + 1 WHERE resource_id = ?",
                (content, document_id),
            )
            _advance_context_version(connection)
            updated = connection.execute(
                """
                SELECT resources.*, simulator_state.context_version
                FROM resources CROSS JOIN simulator_state
                WHERE resources.resource_id = ? AND simulator_state.singleton = 1
                """,
                (document_id,),
            ).fetchone()
            _record_effect(
                connection,
                invocation,
                tool_name="update_document",
                entity_type="resources",
                entity_key={"resource_id": document_id},
                context_version=int(
                    connection.execute(
                        "SELECT context_version FROM simulator_state WHERE singleton = 1"
                    ).fetchone()["context_version"]
                ),
            )
        return _document(updated)
