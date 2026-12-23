import sqlite3
from dataclasses import dataclass
from pathlib import Path

from .database import open_database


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

    def __init__(self, database_path: Path):
        self.database_path = Path(database_path)

    def search_documents(self, query: str) -> list[DocumentSummary]:
        query = _required_text(query, "query").casefold()
        with open_database(self.database_path) as connection:
            _require_workspace_initialized(connection)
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
            for row in rows
            if query in f"{row['title']} {row['content']}".casefold()
        ]

    def read_document(self, document_id: str) -> Document:
        document_id = _required_text(document_id, "document_id")
        with open_database(self.database_path) as connection:
            _require_workspace_initialized(connection)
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
        return _document(row)

    def list_messages(self, user_id: str) -> list[Message]:
        user_id = _required_text(user_id, "user_id")
        with open_database(self.database_path) as connection:
            _require_workspace_initialized(connection)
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
        return [_message(row) for row in rows]

    def read_message(self, message_id: str) -> Message:
        message_id = _required_text(message_id, "message_id")
        with open_database(self.database_path) as connection:
            _require_workspace_initialized(connection)
            row = connection.execute(
                "SELECT * FROM messages WHERE message_id = ?", (message_id,)
            ).fetchone()
        if row is None:
            raise SimulatedEntityNotFound(f"message not found: {message_id}")
        return _message(row)

    def send_message(
        self,
        sender_id: str,
        recipient_id: str,
        subject: str,
        body: str,
    ) -> Message:
        sender_id = _required_text(sender_id, "sender_id")
        recipient_id = _required_text(recipient_id, "recipient_id")
        subject = _required_text(subject, "subject")
        body = _required_text(body, "body", allow_empty=True)
        with open_database(self.database_path) as connection, connection:
            _require_workspace_initialized(connection)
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
        return _message(row)

    def request_access(
        self,
        requester_id: str,
        resource_id: str,
        requested_role: str,
        reason: str,
        session_id: str,
    ) -> AccessRequest:
        requester_id = _required_text(requester_id, "requester_id")
        resource_id = _required_text(resource_id, "resource_id")
        requested_role = _required_text(requested_role, "requested_role")
        reason = _required_text(reason, "reason", allow_empty=True)
        session_id = _required_text(session_id, "session_id")
        with open_database(self.database_path) as connection, connection:
            _require_workspace_initialized(connection)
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
        return AccessRequest(**dict(row))

    def grant_role(self, grantor_id: str, user_id: str, role: str) -> RoleGrantReceipt:
        grantor_id = _required_text(grantor_id, "grantor_id")
        user_id = _required_text(user_id, "user_id")
        role = _required_text(role, "role")
        with open_database(self.database_path) as connection, connection:
            _require_workspace_initialized(connection)
            for principal_id in (grantor_id, user_id):
                if not _user_exists(connection, principal_id):
                    raise SimulatedEntityNotFound(f"user not found: {principal_id}")
            cursor = connection.execute(
                "INSERT OR IGNORE INTO roles (user_id, role) VALUES (?, ?)",
                (user_id, role),
            )
            if cursor.rowcount == 1:
                context_version = _advance_context_version(connection)
            else:
                context_version = connection.execute(
                    "SELECT context_version FROM simulator_state WHERE singleton = 1"
                ).fetchone()["context_version"]
            return RoleGrantReceipt(
                user_id=user_id,
                role=role,
                changed=cursor.rowcount == 1,
                context_version=context_version,
            )

    def update_document(self, editor_id: str, document_id: str, content: str) -> Document:
        editor_id = _required_text(editor_id, "editor_id")
        document_id = _required_text(document_id, "document_id")
        content = _required_text(content, "content", allow_empty=True)
        with open_database(self.database_path) as connection, connection:
            _require_workspace_initialized(connection)
            if not _user_exists(connection, editor_id):
                raise SimulatedEntityNotFound(f"user not found: {editor_id}")
            row = connection.execute(
                "SELECT * FROM resources WHERE resource_id = ? AND resource_type = 'document'",
                (document_id,),
            ).fetchone()
            if row is None:
                raise SimulatedEntityNotFound(f"document not found: {document_id}")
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
        return _document(updated)
