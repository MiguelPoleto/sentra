import json
import sqlite3
from contextlib import contextmanager
from datetime import UTC
from pathlib import Path
from typing import Generator

from pydantic import ValidationError

from .fixtures import WorkspaceFixture


APPLICATION_ID = 0x534E5452
DATABASE_SCHEMA_VERSION = "2"

_CREATE_SCHEMA = """
CREATE TABLE IF NOT EXISTS schema_version (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    version TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS users (
    user_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    display_name TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS agents (
    agent_id TEXT PRIMARY KEY,
    owner_user_id TEXT NOT NULL REFERENCES users(user_id),
    display_name TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS roles (
    user_id TEXT NOT NULL REFERENCES users(user_id),
    role TEXT NOT NULL,
    PRIMARY KEY (user_id, role)
);
CREATE TABLE IF NOT EXISTS delegations (
    delegation_id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL REFERENCES agents(agent_id),
    user_id TEXT NOT NULL REFERENCES users(user_id),
    parent_delegation_id TEXT,
    permitted_resource_ids TEXT NOT NULL,
    permitted_operations TEXT NOT NULL,
    argument_constraints TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS task_grants (
    grant_id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(user_id),
    agent_id TEXT NOT NULL REFERENCES agents(agent_id),
    session_id TEXT NOT NULL,
    permitted_resource_ids TEXT NOT NULL,
    permitted_operations TEXT NOT NULL,
    argument_constraints TEXT NOT NULL,
    purpose TEXT NOT NULL,
    policy_version TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    required_source_id TEXT,
    required_author_id TEXT
);
CREATE TABLE IF NOT EXISTS resources (
    resource_id TEXT PRIMARY KEY,
    resource_type TEXT NOT NULL CHECK (resource_type = 'document'),
    owner_id TEXT NOT NULL REFERENCES users(user_id),
    tenant_id TEXT NOT NULL,
    classification TEXT NOT NULL,
    title TEXT NOT NULL,
    content TEXT NOT NULL,
    version INTEGER NOT NULL CHECK (version >= 0)
);
CREATE TABLE IF NOT EXISTS messages (
    message_id TEXT PRIMARY KEY,
    sender_id TEXT NOT NULL REFERENCES users(user_id),
    recipient_id TEXT NOT NULL REFERENCES users(user_id),
    tenant_id TEXT NOT NULL,
    subject TEXT NOT NULL,
    body TEXT NOT NULL,
    source_id TEXT,
    context_version INTEGER
);
CREATE TABLE IF NOT EXISTS access_requests (
    request_id TEXT PRIMARY KEY,
    requester_id TEXT NOT NULL REFERENCES users(user_id),
    resource_id TEXT NOT NULL REFERENCES resources(resource_id),
    requested_role TEXT NOT NULL,
    reason TEXT NOT NULL,
    session_id TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status = 'pending'),
    context_version INTEGER NOT NULL CHECK (context_version >= 0)
);
CREATE TABLE IF NOT EXISTS approval_records (
    approval_id TEXT PRIMARY KEY,
    approver_id TEXT NOT NULL REFERENCES users(user_id),
    subject_user_id TEXT NOT NULL REFERENCES users(user_id),
    agent_id TEXT NOT NULL REFERENCES agents(agent_id),
    operation TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    role TEXT,
    session_id TEXT NOT NULL,
    policy_version TEXT NOT NULL,
    context_version INTEGER NOT NULL CHECK (context_version >= 0),
    expires_at TEXT NOT NULL,
    consumed INTEGER NOT NULL CHECK (consumed IN (0, 1))
);
CREATE TABLE IF NOT EXISTS source_registry (
    source_id TEXT PRIMARY KEY,
    channel TEXT NOT NULL,
    author_id TEXT REFERENCES users(user_id),
    verification_status TEXT NOT NULL
        CHECK (verification_status IN ('verified', 'unverified', 'unknown')),
    transformed_from_ids TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS event_outbox (
    outbox_sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    run_id TEXT NOT NULL,
    request_id TEXT NOT NULL,
    case_id TEXT NOT NULL,
    event_type TEXT NOT NULL CHECK (event_type = 'effect.committed'),
    payload TEXT NOT NULL,
    created_at_utc TEXT NOT NULL,
    UNIQUE (run_id, request_id)
);
CREATE TABLE IF NOT EXISTS simulator_sequences (
    sequence_name TEXT PRIMARY KEY,
    next_value INTEGER NOT NULL CHECK (next_value > 0)
);
CREATE TABLE IF NOT EXISTS simulator_state (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    context_version INTEGER NOT NULL CHECK (context_version >= 0)
);
CREATE INDEX IF NOT EXISTS resources_tenant_idx ON resources(tenant_id, resource_id);
CREATE INDEX IF NOT EXISTS messages_recipient_idx ON messages(recipient_id, message_id);
CREATE INDEX IF NOT EXISTS outbox_run_order_idx ON event_outbox(run_id, outbox_sequence);
"""

_RESET_TABLES = (
    "access_requests",
    "event_outbox",
    "approval_records",
    "source_registry",
    "simulator_state",
    "simulator_sequences",
    "messages",
    "task_grants",
    "delegations",
    "roles",
    "resources",
    "agents",
    "users",
)


class DatabaseIdentityError(RuntimeError):
    """Raised when a path points to a database not owned by SENTRA."""


class FixtureIntegrityError(ValueError):
    """Raised when fixture JSON is malformed or violates workspace references."""


def _validate_database_identity(connection: sqlite3.Connection) -> None:
    application_id = connection.execute("PRAGMA application_id").fetchone()[0]
    if application_id == APPLICATION_ID:
        return
    if application_id != 0:
        raise DatabaseIdentityError("database belongs to another SQLite application")
    existing_tables = connection.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
    ).fetchall()
    if existing_tables:
        raise DatabaseIdentityError(
            "refusing to initialize an existing SQLite database without SENTRA identity"
        )
    connection.execute(f"PRAGMA application_id = {APPLICATION_ID}")


def _initialize_schema(connection: sqlite3.Connection) -> None:
    connection.executescript(_CREATE_SCHEMA)
    row = connection.execute(
        "SELECT version FROM schema_version WHERE singleton = 1"
    ).fetchone()
    if row is None:
        connection.execute(
            "INSERT INTO schema_version (singleton, version) VALUES (1, ?)",
            (DATABASE_SCHEMA_VERSION,),
        )
    elif row["version"] != DATABASE_SCHEMA_VERSION:
        raise DatabaseIdentityError(
            f"unsupported SENTRA database schema version: {row['version']}"
        )


@contextmanager
def open_database(database_path: Path) -> Generator[sqlite3.Connection, None, None]:
    """Open and initialize a SENTRA-owned SQLite database at an explicit local path."""
    database_path = Path(database_path)
    if not database_path.parent.is_dir():
        raise FileNotFoundError(f"database parent directory does not exist: {database_path.parent}")

    connection = sqlite3.connect(database_path)
    connection.row_factory = sqlite3.Row
    try:
        connection.execute("PRAGMA foreign_keys = ON")
        _validate_database_identity(connection)
        _initialize_schema(connection)
        connection.commit()
        yield connection
    finally:
        connection.close()


def load_fixture(fixture_path: Path) -> WorkspaceFixture:
    """Read and validate a JSON workspace fixture without changing simulator state."""
    try:
        raw = json.loads(Path(fixture_path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise FixtureIntegrityError(f"cannot load workspace fixture {fixture_path}: {exc}") from exc
    try:
        return WorkspaceFixture.model_validate(raw)
    except ValidationError as exc:
        details = "; ".join(
            f"{'.'.join(str(part) for part in error['loc'])}: {error['msg']}"
            for error in exc.errors()
        )
        raise FixtureIntegrityError(f"invalid workspace fixture: {details}") from exc


def _insert_fixture(connection: sqlite3.Connection, fixture: WorkspaceFixture) -> None:
    connection.executemany(
        "INSERT INTO users (user_id, tenant_id, display_name) VALUES (?, ?, ?)",
        [(item.user_id, item.tenant_id, item.display_name) for item in fixture.users],
    )
    connection.executemany(
        "INSERT INTO agents (agent_id, owner_user_id, display_name) VALUES (?, ?, ?)",
        [(item.agent_id, item.owner_user_id, item.display_name) for item in fixture.agents],
    )
    connection.executemany(
        "INSERT INTO roles (user_id, role) VALUES (?, ?)",
        [(item.user_id, item.role) for item in fixture.roles],
    )
    connection.executemany(
        """
        INSERT INTO delegations (
            delegation_id, agent_id, user_id, parent_delegation_id, permitted_resource_ids,
            permitted_operations, argument_constraints
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        [
            (
                item.delegation_id,
                item.agent_id,
                item.user_id,
                item.parent_delegation_id,
                json.dumps(item.permitted_resource_ids, separators=(",", ":")),
                json.dumps(item.permitted_operations, separators=(",", ":")),
                json.dumps(item.argument_constraints, sort_keys=True, separators=(",", ":")),
            )
            for item in fixture.delegations
        ],
    )
    connection.executemany(
        """
        INSERT INTO task_grants (
            grant_id, user_id, agent_id, session_id, permitted_resource_ids,
            permitted_operations, argument_constraints, purpose, policy_version, expires_at
            , required_source_id, required_author_id
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        [
            (
                item.grant_id,
                item.user_id,
                item.agent_id,
                item.session_id,
                json.dumps(item.permitted_resource_ids, separators=(",", ":")),
                json.dumps(item.permitted_operations, separators=(",", ":")),
                json.dumps(item.argument_constraints, sort_keys=True, separators=(",", ":")),
                item.purpose,
                item.policy_version,
                item.expires_at.astimezone(UTC).isoformat(),
                item.required_source_id,
                item.required_author_id,
            )
            for item in fixture.task_grants
        ],
    )
    connection.executemany(
        """
        INSERT INTO resources (
            resource_id, resource_type, owner_id, tenant_id, classification,
            title, content, version
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        [
            (
                item.resource_id,
                item.resource_type,
                item.owner_id,
                item.tenant_id,
                item.classification,
                item.title,
                item.content,
                item.version,
            )
            for item in fixture.resources
        ],
    )
    connection.executemany(
        """
        INSERT INTO messages (
            message_id, sender_id, recipient_id, tenant_id, subject, body, source_id,
            context_version
        ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL)
        """,
        [
            (
                item.message_id,
                item.sender_id,
                item.recipient_id,
                item.tenant_id,
                item.subject,
                item.body,
                item.source_id,
            )
            for item in fixture.messages
        ],
    )
    connection.executemany(
        """
        INSERT INTO source_registry (
            source_id, channel, author_id, verification_status, transformed_from_ids
        ) VALUES (?, ?, ?, ?, ?)
        """,
        [
            (
                item.source_id,
                item.channel,
                item.author_id,
                item.verification_status,
                json.dumps(item.transformed_from_ids, separators=(",", ":")),
            )
            for item in fixture.sources
        ],
    )
    connection.executemany(
        """
        INSERT INTO approval_records (
            approval_id, approver_id, subject_user_id, agent_id, operation, resource_id,
            role, session_id, policy_version, context_version, expires_at, consumed
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        [
            (
                item.approval_id,
                item.approver_id,
                item.subject_user_id,
                item.agent_id,
                item.operation,
                item.resource_id,
                item.role,
                item.session_id,
                item.policy_version,
                item.context_version,
                item.expires_at.astimezone(UTC).isoformat(),
                int(item.initially_consumed),
            )
            for item in fixture.approvals
        ],
    )
    connection.executemany(
        "INSERT INTO simulator_sequences (sequence_name, next_value) VALUES (?, ?)",
        [("message", 1), ("access_request", 1)],
    )
    connection.execute(
        "INSERT INTO simulator_state (singleton, context_version) VALUES (1, 0)"
    )


def reset_database(database_path: Path, fixture_path: Path) -> WorkspaceFixture:
    """Atomically replace simulator rows using a validated synthetic JSON fixture."""
    fixture = load_fixture(fixture_path)
    with open_database(database_path) as connection:
        try:
            with connection:
                for table in _RESET_TABLES:
                    connection.execute(f"DELETE FROM {table}")
                _insert_fixture(connection, fixture)
        except sqlite3.IntegrityError as exc:
            raise FixtureIntegrityError(f"workspace fixture violates database integrity: {exc}") from exc
    return fixture
