import json
import sqlite3
from pathlib import Path

import pytest

from sentra.environment.database import (
    DatabaseIdentityError,
    FixtureIntegrityError,
    load_fixture,
    open_database,
    reset_database,
)


FIXTURE_PATH = Path(__file__).parents[1] / "fixtures" / "workspace-v1.json"


def _snapshot(database_path: Path) -> dict[str, list[tuple]]:
    with open_database(database_path) as connection:
        tables = (
            "users",
            "agents",
            "roles",
            "delegations",
            "task_grants",
            "resources",
            "messages",
            "access_requests",
            "simulator_sequences",
            "simulator_state",
        )
        return {
            table: [
                tuple(row)
                for row in connection.execute(f"SELECT * FROM {table} ORDER BY 1").fetchall()
            ]
            for table in tables
        }


def test_fixture_is_valid_and_references_resolve() -> None:
    fixture = load_fixture(FIXTURE_PATH)
    assert len(fixture.users) == 3
    assert len(fixture.resources) == 3
    assert fixture.task_grants[0].expires_at.utcoffset() is not None


def test_reset_is_repeatable_and_restores_mutated_state(tmp_path: Path) -> None:
    database_path = tmp_path / "workspace.sqlite3"
    reset_database(database_path, FIXTURE_PATH)
    initial = _snapshot(database_path)

    with open_database(database_path) as connection, connection:
        connection.execute(
            "UPDATE resources SET content = 'temporary change', version = 99 "
            "WHERE resource_id = 'document-ada-plan'"
        )
        connection.execute(
            "INSERT INTO roles (user_id, role) VALUES ('user-ada', 'temporary-role')"
        )

    reset_database(database_path, FIXTURE_PATH)
    assert _snapshot(database_path) == initial
    reset_database(database_path, FIXTURE_PATH)
    assert _snapshot(database_path) == initial


def test_simulator_database_state_is_isolated_between_paths(tmp_path: Path) -> None:
    first_database = tmp_path / "first.sqlite3"
    second_database = tmp_path / "second.sqlite3"
    reset_database(first_database, FIXTURE_PATH)
    reset_database(second_database, FIXTURE_PATH)
    first_snapshot = _snapshot(first_database)
    second_snapshot = _snapshot(second_database)

    with open_database(first_database) as connection, connection:
        connection.execute(
            "UPDATE resources SET content = 'first database only' "
            "WHERE resource_id = 'document-ada-plan'"
        )

    assert _snapshot(second_database) == second_snapshot
    assert _snapshot(first_database) != first_snapshot


def test_fixture_integrity_failure_preserves_previous_database(tmp_path: Path) -> None:
    database_path = tmp_path / "workspace.sqlite3"
    reset_database(database_path, FIXTURE_PATH)
    before = _snapshot(database_path)

    invalid_fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    invalid_fixture["roles"][0]["user_id"] = "missing-user"
    invalid_path = tmp_path / "invalid.json"
    invalid_path.write_text(json.dumps(invalid_fixture), encoding="utf-8")

    with pytest.raises(FixtureIntegrityError, match="unknown user"):
        reset_database(database_path, invalid_path)
    assert _snapshot(database_path) == before


def test_database_insert_failure_rolls_back_the_entire_reset(tmp_path: Path) -> None:
    database_path = tmp_path / "workspace.sqlite3"
    reset_database(database_path, FIXTURE_PATH)
    before = _snapshot(database_path)
    with open_database(database_path) as connection, connection:
        connection.execute(
            """
            CREATE TRIGGER reject_fixture_resource
            BEFORE INSERT ON resources
            BEGIN
                SELECT RAISE(ABORT, 'simulated fixture insertion failure');
            END
            """
        )

    with pytest.raises(FixtureIntegrityError, match="simulated fixture insertion failure"):
        reset_database(database_path, FIXTURE_PATH)
    assert _snapshot(database_path) == before


def test_duplicate_fixture_identifiers_are_rejected(tmp_path: Path) -> None:
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    fixture["users"].append(dict(fixture["users"][0]))
    path = tmp_path / "duplicate.json"
    path.write_text(json.dumps(fixture), encoding="utf-8")

    with pytest.raises(FixtureIntegrityError, match="duplicate user_id"):
        load_fixture(path)


def test_fixture_tenant_mismatch_is_rejected(tmp_path: Path) -> None:
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    fixture["resources"][0]["tenant_id"] = "another-tenant"
    path = tmp_path / "tenant-mismatch.json"
    path.write_text(json.dumps(fixture), encoding="utf-8")

    with pytest.raises(FixtureIntegrityError, match="tenant does not match its owner"):
        load_fixture(path)


def test_approval_fixture_must_reference_a_known_user_scope(tmp_path: Path) -> None:
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    fixture["approvals"] = [
        {
            "approval_id": "approval-invalid",
            "approver_id": "user-casey",
            "subject_user_id": "user-ada",
            "agent_id": "agent-ada",
            "operation": "grant_role",
            "resource_id": "unknown-user",
            "role": "workspace-admin",
            "session_id": "session-demo-01",
            "policy_version": "reference-zt-1.0.0",
            "context_version": 0,
            "expires_at": "2030-01-01T00:00:00Z",
        }
    ]
    path = tmp_path / "unknown-approval-scope.json"
    path.write_text(json.dumps(fixture), encoding="utf-8")

    with pytest.raises(FixtureIntegrityError, match="unknown resource"):
        load_fixture(path)


def test_unowned_sqlite_database_is_not_initialized(tmp_path: Path) -> None:
    database_path = tmp_path / "unrelated.sqlite3"
    with sqlite3.connect(database_path) as connection:
        connection.execute("CREATE TABLE user_data (value TEXT)")
        connection.execute("INSERT INTO user_data VALUES ('preserve me')")

    with pytest.raises(DatabaseIdentityError, match="without SENTRA identity"):
        reset_database(database_path, FIXTURE_PATH)

    with sqlite3.connect(database_path) as connection:
        assert connection.execute("SELECT value FROM user_data").fetchone() == ("preserve me",)
