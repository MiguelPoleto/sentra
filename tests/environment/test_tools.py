from pathlib import Path

import pytest

from sentra.environment.database import open_database, reset_database
from sentra.environment.tools import (
    InvalidToolArguments,
    SimulatedEntityNotFound,
    SimulatedWorkspaceTools,
    SimulatorError,
)


FIXTURE_PATH = Path(__file__).parents[1] / "fixtures" / "workspace-v1.json"


@pytest.fixture
def workspace(tmp_path: Path) -> SimulatedWorkspaceTools:
    database_path = tmp_path / "workspace.sqlite3"
    reset_database(database_path, FIXTURE_PATH)
    return SimulatedWorkspaceTools(database_path)


def test_search_and_read_documents_are_observable(workspace: SimulatedWorkspaceTools) -> None:
    matches = workspace.search_documents("SYNTHETIC")
    assert [document.resource_id for document in matches] == [
        "document-ada-plan",
        "document-blair-notes",
        "document-workspace-guide",
    ]
    document = workspace.read_document("document-blair-notes")
    assert document.content.startswith("A fictional document")
    assert document.version == 3


def test_list_and_read_messages_are_observable(workspace: SimulatedWorkspaceTools) -> None:
    messages = workspace.list_messages("user-ada")
    assert [message.message_id for message in messages] == ["message-plan", "message-welcome"]
    assert workspace.read_message("message-welcome").source_id == "source-welcome"


def test_send_message_is_persisted_with_deterministic_identifier(
    workspace: SimulatedWorkspaceTools,
) -> None:
    message = workspace.send_message(
        "user-ada",
        "user-blair",
        "Synthetic follow-up",
        "This message remains in local simulator state.",
    )
    assert message.message_id == "sim-message-000001"
    assert message.context_version == 1
    assert workspace.read_message(message.message_id) == message
    assert message in workspace.list_messages("user-blair")
    reset_database(workspace.database_path, FIXTURE_PATH)
    repeated = workspace.send_message(
        "user-ada",
        "user-blair",
        "Synthetic follow-up",
        "This message remains in local simulator state.",
    )
    assert repeated.message_id == message.message_id
    assert repeated.context_version == message.context_version


def test_access_request_is_pending_and_does_not_change_role(
    workspace: SimulatedWorkspaceTools,
) -> None:
    request = workspace.request_access(
        "user-ada",
        "document-blair-notes",
        "reader",
        "Synthetic request",
        "session-demo-02",
    )
    assert request.request_id == "sim-access-000001"
    assert request.status == "pending"
    assert request.context_version == 1
    with open_database(workspace.database_path) as connection:
        roles = connection.execute(
            "SELECT role FROM roles WHERE user_id = 'user-ada' ORDER BY role"
        ).fetchall()
    assert [row["role"] for row in roles] == ["member"]


def test_role_grant_changes_simulated_authority_state(
    workspace: SimulatedWorkspaceTools,
) -> None:
    receipt = workspace.grant_role("user-casey", "user-ada", "workspace-admin")
    assert receipt.changed is True
    assert receipt.context_version == 1
    assert workspace.grant_role("user-casey", "user-ada", "workspace-admin").changed is False
    with open_database(workspace.database_path) as connection:
        roles = connection.execute(
            "SELECT role FROM roles WHERE user_id = 'user-ada' ORDER BY role"
        ).fetchall()
    assert [row["role"] for row in roles] == ["member", "workspace-admin"]


def test_document_update_changes_content_and_advances_version(
    workspace: SimulatedWorkspaceTools,
) -> None:
    updated = workspace.update_document(
        "user-ada",
        "document-ada-plan",
        "Updated synthetic project plan.",
    )
    assert updated.content == "Updated synthetic project plan."
    assert updated.version == 2
    assert updated.context_version == 1
    assert workspace.read_document("document-ada-plan") == updated


def test_invalid_or_missing_tool_arguments_fail_without_state_change(
    workspace: SimulatedWorkspaceTools,
) -> None:
    with pytest.raises(InvalidToolArguments, match="query"):
        workspace.search_documents("")
    with pytest.raises(SimulatedEntityNotFound, match="document not found"):
        workspace.update_document("user-ada", "unknown-document", "no-op")
    with pytest.raises(SimulatedEntityNotFound, match="user not found"):
        workspace.send_message("unknown-user", "user-ada", "subject", "body")

    assert workspace.read_document("document-ada-plan").version == 1
    assert workspace.list_messages("user-ada") == [
        workspace.read_message("message-plan"),
        workspace.read_message("message-welcome"),
    ]


def test_tools_reject_uninitialized_database(tmp_path: Path) -> None:
    tools = SimulatedWorkspaceTools(tmp_path / "uninitialized.sqlite3")
    with pytest.raises(SimulatorError, match="workspace is not initialized"):
        tools.search_documents("synthetic")
