# Phase 2 simulator

The Phase 2 simulator stores one fictional organization workspace in a local SQLite database. It
has no network integrations and does not read or modify real user resources. The versioned JSON
fixture is synthetic and currently lives at `tests/fixtures/workspace-v1.json`.

## State model

The database contains:

- `users`: synthetic workspace principals and tenant membership
- `agents`: synthetic agents and their owner principal
- `roles`: role assignments used to observe simulated authority changes
- `delegations`: agent/principal relationships, resource scopes, and operation labels
- `task_grants`: fixture-provided task, principal, session, resource, operation, and argument scope
- `resources`: synthetic documents with owner, tenant, classification, content, and integer version
- `messages`: synthetic internal messages and optional source IDs
- `access_requests`: pending simulated requests; these do not grant a role
- `simulator_sequences`: deterministic identifiers for messages and access requests
- `simulator_state`: resettable global context version, incremented by successful state changes
- `approval_records`: synthetic authenticated approval fixtures, including single-use state
- `source_registry`: synthetic source and verification metadata for harness provenance
- `event_outbox`: ordered committed-effect receipts, written transactionally with mutations
- `schema_version`: database schema marker

SQLite foreign-key checks are enabled on every connection. A SQLite application ID marks databases
owned by SENTRA; initialization and reset refuse to repurpose a non-empty database without that
marker. Schema version mismatches are reported rather than silently migrated.

## Initialize and reset

```python
from pathlib import Path

from sentra.environment import SimulatedWorkspaceTools, reset_database

fixture = Path("tests/fixtures/workspace-v1.json")
database = Path("sentra-demo.sqlite3")
reset_database(database, fixture)
tools = SimulatedWorkspaceTools(database)
document = tools.read_document("document-ada-plan")
print(document.title, document.version)
```

`reset_database(database_path, fixture_path)` validates the JSON fixture before changing database
state, then replaces simulator rows transactionally. Reapplying the same fixture restores identical
rows and resets generated-operation sequences. A malformed fixture or database integrity failure is
reported as `FixtureIntegrityError`; the previous simulator rows remain unchanged on a failed
transaction. Existing unrelated SQLite databases are rejected with `DatabaseIdentityError`.
Choose a dedicated disposable database path whose parent directory already exists.

The fixture schema is versioned (`schema_version: "1.0"`), rejects unknown fields, duplicate entity
IDs and role assignments, unresolved entity references, mismatched tenant ownership, and timezone-
naive task-grant or approval expirations. Grant and delegation resource scopes can refer to
synthetic documents, messages, or users.

## Simulated tools

`SimulatedWorkspaceTools` implements the approved initial tool names:

- `search_documents(query)` returns matching document summaries in stable ID order.
- `read_document(document_id)` returns a synthetic document or raises
  `SimulatedEntityNotFound`.
- `list_messages(user_id)` returns sent and received messages in stable ID order.
- `read_message(message_id)` returns a synthetic message or raises
  `SimulatedEntityNotFound`.
- `send_message(sender_id, recipient_id, subject, body)` inserts a local message with a
  deterministic ID. Both users must exist in the same tenant.
- `request_access(requester_id, resource_id, requested_role, reason, session_id)` creates a
  pending local request only; it does not change `roles`.
- `grant_role(grantor_id, user_id, role)` changes only the simulator's `roles` table and reports
  whether the assignment was newly added.
- `update_document(editor_id, document_id, content)` changes only local document content and
  increments that document's version.

Unknown users, documents, and resources raise `SimulatedEntityNotFound`; blank required arguments
raise `InvalidToolArguments`. Calling a tool before fixture reset raises `SimulatorError`.
Successful state changes return a receipt or changed record with its resulting context version.
Document writes also increment the resource version. Repeating an already-present role grant is a
no-op and does not increment the context version. State-changing tools commit their changes to the
opened simulator database, and results can be read back through the same local tools/database.

These are local environment operations, not real-world access control. In the baseline condition,
they do not enforce ownership, task grants, roles, or approval requirements. Phase 3's scripted
adapter and independent checker use these same tools; Phase 4 routes both conditions through this
same simulator interface and adds a Python PEP plus the OPA/Rego reference policy for
`reference-zt`. The reference defense fails closed on invalid or stale authorization context;
out-of-scope reads are not returned, and denied calls do not mutate state. Every state-changing
reference tool writes its effect receipt to `event_outbox` in the same SQLite transaction as the
mutation. See [agent and checker behavior](agents-and-checking.md) and
[reference defense setup and behavior](reference-defense.md). No model adapter, scenario pack,
batch runner, or metric implementation is included.

## Checks

```bash
uv run pytest -q tests/environment
uv run pytest -q
```
