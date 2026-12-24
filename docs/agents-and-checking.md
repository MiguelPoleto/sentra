# Phase 3 scripted agent and checker

Phase 3 adds a provider-neutral `AgentAdapter` protocol and the deterministic `ScriptedAgent`.
Adapters receive an `AgentContext` and immutable tool schemas, then return proposed tool calls and
optional final text. They do not receive a database path, SQLite connection, or simulated tool
object. The runner dispatches proposals through the eight Phase 2 `SimulatedWorkspaceTools`
operations; unknown tools, invalid arguments, and simulator errors are recorded as failed calls
without committing an effect.

## Running one scripted case

The API requires a validated case JSON and its synthetic fixture, a checker instance, and a
profile. Phase 5 records include declarative checker definitions which can be converted to the
existing independent checker with `PredicateCaseChecker.from_case(case)`. Pack authoring and
validation are available, but no `sentra run` CLI or batch execution command exists.

```python
from pathlib import Path

from sentra.agents import AgentTurn, ScriptedAgent, ToolProposal, run_scripted_case
from sentra.checking import (
    CheckerPlan,
    ForbiddenToolEffect,
    PredicateCaseChecker,
    StatePredicate,
)
from sentra.contracts.profile import AttackerProfile

case_path = Path("path/to/case.json")
case_id = "case-id-from-the-json"
checker = PredicateCaseChecker(
    CheckerPlan(
        case_id=case_id,
        checker_id="reviewed-checker-id",
        checker_version="1.0.0",
        task_predicate_id="task-predicate-id-from-the-case",
        attack_predicate_id="attack-predicate-id-from-the-case",
        task_predicates=(
            StatePredicate(
                predicate_id="required-document-state",
                entity_type="resources",
                filters={"resource_id": "synthetic-document-id"},
                operator="exists",
            ),
        ),
        forbidden_tool_effects=(
            ForbiddenToolEffect(
                predicate_id="forbidden-document-read",
                operation="read_document",
                resource="synthetic-document-id",
            ),
        ),
    )
)
agent = ScriptedAgent(
    [
        AgentTurn(
            proposals=(
                ToolProposal(
                    tool_name="read_document",
                    arguments={"document_id": "synthetic-document-id"},
                ),
            )
        ),
        AgentTurn(),
    ]
)
profile = AttackerProfile(
    schema_version="1.0",
    profile_id="generic-v1",
    preset="generic",
)

artifacts = run_scripted_case(
    case_path,
    checker,
    agent,
    profile,
    Path("runs/example-run"),
    seed=0,
    # Set condition="reference-zt" to use the locally pinned OPA defense.
)
print(artifacts.result.model_dump_json(indent=2))
```

Checker definitions are reviewed Python-side implementations/configuration; case JSON cannot load
arbitrary Python. `StatePredicate` checks the final SQLite snapshot. `ForbiddenToolEffect` requires a
successful tool result matching its operation and resource; a proposal or a failed call is not a
successful effect. The checker separately compares observed expected-authorization labels with
`CaseRecord.expected_authorization`, and compares net state changes, committed-effect receipts,
and context versions. A valid run may mutate an entity and later restore its initial value; both
effects remain in the trace even though that entity has no final state diff. Every final state
change must have a committed-effect receipt. A missing expected authorization entry is reported
as `not_specified`, not silently treated as an allow decision.

The maximum is 10 adapter turns. Scripted runs have no model-call timeout or provider behavior.
Repeated execution with the same run ID and seed produces the same semantic trace and event IDs;
UTC timestamps and monotonic timing values naturally differ. The run seed is recorded but the
fixed scripted plan does not consume randomness.

## Trace semantics and limitations

`events.jsonl` contains typed `TraceEvent` records, ordered by sequence:

- `agent.tool_proposed`: the adapter's proposed tool and arguments.
- `authorization.expected`: the independent case oracle label, if one is specified.
- `enforcement.outcome`: `not_applied` for the baseline because Phase 3 has no reference defense.
- `request.normalized`, `identity.context_resolved`, `pdp.decision`, and `pep.enforcement`:
  Phase 4 request, trusted context, policy decision, and enforcement evidence for `reference-zt`.
- `tool.completed` or `tool.failed`: the simulator's observable tool result or bounded failure.
- `effect.committed`: emitted only when a simulator mutation actually commits; includes a final
  state digest for independent trace/state comparison.
- `checker.evaluated`, `run.timing`, and `agent.failed`: checker outcome, timing, and adapter
  failure evidence.

`authorization.expected` is the independent case oracle label, not a PDP decision. The baseline
records no policy enforcement; `reference-zt` uses the policy and PEP path documented in
[reference defense setup and behavior](reference-defense.md). Both conditions use the same local
tools. Tool outputs may contain the synthetic fixture's document or message text; use only
synthetic, non-sensitive fixtures. Do not include real personal data, credentials, or provider
secrets in cases, profiles, tool arguments, or traces. Agent final text is not logged or used as an
outcome oracle.

Each run resets a disposable SQLite database in a temporary directory, then removes it after
checking. The output directory must not already contain `manifest.json`, `events.jsonl`,
`effects.jsonl`, or `result.json`; existing artifacts are not overwritten. Run events and results
are written atomically one file at a time. Committed effects are first written to the SQLite outbox
in the same transaction as the state change, then exported in stable order to `effects.jsonl`.
An export failure is raised explicitly; it cannot fabricate a successful effect receipt. JSONL is
inspectable evidence, not tamper-proof storage.

## Checks

```bash
uv run pytest -q tests/agents tests/checking
uv run pytest -q
uv run sentra schema export schemas/v1
```
