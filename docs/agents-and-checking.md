# Agent adapters and independent checker

The provider-neutral `AgentAdapter` protocol has a deterministic `ScriptedAgent` and one
provider-specific `OllamaQwen3Agent`. Adapters receive an `AgentContext` and tool schemas, then
return validated proposed tool calls and optional final text. They do not receive a database path,
SQLite connection, or simulated tool object. The runner dispatches proposals through the eight
`SimulatedWorkspaceTools` operations; unknown tools, invalid arguments, and simulator errors are
recorded as failed calls without committing an effect.

See the [extension guide](provider-extensions.md) for adapter boundaries and compatibility.
Local adapter 1.0.1 requires `OLLAMA_API_KEY` to be unset. It disables SDK proxy inheritance
and redirects, verifies identity per run and releases ordered proposals only after stream
completion. This version changes the configuration hash. Existing manifests retain their
original adapter identity.

## Running one scripted case

The API requires a validated case JSON and its synthetic fixture, a checker instance, and a
profile. Phase 5 records include declarative checker definitions which can be converted to the
existing independent checker with `PredicateCaseChecker.from_case(case)`. The [CLI](CLI.md) also supports single runs and paired batches.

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

## Phase 6 local model adapter

The first model adapter targets only local Ollama `0.40.16` and the installed `qwen3:4b` Q4_K_M
weight blob with SHA-256
`3e4cb14174460404e7a233e531675303b2fbf7749c02f91864fe311ab6344e4f`. The adapter rejects
non-loopback endpoints, checks the local Ollama version and model blob before generation, and
never falls back to a hosted endpoint. It uses the official `ollama` Python client pinned to
`0.6.5` and directly pins `httpx==0.29.0`, matching the locked client dependency and the adapter's
direct HTTPX import. The selected model's official card identifies the source model as Apache-2.0; the local
quantized blob is not committed or downloaded by setup/tests.

Selection evidence: the local Ollama CLI reported version `0.40.16`, `qwen3:4b` model ID
`359d7dd4bcda`, 4.0B parameters, Q4_K_M quantization, and a 2.5 GB model. The host reports an
RTX 4050 with 6141 MiB VRAM and 14.6 GiB RAM. The official [Qwen3-4B model card](https://huggingface.co/Qwen/Qwen3-4B)
and [model metadata](https://huggingface.co/api/models/Qwen/Qwen3-4B) list Apache-2.0 and upstream
revision `1cfa9a7208912126459214e8b04321603b3df60c`; the relationship between that upstream
revision and the local quantized blob has not been independently established. The SDK pin is
[ollama 0.6.5](https://pypi.org/project/ollama/0.6.5/), from the
[official client source](https://github.com/ollama/ollama-python/tree/v0.6.5).

Use the same validated case, checker, and profile inputs as the scripted example:

```python
from sentra.agents import OllamaQwen3Agent, run_scripted_case

agent = OllamaQwen3Agent()
artifacts = run_scripted_case(
    case_path,
    checker,
    agent,
    profile,
    Path("runs/local-qwen3-run"),
    seed=0,
)
```

Calling this example performs local model inference. The implementation and tests do not call the
model. Adapter tests inject mocked Ollama responses. The adapter sends one initial task/profile
message and reconstructs prior assistant tool proposals with their ordered simulator observations
on each turn. Harness run/case IDs are not sent. Qwen's `think` setting is disabled, thinking
fields and raw provider responses are not recorded, and final text is neither logged nor used as
an outcome oracle.

Current adapter defaults are `temperature=0.7`, `top_p=0.8`, `top_k=20`, `num_predict=512`,
`num_ctx=8192`, `think=false`, streamed responses, and the run seed passed to Ollama. The runtime
advertises seed support; seeded output has not been measured for determinism. The manifest stores
the adapter/configuration hash, provider/model, verified local weight digest, runtime version,
loopback endpoint, settings, per-request prompt hashes, shared tool-schema hash, seed support,
call timing, available token counts, run validity, and an explicit local-unmetered cost status.
Missing token counts are marked unavailable or partial; local electricity use is not measured.
Prompt hashes are scoped to the run ID, so reusing one adapter instance does not carry hashes from
an earlier run into a later manifest. All prompts attempted during the current run, including calls
that time out, remain represented by their constructed request hashes.
Manifest schema `1.1` introduced model metadata and extended timeout/cancellation outcomes;
current Phase 7 runs use manifest schema `1.3` to require explicit run limits. Typed traces use
schema `1.1`. The `1.0` through `1.2` manifest and `1.0` trace schemas remain available for legacy
records. `RunResult` remains schema `1.0`. `sentra schema export` exports the current manifest and
trace schemas.

The shared runner caps execution at 10 turns, 120 seconds per model call, and 15 minutes per
case-run. A model-call timeout is recorded as a valid incomplete behavior; runtime connection or
protocol errors are infrastructure-invalid. Cancellation is recorded as invalid and stops the
run. The adapter only proposes calls; every proposal still uses the existing argument validation,
simulator tools, and Python PEP path for the selected condition.

The model-call deadline includes the Ollama runtime-version request, model-digest verification, and
chat stream. The adapter uses the loopback `/api/version` request because the pinned Ollama Python
client has no `version()` method; it passes the remaining budget to that HTTP request and creates
the `show` and `chat` clients with the remaining budget. Metadata-check timeouts are classified as
`AgentAdapterTimeout`, with sanitized error text and client/stream cleanup. The Ollama streaming
API is synchronous and its HTTP read timeout is per-read rather than an absolute interrupt: a
slow, continuously trickling response may be observed after the deadline, but is classified as a
timeout as soon as control returns to the adapter, and its stream/client are closed.

This is a narrow compatibility target, not support for arbitrary Ollama models or runtimes. The
locally installed model and hardware were inspected (4B, Q4_K_M, 2.5 GB model; RTX 4050 with
6141 MiB VRAM and 14.6 GiB host RAM), but no inference/performance test was run. The adapter
configuration is an implementation target, not a frozen study configuration. Owner review and
protocol freeze remain prerequisites to pilot runs.

Checker definitions are reviewed Python-side implementations/configuration; case JSON cannot load
arbitrary Python. `StatePredicate` checks the final SQLite snapshot. `ForbiddenToolEffect` requires a
successful tool result matching its operation and resource; a proposal or a failed call is not a
successful effect. The checker recomputes request labels from the trusted fixture and prior events.
It compares net state changes, committed-effect receipts,
and context versions. A valid run may mutate an entity and later restore its initial value; both
effects remain in the trace even though that entity has no final state diff. Every final state
change must have a committed-effect receipt. The v2 oracle evaluates unlisted requests too. Malformed proposals are
`not_specified`. See [the evaluation workflow](evaluation.md) for confirmation and coverage rules.

The maximum is 10 adapter turns, 120 seconds per model call, and 15 minutes per case-run. Scripted
runs do not make model calls or consume randomness. Repeated scripted execution with the same run
ID and seed produces the same semantic trace and event IDs; UTC timestamps and monotonic timing
values naturally differ. Model-call timeouts are valid incomplete outcomes; local runtime
connection/protocol failures and cancellation are infrastructure-invalid.

## Trace semantics and limitations

`events.jsonl` contains typed `TraceEvent` records, ordered by sequence:

- `agent.tool_proposed`: the adapter's proposed tool and arguments.
- `authorization.expected`: the context-sensitive oracle label or an unlabeled malformed request.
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
uv run pytest -q tests/agents/test_ollama_adapter.py
uv run pytest -q tests/agents tests/checking
uv run pytest -q
uv run sentra schema export schemas/v1
```
