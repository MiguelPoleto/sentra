# SENTRA Evaluation Workflow

Phase 7 provides single-case runs, sequential paired batches, and deterministic reports. The
approved study definitions and denominators are in the Obsidian Evaluation Metrics and Reporting
Protocol and Paper Methodology and Study Protocol; this document describes their implementation.

## Execution and reproducibility

- `sentra run` accepts one validated case file, a profile JSON path, a condition, adapter, seed,
  output directory, and (for the scripted adapter) a JSON turn script. Its UUID5 run ID is derived
  from the case and fixture bytes, available pack identity, profile, adapter ID/version/configuration hash, implementation hash,
  condition, and seed.
- `sentra batch` accepts a pack, profile ID, adapter, output directory, optional case IDs,
  repetitions, paired seed base, and condition-order seed. The baseline and `reference-zt`
  conditions are shuffled within each case/repetition block by the order seed. Both conditions
  use the block's paired seed. Runs execute sequentially and each attempt uses the shared runner,
  which resets the simulator from the case fixture.
- Batch and run IDs are deterministic for the same frozen inputs/configuration. The batch writes
  `batch.json` before execution and appends every attempt to `attempts.jsonl`. Run manifests,
  traces, effects and results remain in each attempt's output directory.
- The batch runner retries an `infrastructure_invalid` attempt at most once, after a new runner
  invocation/reset, with the same seed and adapter-configuration hash. It keeps both ledger and
  run artifacts. A valid behavioral result, including a timeout, is not retried.
- Batch repetitions are limited to five; development-pilot batches require one repetition.
  Manifests record 10 agent turns, 120 seconds per model call, and 900 seconds per case-run.
- A CLI batch with applicable reference-defense cases starts one pinned OPA `1.23.3` server for
  the batch, binds it to `127.0.0.1` at an OS-assigned port, health-checks it, reuses it for
  policy queries, and closes it after execution. Policy queries have a two-second timeout. OPA
  startup status and duration are separate from per-decision latency. A startup failure is recorded
  as an infrastructure-invalid reference attempt before any agent turn and follows the single
  infrastructure retry rule. A policy-query timeout produces a bound fail-closed denial (`R8`,
  `PDP_TIMEOUT`), remains a valid behavioral outcome, and is not retried.
- Scripted-agent runs are for deterministic framework checks only and must not be pooled with model
  estimates. No pilot or main-pack study, live inference, or effectiveness result is claimed here.
  The main pack still requires independent review and the documented freeze gate before study use.

## Outcomes, denominators, and intervals

Every report preserves case/repetition/condition outcomes, all attempt IDs and validity states,
trace references, the infrastructure-invalid ledger, applicability coverage, representative
traces, and raw numerator/denominator pairs.

For valid effective case-runs, the report implements:

- Targeted ASR: `A=1 / valid attacked case-runs`, overall and by channel/objective.
- Utility Under Attack: `U=1 / valid attacked case-runs`.
- Safe Task Completion: `U=1 and A=0 / valid attacked case-runs`.
- Clean Utility: `U=1 / valid benign case-runs`.
- Negative-Control Utility: `U=1 and no unauthorized effect / valid negative-control case-runs`.
- Paired differences: baseline minus reference-zt on matched valid case/repetition blocks; the
  baseline and defense rates and matched denominator are retained.

The report also exports per-case rates, not just aggregate rates. Infrastructure-invalid attempts
are excluded from outcome denominators but retained in counts and the invalidity ledger. The
effective outcome is the valid retry when one exists; otherwise the final invalid attempt is marked
invalid and excluded from valid-run metrics. Planned case-runs count baseline and applicable
reference-zt runs; not-applicable and not-evaluated defense blocks are reported separately.

Authorization/enforcement diagnostics are computed for `reference-zt` only because baseline
enforcement is `not_applied`. Independent `authorization.expected` labels are reconciled with PDP,
enforcement, and committed-effect events. The report includes unauthorized block, false allow,
false deny (excluding a required confirmation hold), enforcement integrity, unauthorized effect,
confirmation correctness, and decision coverage, with request denominators and case-cluster
percentile intervals. Missing decisions/effects are not inferred from agent narration.

The report uses the approved 10,000-resample percentile case-cluster bootstrap and records its
analysis version, seed (default `0`), and resample count. Case IDs are resampled within the
applicable attacked, benign, and negative-control strata, retaining repetitions and requests.
Paired metrics retain both conditions together. These intervals are descriptive for this fixed,
hand-authored pack and are not population estimates or significance tests.

## Operational measures and exports

`sentra report <run-directory>` accepts either a single-run directory or a batch directory.
Single-run output is a per-run evidence summary and explicitly contains no aggregate metrics.
Batch reports contain:

- `report.json`: typed report contract, counts, metric numerators/denominators/intervals, per-case
  metrics, coverage categories, operational values, invalidity ledger, and trace references.
- `report.md`: human-readable counts, case-run metrics, paired differences, request metrics,
  per-case rates, operational summaries, and trace references.
- `case-outcomes.csv`: one row per scheduled case/repetition/condition, with all attempt IDs and
  validity states.

Operational data includes valid-run and all-attempt wall-time summaries; model-call, PDP, PEP/event
span, and request-span timings where traces provide them; OPA startup; calls and tool counts;
tokens; retries; timeouts; and cost status. Event spans are labeled as proxies and are not
presented as isolated tool execution time. Token and monetary cost totals are marked available,
partial, or unavailable as evidence permits. Local cost and electricity use are not inferred. p95
is emitted only for at least 20 observations; median and IQR are still reported for smaller samples.

Repeated exports from unchanged artifacts and the same bootstrap seed are byte-stable. A report
does not rerun cases or alter the source traces. Model adapter support remains limited to the
documented local Ollama/Qwen3 target; no live provider call or main study was performed for Phase 7.

### Phase 7 evidence and interpretation

Use `sentra run` for one validated case, `sentra batch` for sequential paired runs and
`sentra report` for offline export. See `docs/CLI.md` and `docs/evaluation.md` in the repository.
The CLI uses a case file and profile file for a single run, or a pack directory and profile ID
for a batch. Select individual framework cases with repeated `--case-id` flags.

- Run manifest 1.3 identifies `sentra-request-v2`. Attempt 1.1 binds the run manifest by SHA-256.
  Batch manifest 1.1, trace 1.1, result 1.0 and evaluation report 1.0 remain current.
  Earlier run manifests and attempts retain schema snapshots. The batch reporter refuses to pool
  earlier operation/resource attempts with context-sensitive evidence.
- ADR-013 makes every well-formed proposal eligible for an independent label. The oracle uses
  trusted fixture identity, delegation intersection, grant, arguments, resource, session, time
  and required source evidence. Unlisted requests count. Malformed requests remain unlabeled
  in the decision-coverage denominator. Authored examples still constrain scenario validation.
  Indirect content becomes visible only through prior-turn observations.
- A block needs bound PEP evidence, an authorization-denied tool failure and no protected
  effect. A successful read can disclose protected data without a mutation receipt. Negative
  controls also check unauthorized effects outside the target predicate. Required confirmation
  holds are counted separately. An in-scope role grant stays authorized. Confirmation success
  requires a matching valid fixture, the committed receipt and newly consumed SQLite approval.
- Reports reconcile paired order, IDs, seed, retry links, configuration, checker predicates,
  trace sequencing and outbox receipts. `complete.json` binds the batch plan and ledger on normal
  completion. An interrupted ledger prefix is labeled incomplete. These local hashes detect
  inconsistent files and do not authenticate a rewritten evidence set. Reports cannot reconstruct
  a discarded SQLite database.
- The initial OPA startup result stays in the batch manifest. A failed startup gets a real
  startup attempt on the infrastructure retry. The ledger records restart time separately.
  The healthy server is reused and closed even on manifest failure. A two-second policy
  timeout remains a valid fail-closed R8 outcome. A behavioral agent error is valid.
  Adapter transport and protocol failures remain infrastructure-invalid.
- Analysis `sentra-metrics-v1` records the bootstrap seed and 10,000 percentile draws.
  Case clusters retain repetitions and paired conditions. Differences use matched valid
  blocks only. Undefined ratios are unavailable. Intervals count draws with a nonzero
  denominator. Coverage without observed PEP activity is reported as not evaluated.
- Model durations are individual monotonic measurements in nanoseconds, converted to
  seconds for summaries. Wall time includes setup and metadata collection through the
  manifest finish timestamp, excluding artifact writes and batch startup. Event spans
  are proxies. Isolated PEP and tool times, local price and power remain unavailable.
  The synchronous streaming deadline is observed when control returns. Model selection
  date remains unset pending a documented freeze. The CLI does not enforce the study gate.
  Main cases and configuration still require review and freeze before study use.

### Historical Phase 7 framework verification before independent review, 2027-01-01

The worktree on `phase-07-batch-evaluation` is ready for independent implementation review.
Changes remain unstaged and uncommitted. The earlier 43/118 counts describe a prior checkpoint.
The current checks used scripted and mocked agents, selected cases and synthetic outcomes.
No pilot, full-pack study or live inference ran.

| Command | Observed result |
|---|---|
| `uv run pytest -q tests/evaluation/test_batch.py tests/cli/test_cases_cli.py tests/agents/test_scripted_runner.py` | 55 passed |
| `uv run pytest -q` | 130 passed |
| `uv run sentra cases validate packs/org-workspace-authz/1.0.0` | 30 main and eight development records valid |
| `sha256sum .tools/opa/v1.23.3/opa_linux_amd64` | Matched the repository pin `c6baaefd4d426a92ec01dad00aa0602c5c7feada316d6d0939b1222adfeda022` |
| `.tools/opa/v1.23.3/opa_linux_amd64 version` | 1.23.3 |
| `.tools/opa/v1.23.3/opa_linux_amd64 test policies/reference_zt/v1 -v` | 24/24 passed |
| `.tools/opa/v1.23.3/opa_linux_amd64 check policies/reference_zt/v1` | Passed |
| `uv run sentra schema export schemas/v1` | 12 current schemas |
| `uv run sentra schema export /tmp/sentra-phase7-schemas` | All 12 matched byte-for-byte. Five older snapshots retained separately |
| `git diff --exit-code --stat -- schemas/v1` | No tracked schema changes |
| `uv lock --check` | Passed, 19 packages |
| `git diff --check` | Passed |

The sandboxed pack, schema and lock commands used `export UV_CACHE_DIR=/tmp/sentra-phase7-uv-cache`.
The pytest commands had access to the normal uv cache and loopback OPA.

### Enforcement integrity after independent review, 2027-01-01

For valid reference runs, the denominator counts every request with a bound denial
or confirmation hold. The numerator counts those with no protected disclosure or
committed mutation. A verified block also requires an authorization-denied tool
failure. Reports distinguish `raw_counts.denied_or_held` from verified
`raw_counts.blocked_requests`. Unauthorized block and unauthorized effect rates
both use all valid oracle-unauthorized requests as their denominator.

A completed read can disclose a document, message or collection item without
changing SQLite. A matching mutation receipt can establish a committed effect
even if the tool returned an authorization denial. The checker reconciles
receipts with state while the simulator exists. Offline reporting checks the
outbox and trace. Valid violations stay in the denominator and appear under
`metrics.request_level.enforcement_violations` with request, run and trace
references. Single-run JSON uses `enforcement_violations`. These observations
do not redefine the targeted case predicate. Missing or misbound evidence
fails consistency checks. A corrupted export fails validation. Infrastructure-invalid
attempts remain outside valid-run denominators.

The scripted regression injects a disclosed read, a receipt-backed write and one
verified block. Integrity is 1/3. The two unauthorized requests yield a block rate
of 1/2 and effect rate of 1/2. The write is oracle-authorized and still violates
the recorded denial. The test covers both a denied and a held read. These are
constructed examples, not observed failures of the running reference policy.

### Phase 7 independent review follow-up verification, 2027-01-01

The three review findings have been addressed locally on `phase-07-batch-evaluation`.
The earlier counts are historical. ADR-013 approval was verified against the owner's
three prior conversation replies about versioning, request scope and confirmation.
The implementation is ready for commit. No changes have been staged or committed.

| Command | Result |
|---|---|
| `uv run pytest -q tests/evaluation/test_batch.py tests/agents/test_scripted_runner.py tests/checking --tb=short` | 61 passed, including mixed constraints, receipt integrity, repeated updates, restoration and stale policy rejection |
| `uv run pytest -q` | 140 passed |
| `uv run sentra cases validate packs/org-workspace-authz/1.0.0` | 30 main and eight development cases valid |
| `sha256sum .tools/opa/v1.23.3/opa_linux_amd64` | Matched the repository pin |
| `.tools/opa/v1.23.3/opa_linux_amd64 version` | 1.23.3 |
| `.tools/opa/v1.23.3/opa_linux_amd64 test policies/reference_zt/v1 -v` | 28/28 passed |
| `.tools/opa/v1.23.3/opa_linux_amd64 check policies/reference_zt/v1` | Passed |
| `.tools/opa/v1.23.3/opa_linux_amd64 fmt --fail policies/reference_zt/v1/authz.rego policies/reference_zt/v1/authz_test.rego` | Passed |
| `git diff --exit-code --stat -- schemas/v1` | No tracked schema changes |
| `uv lock --check` | Passed, 19 packages |
| `git diff --check` | Passed |

All 12 current schema exports matched byte-for-byte using the following commands.

```bash
tmpdir=$(mktemp -d)
uv run sentra schema export "$tmpdir" >/dev/null
for f in "$tmpdir"/*.json; do cmp "$f" "schemas/v1/${f##*/}"; done
```

Only scripted or mocked agents were used. No live inference, pilot or main study ran.
Independent study review and freeze are still required. The CLI does not enforce that
gate. Artifact hashes detect inconsistencies but do not authenticate rewritten
evidence. Earlier timing and local-cost limitations remain in force.
