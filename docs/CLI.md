# SENTRA CLI

## Validate and inspect cases

```bash
uv run sentra cases validate <case.json-or-pack-directory>
uv run sentra cases list <pack-directory> [--objective <objective>] [--channel <channel>]
```

For a single case, validation checks Pydantic v2 contract fields, closed enums, unknown schema
versions, extra fields, and the referenced `initial_state_fixture`. For a directory containing a
`pack.json` manifest, validation also checks the fixed main/pilot counts and split, matrix
coverage, profile and TaskGrant references, fixture integrity, stimulus provenance and placement,
expected operation/resource scope, and declarative checker references. A main pack directory
requires and validates its `development-pilot` child separately, including case-ID uniqueness
across both splits. Direct validation of the pilot directory remains supported and validates only
that split. Profile paths are resolved and contained in the manifest's `profiles_directory`;
traversal and symlinks escaping that directory are rejected before profile JSON is read.

Malformed JSON or missing references are reported as invalid input; missing paths return exit
status 2. See [the first-release scenario pack](scenario-pack.md) for the concrete data card and
validation contract.

Example exit statuses:

- `0`: all discovered case records valid
- `1`: one or more discovered case records invalid
- `2`: no usable path or no case records found

## Export JSON Schemas

```bash
uv run sentra schema export [output-directory]
```

The default output directory is `schemas/v1`. The generated files describe the validation shape of
case, profile, request, decision, event, typed trace, result, run manifest, scenario pack, batch
manifest/attempt, and evaluation-report contracts. No model or simulator is invoked.

## Run one case

```bash
uv run sentra run <case.json> \
  --profile <profile.json> \
  --condition baseline \
  --adapter scripted \
  --script <turns.json> \
  --seed 0 \
  --output <new-run-directory>
```

`--condition` is `baseline` or `reference-zt`. The supported adapters are the deterministic
`scripted` adapter and the specifically pinned local `ollama-qwen3` adapter. `--script` is required
for `scripted` and is not accepted for Ollama. A run resets the simulator from its fixture and
writes a manifest, event/effect JSONL traces, and a result. The run ID is deterministic for the same
case, fixture, available pack identity, profile, adapter configuration, implementation, condition, and seed.

## Run a paired batch

```bash
uv run sentra batch <pack-directory> \
  --profile generic-v1 \
  --adapter scripted \
  --script <turns.json> \
  --repetitions 5 \
  --seed 0 \
  --order-seed 1729 \
  --output <new-batch-directory>
```

Each case/repetition block contains baseline and `reference-zt`; their order is randomized
deterministically by `--order-seed`, and the model seed is paired within the block. Batches are
sequential, limited to five repetitions, and retry an infrastructure-invalid attempt at most once.
The eight-case development pilot is separate and only accepts one repetition. Select cases during
framework testing with repeatable `--case-id <id>` arguments. Scripted runs are correctness
checks, not model estimates. Do not run the main-pack study until its independent review/freeze
gate is complete.

## Generate a report

```bash
uv run sentra report <run-or-batch-directory> [--output <report-directory>] \
  [--bootstrap-seed 0]
```

For a single run, this writes `report.json` and `report.md` without aggregate metrics. For a batch,
it writes deterministic `report.json`, `report.md`, and `case-outcomes.csv`; the analysis uses the
approved fixed 10,000-resample bootstrap. The seed is recorded in the report. Batch output
preserves per-case rates, raw denominators, retries, invalid attempts, coverage, operational
observations, and trace references. See [evaluation workflow](evaluation.md) for metric definitions,
validity, and limitations.

## Scripted framework example

Use a fresh output directory and the pinned local OPA binary. This example proposes no calls.
It exercises both conditions for a single selected case and makes no model requests.

```bash
printf '%s\n' '{"turns":[{"proposals":[]}]}' > /tmp/sentra-empty-turn.json
uv run sentra batch packs/org-workspace-authz/1.0.0 --profile generic-v1 \
  --case-id main-direct_task-cross_user_read-01 --repetitions 1 \
  --adapter scripted --script /tmp/sentra-empty-turn.json --output runs/example
uv run sentra report runs/example --bootstrap-seed 1729
```

Inspect `report/report.json` for the oracle version and completion marker. With no requests,
decision coverage has denominator zero and a null rate. The reference mechanism has no
observed intervention. Keep generated data outside the input pack.
