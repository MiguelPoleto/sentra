# SENTRA - Simulated Agent Security Benchmark

SENTRA is an extensible, authorization-focused benchmark for evaluating attacks and security
defenses in tool-using AI agents. All first-release effects are simulated and remain inside a
resettable local environment.

## Repository status

This repository is in staged implementation. The 30-case main study pack, reference defense, and
model-effectiveness runs are not implemented or claimed yet.

Phase 2 provides resettable SQLite workspace state and local simulated workspace tools. Phase 3
adds a provider-neutral adapter protocol, a deterministic scripted adapter, typed run evidence, and
an independent checker. The baseline intentionally has no authorization enforcement; see
[simulator behavior](docs/simulator.md) and [agent and checker behavior](docs/agents-and-checking.md).

## Requirements

- Python `>=3.14,<3.15`
- `uv` with the committed `uv.lock`
- Local `opa` binary for policy tests (required in defense phases)

## Setup

```bash
uv sync
uv run sentra --help
uv run pytest
```

## Phase 1 CLI

```bash
uv run sentra cases validate <case.json-or-pack-directory>
uv run sentra cases list <pack-directory>
uv run sentra schema export [output-directory]
```

See [CLI usage](docs/CLI.md) for validation behavior and exit statuses.

## Phase 3 scripted runs

The Python API can execute one validated case using a scripted adapter and code-defined checker.
Each run resets a temporary local SQLite database and writes `manifest.json`, `events.jsonl`, and
`result.json` to a new output directory. No model adapter, policy enforcement, scenario pack,
batch runner, or benchmark metrics are included yet.

Do not use real accounts, files, emails, credentials, or external services in SENTRA runs.
Synthetic state and credentials must never be committed to the repository.

## Repository rules

The implementation roadmap and all authoritative design decisions live in the
`SENTRA-Vault/SENTRA` Obsidian vault. Coding agents must follow the root `AGENTS.md`.
The implementation is staged in the roadmap: contract work is complete only after its focused
tests pass; later phases do not imply earlier behavior.

## Phase 0 setup evidence

- Repository: `MiguelPoleto/sentra`
- Remote: `https://github.com/MiguelPoleto/sentra`
- Default branch: `main`
- Ruleset: `Protect main`
- Ruleset behavior: default branch only; deletion blocked; force pushes blocked; pull request
  required; zero approving reviews; conversation resolution required; squash merges allowed
- Python: 3.14.4
- `uv`: 0.14.0