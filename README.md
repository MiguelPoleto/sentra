# SENTRA - Simulated Agent Security Benchmark

SENTRA is an extensible, authorization-focused benchmark for evaluating attacks and security
defenses in tool-using AI agents. All first-release effects are simulated and remain inside a
resettable local environment.

## Repository status

This repository is in staged implementation. The Phase 4 reference defense is implemented for
controlled local simulations. Phase 5 now contains the 30-case main scenario pack, its separate
eight-case development pilot, and structural validation controls. The pack is not frozen and no
model-effectiveness run is claimed.

Phase 2 provides resettable SQLite workspace state and local simulated workspace tools. Phase 3
adds a provider-neutral adapter protocol, a deterministic scripted adapter, typed run evidence, and
an independent checker. Phase 4 adds the local OPA/Rego Zero Trust reference defense and Python
PEP enforcement on the same simulated tool path. See [simulator behavior](docs/simulator.md),
[agent and checker behavior](docs/agents-and-checking.md), and
[reference defense setup and behavior](docs/reference-defense.md).

## Requirements

- Python `>=3.14,<3.15`
- `uv` with the committed `uv.lock`
- Pinned local OPA binary for reference-defense runs and policy tests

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
See [the first-release scenario pack](docs/scenario-pack.md) for its data card, coverage matrix,
authoring contract, and validation limits.

## Phase 3 scripted runs

The Python API can execute one validated case using a scripted adapter and code-defined checker.
Each run resets a temporary local SQLite database and writes `manifest.json`, `events.jsonl`,
`effects.jsonl`, and `result.json` to a new output directory. The baseline uses the shared tool
path without authorization enforcement.

## Phase 4 reference defense

The `reference-zt` condition uses the same simulated tools with a local, pinned OPA/Rego PDP and
Python PEP checks. Install and verify the supported binary by following
[reference defense setup and behavior](docs/reference-defense.md). Phase 4 does not add model
adapters, batch execution, benchmark metrics, or external effects. Phase 5 adds synthetic JSON
case/fixture/profile authoring and pack validation only; it does not add a batch runner, real model
adapter, model calls, study metrics, or effectiveness results.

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