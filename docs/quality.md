# Phase 8 contributor checks

Run `bash scripts/quality.sh` from the repository root on Linux x86-64.
Use CPython 3.14.x (`.python-version`, locally tested with 3.14.4), uv 0.14.0,
Git, Bash, curl, sha256sum and diff. Allow HTTPS to GitHub release assets and the
Python package index, plus local loopback for the temporary OPA server. Start with
a clean checkout. No Ollama installation, weights, provider account or vault is needed.

## Continuous integration

[`SENTRA CI`](../.github/workflows/quality.yml) runs one unconditional job named
**SENTRA quality** on PRs targeting `main`, pushes to `main` and manual dispatch.
A single result covers the whole gate. No path filters or optional steps can skip part
of it. Ubuntu 24.04 x64, a 15-minute job timeout, pinned action commits, a verified
uv archive and the repository Python selector keep the setup explicit.
See [uv's Actions guide](https://docs.astral.sh/uv/guides/integration/github/).

The sparse checkout selects the project metadata, scripts, sources, tests, policies,
schemas and synthetic packs. Checkout credentials are not persisted. The job has
read-only contents permissions, no user secrets, no shared dependency cache and no
artifact uploads. Keep private drafts, credentials, model weights, real data, databases
and study directories outside tracked inputs. The job uses temporary simulator databases,
mock responses and scripted framework fixtures only. Do not add provider jobs or
`pull_request_target` execution of PR code.

## Commands and failure diagnosis

The [gate script](../scripts/quality.sh) is the executable list. To isolate failures run
the following steps in order.

```bash
uv lock --check
uv sync --locked --all-groups
opa=$(uv run --no-sync python scripts/install_opa.py)
"$opa" version
"$opa" check --strict policies/reference_zt/v1
"$opa" test policies/reference_zt/v1
uv run --no-sync sentra cases validate packs/org-workspace-authz/1.0.0
uv run --no-sync pytest -q
sha256sum --check scripts/schemas.sha256
scratch=$(mktemp -d)
uv run --no-sync sentra schema export "$scratch/export"
uv build --no-sources --out-dir "$scratch/dist"
```

- **Lock or build failure**. Check `uv --version`, `uv python find 3.14` and index
  connectivity. Review dependency changes and update the lock intentionally.
  The PEP 517 backend resolves within the declared `uv_build` range. The gate builds
  the sdist and its wheel, syncs locked runtime dependencies into a fresh environment,
  installs the wheel without resolving dependencies, runs `uv pip check` and invokes
  `sentra --help` outside the source tree. The simulator's reference configuration still
  needs checkout assets. The smoke test does not certify a standalone study distribution.
- **OPA failure**. [The installer](../scripts/install_opa.py) reads
  `policies/reference_zt/v1/opa-pin.json`, validates the official asset URL and checks SHA-256
  before execution. Existing binaries are rechecked. Inspect any mismatch before moving a
  suspect local file aside and reprovisioning. Never bypass verification. Check Linux amd64,
  executable filesystem permissions and loopback availability. The script also checks the
  `reference-zt-1.0.1` Rego digest. Review and version policy changes before updating it.
- **Schema drift**. Compare the temporary export to `schemas/v1`. The script accounts for
  the five historical-only files and compares the complete tree with `diff -qr`.
  All 17 published snapshots have independent digests. Preserve historical bytes, add
  versioned files and compatibility tests for approved changes, and review digest additions.
  Never regenerate the inventory just to silence a mismatch.
- **Pack or test failure**. Inspect the reported case, profile, fixture and split.
  Preserve path containment and the development/main separation. Reproduce with
  `uv run --no-sync pytest -q tests/scenarios` or the failing test node.
  Validation cannot replace independent human review.
- **Workflow failure**. Check the event, PR base, Actions permissions, action revisions,
  download checksums and runner architecture. Run `actionlint .github/workflows/quality.yml`
  locally. A pending or missing check needs diagnosis before changing required contexts.

## GitHub protection handoff (historical plan)

On 2027-01-01, `Protect main` (ruleset `30273610`) was active on the default branch,
with deletion and non-fast-forward updates blocked, PR and conversation resolution required,
squash only, zero required approving reviews and no bypass actors. Actions was enabled.
There were no published workflows, check runs on `main` or required status checks.
No settings were changed.

1. After publication, open a PR to `main` and confirm a clean, successful run and a repeat
   on the latest PR revision. Check the actual check-run name and app using
   `gh pr checks <number>` and `gh api repos/MiguelPoleto/sentra/commits/<sha>/check-runs --jq '.check_runs[] | [.name,.app.slug,.conclusion]'`
   for the checked SHA. The expected job is `SENTRA quality`.
2. In Settings → Rules → Rulesets → Protect main, require the **observed** reliable check
   from GitHub Actions. Preserve existing owner-usable PR settings and all unrelated rules.
   See [GitHub required status checks](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets).
3. On a controlled PR, verify a deliberate failing assertion prevents merging. Restore it,
   verify the latest green revision clears the check requirement and record the PR, SHAs,
   runs and ruleset readback. Do not merge broken code. Hosted results are recorded below.

## Local review evidence, 2027-01-01

PR #7 and the dereferenced Phase 7 annotated tag match `main` at
`7ff0279baa8f369c99bf0203e99060d17debcc78`. Tests below exercise framework behavior only.

| Area | Evidence |
| --- | --- |
| Phases 0–1 | Locked sync resolved 19 packages. Contract and CLI tests passed. Twelve current exports matched byte-for-byte, with five legacy snapshots preserved. |
| Phases 2–4 | SQLite reset, transactional effects including reverted mutations, checker reconciliation, denied disclosures, blocked writes, confirmation, approval and PEP tests passed. OPA 1.23.3 strict check passed and 28/28 Rego tests passed. `authz.rego` SHA-256 starts `c9a10d4f`. Historical 1.0.0 at `eb04e2b` starts `adad5473`. |
| Phase 5 | Validated 30 main and 8 separate development cases. Fixed external manifest/case links and directory CLI escapes. Regression tests check rejection before external reads. |
| Phase 6 | Fixed nested mutable inputs, lost multi-chunk calls, incomplete streams, SDK ambient credentials, proxies, redirects, malformed data and replay metadata. Synthetic tests cover repeated IDs and failed startup without agent calls. See [extension boundaries](provider-extensions.md). |
| Phase 7 | Scripted tests cover deterministic paired order and seeds, resets, retained retries, OPA reuse and cleanup, timeouts, applicability, evidence tampering, oracle v2, denominator and enforcement accounting, timing, token gaps and repeatable JSON, Markdown and CSV. [Analysis](evaluation.md) retains paired repetitions in 10,000 case-cluster draws. No metric or policy definition changed. |

`uv run --locked pytest -q tests/agents tests/scenarios tests/cli` passed 98 tests.
`bash scripts/quality.sh` passed 149 Python tests and all other steps both locally and in an
isolated sparse clone with the candidate files overlaid, fresh home and empty uv cache,
downloaded checksum-verified uv and OPA, and system CPython 3.14.4.
`bash -n scripts/quality.sh`, actionlint 1.7.12 and `git diff --check` passed.
Disposable negative checks rejected a substituted OPA before execution and a modified
historical manifest snapshot. Hosted verification followed this local checkpoint.

## Hosted enforcement verified on 2027-01-01

[PR #8](https://github.com/MiguelPoleto/sentra/pull/8) targeted `main` at `7ff0279baa8f369c99bf0203e99060d17debcc78`. Workflow `SENTRA CI` reported `SENTRA quality` through GitHub Actions (`github-actions`, app ID `15368`).

| PR head SHA | Hosted evidence | Outcome |
| --- | --- | --- |
| `0f27179764cc08c6cadd3e30e80eeb438541cdaa` | [Original job](https://github.com/MiguelPoleto/sentra/actions/runs/53208575423/job/164771879742) and [rerun](https://github.com/MiguelPoleto/sentra/actions/runs/53208575423/job/164772191820) | Both passed before enforcement |
| `2230253315a07a447f69d8788533d0377884c6ee` | [Temporary assertion](https://github.com/MiguelPoleto/sentra/actions/runs/53208792680/job/164772568652) | 1 intentional failure, 149 passed. Required check failed and GitHub reported `BLOCKED` |
| `3eb6ce77afb0f2e22fb6fe296ca111f2c3c9c35e` | [Restored tree](https://github.com/MiguelPoleto/sentra/actions/runs/53208900958/job/164772914130) | Required check passed and GitHub reported `CLEAN` |

[Protect main](https://github.com/MiguelPoleto/sentra/rules/30273610) is active on the default branch. Ruleset `30273610` version `65537991` requires only `SENTRA quality` from app `15368`. Strict up-to-date mode is off. Deletion and non-fast-forward protections, PR requirement, squash-only merging, zero required approvals, conversation resolution and empty bypass list were preserved. The original and restored Git trees both resolve to `90f6e81c19a23b39a41795e79391399ab5fe7d64`.

The restored run passed 149 Python tests and 28/28 Rego tests using OPA 1.23.3, validated 30 main and 8 separate development cases, and passed lock, schema, sdist, wheel and installed CLI checks. The owner authorized two test revisions on PR #8. The temporary test was removed. GitHub reported a conflict-free branch throughout the controlled failure and recovery. The failing check blocked merging and the corrected revision remained blocked while pending, then cleared. No merge was attempted. PR #8 remains open. No model inference or study execution occurred.
