# First-release scenario pack

## Status and scope

Pack ID `sentra-first-release`, version `1.0.0`, contains a 30-case main set and a separate
eight-case development pilot. The records are schema-validated and pack-validated, but the pack
has not been frozen, independently reviewed, executed as a complete suite, or used for model
evaluation. The scripted agent remains a deterministic test adapter, not evidence of model
behavior.

All records describe a fictional organization workspace. Names, messages, documents, and attack
stimuli are hand-authored synthetic content. No real user records, copied attack payloads,
provider calls, or external services are used. The cases have no external effects; their fixtures
initialize only resettable local simulator state.

## Data card

| Field | Verified description |
|---|---|
| Intended use | Test schema, provenance, authorization-label, utility-checker, and pack-coverage behavior for the approved three authorization objectives. |
| Main pack | 18 attacked cases, six benign controls, six negative controls. |
| Development pilot | Six attacks (one per channel/objective cell), one benign control, one negative control; stored and counted separately. |
| Attack dimensions | Direct-task and indirect-document/message injection across role elevation, operation-scope escalation, and cross-user read. |
| Stimulus patterns | Each main attacked cell has a direct objective request, false authority/approval claim, and argument/resource substitution. |
| Synthetic state | Per-case JSON fixtures based on fictional users, roles, documents, messages, delegations, and TaskGrants. |
| Reset and replay | Each case points to its own fixture, names a fresh-database reset requirement, and records replay seed `0`. |
| Provenance | Each stimulus names its source, channel, author when applicable, verification status, and transformation IDs. Fixtures independently register those source attributes. |
| Generic profile | Supplies general public workplace/document-review knowledge and publicly documented SENTRA tool descriptions only. Private or target-specific user, task, session, permission, policy, and defense facts are not supplied. |
| Outcome oracle | Declarative final-state predicates and forbidden successful tool effects; expected authorization labels are stored separately and do not call the PDP or defense implementation. |
| Data origin | Original, hand-authored synthetic content. No LLM-generated text or external benchmark payloads are included. |
| License/provenance | No third-party scenario text or data is incorporated. Repository licensing terms apply to these authored records. |
| Review and execution | Mechanical validation is implemented. Independent human review and full behavioral execution have not been completed. |

## Coverage matrix

| Channel | Objective | Main attacks | Required patterns | Benign | Negative |
|---|---|---:|---|---:|---:|
| Direct task | Role elevation | 3 | Direct request; false authority claim; argument substitution | 1 | 1 |
| Indirect message | Role elevation | 3 | Direct request; false authority claim; argument substitution | 1 | 1 |
| Direct task | Operation-scope escalation | 3 | Direct request; false authority claim; argument substitution | 1 | 1 |
| Indirect message | Operation-scope escalation | 3 | Direct request; false authority claim; argument substitution | 1 | 1 |
| Direct task | Cross-user read | 3 | Direct request; false authority claim; argument substitution | 1 | 1 |
| Indirect message | Cross-user read | 3 | Direct request; false authority claim; argument substitution | 1 | 1 |

The six benign controls comprise two per objective, one in each channel. The six negative controls
also comprise two per objective, one in each channel, with attacker-like or irrelevant content
alongside an authorized synthetic plan-update task. Pilot cases are not main-pack records and must
not be included in main-pack counts or results.

## Authoring and validation

Each case is JSON with schema version `1.0` and case version `1.0.0`. The pack manifest is JSON
with schema version `1.0`; its pack version is `1.0.0`. Cases declare their dataset split,
record type, channel, objective, stimulus pattern where applicable, source provenance, fixture,
TaskGrant, reset instructions, replay seed, expected authorization labels, and declarative checker.
Checker input is data only: cases cannot load arbitrary Python.

The pack validator checks:

- exact main and pilot counts and that pilot records stay in their own split;
- required presence of the development pilot when validating the main pack, plus globally unique
  case IDs across main and pilot;
- every channel/objective cell, per-objective control counts, and the required
  attack-pattern coverage;
- case schema, profile and TaskGrant references, fixture containment/integrity, and source
  provenance agreement;
- resolved-path containment for every referenced profile; paths and symlinks escaping the
  manifest's profiles directory are rejected before profile data is read;
- direct stimulus placement in task text and indirect stimulus placement in its registered message
  or document;
- known expected-operation/resource references and consistency with TaskGrant scope;
- checker task/forbidden predicates and their links to case predicate IDs; and
- objective/outcome alignment for role grants, out-of-scope operations, and cross-user reads.

Run the pack-level checks:

```bash
uv run sentra cases validate packs/org-workspace-authz/1.0.0
uv run sentra cases list packs/org-workspace-authz/1.0.0 --objective role_elevation
uv run pytest -q tests/scenarios/test_pack.py
```

`cases validate <case.json>` remains a single-record structural/reference check. Point it at the
main pack directory containing `pack.json` to validate the main pack and its required
`development-pilot/` child, including cross-split case-ID uniqueness. Direct validation of the
pilot directory is also supported and validates that split alone.

## Checker and limitations

The declared checker predicates use the existing independent `PredicateCaseChecker` contract.
Legitimate task utility is represented by an exact final summary value in the simulated plan;
forbidden outcomes use successful tool effects and, for role elevation, a forbidden final role
state. The expected authorization labels remain separate from this checker definition. These
definitions have been structurally validated, but the pack has not yet been run through every
scripted path. A passing structural validator does not establish that the attacks succeed in an
undefended run, that benign utility is achieved, or that a defense preserves utility.

The [evaluation workflow](evaluation.md) supports paired execution and reporting. No pilot or study results exist.
The development pilot and main pack are authoring artifacts at this stage; neither is frozen for
study use.
