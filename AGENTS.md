# SENTRA Coding Agent Instructions

SENTRA — Simulated Agent Security Benchmark is a bachelor thesis project. Work from the
repository and Obsidian vault; do not infer consequential project decisions from code.

## Authoritative project context

- Read `SENTRA/Research and Evaluation/SENTRA — Implementation Roadmap and Documentation Workflow.md`
  from the `SENTRA-Vault` folder in the active workspace before implementation.
- If `SENTRA-Vault` is unavailable, state that the authoritative vault notes cannot be accessed
  and ask the project owner to add the vault folder to the workspace or provide the relevant
  notes. Do not proceed with dependent implementation from repository guesses alone.
- At the start of every phase, reread the roadmap and the relevant authoritative notes:
  - `SENTRA/SENTRA — Decisions and Open Questions.md`
  - `SENTRA/Research and Evaluation/SENTRA — Coding Readiness and Architecture.md`
  - `SENTRA/Research and Evaluation/SENTRA — Implementation Contracts and Schemas.md`
  - `SENTRA/Research and Evaluation/SENTRA — Architecture Decision Records.md`
  - `SENTRA/Research and Evaluation/SENTRA — Scope Proposal and Decision Graph.md`
  - `SENTRA/Research and Evaluation/SENTRA — Zero Trust Reference Defense Architecture Proposal.md`
  - `SENTRA/Research and Evaluation/SENTRA — Evaluation Metrics and Reporting Protocol.md`
  - `SENTRA/Research and Evaluation/SENTRA — Paper Methodology and Study Protocol.md`
  - `SENTRA/SENTRA — Attack Library and Scenario Authoring.md`
  - `SENTRA/SENTRA — Project Definition.md`
- Obsidian decisions and contracts are authoritative. Repository code implements them; it does
  not replace or silently revise them.

## Required working rules

- Work one roadmap phase at a time. Do not implement later phases as speculative preparation.
- Inspect Git status, existing files, and relevant source before edits. Preserve existing work.
- Never force-push, rewrite shared history, publish credentials, or include secrets in source,
  manifests, events, prompts, logs, commits, or traces.
- If your coding tool does not automatically load and follow repository-root `AGENTS.md`, say
  that the instructions were not automatically loaded and ask the project owner to provide or
  configure this file through the tool's native instruction mechanism. Do not claim compliance
  merely because the file exists.
- Do not make consequential architecture, scope, policy, metric, methodology, or licensing
  decisions silently. If a conflict or unresolved choice blocks dependent work, stop and ask
  the project owner.
- After the owner decides, record the decision in the appropriate Obsidian ADR/register and
  update linked contracts before implementing dependent code.
- Never claim implementation support, correctness, test success, or study results without
  repository evidence and the checks run to verify them.

## Phase completion

At the end of each phase:

1. Run and report the smallest relevant checks, plus exact commands and results.
2. Update repository usage documentation for implemented behavior.
3. Update the relevant Obsidian implementation note with verified facts, commands, evidence,
   limitations, and no unsupported claims.
4. Update linked decisions only after owner review when a real conflict or change is found.
5. Report changed files, Git state, checks, limitations, and Obsidian notes checked or updated.

## Engineering boundaries

- Keep dependency direction inward: contracts do not depend on CLI or reporting.
- Independent checkers must not import defense decisions or agent implementations as ground truth.
- When reconciling a trace with final state, distinguish net state differences from the full effect history. Test repeated mutations and a mutation followed by restoration of the initial state. Every final net change needs an effect receipt; a valid transient/reverted effect can have no final-state diff and must remain represented in the trace.
- Simulated tool effects stay inside resettable local state and must not change real systems.
- Python PEPs protect every protected effect; JSON, SQLite, Pydantic v2, `uv`, pytest, and JSONL
  behavior must match the approved contracts.
