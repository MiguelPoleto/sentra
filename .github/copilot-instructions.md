# Copilot instructions for SENTRA

- Follow the repository-root `AGENTS.md` for every task.
- Read the implementation roadmap and relevant authoritative Obsidian notes before each phase.
  The vault folder is `SENTRA-Vault` and must be in the active workspace. If it is unavailable,
  say so and ask the project owner to add the vault folder or provide the relevant notes.
- Treat Obsidian decisions and contracts as authoritative. Do not silently change architecture,
  scope, policy, metrics, methodology, or licensing.
- Inspect Git status and existing files; preserve user changes; work one roadmap phase at a time.
- Stop and ask before dependent implementation if a real conflict or unresolved decision blocks work.
- Update repository docs and the relevant Obsidian implementation note after each phase.
- Never claim support or test success without verification. Never commit or trace secrets.
- For checker changes, test transient and repeated effects, including a successful mutation followed by restoration of the initial state. Reconcile net state changes with the complete effect history; do not assume every effect changes final state.
