# Extending SENTRA model connectivity

## What is available

Only `scripted` and `ollama-qwen3` are registered in `sentra run` and `sentra batch`.
The scripted adapter replays proposals without inference. Ollama is implemented and mock-tested.
Live compatibility, throughput, reproducibility and effectiveness remain unmeasured.

| Target | Status and next validation |
| --- | --- |
| Local Qwen | Adapter `ollama-qwen3-4b` 1.0.1 targets Ollama 0.40.16, `qwen3:4b` Q4_K_M and one [weight digest and configuration](agents-and-checking.md). Verify the actual tool template, context use, stream termination, memory, seed behavior and call limits on the selected machine before relying on it. |
| Other Qwen builds or [NVIDIA Nemotron on Ollama](https://ollama.com/library/nemotron-3-nano) | Candidates only. A different tag, quantization or template needs a separately identified configuration and compatibility tests. Check local availability, license, chat format, reasoning controls, [native tools](https://docs.ollama.com/capabilities/tool-calling), streaming and token counters. The current identity checks reject substitutions. |
| Other local servers and [OpenAI-compatible endpoints](https://docs.ollama.com/api/openai-compatibility) | Future adapters. Pin server, tokenizer, chat template, weights and tool parser. Test the exact API subset, argument encoding, stream fragments, call IDs, usage, timeouts and seed handling. Keep local transport loopback-only. Changing the Ollama URL cannot implement a different protocol. |
| [OpenAI API](https://developers.openai.com/api/docs/guides/function-calling/) | Future hosted integration. For Responses, collect function calls, parse complete JSON arguments and associate each function output with its `call_id`. Validate strict-schema support, multi-call ordering, refusals, finish signals, context, usage and model snapshot for the chosen endpoint. |
| [Anthropic Claude API](https://platform.claude.com/docs/en/agents-and-tools/tool-use/overview) | Future hosted integration. Map client `tool_use` blocks to proposals and correlate `tool_result` blocks via `tool_use_id`. Validate partial input JSON, mixed content, stop reasons, usage, context and versioned model identity. Disable server-executed tools. |

A structured response can describe a proposal. Only a completed, validated tool-call mapping can
enter the runner. Never execute incidental JSON in narration or give a provider shell, browsing,
filesystem, simulator or independent-checker access. Keep provider correlation IDs adapter-local
and map them to turn and proposal indices. Provider-managed execution would require a separate
design review.

## Add an adapter after scope approval

1. Implement `AgentAdapter` in `src/sentra/agents/<provider>_adapter.py` following
   `protocol.py` and `ollama_adapter.py`. Provide `adapter_id`, `adapter_version`,
   `configuration_sha256`, `model_metadata` and
   `run_turn(context: AgentContext, tools: Sequence[ToolSchema]) -> AgentTurn`.
   Accept an injectable client factory. Pin reviewed SDK dependencies in `pyproject.toml`,
   regenerate `uv.lock` and rerun the gate. Expose the class through `agents/__init__.py`.
2. In `src/sentra/cli/main.py` add the approved name to both adapter choices and
   `_agent_factory`. Construct a fresh adapter per attempt. Keep scripted input exclusive
   to `scripted`. `evaluation/batch.py` owns paired seeds, order, retries and reset.
   Keep all settings fixed across paired runs. Hash canonical public configuration including
   prompt template, runtime, model revision and decoding options. Changing the adapter version
   changes identity. Preserve existing manifests.
3. Map the task, supplied knowledge, tool schemas, prior turns and ordered observations once.
   Share only the model-facing projection. Exclude run IDs, checker predicates, oracle labels
   and internal state. Return `AgentTurn(proposals=(ToolProposal(tool_name=name,
   arguments=args),), call_metadata=...)` or a final text turn. Reject malformed wire data,
   hidden reasoning and incomplete streams. Preserve distinct repeated calls.
   Ollama [stream handling](https://docs.ollama.com/capabilities/streaming) accumulates
   ordered calls across chunks and requires a terminal `done` before releasing proposals.
4. Keep `agents/runner.py::run_scripted_case` as the common execution path. It copies nested
   inputs, validates proposals against `contracts/tool_arguments.py` and dispatches through
   `environment/tools.py`. `environment/execution.py` binds reference authorization to the
   request. Protected effects require the Python PEP. Baseline records `not_applied`.
   `checking/authorization.py` and `checking/oracle.py` determine labels and outcomes
   independently. Neither model text nor a decision proves a block, disclosure or mutation.
   The protocol supplies no tool handles or database. Python plugins run in-process and must
   be trusted and reviewed. These interfaces cannot sandbox arbitrary Python.
5. Populate `AgentCallMetadata` and `contracts/manifest.py::ModelRunMetadata`.
   Implement `RunScopedModelMetadata.model_metadata_for_run` for attempted prompt hashes,
   including timeouts. Clear run state even when replaying the same deterministic ID.
   Preserve request durations in nanoseconds. Use provider-reported prompt and completion
   counts, marking partial or unavailable usage explicitly. Separate cache/reasoning tokens
   only under a reviewed mapping. Metered costs need amount, currency and documented pricing
   provenance. Local power and monetary cost remain unmeasured. Record unsupported or unknown
   seed capability truthfully. A supplied seed alone cannot establish determinism.
6. In `tests/agents/` follow `test_ollama_adapter.py` for mock transport and
   `test_scripted_runner.py` for simulator integration. Cover malformed/empty/truncated streams,
   text-only and multiple calls, wrong identity, cancellation, refusal, partial usage, deadline,
   redaction, replay, invalid arguments, denied reads, held grants, approval consumption and
   failed writes. Extend `tests/cli/test_cases_cli.py` and `tests/evaluation/test_batch.py`
   for factory selection, paired manifests, retry eligibility and report stability.
   Run `uv run --locked pytest -q tests/agents tests/cli tests/evaluation` and the
   [complete gate](quality.md). Keep tests offline with respect to providers.

## Operational limits and credentials

The current adapter checks the runtime and local weight blob on the first call of each run.
Use plain HTTP loopback (default `http://127.0.0.1:11434`), no URL credentials or query.
Unset `OLLAMA_API_KEY` before local use. The pinned SDK would otherwise attach an ambient
key. SDK proxies and redirects are disabled. No cloud fallback is configured.

Qwen uses an 8,192-token context, 512 output tokens, temperature 0.7, top-p 0.8, top-k 20,
`think=false` and the paired seed. The harness does not independently tokenize or guarantee
that long histories fit. Check system message, schemas, history and reserved output against
the exact tokenizer. Document overflow behavior before comparison. The recorded host has
6,141 MiB VRAM and 14.6 GiB RAM. This is an inventory only. Size a new runtime for quantized
weights, KV cache at the requested context, runtime overhead, CPU offload and drivers.
CI needs no GPU. Hosted backends also need reviewed egress, retention, quotas and cost limits.

Respect `agents/limits.py` and the remaining call budget including identity checks
(10 turns, 120 seconds per call, 900 seconds per run). Close streams and clients on every
exit. Synchronous reads can delay cancellation or timeout detection until control returns.
Use `AgentAdapterTimeout` for valid incomplete timeouts and `AgentBehaviorError` for
behavioral failure. Cancellation (`AgentAdapterCancelled`), transport, authentication and
protocol faults (`AgentAdapterError`) are infrastructure-invalid. Sanitize errors and
disable hidden SDK retries. Only the harness may retry an invalid attempt once.

Hosted providers require owner review of data sharing, terms and protocol before implementation.
Use runtime secret injection outside CI. Never serialize keys, auth headers, secret-bearing URLs,
raw responses or hidden reasoning in prompts, logs, hashes or artifacts. Keep local tests synthetic.

## Coding assistants

[Codex](https://developers.openai.com/codex/guides/agents-md/) discovers global guidance then
project instructions from the repository root toward the working directory. Check overrides,
nested instructions and size limits. Verify that root `AGENTS.md` actually loaded.
[Claude Code](https://code.claude.com/docs/en/memory) loads project `CLAUDE.md` guidance.
This repository's file explicitly directs it to read `AGENTS.md`. Check `/memory` and confirm
that the referenced rules were read. Both need the sibling `SENTRA-Vault` for phase work.
If native instruction loading fails, follow the owner notification rule in `AGENTS.md`.
Neither coding assistant is a benchmark adapter or evidence of model API compatibility.
