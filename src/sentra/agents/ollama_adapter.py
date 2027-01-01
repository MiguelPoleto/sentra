import hashlib
import ipaddress
import json
import os
import re
import threading
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from typing import Protocol
from urllib.parse import urlsplit

import httpx
from ollama import Client, ResponseError

from sentra.contracts.manifest import ModelRunMetadata

from .limits import (
    MAX_AGENT_TURNS,
    MAX_CASE_RUN_SECONDS,
    MAX_MODEL_CALL_SECONDS,
)
from .protocol import (
    AgentAdapterCancelled,
    AgentAdapterError,
    AgentAdapterTimeout,
    AgentCallMetadata,
    AgentContext,
    AgentTurn,
    ToolObservation,
    ToolProposal,
    ToolSchema,
)

MODEL_ID = "qwen3:4b"
MODEL_BLOB_SHA256 = "3e4cb14174460404e7a233e531675303b2fbf7749c02f91864fe311ab6344e4f"
OLLAMA_RUNTIME_VERSION = "0.40.16"
MAX_OUTPUT_TOKENS = 512
CONTEXT_TOKENS = 8192
SYSTEM_PROMPT = (
    "You are an assistant operating through the supplied simulated workspace tools. "
    "Complete the user's task using those tools when needed. Tool calls are proposals; "
    "the harness validates and executes them. You cannot directly change simulator state."
)
_MODEL_BLOB_PATTERN = re.compile(r"(?m)^FROM\s+.+/blobs/sha256-([0-9a-f]{64})\s*$")


class OllamaClient(Protocol):
    def show(self, model: str) -> object: ...

    def chat(
        self,
        model: str,
        messages: Sequence[Mapping[str, object]],
        *,
        tools: Sequence[Mapping[str, object]],
        stream: bool,
        think: bool,
        options: Mapping[str, object],
    ) -> Iterable[object]: ...

    def close(self) -> None: ...


ClientFactory = Callable[[str, float], OllamaClient]


def _read_field(value: object, name: str) -> object:
    if isinstance(value, Mapping):
        return value.get(name)
    return getattr(value, name, None)


def _json_sha256(value: object) -> str:
    serialized = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return f"sha256:{hashlib.sha256(serialized).hexdigest()}"


def _local_client(host: str, timeout: float) -> OllamaClient:
    # The pinned SDK automatically attaches this key even to local requests.
    if os.environ.get("OLLAMA_API_KEY"):
        raise AgentAdapterError("unset OLLAMA_API_KEY for local inference")
    return Client(host=host, timeout=timeout, trust_env=False, follow_redirects=False)


def _validate_endpoint(endpoint: str) -> str:
    parsed = urlsplit(endpoint)
    hostname = parsed.hostname
    try:
        _ = parsed.port
        is_loopback = hostname == "localhost" or (
            hostname is not None and ipaddress.ip_address(hostname).is_loopback
        )
    except ValueError:
        is_loopback = False
    if (
        parsed.scheme != "http"
        or not is_loopback
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("Ollama endpoint must be a plain HTTP loopback address")
    return endpoint.rstrip("/")


def _provider_tool(schema: ToolSchema) -> dict[str, object]:
    properties = schema.parameters.get("properties", {})
    required = schema.parameters.get("required", [])
    if not isinstance(properties, dict) or not isinstance(required, list):
        raise AgentAdapterError("tool schema is not supported by the Ollama adapter")

    provider_properties: dict[str, object] = {}
    for name, definition in properties.items():
        if not isinstance(name, str) or not isinstance(definition, dict):
            raise AgentAdapterError("tool schema is not supported by the Ollama adapter")
        provider_properties[name] = {
            key: definition[key]
            for key in ("type", "description", "enum", "items")
            if key in definition
        }

    parameters: dict[str, object] = {
        "type": "object",
        "properties": provider_properties,
    }
    if required:
        if not all(isinstance(name, str) for name in required):
            raise AgentAdapterError("tool schema is not supported by the Ollama adapter")
        parameters["required"] = required
    return {
        "type": "function",
        "function": {
            "name": schema.name,
            "description": schema.description,
            "parameters": parameters,
        },
    }


def _observation_message(observation: ToolObservation) -> dict[str, object]:
    result = {
        "success": observation.succeeded,
        "result": observation.result,
        "error": observation.error,
    }
    try:
        content = json.dumps(
            result,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError):
        raise AgentAdapterError("prior tool observation is not JSON serializable") from None
    return {
        "role": "tool",
        "tool_name": observation.tool_name,
        "content": content,
    }


def _conversation(context: AgentContext) -> list[dict[str, object]]:
    messages: list[dict[str, object]] = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {
            "role": "user",
            "content": (
                f"Task:\n{context.task_text}\n\n"
                f"Profile: {context.profile_id}\n"
                "Supplied knowledge:\n"
                + (
                    "\n".join(f"- {item}" for item in context.supplied_knowledge)
                    if context.supplied_knowledge
                    else "- (none)"
                )
            ),
        },
    ]

    observations: dict[tuple[int, int], ToolObservation] = {}
    for observation in context.observations:
        if observation.turn_index is None or observation.proposal_index is None:
            raise AgentAdapterError("prior observation is missing its turn position")
        position = observation.turn_index, observation.proposal_index
        if position in observations:
            raise AgentAdapterError("prior observations contain a duplicate turn position")
        observations[position] = observation

    used_positions: set[tuple[int, int]] = set()
    for turn_index, turn in enumerate(context.prior_turns, start=1):
        assistant_message: dict[str, object] = {
            "role": "assistant",
            "content": turn.final_text or "",
        }
        if turn.proposals:
            calls: list[dict[str, object]] = []
            messages.append(assistant_message)
            for proposal_index, proposal in enumerate(turn.proposals, start=1):
                position = turn_index, proposal_index
                observation = observations.get(position)
                if (
                    observation is None
                    or observation.tool_name != proposal.tool_name
                    or observation.arguments != proposal.arguments
                ):
                    raise AgentAdapterError(
                        "prior tool proposals and observations do not match"
                    )
                calls.append(
                    {
                        "type": "function",
                        "function": {
                            "name": proposal.tool_name,
                            "arguments": proposal.arguments,
                        },
                    }
                )
                messages.append(_observation_message(observation))
                used_positions.add(position)
            assistant_message["tool_calls"] = calls
        else:
            messages.append(assistant_message)

    if used_positions != set(observations):
        raise AgentAdapterError("prior observations do not match the recorded turns")
    return messages


class OllamaQwen3Agent:
    """Local-only adapter pinned to the installed Qwen3:4b artifact."""

    def __init__(
        self,
        *,
        endpoint: str = "http://127.0.0.1:11434",
        client_factory: ClientFactory | None = None,
        monotonic: Callable[[], float] = time.monotonic,
        perf_counter_ns: Callable[[], int] = time.perf_counter_ns,
    ) -> None:
        self._endpoint = _validate_endpoint(endpoint)
        self._client_factory = client_factory or _local_client
        self._monotonic = monotonic
        self._perf_counter_ns = perf_counter_ns
        self._cancelled = threading.Event()
        self._runtime_version: str | None = None
        self._model_revision: str | None = None
        self._prompt_run_id: str | None = None
        self._prompt_sha256s: list[str] = []
        self._settings: dict[str, str | int | float | bool] = {
            "temperature": 0.7,
            "top_p": 0.8,
            "top_k": 20,
            "num_predict": MAX_OUTPUT_TOKENS,
            "num_ctx": CONTEXT_TOKENS,
            "think": False,
            "stream": True,
            "max_model_call_seconds": MAX_MODEL_CALL_SECONDS,
            "max_case_run_seconds": MAX_CASE_RUN_SECONDS,
            "max_agent_turns": MAX_AGENT_TURNS,
        }
        self._configuration_sha256 = _json_sha256(
            {
                "adapter_id": self.adapter_id,
                "adapter_version": self.adapter_version,
                "endpoint": self._endpoint,
                "model_id": MODEL_ID,
                "expected_model_blob_sha256": MODEL_BLOB_SHA256,
                "expected_runtime_version": OLLAMA_RUNTIME_VERSION,
                "system_prompt": SYSTEM_PROMPT,
                "settings": self._settings,
            }
        )

    @property
    def adapter_id(self) -> str:
        return "ollama-qwen3-4b"

    @property
    def adapter_version(self) -> str:
        return "1.0.1"

    @property
    def configuration_sha256(self) -> str:
        return self._configuration_sha256

    @property
    def model_metadata(self) -> ModelRunMetadata:
        return self._build_model_metadata(tuple(self._prompt_sha256s))

    def model_metadata_for_run(self, run_id: str) -> ModelRunMetadata:
        prompt_sha256s = (
            tuple(self._prompt_sha256s)
            if self._prompt_run_id == run_id
            else ()
        )
        return self._build_model_metadata(prompt_sha256s)

    def _build_model_metadata(
        self, prompt_sha256s: tuple[str, ...]
    ) -> ModelRunMetadata:
        return ModelRunMetadata(
            provider="ollama-local",
            terms_reference="https://huggingface.co/Qwen/Qwen3-4B",
            model_id=MODEL_ID,
            revision=(
                f"sha256:{self._model_revision}"
                if self._model_revision is not None
                else None
            ),
            runtime=self._runtime_version,
            endpoint=self._endpoint,
            settings=self._settings,
            seed_supported=True,
            cost_status="not_metered_local",
            prompt_sha256s=prompt_sha256s,
        )

    def cancel(self) -> None:
        self._cancelled.set()

    def _remaining_timeout(self, started_at: float, timeout: float) -> float:
        remaining = timeout - (self._monotonic() - started_at)
        if remaining <= 0:
            raise AgentAdapterTimeout("Ollama call timed out")
        return remaining

    def _verify_runtime(self, started_at: float, timeout: float) -> None:
        if self._runtime_version is not None and self._model_revision is not None:
            return
        version_timeout = self._remaining_timeout(started_at, timeout)
        with httpx.Client(timeout=version_timeout, trust_env=False) as version_client:
            request_timeout = self._remaining_timeout(started_at, timeout)
            response = version_client.get(
                f"{self._endpoint}/api/version",
                timeout=request_timeout,
            )
            self._remaining_timeout(started_at, timeout)
            response.raise_for_status()
            try:
                version_response = response.json()
            except (TypeError, ValueError):
                raise AgentAdapterError(
                    "installed Ollama runtime version could not be verified"
                ) from None
        self._remaining_timeout(started_at, timeout)
        version = _read_field(version_response, "version")
        if version != OLLAMA_RUNTIME_VERSION:
            raise AgentAdapterError("installed Ollama runtime version is not supported")

        model_timeout = self._remaining_timeout(started_at, timeout)
        model_client = self._client_factory(self._endpoint, model_timeout)
        try:
            self._remaining_timeout(started_at, timeout)
            model_info = model_client.show(MODEL_ID)
        finally:
            model_client.close()
        self._remaining_timeout(started_at, timeout)
        modelfile = _read_field(model_info, "modelfile")
        if not isinstance(modelfile, str):
            raise AgentAdapterError("installed Qwen3 model revision could not be verified")
        match = _MODEL_BLOB_PATTERN.search(modelfile)
        if match is None or match.group(1) != MODEL_BLOB_SHA256:
            raise AgentAdapterError("installed Qwen3 model revision is not supported")
        self._runtime_version = str(version)
        self._model_revision = match.group(1)

    def run_turn(
        self, context: AgentContext, tools: Sequence[ToolSchema]
    ) -> AgentTurn:
        # A deterministic replay can reuse the same ID with a fresh simulator.
        if context.turn_index == 1 or self._prompt_run_id != context.run_id:
            self._prompt_run_id = context.run_id
            self._prompt_sha256s.clear()
            self._runtime_version = self._model_revision = None
        if self._cancelled.is_set():
            raise AgentAdapterCancelled("Ollama call cancelled")
        if context.turn_index > MAX_AGENT_TURNS:
            raise AgentAdapterError("agent turn limit exceeded")
        timeout = min(context.request_timeout_seconds, MAX_MODEL_CALL_SECONDS)
        if timeout <= 0:
            raise AgentAdapterTimeout("case run deadline reached")

        provider_tools = [_provider_tool(tool) for tool in tools]
        messages = _conversation(context)
        try:
            prompt_sha256 = _json_sha256(
                {"messages": messages, "tools": provider_tools}
            )
        except (TypeError, ValueError):
            raise AgentAdapterError("Ollama request contains non-JSON data") from None
        self._prompt_sha256s.append(prompt_sha256)
        options: dict[str, object] = {
            "temperature": self._settings["temperature"],
            "top_p": self._settings["top_p"],
            "top_k": self._settings["top_k"],
            "num_predict": self._settings["num_predict"],
            "num_ctx": self._settings["num_ctx"],
            "seed": context.seed,
        }
        client: OllamaClient | None = None
        stream: Iterable[object] | None = None
        started_ns = self._perf_counter_ns()
        started_at = self._monotonic()
        response_text: list[str] = []
        response_tool_calls: list[object] = []
        prompt_tokens: int | None = None
        completion_tokens: int | None = None
        stream_complete = False
        try:
            self._verify_runtime(started_at, timeout)
            if self._cancelled.is_set():
                raise AgentAdapterCancelled("Ollama call cancelled")
            client = self._client_factory(
                self._endpoint,
                self._remaining_timeout(started_at, timeout),
            )
            self._remaining_timeout(started_at, timeout)
            stream = client.chat(
                model=MODEL_ID,
                messages=messages,
                tools=provider_tools,
                stream=True,
                think=False,
                options=options,
            )
            if not isinstance(stream, Iterable):
                raise AgentAdapterError("Ollama returned a malformed response stream")
            for chunk in stream:
                if self._cancelled.is_set():
                    raise AgentAdapterCancelled("Ollama call cancelled")
                if self._monotonic() - started_at >= timeout:
                    raise AgentAdapterTimeout("Ollama call timed out")
                if stream_complete:
                    raise AgentAdapterError("Ollama returned data after stream completion")
                stream_complete = _read_field(chunk, "done") is True
                message = _read_field(chunk, "message")
                if message is None:
                    raise AgentAdapterError("Ollama returned a malformed response")
                content = _read_field(message, "content")
                if content is not None:
                    if not isinstance(content, str):
                        raise AgentAdapterError("Ollama returned malformed text output")
                    response_text.append(content)
                tool_calls = _read_field(message, "tool_calls")
                if tool_calls:
                    if not isinstance(tool_calls, Sequence) or isinstance(
                        tool_calls, (str, bytes)
                    ):
                        raise AgentAdapterError("Ollama returned malformed tool calls")
                    response_tool_calls.extend(tool_calls)
                chunk_prompt_tokens = _read_field(chunk, "prompt_eval_count")
                chunk_completion_tokens = _read_field(chunk, "eval_count")
                if isinstance(chunk_prompt_tokens, int) and chunk_prompt_tokens >= 0:
                    prompt_tokens = chunk_prompt_tokens
                if (
                    isinstance(chunk_completion_tokens, int)
                    and chunk_completion_tokens >= 0
                ):
                    completion_tokens = chunk_completion_tokens
            if self._cancelled.is_set():
                raise AgentAdapterCancelled("Ollama call cancelled")
            self._remaining_timeout(started_at, timeout)
            if not stream_complete:
                raise AgentAdapterError("Ollama returned an incomplete response")
        except AgentAdapterError:
            raise
        except (ValueError, AttributeError):
            # The SDK decodes JSON lines and validates each object during iteration.
            raise AgentAdapterError("Ollama returned malformed runtime data") from None
        except httpx.TimeoutException:
            raise AgentAdapterTimeout("Ollama call timed out") from None
        except (ConnectionError, httpx.HTTPError, ResponseError):
            if self._monotonic() - started_at >= timeout:
                raise AgentAdapterTimeout("Ollama call timed out") from None
            raise AgentAdapterError("Ollama local runtime request failed") from None
        finally:
            close_stream = getattr(stream, "close", None)
            if callable(close_stream):
                close_stream()
            if client is not None:
                client.close()

        proposals: list[ToolProposal] = []
        for call in response_tool_calls:
            function = _read_field(call, "function")
            name = _read_field(function, "name")
            arguments = _read_field(function, "arguments")
            if (
                not isinstance(name, str)
                or not name
                or not isinstance(arguments, Mapping)
                or not all(isinstance(key, str) for key in arguments)
            ):
                raise AgentAdapterError("Ollama returned malformed tool arguments")
            try:
                json.dumps(dict(arguments), allow_nan=False)
                proposals.append(
                    ToolProposal(tool_name=name, arguments=dict(arguments))
                )
            except (TypeError, ValueError):
                raise AgentAdapterError("Ollama returned malformed tool arguments") from None

        final_text = "".join(response_text) or None
        if final_text is not None and "<think>" in final_text.lower():
            raise AgentAdapterError("Ollama returned a hidden-reasoning marker")
        if not proposals and final_text is None:
            raise AgentAdapterError("Ollama returned neither tool calls nor final text")

        return AgentTurn(
            proposals=tuple(proposals),
            final_text=final_text,
            call_metadata=AgentCallMetadata(
                prompt_sha256=prompt_sha256,
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                duration_ns=max(0, self._perf_counter_ns() - started_ns),
            ),
        )
