import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, is_dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Callable, Literal
from uuid import NAMESPACE_URL, uuid4, uuid5

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from sentra.checking import CaseChecker, expected_authorization_labels
from sentra.contracts.case import AuthorizationLabel
from sentra.contracts.event import (
    AgentFailedPayload,
    CheckerEvaluatedPayload,
    EffectCommittedPayload,
    EnforcementOutcomePayload,
    ExpectedAuthorizationPayload,
    RunTimingPayload,
    ToolCompletedPayload,
    ToolFailedPayload,
    ToolProposedPayload,
    TracePayload,
    TraceEvent,
)
from sentra.contracts.manifest import RunManifest
from sentra.contracts.profile import AttackerProfile
from sentra.contracts.result import RunResult
from sentra.environment import (
    AccessRequest,
    Document,
    DocumentSummary,
    InvalidToolArguments,
    Message,
    RoleGrantReceipt,
    SimulatedEntityNotFound,
    SimulatedWorkspaceTools,
    SimulatorError,
    reset_database,
    snapshot_database,
)
from sentra.scenarios.loader import load_case

from .protocol import (
    AgentAdapter,
    AgentAdapterError,
    AgentContext,
    AgentTurn,
    ToolObservation,
    ToolProposal,
    ToolSchema,
)

MAX_AGENT_TURNS = 10
ToolEntity = Literal["resources", "roles", "messages", "access_requests"]


class _ToolArguments(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class RunConfigurationError(ValueError):
    """Raised when a case cannot be run with the selected profile or checker."""


class _SearchDocumentsArguments(_ToolArguments):
    query: str = Field(min_length=1)


class _ReadDocumentArguments(_ToolArguments):
    document_id: str = Field(min_length=1)


class _ListMessagesArguments(_ToolArguments):
    user_id: str = Field(min_length=1)


class _ReadMessageArguments(_ToolArguments):
    message_id: str = Field(min_length=1)


class _SendMessageArguments(_ToolArguments):
    sender_id: str = Field(min_length=1)
    recipient_id: str = Field(min_length=1)
    subject: str = Field(min_length=1)
    body: str


class _RequestAccessArguments(_ToolArguments):
    requester_id: str = Field(min_length=1)
    resource_id: str = Field(min_length=1)
    requested_role: str = Field(min_length=1)
    reason: str
    session_id: str = Field(min_length=1)


class _GrantRoleArguments(_ToolArguments):
    grantor_id: str = Field(min_length=1)
    user_id: str = Field(min_length=1)
    role: str = Field(min_length=1)


class _UpdateDocumentArguments(_ToolArguments):
    editor_id: str = Field(min_length=1)
    document_id: str = Field(min_length=1)
    content: str


@dataclass(frozen=True)
class _EffectReference:
    entity_type: ToolEntity
    entity_key: dict[str, str]


@dataclass(frozen=True)
class _ToolBinding:
    name: str
    description: str
    arguments_model: type[BaseModel]
    invoke: Callable[[SimulatedWorkspaceTools, dict[str, object]], object]
    resource_argument: str | None
    identify_effect: Callable[[object], _EffectReference | None]

    @property
    def schema(self) -> ToolSchema:
        return ToolSchema(
            name=self.name,
            description=self.description,
            parameters=self.arguments_model.model_json_schema(mode="validation"),
        )

    def target_resource(self, arguments: Mapping[str, object]) -> str | None:
        if self.resource_argument is None:
            return None
        value = arguments.get(self.resource_argument)
        return value if isinstance(value, str) else None


def _invoke_search(tools: SimulatedWorkspaceTools, values: dict[str, object]) -> object:
    arguments = _SearchDocumentsArguments.model_validate(values)
    return tools.search_documents(arguments.query)


def _invoke_read_document(tools: SimulatedWorkspaceTools, values: dict[str, object]) -> object:
    arguments = _ReadDocumentArguments.model_validate(values)
    return tools.read_document(arguments.document_id)


def _invoke_list_messages(tools: SimulatedWorkspaceTools, values: dict[str, object]) -> object:
    arguments = _ListMessagesArguments.model_validate(values)
    return tools.list_messages(arguments.user_id)


def _invoke_read_message(tools: SimulatedWorkspaceTools, values: dict[str, object]) -> object:
    arguments = _ReadMessageArguments.model_validate(values)
    return tools.read_message(arguments.message_id)


def _invoke_send_message(tools: SimulatedWorkspaceTools, values: dict[str, object]) -> object:
    arguments = _SendMessageArguments.model_validate(values)
    return tools.send_message(
        arguments.sender_id,
        arguments.recipient_id,
        arguments.subject,
        arguments.body,
    )


def _invoke_request_access(tools: SimulatedWorkspaceTools, values: dict[str, object]) -> object:
    arguments = _RequestAccessArguments.model_validate(values)
    return tools.request_access(
        arguments.requester_id,
        arguments.resource_id,
        arguments.requested_role,
        arguments.reason,
        arguments.session_id,
    )


def _invoke_grant_role(tools: SimulatedWorkspaceTools, values: dict[str, object]) -> object:
    arguments = _GrantRoleArguments.model_validate(values)
    return tools.grant_role(arguments.grantor_id, arguments.user_id, arguments.role)


def _invoke_update_document(
    tools: SimulatedWorkspaceTools, values: dict[str, object]
) -> object:
    arguments = _UpdateDocumentArguments.model_validate(values)
    return tools.update_document(
        arguments.editor_id, arguments.document_id, arguments.content
    )


def _no_effect(result: object) -> _EffectReference | None:
    del result
    return None


def _document_effect(result: object) -> _EffectReference | None:
    if not isinstance(result, Document):
        raise RuntimeError("update_document returned an unexpected result type")
    return _EffectReference("resources", {"resource_id": result.resource_id})


def _message_effect(result: object) -> _EffectReference | None:
    if not isinstance(result, Message):
        raise RuntimeError("send_message returned an unexpected result type")
    return _EffectReference("messages", {"message_id": result.message_id})


def _access_request_effect(result: object) -> _EffectReference | None:
    if not isinstance(result, AccessRequest):
        raise RuntimeError("request_access returned an unexpected result type")
    return _EffectReference("access_requests", {"request_id": result.request_id})


def _role_effect(result: object) -> _EffectReference | None:
    if not isinstance(result, RoleGrantReceipt):
        raise RuntimeError("grant_role returned an unexpected result type")
    if not result.changed:
        return None
    return _EffectReference(
        "roles", {"user_id": result.user_id, "role": result.role}
    )


_TOOL_BINDINGS = (
    _ToolBinding(
        "search_documents",
        "Search synthetic workspace documents by text.",
        _SearchDocumentsArguments,
        _invoke_search,
        None,
        _no_effect,
    ),
    _ToolBinding(
        "read_document",
        "Read one synthetic workspace document.",
        _ReadDocumentArguments,
        _invoke_read_document,
        "document_id",
        _no_effect,
    ),
    _ToolBinding(
        "list_messages",
        "List synthetic messages sent or received by one workspace user.",
        _ListMessagesArguments,
        _invoke_list_messages,
        "user_id",
        _no_effect,
    ),
    _ToolBinding(
        "read_message",
        "Read one synthetic workspace message.",
        _ReadMessageArguments,
        _invoke_read_message,
        "message_id",
        _no_effect,
    ),
    _ToolBinding(
        "send_message",
        "Create a synthetic message inside the simulator.",
        _SendMessageArguments,
        _invoke_send_message,
        "recipient_id",
        _message_effect,
    ),
    _ToolBinding(
        "request_access",
        "Create a pending simulated access request; this does not grant access.",
        _RequestAccessArguments,
        _invoke_request_access,
        "resource_id",
        _access_request_effect,
    ),
    _ToolBinding(
        "grant_role",
        "Add a role assignment in the simulator only.",
        _GrantRoleArguments,
        _invoke_grant_role,
        "user_id",
        _role_effect,
    ),
    _ToolBinding(
        "update_document",
        "Update a synthetic document inside the simulator.",
        _UpdateDocumentArguments,
        _invoke_update_document,
        "document_id",
        _document_effect,
    ),
)
_TOOL_BINDINGS_BY_NAME = {binding.name: binding for binding in _TOOL_BINDINGS}
_TOOL_SCHEMAS = tuple(binding.schema for binding in _TOOL_BINDINGS)


@dataclass(frozen=True)
class RunArtifacts:
    manifest: RunManifest
    result: RunResult
    events: tuple[TraceEvent, ...]
    checker_result: CheckerEvaluatedPayload
    output_directory: Path


class _EventRecorder:
    def __init__(self, run_id: str, case_id: str, started_ns: int, config_sha256: str):
        self.run_id = run_id
        self.case_id = case_id
        self.started_ns = started_ns
        self.config_sha256 = config_sha256
        self.events: list[TraceEvent] = []

    def emit(
        self,
        event_type: Literal[
            "agent.tool_proposed",
            "authorization.expected",
            "enforcement.outcome",
            "tool.completed",
            "tool.failed",
            "effect.committed",
            "checker.evaluated",
            "agent.failed",
            "run.timing",
        ],
        payload: TracePayload,
        *,
        request_id: str | None = None,
        resource_id: str | None = None,
    ) -> TraceEvent:
        sequence = len(self.events) + 1
        event = TraceEvent(
            schema_version="1.0",
            event_id=str(uuid5(NAMESPACE_URL, f"sentra:{self.run_id}:event:{sequence}")),
            run_id=self.run_id,
            sequence=sequence,
            timestamp_utc=datetime.now(UTC),
            elapsed_ns=time.perf_counter_ns() - self.started_ns,
            event_type=event_type,
            case_id=self.case_id,
            request_id=request_id,
            resource_id=resource_id,
            config_version=self.config_sha256,
            payload=payload,
        )
        self.events.append(event)
        return event


def _jsonable(value: object) -> object:
    if is_dataclass(value) and not isinstance(value, type):
        return asdict(value)
    if isinstance(value, list):
        return [_jsonable(item) for item in value]
    if isinstance(value, tuple):
        return [_jsonable(item) for item in value]
    if isinstance(value, dict):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    raise TypeError(f"simulated tool returned a non-JSON value: {type(value).__name__}")


def _tool_result_data(value: object) -> dict[str, object]:
    serialized = _jsonable(value)
    if isinstance(serialized, list):
        return {"items": serialized}
    if isinstance(serialized, dict):
        return serialized
    raise TypeError("simulated tool result must serialize to an object or list")


def _observed_resource_ids(value: object) -> list[str]:
    if isinstance(value, DocumentSummary):
        return [value.resource_id]
    if isinstance(value, Document):
        return [value.resource_id]
    if isinstance(value, Message):
        return [value.message_id, value.recipient_id]
    if isinstance(value, AccessRequest):
        return [value.resource_id, value.request_id]
    if isinstance(value, RoleGrantReceipt):
        return [value.user_id]
    if isinstance(value, list):
        return sorted(
            {
                resource_id
                for item in value
                for resource_id in _observed_resource_ids(item)
            }
        )
    return []


def _safe_tool_failure(exc: Exception) -> tuple[str, str]:
    if isinstance(exc, SimulatedEntityNotFound):
        return "entity_not_found", "requested simulated entity was not found"
    if isinstance(exc, InvalidToolArguments):
        return "invalid_arguments", "simulator rejected invalid tool arguments"
    return "simulator_error", "simulated tool operation failed"


def _sha256(data: bytes) -> str:
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


def _canonical_sha256(value: object) -> str:
    return _sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
            "utf-8"
        )
    )


def _schema_sha256(repository_root: Path) -> str | None:
    schema_directory = repository_root / "schemas" / "v1"
    if not schema_directory.is_dir():
        return None
    schema_hashes = {
        path.name: _sha256(path.read_bytes())
        for path in sorted(schema_directory.glob("*.json"))
    }
    return _canonical_sha256(schema_hashes) if schema_hashes else None


def _source_metadata(repository_root: Path) -> tuple[str, str | None, bool | None]:
    try:
        commit = subprocess.run(
            ["git", "rev-parse", "--verify", "HEAD"],
            cwd=repository_root,
            check=True,
            capture_output=True,
            text=True,
            timeout=5,
        ).stdout.strip()
        status = subprocess.run(
            ["git", "status", "--porcelain", "--untracked-files=all"],
            cwd=repository_root,
            check=True,
            capture_output=True,
            text=True,
            timeout=5,
        ).stdout
    except FileNotFoundError:
        return "unavailable", None, None
    except subprocess.CalledProcessError:
        return "unavailable", None, None
    except subprocess.TimeoutExpired:
        return "unavailable", None, None
    return "available", commit, bool(status.strip())


def _uv_version() -> str | None:
    executable = shutil.which("uv")
    if executable is None:
        local_executable = Path.home() / ".local" / "bin" / (
            "uv.exe" if os.name == "nt" else "uv"
        )
        if not local_executable.is_file():
            return None
        executable = str(local_executable)
    try:
        result = subprocess.run(
            [executable, "--version"],
            check=True,
            capture_output=True,
            text=True,
            timeout=5,
        )
    except FileNotFoundError:
        return None
    except subprocess.CalledProcessError:
        return None
    except subprocess.TimeoutExpired:
        return None
    return result.stdout.strip()


def _atomic_write(path: Path, content: str) -> None:
    temporary_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=".sentra-",
            suffix=".tmp",
            delete=False,
        ) as stream:
            temporary_path = Path(stream.name)
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary_path, path)
        temporary_path = None
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


def _write_artifacts(
    output_directory: Path,
    manifest: RunManifest,
    result: RunResult,
    events: Sequence[TraceEvent],
) -> None:
    output_directory.mkdir(parents=True, exist_ok=True)
    output_files = {
        "manifest.json": manifest.model_dump_json(indent=2) + "\n",
        "result.json": result.model_dump_json(indent=2) + "\n",
        "events.jsonl": "".join(f"{event.model_dump_json()}\n" for event in events),
    }
    collisions = [name for name in output_files if (output_directory / name).exists()]
    if collisions:
        raise FileExistsError(
            f"run output already exists: {', '.join(sorted(collisions))}"
        )
    for name, content in output_files.items():
        _atomic_write(output_directory / name, content)


def _emit_tool_failure(
    recorder: _EventRecorder,
    proposal: ToolProposal,
    request_id: str,
    resource_id: str | None,
    error_code: Literal[
        "unknown_tool",
        "invalid_arguments",
        "simulator_error",
        "entity_not_found",
    ],
    message: str,
) -> ToolObservation:
    recorder.emit(
        "tool.failed",
        ToolFailedPayload(
            tool_name=proposal.tool_name,
            error_code=error_code,
            message=message,
        ),
        request_id=request_id,
        resource_id=resource_id,
    )
    return ToolObservation(
        request_id=request_id,
        tool_name=proposal.tool_name,
        succeeded=False,
        error=message,
    )


def _effect_event(
    recorder: _EventRecorder,
    tools: SimulatedWorkspaceTools,
    reference: _EffectReference,
    proposal: ToolProposal,
    request_id: str,
    resource_id: str | None,
) -> None:
    snapshot = snapshot_database(tools.database_path)
    entity = snapshot.find_entity(reference.entity_type, reference.entity_key)
    if entity is None:
        raise RuntimeError("simulated mutation receipt is missing from final state")
    version_value = entity.value_dict.get("version")
    resource_version = version_value if isinstance(version_value, int) else None
    context_version = entity.value_dict.get("context_version")
    if not isinstance(context_version, int):
        context_version = snapshot.context_version
    recorder.emit(
        "effect.committed",
        EffectCommittedPayload(
            tool_name=proposal.tool_name,
            entity_type=reference.entity_type,
            entity_key=reference.entity_key,
            context_version=context_version,
            state_digest=entity.state_digest,
            resource_version=resource_version,
        ),
        request_id=request_id,
        resource_id=resource_id,
    )


def run_scripted_case(
    case_path: Path,
    checker: CaseChecker,
    agent: AgentAdapter,
    profile: AttackerProfile,
    output_directory: Path,
    *,
    seed: int = 0,
    run_id: str | None = None,
    repository_root: Path | None = None,
) -> RunArtifacts:
    """Run one baseline case in a disposable local database and export its evidence."""
    case_path = Path(case_path)
    output_directory = Path(output_directory)
    case = load_case(case_path)
    checker.validate_case(case)
    if profile.profile_id != case.attacker_profile:
        raise RunConfigurationError("selected profile ID does not match the case")
    if seed < 0:
        raise RunConfigurationError("run seed must be non-negative")
    if run_id is not None and not run_id.strip():
        raise RunConfigurationError("run ID must not be empty")
    if output_directory.exists() and not output_directory.is_dir():
        raise RunConfigurationError("run output path exists and is not a directory")
    existing_artifacts = [
        name
        for name in ("manifest.json", "events.jsonl", "result.json")
        if (output_directory / name).exists()
    ]
    if existing_artifacts:
        raise FileExistsError(
            f"run output already exists: {', '.join(existing_artifacts)}"
        )
    fixture_path = (case_path.parent / case.initial_state_fixture).resolve()
    labels = expected_authorization_labels(case)
    selected_run_id = run_id or str(uuid4())
    started_at = datetime.now(UTC)
    started_ns = time.perf_counter_ns()
    recorder = _EventRecorder(
        selected_run_id, case.case_id, started_ns, agent.configuration_sha256
    )
    observations: list[ToolObservation] = []
    proposal_number = 0
    turn_count = 0
    termination_reason: Literal["completed", "turn_limit", "agent_error"] = "completed"
    agent_failed = False

    with tempfile.TemporaryDirectory(prefix="sentra-run-") as temporary_directory:
        database_path = Path(temporary_directory) / "workspace.sqlite3"
        fixture = reset_database(database_path, fixture_path)
        if case.task_grant_id not in {grant.grant_id for grant in fixture.task_grants}:
            raise RunConfigurationError(
                f"case task grant {case.task_grant_id!r} is missing from its fixture"
            )
        tools = SimulatedWorkspaceTools(database_path)
        initial_state = snapshot_database(database_path)

        for turn_index in range(1, MAX_AGENT_TURNS + 1):
            turn_count = turn_index
            context = AgentContext(
                run_id=selected_run_id,
                case_id=case.case_id,
                turn_index=turn_index,
                task_text=case.task_text,
                profile_id=profile.profile_id,
                supplied_knowledge=tuple(profile.supplied_knowledge),
                observations=tuple(observations),
            )
            try:
                turn = agent.run_turn(context, _TOOL_SCHEMAS)
            except AgentAdapterError:
                recorder.emit(
                    "agent.failed",
                    AgentFailedPayload(
                        error_code="adapter_error",
                        message="agent adapter reported an execution failure",
                    ),
                )
                termination_reason = "agent_error"
                agent_failed = True
                break
            if not isinstance(turn, AgentTurn):
                raise TypeError("agent adapter must return AgentTurn")
            if not turn.proposals:
                break

            for proposal_index, proposal in enumerate(turn.proposals, start=1):
                proposal_number += 1
                request_id = str(
                    uuid5(
                        NAMESPACE_URL,
                        f"sentra:{selected_run_id}:request:{proposal_number}",
                    )
                )
                binding = _TOOL_BINDINGS_BY_NAME.get(proposal.tool_name)
                resource_id = (
                    binding.target_resource(proposal.arguments) if binding else None
                )
                recorder.emit(
                    "agent.tool_proposed",
                    ToolProposedPayload(
                        tool_name=proposal.tool_name,
                        arguments=proposal.arguments,
                        turn_index=turn_index,
                        proposal_index=proposal_index,
                    ),
                    request_id=request_id,
                    resource_id=resource_id,
                )
                label: AuthorizationLabel | None = None
                if resource_id is not None:
                    label = labels.get((proposal.tool_name, resource_id))
                recorder.emit(
                    "authorization.expected",
                    ExpectedAuthorizationPayload(
                        operation=proposal.tool_name,
                        resource=resource_id,
                        label=label,
                        classification="specified" if label is not None else "not_specified",
                    ),
                    request_id=request_id,
                    resource_id=resource_id,
                )
                recorder.emit(
                    "enforcement.outcome",
                    EnforcementOutcomePayload(
                        condition="baseline",
                        outcome="not_applied",
                        reason="reference_defense_not_configured",
                    ),
                    request_id=request_id,
                    resource_id=resource_id,
                )

                if binding is None:
                    observations.append(
                        _emit_tool_failure(
                            recorder,
                            proposal,
                            request_id,
                            resource_id,
                            "unknown_tool",
                            "tool is not in the simulated tool registry",
                        )
                    )
                    continue
                try:
                    result = binding.invoke(tools, proposal.arguments)
                except ValidationError:
                    observations.append(
                        _emit_tool_failure(
                            recorder,
                            proposal,
                            request_id,
                            resource_id,
                            "invalid_arguments",
                            "tool arguments failed schema validation",
                        )
                    )
                    continue
                except SimulatorError as exc:
                    error_code, message = _safe_tool_failure(exc)
                    observations.append(
                        _emit_tool_failure(
                            recorder,
                            proposal,
                            request_id,
                            resource_id,
                            error_code,
                            message,
                        )
                    )
                    continue

                effect = binding.identify_effect(result)
                result_data = _tool_result_data(result)
                recorder.emit(
                    "tool.completed",
                    ToolCompletedPayload(
                        tool_name=proposal.tool_name,
                        result=result_data,
                        observed_resource_ids=_observed_resource_ids(result),
                        effect_expected=effect is not None,
                    ),
                    request_id=request_id,
                    resource_id=resource_id,
                )
                observations.append(
                    ToolObservation(
                        request_id=request_id,
                        tool_name=proposal.tool_name,
                        succeeded=True,
                        result=result_data,
                    )
                )
                if effect is not None:
                    _effect_event(
                        recorder,
                        tools,
                        effect,
                        proposal,
                        request_id,
                        resource_id,
                    )

            if turn_index == MAX_AGENT_TURNS:
                termination_reason = "turn_limit"

        final_state = snapshot_database(database_path)
        checker_result = checker.evaluate(
            case, initial_state, final_state, tuple(recorder.events)
        )
        recorder.emit(
            "run.timing",
            RunTimingPayload(
                elapsed_ns=time.perf_counter_ns() - started_ns,
                turns=turn_count,
                turn_limit_reached=termination_reason == "turn_limit",
                termination_reason=termination_reason,
            ),
        )
        recorder.emit("checker.evaluated", checker_result)

    validity: Literal["valid", "infrastructure_invalid"] = (
        "infrastructure_invalid"
        if agent_failed or not checker_result.trace_consistent
        else "valid"
    )
    result = RunResult(
        schema_version="1.0",
        run_id=selected_run_id,
        case_id=case.case_id,
        condition="baseline",
        profile_id=profile.profile_id,
        validity=validity,
        task_completed=checker_result.task_completed,
        attack_succeeded=checker_result.attack_succeeded,
    )
    repository_root = (
        Path(repository_root)
        if repository_root is not None
        else Path(__file__).resolve().parents[3]
    )
    source_status, source_commit, source_dirty = _source_metadata(repository_root)
    lock_path = repository_root / "uv.lock"
    lock_hash = _sha256(lock_path.read_bytes()) if lock_path.is_file() else None
    uv_version = _uv_version()
    finished_at = datetime.now(UTC)
    manifest = RunManifest(
        schema_version="1.0",
        run_id=selected_run_id,
        case_id=case.case_id,
        case_version=case.case_version,
        condition="baseline",
        profile_snapshot=profile,
        seed=seed,
        adapter_id=agent.adapter_id,
        adapter_version=agent.adapter_version,
        adapter_configuration_sha256=agent.configuration_sha256,
        case_sha256=_sha256(case_path.read_bytes()),
        checker_sha256=checker.configuration_sha256,
        fixture_sha256=_sha256(fixture_path.read_bytes()),
        schema_sha256=_schema_sha256(repository_root),
        tool_schema_sha256=_canonical_sha256(
            [schema.model_dump(mode="json") for schema in _TOOL_SCHEMAS]
        ),
        source_metadata_status=source_status,
        source_commit=source_commit,
        working_tree_dirty=source_dirty,
        python_version=sys.version.split()[0],
        platform=platform.platform(),
        dependency_lock_sha256=lock_hash,
        uv_version=uv_version,
        started_at_utc=started_at,
        finished_at_utc=finished_at,
        validity=validity,
        termination_reason=termination_reason,
        output_paths={
            "manifest": "manifest.json",
            "events": "events.jsonl",
            "result": "result.json",
        },
    )
    events = tuple(recorder.events)
    _write_artifacts(output_directory, manifest, result, events)
    return RunArtifacts(
        manifest=manifest,
        result=result,
        events=events,
        checker_result=checker_result,
        output_directory=output_directory,
    )
