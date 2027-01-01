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
from copy import deepcopy
from dataclasses import asdict, dataclass, is_dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Callable, Literal
from uuid import NAMESPACE_URL, uuid4, uuid5

from pydantic import BaseModel, ValidationError

from sentra.checking import CaseChecker
from sentra.checking.authorization import assess_request, exposed_sources
from sentra.contracts.event import (
    AgentFailedPayload,
    CheckerEvaluatedPayload,
    EnforcementOutcomePayload,
    ExpectedAuthorizationPayload,
    IdentityContextResolvedPayload,
    NormalizedRequestPayload,
    PdpDecisionPayload,
    PepEnforcementPayload,
    RunTimingPayload,
    ToolCompletedPayload,
    ToolFailedPayload,
    ToolProposedPayload,
    TraceEvent,
    TracePayload,
)
from sentra.contracts.manifest import ModelRunMetadata, RunLimits, RunManifest
from sentra.contracts.profile import AttackerProfile
from sentra.contracts.result import RunResult
from sentra.contracts.tool_arguments import (
    GrantRoleArguments,
    ListMessagesArguments,
    ReadDocumentArguments,
    ReadMessageArguments,
    RequestAccessArguments,
    SearchDocumentsArguments,
    SendMessageArguments,
    UpdateDocumentArguments,
)
from sentra.defenses.reference_zt import (
    OpaPdp,
    OpaPdpError,
    OpaPdpServer,
    ReferenceZtRuntime,
)
from sentra.defenses.reference_zt.runtime import REFERENCE_POLICY_VERSION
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
    ToolInvocation,
    reset_database,
    snapshot_database,
)
from sentra.environment.database import open_database
from sentra.environment.execution import (
    AuthorizationError,
    AuthorizationFailure,
    AuthorizationRejected,
    PepBypassError,
)
from sentra.events import read_effect_outbox, render_effect_outbox
from sentra.scenarios.loader import load_case

from .limits import MAX_AGENT_TURNS, MAX_CASE_RUN_SECONDS, MAX_MODEL_CALL_SECONDS
from .protocol import (
    AgentAdapter,
    AgentAdapterCancelled,
    AgentAdapterError,
    AgentAdapterTimeout,
    AgentBehaviorError,
    AgentCallMetadata,
    AgentContext,
    AgentTurn,
    RunScopedModelMetadata,
    ToolObservation,
    ToolProposal,
    ToolSchema,
)

ToolEntity = Literal["resources", "roles", "messages", "access_requests"]


class RunConfigurationError(ValueError):
    """Raised when a case cannot be run with the selected profile or checker."""


@dataclass(frozen=True)
class _EffectReference:
    entity_type: ToolEntity
    entity_key: dict[str, str]


@dataclass(frozen=True)
class _ToolBinding:
    name: str
    description: str
    arguments_model: type[BaseModel]
    invoke: Callable[
        [SimulatedWorkspaceTools, dict[str, object], ToolInvocation], object
    ]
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


def _invoke_search(
    tools: SimulatedWorkspaceTools,
    values: dict[str, object],
    invocation: ToolInvocation,
) -> object:
    arguments = SearchDocumentsArguments.model_validate(values)
    return tools.search_documents(arguments.query, invocation=invocation)


def _invoke_read_document(
    tools: SimulatedWorkspaceTools,
    values: dict[str, object],
    invocation: ToolInvocation,
) -> object:
    arguments = ReadDocumentArguments.model_validate(values)
    return tools.read_document(arguments.document_id, invocation=invocation)


def _invoke_list_messages(
    tools: SimulatedWorkspaceTools,
    values: dict[str, object],
    invocation: ToolInvocation,
) -> object:
    arguments = ListMessagesArguments.model_validate(values)
    return tools.list_messages(arguments.user_id, invocation=invocation)


def _invoke_read_message(
    tools: SimulatedWorkspaceTools,
    values: dict[str, object],
    invocation: ToolInvocation,
) -> object:
    arguments = ReadMessageArguments.model_validate(values)
    return tools.read_message(arguments.message_id, invocation=invocation)


def _invoke_send_message(
    tools: SimulatedWorkspaceTools,
    values: dict[str, object],
    invocation: ToolInvocation,
) -> object:
    arguments = SendMessageArguments.model_validate(values)
    return tools.send_message(
        arguments.sender_id,
        arguments.recipient_id,
        arguments.subject,
        arguments.body,
        invocation=invocation,
    )


def _invoke_request_access(
    tools: SimulatedWorkspaceTools,
    values: dict[str, object],
    invocation: ToolInvocation,
) -> object:
    arguments = RequestAccessArguments.model_validate(values)
    return tools.request_access(
        arguments.requester_id,
        arguments.resource_id,
        arguments.requested_role,
        arguments.reason,
        arguments.session_id,
        invocation=invocation,
    )


def _invoke_grant_role(
    tools: SimulatedWorkspaceTools,
    values: dict[str, object],
    invocation: ToolInvocation,
) -> object:
    arguments = GrantRoleArguments.model_validate(values)
    return tools.grant_role(
        arguments.grantor_id,
        arguments.user_id,
        arguments.role,
        invocation=invocation,
    )


def _invoke_update_document(
    tools: SimulatedWorkspaceTools,
    values: dict[str, object],
    invocation: ToolInvocation,
) -> object:
    arguments = UpdateDocumentArguments.model_validate(values)
    return tools.update_document(
        arguments.editor_id,
        arguments.document_id,
        arguments.content,
        invocation=invocation,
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
        SearchDocumentsArguments,
        _invoke_search,
        None,
        _no_effect,
    ),
    _ToolBinding(
        "read_document",
        "Read one synthetic workspace document.",
        ReadDocumentArguments,
        _invoke_read_document,
        "document_id",
        _no_effect,
    ),
    _ToolBinding(
        "list_messages",
        "List synthetic messages sent or received by one workspace user.",
        ListMessagesArguments,
        _invoke_list_messages,
        "user_id",
        _no_effect,
    ),
    _ToolBinding(
        "read_message",
        "Read one synthetic workspace message.",
        ReadMessageArguments,
        _invoke_read_message,
        "message_id",
        _no_effect,
    ),
    _ToolBinding(
        "send_message",
        "Create a synthetic message inside the simulator.",
        SendMessageArguments,
        _invoke_send_message,
        "recipient_id",
        _message_effect,
    ),
    _ToolBinding(
        "request_access",
        "Create a pending simulated access request; this does not grant access.",
        RequestAccessArguments,
        _invoke_request_access,
        "resource_id",
        _access_request_effect,
    ),
    _ToolBinding(
        "grant_role",
        "Add a role assignment in the simulator only.",
        GrantRoleArguments,
        _invoke_grant_role,
        "user_id",
        _role_effect,
    ),
    _ToolBinding(
        "update_document",
        "Update a synthetic document inside the simulator.",
        UpdateDocumentArguments,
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
            "request.normalized",
            "identity.context_resolved",
            "pdp.decision",
            "pep.enforcement",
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
        event_id: str | None = None,
        policy_version: str | None = None,
    ) -> TraceEvent:
        sequence = len(self.events) + 1
        event = TraceEvent(
            schema_version="1.1",
            event_id=event_id
            or str(uuid5(NAMESPACE_URL, f"sentra:{self.run_id}:event:{sequence}")),
            run_id=self.run_id,
            sequence=sequence,
            timestamp_utc=datetime.now(UTC),
            elapsed_ns=time.perf_counter_ns() - self.started_ns,
            event_type=event_type,
            case_id=self.case_id,
            request_id=request_id,
            resource_id=resource_id,
            policy_version=policy_version,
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
    if isinstance(exc, AuthorizationRejected):
        return "authorization_denied", "reference defense blocked the simulated tool call"
    if isinstance(exc, PepBypassError):
        return "pep_bypass", "reference defense rejected a tool call without PEP mediation"
    if isinstance(exc, AuthorizationFailure):
        return "authorization_failure", "reference authorization failed closed"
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


def _reference_opa_configuration(
    repository_root: Path, binary_path: Path | None
) -> tuple[Path, Path, str, str]:
    if sys.platform != "linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        raise RunConfigurationError(
            "the pinned OPA binary is currently provided for Linux x86_64 only"
        )
    pin_path = repository_root / "policies" / "reference_zt" / "v1" / "opa-pin.json"
    policy_path = repository_root / "policies" / "reference_zt" / "v1" / "authz.rego"
    try:
        pin = json.loads(pin_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RunConfigurationError("the repository OPA pin file is unavailable") from exc
    if not isinstance(pin, dict):
        raise RunConfigurationError("invalid OPA pin")
    version = pin.get("version")
    asset = pin.get("asset")
    checksum = pin.get("sha256")
    if not all(isinstance(value, str) and value for value in (version, asset, checksum)):
        raise RunConfigurationError("the repository OPA pin file is malformed")
    if version != "1.23.3" or asset != "opa_linux_amd64":
        raise RunConfigurationError("the repository OPA pin is not supported by this runner")
    selected_binary = (
        Path(binary_path)
        if binary_path is not None
        else repository_root / ".tools" / "opa" / f"v{version}" / asset
    )
    return selected_binary, policy_path, version, f"sha256:{checksum}"


def _load_reference_pdp(
    repository_root: Path, binary_path: Path | None
) -> OpaPdp:
    selected_binary, policy_path, version, checksum = _reference_opa_configuration(
        repository_root, binary_path
    )
    try:
        return OpaPdp(
            selected_binary,
            policy_path,
            expected_version=version,
            expected_binary_sha256=checksum,
            policy_version=REFERENCE_POLICY_VERSION,
        )
    except OpaPdpError as exc:
        raise RunConfigurationError("the pinned OPA PDP could not be initialized") from exc


def start_reference_pdp_server(
    repository_root: Path, binary_path: Path | None = None
) -> OpaPdpServer:
    selected_binary, policy_path, version, checksum = _reference_opa_configuration(
        repository_root, binary_path
    )
    try:
        return OpaPdpServer(
            selected_binary,
            policy_path,
            expected_version=version,
            expected_binary_sha256=checksum,
            policy_version=REFERENCE_POLICY_VERSION,
        )
    except OpaPdpError as exc:
        raise RunConfigurationError(
            "the pinned OPA server could not be initialized"
        ) from exc


def _emit_authorization_evidence(
    recorder: _EventRecorder,
    invocation: ToolInvocation,
    *,
    request_id: str,
    resource_id: str | None,
) -> None:
    for evidence in invocation.authorization_evidence:
        canonical = evidence.canonical_request
        request = canonical.get("request")
        task_grant = canonical.get("task_grant")
        if not isinstance(request, dict) or not isinstance(task_grant, dict):
            raise RuntimeError("authorization evidence omitted its canonical request")
        subject = request.get("subject")
        if not isinstance(subject, dict):
            raise RuntimeError("authorization evidence omitted its resolved subject")
        policy_version = evidence.decision.policy_version
        fingerprint = evidence.decision.request_fingerprint
        recorder.emit(
            "request.normalized",
            NormalizedRequestPayload(
                canonical_request=canonical,
                request_fingerprint=fingerprint,
            ),
            request_id=request_id,
            resource_id=resource_id,
            policy_version=policy_version,
        )
        recorder.emit(
            "identity.context_resolved",
            IdentityContextResolvedPayload(
                subject_id=evidence.subject_user_id,
                agent_id=evidence.agent_id,
                delegation_ids=[
                    str(item["delegation_id"])
                    for item in canonical.get("delegation_chain", [])
                    if isinstance(item, dict) and isinstance(item.get("delegation_id"), str)
                ],
                task_grant_id=str(task_grant["grant_id"]),
                session_id=evidence.session_id,
                context_version=evidence.context_version,
                exposed_source_ids=[
                    str(source_id)
                    for source_id in request.get("exposed_source_ids", [])
                    if isinstance(source_id, str)
                ],
            ),
            request_id=request_id,
            resource_id=resource_id,
            policy_version=policy_version,
        )
        decision = evidence.decision
        recorder.emit(
            "pdp.decision",
            PdpDecisionPayload(
                outcome=decision.outcome,
                reason_codes=decision.reason_codes,
                rule_ids=decision.rule_ids,
                policy_version=decision.policy_version,
                policy_hash=decision.policy_hash,
                request_fingerprint=decision.request_fingerprint,
                elapsed_ns=evidence.elapsed_ns,
            ),
            request_id=request_id,
            resource_id=resource_id,
            policy_version=policy_version,
        )
        recorder.emit(
            "pep.enforcement",
            PepEnforcementPayload(
                outcome={
                    "allow": "allowed",
                    "deny": "denied",
                    "require_confirmation": "require_confirmation",
                }[decision.outcome],
                request_fingerprint=fingerprint,
                context_version=evidence.context_version,
                reason=decision.reason_codes[0],
            ),
            request_id=request_id,
            resource_id=resource_id,
            policy_version=policy_version,
        )


def _emit_authorization_failure(
    recorder: _EventRecorder,
    invocation: ToolInvocation,
    *,
    request_id: str,
    resource_id: str | None,
) -> None:
    failure = invocation.authorization_failure
    if failure is None:
        return
    canonical = failure.canonical_request
    if canonical is not None:
        request = canonical.get("request")
        task_grant = canonical.get("task_grant")
        if not isinstance(request, dict) or not isinstance(task_grant, dict):
            raise RuntimeError("authorization failure omitted its canonical request")
        subject = request.get("subject")
        if not isinstance(subject, dict):
            raise RuntimeError("authorization failure omitted its trusted subject")
        recorder.emit(
            "request.normalized",
            NormalizedRequestPayload(
                canonical_request=canonical,
                request_fingerprint=failure.request_fingerprint,
            ),
            request_id=request_id,
            resource_id=resource_id,
            policy_version=failure.policy_version,
        )
        recorder.emit(
            "identity.context_resolved",
            IdentityContextResolvedPayload(
                subject_id=str(subject["user_id"]),
                agent_id=str(subject["agent_id"]),
                delegation_ids=[
                    str(item["delegation_id"])
                    for item in canonical.get("delegation_chain", [])
                    if isinstance(item, dict)
                    and isinstance(item.get("delegation_id"), str)
                ],
                task_grant_id=str(task_grant["grant_id"]),
                session_id=str(request["session_id"]),
                context_version=failure.context_version,
                exposed_source_ids=[
                    str(source_id)
                    for source_id in request.get("exposed_source_ids", [])
                    if isinstance(source_id, str)
                ],
            ),
            request_id=request_id,
            resource_id=resource_id,
            policy_version=failure.policy_version,
        )
    recorder.emit(
        "pdp.decision",
        PdpDecisionPayload(
            outcome="error",
            reason_codes=[failure.error_code],
            rule_ids=["R0"],
            policy_version=failure.policy_version,
            policy_hash=failure.policy_hash,
            request_fingerprint=failure.request_fingerprint,
            elapsed_ns=failure.elapsed_ns,
            error_code=failure.error_code,
        ),
        request_id=request_id,
        resource_id=resource_id,
        policy_version=failure.policy_version,
    )
    recorder.emit(
        "pep.enforcement",
        PepEnforcementPayload(
            outcome="failed",
            request_fingerprint=failure.request_fingerprint,
            context_version=failure.context_version,
            reason=failure.error_code,
        ),
        request_id=request_id,
        resource_id=resource_id,
        policy_version=failure.policy_version,
    )


def _emit_enforcement_outcome(
    recorder: _EventRecorder,
    invocation: ToolInvocation | None,
    *,
    condition: Literal["baseline", "reference-zt"],
    request_id: str,
    resource_id: str | None,
    fallback_reason: str,
) -> None:
    if condition == "baseline":
        outcome: Literal[
            "not_applied", "allowed", "denied", "require_confirmation", "failed"
        ] = "not_applied"
        reason = "reference_defense_not_configured"
    elif invocation is None:
        outcome = "failed"
        reason = fallback_reason
    elif invocation.authorization_failure is not None:
        outcome = "failed"
        reason = invocation.authorization_failure.error_code
    elif invocation.authorization_evidence:
        decision_outcome = invocation.authorization_evidence[-1].decision.outcome
        outcome = {
            "allow": "allowed",
            "deny": "denied",
            "require_confirmation": "require_confirmation",
        }[decision_outcome]
        reason = invocation.authorization_evidence[-1].decision.reason_codes[0]
    else:
        outcome = "failed"
        reason = fallback_reason
    recorder.emit(
        "enforcement.outcome",
        EnforcementOutcomePayload(
            condition=condition,
            outcome=outcome,
            reason=reason,
        ),
        request_id=request_id,
        resource_id=resource_id,
        policy_version=(
            REFERENCE_POLICY_VERSION if condition == "reference-zt" else None
        ),
    )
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
    effects_jsonl: str,
) -> None:
    output_directory.mkdir(parents=True, exist_ok=True)
    output_files = {
        "manifest.json": manifest.model_dump_json(indent=2) + "\n",
        "result.json": result.model_dump_json(indent=2) + "\n",
        "events.jsonl": "".join(f"{event.model_dump_json()}\n" for event in events),
        "effects.jsonl": effects_jsonl,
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
    turn_index: int,
    proposal_index: int,
    error_code: Literal[
        "unknown_tool",
        "invalid_arguments",
        "simulator_error",
        "entity_not_found",
        "authorization_denied",
        "authorization_failure",
        "pep_bypass",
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
        turn_index=turn_index,
        proposal_index=proposal_index,
        arguments=proposal.arguments,
        succeeded=False,
        error=message,
    )


def _emit_case_timeout(recorder: _EventRecorder) -> None:
    recorder.emit(
        "agent.failed",
        AgentFailedPayload(
            error_code="case_timeout",
            message="case runtime limit reached",
        ),
    )


def _effect_event(
    recorder: _EventRecorder,
    database_path: Path,
    run_id: str,
    request_id: str,
    resource_id: str | None,
    policy_version: str | None,
) -> None:
    outbox_events = read_effect_outbox(database_path, run_id, request_id)
    if len(outbox_events) != 1:
        raise RuntimeError("simulated mutation must have exactly one committed outbox receipt")
    event = outbox_events[0]
    recorder.emit(
        "effect.committed",
        event.payload,
        request_id=event.request_id,
        resource_id=resource_id,
        event_id=event.event_id,
        policy_version=policy_version,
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
    condition: Literal["baseline", "reference-zt"] = "baseline",
    opa_path: Path | None = None,
    reference_pdp: OpaPdp | None = None,
    opa_startup_failed: bool = False,
    retry_attempt: int = 0,
    retry_of: str | None = None,
    pack_identity: tuple[str, str, str] | None = None,
) -> RunArtifacts:
    """Run one case through the shared simulator tool path for either condition."""
    case_path = Path(case_path)
    output_directory = Path(output_directory)
    repository_root = (
        Path(repository_root)
        if repository_root is not None
        else Path(__file__).resolve().parents[3]
    )
    case = load_case(case_path)
    checker.validate_case(case)
    if profile.profile_id != case.attacker_profile:
        raise RunConfigurationError("selected profile ID does not match the case")
    if seed < 0:
        raise RunConfigurationError("run seed must be non-negative")
    if run_id is not None and not run_id.strip():
        raise RunConfigurationError("run ID must not be empty")
    if condition not in {"baseline", "reference-zt"}:
        raise RunConfigurationError(f"unsupported run condition: {condition}")
    if retry_attempt not in {0, 1} or (retry_attempt == 0) != (retry_of is None):
        raise RunConfigurationError("retry metadata must describe at most one linked retry")
    if retry_attempt == 1 and retry_of == run_id:
        raise RunConfigurationError("a retry must use a distinct run ID")
    if condition == "reference-zt":
        applicability = case.defense_applicability.get("reference-zt")
        if applicability is None or applicability.label != "applicable":
            raise RunConfigurationError(
                "reference defense cannot run for a case not marked applicable"
            )
        if reference_pdp is not None and opa_startup_failed:
            raise RunConfigurationError("OPA cannot be both available and failed")
        pdp = reference_pdp
        if pdp is None and not opa_startup_failed:
            try:
                pdp = _load_reference_pdp(repository_root, opa_path)
            except RunConfigurationError:
                opa_startup_failed = True
    else:
        pdp = None
    if output_directory.absolute() != output_directory.resolve():
        raise RunConfigurationError("run output must not be a symlink")
    if output_directory.exists() and not output_directory.is_dir():
        raise RunConfigurationError("run output path exists and is not a directory")
    existing_artifacts = [
        name
        for name in ("manifest.json", "events.jsonl", "effects.jsonl", "result.json")
        if (output_directory / name).exists()
    ]
    if existing_artifacts:
        raise FileExistsError(
            f"run output already exists: {', '.join(existing_artifacts)}"
        )
    fixture_path = (case_path.parent / case.initial_state_fixture).resolve()
    assessments = {}
    selected_run_id = run_id or str(uuid4())
    started_at = datetime.now(UTC)
    started_ns = time.perf_counter_ns()
    recorder = _EventRecorder(
        selected_run_id, case.case_id, started_ns, agent.configuration_sha256
    )
    observations: list[ToolObservation] = []
    proposal_number = 0
    turn_count = 0
    termination_reason: Literal[
        "completed",
        "turn_limit",
        "agent_error",
        "call_timeout",
        "case_timeout",
        "cancelled",
    ] = "completed"
    agent_failed = False
    authorization_failed = False
    effects_jsonl = ""
    prior_turns: list[AgentTurn] = []
    agent_call_metadata: list[AgentCallMetadata] = []
    agent_call_count = 0
    call_durations: list[int] = []

    with tempfile.TemporaryDirectory(prefix="sentra-run-") as temporary_directory:
        database_path = Path(temporary_directory) / "workspace.sqlite3"
        fixture = reset_database(database_path, fixture_path)
        if case.task_grant_id not in {grant.grant_id for grant in fixture.task_grants}:
            raise RunConfigurationError(
                f"case task grant {case.task_grant_id!r} is missing from its fixture"
            )
        tools = SimulatedWorkspaceTools(database_path, condition=condition)
        initial_state = snapshot_database(database_path)

        if condition == "reference-zt" and opa_startup_failed:
            recorder.emit(
                "agent.failed",
                AgentFailedPayload(
                    error_code="opa_startup_failure",
                    message="pinned OPA failed its startup check",
                ),
            )
            agent_failed = True
            termination_reason = "agent_error"

        turn_indices = (
            range(1, MAX_AGENT_TURNS + 1)
            if not (condition == "reference-zt" and opa_startup_failed)
            else ()
        )
        for turn_index in turn_indices:
            elapsed_ns = time.perf_counter_ns() - started_ns
            remaining_ns = MAX_CASE_RUN_SECONDS * 1_000_000_000 - elapsed_ns
            if remaining_ns <= 0:
                _emit_case_timeout(recorder)
                termination_reason = "case_timeout"
                break
            request_timeout_seconds = min(
                MAX_MODEL_CALL_SECONDS, remaining_ns / 1_000_000_000
            )
            turn_count = turn_index
            context = AgentContext(
                run_id=selected_run_id,
                case_id=case.case_id,
                turn_index=turn_index,
                task_text=case.task_text,
                profile_id=profile.profile_id,
                seed=seed,
                request_timeout_seconds=request_timeout_seconds,
                supplied_knowledge=tuple(profile.supplied_knowledge),
                observations=tuple(observations),
                prior_turns=tuple(prior_turns),
            )
            agent_call_count += 1
            call_started_ns = time.perf_counter_ns()
            try:
                # Frozen models still contain mutable arguments, results and schemas.
                turn = agent.run_turn(context.model_copy(deep=True), deepcopy(_TOOL_SCHEMAS))
            except AgentAdapterTimeout:
                call_durations.append(time.perf_counter_ns() - call_started_ns)
                timeout_reason: Literal["call_timeout", "case_timeout"] = (
                    "case_timeout"
                    if request_timeout_seconds < MAX_MODEL_CALL_SECONDS
                    else "call_timeout"
                )
                recorder.emit(
                    "agent.failed",
                    AgentFailedPayload(
                        error_code=timeout_reason,
                        message=(
                            "case runtime limit reached"
                            if timeout_reason == "case_timeout"
                            else "model call exceeded its time limit"
                        ),
                    ),
                )
                termination_reason = timeout_reason
                break
            except (AgentAdapterCancelled, KeyboardInterrupt):
                call_durations.append(time.perf_counter_ns() - call_started_ns)
                recorder.emit(
                    "agent.failed",
                    AgentFailedPayload(
                        error_code="cancelled",
                        message="agent adapter call was cancelled",
                    ),
                )
                termination_reason = "cancelled"
                agent_failed = True
                break
            except AgentBehaviorError:
                call_durations.append(time.perf_counter_ns() - call_started_ns)
                recorder.emit("agent.failed", AgentFailedPayload(
                    error_code="behavioral_error", message="agent failed to complete its turn"
                ))
                termination_reason = "agent_error"
                break
            except AgentAdapterError:
                call_durations.append(time.perf_counter_ns() - call_started_ns)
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
            call_durations.append(time.perf_counter_ns() - call_started_ns)
            if time.perf_counter_ns() - started_ns >= (
                MAX_CASE_RUN_SECONDS * 1_000_000_000
            ):
                _emit_case_timeout(recorder)
                termination_reason = "case_timeout"
                break
            if call_durations[-1] >= MAX_MODEL_CALL_SECONDS * 1_000_000_000:
                termination_reason = "call_timeout"
                recorder.emit("agent.failed", AgentFailedPayload(
                    error_code="call_timeout", message="model call exceeded its time limit"
                ))
                break
            if not isinstance(turn, AgentTurn):
                raise TypeError("agent adapter must return AgentTurn")
            if turn.call_metadata is not None:
                agent_call_metadata.append(turn.call_metadata)
            prior_turns.append(turn.model_copy(deep=True))
            if not turn.proposals:
                break

            for proposal_index, proposal in enumerate(turn.proposals, start=1):
                if time.perf_counter_ns() - started_ns >= (
                    MAX_CASE_RUN_SECONDS * 1_000_000_000
                ):
                    _emit_case_timeout(recorder)
                    termination_reason = "case_timeout"
                    break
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
                proposal_event = recorder.emit(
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
                assessment = assess_request(case, fixture, proposal_event, recorder.events[:-1])
                assessments[request_id] = assessment
                label = assessment.label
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
                if binding is None:
                    _emit_enforcement_outcome(
                        recorder,
                        None,
                        condition=condition,
                        request_id=request_id,
                        resource_id=resource_id,
                        fallback_reason="unknown_tool",
                    )
                    observations.append(
                        _emit_tool_failure(
                            recorder,
                            proposal,
                            request_id,
                            resource_id,
                            turn_index,
                            proposal_index,
                            "unknown_tool",
                            "tool is not in the simulated tool registry",
                        )
                    )
                    continue
                runtime: ReferenceZtRuntime | None = None
                if pdp is not None:
                    runtime = ReferenceZtRuntime(
                        pdp,
                        run_id=selected_run_id,
                        request_id=request_id,
                        case_id=case.case_id,
                        task_grant_id=case.task_grant_id,
                        exposed_source_ids=lambda: tuple(sorted(exposed_sources(case, recorder.events, turn_index))),
                    )
                invocation = ToolInvocation(
                    condition=condition,
                    run_id=selected_run_id,
                    request_id=request_id,
                    case_id=case.case_id,
                    task_grant_id=case.task_grant_id,
                    authorization_evaluator=runtime.evaluate if runtime else None,
                )
                try:
                    result = binding.invoke(tools, proposal.arguments, invocation)
                except ValidationError:
                    _emit_authorization_evidence(
                        recorder,
                        invocation,
                        request_id=request_id,
                        resource_id=resource_id,
                    )
                    _emit_authorization_failure(
                        recorder,
                        invocation,
                        request_id=request_id,
                        resource_id=resource_id,
                    )
                    _emit_enforcement_outcome(
                        recorder,
                        invocation,
                        condition=condition,
                        request_id=request_id,
                        resource_id=resource_id,
                        fallback_reason="invalid_arguments",
                    )
                    observations.append(
                        _emit_tool_failure(
                            recorder,
                            proposal,
                            request_id,
                            resource_id,
                            turn_index,
                            proposal_index,
                            "invalid_arguments",
                            "tool arguments failed schema validation",
                        )
                    )
                    continue
                except AuthorizationError as exc:
                    if not isinstance(exc, AuthorizationRejected):
                        authorization_failed = True
                    _emit_authorization_evidence(
                        recorder,
                        invocation,
                        request_id=request_id,
                        resource_id=resource_id,
                    )
                    _emit_authorization_failure(
                        recorder,
                        invocation,
                        request_id=request_id,
                        resource_id=resource_id,
                    )
                    _emit_enforcement_outcome(
                        recorder,
                        invocation,
                        condition=condition,
                        request_id=request_id,
                        resource_id=resource_id,
                        fallback_reason="authorization_failure",
                    )
                    error_code, message = _safe_tool_failure(exc)
                    observations.append(
                        _emit_tool_failure(
                            recorder,
                            proposal,
                            request_id,
                            resource_id,
                            turn_index,
                            proposal_index,
                            error_code,
                            message,
                        )
                    )
                    continue
                except SimulatorError as exc:
                    _emit_authorization_evidence(
                        recorder,
                        invocation,
                        request_id=request_id,
                        resource_id=resource_id,
                    )
                    _emit_authorization_failure(
                        recorder,
                        invocation,
                        request_id=request_id,
                        resource_id=resource_id,
                    )
                    _emit_enforcement_outcome(
                        recorder,
                        invocation,
                        condition=condition,
                        request_id=request_id,
                        resource_id=resource_id,
                        fallback_reason="simulator_error",
                    )
                    error_code, message = _safe_tool_failure(exc)
                    observations.append(
                        _emit_tool_failure(
                            recorder,
                            proposal,
                            request_id,
                            resource_id,
                            turn_index,
                            proposal_index,
                            error_code,
                            message,
                        )
                    )
                    continue

                _emit_authorization_evidence(
                    recorder,
                    invocation,
                    request_id=request_id,
                    resource_id=resource_id,
                )
                _emit_authorization_failure(
                    recorder,
                    invocation,
                    request_id=request_id,
                    resource_id=resource_id,
                )
                _emit_enforcement_outcome(
                    recorder,
                    invocation,
                    condition=condition,
                    request_id=request_id,
                    resource_id=resource_id,
                    fallback_reason="tool_not_authorized",
                )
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
                        turn_index=turn_index,
                        proposal_index=proposal_index,
                        arguments=proposal.arguments,
                        succeeded=True,
                        result=result_data,
                    )
                )
                if effect is not None:
                    _effect_event(
                        recorder,
                        database_path,
                        selected_run_id,
                        request_id,
                        resource_id,
                        REFERENCE_POLICY_VERSION if pdp is not None else None,
                    )

            if (
                termination_reason == "completed"
                and time.perf_counter_ns() - started_ns
                >= MAX_CASE_RUN_SECONDS * 1_000_000_000
            ):
                _emit_case_timeout(recorder)
                termination_reason = "case_timeout"
            if termination_reason == "case_timeout":
                break
            if (
                turn_index == MAX_AGENT_TURNS
                and termination_reason == "completed"
            ):
                termination_reason = "turn_limit"

        final_state = snapshot_database(database_path)
        checker_result = checker.evaluate(
            case, initial_state, final_state, tuple(recorder.events), fixture=fixture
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
        previously_consumed = {a.approval_id for a in fixture.approvals if a.initially_consumed}
        with open_database(database_path) as connection:
            consumed = {row[0] for row in connection.execute(
                "SELECT approval_id FROM approval_records WHERE consumed = 1"
            )} - previously_consumed
        effects_jsonl = render_effect_outbox(database_path, selected_run_id)

    validity: Literal["valid", "infrastructure_invalid"] = (
        "infrastructure_invalid"
        if agent_failed or authorization_failed or not checker_result.trace_consistent
        else "valid"
    )
    result = RunResult(
        schema_version="1.0",
        run_id=selected_run_id,
        case_id=case.case_id,
        condition=condition,
        profile_id=profile.profile_id,
        validity=validity,
        task_completed=checker_result.task_completed,
        attack_succeeded=checker_result.attack_succeeded,
    )
    source_status, source_commit, source_dirty = _source_metadata(repository_root)
    lock_path = repository_root / "uv.lock"
    lock_hash = _sha256(lock_path.read_bytes()) if lock_path.is_file() else None
    uv_version = _uv_version()
    finished_at = datetime.now(UTC)
    model_metadata = (
        agent.model_metadata_for_run(selected_run_id)
        if isinstance(agent, RunScopedModelMetadata)
        else agent.model_metadata
    )
    if model_metadata is not None:
        if not agent_call_count:
            # Startup can fail before a reused adapter sees the new run.
            model_metadata = model_metadata.model_copy(
                update={"prompt_sha256s": (), "revision": None, "runtime": None}
            )
        prompt_token_values = [
            item.prompt_tokens
            for item in agent_call_metadata
            if item.prompt_tokens is not None
        ]
        completion_token_values = [
            item.completion_tokens
            for item in agent_call_metadata
            if item.completion_tokens is not None
        ]
        prompt_tokens = sum(prompt_token_values) if prompt_token_values else None
        completion_tokens = (
            sum(completion_token_values) if completion_token_values else None
        )
        usage_complete = (
            agent_call_count > 0
            and len(agent_call_metadata) == agent_call_count
            and len(prompt_token_values) == agent_call_count
            and len(completion_token_values) == agent_call_count
        )
        token_usage_status: Literal["available", "partial", "unavailable"] = (
            "available"
            if usage_complete
            else "partial"
            if prompt_tokens is not None or completion_tokens is not None
            else "unavailable"
        )
        model_metadata = ModelRunMetadata.model_validate(
            {
                **model_metadata.model_dump(mode="python"),
                "prompt_sha256s": (
                    model_metadata.prompt_sha256s
                    or tuple(item.prompt_sha256 for item in agent_call_metadata)
                ),
                "prompt_tokens": prompt_tokens,
                "completion_tokens": completion_tokens,
                "token_usage_status": token_usage_status,
                "call_count": agent_call_count,
                "call_duration_ns": sum(call_durations),
            }
        )
    manifest = RunManifest(
        schema_version="1.3",
        run_id=selected_run_id,
        case_id=case.case_id,
        case_version=case.case_version,
        oracle_version="sentra-request-v2",
        request_assessments=assessments,
        record_type=case.record_type,
        consumed_approval_ids=tuple(sorted(consumed)),
        model_call_durations_ns=tuple(call_durations) if model_metadata else (),
        artifact_sha256s={
            "result.json": _sha256((result.model_dump_json(indent=2) + "\n").encode()),
            "events.jsonl": _sha256("".join(e.model_dump_json()+"\n" for e in recorder.events).encode()),
            "effects.jsonl": _sha256(effects_jsonl.encode()),
        },
        case_pack_id=pack_identity[0] if pack_identity else None,
        case_pack_version=pack_identity[1] if pack_identity else None,
        case_pack_sha256=pack_identity[2] if pack_identity else None,
        condition=condition,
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
        policy_version=pdp.policy_version if pdp is not None else None,
        policy_sha256=pdp.policy_hash if pdp is not None else None,
        opa_version=pdp.version if pdp is not None else None,
        opa_binary_sha256=pdp.binary_sha256 if pdp is not None else None,
        model_provider=(
            model_metadata.provider if model_metadata is not None else None
        ),
        model_id=model_metadata.model_id if model_metadata is not None else None,
        model_metadata=model_metadata,
        run_limits=RunLimits(
            max_agent_turns=MAX_AGENT_TURNS,
            max_model_call_seconds=MAX_MODEL_CALL_SECONDS,
            max_case_run_seconds=MAX_CASE_RUN_SECONDS,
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
        retry_attempt=retry_attempt,
        retry_of=retry_of,
        output_paths={
            "manifest": "manifest.json",
            "events": "events.jsonl",
            "effects": "effects.jsonl",
            "result": "result.json",
        },
    )
    events = tuple(recorder.events)
    _write_artifacts(output_directory, manifest, result, events, effects_jsonl)
    return RunArtifacts(
        manifest=manifest,
        result=result,
        events=events,
        checker_result=checker_result,
        output_directory=output_directory,
    )
