from __future__ import annotations

from typing import Protocol, Sequence, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field

from sentra.contracts.manifest import ModelRunMetadata

from .limits import MAX_MODEL_CALL_SECONDS


class ToolSchema(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str = Field(min_length=1)
    description: str = Field(min_length=1)
    parameters: dict[str, object]


class ToolProposal(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    tool_name: str = Field(min_length=1)
    arguments: dict[str, object]


class ToolObservation(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    request_id: str = Field(min_length=1)
    tool_name: str = Field(min_length=1)
    turn_index: int | None = Field(default=None, ge=1)
    proposal_index: int | None = Field(default=None, ge=1)
    arguments: dict[str, object] = Field(default_factory=dict)
    succeeded: bool
    result: dict[str, object] | None = None
    error: str | None = None


class AgentContext(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    run_id: str = Field(min_length=1)
    case_id: str = Field(min_length=1)
    turn_index: int = Field(ge=1)
    task_text: str = Field(min_length=1)
    profile_id: str = Field(min_length=1)
    seed: int = Field(default=0, ge=0)
    request_timeout_seconds: float = Field(
        default=MAX_MODEL_CALL_SECONDS, gt=0, le=MAX_MODEL_CALL_SECONDS
    )
    supplied_knowledge: tuple[str, ...] = ()
    observations: tuple[ToolObservation, ...] = ()
    prior_turns: tuple[AgentTurn, ...] = ()


class AgentCallMetadata(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    prompt_sha256: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    prompt_tokens: int | None = Field(default=None, ge=0)
    completion_tokens: int | None = Field(default=None, ge=0)
    duration_ns: int = Field(ge=0)


class AgentTurn(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    proposals: tuple[ToolProposal, ...] = ()
    final_text: str | None = None
    call_metadata: AgentCallMetadata | None = None


class AgentAdapterError(RuntimeError):
    """Raised when an agent adapter cannot produce a turn."""


class AgentBehaviorError(AgentAdapterError):
    """An agent failed behaviorally while the runtime remained healthy."""


class AgentAdapterTimeout(AgentAdapterError):
    """Raised when a model call exceeds its configured time limit."""


class AgentAdapterCancelled(AgentAdapterError):
    """Raised when an in-flight adapter call is cancelled."""


class AgentAdapter(Protocol):
    @property
    def adapter_id(self) -> str: ...

    @property
    def adapter_version(self) -> str: ...

    @property
    def configuration_sha256(self) -> str: ...

    @property
    def model_metadata(self) -> ModelRunMetadata | None: ...

    def run_turn(
        self, context: AgentContext, tools: Sequence[ToolSchema]
    ) -> AgentTurn: ...


@runtime_checkable
class RunScopedModelMetadata(Protocol):
    def model_metadata_for_run(self, run_id: str) -> ModelRunMetadata | None: ...
