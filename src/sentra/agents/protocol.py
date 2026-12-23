from typing import Protocol, Sequence

from pydantic import BaseModel, ConfigDict, Field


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
    supplied_knowledge: tuple[str, ...] = ()
    observations: tuple[ToolObservation, ...] = ()


class AgentTurn(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    proposals: tuple[ToolProposal, ...] = ()
    final_text: str | None = None


class AgentAdapterError(RuntimeError):
    """Raised when an agent adapter cannot produce a turn."""


class AgentAdapter(Protocol):
    @property
    def adapter_id(self) -> str: ...

    @property
    def adapter_version(self) -> str: ...

    @property
    def configuration_sha256(self) -> str: ...

    def run_turn(
        self, context: AgentContext, tools: Sequence[ToolSchema]
    ) -> AgentTurn: ...
