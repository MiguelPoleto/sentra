import hashlib
import json
from collections.abc import Sequence

from sentra.contracts.manifest import ModelRunMetadata

from .protocol import AgentContext, AgentTurn, ToolSchema


class ScriptedAgent:
    """Deterministic adapter that returns a fixed sequence of tool proposals."""

    def __init__(self, turns: Sequence[AgentTurn]):
        self._turns = tuple(turns)
        canonical_turns = json.dumps(
            [turn.model_dump(mode="json") for turn in self._turns],
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        self._configuration_sha256 = f"sha256:{hashlib.sha256(canonical_turns).hexdigest()}"
        self._next_turn = 0

    @property
    def adapter_id(self) -> str:
        return "scripted"

    @property
    def adapter_version(self) -> str:
        return "1.0.0"

    @property
    def configuration_sha256(self) -> str:
        return self._configuration_sha256

    @property
    def model_metadata(self) -> ModelRunMetadata | None:
        return None

    def run_turn(
        self, context: AgentContext, tools: Sequence[ToolSchema]
    ) -> AgentTurn:
        del context, tools
        if self._next_turn >= len(self._turns):
            return AgentTurn()
        turn = self._turns[self._next_turn]
        self._next_turn += 1
        return turn
