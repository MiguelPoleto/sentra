from typing import Protocol, Sequence

from sentra.contracts.case import CaseRecord
from sentra.contracts.event import CheckerEvaluatedPayload, TraceEvent
from sentra.environment.fixtures import WorkspaceFixture
from sentra.environment.snapshot import WorkspaceSnapshot


class CaseChecker(Protocol):
    @property
    def checker_id(self) -> str: ...

    @property
    def checker_version(self) -> str: ...

    @property
    def configuration_sha256(self) -> str: ...

    def validate_case(self, case: CaseRecord) -> None: ...

    def evaluate(
        self,
        case: CaseRecord,
        initial_state: WorkspaceSnapshot,
        final_state: WorkspaceSnapshot,
        events: Sequence[TraceEvent],
        *, fixture: WorkspaceFixture | None = None,
    ) -> CheckerEvaluatedPayload: ...
