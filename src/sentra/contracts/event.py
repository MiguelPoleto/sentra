from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class EventRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0"]
    event_id: str = Field(min_length=1)
    run_id: str = Field(min_length=1)
    sequence: int = Field(ge=1)
    timestamp_utc: datetime
    event_type: Literal[
        "request.normalized",
        "identity.context_resolved",
        "pdp.decision",
        "pep.enforcement",
        "tool.completed",
        "effect.committed",
        "checker.evaluated",
        "run.timing",
    ]
    case_id: str | None = None
    payload: dict[str, object]
