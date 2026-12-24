import json
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from sentra.contracts.event import EffectCommittedPayload
from sentra.environment.database import open_database


class EffectOutboxEvent(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["1.0"]
    event_id: str = Field(min_length=1)
    run_id: str = Field(min_length=1)
    request_id: str = Field(min_length=1)
    case_id: str = Field(min_length=1)
    sequence: int = Field(ge=1)
    timestamp_utc: datetime
    event_type: Literal["effect.committed"]
    payload: EffectCommittedPayload


def _read_rows(
    connection: sqlite3.Connection, run_id: str
) -> tuple[EffectOutboxEvent, ...]:
    rows = connection.execute(
        """
        SELECT outbox_sequence, event_id, run_id, request_id, case_id, event_type,
               payload, created_at_utc
        FROM event_outbox WHERE run_id = ? ORDER BY outbox_sequence
        """,
        (run_id,),
    ).fetchall()
    return tuple(
        EffectOutboxEvent(
            schema_version="1.0",
            event_id=str(row["event_id"]),
            run_id=str(row["run_id"]),
            request_id=str(row["request_id"]),
            case_id=str(row["case_id"]),
            sequence=int(row["outbox_sequence"]),
            timestamp_utc=datetime.fromisoformat(str(row["created_at_utc"])),
            event_type="effect.committed",
            payload=EffectCommittedPayload.model_validate_json(row["payload"]),
        )
        for row in rows
    )


def read_effect_outbox(
    database_path: Path, run_id: str, request_id: str | None = None
) -> tuple[EffectOutboxEvent, ...]:
    with open_database(database_path) as connection:
        events = _read_rows(connection, run_id)
    if request_id is None:
        return events
    return tuple(event for event in events if event.request_id == request_id)


def render_effect_outbox(database_path: Path, run_id: str) -> str:
    events = read_effect_outbox(database_path, run_id)
    return "".join(
        json.dumps(
            event.model_dump(mode="json"),
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        + "\n"
        for event in events
    )
