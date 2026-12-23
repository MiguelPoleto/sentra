import hashlib
import json
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from .database import APPLICATION_ID, DATABASE_SCHEMA_VERSION


EntityType = Literal[
    "users",
    "agents",
    "roles",
    "delegations",
    "task_grants",
    "resources",
    "messages",
    "access_requests",
]
SqlValue = str | int | float | None
EntityKey = tuple[tuple[str, str], ...]

_ENTITY_KEYS: dict[EntityType, tuple[str, ...]] = {
    "users": ("user_id",),
    "agents": ("agent_id",),
    "roles": ("user_id", "role"),
    "delegations": ("delegation_id",),
    "task_grants": ("grant_id",),
    "resources": ("resource_id",),
    "messages": ("message_id",),
    "access_requests": ("request_id",),
}


class SnapshotError(RuntimeError):
    """Raised when simulator state cannot be read as a SENTRA snapshot."""


@dataclass(frozen=True)
class StateEntity:
    entity_type: EntityType
    key: EntityKey
    values: tuple[tuple[str, SqlValue], ...]

    @property
    def key_dict(self) -> dict[str, str]:
        return dict(self.key)

    @property
    def value_dict(self) -> dict[str, SqlValue]:
        return dict(self.values)

    @property
    def state_digest(self) -> str:
        canonical = json.dumps(
            {
                "entity_type": self.entity_type,
                "key": self.key_dict,
                "values": self.value_dict,
            },
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return f"sha256:{hashlib.sha256(canonical).hexdigest()}"


@dataclass(frozen=True)
class WorkspaceSnapshot:
    context_version: int
    entities: tuple[StateEntity, ...]

    def find_entity(
        self, entity_type: EntityType, key: dict[str, str]
    ) -> StateEntity | None:
        expected_key = tuple(sorted(key.items()))
        return next(
            (
                entity
                for entity in self.entities
                if entity.entity_type == entity_type and entity.key == expected_key
            ),
            None,
        )

    def changed_entity_keys(
        self, other: "WorkspaceSnapshot"
    ) -> set[tuple[EntityType, EntityKey]]:
        before = {(entity.entity_type, entity.key): entity for entity in self.entities}
        after = {(entity.entity_type, entity.key): entity for entity in other.entities}
        return {
            key
            for key in before.keys() | after.keys()
            if before.get(key) != after.get(key)
        }


def snapshot_database(database_path: Path) -> WorkspaceSnapshot:
    """Read simulator state using a read-only SQLite connection."""
    database_uri = f"{Path(database_path).resolve().as_uri()}?mode=ro"
    connection: sqlite3.Connection | None = None
    try:
        connection = sqlite3.connect(database_uri, uri=True)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA query_only = ON")
        application_id = connection.execute("PRAGMA application_id").fetchone()[0]
        if application_id != APPLICATION_ID:
            raise SnapshotError("database is not marked as SENTRA simulator state")
        version_row = connection.execute(
            "SELECT version FROM schema_version WHERE singleton = 1"
        ).fetchone()
        if version_row is None or version_row["version"] != DATABASE_SCHEMA_VERSION:
            raise SnapshotError("simulator database schema version is missing or unsupported")
        state_row = connection.execute(
            "SELECT context_version FROM simulator_state WHERE singleton = 1"
        ).fetchone()
        if state_row is None:
            raise SnapshotError("simulator context version is missing")

        entities: list[StateEntity] = []
        for entity_type, key_fields in _ENTITY_KEYS.items():
            rows = connection.execute(f"SELECT * FROM {entity_type}").fetchall()
            for row in rows:
                values = tuple(sorted(dict(row).items()))
                key = tuple(sorted((field, str(row[field])) for field in key_fields))
                entities.append(
                    StateEntity(entity_type=entity_type, key=key, values=values)
                )
        return WorkspaceSnapshot(
            context_version=state_row["context_version"],
            entities=tuple(sorted(entities, key=lambda item: (item.entity_type, item.key))),
        )
    except sqlite3.Error as exc:
        raise SnapshotError("unable to read SENTRA simulator state") from exc
    finally:
        if connection is not None:
            connection.close()
