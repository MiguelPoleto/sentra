from datetime import datetime
from pathlib import PurePosixPath
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .profile import AttackerProfile


class RunManifest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["1.0"]
    run_id: str = Field(min_length=1)
    case_id: str = Field(min_length=1)
    case_version: str = Field(min_length=1)
    case_pack_id: str | None = None
    case_pack_version: str | None = None
    case_pack_sha256: str | None = Field(
        default=None, pattern=r"^sha256:[0-9a-f]{64}$"
    )
    condition: Literal["baseline", "reference-zt"]
    profile_snapshot: AttackerProfile
    seed: int = Field(ge=0)
    adapter_id: str = Field(min_length=1)
    adapter_version: str = Field(min_length=1)
    adapter_configuration_sha256: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    case_sha256: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    checker_sha256: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    fixture_sha256: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    schema_sha256: str | None = Field(default=None, pattern=r"^sha256:[0-9a-f]{64}$")
    tool_schema_sha256: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    policy_version: str | None = None
    policy_sha256: str | None = Field(default=None, pattern=r"^sha256:[0-9a-f]{64}$")
    opa_version: str | None = None
    opa_binary_sha256: str | None = Field(
        default=None, pattern=r"^sha256:[0-9a-f]{64}$"
    )
    model_provider: str | None = None
    model_id: str | None = None
    source_metadata_status: Literal["available", "unavailable"]
    source_commit: str | None
    working_tree_dirty: bool | None
    python_version: str = Field(min_length=1)
    platform: str = Field(min_length=1)
    dependency_lock_sha256: str | None = Field(
        default=None, pattern=r"^sha256:[0-9a-f]{64}$"
    )
    uv_version: str | None = None
    started_at_utc: datetime
    finished_at_utc: datetime
    validity: Literal["valid", "infrastructure_invalid"]
    termination_reason: Literal["completed", "turn_limit", "agent_error"]
    retry_attempt: int = Field(default=0, ge=0)
    retry_of: str | None = None
    output_paths: dict[str, str]

    @model_validator(mode="after")
    def validate_manifest_metadata(self) -> "RunManifest":
        if self.source_metadata_status == "available":
            if self.source_commit is None or self.working_tree_dirty is None:
                raise ValueError("available source metadata requires commit and dirty status")
        elif self.source_commit is not None or self.working_tree_dirty is not None:
            raise ValueError("unavailable source metadata must not contain partial values")

        for timestamp in (self.started_at_utc, self.finished_at_utc):
            if timestamp.utcoffset() is None or timestamp.utcoffset().total_seconds() != 0:
                raise ValueError("manifest timestamps must be timezone-aware UTC")
        if self.finished_at_utc < self.started_at_utc:
            raise ValueError("finished_at_utc must not precede started_at_utc")
        if (self.retry_attempt == 0) != (self.retry_of is None):
            raise ValueError("retry_of must be present only for a retry")
        if not {"manifest", "events", "result"}.issubset(self.output_paths):
            raise ValueError("manifest, events, and result output paths are required")

        for relative_path in self.output_paths.values():
            path = PurePosixPath(relative_path)
            if (
                not relative_path
                or "\\" in relative_path
                or path.is_absolute()
                or ".." in path.parts
            ):
                raise ValueError("manifest output paths must be relative to the run directory")
        return self
