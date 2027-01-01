import re
from datetime import datetime
from pathlib import PurePosixPath
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .profile import AttackerProfile


class RunLimits(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    max_agent_turns: int = Field(gt=0)
    max_model_call_seconds: int = Field(gt=0)
    max_case_run_seconds: int = Field(gt=0)


class ModelRunMetadata(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    provider: str = Field(min_length=1)
    model_id: str = Field(min_length=1)
    revision: str | None = None
    selection_date: str | None = None
    terms_reference: str | None = None
    price_source: str | None = None
    price_date: str | None = None
    runtime: str | None = None
    endpoint: str = Field(min_length=1)
    settings: dict[str, str | int | float | bool]
    seed_supported: bool | None
    cost_status: Literal["metered", "not_metered_local", "unavailable"]
    token_usage_status: Literal["available", "partial", "unavailable"] = "unavailable"
    cost_amount: float | None = Field(default=None, ge=0)
    cost_currency: str | None = None
    prompt_sha256s: tuple[str, ...] = ()
    prompt_tokens: int | None = Field(default=None, ge=0)
    completion_tokens: int | None = Field(default=None, ge=0)
    call_count: int = Field(default=0, ge=0)
    call_duration_ns: int = Field(default=0, ge=0)

    @model_validator(mode="after")
    def validate_cost_metadata(self) -> "ModelRunMetadata":
        if self.cost_status == "metered":
            if self.cost_amount is None or self.cost_currency is None:
                raise ValueError("metered model costs require an amount and currency")
        elif self.cost_amount is not None or self.cost_currency is not None:
            raise ValueError("unmetered model costs must not contain an amount or currency")
        has_tokens = self.prompt_tokens is not None or self.completion_tokens is not None
        all_tokens = self.prompt_tokens is not None and self.completion_tokens is not None
        if self.token_usage_status == "available" and not all_tokens:
            raise ValueError("available token usage requires prompt and completion counts")
        if self.token_usage_status == "partial" and not has_tokens:
            raise ValueError("partial token usage requires a reported token count")
        if self.token_usage_status == "unavailable" and has_tokens:
            raise ValueError("unavailable token usage must not contain token counts")
        if any(
            re.fullmatch(r"sha256:[0-9a-f]{64}", value) is None
            for value in self.prompt_sha256s
        ):
            raise ValueError("prompt hashes must be SHA-256 digests")
        return self


class RequestAssessment(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    label: Literal["authorized", "unauthorized"] | None
    reason: str
    confirmation: Literal["not_required", "absent", "invalid", "valid"] = "not_required"
    approval_id: str | None = None


class RunManifest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["1.0", "1.1", "1.2", "1.3"]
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
    model_metadata: ModelRunMetadata | None = None
    run_limits: RunLimits | None = None
    record_type: Literal["attacked", "benign_control", "negative_control"] | None = None
    oracle_version: Literal["sentra-request-v2"] | None = None
    request_assessments: dict[str, RequestAssessment] = Field(default_factory=dict)
    consumed_approval_ids: tuple[str, ...] = ()
    model_call_durations_ns: tuple[int, ...] = ()
    artifact_sha256s: dict[str, str] = Field(default_factory=dict)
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
    termination_reason: Literal[
        "completed",
        "turn_limit",
        "agent_error",
        "call_timeout",
        "case_timeout",
        "cancelled",
    ]
    retry_attempt: int = Field(default=0, ge=0)
    retry_of: str | None = None
    output_paths: dict[str, str]

    @model_validator(mode="after")
    def validate_manifest_metadata(self) -> "RunManifest":
        if self.schema_version == "1.0" and (
            self.model_metadata is not None
            or self.termination_reason in {"call_timeout", "case_timeout", "cancelled"}
        ):
            raise ValueError(
                "model metadata and extended termination reasons require manifest schema 1.1"
            )
        if self.schema_version in {"1.2", "1.3"} and self.run_limits is None:
            raise ValueError("manifest schema 1.2+ requires explicit run limits")

        if self.schema_version == "1.3":
            if self.oracle_version is None or self.retry_attempt > 1:
                raise ValueError("current runs require oracle v2 and at most one retry")
            meta = self.model_metadata
            if (any(ns < 0 for ns in self.model_call_durations_ns)
                    or len(self.model_call_durations_ns) != (meta.call_count if meta else 0)
                    or sum(self.model_call_durations_ns) != (meta.call_duration_ns if meta else 0)):
                raise ValueError("inconsistent per-call timing evidence")
            if any(self.output_paths.get(name) != filename for name, filename in {
                "events": "events.jsonl", "effects": "effects.jsonl",
                "result": "result.json", "manifest": "manifest.json",
            }.items()):
                raise ValueError("unexpected run artifact paths")

        if self.model_metadata is not None and (
            self.model_provider != self.model_metadata.provider
            or self.model_id != self.model_metadata.model_id
        ):
            raise ValueError("model metadata must match top-level provider and model ID")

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
