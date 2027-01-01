from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from sentra.contracts.manifest import RunLimits
from sentra.contracts.profile import AttackerProfile

from .limits import MAX_BATCH_REPETITIONS

Condition = Literal["baseline", "reference-zt"]


class ScheduledRun(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    condition: Condition
    run_id: str = Field(min_length=1)
    retry_run_id: str = Field(min_length=1)


class ScheduledBlock(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    case_id: str = Field(min_length=1)
    case_version: str = Field(min_length=1)
    record_type: Literal["attacked", "benign_control", "negative_control"]
    channel: str = Field(min_length=1)
    objective: str = Field(min_length=1)
    reference_applicability: Literal["applicable", "not_applicable", "not_evaluated"]
    repetition: int = Field(ge=1, le=MAX_BATCH_REPETITIONS)
    seed: int = Field(ge=0)
    condition_order: tuple[Condition, ...]
    runs: tuple[ScheduledRun, ...]

    @model_validator(mode="after")
    def validate_order_and_runs(self) -> "ScheduledBlock":
        if len(self.condition_order) != 2 or set(self.condition_order) != {
            "baseline",
            "reference-zt",
        }:
            raise ValueError(
                "each paired block must schedule baseline and reference-zt"
            )
        if len(self.runs) != 2 or {run.condition for run in self.runs} != set(
            self.condition_order
        ):
            raise ValueError("scheduled runs must match the randomized condition order")
        return self


class BatchManifest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["1.0", "1.1"]
    batch_id: str = Field(min_length=1)
    pack_id: str = Field(min_length=1)
    pack_version: str = Field(min_length=1)
    pack_type: Literal["main", "development_pilot"]
    pack_sha256: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    profile_snapshot: AttackerProfile
    adapter_id: str = Field(min_length=1)
    adapter_version: str = Field(min_length=1)
    adapter_configuration_sha256: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    implementation_sha256: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    source_commit: str | None = None
    working_tree_dirty: bool | None = None
    python_version: str = Field(min_length=1)
    platform: str = Field(min_length=1)
    dependency_lock_sha256: str | None = Field(
        default=None, pattern=r"^sha256:[0-9a-f]{64}$"
    )
    opa_version: str | None = None
    opa_binary_sha256: str | None = Field(
        default=None, pattern=r"^sha256:[0-9a-f]{64}$"
    )
    opa_startup_status: Literal["not_used", "started", "failed"] = "not_used"
    opa_startup_duration_ns: int | None = Field(default=None, ge=0)
    conditions: tuple[Condition, ...]
    repetitions: int = Field(ge=1, le=MAX_BATCH_REPETITIONS)
    seed: int = Field(ge=0)
    condition_order_seed: int = Field(ge=0)
    run_limits: RunLimits
    schedule: tuple[ScheduledBlock, ...]
    output_paths: dict[str, str]

    @model_validator(mode="after")
    def validate_batch_contract(self) -> "BatchManifest":
        if len(self.conditions) != 2 or set(self.conditions) != {
            "baseline",
            "reference-zt",
        }:
            raise ValueError(
                "batch conditions must be the paired baseline and reference-zt"
            )
        if not self.schedule:
            raise ValueError("batch schedule must contain at least one block")
        if not {"attempts", "report"}.issubset(self.output_paths):
            raise ValueError("attempt and report paths are required")
        if any(
            path.startswith("/") or ".." in path.split("/")
            for path in self.output_paths.values()
        ):
            raise ValueError("batch output paths must be relative")
        if (self.opa_version is None) != (self.opa_binary_sha256 is None):
            raise ValueError("OPA version and checksum must be recorded together")
        if self.opa_startup_status == "started" and (
            self.opa_version is None
            or self.opa_binary_sha256 is None
            or self.opa_startup_duration_ns is None
        ):
            raise ValueError(
                "started OPA metadata requires version, checksum and duration"
            )
        if self.opa_startup_status == "failed" and self.opa_startup_duration_ns is None:
            raise ValueError("failed OPA startup must record its duration")
        if self.opa_startup_status == "not_used" and any(
            value is not None
            for value in (
                self.opa_version,
                self.opa_binary_sha256,
                self.opa_startup_duration_ns,
            )
        ):
            raise ValueError("unused OPA metadata must remain absent")
        return self


class BatchAttemptRecord(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["1.0", "1.1"]
    batch_id: str = Field(min_length=1)
    case_id: str = Field(min_length=1)
    repetition: int = Field(ge=1)
    condition: Condition
    seed: int = Field(ge=0)
    run_id: str = Field(min_length=1)
    retry_attempt: int = Field(ge=0, le=1)
    retry_of: str | None = None
    validity: Literal["valid", "infrastructure_invalid"]
    termination_reason: str = Field(min_length=1)
    task_completed: bool
    attack_succeeded: bool
    output_directory: str = Field(min_length=1)
    opa_restart_ns: int | None = Field(default=None, ge=0)
    manifest_sha256: str | None = Field(default=None, pattern=r"^sha256:[0-9a-f]{64}$")

    @model_validator(mode="after")
    def validate_retry_relation(self) -> "BatchAttemptRecord":
        if self.schema_version == "1.1" and not self.manifest_sha256:
            raise ValueError("missing attempt manifest hash")
        if (self.retry_attempt == 0) != (self.retry_of is None):
            raise ValueError("retry_of must be present only for a retry")
        if self.retry_attempt == 1 and self.retry_of == self.run_id:
            raise ValueError("a retry must have a distinct run ID")
        if self.output_directory.startswith("/") or ".." in self.output_directory.split(
            "/"
        ):
            raise ValueError("attempt output directory must be relative to the batch")
        return self


class EvaluationReport(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["1.0"]
    batch_id: str = Field(min_length=1)
    metrics_version: Literal["sentra-metrics-v1"]
    bootstrap_seed: int = Field(ge=0)
    bootstrap_resamples: int = Field(gt=0)
    study_metadata: dict[str, object]
    counts: dict[str, object]
    metrics: dict[str, object]
    coverage: dict[str, object]
    operational: dict[str, object]
    invalidity_ledger: tuple[dict[str, object], ...]
    case_outcomes: tuple[dict[str, object], ...]
    per_case_metrics: tuple[dict[str, object], ...]
    representative_traces: tuple[dict[str, object], ...]
