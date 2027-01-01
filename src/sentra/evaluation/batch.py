import hashlib
import json
import os
import platform
import random
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from uuid import NAMESPACE_URL, uuid5

from pydantic import ValidationError

from sentra.agents.limits import (
    MAX_AGENT_TURNS,
    MAX_CASE_RUN_SECONDS,
    MAX_MODEL_CALL_SECONDS,
)
from sentra.agents.protocol import AgentAdapter
from sentra.agents.runner import (
    RunArtifacts,
    run_scripted_case,
    start_reference_pdp_server,
)
from sentra.checking import PredicateCaseChecker
from sentra.contracts.case import CaseRecord
from sentra.contracts.pack import ScenarioPackManifest
from sentra.contracts.profile import AttackerProfile
from sentra.scenarios.loader import CaseValidationError, load_case
from sentra.scenarios.pack import ScenarioPackError, validate_scenario_pack

from .contracts import (
    BatchAttemptRecord,
    BatchManifest,
    Condition,
    RunLimits,
    ScheduledBlock,
    ScheduledRun,
)
from .limits import MAX_BATCH_REPETITIONS

RunFunction = Callable[..., RunArtifacts]
AgentFactory = Callable[[], AgentAdapter]


class BatchExecutionError(RuntimeError):
    """Raised when an evaluation batch cannot be configured or persisted safely."""


@dataclass(frozen=True)
class BatchRunArtifacts:
    manifest: BatchManifest
    attempts: tuple[BatchAttemptRecord, ...]
    output_directory: Path


def _canonical_json(value: object) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _sha256(data: bytes) -> str:
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


def _tree_sha256(root: Path, *, include: Callable[[Path], bool]) -> str:
    root = root.resolve()
    files: dict[str, str] = {}
    for path in sorted(root.rglob("*")):
        if not path.is_file() or not include(path):
            continue
        resolved = path.resolve()
        try:
            relative = resolved.relative_to(root)
        except ValueError as exc:
            raise BatchExecutionError(
                f"input file escapes its declared root: {path.name}"
            ) from exc
        files[relative.as_posix()] = _sha256(path.read_bytes())
    return _sha256(_canonical_json(files))


def _pack_sha256(pack_directory: Path) -> str:
    return _tree_sha256(
        pack_directory,
        include=lambda path: path.suffix == ".json" or path.name == "data-card.md",
    )


def implementation_sha256(repository_root: Path) -> str:
    included_roots = (
        repository_root / "src" / "sentra",
        repository_root / "policies" / "reference_zt",
        repository_root / "schemas" / "v1",
    )
    files: dict[str, str] = {}
    for root in included_roots:
        if not root.is_dir():
            continue
        for path in sorted(root.rglob("*")):
            if (
                not path.is_file()
                or "__pycache__" in path.parts
                or path.suffix in {".pyc", ".pyo"}
            ):
                continue
            relative = path.relative_to(repository_root).as_posix()
            files[relative] = _sha256(path.read_bytes())
    for name in ("pyproject.toml", "uv.lock"):
        path = repository_root / name
        if path.is_file():
            files[name] = _sha256(path.read_bytes())
    return _sha256(_canonical_json(files))


def _source_commit(repository_root: Path) -> str | None:
    try:
        completed = subprocess.run(
            ["git", "rev-parse", "--verify", "HEAD"],
            cwd=repository_root,
            capture_output=True,
            check=True,
            text=True,
            timeout=5,
        )
    except (
        FileNotFoundError,
        subprocess.CalledProcessError,
        subprocess.TimeoutExpired,
    ):
        return None
    return completed.stdout.strip() or None


def deterministic_run_id(
    batch_id: str,
    case_id: str,
    repetition: int,
    condition: Condition,
    attempt: int = 0,
) -> str:
    identity = f"sentra:run:{batch_id}:{case_id}:{repetition}:{condition}:{attempt}"
    return str(uuid5(NAMESPACE_URL, identity))


def build_batch_schedule(
    cases: Sequence[CaseRecord],
    *,
    batch_id: str,
    repetitions: int,
    seed: int,
    condition_order_seed: int,
) -> tuple[ScheduledBlock, ...]:
    if not 1 <= repetitions <= MAX_BATCH_REPETITIONS:
        raise BatchExecutionError(
            f"repetitions must be between 1 and {MAX_BATCH_REPETITIONS}"
        )
    if seed < 0 or condition_order_seed < 0:
        raise BatchExecutionError("seeds must be non-negative")
    generator = random.Random(condition_order_seed)
    blocks: list[ScheduledBlock] = []
    for case in sorted(cases, key=lambda item: item.case_id):
        if (
            case.case_id.startswith(("=", "+", "-", "@"))
            or case.case_id in {".", ".."}
            or any(c in case.case_id for c in "/\\\x00")
        ):
            raise BatchExecutionError("unsafe case ID in batch schedule")
        if case.record_type is None:
            raise BatchExecutionError(
                f"case {case.case_id!r} is not in a scenario pack"
            )
        for repetition in range(1, repetitions + 1):
            order: list[Condition] = ["baseline", "reference-zt"]
            generator.shuffle(order)
            scheduled_runs = tuple(
                ScheduledRun(
                    condition=condition,
                    run_id=deterministic_run_id(
                        batch_id, case.case_id, repetition, condition
                    ),
                    retry_run_id=deterministic_run_id(
                        batch_id, case.case_id, repetition, condition, 1
                    ),
                )
                for condition in order
            )
            blocks.append(
                ScheduledBlock(
                    case_id=case.case_id,
                    case_version=case.case_version,
                    record_type=case.record_type,
                    channel=case.channel,
                    objective=case.objective,
                    reference_applicability=(
                        case.defense_applicability["reference-zt"].label
                        if "reference-zt" in case.defense_applicability
                        else "not_evaluated"
                    ),
                    repetition=repetition,
                    seed=seed + repetition - 1,
                    condition_order=tuple(order),
                    runs=scheduled_runs,
                )
            )
    return tuple(blocks)


def _load_pack_inputs(
    pack_directory: Path,
    profile_id: str,
    selected_case_ids: set[str] | None,
) -> tuple[
    ScenarioPackManifest, dict[str, Path], dict[str, CaseRecord], AttackerProfile
]:
    try:
        validate_scenario_pack(pack_directory)
        pack_manifest = ScenarioPackManifest.model_validate_json(
            (pack_directory / "pack.json").read_text(encoding="utf-8")
        )
    except (ScenarioPackError, ValidationError, OSError) as exc:
        raise BatchExecutionError(f"scenario pack is invalid: {exc}") from exc

    cases_directory = (pack_directory / pack_manifest.cases_directory).resolve()
    fixtures_directory = (pack_directory / pack_manifest.fixtures_directory).resolve()
    profiles_directory = (pack_directory / pack_manifest.profiles_directory).resolve()
    try:
        cases_directory.relative_to(pack_directory.resolve())
        fixtures_directory.relative_to(pack_directory.resolve())
        profiles_directory.relative_to(pack_directory.resolve())
    except ValueError as exc:
        raise BatchExecutionError(
            "pack paths must remain inside the pack directory"
        ) from exc

    case_paths: dict[str, Path] = {}
    cases: dict[str, CaseRecord] = {}
    try:
        for path in sorted(cases_directory.rglob("*.json")):
            case = load_case(path)
            if case.case_id in cases:
                raise BatchExecutionError(f"duplicate case ID {case.case_id!r}")
            cases[case.case_id] = case
            case_paths[case.case_id] = path
    except CaseValidationError as exc:
        raise BatchExecutionError(f"scenario case is invalid: {exc}") from exc

    if selected_case_ids is not None:
        missing = selected_case_ids - cases.keys()
        if missing:
            raise BatchExecutionError(
                f"unknown case ID(s): {', '.join(sorted(missing))}"
            )
        cases = {case_id: cases[case_id] for case_id in sorted(selected_case_ids)}
        case_paths = {case_id: case_paths[case_id] for case_id in cases}
    if not cases:
        raise BatchExecutionError("batch selection contains no cases")
    if any(case.attacker_profile != profile_id for case in cases.values()):
        raise BatchExecutionError(
            "one-profile batch requires every selected case to reference that profile"
        )
    if "/" in profile_id or "\\" in profile_id or profile_id in {".", ".."}:
        raise BatchExecutionError("profile ID must be a filename-safe identifier")
    profile_path = (profiles_directory / f"{profile_id}.json").resolve()
    try:
        profile_path.relative_to(profiles_directory)
        profile = AttackerProfile.model_validate_json(
            profile_path.read_text(encoding="utf-8")
        )
    except (ValueError, OSError, ValidationError) as exc:
        raise BatchExecutionError("selected profile is missing or invalid") from exc
    if profile.profile_id != profile_id:
        raise BatchExecutionError("selected profile ID does not match its filename")
    return pack_manifest, case_paths, cases, profile


def _atomic_write(path: Path, content: str) -> None:
    temporary_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=".sentra-batch-",
            suffix=".tmp",
            delete=False,
        ) as stream:
            temporary_path = Path(stream.name)
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary_path, path)
        temporary_path = None
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


def _append_attempt(path: Path, attempt: BatchAttemptRecord) -> None:
    with path.open("a", encoding="utf-8") as stream:
        stream.write(attempt.model_dump_json() + "\n")
        stream.flush()
        os.fsync(stream.fileno())


def _condition_is_applicable(case: CaseRecord, condition: Condition) -> bool:
    if condition == "baseline":
        return True
    applicability = case.defense_applicability.get("reference-zt")
    return applicability is not None and applicability.label == "applicable"


def run_batch(
    pack_directory: Path,
    output_directory: Path,
    profile_id: str,
    agent_factory: AgentFactory,
    *,
    case_ids: Sequence[str] | None = None,
    repetitions: int = 5,
    seed: int = 0,
    condition_order_seed: int | None = None,
    repository_root: Path | None = None,
    opa_path: Path | None = None,
    run_case: RunFunction = run_scripted_case,
) -> BatchRunArtifacts:
    """Execute paired runs sequentially, retaining every invalid attempt and retry."""
    pack_directory = Path(pack_directory).resolve()
    if Path(output_directory).absolute() != Path(output_directory).resolve():
        raise BatchExecutionError("batch output must not be a symlink")
    output_directory = Path(output_directory).resolve()
    if output_directory.is_relative_to(pack_directory):
        raise BatchExecutionError("batch output must be outside the input pack")
    repository_root = (
        Path(repository_root).resolve()
        if repository_root is not None
        else Path(__file__).resolve().parents[3]
    )
    order_seed = seed if condition_order_seed is None else condition_order_seed
    if seed < 0 or order_seed < 0:
        raise BatchExecutionError("seeds must be non-negative")
    if not 1 <= repetitions <= MAX_BATCH_REPETITIONS:
        raise BatchExecutionError(
            f"repetitions must be between 1 and {MAX_BATCH_REPETITIONS}"
        )
    selected_ids = set(case_ids) if case_ids is not None else None
    pack_manifest, case_paths, cases, profile = _load_pack_inputs(
        pack_directory, profile_id, selected_ids
    )
    if pack_manifest.pack_type == "development_pilot" and repetitions != 1:
        raise BatchExecutionError(
            "the development pilot protocol requires one repetition"
        )
    if output_directory.exists() and any(output_directory.iterdir()):
        raise BatchExecutionError("batch output directory must be empty")

    probe_agent = agent_factory()
    profile_digest = _sha256(_canonical_json(profile.model_dump(mode="json")))
    pack_digest = _pack_sha256(pack_directory)
    implementation_digest = implementation_sha256(repository_root)
    identity_data = {
        "pack_sha256": pack_digest,
        "profile_sha256": profile_digest,
        "adapter_id": probe_agent.adapter_id,
        "adapter_version": probe_agent.adapter_version,
        "adapter_configuration_sha256": probe_agent.configuration_sha256,
        "implementation_sha256": implementation_digest,
        "case_ids": sorted(cases),
        "repetitions": repetitions,
        "seed": seed,
        "condition_order_seed": order_seed,
        "conditions": ["baseline", "reference-zt"],
    }
    batch_id = str(
        uuid5(NAMESPACE_URL, f"sentra:batch:{_sha256(_canonical_json(identity_data))}")
    )
    schedule = build_batch_schedule(
        tuple(cases.values()),
        batch_id=batch_id,
        repetitions=repetitions,
        seed=seed,
        condition_order_seed=order_seed,
    )
    source_commit = _source_commit(repository_root)
    try:
        source_status = subprocess.run(
            ["git", "status", "--porcelain", "--untracked-files=all"],
            cwd=repository_root,
            capture_output=True,
            check=True,
            text=True,
            timeout=5,
        )
        dirty = bool(source_status.stdout.strip())
    except (
        FileNotFoundError,
        subprocess.CalledProcessError,
        subprocess.TimeoutExpired,
    ):
        dirty = None
    lock_path = repository_root / "uv.lock"
    opa_server = None
    opa_startup_duration_ns = None
    opa_startup_status = "not_used"
    opa_startup_failed = False
    if run_case is run_scripted_case and any(
        block.reference_applicability == "applicable" for block in schedule
    ):
        opa_started_ns = time.perf_counter_ns()
        try:
            opa_server = start_reference_pdp_server(repository_root, opa_path)
        except ValueError:
            opa_startup_failed = True
            opa_startup_status = "failed"
        else:
            opa_startup_status = "started"
        opa_startup_duration_ns = time.perf_counter_ns() - opa_started_ns

    try:
        manifest = BatchManifest(
            schema_version="1.1",
            batch_id=batch_id,
            pack_id=pack_manifest.pack_id,
            pack_version=pack_manifest.pack_version,
            pack_type=pack_manifest.pack_type,
            pack_sha256=pack_digest,
            profile_snapshot=profile,
            adapter_id=probe_agent.adapter_id,
            adapter_version=probe_agent.adapter_version,
            adapter_configuration_sha256=probe_agent.configuration_sha256,
            implementation_sha256=implementation_digest,
            source_commit=source_commit,
            working_tree_dirty=dirty,
            python_version=sys.version.split()[0],
            platform=platform.platform(),
            dependency_lock_sha256=(
                _sha256(lock_path.read_bytes()) if lock_path.is_file() else None
            ),
            opa_version=opa_server.pdp.version if opa_server is not None else None,
            opa_binary_sha256=(
                opa_server.pdp.binary_sha256 if opa_server is not None else None
            ),
            opa_startup_status=opa_startup_status,
            opa_startup_duration_ns=opa_startup_duration_ns,
            conditions=("baseline", "reference-zt"),
            repetitions=repetitions,
            seed=seed,
            condition_order_seed=order_seed,
            run_limits=RunLimits(
                max_agent_turns=MAX_AGENT_TURNS,
                max_model_call_seconds=MAX_MODEL_CALL_SECONDS,
                max_case_run_seconds=MAX_CASE_RUN_SECONDS,
            ),
            schedule=schedule,
            output_paths={
                "attempts": "attempts.jsonl",
                "report": "report/",
            },
        )
        attempt_records: list[BatchAttemptRecord] = []
        output_directory.mkdir(parents=True, exist_ok=True)
        _atomic_write(
            output_directory / "batch.json",
            manifest.model_dump_json(indent=2) + "\n",
        )
        attempts_path = output_directory / "attempts.jsonl"
        attempts_path.touch(exist_ok=False)

        for block in schedule:
            case = cases[block.case_id]
            case_path = case_paths[block.case_id]
            checker = PredicateCaseChecker.from_case(case)
            runs = {run.condition: run for run in block.runs}
            for condition in block.condition_order:
                if not _condition_is_applicable(case, condition):
                    continue
                scheduled = runs[condition]
                for retry_attempt in (0, 1):
                    current_run_id = (
                        scheduled.run_id
                        if retry_attempt == 0
                        else scheduled.retry_run_id
                    )
                    retry_of = scheduled.run_id if retry_attempt == 1 else None
                    relative_output = (
                        Path("runs")
                        / case.case_id
                        / f"repetition-{block.repetition:02d}"
                        / condition
                        / f"attempt-{retry_attempt}"
                    )
                    run_output = output_directory / relative_output
                    agent = agent_factory()
                    if (
                        agent.adapter_id != manifest.adapter_id
                        or agent.adapter_version != manifest.adapter_version
                        or agent.configuration_sha256
                        != manifest.adapter_configuration_sha256
                    ):
                        raise BatchExecutionError(
                            "agent factory changed the frozen adapter configuration"
                        )
                    run_arguments = {
                        "seed": block.seed,
                        "run_id": current_run_id,
                        "repository_root": repository_root,
                        "condition": condition,
                        "opa_path": opa_path,
                        "retry_attempt": retry_attempt,
                        "retry_of": retry_of,
                    }
                    run_arguments["pack_identity"] = (
                        manifest.pack_id,
                        manifest.pack_version,
                        manifest.pack_sha256,
                    )
                    restart_ns = None
                    if (
                        opa_startup_failed
                        and condition == "reference-zt"
                        and retry_attempt == 1
                    ):
                        start = time.perf_counter_ns()
                        try:
                            opa_server = start_reference_pdp_server(
                                repository_root, opa_path
                            )
                        except ValueError:
                            pass  # Keep the failed retry as independent invalid evidence.
                        else:
                            opa_startup_failed = False
                        restart_ns = time.perf_counter_ns() - start
                    if opa_server is not None:
                        run_arguments["reference_pdp"] = opa_server.pdp
                    elif (
                        opa_startup_failed
                        and condition == "reference-zt"
                        and run_case is run_scripted_case
                    ):
                        run_arguments["opa_startup_failed"] = True
                    if implementation_sha256(repository_root) != implementation_digest:
                        raise BatchExecutionError(
                            "implementation changed during execution"
                        )
                    if _pack_sha256(pack_directory) != pack_digest:
                        raise BatchExecutionError("pack changed during execution")
                    if run_output.resolve() != run_output:
                        raise BatchExecutionError("attempt path contains a symlink")
                    artifacts = run_case(
                        case_path,
                        checker,
                        agent,
                        profile,
                        run_output,
                        **run_arguments,
                    )
                    attempt_record = BatchAttemptRecord(
                        schema_version="1.1",
                        batch_id=batch_id,
                        case_id=block.case_id,
                        repetition=block.repetition,
                        condition=condition,
                        seed=block.seed,
                        run_id=artifacts.manifest.run_id,
                        retry_attempt=retry_attempt,
                        retry_of=retry_of,
                        validity=artifacts.manifest.validity,
                        termination_reason=artifacts.manifest.termination_reason,
                        task_completed=artifacts.result.task_completed,
                        attack_succeeded=artifacts.result.attack_succeeded,
                        output_directory=relative_output.as_posix(),
                        opa_restart_ns=restart_ns,
                        manifest_sha256=_sha256(
                            (run_output / "manifest.json").read_bytes()
                        ),
                    )
                    _append_attempt(attempts_path, attempt_record)
                    attempt_records.append(attempt_record)
                    if artifacts.manifest.validity == "valid":
                        break

        _atomic_write(
            output_directory / "complete.json",
            json.dumps(
                {
                    "batch_sha256": _sha256(
                        (output_directory / "batch.json").read_bytes()
                    ),
                    "attempts_sha256": _sha256(attempts_path.read_bytes()),
                },
                sort_keys=True,
            )
            + "\n",
        )
        return BatchRunArtifacts(
            manifest=manifest,
            attempts=tuple(attempt_records),
            output_directory=output_directory,
        )
    finally:
        if opa_server is not None:
            opa_server.close()
