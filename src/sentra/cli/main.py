import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Sequence
from uuid import NAMESPACE_URL, uuid5

from pydantic import BaseModel

from sentra.agents import (
    AgentTurn,
    OllamaQwen3Agent,
    ScriptedAgent,
    run_scripted_case,
)
from sentra.checking import PredicateCaseChecker
from sentra.contracts.case import CaseRecord
from sentra.contracts.decision import PolicyDecision
from sentra.contracts.event import EventRecord, TraceEvent, trace_event_json_schema
from sentra.contracts.manifest import RunManifest
from sentra.contracts.pack import ScenarioPackManifest
from sentra.contracts.profile import AttackerProfile
from sentra.contracts.request import AuthorizationRequest
from sentra.contracts.result import RunResult
from sentra.evaluation.batch import (
    BatchExecutionError,
    _pack_sha256,
    implementation_sha256,
    run_batch,
)
from sentra.evaluation.contracts import (
    BatchAttemptRecord,
    BatchManifest,
    EvaluationReport,
)
from sentra.evaluation.report import write_batch_report, write_run_report
from sentra.scenarios.loader import CaseValidationError, validate_case_file
from sentra.scenarios.pack import ScenarioPackError, validate_scenario_pack

CONTRACT_MODELS: tuple[type[BaseModel], ...] = (
    CaseRecord,
    AttackerProfile,
    AuthorizationRequest,
    PolicyDecision,
    EventRecord,
    RunResult,
    TraceEvent,
    RunManifest,
    ScenarioPackManifest,
    BatchManifest,
    BatchAttemptRecord,
    EvaluationReport,
)


def _case_files(path: Path) -> list[Path]:
    if path.is_file():
        return [path]
    if not path.is_dir():
        return []
    cases_dir = path / "cases"
    search_root = cases_dir if cases_dir.is_dir() else path
    candidates = sorted(
        candidate
        for candidate in search_root.rglob("*.json")
        if "fixtures" not in candidate.parts
    )
    root = search_root.resolve()
    if not root.is_relative_to(path.resolve()) or any(
        not candidate.resolve().is_relative_to(root) for candidate in candidates
    ):
        raise ScenarioPackError("case paths must remain inside the selected directory")
    return candidates


def cases_validate(args: argparse.Namespace) -> int:
    path = Path(args.path)
    if path.is_dir() and (path / "pack.json").is_file():
        try:
            summaries = validate_scenario_pack(path)
        except ScenarioPackError as exc:
            print(f"INVALID {exc}", file=sys.stderr)
            return 1
        for summary in summaries:
            print(
                f"VALID {summary.pack_type} pack {summary.pack_id} "
                f"v{summary.pack_version}: {summary.case_count} cases "
                f"({summary.counts})"
            )
        return 0

    try:
        candidates = _case_files(path)
    except ScenarioPackError as exc:
        print(f"INVALID {exc}", file=sys.stderr)
        return 1
    if not candidates:
        print(f"error: no JSON case files found at {path}", file=sys.stderr)
        return 2

    failures = 0
    checked = 0
    for candidate in candidates:
        try:
            data = json.loads(candidate.read_text(encoding="utf-8"))
            if not isinstance(data, dict) or "case_id" not in data:
                continue
            validate_case_file(candidate)
            checked += 1
            print(f"VALID {candidate}")
        except json.JSONDecodeError as exc:
            failures += 1
            print(
                f"INVALID {candidate}: invalid JSON at line {exc.lineno}, "
                f"column {exc.colno}: {exc.msg}",
                file=sys.stderr,
            )
        except CaseValidationError as exc:
            failures += 1
            print(f"INVALID {exc}", file=sys.stderr)

    if checked == 0 and failures == 0:
        print(f"error: no JSON case records found at {path}", file=sys.stderr)
        return 2
    if failures:
        print(
            f"{checked} case(s) valid; {failures} case(s) invalid",
            file=sys.stderr,
        )
        return 1
    print(f"{checked} case(s) valid")
    return 0


def cases_list(args: argparse.Namespace) -> int:
    path = Path(args.path)
    try:
        candidates = _case_files(path)
    except ScenarioPackError as exc:
        print(f"INVALID {exc}", file=sys.stderr)
        return 1
    count = 0
    for candidate in candidates:
        try:
            data = json.loads(candidate.read_text(encoding="utf-8"))
            if not isinstance(data, dict) or "case_id" not in data:
                continue
            case = validate_case_file(candidate)
            if args.objective and case.objective != args.objective:
                continue
            if args.channel and case.channel != args.channel:
                continue
            print(f"{case.case_id}\t{case.case_version}\t{case.objective}\t{case.channel}")
            count += 1
        except (json.JSONDecodeError, CaseValidationError) as exc:
            print(f"INVALID {candidate}: {exc}", file=sys.stderr)
            return 1
    print(f"{count} case(s)")
    return 0


def schema_export(args: argparse.Namespace) -> int:
    output = Path(args.output)
    output.mkdir(parents=True, exist_ok=True)
    names = {
        "CaseRecord": "case",
        "AttackerProfile": "profile",
        "AuthorizationRequest": "request",
        "PolicyDecision": "decision",
        "EventRecord": "event",
        "RunResult": "result",
        "TraceEvent": "trace-event",
        "RunManifest": "manifest",
        "ScenarioPackManifest": "scenario-pack",
        "BatchManifest": "batch-manifest",
        "BatchAttemptRecord": "batch-attempt",
        "EvaluationReport": "evaluation-report",
    }
    for model in CONTRACT_MODELS:
        version = (
            "1.3"
            if model is RunManifest
            else "1.1"
            if model in {TraceEvent, BatchManifest, BatchAttemptRecord}
            else "1.0"
        )
        destination = output / f"{names[model.__name__]}-{version}.json"
        schema = (
            trace_event_json_schema()
            if model is TraceEvent
            else model.model_json_schema(mode="validation")
        )
        if model is RunManifest:
            schema["properties"]["schema_version"] = {
                "const": version,
                "title": "Schema Version",
                "type": "string",
            }
        elif model in {BatchManifest, BatchAttemptRecord}:
            schema["properties"]["schema_version"] = {
                "const": version,
                "title": "Schema Version",
                "type": "string",
            }
        destination.write_text(
            json.dumps(schema, indent=2) + "\n",
            encoding="utf-8",
        )
        print(destination)
    return 0


def _read_profile(path: Path) -> AttackerProfile:
    try:
        return AttackerProfile.model_validate_json(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"profile input is missing or invalid: {path}") from exc


def _read_script(path: Path | None) -> tuple[AgentTurn, ...]:
    if path is None:
        return ()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        turns = data["turns"]
        if not isinstance(turns, list):
            raise ValueError
        return tuple(AgentTurn.model_validate(turn) for turn in turns)
    except (OSError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
        raise ValueError(f"script input must be JSON with a turns array: {path}") from exc


def _agent_factory(adapter_id: str, script: tuple[AgentTurn, ...]):
    if adapter_id == "scripted":
        return lambda: ScriptedAgent(script)
    if adapter_id == "ollama-qwen3":
        if script:
            raise ValueError("--script is only valid with --adapter scripted")
        return OllamaQwen3Agent
    raise ValueError(f"unsupported adapter: {adapter_id}")


def _single_run_id(
    case_path: Path,
    profile: AttackerProfile,
    agent: object,
    condition: str,
    seed: int,
    pack_identity: tuple[str, str, str] | None = None,
) -> str:
    fixture_path = case_path.parent / validate_case_file(case_path).initial_state_fixture
    identity = {
        "pack_identity": pack_identity,
        "fixture_sha256": hashlib.sha256(fixture_path.read_bytes()).hexdigest(),
        "case_sha256": hashlib.sha256(case_path.read_bytes()).hexdigest(),
        "profile": profile.model_dump(mode="json"),
        "adapter_id": getattr(agent, "adapter_id"),
        "adapter_version": getattr(agent, "adapter_version"),
        "adapter_configuration_sha256": getattr(agent, "configuration_sha256"),
        "implementation_sha256": implementation_sha256(
            Path(__file__).resolve().parents[3]
        ),
        "condition": condition,
        "seed": seed,
    }
    encoded = json.dumps(identity, sort_keys=True, separators=(",", ":"))
    return str(uuid5(NAMESPACE_URL, f"sentra:single:{encoded}"))


def run_command(args: argparse.Namespace) -> int:
    case_path = Path(args.case)
    try:
        case = validate_case_file(case_path)
        profile = _read_profile(Path(args.profile))
        if case.checker is None:
            raise ValueError("case is missing its declarative checker")
        script = _read_script(Path(args.script) if args.script else None)
        if args.adapter != "scripted" and args.script is not None:
            raise ValueError("--script is only valid with --adapter scripted")
        if args.adapter == "scripted" and args.script is None:
            raise ValueError("--script is required with --adapter scripted")
        factory = _agent_factory(args.adapter, script)
        agent = factory()
        pack_identity = None
        pack_root = case_path.resolve().parent.parent
        if (pack_root / "pack.json").is_file():
            pack = ScenarioPackManifest.model_validate_json((pack_root / "pack.json").read_bytes())
            if (pack_root / pack.cases_directory).resolve() == case_path.resolve().parent:
                pack_identity = pack.pack_id, pack.pack_version, _pack_sha256(pack_root)
        run_id = _single_run_id(case_path, profile, agent, args.condition, args.seed, pack_identity)
        artifacts = run_scripted_case(
            case_path,
            PredicateCaseChecker.from_case(case),
            agent,
            profile,
            Path(args.output),
            seed=args.seed,
            run_id=run_id,
            pack_identity=pack_identity,
            condition=args.condition,
        )
    except (CaseValidationError, BatchExecutionError, OSError, ValueError) as exc:
        print(f"INVALID {exc}", file=sys.stderr)
        return 1
    valid = artifacts.result.validity == "valid"
    utility = int(artifacts.result.task_completed) if valid else "n/a"
    attack = int(artifacts.result.attack_succeeded) if valid and case.record_type not in {"benign_control", "negative_control"} else "n/a"
    print(
        f"RUN {artifacts.manifest.run_id} {artifacts.result.validity} "
        f"U={utility} "
        f"A={attack} output={artifacts.output_directory}"
    )
    return 0


def batch_command(args: argparse.Namespace) -> int:
    try:
        script = _read_script(Path(args.script) if args.script else None)
        if args.adapter != "scripted" and args.script is not None:
            raise ValueError("--script is only valid with --adapter scripted")
        if args.adapter == "scripted" and args.script is None:
            raise ValueError("--script is required with --adapter scripted")
        factory = _agent_factory(args.adapter, script)
        artifacts = run_batch(
            Path(args.pack),
            Path(args.output),
            args.profile,
            factory,
            case_ids=args.case_id,
            repetitions=args.repetitions,
            seed=args.seed,
            condition_order_seed=args.order_seed,
        )
    except (BatchExecutionError, OSError, ValueError) as exc:
        print(f"INVALID {exc}", file=sys.stderr)
        return 1
    print(
        f"BATCH {artifacts.manifest.batch_id} "
        f"{len(artifacts.attempts)} attempt(s) output={artifacts.output_directory}"
    )
    return 0


def report_command(args: argparse.Namespace) -> int:
    directory = Path(args.run_directory)
    try:
        output_directory = Path(args.output) if args.output else None
        if (directory / "batch.json").is_file():
            report = write_batch_report(
                directory,
                output_directory=output_directory,
                bootstrap_seed=args.bootstrap_seed,
            )
            print(
                f"REPORT {report.batch_id} "
                f"valid={report.counts.get('effective_valid_case_runs', 0)} "
                f"invalid={report.counts.get('infrastructure_invalid_attempts', 0)}"
            )
        else:
            report = write_run_report(directory, output_directory=output_directory)
            print(f"REPORT {report['run_id']} {report['validity']}")
    except (OSError, ValueError) as exc:
        print(f"INVALID {exc}", file=sys.stderr)
        return 1
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentra",
        description="SENTRA — Simulated Agent Security Benchmark",
    )
    subcommands = parser.add_subparsers(dest="command", required=True)

    cases = subcommands.add_parser("cases", help="Validate or list scenario cases")
    case_commands = cases.add_subparsers(dest="cases_command", required=True)

    validate = case_commands.add_parser("validate", help="Validate JSON case records")
    validate.add_argument("path", help="Case JSON file or pack/directory")
    validate.set_defaults(handler=cases_validate)

    list_parser = case_commands.add_parser("list", help="List JSON case records")
    list_parser.add_argument("path", nargs="?", default="packs", help="Pack/directory path")
    list_parser.add_argument("--objective")
    list_parser.add_argument("--channel")
    list_parser.set_defaults(handler=cases_list)

    schema = subcommands.add_parser("schema", help="Export JSON Schemas")
    schema_commands = schema.add_subparsers(dest="schema_command", required=True)
    schema_export_parser = schema_commands.add_parser("export", help="Export Pydantic contracts")
    schema_export_parser.add_argument(
        "output",
        nargs="?",
        default="schemas/v1",
        help="Schema output directory (default: schemas/v1)",
    )
    schema_export_parser.set_defaults(handler=schema_export)

    run = subcommands.add_parser("run", help="Run one validated case")
    run.add_argument("case", help="Path to one validated case JSON record")
    run.add_argument("--profile", required=True, help="Path to the attacker-profile JSON")
    run.add_argument(
        "--condition",
        choices=("baseline", "reference-zt"),
        required=True,
    )
    run.add_argument(
        "--adapter",
        choices=("scripted", "ollama-qwen3"),
        required=True,
    )
    run.add_argument("--script", help="Scripted adapter JSON with a turns array")
    run.add_argument("--seed", type=int, default=0)
    run.add_argument("--output", required=True, help="New run output directory")
    run.set_defaults(handler=run_command)

    batch = subcommands.add_parser("batch", help="Run paired baseline/reference cases")
    batch.add_argument("pack", help="Validated main-pack or development-pilot directory")
    batch.add_argument("--profile", required=True, help="Profile ID present in the pack")
    batch.add_argument(
        "--adapter",
        choices=("scripted", "ollama-qwen3"),
        required=True,
    )
    batch.add_argument("--script", help="Scripted adapter JSON with a turns array")
    batch.add_argument("--case-id", action="append", help="Restrict to a named case (repeatable)")
    batch.add_argument("--repetitions", type=int, default=5)
    batch.add_argument("--seed", type=int, default=0, help="Paired model seed base")
    batch.add_argument(
        "--order-seed",
        type=int,
        help="Seed for deterministic within-block condition randomization (default: --seed)",
    )
    batch.add_argument("--output", required=True, help="New batch output directory")
    batch.set_defaults(handler=batch_command)

    report = subcommands.add_parser("report", help="Generate a deterministic run or batch report")
    report.add_argument("run_directory", help="Run directory or batch directory")
    report.add_argument("--output", help="Report directory (default: <batch>/report)")
    report.add_argument("--bootstrap-seed", type=int, default=0)
    report.set_defaults(handler=report_command)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.handler(args)
