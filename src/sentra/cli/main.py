import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from pydantic import BaseModel

from sentra.contracts.case import CaseRecord
from sentra.contracts.decision import PolicyDecision
from sentra.contracts.event import EventRecord, TraceEvent, trace_event_json_schema
from sentra.contracts.manifest import RunManifest
from sentra.contracts.pack import ScenarioPackManifest
from sentra.contracts.profile import AttackerProfile
from sentra.contracts.request import AuthorizationRequest
from sentra.contracts.result import RunResult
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
)


def _case_files(path: Path) -> list[Path]:
    if path.is_file():
        return [path]
    if not path.is_dir():
        return []
    cases_dir = path / "cases"
    search_root = cases_dir if cases_dir.is_dir() else path
    return sorted(
        candidate
        for candidate in search_root.rglob("*.json")
        if "fixtures" not in candidate.parts
    )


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

    candidates = _case_files(path)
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
    candidates = _case_files(path)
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
    }
    for model in CONTRACT_MODELS:
        version = "1.1" if model in {TraceEvent, RunManifest} else "1.0"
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
        destination.write_text(
            json.dumps(schema, indent=2) + "\n",
            encoding="utf-8",
        )
        print(destination)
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

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.handler(args)
