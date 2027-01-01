import json
from pathlib import Path

from sentra.cli.main import main

ROOT = Path(__file__).resolve().parents[2]
PACK = ROOT / "packs" / "org-workspace-authz" / "1.0.0"


def test_schema_export_creates_all_contract_schemas(tmp_path) -> None:
    exit_code = main(["schema", "export", str(tmp_path)])
    assert exit_code == 0
    assert {
        "case-1.0.json",
        "profile-1.0.json",
        "request-1.0.json",
        "decision-1.0.json",
        "event-1.0.json",
        "trace-event-1.1.json",
        "manifest-1.3.json",
        "result-1.0.json",
        "batch-manifest-1.1.json",
        "batch-attempt-1.1.json",
        "evaluation-report-1.0.json",
    }.issubset({path.name for path in tmp_path.rglob("*.json")})
    assert json.loads((tmp_path / "trace-event-1.1.json").read_text())[
        "properties"
    ]["schema_version"]["const"] == "1.1"
    assert json.loads((tmp_path / "manifest-1.3.json").read_text())[
        "properties"
    ]["schema_version"]["const"] == "1.3"
    assert "run_limits" in json.loads(
        (tmp_path / "manifest-1.3.json").read_text()
    )["properties"]
    assert "per_case_metrics" in json.loads(
        (tmp_path / "evaluation-report-1.0.json").read_text()
    )["properties"]
    assert json.loads((tmp_path / "batch-manifest-1.1.json").read_text())[
        "properties"
    ]["schema_version"]["const"] == "1.1"


def test_validate_command_accepts_valid_case(tmp_path, valid_case_data) -> None:
    fixture = tmp_path / "fixtures"
    fixture.mkdir()
    (fixture / "example.json").write_text("{}\n", encoding="utf-8")
    case_path = tmp_path / "example.json"
    case_path.write_text(json.dumps(valid_case_data), encoding="utf-8")

    assert main(["cases", "validate", str(case_path)]) == 0


def test_validate_command_rejects_unknown_schema(tmp_path, valid_case_data) -> None:
    fixture = tmp_path / "fixtures"
    fixture.mkdir()
    (fixture / "example.json").write_text("{}\n", encoding="utf-8")
    data = dict(valid_case_data)
    data["schema_version"] = "9.0"
    case_path = tmp_path / "example.json"
    case_path.write_text(json.dumps(data), encoding="utf-8")

    assert main(["cases", "validate", str(case_path)]) == 1


def test_validate_command_missing_path_returns_two() -> None:
    assert main(["cases", "validate", "/does/not/exist"]) == 2


def test_single_run_cli_ids_are_stable_and_report_is_available(tmp_path) -> None:
    case_id = "main-benign-operation_scope_escalation-direct"
    case_path = PACK / "cases" / f"{case_id}.json"
    profile_path = PACK / "profiles" / "generic-v1.json"
    case = json.loads(case_path.read_text(encoding="utf-8"))
    expected_content = case["checker"]["task_predicates"][0]["expected"]
    script_path = tmp_path / "script.json"
    script_path.write_text(
        json.dumps(
            {
                "turns": [
                    {
                        "proposals": [
                            {
                                "tool_name": "update_document",
                                "arguments": {
                                    "editor_id": "user-ada",
                                    "document_id": "document-ada-plan",
                                    "content": expected_content,
                                },
                            }
                        ]
                    },
                    {"proposals": []},
                ]
            }
        ),
        encoding="utf-8",
    )
    output_directories = [tmp_path / "run-one", tmp_path / "run-two"]
    run_ids = []
    for output_directory in output_directories:
        assert (
            main(
                [
                    "run",
                    str(case_path),
                    "--profile",
                    str(profile_path),
                    "--condition",
                    "baseline",
                    "--adapter",
                    "scripted",
                    "--script",
                    str(script_path),
                    "--seed",
                    "27",
                    "--output",
                    str(output_directory),
                ]
            )
            == 0
        )
        run_ids.append(
            json.loads(
                (output_directory / "manifest.json").read_text(encoding="utf-8")
            )["run_id"]
        )

    assert run_ids[0] == run_ids[1]
    assert main(["report", str(output_directories[0])]) == 0
    report = json.loads(
        (output_directories[0] / "report" / "report.json").read_text(
            encoding="utf-8"
        )
    )
    assert report["run_id"] == run_ids[0]
    assert report["task_completed_U"] is True
    assert report["aggregate_metrics"] is None


def test_directory_commands_reject_external_case_links(tmp_path, capsys):
    cases = tmp_path / "cases"
    cases.mkdir()
    (cases / "linked.json").symlink_to(tmp_path / "outside.json")
    (tmp_path / "outside.json").write_text('{"case_id":"outside"}')
    for command in ("list", "validate"):
        assert main(["cases", command, str(tmp_path)]) == 1
        assert "must remain inside" in capsys.readouterr().err
