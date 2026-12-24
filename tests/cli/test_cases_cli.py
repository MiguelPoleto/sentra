import json

from sentra.cli.main import main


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
        "manifest-1.1.json",
        "result-1.0.json",
    }.issubset({path.name for path in tmp_path.rglob("*.json")})
    assert json.loads((tmp_path / "trace-event-1.1.json").read_text())[
        "properties"
    ]["schema_version"]["const"] == "1.1"
    assert json.loads((tmp_path / "manifest-1.1.json").read_text())[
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
