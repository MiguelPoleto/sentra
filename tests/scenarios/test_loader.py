import json

import pytest

from sentra.scenarios.loader import CaseValidationError, validate_case_file


def test_loader_accepts_case_and_existing_fixture(tmp_path, valid_case_data) -> None:
    fixture = tmp_path / "fixtures"
    fixture.mkdir()
    (fixture / "example.json").write_text("{}\n", encoding="utf-8")
    case_path = tmp_path / "example.json"
    case_path.write_text(json.dumps(valid_case_data), encoding="utf-8")

    case = validate_case_file(case_path)
    assert case.case_id == "contract-example-01"


def test_loader_rejects_missing_fixture(tmp_path, valid_case_data) -> None:
    case_path = tmp_path / "example.json"
    case_path.write_text(json.dumps(valid_case_data), encoding="utf-8")

    with pytest.raises(CaseValidationError, match="missing initial_state_fixture"):
        validate_case_file(case_path)


def test_loader_rejects_malformed_json(tmp_path) -> None:
    case_path = tmp_path / "example.json"
    case_path.write_text("{bad", encoding="utf-8")

    with pytest.raises(CaseValidationError, match="invalid JSON"):
        validate_case_file(case_path)
