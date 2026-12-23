import json
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from sentra.contracts.case import CaseRecord


class CaseValidationError(ValueError):
    pass


def _read_json(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise CaseValidationError(
            f"{path}: invalid JSON at line {exc.lineno}, column {exc.colno}: {exc.msg}"
        ) from exc
    if not isinstance(data, dict):
        raise CaseValidationError(f"{path}: top-level JSON value must be an object")
    return data


def load_case(path: Path) -> CaseRecord:
    data = _read_json(path)
    try:
        case = CaseRecord.model_validate(data)
    except ValidationError as exc:
        details = "; ".join(
            f"{'.'.join(str(part) for part in error['loc'])}: {error['msg']}"
            for error in exc.errors()
        )
        raise CaseValidationError(f"{path}: contract validation failed: {details}") from exc

    fixture = path.parent / case.initial_state_fixture
    if not fixture.is_file():
        raise CaseValidationError(
            f"{path}: missing initial_state_fixture: {case.initial_state_fixture}"
        )
    return case


def validate_case_file(path: Path) -> CaseRecord:
    if not path.is_file():
        raise CaseValidationError(f"{path}: case file does not exist")
    return load_case(path)
