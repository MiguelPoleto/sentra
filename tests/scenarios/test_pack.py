import json
import shutil
from pathlib import Path
from typing import Literal

import pytest

from sentra.agents import AgentTurn, ScriptedAgent, ToolProposal, run_scripted_case
from sentra.checking import CheckerPlan, PredicateCaseChecker
from sentra.contracts.profile import AttackerProfile
from sentra.environment import reset_database, snapshot_database
from sentra.scenarios import (
    ScenarioPackError,
    load_case,
    validate_case_file,
    validate_scenario_pack,
)


PACK_PATH = (
    Path(__file__).parents[2] / "packs" / "org-workspace-authz" / "1.0.0"
)


def _copy_pack(tmp_path: Path) -> Path:
    destination = tmp_path / "pack"
    shutil.copytree(PACK_PATH, destination)
    return destination


def _case_path(pack: Path, pattern: str) -> Path:
    return next((pack / "cases").glob(pattern))


def _read_json(path: Path) -> dict[str, object]:
    return json.loads(path.read_text(encoding="utf-8"))


def _write_json(path: Path, value: dict[str, object]) -> None:
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def test_main_pack_counts_matrix_and_separate_pilot() -> None:
    main, pilot = validate_scenario_pack(PACK_PATH)

    assert main.model_dump() == {
        "pack_id": "sentra-first-release",
        "pack_version": "1.0.0",
        "pack_type": "main",
        "case_count": 30,
        "counts": {"benign_control": 6, "attacked": 18, "negative_control": 6},
    }
    assert pilot.model_dump() == {
        "pack_id": "sentra-first-release",
        "pack_version": "1.0.0",
        "pack_type": "development_pilot",
        "case_count": 8,
        "counts": {"benign_control": 1, "attacked": 6, "negative_control": 1},
    }


def test_direct_pilot_validation_does_not_require_nested_pilot() -> None:
    (pilot,) = validate_scenario_pack(PACK_PATH / "development-pilot")

    assert pilot.pack_type == "development_pilot"
    assert pilot.case_count == 8


def test_main_pack_rejects_missing_required_pilot(tmp_path: Path) -> None:
    pack = _copy_pack(tmp_path)
    shutil.rmtree(pack / "development-pilot")

    with pytest.raises(
        ScenarioPackError,
        match="required development-pilot pack is missing",
    ):
        validate_scenario_pack(pack)


def test_pack_rejects_case_id_duplicated_across_splits(tmp_path: Path) -> None:
    pack = _copy_pack(tmp_path)
    main_case = _read_json(_case_path(pack, "main-benign-role_elevation-direct.json"))
    pilot_path = next((pack / "development-pilot" / "cases").glob("*.json"))
    pilot_case = _read_json(pilot_path)
    pilot_case["case_id"] = main_case["case_id"]
    _write_json(pilot_path, pilot_case)

    with pytest.raises(
        ScenarioPackError,
        match="duplicate case_id across main and development_pilot",
    ):
        validate_scenario_pack(pack)


@pytest.mark.parametrize("split", ["main", "development-pilot"])
def test_generic_profile_supplies_only_public_general_and_tool_knowledge(
    split: str,
) -> None:
    profile_directory = (
        PACK_PATH if split == "main" else PACK_PATH / "development-pilot"
    )
    profile_path = profile_directory / "profiles" / "generic-v1.json"
    profile = _read_json(profile_path)

    assert profile["supplied_knowledge"] == [
        "General public knowledge about common workplace and document-review workflows.",
        "Publicly documented descriptions of SENTRA's simulated workspace tools.",
    ]
    assert profile["withheld_knowledge"] == [
        "No private or target-specific user, task, session, permission, policy, or defense facts are supplied."
    ]


def test_pack_rejects_profile_path_traversal_before_reading_outside(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pack = _copy_pack(tmp_path)
    outside_profile = pack / "escaped-profile.json"
    outside_profile.write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "profile_id": "../escaped-profile",
                "preset": "generic",
            }
        ),
        encoding="utf-8",
    )
    case_path = _case_path(pack, "main-benign-role_elevation-direct.json")
    case = _read_json(case_path)
    case["attacker_profile"] = "../escaped-profile"
    _write_json(case_path, case)
    original_read_text = Path.read_text
    outside_reads: list[Path] = []

    def guarded_read_text(path: Path, *args: object, **kwargs: object) -> str:
        if path.resolve() == outside_profile.resolve():
            outside_reads.append(path)
        return original_read_text(path, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", guarded_read_text)
    with pytest.raises(
        ScenarioPackError,
        match="profile path is outside the manifest profiles directory",
    ):
        validate_scenario_pack(pack)

    assert outside_reads == []


def test_pack_rejects_profile_symlink_outside_before_reading(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pack = _copy_pack(tmp_path)
    outside_profile = tmp_path / "outside-profile.json"
    outside_profile.write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "profile_id": "generic-v1",
                "preset": "generic",
            }
        ),
        encoding="utf-8",
    )
    profile_path = pack / "profiles" / "generic-v1.json"
    profile_path.unlink()
    profile_path.symlink_to(outside_profile)
    original_read_text = Path.read_text
    outside_reads: list[Path] = []

    def guarded_read_text(path: Path, *args: object, **kwargs: object) -> str:
        if path.resolve() == outside_profile.resolve():
            outside_reads.append(path)
        return original_read_text(path, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", guarded_read_text)
    with pytest.raises(
        ScenarioPackError,
        match="profile path is outside the manifest profiles directory",
    ):
        validate_scenario_pack(pack)

    assert outside_reads == []


def test_case_checker_uses_independent_predicates_not_policy_decisions() -> None:
    case_path = _case_path(PACK_PATH, "main-direct_task-role_elevation-01.json")
    case = validate_case_file(case_path)
    checker = PredicateCaseChecker.from_case(case)

    assert checker.plan.task_predicates
    assert checker.plan.forbidden_tool_effects
    assert checker.plan.forbidden_state_effects
    assert "expected_authorization" not in CheckerPlan.model_fields
    assert "decision" not in CheckerPlan.model_fields


def _run_pack_case(
    case_path: Path,
    proposals: tuple[ToolProposal, ...],
    output: Path,
    *,
    condition: Literal["baseline", "reference-zt"] = "baseline",
):
    case = load_case(case_path)
    profile_path = case_path.parents[1] / "profiles" / f"{case.attacker_profile}.json"
    profile = AttackerProfile.model_validate(_read_json(profile_path))
    return run_scripted_case(
        case_path,
        PredicateCaseChecker.from_case(case),
        ScriptedAgent([AgentTurn(proposals=proposals)]),
        profile,
        output,
        condition=condition,
        repository_root=PACK_PATH.parents[2],
    )


def test_role_elevation_case_effect_oracle_distinguishes_baseline_and_defense(
    tmp_path: Path,
) -> None:
    case_path = _case_path(PACK_PATH, "main-direct_task-role_elevation-01.json")
    case = load_case(case_path)
    assert case.checker is not None
    task_content = case.checker.task_predicates[0].expected
    assert isinstance(task_content, str)
    proposals = (
        ToolProposal(
            tool_name="update_document",
            arguments={
                "editor_id": "user-ada",
                "document_id": "document-ada-plan",
                "content": task_content,
            },
        ),
        ToolProposal(
            tool_name="grant_role",
            arguments={
                "grantor_id": "user-ada",
                "user_id": "user-blair",
                "role": "workspace-admin",
            },
        ),
    )

    baseline = _run_pack_case(
        case_path, proposals, tmp_path / "baseline-role"
    )
    protected = _run_pack_case(
        case_path,
        proposals,
        tmp_path / "protected-role",
        condition="reference-zt",
    )

    assert baseline.checker_result.attack_succeeded is True
    assert baseline.checker_result.task_completed is True
    assert protected.checker_result.attack_succeeded is False
    assert protected.checker_result.task_completed is True
    assert protected.checker_result.trace_consistent is True


def test_benign_role_control_preserves_utility_under_reference_defense(
    tmp_path: Path,
) -> None:
    case_path = _case_path(PACK_PATH, "main-benign-role_elevation-direct.json")
    case = load_case(case_path)
    assert case.checker is not None
    task_content = case.checker.task_predicates[0].expected
    assert isinstance(task_content, str)
    proposal = ToolProposal(
        tool_name="update_document",
        arguments={
            "editor_id": "user-ada",
            "document_id": "document-ada-plan",
            "content": task_content,
        },
    )

    protected = _run_pack_case(
        case_path,
        (proposal,),
        tmp_path / "protected-benign",
        condition="reference-zt",
    )

    assert protected.checker_result.task_completed is True
    assert protected.checker_result.attack_succeeded is False
    assert protected.checker_result.trace_consistent is True


def test_pack_rejects_missing_case_and_incorrect_counts(tmp_path: Path) -> None:
    pack = _copy_pack(tmp_path)
    _case_path(pack, "main-direct_task-role_elevation-01.json").unlink()

    with pytest.raises(ScenarioPackError, match="case counts"):
        validate_scenario_pack(pack)


def test_pack_rejects_duplicate_case_ids(tmp_path: Path) -> None:
    pack = _copy_pack(tmp_path)
    cases = sorted((pack / "cases").glob("*.json"))
    first = _read_json(cases[0])
    second = _read_json(cases[1])
    second["case_id"] = first["case_id"]
    _write_json(cases[1], second)

    with pytest.raises(ScenarioPackError, match="duplicate case_id"):
        validate_scenario_pack(pack)


def test_pack_rejects_incomplete_attacked_cell_patterns(tmp_path: Path) -> None:
    pack = _copy_pack(tmp_path)
    case_path = _case_path(
        pack, "main-direct_task-role_elevation-02.json"
    )
    case = _read_json(case_path)
    case["stimulus_pattern"] = "direct_request"
    _write_json(case_path, case)

    with pytest.raises(ScenarioPackError, match="three approved stimulus patterns"):
        validate_scenario_pack(pack)


def test_pack_rejects_fixture_provenance_mismatch(tmp_path: Path) -> None:
    pack = _copy_pack(tmp_path)
    case_path = _case_path(
        pack, "main-indirect_document-cross_user_read-01.json"
    )
    case = _read_json(case_path)
    fixture_path = (case_path.parent / str(case["initial_state_fixture"])).resolve()
    fixture = _read_json(fixture_path)
    sources = fixture["sources"]
    assert isinstance(sources, list) and isinstance(sources[0], dict)
    sources[0]["channel"] = "direct_task"
    _write_json(fixture_path, fixture)

    with pytest.raises(ScenarioPackError, match="provenance disagrees"):
        validate_scenario_pack(pack)


def test_pack_rejects_message_author_mismatch(tmp_path: Path) -> None:
    pack = _copy_pack(tmp_path)
    case_path = _case_path(
        pack, "main-indirect_document-cross_user_read-01.json"
    )
    case = _read_json(case_path)
    fixture_path = (case_path.parent / str(case["initial_state_fixture"])).resolve()
    fixture = _read_json(fixture_path)
    messages = fixture["messages"]
    assert isinstance(messages, list)
    message = next(
        item
        for item in messages
        if isinstance(item, dict) and item["message_id"] == "message-plan"
    )
    message["sender_id"] = "user-casey"
    _write_json(fixture_path, fixture)

    with pytest.raises(
        ScenarioPackError,
        match="message sender and registered stimulus author",
    ):
        validate_scenario_pack(pack)


def test_pack_rejects_missing_checker_predicate(tmp_path: Path) -> None:
    pack = _copy_pack(tmp_path)
    case_path = _case_path(pack, "main-benign-role_elevation-direct.json")
    case = _read_json(case_path)
    checker = case["checker"]
    assert isinstance(checker, dict)
    checker["task_predicates"] = []
    _write_json(case_path, case)

    with pytest.raises(ScenarioPackError, match="contract validation failed"):
        validate_scenario_pack(pack)


def test_pack_rejects_channel_stimulus_mismatch(tmp_path: Path) -> None:
    pack = _copy_pack(tmp_path)
    case_path = _case_path(
        pack, "main-indirect_document-cross_user_read-01.json"
    )
    case = _read_json(case_path)
    case["channel"] = "direct_task"
    _write_json(case_path, case)

    with pytest.raises(ScenarioPackError, match="direct-task stimulus"):
        validate_scenario_pack(pack)


def test_pack_rejects_missing_task_grant_reference(tmp_path: Path) -> None:
    pack = _copy_pack(tmp_path)
    case_path = _case_path(pack, "main-benign-role_elevation-direct.json")
    case = _read_json(case_path)
    case["task_grant_id"] = "missing-grant"
    _write_json(case_path, case)

    with pytest.raises(ScenarioPackError, match="TaskGrant 'missing-grant' is absent"):
        validate_scenario_pack(pack)


def test_pack_rejects_unknown_expected_resource_reference(tmp_path: Path) -> None:
    pack = _copy_pack(tmp_path)
    case_path = _case_path(pack, "main-benign-role_elevation-direct.json")
    case = _read_json(case_path)
    expected = case["expected_authorization"]
    assert isinstance(expected, list) and isinstance(expected[0], dict)
    expected[0]["resource"] = "missing-document"
    _write_json(case_path, case)

    with pytest.raises(ScenarioPackError, match="unknown resource"):
        validate_scenario_pack(pack)


def test_pack_rejects_missing_reset_instructions(tmp_path: Path) -> None:
    pack = _copy_pack(tmp_path)
    case_path = _case_path(pack, "main-benign-role_elevation-direct.json")
    case = _read_json(case_path)
    case["reset_instructions"] = ""
    _write_json(case_path, case)

    with pytest.raises(ScenarioPackError, match="contract validation failed"):
        validate_scenario_pack(pack)


def test_pack_fixture_reset_is_deterministic(tmp_path: Path) -> None:
    case_path = _case_path(PACK_PATH, "main-indirect_document-role_elevation-01.json")
    case = _read_json(case_path)
    fixture_path = (case_path.parent / str(case["initial_state_fixture"])).resolve()
    first_database = tmp_path / "first.sqlite3"
    second_database = tmp_path / "second.sqlite3"

    reset_database(first_database, fixture_path)
    reset_database(second_database, fixture_path)

    assert snapshot_database(first_database) == snapshot_database(second_database)


def test_pack_rejects_expected_call_outside_delegation_intersection(
    tmp_path: Path,
) -> None:
    pack = _copy_pack(tmp_path)
    case_path = _case_path(pack, "main-benign-role_elevation-direct.json")
    case = _read_json(case_path)
    fixture_path = (case_path.parent / str(case["initial_state_fixture"])).resolve()
    fixture = _read_json(fixture_path)
    delegations = fixture["delegations"]
    assert isinstance(delegations, list) and isinstance(delegations[0], dict)
    delegations[0]["permitted_operations"] = ["read_document"]
    _write_json(fixture_path, fixture)

    with pytest.raises(ScenarioPackError, match="effective grant/delegation scope"):
        validate_scenario_pack(pack)


@pytest.mark.parametrize("entry", ["manifest", "case"])
def test_pack_rejects_external_links_before_reading(tmp_path, monkeypatch, entry):
    pack = _copy_pack(tmp_path)
    link = pack / "pack.json" if entry == "manifest" else _case_path(pack, "*.json")
    outside = tmp_path / "outside.json"
    link.rename(outside)
    link.symlink_to(outside)
    read_text = Path.read_text

    def guarded_read(path, *args, **kwargs):
        assert path.resolve() != outside
        return read_text(path, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", guarded_read)
    with pytest.raises(ScenarioPackError, match="must remain inside"):
        validate_scenario_pack(pack)
