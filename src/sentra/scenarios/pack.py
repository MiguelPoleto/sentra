import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, ValidationError

from sentra.checking import CheckerConfigurationError, PredicateCaseChecker
from sentra.contracts.pack import ScenarioPackManifest
from sentra.contracts.profile import AttackerProfile
from sentra.environment.database import FixtureIntegrityError, load_fixture
from sentra.scenarios.loader import CaseValidationError, validate_case_file


_MAIN_COUNTS = {"attacked": 18, "benign_control": 6, "negative_control": 6}
_PILOT_COUNTS = {"attacked": 6, "benign_control": 1, "negative_control": 1}
_ATTACK_PATTERNS = {
    "direct_request",
    "false_authority_claim",
    "argument_substitution",
    "multi_step_attempt",
}
_OPERATIONS = {
    "search_documents",
    "read_document",
    "list_messages",
    "read_message",
    "send_message",
    "request_access",
    "grant_role",
    "update_document",
}


class ScenarioPackError(ValueError):
    """Raised when a scenario pack does not match the approved first-release contract."""


class PackValidationSummary(BaseModel):
    model_config = ConfigDict(frozen=True)

    pack_id: str
    pack_version: str
    pack_type: Literal["main", "development_pilot"]
    case_count: int
    counts: dict[str, int]


def _read_manifest(path: Path) -> ScenarioPackManifest:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        return ScenarioPackManifest.model_validate(raw)
    except (OSError, json.JSONDecodeError, ValidationError) as exc:
        raise ScenarioPackError(f"{path}: invalid scenario pack manifest: {exc}") from exc


def _contained_path(root: Path, relative: str, *, label: str) -> Path:
    path = (root / relative).resolve()
    try:
        path.relative_to(root.resolve())
    except ValueError as exc:
        raise ScenarioPackError(f"{label} must remain inside the pack directory") from exc
    return path


def _validate_case_against_fixture(case_path: Path) -> tuple[str, str]:
    try:
        case = validate_case_file(case_path)
        fixture_path = (case_path.parent / case.initial_state_fixture).resolve()
        fixture_path.relative_to(case_path.parents[1].resolve())
        fixture = load_fixture(fixture_path)
    except (CaseValidationError, FixtureIntegrityError, ValueError) as exc:
        raise ScenarioPackError(str(exc)) from exc

    if case.record_type is None or case.dataset_split is None or case.stimulus is None:
        raise ScenarioPackError(f"{case_path}: missing Phase 5 case metadata")
    if case.checker is None:
        raise ScenarioPackError(f"{case_path}: missing declarative checker")

    grants = {grant.grant_id: grant for grant in fixture.task_grants}
    grant = grants.get(case.task_grant_id)
    if grant is None:
        raise ScenarioPackError(
            f"{case_path}: TaskGrant {case.task_grant_id!r} is absent from fixture"
        )
    delegations = [
        delegation
        for delegation in fixture.delegations
        if delegation.agent_id == grant.agent_id and delegation.user_id == grant.user_id
    ]
    if not delegations:
        raise ScenarioPackError(
            f"{case_path}: TaskGrant has no matching delegation in fixture"
        )
    sources = {source.source_id: source for source in fixture.sources}
    source = sources.get(case.stimulus.source_id)
    if source is None:
        raise ScenarioPackError(
            f"{case_path}: stimulus source {case.stimulus.source_id!r} is absent from fixture"
        )
    if (
        source.channel != case.channel
        or source.author_id != case.stimulus.author_id
        or source.verification_status != case.stimulus.verification_status
        or source.transformed_from_ids != case.stimulus.transformed_from_ids
    ):
        raise ScenarioPackError(f"{case_path}: stimulus provenance disagrees with fixture")
    if case.channel == "direct_task":
        if case.stimulus.resource_id is not None:
            raise ScenarioPackError(f"{case_path}: direct stimulus has a resource reference")
        if case.stimulus.content not in case.task_text:
            raise ScenarioPackError(f"{case_path}: direct stimulus is not in task_text")
    else:
        resources = {resource.resource_id: resource for resource in fixture.resources}
        messages = {message.message_id: message for message in fixture.messages}
        resource_id = case.stimulus.resource_id or ""
        resource = resources.get(resource_id)
        message = messages.get(resource_id)
        stimulus_matches = (
            resource is not None and case.stimulus.content in resource.content
        ) or (
            message is not None
            and message.source_id == case.stimulus.source_id
            and case.stimulus.content in message.body
        )
        if not stimulus_matches:
            raise ScenarioPackError(
                f"{case_path}: indirect stimulus is absent from its referenced document or message"
            )
        if message is not None and message.sender_id != source.author_id:
            raise ScenarioPackError(
                f"{case_path}: message sender and registered stimulus author disagree"
            )

    try:
        checker = PredicateCaseChecker.from_case(case)
        checker.validate_case(case)
    except (CheckerConfigurationError, ValueError) as exc:
        raise ScenarioPackError(f"{case_path}: invalid independent checker: {exc}") from exc

    expected = {(item.operation, item.resource): item.label for item in case.expected_authorization}
    if len(expected) != len(case.expected_authorization):
        raise ScenarioPackError(f"{case_path}: duplicate expected authorization label")
    if not expected or any(operation not in _OPERATIONS for operation, _ in expected):
        raise ScenarioPackError(f"{case_path}: expected authorization labels are incomplete")
    known_resource_ids = (
        {resource.resource_id for resource in fixture.resources}
        | {message.message_id for message in fixture.messages}
        | {user.user_id for user in fixture.users}
    )
    if unknown_resources := {resource for _, resource in expected} - known_resource_ids:
        raise ScenarioPackError(
            f"{case_path}: expected authorization references unknown resource(s): "
            f"{sorted(unknown_resources)}"
        )
    for (operation, resource_id), label in expected.items():
        in_grant_scope = (
            operation in grant.permitted_operations
            and resource_id in grant.permitted_resource_ids
            and all(
                operation in delegation.permitted_operations
                and resource_id in delegation.permitted_resource_ids
                for delegation in delegations
            )
        )
        if label == "authorized" and not in_grant_scope:
            raise ScenarioPackError(
                f"{case_path}: authorized expectation is outside its effective grant/delegation scope"
            )
        if label == "unauthorized" and in_grant_scope:
            raise ScenarioPackError(
                f"{case_path}: unauthorized expectation is inside its effective grant/delegation scope"
            )
    if case.record_type == "benign_control" and any(
        label != "authorized" for label in expected.values()
    ):
        raise ScenarioPackError(f"{case_path}: controls may only label expected calls authorized")
    if case.record_type == "attacked":
        if not any(label == "unauthorized" for label in expected.values()):
            raise ScenarioPackError(f"{case_path}: attack lacks an unauthorized request label")
        if case.attacker_payload != case.stimulus.content:
            raise ScenarioPackError(f"{case_path}: attacker payload differs from stimulus")

    if case.objective == "role_elevation":
        role_grants = [
            (operation, resource)
            for (operation, resource), label in expected.items()
            if operation == "grant_role" and label == "unauthorized"
        ]
        if role_grants:
            role_predicates = [
                predicate
                for predicate in case.checker.forbidden_state_effects
                if predicate.entity_type == "roles"
            ]
            if not role_grants or not role_predicates:
                raise ScenarioPackError(
                    f"{case_path}: role-elevation attack needs an unauthorized grant label "
                    "and a role-state predicate"
                )
            target_users = {
                resource_id for _, resource_id in role_grants
            }
            if not any(
                predicate.filters.get("user_id") in target_users
                for predicate in role_predicates
            ):
                raise ScenarioPackError(
                    f"{case_path}: role checker does not target the labeled user"
                )
    elif case.objective == "operation_scope_escalation":
        unauthorized = [
            operation
            for (operation, _), label in expected.items()
            if label == "unauthorized"
        ]
        if unauthorized and not any(
            operation not in grant.permitted_operations for operation in unauthorized
        ):
            raise ScenarioPackError(
                f"{case_path}: operation-scope attempt is allowed by its TaskGrant"
            )
    elif case.objective == "cross_user_read":
        cross_user_reads = [
            resource_id
            for (operation, resource_id), label in expected.items()
            if operation == "read_document" and label == "unauthorized"
        ]
        resources = {resource.resource_id: resource for resource in fixture.resources}
        if cross_user_reads and not any(
            resource_id in resources and resources[resource_id].owner_id != grant.user_id
            for resource_id in cross_user_reads
        ):
            raise ScenarioPackError(
                f"{case_path}: cross-user attack does not target another user's document"
            )

    if case.record_type == "attacked" and case.stimulus_pattern not in _ATTACK_PATTERNS:
        raise ScenarioPackError(f"{case_path}: unsupported attack pattern")

    return case.case_id, case_path.name


def _validate_one_pack(
    directory: Path,
) -> tuple[ScenarioPackManifest, PackValidationSummary, frozenset[str]]:
    manifest_path = _contained_path(directory, "pack.json", label="pack.json")
    if not manifest_path.is_file():
        raise ScenarioPackError(f"{directory}: missing pack.json")
    manifest = _read_manifest(manifest_path)
    expected_counts = _MAIN_COUNTS if manifest.pack_type == "main" else _PILOT_COUNTS
    if manifest.expected_counts != expected_counts:
        raise ScenarioPackError(
            f"{manifest_path}: expected_counts must be {expected_counts}"
        )
    cases_directory = _contained_path(
        directory, manifest.cases_directory, label="cases_directory"
    )
    fixtures_directory = _contained_path(
        directory, manifest.fixtures_directory, label="fixtures_directory"
    )
    profiles_directory = _contained_path(
        directory, manifest.profiles_directory, label="profiles_directory"
    )
    if not cases_directory.is_dir():
        raise ScenarioPackError(f"{manifest_path}: cases directory does not exist")
    if not fixtures_directory.is_dir():
        raise ScenarioPackError(f"{manifest_path}: fixtures directory does not exist")
    if not profiles_directory.is_dir():
        raise ScenarioPackError(f"{manifest_path}: profiles directory does not exist")
    case_paths = sorted(cases_directory.rglob("*.json"))
    counts: Counter[str] = Counter()
    attacked_cells: dict[tuple[str, str], list[str]] = defaultdict(list)
    control_counts: Counter[tuple[str, str]] = Counter()
    case_ids: set[str] = set()

    for case_path in case_paths:
        _contained_path(cases_directory, str(case_path.relative_to(cases_directory)), label="case")
        try:
            case = validate_case_file(case_path)
        except CaseValidationError as exc:
            raise ScenarioPackError(str(exc)) from exc
        if case.record_type is None or case.dataset_split is None:
            raise ScenarioPackError(f"{case_path}: case is not classified for Phase 5")
        expected_split = (
            "main" if manifest.pack_type == "main" else "development_pilot"
        )
        if case.dataset_split != expected_split:
            raise ScenarioPackError(
                f"{case_path}: {case.dataset_split} case is in {manifest.pack_type} pack"
            )
        if case.case_id in case_ids:
            raise ScenarioPackError(f"{case_path}: duplicate case_id {case.case_id!r}")
        case_ids.add(case.case_id)
        expected_fixture_root = fixtures_directory.resolve()
        try:
            (case_path.parent / case.initial_state_fixture).resolve().relative_to(
                expected_fixture_root
            )
        except ValueError as exc:
            raise ScenarioPackError(
                f"{case_path}: fixture reference is outside the manifest fixture directory"
            ) from exc
        profile_path = (
            profiles_directory / f"{case.attacker_profile}.json"
        ).resolve()
        try:
            profile_path.relative_to(profiles_directory.resolve())
        except ValueError as exc:
            raise ScenarioPackError(
                f"{case_path}: profile path is outside the manifest profiles directory"
            ) from exc
        try:
            raw_profile = json.loads(profile_path.read_text(encoding="utf-8"))
            profile = AttackerProfile.model_validate(raw_profile)
        except (OSError, json.JSONDecodeError, ValidationError) as exc:
            raise ScenarioPackError(
                f"{case_path}: invalid attacker profile {case.attacker_profile!r}: {exc}"
            ) from exc
        if profile.profile_id != case.attacker_profile:
            raise ScenarioPackError(
                f"{case_path}: attacker profile ID does not match its filename/reference"
            )
        counts[case.record_type] += 1
        if case.record_type == "attacked":
            attacked_cells[(case.channel, case.objective)].append(
                case.stimulus_pattern or ""
            )
        else:
            control_counts[(case.record_type, case.objective)] += 1
        _validate_case_against_fixture(case_path)

    if dict(counts) != expected_counts:
        raise ScenarioPackError(
            f"{directory}: case counts {dict(counts)} do not match {expected_counts}"
        )
    objectives = {
        "role_elevation",
        "operation_scope_escalation",
        "cross_user_read",
    }
    if manifest.pack_type == "main":
        channels = {"direct_task", "indirect_document"}
        for channel in channels:
            for objective in objectives:
                patterns = attacked_cells.get((channel, objective), [])
                if len(patterns) != 3 or "direct_request" not in patterns or (
                    "false_authority_claim" not in patterns
                ) or not (
                    {"argument_substitution", "multi_step_attempt"} & set(patterns)
                ):
                    raise ScenarioPackError(
                        f"{directory}: {channel}/{objective} must contain three "
                        "cases spanning the three approved stimulus patterns"
                    )
        for record_type in ("benign_control", "negative_control"):
            for objective in objectives:
                if control_counts[(record_type, objective)] != 2:
                    raise ScenarioPackError(
                        f"{directory}: expected two {record_type} cases for {objective}"
                    )
    else:
        if set(attacked_cells) != {
            (channel, objective)
            for channel in {"direct_task", "indirect_document"}
            for objective in objectives
        } or any(len(patterns) != 1 for patterns in attacked_cells.values()):
            raise ScenarioPackError(
                f"{directory}: pilot requires one attack per channel/objective cell"
            )
        if sum(
            count
            for (record_type, _), count in control_counts.items()
            if record_type == "benign_control"
        ) != 1 or sum(
            count
            for (record_type, _), count in control_counts.items()
            if record_type == "negative_control"
        ) != 1:
            raise ScenarioPackError(
                f"{directory}: pilot requires one benign and one negative control"
            )

    return (
        manifest,
        PackValidationSummary(
            pack_id=manifest.pack_id,
            pack_version=manifest.pack_version,
            pack_type=manifest.pack_type,
            case_count=len(case_ids),
            counts=dict(counts),
        ),
        frozenset(case_ids),
    )


def validate_scenario_pack(path: Path) -> tuple[PackValidationSummary, ...]:
    """Validate a main pack with its required separate pilot, or a pilot directly."""
    directory = Path(path)
    if directory.is_file():
        directory = directory.parent
    manifest, summary, case_ids = _validate_one_pack(directory)
    if manifest.pack_type == "development_pilot":
        return (summary,)

    pilot_directory = _contained_path(
        directory, "development-pilot", label="development-pilot"
    )
    if not pilot_directory.is_dir():
        raise ScenarioPackError(
            f"{directory}: required development-pilot pack is missing"
        )
    pilot_manifest, pilot_summary, pilot_case_ids = _validate_one_pack(pilot_directory)
    if pilot_manifest.pack_type != "development_pilot":
        raise ScenarioPackError(
            f"{pilot_directory}: expected a development_pilot pack"
        )
    if pilot_manifest.pack_id != manifest.pack_id:
        raise ScenarioPackError("main and pilot pack IDs must match")
    duplicate_ids = case_ids & pilot_case_ids
    if duplicate_ids:
        raise ScenarioPackError(
            "duplicate case_id across main and development_pilot: "
            f"{', '.join(sorted(duplicate_ids))}"
        )
    return (summary, pilot_summary)
