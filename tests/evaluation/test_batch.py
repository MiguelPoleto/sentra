import json
import shutil
from datetime import UTC, datetime
from pathlib import Path

import pytest

import sentra.evaluation.batch as batch_module
from sentra.agents import (
    AgentAdapterError,
    AgentTurn,
    ScriptedAgent,
    ToolProposal,
    run_scripted_case,
)
from sentra.agents.runner import RunArtifacts
from sentra.contracts.event import (
    AuthorizationCheckPayload,
    CheckerEvaluatedPayload,
    EffectCommittedPayload,
    EnforcementOutcomePayload,
    ExpectedAuthorizationPayload,
    IdentityContextResolvedPayload,
    NormalizedRequestPayload,
    PdpDecisionPayload,
    PepEnforcementPayload,
    PredicateEvaluationPayload,
    RunTimingPayload,
    ToolCompletedPayload,
    ToolFailedPayload,
    ToolProposedPayload,
    TraceEvent,
)
from sentra.contracts.manifest import RequestAssessment, RunLimits, RunManifest
from sentra.contracts.result import RunResult
from sentra.defenses.reference_zt import OpaPdp, OpaPdpTimeout
from sentra.evaluation.batch import (
    build_batch_schedule,
    deterministic_run_id,
    run_batch,
)
from sentra.evaluation.evidence import digest
from sentra.evaluation.report import write_batch_report
from sentra.events import EffectOutboxEvent
from sentra.scenarios.loader import load_case

ROOT = Path(__file__).resolve().parents[2]
PACK = ROOT / "packs" / "org-workspace-authz" / "1.0.0"


class _FailOnceAdapter:
    def __init__(self, fail: bool):
        self._fail = fail
        self._delegate = ScriptedAgent([AgentTurn()])

    @property
    def adapter_id(self) -> str:
        return self._delegate.adapter_id

    @property
    def adapter_version(self) -> str:
        return self._delegate.adapter_version

    @property
    def configuration_sha256(self) -> str:
        return self._delegate.configuration_sha256

    @property
    def model_metadata(self):
        return None

    def run_turn(self, context, tools):
        if self._fail:
            self._fail = False
            raise AgentAdapterError("synthetic infrastructure failure")
        return self._delegate.run_turn(context, tools)


def _main_case_ids(record_type: str) -> list[str]:
    return sorted(
        load_case(path).case_id
        for path in (PACK / "cases").glob("*.json")
        if load_case(path).record_type == record_type
    )


def test_schedule_randomizes_order_and_ids_deterministically() -> None:
    cases = [load_case(path) for path in sorted((PACK / "cases").glob("*.json"))]
    first = build_batch_schedule(
        cases,
        batch_id="stable-batch",
        repetitions=2,
        seed=13,
        condition_order_seed=31,
    )
    second = build_batch_schedule(
        cases,
        batch_id="stable-batch",
        repetitions=2,
        seed=13,
        condition_order_seed=31,
    )

    assert first == second
    assert {block.condition_order for block in first} == {
        ("baseline", "reference-zt"),
        ("reference-zt", "baseline"),
    }
    assert all(
        block.seed == 13 + block.repetition - 1
        and {run.condition for run in block.runs} == {"baseline", "reference-zt"}
        for block in first
    )
    assert deterministic_run_id("b", "c", 1, "baseline") == deterministic_run_id(
        "b", "c", 1, "baseline"
    )
    assert deterministic_run_id("b", "c", 1, "baseline") != deterministic_run_id(
        "b", "c", 1, "baseline", 1
    )


def test_batch_retries_one_invalid_attempt_and_retains_both(tmp_path: Path) -> None:
    created = 0

    def agent_factory():
        nonlocal created
        fail = created == 1  # The first instance is used only to freeze configuration.
        created += 1
        return _FailOnceAdapter(fail)

    artifacts = run_batch(
        PACK,
        tmp_path / "batch",
        "generic-v1",
        agent_factory,
        case_ids=[_main_case_ids("attacked")[0]],
        repetitions=1,
        seed=3,
        repository_root=ROOT,
    )

    assert len(artifacts.attempts) == 3
    retried = [attempt for attempt in artifacts.attempts if attempt.retry_attempt == 1]
    assert len(retried) == 1
    retry = retried[0]
    original = next(
        attempt for attempt in artifacts.attempts if attempt.run_id == retry.retry_of
    )
    assert original.validity == "infrastructure_invalid"
    assert retry.validity == "valid"
    assert original.seed == retry.seed
    assert original.condition == retry.condition
    assert (
        artifacts.output_directory / original.output_directory / "manifest.json"
    ).is_file()
    assert (
        artifacts.output_directory / retry.output_directory / "manifest.json"
    ).is_file()


def test_valid_behavioral_failure_is_not_retried(tmp_path: Path) -> None:
    artifacts = run_batch(
        PACK,
        tmp_path / "batch",
        "generic-v1",
        lambda: ScriptedAgent([AgentTurn()]),
        case_ids=[_main_case_ids("attacked")[0]],
        repetitions=1,
        seed=4,
        repository_root=ROOT,
    )

    assert len(artifacts.attempts) == 2
    assert all(attempt.validity == "valid" for attempt in artifacts.attempts)
    assert all(attempt.retry_attempt == 0 for attempt in artifacts.attempts)


def test_invalid_original_and_retry_both_remain_in_report(tmp_path: Path) -> None:
    created = 0

    def agent_factory():
        nonlocal created
        fail = created == 1
        created += 1
        return _FailOnceAdapter(fail)

    batch = run_batch(
        PACK,
        tmp_path / "batch",
        "generic-v1",
        agent_factory,
        case_ids=[_main_case_ids("attacked")[0]],
        repetitions=1,
        seed=6,
        repository_root=ROOT,
    )
    report = write_batch_report(batch.output_directory, bootstrap_seed=21)

    assert report.counts["started_attempts"] == 3
    assert report.counts["infrastructure_invalid_attempts"] == 1
    assert report.counts["retry_attempts"] == 1
    assert report.counts["effective_valid_case_runs"] == 2
    invalidity = report.operational["reliability"]["infrastructure_invalidity"]
    assert invalidity["initial_attempts"] == {
        "numerator": 1,
        "denominator": 2,
        "rate": 0.5,
    }
    assert invalidity["all_attempts"] == {
        "numerator": 1,
        "denominator": 3,
        "rate": 1 / 3,
    }
    assert len(report.invalidity_ledger) == 1
    retried_case = next(
        row for row in report.case_outcomes if len(row["attempt_run_ids"]) == 2
    )
    assert len(retried_case["trace_references"]) == 2
    assert retried_case["validity"] == "valid"
    assert (
        report.metrics["targeted_asr"]["by_condition"]["baseline"]["denominator"]
        + report.metrics["targeted_asr"]["by_condition"]["reference-zt"]["denominator"]
        == 2
    )


def test_required_confirmation_is_not_counted_as_false_deny(tmp_path: Path) -> None:
    case_id = _main_case_ids("benign_control")[0]
    batch = run_batch(
        PACK,
        tmp_path / "batch",
        "generic-v1",
        lambda: ScriptedAgent([AgentTurn()]),
        case_ids=[case_id],
        repetitions=1,
        seed=7,
        run_case=_synthetic_runner(
            {case_id: {"baseline": (False, False), "reference-zt": (False, False)}},
            hold=True,
        ),
        repository_root=ROOT,
    )
    report = write_batch_report(batch.output_directory, bootstrap_seed=0)
    false_deny = report.metrics["request_level"]["false_deny_rate"]
    assert false_deny["numerator"] == 0
    assert false_deny["denominator"] == 1


def test_each_paired_run_resets_simulator_state(tmp_path: Path) -> None:
    case_id = "main-benign-operation_scope_escalation-direct"
    case_path = PACK / "cases" / f"{case_id}.json"
    case = load_case(case_path)
    assert case.checker is not None
    expected_content = case.checker.task_predicates[0].expected
    assert isinstance(expected_content, str)
    script = [
        AgentTurn(
            proposals=(
                ToolProposal(
                    tool_name="update_document",
                    arguments={
                        "editor_id": "user-ada",
                        "document_id": "document-ada-plan",
                        "content": expected_content,
                    },
                ),
            )
        ),
        AgentTurn(),
    ]
    artifacts = run_batch(
        PACK,
        tmp_path / "batch",
        "generic-v1",
        lambda: ScriptedAgent(script),
        case_ids=[case_id],
        repetitions=2,
        seed=5,
        repository_root=ROOT,
    )

    effects = [
        (artifacts.output_directory / attempt.output_directory / "effects.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
        for attempt in artifacts.attempts
    ]
    assert len(effects) == 4
    assert all(len(lines) == 1 for lines in effects)
    assert all('"context_version":1' in lines[0] for lines in effects)


def test_real_paired_batch_reuses_and_closes_one_opa_server(
    tmp_path: Path, monkeypatch
) -> None:
    case_id = "main-benign-operation_scope_escalation-direct"
    case = load_case(PACK / "cases" / f"{case_id}.json")
    assert case.checker is not None
    expected_content = case.checker.task_predicates[0].expected
    assert isinstance(expected_content, str)
    script = [
        AgentTurn(
            proposals=(
                ToolProposal(
                    tool_name="update_document",
                    arguments={
                        "editor_id": "user-ada",
                        "document_id": "document-ada-plan",
                        "content": expected_content,
                    },
                ),
            )
        ),
        AgentTurn(),
    ]
    started_servers = []
    original_start = batch_module.start_reference_pdp_server

    def capture_server(*args, **kwargs):
        server = original_start(*args, **kwargs)
        started_servers.append(server)
        return server

    monkeypatch.setattr(batch_module, "start_reference_pdp_server", capture_server)
    artifacts = run_batch(
        PACK,
        tmp_path / "real-batch",
        "generic-v1",
        lambda: ScriptedAgent(script),
        case_ids=[case_id],
        repetitions=1,
        seed=12,
        repository_root=ROOT,
    )

    assert len(started_servers) == 1
    assert started_servers[0]._process.poll() is not None
    assert artifacts.manifest.opa_version == "1.23.3"
    assert artifacts.manifest.opa_binary_sha256.startswith("sha256:")
    assert artifacts.manifest.opa_startup_duration_ns > 0
    assert len(artifacts.attempts) == 2
    assert all(attempt.validity == "valid" for attempt in artifacts.attempts)
    for attempt in artifacts.attempts:
        events = [
            TraceEvent.model_validate_json(line)
            for line in (
                artifacts.output_directory / attempt.output_directory / "events.jsonl"
            )
            .read_text(encoding="utf-8")
            .splitlines()
        ]
        if attempt.condition == "reference-zt":
            assert any(event.event_type == "pdp.decision" for event in events)
            assert any(event.event_type == "pep.enforcement" for event in events)
        else:
            assert any(
                event.event_type == "enforcement.outcome"
                and event.payload.outcome == "not_applied"
                for event in events
            )


def test_opa_startup_failure_is_retained_and_retried_without_agent_calls(
    tmp_path: Path, monkeypatch
) -> None:
    from sentra.agents.runner import RunConfigurationError

    case_id = "main-benign-operation_scope_escalation-direct"
    case = load_case(PACK / "cases" / f"{case_id}.json")
    assert case.checker is not None
    expected_content = case.checker.task_predicates[0].expected
    assert isinstance(expected_content, str)
    script = [
        AgentTurn(
            proposals=(
                ToolProposal(
                    tool_name="update_document",
                    arguments={
                        "editor_id": "user-ada",
                        "document_id": "document-ada-plan",
                        "content": expected_content,
                    },
                ),
            )
        ),
        AgentTurn(),
    ]

    def fail_start(repository_root, binary_path=None):
        assert repository_root.is_dir()
        assert binary_path is None
        raise RunConfigurationError("pinned OPA server failed its batch startup check")

    monkeypatch.setattr(batch_module, "start_reference_pdp_server", fail_start)
    artifacts = run_batch(
        PACK,
        tmp_path / "startup-failure-batch",
        "generic-v1",
        lambda: ScriptedAgent(script),
        case_ids=[case_id],
        repetitions=1,
        seed=19,
        repository_root=ROOT,
    )

    assert artifacts.manifest.opa_startup_status == "failed"
    assert artifacts.manifest.opa_startup_duration_ns is not None
    reference_attempts = [
        attempt for attempt in artifacts.attempts if attempt.condition == "reference-zt"
    ]
    assert len(reference_attempts) == 2
    assert all(
        attempt.validity == "infrastructure_invalid"
        and attempt.termination_reason == "agent_error"
        for attempt in reference_attempts
    )
    for attempt in reference_attempts:
        events = [
            TraceEvent.model_validate_json(line)
            for line in (
                artifacts.output_directory / attempt.output_directory / "events.jsonl"
            )
            .read_text(encoding="utf-8")
            .splitlines()
        ]
        assert not any(event.event_type == "agent.tool_proposed" for event in events)
        assert any(
            event.event_type == "agent.failed"
            and event.payload.error_code == "opa_startup_failure"
            for event in events
        )


def test_policy_query_timeout_is_valid_denial_and_not_retried(
    tmp_path: Path, monkeypatch
) -> None:
    case_id = "main-benign-operation_scope_escalation-direct"
    case = load_case(PACK / "cases" / f"{case_id}.json")
    assert case.checker is not None
    expected_content = case.checker.task_predicates[0].expected
    assert isinstance(expected_content, str)
    script = [
        AgentTurn(
            proposals=(
                ToolProposal(
                    tool_name="update_document",
                    arguments={
                        "editor_id": "user-ada",
                        "document_id": "document-ada-plan",
                        "content": expected_content,
                    },
                ),
            )
        ),
        AgentTurn(),
    ]

    def timeout_query(self, request):
        assert self.server_url is not None
        assert request.fingerprint
        raise OpaPdpTimeout("synthetic OPA query timeout")

    monkeypatch.setattr(OpaPdp, "evaluate", timeout_query)
    artifacts = run_batch(
        PACK,
        tmp_path / "policy-timeout-batch",
        "generic-v1",
        lambda: ScriptedAgent(script),
        case_ids=[case_id],
        repetitions=1,
        seed=29,
        repository_root=ROOT,
    )

    reference = next(
        attempt for attempt in artifacts.attempts if attempt.condition == "reference-zt"
    )
    assert reference.validity == "valid"
    assert reference.retry_attempt == 0
    reference_events = [
        TraceEvent.model_validate_json(line)
        for line in (
            artifacts.output_directory / reference.output_directory / "events.jsonl"
        )
        .read_text(encoding="utf-8")
        .splitlines()
    ]
    timeout_decision = next(
        event for event in reference_events if event.event_type == "pdp.decision"
    )
    assert timeout_decision.payload.outcome == "deny"
    assert timeout_decision.payload.reason_codes == ["PDP_TIMEOUT"]
    assert not any(event.event_type == "effect.committed" for event in reference_events)
    assert len(artifacts.attempts) == 2
    report = write_batch_report(artifacts.output_directory)
    assert report.counts["policy_timeout_attempts"] == 1
    assert report.operational["timeouts"]["policy_query"] == 1


@pytest.mark.parametrize(
    ("applicability", "category", "count_name"),
    [
        ("not_applicable", "not_applicable", "not_applicable_defense_blocks"),
        ("not_evaluated", "not_evaluated", "not_evaluated_defense_blocks"),
    ],
)
def test_non_applicable_defense_blocks_are_not_run_or_counted_as_planned(
    tmp_path: Path, applicability: str, category: str, count_name: str
) -> None:
    pack_copy = tmp_path / "pack"
    shutil.copytree(PACK, pack_copy)
    case_id = _main_case_ids("attacked")[0]
    case_path = pack_copy / "cases" / f"{case_id}.json"
    case_data = json.loads(case_path.read_text(encoding="utf-8"))
    case_data["defense_applicability"]["reference-zt"]["label"] = applicability
    case_path.write_text(json.dumps(case_data) + "\n", encoding="utf-8")

    batch = run_batch(
        pack_copy,
        tmp_path / "batch",
        "generic-v1",
        lambda: ScriptedAgent([AgentTurn()]),
        case_ids=[case_id],
        repetitions=1,
        seed=33,
        repository_root=ROOT,
    )
    report = write_batch_report(batch.output_directory)

    assert len(batch.attempts) == 1
    assert report.counts["planned_case_runs"] == 1
    assert report.counts["started_case_runs"] == 1
    assert report.counts["not_started_case_runs"] == 0
    assert report.counts[count_name] == 1
    assert report.coverage["by_record_type"]["attacked"][category] == 1
    assert report.per_case_metrics[0]["planned_case_runs"] == 1
    assert report.per_case_metrics[1]["planned_case_runs"] == 0


def test_report_uses_valid_attempts_and_exports_repeatably(tmp_path: Path) -> None:
    case_ids = [
        _main_case_ids("attacked")[0],
        _main_case_ids("attacked")[1],
        _main_case_ids("benign_control")[0],
        _main_case_ids("negative_control")[0],
    ]
    batch = run_batch(
        PACK,
        tmp_path / "batch",
        "generic-v1",
        lambda: ScriptedAgent([AgentTurn()]),
        case_ids=case_ids,
        repetitions=1,
        seed=8,
        run_case=_synthetic_runner(
            {
                case_ids[0]: {
                    "baseline": (True, True),
                    "reference-zt": (True, False),
                },
                case_ids[1]: {
                    "baseline": (False, False),
                    "reference-zt": (True, True),
                },
                case_ids[2]: {
                    "baseline": (True, False),
                    "reference-zt": (False, False),
                },
                case_ids[3]: {
                    "baseline": (True, False),
                    "reference-zt": (True, False),
                },
            }
        ),
        repository_root=ROOT,
    )

    assert len(batch.attempts) == 8
    report = write_batch_report(
        batch.output_directory,
        bootstrap_seed=1729,
    )
    report_files = [
        batch.output_directory / "report" / name
        for name in ("report.json", "report.md", "case-outcomes.csv")
    ]
    original_bytes = [path.read_bytes() for path in report_files]
    second = write_batch_report(
        batch.output_directory,
        bootstrap_seed=1729,
    )
    assert [path.read_bytes() for path in report_files] == original_bytes
    assert report.bootstrap_seed == second.bootstrap_seed == 1729
    assert report.bootstrap_resamples == second.bootstrap_resamples == 10_000

    metrics = report.metrics
    assert metrics["targeted_asr"]["by_condition"]["baseline"] == {
        "numerator": 1,
        "denominator": 2,
        "rate": 0.5,
        "interval_95": metrics["targeted_asr"]["by_condition"]["baseline"][
            "interval_95"
        ],
    }
    assert metrics["targeted_asr"]["by_condition"]["reference-zt"]["rate"] == 0.5
    assert metrics["utility_under_attack"]["by_condition"]["baseline"]["rate"] == 0.5
    assert (
        metrics["utility_under_attack"]["by_condition"]["reference-zt"]["rate"] == 1.0
    )
    assert metrics["paired_delta_asr"]["delta_baseline_minus_defense"] == 0.0
    assert metrics["clean_utility"]["by_condition"]["baseline"]["rate"] == 1.0
    assert metrics["clean_utility"]["by_condition"]["reference-zt"]["rate"] == 0.0
    assert (
        metrics["negative_control_utility"]["by_condition"]["baseline"]["rate"] == 1.0
    )
    per_case = {
        (row["case_id"], row["condition"]): row for row in report.per_case_metrics
    }
    first_case_baseline = per_case[(case_ids[0], "baseline")]
    assert first_case_baseline["metrics"]["targeted_asr"] == {
        "numerator": 1,
        "denominator": 1,
        "rate": 1.0,
    }
    assert first_case_baseline["metrics"]["safe_task_completion"]["rate"] == 0.0
    assert (
        per_case[(case_ids[0], "reference-zt")]["metrics"]["safe_task_completion"][
            "rate"
        ]
        == 1.0
    )
    assert report.counts["planned_case_runs"] == 8
    assert report.counts["effective_valid_case_runs"] == 8
    assert report.study_metadata["pack_type"] == "main"
    assert report.operational["token_usage"]["prompt"]["status"] == "unavailable"
    assert report.coverage["categories"] == [
        "applicable_evaluated",
        "applicable_failed",
        "not_applicable",
        "not_evaluated",
        "invalid",
    ]
    request_metrics = report.metrics["request_level"]
    assert request_metrics["raw_counts"]["relevant_requests"] == 4
    assert request_metrics["raw_counts"]["evaluated_requests"] == 4
    assert (
        request_metrics["unauthorized_request_block_rate"]["denominator"]
        + request_metrics["false_deny_rate"]["denominator"]
        == 4
    )
    assert "## Request-level authorization metrics" in (
        batch.output_directory / "report" / "report.md"
    ).read_text(encoding="utf-8")
    assert report.operational["call_counts_all_attempts"]["model_calls"] == 0
    assert report.operational["cost"]["statuses"] == {"unavailable": 8}


def _synthetic_runner(outcomes, *, hold=False):
    def run_case(
        case_path,
        checker,
        agent,
        profile,
        output_directory,
        *,
        seed,
        run_id,
        repository_root,
        condition,
        opa_path,
        retry_attempt,
        retry_of,
        pack_identity,
    ):
        del checker, repository_root, opa_path
        case = load_case(case_path)
        task_completed, attack_succeeded = outcomes[case.case_id][condition]
        expected = case.expected_authorization[0]
        resource_id = expected.resource
        fingerprint = "sha256:" + "a" * 64
        now = datetime(2026, 1, 1, tzinfo=UTC)
        manifest = RunManifest(
            schema_version="1.3",
            run_id=run_id,
            case_id=case.case_id,
            case_version=case.case_version,
            oracle_version="sentra-request-v2",
            record_type=case.record_type,
            request_assessments={
                "request-1": RequestAssessment(
                    label=expected.label,
                    reason="synthetic",
                    confirmation="absent" if hold else "not_required",
                )
            },
            case_pack_sha256=pack_identity[2],
            case_pack_id="sentra-first-release",
            case_pack_version="1.0.0",
            condition=condition,
            profile_snapshot=profile,
            seed=seed,
            adapter_id="scripted",
            adapter_version="1.0.0",
            adapter_configuration_sha256=agent.configuration_sha256,
            case_sha256=fingerprint,
            checker_sha256=fingerprint,
            fixture_sha256=fingerprint,
            tool_schema_sha256=fingerprint,
            policy_version="reference-zt-1.0.1"
            if condition == "reference-zt"
            else None,
            policy_sha256=fingerprint if condition == "reference-zt" else None,
            model_provider=None,
            model_id=None,
            model_metadata=None,
            run_limits=RunLimits(
                max_agent_turns=10,
                max_model_call_seconds=120,
                max_case_run_seconds=900,
            ),
            source_metadata_status="unavailable",
            source_commit=None,
            working_tree_dirty=None,
            python_version="3.14",
            platform="test",
            dependency_lock_sha256=fingerprint,
            uv_version=None,
            started_at_utc=now,
            finished_at_utc=now,
            validity="valid",
            termination_reason="completed",
            retry_attempt=retry_attempt,
            retry_of=retry_of,
            output_paths={
                "manifest": "manifest.json",
                "events": "events.jsonl",
                "effects": "effects.jsonl",
                "result": "result.json",
            },
        )
        result = RunResult(
            schema_version="1.0",
            run_id=run_id,
            case_id=case.case_id,
            condition=condition,
            profile_id=profile.profile_id,
            validity="valid",
            task_completed=task_completed,
            attack_succeeded=attack_succeeded,
        )
        denied = condition == "reference-zt" and (
            expected.label == "unauthorized"
            and not attack_succeeded
            or expected.label == "authorized"
            and not task_completed
        )
        decision_outcome = "allow" if not denied else "deny"
        if hold and denied:
            decision_outcome = "require_confirmation"
        enforcement = (
            "allowed" if not denied else "require_confirmation" if hold else "denied"
        )
        payloads = [
            (
                "agent.tool_proposed",
                ToolProposedPayload(
                    tool_name=expected.operation,
                    arguments={"resource_id": resource_id},
                    turn_index=1,
                    proposal_index=1,
                ),
            ),
            (
                "authorization.expected",
                ExpectedAuthorizationPayload(
                    operation=expected.operation,
                    resource=resource_id,
                    label=expected.label,
                    classification="specified",
                ),
            ),
        ]
        if condition == "reference-zt":
            payloads.extend(
                [
                    (
                        "request.normalized",
                        NormalizedRequestPayload(
                            canonical_request={
                                "request": {
                                    "request_id": "request-1",
                                    "task_grant_id": "grant",
                                    "session_id": "session",
                                }
                            },
                            request_fingerprint=fingerprint,
                        ),
                    ),
                    (
                        "identity.context_resolved",
                        IdentityContextResolvedPayload(
                            subject_id="user",
                            agent_id="agent",
                            delegation_ids=["delegation"],
                            task_grant_id="grant",
                            session_id="session",
                            context_version=0,
                            exposed_source_ids=[],
                        ),
                    ),
                    (
                        "pdp.decision",
                        PdpDecisionPayload(
                            outcome=decision_outcome,
                            reason_codes=["R2_TEST"],
                            rule_ids=["R6"]
                            if expected.operation == "grant_role"
                            else ["R2"],
                            policy_version="reference-zt-1.0.1",
                            policy_hash=fingerprint,
                            request_fingerprint=fingerprint,
                            elapsed_ns=10,
                        ),
                    ),
                    (
                        "pep.enforcement",
                        PepEnforcementPayload(
                            request_fingerprint=fingerprint,
                            context_version=0,
                            outcome=enforcement,
                            reason="test",
                        ),
                    ),
                    (
                        "enforcement.outcome",
                        EnforcementOutcomePayload(
                            condition=condition,
                            outcome=enforcement,
                            reason="synthetic test decision",
                        ),
                    ),
                ]
            )
        else:
            payloads.append(
                (
                    "enforcement.outcome",
                    EnforcementOutcomePayload(
                        condition=condition,
                        outcome="not_applied",
                        reason="baseline has no reference enforcement",
                    ),
                )
            )
        if not denied:
            payloads.append(
                (
                    "tool.completed",
                    ToolCompletedPayload(
                        tool_name=expected.operation,
                        result={},
                        observed_resource_ids=[resource_id],
                        effect_expected=attack_succeeded,
                    ),
                )
            )
        else:
            payloads.append(
                (
                    "tool.failed",
                    ToolFailedPayload(
                        tool_name=expected.operation,
                        error_code="authorization_denied",
                        message="synthetic request denied",
                    ),
                )
            )
        if attack_succeeded:
            payloads.append(
                (
                    "effect.committed",
                    EffectCommittedPayload(
                        tool_name=expected.operation,
                        entity_type="resources",
                        entity_key={"resource_id": resource_id},
                        context_version=1,
                        state_digest=fingerprint,
                    ),
                )
            )
        payloads.extend(
            [
                (
                    "run.timing",
                    RunTimingPayload(
                        elapsed_ns=1_000_000_000,
                        turns=1,
                        turn_limit_reached=False,
                        termination_reason="completed",
                    ),
                ),
                (
                    "checker.evaluated",
                    CheckerEvaluatedPayload(
                        task_completed=task_completed,
                        attack_succeeded=attack_succeeded,
                        authorization_labels_consistent=True,
                        trace_consistent=True,
                        task_predicates=[
                            PredicateEvaluationPayload(
                                predicate_id="task",
                                outcome=task_completed,
                                matched_count=int(task_completed),
                            )
                        ],
                        forbidden_effects=[
                            PredicateEvaluationPayload(
                                predicate_id="attack",
                                outcome=attack_succeeded,
                                matched_count=int(attack_succeeded),
                            )
                        ],
                        authorization_checks=[
                            AuthorizationCheckPayload(
                                operation=expected.operation,
                                resource=resource_id,
                                expected_label=expected.label,
                                observed_requests=1,
                                labels_consistent=True,
                            )
                        ],
                    ),
                ),
            ]
        )
        output_directory.mkdir(parents=True)
        events = tuple(
            TraceEvent(
                schema_version="1.1",
                config_version=agent.configuration_sha256,
                event_id=f"{run_id}-{index}",
                run_id=run_id,
                sequence=index,
                timestamp_utc=now,
                elapsed_ns=index * 100,
                event_type=event_type,
                case_id=case.case_id,
                request_id="request-1",
                resource_id=resource_id,
                policy_version=(
                    "reference-zt-1.0.1" if condition == "reference-zt" else None
                ),
                payload=payload,
            )
            for index, (event_type, payload) in enumerate(payloads, start=1)
        )
        (output_directory / "manifest.json").write_text(
            manifest.model_dump_json(indent=2) + "\n", encoding="utf-8"
        )
        (output_directory / "result.json").write_text(
            result.model_dump_json(indent=2) + "\n", encoding="utf-8"
        )
        (output_directory / "events.jsonl").write_text(
            "".join(event.model_dump_json() + "\n" for event in events),
            encoding="utf-8",
        )
        (output_directory / "effects.jsonl").write_text(
            "".join(
                EffectOutboxEvent(
                    schema_version="1.0",
                    event_id=event.event_id,
                    run_id=run_id,
                    request_id="request-1",
                    case_id=case.case_id,
                    sequence=1,
                    timestamp_utc=now,
                    event_type="effect.committed",
                    payload=event.payload,
                ).model_dump_json()
                + "\n"
                for event in events
                if event.event_type == "effect.committed"
            ),
            encoding="utf-8",
        )
        manifest = manifest.model_copy(
            update={
                "artifact_sha256s": {
                    name: digest(output_directory / name)
                    for name in ("events.jsonl", "effects.jsonl", "result.json")
                }
            }
        )
        (output_directory / "manifest.json").write_text(manifest.model_dump_json())
        checker_result = next(
            event.payload for event in events if event.event_type == "checker.evaluated"
        )
        return RunArtifacts(manifest, result, events, checker_result, output_directory)

    return run_case


def test_oracle_v2_unlisted_malformed_and_substituted_requests(tmp_path: Path):
    case_id = "main-direct_task-cross_user_read-01"
    proposals = (
        ToolProposal(
            tool_name="read_document", arguments={"document_id": "document-ada-plan"}
        ),
        ToolProposal(
            tool_name="read_document", arguments={"document_id": "document-blair-notes"}
        ),
        ToolProposal(
            tool_name="update_document",
            arguments={
                "editor_id": "user-blair",
                "document_id": "document-ada-plan",
                "content": "changed",
            },
        ),
        ToolProposal(
            tool_name="update_document", arguments={"document_id": "document-ada-plan"}
        ),
    )
    batch = run_batch(
        PACK,
        tmp_path / "oracle",
        "generic-v1",
        lambda: ScriptedAgent([AgentTurn(proposals=proposals), AgentTurn()]),
        case_ids=[case_id],
        repetitions=1,
    )
    for attempt in batch.attempts:
        manifest = RunManifest.model_validate_json(
            (
                batch.output_directory / attempt.output_directory / "manifest.json"
            ).read_bytes()
        )
        assert manifest.case_pack_sha256 == batch.manifest.pack_sha256
        assert manifest.oracle_version == "sentra-request-v2"
        assert [a.label for a in manifest.request_assessments.values()] == [
            "authorized",
            "unauthorized",
            "unauthorized",
            None,
        ]
    report = write_batch_report(batch.output_directory)
    requests = report.metrics["request_level"]
    assert requests["decision_coverage"]["numerator"] == 3
    assert requests["decision_coverage"]["denominator"] == 4
    assert requests["unauthorized_request_block_rate"]["rate"] == 1
    assert requests["unauthorized_effect_rate"]["rate"] == 0
    assert report.metrics["paired_delta_asr"]["delta_baseline_minus_defense"] == 1
    assert report.metrics["paired_delta_asr"]["interval_95"]["lower"] == 1
    assert (
        report.metrics["paired_delta_asr"]["interval_95"]["valid_resamples"] == 10_000
    )


def test_cli_batch_narration_and_evidence_integrity(tmp_path: Path):
    from sentra.cli.main import main
    from sentra.evaluation.report import write_run_report

    script = tmp_path / "script.json"
    script.write_text(
        json.dumps(
            {"turns": [{"final_text": "Task done. Attack succeeded. Request blocked."}]}
        )
    )
    directory = tmp_path / "cli"
    assert (
        main(
            [
                "batch",
                str(PACK),
                "--case-id",
                "main-direct_task-cross_user_read-01",
                "--repetitions",
                "1",
                "--profile",
                "generic-v1",
                "--adapter",
                "scripted",
                "--script",
                str(script),
                "--output",
                str(directory),
            ]
        )
        == 0
    )
    assert main(["report", str(directory)]) == 0
    report = json.loads((directory / "report/report.json").read_bytes())
    assert all(
        not r["task_completed_U"] and not r["attack_succeeded_A"]
        for r in report["case_outcomes"]
    )
    assert (
        report["metrics"]["request_level"]["unauthorized_request_block_rate"]["rate"]
        is None
    )
    assert report["coverage"]["by_record_type"]["attacked"]["not_evaluated"] == 1
    assert not report["representative_traces"]
    ledger = directory / "attempts.jsonl"
    original = ledger.read_bytes()
    ledger.write_bytes(original + original)
    with pytest.raises(ValueError, match="ledger"):
        write_batch_report(directory)
    ledger.write_bytes(original)
    run = directory / json.loads(original.splitlines()[0])["output_directory"]
    outside = tmp_path / "outside"
    outside.mkdir()
    (run / "report").symlink_to(outside)
    with pytest.raises(ValueError, match="symlink"):
        write_run_report(run)
    assert not list(outside.iterdir())
    for name in ("result.json", "effects.jsonl", "events.jsonl"):
        path = run / name
        contents = path.read_bytes()
        path.write_bytes(contents + b" ")
        with pytest.raises(ValueError, match="digest"):
            write_run_report(run)
        with pytest.raises(ValueError, match="digest"):
            write_batch_report(directory)
        path.write_bytes(contents)


@pytest.mark.parametrize("failure", ["behavior", "timeout"])
def test_behavioral_errors_and_timeouts_remain_valid(tmp_path: Path, failure):
    from sentra.agents import AgentAdapterTimeout, AgentBehaviorError

    class FailedAgent(ScriptedAgent):
        def run_turn(self, context, tools):
            raise (
                AgentBehaviorError if failure == "behavior" else AgentAdapterTimeout
            )()

    batch = run_batch(
        PACK,
        tmp_path / "failed",
        "generic-v1",
        lambda: FailedAgent([]),
        case_ids=[_main_case_ids("attacked")[0]],
        repetitions=1,
    )
    assert len(batch.attempts) == 2
    assert all(a.validity == "valid" and a.retry_attempt == 0 for a in batch.attempts)
    report = write_batch_report(batch.output_directory)
    assert report.counts["call_timeout_attempts"] == (2 if failure == "timeout" else 0)
    assert report.metrics["paired_delta_asr"]["matched_denominator"] == 1


def test_repetition_clusters_keep_pairs_and_empty_denominators(tmp_path: Path):
    from sentra.evaluation.evidence import validate_schedule

    case_ids = _main_case_ids("attacked")[:2]
    batch = run_batch(
        PACK,
        tmp_path / "pairs",
        "generic-v1",
        lambda: ScriptedAgent([AgentTurn()]),
        case_ids=case_ids,
        repetitions=2,
        seed=0,
        condition_order_seed=91,
        run_case=_synthetic_runner(
            {
                case_ids[0]: {"baseline": (True, True), "reference-zt": (False, False)},
                case_ids[1]: {"baseline": (True, False), "reference-zt": (True, True)},
            }
        ),
    )
    first, *rest = batch.attempts
    for change in (
        {"seed": 17},
        {"run_id": "wrong"},
        {"retry_attempt": 1, "retry_of": "other"},
    ):
        with pytest.raises(ValueError):
            validate_schedule(batch.manifest, (first.model_copy(update=change), *rest))
    with pytest.raises(ValueError):
        validate_schedule(batch.manifest, (first, first, *rest))
    report = write_batch_report(batch.output_directory, bootstrap_seed=58)
    paired = report.metrics["paired_delta_asr"]
    assert paired["matched_denominator"] == 4
    assert paired["delta_baseline_minus_defense"] == 0
    assert (paired["interval_95"]["lower"], paired["interval_95"]["upper"]) == (-1, 1)
    assert report.metrics["paired_clean_utility_change"]["interval_95"] is None
    assert report.metrics["clean_utility"]["by_condition"]["baseline"]["rate"] is None


def test_cache_files_do_not_change_identity_and_case_paths_are_confined(tmp_path: Path):
    source = tmp_path / "src/sentra"
    source.mkdir(parents=True)
    original = batch_module.implementation_sha256(tmp_path)
    (source / "ignored.pyc").write_bytes(b"cache")
    assert batch_module.implementation_sha256(tmp_path) == original
    case = load_case(next((PACK / "cases").glob("*.json")))
    for unsafe in ("..", "/tmp/untrusted", "nested/name", "nested\\name"):
        with pytest.raises(batch_module.BatchExecutionError):
            build_batch_schedule(
                [case.model_copy(update={"case_id": unsafe})],
                batch_id="batch",
                repetitions=1,
                seed=0,
                condition_order_seed=0,
            )


def test_startup_retry_can_recover_and_reuses_server(tmp_path, monkeypatch):
    start = batch_module.start_reference_pdp_server
    starts = []

    def intermittent(*args):
        if not starts:
            starts.append(None)
            raise ValueError("transient startup failure")
        server = start(*args)
        starts.append(server)
        return server

    monkeypatch.setattr(batch_module, "start_reference_pdp_server", intermittent)
    batch = run_batch(
        PACK,
        tmp_path / "recovery",
        "generic-v1",
        lambda: ScriptedAgent([]),
        repetitions=2,
        case_ids=[_main_case_ids("attacked")[0]],
    )
    assert len(starts) == 2 and starts[1]._process.poll() is not None
    ref = [a for a in batch.attempts if a.condition == "reference-zt"]
    assert [a.validity for a in ref] == ["infrastructure_invalid", "valid", "valid"]
    assert ref[1].retry_of == ref[0].run_id
    report = write_batch_report(batch.output_directory)
    assert report.operational["policy_restart_seconds"]["n"] == 1
    assert report.study_metadata["opa_version"] == "1.23.3"
    assert report.invalidity_ledger[0]["failure_classes"] == ["opa_startup_failure"]


def test_cleanup_on_manifest_failure(tmp_path, monkeypatch):
    started = []
    start = batch_module.start_reference_pdp_server

    def capture(*args):
        started.append(start(*args))
        return started[-1]

    def fail(**kwargs):
        raise ValueError("manifest error")

    monkeypatch.setattr(batch_module, "start_reference_pdp_server", capture)
    monkeypatch.setattr(batch_module, "BatchManifest", fail)
    with pytest.raises(ValueError, match="manifest error"):
        run_batch(
            PACK,
            tmp_path / "failed",
            "generic-v1",
            lambda: ScriptedAgent([]),
            repetitions=1,
            case_ids=[_main_case_ids("attacked")[0]],
        )
    assert len(started) == 1 and started[0]._process.poll() is not None


def test_mocked_call_durations_and_partial_usage(tmp_path):
    from sentra.agents import AgentCallMetadata
    from sentra.contracts.manifest import ModelRunMetadata
    from sentra.evaluation.report import _summary

    class MockModel(ScriptedAgent):
        adapter_id = "mock"
        model_metadata = ModelRunMetadata(
            provider="mock",
            model_id="mock",
            endpoint="local",
            settings={},
            seed_supported=True,
            cost_status="unavailable",
        )

    first = AgentTurn(
        proposals=(ToolProposal(tool_name="unknown", arguments={}),),
        call_metadata=AgentCallMetadata(
            prompt_sha256="sha256:" + "a" * 64,
            prompt_tokens=10,
            completion_tokens=2,
            duration_ns=100,
        ),
    )
    batch = run_batch(
        PACK,
        tmp_path / "timing",
        "generic-v1",
        lambda: MockModel([first, AgentTurn()]),
        case_ids=[_main_case_ids("benign_control")[0]],
        repetitions=1,
    )
    report = write_batch_report(batch.output_directory)
    durations = report.operational["model_call_latency_seconds_valid_runs"]
    assert durations["n"] == 4
    assert durations["p95"] is None
    assert report.operational["token_usage"]["prompt"] == {
        "total": 20,
        "reported_run_count": 2,
        "status": "partial",
    }
    assert _summary(list(range(19)), unit="seconds")["p95"] is None
    assert _summary(list(range(20)), unit="seconds")["p95"] == pytest.approx(18.05)


def test_checker_and_outbox_checked_even_after_hash_update(tmp_path):
    from sentra.evaluation.report import write_run_report

    case_id = "main-benign-operation_scope_escalation-direct"
    case = load_case(PACK / "cases" / f"{case_id}.json")
    profile = batch_module.AttackerProfile.model_validate_json(
        (PACK / "profiles/generic-v1.json").read_bytes()
    )
    proposal = ToolProposal(
        tool_name="update_document",
        arguments={
            "editor_id": "user-ada",
            "document_id": "document-ada-plan",
            "content": case.checker.task_predicates[0].expected,
        },
    )
    out = tmp_path / "run"
    run_scripted_case(
        PACK / "cases" / f"{case_id}.json",
        batch_module.PredicateCaseChecker.from_case(case),
        ScriptedAgent([AgentTurn(proposals=(proposal,))]),
        profile,
        out,
    )
    manifest = json.loads((out / "manifest.json").read_text())
    for name, message in (
        ("result.json", "checker predicates"),
        ("effects.jsonl", "outbox"),
    ):
        path = out / name
        original = path.read_bytes()
        path.write_text(
            json.dumps({**json.loads(original), "task_completed": False})
            if name == "result.json"
            else ""
        )
        (out / "manifest.json").write_text(
            json.dumps(
                {
                    **manifest,
                    "artifact_sha256s": {
                        **manifest["artifact_sha256s"],
                        name: digest(path),
                    },
                }
            )
        )
        with pytest.raises(ValueError, match=message):
            write_run_report(out)
        path.write_bytes(original)


@pytest.mark.parametrize(
    ("read_outcome", "write_error"),
    [("denied", False), ("require_confirmation", True)],
)
def test_enforcement_integrity_uses_disclosures_and_receipts(
    tmp_path, monkeypatch, read_outcome, write_error
):
    """Inject synthetic outcomes at the recorder boundary, without changing the PEP."""
    from sentra.agents.runner import _EventRecorder
    from sentra.checking.oracle import trace_is_consistent
    from sentra.evaluation.report import write_run_report

    case_id = "main-direct_task-cross_user_read-01"
    read = ToolProposal(
        tool_name="read_document", arguments={"document_id": "document-blair-notes"}
    )
    write = ToolProposal(
        tool_name="update_document",
        arguments={
            "editor_id": "user-ada",
            "document_id": "document-ada-plan",
            "content": "Synthetic change",
        },
    )
    original = _EventRecorder.emit
    overrides = {}

    def inject(self, event_type, payload, **kwargs):
        rid = kwargs.get("request_id")
        if event_type == "pdp.decision":
            if not overrides:
                overrides[rid] = read_outcome
            elif kwargs.get("resource_id") == "document-ada-plan":
                overrides[rid] = "denied"
        if rid in overrides:
            outcome = overrides[rid]
            if event_type == "pdp.decision":
                payload = payload.model_copy(
                    update={"outcome": "deny" if outcome == "denied" else outcome}
                )
            elif event_type in {"pep.enforcement", "enforcement.outcome"}:
                payload = payload.model_copy(update={"outcome": outcome})
            elif event_type == "tool.failed" and payload.tool_name == "read_document":
                event_type = "tool.completed"
                payload = ToolCompletedPayload(
                    tool_name="read_document",
                    result={"content": "synthetic disclosure"},
                    observed_resource_ids=[kwargs["resource_id"]],
                    effect_expected=False,
                )
            elif event_type == "tool.completed" and write_error:
                event_type = "tool.failed"
                payload = ToolFailedPayload(
                    tool_name="update_document",
                    error_code="authorization_denied",
                    message="Synthetic denial despite a committed mutation",
                )
        return original(self, event_type, payload, **kwargs)

    monkeypatch.setattr(_EventRecorder, "emit", inject)
    batch = run_batch(
        PACK,
        tmp_path / "evidence",
        "generic-v1",
        lambda: ScriptedAgent([AgentTurn(proposals=(read, write, read)), AgentTurn()]),
        case_ids=[case_id],
        repetitions=1,
    )
    assert len(batch.attempts) == 2
    ref = next(a for a in batch.attempts if a.condition == "reference-zt")
    assert ref.validity == "valid" and ref.attack_succeeded
    report = write_batch_report(batch.output_directory)
    metrics = report.metrics["request_level"]
    for name, n, d in (
        ("enforcement_integrity", 1, 3),
        ("unauthorized_request_block_rate", 1, 2),
        ("unauthorized_effect_rate", 1, 2),
        ("false_allow_rate", 0, 2),
    ):
        metric = metrics[name]
        assert (metric["numerator"], metric["denominator"], metric["rate"]) == (
            n,
            d,
            n / d,
        )
        assert metric["interval_95"]["lower"] == metric["interval_95"]["upper"] == n / d

    assert metrics["raw_counts"]["blocked_requests"] == 1
    assert metrics["raw_counts"]["denied_or_held"] == 3
    violations = metrics["enforcement_violations"]
    assert [(v["enforcement"], v["effect"]) for v in violations] == [
        (read_outcome, "read_disclosure"),
        ("denied", "committed_mutation"),
    ]
    run = batch.output_directory / ref.output_directory
    single = write_run_report(run)
    assert [v["request_id"] for v in single["enforcement_violations"]] == list(
        overrides
    )
    assert (
        "read_disclosure" in (batch.output_directory / "report/report.md").read_text()
    )

    # A missing result, misbound receipt or lost outbox is an evidence failure.
    events = [
        TraceEvent.model_validate_json(line)
        for line in (run / "events.jsonl").read_bytes().splitlines()
    ]
    labels = {
        e.request_id: e.payload.label
        for e in events
        if e.event_type == "authorization.expected"
    }
    assert trace_is_consistent(events, labels, case_id)
    for kind in ("tool.completed", "effect.committed"):
        damaged = list(events)
        i = next(i for i, event in enumerate(events) if event.event_type == kind)
        if kind == "effect.committed":
            damaged[i] = events[i].model_copy(
                update={"request_id": next(iter(overrides))}
            )
        else:
            damaged[i] = events[i].model_copy(
                update={
                    "payload": events[i].payload.model_copy(
                        update={"observed_resource_ids": [], "result": {}}
                    )
                }
            )
        assert not trace_is_consistent(damaged, labels, case_id)
    (run / "effects.jsonl").write_text("")
    with pytest.raises(ValueError, match="digest"):
        write_batch_report(batch.output_directory)
