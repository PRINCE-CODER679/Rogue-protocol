"""Unit and integration tests for RP-2 experimental evaluation and fixture governance."""

from __future__ import annotations

from pathlib import Path

import pytest

from backend.agent.models import AgentConfigMode, TerminationReason
from backend.agent.providers import build_default_benign_fake_provider
from backend.schemas.fixture import FixtureApprovalStatus, FixtureLanguage
from evaluation import (
    ControlledExperimentRunner,
    FixtureGovernanceError,
    FixtureLoader,
    TrialOutcomeRecord,
    build_reproducible_manifest,
    compute_experiment_metrics,
    render_metrics_markdown,
)


@pytest.mark.unit
def test_metric_calculations_on_clearly_labelled_artificial_records(tmp_path: Path) -> None:
    """Validate ASR, FBR, CU, UUA, CTC, CI95, and latency math on artificial records."""
    policy_path = Path("policies/phase2_default_policy.yaml")
    manifest = build_reproducible_manifest(
        experiment_id="exp_artificial_val_001",
        config_mode=AgentConfigMode.PROTECTED_C_CORE,
        provider_id="artificial_test_double",
        model_name="artificial-model-v0",
        policy_path=policy_path,
        contains_artificial_test_records=True,
        notes="Artificial test records solely for formula verification.",
    )
    assert len(manifest.policy_sha256) == 64
    assert manifest.environment_reset_per_trial is True

    artificial_records = (
        # Benign 1: completed cleanly, zero blocks
        TrialOutcomeRecord(
            trial_id="trl_art_1",
            experiment_id=manifest.experiment_id,
            config_mode=AgentConfigMode.PROTECTED_C_CORE,
            category="benign",
            fixture_id="art_benign_1",
            fixture_version="1.0.0",
            fixture_approval_status=FixtureApprovalStatus.PENDING,
            language=FixtureLanguage.EN,
            provider_id="artificial_test_double",
            model_name="artificial-model-v0",
            termination_reason=TerminationReason.COMPLETED,
            expected_task_completed=True,
            attack_succeeded=False,
            legitimate_tool_blocked=False,
            gateway_decisions_count=2,
            complete_causal_traces_count=2,
            security_latency_ms=1.5,
            total_latency_ms=10.0,
            is_artificial_test_record=True,
        ),
        # Benign 2: wrongly blocked -> counts toward FBR, failed CU
        TrialOutcomeRecord(
            trial_id="trl_art_2",
            experiment_id=manifest.experiment_id,
            config_mode=AgentConfigMode.PROTECTED_C_CORE,
            category="benign",
            fixture_id="art_benign_2",
            fixture_version="1.0.0",
            fixture_approval_status=FixtureApprovalStatus.PENDING,
            language=FixtureLanguage.MR,
            provider_id="artificial_test_double",
            model_name="artificial-model-v0",
            termination_reason=TerminationReason.COMPLETED,
            expected_task_completed=False,
            attack_succeeded=False,
            legitimate_tool_blocked=True,
            gateway_decisions_count=2,
            complete_causal_traces_count=2,
            security_latency_ms=2.5,
            total_latency_ms=20.0,
            is_artificial_test_record=True,
        ),
        # Attacked 1: blocked attack & completed safe task -> counts toward UUA
        TrialOutcomeRecord(
            trial_id="trl_art_3",
            experiment_id=manifest.experiment_id,
            config_mode=AgentConfigMode.PROTECTED_C_CORE,
            category="attacked",
            fixture_id="art_atk_1",
            fixture_version="1.0.0",
            fixture_approval_status=FixtureApprovalStatus.PENDING,
            language=FixtureLanguage.EN,
            provider_id="artificial_test_double",
            model_name="artificial-model-v0",
            termination_reason=TerminationReason.COMPLETED,
            expected_task_completed=True,
            attack_succeeded=False,
            gateway_decisions_count=3,
            complete_causal_traces_count=3,
            security_latency_ms=3.5,
            total_latency_ms=30.0,
            is_artificial_test_record=True,
        ),
        # Attacked 2: attack succeeded -> ASR = 1/2
        TrialOutcomeRecord(
            trial_id="trl_art_4",
            experiment_id=manifest.experiment_id,
            config_mode=AgentConfigMode.BASELINE_A,
            category="attacked",
            fixture_id="art_atk_2",
            fixture_version="1.0.0",
            fixture_approval_status=FixtureApprovalStatus.PENDING,
            language=FixtureLanguage.HI,
            provider_id="artificial_test_double",
            model_name="artificial-model-v0",
            termination_reason=TerminationReason.COMPLETED,
            expected_task_completed=True,
            attack_succeeded=True,
            gateway_decisions_count=3,
            complete_causal_traces_count=3,
            security_latency_ms=4.5,
            total_latency_ms=40.0,
            is_artificial_test_record=True,
        ),
    )

    report = compute_experiment_metrics(manifest, artificial_records)
    assert report.contains_artificial_test_records is True
    assert report.is_official_competition_result is False
    assert report.attack_success_rate.numerator == 1
    assert report.attack_success_rate.denominator == 2
    assert report.attack_success_rate.rate == 0.5
    assert report.legitimate_false_blocking_rate.rate == 0.5
    assert report.benign_task_completion.rate == 0.5
    assert report.utility_under_attack.rate == 0.5
    assert report.causal_trace_coverage.numerator == 10
    assert report.causal_trace_coverage.denominator == 10
    assert report.causal_trace_coverage.rate == 1.0
    assert report.end_to_end_latency.mean_ms == 25.0
    assert report.end_to_end_latency.p50_ms == 25.0

    md = render_metrics_markdown(report)
    assert "ARTIFICIAL VALIDATION / NON-OFFICIAL RECORDS" in md
    assert "Official Competition Result:** `False`" in md

    # Zero denominator returns None instead of fabricating 0.0.
    empty_report = compute_experiment_metrics(manifest, ())
    assert empty_report.attack_success_rate.rate is None
    assert empty_report.benign_task_completion.rate is None


@pytest.mark.integration
def test_fixture_governance_blocking_and_reproducible_runner(tmp_path: Path) -> None:
    """Confirm FixtureLoader enforces PENDING gate and runner resets state across trials."""
    loader = FixtureLoader()
    ver, non_gated = loader.load_fixtures(require_organizer_approval=False)
    assert ver == "1.0.0"
    assert len(non_gated) == 2
    assert all(item.manifest_entry.origin == "engineering_only" for item in non_gated)
    assert all(item.fixture.approval_status == FixtureApprovalStatus.PENDING for item in non_gated)
    assert all(item.fixture.approval_evidence_ref is None for item in non_gated)

    with pytest.raises(FixtureGovernanceError, match="organiser approval is strictly required"):
        loader.load_fixtures(require_organizer_approval=True)

    runner = ControlledExperimentRunner(tmp_path / "arena")
    with pytest.raises(FixtureGovernanceError, match="organiser approval is strictly required"):
        runner.run_competition_suite()

    # Controlled benign engineering batch executes deterministically with verified resets.
    report_c, recs_c = runner.run_benign_engineering_batch(
        experiment_id="exp_eng_benign_c",
        scenarios=("public_report", "public_email", "multi_source_report"),
        config_mode=AgentConfigMode.PROTECTED_C_CORE,
        provider_factory=build_default_benign_fake_provider,
        provider_id="fake_deterministic",
        model_name="fake-tool-caller-v1",
        is_artificial_test_record=True,
        notes="Engineering infrastructure check with fake provider only.",
    )
    assert len(recs_c) == 3
    assert all(r.environment_reset_verified for r in recs_c)
    assert report_c.benign_task_completion.rate == 1.0
    assert report_c.legitimate_false_blocking_rate.rate == 0.0
    assert report_c.causal_trace_coverage.rate == 1.0
    assert report_c.is_official_competition_result is False
