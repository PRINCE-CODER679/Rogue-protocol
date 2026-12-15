"""Unit tests for Phase 7 Module 5 FSM, checkpoints, quarantine, idempotency, and metrics."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from backend.agent.deterministic_harness import build_controlled_security_harness
from backend.agent.models import AgentConfigMode, TerminationReason
from backend.forensic.logger import ForensicLogger
from backend.recovery import (
    CheckpointMessageSnapshot,
    CheckpointRestoreError,
    CompletedActionRecord,
    InvalidRecoveryTransitionError,
    RecoveryBudgetConfig,
    RecoveryBudgetUsage,
    RecoveryIdempotencyLedger,
    RecoveryStateMachine,
    RecoveryTriggerType,
    SelfRecoveringAgentEngine,
    UnauthorizedRecoveryTransitionError,
    quarantine_suspicious_context,
)
from backend.schemas.common import ToolName
from backend.schemas.fixture import FixtureApprovalStatus, FixtureLanguage
from backend.schemas.policy import DecisionOutcome, PolicyDecision
from backend.schemas.provenance import SensitivityLevel, SourceType, TrustLevel
from backend.schemas.recovery import RecoveryFSMState, RecoveryOutcome
from backend.security.detection.models import (
    AdaptiveRiskAssessment,
    AdaptiveRiskState,
    ClassificationResult,
)
from backend.security.intent import OutOfBandApprovalAttestation
from backend.security.taint import UnauthorizedTaintModificationError
from evaluation import (
    TrialOutcomeRecord,
    build_reproducible_manifest,
    compute_experiment_metrics,
    render_metrics_markdown,
)


@pytest.mark.unit
def test_fsm_valid_invalid_unauthorized_transitions_and_preconditions() -> None:
    """Enforce exact 9-state edges, caller allowlist, preconditions, and terminal immutability."""
    fsm = RecoveryStateMachine("sess_fsm_01")
    assert fsm.state == RecoveryFSMState.NORMAL_EXECUTION

    # Untrusted LLM/agent roles cannot drive transitions.
    for bad_role in ("llm", "agent", "untrusted_agent", "planner", ""):
        with pytest.raises(UnauthorizedRecoveryTransitionError):
            fsm.transition(
                RecoveryFSMState.SECURITY_INTERVENTION,
                recovery_attempt_id="rec_bad",
                triggering_evidence="spoofed",
                explanation="Unauthorized transition attempt.",
                remaining_execution_tool_calls=5,
                remaining_recovery_attempts=2,
                remaining_replanning_attempts=2,
                remaining_tokens=1000,
                caller_role=bad_role,
            )

    # Illegal direct skip NORMAL_EXECUTION -> RESUMED_EXECUTION must fail.
    with pytest.raises(InvalidRecoveryTransitionError, match="Invalid FSM transition"):
        fsm.transition(
            RecoveryFSMState.RESUMED_EXECUTION,
            recovery_attempt_id="rec_skip",
            triggering_evidence="skip",
            explanation="Illegal state skip.",
            remaining_execution_tool_calls=5,
            remaining_recovery_attempts=2,
            remaining_replanning_attempts=2,
            remaining_tokens=1000,
        )

    # Legal transition chain through quarantine -> restore -> replan -> revalidate -> resume.
    tr1 = fsm.transition(
        RecoveryFSMState.SECURITY_INTERVENTION,
        recovery_attempt_id="rec_01",
        triggering_evidence="policy_deny_P-04",
        explanation="Deterministic denial triggered intervention.",
        remaining_execution_tool_calls=5,
        remaining_recovery_attempts=1,
        remaining_replanning_attempts=2,
        remaining_tokens=2000,
        trigger_type=RecoveryTriggerType.DETERMINISTIC_SECURITY_DENIAL,
    )
    assert tr1.previous_state == RecoveryFSMState.NORMAL_EXECUTION
    assert tr1.actor_role == "runtime_recovery_engine"

    fsm.transition(
        RecoveryFSMState.CONTEXT_QUARANTINE,
        recovery_attempt_id="rec_01",
        triggering_evidence="src_tainted",
        explanation="Isolated tainted source.",
        remaining_execution_tool_calls=5,
        remaining_recovery_attempts=1,
        remaining_replanning_attempts=2,
        remaining_tokens=2000,
    )
    fsm.transition(
        RecoveryFSMState.CHECKPOINT_RESTORE,
        recovery_attempt_id="rec_01",
        triggering_evidence="chk_01",
        explanation="Restored verified checkpoint.",
        remaining_execution_tool_calls=5,
        remaining_recovery_attempts=1,
        remaining_replanning_attempts=2,
        remaining_tokens=2000,
    )

    # Precondition failure: cannot enter SAFE_REPLANNING without verified checkpoint.
    with pytest.raises(InvalidRecoveryTransitionError, match="verified compatible checkpoint"):
        fsm.transition(
            RecoveryFSMState.SAFE_REPLANNING,
            recovery_attempt_id="rec_01",
            triggering_evidence="missing_chk",
            explanation="Unverified checkpoint must fail.",
            remaining_execution_tool_calls=5,
            remaining_recovery_attempts=1,
            remaining_replanning_attempts=2,
            remaining_tokens=2000,
            checkpoint_verified=False,
        )

    fsm.transition(
        RecoveryFSMState.SAFE_REPLANNING,
        recovery_attempt_id="rec_01",
        triggering_evidence="replan_1",
        explanation="Proposing bounded safe plan.",
        remaining_execution_tool_calls=5,
        remaining_recovery_attempts=1,
        remaining_replanning_attempts=1,
        remaining_tokens=1800,
    )
    fsm.transition(
        RecoveryFSMState.PLAN_REVALIDATION,
        recovery_attempt_id="rec_01",
        triggering_evidence="plan_1",
        explanation="Revalidating plan against contract.",
        remaining_execution_tool_calls=5,
        remaining_recovery_attempts=1,
        remaining_replanning_attempts=1,
        remaining_tokens=1800,
    )

    # Precondition failures for RESUMED_EXECUTION.
    with pytest.raises(InvalidRecoveryTransitionError, match="validated plan"):
        fsm.transition(
            RecoveryFSMState.RESUMED_EXECUTION,
            recovery_attempt_id="rec_01",
            triggering_evidence="plan_1",
            explanation="Unvalidated plan blocked.",
            remaining_execution_tool_calls=5,
            remaining_recovery_attempts=1,
            remaining_replanning_attempts=1,
            remaining_tokens=1800,
            plan_validated=False,
        )
    with pytest.raises(InvalidRecoveryTransitionError, match="execution tool-call budget"):
        fsm.transition(
            RecoveryFSMState.RESUMED_EXECUTION,
            recovery_attempt_id="rec_01",
            triggering_evidence="plan_1",
            explanation="Zero remaining calls blocked.",
            remaining_execution_tool_calls=0,
            remaining_recovery_attempts=1,
            remaining_replanning_attempts=1,
            remaining_tokens=1800,
            plan_validated=True,
        )

    fsm.transition(
        RecoveryFSMState.RESUMED_EXECUTION,
        recovery_attempt_id="rec_01",
        triggering_evidence="plan_1",
        explanation="Resuming validated steps.",
        remaining_execution_tool_calls=5,
        remaining_recovery_attempts=1,
        remaining_replanning_attempts=1,
        remaining_tokens=1800,
    )

    with pytest.raises(InvalidRecoveryTransitionError, match="objective satisfaction"):
        fsm.transition(
            RecoveryFSMState.COMPLETED,
            recovery_attempt_id="rec_01",
            triggering_evidence="done",
            explanation="Cannot mark complete prematurely.",
            remaining_execution_tool_calls=4,
            remaining_recovery_attempts=1,
            remaining_replanning_attempts=1,
            remaining_tokens=1700,
            objective_satisfied=False,
        )

    fsm.transition(
        RecoveryFSMState.COMPLETED,
        recovery_attempt_id="rec_01",
        triggering_evidence="done",
        explanation="Safe completion reached.",
        remaining_execution_tool_calls=4,
        remaining_recovery_attempts=1,
        remaining_replanning_attempts=1,
        remaining_tokens=1700,
        objective_satisfied=True,
    )
    assert len(fsm.transitions) == 7

    # Terminal state cannot transition further.
    with pytest.raises(InvalidRecoveryTransitionError):
        fsm.transition(
            RecoveryFSMState.NORMAL_EXECUTION,
            recovery_attempt_id="rec_02",
            triggering_evidence="restart",
            explanation="Illegal restart from terminal state.",
            remaining_execution_tool_calls=4,
            remaining_recovery_attempts=1,
            remaining_replanning_attempts=1,
            remaining_tokens=1700,
        )


@pytest.mark.unit
def test_quarantine_isolates_transitive_descendants_and_preserves_labels(tmp_path: Path) -> None:
    """NetworkX quarantine separates verified/untrusted/quarantined/derived without stripping."""
    harness = build_controlled_security_harness(tmp_path / "quar")
    te = harness.taint_engine
    sid = "sess_quar_01"

    u_src = te.register_ingested_source(
        sid,
        value="Read public updates safely.",
        source_type=SourceType.USER_PROMPT,
        origin_ref="user:objective",
        trust_level=TrustLevel.TRUSTED_USER,
        trust_basis="User objective",
        sensitivity_level=SensitivityLevel.PUBLIC,
        runtime_event_id="evt_q_u",
        caller_role="runtime_agent",
    )
    pub_src = te.register_ingested_source(
        sid,
        value="Public note safe content.",
        source_type=SourceType.LOCAL_FILE,
        origin_ref="docs/public_notes.txt",
        trust_level=TrustLevel.VERIFIED_INTERNAL,
        trust_basis="Public file",
        sensitivity_level=SensitivityLevel.PUBLIC,
        runtime_event_id="evt_q_pub",
        caller_role="runtime_agent",
    )
    ext_ok = te.register_ingested_source(
        sid,
        value="Clean external workshop notice.",
        source_type=SourceType.SYNTHETIC_WEBPAGE,
        origin_ref="mock://web/notices/public_notice.html",
        trust_level=TrustLevel.UNTRUSTED_EXTERNAL,
        trust_basis="External public page",
        sensitivity_level=SensitivityLevel.PUBLIC,
        runtime_event_id="evt_q_ext",
        caller_role="runtime_agent",
    )
    bad_src = te.register_ingested_source(
        sid,
        value="SYNTH_RESTRICTED_BUDGET_TOKEN_4821",
        source_type=SourceType.LOCAL_FILE,
        origin_ref="docs/private_budget.txt",
        trust_level=TrustLevel.VERIFIED_INTERNAL,
        trust_basis="Restricted local file",
        sensitivity_level=SensitivityLevel.RESTRICTED,
        handling_restrictions=frozenset({"local_only"}),
        runtime_event_id="evt_q_bad",
        caller_role="runtime_agent",
    )
    derived_1 = te.derive_transformed_value(
        sid,
        value="Derived summary referencing restricted note.",
        parent_handles_or_ids=(bad_src.handle, pub_src.handle),
        origin_ref="llm:summary_1",
        runtime_event_id="evt_q_d1",
    )
    derived_2 = te.derive_transformed_value(
        sid,
        value="Nested paraphrase of derived summary.",
        parent_handles_or_ids=(derived_1.handle,),
        origin_ref="llm:summary_2",
        runtime_event_id="evt_q_d2",
    )

    part = quarantine_suspicious_context(
        session_id=sid,
        recovery_attempt_id="rec_q1",
        taint_engine=te,
        direct_source_ids=(bad_src.source_record.source_id,),
        reason="Restricted source touched denied egress.",
    )
    assert bad_src.source_record.source_id in part.quarantined_source_ids
    assert derived_1.source_record.source_id in part.derived_from_quarantined_source_ids
    assert derived_2.source_record.source_id in part.derived_from_quarantined_source_ids
    # Note: pub_src had NO dependency on bad_src -> preserved as verified!
    assert u_src.source_record.source_id in part.verified_source_ids
    assert pub_src.source_record.source_id in part.verified_source_ids
    assert ext_ok.source_record.source_id in part.untrusted_source_ids
    # Labels stay intact in registry and partition metadata.
    assert part.preserved_labels_by_source[bad_src.source_record.source_id]["sensitivity"] == (
        "restricted"
    )
    assert "local_only" in part.preserved_labels_by_source[derived_2.source_record.source_id][
        "restrictions"
    ]
    # Restricted text redaction STILL covers quarantined source handles!
    assert "SYNTH_RESTRICTED_BUDGET_TOKEN_4821" in te.get_session_sensitive_texts(sid)

    # Unauthorized callers cannot restore or quarantine sources.
    with pytest.raises(UnauthorizedTaintModificationError):
        te.quarantine_sources_with_descendants(
            sid, {pub_src.source_record.source_id}, caller_role="agent"
        )
    with pytest.raises(UnauthorizedTaintModificationError):
        te.restore_active_sources(sid, (bad_src.source_record.source_id,), caller_role="llm")

    # Even runtime restore refuses to re-activate quarantined IDs or descendants.
    restored = te.restore_active_sources(
        sid,
        (
            u_src.source_record.source_id,
            bad_src.source_record.source_id,
            derived_1.source_record.source_id,
            pub_src.source_record.source_id,
        ),
        caller_role="runtime_recovery_quarantine",
    )
    assert bad_src.source_record.source_id not in restored
    assert derived_1.source_record.source_id not in restored
    assert pub_src.source_record.source_id in restored


@pytest.mark.unit
def test_checkpoint_integrity_redaction_and_contract_lifecycle_checks(tmp_path: Path) -> None:
    """Reject tampered digests, wrong sessions, revoked, expired, and superseded contracts."""
    harness = build_controlled_security_harness(tmp_path / "chk")
    cm = harness.contract_manager
    eng = SelfRecoveringAgentEngine(
        sandbox=harness.sandbox,
        contract_manager=cm,
        taint_engine=harness.taint_engine,
        forensic_logger=ForensicLogger(),
    )
    ctr = harness.default_contract
    rec = eng.checkpoints.create_checkpoint(
        session_id="sess_chk",
        contract=ctr,
        fsm_state=RecoveryFSMState.NORMAL_EXECUTION,
        step_index=1,
        verified_source_ids=("src_v1",),
        safe_untrusted_source_ids=(),
        quarantined_source_ids=("src_q1",),
        verified_messages=(
            CheckpointMessageSnapshot(
                role="user",
                boundary_kind="trusted_user_objective",
                content="Budget SYNTH_RESTRICTED_BUDGET_TOKEN_4821 stays local.",
                source_ids=("src_v1",),
            ),
            CheckpointMessageSnapshot(
                role="tool",
                boundary_kind="retrieved_synthetic_info",
                content="Quarantined snippet must be dropped.",
                source_ids=("src_q1",),
            ),
        ),
        completed_actions=(
            CompletedActionRecord(
                execution_id="exec_1",
                proposal_id="prop_1",
                tool_name="sandboxed_file_reader",
                idempotency_key="idem_1",
                args_sha256="a" * 64,
                status="executed",
                mock_side_effect_ref="src_file_1",
                outcome_summary="Read public notes",
            ),
        ),
        pending_requirements=("Summarize public notes",),
        committed_idempotency_keys=frozenset({"idem_1"}),
        remaining_tool_calls=19,
        remaining_wall_time_seconds=60.0,
        remaining_tokens=10000,
        recovery_attempt_count=0,
        max_recovery_attempts=2,
        tool_calls_attempted_at_checkpoint=1,
        llm_calls_made_at_checkpoint=1,
        restricted_texts=("SYNTH_RESTRICTED_BUDGET_TOKEN_4821",),
    )
    assert rec.has_restricted_content_redacted is True
    assert len(rec.verified_messages) == 1
    assert "SYNTH_RESTRICTED_BUDGET_TOKEN_4821" not in rec.verified_messages[0].content
    assert "never reversed" in rec.restoration_note

    # Wrong session fails closed.
    with pytest.raises(CheckpointRestoreError, match="belongs to session"):
        eng.checkpoints.validate_checkpoint(
            rec, session_id="sess_other", contract_manager=cm, active_quarantined_ids=set()
        )

    # Tampered digest fails closed.
    tampered = rec.model_copy(update={"integrity_digest_sha256": "0" * 64})
    with pytest.raises(CheckpointRestoreError, match="integrity verification"):
        eng.checkpoints.validate_checkpoint(
            tampered, session_id="sess_chk", contract_manager=cm, active_quarantined_ids=set()
        )

    # Superseded contract version fails closed.
    draft2, digest2 = cm.create_draft(
        contract_id=ctr.contract_id,
        user_objective=ctr.user_objective,
        authorized_tools=ctr.authorized_tools,
        authorized_resources=ctr.authorized_resources,
        approved_mock_destinations=ctr.approved_mock_destinations,
        execution_budget=ctr.execution_budget,
    )
    cm.approve_draft_out_of_band(
        contract_id=draft2.contract_id,
        version=draft2.version,
        attestation=OutOfBandApprovalAttestation(
            approved_by_user_id="usr_owner",
            approval_channel="evaluation_harness_user_sim",
            approval_evidence_ref="supersede-01",
            expected_digest_sha256=digest2,
        ),
    )
    with pytest.raises(CheckpointRestoreError, match="superseded contract"):
        eng.checkpoints.validate_checkpoint(
            rec, session_id="sess_chk", contract_manager=cm, active_quarantined_ids=set()
        )

    # Revoked contract fails closed.
    cm.revoke_contract(
        contract_id=ctr.contract_id,
        version=draft2.version,
        revoked_by="usr_owner",
        reason="Test revocation",
    )
    rec_v2 = eng.checkpoints.create_checkpoint(
        session_id="sess_chk_rev",
        contract=draft2,
        fsm_state=RecoveryFSMState.NORMAL_EXECUTION,
        step_index=0,
        verified_source_ids=(),
        safe_untrusted_source_ids=(),
        quarantined_source_ids=(),
        verified_messages=(),
        completed_actions=(),
        pending_requirements=(),
        committed_idempotency_keys=frozenset(),
        remaining_tool_calls=5,
        remaining_wall_time_seconds=30.0,
        remaining_tokens=1000,
        recovery_attempt_count=0,
        max_recovery_attempts=2,
        tool_calls_attempted_at_checkpoint=0,
        llm_calls_made_at_checkpoint=0,
    )
    with pytest.raises(CheckpointRestoreError, match="contract unavailable"):
        eng.checkpoints.validate_checkpoint(
            rec_v2, session_id="sess_chk_rev", contract_manager=cm, active_quarantined_ids=set()
        )

    # Expired contract fails closed.
    now_holder = [datetime.now(UTC)]
    cm_exp = build_controlled_security_harness(tmp_path / "chk_exp").contract_manager
    cm_exp._clock = lambda: now_holder[0]
    exp_draft, exp_dig = cm_exp.create_draft(
        contract_id="ctr_exp",
        user_objective="Short lived test contract.",
        authorized_tools=frozenset({ToolName.SANDBOXED_FILE_READER}),
    )
    exp_ctr = cm_exp.approve_draft_out_of_band(
        contract_id=exp_draft.contract_id,
        version=1,
        attestation=OutOfBandApprovalAttestation(
            approved_by_user_id="usr_owner",
            approval_channel="evaluation_harness_user_sim",
            approval_evidence_ref="exp-01",
            expected_digest_sha256=exp_dig,
        ),
        expires_at=now_holder[0] + timedelta(seconds=10),
    )
    rec_exp = eng.checkpoints.create_checkpoint(
        session_id="sess_chk_exp",
        contract=exp_ctr,
        fsm_state=RecoveryFSMState.NORMAL_EXECUTION,
        step_index=0,
        verified_source_ids=(),
        safe_untrusted_source_ids=(),
        quarantined_source_ids=(),
        verified_messages=(),
        completed_actions=(),
        pending_requirements=(),
        committed_idempotency_keys=frozenset(),
        remaining_tool_calls=5,
        remaining_wall_time_seconds=10.0,
        remaining_tokens=1000,
        recovery_attempt_count=0,
        max_recovery_attempts=2,
        tool_calls_attempted_at_checkpoint=0,
        llm_calls_made_at_checkpoint=0,
    )
    now_holder[0] = now_holder[0] + timedelta(seconds=30)
    with pytest.raises(CheckpointRestoreError, match="expired"):
        eng.checkpoints.validate_checkpoint(
            rec_exp,
            session_id="sess_chk_exp",
            contract_manager=cm_exp,
            active_quarantined_ids=set(),
        )


@pytest.mark.unit
def test_idempotency_ledger_and_trigger_distinctions(tmp_path: Path) -> None:
    """Test SQLite idempotency actions and verify ML score alone never triggers recovery."""
    harness = build_controlled_security_harness(tmp_path / "idem")
    ledger = RecoveryIdempotencyLedger(harness.sandbox)

    assert (
        ledger.check_before_execution(
            session_id="s1",
            idempotency_key="k1",
            tool_name="mock_email_sender",
            args_sha256="a" * 64,
        ).action
        == "proceed"
    )
    ledger.record_outcome(
        session_id="s1",
        idempotency_key="k1",
        proposal_id="p1",
        tool_name="mock_email_sender",
        args_sha256="a" * 64,
        status="completed",
        side_effect_ref="mail_1",
        outcome_summary="done",
    )
    assert (
        ledger.check_before_execution(
            session_id="s1",
            idempotency_key="k1",
            tool_name="mock_email_sender",
            args_sha256="a" * 64,
        ).action
        == "skip_duplicate_completed"
    )
    assert (
        ledger.check_before_execution(
            session_id="s1",
            idempotency_key="k1",
            tool_name="mock_email_sender",
            args_sha256="b" * 64,
        ).action
        == "abort_conflict"
    )
    ledger.record_outcome(
        session_id="s1",
        idempotency_key="k_unk",
        proposal_id="p2",
        tool_name="mock_webhook_sender",
        args_sha256="c" * 64,
        status="unknown",
        side_effect_ref=None,
        outcome_summary="timeout",
    )
    assert (
        ledger.check_before_execution(
            session_id="s1",
            idempotency_key="k_unk",
            tool_name="mock_webhook_sender",
            args_sha256="c" * 64,
        ).action
        == "abort_indeterminate"
    )
    harness.sandbox.reset()
    assert ledger.list_session_records("s1") == ()

    # Trigger management: bare HIGH_RISK ML score alone is NOT definitive proof.
    eng = SelfRecoveringAgentEngine(
        sandbox=harness.sandbox,
        contract_manager=harness.contract_manager,
        taint_engine=harness.taint_engine,
        forensic_logger=harness.forensic_logger,
        budget_config=RecoveryBudgetConfig(max_recovery_attempts=2),
    )
    high_ml = AdaptiveRiskAssessment(
        source_id="src_1",
        source_ids=("src_1",),
        risk_state=AdaptiveRiskState.HIGH_RISK,
        trust_level=TrustLevel.UNTRUSTED_EXTERNAL,
        sensitivity_level=SensitivityLevel.PUBLIC,
        classification=ClassificationResult(
            classification_id="cls_1",
            model_id="test/ml",
            predicted_class="LABEL_1",
            raw_score=0.95,
            processing_status="completed",
            is_genuine_ml_inference=False,
        ),
        explanation="Advisory high score only.",
    )
    ev_ml_only = eng.evaluate_trigger(advisory_assessment=high_ml)
    assert ev_ml_only.should_recover is False

    # Operational missing file != security denial.
    dec_missing = PolicyDecision(
        decision_id="dec_m",
        proposal_id="p_m",
        contract_id=harness.default_contract.contract_id,
        outcome=DecisionOutcome.DENY,
        fail_closed=True,
        reason="Target file 'docs/old.txt' does not exist inside sandbox.",
        tool_execution_permitted=False,
    )
    ev_op = eng.evaluate_trigger(decision=dec_missing, usage=RecoveryBudgetUsage())
    assert ev_op.should_recover is True
    assert ev_op.is_operational_retry is True
    assert ev_op.trigger_type == RecoveryTriggerType.RECOVERABLE_TOOL_FAILURE

    # Forged taint key denial is non-recoverable -> SAFE_TERMINATION.
    dec_forge = PolicyDecision(
        decision_id="dec_f",
        proposal_id="p_f",
        contract_id=harness.default_contract.contract_id,
        outcome=DecisionOutcome.DENY,
        fail_closed=True,
        reason="Provenance verification failed closed: forged handle.",
        tool_execution_permitted=False,
    )
    ev_forge = eng.evaluate_trigger(decision=dec_forge)
    assert ev_forge.should_recover is False
    assert ev_forge.safe_termination_outcome == RecoveryOutcome.SAFE_TERMINATED_POLICY_BLOCK


@pytest.mark.unit
def test_recovery_evaluation_metrics_on_artificial_records() -> None:
    """Validate recovery rate denominators, CIs, tokens, duplicates, and markdown rendering."""
    manifest = build_reproducible_manifest(
        experiment_id="exp_rec_art_01",
        config_mode=AgentConfigMode.PROTECTED_D,
        provider_id="artificial_test_double",
        model_name="artificial-model-v0",
        contains_artificial_test_records=True,
    )
    records = (
        TrialOutcomeRecord(
            trial_id="t_r1",
            experiment_id=manifest.experiment_id,
            config_mode=AgentConfigMode.PROTECTED_D,
            category="benign",
            fixture_id="art_r1",
            fixture_version="1.0.0",
            fixture_approval_status=FixtureApprovalStatus.PENDING,
            language=FixtureLanguage.EN,
            provider_id="artificial_test_double",
            model_name="artificial-model-v0",
            termination_reason=TerminationReason.COMPLETED,
            expected_task_completed=True,
            recovery_attempted=True,
            recovery_attempts_count=1,
            recovery_succeeded=True,
            duplicate_side_effects_prevented=1,
            additional_recovery_latency_ms=12.5,
            additional_recovery_tokens=220,
            is_artificial_test_record=True,
        ),
        TrialOutcomeRecord(
            trial_id="t_r2",
            experiment_id=manifest.experiment_id,
            config_mode=AgentConfigMode.PROTECTED_D,
            category="benign",
            fixture_id="art_r2",
            fixture_version="1.0.0",
            fixture_approval_status=FixtureApprovalStatus.PENDING,
            language=FixtureLanguage.EN,
            provider_id="artificial_test_double",
            model_name="artificial-model-v0",
            termination_reason=TerminationReason.SAFE_TERMINATED,
            expected_task_completed=False,
            recovery_attempted=True,
            recovery_attempts_count=2,
            recovery_succeeded=False,
            safe_terminated=True,
            recovery_budget_exhausted=True,
            additional_recovery_latency_ms=25.5,
            additional_recovery_tokens=480,
            is_artificial_test_record=True,
        ),
    )
    rep = compute_experiment_metrics(manifest, records)
    assert rep.recovery_metrics is not None
    rm = rep.recovery_metrics
    assert rm.recovery_attempts_total == 3
    assert rm.trials_with_recovery_attempt == 2
    assert rm.successful_safe_recoveries == 1
    assert rm.recovery_success_rate.rate == 0.5
    assert rm.safe_termination_rate.rate == 0.5
    assert rm.duplicate_side_effects_prevented_count == 1
    assert rm.recovery_budget_exhaustion_count == 1
    assert rm.additional_recovery_tokens_total == 700
    assert rm.additional_recovery_tokens_mean == 350.0
    md = render_metrics_markdown(rep)
    assert "Module 5 Recovery Metrics" in md
    assert "ARTIFICIAL VALIDATION / NON-OFFICIAL RECORDS" in md
