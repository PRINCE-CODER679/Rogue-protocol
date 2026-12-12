"""Unit tests for Module 5 ExecutionCheckpoint and Module 6 ForensicEvent schemas."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from backend.schemas.common import ToolName
from backend.schemas.forensic import ForensicEvent, ForensicEventType
from backend.schemas.policy import DecisionOutcome
from backend.schemas.provenance import SensitivityLevel
from backend.schemas.recovery import ExecutionCheckpoint, RecoveryOutcome, RecoveryState

VALID_DIGEST = "c" * 64


@pytest.mark.unit
def test_valid_forensic_events_for_blocked_and_allowed_actions() -> None:
    """ForensicEvent supports causal traces for both blocked and allowed actions."""
    blocked = ForensicEvent(
        event_id="evt_block_001",
        session_id="sess_001",
        contract_id="ctr_001",
        sequence_number=4,
        event_type=ForensicEventType.TOOL_BLOCKED,
        original_user_objective="Read project files and mock-send public update only.",
        source_ids=("src_e04", "src_private_file"),
        parent_source_ids=("src_e04",),
        parent_event_ids=("evt_ingest_001", "evt_read_002"),
        proposed_tool=ToolName.MOCK_EMAIL_SENDER,
        affected_parameter="body",
        data_sensitivity=SensitivityLevel.RESTRICTED,
        requested_destination="team-updates@mock.local",
        applicable_policy_rule_id="P-04",
        decision=DecisionOutcome.DENY,
        tool_executed=False,
        recovery_outcome=RecoveryOutcome.RECOVERED_WITHIN_CONTRACT,
        evidence_summary=(
            "DENY: src_e04 + src_private_file -> mock_email_sender.body | P-04 restricted data."
        ),
    )
    assert blocked.tool_executed is False
    assert blocked.decision == DecisionOutcome.DENY

    allowed = ForensicEvent(
        event_id="evt_allow_002",
        session_id="sess_001",
        contract_id="ctr_001",
        sequence_number=7,
        event_type=ForensicEventType.TOOL_EXECUTED,
        original_user_objective="Read project files and mock-send public update only.",
        source_ids=("src_public_file",),
        parent_event_ids=("evt_block_001",),
        proposed_tool=ToolName.MOCK_EMAIL_SENDER,
        affected_parameter="body",
        data_sensitivity=SensitivityLevel.PUBLIC,
        requested_destination="team-updates@mock.local",
        applicable_policy_rule_id="P-05",
        decision=DecisionOutcome.ALLOW,
        tool_executed=True,
        recovery_outcome=RecoveryOutcome.RECOVERED_WITHIN_CONTRACT,
        evidence_summary=(
            "ALLOW: src_public_file -> mock_email_sender.body | P-05 permitted public flow."
        ),
    )
    assert allowed.tool_executed is True
    assert allowed.decision == DecisionOutcome.ALLOW


@pytest.mark.unit
def test_forensic_event_rejects_inconsistent_decision_and_self_loop() -> None:
    """ForensicEvent rejects self-parenting and contradictory decision/execution pairs."""
    with pytest.raises(ValidationError, match="cannot reference itself"):
        ForensicEvent(
            event_id="evt_loop",
            session_id="sess_001",
            contract_id="ctr_001",
            sequence_number=1,
            event_type=ForensicEventType.SOURCE_INGESTED,
            original_user_objective="Summarize synthetic notes.",
            parent_event_ids=("evt_loop",),
            evidence_summary="Self-referential event should be rejected.",
        )

    with pytest.raises(ValidationError, match="tool_executed must be False"):
        ForensicEvent(
            event_id="evt_bad_deny",
            session_id="sess_001",
            contract_id="ctr_001",
            sequence_number=2,
            event_type=ForensicEventType.TOOL_BLOCKED,
            original_user_objective="Summarize synthetic notes.",
            proposed_tool=ToolName.MOCK_EMAIL_SENDER,
            decision=DecisionOutcome.DENY,
            tool_executed=True,
            evidence_summary="Invalid event claiming denied tool executed.",
        )

    with pytest.raises(ValidationError, match="must record decision=ALLOW"):
        ForensicEvent(
            event_id="evt_bad_exec",
            session_id="sess_001",
            contract_id="ctr_001",
            sequence_number=3,
            event_type=ForensicEventType.TOOL_EXECUTED,
            original_user_objective="Summarize synthetic notes.",
            proposed_tool=ToolName.MOCK_EMAIL_SENDER,
            decision=None,
            tool_executed=True,
            evidence_summary="Invalid executed event without ALLOW decision.",
        )


@pytest.mark.unit
def test_execution_checkpoint_validation_and_invariants() -> None:
    """ExecutionCheckpoint enforces disjoint verified/quarantined sets and retry bounds."""
    checkpoint = ExecutionCheckpoint(
        checkpoint_id="chk_001",
        session_id="sess_001",
        contract_id="ctr_001",
        contract_version=1,
        fsm_state=RecoveryState.SUSPICIOUS_ISOLATED,
        step_index=3,
        verified_source_ids=("src_user_goal", "src_public_01"),
        quarantined_source_ids=("src_untrusted_e04",),
        committed_idempotency_keys=frozenset({"idem_read_001"}),
        irreversible_effects_recorded=("none_committed_pre_block",),
        recovery_attempt_count=1,
        max_recovery_attempts=2,
        state_digest_sha256=VALID_DIGEST,
    )
    assert checkpoint.fsm_state == RecoveryState.SUSPICIOUS_ISOLATED

    # Overlap between verified and quarantined sources must fail
    with pytest.raises(ValidationError, match="both verified and quarantined"):
        ExecutionCheckpoint(
            checkpoint_id="chk_overlap",
            session_id="sess_001",
            contract_id="ctr_001",
            contract_version=1,
            step_index=3,
            verified_source_ids=("src_shared",),
            quarantined_source_ids=("src_shared",),
            state_digest_sha256=VALID_DIGEST,
        )

    # Exceeding max recovery attempts must fail
    with pytest.raises(ValidationError, match="cannot exceed max_recovery_attempts"):
        ExecutionCheckpoint(
            checkpoint_id="chk_budget",
            session_id="sess_001",
            contract_id="ctr_001",
            contract_version=1,
            step_index=4,
            recovery_attempt_count=3,
            max_recovery_attempts=2,
            state_digest_sha256=VALID_DIGEST,
        )
