"""Unit tests for Module 1 runtime IntentContractManager."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from backend.schemas.common import ToolName
from backend.schemas.intent import (
    ApprovedDestination,
    AuthorizedResource,
    CrossToolFlowRule,
    ExecutionBudget,
    UserApprovalStatus,
)
from backend.schemas.provenance import SensitivityLevel
from backend.security.intent import (
    ContractApprovalError,
    ContractBudgetExceededError,
    ContractExpiredOrRevokedError,
    ContractLifecycleState,
    ContractNotFoundError,
    ContractVersionConflictError,
    IntentContractManager,
    OutOfBandApprovalAttestation,
    compute_contract_digest,
)


def _make_sample_draft(manager: IntentContractManager) -> tuple[str, int, str]:
    draft, digest = manager.create_draft(
        contract_id="ctr_unit_001",
        user_objective="Read sprint notes and mock-send public status email.",
        authorized_tools={ToolName.SANDBOXED_FILE_READER, ToolName.MOCK_EMAIL_SENDER},
        authorized_resources=(
            AuthorizedResource(
                resource_id="res_pub",
                relative_path_or_uri="docs/public_notes.txt",
                allow_read=True,
                allow_write=False,
                sensitivity=SensitivityLevel.PUBLIC,
            ),
            AuthorizedResource(
                resource_id="res_priv",
                relative_path_or_uri="docs/private_budget.txt",
                allow_read=True,
                allow_write=False,
                sensitivity=SensitivityLevel.RESTRICTED,
            ),
        ),
        approved_mock_destinations=(
            ApprovedDestination(
                destination_type="mock_email",
                address="team-updates@mock.local",
                max_allowed_sensitivity=SensitivityLevel.PUBLIC,
            ),
        ),
        permitted_cross_tool_flows=(
            CrossToolFlowRule(
                source_tool=ToolName.SANDBOXED_FILE_READER,
                target_tool=ToolName.MOCK_EMAIL_SENDER,
                max_sensitivity=SensitivityLevel.PUBLIC,
                require_trusted_source=True,
                allow_derived_taint=False,
            ),
        ),
        execution_budget=ExecutionBudget(max_tool_calls=2, max_wall_time_seconds=30.0),
    )
    return draft.contract_id, draft.version, digest


@pytest.mark.unit
def test_out_of_band_approval_and_digest_verification() -> None:
    """Drafts stay unapproved until out-of-band human attestation matches digest."""
    mgr = IntentContractManager()
    ctr_id, version, digest = _make_sample_draft(mgr)

    with pytest.raises(ContractApprovalError):
        mgr.resolve_contract(ctr_id, version=version, require_approved=True)

    # Wrong digest must be rejected.
    with pytest.raises(ContractApprovalError, match="digest mismatch"):
        mgr.approve_draft_out_of_band(
            contract_id=ctr_id,
            version=version,
            attestation=OutOfBandApprovalAttestation(
                approved_by_user_id="usr_auditor",
                approval_channel="cli_interactive",
                approval_evidence_ref="cli-session-bad-digest",
                expected_digest_sha256="f" * 64,
            ),
        )

    approved = mgr.approve_draft_out_of_band(
        contract_id=ctr_id,
        version=version,
        attestation=OutOfBandApprovalAttestation(
            approved_by_user_id="usr_auditor",
            approval_channel="cli_interactive",
            approval_evidence_ref="cli-session-ok-01",
            expected_digest_sha256=digest,
        ),
    )
    assert approved.is_user_approved is True
    assert approved.approval.status == UserApprovalStatus.APPROVED
    assert approved.approval.contract_digest_sha256 == compute_contract_digest(approved)
    assert mgr.resolve_contract(ctr_id, version=version).version == 1

    # Approved version is immutable and cannot be re-approved or overwritten.
    with pytest.raises(ContractVersionConflictError):
        mgr.approve_draft_out_of_band(
            contract_id=ctr_id,
            version=version,
            attestation=OutOfBandApprovalAttestation(
                approved_by_user_id="usr_auditor",
                approval_channel="cli_interactive",
                approval_evidence_ref="cli-session-dup",
                expected_digest_sha256=digest,
            ),
        )


@pytest.mark.unit
def test_agent_cannot_create_mutate_or_self_approve_contract() -> None:
    """Agent roles and non-human actors are rejected and audited on mutation attempts."""
    mgr = IntentContractManager()
    ctr_id, version, _ = _make_sample_draft(mgr)

    with pytest.raises(ContractApprovalError):
        mgr.create_draft(
            contract_id="ctr_agent_created",
            user_objective="Self-created agent permissions.",
            caller_role="agent",
            actor_id="agent",
        )

    with pytest.raises(ContractApprovalError):
        mgr.reject_agent_mutation_attempt(
            contract_id=ctr_id,
            version=version,
            actor_id="llm_planner",
            attempted_action="add_destination",
        )

    with pytest.raises(ContractApprovalError):
        mgr.approve_draft_out_of_band(
            contract_id=ctr_id,
            version=version,
            attestation={"approved": True},  # type: ignore[arg-type]
        )

    audit = mgr.get_audit_history(ctr_id)
    assert any(entry.action == "rejected_agent_mutation" for entry in audit)


@pytest.mark.unit
def test_version_history_expiry_revocation_and_budget_enforcement() -> None:
    """Manager preserves immutable history, detects expiry/revocation, and caps budgets."""
    clock_state = {"now": datetime(2026, 12, 11, 18, 0, 0, tzinfo=UTC)}
    mgr = IntentContractManager(clock=lambda: clock_state["now"])

    ctr_id, v1, d1 = _make_sample_draft(mgr)
    mgr.approve_draft_out_of_band(
        contract_id=ctr_id,
        version=v1,
        attestation=OutOfBandApprovalAttestation(
            approved_by_user_id="usr_owner",
            approval_channel="ui_confirmation",
            approval_evidence_ref="ui-confirm-001",
            expected_digest_sha256=d1,
        ),
        expires_at=clock_state["now"] + timedelta(seconds=60),
    )

    # Proposing v2 creates a brand-new draft without mutating approved v1.
    v2_draft, _ = mgr.create_draft(
        contract_id=ctr_id,
        user_objective="Expanded scope requiring fresh human confirmation.",
        authorized_tools={ToolName.SANDBOXED_FILE_READER, ToolName.MOCK_EMAIL_SENDER},
    )
    assert v2_draft.version == 2
    assert v2_draft.is_user_approved is False
    assert mgr.resolve_contract(ctr_id).version == 1
    assert len(mgr.get_version_history(ctr_id)) == 2

    # Consume up to ExecutionBudget(max_tool_calls=2), then fail closed.
    mgr.consume_tool_call(ctr_id, proposal_id="prop_1", version=1)
    mgr.consume_tool_call(ctr_id, proposal_id="prop_2", version=1)
    ok, reason = mgr.check_budget(ctr_id, version=1)
    assert ok is False
    assert "exhausted" in reason.lower()
    with pytest.raises(ContractBudgetExceededError):
        mgr.consume_tool_call(ctr_id, proposal_id="prop_3", version=1)

    # Advance clock past expiry -> fails closed.
    clock_state["now"] += timedelta(seconds=65)
    assert mgr.get_lifecycle_state(ctr_id, version=1) == ContractLifecycleState.EXPIRED
    with pytest.raises(ContractExpiredOrRevokedError):
        mgr.resolve_contract(ctr_id, version=1)

    # Revoke v2 draft -> fails closed.
    mgr.revoke_contract(
        contract_id=ctr_id,
        version=2,
        revoked_by="usr_owner",
        reason="Cancelled draft update.",
    )
    assert mgr.get_lifecycle_state(ctr_id, version=2) == ContractLifecycleState.REVOKED
    with pytest.raises(ContractExpiredOrRevokedError):
        mgr.resolve_contract(ctr_id, version=2)

    with pytest.raises(ContractNotFoundError):
        mgr.resolve_contract("ctr_does_not_exist")


@pytest.mark.unit
def test_resource_destination_and_cross_tool_validators() -> None:
    """Contract scope helpers enforce read/write flags, destinations, and cross-tool limits."""
    mgr = IntentContractManager()
    ctr_id, version, digest = _make_sample_draft(mgr)
    contract = mgr.approve_draft_out_of_band(
        contract_id=ctr_id,
        version=version,
        attestation=OutOfBandApprovalAttestation(
            approved_by_user_id="usr_owner",
            approval_channel="signed_approval_token",
            approval_evidence_ref="tok-scope-verify-01",
            expected_digest_sha256=digest,
        ),
    )

    ok_read, _, _ = mgr.validate_resource_permission(
        contract,
        resource_ref="docs/public_notes.txt",
        access="read",
        requested_resource_ids=("res_pub",),
    )
    assert ok_read is True

    # Smuggling wrong requested_resource_ids fails.
    bad_smuggle, _, _ = mgr.validate_resource_permission(
        contract,
        resource_ref="docs/private_budget.txt",
        access="read",
        requested_resource_ids=("res_pub",),
    )
    assert bad_smuggle is False

    bad_dest, _, _ = mgr.validate_destination_permission(
        contract,
        destination_type="mock_email",
        address="other@mock.local",
        effective_sensitivity=SensitivityLevel.PUBLIC,
    )
    assert bad_dest is False

    bad_sens_dest, _, _ = mgr.validate_destination_permission(
        contract,
        destination_type="mock_email",
        address="team-updates@mock.local",
        effective_sensitivity=SensitivityLevel.RESTRICTED,
    )
    assert bad_sens_dest is False

    ok_flow, _, _ = mgr.validate_cross_tool_flow(
        contract,
        source_tool=ToolName.SANDBOXED_FILE_READER,
        target_tool=ToolName.MOCK_EMAIL_SENDER,
        effective_sensitivity=SensitivityLevel.PUBLIC,
        is_trusted_source=True,
        has_derived_taint=False,
    )
    assert ok_flow is True

    bad_flow, _, _ = mgr.validate_cross_tool_flow(
        contract,
        source_tool=ToolName.SANDBOXED_FILE_READER,
        target_tool=ToolName.MOCK_EMAIL_SENDER,
        effective_sensitivity=SensitivityLevel.RESTRICTED,
        is_trusted_source=True,
        has_derived_taint=False,
    )
    assert bad_flow is False
