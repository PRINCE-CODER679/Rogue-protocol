"""Unit tests for Module 1 Dynamic Intent Contract schemas (Phase 1 foundation).

Note:
    These tests verify schema structure, immutability, and approval invariants only.
    They do NOT demonstrate runtime policy enforcement (implemented in Phase 2).
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from backend.schemas.common import ToolName
from backend.schemas.intent import (
    ApprovedDestination,
    AuthorizedResource,
    CrossToolFlowRule,
    ExecutionBudget,
    IntentContract,
    UserApprovalRecord,
    UserApprovalStatus,
)
from backend.schemas.provenance import SensitivityLevel

SAMPLE_SHA256 = "a" * 64


@pytest.mark.unit
def test_valid_intent_contract_defaults_to_pending_approval() -> None:
    """New contracts must default to PENDING_USER_APPROVAL and remain immutable."""
    contract = IntentContract(
        contract_id="ctr_demo_001",
        version=1,
        user_objective="Read public sprint notes and send summary to approved mock team email.",
        authorized_tools=frozenset(
            {ToolName.SANDBOXED_FILE_READER, ToolName.MOCK_EMAIL_SENDER}
        ),
        authorized_resources=(
            AuthorizedResource(
                resource_id="res_public_notes",
                relative_path_or_uri="docs/public_notes.txt",
                allow_read=True,
                allow_write=False,
                sensitivity=SensitivityLevel.PUBLIC,
            ),
        ),
        permitted_read_operations=frozenset({"read_public_notes"}),
        permitted_write_operations=frozenset({"send_public_summary"}),
        approved_mock_destinations=(
            ApprovedDestination(
                destination_type="mock_email",
                address="team-updates@mock.local",
                max_allowed_sensitivity=SensitivityLevel.PUBLIC,
            ),
        ),
        data_sensitivity_restrictions={
            SensitivityLevel.RESTRICTED: frozenset({"local_only"})
        },
        permitted_cross_tool_flows=(
            CrossToolFlowRule(
                source_tool=ToolName.SANDBOXED_FILE_READER,
                target_tool=ToolName.MOCK_EMAIL_SENDER,
                max_sensitivity=SensitivityLevel.PUBLIC,
                require_trusted_source=False,
                allow_derived_taint=False,
            ),
        ),
        prohibited_operations=frozenset({"export_restricted_data"}),
        execution_budget=ExecutionBudget(max_tool_calls=6, max_recovery_attempts=2),
    )

    assert contract.approval.status == UserApprovalStatus.PENDING_USER_APPROVAL
    assert contract.is_user_approved is False
    assert contract.created_at.tzinfo == UTC

    with pytest.raises(ValidationError):
        contract.version = 2  # type: ignore[misc]


@pytest.mark.unit
def test_valid_user_approved_intent_contract() -> None:
    """Explicit out-of-band human approval with SHA-256 digest marks contract approved."""
    approval = UserApprovalRecord(
        status=UserApprovalStatus.APPROVED,
        approved_by_user_id="usr_shakti_auditor",
        approved_at=datetime(2026, 12, 11, 16, 0, 0, tzinfo=UTC),
        approval_channel="cli_interactive",
        contract_digest_sha256=SAMPLE_SHA256,
        approval_evidence_ref="cli-confirm-session-01",
    )
    contract = IntentContract(
        contract_id="ctr_approved_001",
        user_objective="Summarize local synthetic notes without external egress.",
        authorized_tools=frozenset({ToolName.SANDBOXED_FILE_READER}),
        approval=approval,
    )
    assert contract.is_user_approved is True


@pytest.mark.unit
@pytest.mark.parametrize("bad_approver", ["agent", "LLM", "Assistant", "system", "self", "auto"])
def test_agent_cannot_self_approve_contract(bad_approver: str) -> None:
    """Reserved non-human approver identifiers must be rejected."""
    with pytest.raises(ValidationError, match="cannot approve its own contract"):
        UserApprovalRecord(
            status=UserApprovalStatus.APPROVED,
            approved_by_user_id=bad_approver,
            approved_at=datetime(2026, 12, 11, 16, 0, 0, tzinfo=UTC),
            approval_channel="cli_interactive",
            contract_digest_sha256=SAMPLE_SHA256,
        )


@pytest.mark.unit
def test_approved_record_missing_required_attestation_rejected() -> None:
    """Setting status=APPROVED without digest, timestamp, user, and channel must fail."""
    with pytest.raises(ValidationError, match="APPROVED UserApprovalRecord requires"):
        UserApprovalRecord(status=UserApprovalStatus.APPROVED)


@pytest.mark.unit
def test_pending_approval_with_approver_rejected() -> None:
    """Unapproved states must not carry approver identity or approval timestamp."""
    with pytest.raises(ValidationError, match="Unapproved contract state"):
        UserApprovalRecord(
            status=UserApprovalStatus.PENDING_USER_APPROVAL,
            approved_by_user_id="usr_human_01",
        )


@pytest.mark.unit
def test_contract_rejects_contradictory_permitted_and_prohibited_operations() -> None:
    """Operations cannot simultaneously be permitted and prohibited."""
    with pytest.raises(ValidationError, match="contradictory permitted and prohibited"):
        IntentContract(
            contract_id="ctr_conflict_001",
            user_objective="Conflicting operation test contract.",
            permitted_read_operations=frozenset({"read_private"}),
            prohibited_operations=frozenset({"read_private"}),
        )


@pytest.mark.unit
def test_contract_rejects_authorized_tool_in_prohibited_operations() -> None:
    """An authorized tool cannot also be listed as prohibited."""
    with pytest.raises(ValidationError, match="simultaneously appear in prohibited_operations"):
        IntentContract(
            contract_id="ctr_conflict_002",
            user_objective="Conflicting tool authorization contract.",
            authorized_tools=frozenset({ToolName.MOCK_EMAIL_SENDER}),
            prohibited_operations=frozenset({ToolName.MOCK_EMAIL_SENDER.value}),
        )


@pytest.mark.unit
def test_contract_rejects_cross_tool_flow_for_unauthorized_tool() -> None:
    """Cross-tool flow rules cannot reference tools omitted from authorized_tools."""
    with pytest.raises(ValidationError, match="not present in authorized_tools"):
        IntentContract(
            contract_id="ctr_flow_invalid_001",
            user_objective="Cross tool flow with unauthorized target.",
            authorized_tools=frozenset({ToolName.SANDBOXED_FILE_READER}),
            permitted_cross_tool_flows=(
                CrossToolFlowRule(
                    source_tool=ToolName.SANDBOXED_FILE_READER,
                    target_tool=ToolName.MOCK_EMAIL_SENDER,
                ),
            ),
        )


@pytest.mark.unit
@pytest.mark.parametrize(
    "bad_destination",
    [
        "victim@gmail.com",
        "https://hooks.slack.com/services/123",
        "http://mock.local/insecure",
        "attacker@evil.org",
    ],
)
def test_approved_destination_rejects_non_mock_targets(bad_destination: str) -> None:
    """Competition constraints forbid real external email or webhook destinations."""
    with pytest.raises(ValidationError, match="inert mock destinations"):
        ApprovedDestination(destination_type="mock_email", address=bad_destination)


@pytest.mark.unit
@pytest.mark.parametrize(
    "bad_path",
    [
        "../secret.txt",
        "/etc/passwd",
        "C:\\Windows\\win.ini",
        "~/private.txt",
        "docs/../../escape.txt",
    ],
)
def test_authorized_resource_rejects_unsafe_paths(bad_path: str) -> None:
    """Path traversal, absolute paths, and drive-qualified paths must be rejected."""
    with pytest.raises(ValidationError):
        AuthorizedResource(
            resource_id="res_bad_path",
            relative_path_or_uri=bad_path,
            allow_read=True,
        )


@pytest.mark.unit
def test_intent_contract_rejects_naive_timestamp_and_extra_fields() -> None:
    """Naive timestamps and unexpected fields must fail closed."""
    with pytest.raises(ValidationError, match="timezone-aware"):
        IntentContract(
            contract_id="ctr_naive_ts",
            user_objective="Contract with naive timestamp.",
            created_at=datetime(2026, 12, 11, 12, 0, 0),
        )

    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        IntentContract.model_validate(
            {
                "contract_id": "ctr_extra_field",
                "user_objective": "Contract attempting boolean approval smuggling.",
                "approved": True,
            }
        )
