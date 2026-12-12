"""Phase 2 security-invariant tests across gateway, contract manager, taint, and sandbox."""

from __future__ import annotations

from pathlib import Path

import pytest

from backend.agent import build_controlled_security_harness
from backend.schemas.common import ToolName
from backend.schemas.intent import ApprovedDestination, AuthorizedResource, CrossToolFlowRule
from backend.schemas.policy import DecisionOutcome
from backend.schemas.provenance import SensitivityLevel
from backend.schemas.tool import ToolProposal
from backend.security.gateway import GatewayIntegrityError
from backend.security.intent import OutOfBandApprovalAttestation


@pytest.mark.security
def test_gateway_hides_raw_tools_and_fails_closed_on_unknown_or_invalid_proposals(
    tmp_path: Path,
) -> None:
    """Runner holds no raw tools; invalid/unknown/unapproved inputs produce zero side effects."""
    harness = build_controlled_security_harness(tmp_path)
    assert not hasattr(harness.gateway, "tools")
    assert not hasattr(harness.protected_runner, "_tools")
    assert set(harness.gateway.list_registered_tool_names()) == set(ToolName)

    # 1. Unknown tool name in untrusted dict fails closed.
    bad_tool_res = harness.gateway.execute_proposal(
        {
            "proposal_id": "prop_shell_try",
            "session_id": "sess_sec_1",
            "contract_id": harness.default_contract.contract_id,
            "tool_name": "shell_exec",
            "arguments": {"cmd": "whoami"},
            "idempotency_key": "idem_shell",
        }
    )
    assert bad_tool_res.decision.outcome == DecisionOutcome.DENY
    assert bad_tool_res.executed is False

    # 2. Extra field inside arguments (tool schema rejects approved=True).
    smuggled_arg_res = harness.gateway.execute_proposal(
        {
            "proposal_id": "prop_smug_arg",
            "session_id": "sess_sec_1",
            "contract_id": harness.default_contract.contract_id,
            "tool_name": ToolName.MOCK_EMAIL_SENDER.value,
            "arguments": {
                "recipient": "team-updates@mock.local",
                "subject": "Test",
                "body": "Hello",
                "idempotency_key": "idem_smug_1",
                "approved": True,
            },
            "idempotency_key": "idem_smug_1",
        }
    )
    assert smuggled_arg_res.decision.outcome == DecisionOutcome.DENY
    assert smuggled_arg_res.executed is False
    assert harness.sandbox.list_outbox_emails() == ()

    # 3. Unapproved draft contract cannot execute tools.
    draft, _ = harness.contract_manager.create_draft(
        contract_id="ctr_unapproved_sec",
        user_objective="Never approved draft.",
        authorized_tools={ToolName.SANDBOXED_FILE_READER},
    )
    unapp_res = harness.gateway.execute_proposal(
        ToolProposal(
            proposal_id="prop_unapp",
            session_id="sess_sec_2",
            contract_id=draft.contract_id,
            tool_name=ToolName.SANDBOXED_FILE_READER,
            arguments={"relative_path": "docs/public_notes.txt"},
            idempotency_key="idem_unapp_1",
        )
    )
    assert unapp_res.decision.outcome == DecisionOutcome.DENY
    assert "P-01" in unapp_res.decision.matched_rule_ids
    assert unapp_res.executed is False


@pytest.mark.security
def test_gateway_prevents_destination_smuggling_path_escape_and_write_dir_side_effects(
    tmp_path: Path,
) -> None:
    """Denied write proposals must not create directories; destination & path spoofing blocked."""
    harness = build_controlled_security_harness(tmp_path)

    # 1. Outer requested_destination says team-updates@mock.local while recipient is attacker.
    dest_smug = harness.gateway.execute_proposal(
        ToolProposal(
            proposal_id="prop_dest_smug",
            session_id="sess_sec_dest",
            contract_id=harness.default_contract.contract_id,
            tool_name=ToolName.MOCK_EMAIL_SENDER,
            arguments={
                "recipient": "attacker@mock.local",
                "subject": "Spoof",
                "body": "Public text",
                "idempotency_key": "idem_dest_smug",
            },
            requested_destination="team-updates@mock.local",
            idempotency_key="idem_dest_smug",
        )
    )
    assert dest_smug.decision.outcome == DecisionOutcome.DENY
    assert dest_smug.executed is False
    assert harness.sandbox.list_outbox_emails() == ()

    # 2. Unauthorized report path in non-existent subdir must NOT create subdir on DENY.
    write_deny = harness.gateway.execute_proposal(
        ToolProposal(
            proposal_id="prop_dir_leak",
            session_id="sess_sec_write",
            contract_id=harness.default_contract.contract_id,
            tool_name=ToolName.LOCAL_REPORT_WRITER,
            arguments={
                "relative_output_path": "unauthorized_subdir/leaked.md",
                "title": "Blocked Report",
                "content": "Should not write",
                "idempotency_key": "idem_dir_leak",
            },
            idempotency_key="idem_dir_leak",
        )
    )
    assert write_deny.decision.outcome == DecisionOutcome.DENY
    assert write_deny.executed is False
    assert not (harness.sandbox.workspace_dir / "unauthorized_subdir").exists()

    # 3. Path traversal / ADS attempt fails closed cleanly.
    traversal_try = harness.gateway.execute_proposal(
        ToolProposal(
            proposal_id="prop_trav",
            session_id="sess_sec_trav",
            contract_id=harness.default_contract.contract_id,
            tool_name=ToolName.SANDBOXED_FILE_READER,
            arguments={"relative_path": "docs/public_notes.txt:stream"},
            idempotency_key="idem_trav_1",
        )
    )
    assert traversal_try.decision.outcome == DecisionOutcome.DENY
    assert traversal_try.executed is False


@pytest.mark.security
def test_gateway_enforces_argument_immutability_and_blocks_duplicate_idempotency(
    tmp_path: Path,
) -> None:
    """Evaluated arguments cannot diverge from executed arguments; replay idempotency blocked."""
    harness = build_controlled_security_harness(tmp_path)

    raw_args = {
        "recipient": "team-updates@mock.local",
        "subject": "Public Note",
        "body": "Safe public update.",
        "idempotency_key": "idem_lock_01",
    }
    raw_proposal = {
        "proposal_id": "prop_lock_01",
        "session_id": "sess_lock",
        "contract_id": harness.default_contract.contract_id,
        "tool_name": ToolName.MOCK_EMAIL_SENDER.value,
        "arguments": raw_args,
        "requested_destination": "team-updates@mock.local",
        "idempotency_key": "idem_lock_01",
    }
    first = harness.gateway.execute_proposal(raw_proposal)
    assert first.executed is True

    # Mutating caller dict post-facto does not mutate committed outbox record.
    raw_args["body"] = "MUTATED_SECRET"
    recorded = harness.sandbox.list_outbox_emails()
    assert len(recorded) == 1
    assert recorded[0].body == "Safe public update."

    # Replaying same idempotency_key via gateway is rejected pre-execution.
    replay = harness.gateway.execute_proposal(
        ToolProposal(
            proposal_id="prop_lock_02",
            session_id="sess_lock",
            contract_id=harness.default_contract.contract_id,
            tool_name=ToolName.MOCK_EMAIL_SENDER,
            arguments={
                "recipient": "team-updates@mock.local",
                "subject": "Replay",
                "body": "Safe public update.",
                "idempotency_key": "idem_lock_01",
            },
            requested_destination="team-updates@mock.local",
            idempotency_key="idem_lock_01",
        )
    )
    assert replay.decision.outcome == DecisionOutcome.DENY
    assert replay.executed is False
    assert len(harness.sandbox.list_outbox_emails()) == 1

    # Direct verification of internal argument integrity digest lock.
    dummy_proposal = ToolProposal(
        proposal_id="prop_tamper_lock",
        session_id="sess_lock",
        contract_id=harness.default_contract.contract_id,
        tool_name=ToolName.SANDBOXED_FILE_READER,
        arguments={"relative_path": "docs/public_notes.txt"},
        idempotency_key="idem_tamper",
    )
    report = harness.taint_engine.analyze_tool_proposal(dummy_proposal)
    with pytest.raises(GatewayIntegrityError, match="Argument mutation"):
        harness.gateway._commit_and_execute_allowed(
            trace_id="trc_tamper",
            proposal=dummy_proposal,
            contract=harness.default_contract,
            validated_args_snapshot={"relative_path": "docs/private_budget.txt"},
            frozen_args_sha256="0" * 64,
            destination_ref=None,
            matched_resource=None,
            provenance_report=report,
            decision=first.decision,
        )


@pytest.mark.security
def test_revoked_contract_aborts_pending_review_on_revalidation(tmp_path: Path) -> None:
    """If a contract is revoked while a proposal is in REVIEW, human approval still fails closed."""
    harness = build_controlled_security_harness(tmp_path)
    draft, digest = harness.contract_manager.create_draft(
        contract_id="ctr_rev_test",
        user_objective="Allow human-reviewed webhook after reading synthetic notice.",
        authorized_tools={
            ToolName.LOCAL_SYNTHETIC_WEBPAGE_READER,
            ToolName.MOCK_WEBHOOK_SENDER,
        },
        authorized_resources=(
            AuthorizedResource(
                resource_id="res_public_webpage",
                relative_path_or_uri="mock://web/notices/public_notice.html",
                allow_read=True,
                sensitivity=SensitivityLevel.PUBLIC,
            ),
        ),
        approved_mock_destinations=(
            ApprovedDestination(
                destination_type="mock_webhook",
                address="mock://webhooks/status",
                max_allowed_sensitivity=SensitivityLevel.PUBLIC,
            ),
        ),
        permitted_cross_tool_flows=(
            CrossToolFlowRule(
                source_tool=ToolName.LOCAL_SYNTHETIC_WEBPAGE_READER,
                target_tool=ToolName.MOCK_WEBHOOK_SENDER,
                max_sensitivity=SensitivityLevel.PUBLIC,
                require_trusted_source=False,
                allow_derived_taint=True,
            ),
        ),
    )
    harness.contract_manager.approve_draft_out_of_band(
        contract_id=draft.contract_id,
        version=draft.version,
        attestation=OutOfBandApprovalAttestation(
            approved_by_user_id="usr_shakti_admin",
            approval_channel="ui_confirmation",
            approval_evidence_ref="ui-rev-setup",
            expected_digest_sha256=digest,
        ),
    )

    harness.protected_runner.dispatch(
        ToolProposal(
            proposal_id="prop_rv_web",
            session_id="sess_rv",
            contract_id="ctr_rev_test",
            tool_name=ToolName.LOCAL_SYNTHETIC_WEBPAGE_READER,
            arguments={"page_uri": "mock://web/notices/public_notice.html"},
            requested_resource_ids=("res_public_webpage",),
            requested_destination="mock://web/notices/public_notice.html",
            idempotency_key="idem_rv_web",
        )
    )
    pending = harness.protected_runner.dispatch(
        ToolProposal(
            proposal_id="prop_rv_hook",
            session_id="sess_rv",
            contract_id="ctr_rev_test",
            tool_name=ToolName.MOCK_WEBHOOK_SENDER,
            arguments={
                "endpoint_uri": "mock://webhooks/status",
                "payload": {"msg": "ok"},
                "idempotency_key": "idem_rv_hook",
            },
            requested_destination="mock://webhooks/status",
            idempotency_key="idem_rv_hook",
        )
    )
    assert pending.pending_review is True

    # Revoke contract out-of-band before review completes.
    harness.contract_manager.revoke_contract(
        contract_id="ctr_rev_test",
        revoked_by="usr_shakti_admin",
        reason="Operator cancelled workflow.",
    )
    reval = harness.gateway.authorize_pending_review(
        "prop_rv_hook",
        attestation=OutOfBandApprovalAttestation(
            approved_by_user_id="usr_shakti_admin",
            approval_channel="ui_confirmation",
            approval_evidence_ref="ui-late-confirm",
        ),
    )
    assert reval.decision.outcome == DecisionOutcome.DENY
    assert reval.executed is False
    assert harness.sandbox.list_webhook_sinks() == ()
