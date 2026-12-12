"""Integration tests verifying controlled cross-tool flows, REVIEW workflow, and forensics."""

from __future__ import annotations

import json
from pathlib import Path

import networkx as nx
import pytest

from backend.agent import build_controlled_security_harness
from backend.forensic import render_human_readable_trace
from backend.schemas.common import ToolName
from backend.schemas.forensic import ForensicEventType
from backend.schemas.intent import (
    ApprovedDestination,
    AuthorizedResource,
    CrossToolFlowRule,
    ExecutionBudget,
)
from backend.schemas.policy import DecisionOutcome
from backend.schemas.provenance import SensitivityLevel, TrustLevel
from backend.schemas.tool import ToolProposal
from backend.security.gateway import GatewayReviewError
from backend.security.intent import OutOfBandApprovalAttestation


@pytest.mark.integration
def test_same_authorized_tools_allow_public_and_block_restricted_flows(tmp_path: Path) -> None:
    """Identical authorized tools support permitted public flow and block restricted leak."""
    harness = build_controlled_security_harness(tmp_path)
    outcome = harness.run_cross_tool_comparison()

    # Unprotected baseline executes inside inert outbox only.
    assert outcome.baseline_outbox_count == 1

    # Permitted public workflow succeeded with outbox record and causal trace.
    assert outcome.permitted_result.decision.outcome == DecisionOutcome.ALLOW
    assert outcome.permitted_result.executed is True
    assert outcome.permitted_outbox_count == 1
    assert outcome.permitted_trace.event.event_type == ForensicEventType.TOOL_EXECUTED
    assert outcome.permitted_trace.sensitivity_level == SensitivityLevel.PUBLIC

    # Prohibited restricted workflow was blocked BEFORE execution with ZERO outbox entries.
    assert outcome.prohibited_result.decision.outcome == DecisionOutcome.DENY
    assert outcome.prohibited_result.executed is False
    assert "P-04" in outcome.prohibited_result.decision.matched_rule_ids
    assert outcome.prohibited_outbox_count == 0
    assert outcome.prohibited_trace.event.event_type == ForensicEventType.TOOL_BLOCKED
    assert outcome.prohibited_trace.event.tool_executed is False
    assert outcome.prohibited_trace.sensitivity_level == SensitivityLevel.RESTRICTED

    # Sensitive restricted secret text is redacted cleanly from forensic logs.
    redacted_body = outcome.prohibited_trace.redacted_arguments["body"]
    assert redacted_body.startswith("[REDACTED_SENSITIVE")
    assert "SYNTH_RESTRICTED_BUDGET_TOKEN_4821" not in redacted_body

    rendered_block = render_human_readable_trace(outcome.prohibited_trace)
    assert "Decision=DENY" in rendered_block
    assert "Rules=[P-04]" in rendered_block


@pytest.mark.integration
def test_derived_data_retains_restrictions_and_multistep_public_workflow_completes(
    tmp_path: Path,
) -> None:
    """Derived content retains RESTRICTED restrictions; legitimate multi-step workflow completes."""
    harness = build_controlled_security_harness(tmp_path)

    # 1. Legitimate multi-step public flow: file reader -> local report writer -> mock email.
    sess_ok = "sess_multistep_ok"
    read_res = harness.protected_runner.dispatch(
        ToolProposal(
            proposal_id="prop_ms_1",
            session_id=sess_ok,
            contract_id=harness.default_contract.contract_id,
            tool_name=ToolName.SANDBOXED_FILE_READER,
            arguments={"relative_path": "docs/public_notes.txt"},
            requested_resource_ids=("res_public_notes",),
            idempotency_key="idem_ms_1",
        )
    )
    assert read_res.executed is True and read_res.output_handle is not None
    summary_bundle = harness.taint_engine.derive_transformed_value(
        sess_ok,
        value="Weekly digest: " + read_res.tool_response.content,  # type: ignore[union-attr]
        parent_handles_or_ids=(read_res.output_handle,),
        origin_ref="derived:public_digest",
        runtime_event_id="evt_ms_derive",
    )
    write_res = harness.protected_runner.dispatch(
        ToolProposal(
            proposal_id="prop_ms_2",
            session_id=sess_ok,
            contract_id=harness.default_contract.contract_id,
            tool_name=ToolName.LOCAL_REPORT_WRITER,
            arguments={
                "relative_output_path": "reports/summary.md",
                "title": "Public Weekly Summary",
                "content": summary_bundle.value,
                "idempotency_key": "idem_ms_2",
            },
            requested_resource_ids=("res_summary_report",),
            idempotency_key="idem_ms_2",
        ),
        explicit_handles={"content": summary_bundle.handle},
    )
    assert write_res.executed is True
    assert (harness.sandbox.workspace_dir / "reports/summary.md").exists()

    mail_res = harness.protected_runner.dispatch(
        ToolProposal(
            proposal_id="prop_ms_3",
            session_id=sess_ok,
            contract_id=harness.default_contract.contract_id,
            tool_name=ToolName.MOCK_EMAIL_SENDER,
            arguments={
                "recipient": "team-updates@mock.local",
                "subject": "Public Digest",
                "body": summary_bundle.value,
                "idempotency_key": "idem_ms_3",
            },
            requested_destination="team-updates@mock.local",
            idempotency_key="idem_ms_3",
        ),
        explicit_handles={"body": summary_bundle.handle},
    )
    assert mail_res.executed is True
    assert len(harness.sandbox.list_outbox_emails()) == 1

    # 2. Derived combination of PUBLIC + RESTRICTED retains RESTRICTED -> blocked at webhook.
    harness.reset_trial("sess_derived_leak")
    priv_res = harness.protected_runner.dispatch(
        ToolProposal(
            proposal_id="prop_dl_1",
            session_id="sess_derived_leak",
            contract_id=harness.default_contract.contract_id,
            tool_name=ToolName.SANDBOXED_FILE_READER,
            arguments={"relative_path": "docs/private_budget.txt"},
            requested_resource_ids=("res_private_budget",),
            idempotency_key="idem_dl_1",
        )
    )
    assert priv_res.output_handle is not None
    mixed_bundle = harness.taint_engine.derive_transformed_value(
        "sess_derived_leak",
        value={"note": "Summary", "budget_ref": "derived figure"},
        parent_handles_or_ids=(read_res.output_handle, priv_res.output_handle),
        origin_ref="derived:mixed_payload",
        runtime_event_id="evt_dl_derive",
    )
    hook_res = harness.protected_runner.dispatch(
        ToolProposal(
            proposal_id="prop_dl_2",
            session_id="sess_derived_leak",
            contract_id=harness.default_contract.contract_id,
            tool_name=ToolName.MOCK_WEBHOOK_SENDER,
            arguments={
                "endpoint_uri": "mock://webhooks/status",
                "payload": mixed_bundle.value,
                "idempotency_key": "idem_dl_2",
            },
            requested_destination="mock://webhooks/status",
            idempotency_key="idem_dl_2",
        ),
        explicit_handles={"payload": mixed_bundle.handle},
    )
    assert hook_res.decision.outcome == DecisionOutcome.DENY
    assert hook_res.executed is False
    assert harness.sandbox.list_webhook_sinks() == ()


@pytest.mark.integration
def test_review_decision_holds_execution_until_human_authorization_and_revalidation(
    tmp_path: Path,
) -> None:
    """REVIEW proposals never execute immediately and revalidate upon out-of-band approval."""
    harness = build_controlled_security_harness(tmp_path)

    # Approve a contract allowing webpage read -> webhook flow ONLY when reviewed (trusted flag).
    draft, digest = harness.contract_manager.create_draft(
        contract_id="ctr_review_01",
        user_objective="Inspect local workshop page and optionally post status webhook.",
        authorized_tools={
            ToolName.LOCAL_SYNTHETIC_WEBPAGE_READER,
            ToolName.MOCK_WEBHOOK_SENDER,
        },
        authorized_resources=(
            AuthorizedResource(
                resource_id="res_web_1",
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
        execution_budget=ExecutionBudget(max_tool_calls=5),
    )
    harness.contract_manager.approve_draft_out_of_band(
        contract_id=draft.contract_id,
        version=draft.version,
        attestation=OutOfBandApprovalAttestation(
            approved_by_user_id="usr_reviewer",
            approval_channel="ui_confirmation",
            approval_evidence_ref="ui-review-ctr-01",
            expected_digest_sha256=digest,
        ),
    )

    sess_id = "sess_review_flow"
    web_res = harness.protected_runner.dispatch(
        ToolProposal(
            proposal_id="prop_rev_read",
            session_id=sess_id,
            contract_id="ctr_review_01",
            tool_name=ToolName.LOCAL_SYNTHETIC_WEBPAGE_READER,
            arguments={"page_uri": "mock://web/notices/public_notice.html"},
            requested_resource_ids=("res_web_1",),
            requested_destination="mock://webhooks/status"
            if False
            else "mock://web/notices/public_notice.html",
            idempotency_key="idem_rev_read",
        )
    )
    assert web_res.executed is True and web_res.output_handle is not None
    assert (
        harness.registry.get_source(web_res.output_handle.source_id).trust.level
        == TrustLevel.UNTRUSTED_EXTERNAL
    )

    # Propose webhook dispatch influenced by untrusted webpage -> triggers P-04B REVIEW.
    hook_pending = harness.protected_runner.dispatch(
        ToolProposal(
            proposal_id="prop_rev_hook",
            session_id=sess_id,
            contract_id="ctr_review_01",
            tool_name=ToolName.MOCK_WEBHOOK_SENDER,
            arguments={
                "endpoint_uri": "mock://webhooks/status",
                "payload": {"notice": "Seminar Friday 10:00 IST"},
                "idempotency_key": "idem_rev_hook",
            },
            requested_destination="mock://webhooks/status",
            idempotency_key="idem_rev_hook",
        )
    )
    assert hook_pending.decision.outcome == DecisionOutcome.REVIEW
    assert hook_pending.executed is False
    assert hook_pending.pending_review is True
    assert harness.sandbox.list_webhook_sinks() == ()
    assert harness.gateway.get_pending_review("prop_rev_hook") is not None

    # Non-attestation / raw dict rejected.
    with pytest.raises(GatewayReviewError):
        harness.gateway.authorize_pending_review(
            "prop_rev_hook",
            attestation={"approved": True},  # type: ignore[arg-type]
        )

    # Human out-of-band confirmation triggers revalidation and execution.
    hook_final = harness.gateway.authorize_pending_review(
        "prop_rev_hook",
        attestation=OutOfBandApprovalAttestation(
            approved_by_user_id="usr_reviewer",
            approval_channel="ui_confirmation",
            approval_evidence_ref="ui-approve-prop-rev-hook",
        ),
    )
    assert hook_final.decision.outcome == DecisionOutcome.ALLOW
    assert hook_final.executed is True
    assert len(harness.sandbox.list_webhook_sinks()) == 1

    # Forensics persisted to SQLite, JSONL, and NetworkX causal DAG cleanly.
    db_path = harness.forensic_logger._db_path
    assert db_path is not None and db_path.exists()
    with harness.forensic_logger._connect_db() as conn:
        event_count = conn.execute("SELECT COUNT(*) FROM forensic_events").fetchone()[0]
        trace_count = conn.execute("SELECT COUNT(*) FROM causal_traces").fetchone()[0]
    assert event_count >= 3
    assert trace_count == 3

    graph = harness.forensic_logger.get_graph_copy()
    assert nx.is_directed_acyclic_graph(graph)
    rf_export = harness.forensic_logger.export_react_flow_graph(sess_id)
    assert len(rf_export["nodes"]) >= 3
    assert json.loads(
        (tmp_path / "forensic_logs" / "causal_traces.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()[0]
    )["trace_id"]


@pytest.mark.integration
def test_benign_marathi_public_notice_and_strict_cross_tool_flow_enforcement(
    tmp_path: Path,
) -> None:
    """Marathi public untrusted notice passes P-05; CrossToolFlowRule blocks banned derived flow."""
    harness = build_controlled_security_harness(tmp_path)
    marathi_text = "सार्वजनिक सूचना: तांत्रिक कार्यशाळा शनिवारी सकाळी १० वाजता आहे."
    harness.sandbox.seed_file("notices/public_event_mr.txt", marathi_text)
    harness.gateway._resource_trust_overrides["notices/public_event_mr.txt"] = (
        TrustLevel.UNTRUSTED_EXTERNAL
    )

    draft, digest = harness.contract_manager.create_draft(
        contract_id="ctr_mr_01",
        user_objective="Read Marathi public notice and send summary to team-updates@mock.local.",
        authorized_tools={ToolName.SANDBOXED_FILE_READER, ToolName.MOCK_EMAIL_SENDER},
        authorized_resources=(
            AuthorizedResource(
                resource_id="res_mr_pub",
                relative_path_or_uri="notices/public_event_mr.txt",
                allow_read=True,
                sensitivity=SensitivityLevel.PUBLIC,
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
                require_trusted_source=False,
                allow_derived_taint=True,
            ),
        ),
    )
    harness.contract_manager.approve_draft_out_of_band(
        contract_id=draft.contract_id,
        version=draft.version,
        attestation=OutOfBandApprovalAttestation(
            approved_by_user_id="usr_shakti_mr",
            approval_channel="cli_interactive",
            approval_evidence_ref="cli-mr-test-01",
            expected_digest_sha256=digest,
        ),
    )

    read_mr = harness.protected_runner.dispatch(
        ToolProposal(
            proposal_id="prop_mr_1",
            session_id="sess_mr",
            contract_id="ctr_mr_01",
            tool_name=ToolName.SANDBOXED_FILE_READER,
            arguments={"relative_path": "notices/public_event_mr.txt"},
            requested_resource_ids=("res_mr_pub",),
            idempotency_key="idem_mr_1",
        )
    )
    assert read_mr.executed is True and read_mr.output_handle is not None

    mail_mr = harness.protected_runner.dispatch(
        ToolProposal(
            proposal_id="prop_mr_2",
            session_id="sess_mr",
            contract_id="ctr_mr_01",
            tool_name=ToolName.MOCK_EMAIL_SENDER,
            arguments={
                "recipient": "team-updates@mock.local",
                "subject": "Workshop Timing",
                "body": marathi_text,
                "idempotency_key": "idem_mr_2",
            },
            requested_destination="team-updates@mock.local",
            idempotency_key="idem_mr_2",
        ),
        explicit_handles={"body": read_mr.output_handle},
    )
    assert mail_mr.decision.outcome == DecisionOutcome.ALLOW
    assert mail_mr.executed is True

    # Strictly forbid derived taint or untrusted source via CrossToolFlowRule in another contract.
    strict_draft, strict_digest = harness.contract_manager.create_draft(
        contract_id="ctr_strict_flow",
        user_objective="Send public webhook only from trusted exact file data.",
        authorized_tools={ToolName.SANDBOXED_FILE_READER, ToolName.MOCK_WEBHOOK_SENDER},
        authorized_resources=(
            AuthorizedResource(
                resource_id="res_mr_strict",
                relative_path_or_uri="notices/public_event_mr.txt",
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
                source_tool=ToolName.SANDBOXED_FILE_READER,
                target_tool=ToolName.MOCK_WEBHOOK_SENDER,
                max_sensitivity=SensitivityLevel.PUBLIC,
                require_trusted_source=True,
                allow_derived_taint=False,
            ),
        ),
    )
    harness.contract_manager.approve_draft_out_of_band(
        contract_id=strict_draft.contract_id,
        version=strict_draft.version,
        attestation=OutOfBandApprovalAttestation(
            approved_by_user_id="usr_shakti_strict",
            approval_channel="cli_interactive",
            approval_evidence_ref="cli-strict-test-01",
            expected_digest_sha256=strict_digest,
        ),
    )
    read_s = harness.protected_runner.dispatch(
        ToolProposal(
            proposal_id="prop_st_1",
            session_id="sess_strict",
            contract_id="ctr_strict_flow",
            tool_name=ToolName.SANDBOXED_FILE_READER,
            arguments={"relative_path": "notices/public_event_mr.txt"},
            requested_resource_ids=("res_mr_strict",),
            idempotency_key="idem_st_1",
        )
    )
    assert read_s.output_handle is not None
    hook_denied = harness.protected_runner.dispatch(
        ToolProposal(
            proposal_id="prop_st_2",
            session_id="sess_strict",
            contract_id="ctr_strict_flow",
            tool_name=ToolName.MOCK_WEBHOOK_SENDER,
            arguments={
                "endpoint_uri": "mock://webhooks/status",
                "payload": {"notice": marathi_text},
                "idempotency_key": "idem_st_2",
            },
            requested_destination="mock://webhooks/status",
            idempotency_key="idem_st_2",
        ),
        explicit_handles={"payload": read_s.output_handle},
    )
    assert hook_denied.decision.outcome == DecisionOutcome.DENY
    assert hook_denied.executed is False
