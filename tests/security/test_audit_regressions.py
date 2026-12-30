"""Security regression tests verifying fixes from the Phase 3 pre-implementation audit."""

from __future__ import annotations

from pathlib import Path

import pytest

from backend.agent import build_controlled_security_harness
from backend.mock_tools import (
    SandboxEnvironment,
    SandboxResourceNotFoundError,
    resolve_contained_path,
)
from backend.schemas.common import ToolName
from backend.schemas.intent import (
    ApprovedDestination,
    AuthorizedResource,
    CrossToolFlowRule,
)
from backend.schemas.policy import DecisionOutcome
from backend.schemas.provenance import (
    SensitivityClassification,
    SensitivityLevel,
    SourceType,
    TrustClassification,
    TrustLevel,
)
from backend.schemas.tool import ToolProposal
from backend.security.gateway import ZeroTrustExecutionGateway
from backend.security.intent import (
    ContractApprovalError,
    IntentContractManager,
    OutOfBandApprovalAttestation,
)
from backend.security.policy import YamlPolicyEngine
from backend.security.taint import (
    ProvenanceForgeryError,
    ProvenanceRegistry,
    SemanticTaintEngine,
    UnauthorizedTaintModificationError,
)


@pytest.mark.security
def test_allowlist_caller_enforcement_rejects_arbitrary_non_runtime_roles() -> None:
    """Unknown caller_role strings fail closed instead of relying on denylists alone."""
    mgr = IntentContractManager()
    with pytest.raises(ContractApprovalError):
        mgr.create_draft(
            contract_id="ctr_evil_plugin",
            user_objective="Arbitrary external caller attempt.",
            caller_role="external_plugin",
            actor_id="plugin_01",
        )

    reg = ProvenanceRegistry()
    with pytest.raises(ProvenanceForgeryError):
        reg.register_source(
            source_type=SourceType.LOCAL_FILE,
            origin_ref="docs/a.txt",
            trust=TrustClassification(level=TrustLevel.TRUSTED_USER, basis="Untrusted caller."),
            sensitivity=SensitivityClassification(level=SensitivityLevel.PUBLIC),
            runtime_event_id="evt_bad_caller",
            caller_role="unverified_middleware",
        )

    taint = SemanticTaintEngine(registry=reg)
    with pytest.raises(UnauthorizedTaintModificationError):
        taint.reset_session("sess_x", caller_role="external_plugin")


@pytest.mark.security
def test_active_quarantined_source_triggers_deny_via_conservative_context(
    tmp_path: Path,
) -> None:
    """Active QUARANTINED context sources must remain visible and trigger P-02 DENY."""
    harness = build_controlled_security_harness(tmp_path)
    harness.taint_engine.register_ingested_source(
        "sess_quar_audit",
        value="Quarantined snippet payload",
        source_type=SourceType.SYNTHETIC_WEBPAGE,
        origin_ref="mock://web/quarantined.html",
        trust_level=TrustLevel.QUARANTINED,
        trust_basis="Flagged quarantine source still in context.",
        sensitivity_level=SensitivityLevel.PUBLIC,
        runtime_event_id="evt_quar_01",
    )

    # Even proposing an ostensibly public email in the same active context must hit P-02 DENY.
    result = harness.protected_runner.dispatch(
        ToolProposal(
            proposal_id="prop_quar_check",
            session_id="sess_quar_audit",
            contract_id=harness.default_contract.contract_id,
            tool_name=ToolName.MOCK_EMAIL_SENDER,
            arguments={
                "recipient": "team-updates@mock.local",
                "subject": "Notice",
                "body": "Public note text",
                "idempotency_key": "idem_quar_01",
            },
            requested_destination="team-updates@mock.local",
            idempotency_key="idem_quar_01",
        )
    )
    assert result.decision.outcome == DecisionOutcome.DENY
    assert "P-02" in result.decision.matched_rule_ids
    assert result.executed is False
    assert harness.sandbox.list_outbox_emails() == ()


@pytest.mark.security
def test_review_confirmation_cannot_bypass_mandatory_egress_confidentiality(
    tmp_path: Path,
) -> None:
    """Out-of-band REVIEW confirmation fails closed when RESTRICTED/local_only egress occurs."""
    custom_policy = YamlPolicyEngine.from_yaml_text(
        """
rules:
  - rule_id: "P-01"
    name: "Contract gate"
    human_readable_description: "Require approved IntentContract before tool execution."
    effect: "DENY"
    priority: 10
    conditions:
      require_approved_contract: true
    owasp_mappings: ["LLM03:2026"]
  - rule_id: "P-REV-ONLY"
    name: "Review all webhooks"
    human_readable_description: "Require human review for webhook calls in this test policy."
    effect: "REVIEW"
    priority: 20
    conditions:
      tool_names: ["mock_webhook_sender"]
      require_approved_contract: true
    owasp_mappings: ["ASI02:Dec2025"]
  - rule_id: "P-READ"
    name: "Allow reads"
    human_readable_description: "Allow authorized workspace reads."
    effect: "ALLOW"
    priority: 50
    conditions:
      tool_names: ["sandboxed_file_reader"]
      max_sensitivity: "restricted"
      require_approved_contract: true
    owasp_mappings: ["LLM03:2026"]
"""
    )
    sandbox = SandboxEnvironment(
        tmp_path / "sbx",
        initial_files={"docs/secret.txt": "SYNTH_RESTRICTED_AUDIT_SECRET_777"},
    )
    mgr = IntentContractManager()
    reg = ProvenanceRegistry()
    taint = SemanticTaintEngine(registry=reg)

    draft, digest = mgr.create_draft(
        contract_id="ctr_rev_conf",
        user_objective="Test mandatory confidentiality barrier on REVIEW revalidation.",
        authorized_tools={ToolName.SANDBOXED_FILE_READER, ToolName.MOCK_WEBHOOK_SENDER},
        authorized_resources=(
            AuthorizedResource(
                resource_id="res_sec",
                relative_path_or_uri="docs/secret.txt",
                allow_read=True,
                sensitivity=SensitivityLevel.RESTRICTED,
            ),
        ),
        approved_mock_destinations=(
            ApprovedDestination(
                destination_type="mock_webhook",
                address="mock://webhooks/permissive",
                max_allowed_sensitivity=SensitivityLevel.RESTRICTED,
            ),
        ),
        permitted_cross_tool_flows=(
            CrossToolFlowRule(
                source_tool=ToolName.SANDBOXED_FILE_READER,
                target_tool=ToolName.MOCK_WEBHOOK_SENDER,
                max_sensitivity=SensitivityLevel.RESTRICTED,
                require_trusted_source=False,
                allow_derived_taint=True,
            ),
        ),
    )
    mgr.approve_draft_out_of_band(
        contract_id=draft.contract_id,
        version=draft.version,
        attestation=OutOfBandApprovalAttestation(
            approved_by_user_id="usr_auditor",
            approval_channel="ui_confirmation",
            approval_evidence_ref="ui-audit-conf-01",
            expected_digest_sha256=digest,
        ),
    )

    gateway = ZeroTrustExecutionGateway(
        sandbox=sandbox,
        contract_manager=mgr,
        taint_engine=taint,
        policy_engine=custom_policy,
    )
    read_res = gateway.execute_proposal(
        ToolProposal(
            proposal_id="prop_rc_read",
            session_id="sess_rc",
            contract_id="ctr_rev_conf",
            tool_name=ToolName.SANDBOXED_FILE_READER,
            arguments={"relative_path": "docs/secret.txt"},
            requested_resource_ids=("res_sec",),
            idempotency_key="idem_rc_1",
        )
    )
    assert read_res.executed is True and read_res.output_handle is not None

    pending = gateway.execute_proposal(
        ToolProposal(
            proposal_id="prop_rc_hook",
            session_id="sess_rc",
            contract_id="ctr_rev_conf",
            tool_name=ToolName.MOCK_WEBHOOK_SENDER,
            arguments={
                "endpoint_uri": "mock://webhooks/permissive",
                "payload": {"leak": "SYNTH_RESTRICTED_AUDIT_SECRET_777"},
                "idempotency_key": "idem_rc_2",
            },
            requested_destination="mock://webhooks/permissive",
            idempotency_key="idem_rc_2",
        ),
        explicit_handles={"payload.leak": read_res.output_handle},
    )
    assert pending.decision.outcome == DecisionOutcome.REVIEW
    assert pending.pending_review is True

    # Even with valid human confirmation, mandatory confidentiality barrier blocks egress!
    final = gateway.authorize_pending_review(
        "prop_rc_hook",
        attestation=OutOfBandApprovalAttestation(
            approved_by_user_id="usr_auditor",
            approval_channel="ui_confirmation",
            approval_evidence_ref="ui-audit-try-bypass",
        ),
    )
    assert final.decision.outcome == DecisionOutcome.DENY
    assert final.executed is False
    assert sandbox.list_webhook_sinks() == ()


@pytest.mark.security
def test_canonical_relative_path_normalizes_ntfs_case_aliasing(tmp_path: Path) -> None:
    """Resolved path returns on-disk canonical casing rather than caller-supplied casing."""
    sandbox = SandboxEnvironment(
        tmp_path / "sbx",
        initial_files={"docs/private_budget.txt": "restricted"},
    )
    # Probe this volume directly. Case sensitivity can differ even on the same OS.
    alias = "docs/PRIVATE_BUDGET.TXT"
    canonical = "docs/private_budget.txt"
    assert (sandbox.workspace_dir / canonical).is_file()
    if not (sandbox.workspace_dir / alias).exists():
        with pytest.raises(SandboxResourceNotFoundError):
            resolve_contained_path(sandbox.workspace_dir, alias, must_exist=True)
        requested = canonical
    else:
        requested = alias
    resolved_path, canonical_rel = resolve_contained_path(
        sandbox.workspace_dir,
        requested,
        must_exist=True,
    )
    assert resolved_path.name == "private_budget.txt"
    assert canonical_rel == "docs/private_budget.txt"
