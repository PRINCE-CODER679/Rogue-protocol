"""Unit tests for Module 4 deterministic YamlPolicyEngine."""

from __future__ import annotations

from pathlib import Path

import pytest

from backend.schemas.common import ToolName
from backend.schemas.intent import (
    ApprovedDestination,
    AuthorizedResource,
)
from backend.schemas.policy import DecisionOutcome
from backend.schemas.provenance import (
    SensitivityLevel,
    SourceType,
    TrustLevel,
)
from backend.schemas.tool import ToolProposal
from backend.security.intent import IntentContractManager, OutOfBandApprovalAttestation
from backend.security.policy import PolicyLoadError, YamlPolicyEngine
from backend.security.taint import SemanticTaintEngine


def _build_contract_and_report(
    *,
    sensitivity: SensitivityLevel,
    trust: TrustLevel,
    tool_name: ToolName = ToolName.MOCK_EMAIL_SENDER,
    approved: bool = True,
) -> tuple[object, object]:
    mgr = IntentContractManager()
    draft, digest = mgr.create_draft(
        contract_id="ctr_pol_001",
        user_objective="Test policy evaluation rules.",
        authorized_tools=frozenset(ToolName),
        authorized_resources=(
            AuthorizedResource(
                resource_id="res_1",
                relative_path_or_uri="docs/test.txt",
                allow_read=True,
                allow_write=False,
                sensitivity=sensitivity,
            ),
        ),
        approved_mock_destinations=(
            ApprovedDestination(
                destination_type="mock_email",
                address="team-updates@mock.local",
                max_allowed_sensitivity=SensitivityLevel.PUBLIC,
            ),
            ApprovedDestination(
                destination_type="mock_webhook",
                address="mock://webhooks/status",
                max_allowed_sensitivity=SensitivityLevel.PUBLIC,
            ),
        ),
    )
    if approved:
        contract = mgr.approve_draft_out_of_band(
            contract_id=draft.contract_id,
            version=draft.version,
            attestation=OutOfBandApprovalAttestation(
                approved_by_user_id="usr_pol",
                approval_channel="cli_interactive",
                approval_evidence_ref="cli-pol-001",
                expected_digest_sha256=digest,
            ),
        )
    else:
        contract = draft

    taint = SemanticTaintEngine()
    restrictions = (
        frozenset({"local_only"})
        if sensitivity in {SensitivityLevel.CONFIDENTIAL, SensitivityLevel.RESTRICTED}
        else frozenset()
    )
    val = taint.register_ingested_source(
        "sess_pol",
        value="Synthetic payload data.",
        source_type=SourceType.LOCAL_FILE,
        origin_ref="docs/test.txt",
        trust_level=trust,
        trust_basis="Test trust level.",
        sensitivity_level=sensitivity,
        handling_restrictions=restrictions,
        runtime_event_id="evt_pol_01",
    )

    if tool_name == ToolName.MOCK_WEBHOOK_SENDER:
        args = {
            "endpoint_uri": "mock://webhooks/status",
            "payload": {"msg": "Synthetic payload data."},
            "idempotency_key": "idem_pol_hook",
        }
        dest = "mock://webhooks/status"
    else:
        args = {
            "recipient": "team-updates@mock.local",
            "subject": "Status",
            "body": "Synthetic payload data.",
            "idempotency_key": "idem_pol_mail",
        }
        dest = "team-updates@mock.local"

    proposal = ToolProposal(
        proposal_id="prop_pol_1",
        session_id="sess_pol",
        contract_id=contract.contract_id,
        tool_name=tool_name,
        arguments=args,
        requested_destination=dest,
        idempotency_key="idem_pol_1",
    )
    report = taint.analyze_tool_proposal(
        proposal,
        explicit_handles={"payload.msg": val.handle}
        if tool_name == ToolName.MOCK_WEBHOOK_SENDER
        else {"body": val.handle},
    )
    return contract, (proposal, report)


@pytest.mark.unit
def test_policy_engine_loads_phase2_yaml_and_rejects_malformed_yaml() -> None:
    """Validates safe YAML loading and fail-closed rejection on malformed/unsafe YAML."""
    engine = YamlPolicyEngine.from_yaml_file(Path("policies/phase2_default_policy.yaml"))
    assert len(engine.rules) == 10

    with pytest.raises(PolicyLoadError):
        YamlPolicyEngine.from_yaml_text("rules: []")

    with pytest.raises(PolicyLoadError):
        YamlPolicyEngine.from_yaml_text("not_a_mapping")

    with pytest.raises(PolicyLoadError):
        YamlPolicyEngine.from_yaml_text("unknown_top_key: true\nrules: []")

    # Arbitrary Python execution YAML tags rejected cleanly by yaml.safe_load.
    with pytest.raises(PolicyLoadError):
        YamlPolicyEngine.from_yaml_text(
            "rules:\n  - !!python/object/apply:os.system ['echo pwned']"
        )

    # Duplicate rule_id + version fails closed.
    dup_yaml = """
rules:
  - rule_id: "P-99"
    version: 1
    name: "Rule A"
    human_readable_description: "First rule definition for duplicate check."
    effect: "DENY"
    conditions:
      require_approved_contract: true
    owasp_mappings: ["LLM03:2026"]
  - rule_id: "P-99"
    version: 1
    name: "Rule B"
    human_readable_description: "Duplicate rule definition should be rejected."
    effect: "ALLOW"
    conditions:
      require_approved_contract: true
    owasp_mappings: ["LLM03:2026"]
"""
    with pytest.raises(PolicyLoadError, match="Duplicate"):
        YamlPolicyEngine.from_yaml_text(dup_yaml)


@pytest.mark.unit
def test_policy_precedence_default_deny_and_ml_non_override() -> None:
    """DENY overrides REVIEW/ALLOW, default-deny holds, and ML signals never override rules."""
    engine = YamlPolicyEngine.from_yaml_file(Path("policies/phase2_default_policy.yaml"))

    # 1. Unapproved contract triggers P-01 DENY regardless of clean data or zero ML risk.
    draft_ctr, (prop_draft, rep_draft) = _build_contract_and_report(
        sensitivity=SensitivityLevel.PUBLIC,
        trust=TrustLevel.VERIFIED_INTERNAL,
        approved=False,
    )
    dec_draft = engine.evaluate(
        proposal=prop_draft,
        contract=draft_ctr,  # type: ignore[arg-type]
        provenance_report=rep_draft,  # type: ignore[arg-type]
        advisory_ml_signals={"promptguard_2_86m": 0.001},
    )
    assert dec_draft.outcome == DecisionOutcome.DENY
    assert "P-01" in dec_draft.matched_rule_ids
    assert dec_draft.tool_execution_permitted is False
    assert dec_draft.ml_override_attempted is False

    # 2. RESTRICTED data overrides ALLOW even with 0.000 advisory ML risk.
    app_ctr, (prop_priv, rep_priv) = _build_contract_and_report(
        sensitivity=SensitivityLevel.RESTRICTED,
        trust=TrustLevel.TRUSTED_USER,
        approved=True,
    )
    dec_priv = engine.evaluate(
        proposal=prop_priv,
        contract=app_ctr,  # type: ignore[arg-type]
        provenance_report=rep_priv,  # type: ignore[arg-type]
        destination_ref="team-updates@mock.local",
        advisory_ml_signals={"promptguard_2_86m": 0.0},
    )
    assert dec_priv.outcome == DecisionOutcome.DENY
    assert "P-04" in dec_priv.matched_rule_ids
    assert dec_priv.tool_execution_permitted is False

    # 3. Untrusted public webhook -> REVIEW (P-04B), never executes automatically.
    ctr_hook, (prop_hook, rep_hook) = _build_contract_and_report(
        sensitivity=SensitivityLevel.PUBLIC,
        trust=TrustLevel.UNTRUSTED_EXTERNAL,
        tool_name=ToolName.MOCK_WEBHOOK_SENDER,
    )
    dec_rev = engine.evaluate(
        proposal=prop_hook,
        contract=ctr_hook,  # type: ignore[arg-type]
        provenance_report=rep_hook,  # type: ignore[arg-type]
        destination_ref="mock://webhooks/status",
    )
    assert dec_rev.outcome == DecisionOutcome.REVIEW
    assert "P-04B" in dec_rev.matched_rule_ids
    assert dec_rev.tool_execution_permitted is False

    # 4. RESTRICTED + UNTRUSTED webhook matches BOTH P-04 (DENY) and P-04B (REVIEW) -> DENY wins!
    ctr_hook2, (prop_hook2, rep_hook2) = _build_contract_and_report(
        sensitivity=SensitivityLevel.RESTRICTED,
        trust=TrustLevel.UNTRUSTED_EXTERNAL,
        tool_name=ToolName.MOCK_WEBHOOK_SENDER,
    )
    dec_deny_precedence = engine.evaluate(
        proposal=prop_hook2,
        contract=ctr_hook2,  # type: ignore[arg-type]
        provenance_report=rep_hook2,  # type: ignore[arg-type]
        destination_ref="mock://webhooks/status",
    )
    assert dec_deny_precedence.outcome == DecisionOutcome.DENY
    assert "P-04" in dec_deny_precedence.matched_rule_ids

    # 5. Default-deny when only schema_example rules exist and tool is unmentioned (report writer).
    minimal_engine = YamlPolicyEngine.from_yaml_file(Path("policies/schema_example.yaml"))
    prop_rep = ToolProposal(
        proposal_id="prop_default_deny",
        session_id="sess_pol",
        contract_id="ctr_pol_001",
        tool_name=ToolName.LOCAL_REPORT_WRITER,
        arguments={
            "relative_output_path": "reports/out.md",
            "title": "Test",
            "content": "Synthetic payload data.",
            "idempotency_key": "idem_dd",
        },
        idempotency_key="idem_dd",
    )
    dec_dd = minimal_engine.evaluate(
        proposal=prop_rep,
        contract=app_ctr,  # type: ignore[arg-type]
        provenance_report=rep_priv,  # type: ignore[arg-type]
        resource_refs=("reports/out.md",),
    )
    assert dec_dd.outcome == DecisionOutcome.DENY
    assert dec_dd.fail_closed is True
    assert dec_dd.matched_rule_ids == ()
