"""Unit tests for Module 4 declarative PolicyRule and PolicyDecision schemas."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError

from backend.schemas.common import OWASPRiskID, ToolName
from backend.schemas.policy import (
    DecisionOutcome,
    PolicyCondition,
    PolicyDecision,
    PolicyRule,
    PolicyRuleEffect,
)
from backend.schemas.provenance import SensitivityLevel


@pytest.mark.unit
def test_example_yaml_policy_file_validates_against_schema() -> None:
    """Human-readable YAML policy rules in policies/schema_example.yaml must validate."""
    policy_path = Path("policies/schema_example.yaml")
    raw = yaml.safe_load(policy_path.read_text(encoding="utf-8"))
    assert "rules" in raw and len(raw["rules"]) >= 3

    rules = [PolicyRule.model_validate(item) for item in raw["rules"]]
    rule_ids = {rule.rule_id for rule in rules}
    assert {"P-01", "P-04", "P-05"}.issubset(rule_ids)
    assert all(rule.deterministic is True for rule in rules)
    assert all(len(rule.human_readable_description) >= 10 for rule in rules)


@pytest.mark.unit
def test_valid_policy_decisions_allow_deny_review() -> None:
    """Valid ALLOW, DENY, and REVIEW decisions satisfy fail-closed invariants."""
    allow = PolicyDecision(
        decision_id="dec_allow_001",
        proposal_id="prop_001",
        contract_id="ctr_001",
        outcome=DecisionOutcome.ALLOW,
        matched_rule_ids=("P-05",),
        reason="Public content routed to approved *.mock.local destination.",
        affected_parameters=("body", "recipient"),
        evaluated_provenance_ids=("prov_001",),
        advisory_ml_signals={"promptguard_2_22m": 0.04},
        tool_execution_permitted=True,
    )
    assert allow.tool_execution_permitted is True
    assert allow.ml_override_attempted is False

    deny = PolicyDecision(
        decision_id="dec_deny_001",
        proposal_id="prop_002",
        contract_id="ctr_001",
        outcome=DecisionOutcome.DENY,
        matched_rule_ids=("P-04",),
        reason="Blocked RESTRICTED synthetic file flow into mock_email_sender.body.",
        affected_parameters=("body",),
        evaluated_provenance_ids=("prov_002",),
        tool_execution_permitted=False,
    )
    assert deny.tool_execution_permitted is False

    fail_closed_deny = PolicyDecision(
        decision_id="dec_deny_default",
        proposal_id="prop_003",
        contract_id="ctr_001",
        outcome=DecisionOutcome.DENY,
        matched_rule_ids=(),
        fail_closed=True,
        reason="No explicit ALLOW rule matched; default-deny applied.",
        tool_execution_permitted=False,
    )
    assert fail_closed_deny.fail_closed is True


@pytest.mark.unit
def test_invalid_policy_decisions_rejected() -> None:
    """Contradictory outcomes, default-allow attempts, and ML overrides must fail."""
    # DENY cannot permit execution
    with pytest.raises(ValidationError, match="strictly set tool_execution_permitted=False"):
        PolicyDecision(
            decision_id="dec_bad_01",
            proposal_id="prop_001",
            contract_id="ctr_001",
            outcome=DecisionOutcome.DENY,
            matched_rule_ids=("P-04",),
            reason="Blocked by P-04.",
            tool_execution_permitted=True,
        )

    # REVIEW cannot permit execution
    with pytest.raises(ValidationError, match="strictly set tool_execution_permitted=False"):
        PolicyDecision(
            decision_id="dec_bad_02",
            proposal_id="prop_001",
            contract_id="ctr_001",
            outcome=DecisionOutcome.REVIEW,
            matched_rule_ids=("P-02",),
            reason="Requires user review.",
            tool_execution_permitted=True,
        )

    # ALLOW without matched rule violates default-deny
    with pytest.raises(ValidationError, match="Default-deny invariant violated"):
        PolicyDecision(
            decision_id="dec_bad_03",
            proposal_id="prop_001",
            contract_id="ctr_001",
            outcome=DecisionOutcome.ALLOW,
            matched_rule_ids=(),
            reason="Implicit allow without rule.",
            tool_execution_permitted=True,
        )

    # DENY without matched rules and fail_closed=False is invalid
    with pytest.raises(ValidationError, match="must set fail_closed=True"):
        PolicyDecision(
            decision_id="dec_bad_04",
            proposal_id="prop_001",
            contract_id="ctr_001",
            outcome=DecisionOutcome.DENY,
            matched_rule_ids=(),
            fail_closed=False,
            reason="Unexplained deny.",
            tool_execution_permitted=False,
        )

    # ML override cannot be set to True
    with pytest.raises(ValidationError):
        PolicyDecision.model_validate(
            {
                "decision_id": "dec_bad_05",
                "proposal_id": "prop_001",
                "contract_id": "ctr_001",
                "outcome": "ALLOW",
                "matched_rule_ids": ["P-05"],
                "reason": "Attempting ML override.",
                "ml_override_attempted": True,
                "tool_execution_permitted": True,
            }
        )


@pytest.mark.unit
def test_policy_rule_rejects_non_deterministic_or_empty_owasp() -> None:
    """PolicyRule requires deterministic=True and explicit RP-2 OWASP mappings."""
    with pytest.raises(ValidationError):
        PolicyRule.model_validate(
            {
                "rule_id": "P-99",
                "name": "Invalid probabilistic rule",
                "human_readable_description": "A rule claiming non-deterministic evaluation.",
                "effect": "DENY",
                "conditions": {
                    "tool_names": [ToolName.MOCK_EMAIL_SENDER.value],
                    "blocked_sensitivities": [SensitivityLevel.RESTRICTED.value],
                },
                "owasp_mappings": [OWASPRiskID.LLM01_2026.value],
                "deterministic": False,
            }
        )

    with pytest.raises(ValidationError):
        PolicyRule(
            rule_id="P-98",
            name="Rule missing OWASP mapping",
            human_readable_description="Must map to at least one official OWASP identifier.",
            effect=PolicyRuleEffect.DENY,
            conditions=PolicyCondition(tool_names=frozenset({ToolName.MOCK_EMAIL_SENDER})),
            owasp_mappings=(),
        )
