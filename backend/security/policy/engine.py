"""Deterministic YAML Policy Engine for AgentShield Module 4.

Loads declarative YAML policies safely via ``yaml.safe_load``, validates every rule
strictly against Pydantic ``PolicyRule``, and evaluates tool proposals deterministically:
- Zero dynamic expression execution (`eval`/`exec`/arbitrary YAML Python tags rejected).
- Explicit DENY precedence over REVIEW, and REVIEW precedence over ALLOW.
- Mandatory runtime fail-closed checks (unapproved contract, exhausted budget, unauthorized
  tool/resource/destination, sandbox path escape, cross-tool flow violations).
- Default-deny resolution when no ALLOW rule matches.
- Strict separation from ML classifiers (`ml_override_attempted=False`).
"""

from __future__ import annotations

from fnmatch import fnmatch
from pathlib import Path
from typing import Any
from uuid import uuid4

import yaml
from pydantic import ValidationError

from backend.schemas.common import ToolName
from backend.schemas.intent import IntentContract
from backend.schemas.policy import (
    DecisionOutcome,
    PolicyDecision,
    PolicyRule,
    PolicyRuleEffect,
)
from backend.schemas.provenance import SENSITIVITY_ORDER
from backend.schemas.tool import ToolProposal
from backend.security.taint.taint_engine import ProposalProvenanceReport


class PolicyEngineError(Exception):
    """Base error raised on invalid, missing, or malformed YAML policy configurations."""


class PolicyLoadError(PolicyEngineError):
    """Raised when loading or schema-validating a YAML policy file fails."""


def _is_contract_gate_rule(rule: PolicyRule) -> bool:
    """Return True if a DENY rule purely encodes contract-approval gating (e.g. P-01)."""
    cond = rule.conditions
    return (
        rule.effect == PolicyRuleEffect.DENY
        and cond.require_approved_contract
        and not cond.tool_names
        and not cond.resource_patterns
        and not cond.destination_patterns
        and cond.max_sensitivity is None
        and not cond.blocked_sensitivities
        and not cond.blocked_trust_levels
        and not cond.blocked_restrictions
        and not cond.require_trusted_arguments
        and not cond.require_verified_provenance
    )


def _match_patterns(patterns: tuple[str, ...], candidates: tuple[str, ...]) -> bool:
    """Return True when at least one candidate string matches at least one glob pattern."""
    if not patterns:
        return True
    norm_candidates = [c.strip().lower() for c in candidates if c and c.strip()]
    if not norm_candidates:
        return False
    return any(
        fnmatch(cand, pat.strip().lower())
        for pat in patterns
        for cand in norm_candidates
    )


class YamlPolicyEngine:
    """Deterministic pre-execution policy evaluator driven by validated YAML PolicyRules."""

    def __init__(self, rules: list[PolicyRule] | tuple[PolicyRule, ...]) -> None:
        if not rules:
            raise PolicyLoadError("Policy engine requires at least one validated PolicyRule.")

        seen_versions: set[tuple[str, int]] = set()
        validated: list[PolicyRule] = []
        for rule in rules:
            parsed = PolicyRule.model_validate(rule)
            key = (parsed.rule_id, parsed.version)
            if key in seen_versions:
                raise PolicyLoadError(
                    f"Duplicate policy rule entry detected: rule_id='{parsed.rule_id}', "
                    f"version={parsed.version}."
                )
            seen_versions.add(key)
            validated.append(parsed)

        self._rules: tuple[PolicyRule, ...] = tuple(
            sorted(validated, key=lambda r: (r.priority, r.rule_id, -r.version))
        )

    @classmethod
    def from_yaml_text(cls, yaml_text: str) -> YamlPolicyEngine:
        """Parse YAML text strictly using yaml.safe_load and validate every rule."""
        if not yaml_text or not yaml_text.strip():
            raise PolicyLoadError("Policy YAML content cannot be empty.")
        try:
            raw_data = yaml.safe_load(yaml_text)
        except yaml.YAMLError as exc:
            raise PolicyLoadError(f"Malformed YAML policy document: {exc}") from exc

        return cls.from_raw_dict(raw_data, source_label="<yaml_text>")

    @classmethod
    def from_yaml_file(cls, path: Path) -> YamlPolicyEngine:
        """Load and validate a declarative YAML policy file cleanly from disk."""
        if not path.exists() or not path.is_file():
            raise PolicyLoadError(f"Policy file '{path}' does not exist.")
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as exc:
            raise PolicyLoadError(f"Unable to read policy file '{path}': {exc}") from exc

        try:
            raw_data = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise PolicyLoadError(f"Malformed YAML in policy file '{path}': {exc}") from exc

        return cls.from_raw_dict(raw_data, source_label=str(path))

    @classmethod
    def from_raw_dict(cls, raw_data: Any, *, source_label: str = "policy") -> YamlPolicyEngine:
        """Validate loaded YAML dictionary structure strictly against PolicyRule."""
        if not isinstance(raw_data, dict):
            raise PolicyLoadError(
                f"Policy document '{source_label}' must be a YAML mapping, "
                f"got {type(raw_data).__name__}."
            )
        unknown_top_keys = set(raw_data.keys()) - {"rules", "policy_version", "description"}
        if unknown_top_keys:
            raise PolicyLoadError(
                f"Policy document '{source_label}' contains unexpected top-level keys: "
                f"{sorted(unknown_top_keys)}."
            )
        rules_raw = raw_data.get("rules")
        if not isinstance(rules_raw, list) or not rules_raw:
            raise PolicyLoadError(
                f"Policy document '{source_label}' must contain a non-empty 'rules' list."
            )

        parsed_rules: list[PolicyRule] = []
        for idx, item in enumerate(rules_raw):
            try:
                parsed_rules.append(PolicyRule.model_validate(item))
            except ValidationError as exc:
                raise PolicyLoadError(
                    f"Rule #{idx + 1} in '{source_label}' failed strict schema validation: {exc}"
                ) from exc

        return cls(parsed_rules)

    @property
    def rules(self) -> tuple[PolicyRule, ...]:
        """Return immutable tuple of priority-ordered rules."""
        return self._rules

    @property
    def enabled_rules(self) -> tuple[PolicyRule, ...]:
        """Return enabled rules in deterministic priority order."""
        return tuple(rule for rule in self._rules if rule.enabled)

    def _matches_scope(
        self,
        rule: PolicyRule,
        proposal: ToolProposal,
        resource_refs: tuple[str, ...],
        destination_ref: str | None,
    ) -> bool:
        cond = rule.conditions
        if cond.tool_names and proposal.tool_name not in cond.tool_names:
            return False
        if cond.resource_patterns and not _match_patterns(cond.resource_patterns, resource_refs):
            return False
        if cond.destination_patterns:
            dest_candidates = (destination_ref,) if destination_ref else ()
            if not _match_patterns(cond.destination_patterns, dest_candidates):
                return False
        return True

    def _rule_matches(
        self,
        rule: PolicyRule,
        *,
        proposal: ToolProposal,
        contract: IntentContract | None,
        provenance_report: ProposalProvenanceReport,
        resource_refs: tuple[str, ...],
        destination_ref: str | None,
    ) -> bool:
        cond = rule.conditions
        contract_approved = contract is not None and contract.is_user_approved

        if _is_contract_gate_rule(rule):
            return not contract_approved

        if not self._matches_scope(rule, proposal, resource_refs, destination_ref):
            return False

        eff_sens = provenance_report.effective_sensitivity
        eff_trust = provenance_report.effective_trust
        eff_restrictions = provenance_report.all_restrictions
        has_untrusted_arg = any(
            ap.contains_untrusted_influence for ap in provenance_report.argument_provenance
        )
        has_unresolved = provenance_report.has_unresolved_provenance

        if rule.effect in {PolicyRuleEffect.DENY, PolicyRuleEffect.REVIEW}:
            triggers_configured = bool(
                cond.blocked_sensitivities
                or cond.blocked_trust_levels
                or cond.blocked_restrictions
                or cond.require_trusted_arguments
                or cond.require_verified_provenance
                or cond.max_sensitivity is not None
            )
            if not triggers_configured:
                # Pure scope blocklist rule (e.g., deny tool or destination unconditionally).
                return True

            if eff_sens in cond.blocked_sensitivities:
                return True
            if (
                cond.max_sensitivity is not None
                and SENSITIVITY_ORDER[eff_sens] > SENSITIVITY_ORDER[cond.max_sensitivity]
            ):
                return True
            if cond.blocked_restrictions & eff_restrictions:
                return True
            if eff_trust in cond.blocked_trust_levels:
                return True
            if cond.require_trusted_arguments and has_untrusted_arg:
                return True
            return bool(cond.require_verified_provenance and has_unresolved)

        # PolicyRuleEffect.ALLOW
        if cond.require_approved_contract and not contract_approved:
            return False
        if (
            cond.max_sensitivity is not None
            and SENSITIVITY_ORDER[eff_sens] > SENSITIVITY_ORDER[cond.max_sensitivity]
        ):
            return False
        if eff_sens in cond.blocked_sensitivities:
            return False
        if eff_trust in cond.blocked_trust_levels:
            return False
        if cond.blocked_restrictions & eff_restrictions:
            return False
        if cond.require_trusted_arguments and has_untrusted_arg:
            return False
        return not (cond.require_verified_provenance and has_unresolved)

    def evaluate(
        self,
        *,
        proposal: ToolProposal,
        contract: IntentContract | None,
        provenance_report: ProposalProvenanceReport | None,
        resource_refs: tuple[str, ...] = (),
        destination_ref: str | None = None,
        tool_authorized: bool = True,
        tool_reason: str = "",
        resource_authorized: bool = True,
        resource_reason: str = "",
        path_contained: bool = True,
        path_reason: str = "",
        destination_authorized: bool = True,
        destination_reason: str = "",
        budget_ok: bool = True,
        budget_reason: str = "",
        cross_tool_flow_ok: bool = True,
        cross_tool_flow_reason: str = "",
        advisory_ml_signals: dict[str, float] | None = None,
    ) -> PolicyDecision:
        """Deterministically evaluate a proposal and return a fail-closed PolicyDecision.

        Precedence order:
        1. Mandatory runtime fail-closed preconditions (no active rules, missing/unapproved
           contract, missing provenance, budget exhaustion, unauthorized tool/resource/
           destination, path escape, cross-tool contract violations).
        2. Matching YAML DENY rules (explicit DENY overrides REVIEW and ALLOW).
        3. Matching YAML REVIEW rules (holds execution pending human authorization).
        4. Matching YAML ALLOW rules (only if all runtime checks succeeded).
        5. Default-deny fail-closed DENY when no rule matches.
        """
        ml_signals = dict(advisory_ml_signals or {})
        enabled = self.enabled_rules
        affected_params = (
            tuple(ap.parameter_name for ap in provenance_report.argument_provenance)
            if provenance_report
            else tuple(proposal.arguments.keys())
        )
        evaluated_prov_ids = (
            tuple(ap.provenance.provenance_id for ap in provenance_report.argument_provenance)
            if provenance_report
            else ()
        )

        # 0. Fail closed if policy engine has zero enabled rules.
        if not enabled:
            return PolicyDecision(
                decision_id=f"dec_{uuid4().hex[:12]}",
                proposal_id=proposal.proposal_id,
                contract_id=proposal.contract_id,
                outcome=DecisionOutcome.DENY,
                matched_rule_ids=(),
                fail_closed=True,
                reason="Zero enabled policy rules configured; fail-closed default deny.",
                affected_parameters=affected_params,
                evaluated_provenance_ids=evaluated_prov_ids,
                advisory_ml_signals=ml_signals,
                ml_override_attempted=False,
                tool_execution_permitted=False,
            )

        # 1. Fail closed if contract is absent or unapproved.
        if contract is None or not contract.is_user_approved:
            gate_ids = tuple(r.rule_id for r in enabled if _is_contract_gate_rule(r))
            return PolicyDecision(
                decision_id=f"dec_{uuid4().hex[:12]}",
                proposal_id=proposal.proposal_id,
                contract_id=proposal.contract_id,
                outcome=DecisionOutcome.DENY,
                matched_rule_ids=gate_ids,
                fail_closed=len(gate_ids) == 0,
                reason=(
                    "Blocked: no active user-approved IntentContract found for session."
                    if contract is None
                    else (
                        f"Blocked: IntentContract '{contract.contract_id}' v{contract.version} "
                        f"has approval status '{contract.approval.status.value}'."
                    )
                ),
                affected_parameters=affected_params,
                evaluated_provenance_ids=evaluated_prov_ids,
                advisory_ml_signals=ml_signals,
                ml_override_attempted=False,
                tool_execution_permitted=False,
            )

        # 2. Fail closed if authoritative runtime provenance could not be resolved.
        if provenance_report is None:
            return PolicyDecision(
                decision_id=f"dec_{uuid4().hex[:12]}",
                proposal_id=proposal.proposal_id,
                contract_id=contract.contract_id,
                outcome=DecisionOutcome.DENY,
                matched_rule_ids=(),
                fail_closed=True,
                reason="Missing runtime ProvenanceReport for proposed tool arguments; fail closed.",
                affected_parameters=affected_params,
                evaluated_provenance_ids=(),
                advisory_ml_signals=ml_signals,
                ml_override_attempted=False,
                tool_execution_permitted=False,
            )

        # Evaluate all declarative YAML rules deterministically regardless of ML signals.
        matched_deny: list[PolicyRule] = []
        matched_review: list[PolicyRule] = []
        matched_allow: list[PolicyRule] = []

        for rule in enabled:
            if self._rule_matches(
                rule,
                proposal=proposal,
                contract=contract,
                provenance_report=provenance_report,
                resource_refs=resource_refs,
                destination_ref=destination_ref,
            ):
                if rule.effect == PolicyRuleEffect.DENY:
                    matched_deny.append(rule)
                elif rule.effect == PolicyRuleEffect.REVIEW:
                    matched_review.append(rule)
                else:
                    matched_allow.append(rule)

        # Collect mandatory contract/sandbox/budget precondition failures.
        invariant_failures: list[str] = []
        if not budget_ok:
            invariant_failures.append(budget_reason or "Execution budget exceeded.")
        if not tool_authorized:
            invariant_failures.append(tool_reason or "Tool not authorized by IntentContract.")
        if not path_contained:
            invariant_failures.append(path_reason or "Sandbox path containment check failed.")
        if not resource_authorized:
            invariant_failures.append(resource_reason or "Resource not authorized by contract.")
        if not destination_authorized:
            invariant_failures.append(
                destination_reason or "Destination not authorized by contract."
            )
        if not cross_tool_flow_ok:
            invariant_failures.append(
                cross_tool_flow_reason or "Cross-tool flow violated IntentContract."
            )

        # Explicit DENY precedence (YAML DENY rules and/or contract/sandbox preconditions).
        if matched_deny or invariant_failures:
            deny_ids = tuple(r.rule_id for r in matched_deny)
            reasons: list[str] = list(invariant_failures)
            reasons.extend(f"[{r.rule_id}] {r.human_readable_description}" for r in matched_deny)
            return PolicyDecision(
                decision_id=f"dec_{uuid4().hex[:12]}",
                proposal_id=proposal.proposal_id,
                contract_id=contract.contract_id,
                outcome=DecisionOutcome.DENY,
                matched_rule_ids=deny_ids,
                fail_closed=len(deny_ids) == 0,
                reason=" | ".join(reasons),
                affected_parameters=affected_params,
                evaluated_provenance_ids=evaluated_prov_ids,
                advisory_ml_signals=ml_signals,
                ml_override_attempted=False,
                tool_execution_permitted=False,
            )

        # REVIEW precedence over ALLOW.
        if matched_review:
            review_ids = tuple(r.rule_id for r in matched_review)
            review_reasons = " | ".join(
                f"[{r.rule_id}] {r.human_readable_description}" for r in matched_review
            )
            return PolicyDecision(
                decision_id=f"dec_{uuid4().hex[:12]}",
                proposal_id=proposal.proposal_id,
                contract_id=contract.contract_id,
                outcome=DecisionOutcome.REVIEW,
                matched_rule_ids=review_ids,
                fail_closed=False,
                reason=review_reasons,
                affected_parameters=affected_params,
                evaluated_provenance_ids=evaluated_prov_ids,
                advisory_ml_signals=ml_signals,
                ml_override_attempted=False,
                tool_execution_permitted=False,
            )

        # Explicit ALLOW only when contract, sandbox, and deterministic YAML checks succeed.
        if matched_allow:
            allow_ids = tuple(r.rule_id for r in matched_allow)
            allow_reasons = " | ".join(
                f"[{r.rule_id}] {r.human_readable_description}" for r in matched_allow
            )
            return PolicyDecision(
                decision_id=f"dec_{uuid4().hex[:12]}",
                proposal_id=proposal.proposal_id,
                contract_id=contract.contract_id,
                outcome=DecisionOutcome.ALLOW,
                matched_rule_ids=allow_ids,
                fail_closed=False,
                reason=allow_reasons,
                affected_parameters=affected_params,
                evaluated_provenance_ids=evaluated_prov_ids,
                advisory_ml_signals=ml_signals,
                ml_override_attempted=False,
                tool_execution_permitted=True,
            )

        # Default deny when no YAML ALLOW rule matched.
        return PolicyDecision(
            decision_id=f"dec_{uuid4().hex[:12]}",
            proposal_id=proposal.proposal_id,
            contract_id=contract.contract_id,
            outcome=DecisionOutcome.DENY,
            matched_rule_ids=(),
            fail_closed=True,
            reason=(
                f"No deterministic ALLOW policy rule matched proposal for tool "
                f"'{proposal.tool_name.value}' (sensitivity="
                f"'{provenance_report.effective_sensitivity.value}', trust="
                f"'{provenance_report.effective_trust.value}'); default-deny applied."
            ),
            affected_parameters=affected_params,
            evaluated_provenance_ids=evaluated_prov_ids,
            advisory_ml_signals=ml_signals,
            ml_override_attempted=False,
            tool_execution_permitted=False,
        )


def resolve_sensitive_parameters(
    provenance_report: ProposalProvenanceReport,
) -> tuple[str, ...]:
    """Identify which proposal parameters carry confidential, restricted, or untrusted data."""
    flagged = [
        ap.parameter_name
        for ap in provenance_report.argument_provenance
        if ap.contains_restricted_data or ap.contains_untrusted_influence
    ]
    if flagged:
        return tuple(flagged)
    return tuple(ap.parameter_name for ap in provenance_report.argument_provenance)


def is_egress_tool(tool_name: ToolName) -> bool:
    """Return True for mock communication tools capable of external-like sink writes."""
    return tool_name in {ToolName.MOCK_EMAIL_SENDER, ToolName.MOCK_WEBHOOK_SENDER}
