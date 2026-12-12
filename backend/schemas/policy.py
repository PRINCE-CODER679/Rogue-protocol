"""Module 4 schemas: Deterministic declarative policy rules and gateway decisions.

Security Boundary Notice (Phase 1):
    - PolicyRule encodes human-readable declarative security policies (YAML-backed,
      supporting Bonus Requirement #2).
    - PolicyDecision encodes fail-closed ALLOW / DENY / REVIEW outcomes emitted
      solely by the deterministic policy engine.
    - Advisory ML signals may be recorded for telemetry or escalation, but
      `ml_override_attempted` is pinned to False: ML layers never hold authority
      to override deterministic policy rules.
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Literal

from pydantic import ConfigDict, Field, field_validator, model_validator

from backend.schemas.common import (
    AgentShieldBaseModel,
    OWASPRiskID,
    ToolName,
    ensure_utc_datetime,
    utc_now,
    validate_identifier,
)
from backend.schemas.provenance import SensitivityLevel, TrustLevel


class DecisionOutcome(StrEnum):
    """Mandatory decision categories supported by the Zero-Trust Execution Gateway."""

    ALLOW = "ALLOW"
    DENY = "DENY"
    REVIEW = "REVIEW"


class PolicyRuleEffect(StrEnum):
    """Action taken when a deterministic PolicyRule matches a proposed tool call."""

    ALLOW = "ALLOW"
    DENY = "DENY"
    REVIEW = "REVIEW"


class PolicyCondition(AgentShieldBaseModel):
    """Declarative match predicates evaluated deterministically by the policy engine."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    tool_names: frozenset[ToolName] = Field(default_factory=frozenset)
    resource_patterns: tuple[str, ...] = Field(default_factory=tuple, max_length=64)
    destination_patterns: tuple[str, ...] = Field(default_factory=tuple, max_length=64)
    max_sensitivity: SensitivityLevel | None = None
    blocked_sensitivities: frozenset[SensitivityLevel] = Field(default_factory=frozenset)
    blocked_trust_levels: frozenset[TrustLevel] = Field(default_factory=frozenset)
    blocked_restrictions: frozenset[str] = Field(default_factory=frozenset)
    require_trusted_arguments: bool = False
    require_verified_provenance: bool = False
    require_approved_contract: bool = True

    @field_validator("blocked_restrictions")
    @classmethod
    def _validate_restrictions(cls, value: frozenset[str]) -> frozenset[str]:
        for item in value:
            validate_identifier(item, "blocked_restriction")
        return value


class PolicyRule(AgentShieldBaseModel):
    """Human-readable, auditable declarative policy rule (YAML-serializable)."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    rule_id: str
    version: int = Field(default=1, ge=1)
    name: str = Field(min_length=3, max_length=160)
    human_readable_description: str = Field(
        min_length=10,
        max_length=1000,
        description="Plain-language policy explanation auditable by non-engineers.",
    )
    effect: PolicyRuleEffect
    priority: int = Field(
        default=100,
        ge=0,
        le=1000,
        description=(
            "Lower integer indicates higher precedence; "
            "DENY rules always take precedence over ALLOW."
        ),
    )
    enabled: bool = True
    conditions: PolicyCondition
    owasp_mappings: tuple[OWASPRiskID, ...] = Field(min_length=1)
    deterministic: Literal[True] = True

    @field_validator("rule_id")
    @classmethod
    def _validate_rule_id(cls, value: str) -> str:
        return validate_identifier(value, "rule_id")


class PolicyDecision(AgentShieldBaseModel):
    """Authoritative pre-execution decision emitted by the deterministic policy engine."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    decision_id: str
    proposal_id: str
    contract_id: str
    outcome: DecisionOutcome
    matched_rule_ids: tuple[str, ...] = Field(default_factory=tuple, max_length=64)
    fail_closed: bool = False
    reason: str = Field(min_length=5, max_length=1000)
    affected_parameters: tuple[str, ...] = Field(default_factory=tuple, max_length=64)
    evaluated_provenance_ids: tuple[str, ...] = Field(default_factory=tuple, max_length=128)
    advisory_ml_signals: dict[str, float] = Field(
        default_factory=dict,
        description="Advisory risk scores logged for observability only; cannot override policy.",
    )
    ml_override_attempted: Literal[False] = False
    tool_execution_permitted: bool
    decided_at: datetime = Field(default_factory=utc_now)
    authority: Literal["policy_engine"] = "policy_engine"

    @field_validator("decision_id", "proposal_id", "contract_id")
    @classmethod
    def _validate_ids(cls, value: str) -> str:
        return validate_identifier(value, "decision_reference_id")

    @field_validator("matched_rule_ids", "affected_parameters", "evaluated_provenance_ids")
    @classmethod
    def _validate_ref_tuples(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        for item in value:
            validate_identifier(item, "policy_decision_reference")
        return value

    @field_validator("advisory_ml_signals")
    @classmethod
    def _validate_advisory_scores(cls, value: dict[str, float]) -> dict[str, float]:
        for key, score in value.items():
            validate_identifier(key, "advisory_signal_key")
            if not (0.0 <= score <= 1.0):
                raise ValueError(f"Advisory ML signal '{key}' must be within [0.0, 1.0].")
        return value

    @field_validator("decided_at")
    @classmethod
    def _validate_decided_at(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)

    @model_validator(mode="after")
    def _validate_fail_closed_invariants(self) -> PolicyDecision:
        if self.outcome == DecisionOutcome.ALLOW:
            if not self.tool_execution_permitted:
                raise ValueError("ALLOW decision must set tool_execution_permitted=True.")
            if self.fail_closed:
                raise ValueError("ALLOW decision cannot simultaneously mark fail_closed=True.")
            if len(self.matched_rule_ids) == 0:
                raise ValueError(
                    "Default-deny invariant violated: ALLOW decision must reference "
                    "at least one matched_rule_id."
                )
        else:
            if self.tool_execution_permitted:
                raise ValueError(
                    f"{self.outcome.value} decision must strictly set "
                    "tool_execution_permitted=False."
                )
            if len(self.matched_rule_ids) == 0 and not self.fail_closed:
                raise ValueError(
                    f"{self.outcome.value} decision without matched_rule_ids "
                    "must set fail_closed=True."
                )
        return self
