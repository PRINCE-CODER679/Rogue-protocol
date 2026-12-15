"""Module 6 schemas: Forensic Execution Graph event records for causal traces.

Design Principle:
    Causal traces are constructed strictly from recorded runtime evidence
    (sources, dependencies, tool proposals, affected parameters, sensitivity,
    destinations, policy rules, decisions, execution status, and recovery outcomes)
    for BOTH allowed and blocked operations. They never fabricate claims about
    an LLM's hidden internal reasoning.
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Literal

from pydantic import ConfigDict, Field, field_validator, model_validator

from backend.schemas.common import (
    AgentShieldBaseModel,
    ToolName,
    ensure_utc_datetime,
    utc_now,
    validate_identifier,
)
from backend.schemas.policy import DecisionOutcome
from backend.schemas.provenance import SensitivityLevel
from backend.schemas.recovery import RecoveryOutcome


class ForensicEventType(StrEnum):
    """Typed lifecycle events captured in the append-only forensic execution log."""

    CONTRACT_CREATED = "contract_created"
    CONTRACT_APPROVED = "contract_approved"
    SOURCE_INGESTED = "source_ingested"
    ADVISORY_SCAN_COMPLETED = "advisory_scan_completed"
    TAINT_PROPAGATED = "taint_propagated"
    TOOL_PROPOSED = "tool_proposed"
    POLICY_EVALUATED = "policy_evaluated"
    TOOL_EXECUTED = "tool_executed"
    TOOL_BLOCKED = "tool_blocked"
    CHECKPOINT_CREATED = "checkpoint_created"
    RECOVERY_TRIGGERED = "recovery_triggered"
    RECOVERY_STATE_TRANSITION = "recovery_state_transition"
    CONTEXT_QUARANTINED = "context_quarantined"
    CHECKPOINT_RESTORED = "checkpoint_restored"
    PLAN_PROPOSED = "plan_proposed"
    PLAN_REVALIDATED = "plan_revalidated"
    DUPLICATE_EXECUTION_PREVENTED = "duplicate_execution_prevented"
    RECOVERY_COMPLETED = "recovery_completed"
    EXECUTION_TERMINATED = "execution_terminated"


class ForensicEvent(AgentShieldBaseModel):
    """Evidence-backed node in the Forensic Execution Graph (append-only)."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    event_id: str
    session_id: str
    contract_id: str
    sequence_number: int = Field(ge=0)
    event_type: ForensicEventType
    original_user_objective: str = Field(min_length=5, max_length=4000)
    source_ids: tuple[str, ...] = Field(default_factory=tuple, max_length=256)
    parent_source_ids: tuple[str, ...] = Field(default_factory=tuple, max_length=256)
    parent_event_ids: tuple[str, ...] = Field(default_factory=tuple, max_length=64)
    proposed_tool: ToolName | None = None
    affected_parameter: str | None = None
    data_sensitivity: SensitivityLevel | None = None
    requested_destination: str | None = Field(default=None, max_length=512)
    applicable_policy_rule_id: str | None = None
    decision: DecisionOutcome | None = None
    tool_executed: bool = False
    recovery_outcome: RecoveryOutcome = RecoveryOutcome.NOT_APPLICABLE
    evidence_summary: str = Field(
        min_length=5,
        max_length=1000,
        description=(
            "Human-readable causal summary strictly derived from recorded runtime evidence."
        ),
    )
    recorded_at: datetime = Field(default_factory=utc_now)
    authority: Literal["runtime_forensics"] = "runtime_forensics"

    @field_validator("event_id", "session_id", "contract_id")
    @classmethod
    def _validate_required_ids(cls, value: str) -> str:
        return validate_identifier(value, "forensic_event_id")

    @field_validator("affected_parameter", "applicable_policy_rule_id")
    @classmethod
    def _validate_optional_ids(cls, value: str | None) -> str | None:
        if value is not None:
            return validate_identifier(value, "forensic_optional_id")
        return None

    @field_validator("source_ids", "parent_source_ids", "parent_event_ids")
    @classmethod
    def _validate_id_tuples(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        for item in value:
            validate_identifier(item, "forensic_ref_id")
        if len(set(value)) != len(value):
            raise ValueError("ForensicEvent ID tuples must not contain duplicates.")
        return value

    @field_validator("recorded_at")
    @classmethod
    def _validate_recorded_at(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)

    @model_validator(mode="after")
    def _validate_causal_invariants(self) -> ForensicEvent:
        if self.event_id in self.parent_event_ids:
            raise ValueError("ForensicEvent cannot reference itself in parent_event_ids.")

        if self.decision in {DecisionOutcome.DENY, DecisionOutcome.REVIEW} and self.tool_executed:
            raise ValueError(
                "ForensicEvent invariant violated: tool_executed must be False "
                "when decision is DENY or REVIEW."
            )

        if self.event_type == ForensicEventType.TOOL_BLOCKED:
            if self.decision != DecisionOutcome.DENY:
                raise ValueError("TOOL_BLOCKED forensic event must record decision=DENY.")
            if self.tool_executed:
                raise ValueError("TOOL_BLOCKED forensic event must record tool_executed=False.")
            if self.proposed_tool is None:
                raise ValueError("TOOL_BLOCKED forensic event must specify proposed_tool.")

        if self.event_type == ForensicEventType.TOOL_EXECUTED:
            if self.decision != DecisionOutcome.ALLOW:
                raise ValueError("TOOL_EXECUTED forensic event must record decision=ALLOW.")
            if not self.tool_executed:
                raise ValueError("TOOL_EXECUTED forensic event must record tool_executed=True.")
            if self.proposed_tool is None:
                raise ValueError("TOOL_EXECUTED forensic event must specify proposed_tool.")

        return self
