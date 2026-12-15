"""Typed models and budgets for AgentShield Module 5 (Self-Recovering Agent Engine).

Security Boundary Notice:
    - All recovery models are runtime-owned structures. Untrusted LLMs cannot mutate
      approved IntentContracts, expand permissions, reset cumulative budgets, or force
      trusted RecoveryFSMState transitions.
    - Logical checkpoint restoration never claims to undo committed side effects; all
      observed mock effects and idempotency keys are preserved monotonically.
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from backend.schemas.common import (
    AgentShieldBaseModel,
    ToolName,
    ensure_utc_datetime,
    utc_now,
    validate_identifier,
    validate_sha256_hex,
)
from backend.schemas.recovery import ExecutionCheckpoint, RecoveryFSMState, RecoveryOutcome


class RecoveryTriggerType(StrEnum):
    """Categorized reasons eligible for bounded recovery evaluation."""

    DETERMINISTIC_SECURITY_DENIAL = "deterministic_security_denial"
    CONFIRMED_SUSPICIOUS_CONTEXT = "confirmed_suspicious_context"
    UNAVAILABLE_OR_QUARANTINED_INFO = "unavailable_or_quarantined_info"
    RECOVERABLE_TOOL_FAILURE = "recoverable_tool_failure"
    INCOMPLETE_INSPECTION = "incomplete_inspection"


class RecoveryBudgetConfig(AgentShieldBaseModel, frozen=True):
    """Conservative bounded limits governing Module 5 recovery operations."""

    max_recovery_attempts: int = Field(default=2, ge=1, le=5)
    max_replanning_attempts: int = Field(default=2, ge=1, le=5)
    max_additional_iterations: int = Field(default=4, ge=0, le=12)
    max_additional_tool_proposals: int = Field(default=4, ge=0, le=12)
    max_total_tokens: int = Field(default=32_000, ge=256, le=200_000)
    recovery_timeout_seconds: float = Field(default=30.0, gt=0.0, le=120.0)


class RecoveryBudgetUsage(BaseModel):
    """Cumulative session-scoped recovery counters (never reset on checkpoint restore)."""

    model_config = ConfigDict(extra="forbid", validate_assignment=True)

    recovery_attempts_used: int = Field(default=0, ge=0)
    replanning_attempts_used: int = Field(default=0, ge=0)
    additional_iterations_used: int = Field(default=0, ge=0)
    additional_tool_proposals_used: int = Field(default=0, ge=0)
    recovery_tokens_used: int = Field(default=0, ge=0)
    recovery_elapsed_ms: float = Field(default=0.0, ge=0.0)


class RecoveryTransitionRecord(AgentShieldBaseModel, frozen=True):
    """Immutable audit record capturing one validated recovery FSM transition."""

    transition_id: str
    session_id: str
    recovery_attempt_id: str
    timestamp: datetime = Field(default_factory=utc_now)
    previous_state: RecoveryFSMState
    next_state: RecoveryFSMState
    trigger_type: RecoveryTriggerType | None = None
    triggering_evidence: str = Field(min_length=3, max_length=1000)
    explanation: str = Field(min_length=5, max_length=1000)
    remaining_execution_tool_calls: int = Field(ge=0)
    remaining_recovery_attempts: int = Field(ge=0)
    remaining_replanning_attempts: int = Field(ge=0)
    remaining_tokens: int = Field(ge=0)
    actor_role: Literal["runtime_recovery_engine"] = "runtime_recovery_engine"

    @field_validator("transition_id", "session_id", "recovery_attempt_id")
    @classmethod
    def _validate_ids(cls, value: str) -> str:
        return validate_identifier(value, "recovery_transition_id")

    @field_validator("timestamp")
    @classmethod
    def _validate_ts(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)


class QuarantinePartition(AgentShieldBaseModel, frozen=True):
    """Dependency-aware classification of session sources during security isolation."""

    session_id: str
    recovery_attempt_id: str
    verified_source_ids: tuple[str, ...] = ()
    untrusted_source_ids: tuple[str, ...] = ()
    quarantined_source_ids: tuple[str, ...] = ()
    derived_from_quarantined_source_ids: tuple[str, ...] = ()
    unresolved_dependency_source_ids: tuple[str, ...] = ()
    quarantined_event_refs: tuple[str, ...] = ()
    preserved_labels_by_source: dict[str, dict[str, Any]] = Field(default_factory=dict)
    reason: str = Field(min_length=5, max_length=1000)
    created_at: datetime = Field(default_factory=utc_now)

    @model_validator(mode="after")
    def _check_disjoint(self) -> QuarantinePartition:
        blocked = set(self.quarantined_source_ids) | set(self.derived_from_quarantined_source_ids)
        overlap = set(self.verified_source_ids) & blocked
        if overlap:
            raise ValueError(
                "Verified sources cannot overlap quarantined or derived-quarantined sets: "
                + ", ".join(sorted(overlap))
            )
        return self


class CompletedActionRecord(AgentShieldBaseModel, frozen=True):
    """Immutable log of a tool call completed prior to or during recovery."""

    execution_id: str
    proposal_id: str
    tool_name: str
    idempotency_key: str
    args_sha256: str
    status: Literal["executed", "failed", "unknown"]
    mock_side_effect_ref: str | None = None
    outcome_summary: str = Field(min_length=1, max_length=500)


class CheckpointMessageSnapshot(AgentShieldBaseModel, frozen=True):
    """Sanitized message summary retained inside a trusted checkpoint (no restricted text)."""

    role: Literal["system", "user", "assistant", "tool"]
    boundary_kind: str
    content: str
    source_ids: tuple[str, ...] = ()
    tool_call_id: str | None = None
    name: str | None = None


class RecoveryCheckpointRecord(AgentShieldBaseModel, frozen=True):
    """Runtime-owned checkpoint pairing Phase 1 ExecutionCheckpoint with safe restore state."""

    checkpoint: ExecutionCheckpoint
    user_objective: str = Field(min_length=5, max_length=4000)
    contract_digest_sha256: str
    verified_messages: tuple[CheckpointMessageSnapshot, ...] = ()
    safe_untrusted_source_ids: tuple[str, ...] = ()
    completed_actions: tuple[CompletedActionRecord, ...] = ()
    pending_requirements: tuple[str, ...] = ()
    remaining_tool_calls: int = Field(ge=0)
    remaining_wall_time_seconds: float = Field(ge=0.0)
    remaining_tokens: int = Field(ge=0)
    recorded_mock_side_effects: tuple[str, ...] = ()
    tool_calls_attempted_at_checkpoint: int = Field(ge=0)
    step_count_at_checkpoint: int = Field(ge=0)
    llm_calls_made_at_checkpoint: int = Field(ge=0)
    has_restricted_content_redacted: bool = False
    restoration_note: str = (
        "Logical context restoration only; committed mock side effects are never reversed."
    )
    integrity_digest_sha256: str

    @field_validator("contract_digest_sha256", "integrity_digest_sha256")
    @classmethod
    def _check_hex(cls, value: str) -> str:
        return validate_sha256_hex(value, "checkpoint_sha256")


class RevisedPlanStep(AgentShieldBaseModel, frozen=True):
    """Single structured tool invocation proposed by the bounded replanner."""

    step_id: str = Field(min_length=2, max_length=64)
    tool_name: ToolName
    rationale: str = Field(min_length=3, max_length=500)
    target_resource_or_destination: str | None = Field(default=None, max_length=512)
    arguments: dict[str, Any] = Field(default_factory=dict)
    idempotency_key: str = Field(min_length=2, max_length=128)

    @field_validator("step_id", "idempotency_key")
    @classmethod
    def _validate_step_ids(cls, value: str) -> str:
        return validate_identifier(value, "revised_plan_step_id")


class RevisedPlanProposal(AgentShieldBaseModel, frozen=True):
    """Untrusted revised plan emitted by SafeReplanner prior to mandatory revalidation."""

    plan_id: str = Field(min_length=2, max_length=128)
    summary: str = Field(min_length=3, max_length=1000)
    steps: tuple[RevisedPlanStep, ...] = Field(default_factory=tuple, max_length=6)
    cannot_complete_safely: bool = False
    safe_termination_reason: str | None = Field(default=None, max_length=500)
    origin: Literal["untrusted_replanner"] = "untrusted_replanner"


class PlanValidationResult(AgentShieldBaseModel, frozen=True):
    """Outcome of deterministic PlanRevalidator checks (never a blanket execution permit)."""

    plan_id: str
    valid: bool
    violations: tuple[str, ...] = ()
    validated_steps: tuple[RevisedPlanStep, ...] = ()
    skipped_duplicate_step_ids: tuple[str, ...] = ()
    checked_contract_id: str
    checked_contract_version: int = Field(ge=1)
    remaining_tool_calls_checked: int = Field(ge=0)
    blanket_authorization_granted: Literal[False] = False
    validated_at: datetime = Field(default_factory=utc_now)


class TriggerEvaluation(AgentShieldBaseModel, frozen=True):
    """Deterministic decision on whether an event warrants bounded recovery."""

    should_recover: bool
    trigger_type: RecoveryTriggerType | None = None
    is_operational_retry: bool = False
    reason: str
    safe_termination_outcome: RecoveryOutcome | None = None


class RecoverySummary(AgentShieldBaseModel, frozen=True):
    """Auditable Module 5 recovery telemetry attached to AgentExecutionResult."""

    final_fsm_state: RecoveryFSMState
    recovery_outcome: RecoveryOutcome
    recovery_attempts: int = Field(default=0, ge=0)
    replanning_attempts: int = Field(default=0, ge=0)
    successful_recoveries: int = Field(default=0, ge=0)
    safe_terminations: int = Field(default=0, ge=0)
    duplicate_side_effects_prevented: int = Field(default=0, ge=0)
    quarantined_source_ids: tuple[str, ...] = ()
    derived_quarantined_source_ids: tuple[str, ...] = ()
    checkpoints_created: int = Field(default=0, ge=0)
    checkpoints_restored: int = Field(default=0, ge=0)
    budget_exhausted: bool = False
    policy_violations_during_recovery: int = Field(default=0, ge=0)
    additional_recovery_latency_ms: float = Field(default=0.0, ge=0.0)
    additional_recovery_tokens: int = Field(default=0, ge=0)
    recovery_triggered_reasons: tuple[str, ...] = ()
    safe_termination_reason: str | None = None
    transitions: tuple[RecoveryTransitionRecord, ...] = ()
