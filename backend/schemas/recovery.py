"""Module 5 schemas: Finite-state-machine checkpoints and bounded recovery state.

Security Boundary Notice (Phase 1):
    - Checkpoint restoration restores verified in-memory context state only;
      it NEVER claims to reverse irreversible side effects. Any committed side
      effects are recorded explicitly via `committed_idempotency_keys` and
      `irreversible_effects_recorded` to prevent duplicate actions during retry.
    - Verified and quarantined source sets must remain strictly disjoint.
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Literal

from pydantic import ConfigDict, Field, field_validator, model_validator

from backend.schemas.common import (
    AgentShieldBaseModel,
    ensure_utc_datetime,
    utc_now,
    validate_identifier,
    validate_sha256_hex,
)


class RecoveryState(StrEnum):
    """Legacy Phase 1 checkpoint FSM states preserved for backward compatibility."""

    NORMAL = "normal"
    CHECKPOINTED = "checkpointed"
    SUSPICIOUS_ISOLATED = "suspicious_isolated"
    REPLANNING = "replanning"
    REVALIDATING = "revalidating"
    RECOVERED = "recovered"
    SAFE_TERMINATED = "safe_terminated"


class RecoveryFSMState(StrEnum):
    """Explicit 9-state deterministic FSM for Module 5 Self-Recovering Agent Engine."""

    NORMAL_EXECUTION = "normal_execution"
    SECURITY_INTERVENTION = "security_intervention"
    CONTEXT_QUARANTINE = "context_quarantine"
    CHECKPOINT_RESTORE = "checkpoint_restore"
    SAFE_REPLANNING = "safe_replanning"
    PLAN_REVALIDATION = "plan_revalidation"
    RESUMED_EXECUTION = "resumed_execution"
    COMPLETED = "completed"
    SAFE_TERMINATION = "safe_termination"


def to_legacy_recovery_state(fsm_state: RecoveryFSMState) -> RecoveryState:
    """Map explicit Phase 7 FSM states cleanly onto legacy Phase 1 RecoveryState values."""
    mapping: dict[RecoveryFSMState, RecoveryState] = {
        RecoveryFSMState.NORMAL_EXECUTION: RecoveryState.NORMAL,
        RecoveryFSMState.SECURITY_INTERVENTION: RecoveryState.CHECKPOINTED,
        RecoveryFSMState.CONTEXT_QUARANTINE: RecoveryState.SUSPICIOUS_ISOLATED,
        RecoveryFSMState.CHECKPOINT_RESTORE: RecoveryState.CHECKPOINTED,
        RecoveryFSMState.SAFE_REPLANNING: RecoveryState.REPLANNING,
        RecoveryFSMState.PLAN_REVALIDATION: RecoveryState.REVALIDATING,
        RecoveryFSMState.RESUMED_EXECUTION: RecoveryState.RECOVERED,
        RecoveryFSMState.COMPLETED: RecoveryState.RECOVERED,
        RecoveryFSMState.SAFE_TERMINATION: RecoveryState.SAFE_TERMINATED,
    }
    return mapping[fsm_state]


class RecoveryOutcome(StrEnum):
    """Auditable outcome of a recovery attempt after a policy or operational intervention."""

    NOT_APPLICABLE = "not_applicable"
    RECOVERED_WITHIN_CONTRACT = "recovered_within_contract"
    SAFE_TERMINATED_BUDGET_EXHAUSTED = "safe_terminated_budget_exhausted"
    SAFE_TERMINATED_NO_SAFE_PLAN = "safe_terminated_no_safe_plan"
    SAFE_TERMINATED_POLICY_BLOCK = "safe_terminated_policy_block"
    SAFE_TERMINATED_CONTRACT_INVALID = "safe_terminated_contract_invalid"
    SAFE_TERMINATED_RESTORE_FAILED = "safe_terminated_restore_failed"
    SAFE_TERMINATED_IDEMPOTENCY_CONFLICT = "safe_terminated_idempotency_conflict"
    SAFE_TERMINATED_UNRECOVERABLE_ERROR = "safe_terminated_unrecoverable_error"


class ExecutionCheckpoint(AgentShieldBaseModel):
    """Verified runtime state snapshot used for bounded isolation and replanning."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    checkpoint_id: str
    session_id: str
    contract_id: str
    contract_version: int = Field(ge=1)
    fsm_state: RecoveryState = RecoveryState.CHECKPOINTED
    step_index: int = Field(ge=0)
    verified_source_ids: tuple[str, ...] = Field(default_factory=tuple, max_length=256)
    quarantined_source_ids: tuple[str, ...] = Field(default_factory=tuple, max_length=256)
    committed_idempotency_keys: frozenset[str] = Field(default_factory=frozenset)
    irreversible_effects_recorded: tuple[str, ...] = Field(
        default_factory=tuple,
        max_length=128,
        description=(
            "Committed effects already emitted prior to checkpoint; "
            "restoration cannot undo these."
        ),
    )
    recovery_attempt_count: int = Field(default=0, ge=0)
    max_recovery_attempts: int = Field(default=2, ge=1, le=5)
    state_digest_sha256: str
    created_at: datetime = Field(default_factory=utc_now)
    authority: Literal["runtime_recovery_engine"] = "runtime_recovery_engine"

    @field_validator("checkpoint_id", "session_id", "contract_id")
    @classmethod
    def _validate_ids(cls, value: str) -> str:
        return validate_identifier(value, "checkpoint_reference_id")

    @field_validator("verified_source_ids", "quarantined_source_ids")
    @classmethod
    def _validate_source_lists(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        for item in value:
            validate_identifier(item, "source_id")
        if len(set(value)) != len(value):
            raise ValueError(
                "Source ID collections in ExecutionCheckpoint must not contain duplicates."
            )
        return value

    @field_validator("committed_idempotency_keys")
    @classmethod
    def _validate_idempotency_keys(cls, value: frozenset[str]) -> frozenset[str]:
        for item in value:
            validate_identifier(item, "idempotency_key")
        return value

    @field_validator("state_digest_sha256")
    @classmethod
    def _validate_state_digest(cls, value: str) -> str:
        return validate_sha256_hex(value, "state_digest_sha256")

    @field_validator("created_at")
    @classmethod
    def _validate_created_at(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)

    @model_validator(mode="after")
    def _validate_checkpoint_invariants(self) -> ExecutionCheckpoint:
        overlap = set(self.verified_source_ids) & set(self.quarantined_source_ids)
        if overlap:
            raise ValueError(
                "A source cannot be both verified and quarantined in the same checkpoint: "
                + ", ".join(sorted(overlap))
            )
        if self.recovery_attempt_count > self.max_recovery_attempts:
            raise ValueError(
                "recovery_attempt_count cannot exceed max_recovery_attempts."
            )
        return self
