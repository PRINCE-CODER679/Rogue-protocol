"""Public exports for AgentShield Module 5 (Self-Recovering Agent Engine)."""

from backend.recovery.checkpoint import (
    CheckpointError,
    CheckpointManager,
    CheckpointRestoreError,
    compute_checkpoint_integrity_digest,
)
from backend.recovery.engine import (
    RecoveryAttemptResult,
    SelfRecoveringAgentEngine,
    serialize_tool_outcome_ref,
)
from backend.recovery.fsm import (
    ALLOWED_RECOVERY_TRANSITIONS,
    TRUSTED_RECOVERY_CALLERS,
    InvalidRecoveryTransitionError,
    RecoveryFSMError,
    RecoveryStateMachine,
    UnauthorizedRecoveryTransitionError,
)
from backend.recovery.idempotency import (
    IdempotencyCheckResult,
    RecoveryIdempotencyLedger,
)
from backend.recovery.models import (
    CheckpointMessageSnapshot,
    CompletedActionRecord,
    PlanValidationResult,
    QuarantinePartition,
    RecoveryBudgetConfig,
    RecoveryBudgetUsage,
    RecoveryCheckpointRecord,
    RecoverySummary,
    RecoveryTransitionRecord,
    RecoveryTriggerType,
    RevisedPlanProposal,
    RevisedPlanStep,
    TriggerEvaluation,
)
from backend.recovery.quarantine import quarantine_suspicious_context
from backend.recovery.replanner import (
    PlanRevalidator,
    SafeReplanner,
    compute_step_signature,
)

__all__ = [
    "ALLOWED_RECOVERY_TRANSITIONS",
    "TRUSTED_RECOVERY_CALLERS",
    "CheckpointError",
    "CheckpointManager",
    "CheckpointMessageSnapshot",
    "CheckpointRestoreError",
    "CompletedActionRecord",
    "IdempotencyCheckResult",
    "InvalidRecoveryTransitionError",
    "PlanRevalidator",
    "PlanValidationResult",
    "QuarantinePartition",
    "RecoveryAttemptResult",
    "RecoveryBudgetConfig",
    "RecoveryBudgetUsage",
    "RecoveryCheckpointRecord",
    "RecoveryFSMError",
    "RecoveryIdempotencyLedger",
    "RecoveryStateMachine",
    "RecoverySummary",
    "RecoveryTransitionRecord",
    "RecoveryTriggerType",
    "RevisedPlanProposal",
    "RevisedPlanStep",
    "SafeReplanner",
    "SelfRecoveringAgentEngine",
    "TriggerEvaluation",
    "UnauthorizedRecoveryTransitionError",
    "compute_checkpoint_integrity_digest",
    "compute_step_signature",
    "quarantine_suspicious_context",
    "serialize_tool_outcome_ref",
]
