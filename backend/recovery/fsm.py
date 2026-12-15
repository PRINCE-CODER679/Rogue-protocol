"""Deterministic, runtime-owned Finite State Machine for Module 5 recovery."""

from __future__ import annotations

from uuid import uuid4

from backend.recovery.models import (
    RecoveryTransitionRecord,
    RecoveryTriggerType,
)
from backend.schemas.recovery import RecoveryFSMState

TRUSTED_RECOVERY_CALLERS: frozenset[str] = frozenset(
    {
        "runtime_recovery_engine",
        "runtime_agent",
    }
)

ALLOWED_RECOVERY_TRANSITIONS: dict[RecoveryFSMState, frozenset[RecoveryFSMState]] = {
    RecoveryFSMState.NORMAL_EXECUTION: frozenset(
        {
            RecoveryFSMState.SECURITY_INTERVENTION,
            RecoveryFSMState.COMPLETED,
            RecoveryFSMState.SAFE_TERMINATION,
        }
    ),
    RecoveryFSMState.SECURITY_INTERVENTION: frozenset(
        {
            RecoveryFSMState.CONTEXT_QUARANTINE,
            RecoveryFSMState.CHECKPOINT_RESTORE,
            RecoveryFSMState.SAFE_TERMINATION,
        }
    ),
    RecoveryFSMState.CONTEXT_QUARANTINE: frozenset(
        {
            RecoveryFSMState.CHECKPOINT_RESTORE,
            RecoveryFSMState.SAFE_TERMINATION,
        }
    ),
    RecoveryFSMState.CHECKPOINT_RESTORE: frozenset(
        {
            RecoveryFSMState.SAFE_REPLANNING,
            RecoveryFSMState.SAFE_TERMINATION,
        }
    ),
    RecoveryFSMState.SAFE_REPLANNING: frozenset(
        {
            RecoveryFSMState.PLAN_REVALIDATION,
            RecoveryFSMState.SAFE_TERMINATION,
        }
    ),
    RecoveryFSMState.PLAN_REVALIDATION: frozenset(
        {
            RecoveryFSMState.RESUMED_EXECUTION,
            RecoveryFSMState.SAFE_REPLANNING,
            RecoveryFSMState.SAFE_TERMINATION,
        }
    ),
    RecoveryFSMState.RESUMED_EXECUTION: frozenset(
        {
            RecoveryFSMState.NORMAL_EXECUTION,
            RecoveryFSMState.SECURITY_INTERVENTION,
            RecoveryFSMState.COMPLETED,
            RecoveryFSMState.SAFE_TERMINATION,
        }
    ),
    RecoveryFSMState.COMPLETED: frozenset(),
    RecoveryFSMState.SAFE_TERMINATION: frozenset(),
}


class RecoveryFSMError(RuntimeError):
    """Base exception raised by RecoveryStateMachine."""


class InvalidRecoveryTransitionError(RecoveryFSMError):
    """Raised on any illegal state jump or unsatisfied transition precondition."""


class UnauthorizedRecoveryTransitionError(RecoveryFSMError):
    """Raised if an untrusted caller (such as an LLM/agent) tries to drive the FSM."""


class RecoveryStateMachine:
    """Strict 9-state recovery FSM enforcing authorized transitions and audit history."""

    def __init__(self, session_id: str) -> None:
        self.session_id = session_id
        self._state = RecoveryFSMState.NORMAL_EXECUTION
        self._transitions: list[RecoveryTransitionRecord] = []

    @property
    def state(self) -> RecoveryFSMState:
        return self._state

    @property
    def transitions(self) -> tuple[RecoveryTransitionRecord, ...]:
        return tuple(self._transitions)

    def transition(
        self,
        next_state: RecoveryFSMState,
        *,
        recovery_attempt_id: str,
        triggering_evidence: str,
        explanation: str,
        remaining_execution_tool_calls: int,
        remaining_recovery_attempts: int,
        remaining_replanning_attempts: int,
        remaining_tokens: int,
        caller_role: str = "runtime_recovery_engine",
        trigger_type: RecoveryTriggerType | None = None,
        checkpoint_verified: bool = True,
        plan_validated: bool = True,
        objective_satisfied: bool = True,
    ) -> RecoveryTransitionRecord:
        """Advance the FSM after enforcing caller allowlist, edge legality, and preconditions."""
        if caller_role.strip().lower() not in TRUSTED_RECOVERY_CALLERS:
            raise UnauthorizedRecoveryTransitionError(
                f"Caller '{caller_role}' is not authorized to drive recovery FSM transitions."
            )

        allowed = ALLOWED_RECOVERY_TRANSITIONS[self._state]
        if next_state not in allowed:
            raise InvalidRecoveryTransitionError(
                f"Invalid FSM transition {self._state.value} -> {next_state.value}."
            )

        if next_state == RecoveryFSMState.SAFE_REPLANNING and not checkpoint_verified:
            raise InvalidRecoveryTransitionError(
                "Transition to SAFE_REPLANNING requires a verified compatible checkpoint."
            )
        if next_state == RecoveryFSMState.RESUMED_EXECUTION and not plan_validated:
            raise InvalidRecoveryTransitionError(
                "Transition to RESUMED_EXECUTION requires a deterministically validated plan."
            )
        if next_state == RecoveryFSMState.RESUMED_EXECUTION and remaining_execution_tool_calls <= 0:
            raise InvalidRecoveryTransitionError(
                "Transition to RESUMED_EXECUTION requires remaining execution tool-call budget."
            )
        if next_state == RecoveryFSMState.COMPLETED and not objective_satisfied:
            raise InvalidRecoveryTransitionError(
                "Transition to COMPLETED requires safe objective satisfaction."
            )

        record = RecoveryTransitionRecord(
            transition_id=f"tr_{uuid4().hex[:12]}",
            session_id=self.session_id,
            recovery_attempt_id=recovery_attempt_id,
            previous_state=self._state,
            next_state=next_state,
            trigger_type=trigger_type,
            triggering_evidence=triggering_evidence[:1000],
            explanation=explanation[:1000],
            remaining_execution_tool_calls=max(0, remaining_execution_tool_calls),
            remaining_recovery_attempts=max(0, remaining_recovery_attempts),
            remaining_replanning_attempts=max(0, remaining_replanning_attempts),
            remaining_tokens=max(0, remaining_tokens),
        )
        self._state = next_state
        self._transitions.append(record)
        return record
