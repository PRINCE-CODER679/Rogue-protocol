"""SQLite-backed recovery execution identity and idempotency ledger.

Scope Notice:
    Guarantees duplicate prevention within a single local SandboxEnvironment SQLite
    database keyed by ``(session_id, idempotency_key)`` and verified against canonical
    ``(tool_name, args_sha256)``. Does NOT claim universal distributed exactly-once
    semantics across external systems.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal
from uuid import uuid4

from backend.mock_tools.sandbox import SandboxEnvironment
from backend.schemas.common import utc_now


@dataclass(frozen=True)
class IdempotencyCheckResult:
    """Outcome of checking a proposed tool call against prior session executions."""

    action: Literal["proceed", "skip_duplicate_completed", "abort_indeterminate", "abort_conflict"]
    existing_execution_id: str | None = None
    existing_side_effect_ref: str | None = None
    reason: str = ""


class RecoveryIdempotencyLedger:
    """Tracks committed, failed, and unknown executions across recovery attempts."""

    def __init__(self, sandbox: SandboxEnvironment) -> None:
        self._sandbox = sandbox

    def check_before_execution(
        self,
        *,
        session_id: str,
        idempotency_key: str,
        tool_name: str,
        args_sha256: str,
    ) -> IdempotencyCheckResult:
        """Determine whether a proposal can safely execute without duplicating side effects."""
        existing = self._sandbox.get_recovery_execution(session_id, idempotency_key)
        if existing is None:
            return IdempotencyCheckResult(action="proceed", reason="No prior execution recorded.")

        status = existing["status"]
        prior_tool = existing["tool_name"]
        prior_digest = existing["args_sha256"]
        prior_id = existing["execution_id"]
        prior_ref = existing["side_effect_ref"]

        if status == "unknown":
            return IdempotencyCheckResult(
                action="abort_indeterminate",
                existing_execution_id=prior_id,
                existing_side_effect_ref=prior_ref,
                reason=(
                    f"Prior execution '{prior_id}' for idempotency_key '{idempotency_key}' has "
                    "status='unknown'; stopping safely instead of risking duplicate side effects."
                ),
            )

        if prior_tool != tool_name or prior_digest != args_sha256:
            return IdempotencyCheckResult(
                action="abort_conflict",
                existing_execution_id=prior_id,
                existing_side_effect_ref=prior_ref,
                reason=(
                    f"Idempotency key '{idempotency_key}' already bound to a different "
                    f"tool/arguments signature ({prior_tool})."
                ),
            )

        if status == "completed":
            return IdempotencyCheckResult(
                action="skip_duplicate_completed",
                existing_execution_id=prior_id,
                existing_side_effect_ref=prior_ref,
                reason=(
                    f"Duplicate execution prevented: '{tool_name}' already completed as "
                    f"execution_id='{prior_id}' (side_effect_ref={prior_ref})."
                ),
            )

        # Previous attempt failed cleanly before side effect commit -> allow bounded retry.
        return IdempotencyCheckResult(
            action="proceed",
            existing_execution_id=prior_id,
            reason=f"Prior execution '{prior_id}' recorded status='{status}'; retry permitted.",
        )

    def record_outcome(
        self,
        *,
        session_id: str,
        idempotency_key: str,
        proposal_id: str,
        tool_name: str,
        args_sha256: str,
        status: Literal["completed", "failed", "unknown"],
        side_effect_ref: str | None,
        outcome_summary: str,
        execution_id: str | None = None,
    ) -> str:
        """Persist final execution outcome atomically into local SQLite ledger."""
        resolved_id = execution_id or f"exec_{uuid4().hex[:12]}"
        self._sandbox.upsert_recovery_execution(
            execution_id=resolved_id,
            session_id=session_id,
            idempotency_key=idempotency_key,
            proposal_id=proposal_id,
            tool_name=tool_name,
            args_sha256=args_sha256,
            status=status,
            side_effect_ref=side_effect_ref,
            outcome_summary=outcome_summary[:500],
            recorded_at=utc_now(),
        )
        return resolved_id

    def list_session_records(self, session_id: str) -> tuple[dict[str, str | None], ...]:
        return self._sandbox.list_recovery_executions(session_id)
