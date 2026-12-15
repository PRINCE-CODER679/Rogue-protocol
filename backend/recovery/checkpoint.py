"""Trusted runtime-owned execution checkpoint store and integrity verification."""

from __future__ import annotations

import hashlib
import json
from typing import Any
from uuid import uuid4

from backend.recovery.models import (
    CheckpointMessageSnapshot,
    CompletedActionRecord,
    RecoveryCheckpointRecord,
)
from backend.schemas.common import redact_restricted_text
from backend.schemas.intent import IntentContract
from backend.schemas.recovery import ExecutionCheckpoint, RecoveryFSMState, to_legacy_recovery_state
from backend.security.intent.contract_manager import (
    IntentContractError,
    IntentContractManager,
    compute_contract_digest,
)
from backend.security.taint.taint_engine import SemanticTaintEngine


class CheckpointError(RuntimeError):
    """Base error raised on checkpoint creation or restoration failures."""


class CheckpointRestoreError(CheckpointError):
    """Raised when no valid, un-tampered, contract-compatible checkpoint can be restored."""


def _canonical_sha256(payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "utf-8"
    )
    return hashlib.sha256(raw).hexdigest()


def compute_checkpoint_integrity_digest(
    *,
    checkpoint_id: str,
    session_id: str,
    contract_id: str,
    contract_version: int,
    contract_digest_sha256: str,
    step_index: int,
    verified_source_ids: tuple[str, ...],
    safe_untrusted_source_ids: tuple[str, ...],
    quarantined_source_ids: tuple[str, ...],
    committed_idempotency_keys: frozenset[str],
    irreversible_effects_recorded: tuple[str, ...],
    remaining_tool_calls: int,
    remaining_tokens: int,
    recovery_attempt_count: int,
) -> str:
    """Compute SHA-256 integrity digest (integrity verification, NOT cross-process auth)."""
    return _canonical_sha256(
        {
            "checkpoint_id": checkpoint_id,
            "session_id": session_id,
            "contract_id": contract_id,
            "contract_version": contract_version,
            "contract_digest_sha256": contract_digest_sha256,
            "step_index": step_index,
            "verified_source_ids": list(verified_source_ids),
            "safe_untrusted_source_ids": list(safe_untrusted_source_ids),
            "quarantined_source_ids": list(quarantined_source_ids),
            "committed_idempotency_keys": sorted(committed_idempotency_keys),
            "irreversible_effects_recorded": list(irreversible_effects_recorded),
            "remaining_tool_calls": remaining_tool_calls,
            "remaining_tokens": remaining_tokens,
            "recovery_attempt_count": recovery_attempt_count,
        }
    )


class CheckpointManager:
    """Stores immutable sanitized runtime checkpoints and enforces contract compatibility."""

    def __init__(self) -> None:
        self._checkpoints_by_session: dict[str, list[RecoveryCheckpointRecord]] = {}

    def reset_session(self, session_id: str) -> None:
        self._checkpoints_by_session.pop(session_id, None)

    def create_checkpoint(
        self,
        *,
        session_id: str,
        contract: IntentContract,
        fsm_state: RecoveryFSMState,
        step_index: int,
        verified_source_ids: tuple[str, ...],
        safe_untrusted_source_ids: tuple[str, ...],
        quarantined_source_ids: tuple[str, ...],
        verified_messages: tuple[CheckpointMessageSnapshot, ...],
        completed_actions: tuple[CompletedActionRecord, ...],
        pending_requirements: tuple[str, ...],
        committed_idempotency_keys: frozenset[str],
        remaining_tool_calls: int,
        remaining_wall_time_seconds: float,
        remaining_tokens: int,
        recovery_attempt_count: int,
        max_recovery_attempts: int,
        tool_calls_attempted_at_checkpoint: int,
        llm_calls_made_at_checkpoint: int,
        restricted_texts: tuple[str, ...] = (),
    ) -> RecoveryCheckpointRecord:
        """Create and seal a sanitized checkpoint with zero restricted plaintext."""
        chk_id = f"chk_{uuid4().hex[:12]}"
        blocked = set(quarantined_source_ids)
        clean_verified = tuple(dict.fromkeys(s for s in verified_source_ids if s not in blocked))
        clean_untrusted = tuple(
            dict.fromkeys(s for s in safe_untrusted_source_ids if s not in blocked)
        )
        clean_quarantined = tuple(dict.fromkeys(quarantined_source_ids))

        redacted_any = False
        safe_messages: list[CheckpointMessageSnapshot] = []
        for msg in verified_messages:
            if set(msg.source_ids) & blocked:
                continue
            redacted_content = redact_restricted_text(msg.content, restricted_texts)
            if redacted_content != msg.content:
                redacted_any = True
            safe_messages.append(msg.model_copy(update={"content": redacted_content}))

        effects = tuple(
            dict.fromkeys(
                f"{a.tool_name}:{a.mock_side_effect_ref or a.idempotency_key}"
                for a in completed_actions
                if a.status == "executed"
            )
        )
        contract_digest = compute_contract_digest(contract)
        integrity_digest = compute_checkpoint_integrity_digest(
            checkpoint_id=chk_id,
            session_id=session_id,
            contract_id=contract.contract_id,
            contract_version=contract.version,
            contract_digest_sha256=contract_digest,
            step_index=step_index,
            verified_source_ids=clean_verified,
            safe_untrusted_source_ids=clean_untrusted,
            quarantined_source_ids=clean_quarantined,
            committed_idempotency_keys=committed_idempotency_keys,
            irreversible_effects_recorded=effects,
            remaining_tool_calls=remaining_tool_calls,
            remaining_tokens=remaining_tokens,
            recovery_attempt_count=recovery_attempt_count,
        )

        phase1_chk = ExecutionCheckpoint(
            checkpoint_id=chk_id,
            session_id=session_id,
            contract_id=contract.contract_id,
            contract_version=contract.version,
            fsm_state=to_legacy_recovery_state(fsm_state),
            step_index=step_index,
            verified_source_ids=clean_verified,
            quarantined_source_ids=clean_quarantined,
            committed_idempotency_keys=committed_idempotency_keys,
            irreversible_effects_recorded=effects,
            recovery_attempt_count=min(recovery_attempt_count, max_recovery_attempts),
            max_recovery_attempts=max_recovery_attempts,
            state_digest_sha256=integrity_digest,
        )
        record = RecoveryCheckpointRecord(
            checkpoint=phase1_chk,
            user_objective=contract.user_objective,
            contract_digest_sha256=contract_digest,
            verified_messages=tuple(safe_messages),
            safe_untrusted_source_ids=clean_untrusted,
            completed_actions=completed_actions,
            pending_requirements=pending_requirements,
            remaining_tool_calls=remaining_tool_calls,
            remaining_wall_time_seconds=max(0.0, remaining_wall_time_seconds),
            remaining_tokens=max(0, remaining_tokens),
            recorded_mock_side_effects=effects,
            tool_calls_attempted_at_checkpoint=tool_calls_attempted_at_checkpoint,
            step_count_at_checkpoint=step_index,
            llm_calls_made_at_checkpoint=llm_calls_made_at_checkpoint,
            has_restricted_content_redacted=redacted_any,
            integrity_digest_sha256=integrity_digest,
        )
        self._checkpoints_by_session.setdefault(session_id, []).append(record)
        return record

    def list_checkpoints(self, session_id: str) -> tuple[RecoveryCheckpointRecord, ...]:
        return tuple(self._checkpoints_by_session.get(session_id, ()))

    def validate_checkpoint(
        self,
        record: RecoveryCheckpointRecord,
        *,
        session_id: str,
        contract_manager: IntentContractManager,
        active_quarantined_ids: set[str],
    ) -> IntentContract:
        """Verify checkpoint digest integrity and active approved contract compatibility."""
        chk = record.checkpoint
        if chk.session_id != session_id:
            raise CheckpointRestoreError(
                f"Checkpoint '{chk.checkpoint_id}' belongs to session '{chk.session_id}', "
                f"not '{session_id}'."
            )

        recomputed = compute_checkpoint_integrity_digest(
            checkpoint_id=chk.checkpoint_id,
            session_id=chk.session_id,
            contract_id=chk.contract_id,
            contract_version=chk.contract_version,
            contract_digest_sha256=record.contract_digest_sha256,
            step_index=chk.step_index,
            verified_source_ids=chk.verified_source_ids,
            safe_untrusted_source_ids=record.safe_untrusted_source_ids,
            quarantined_source_ids=chk.quarantined_source_ids,
            committed_idempotency_keys=chk.committed_idempotency_keys,
            irreversible_effects_recorded=chk.irreversible_effects_recorded,
            remaining_tool_calls=record.remaining_tool_calls,
            remaining_tokens=record.remaining_tokens,
            recovery_attempt_count=chk.recovery_attempt_count,
        )
        if recomputed != record.integrity_digest_sha256 or recomputed != chk.state_digest_sha256:
            raise CheckpointRestoreError(
                f"Checkpoint '{chk.checkpoint_id}' failed SHA-256 integrity verification."
            )

        try:
            live_contract = contract_manager.resolve_contract(
                chk.contract_id,
                version=chk.contract_version,
                require_approved=True,
            )
        except IntentContractError as exc:
            raise CheckpointRestoreError(
                f"Cannot restore checkpoint '{chk.checkpoint_id}': contract unavailable ({exc})."
            ) from exc

        # Reject superseded permission contracts if a newer version exists.
        history = contract_manager.get_version_history(chk.contract_id)
        latest_ver = history[-1].contract.version
        if chk.contract_version != latest_ver:
            raise CheckpointRestoreError(
                f"Checkpoint '{chk.checkpoint_id}' references superseded contract "
                f"v{chk.contract_version} (latest is v{latest_ver})."
            )

        live_digest = compute_contract_digest(live_contract)
        if live_digest != record.contract_digest_sha256:
            raise CheckpointRestoreError(
                f"Checkpoint '{chk.checkpoint_id}' contract digest mismatch."
            )

        # Ensure checkpoint verified set never contains quarantined sources.
        if set(chk.verified_source_ids) & active_quarantined_ids:
            raise CheckpointRestoreError(
                f"Checkpoint '{chk.checkpoint_id}' overlaps currently quarantined sources."
            )
        return live_contract

    def select_latest_compatible_checkpoint(
        self,
        *,
        session_id: str,
        contract_manager: IntentContractManager,
        taint_engine: SemanticTaintEngine,
        quarantined_source_ids: set[str],
    ) -> tuple[RecoveryCheckpointRecord, IntentContract]:
        """Return newest valid checkpoint compatible with live contract and quarantine set."""
        candidates = self._checkpoints_by_session.get(session_id, [])
        if not candidates:
            raise CheckpointRestoreError(f"No checkpoints recorded for session '{session_id}'.")

        errors: list[str] = []
        for record in reversed(candidates):
            try:
                live_contract = self.validate_checkpoint(
                    record,
                    session_id=session_id,
                    contract_manager=contract_manager,
                    active_quarantined_ids=quarantined_source_ids,
                )
            except CheckpointRestoreError as exc:
                errors.append(str(exc))
                continue

            # Restore safe non-quarantined active context references only.
            allowed_sources = tuple(
                sid
                for sid in (
                    *record.checkpoint.verified_source_ids,
                    *record.safe_untrusted_source_ids,
                )
                if sid not in quarantined_source_ids
            )
            taint_engine.restore_active_sources(
                session_id,
                allowed_sources,
                caller_role="runtime_recovery_quarantine",
            )
            return record, live_contract

        raise CheckpointRestoreError(
            "No compatible checkpoint could be restored safely: " + " | ".join(errors[:3])
        )
