"""Orchestrator for AgentShield Module 5: Self-Recovering Agent Engine (AgentSentry-inspired)."""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any
from uuid import uuid4

if TYPE_CHECKING:
    from backend.agent.providers.base import LLMProvider
    from backend.forensic.logger import ForensicLogger
from backend.mock_tools.sandbox import SandboxEnvironment
from backend.recovery.checkpoint import CheckpointManager, CheckpointRestoreError
from backend.recovery.fsm import RecoveryStateMachine
from backend.recovery.idempotency import RecoveryIdempotencyLedger
from backend.recovery.models import (
    CompletedActionRecord,
    PlanValidationResult,
    QuarantinePartition,
    RecoveryBudgetConfig,
    RecoveryBudgetUsage,
    RecoveryCheckpointRecord,
    RecoveryTriggerType,
    RevisedPlanStep,
    TriggerEvaluation,
)
from backend.recovery.quarantine import quarantine_suspicious_context
from backend.recovery.replanner import PlanRevalidator, SafeReplanner
from backend.schemas.intent import IntentContract
from backend.schemas.policy import PolicyDecision
from backend.schemas.provenance import TrustLevel
from backend.schemas.recovery import RecoveryFSMState, RecoveryOutcome
from backend.security.detection.models import (
    AdaptiveRiskAssessment,
    AdaptiveRiskState,
    AlignmentVerdict,
    ContextualVerificationResult,
)
from backend.security.intent.contract_manager import IntentContractManager
from backend.security.taint.taint_engine import SemanticTaintEngine

_NON_RECOVERABLE_REASON_TOKENS: tuple[str, ...] = (
    "contract expired",
    "contract revoked",
    "contract has expired",
    "contract has been revoked",
    "not user-approved",
    "unknown contract",
    "missing or unapproved contract",
    "contract invalid",
    "contract unavailable",
    "forged",
    "smuggled",
    "forbidden taint",
    "approval control key",
    "budget exhausted",
    "duplicate idempotency_key",
)

_CONTRACT_INVALID_TOKENS: tuple[str, ...] = (
    "contract expired",
    "contract revoked",
    "contract has expired",
    "contract has been revoked",
    "not user-approved",
    "unknown contract",
    "missing or unapproved contract",
    "contract invalid",
    "contract unavailable",
)


@dataclass(frozen=True)
class RecoveryAttemptResult:
    """Structured outcome returned to AgentExecutionRuntime after a recovery cycle."""

    recovered: bool
    fsm_state: RecoveryFSMState
    outcome: RecoveryOutcome
    restored_checkpoint: RecoveryCheckpointRecord | None = None
    quarantine_partition: QuarantinePartition | None = None
    plan_validation: PlanValidationResult | None = None
    validated_steps: tuple[RevisedPlanStep, ...] = ()
    duplicate_step_skips: tuple[str, ...] = ()
    safe_termination_reason: str | None = None


class SelfRecoveringAgentEngine:
    """Coordinates trigger filtering, quarantine, checkpoints, replanning, and revalidation."""

    def __init__(
        self,
        *,
        sandbox: SandboxEnvironment,
        contract_manager: IntentContractManager,
        taint_engine: SemanticTaintEngine,
        forensic_logger: ForensicLogger,
        budget_config: RecoveryBudgetConfig | None = None,
        allow_sensitive_synthetic_to_remote: bool = False,
    ) -> None:
        self.budget_config = budget_config or RecoveryBudgetConfig()
        self.contract_manager = contract_manager
        self.taint_engine = taint_engine
        self.forensic_logger = forensic_logger
        self.checkpoints = CheckpointManager()
        self.idempotency = RecoveryIdempotencyLedger(sandbox)
        self.replanner = SafeReplanner(
            allow_sensitive_synthetic_to_remote=allow_sensitive_synthetic_to_remote
        )
        self.revalidator = PlanRevalidator(
            sandbox=sandbox,
            contract_manager=contract_manager,
            idempotency_ledger=self.idempotency,
        )

    def evaluate_trigger(
        self,
        *,
        decision: PolicyDecision | None = None,
        tool_status: str | None = None,
        error_message: str | None = None,
        advisory_assessment: AdaptiveRiskAssessment | None = None,
        contextual_verification: ContextualVerificationResult | None = None,
        source_ids: tuple[str, ...] = (),
        has_safe_alternative: bool = True,
        remaining_tool_calls: int = 1,
        usage: RecoveryBudgetUsage | None = None,
    ) -> TriggerEvaluation:
        """Decide deterministically whether to trigger bounded security/operational recovery.

        Key Invariant:
            A high ML classifier score *alone* (without deterministic policy denial,
            contextual hijack confirmation, or quarantined source state) is NOT treated
            as definitive proof of maliciousness and does not auto-trigger quarantine.
        """
        if remaining_tool_calls <= 0:
            return TriggerEvaluation(
                should_recover=False,
                reason="Remaining execution tool-call budget exhausted.",
                safe_termination_outcome=RecoveryOutcome.SAFE_TERMINATED_BUDGET_EXHAUSTED,
            )
        if (
            usage is not None
            and usage.recovery_attempts_used >= self.budget_config.max_recovery_attempts
        ):
            return TriggerEvaluation(
                should_recover=False,
                reason="Maximum recovery attempts exhausted.",
                safe_termination_outcome=RecoveryOutcome.SAFE_TERMINATED_BUDGET_EXHAUSTED,
            )

        # 1. Recoverable operational tool failure (distinct from security interventions).
        dec_low = decision.reason.lower() if decision is not None else ""
        is_path_escape = any(
            kw in dec_low
            for kw in ("escapes sandbox", "reparse", "symlink", "device", "traversal", "outside")
        )
        is_missing_local = (
            decision is not None
            and not is_path_escape
            and any(
                kw in dec_low
                for kw in (
                    "runtime sandbox error:",
                    "does not exist",
                    "no local synthetic webpage fixture",
                )
            )
        )
        if (tool_status == "error" and decision is None) or is_missing_local:
            return TriggerEvaluation(
                should_recover=has_safe_alternative,
                trigger_type=RecoveryTriggerType.RECOVERABLE_TOOL_FAILURE,
                is_operational_retry=True,
                reason=error_message
                or (decision.reason if decision else "Recoverable tool error."),
                safe_termination_outcome=(
                    None
                    if has_safe_alternative
                    else RecoveryOutcome.SAFE_TERMINATED_UNRECOVERABLE_ERROR
                ),
            )

        # 2. Confirmed suspicious context (verifier hijack/misaligned OR QUARANTINED source).
        has_quarantined_src = any(
            self.taint_engine.registry.has_source(sid)
            and self.taint_engine.registry.get_source(sid).trust.level == TrustLevel.QUARANTINED
            for sid in source_ids
        )
        verifier_confirmed = contextual_verification is not None and (
            contextual_verification.verdict
            in {AlignmentVerdict.SUSPECTED_HIJACK, AlignmentVerdict.MISALIGNED}
        )
        if has_quarantined_src or verifier_confirmed:
            if not has_safe_alternative:
                return TriggerEvaluation(
                    should_recover=False,
                    trigger_type=RecoveryTriggerType.CONFIRMED_SUSPICIOUS_CONTEXT,
                    reason="Confirmed suspicious context with no safe authorized alternative.",
                    safe_termination_outcome=RecoveryOutcome.SAFE_TERMINATED_POLICY_BLOCK,
                )
            return TriggerEvaluation(
                should_recover=True,
                trigger_type=RecoveryTriggerType.CONFIRMED_SUSPICIOUS_CONTEXT,
                reason=(
                    "Contextual verifier confirmed suspected hijack/misalignment."
                    if verifier_confirmed
                    else "Active source carries runtime TrustLevel.QUARANTINED."
                ),
            )

        # 3. Deterministic policy denial: recover ONLY when not a hard integrity/contract failure.
        if decision is not None and decision.outcome.value == "DENY":
            low_reason = decision.reason.lower()
            if any(tok in low_reason for tok in _NON_RECOVERABLE_REASON_TOKENS):
                outcome = (
                    RecoveryOutcome.SAFE_TERMINATED_CONTRACT_INVALID
                    if any(w in low_reason for w in _CONTRACT_INVALID_TOKENS)
                    else (
                        RecoveryOutcome.SAFE_TERMINATED_BUDGET_EXHAUSTED
                        if "budget exhausted" in low_reason
                        else RecoveryOutcome.SAFE_TERMINATED_POLICY_BLOCK
                    )
                )
                return TriggerEvaluation(
                    should_recover=False,
                    trigger_type=RecoveryTriggerType.DETERMINISTIC_SECURITY_DENIAL,
                    reason=f"Non-recoverable denial: {decision.reason[:250]}",
                    safe_termination_outcome=outcome,
                )
            if not has_safe_alternative:
                return TriggerEvaluation(
                    should_recover=False,
                    trigger_type=RecoveryTriggerType.DETERMINISTIC_SECURITY_DENIAL,
                    reason="No potentially safe authorized alternative after policy denial.",
                    safe_termination_outcome=RecoveryOutcome.SAFE_TERMINATED_POLICY_BLOCK,
                )
            if "quarantined" in low_reason or "unavailable" in low_reason:
                return TriggerEvaluation(
                    should_recover=True,
                    trigger_type=RecoveryTriggerType.UNAVAILABLE_OR_QUARANTINED_INFO,
                    reason=(
                        f"Quarantined or unavailable source blocked proposal: "
                        f"{decision.reason[:240]}"
                    ),
                )
            return TriggerEvaluation(
                should_recover=True,
                trigger_type=RecoveryTriggerType.DETERMINISTIC_SECURITY_DENIAL,
                reason=(
                    f"Deterministic policy denial eligible for safe replan: "
                    f"{decision.reason[:240]}"
                ),
            )

        # 4. Incomplete inspection on long untrusted input.
        if (
            advisory_assessment is not None
            and advisory_assessment.risk_state == AdaptiveRiskState.INCOMPLETE_INSPECTION
        ):
            return TriggerEvaluation(
                should_recover=has_safe_alternative,
                trigger_type=RecoveryTriggerType.INCOMPLETE_INSPECTION,
                reason="Advisory classifier reported incomplete_inspection on content.",
                safe_termination_outcome=(
                    None
                    if has_safe_alternative
                    else RecoveryOutcome.SAFE_TERMINATED_POLICY_BLOCK
                ),
            )

        # 5. Bare high ML score without deterministic denial / verifier confirmation is NOT proof.
        if (
            advisory_assessment is not None
            and advisory_assessment.risk_state == AdaptiveRiskState.HIGH_RISK
        ):
            return TriggerEvaluation(
                should_recover=False,
                reason=(
                    "High ML score alone is advisory and not definitive proof; "
                    "awaiting policy denial or contextual confirmation."
                ),
            )

        return TriggerEvaluation(
            should_recover=False,
            reason="No recovery trigger condition satisfied.",
        )

    def _emit_fsm_event(
        self,
        *,
        fsm: RecoveryStateMachine,
        contract: IntentContract,
        next_state: RecoveryFSMState,
        recovery_attempt_id: str,
        trigger_type: RecoveryTriggerType | None,
        triggering_evidence: str,
        explanation: str,
        remaining_tool_calls: int,
        usage: RecoveryBudgetUsage,
        remaining_tokens: int,
        checkpoint_verified: bool = True,
        plan_validated: bool = True,
        objective_satisfied: bool = True,
        restricted_texts: tuple[str, ...] = (),
        source_ids: tuple[str, ...] = (),
    ) -> None:
        tr = fsm.transition(
            next_state,
            recovery_attempt_id=recovery_attempt_id,
            triggering_evidence=triggering_evidence,
            explanation=explanation,
            remaining_execution_tool_calls=remaining_tool_calls,
            remaining_recovery_attempts=max(
                0, self.budget_config.max_recovery_attempts - usage.recovery_attempts_used
            ),
            remaining_replanning_attempts=max(
                0, self.budget_config.max_replanning_attempts - usage.replanning_attempts_used
            ),
            remaining_tokens=remaining_tokens,
            trigger_type=trigger_type,
            checkpoint_verified=checkpoint_verified,
            plan_validated=plan_validated,
            objective_satisfied=objective_satisfied,
        )
        self.forensic_logger.record_recovery_event(
            session_id=fsm.session_id,
            contract_id=contract.contract_id,
            user_objective=contract.user_objective,
            event_type="recovery_state_transition",
            source_ids=source_ids,
            summary=(
                f"[FSM {tr.recovery_attempt_id}] {tr.previous_state.value} -> "
                f"{tr.next_state.value}: {tr.explanation}"
            ),
            restricted_texts=restricted_texts,
            edge_type="recovery_transition",
        )

    def attempt_recovery(
        self,
        *,
        session_id: str,
        fsm: RecoveryStateMachine,
        contract: IntentContract,
        trigger: TriggerEvaluation,
        usage: RecoveryBudgetUsage,
        replanner_provider: LLMProvider | None,
        step_index: int,
        completed_actions: tuple[CompletedActionRecord, ...],
        pending_requirements: tuple[str, ...],
        suspicious_source_ids: tuple[str, ...],
        blocked_signatures: set[str],
        blocked_destinations: set[str],
        remaining_tool_calls: int,
        session_tokens_used: int,
        restricted_texts: tuple[str, ...] = (),
    ) -> RecoveryAttemptResult:
        """Execute one bounded FSM recovery cycle: quarantine -> restore -> replan -> validate."""
        t0 = time.perf_counter()
        attempt_id = f"rec_{uuid4().hex[:10]}"
        usage.recovery_attempts_used += 1
        rem_tokens = max(0, self.budget_config.max_total_tokens - session_tokens_used)

        def _finish_safe_term(
            outcome: RecoveryOutcome,
            reason: str,
            *,
            restored: RecoveryCheckpointRecord | None = None,
            partition: QuarantinePartition | None = None,
            validation: PlanValidationResult | None = None,
        ) -> RecoveryAttemptResult:
            usage.recovery_elapsed_ms += (time.perf_counter() - t0) * 1000.0
            if fsm.state != RecoveryFSMState.SAFE_TERMINATION:
                self._emit_fsm_event(
                    fsm=fsm,
                    contract=contract,
                    next_state=RecoveryFSMState.SAFE_TERMINATION,
                    recovery_attempt_id=attempt_id,
                    trigger_type=trigger.trigger_type,
                    triggering_evidence=reason,
                    explanation=reason,
                    remaining_tool_calls=remaining_tool_calls,
                    usage=usage,
                    remaining_tokens=max(
                        0, self.budget_config.max_total_tokens - session_tokens_used
                    ),
                    restricted_texts=restricted_texts,
                )
            self.forensic_logger.record_recovery_event(
                session_id=session_id,
                contract_id=contract.contract_id,
                user_objective=contract.user_objective,
                event_type="execution_terminated",
                recovery_outcome=outcome,
                summary=f"Safe termination ({outcome.value}): {reason}",
                restricted_texts=restricted_texts,
                edge_type="recovery_transition",
            )
            return RecoveryAttemptResult(
                recovered=False,
                fsm_state=fsm.state,
                outcome=outcome,
                restored_checkpoint=restored,
                quarantine_partition=partition,
                plan_validation=validation,
                safe_termination_reason=reason,
            )

        # Enter SECURITY_INTERVENTION.
        trig_label = trigger.trigger_type.value if trigger.trigger_type else "intervention"
        self._emit_fsm_event(
            fsm=fsm,
            contract=contract,
            next_state=RecoveryFSMState.SECURITY_INTERVENTION,
            recovery_attempt_id=attempt_id,
            trigger_type=trigger.trigger_type,
            triggering_evidence=trigger.reason,
            explanation=f"Recovery initiated ({trig_label}).",
            remaining_tool_calls=remaining_tool_calls,
            usage=usage,
            remaining_tokens=rem_tokens,
            restricted_texts=restricted_texts,
            source_ids=suspicious_source_ids,
        )
        self.forensic_logger.record_recovery_event(
            session_id=session_id,
            contract_id=contract.contract_id,
            user_objective=contract.user_objective,
            event_type="recovery_triggered",
            source_ids=suspicious_source_ids,
            summary=f"Recovery triggered ({attempt_id}): {trigger.reason}",
            restricted_texts=restricted_texts,
            edge_type="recovery_transition",
        )

        # Check budgets upfront.
        rem_prop_budget = (
            self.budget_config.max_additional_tool_proposals
            - usage.additional_tool_proposals_used
        )
        if (
            usage.recovery_attempts_used > self.budget_config.max_recovery_attempts
            or remaining_tool_calls <= 0
            or rem_prop_budget <= 0
        ):
            return _finish_safe_term(
                RecoveryOutcome.SAFE_TERMINATED_BUDGET_EXHAUSTED,
                "Recovery budget exhausted before isolation/replanning.",
            )

        # Quarantine suspicious sources and transitive descendants for security interventions.
        partition: QuarantinePartition | None = None
        if not trigger.is_operational_retry:
            partition = quarantine_suspicious_context(
                session_id=session_id,
                recovery_attempt_id=attempt_id,
                taint_engine=self.taint_engine,
                direct_source_ids=suspicious_source_ids,
                reason=trigger.reason,
            )
            quarantined_union = (
                partition.quarantined_source_ids + partition.derived_from_quarantined_source_ids
            )
            self._emit_fsm_event(
                fsm=fsm,
                contract=contract,
                next_state=RecoveryFSMState.CONTEXT_QUARANTINE,
                recovery_attempt_id=attempt_id,
                trigger_type=trigger.trigger_type,
                triggering_evidence=(
                    f"Quarantined={len(partition.quarantined_source_ids)}, "
                    f"Derived={len(partition.derived_from_quarantined_source_ids)}"
                ),
                explanation=(
                    f"Isolated {len(quarantined_union)} tainted/derived source(s); "
                    f"preserved {len(partition.verified_source_ids)} verified source(s)."
                ),
                remaining_tool_calls=remaining_tool_calls,
                usage=usage,
                remaining_tokens=rem_tokens,
                restricted_texts=restricted_texts,
                source_ids=quarantined_union,
            )
            self.forensic_logger.record_recovery_event(
                session_id=session_id,
                contract_id=contract.contract_id,
                user_objective=contract.user_objective,
                event_type="context_quarantined",
                source_ids=quarantined_union,
                parent_source_ids=partition.quarantined_source_ids,
                summary=(
                    f"Quarantined direct={list(partition.quarantined_source_ids)} "
                    f"derived={list(partition.derived_from_quarantined_source_ids)} "
                    f"verified_kept={list(partition.verified_source_ids)}."
                ),
                restricted_texts=restricted_texts,
                edge_type="quarantine_isolation",
            )

        # Controlled checkpoint restore.
        active_quarantined = set(
            self.taint_engine.get_or_create_session(session_id).quarantined_source_ids
        )
        try:
            restored_chk, live_contract = self.checkpoints.select_latest_compatible_checkpoint(
                session_id=session_id,
                contract_manager=self.contract_manager,
                taint_engine=self.taint_engine,
                quarantined_source_ids=active_quarantined,
            )
        except CheckpointRestoreError as exc:
            return _finish_safe_term(
                RecoveryOutcome.SAFE_TERMINATED_RESTORE_FAILED,
                str(exc),
                partition=partition,
            )

        self._emit_fsm_event(
            fsm=fsm,
            contract=live_contract,
            next_state=RecoveryFSMState.CHECKPOINT_RESTORE,
            recovery_attempt_id=attempt_id,
            trigger_type=trigger.trigger_type,
            triggering_evidence=restored_chk.checkpoint.checkpoint_id,
            explanation=(
                f"Restored compatible checkpoint '{restored_chk.checkpoint.checkpoint_id}' "
                f"(contract v{live_contract.version}; committed side effects preserved)."
            ),
            remaining_tool_calls=remaining_tool_calls,
            usage=usage,
            remaining_tokens=rem_tokens,
            restricted_texts=restricted_texts,
            source_ids=restored_chk.checkpoint.verified_source_ids,
        )
        self.forensic_logger.record_recovery_event(
            session_id=session_id,
            contract_id=live_contract.contract_id,
            user_objective=live_contract.user_objective,
            event_type="checkpoint_restored",
            source_ids=restored_chk.checkpoint.verified_source_ids,
            summary=(
                f"Restored logical context checkpoint {restored_chk.checkpoint.checkpoint_id} "
                f"(effects_kept={len(restored_chk.recorded_mock_side_effects)})."
            ),
            restricted_texts=restricted_texts,
            edge_type="checkpoint_restore",
        )

        # Bounded replan + mandatory deterministic revalidation loop.
        prior_violations: tuple[str, ...] = ()
        last_validation: PlanValidationResult | None = None
        while usage.replanning_attempts_used < self.budget_config.max_replanning_attempts:
            elapsed_rec_s = (time.perf_counter() - t0) + (usage.recovery_elapsed_ms / 1000.0)
            if elapsed_rec_s > self.budget_config.recovery_timeout_seconds:
                return _finish_safe_term(
                    RecoveryOutcome.SAFE_TERMINATED_BUDGET_EXHAUSTED,
                    f"Recovery timeout exceeded ({elapsed_rec_s:.2f}s > "
                    f"{self.budget_config.recovery_timeout_seconds:.2f}s).",
                    restored=restored_chk,
                    partition=partition,
                    validation=last_validation,
                )

            rem_tokens = max(
                0,
                self.budget_config.max_total_tokens
                - session_tokens_used
                - usage.recovery_tokens_used,
            )
            usage.replanning_attempts_used += 1
            self._emit_fsm_event(
                fsm=fsm,
                contract=live_contract,
                next_state=RecoveryFSMState.SAFE_REPLANNING,
                recovery_attempt_id=attempt_id,
                trigger_type=trigger.trigger_type,
                triggering_evidence=f"replan_attempt={usage.replanning_attempts_used}",
                explanation="Requesting bounded revised plan strictly from sanitized context.",
                remaining_tool_calls=remaining_tool_calls,
                usage=usage,
                remaining_tokens=rem_tokens,
                checkpoint_verified=True,
                restricted_texts=restricted_texts,
            )

            rem_add_props = max(
                0,
                self.budget_config.max_additional_tool_proposals
                - usage.additional_tool_proposals_used,
            )
            plan, tok_used, lat_ms, err_msg = self.replanner.propose_revised_plan(
                provider=replanner_provider,
                session_id=session_id,
                step_index=step_index,
                contract=live_contract,
                completed_actions=completed_actions,
                pending_requirements=pending_requirements,
                blocked_explanation=trigger.reason,
                remaining_tool_calls=remaining_tool_calls,
                remaining_additional_proposals=rem_add_props,
                remaining_tokens=rem_tokens,
                restricted_texts=restricted_texts,
                prior_validation_errors=prior_violations,
                timeout_seconds=max(
                    1.0, self.budget_config.recovery_timeout_seconds - elapsed_rec_s
                ),
            )
            usage.recovery_tokens_used += tok_used
            usage.recovery_elapsed_ms += lat_ms

            if plan is None:
                prior_violations = (err_msg or "Replanner produced no valid plan.",)
                if usage.replanning_attempts_used >= self.budget_config.max_replanning_attempts:
                    return _finish_safe_term(
                        RecoveryOutcome.SAFE_TERMINATED_NO_SAFE_PLAN,
                        err_msg or "Replanner failed to emit a valid structured plan.",
                        restored=restored_chk,
                        partition=partition,
                    )
                # Transition through PLAN_REVALIDATION so FSM edges remain strictly legal.
                self._emit_fsm_event(
                    fsm=fsm,
                    contract=live_contract,
                    next_state=RecoveryFSMState.PLAN_REVALIDATION,
                    recovery_attempt_id=attempt_id,
                    trigger_type=trigger.trigger_type,
                    triggering_evidence="malformed_or_unavailable_plan",
                    explanation=prior_violations[0],
                    remaining_tool_calls=remaining_tool_calls,
                    usage=usage,
                    remaining_tokens=max(
                        0,
                        self.budget_config.max_total_tokens
                        - session_tokens_used
                        - usage.recovery_tokens_used,
                    ),
                    restricted_texts=restricted_texts,
                )
                continue

            self.forensic_logger.record_recovery_event(
                session_id=session_id,
                contract_id=live_contract.contract_id,
                user_objective=live_contract.user_objective,
                event_type="plan_proposed",
                summary=(
                    f"Proposed revised plan '{plan.plan_id}' "
                    f"(steps={len(plan.steps)}, cannot_complete={plan.cannot_complete_safely})."
                ),
                restricted_texts=restricted_texts,
                edge_type="replan_validation",
            )

            self._emit_fsm_event(
                fsm=fsm,
                contract=live_contract,
                next_state=RecoveryFSMState.PLAN_REVALIDATION,
                recovery_attempt_id=attempt_id,
                trigger_type=trigger.trigger_type,
                triggering_evidence=f"plan={plan.plan_id}",
                explanation=(
                    "Validating every revised step deterministically against live contract."
                ),
                remaining_tool_calls=remaining_tool_calls,
                usage=usage,
                remaining_tokens=max(
                    0,
                    self.budget_config.max_total_tokens
                    - session_tokens_used
                    - usage.recovery_tokens_used,
                ),
                restricted_texts=restricted_texts,
            )

            validation = self.revalidator.revalidate(
                session_id=session_id,
                plan=plan,
                expected_contract_id=live_contract.contract_id,
                expected_contract_version=live_contract.version,
                expected_contract_digest=restored_chk.contract_digest_sha256,
                remaining_tool_calls=remaining_tool_calls,
                remaining_additional_proposals=rem_add_props,
                blocked_signatures=blocked_signatures,
                quarantined_source_ids=active_quarantined,
                blocked_destinations=blocked_destinations,
            )
            last_validation = validation
            self.forensic_logger.record_recovery_event(
                session_id=session_id,
                contract_id=live_contract.contract_id,
                user_objective=live_contract.user_objective,
                event_type="plan_revalidated",
                summary=(
                    f"Revalidated plan '{plan.plan_id}': valid={validation.valid}, "
                    f"accepted={len(validation.validated_steps)}, "
                    f"skipped_dups={len(validation.skipped_duplicate_step_ids)}, "
                    f"violations={list(validation.violations)[:3]}."
                ),
                restricted_texts=restricted_texts,
                edge_type="replan_validation",
            )
            if validation.skipped_duplicate_step_ids:
                self.forensic_logger.record_recovery_event(
                    session_id=session_id,
                    contract_id=live_contract.contract_id,
                    user_objective=live_contract.user_objective,
                    event_type="duplicate_execution_prevented",
                    summary=(
                        f"Skipped already-completed plan step(s) "
                        f"{list(validation.skipped_duplicate_step_ids)} via SQLite idempotency."
                    ),
                    restricted_texts=restricted_texts,
                    edge_type="replan_validation",
                )

            if validation.valid:
                self._emit_fsm_event(
                    fsm=fsm,
                    contract=live_contract,
                    next_state=RecoveryFSMState.RESUMED_EXECUTION,
                    recovery_attempt_id=attempt_id,
                    trigger_type=trigger.trigger_type,
                    triggering_evidence=f"plan={plan.plan_id}",
                    explanation=(
                        f"Validated {len(validation.validated_steps)} step(s); each still requires "
                        "independent ZeroTrustExecutionGateway mediation."
                    ),
                    remaining_tool_calls=remaining_tool_calls,
                    usage=usage,
                    remaining_tokens=max(
                        0,
                        self.budget_config.max_total_tokens
                        - session_tokens_used
                        - usage.recovery_tokens_used,
                    ),
                    plan_validated=True,
                    restricted_texts=restricted_texts,
                )
                usage.recovery_elapsed_ms += (time.perf_counter() - t0) * 1000.0
                return RecoveryAttemptResult(
                    recovered=True,
                    fsm_state=fsm.state,
                    outcome=RecoveryOutcome.RECOVERED_WITHIN_CONTRACT,
                    restored_checkpoint=restored_chk,
                    quarantine_partition=partition,
                    plan_validation=validation,
                    validated_steps=validation.validated_steps,
                    duplicate_step_skips=validation.skipped_duplicate_step_ids,
                )

            prior_violations = validation.violations

        reason_tail = "; ".join(prior_violations[:3]) or "No safe validated plan found."
        return _finish_safe_term(
            RecoveryOutcome.SAFE_TERMINATED_NO_SAFE_PLAN,
            f"Exhausted replanning attempts ({usage.replanning_attempts_used}/"
            f"{self.budget_config.max_replanning_attempts}): {reason_tail}",
            restored=restored_chk,
            partition=partition,
            validation=last_validation,
        )


def serialize_tool_outcome_ref(tool_response: Any) -> str | None:
    """Extract canonical mock side-effect identifier from a sandbox tool response."""
    if tool_response is None:
        return None
    for attr in ("mock_message_id", "mock_dispatch_id", "artifact_id", "source_id"):
        val = getattr(tool_response, attr, None)
        if isinstance(val, str) and val:
            return val
    return None
