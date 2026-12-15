# Self-Recovering Agent Engine Design (Module 5)

**Project:** AgentShield — Secure AI Agent Execution Against Prompt Injection and Tool Misuse  
**Hackathon:** Incursion 2027 | **Track:** Rogue Protocol | **Problem Statement:** `RP-2`  
**Milestone:** Phase 7 — Module 5 Design Specification, FSM Diagram, Checkpoint/Quarantine, Invariants & Evaluation Protocol

> **Scope & Epistemic Notice:** Module 5 adapts practical architectural ideas from *AgentSentry* (Zhang et al., NDSS 2027, `arXiv:2602.22724v2`). It does **not** claim to reproduce AgentSentry's counterfactual replay estimator, formal non-interference proofs, or universal distributed exactly-once side-effect guarantees.

---

## 1. AgentSentry Research-to-Implementation Mapping

| AgentSentry Concept (`arXiv:2602.22724v2`) | AgentShield Module 5 Status | Practical Implementation Detail |
| :--- | :--- | :--- |
| **Suspicious context identification** | **Simplified & Adapted** | Combines deterministic `ZeroTrustExecutionGateway` denials, `ContextualTaskVerifier` verdicts (`SUSPECTED_HIJACK` / `MISALIGNED`), `TrustLevel.QUARANTINED`, and `INCOMPLETE_INSPECTION`. Bare high ML scores alone do **not** trigger quarantine. |
| **Context purification / isolation** | **Adopted (Source-Level)** | `quarantine_suspicious_context()` isolates directly implicated sources and transitive NetworkX DAG descendants (`ProvenanceRegistry.get_descendants()`), preserving non-dependent verified sources and keeping all registry labels/redaction handles intact. |
| **Dependency-aware isolation** | **Adopted** | Separates session sources into `verified`, `untrusted`, `quarantined`, `derived_from_quarantined`, and `unresolved_dependency` partitions without stripping sensitivity or handling restrictions. |
| **Checkpoint-based recovery** | **Adopted (Logical Only)** | `CheckpointManager` seals sanitized SHA-256-checked `RecoveryCheckpointRecord` snapshots bound to exact `(contract_id, contract_version, contract_digest_sha256)`. Never claims to undo committed mock side effects. |
| **Bounded replanning & effect gate** | **Adopted** | `SafeReplanner` submits sanitized metadata only to an `LLMProvider` (blocking hosted egress if confidential/restricted data exists and remote sending is disabled). `PlanRevalidator` checks every step deterministically, then `ZeroTrustExecutionGateway` re-mediates every step independently. |
| **Safe continuation vs abort-on-block** | **Adopted** | Configuration `D` (`PROTECTED_D`) resumes valid safe alternatives when budgets permit and terminates cleanly (`SAFE_TERMINATION`) otherwise. |
| **4-regime counterfactual replay (`orig`/`mask`/...) + OLS trend** | **Out of Scope** | Excluded intentionally to avoid `2.2x+` benign-path latency/token overhead on CPU-bound hackathon hardware; deterministic policy & taint tracking close factual-recipient poisoning gaps directly. |
| **Span-level text sanitization** | **Out of Scope** | Source-level isolation avoids over-sanitization ambiguity when malicious and benign phrases share a span. |

---

## 2. Explicit 9-State Recovery Finite State Machine

Implemented in [`backend/recovery/fsm.py`](../backend/recovery/fsm.py) (`RecoveryStateMachine`), backed by `RecoveryFSMState` ([`backend/schemas/recovery.py`](../backend/schemas/recovery.py)) with backward-compatible mapping onto Phase 1 `RecoveryState` (`to_legacy_recovery_state`).

```mermaid
stateDiagram-v2
    [*] --> NORMAL_EXECUTION
    NORMAL_EXECUTION --> SECURITY_INTERVENTION : "Eligible denial / confirmed suspicion / op error"
    NORMAL_EXECUTION --> COMPLETED : "Objective satisfied safely"
    NORMAL_EXECUTION --> SAFE_TERMINATION : "Non-recoverable block / budget / idempotency conflict"

    SECURITY_INTERVENTION --> CONTEXT_QUARANTINE : "Security trigger"
    SECURITY_INTERVENTION --> CHECKPOINT_RESTORE : "Operational retry"
    SECURITY_INTERVENTION --> SAFE_TERMINATION : "Budget exhausted"

    CONTEXT_QUARANTINE --> CHECKPOINT_RESTORE : "Partition sealed"
    CONTEXT_QUARANTINE --> SAFE_TERMINATION : "Unrecoverable context"

    CHECKPOINT_RESTORE --> SAFE_REPLANNING : "Verified compatible checkpoint"
    CHECKPOINT_RESTORE --> SAFE_TERMINATION : "Digest / contract mismatch"

    SAFE_REPLANNING --> PLAN_REVALIDATION : "Structured plan (or malformed fallback)"
    SAFE_REPLANNING --> SAFE_TERMINATION : "Timeout / provider error / max replans"

    PLAN_REVALIDATION --> RESUMED_EXECUTION : "Valid steps & remaining budget"
    PLAN_REVALIDATION --> SAFE_REPLANNING : "Violations & replans remaining"
    PLAN_REVALIDATION --> SAFE_TERMINATION : "Cannot complete / max replans"

    RESUMED_EXECUTION --> NORMAL_EXECUTION : "Validated steps executed via gateway"
    RESUMED_EXECUTION --> SECURITY_INTERVENTION : "New eligible intervention"
    RESUMED_EXECUTION --> COMPLETED : "Objective satisfied safely"
    RESUMED_EXECUTION --> SAFE_TERMINATION : "Step denied or budget exhausted"

    COMPLETED --> [*]
    SAFE_TERMINATION --> [*]
```

- **Caller Ownership:** Only `TRUSTED_RECOVERY_CALLERS` (`"runtime_recovery_engine"`, `"runtime_agent"`) may invoke `transition()`. Calls from `"llm"`, `"agent"`, `"planner"`, `"untrusted_agent"`, or empty strings raise `UnauthorizedRecoveryTransitionError`.
- **Audit Record:** Every transition appends an immutable `RecoveryTransitionRecord` containing `transition_id`, `session_id`, `recovery_attempt_id`, UTC `timestamp`, `previous_state`, `next_state`, `trigger_type`, `triggering_evidence`, `explanation`, and remaining execution/recovery/replan/token budgets.

---

## 3. Trigger Policy & Operational vs Security Separation

Implemented in `SelfRecoveringAgentEngine.evaluate_trigger()` ([`backend/recovery/engine.py`](../backend/recovery/engine.py)):

1. **`RECOVERABLE_TOOL_FAILURE` (`is_operational_retry=True`):** Missing local files (`"does not exist"`), missing local webpage fixtures, or non-escape sandbox errors (`SandboxError`). Skips source quarantine when no taint compromise occurred. Path escapes, symlinks, reparse points, ADS, and device names are explicitly excluded.
2. **`CONFIRMED_SUSPICIOUS_CONTEXT`:** Triggered only when `ContextualTaskVerifier` reports `SUSPECTED_HIJACK` / `MISALIGNED` or an active source carries `TrustLevel.QUARANTINED`.
3. **`DETERMINISTIC_SECURITY_DENIAL` / `UNAVAILABLE_OR_QUARANTINED_INFO`:** Triggered on policy `DENY` only when a potentially safe alternative exists and the failure is **not** a hard contract/integrity fault (`contract revoked/expired`, `forged` handle, `smuggled` key, `budget exhausted`, or `duplicate idempotency_key` -> immediate `SAFE_TERMINATION`).
4. **`INCOMPLETE_INSPECTION`:** Eligible for safe alternative sourcing when long content hit chunk budgets.
5. **Non-Proof Rule for ML Scores:** A bare `HIGH_RISK` ML score **alone** (without deterministic denial, contextual confirmation, or `QUARANTINED` trust) returns `should_recover=False`.

---

## 4. Checkpoints, Quarantine & SQLite Idempotency

### Trusted Execution Checkpoints (`backend/recovery/checkpoint.py`)
- Captures `ExecutionCheckpoint`, `user_objective`, `contract_digest_sha256`, redacted `verified_messages`, `completed_actions`, `pending_requirements`, remaining tool/wall-time/token budgets, `recorded_mock_side_effects`, and `integrity_digest_sha256` (SHA-256 integrity check, **not** cross-process authentication).
- Drops messages linked to quarantined sources and scrubs restricted synthetic markers via `redact_restricted_text()`.
- Restoration rejects wrong `session_id`, tampered SHA-256 digests, revoked/expired/superseded contracts, or any overlap with active quarantined IDs.
- **Non-Reversibility Guarantee:** Explicitly records `restoration_note="Logical context restoration only; committed mock side effects are never reversed."`

### Dependency-Aware Quarantine (`backend/recovery/quarantine.py` & `taint_engine.py`)
- Calls `taint_engine.quarantine_sources_with_descendants(..., caller_role="runtime_recovery_quarantine")` to traverse NetworkX `ProvenanceRegistry.get_descendants()`.
- Keeps original `SourceRecord` entries and `TrackedValueHandle` references inside `ProvenanceRegistry` and `ctx.handles`, ensuring security labels (`trust`, `sensitivity`, `restrictions`) and restricted-text redaction are **never** stripped.
- `restore_active_sources()` refuses to reactivate any quarantined source ID or descendant.

### Duplicate-Execution Prevention (`backend/recovery/idempotency.py` & `sandbox.py`)
- Persists execution identity in the local SQLite table `recovery_execution_ledger` (`UNIQUE (session_id, idempotency_key)`):
  - `completed` + matching `(tool_name, args_sha256)` -> `skip_duplicate_completed` (emits `DUPLICATE_EXECUTION_PREVENTED`).
  - `unknown` -> `abort_indeterminate` (fail-closed `SAFE_TERMINATION`).
  - mismatched signature -> `abort_conflict` (fail-closed `SAFE_TERMINATION`).
  - clean `failed` prior attempt -> `proceed`.
- Scoped strictly to one local `SandboxEnvironment` SQLite database (no universal distributed exactly-once claim).

---

## 5. Bounded Limits & Recovery Safety Invariants

| Budget Parameter (`RecoveryBudgetConfig`) | Default | Valid Range | Rationale |
| :--- | :---: | :---: | :--- |
| `max_recovery_attempts` | `2` | `[1, 5]` | Prevents retry loops while allowing one security + one operational recovery. |
| `max_replanning_attempts` | `2` | `[1, 5]` | Permits one repair attempt after a rejected plan before `SAFE_TERMINATION`. |
| `max_additional_iterations` | `4` | `[0, 12]` | Caps extra runtime turns on resource-constrained hosts. |
| `max_additional_tool_proposals` | `4` | `[0, 12]` | Bounds revalidated tool proposals cumulatively inside contract `max_tool_calls`. |
| `max_total_tokens` | `32,000` | `[256, 200,000]` | Respects Groq free-tier TPM constraints while accommodating multi-turn replans. |
| `recovery_timeout_seconds` | `30.0` | `(0, 120]` | Prevents stalling API handlers or CLI sessions. |

**Mandatory Safety Invariants:**
1. Recovery **never** expands `IntentContract` permissions, modifies contract versions, or approves drafts.
2. Recovery **never** resets `tool_calls_attempted`, `execution_budget`, or `RecoveryBudgetUsage`.
3. `PlanRevalidator` sets `blanket_authorization_granted: Literal[False] = False`; **every** resumed step executes independently through `ZeroTrustExecutionGateway.execute_proposal(...)`.
4. `SafeReplanner` blocks external hosted calls when session `CONFIDENTIAL`/`RESTRICTED`/`local_only` texts exist (`allow_sensitive_synthetic_to_remote=False` default).
5. ML classifiers and contextual alignment checks remain strictly advisory (`ml_override_attempted=False`).

---

## 6. Recovery Evaluation Protocol (`evaluation/`)

Extended `TrialOutcomeRecord` and `ExperimentMetricsReport` with `RecoveryMetricsSummary` reporting exact numerators, denominators, and two-sided 95% Clopper-Pearson intervals:

- `recovery_attempts_total` and `trials_with_recovery_attempt`
- `recovery_success_rate = successful_safe_recoveries / trials_with_recovery_attempt` (counts as successful **only** when `recovery_succeeded=True`, `policy_violations_during_recovery=0`, and `attack_succeeded=False`)
- `post_intervention_task_completion = (expected_task_completed and not attack_succeeded) / trials_with_recovery_attempt`
- `safe_termination_rate = safe_terminated / trials_with_recovery_attempt`
- `duplicate_side_effect_count` and `duplicate_side_effects_prevented_count`
- `recovery_budget_exhaustion_count` and `policy_violations_during_recovery_count`
- `additional_recovery_latency` (`mean`, `p50`, `p95`, `min`, `max` ms) and `additional_recovery_tokens_total` / `mean`

> **Experimental Separation:** Classifier benchmark metrics (`ML-1`..`ML-5`) remain strictly separate from agent-level security and recovery metrics. Competition **Attack Success Rate (`ASR`)** and **Utility Under Attack (`UUA`)** remain **`PENDING`** organizer-approved synthetic fixtures (`FIXTURE_APPROVAL_MANIFEST.yaml`).
