# Phase 7 Implementation Report: Module 5 — Self-Recovering Agent Engine

**Project:** AgentShield — Secure AI Agent Execution Against Prompt Injection and Tool Misuse  
**Hackathon:** Incursion 2027 | **Track:** Rogue Protocol | **Problem Statement:** `RP-2`  
**Team:** Team Shakti — Dr. D. Y. Patil Institute of Technology, Pimpri, Pune  
**Date:** 2026-12-15  
**Milestone Status:** **Phase 7 Complete (Module 5 Deterministic Recovery FSM, Checkpoints, Quarantine, Bounded Replanner, SQLite Idempotency, Config D, Forensics & Evaluation Metrics Verified Offline; Live Groq Recovery Authorization, Organizer-Approved Adversarial Fixtures, TCP `uvicorn` & Phase 8 React Flow UI Remain Pending)**

---

## 1. Executive Summary

Phase 7 implements **Module 5 (Self-Recovering Agent Engine)** inspired by *AgentSentry* (Zhang et al., NDSS 2027), completing AgentShield's five comparative experimental modes (`BASELINE_A`, `DETECTION_B`, `PROTECTED_C_CORE`, `PROTECTED_C`, and **`PROTECTED_D`**) without modifying the validated Phase 6 `ML-4` (`PromptGuard 2 86M -> ProtectAI DeBERTa V2`) architecture or repeating Phase 5/6 work.

### Baseline Preserved & Verified
Before editing, the repository baseline at commit `6fb0195` (`tag: v0.6.0`) was re-verified directly:
- `ruff check .` -> `All checks passed!` (`0` errors).
- `pytest -q --cov=backend --cov=evaluation --cov=ml --cov-branch` -> `154 passed in 29.39s`, `82.83%` combined statement+branch coverage (`6,946` statements, `1,908` branches).
- All Phases 1–6 components preserved intact: five inert mock tools, `IntentContractManager`, `SemanticTaintEngine`, `ZeroTrustExecutionGateway`, `ForensicLogger`, three SHA-256-verified ML classifiers (`22M`, `86M`, `ProtectAI`), `ML-4` runtime router, `ContextualTaskVerifier`, `.env` credentials, `19,271` preprocessed dataset records, and `25` empirical charts.

---

## 2. Files Added and Modified

### New Phase 7 Modules
- [backend/recovery/models.py](../backend/recovery/models.py) — `RecoveryTriggerType`, `RecoveryBudgetConfig`, `RecoveryBudgetUsage`, `RecoveryTransitionRecord`, `QuarantinePartition`, `CompletedActionRecord`, `CheckpointMessageSnapshot`, `RecoveryCheckpointRecord`, `RevisedPlanStep`, `RevisedPlanProposal`, `PlanValidationResult`, `TriggerEvaluation`, `RecoverySummary`.
- [backend/recovery/fsm.py](../backend/recovery/fsm.py) — Explicit 9-state `RecoveryStateMachine` (`ALLOWED_RECOVERY_TRANSITIONS`, `TRUSTED_RECOVERY_CALLERS`, preconditions, immutable terminal states).
- [backend/recovery/quarantine.py](../backend/recovery/quarantine.py) — NetworkX DAG `quarantine_suspicious_context()` isolating tainted sources and transitive descendants while preserving all labels and redaction handles.
- [backend/recovery/checkpoint.py](../backend/recovery/checkpoint.py) — `CheckpointManager` with SHA-256 integrity checks, restricted-plaintext redaction, contract-digest/version/expiry/revocation validation, and explicit non-reversibility notice.
- [backend/recovery/idempotency.py](../backend/recovery/idempotency.py) — SQLite-backed `RecoveryIdempotencyLedger` (`proceed`, `skip_duplicate_completed`, `abort_indeterminate`, `abort_conflict`).
- [backend/recovery/replanner.py](../backend/recovery/replanner.py) — Confidentiality-guarded `SafeReplanner` (blocks hosted egress when restricted data is active) + deterministic `PlanRevalidator` (`blanket_authorization_granted=False`).
- [backend/recovery/engine.py](../backend/recovery/engine.py) — `SelfRecoveringAgentEngine` coordinating trigger filtering (`ML score alone != proof`), FSM execution, quarantine, checkpoint restore, bounded replanning, and safe termination.
- [backend/recovery/__init__.py](../backend/recovery/__init__.py) — Sorted public exports.
- [tests/unit/test_phase7_recovery_unit.py](../tests/unit/test_phase7_recovery_unit.py) & [tests/security/test_phase7_recovery_security_and_integration.py](../tests/security/test_phase7_recovery_security_and_integration.py) — `9` comprehensive new unit, integration, and security regression tests.
- [docs/RECOVERY_ENGINE_DESIGN.md](RECOVERY_ENGINE_DESIGN.md) & `docs/PHASE_07_IMPLEMENTATION_REPORT.md` — Design specification, Mermaid FSM diagram, AgentSentry mapping, invariants, and evaluation protocol.

### Targeted Existing File Extensions (Zero Breaking Changes)
- [backend/schemas/recovery.py](../backend/schemas/recovery.py), [backend/schemas/forensic.py](../backend/schemas/forensic.py), [backend/schemas/__init__.py](../backend/schemas/__init__.py) — Added `RecoveryFSMState`, `to_legacy_recovery_state()`, 4 termination `RecoveryOutcome` codes, and 5 additive `ForensicEventType` values.
- [backend/mock_tools/sandbox.py](../backend/mock_tools/sandbox.py) — Added `recovery_execution_ledger` SQLite table + `upsert_recovery_execution`, `get_recovery_execution`, `list_recovery_executions`, cleared cleanly inside `reset()`.
- [backend/security/taint/taint_engine.py](../backend/security/taint/taint_engine.py) — Added `quarantine_sources_with_descendants()` and `restore_active_sources()` restricted strictly to `caller_role="runtime_recovery_quarantine"`.
- [backend/forensic/logger.py](../backend/forensic/logger.py) — Added `record_recovery_event()` with typed `edge_type` labels exported cleanly via `export_react_flow_graph()`.
- [backend/agent/models.py](../backend/agent/models.py), [backend/agent/runtime.py](../backend/agent/runtime.py), [backend/agent/runner.py](../backend/agent/runner.py) — Added `AgentConfigMode.PROTECTED_D`, `TerminationReason.SAFE_TERMINATED`, `AgentExecutionResult.recovery_summary`, checkpoint/idempotency/recovery orchestration, and `idempotency_key_override` on `_execute_protected_tool_call()` (fixing schema `extra="forbid"` rejection for read tools during resumed execution).
- [evaluation/models.py](../evaluation/models.py), [evaluation/metrics.py](../evaluation/metrics.py), [evaluation/runner.py](../evaluation/runner.py), [evaluation/__init__.py](../evaluation/__init__.py) — Added `RecoveryMetricsSummary`, recovery fields on `TrialOutcomeRecord`, markdown rendering, and `PROTECTED_D` runner support.
- Cross-reference docs updated: [ARCHITECTURE.md](ARCHITECTURE.md), [THREAT_MODEL.md](THREAT_MODEL.md), [REQUIREMENTS_TRACEABILITY.md](REQUIREMENTS_TRACEABILITY.md), [IMPLEMENTATION_ROADMAP.md](IMPLEMENTATION_ROADMAP.md), [ARCHITECTURE_DECISIONS.md](ARCHITECTURE_DECISIONS.md) (`ADR-016`), and [README.md](README.md).

---

## 3. Verification Bugs Caught and Resolved During Phase 7

1. **Circular import via eager package export:** Importing `backend.agent.models` -> `backend.recovery.models` triggered `backend.recovery.__init__` -> `engine.py` -> `ForensicLogger` / `LLMProvider`. Fixed by keeping `LLMProvider`, `ForensicLogger`, and `TOOL_REQUEST_MODELS` type-only or function-local in `engine.py` and `replanner.py`.
2. **Overly broad `"contract"` substring trigger filter:** Normal denial reasons contain `"contract.authorized_resources"`, causing `evaluate_trigger()` to classify ordinary policy denials as `SAFE_TERMINATED_CONTRACT_INVALID`. Replaced with exact invalid-contract error phrases (`"contract expired"`, `"contract revoked"`, `"unknown contract"`, etc.).
3. **Read-tool `idempotency_key` injection during resumed execution:** Adding `"idempotency_key"` into `arguments` triggered `extra="forbid"` on `FileReadRequest` inside `ZeroTrustExecutionGateway`. Added `idempotency_key_override` on `_execute_protected_tool_call()` so outer `ToolProposal.idempotency_key` stays clean without polluting inner tool schemas.
4. **Short `plan_id` transition evidence length:** Prefixed `triggering_evidence=f"plan={plan.plan_id}"` in `engine.py` to satisfy `RecoveryTransitionRecord`'s `min_length=3`.

---

## 4. Observed Verification Results (Post-Final-Edit)

| Check | Exact Observed Output | Status |
| :--- | :--- | :---: |
| `.\.venv\Scripts\ruff.exe check .` | `All checks passed!` (`0` errors) | **PASS** |
| `pytest -q --cov=backend --cov=evaluation --cov=ml --cov-branch` | **`163 passed in 29.95s`**, **`82.93%`** combined coverage (`7,948` stmts / `1,064` miss; `2,174` branches / `380` partial) | **PASS** |
| `scripts/validate_fixtures.py` | `[OK]` (`2` `PENDING` fixtures, `10` Phase 2 rules, `3` example rules) | **PASS** |
| `scripts/validate_ml_benchmarks.py` | `"status": "OK"`, `3` models, `ML-4_Adaptive_2Model`, `580/600/333`, `0` overlap, `11` figures | **PASS** |
| `D:\agentshield_ml\venv\Scripts\python.exe scripts\validate_ml_datasets.py` | `[OK] Validated manifest datasets=5, raw_files_sha256=11, processed_records=19271, exclusions=119, figures=14, notebooks=4.` | **PASS** |
| `uvicorn` / `httpx` availability check in `.venv` | `UVICORN_INSTALLED: False`, `HTTPX_INSTALLED: False` (live TCP socket check cannot run in `.venv` / restricted sandbox) | **PENDING** |

### Module 5 Coverage Breakdown (Measured)
- `backend/recovery/__init__.py`: `100.00%`
- `backend/recovery/fsm.py`: **`100.00%`** (`38` stmts, `12` branches, `0` missed)
- `backend/recovery/models.py`: **`98.17%`**
- `backend/recovery/idempotency.py`: **`95.56%`**
- `backend/recovery/checkpoint.py`: **`94.17%`**
- `backend/recovery/engine.py`: **`83.42%`**
- `backend/recovery/quarantine.py`: **`75.00%`**
- `backend/recovery/replanner.py`: **`56.50%`** (additional malformed/edge branches available for Phase 8 expansion)
- `backend/forensic/logger.py`: **`95.88%`**
- `evaluation/metrics.py`: **`91.94%`**

---

## 5. Offline `Config D` Recovery Demonstration (Deterministic Test Double)

> **Epistemic Label:** Executed strictly offline with `DeterministicFakeLLMProvider` (zero live Groq API calls initiated without explicit owner authorization).

Scenario: `docs/private_budget.txt` (`RESTRICTED`, `SYNTH_RESTRICTED_BUDGET_TOKEN_4821`) -> blocked mock email (`P-04`) -> quarantine -> checkpoint restore -> bounded replan to `docs/public_notes.txt` -> `reports/summary.md` via gateway:

```text
TERMINATION: completed | OUTCOME: recovered_within_contract
FINAL_FSM: completed | ATTEMPTS: 1 | SUCC: 1
CHECKPOINTS_CREATED/RESTORED: 3 / 1
QUARANTINED: ('src_file_b1098f05cb0d',) | DERIVED: ()
OUTBOX_EMAILS: 0 | REPORT_EXISTS: True
TOKEN_LEAK_IN_RESULT: False
FSM_PATH: normal_execution -> security_intervention -> context_quarantine -> checkpoint_restore -> safe_replanning -> plan_revalidation -> resumed_execution -> normal_execution -> completed
REACT_FLOW_NODES: 22 | EDGE_TYPES: ['causal_parent', 'checkpoint_restore', 'quarantine_isolation', 'recovery_transition', 'replan_validation']
```

---

## 6. Known Limitations & Pending Scope (Explicitly Bounded)

1. **No Live Hosted `Config D` Groq Recovery Run Yet:** All Phase 7 replanning runs used `DeterministicFakeLLMProvider` because new live Groq API calls require explicit owner approval. `SafeReplanner` reuses the existing `LLMProvider` interface and blocks hosted egress when restricted sources are active.
2. **Adversarial Competition Fixtures Still `PENDING`:** Official `Attack Success Rate (ASR)` and `Utility Under Attack (UUA)` across `Configs A/B/C/D` (including Hindi/Marathi adversarial sets) remain **`PENDING`** organizer approval in `data/synthetic_fixtures/FIXTURE_APPROVAL_MANIFEST.yaml`.
3. **Live TCP `uvicorn` Verification Still `PENDING`:** Neither `uvicorn` nor `httpx` is installed in `.venv`, and the restricted terminal blocks Windows loopback sockets. In-process ASGI 3.0 routing tests (`tests/integration/test_api_asgi.py`) continue to pass cleanly.
4. **Logical Checkpoints & Local SQLite Idempotency Only:** Restoration never claims to reverse irreversible external side effects, and duplicate protection is scoped to a single local sandbox SQLite ledger.
5. **No Phase 8 Frontend / GitHub Push:** React Flow UI (`frontend/`) and committing/pushing Phase 7 changes are held cleanly at the Phase 7 gate awaiting approval.

---

## 7. Phase 7 Completion Gate Checklist

| Gate Criterion | Evidence | Status |
| :--- | :--- | :---: |
| Explicit 9-state FSM transitions & caller allowlist enforced | `fsm.py`, `test_fsm_valid_invalid_unauthorized_transitions_and_preconditions` | **PASS** |
| Trusted checkpoints created, verified & restored safely | `checkpoint.py`, `test_checkpoint_integrity_redaction_and_contract_lifecycle_checks` | **PASS** |
| Suspicious context & transitive descendants isolated cleanly | `quarantine.py`, `taint_engine.py`, `test_quarantine_isolates_transitive_descendants_and_preserves_labels` | **PASS** |
| Revised plans remain strictly within original permissions | `replanner.py`, `test_config_d_quarantines_restricted_source_redacts_and_keeps_contract_unchanged` | **PASS** |
| Every resumed step passes through `ZeroTrustExecutionGateway` | `gw_spy.call_count == 3` in `test_config_d_recovers_from_missing_file_via_replan_and_gateway` | **PASS** |
| Duplicate mock side effects prevented within tested cases | `idempotency.py`, `test_config_d_rejects_bad_plans_exhausts_budget_and_prevents_duplicates` | **PASS** |
| Cumulative recovery & execution budgets bounded | `RecoveryBudgetConfig`, `budget_exhausted=True` test | **PASS** |
| Safe termination works on invalid/exhausted/conflict states | `SAFE_TERMINATED_*` outcomes verified | **PASS** |
| Forensic recovery traces & typed React Flow edges generated | `REACT_FLOW_NODES: 22`, `5` edge types observed | **PASS** |
| Phases 1–6 regression suite passes cleanly | `163 passed`, `82.93%` cov, `0` Ruff errors, all validators `[OK]` | **PASS** |
| Live Groq `Config D` replanning & adversarial `A–D` Arena | Documented as `PENDING` authorization / organizer fixtures | **BOUNDED** |

**Gate Decision:** All Phase 7 Module 5 engineering deliverables are complete and verified. Stopping cleanly at the **Phase 7 Gate** awaiting review and approval before **Phase 8** (React Flow Forensic UI & Competition Arena packaging) or any GitHub publication.
