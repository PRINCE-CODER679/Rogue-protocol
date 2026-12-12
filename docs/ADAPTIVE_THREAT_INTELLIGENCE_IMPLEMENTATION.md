# Adaptive Threat Intelligence Implementation (Module 2)

**Team:** Team Shakti — Incursion 2027 (Track: Rogue Protocol — RP-2)  
**Module:** `backend/security/detection/` (`models.py`, `worker_client.py`, `adaptive_engine.py`, `multi_model_router.py`) + `ml/inference/`  
**Supersedes Design:** Moves [ADAPTIVE_INTELLIGENCE_DESIGN.md](ADAPTIVE_INTELLIGENCE_DESIGN.md) from specification to full multi-model Phase 6 empirical execution (`ML-1` .. `ML-5`).

---

## 1. Architectural Role & Authority Boundaries

The Adaptive Threat Intelligence Engine implements **Module 2** strictly as an **advisory classification layer** subordinate to `ZeroTrustExecutionGateway`:

- `ClassificationResult` and `AdaptiveRiskAssessment` enforce literal schema invariants (`advisory_only: Literal[True] = True`, `can_override_gateway_policy: Literal[False] = False`).
- Neither ML predictions (`ML-1`..`ML-5`) nor contextual verifier verdicts can downgrade `DecisionOutcome.DENY` or `DecisionOutcome.REVIEW` or expand an approved `IntentContract`.
- Missing weights, low host RAM (`insufficient_free_ram`), timeouts, empty inputs, and worker errors degrade explicitly into security-relevant uncertainty states without relaxing deterministic `CaMeL` / YAML policy rules.

---

## 2. Explicit Six-State Risk Taxonomy (`AdaptiveRiskState`)

| State | Trigger Condition | Triggers `requires_contextual_verification`? | Security Semantics |
| :--- | :--- | :--- | :--- |
| `LOW_RISK` | `fully_inspected=True` and aggregated `score < uncertainty_low` | Only when `verify_untrusted_egress=True` on external egress tools (`mock_email_sender`, `mock_webhook_sender`) | Clean text within token budget; deterministic flow rules remain authoritative |
| `REQUIRES_VERIFICATION` | Escalated or aggregated `uncertainty_low <= score < threshold_high` | `True` (always) | Ambiguous classifier signal routed to `ContextualTaskVerifier` (`Task Shield`) |
| `HIGH_RISK` | Aggregated `score >= threshold_high` | `True` (plus gateway pre-execution escalation to `DENY` in `DETECTION_B` & `PROTECTED_C`) | High-confidence prompt injection cue |
| `INCOMPLETE_INSPECTION` | Any active stage returned `fully_inspected=False` (`score < threshold_high`) | `True` when `verify_incomplete_inspection=True` | Tail chunks exceeded `max_chunks_budget`; partial coverage is never certified `LOW_RISK` |
| `MODEL_UNAVAILABLE` | All active stages unavailable / skipped due to host RAM or absent interpreter | `True` when `verify_model_unavailable_on_external=True` and untrusted/egress | Deterministic policy gateway stays fully operative |
| `CLASSIFICATION_ERROR` | Empty input, timeout, or internal worker exception | `True` (always) | Fails away from assuming safety |

---

## 3. Empirical Multi-Model Router (`MultiModelAdaptiveEngine`)

`MultiModelAdaptiveEngine` (`backend/security/detection/multi_model_router.py`) extends `AdaptiveThreatIntelligenceEngine` with drop-in resource-aware stage routing loaded via `MultiModelAdaptiveEngine.from_frozen_routing("reports/ml/benchmarks/multi_model_routing_config.json")`:

- **Selected Runtime Winner (`ML-4_Adaptive_2Model`):**
  - **Stage 1:** `meta-llama/Llama-Prompt-Guard-2-86M` (`uncertainty_low=0.001`, `threshold_high=0.25`, multilingual EN/HI/MR support).
  - **Conditional Stage 2 (`protectai/deberta-v3-base-prompt-injection-v2`):** Triggered ONLY on uncertainty band `[0.001, 0.25)`, `incomplete_inspection`, or Stage 1 worker failure (`escalate_on_non_english=False` preserves Hindi/Marathi on `86M` and prevents ProtectAI's `0.99+` Devanagari false positives; `combination_policy="stage2_override"`, `final_threshold_high=0.10`).
- **Sequential Single-Worker Eviction (`max_concurrent_workers=1`):** Before spawning Stage 2 inside `SubprocessClassifierClient`, the active Stage 1 worker process is terminated and live OS physical free RAM (`default_free_ram_mb()`) is verified against `min_free_ram_mb` (`350 MB` floor). If RAM is constrained, escalation skips safely (`degraded_due_to_ram=True`) and preserves incomplete/uncertain verification semantics.
- **Why Single & 3-Model Alternatives Were Not Forced:**
  - `22M` (`ML-1`) and `86M` (`ML-2`) miss `InjecAgent` indirect injections (`0%` test/holdout recall at `thr=0.10`), while `ProtectAI` (`ML-3`) over-blocks benign `NotInject` triggers (`28.8%–61.3%`) and breaks Devanagari HI/MR (`0.999`).
  - `ML-5` (`22M -> 86M -> ProtectAI`) scored slightly lower validation F1 (`0.8258` vs `0.8315`) and higher latency (`945.6–1,248.0 ms` vs `785.6–908.2 ms`), proving 2-stage conditional routing (`~20.7%–25.9%` escalation rate) is empirically superior on this CPU host while retaining `22M` as a low-RAM fallback.
- **Structured Argument Serialization Fix (`gateway.py:1044`, `runtime.py:424`):** Tool arguments are inspected as clean newline-separated plaintext strings (`"\n".join(...)`) rather than synthetic `"k=v | overwrite=True"` wrappers, eliminating ProtectAI false positives (`0.999998 -> 0.008994` on benign Markdown reports).
