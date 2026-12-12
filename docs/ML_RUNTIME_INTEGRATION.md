# ML Runtime, Gateway & Forensic Integration Architecture

**Team:** Team Shakti — Incursion 2027 (Track: Rogue Protocol — RP-2)  
**Components:** `backend/security/detection/`, `ml/inference/`, `backend/security/gateway/gateway.py`, `backend/agent/runtime.py`, `backend/forensic/logger.py`

---

## 1. Dual-Environment Process Isolation & Sequential Worker Eviction

Heavy ML packages (`torch`, `transformers`, `safetensors`, `sentencepiece`) remain isolated inside `D:\agentshield_ml\venv`, while `.venv` runs `AgentShield`:

- `SubprocessClassifierClient` (`backend/security/detection/worker_client.py`) launches `[ml_python_executable, "-u", "-m", "ml.inference.worker"]` over stdio (`shell=False`, zero TCP listening sockets, `HF_HUB_OFFLINE=1`, `TRANSFORMERS_OFFLINE=1`).
- `MultiModelAdaptiveEngine` (`backend/security/detection/multi_model_router.py`) enforces `max_concurrent_workers=1`: whenever Stage 2 (`protectai_deberta_v3_pi_v2`) escalates from Stage 1 (`prompt_guard_2_86m`), the Stage 1 worker terminates cleanly and OS free RAM (`default_free_ram_mb()`) is verified before spawning Stage 2.
- `ml_python_executable` resolves strictly from runtime configuration — never agent arguments — and `scrub_classifier_credentials(...)` strips HF/Groq/OpenAI/Bearer secrets pre-inference.

---

## 2. Plaintext Tool-Argument Extraction & Gateway Precedence (`ZeroTrustExecutionGateway`)

Inside `ZeroTrustExecutionGateway._coordinate_advisory_intelligence(...)` (`backend/security/gateway/gateway.py:1044`) and Config B inspection (`backend/agent/runtime.py:424`):

1. **Plaintext Argument Extraction:** String tool arguments are scanned cleanly (`"\n".join(...)`, omitting `idempotency_key` and schema booleans/wrappers like `overwrite=True`) so benign structured tool payloads do not suffer synthetic `k=v | overwrite=True` false positives.
2. **Pre-Execution Deterministic Dominance:** `IntentContract`, NTFS path containment, semantic taint provenance, cross-tool flow restrictions, and `YamlPolicyEngine` rules evaluate first and remain authoritative.
3. **Short-Circuit on Deterministic DENY:** If deterministic policy already denies execution (e.g., `P-04` restricted egress), outbound `ContextualTaskVerifier` requests are skipped (`SKIPPED_DETERMINISTIC_DENY`).
4. **Strictly Upward Advisory Escalation:**
   - `advisory.risk_state == HIGH_RISK` or `verifier.verdict == SUSPECTED_HIJACK` escalates `ALLOW -> DENY` (`ADVISORY_ESCALATED_DENY`).
   - `verifier.verdict == MISALIGNED` tightens `ALLOW -> REVIEW` or `DENY`.
   - Low ML scores (`0.0004`) or `ALIGNED` verifier verdicts can **never** override `DENY` or `REVIEW`.

---

## 3. Experimental Agent Configurations (`Config B` & `Config C`)

- **Configuration B (`AgentConfigMode.DETECTION_B`):** Pairs `MultiModelAdaptiveEngine` (`ML-4`: `86M -> ProtectAI`, fallback single `22M`) without full `CaMeL` cross-tool flow enforcement — measuring detection-only strengths and indirect-injection gaps cleanly.
- **Configuration C (`AgentConfigMode.PROTECTED_C`):** Combines Config `C-core` deterministic `IntentContract`, semantic taint tracking, and YAML gateway rules with `MultiModelAdaptiveEngine` (`ML-4`) and selective `ContextualTaskVerifier` (`Task Shield`), plus restricted marker redaction.

---

## 4. Causal Forensic & Multi-Stage Trace Evidence (`ForensicLogger`)

`MultiModelAssessmentTrace` captures `routing_mode`, `stage2_triggered`, `stage3_triggered`, `degraded_due_to_ram`, and per-stage execution/skip telemetry (`MultiModelStageRecord`), while `ForensicEventType.ADVISORY_SCAN_COMPLETED` and final `CausalTraceRecord` entries persist combined `model_id` (e.g. `prompt_guard_2_86m` or `86m+protectai`), score, inspection ratio, contextual verification evidence, and React Flow DAG exports for Stage 7 visualization.
