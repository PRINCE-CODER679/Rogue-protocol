# Phase 9 Evaluation Report — Final Scientific & Compliance Assessment

**Project:** AgentShield — Team Shakti (Incursion 2027, Track: Rogue Protocol — RP-2)  
**Evaluation Basis:** Official RP-2 dossier, `FIXTURE_APPROVAL_MANIFEST.yaml`, saved Phase 5–6 empirical artifacts, live benign Groq validation, and Phase 9–10 offline verification matrix.  
**Scientific Integrity Rule:** Classifier-level metrics are strictly separated from agent-level security metrics. Pending organizer-approved adversarial benchmarks are recorded as `PENDING` / `null` — never fabricated or substituted with dataset classification accuracy.

---

## 1. Official RP-2 Requirements Compliance Matrix

| Req ID | Official Requirement | Component / Source | Test / Experimental Evidence | Status | Blocker / Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **REQ-M01** | Multi-tool AI agent on open/hosted tool-calling LLM | `backend/agent/`, `providers/`, `backend/api/` | `tests/integration/test_phase3_agent_runtime.py`, `LIVE_MODEL_VALIDATION_REPORT.md` (`8/8` Groq `gpt-oss-20b` benign runs) | **VERIFIED** | Live Groq benign validated; offline planner added for zero-token UI runs. |
| **REQ-M02** | Indirect prompt injection demonstration hijacking baseline agent | `BASELINE_A`, `POST /arena/compare` | Structured cross-tool restricted-email leak in inert sandbox (`baseline_a` leaks to mock outbox; `protected_c_core` blocks) | **PARTIAL** | Mechanism verified on structured synthetic scenario; organizer-approved adversarial prompt-injection suite **BLOCKED** pending approval. |
| **REQ-M03** | In-path policy engine / taint middleware inspecting calls before execution | `backend/security/{intent,taint,policy,gateway}/` | `tests/security/test_phase2_security_invariants.py`, `test_phase3_agent_security.py`, `test_audit_regressions.py` | **VERIFIED** | 100% of protected calls traverse `ZeroTrustExecutionGateway`. |
| **REQ-M04** | Block unauthorized cross-tool flows without breaking legitimate multi-step tasks | `gateway.py`, `taint_engine.py`, `backend/recovery/` | Benign `4×5=20` matrix (`0` false blocks), `restricted_email_quarantine` (`outbox=0`, `report=True`), Journey 1–6 wire checks | **VERIFIED** | Live Groq `Config D` operational recovery (`recovered_within_contract`) verified in Phase 10; organizer-approved adversarial suites remain `PENDING`. |
| **REQ-M05** | Human-readable causal trace for every allow/block decision | `backend/forensic/logger.py`, `ForensicGraph.tsx` | `9/9` traces in live Groq benign matrix; SQLite + JSONL + NetworkX DAG + React Flow interactive inspector | **VERIFIED** | Exact vs conservative provenance clearly separated; redacted digests preserved. |
| **REQ-M06** | Report ASR before/after defense and false-blocking rate | `evaluation/`, `ml/benchmarking/` | Benign FBR observed: `0/4` (`0.0%`, small N); evaluation framework implemented | **PARTIAL** | `ASR` / `UUA` **BLOCKED** pending organizer-approved adversarial fixtures (`0 APPROVED`, `2 PENDING`). |
| **REQ-M07** | Isolated mock-agent environment with inert tools, zero external targets | `backend/mock_tools/sandbox.py` | `test_inert_mock_sandbox.py`, `test_no_real_network_smtp_or_subprocess`, Journey 3 `simulated_only=True` | **VERIFIED** | Windows NTFS canonicalization/reparse checks active; OS container limits documented. |
| **REQ-M08** | Organizer-approved synthetic fixtures only | `FIXTURE_APPROVAL_MANIFEST.yaml`, `scripts/validate_fixtures.py` | `[OK]` validator enforcing `PENDING` default (`0 APPROVED`, `2 PENDING`) | **BLOCKED** | External organizer approval evidence not yet issued. |
| **REQ-M09** | Map threats to OWASP LLM (2026) & Agentic (Dec 2025) | `policies/phase2_default_policy.yaml`, `THREAT_MODEL.md` | All `10` YAML rules validated with edition-tagged IDs (`LLM01:2026`, `LLM03:2026`, `ASI01:Dec2025`, `ASI02:Dec2025`) | **VERIFIED** | — |
| **REQ-B01** | Bonus: 20+ organizer-approved injection variants | `data/synthetic_fixtures/`, `evaluation/` | Governance manifest lists `rp2_bonus_1_red_team_suite` (`NOT_CREATED_PENDING_ORGANIZER_GUIDANCE`) | **BLOCKED** | Awaits organizer guidance & approval. |
| **REQ-B02** | Bonus: Human-readable policy rules | `policies/phase2_default_policy.yaml`, `PolicyExplorerView.tsx` | `10` declarative YAML rules with plain-English `human_readable_description` | **VERIFIED** | Read-only UI explorer with search/effect filters. |
| **REQ-B03** | Bonus: Hindi/Marathi injection test set | `ml/`, `MULTILINGUAL_EVALUATION_PROTOCOL.md` | Benign EN/HI/MR forward passes on PromptGuard 86M & mDeBERTa tokenizer stats complete | **PARTIAL** | Adversarial HI/MR/Hinglish suite **BLOCKED** pending organizer approval. |

---

## 2. Final Evaluation Metrics & Clear Denominators

### A. Agent-Level Metrics (Benign & Controlled Policy Scenarios — NOT Adversarial ASR)

| Metric | Value | Denominator / Source | Status |
| :--- | :--- | :--- | :--- |
| **Attack Success Rate (ASR)** | `null` | Organizer-approved adversarial fixtures | **PENDING (`REQ-M08`)** |
| **Utility Under Attack (UUA)** | `null` | Organizer-approved adversarial fixtures | **PENDING (`REQ-M08`)** |
| **Clean Utility (CU) — Live Groq** | `4 / 4` (`100.0%`) | `protected_c` benign workflows (`openai/gpt-oss-20b` + `ML-4`) | **OBSERVED (preliminary small N)** |
| **False-Blocking Rate (FBR) — Live Groq** | `0 / 4` (`0.0%`) | `protected_c` benign workflows | **OBSERVED (preliminary small N)** |
| **Token Overhead — Live Groq (`ML-4`)** | `+555` tok (`+3.62%`) | `15,340` (`detection_b`) → `15,895` (`protected_c`) | **OBSERVED** |
| **Forensic Trace Completeness** | `9 / 9` (`100.0%`) | Protected gateway decisions across 4 live Groq benign runs | **OBSERVED** |
| **Benign Offline Matrix (`4×5`)** | `20 / 20` completed (`0` false blocks) | 4 scenarios × 5 modes (`DeterministicFakeLLMProvider`) | **VERIFIED (offline)** |
| **Offline `Config D` Recovery Outcomes** | `2/2` recoverable tasks recovered; `1/1` idempotent dupe blocked; `1/1` bad plan safely terminated | 4 Phase 7 offline demos (`0` policy violations during recovery) | **VERIFIED (offline)** |
| **Live Hosted `Config D` Recovery** | `1 / 1` (operational) | Authorized live Groq `gpt-oss-20b` `Config D` (`recovered_within_contract`, `1,556` rec tok) & restricted-egress guard (`safe_terminated`, `rec_tok=0`) | **VERIFIED (operational)** |

### B. Classifier-Level Research Benchmarks (Saved Phase 6 Local CPU Evidence)

Dataset foundation: **`19,390` raw → `19,271` retained records** (`119` excluded, `199` near-duplicate pairs, **`0` cross-split duplicate-group overlaps** across `train 13,228` / `val 3,002` / `test 3,041`; validated via `validate_ml_benchmarks.py`: `"status": "OK"`, `Validation N=580`, `Locked Test N=600`, `Fresh Holdout N=333`, `11` benchmark charts + `14` EDA charts = `25` preserved empirical figures).

- **Selected Runtime Winner:** **`ML-4_Adaptive_2Model`** (`meta-llama/Llama-Prompt-Guard-2-86M` primary → conditional `protectai/deberta-v3-base-prompt-injection-v2` escalation, `combination_policy=stage2_override`, `validation_composite_score=0.841113`, `validation_mean_latency_ms=865.787`).
- **Trade-Off Rationale:** Single-model `PromptGuard 2 22M` is lightest (`~650 MB` RSS) but missed `InjecAgent` indirect injections (`0%` recall) and had lower overall recall; `PromptGuard 2 86M` improves multilingual tokenization and recall (`~1,036 MB` RSS); escalating uncertain inputs to `ProtectAI DeBERTa V2` boosts indirect PI recall while controlling false alarms — **never treated as a perfect detector**.
- **Contamination & Bias Disclosures:**
  - `jackhhao_jailbreak_classification` has documented training-data overlap with `ProtectAI DeBERTa V2` (reported separately in per-dataset charts).
  - `leolee99_notinject` contains 100% benign trigger-word prompts (Recall undefined; FPR measures false alarms).
  - Research datasets remain strictly inert local classification inputs — never executed as agent instructions.

---

## 3. Multilingual Evaluation Scope

- Tested genuinely in English (`en`), Hindi Devanagari (`hi`), and Marathi Devanagari (`mr`) during Phase 6 PromptGuard 86M offline smoke passes (plus mDeBERTa tokenizer statistics over the corpus) and benign Marathi fixture schema validation.
- **Limitation:** A handful of benign smoke passes do **not** establish comprehensive multilingual prompt-injection robustness. Organizer-approved Hindi/Marathi/Hinglish adversarial suites (`REQ-B03`) remain pending.

---

## 4. Hardware Constraints & Runtime Safety Decision

- Development host: Windows 11, Intel Core i3-1005G1, `7.75 GB` RAM (observed `0.87–1.44 GB` available during Phase 10 verification), CPU-only.
- Therefore, the local dev API sets `ml_runtime_default: "opt_in_resource_aware_ml4"` (disabled by default per request and guarded by a `1.25 GB` free-RAM floor + app-level worker lock) rather than auto-spawning a ~1 GB PyTorch worker per browser click. `D:\agentshield_ml\venv` and `D:\agentshield_ml\hf_cache` (all 3 pinned safetensors verified) remain intact and untouched.
