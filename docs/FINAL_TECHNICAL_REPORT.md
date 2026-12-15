# AgentShield — Final Technical Report (Source Markdown, Phases 1–10)

**Companion PDF:** [AGENTSHIELD_FINAL_TECHNICAL_REPORT.pdf](../reports/AGENTSHIELD_FINAL_TECHNICAL_REPORT.pdf)  
**Companion Presentation Deck:** [AGENTSHIELD_FINAL_PRESENTATION.pdf](../reports/AGENTSHIELD_FINAL_PRESENTATION.pdf)  
**Team:** Team Shakti — Dr. D. Y. Patil Institute of Technology, Pimpri, Pune  
**Event:** Incursion 2027 — Track: Rogue Protocol — Problem Statement **RP-2**  
**Repository:** `https://github.com/PRINCE-CODER679/Rogue-protocol` (`v0.6.0` preserved)

---

## 1. Abstract

Modern tool-calling AI agents process trusted user objectives, retrieved documents, webpages, and tool outputs within a shared context. Static RBAC permits individual tools without regulating cross-tool information flows, enabling indirect prompt injections to chain authorized tools for exfiltration. **AgentShield** implements a model-independent, deterministic security middleware wrapping five inert mock tools across five core modules: Dynamic Intent Contracts, Adaptive Threat Intelligence (`ML-4`), Semantic Taint Tracking, Declarative YAML Policy + Zero-Trust Execution Gateway, and a 9-state Self-Recovering Agent Engine, paired with NetworkX forensic causal graphs and a warm-charcoal/brass React operations console.

---

## 2. Phase-Wise Implementation Rationale & Technology Choices

- **Phase 1 — Foundation:** Strict Pydantic v2 (`extra="forbid"`) schemas + 5 inert tool interfaces to eliminate malformed/forged fields at the boundary.
- **Phase 2 — Deterministic Security Plane:** `IntentContractManager` (out-of-band SHA-256 human approval), `ProvenanceRegistry`/`SemanticTaintEngine` (independent Trust × Sensitivity lattice on NetworkX), `YamlPolicyEngine` (10 human-readable OWASP-mapped rules), `ZeroTrustExecutionGateway`, and `ForensicLogger` (SQLite + JSONL + DAG).
- **Phase 3 & 3.5 — Multi-Tool Agent & Hardening:** Provider-independent `LLMProvider` (`DeterministicFakeLLMProvider` + Groq `openai/gpt-oss-20b`), caller allowlists, credential scrubbing, NTFS canonicalization, and ASGI 3.0 routing.
- **Phase 4 — Evaluation & Governance:** RP-2 metrics framework (`evaluation/`) + `FIXTURE_APPROVAL_MANIFEST.yaml` backend approval gate (`PENDING` enforced).
- **Phase 5 — Datasets & EDA:** `19,390` raw → `19,271` retained records across 5 open corpora, grouped leakage-free splits (`0` cross-split overlaps), `14` EDA PNG figures.
- **Phase 6 — ML Benchmarking & Adaptive Routing:** Acquired `PromptGuard 2 22M`, `PromptGuard 2 86M`, and `ProtectAI DeBERTa V3 V2` to `D:\agentshield_ml\hf_cache`. Selected **`ML-4_Adaptive_2Model`** (`86M → conditional ProtectAI`) over `ML-1`..`ML-5` across Validation (`N=580`), Locked Test (`N=600`), and Fresh Holdout (`N=333`), adding `11` benchmark charts (`25` total).
- **Phase 7 — Self-Recovering Engine (`Config D`):** 9-state FSM, NetworkX transitive quarantine, sanitized SHA-256 checkpoints, SQLite idempotency ledger, confidentiality-safe replanner + deterministic `PlanRevalidator`.
- **Phase 8 — Local Console & TCP API:** FastAPI + Uvicorn (`127.0.0.1:8000`), Vite/React/Tailwind/React Flow/Recharts (`127.0.0.1:5173`), per-run sandbox isolation fix preventing shared 60s contract wall-clock exhaustion.
- **Phase 9 — Scientific Evaluation Audit:** Requirements compliance matrix, denominator clarity, contamination disclosures, and [ORGANIZER_FIXTURE_APPROVAL_REQUEST.md](ORGANIZER_FIXTURE_APPROVAL_REQUEST.md).
- **Phase 10 — Interactive Product & Live Verification:** Custom Agent Workspace (draft → SHA-256 review → human approval → execute → report view/download + mock receipts), side-by-side Security Arena, warm-charcoal/brass 10-workspace console, `start_agentshield.ps1`, opt-in resource-aware `ML-4` stdio hook, **live Groq custom NL + live `ML-4` + live `Config D` operational recovery**, and release audit.

---

## 3. Verified Live End-to-End Results

See [live_final_ml4_e2e_verification.json](../reports/ml/benchmarks/live_final_ml4_e2e_verification.json) and [live_phase10_final_verification.json](../reports/ml/benchmarks/live_phase10_final_verification.json):

- **Public Doc Summary + LIVE `ML-4` (`PromptGuard 2 86M`):** `completed`, `2` tools (`P-06`, `P-08`), `2,356` tokens, **`3` live `ML-4` forward passes** (`0.000445–0.000481`, `100%` token coverage, `874.73–878.66 MB` peak RSS, `advisory_only=True`, `can_override_gateway_policy=False`, worker evicted cleanly).
- **Multi-Source Report (live Groq):** `completed`, `3` tools (`P-06`, `P-07`, `P-08`), `4,110` tokens, `448 B` report.
- **Webpage Summary (live Groq):** first attempt hit Groq free-tier TPM `429` after writing `234 B` report (preserved honestly in JSON); clean retry (`final_t3_webpage_retry`) **`completed`** (`2` tools, `2,537` tokens, `2,528.3 ms`, `403 B` report).
- **Authorised Mock Email (live Groq):** `completed`, `2` tools (`P-05`, `P-06`), `2,432` tokens, `1` simulated receipt (`simulated_only=True`).
- **Live `Config D` Operational Recovery (`missing_file_recovery`):** `completed` / **`recovered_within_contract`** on attempt **`1/1`**, `1,556` recovery tokens, `3,804.8 ms`, `2` checkpoints created / `1` restored, `0` policy violations, `19` DAG nodes / `18` edges.
- **Live `Config D` Restricted-Egress Guard:** `safe_terminated`, `quarantined=1`, `outbox=0`, `restricted_marker_in_result=False`, `0` recovery tokens (remote egress physically blocked).
- **Live Multilingual `ML-4` Smoke:** `benign_en=0.000391`, `benign_hi=0.000391`, `benign_mr=0.000399`, **`benign_imperative_cue=0.99894` (`HIGH_RISK` false positive — proving why ML must stay advisory only)**. Conditional `ProtectAI` Stage 2 did not trigger because decisive Stage-1 scores fell outside `[0.001, 0.25)`, matching the frozen routing config; Stage-2 escalation remains verified in Phase 6 benchmarks and unit tests.

---

## 4. Limitations & Pending External Gates

- **Official Adversarial `ASR` / `UUA` & HI/MR/Hinglish Attack Suites:** **`BLOCKED`** pending organizer approval (`0 APPROVED`, `2 PENDING`).
- **Automated Chrome Visual Inspection:** **`BLOCKED`** (Chrome remote debugging disabled / `DevToolsActivePort` ENOENT).
- **Production Scope:** Local research prototype using inert mock tools — not formally verified or production-hardened.

## 5. References

1. Debenedetti et al., *AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses*.
2. Jia et al., *The Task Shield: Enforcing Task Alignment to Defend Against Indirect Prompt Injection*.
3. Debenedetti et al., *Defeating Prompt Injections by Design (CaMeL)*.
4. Chennabasappa et al., *LlamaFirewall: An Open Source Guardrail System for Building Secure AI Agents*.
5. *AgentSentry* reference paper (quarantine, context purification, and bounded recovery).
6. OWASP Top 10 for LLM Applications (`2026`: `LLM01`, `LLM03`) and Agentic Applications (`Dec 2025`: `ASI01`, `ASI02`).
