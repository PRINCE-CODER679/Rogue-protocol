# AgentShield Implementation Roadmap

**Team:** Team Shakti — Incursion 2027 (Track: Rogue Protocol — RP-2)  
**Governing Rule:** Phases execute sequentially with explicit verification gates and human sign-off. Phase 1 strictly stops after foundation validation.

---

## 1. Phase Dependency Graph

```mermaid
flowchart LR
    P1["Phase 1: Foundation\n(Schemas, Mock Interfaces,\nDocs, Unit Tests)"] --> P2["Phase 2: Deterministic Security Plane\n(Intent Manager, Taint Tracker,\nYAML Policy Engine, Gateway,\nInert Tools, Forensics)"]
    P2 --> P3["Phase 3: Multi-Tool LLM Agent\n(LLMProvider Adapters, Bounded Loop,\nConfig A vs C-core, Provenance Sync,\nCLI + Dev API)"]
    P3 --> P4A["Phase 3.5 & 4A: ASGI Verification,\nLive Groq gpt-oss-20b Benign Validation,\nEval & Fixture Governance"]
    P4A --> P5["Phase 5: ML Research, Dataset Acquisition,\nHardware Audit, EDA & Preprocessing"]
    P5 --> P6["Phase 6: ML Benchmarking, Adaptive\nIntelligence, FSM Recovery & Arena"]
    P6 --> P7["Phase 7: Full HTTP Server, React Flow UI\n& Competition Demo Packaging"]
```

---

## 2. Phase Breakdown

### Phase 1 — Project Foundation, Typed Interfaces & Architecture (**COMPLETED**)
- **Deliverables:**
  - Environment audit and isolated Python 3.12 `.venv` with lightweight foundational dependencies only (`fastapi`, `pydantic`, `PyYAML`, `networkx`, `python-dotenv`, `pytest`, `pytest-cov`, `ruff`).
  - Modular repository structure preserving reference provenance.
  - Validated Pydantic v2 schemas (`IntentContract`, `ToolProposal`, `SourceRecord`, `TrustClassification`, `SensitivityClassification`, `DataProvenance`, `ArgumentProvenance`, `PolicyRule`, `PolicyDecision`, `ForensicEvent`, `ExecutionCheckpoint`, `SyntheticFixture`, `FixtureApprovalStatus`).
  - Five fail-closed inert mock tool interfaces (`backend/mock_tools/`).
  - Harmless YAML fixture & policy validation examples (`approval_status=PENDING`).
  - Eight architectural, threat, research, evaluation, security, and ADR documents + Phase 1 implementation report.
  - Foundational unit and security-invariant tests executed with `pytest`, coverage, and `ruff`.
  - Git repository initialized with credential-safe `.gitignore` and placeholder `.env.example`.
- **Exit Gate:** All Phase 1 acceptance criteria met; zero full-system security claims made; explicit approval required before Phase 2.

### Phase 2 — Deterministic Enforcement Plane & Inert Mock Sandbox (**COMPLETED**)
- **Dependencies:** Phase 1 schemas, mock tool interfaces, and YAML policy specification.
- **Delivered Artifacts:**
  - **Module 1 Runtime (`backend/security/intent/`):** `IntentContractManager` with canonical SHA-256 contract digests, `OutOfBandApprovalAttestation`, immutable version ledger, runtime revocation/expiry checks, independent budget counters, and anti-agent audit records.
  - **Module 3 Runtime (`backend/security/taint/`):** `ProvenanceRegistry` (`nx.DiGraph` + `TrackedValueHandle`) and `SemanticTaintEngine` with lattice join/meet propagation, nested argument recursion, forged handle rejection, and separated exact vs. conservative attribution.
  - **Module 4 Runtime (`backend/security/policy/`, `backend/security/gateway/`):** `YamlPolicyEngine` over `policies/phase2_default_policy.yaml` + `ZeroTrustExecutionGateway` owning exclusive `__tools` handles and executing the 10-step pre-execution sequence with argument snapshot locking and `REVIEW` revalidation.
  - **Concrete Inert Mock Tools (`backend/mock_tools/`):** `SandboxEnvironment` with Windows-hardened path containment (blocking symlinks, reparse points, ADS `:`, device names, trailing dots/spaces), SQLite + JSONL inert email/webhook sinks, local HTML fixture store, and deterministic `reset()`.
  - **Module 6 Runtime (`backend/forensic/`):** `ForensicLogger` writing SQLite + append-only JSONL + NetworkX causal DAG + React Flow export + sensitive redaction and plain-English traces.
  - **Controlled Test Harness (`backend/agent/deterministic_harness.py`):** Harmless synthetic cross-tool flow verification without live LLM APIs or adversarial prompt payloads.
- **Verified Outcomes:** 91 passing tests (`88.88%` combined statement+branch coverage across `backend/`), zero Ruff errors, and clean fixture/policy schema validation (see [PHASE_02_IMPLEMENTATION_REPORT.md](PHASE_02_IMPLEMENTATION_REPORT.md)).

### Phase 3 — Multi-Tool LLM Agent Integration (**COMPLETED — Fake-Provider Verified**)
- **Dependencies:** Phase 2 deterministic enforcement plane, inert sandbox tools, and forensic logger.
- **Delivered Artifacts:**
  - **Pre-Implementation Audit Hardening (`contract_manager.py`, `registry.py`, `taint_engine.py`, `gateway.py`, `sandbox.py`):** Switched caller checks to fail-closed allowlists, fixed active `QUARANTINED` context trigger, added mandatory `REVIEW` egress confidentiality guard, canonicalized Windows NTFS case/8.3 paths, and expanded `_FORGED_ARG_KEYS`.
  - **Model-Independent Agent Runtime (`backend/agent/`):** Typed schemas (`AgentConfigMode`, `TerminationReason`, `MessageBoundaryKind`, `ToolDefinition`, `ToolCall`, `ToolResult`, `AgentMessage`, `LLMRequest`, `LLMResponse`, `AgentSession`, `AgentExecutionResult`), abstract `LLMProvider`, `DeterministicFakeLLMProvider`, stdlib HTTPS `OpenAICompatibleLLMProvider` (`allow_network=False` default), bounded sequential loop (`AgentExecutionRuntime` supporting `BASELINE_A` and `PROTECTED_C_CORE`), and `Phase3AgentEnvironment` (`runner.py`).
  - **Context-Level Provenance Sync:** Session-isolated `context_source_ids`, `explicit_handles=None` in protected calls, conservative fallback on LLM paraphrases, public-only `SANDBOXED_FILE_READER -> LOCAL_SYNTHETIC_WEBPAGE_READER` flow support, and `scrub_sensitive_context_text(...)`.
  - **Development CLI & Local API (`scripts/run_agent.py`, `backend/api/app.py`):** CLI runner plus restricted FastAPI inspection routes (`/health`, `/runs/benign`, `/runs/{session_id}`, `/traces/{session_id}`).
- **Verification Scope & Explicit Pending Boundaries:** Automated unit/integration/security tests verified cleanly against `DeterministicFakeLLMProvider` and mocked transport; **genuine external/local LLM smoke execution** and **full HTTP/ASGI server transport testing** (blocked by Windows sandbox loopback socket restriction + absent `httpx`) remain explicitly **`Pending`** (see [PHASE_03_IMPLEMENTATION_REPORT.md](PHASE_03_IMPLEMENTATION_REPORT.md)).

### Phase 3.5 & 4A — Live Model Wire Readiness, ASGI Validation & Evaluation Infrastructure (**COMPLETED**)
- **Delivered Artifacts:** Async ASGI 3.0 routing/offloading (`tests/integration/test_api_asgi.py`), caller/redaction security hardening (`tests/security/test_phase4a_security_invariants.py`), RP-2 evaluation runner & Clopper-Pearson metrics (`evaluation/`), `FIXTURE_APPROVAL_MANIFEST.yaml` gating enforcement, Groq `openai/gpt-oss-20b` wire-compatibility adaptation (`messages[].name` omission & `max_completion_tokens`), and **live benign validation across all 4 workflows in `protected_c_core` vs `baseline_a` (`8/8` paced completion; see [LIVE_MODEL_VALIDATION_REPORT.md](LIVE_MODEL_VALIDATION_REPORT.md))**.

### Phase 5 — ML Research, Dataset Acquisition, EDA & Preprocessing (**COMPLETED**)
- **Dependencies:** Phase 4A baseline (`124` passing tests), host hardware audit, and open public research dataset authorizations (`DATASET_MANIFEST.yaml`).
- **Deliverables:**
  - Verified model research matrix ([ML_MODEL_RESEARCH.md](../research/ML_MODEL_RESEARCH.md)) & 20-criterion dataset matrix ([DATASET_RESEARCH.md](../research/DATASET_RESEARCH.md), [DATASET_MANIFEST.yaml](../research/DATASET_MANIFEST.yaml)).
  - Hardware-tailored CPU-only ML setup ([ML_ENVIRONMENT_SETUP.md](ML_ENVIRONMENT_SETUP.md), updated [requirements-ml.txt](../requirements-ml.txt)).
  - Reproducible dataset loader (`data/raw/`, `data/metadata/`), deterministic 16-stage preprocessing & leakage-free grouped splitting (`ml/preprocessing/`), long-document chunker & benchmarking metrics (`ml/benchmarking/`), EDA script & 14 charts (`scripts/run_ml_eda.py`), 4 reproducible notebooks (`ml/notebooks/`), and comprehensive offline tests (`tests/unit/test_ml_*.py`, `136` total passing tests, zero Ruff errors).
  - Design specifications for ML benchmarking, adaptive cascade + selective alignment, and multilingual EN/HI/MR evaluation.

### Phase 6 — ML Classifier Benchmarking, Multi-Model Adaptive Intelligence & Contextual Verification (**COMPLETED**)
- **Dependencies:** Phase 5 processed dataset partitions (`19,271` records), Hugging Face Read `HF_TOKEN` authentication, and `D:\agentshield_ml\venv`.
- **Delivered Artifacts:**
  - Verified Hugging Face `ACCESS_GRANTED` status across all three pinned classifiers and completed resumable forced-IPv4 4-slice download + SHA-256 verification of `PromptGuard 2 22M` (`292 MB`), `PromptGuard 2 86M` (`1.13 GB`), and `ProtectAI DeBERTa V2` (`749 MB`) cleanly onto `D:\agentshield_ml\hf_cache`.
  - Executed genuine offline CPU smoke forward passes (English, Hindi Devanagari, Marathi Devanagari, NotInject trigger, override, long-doc chunking) and matched single-worker benchmarks across Validation (`N=580`), Locked Test (`N=600`), and Fresh Untouched Holdout (`N=333`) for all three models and both validation-tuned adaptive cascades (`ML-1`..`ML-5`), plus 11 empirical benchmark charts (`reports/ml/figures/15..25_*.png`) and reproducible validator (`scripts/validate_ml_benchmarks.py`).
  - Implemented resource-aware `MultiModelAdaptiveEngine` (`backend/security/detection/multi_model_router.py`), selecting **`ML-4` (`PromptGuard 2 86M -> ProtectAI DeBERTa V2`, `escalate_on_non_english=False`, `stage2_override`)** with `max_concurrent_workers=1` worker eviction, `ContextualTaskVerifier`, plaintext gateway argument inspection (`gateway.py:1044`, `runtime.py:424`), Config `B`/`C` runtime integration, and forensic DAG integration.
- **Remaining Scope Boundary Bounded for Phase 7:** Module 5 FSM Self-Recovering Engine (`backend/recovery/`), organizer-approved red-team attack trials (`Config A/B/C/D` Arena, Hindi/Marathi adversarial sets), live TCP `uvicorn` HTTP server concurrency checks, and React Flow visualization frontend (`frontend/`).

### Phase 7 — Module 5: Self-Recovering Agent Engine & `Config D` (**COMPLETED — Offline Verified**)
- **Dependencies:** Phase 6 verified `ML-4` adaptive runtime, gateway, taint registry, forensics, and evaluation framework.
- **Delivered Artifacts:**
  - **Module 5 Runtime (`backend/recovery/`):** Explicit 9-state `RecoveryStateMachine`, NetworkX transitive quarantine (`quarantine.py`), sanitized SHA-256 `CheckpointManager`, SQLite `RecoveryIdempotencyLedger`, confidentiality-safe `SafeReplanner` + deterministic `PlanRevalidator` (`blanket_authorization_granted=False`), and `SelfRecoveringAgentEngine` enforcing `ML score alone != proof`.
  - **Runtime & Evaluation Integration:** Added `AgentConfigMode.PROTECTED_D`, `TerminationReason.SAFE_TERMINATED`, `RecoverySummary`, typed forensic recovery DAG edges, and `RecoveryMetricsSummary` (`evaluation/`).
  - **Verified Outcomes:** `163 passed` (`82.93%` combined statement+branch coverage), `0` Ruff errors, `[OK]` fixture/dataset/benchmark validators, and offline `Config D` recovery demonstration (`docs/PHASE_07_IMPLEMENTATION_REPORT.md`). Live Groq `Config D` replanning, organizer-approved adversarial `Configs A–D` Arena, and TCP `uvicorn` remain `Pending`.

### Phase 8 — Local Console, Live TCP HTTP & Competition Arena (**PARTIALLY COMPLETED — UI & TCP Verified**)
- **Dependencies:** Phase 7 verified backend, organizer-approved competition fixtures, and owner authorization for live hosted `Config D` trials.
- **Delivered Artifacts:**
  - Read-only evidence & offline Phase 7 `Config D` recovery demo endpoints (`backend/api/evidence.py`, `backend/api/app.py`) with restricted local CORS and `uvicorn==0.57.0`.
  - React 18 / TypeScript / Vite / Tailwind CSS / `@xyflow/react` / `recharts` console (`frontend/`) with bundled local `Inter` + `IBM Plex Mono`, 6-part Security Arena narrative, interactive typed Forensic/Recovery DAG, Benchmarks & Models workbench, and Policies & Fixtures view.
  - Verified outcomes: `165 passed` (`83.14%` coverage), `0` Ruff errors, clean `tsc --noEmit` + `vite build`, per-run contract wall-clock isolation fix, and full live TCP probe through Vite `/api` proxy -> `uvicorn` (all 4 `Config D` demos, `422`/`404`/`405`, `allow_network=False`, `leak=False`, untrusted CORS rejected). See [PHASE_08_IMPLEMENTATION_REPORT.md](PHASE_08_IMPLEMENTATION_REPORT.md).
- **Remaining Pending:** Automated Chrome visual screenshot pass (needs remote debugging enabled), matched adversarial `Configs A/B/C/D` competition arena trials pending organizer-approved fixtures, and authorized live Groq `Config D` replanning.

### Combined Phases 9 & 10 — Evaluation Audit, Interactive Agent Workspace, Redesign & Release Prep (**IMPLEMENTED — Final Gate Honest**)
- **Delivered Artifacts:**
  - **Custom Agent Workspace API (`backend/api/workspace.py`, `backend/api/app.py` v0.10.0):** `/system/status`, `/workspace/catalog`, `/workspace/contracts` (draft + SHA-256 digest + out-of-band human approval rejecting reserved non-human approvers), `/workspace/runs/execute` (`baseline_a` blocked for custom tasks), safe report artifact viewing/download, inert mock delivery receipts, and `/arena/compare` side-by-side comparison.
  - **Professional Warm-Charcoal/Brass Console Redesign (`frontend/src/`):** Collapsible navigation + 10 workspaces (`Overview`, `Agent Workspace`, `Security Arena`, `Intent Contracts`, `Threat Intelligence`, `Policy Explorer`, `Forensic Explorer` with node filters, `Recovery Centre`, `Evaluation Lab`, `Documentation`).
  - **Startup & Final Documentation:** `scripts/start_agentshield.ps1`, `CHANGELOG.md`, [PHASE_09_EVALUATION_REPORT.md](PHASE_09_EVALUATION_REPORT.md), [PHASE_10_FINAL_IMPLEMENTATION_REPORT.md](PHASE_10_FINAL_IMPLEMENTATION_REPORT.md), [FINAL_EVALUATION_SUMMARY.md](FINAL_EVALUATION_SUMMARY.md), [FINAL_PROTOTYPE_USER_GUIDE.md](FINAL_PROTOTYPE_USER_GUIDE.md), [DEMONSTRATION_SCRIPT.md](DEMONSTRATION_SCRIPT.md), and [SUBMISSION_CHECKLIST.md](SUBMISSION_CHECKLIST.md).
  - **Verified Outcomes:** `166 passed in 41.00s` (`82.69%` combined coverage), `0` Ruff errors, `[OK]` validators, `vite build` clean (`2040` modules), `ALL_7_JOURNEYS_WIRE_VERIFIED`, `FRONTEND_STATIC_HITS: 0`, `REAL_ENV_SECRET_IN_TESTS: []`.
- **Remaining External/Manual Actions:** Organizer-approved adversarial fixtures for `ASR`/`UUA`, owner authorization for live Groq `Config D` replanning, optional Chrome remote-debugging screenshot pass, and owner sign-off to commit & push to GitHub.
