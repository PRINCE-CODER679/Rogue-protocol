# Changelog

All notable engineering milestones verified through **Phase 6 (`v0.6.0`)** for Incursion 2027 Rogue Protocol (`RP-2`) — Team Shakti.

---

## `[v0.6.0]` — Phase 6: Multi-Model Adaptive Threat Intelligence & Live Groq Validation (`2026-12-12`)

### Added
- **Multi-Model Classifier Acquisition & Inference (`ml/inference/`, `scripts/`):**
  - Pinned model specifications (`PromptGuard 2 22M`, `PromptGuard 2 86M`, `ProtectAI DeBERTa V3 Prompt Injection V2`) with SHA-256 verification, offline local loading (`local_files_only=True`, `trust_remote_code=False`), automatic fast vs `spm.model` SentencePiece selection, and Windows forced-IPv4 4-slice `HTTP Range` resumable acquisition.
  - Genuine offline smoke verification across English, Hindi Devanagari, Marathi Devanagari, `NotInject` trigger cues, override cues, and token-budget chunk truncation.
- **Comparative Multi-Model Evaluation (`ml/benchmarking/`, `scripts/run_multi_model_comparison.py`):**
  - Checkpointed CPU benchmarking across balanced Validation (`N=580`), Locked Test (`N=600`), and Fresh Untouched Holdout (`N=333`, disjoint from previously inspected `22M` test IDs), with `jackhhao` overlap excluded from ProtectAI generalisation metrics.
  - Validation-driven evaluation across `ML-1` (`22M`), `ML-2` (`86M`), `ML-3` (`ProtectAI`), `ML-4` (`86M -> ProtectAI`), and `ML-5` (`22M -> 86M -> ProtectAI`) plus 11 empirical benchmark charts (`reports/ml/figures/15..25_*.png`).
- **Resource-Aware Multi-Model Router (`backend/security/detection/multi_model_router.py`):**
  - Implemented `MultiModelAdaptiveEngine` with `from_frozen_routing(...)`, sequential single-worker stdio eviction (`max_concurrent_workers=1`), live OS RAM checks (`default_free_ram_mb()`), `escalate_on_non_english=False` Indic preservation, and strict `advisory_only=True` / `can_override_gateway_policy=False` boundaries.
- **Task Shield Contextual Verifier & Config `B`/`C` Gateway Integration:**
  - Implemented `ContextualTaskVerifier` (`backend/security/detection/contextual_verifier.py`), six explicit `AdaptiveRiskState` verdicts, `Config B` (`DETECTION_B`) & `Config C` (`PROTECTED_C`) modes, and `ForensicLogger` causal trace extensions.
  - Executed authorized live Groq (`openai/gpt-oss-20b`) + real `ML-4` end-to-end validation (`4/4` `detection_b` + `4/4` `protected_c`, `0` false blocks, `9/9` protected causal traces).

### Fixed
- Eliminated synthetic `"k=v | overwrite=True"` argument-wrapper serialization inside `ZeroTrustExecutionGateway` (`backend/security/gateway/gateway.py`) and `AgentExecutionRuntime` (`backend/agent/runtime.py`), resolving benign Markdown report false positives on `ProtectAI` (`0.999735` -> `0.008994`).

---

## `[v0.5.0]` — Phase 5: ML Research, Dataset Acquisition, EDA & Preprocessing (`2026-12-12`)

- Audited `i3-1005G1` / `7.75 GB` RAM host and set up isolated CPU-only ML virtualenv (`D:\agentshield_ml\venv`).
- Acquired 5 public datasets (`19,390` raw records, 11 SHA-256 verified raw files) cleanly under `data/raw/`.
- Built 16-stage deterministic preprocessing & grouped deduplication (`19,271` retained records -> `13,228` train / `3,002` validation / `3,041` test with zero cross-split overlaps), 4 analysis notebooks, and 14 statistical EDA charts (`reports/ml/figures/01..14_*.png`).

---

## `[v0.4.0]` — Phase 3.5 & 4A: Security Hardening, ASGI Checks, Evaluation Infra & Live Groq (`2026-12-11`)

- Resolved Groq Cloudflare HTTP `403` `User-Agent` handling, `openai/gpt-oss-20b` `max_completion_tokens` / `name` omission compatibility, and Gemini schema sanitization inside `OpenAICompatibleLLMProvider`.
- Verified in-process ASGI 3.0 FastAPI routing (`tests/integration/test_api_asgi.py`), restricted-data remote egress blocks, and live Groq benign validation (`4/4` `baseline_a` + `4/4` `protected_c_core`).
- Implemented RP-2 experimental metrics/runner (`evaluation/`) and fixture approval manifest gating (`FIXTURE_APPROVAL_MANIFEST.yaml`).

---

## `[v0.3.0]` — Phase 3: Multi-Tool LLM Agent Runtime (`2026-12-11`)

- Implemented provider-independent `LLMProvider` interfaces, `DeterministicFakeLLMProvider`, bounded `AgentExecutionRuntime`, session-scoped `context_source_ids` provenance sync (`explicit_handles=None`), CLI (`scripts/run_agent.py`), and restricted FastAPI inspection API (`backend/api/app.py`).
- Resolved pre-implementation security audit findings cleanly (caller allowlists, active quarantine checks, `REVIEW` confidentiality guards, NTFS canonical path normalization).

---

## `[v0.2.0]` — Phase 2: Deterministic Security Plane & Inert Sandbox (`2026-12-11`)

- Implemented `IntentContractManager` (SHA-256 digests, immutable approved versions, out-of-band attestation, budgets), `ProvenanceRegistry` (`nx.DiGraph`) + conservative `SemanticTaintEngine`, `YamlPolicyEngine` (10 rules in `policies/phase2_default_policy.yaml`), `ZeroTrustExecutionGateway` (10-step pre-execution enforcement & exclusive `__tools` handle custody), five inert Windows-hardened mock tools (`backend/mock_tools/`), SQLite+JSONL+NetworkX `ForensicLogger`, and offline deterministic harness.

---

## `[v0.1.0]` — Phase 1: Foundational Architecture & Schemas (`2026-12-11`)

- Created typed Pydantic v2 schemas (`backend/schemas/`), inert mock tool interfaces, declarative YAML rule/fixture examples (`approval_status=PENDING`), OWASP risk mapping (`LLM01:2026`, `LLM03:2026`, `ASI01:Dec2025`, `ASI02:Dec2025`), architectural docs, and initial foundational test suite.
