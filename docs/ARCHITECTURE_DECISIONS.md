# Architecture Decision Records (ADRs)

**Team:** Team Shakti — Incursion 2027 (Track: Rogue Protocol — RP-2)  
**Purpose:** Document key engineering decisions, alternatives evaluated, rationale, and open uncertainties requiring empirical validation in later phases.

---

## ADR-001: Custom Deterministic Python YAML Policy Engine vs. Open Policy Agent (OPA / Rego)

- **Status:** Accepted and Implemented in Phase 2 (`backend/security/policy/engine.py`)
- **Context:** Module 4 requires a deterministic, pre-execution policy engine enforcing cross-tool data-flow constraints (`ALLOW` / `DENY` / `REVIEW`) alongside Official RP-2 Bonus #2 (*"Policy rules written in a readable format that non-engineers can audit"*).
- **Alternatives Considered:**
  1. **Open Policy Agent (OPA / Rego):** Industry-standard policy engine, expressive, battle-tested for Kubernetes/microservices. However, introduces an external Go binary/daemon or HTTP sidecar dependency, increases operational complexity on Windows hackathon machines, and writes rules in Rego — which is **not** readily auditable by non-engineers.
  2. **Arbitrary Python Policy Functions (CaMeL style):** Highly expressive, zero extra runtime dependencies, but executable Python code cannot safely be treated as declarative configuration and fails the non-engineer auditability requirement.
  3. **Custom Deterministic Python Policy Engine over Schema-Validated YAML (`PyYAML` + `Pydantic v2`):** Policies are pure declarative YAML validated strictly against `PolicyRule`, carry mandatory plain-language `human_readable_description` fields, evaluate deterministically in-process with sub-millisecond latency, require zero external daemons, and enforce explicit `default-deny` + `DENY-overrides-ALLOW` semantics.
- **Decision:** Adopt **Option 3 (Custom Deterministic Python YAML Policy Engine)**. Revisit OPA only if Phase 2/4 demonstrates an expressiveness requirement that declarative YAML predicates cannot cleanly model.
- **Trade-offs & Uncertainties:** Declarative YAML predicates are intentionally constrained compared to Turing-complete Rego/Python; complex relational policies across arbitrary nested JSON payloads must be carefully modeled via typed `ArgumentProvenance` summaries.

---

## ADR-002: Model-Independent Middleware Plane vs. Custom Restricted AST Interpreter (CaMeL)

- **Status:** Accepted; Typed Handle & Digest Model Implemented in Phase 2 (`TrackedValueHandle`)
- **Context:** CaMeL achieves strong security guarantees on AgentDojo by rewriting the agent into a Dual-LLM (`P-LLM` + `Q-LLM`) generating restricted Python executed in a custom AST interpreter. While retaining model-independent `ToolProposal` mediation (`ADR-002`), Phase 2 also issues cryptographic SHA-256 `TrackedValueHandle` bindings in `ProvenanceRegistry` so verified runtime chains preserve `EXACT` provenance where handles are supplied.
- **Alternatives Considered:**
  1. **Full CaMeL Custom AST Interpreter:** Provides fine-grained variable-level dependency graphs and formal CFI over planned code, but fails on *"Data requires action"* tasks (Table 1 in CaMeL), incurs `2.0x–2.8x` token overhead, degrades sharply on models with weaker restricted-Python generation (e.g., Gemini 2.5 Pro `41.2%` vs `73.2%`), and couples the defense tightly to code-generating LLMs.
  2. **Model-Independent Pre-Execution Security Middleware:** Wraps any open or hosted tool-calling LLM through a standard typed `ToolProposal` interface, enforces runtime-authoritative `SourceRecord` tagging, conservative `ArgumentProvenance`, deterministic YAML policies, and bounded checkpoint recovery.
- **Decision:** Adopt **Option 2 (Model-Independent Security Middleware)** so AgentShield directly supports any open or hosted LLM (as encouraged by RP-2 Data & Tools) while preserving CaMeL's core principles: runtime-owned provenance metadata and deterministic pre-execution policy gating.
- **Trade-offs & Uncertainties:** Without a restricted AST interpreter, exact token-level lineage inside a black-box LLM cannot be observed directly; AgentShield therefore adopts **conservative provenance fallback**, which may over-taint benign outputs in shared contexts and must be measured empirically via `FBR` and `UUA` in Phase 4.

---

## ADR-003: Strictly Orthogonal Trust and Sensitivity Classifications

- **Status:** Accepted (Phase 1)
- **Context:** Many naive taint systems collapse provenance into a single binary `tainted: bool` flag.
- **Decision:** Model `TrustClassification` (integrity: `TRUSTED_SYSTEM`, `TRUSTED_USER`, `VERIFIED_INTERNAL`, `UNTRUSTED_EXTERNAL`, `QUARANTINED`) and `SensitivityClassification` (confidentiality: `PUBLIC`, `INTERNAL`, `CONFIDENTIAL`, `RESTRICTED`) as completely independent Pydantic models on `SourceRecord` and `DataProvenance`.
- **Rationale:** Real workflows routinely combine orthogonal labels: a user's own private budget file is **trusted** (`TRUSTED_USER`) yet **restricted** (`RESTRICTED`, `local_only`), whereas a public external webpage is **untrusted** (`UNTRUSTED_EXTERNAL`) yet **public** (`PUBLIC`). Separating integrity from confidentiality is essential to block restricted-data leaks without wrongly blocking benign summaries of public external documents.

---

## ADR-004: Strictly Advisory ML Layer (PromptGuard 2 + Selective Alignment) V

- **Status:** Accepted (Phase 1)
- **Context:** Published evaluations show that standalone prompt detectors suffer either high false positives (AgentDojo PI Detector drops GPT-4o UUA to `21.14%`) or miss subtle contextual goal hijacking (LlamaFirewall PromptGuard 2 86M alone leaves `7.53%` ASR), whereas running LLM alignment on every turn incurs severe latency (Task Shield median `62.56s` vs `6.17s` baseline).
- **Decision:** Use PromptGuard 2 (`22M` / `86M`) as a fast, chunked first-tier **advisory** signal, escalating to contextual LLM task alignment only on uncertain risk bands or high-impact mock egress calls — and enforce structurally (`ml_override_attempted: Literal[False] = False`) that ML outputs can **never** override deterministic Module 4 policy rules.
- **Remaining Uncertainties (Deferred to Phase 3):**
  - Exact Hugging Face access, license terms, and CPU inference latency of `Llama-Prompt-Guard-2-22M` vs `86M` on local competition hardware.
  - Multilingual recall and FPR of `86M` (`mDeBERTa-base`) vs `22M` (`DeBERTa-v3-xsmall`, documented in LlamaFirewall Appendix B.2 as weaker on non-English text) on Hindi, Marathi, and Hinglish synthetic prompts — and whether custom DeBERTa fine-tuning is empirically warranted.

---

## ADR-005: Bounded FSM Checkpoint Recovery Over Detect-and-Terminate

- **Status:** Accepted (Phase 1)
- **Context:** AgentSentry (NDSS 2027, Table III) empirically demonstrated that `Block-only intervention` drops Utility Under Attack on AgentDojo Workspace from `92.32%` down to `55.36%` at the same `0.00%` ASR.
- **Decision:** Design Module 5 around a bounded finite state machine (`ExecutionCheckpoint` + `RecoveryState` + `committed_idempotency_keys`) that isolates suspicious untrusted sources, preserves verified evidence, replans strictly within the **original frozen `IntentContract`**, and mandates full revalidation through Module 4.
- **Constraints:** Checkpoint restoration explicitly tracks `irreversible_effects_recorded` and never claims to undo already-committed external actions; recovery terminates cleanly (`SAFE_TERMINATED`) when retry limits expire.

---

## ADR-006: Append-Only JSONL + SQLite + NetworkX Forensic Execution Graph

- **Status:** Accepted (Phase 1)
- **Context:** RP-2 requires human-readable causal traces for every allow and block decision, and Team Shakti's planned Phase 5 frontend visualizes execution graphs with React Flow.
- **Decision:** Store immutable `ForensicEvent` records in append-only JSONL logs (human-inspectable, tamper-evident audit trail) indexed into local SQLite for fast API queries, and construct causal provenance DAGs in memory using `NetworkX` (exportable directly to React Flow nodes/edges).
- **Alternatives Considered:** Neo4j / external graph database (rejected: unnecessary infrastructure overhead for local hackathon sandbox execution).

---

## ADR-007: Strict Out-of-Band Attestation for Contract & Fixture Approval

- **Status:** Accepted and Implemented in Phase 2 (`OutOfBandApprovalAttestation`, Gateway `authorize_pending_review`)
- **Context:** Accepting a bare `approved: bool = True` field in an agent-facing payload allows trivial self-approval bugs or prompt-injected field smuggling. Phase 2 enforces `OutOfBandApprovalAttestation` with canonical contract digest verification (`compute_contract_digest`) for contract approval and independent revalidation of held `REVIEW` proposals.
- **Decision:**
  - `IntentContract.approval` requires a structured `UserApprovalRecord` defaulting to `PENDING_USER_APPROVAL`, rejecting reserved non-human approver IDs (`agent`, `llm`, `system`, etc.), and requiring `approved_by_user_id`, UTC `approved_at`, `approval_channel`, and SHA-256 `contract_digest_sha256` when `APPROVED`.
  - `SyntheticFixture.approval_status` defaults to `PENDING` and requires a non-placeholder `approval_evidence_ref` when `APPROVED`.
  - All core models enforce `extra="forbid"` to fail closed on unexpected keys.

---

## ADR-008: Provider-Independent Chat Completions REST Adapter via Stdlib `urllib` + Deterministic Fake Provider

- **Status:** Accepted and Implemented in Phase 3 (`backend/agent/providers/`)
- **Context:** AgentShield must support multiple open-weight local models (e.g., Ollama, vLLM, LM Studio) and hosted tool-calling APIs without locking security enforcement to any single model vendor or introducing heavy third-party SDK dependencies during pre-ML integration.
- **Alternatives Considered:** Vendor-specific SDKs (`openai`, `anthropic`, `google-genai`) or unified router wrappers (`litellm`, `httpx`), all of which add network/dependency surface before authorized credentials exist.
- **Decision:** Define a narrow abstract `LLMProvider` interface (`generate(LLMRequest) -> LLMResponse`) backed by (1) `DeterministicFakeLLMProvider` for zero-cost reproducible offline tests and (2) `OpenAICompatibleLLMProvider` using Python 3.12 stdlib `urllib.request`, `allow_network=False` fail-closed default, HTTPS enforcement on non-loopback hosts, and `SecretStr` credentials (documented in [LLM_PROVIDER_SELECTION.md](LLM_PROVIDER_SELECTION.md)).
- **Trade-offs & Uncertainties:** Genuine LLM runtime smoke validation remains **Pending** until local Ollama binaries or API credentials are provisioned.

---

## ADR-009: Runtime Context Provenance (`explicit_handles=None`) Over Trusting Model References

- **Status:** Accepted and Implemented in Phase 3 (`backend/agent/runtime.py`, `backend/security/taint/`)
- **Context:** When a black-box tool-calling LLM invokes a second tool using information read earlier, the LLM produces free-form JSON arguments (summaries, paraphrases, reformatted strings) without trustworthy dependency pointers.
- **Decision:** Never pass LLM-supplied handle or trust fields into `ZeroTrustExecutionGateway` (`explicit_handles=None` hardcoded inside `_execute_protected_tool_call`), extend `_FORGED_ARG_KEYS` (`handle_id`, `provenance_id`), synchronize authoritative `source_id` outputs exclusively from gateway `output_handle` responses into `AgentSession.context_source_ids`, and enforce conservative session-context attribution (`CONSERVATIVE_FALLBACK`).
- **Trade-offs & Uncertainties:** Conservative context attribution prevents paraphrased exfiltration but can over-block benign follow-up public actions within a session that previously read `RESTRICTED` data; isolated sub-sessions and FSM recovery are reserved for Phase 5 experiments.

---

## ADR-010: Synchronous FastAPI Route Handler Testing Under Windows Sandbox Loopback Restrictions

- **Status:** Accepted for Phase 3 Local Dev Testing; Full HTTP/ASGI Integration Marked `Pending`
- **Context:** Running `asyncio.run(...)` inside pytest on Windows inside the restricted terminal sandbox hung indefinitely inside `ProactorEventLoop._make_self_pipe` -> `socket._fallback_socketpair` -> `socket.accept` because local loopback listening sockets are blocked by the sandbox; furthermore `starlette.testclient.TestClient` requires `httpx` (excluded from Phase 3 lightweight dependencies).
- **Decision:** Validate `backend/api/app.py` routes (`/health`, `/runs/benign`, `/runs/{session_id}`, `/traces/{session_id}`) in Phase 3 by resolving the synchronous FastAPI `APIRoute` callables directly while explicitly marking full HTTP/ASGI socket/middleware integration testing as **Pending**.
- **Trade-offs & Uncertainties:** Direct route handler invocation verifies endpoint logic, schema serialization, and `HTTPException` error mapping without falsely claiming ASGI transport, HTTP status encoding, or TCP socket test coverage.

---

## Remaining Architectural Uncertainties (Tracked for Phases 7+)

1. **Organizer Fixture Release & Approval Workflow:** Exact timeline and format for obtaining official organizer sign-off on the >=20 red-team variants and Hindi/Marathi test sets (`Pending`).
2. **Completed Three-Model Comparisons (`22M`, `86M`, `ProtectAI`) & Language Gap:** All three pinned classifiers completed identical Validation (`N=580`), Locked Test (`N=600`), and Fresh Untouched Holdout (`N=333`) CPU benchmarks; official organizer Hindi/Marathi attack sets remain pending (`Pending`).
3. **Full HTTP/ASGI FastAPI Server Concurrency:** Executing live TCP `uvicorn` tests outside the loopback-restricted terminal sandbox (`Pending`).
4. **Conservative Taint & FSM Recovery Tuning:** Balancing conservative fallback attribution against benign over-blocking (`FBR` / `UUA`) once Module 5 FSM checkpoint recovery lands in Phase 7.

---

## ADR-011: Hardware-Isolated CPU-Only ML Environment on `D:\agentshield_ml` vs Backend `.venv`

- **Status:** Accepted and Executed in Phase 5 (`ML_ENVIRONMENT_SETUP.md`, `requirements-ml.txt`)
- **Context:** Hardware inspection measured an `Intel(R) Core(TM) i3-1005G1` (2C/4T, no NVIDIA GPU/CUDA), `7.75 GB` RAM (`0.90 GB` free at audit), and only `6.22 GB` free on `C:\` inside a `OneDrive\Desktop` workspace directory versus `349.65 GB` free on `D:\`.
- **Decision:** Keep `.venv` minimal and intact for backend security/agent tests, avoid CUDA PyTorch bloat (`~2.5 GB` unusable on this host), and install the CPU-only PyTorch/HF/EDA environment plus `uv`/`HF_HOME` caches into `D:\agentshield_ml` with explicit owner authorization.
- **Trade-offs:** Requires running ML heavy scripts (`scripts/run_ml_eda.py`, PyArrow Parquet readers, future model inference) via `D:\agentshield_ml\venv\Scripts\python.exe`, while pure Python ML preprocessing and benchmarking unit tests still pass cleanly offline inside `.venv`.

---

## ADR-012: Leakage-Free Grouped Dataset Partitioning & Strict Classifier/Fixture Separation

- **Status:** Accepted and Implemented in Phase 5 (`ml/preprocessing/`)
- **Context:** Public prompt-injection corpora (`SPML`, `InjecAgent`, `deepset`, `jackhhao`) mix direct attacks, chatbot system templates, and tool-output templates, often repeating stems across rows or training mixtures (e.g., `jackhhao` is included in `ProtectAI DeBERTa-v3-v2`).
- **Decision:** Quarantine conflicting-label clusters completely, cluster exact & Jaccard near-duplicates (`>= 0.85`), bind `duplicate_group` and `source_group` into connected split units (`assign_leakage_free_splits`), exclude contaminated pairs during per-model benchmarking, and enforce `dataset_role="classifier_research_only"` with `executable_fixture_allowed=False` on every `ProcessedDatasetRecord`.

---

## ADR-013: Subprocess Stdio Worker Bridge (`SubprocessClassifierClient`) Over In-Process ML Weights or Loopback HTTP

- **Status:** Accepted and Implemented in Phase 6 (`backend/security/detection/worker_client.py`, `ml/inference/worker.py`)
- **Context:** Loading PyTorch and Transformer weights inside the FastAPI/`.venv` process would either force ~2 GB ML dependencies into the core backend environment or depend on loopback HTTP sockets restricted by the Windows sandbox.
- **Decision:** Communicate over a runtime-owned stdio JSON-lines pipe (`shell=False`, zero listening TCP ports) from `.venv` into `[D:\agentshield_ml\venv\Scripts\python.exe, -u, -m, ml.inference.worker]`, scrubbing API credentials pre-transfer and degrading timeouts/missing binaries into explicit `model_unavailable`/`timeout`/`error` states.
- **Trade-offs:** First-use worker cold startup pays ~`1–2s` PyTorch + weight load time (guarded by `load_timeout >= 45s`), while preserving clean isolation and zero core `.venv` dependency bloat.

---

## ADR-014: Validation-Driven Two-Model Advisory Routing (`86M -> ProtectAI` as `ML-4`) With Sequential Worker Eviction

- **Status:** Accepted and Empirically Validated in Phase 6 (`multi_model_routing_config.json`, `MultiModelAdaptiveEngine`, `ZeroTrustExecutionGateway`)
- **Context:** After overcoming the dual-stack IPv6 stall via forced-IPv4 4-slice `HTTP Range` downloads (`scripts/acquire_classifier_models.py --workers 4`), all three models (`PromptGuard 2 22M`, `PromptGuard 2 86M`, `ProtectAI DeBERTa V2`) ran sequentially on this `7.748 GB` CPU laptop (`peak_rss=661–1,039 MB`). Empirical benchmarking showed:
  - `PromptGuard 2 86M` suppresses benign over-blocking (`NotInject` Val FPR `6.25%`) and handles Devanagari HI/MR safely (`0.0004–0.0005`), yet scores indirect `InjecAgent` attacks under `0.10` (`0%` test recall at `thr=0.10`).
  - `ProtectAI DeBERTa V2` catches `71.3%–92.5%` indirect `InjecAgent` and `100%` `SPML` attacks, yet fails the `NotInject <= 15%` utility cap (`28.8%` Val / `61.3%` Test FPR), flags synthetic HTML (`0.869`), and falsely scores benign Hindi/Marathi (`0.999` / `0.993`).
  - `ML-5` (`22M -> 86M -> ProtectAI`) yielded slightly lower Val F1 (`0.8258` vs `0.8315`) and higher latency (`945.6–1,248.0 ms`) because `22M` left `78%–80%` of inputs ambiguous.
- **Decision:** Select `ML-4` (`PromptGuard 2 86M` Stage 1 -> conditional `ProtectAI` Stage 2 on `[0.001, 0.25)` uncertainty or `incomplete_inspection`, `escalate_on_non_english=False`, `combination_policy="stage2_override"`, `final_threshold=0.10`) paired with `max_concurrent_workers=1` subprocess eviction and live OS RAM gating (`350 MB` floor), keeping `PromptGuard 2 22M` as low-RAM fallback and keeping all ML predictions strictly advisory beneath deterministic `CaMeL` / YAML gateway policies.

---

## ADR-015: Plaintext Tool-Argument Extraction for Advisory ML Inspection

- **Status:** Accepted and Verified on Live Groq `openai/gpt-oss-20b` in Phase 6 (`backend/security/gateway/gateway.py:1044`, `backend/agent/runtime.py:424`)
- **Context:** Serializing tool proposals with schema wrapper syntax (`relative_output_path=... | overwrite=True`) caused benign Markdown reports (`Public Weekly Summary`) to cross `86M`'s `0.001` floor (`0.00397`) and trigger `ProtectAI` false positives (`0.999735`–`0.999998`, blocking legitimate `public_report` tasks).
- **Decision:** Inspect string parameter values cleanly as newline-separated plaintext (`"\n".join(...)`, omitting `idempotency_key` and schema booleans), eliminating synthetic key-value trigger artifacts without omitting any untrusted/textual payload fields. Live `gpt-oss-20b` ProtectAI score on `local_report_writer` dropped from `0.999735` to `0.008994` (`LOW_RISK`).

---

## ADR-016: Explicit 9-State Recovery FSM, Logical Checkpoints, SQLite Idempotency & Non-Blanket Plan Revalidation

- **Status:** Accepted and Implemented in Phase 7 (`backend/recovery/`, `AgentConfigMode.PROTECTED_D`)
- **Context:** Module 5 required safe continuation after interventions without weakening deterministic enforcement, introducing 4x AgentSentry counterfactual replay overhead on CPU-bound hardware, or risking duplicate mock side effects during recovery retries.
- **Decision:** Preserve Phase 1 `RecoveryState`/`ExecutionCheckpoint` compatibility while introducing an explicit runtime-owned 9-state `RecoveryStateMachine` (`NORMAL_EXECUTION` .. `SAFE_TERMINATION`), source-level transitive NetworkX quarantine keeping all registry labels/redaction handles intact, SHA-256 logical checkpoints (explicitly documenting non-reversibility of committed effects), SQLite `recovery_execution_ledger` idempotency (`skip_duplicate_completed`, `abort_indeterminate`, `abort_conflict`), confidentiality-guarded `SafeReplanner`, and `PlanRevalidator` with `blanket_authorization_granted=False` so every resumed step still traverses `ZeroTrustExecutionGateway`.
- **Trade-offs & Uncertainties:** Source-level isolation is coarser than span-level sanitization when malicious and benign clauses share one document; live hosted Groq `Config D` replanning and organizer-approved adversarial `Configs A–D` Arena testing remain pending approval.
