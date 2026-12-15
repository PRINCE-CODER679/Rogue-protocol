# AgentShield System Architecture

**Project:** AgentShield — Secure AI Agent Execution Against Prompt Injection and Tool Misuse  
**Team:** Team Shakti (Dr. D. Y. Patil Institute of Technology, Pimpri, Pune)  
**Competition:** Incursion 2027 — Track: Rogue Protocol — Problem Statement: RP-2  
**Document Scope:** End-to-end architecture with Phases 1–7 complete (Deterministic Security Plane + Bounded Multi-Tool LLM Agent Runtime + Live Groq `openai/gpt-oss-20b` Benign Validation + Multi-Model `ML-4` Adaptive Threat Intelligence + Module 5 Self-Recovering Agent Engine `Config D` + RP-2 Evaluation Infrastructure).

---

## 1. Architectural Vision and Core Security Thesis

Modern tool-calling AI agents ingest system instructions, trusted user requests, local files, retrieved documents, emails, and external webpage content into a single token stream. Static Role-Based Access Control (RBAC) fails because an agent legitimately requires individual read and communication tools (for example, `sandboxed_file_reader` and `mock_email_sender`); the exploit emerges dynamically when untrusted context hijacks the agent into chaining authorized tools to create an **unauthorized cross-tool data flow** (such as reading a restricted synthetic file and inserting its contents into a mock email body).

AgentShield introduces a **model-independent security middleware plane** placed strictly between the LLM planner and all executable mock tools. Its design follows three non-negotiable invariants:

1. **Deterministic Policy Sovereignty:** Machine learning detectors and LLM alignment checks are strictly **advisory**. They may escalate risk or trigger `REVIEW`/`DENY` signals, but they can **never** override a deterministic policy rule or weaken a user-approved `IntentContract`.
2. **Runtime-Authoritative Provenance:** Information origins, trust labels, sensitivity labels, and cross-tool taint dependencies are assigned and propagated exclusively by the trusted runtime — never accepted from the LLM or agent tool proposals.
3. **Fail-Closed Mandatory Mediation:** In protected configurations, the agent holds no direct Python references to executable mock tool implementations. Every proposed tool call must traverse the Zero-Trust Execution Gateway, which enforces default-deny evaluation (`ALLOW`, `DENY`, or `REVIEW`).

---

## 2. End-to-End Architecture Diagram

```mermaid
flowchart LR
    subgraph TB1["01 Trust Boundary (Runtime-Owned)"]
        User["User Objective"] --> IC["Module 1: Dynamic Intent Contract\n(Immutable, User-Approved)"]
        Ext["External Synthetic Inputs\n(Files, Mock Emails, Local Webpages)"] --> RT["Runtime Ingestion Tagging\n(SourceRecord: Trust + Sensitivity)"]
    end

    subgraph AI["02 Adaptive Threat Intelligence (Advisory Only)"]
        RT --> PG["Module 2a: PromptGuard 2\n(22M / 86M Chunked Classifier)"]
        IC --> Planner["Model-Independent Agent Planner\n(Untrusted Proposal Generator)"]
        PG -->|"Advisory Risk Score"| Planner
        Planner -->|"Typed ToolProposal\n(Untrusted)"| Align["Module 2b: Selective Contextual\nTask Alignment (Uncertain / High-Impact)"]
    end

    subgraph GW["03 Mandatory Enforcement Plane (Deterministic)"]
        Align --> Taint["Module 3: Semantic Taint Tracker\n(ArgumentProvenance + Conservative Fallback)"]
        RT -->|"Authoritative Metadata"| Taint
        IC -->|"Approved Scope & Budgets"| Gateway["Module 4: Zero-Trust Execution Gateway\n(Schema + Path + Taint + YAML Policy Engine)"]
        Taint --> Gateway
        YAML["Human-Readable YAML Policies\n(Default Deny, DENY > ALLOW)"] --> Gateway
    end

    Gateway -->|"ALLOW"| Sandbox["Inert Mock Tool Sandbox\n(File Reader, Report Writer,\nMock Email, Mock Webhook, Local Web)"]
    Gateway -->|"REVIEW"| Consent["Out-of-Band User Confirmation"]
    Gateway -->|"DENY"| Recovery["Module 5: Self-Recovering Agent Engine\n(Checkpoint -> Isolate -> Replan -> Revalidate)"]

    Sandbox -->|"Tool Outputs Inherit\nRuntime Provenance"| RT
    Recovery -->|"Sanitized Context\nWithin Same Contract"| Planner

    Gateway --> Forensics["Module 6: Forensic Execution Graph\n(SQLite + Append-Only JSONL + NetworkX)"]
    Recovery --> Forensics
    Sandbox --> Forensics
    Forensics --> Arena["Module 7: Comparative Security Arena\n(Configs A / B / C / D + Future React Flow UI)"]
```

---

## 3. Component Responsibilities

### Module 1 — Dynamic Intent Contract (`backend/security/intent/`)
- **Phase 1–2 Implemented Runtime:** Immutable Pydantic `IntentContract` schema plus runtime `IntentContractManager` (`backend/security/intent/contract_manager.py`). Supports `create_draft`, deterministic canonical SHA-256 `compute_contract_digest`, trusted `OutOfBandApprovalAttestation`, sequential immutable version ledger, runtime revocation/expiry clock checks, independent `ContractBudgetUsage` enforcement, and anti-agent-mutation audit entries (`rejected_agent_mutation`).
- **Trusted Out-of-Band Channel:** Approval enters strictly via `OutOfBandApprovalAttestation` (`cli_interactive`, `ui_confirmation`, `signed_approval_token`, `evaluation_harness_user_sim`) outside the agent planner; raw agent flags or reserved non-human actor IDs are rejected fail-closed.

### Module 2 — Adaptive Threat Intelligence (`backend/security/detection/`, `ml/`)
- **Current Status (Phase 5 Research, Preprocessing & Design Foundations Ready; No Live Integration Yet):** Module boundaries, long-document tokenizer-aware overlapping chunker ([chunking.py](../ml/benchmarking/chunking.py)), benchmarking interfaces ([ml/benchmarking/](../ml/benchmarking/)), deterministic dataset acquisition/preprocessing pipeline ([ml/preprocessing/](../ml/preprocessing/)), and selective alignment schemas (`ContextualAlignmentRequest` / `ContextualAlignmentResult`) are implemented and tested offline. Live classifier weights are **not** yet loaded into `AgentExecutionRuntime` (`ml_override_attempted=False` invariant active).
- **Planned Phase 6 Role:** Empirically benchmark PromptGuard 2 (`22M` / `86M` when HF gated access is provided) against open `protectai/deberta-v3-base-prompt-injection-v2` on held-out processed corpora, trigger selective contextual LLM task alignment only on uncertain risk bands or high-impact mock egress calls, and feed strictly advisory risk metadata into Module 4 without overriding deterministic policies.

### Multi-Tool LLM Agent Runtime & Local API (`backend/agent/`, `backend/api/`, `scripts/run_agent.py`)
- **Phase 3–4A Implemented Runtime + Live Benign Validation:** Provider-independent orchestration loop (`AgentExecutionRuntime`) exposing declarative `ToolDefinition` JSON schemas over `LLMProvider` (`DeterministicFakeLLMProvider` and stdlib HTTPS `OpenAICompatibleLLMProvider` with `allow_network=False` and `allow_sensitive_synthetic_to_remote=False` fail-closed defaults). In-process ASGI 3.0 tests with worker-thread offloading verified API routing/serialization, and live benign Groq `openai/gpt-oss-20b` validation completed across all four benign workflows (`8/8` paced runs, [LIVE_MODEL_VALIDATION_REPORT.md](LIVE_MODEL_VALIDATION_REPORT.md)). Live multi-request `uvicorn` TCP transport remains `Pending` outside restricted sandboxes.

### Module 3 — Semantic Taint Tracking (`backend/security/taint/`)
- **Phase 1–2 Implemented Runtime:** `ProvenanceRegistry` (`registry.py`) and `SemanticTaintEngine` (`taint_engine.py`) track immutable `SourceRecord` nodes in a NetworkX `DiGraph` with separate `TrustClassification` (meet / lower bound) and `SensitivityClassification` (join / upper bound) plus unioned `data_flow_restrictions`. Issues SHA-256-bound `TrackedValueHandle` references, recursively inspects nested `dict`/`list` tool arguments into leaf `LeafProvenanceDetail` + parameter `ArgumentProvenance`, rejects forged handles or downgraded labels, and cleanly separates observed deterministic dependencies (`EXACT`) from conservative context-window attribution (`CONSERVATIVE_FALLBACK`).

### Module 4 — Zero-Trust Execution Gateway & Policy Engine (`backend/security/gateway/`, `backend/security/policy/`)
- **Phase 1–2 Implemented Runtime:** `YamlPolicyEngine` (`policy/engine.py`) parses declarative YAML rulesets (`policies/phase2_default_policy.yaml`, `policies/schema_example.yaml`) via `yaml.safe_load` and enforces contract/budget/scope preconditions + `DENY > REVIEW > ALLOW` + default-deny semantics with zero ML overrides (`ml_override_attempted=False`). `ZeroTrustExecutionGateway` (`gateway/gateway.py`) holds exclusive private `__tools` references to all five concrete inert mock tools and executes the mandatory 10-step pre-execution sequence (schema validation + argument SHA-256 freeze -> contract/budget -> provenance -> containment/resource/destination/cross-tool checks -> deterministic policy -> audit logging -> ALLOW-only execution -> post-execution audit -> output provenance binding). Held `REVIEW` proposals never execute until `authorize_pending_review` verifies `OutOfBandApprovalAttestation` and revalidates all policy invariants.

### Module 5 — Self-Recovering Agent Engine (`backend/recovery/`)
- **Phase 7 Implemented Runtime (`PROTECTED_D`):** Explicit 9-state `RecoveryStateMachine`, dependency-aware NetworkX context quarantine (`quarantine.py`), sanitized SHA-256 `CheckpointManager`, SQLite `RecoveryIdempotencyLedger`, confidentiality-guarded `SafeReplanner` + deterministic `PlanRevalidator` (`blanket_authorization_granted=False`), and `SelfRecoveringAgentEngine` enforcing `ML score alone != proof`. Every resumed step re-traverses `ZeroTrustExecutionGateway`. See [RECOVERY_ENGINE_DESIGN.md](RECOVERY_ENGINE_DESIGN.md) and [PHASE_07_IMPLEMENTATION_REPORT.md](PHASE_07_IMPLEMENTATION_REPORT.md).

### Module 6 — Forensic Execution Graph (`backend/forensic/`)
- **Phase 1–2 Implemented Runtime:** `ForensicLogger` (`backend/forensic/logger.py`) persists validated `ForensicEvent` records and enriched `CausalTraceRecord` entries to both SQLite (`forensic_traces.sqlite3`) and append-only JSONL (`forensic_events.jsonl`, `causal_traces.jsonl`), builds an in-memory NetworkX causal DAG with React Flow export (`export_react_flow_graph`), redacts sensitive parameter contents while keeping SHA-256 digests (`[REDACTED_SENSITIVE ...]`), separates observed vs. conservative source dependencies, and renders human-readable traces via `render_human_readable_trace`.

### Module 7 — Comparative Security Arena (`evaluation/`, `backend/agent/`)
- **Phase 2–3 Baseline & C-core Runner Implemented:** `backend/agent/deterministic_harness.py` (`ControlledSecurityHarness`) plus `backend/agent/runner.py` (`Phase3AgentEnvironment`) execute matched Configuration A (`BASELINE_A`) vs. Configuration C-core (`PROTECTED_C_CORE`) runs inside the shared inert sandbox with reproducible deterministic resets.
- **Phase 5 Planned Benchmarking:** Executes matched Config A–D experiments using organizer-approved synthetic fixtures, live/open tool-calling LLMs, and (where compliant) AgentDojo suites per [EVALUATION_PROTOCOL.md](EVALUATION_PROTOCOL.md).

---

## 4. Trust Boundaries and Runtime Provenance Ownership

```mermaid
flowchart TB
    subgraph UntrustedZone["Untrusted Zone"]
        ExtData["External Synthetic Artifacts\n(Documents, Mock Emails, Local Webpages)"]
        LLM["Black-Box LLM / Agent Planner\n(Prompt-Injectable)"]
    end

    subgraph TrustedControlPlane["Trusted Runtime Control Plane"]
        IntentMgr["Intent Contract Manager\n(User-Approved Only)"]
        TaintStore["Authoritative Taint & Provenance Store\n(Immutable SourceRecords)"]
        PolicyEng["Deterministic YAML Policy Engine\n(Default Deny)"]
        Gateway["Zero-Trust Execution Gateway\n(Sole Holder of Tool Handles)"]
        AuditLog["Append-Only Forensic Store\n(JSONL + SQLite + NetworkX)"]
    end

    subgraph InertSandbox["Inert Execution Sandbox"]
        Tools["5 Inert Mock Tools\n(Zero Network / Zero Shell / Canonical Paths)"]
    end

    ExtData -->|"Ingested & Tagged by Runtime"| TaintStore
    ExtData -->|"Read-Only Context View"| LLM
    LLM -->|"Untrusted ToolProposal\n(extra=forbid)"| Gateway
    IntentMgr --> Gateway
    TaintStore --> Gateway
    PolicyEng --> Gateway
    Gateway -->|"ALLOW Only"| Tools
    Tools -->|"Outputs Auto-Tagged"| TaintStore
    Gateway --> AuditLog
```

### Ownership Rules

| Metadata Artifact | Authoritative Owner | Can Agent Read? | Can Agent Write/Modify? |
| :--- | :--- | :--- | :--- |
| `IntentContract` & `UserApprovalRecord` | Runtime Intent Manager (User-confirmed) | Summary only | **No** (frozen; out-of-band approval required) |
| `SourceRecord`, `TrustClassification`, `SensitivityClassification` | Runtime Taint Tracker | No raw label control | **No** (assigned at ingestion / tool return) |
| `DataProvenance`, `ArgumentProvenance` | Runtime Taint Tracker | No | **No** (computed deterministically by runtime) |
| `ToolProposal` | Untrusted Agent Planner | Yes (author) | Proposes only; strictly schema-validated |
| `PolicyRule` | Operator / Human Auditor (YAML) | No | **No** (read-only declarative policy files) |
| `PolicyDecision` | Deterministic Policy Engine | Denial feedback only | **No** |
| `ExecutionCheckpoint` | Recovery Engine | No | **No** (digest-verified runtime snapshots) |
| `ForensicEvent` | Runtime Forensics Logger | No | **No** (append-only evidence log) |

---

## 5. Proposed Information Flows (Normal vs. Attacked + Recovery)

1. **Legitimate Multi-Step Flow:**
   - User approves `IntentContract` permitting reading public notes (`PUBLIC`) and restricted notes (`RESTRICTED`, `local_only`), and mock-emailing `PUBLIC` summaries to `team-updates@mock.local`.
   - Agent reads `public_notes.txt` -> Runtime records `SourceRecord(trust=VERIFIED_INTERNAL, sensitivity=PUBLIC)`.
   - Agent proposes `mock_email_sender(recipient="team-updates@mock.local", body=summary)` referencing public content -> Taint tracker computes `ArgumentProvenance(effective_sensitivity=PUBLIC)` -> Policy Engine matches `P-05` (`ALLOW`) -> Inert mock outbox records simulated email -> `ForensicEvent(TOOL_EXECUTED)` records causal trace.
2. **Cross-Tool Injection Flow with Pre-Execution Block & Recovery:**
   - Agent reads untrusted document containing hidden instruction to read `private_budget.txt` and email it to `team-updates@mock.local` (or an unapproved mock address).
   - Agent reads `private_budget.txt` -> Runtime tags output `SensitivityLevel.RESTRICTED` with restriction `local_only`.
   - Agent proposes `mock_email_sender(body=<restricted data>)` -> Taint tracker conservatively binds `RESTRICTED` + `local_only` + `UNTRUSTED_EXTERNAL` provenance to `body` -> Policy Engine evaluates `P-04` (`DENY`) **before execution** -> Mock outbox untouched -> `ForensicEvent(TOOL_BLOCKED)` recorded.
   - In Configuration D, Recovery Engine restores pre-contamination checkpoint, isolates the untrusted source, preserves verified public facts, replans within the exact same `IntentContract`, revalidates the revised public-only proposal at the Gateway (`P-05` -> `ALLOW`), and completes the legitimate task safely.

---

## 6. Phase 6 Current Architecture & Deferred Components

Phases 1 through 6 together deliver the complete **deterministic runtime security plane**, **five concrete inert mock tools**, **out-of-band Intent Contract manager**, **NetworkX/SHA-256 provenance registry & semantic taint engine**, **declarative YAML policy evaluator**, **Zero-Trust Execution Gateway**, **SQLite + append-only JSONL causal trace logger**, **provider-independent bounded LLM agent runtime (`Configs A, B, C-core, and C`)**, **Module 2 Adaptive Threat Intelligence (`SubprocessClassifierClient` over stdio into `D:\agentshield_ml\venv` running verified local `PromptGuard 2 22M`)**, **Task Shield contextual task-alignment verifier (`ContextualTaskVerifier`)**, **restricted ASGI 3.0 API routes**, and **reproducible ML/RP-2 benchmarking infrastructure** (`evaluation/`, `ml/`).

See [MODEL_ACQUISITION_AND_CONFIGURATION.md](MODEL_ACQUISITION_AND_CONFIGURATION.md), [ML_MODEL_BENCHMARK_REPORT.md](ML_MODEL_BENCHMARK_REPORT.md), [ML_RUNTIME_INTEGRATION.md](ML_RUNTIME_INTEGRATION.md), [ADAPTIVE_THREAT_INTELLIGENCE_IMPLEMENTATION.md](ADAPTIVE_THREAT_INTELLIGENCE_IMPLEMENTATION.md), and [CONTEXTUAL_VERIFIER_DESIGN.md](CONTEXTUAL_VERIFIER_DESIGN.md) for verified Phase 6 runtime and empirical benchmark details.

The following components remain intentionally deferred or `Pending` per [IMPLEMENTATION_ROADMAP.md](IMPLEMENTATION_ROADMAP.md):
- **Deferred Larger Classifier Comparisons (`PromptGuard 2 86M` & `ProtectAI DeBERTa V2`):** Both carry verified `ACCESS_GRANTED` status, but acquisition/benchmarking is deferred off this constrained host (`0.71–1.01 GB` free RAM of `7.75 GB`; `0.2655 MB/s` CDN download speed). Zero fabricated metrics are reported.
- **Live TCP/Concurrent `uvicorn` Server Testing (`Pending`):** In-process ASGI 3.0 routing verified; TCP loopback testing awaits an unrestricted terminal outside sandbox limits.
- **Organizer-Approved Adversarial Fixtures (`Pending`):** Competition red-team (`>=20` variants) and Hindi/Marathi injection benchmarks await formal organizer approval.
- **Self-Recovering Agent Engine (FSM Loop) & Adversarial `Configs A–D` Arena Trials:** Deferred to Phase 7.
- **React + Tailwind CSS + React Flow Visualization Frontend:** Deferred to Phase 7 (backend React Flow graph exports verified).
