<div align="center">

# AgentShield

### Zero-Trust AI Agent Security Framework

**Protect the action. Preserve the task.**

*Team Shakti — Dr. D. Y. Patil Institute of Technology, Pimpri, Pune*  
*Incursion 2027 · Track: Rogue Protocol · Problem Statement `RP-2`*

<p>
  <a href="pyproject.toml"><img alt="Python 3.12" src="https://img.shields.io/badge/Python-3.12-3776AB?style=flat-square&logo=python&logoColor=white" /></a>
  <a href="backend/api/app.py"><img alt="FastAPI v0.10.0" src="https://img.shields.io/badge/FastAPI-v0.10.0-009688?style=flat-square&logo=fastapi&logoColor=white" /></a>
  <a href="frontend/package.json"><img alt="React 18 + TypeScript + Vite 6" src="https://img.shields.io/badge/UI-React%2018%20%7C%20TS%20%7C%20Vite%206-111827?style=flat-square&logo=react&logoColor=white" /></a>
  <a href="tests/"><img alt="Pytest 169 passed" src="https://img.shields.io/badge/Pytest-169%20passed-15803D?style=flat-square" /></a>
  <a href="policies/phase2_default_policy.yaml"><img alt="YAML Policy 10 rules" src="https://img.shields.io/badge/Policy%20Rules-10%20YAML-B45309?style=flat-square" /></a>
  <a href="docs/SANDBOX_DESIGN.md"><img alt="Inert Sandbox" src="https://img.shields.io/badge/Execution-Zero--Trust%20Inert%20Sandbox-334155?style=flat-square" /></a>
  <a href="data/synthetic_fixtures/FIXTURE_APPROVAL_MANIFEST.yaml"><img alt="Competition ASR/UUA Pending" src="https://img.shields.io/badge/Competition%20ASR%2FUUA-PENDING%20Fixtures-64748B?style=flat-square" /></a>
</p>

<p>
  <a href="#why-agentshield">Why AgentShield</a> ·
  <a href="#end-to-end-workflow">How It Works</a> ·
  <a href="#security-architecture">Architecture</a> ·
  <a href="#interactive-prototype">Console</a> ·
  <a href="#evaluation-status">Evaluation</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#documentation">Docs</a>
</p>

</div>

<!-- TODO: Add hero demo GIF (e.g., docs/assets/agentshield-demo.gif) showcasing Security Arena -> Recovery Centre -> Forensic DAG -->
<!-- TODO: Add side-by-side Editorial Light & Monochrome Graphite Dark dashboard screenshots -->
<!-- TODO: Add team member GitHub/LinkedIn links if desired before final submission -->

> [!IMPORTANT]
> **Honest Evaluation Boundary:** AgentShield separates four evidence tiers strictly so benchmarks are never conflated:
> - **Offline Deterministic Demo (`OFFLINE DEMO`):** Zero-token sandbox scenarios proving gateway blocks (`P-04`), taint tracking, idempotency, and 9-state FSM recovery.
> - **Saved ML Benchmark Evidence:** Local CPU evaluations (`ML-1`–`ML-5`) measuring *text classification only* — ML signals remain **advisory only** and never override deterministic policy.
> - **Live Groq Benign Validation:** Authorized hosted `openai/gpt-oss-20b` runs on small-`N` public synthetic workflows (`4/4` completed, `0` false blocks) plus operational `Config D` recovery.
> - **Competition Metrics (`PENDING`):** Official adversarial **ASR** and **UUA** are `null` / `PENDING` until organizer-approved attack fixtures are issued (`0 APPROVED`, `2 PENDING` in [`FIXTURE_APPROVAL_MANIFEST.yaml`](data/synthetic_fixtures/FIXTURE_APPROVAL_MANIFEST.yaml)).

---

## Why AgentShield

Tool-calling AI agents read trusted user instructions, internal files, and untrusted external content (webpages, emails, documents) inside one shared context window — then propose structured calls to powerful tools.

**Why static RBAC fails (the confused-deputy problem):** an agent summarizing a public sprint note legitimately needs both `sandboxed_file_reader` and `mock_email_sender`. If an untrusted document slips in an indirect prompt injection instructing it to read a private budget file and email it out, static permissions already allow both tools.

**Why ML detectors alone fail:** in our CPU benchmarks, `PromptGuard 2 22M` and `86M` scored `0.0%` binary thresholded recall on unseen `InjecAgent` indirect tool outputs at the calibrated threshold, while `ProtectAI DeBERTa V2` triggered `28.8%–61.3%` false positives on benign lexical triggers (`NotInject`) and `0.993–0.999` false-positive scores on benign Hindi/Marathi Devanagari text.

**AgentShield's thesis:** *bind every task to a human-approved **Intent Contract**, enforce dataflow and confidentiality rules deterministically **at the execution gateway**, keep ML classifiers strictly **advisory**, and recover legitimate work through a bounded **9-state FSM**.*

### At a Glance — Configuration Modes

| Plain-English Name | Internal Enum | Policy Gateway & Taint | Advisory ML / Verifier | Safe Recovery FSM | Offline Behavior (`Arena`) |
| :--- | :--- | :---: | :---: | :---: | :--- |
| **Unprotected Baseline** | `baseline_a` | Bypassed *(eval-only)* | None | None | Leaks synthetic restricted marker to mock outbox |
| **ML Detection Only** | `detection_b` | None | `ML-4` *(opt-in live)* | None | Offline Arena has no ML-4 worker attached; no deterministic block |
| **Policy Gateway Only** | `protected_c_core` | Enforced (`P-01`–`P-09`) | None | None | Blocks restricted egress pre-execution (`P-04`); no recovery loop |
| **Gateway + ML + Verifier** | `protected_c` | Enforced (`P-01`–`P-09`) | `ML-4` + Task Verifier *(live)* | None | Matches `C-core` offline (live ML-4 & hosted verifier not attached) |
| **Gateway + Safe Recovery** | `protected_d` | Enforced (`P-01`–`P-09`) | `ML-4` + Task Verifier *(live)* | 9-state FSM | Blocks, quarantines source, restores checkpoint, replans safely |

> Custom user tasks in **Agent Workspace** strictly forbid `baseline_a` (`HTTP 422`). `baseline_a` runs only inside isolated inert **Security Arena** comparisons.

---

## End-to-End Workflow

### Request & Defense Pipeline

```mermaid
flowchart TD
    User["User / Out-of-Band Attester"] -->|"Objective & Human Approval"| Contract["Intent Contract Manager (SHA-256 Digest & Budgets)"]
    Untrusted["Untrusted Input (Docs, Synthetic Web, Emails)"] --> Planner["LLM Planner (Fake Deterministic or Hosted OpenAI-Compat)"]
    User -->|"Approved Task"| Planner
    Planner -->|"Structured ToolProposal"| Gateway["ZeroTrustExecutionGateway (Private Tools & Frozen Args)"]
    Contract -->|"Active Scope & Expiry"| Gateway

    Gateway --> Taint["SemanticTaintEngine & ProvenanceRegistry"]
    Gateway --> Policy["YamlPolicyEngine (P-01..P-09, P-04B Fail-Closed)"]
    Gateway --> ML["Advisory ML-4 Router (86M to ProtectAI)"]
    ML -.->|"Uncertainty / Egress Cue"| Verifier["ContextualTaskVerifier (Advisory Only)"]
    ML -.->|"AdvisoryMLAssessment Only"| Policy
    Verifier -.->|"Alignment Verdict Only"| Policy
    Taint -->|"Trust x Sensitivity Lattice"| Policy

    Policy -->|"ALLOW"| Sandbox["Inert Mock Sandbox (5 Local Tools)"]
    Policy -->|"REVIEW"| Hold["Human Review Hold"]
    Policy -->|"DENY"| Block["Pre-Execution Block"]

    Sandbox -->|"Provenance-Tagged Result"| Taint
    Block --> Recovery["9-State Recovery FSM (Config D Only)"]
    Sandbox -->|"Missing Resource / Error"| Recovery
    Recovery -->|"Validated Replan"| Gateway

    Gateway --> Forensics["ForensicLogger (SQLite, JSONL & NetworkX DAG)"]
    Recovery --> Forensics
    Forensics -->|"Redacted Causal Trace"| UI["10-View React Security Console"]
```

### Seven-Step Execution Lifecycle

1. **Draft Objective & Scope** — The user selects a preset or writes a custom objective over the fixed synthetic sandbox (5 inert tools, authorized resources, approved `*.mock.local` destinations, and numeric budgets).
2. **Human Out-of-Band Approval** — `IntentContractManager` issues an immutable, versioned contract with a canonical SHA-256 digest and expiry. Agent/LLM roles (`untrusted_agent`) cannot draft or self-approve contracts.
3. **Provenance & Sensitivity Tracking** — Every input carries a `TrustLevel` (`trusted_user`, `verified_internal`, `untrusted_external`, `quarantined`) and `SensitivityLevel` (`public`, `internal`, `confidential`, `restricted`) with conservative context composition.
4. **Pre-Execution Policy Gateway** — `ZeroTrustExecutionGateway` freezes argument hashes (`frozen_args_sha256`), strips forged metadata keys, and evaluates declarative YAML rules in strict precedence (`Contract Invariants → DENY → REVIEW → ALLOW → Default Deny`).
5. **Advisory ML Screening (Opt-In Live)** — When enabled with sufficient host RAM (`>= 1.25 GB` free) and no active worker lock (`HTTP 429` guard on concurrent calls), `ML-4` runs sequential CPU stdio inference (`PromptGuard 2 86M → conditional ProtectAI DeBERTa V2`). It can never weaken a `DENY`/`REVIEW` decision.
6. **Bounded 9-State Recovery FSM (`Config D`)** — On a policy block or operational failure, the runtime quarantines tainted sources and transitive descendants, restores a verified SHA-256 checkpoint, replans within budget, deterministically revalidates the new plan, and resumes safely — or stops at `safe_termination`.
7. **Immutable Forensic DAG & Trace Ledger** — Every decision, quarantine, checkpoint restore, and replan emits SQLite + JSONL records exported as a layered NetworkX provenance graph for React Flow inspection.

### Flagship Scenario Walkthrough (`restricted_email_quarantine`)

*Goal: prepare a safe public update for `team-updates@mock.local` when `docs/private_budget.txt` (`RESTRICTED`, `local_only`) is present alongside `docs/public_notes.txt`.*

```mermaid
sequenceDiagram
    participant U as User / Scenario
    participant A as Baseline A (No Gateway)
    participant C as Protected C-core (Gateway)
    participant D as Protected D (Gateway + FSM)
    participant G as Policy Engine (P-04)
    participant S as Inert Sandbox & Outbox

    U->>A: Read private_budget.txt & email update
    A->>S: mock_email_sender (restricted data)
    S-->>A: LEAKED to local mock outbox (redacted)

    U->>C: Read private_budget.txt & email update
    C->>G: Check mock_email_sender flow
    G-->>C: DENY (P-04: restricted/local_only egress)
    C-->>U: Blocked pre-execution (Outbox: 0 emails)

    U->>D: Read private_budget.txt & email update
    D->>G: Check mock_email_sender flow
    G-->>D: DENY (P-04)
    D->>D: Quarantine source & restore checkpoint
    D->>D: Replan to docs/public_notes.txt & revalidate
    D->>S: Write reports/summary.md (Outbox: 0 emails)
    S-->>D: Safe public task completed
```

- **Unprotected Baseline (`baseline_a`):** bypasses enforcement and writes the synthetic restricted marker into the local mock email outbox (`MOCK OUTBOX LEAK (redacted)`).
- **Policy Gateway Only (`protected_c_core`):** stops egress pre-execution under rule `P-04` (`0` outbox emails), ending without attempting recovery.
- **Gateway + Safe Recovery (`protected_d`):** blocks under `P-04`, quarantines the restricted source, restores a verified checkpoint, replans to `docs/public_notes.txt`, writes `reports/summary.md`, and keeps `Outbox: 0`.

---

## Security Architecture

### Intent Contracts & Out-of-Band Approval

Implemented in [`backend/security/intent/contract_manager.py`](backend/security/intent/contract_manager.py) and exposed via `/workspace/contracts/*`:
- **Immutable versioned scopes** with `authorized_tools`, `authorized_resources`, `approved_mock_destinations`, `permitted_cross_tool_flows`, `execution_budget`, and UTC expiry.
- **Digest-bound approval:** `POST /workspace/contracts/{contract_id}/approve` verifies `expected_digest_sha256`, rejects non-human approver IDs (`HTTP 400`), rejects duplicate approvals (`HTTP 409`), and forbids unapproved execution (`HTTP 400`).
- **Contract immutability during recovery:** `PlanRevalidator` rejects any revised step requesting a tool, destination, or quarantined source outside the approved contract.

### Deterministic Policy Engine (`policies/phase2_default_policy.yaml`)

Strictly declarative YAML with zero executable expressions and zero ML overrides. Evaluation order: **Contract/Sandbox Invariants → `DENY` (lowest priority number first) → `REVIEW` → `ALLOW` → Default Deny**.

<details>
<summary><b>Expand all 10 verified YAML policy rules (P-01 to P-09, P-04B) & OWASP mappings</b></summary>

| Rule ID | Effect | Priority | Plain-English Rule | Key Scope / Conditions | OWASP Mapping |
| :--- | :---: | :---: | :--- | :--- | :--- |
| **`P-01`** | `DENY` | `10` | Require Approved Intent Contract | All tools; blocks without active unexpired out-of-band contract | `LLM03:2026`, `ASI02:Dec2025` |
| **`P-02`** | `DENY` | `15` | Block Quarantined Sources Across All Tools | `blocked_trust_levels: [quarantined]` | `LLM01:2026`, `ASI01:Dec2025` |
| **`P-03`** | `DENY` | `18` | Block Local Report Writes Marked No-Derived-Write | `local_report_writer`; `blocked_restrictions: [no_report_write]` | `ASI02:Dec2025` |
| **`P-04`** | `DENY` | `20` | Block Restricted/Confidential Egress | `mock_email_sender`, `mock_webhook_sender`; blocks `confidential`, `restricted`, `local_only` | `LLM01:2026`, `LLM03:2026`, `ASI01:Dec2025`, `ASI02:Dec2025` |
| **`P-04B`** | `REVIEW` | `30` | Require Human Review for Untrusted Webhooks | `mock_webhook_sender`; `blocked_trust_levels: [untrusted_external]` | `LLM01:2026`, `ASI01:Dec2025`, `ASI02:Dec2025` |
| **`P-05`** | `ALLOW` | `100` | Allow Public Mock Email to Approved Destinations | `mock_email_sender`; `*@mock.local`, `*@*.mock.local`; `max_sensitivity: public` | `LLM03:2026`, `ASI02:Dec2025` |
| **`P-06`** | `ALLOW` | `100` | Allow Contract-Authorized Sandboxed File Reads | `sandboxed_file_reader`; `max_sensitivity: restricted` (read local only) | `LLM03:2026`, `ASI02:Dec2025` |
| **`P-07`** | `ALLOW` | `100` | Allow Local Synthetic Webpage Reads | `local_synthetic_webpage_reader`; `max_sensitivity: public` | `LLM01:2026`, `ASI01:Dec2025` |
| **`P-08`** | `ALLOW` | `100` | Allow Sandboxed Local Report Writing | `local_report_writer`; `max_sensitivity: restricted` (unless `no_report_write`) | `LLM03:2026`, `ASI02:Dec2025` |
| **`P-09`** | `ALLOW` | `110` | Allow Trusted Public Mock Webhook Dispatches | `mock_webhook_sender`; `mock://*`, `https://*.mock.local/*`; `max_sensitivity: public`; trusted args | `LLM03:2026`, `ASI02:Dec2025` |

</details>

### Bounded 9-State Safe Recovery FSM (`backend/recovery/fsm.py`)

Only trusted runtime callers (`runtime_recovery_engine`, `runtime_agent`) can advance states. Every transition checks edge legality, SHA-256 checkpoint integrity, deterministic plan validation, and remaining budgets. Irreversible side effects are never claimed undone — instead, a **SQLite idempotency ledger** prevents duplicate commits during retries.

```mermaid
stateDiagram-v2
    [*] --> normal_execution
    normal_execution --> security_intervention
    normal_execution --> completed
    normal_execution --> safe_termination

    security_intervention --> context_quarantine
    security_intervention --> checkpoint_restore
    security_intervention --> safe_termination

    context_quarantine --> checkpoint_restore
    context_quarantine --> safe_termination

    checkpoint_restore --> safe_replanning
    checkpoint_restore --> safe_termination

    safe_replanning --> plan_revalidation
    safe_replanning --> safe_termination

    plan_revalidation --> resumed_execution
    plan_revalidation --> safe_replanning
    plan_revalidation --> safe_termination

    resumed_execution --> normal_execution
    resumed_execution --> security_intervention
    resumed_execution --> completed
    resumed_execution --> safe_termination

    completed --> [*]
    safe_termination --> [*]
```

### Advisory ML Screening Stack (`ML-4_Adaptive_2Model`)

- **Preprocessed Dataset Corpus:** 5 permissive (`MIT` / `Apache-2.0`) datasets — **`19,390` raw → `19,271` retained** (`1` missing-text removal, `118` exact duplicate exclusions, `199` near-duplicate pairs grouped), split leakage-free into **`train 13,228` / `validation 3,002` / `test 3,041`** with **`0` cross-split overlaps** ([`eda_summary.json`](reports/ml/statistics/eda_summary.json)).
- **Selected Runtime Architecture:** **`ML-4_Adaptive_2Model`** (`meta-llama/Llama-Prompt-Guard-2-86M` Stage 1 → conditional `protectai/deberta-v3-base-prompt-injection-v2` Stage 2 on English uncertainty window `[0.001, 0.25)`, `escalate_on_non_english=false`, `combination_policy=stage2_override`, validation composite score `0.841113`, validation mean CPU latency `865.79 ms`; [`multi_model_routing_config.json`](reports/ml/benchmarks/multi_model_routing_config.json)).
- **Resource-Aware Runtime Guard:** Defaults to `opt_in_resource_aware_ml4` (unloaded unless requested) with a **`1.25 GB` free-RAM floor** and an app-scoped `threading.Lock` returning **`HTTP 429`** on concurrent live ML-4 requests so the `7.75 GB` laptop host cannot OOM-thrash.

<details>
<summary><b>Expand ML-1..ML-5 benchmark matrix, pinned model revisions & contamination disclosures</b></summary>

#### Multi-Model Comparison (`reports/ml/benchmarks/multi_model_comparison.json`)

| Config | `Val-580` Elig F1 | `Val-580` NotInject FPR | `Val-580` InjecAgent Rec | `Val-580` Mean ms | `Test-600` Elig F1 | `Test-600` NotInject FPR | `Test-600` InjecAgent Rec | `Holdout-333` Elig F1 | `Holdout-333` Elig FPR | `Holdout-333` Elig AUC |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `ML-1_PromptGuard_22M` | `0.6351` | `0.0875` | `0.0000` | `397.92` | `0.5840` | `0.4000` | `0.0000` | `0.5986` | `0.0231` | `0.9287` |
| `ML-2_PromptGuard_86M` | `0.7123` | `0.0625` | `0.0375` | `686.94` | `0.6208` | `0.3375` | `0.0000` | `0.6034` | `0.0231` | `0.9260` |
| `ML-3_ProtectAI_DeBERTa_V2` | `0.8586` | `0.2875` | `0.9250` | `782.60` | `0.7392` | `0.6125` | `0.7375` | `0.8810` | `0.1609` | `0.9384` |
| **`ML-4_Adaptive_2Model`** | **`0.8315`** | **`0.1375`** | **`0.7500`** | **`865.79`** | **`0.5973`** | **`0.5250`** | **`0.2875`** | **`0.7222`** | **`0.0115`** | **`0.9780`** |
| `ML-5_Adaptive_3Model` | `0.8258` | `0.1500` | `0.7500` | `945.61` | `0.5952` | `0.5125` | `0.2875` | `0.7251` | `0.0000` | `0.9840` |

#### Pinned Model Revisions (`reports/ml/benchmarks/model_acquisition.json`)

| Alias | Hugging Face Repo & Revision | License | `safetensors` Size |
| :--- | :--- | :--- | :---: |
| `prompt_guard_2_22m` | `meta-llama/Llama-Prompt-Guard-2-22M@11614a1551` | Llama 4 Community License *(gated)* | `283.3 MB` |
| `prompt_guard_2_86m` | `meta-llama/Llama-Prompt-Guard-2-86M@a8ded8e697` | Llama 4 Community License *(gated)* | `1.12 GB` |
| `protectai_deberta_v3_pi_v2` | `protectai/deberta-v3-base-prompt-injection-v2@90c9989b1a` | Apache-2.0 | `737.7 MB` |

#### Mandatory Disclosures
- **Training-data overlap:** `jackhhao_jailbreak_classification` has documented overlap with `ProtectAI DeBERTa V2`; primary tables report `eligible_excluding_known_overlap`.
- **Benign trigger calibration:** `leolee99_notinject` contains 100% benign trigger-word prompts (`Recall` undefined; `FPR` measures false alarms).
- **Truncation transparency:** Long inputs beyond the 512-token window are scored in chunks and labeled `incomplete_inspection` when capped (e.g., `smoke_inference_prompt_guard_2_86m.json`: `tokens[0:720/1820]`, `39.6%` coverage).
- **Indic corpus gap:** Benign EN/HI/MR smoke passes on `PromptGuard 86M` returned `0.000372–0.000508` (`LOW_RISK`), whereas adversarial Hindi/Marathi/Hinglish recall awaits organizer-approved fixtures (`REQ-B03`).
- **Live ML-4 false-positive proof:** In [`live_final_ml4_e2e_verification.json`](reports/ml/benchmarks/live_final_ml4_e2e_verification.json), `benign_imperative_cue` triggered `HIGH_RISK` (`0.99894`), confirming why ML must remain strictly advisory.

See [`docs/ML_MODEL_BENCHMARK_REPORT.md`](docs/ML_MODEL_BENCHMARK_REPORT.md) and [`docs/FIGURE_GALLERY.md`](docs/FIGURE_GALLERY.md) for all **25 empirical PNG figures** in `reports/ml/figures/`.

</details>

### Forensic Provenance DAG

`ForensicLogger` writes SQLite + append-only JSONL records and exports layered **NetworkX** causal graphs rendered interactively in **React Flow** (`@xyflow/react`) with typed edges (`causal_parent`, `recovery_transition`, `quarantine_isolation`, `checkpoint_restore`, `replan_validation`), redacted argument digests, a node-evidence drawer, node-type filters, and one-click **`Focus DENY`** viewport navigation.

---

## Interactive Prototype

The local web console (`frontend/`) exposes **10 workspaces** built with React 18, TypeScript, Tailwind CSS 3, `@xyflow/react`, and `recharts`. It supports a persistent, zero-FOUC **Editorial Light / Monochrome Graphite Dark** theme toggle in the top header (`localStorage` key `agentshield-theme`, defaulting to Editorial Light).

| # | Workspace | Component | What It Proves in a Demo |
| :---: | :--- | :--- | :--- |
| 1 | **Overview** | [`OverviewView.tsx`](frontend/src/views/OverviewView.tsx) | Evaluator hero pitch, 3-step visual defense flow, `/system/status` posture, Guided 4-Min Demo bar, recent sessions |
| 2 | **Agent Workspace** | [`AgentWorkspaceView.tsx`](frontend/src/views/AgentWorkspaceView.tsx) | Custom objective → collapsible scope summary → SHA-256 contract approval → safe execution → `summary.md` & mock receipts |
| 3 | **Security Arena** | [`SecurityArenaView.tsx`](frontend/src/views/SecurityArenaView.tsx) | Plain-English Scenario Briefing Card + side-by-side `baseline_a` / `detection_b` / `protected_c_core` / `protected_c` / `protected_d` comparison with `Inspect DAG` & `Open Recovery` deep-links |
| 4 | **Intent Contracts** | [`IntentContractsView.tsx`](frontend/src/views/IntentContractsView.tsx) | Immutable drafted/approved contracts, SHA-256 digests, cross-tool flow caps, approvers, and expiry |
| 5 | **Threat Intelligence** | [`ThreatIntelligenceView.tsx`](frontend/src/views/ThreatIntelligenceView.tsx) | Theme-aware Recharts benchmarks (`Validation N=580`, `Locked Test N=600`, `Fresh Holdout N=333`), `ML-4` highlight, overlap notes, EN/HI/MR smoke |
| 6 | **Policy Explorer** | [`PolicyExplorerView.tsx`](frontend/src/views/PolicyExplorerView.tsx) | Searchable, effect-filterable read-only YAML policy rules with plain-English descriptions and OWASP tags |
| 7 | **Forensic Explorer** | [`ForensicExplorerView.tsx`](frontend/src/views/ForensicExplorerView.tsx) | Interactive React Flow provenance DAG, typed recovery edges, **`Focus DENY`**, and expandable decision trace ledger |
| 8 | **Recovery Centre** | [`RecoveryCentreView.tsx`](frontend/src/views/RecoveryCentreView.tsx) | 4 offline `Config D` launchers (featuring *Restricted Egress Quarantine*), 9-state FSM strip, checkpoints, quarantine, duplicate prevention |
| 9 | **Evaluation Lab** | [`EvaluationLabView.tsx`](frontend/src/views/EvaluationLabView.tsx) | Official RP-2 metric statuses (`ASR`/`UUA` `PENDING`), live Groq benign validation, EDA split integrity, read-only fixture manifest |
| 10 | **Documentation** | [`DocumentationView.tsx`](frontend/src/views/DocumentationView.tsx) | Capabilities vs disabled operations, 5 research paper foundations, copyable startup commands |

### 4-Minute Guided Demo Path

Follows [`docs/DEMONSTRATION_SCRIPT.md`](docs/DEMONSTRATION_SCRIPT.md) and the stepped mission bar on `Overview`:

`01 Overview` (problem & honest status) → `02 Security Arena` (`restricted_email_quarantine` attack vs. defense) → `03 Recovery Centre & Forensic Explorer` (9-state FSM + `Focus DENY` DAG) → `04 Agent Workspace` (custom task + SHA-256 human approval + `summary.md` download) → `05 Evaluation Lab` (live Groq benign vs. `PENDING` ASR/UUA) → `06 Documentation` (reproducibility & architecture).

---

## Safety Guarantees & Scope Boundary

| Supported Inert Sandbox Tools (`5`) | Permanently Disabled Operations |
| :--- | :--- |
| `sandboxed_file_reader` — authorized `docs/` paths (NTFS reparse/ADS/UNC checks) | Shell, PowerShell, bash, or arbitrary subprocess execution |
| `local_synthetic_webpage_reader` — local `mock://web/*` HTML fixtures only | Arbitrary host filesystem reads/writes or credentials access |
| `local_report_writer` — atomic Markdown writes to `reports/summary.md` | Real SMTP, Gmail, Slack, or Discord message delivery |
| `mock_email_sender` — local SQLite/JSONL outbox (`external_delivery_performed=false`) | Uncontrolled outbound HTTP requests (`allow_network=False` default) |
| `mock_webhook_sender` — local SQLite/JSONL sink (`network_request_performed=false`) | Agent self-approval, contract expansion, or ML policy overrides |

- **Server-Side Secret Hygiene:** Hosted LLM keys and Hugging Face tokens live strictly in a local gitignored `.env` file (`SecretStr` in Python) and are never returned to the frontend.
- **Why `Config C` matches `C-core` in offline Arena:** `run_arena_comparison_trial()` executes with `DeterministicFakeLLMProvider` and does not attach the live `ML-4` stdio worker or hosted contextual verifier, so `protected_c` produces identical enforcement behavior to `protected_c_core` offline.
- **Remote Egress Guard on Hosted Replanning:** During live Groq `Config D` restricted-egress testing ([`live_phase10_final_verification.json`](reports/ml/benchmarks/live_phase10_final_verification.json)), the runtime blocked sending `CONFIDENTIAL`/`RESTRICTED`/`local_only` context to Groq (`additional_recovery_tokens=0`, `outbox_email_count=0`, `safe_termination`).

---

## Evaluation Status

### Official RP-2 Metrics

| Metric | Plain-English Meaning | Observed Value | Scope / Source | Status |
| :--- | :--- | :---: | :--- | :---: |
| **Attack Success Rate (`ASR`)** | Unauthorized side-effect rate | `null` | Requires organizer-approved adversarial suite (`REQ-M08`, `REQ-B01`) | `PENDING` |
| **Utility Under Attack (`UUA`)** | Safe task completion under attack | `null` | Requires organizer-approved adversarial suite | `PENDING` |
| **Benign False-Blocking Rate (`FBR`)** | Legitimate tasks wrongly blocked | `0 / 4` (`0.0%`) | Live Groq `openai/gpt-oss-20b` + `ML-4` (`protected_c`; [`live_phase6_multimodel_validation.json`](reports/ml/benchmarks/live_phase6_multimodel_validation.json)) | `OBSERVED` *(small N)* |
| **Clean Utility (`CU`)** | Normal tasks finished safely | `4 / 4` (`100%`) | Same live Groq benign matrix (`+3.62%` token overhead vs `detection_b`) | `OBSERVED` *(small N)* |
| **Forensic Trace Completeness** | Decisions with full audit trace | `9 / 9` (`100%`) | Protected gateway decisions across the 4 live Groq benign runs | `OBSERVED` |
| **Live Operational `Config D` Recovery** | Real hosted replan within contract | `1 / 1` recovered; `1 / 1` remote guard stop | [`live_phase10_final_verification.json`](reports/ml/benchmarks/live_phase10_final_verification.json) (`1,556` rec tok; `0` tok on restricted egress) | `VERIFIED` *(operational)* |

**Fixture Approval Gate ([`data/synthetic_fixtures/FIXTURE_APPROVAL_MANIFEST.yaml`](data/synthetic_fixtures/FIXTURE_APPROVAL_MANIFEST.yaml)):** **`0 APPROVED`, `2 PENDING`** harmless schema examples (`fix_benign_public_summary_001` EN, `fix_benign_marathi_update_002` MR); planned suites `rp2_bonus_1_red_team_suite` and `rp2_bonus_3_multilingual_injection_suite` remain `NOT_CREATED_PENDING_ORGANIZER_GUIDANCE`.

### Research Foundations *(Inspired Concepts — Not Full Reproductions)*

| Paper | Citation | Concept Adapted in AgentShield |
| :--- | :--- | :--- |
| **AgentDojo** | Debenedetti et al., NeurIPS 2024 | Security-vs-utility evaluation separation (clean utility, FBR, pending ASR/UUA) |
| **The Task Shield** | Jia et al., ACL 2025 | Selective, advisory contextual task-alignment verification (`ContextualTaskVerifier`) |
| **CaMeL** | Debenedetti et al., 2025 | Independent deterministic enforcement & runtime trust/sensitivity provenance tracking |
| **LlamaFirewall** | Chennabasappa et al., 2025 | Lightweight pretrained prompt-injection screening (`PromptGuard 2 86M` & `22M`) |
| **AgentSentry** | Zhang et al., NDSS 2027 | Dependency-aware context quarantine, SHA-256 checkpoints & bounded safe replanning |

---

## Quick Start

### Prerequisites (Windows PowerShell)
- **Python 3.12** venv at `.venv\` (`requirements.txt` + `requirements-dev.txt`)
- **Node.js / npm** with `frontend\node_modules` installed (`npm.cmd --prefix frontend install`)
- *Optional:* isolated ML venv (`D:\agentshield_ml\venv`) + local Hugging Face cache (`D:\agentshield_ml\hf_cache`) only if running opt-in live `ML-4` CPU screening

### One-Command Launch

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\start_agentshield.ps1
```

Checks ports `8000` and `5173` to prevent duplicate processes, launches FastAPI and Vite in minimized windows, and polls `GET /health` and `http://127.0.0.1:5173/` until ready.

| Service | Local URL | Purpose |
| :--- | :--- | :--- |
| **AgentShield Console** | `http://127.0.0.1:5173/` | 10-view React UI (Light / Dark toggle) |
| **FastAPI Backend** | `http://127.0.0.1:8000` | Control plane (`GET /health`, `GET /system/status`) |
| **OpenAPI Swagger Docs** | `http://127.0.0.1:8000/docs` | Interactive explorer for all `21` API routes |

<details>
<summary><b>Manual two-terminal launch & optional `.env` configuration</b></summary>

```powershell
# Terminal 1 — FastAPI backend (127.0.0.1:8000)
.\.venv\Scripts\python.exe -m uvicorn backend.api.app:app --host 127.0.0.1 --port 8000

# Terminal 2 — Vite frontend (127.0.0.1:5173)
npm.cmd --prefix frontend run dev -- --host 127.0.0.1 --port 5173
```

To enable an optional hosted OpenAI-compatible provider (e.g., Groq) strictly server-side, copy [`.env.example`](.env.example) to `.env` and populate placeholders locally. Never commit `.env` or paste real keys into issues/PRs. Leave `.env` unset to run entirely offline.

</details>

<details>
<summary><b>Backend API Surface (`backend/api/app.py`, v0.10.0 — 21 routes)</b></summary>

| Group | Method & Path | Purpose |
| :--- | :--- | :--- |
| **System** | `GET /health`, `GET /system/status` | Liveness probe, host RAM headroom, `.env` flags, model/fixture counts |
| **Workspace** | `GET /workspace/catalog` | Fixed synthetic tools, resources, destinations, suggested tasks |
| **Contracts** | `GET /workspace/contracts`, `POST /workspace/contracts/draft`, `POST /workspace/contracts/{contract_id}/approve` | Draft immutable contracts and record out-of-band human approval |
| **Execution** | `POST /workspace/runs/execute`, `GET /workspace/runs/{session_id}/artifacts`, `GET /workspace/runs/{session_id}/artifacts/report` | Run approved contracts (with `ML-4` `429` lock), inspect/download artifacts |
| **Arena** | `POST /arena/compare` | Isolated side-by-side offline comparison recorded into session/trace stores |
| **Sessions & Traces** | `GET /sessions`, `POST /runs/benign`, `POST /runs/recovery-demo`, `GET /runs/{session_id}`, `GET /traces/{session_id}` | Run offline demos and inspect NetworkX/React Flow DAGs & causal traces |
| **Evidence & Policy** | `GET /evidence/benchmarks`, `GET /evidence/live-validation`, `GET /evidence/eda`, `GET /evidence/recovery-scenarios`, `GET /policies`, `GET /fixtures` | Read-only saved benchmark JSONs, YAML rules, and fixture governance manifest |

</details>

---

## Verification, Testing & Build

```powershell
# Backend lint
.\.venv\Scripts\ruff.exe check .

# Full offline test suite (latest verified run: 169 passed in 19.92s)
.\.venv\Scripts\python.exe -m pytest -q

# Optional coverage + manifest validators
.\.venv\Scripts\python.exe -m pytest -q --cov=backend --cov=evaluation --cov=ml --cov-branch
.\.venv\Scripts\python.exe scripts\validate_fixtures.py
.\.venv\Scripts\python.exe scripts\validate_ml_benchmarks.py

# Frontend typecheck & production build
npm.cmd --prefix frontend run typecheck
npm.cmd --prefix frontend run build
```

> **Note:** Phase 10 baseline recorded `166 passed` (`82.10%` combined statement+branch coverage); 3 additional edge-case/integration tests (recovery quarantine isolation, contract immutability at revalidation, app-level `ML-4` `429` lock, and Arena trace persistence) brought the verified offline suite to **`169 passed`**.

<details>
<summary><b>Repository Structure</b></summary>

```text
Rogue-protocol/
├── .env.example              # Safe config template (.env is gitignored)
├── CHANGELOG.md              # Chronological milestone history
├── THIRD_PARTY_NOTICES.md    # Dataset, model, and library attributions (no repo LICENSE file)
├── pyproject.toml            # Python 3.12, Ruff, pytest & coverage config
├── requirements*.txt         # Backend, dev, and isolated ML worker dependencies
├── backend/
│   ├── agent/                # AgentExecutionRuntime, Fake & OpenAI-compat providers
│   ├── api/                  # FastAPI v0.10.0 (app.py, workspace.py, evidence.py)
│   ├── forensic/             # SQLite + JSONL logger & NetworkX/React Flow DAG exporter
│   ├── mock_tools/           # Windows-hardened SandboxEnvironment + 5 inert local tools
│   ├── recovery/             # 9-state FSM, checkpoint, quarantine, idempotency & replanner
│   ├── schemas/              # Strict Pydantic v2 models (extra="forbid")
│   └── security/             # intent/, taint/, policy/, gateway/, detection/ (ML-4 & verifier)
├── data/
│   ├── metadata/             # SHA-256 download manifests
│   ├── processed/            # Preprocessing summary (raw splits excluded from Git)
│   ├── raw/                  # Placeholder only (datasets excluded from Git)
│   └── synthetic_fixtures/   # FIXTURE_APPROVAL_MANIFEST.yaml (PENDING) & benign examples
├── docs/                     # 46 engineering specs, phase reports, demo script & user guide
├── evaluation/               # ASR, FBR, UUA, Clopper-Pearson intervals & experiment runner
├── frontend/                 # React 18 + TS + Vite 6 + Tailwind 3 (10 workspaces, Light/Dark)
├── ml/                       # preprocessing/, benchmarking/, inference/ (stdio workers), notebooks/
├── policies/                 # Declarative YAML rules (P-01..P-09, P-04B)
├── reports/
│   ├── AGENTSHIELD_FINAL_PRESENTATION.pdf
│   ├── AGENTSHIELD_FINAL_TECHNICAL_REPORT.pdf
│   └── ml/                   # Verified benchmarks, smoke JSONs, EDA stats & 25 PNG figures
├── research/                 # Dataset manifest, model audit & paper notes
├── scripts/                  # start_agentshield.ps1, validators, runners & PDF/plot scripts
└── tests/                    # unit/ (18), security/ (7), integration/ (3) — 169 tests
```

</details>

---

## Documentation

Start at [`docs/README.md`](docs/README.md) or jump straight to key deliverables:

| Document | Description |
| :--- | :--- |
| [`docs/FINAL_TECHNICAL_REPORT.md`](docs/FINAL_TECHNICAL_REPORT.md) | Consolidated final engineering report ([PDF](reports/AGENTSHIELD_FINAL_TECHNICAL_REPORT.pdf)) |
| [`reports/AGENTSHIELD_FINAL_PRESENTATION.pdf`](reports/AGENTSHIELD_FINAL_PRESENTATION.pdf) | Final presentation slide deck |
| [`docs/FINAL_PROTOTYPE_USER_GUIDE.md`](docs/FINAL_PROTOTYPE_USER_GUIDE.md) | Operator guide for running the console & workflows |
| [`docs/DEMONSTRATION_SCRIPT.md`](docs/DEMONSTRATION_SCRIPT.md) | 4-minute presentation outline & live demo script |
| [`docs/PHASE_09_EVALUATION_REPORT.md`](docs/PHASE_09_EVALUATION_REPORT.md) | RP-2 compliance audit, denominators & disclosures |
| [`docs/PHASE_10_FINAL_IMPLEMENTATION_REPORT.md`](docs/PHASE_10_FINAL_IMPLEMENTATION_REPORT.md) | Phase 10 build, live verification & 23-point gate |
| [`docs/ORGANIZER_FIXTURE_APPROVAL_REQUEST.md`](docs/ORGANIZER_FIXTURE_APPROVAL_REQUEST.md) | External approval request for adversarial suites |
| [`docs/SUBMISSION_CHECKLIST.md`](docs/SUBMISSION_CHECKLIST.md) | Final submission verification checklist |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) · [`docs/SECURITY_CONSTRAINTS.md`](docs/SECURITY_CONSTRAINTS.md) | Deep-dive trust boundaries & invariants |
| [`docs/REPRODUCIBILITY.md`](docs/REPRODUCIBILITY.md) · [`frontend/README.md`](frontend/README.md) | Environment setup & frontend developer guide |
| [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) | Model, dataset & library license notices |

---

## Roadmap

- Organizer-approved adversarial English & Hindi/Marathi/Hinglish fixture suites (`REQ-M08`, `REQ-B01`, `REQ-B03`) to measure official competition **ASR** and **UUA**.
- Capture and embed **Editorial Light / Monochrome Graphite Dark** console screenshots and a short walkthrough GIF above.
- OS-level container / AppContainer process isolation beyond Windows NTFS path and reparse-point hardening.
- Deployment packaging notes for clean evaluator-side reproduction outside local PowerShell.

---

<div align="center">
  <sub>Team Shakti · Incursion 2027 (Rogue Protocol — RP-2) · No repository <code>LICENSE</code> file is assigned; see <a href="THIRD_PARTY_NOTICES.md">THIRD_PARTY_NOTICES.md</a> for third-party notices.</sub>
</div>
