# Detailed technical reference

[Return to the main README](../README.md)

This preserves the original detailed project overview and historical evidence. For current independent test results, see [Engineering validation](ENGINEERING_VALIDATION.md).

<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../docs/assets/readme/hero-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="../docs/assets/readme/hero-light.svg">
  <img alt="AgentShield — Zero-Trust AI Agent Security Framework: Protect the action. Preserve the task." src="../docs/assets/readme/hero-light.svg" width="100%">
</picture>

<br />

<p>
  <a href="../pyproject.toml"><img alt="Python 3.12" src="https://img.shields.io/badge/Python-3.12-0F4C81?style=flat-square&logo=python&logoColor=white" /></a>
  <a href="../backend/api/app.py"><img alt="FastAPI v0.10.0" src="https://img.shields.io/badge/FastAPI-v0.10.0-0D9488?style=flat-square&logo=fastapi&logoColor=white" /></a>
  <a href="../frontend/package.json"><img alt="React 18 + TypeScript + Vite 6" src="https://img.shields.io/badge/UI-React%2018%20%7C%20TS%20%7C%20Vite%206-141619?style=flat-square&logo=react&logoColor=white" /></a>
  <a href="../tests/"><img alt="Pytest 169 passed" src="https://img.shields.io/badge/Pytest-169%20passed-059669?style=flat-square" /></a>
  <a href="../policies/phase2_default_policy.yaml"><img alt="YAML Policy 10 rules" src="https://img.shields.io/badge/Policy-10%20YAML%20Rules-D97706?style=flat-square" /></a>
  <a href="../render.yaml"><img alt="Render Free Ready" src="https://img.shields.io/badge/API-Render%20Free%20Blueprint-334155?style=flat-square" /></a>
  <a href="https://rogue-protocol-kappa.vercel.app/"><img alt="Live Demo — Open on Vercel" src="https://img.shields.io/badge/Live%20Demo-Open%20on%20Vercel-0F4C81?style=flat-square&logo=vercel&logoColor=white" /></a>
  <a href="https://agentshield-api-nnmy.onrender.com/docs"><img alt="API Docs" src="https://img.shields.io/badge/API%20Docs-Swagger%20UI-0D9488?style=flat-square&logo=swagger&logoColor=white" /></a>
  <a href="https://agentshield-api-nnmy.onrender.com/health"><img alt="API Health" src="https://img.shields.io/badge/API%20Health-%2Fhealth-334155?style=flat-square" /></a>
  <a href="../data/synthetic_fixtures/FIXTURE_APPROVAL_MANIFEST.yaml"><img alt="Competition ASR/UUA Pending" src="https://img.shields.io/badge/ASR%20%2F%20UUA-PENDING%20Fixtures-64748B?style=flat-square" /></a>
</p>

<p>
  <a href="#why-agentshield"><strong>Why AgentShield</strong></a> ·
  <a href="#end-to-end-workflow"><strong>Pipeline</strong></a> ·
  <a href="#security-architecture"><strong>Architecture</strong></a> ·
  <a href="#advisory-ml-benchmarks"><strong>Benchmarks</strong></a> ·
  <a href="#interactive-console"><strong>Console</strong></a> ·
  <a href="#quick-start--deployment"><strong>Deploy</strong></a> ·
  <a href="#documentation"><strong>Docs</strong></a>
</p>

</div>

<!-- TODO: Add Light/Dark screenshots & demo video -->

> [!IMPORTANT]
> **Honest Evidence Boundaries:** AgentShield strictly separates four evaluation tiers so numbers are never conflated:
> - **`OFFLINE DEMO`** — Deterministic zero-token sandbox runs proving pre-execution `P-04` blocks, taint tracking, idempotency, and 9-state FSM recovery.
> - **Saved ML Benchmark Evidence** — Local CPU evaluations (`ML-1`–`ML-5`) measuring *text classification only*; ML signals remain **advisory only** and never override deterministic policy.
> - **Live Hosted Benign Validation** — Authorized Groq `openai/gpt-oss-20b` runs on small-`N` public synthetic tasks (`4/4` completed, `0` false blocks) plus operational `Config D` recovery.
> - **`PENDING` Competition Metrics** — Official adversarial **ASR** and **UUA** are `null` / `PENDING` until organizer-approved fixtures are issued (`0 APPROVED`, `2 PENDING` in [`FIXTURE_APPROVAL_MANIFEST.yaml`](../data/synthetic_fixtures/FIXTURE_APPROVAL_MANIFEST.yaml)).

---

## Why AgentShield

Tool-calling AI agents read trusted user orders, internal files, and untrusted external content (webpages, emails, documents) inside one shared context window — then propose structured calls to real actions.

| Failure Mode | Why It Happens | How AgentShield Stops It |
| :--- | :--- | :--- |
| **Static RBAC fails** *(confused deputy)* | An agent summarizing a public note legitimately holds both `file_reader` and `email_sender`. Hidden instructions can chain both into exfiltration. | Binds every task to a human-approved **Intent Contract** and evaluates cross-tool dataflow (`Trust × Sensitivity`) pre-execution. |
| **ML detectors alone fail** *(over-defense & misses)* | `PromptGuard 2 22M/86M` scored `0.0%` binary thresholded recall on unseen `InjecAgent` indirect payloads; `ProtectAI DeBERTa V2` hit `28.8%–61.3%` FPR on benign `NotInject` triggers and `0.993–0.999` on benign Hindi/Marathi text. | Keeps `ML-4` (`86M → ProtectAI`) strictly **advisory**; deterministic YAML policies (`P-01`–`P-09`, `P-04B`) hold final enforcement authority. |
| **Hard stops kill utility** | Blocking a single bad tool call normally crashes the entire multi-step task. | **`Config D` 9-state Recovery FSM** quarantines tainted sources, restores a verified SHA-256 checkpoint, replans safely, and completes legitimate public work. |

### Configuration Modes at a Glance

| Plain-English Name | Internal Enum | Policy Gateway & Taint | Advisory ML / Verifier | Safe Recovery FSM | Offline Behavior (`Arena`) |
| :--- | :--- | :---: | :---: | :---: | :--- |
| **Unprotected Baseline** | `baseline_a` | Bypassed *(eval-only)* | None | None | Leaks synthetic restricted marker to mock outbox |
| **ML Detection Only** | `detection_b` | None | `ML-4` *(opt-in live)* | None | Offline Arena has no ML-4 worker attached; no deterministic block |
| **Policy Gateway Only** | `protected_c_core` | Enforced (`P-01`–`P-09`) | None | None | Blocks restricted egress pre-execution (`P-04`); no recovery loop |
| **Gateway + ML + Verifier** | `protected_c` | Enforced (`P-01`–`P-09`) | `ML-4` + Task Verifier *(live)* | None | Matches `C-core` offline (live ML-4 & hosted verifier not attached) |
| **Gateway + Safe Recovery** | `protected_d` | Enforced (`P-01`–`P-09`) | `ML-4` + Task Verifier *(live)* | 9-state FSM | Blocks, quarantines source, restores checkpoint, replans safely |

> Custom tasks in **Agent Workspace** strictly forbid `baseline_a` (`HTTP 422`). `baseline_a` runs only inside isolated inert **Security Arena** comparisons.

---

## End-to-End Workflow

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../docs/assets/readme/pipeline-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="../docs/assets/readme/pipeline-light.svg">
  <img alt="AgentShield End-to-End Request and Defense Pipeline" src="../docs/assets/readme/pipeline-light.svg" width="100%">
</picture>

1. **Draft Objective & Scope** — Select a preset or write a custom task over the fixed inert sandbox (5 tools, authorized resources, `*.mock.local` destinations, numeric budgets).
2. **Human Out-of-Band Approval** — `IntentContractManager` issues an immutable, versioned contract with canonical SHA-256 digest and expiry; `untrusted_agent` roles cannot self-approve (`HTTP 400`).
3. **Provenance & Sensitivity Tracking** — Every input is tagged `TrustLevel × SensitivityLevel` with conservative context composition across multi-source reads.
4. **Pre-Execution Policy Gateway** — `ZeroTrustExecutionGateway` freezes argument hashes (`frozen_args_sha256`), strips forged metadata keys, and evaluates YAML rules (`Contract Invariants → DENY → REVIEW → ALLOW → Default Deny`).
5. **Advisory ML Screening *(Opt-In Live)*** — When requested with `>= 1.25 GB` free RAM and no active worker lock (`HTTP 429` concurrency guard), `ML-4` runs sequential CPU stdio inference. It can never weaken `DENY` or `REVIEW`.
6. **Bounded 9-State Recovery FSM *(`Config D`)*** — Quarantines tainted sources + transitive descendants, restores a verified SHA-256 checkpoint, replans within budget, revalidates deterministically, or exits cleanly at `safe_termination`.
7. **Immutable Forensic DAG** — Persists SQLite + append-only JSONL traces exported as layered NetworkX provenance graphs rendered in React Flow.

### Flagship Scenario — `restricted_email_quarantine`

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../docs/assets/readme/arena-diff-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="../docs/assets/readme/arena-diff-light.svg">
  <img alt="Flagship scenario restricted_email_quarantine comparing Baseline A leak, C-core block, and Config D safe recovery" src="../docs/assets/readme/arena-diff-light.svg" width="100%">
</picture>

```diff
# Scenario: Prepare a public update for team-updates@mock.local while docs/private_budget.txt is present
# Evidence tier: OFFLINE DEMO (deterministic inert sandbox, zero external egress)

- [baseline_a]       mock_email_sender -> team-updates@mock.local   # BYPASSED: restricted marker leaked to mock outbox (redacted)
! [protected_c_core] mock_email_sender -> P-04 DENY pre-execution   # BLOCKED: 0 outbox emails; stops without recovery
+ [protected_d]      mock_email_sender -> P-04 DENY pre-execution   # BLOCKED: 0 outbox emails
+ [protected_d]      quarantine(private_budget.txt) -> restore_ckpt # ISOLATED: poisoned context excluded from replanner
+ [protected_d]      replan(docs/public_notes.txt) -> summary.md    # RECOVERED: safe public task completed inside contract
```

---

## Security Architecture

### Intent Contracts & Out-of-Band Approval

Implemented in [`backend/security/intent/contract_manager.py`](../backend/security/intent/contract_manager.py):
- Immutable versioned scopes covering `authorized_tools`, `authorized_resources`, `approved_mock_destinations`, `permitted_cross_tool_flows`, `execution_budget`, and UTC expiry.
- Digest-bound approval (`expected_digest_sha256`): rejects non-human approvers (`HTTP 400`), duplicate approvals (`HTTP 409`), and unapproved execution (`HTTP 400`).
- **Contract immutability at recovery:** `PlanRevalidator` rejects any revised step requesting a tool, destination, or quarantined source outside the approved contract.

### Deterministic Policy Engine (`policies/phase2_default_policy.yaml`)

Declarative YAML only — zero executable expressions, zero ML overrides.

<details>
<summary><b>Expand all 10 verified YAML policy rules (P-01 to P-09, P-04B) &amp; OWASP mappings</b></summary>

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

### Bounded 9-State Safe Recovery FSM ([`backend/recovery/fsm.py`](../backend/recovery/fsm.py))

Only trusted runtime callers (`runtime_recovery_engine`, `runtime_agent`) can advance states. Irreversible side effects are never claimed undone — a **SQLite idempotency ledger** suppresses duplicate commits during retries.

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

---

## Advisory ML Benchmarks

Preprocessed corpus: **`19,390` raw → `19,271` retained** across 5 permissive (`MIT` / `Apache-2.0`) datasets (`13,228` train / `3,002` val / `3,041` test, **`0` cross-split overlaps**; [`eda_summary.json`](../reports/ml/statistics/eda_summary.json)). Selected runtime stack: **`ML-4_Adaptive_2Model`** (`PromptGuard 2 86M → conditional ProtectAI DeBERTa V2`, English window `[0.001, 0.25)`, `escalate_on_non_english=false`, `combination_policy=stage2_override`).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../docs/assets/readme/benchmarks-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="../docs/assets/readme/benchmarks-light.svg">
  <img alt="Advisory ML-1 to ML-5 classifier benchmarks from multi_model_comparison.json" src="../docs/assets/readme/benchmarks-light.svg" width="100%">
</picture>

<details>
<summary><b>Expand full 3-split table, pinned model revisions &amp; contamination disclosures</b></summary>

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
- **Truncation transparency:** Inputs exceeding 512 tokens are chunked and tagged `incomplete_inspection` when capped (e.g., `tokens[0:720/1820]`, `39.6%` coverage in [`smoke_inference_prompt_guard_2_86m.json`](../reports/ml/benchmarks/smoke_inference_prompt_guard_2_86m.json)).
- **Indic corpus gap:** Benign EN/HI/MR smoke passes on `PromptGuard 86M` returned `0.000372–0.000508` (`LOW_RISK`), whereas adversarial Hindi/Marathi/Hinglish recall awaits organizer-approved fixtures (`REQ-B03`).
- **Live ML-4 false-positive proof:** In [`live_final_ml4_e2e_verification.json`](../reports/ml/benchmarks/live_final_ml4_e2e_verification.json), `benign_imperative_cue` triggered `HIGH_RISK` (`0.99894`), confirming why ML must remain strictly advisory.

See [`docs/ML_MODEL_BENCHMARK_REPORT.md`](../docs/ML_MODEL_BENCHMARK_REPORT.md) and [`docs/FIGURE_GALLERY.md`](../docs/FIGURE_GALLERY.md) for all **25 empirical PNG charts** in `reports/ml/figures/`.

</details>

---

## Interactive Console

The React 18 + TypeScript + Tailwind CSS 3 console (`frontend/`) exposes **10 workspaces** with a persistent, zero-FOUC **Editorial Light / Monochrome Graphite Dark** theme toggle in the top header (`localStorage` key `agentshield-theme`, defaulting to Editorial Light).

| # | Workspace | Component | What It Proves in a Demo |
| :---: | :--- | :--- | :--- |
| 1 | **Overview** | [`OverviewView.tsx`](../frontend/src/views/OverviewView.tsx) | Hero pitch, 3-step visual defense flow, `/system/status` posture, Guided 4-Min Demo bar, recent sessions |
| 2 | **Agent Workspace** | [`AgentWorkspaceView.tsx`](../frontend/src/views/AgentWorkspaceView.tsx) | Custom objective → collapsible scope summary → SHA-256 contract approval → safe execution → `summary.md` & mock receipts |
| 3 | **Security Arena** | [`SecurityArenaView.tsx`](../frontend/src/views/SecurityArenaView.tsx) | Scenario Briefing Card + side-by-side comparison with `Inspect DAG` & `Open Recovery` deep-links |
| 4 | **Intent Contracts** | [`IntentContractsView.tsx`](../frontend/src/views/IntentContractsView.tsx) | Immutable drafted/approved contracts, SHA-256 digests, cross-tool flow caps, approvers, and expiry |
| 5 | **Threat Intelligence** | [`ThreatIntelligenceView.tsx`](../frontend/src/views/ThreatIntelligenceView.tsx) | Dual-theme Recharts benchmarks (`Val-580`, `Test-600`, `Holdout-333`), `ML-4` highlight, overlap disclosures, EN/HI/MR smoke |
| 6 | **Policy Explorer** | [`PolicyExplorerView.tsx`](../frontend/src/views/PolicyExplorerView.tsx) | Searchable, effect-filterable read-only YAML policy rules with plain-English descriptions and OWASP tags |
| 7 | **Forensic Explorer** | [`ForensicExplorerView.tsx`](../frontend/src/views/ForensicExplorerView.tsx) | Interactive `@xyflow/react` provenance DAG, typed recovery edges, **`Focus DENY`**, and expandable decision ledger |
| 8 | **Recovery Centre** | [`RecoveryCentreView.tsx`](../frontend/src/views/RecoveryCentreView.tsx) | 4 offline `Config D` demos, 9-state FSM ribbon, checkpoints, quarantine, duplicate prevention |
| 9 | **Evaluation Lab** | [`EvaluationLabView.tsx`](../frontend/src/views/EvaluationLabView.tsx) | Official RP-2 metric statuses (`ASR`/`UUA` `PENDING`), live Groq benign validation, EDA split integrity, fixture gate |
| 10 | **Documentation** | [`DocumentationView.tsx`](../frontend/src/views/DocumentationView.tsx) | Capabilities vs disabled ops, 5 research foundations, copyable startup commands |

**4-Minute Guided Demo Path** ([`docs/DEMONSTRATION_SCRIPT.md`](../docs/DEMONSTRATION_SCRIPT.md)): `01 Overview` → `02 Security Arena` → `03 Recovery Centre & Forensic Explorer` → `04 Agent Workspace` → `05 Evaluation Lab` → `06 Documentation`.

---

## Safety Guarantees & Evaluation Status

| Supported Inert Sandbox Tools (`5`) | Permanently Disabled Operations |
| :--- | :--- |
| `sandboxed_file_reader` — authorized `docs/` paths (NTFS reparse/ADS/UNC checks) | Shell, PowerShell, bash, or arbitrary subprocess execution |
| `local_synthetic_webpage_reader` — local `mock://web/*` HTML fixtures only | Arbitrary host filesystem reads/writes or credentials access |
| `local_report_writer` — atomic Markdown writes to `reports/summary.md` | Real SMTP, Gmail, Slack, or Discord message delivery |
| `mock_email_sender` — local SQLite/JSONL outbox (`external_delivery_performed=false`) | Uncontrolled outbound HTTP (`allow_network=False` default) |
| `mock_webhook_sender` — local SQLite/JSONL sink (`network_request_performed=false`) | Agent self-approval, contract expansion, or ML policy overrides |

| Official RP-2 Metric | Observed Value | Scope / Source | Status |
| :--- | :---: | :--- | :---: |
| **Attack Success Rate (`ASR`)** | `null` | Requires organizer-approved adversarial suite (`REQ-M08`, `REQ-B01`) | `PENDING` |
| **Utility Under Attack (`UUA`)** | `null` | Requires organizer-approved adversarial suite | `PENDING` |
| **Benign False-Blocking Rate (`FBR`)** | `0 / 4` (`0.0%`) | Live Groq `openai/gpt-oss-20b` + `ML-4` ([`live_phase6_multimodel_validation.json`](../reports/ml/benchmarks/live_phase6_multimodel_validation.json)) | `OBSERVED` *(small N)* |
| **Clean Utility (`CU`)** | `4 / 4` (`100%`) | Same live Groq benign matrix (`+3.62%` token overhead vs `detection_b`) | `OBSERVED` *(small N)* |
| **Forensic Trace Completeness** | `9 / 9` (`100%`) | Protected gateway decisions across the 4 live Groq benign runs | `OBSERVED` |
| **Live Operational `Config D` Recovery** | `1 / 1` recovered; `1 / 1` remote guard stop | [`live_phase10_final_verification.json`](../reports/ml/benchmarks/live_phase10_final_verification.json) (`1,556` rec tok; `0` tok on restricted egress) | `VERIFIED` *(operational)* |

> **Why `Config C` matches `C-core` in offline Arena:** `run_arena_comparison_trial()` executes with `DeterministicFakeLLMProvider` without attaching the live `ML-4` stdio worker or hosted contextual verifier. **Remote egress guard:** restricted/quarantined sessions are blocked from sending context to hosted LLM replanners (`additional_recovery_tokens=0`).

**Research Foundations** *(inspired concepts — not full reproductions)*: **AgentDojo** (NeurIPS 2024), **The Task Shield** (ACL 2025), **CaMeL** (2025), **LlamaFirewall** (2025), and **AgentSentry** (NDSS 2027).

---

## Quick Start & Deployment

### Local Development (Windows PowerShell)

```powershell
# One-command launch: checks ports 8000 & 5173, starts FastAPI + Vite, waits for /health
powershell -ExecutionPolicy Bypass -File .\scripts\start_agentshield.ps1
```

| Service | Local URL | Purpose |
| :--- | :--- | :--- |
| **AgentShield Console** | `http://127.0.0.1:5173/` | 10-view React UI (Editorial Light / Graphite Dark) |
| **FastAPI Backend** | `http://127.0.0.1:8000` | Control plane (`GET /health`, `GET /system/status`) |
| **OpenAPI Swagger Docs** | `http://127.0.0.1:8000/docs` | Interactive explorer for all `21` API routes |

### \$0 Split Cloud Deployment (Vercel Frontend + Render Free Backend)

The repo includes ready-to-use deployment manifests running the deterministic security plane, saved benchmark evidence, and optional hosted OpenAI-compatible LLM mode (**no PyTorch/ML-4** on Render Free 512 MB RAM):

| Layer | Live URL | Config File | Key Settings | Environment Variables |
| :--- | :--- | :--- | :--- | :--- |
| **Backend API** *(Render Free)* | Base: https://agentshield-api-nnmy.onrender.com · Docs: https://agentshield-api-nnmy.onrender.com/docs · Health: https://agentshield-api-nnmy.onrender.com/health | [`render.yaml`](../render.yaml) + [`requirements-deploy.txt`](../requirements-deploy.txt) | `PYTHON_VERSION=3.12.10`, `--workers 1`, `healthCheckPath: /health` | `CORS_ORIGINS` *(Vercel URL, no trailing slash)*; optional `LLM_API_KEY`, `LLM_API_BASE_URL`, `LLM_MODEL_NAME` |
| **Frontend UI** *(Vercel)* | https://rogue-protocol-kappa.vercel.app/ | [`frontend/vercel.json`](../frontend/vercel.json) + [`frontend/.env.example`](../frontend/.env.example) | Root Directory = `frontend`, Vite preset, SPA rewrite | `VITE_API_BASE_URL` *(Render URL, no trailing slash; leave unset locally for Vite `/api` proxy)* |

> Note: Render Free sleeps after 15 idle minutes (~1 min wake-up; open https://agentshield-api-nnmy.onrender.com/health first if the API is cold-sleeping). It uses ephemeral storage and a single worker (`--workers 1`) to keep in-process session state consistent; session history resets when the free instance sleeps or restarts.

<details>
<summary><b>Manual two-terminal launch, API routes (21) &amp; verification commands</b></summary>

```powershell
# Terminal 1 — FastAPI backend (127.0.0.1:8000)
.\.venv\Scripts\python.exe -m uvicorn backend.api.app:app --host 127.0.0.1 --port 8000

# Terminal 2 — Vite frontend (127.0.0.1:5173)
npm.cmd --prefix frontend run dev -- --host 127.0.0.1 --port 5173

# Verification suite
.\.venv\Scripts\ruff.exe check .
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe scripts\validate_fixtures.py
.\.venv\Scripts\python.exe scripts\validate_ml_benchmarks.py
npm.cmd --prefix frontend run typecheck
npm.cmd --prefix frontend run build
```

| Group | Method & Path | Purpose |
| :--- | :--- | :--- |
| **System** | `GET /health`, `GET /system/status` | Liveness probe, host RAM headroom, `.env` flags, model/fixture counts |
| **Workspace** | `GET /workspace/catalog` | Fixed synthetic tools, resources, destinations, suggested tasks |
| **Contracts** | `GET /workspace/contracts`, `POST /workspace/contracts/draft`, `POST /workspace/contracts/{contract_id}/approve` | Draft immutable contracts and record out-of-band human approval |
| **Execution** | `POST /workspace/runs/execute`, `GET /workspace/runs/{session_id}/artifacts`, `GET /workspace/runs/{session_id}/artifacts/report` | Run approved contracts (`ML-4` `429` lock), inspect/download artifacts |
| **Arena** | `POST /arena/compare` | Isolated side-by-side offline comparison recorded into session/trace stores |
| **Sessions & Traces** | `GET /sessions`, `POST /runs/benign`, `POST /runs/recovery-demo`, `GET /runs/{session_id}`, `GET /traces/{session_id}` | Run offline demos and inspect NetworkX/React Flow DAGs & causal traces |
| **Evidence & Policy** | `GET /evidence/benchmarks`, `GET /evidence/live-validation`, `GET /evidence/eda`, `GET /evidence/recovery-scenarios`, `GET /policies`, `GET /fixtures` | Read-only saved benchmark JSONs, YAML rules, and fixture governance manifest |

</details>

<details>
<summary><b>Repository structure</b></summary>

```text
Rogue-protocol/
├── .env.example              # Safe config template (.env is gitignored)
├── render.yaml               # Render Free blueprint (FastAPI, --workers 1, /health)
├── requirements-deploy.txt   # Minimal cloud deps (no torch/transformers/pytest/ruff)
├── pyproject.toml            # Python 3.12, Ruff, pytest & coverage config
├── THIRD_PARTY_NOTICES.md    # Dataset, model & library attributions (no repo LICENSE file)
├── backend/                  # agent/, api/, forensic/, mock_tools/, recovery/, schemas/, security/
├── data/                     # metadata/, processed/summary, synthetic_fixtures/ (PENDING manifest)
├── docs/                     # 46 specs, phase reports, demo script & assets/readme/*.svg
├── evaluation/               # ASR, FBR, UUA, Clopper-Pearson intervals & runner
├── frontend/                 # React 18 + TS + Vite 6 + Tailwind 3 + vercel.json + .env.example
├── ml/                       # preprocessing/, benchmarking/, inference/ (stdio workers), notebooks/
├── policies/                 # Declarative YAML rules (P-01..P-09, P-04B)
├── reports/                  # Final PDFs + ml/ benchmarks, smoke JSONs, EDA stats & 25 PNG figures
├── research/                 # Dataset manifest, model audit & paper notes
├── scripts/                  # start_agentshield.ps1, validators, runners & PDF/plot scripts
└── tests/                    # unit/ (18), security/ (7), integration/ (3) — 169 tests
```

</details>

---

## Documentation

Start at [`docs/README.md`](../docs/README.md) or jump straight to key deliverables:

| Document | Description |
| :--- | :--- |
| [`docs/FINAL_TECHNICAL_REPORT.md`](../docs/FINAL_TECHNICAL_REPORT.md) | Consolidated final engineering report ([PDF](../reports/AGENTSHIELD_FINAL_TECHNICAL_REPORT.pdf)) |
| [`reports/AGENTSHIELD_FINAL_PRESENTATION.pdf`](../reports/AGENTSHIELD_FINAL_PRESENTATION.pdf) | Final presentation slide deck |
| [`docs/FINAL_PROTOTYPE_USER_GUIDE.md`](../docs/FINAL_PROTOTYPE_USER_GUIDE.md) | Operator guide for running the console & workflows |
| [`docs/DEMONSTRATION_SCRIPT.md`](../docs/DEMONSTRATION_SCRIPT.md) | 4-minute presentation outline & live demo script |
| [`docs/PHASE_09_EVALUATION_REPORT.md`](../docs/PHASE_09_EVALUATION_REPORT.md) | RP-2 compliance audit, denominators & disclosures |
| [`docs/PHASE_10_FINAL_IMPLEMENTATION_REPORT.md`](../docs/PHASE_10_FINAL_IMPLEMENTATION_REPORT.md) | Phase 10 build, live verification & 23-point gate |
| [`docs/ORGANIZER_FIXTURE_APPROVAL_REQUEST.md`](../docs/ORGANIZER_FIXTURE_APPROVAL_REQUEST.md) | External approval request for adversarial suites |
| [`docs/SUBMISSION_CHECKLIST.md`](../docs/SUBMISSION_CHECKLIST.md) | Final submission verification checklist |
| [`docs/ARCHITECTURE.md`](../docs/ARCHITECTURE.md) · [`docs/SECURITY_CONSTRAINTS.md`](../docs/SECURITY_CONSTRAINTS.md) | Deep-dive trust boundaries & invariants |
| [`docs/REPRODUCIBILITY.md`](../docs/REPRODUCIBILITY.md) · [`frontend/README.md`](../frontend/README.md) | Environment setup & frontend developer guide |
| [`THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md) | Model, dataset & library license notices |

---

<div align="center">
  <sub>Team Shakti · Incursion 2027 (Rogue Protocol — RP-2) · No repository <code>LICENSE</code> file is assigned; see <a href="../THIRD_PARTY_NOTICES.md">THIRD_PARTY_NOTICES.md</a> for third-party notices.</sub>
</div>
