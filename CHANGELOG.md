# Changelog

All notable engineering milestones for **AgentShield** (Team Shakti — Incursion 2027, Rogue Protocol RP-2).

## [Unreleased — Combined Phases 7–10 Local Prototype] - 2026-12-15

### Added
- **Phase 10 — Interactive Agent Workspace & Console Redesign (`backend/api/workspace.py`, `frontend/`):**
  - Custom natural-language objective → resource/tool/destination selection → SHA-256 `IntentContract` draft → explicit out-of-band human approval (`approval_channel="ui_confirmation"`, rejecting reserved non-human approvers) → protected execution (`baseline_a` blocked on custom tasks) → real `reports/summary.md` viewing/download and inert mock delivery receipts.
  - Side-by-side Security Arena comparison (`POST /arena/compare`) demonstrating `baseline_a` mock outbox leak vs `protected_c_core`/`protected_c` deterministic block vs `protected_d` safe recovery.
  - System status endpoint (`GET /system/status`) reporting non-secret runtime health, RAM headroom, `.env` configuration booleans, downloaded model count, and fixture governance counts.
  - Warm-charcoal + muted-brass design system (`#111315`, `#191C1F`, `#22262A`, `#34393F`, `#E9EAEC`, `#A0A6AD`, `#B4A17C`, muted green/amber/red) with bundled local `Inter` + `IBM Plex Mono`, collapsible sidebar, and 10 workspaces (`Overview`, `Agent Workspace`, `Security Arena`, `Intent Contracts`, `Threat Intelligence`, `Policy Explorer`, `Forensic Explorer`, `Recovery Centre`, `Evaluation Lab`, `Documentation`).
  - React Flow node-type filtering (`All`, `Decisions`, `Recovery`, `Lifecycle`) alongside typed edge legends and verbatim evidence inspector drawer.
  - Local startup helper (`scripts/start_agentshield.ps1`) avoiding duplicate server processes.
  - Opt-in resource-aware `ML-4` stdio inference verified live (`final_t1_pub_ml4`, `3` `PromptGuard 2 86M` passes, `874.73–878.66 MB` RSS, clean eviction) + EN/HI/MR smoke (`benign_imperative_cue` FP `0.99894`), plus live Groq `Config D` operational recovery (`recovered_within_contract`, attempt `1/1`, `1,556` rec tok) and restricted-egress remote guard (`rec_tok=0`).
  - Final documentation & submission suite: `FINAL_TECHNICAL_REPORT.md`, `reports/AGENTSHIELD_FINAL_TECHNICAL_REPORT.pdf`, `reports/AGENTSHIELD_FINAL_PRESENTATION.pdf`, `ORGANIZER_FIXTURE_APPROVAL_REQUEST.md`, `PHASE_09_EVALUATION_REPORT.md`, `PHASE_10_FINAL_IMPLEMENTATION_REPORT.md`, `FINAL_EVALUATION_SUMMARY.md`, `FINAL_PROTOTYPE_USER_GUIDE.md`, `SUBMISSION_CHECKLIST.md`, `DEMONSTRATION_SCRIPT.md`.
- **Phase 8 — Local Console & Read-Only Evidence API (`backend/api/evidence.py`, `backend/api/app.py`):**
  - Read-only endpoints for saved benchmarks, live Groq benign validation, EDA summary, YAML policies, and fixture approval manifest with secret scrubbing and `<user-home>` redaction.
  - Restricted CORS middleware for local frontend origins (`localhost`/`127.0.0.1` ports `5173`/`4173`, no wildcard `*`).
  - Installed `uvicorn==0.57.0` in `.venv` via `uv`.
  - Per-run isolated `TemporaryDirectory` + `Phase3AgentEnvironment` fix resolving long-running contract wall-clock exhaustion (`5526.00s > 60.00s`) without weakening the 60s per-session budget invariant.
- **Phase 7 — Module 5 Self-Recovering Agent Engine (`backend/recovery/`):**
  - Explicit 9-state `RecoveryStateMachine`, NetworkX transitive context quarantine, sanitized SHA-256 checkpoints, SQLite idempotency ledger, confidentiality-safe `SafeReplanner` + deterministic `PlanRevalidator`, `AgentConfigMode.PROTECTED_D`, typed recovery DAG edges, and `RecoveryMetricsSummary`.

## [v0.6.0] - 2026-12-12 (Published on GitHub)

- **Phases 1–6:** Foundational schemas, 5 inert mock tools, `IntentContractManager`, `ProvenanceRegistry`, `SemanticTaintEngine`, `YamlPolicyEngine` (`10` rules), `ZeroTrustExecutionGateway`, `ForensicLogger`, provider-independent agent runtime with Groq `openai/gpt-oss-20b` live benign validation (`8/8` runs), `19,271`-record leakage-free dataset preprocessing + 14 EDA charts, 3 acquired classifiers (`PromptGuard 2 22M/86M`, `ProtectAI DeBERTa V2`), `ML-1`..`ML-5` comparative benchmarks (`ML-4_Adaptive_2Model` selected) + 11 benchmark charts, and `ContextualTaskVerifier`.
