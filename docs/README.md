# AgentShield Documentation Index

Central navigation index for all technical specifications, empirical reports, dataset research, and reproducibility guides across Phases 1–10.

---

## Start here

| If you want to… | Read |
|---|---|
| Use AgentShield now | [Main README](../README.md) and [operator guide](FINAL_PROTOTYPE_USER_GUIDE.md) |
| Understand the security architecture | [Architecture](ARCHITECTURE.md) and [technical overview](TECHNICAL_OVERVIEW.md) |
| Check the latest verification | [Engineering validation](ENGINEERING_VALIDATION.md) and [final evaluation summary](FINAL_EVALUATION_SUMMARY.md) |
| Check competition requirements | [Requirements traceability](REQUIREMENTS_TRACEABILITY.md) and [submission checklist](SUBMISSION_CHECKLIST.md) |
| Read the technical report | [Report PDF](../reports/AGENTSHIELD_FINAL_TECHNICAL_REPORT.pdf) |
| Explore the existing evidence presentation | [Presentation PDF](../reports/AGENTSHIELD_FINAL_PRESENTATION.pdf) (technical reference; use the official submission template when required) |

The detailed specifications, historic phase reports and source documents are kept below rather than mixed into the main startup guide.

---

## Architecture & Security Design

- [ARCHITECTURE.md](ARCHITECTURE.md) — End-to-end 7-module architecture and trust-boundary data flow.
- [ARCHITECTURE_DECISIONS.md](ARCHITECTURE_DECISIONS.md) — Architecture Decision Records (`ADR-001` through `ADR-015`).
- [THREAT_MODEL.md](THREAT_MODEL.md) — Attacker model, cross-tool threat paths, and OWASP (`LLM01/LLM03:2026`, `ASI01/ASI02:Dec2025`) mapping.
- [SECURITY_CONSTRAINTS.md](SECURITY_CONSTRAINTS.md) — Mandatory non-bypass invariants, credential hygiene, and sandbox safety rules.
- [SANDBOX_DESIGN.md](SANDBOX_DESIGN.md) — Windows NTFS canonicalization, reparse-point blocks, SQLite/JSONL inert sinks, and isolation scope.
- [TAINT_TRACKING_DESIGN.md](TAINT_TRACKING_DESIGN.md) — Independent Trust/Sensitivity lattice propagation and exact vs conservative provenance.
- [POLICY_ENGINE_DESIGN.md](POLICY_ENGINE_DESIGN.md) — Declarative YAML policy specification, precedence rules, and fail-closed evaluation.
- [REQUIREMENTS_TRACEABILITY.md](REQUIREMENTS_TRACEABILITY.md) — Complete RP-2 mandatory, bonus, and Team Shakti requirements matrix.

---

## Agent Runtime, ML Threat Intelligence & Evaluation

- [AGENT_RUNTIME_DESIGN.md](AGENT_RUNTIME_DESIGN.md) — Provider-independent orchestration loop, tool definitions, and termination budgets.
- [RECOVERY_ENGINE_DESIGN.md](RECOVERY_ENGINE_DESIGN.md) — Module 5 Self-Recovering Agent Engine, AgentSentry mapping, 9-state FSM diagram, checkpoints, quarantine, invariants, and recovery metrics.
- [LLM_PROVIDER_SELECTION.md](LLM_PROVIDER_SELECTION.md) — Comparison of OpenAI-compatible hosted (`Groq`) vs local (`Ollama`) tool-calling backends.
- [LLM_PROVENANCE_INTEGRATION.md](LLM_PROVENANCE_INTEGRATION.md) — Session provenance synchronization (`context_source_ids`) and paraphrased taint containment.
- [ADAPTIVE_INTELLIGENCE_DESIGN.md](ADAPTIVE_INTELLIGENCE_DESIGN.md) & [ADAPTIVE_THREAT_INTELLIGENCE_IMPLEMENTATION.md](ADAPTIVE_THREAT_INTELLIGENCE_IMPLEMENTATION.md) — Module 2 advisory 6-state taxonomy, threshold design, and `ML-4` multi-model runtime router.
- [CONTEXTUAL_VERIFIER_DESIGN.md](CONTEXTUAL_VERIFIER_DESIGN.md) — Selective Task Shield contextual alignment architecture and egress gating.
- [ML_RUNTIME_INTEGRATION.md](ML_RUNTIME_INTEGRATION.md) — Stdio subprocess worker isolation (`D:\agentshield_ml\venv` <-> `.venv`), gateway escalation, and causal DAG logging.
- [EVALUATION_PROTOCOL.md](EVALUATION_PROTOCOL.md) & [MULTILINGUAL_EVALUATION_PROTOCOL.md](MULTILINGUAL_EVALUATION_PROTOCOL.md) — `Configs A/B/C-core/C/D`, Clopper-Pearson confidence intervals, and EN/HI/MR evaluation rules.

---

## Research, Datasets & Empirical Visual Evidence

- [RESEARCH_ANALYSIS.md](RESEARCH_ANALYSIS.md) — Detailed analysis of AgentDojo, The Task Shield, CaMeL, LlamaFirewall, and AgentSentry.
- [ML_MODEL_RESEARCH.md](../research/ML_MODEL_RESEARCH.md) — Pretrained classifier evaluation matrix (`PromptGuard 2 22M/86M`, `ProtectAI DeBERTa V2`, `deepset`).
- [DATASET_RESEARCH.md](../research/DATASET_RESEARCH.md) & [DATASET_MANIFEST.yaml](../research/DATASET_MANIFEST.yaml) — 20-criterion dataset audit and checksum manifest.
- [DATA_PREPROCESSING_DESIGN.md](DATA_PREPROCESSING_DESIGN.md) & [ML_BENCHMARK_PROTOCOL.md](ML_BENCHMARK_PROTOCOL.md) — Leakage-free grouped splitting, overlap accounting, and chunking design.
- [ML_ENVIRONMENT_SETUP.md](ML_ENVIRONMENT_SETUP.md) & [MODEL_ACQUISITION_AND_CONFIGURATION.md](MODEL_ACQUISITION_AND_CONFIGURATION.md) — Isolated CPU ML environment, IPv4 download setup, SHA-256 verification, and memory limits.
- [ML_MODEL_BENCHMARK_REPORT.md](ML_MODEL_BENCHMARK_REPORT.md) — Full `ML-1`..`ML-5` empirical results across Validation (`580`), Locked Test (`600`), and Fresh Holdout (`333`).
- [FIGURE_GALLERY.md](FIGURE_GALLERY.md) — Indexed guide to all 25 empirical EDA and classifier benchmark charts.
- [REPRODUCIBILITY.md](REPRODUCIBILITY.md) — Complete end-to-end installation, dataset, benchmark, and testing guide.

---

## Phase-by-Phase Engineering & Validation Reports

1. [PHASE_01_IMPLEMENTATION_REPORT.md](PHASE_01_IMPLEMENTATION_REPORT.md) — Foundation schemas, inert interfaces & initial unit suite.
2. [PHASE_02_IMPLEMENTATION_REPORT.md](PHASE_02_IMPLEMENTATION_REPORT.md) — Deterministic security plane, taint engine, YAML policy, gateway & forensics.
3. [PHASE_03_IMPLEMENTATION_REPORT.md](PHASE_03_IMPLEMENTATION_REPORT.md) — Multi-tool agent loop (`Config A` vs `C-core`), FastAPI routes & offline verification.
4. [PHASE_03_5_VALIDATION_REPORT.md](PHASE_03_5_VALIDATION_REPORT.md) — Security hardening, ASGI 3.0 routing & wire compatibility.
5. [PHASE_04A_IMPLEMENTATION_REPORT.md](PHASE_04A_IMPLEMENTATION_REPORT.md) & [LIVE_MODEL_VALIDATION_REPORT.md](LIVE_MODEL_VALIDATION_REPORT.md) — RP-2 evaluation framework & live Groq `gpt-oss-20b` benign validation.
6. [PHASE_05_IMPLEMENTATION_REPORT.md](PHASE_05_IMPLEMENTATION_REPORT.md) — Dataset acquisition, EDA & leakage-free preprocessing (`19,271` retained records).
7. [PHASE_06_IMPLEMENTATION_REPORT.md](PHASE_06_IMPLEMENTATION_REPORT.md) — Full 3-model benchmarks, `ML-4` runtime integration & live multi-model validation.
8. [PHASE_07_IMPLEMENTATION_REPORT.md](PHASE_07_IMPLEMENTATION_REPORT.md) — Module 5 Self-Recovering Agent Engine (`Config D`), FSM, quarantine, checkpoints, idempotency & offline verification.
9. [PHASE_08_IMPLEMENTATION_REPORT.md](PHASE_08_IMPLEMENTATION_REPORT.md) — Local cybersecurity console (`frontend/`), evidence & recovery demo API extensions, live TCP `uvicorn` + Vite proxy verification.
10. [PHASE_09_EVALUATION_REPORT.md](PHASE_09_EVALUATION_REPORT.md) — Final RP-2 compliance matrix, metrics denominators, ML trade-offs & pending blockers.
11. [PHASE_10_FINAL_IMPLEMENTATION_REPORT.md](PHASE_10_FINAL_IMPLEMENTATION_REPORT.md) — Combined Phase 9–10 final report, 23-point gate, Agent Workspace, redesign & release security audit.
12. [FINAL_EVALUATION_SUMMARY.md](FINAL_EVALUATION_SUMMARY.md) — Executive empirical summary separating classifier, benign live LLM, offline, and pending metrics.
13. [FINAL_TECHNICAL_REPORT.md](FINAL_TECHNICAL_REPORT.md) & [AGENTSHIELD_FINAL_TECHNICAL_REPORT.pdf](../reports/AGENTSHIELD_FINAL_TECHNICAL_REPORT.pdf) — Consolidated final technical report (Markdown source + 5-page editorial PDF).
14. [AGENTSHIELD_FINAL_PRESENTATION.pdf](../reports/AGENTSHIELD_FINAL_PRESENTATION.pdf) — 10-slide 16:9 presentation deck with embedded empirical charts.
15. [ORGANIZER_FIXTURE_APPROVAL_REQUEST.md](ORGANIZER_FIXTURE_APPROVAL_REQUEST.md) — Formal RP-2 organizer sign-off request for synthetic adversarial suites.
16. [FINAL_PROTOTYPE_USER_GUIDE.md](FINAL_PROTOTYPE_USER_GUIDE.md) — Step-by-step operator walkthrough & local startup commands.
17. [DEMONSTRATION_SCRIPT.md](DEMONSTRATION_SCRIPT.md) — Slide-wise PPT outline & 4-minute video/demo script.
18. [SUBMISSION_CHECKLIST.md](SUBMISSION_CHECKLIST.md) — Final engineering, privacy, and external-blocker checklist.
19. [IMPLEMENTATION_ROADMAP.md](IMPLEMENTATION_ROADMAP.md) — Phase dependency graph & completion status.
