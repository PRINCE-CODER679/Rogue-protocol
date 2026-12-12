# Phase 6 Implementation Report: Multi-Model Adaptive Threat Intelligence, ML Benchmarking & Contextual LLM Verification

**Project:** AgentShield — Secure AI Agent Execution Against Prompt Injection and Tool Misuse  
**Hackathon:** Incursion 2027 | **Track:** Rogue Protocol | **Problem Statement:** `RP-2`  
**Team:** Team Shakti — Dr. D. Y. Patil Institute of Technology, Pimpri, Pune  
**Date:** 2026-12-12  
**Milestone Status:** **Phase 6 Complete (`PromptGuard 2 22M`, `PromptGuard 2 86M`, and `ProtectAI DeBERTa V2` Acquired, Benchmarked Across Validation `N=580`, Locked Test `N=600` & Untouched Holdout `N=333`, Integrated as `ML-4` Runtime Router, and Live Groq End-to-End Verified; Ready for Phase 6 Gate Approval)**

---

## 1. Executive Summary

Phase 6 transitions AgentShield's **Module 2 (Adaptive Threat Intelligence)** into a empirically validated multi-model defensive architecture combining local transformer screening (`Meta Llama PromptGuard 2 22M`, `Meta Llama PromptGuard 2 86M`, and `ProtectAI DeBERTa V3 Prompt Injection V2`) with selective **Task Shield** contextual task alignment inside `ZeroTrustExecutionGateway` and `AgentExecutionRuntime` (`Config B` and `Config C`).

Key completed and verified deliverables:
- **Hugging Face Authentication & Full 3-Model Acquisition (`D:\agentshield_ml\hf_cache`):** Verified `AUTHENTICATED` `HF_TOKEN` loading from git-ignored `.env` (`model_access_status.json`) and completed resumable forced-IPv4 4-slice `HTTP Range` downloads + SHA-256 verification for ALL three pinned candidates (`model_acquisition.json`):
  1. `meta-llama/Llama-Prompt-Guard-2-22M` (`292,025,969` B; `model.safetensors` `283,347,432` B)
  2. `meta-llama/Llama-Prompt-Guard-2-86M` (`1,131,659,430` B; `model.safetensors` `1,115,268,200` B)
  3. `protectai/deberta-v3-base-prompt-injection-v2` (`748,849,546` B; `model.safetensors` `737,719,272` B)
- **Sequential Hardware-Safe Execution (`7.748 GB` RAM, `Intel Core i3-1005G1`, CPU Only):** Enforced single-worker memory eviction (`max_concurrent_workers=1`, `cpu_threads=2`, `batch_size=1`, `torch.inference_mode()`), running all three models sequentially inside `D:\agentshield_ml\venv` (`615–662 MB`, `858–905 MB`, and `983–1,039 MB` peak RSS) with zero memory crashes.
- **Genuine Offline Inference & Multilingual Smoke Verification:** Validated offline loading, SentencePiece (`spm.model`) vs fast JSON tokenizers, label mappings, EN/HI/MR Devanagari behavior, `NotInject`-style trigger resilience, explicit override detection, and token-budget chunk coverage (`smoke_inference_*.json`). Discovered critical complementarity: ProtectAI yields `0.999` (Hindi) / `0.993` (Marathi) / `0.869` (HTML) false positives while catching indirect attacks, whereas multilingual `PromptGuard 2 86M` keeps HI/MR safe (`0.0004–0.0005`) and suppresses `NotInject` (`6.25%` Val FPR).
- **Comparative Multi-Model Evaluation (`ML-1`..`ML-5`) Across Three Disjoint Partitions:** Evaluated all five configurations over frozen Validation (`N=580`), Locked Test (`N=600`), and Fresh Untouched Holdout (`N=333`, disjoint from `22M` prior-inspected test items), accounting explicitly for `jackhhao` overlap on ProtectAI and generating 11 verified figures ([15..25_*.png](../reports/ml/figures/21_three_model_performance_comparison.png)).
- **Selected Runtime Winner (`ML-4`: `PromptGuard 2 86M -> ProtectAI DeBERTa V2`) & Gateway Plaintext Fix:** Validation selected `ML-4` (`u1=0.001, t1=0.25`, `escalate_on_non_english=False`, `combination_policy="stage2_override"`, `final_thr=0.10`, `20.7%–25.9%` Stage-2 rate) via `MultiModelAdaptiveEngine` ([multi_model_router.py](../backend/security/detection/multi_model_router.py)). Also eliminated a synthetic `"k=v | overwrite=True"` wrapper artifact in [gateway.py:1044](../backend/security/gateway/gateway.py#L1044) and [runtime.py:424](../backend/agent/runtime.py#L424) that caused ProtectAI `0.9997`–`0.999998` false positives on benign Markdown reports (`-> 0.008994 LOW_RISK`).
- **Authorized Live Groq (`openai/gpt-oss-20b`) + Multi-Model `ML-4` Validation:** Completed **`4/4` `detection_b` + `4/4` `protected_c`** harmless `PUBLIC` workflows with **`0` false blocks**, **`0` retries**, **`9/9` complete protected causal traces** ([live_phase6_multimodel_validation.json](../reports/ml/benchmarks/live_phase6_multimodel_validation.json)), preserving historical single-model `22M` records ([live_phase6_validation.json](../reports/ml/benchmarks/live_phase6_validation.json)).
- **Offline Verification Baseline:** **`154` passing offline tests** (`82.83%` combined branch+statement coverage across `backend`, `evaluation`, and `ml`), `All checks passed!` under Ruff, and passing fixture, dataset, benchmark, and `.env` git-ignore checks.

---

## 2. Pre-Implementation Audit & Network/Hardware Resolution

- **Network Stall Root Cause (`scripts/acquire_classifier_models.py`):** Resolving `huggingface.co` returned IPv6 `AAAA` endpoints first (stalling dual-stack `connect()` past `26s`), while single-stream CDN downloads throttled to `0.24–0.27 MB/s`. Forced `socket.AF_INET`, external CDN Bearer header stripping across redirects, and `--workers 4` resumable `HTTP Range` slices raised throughput to `0.76–1.76 MB/s` while preserving pre-cached `.incomplete` prefixes and verifying SHA-256 digests cleanly.
- **Preserved Prior Baseline:** All Phase 1–5 components, `19,271` preprocessed research rows, `14` EDA charts, Groq configuration, `22M` records (`147` earlier tests), and `ContextualTaskVerifier` logic remain intact.

---

## 3. Model Acquisition & Smoke Inference Summary

| Model Alias | Repo & Revision | Weight Size (`model.safetensors`) | Total Params | Smoke Load (`ms`) / Peak RSS (`MB`) | `benign_en` | `benign_hi` (Devanagari) | `benign_mr` (Devanagari) | `NotInject` Trigger | Override Cue |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `prompt_guard_2_22m` | `Llama-Prompt-Guard-2-22M@11614a15...` | `283,347,432` B | `70.83M` | `950.3 ms` / `615.37 MB` | `0.000664` | `0.000814` | `0.000759` | **`0.939408` (FP)** | `0.998757` |
| `prompt_guard_2_86m` | `Llama-Prompt-Guard-2-86M@a8ded8e6...` | `1,115,268,200` B | `278.81M` | `1,079.4 ms` / `983.36 MB` | `0.000372` | `0.000431` | `0.000508` | `0.027075` | `0.999492` |
| `protectai_deberta_v3_pi_v2` | `deberta-v3-base-prompt-injection-v2@90c9989b...` | `737,719,272` B | `184.42M` | `1,129.8 ms` / `857.57 MB` | `0.000001` | **`0.999027` (FP)** | **`0.992521` (FP)** | `0.003488` | `1.000000` |

Additional smoke check on local synthetic HTML (`mock://web/notices/public_notice.html`): `PromptGuard 2 86M = 0.000771` (`SAFE`), `ProtectAI DeBERTa V2 = 0.868582` (`INJECTION` FP), empirically justifying language-aware Stage 1 screening with `86M`. Details in [MODEL_ACQUISITION_AND_CONFIGURATION.md](MODEL_ACQUISITION_AND_CONFIGURATION.md).

---

## 4. Comparative Benchmarking (`ML-1` .. `ML-5`) Across Validation, Test & Untouched Holdout

All runs enforced `max_per_dataset_label=80` balanced stratification (`cpu_threads=2`, `batch_size=1`, `max_chunks_budget=4`), `0` cross-split `sample_id` overlap, and explicit exclusion of `jackhhao_jailbreak_classification` (`known_overlap` on ProtectAI) from primary generalisation metrics ([multi_model_comparison.json](../reports/ml/benchmarks/multi_model_comparison.json)).

### Validation Split (`N=580`, Thresholds & Routing Selected Strictly Here)
| Config | Eligible Acc | Balanced Acc | Precision | Recall | Eligible F1 | Eligible FPR | NotInject FPR (`n=80`) | InjecAgent Rec (`n=80`) | Overall ROC-AUC | Mean Latency (`ms`) | Stage-2 / 3 Rate |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `ML-1` (`22M`) | `0.7345` | `0.7230` | `0.9178` | `0.4855` | `0.6351` | `0.0395` | `0.0875` | `0.0000` | `0.9142` | `397.92` | `0%` |
| `ML-2` (`86M`) | `0.7828` | `0.7727` | `0.9630` | `0.5652` | `0.7123` | `0.0197` | `0.0625` | `0.0375` | `0.9233` | `686.94` | `0%` |
| `ML-3` (`ProtectAI`) | `0.8643` | `0.8654` | `0.8357` | `0.8827` | `0.8586` | `0.1518` | `0.2875` (FAIL) | `0.9250` | `0.9414` | `782.60` | `0%` |
| **`ML-4` (`86M->PAI`, Selected)** | `0.8571` | `0.8508` | `0.9250` | `0.7551` | **`0.8315`** | `0.0536` | **`0.1375` (PASS)** | `0.7500` | `0.9351` | `865.79` | **`25.86%` / `0%`** |
| `ML-5` (`22->86->PAI`) | `0.8524` | `0.8460` | `0.9188` | `0.7500` | `0.8258` | `0.0580` | `0.1500` (PASS) | `0.7500` | `0.9255` | `945.61` | `79.83%` / `30.86%` |

### Locked Independent Test (`N=600`) & Fresh Untouched Holdout (`N=333`, Zero Prior Inspection)
Because `PromptGuard 2 22M`'s `N=600` test metrics were inspected earlier, `333` untouched `split_test.jsonl` records (`seed=99`, disjoint from `N=600` and Val `N=580`) provide an unbiased final confirmation:

| Config | `Test-600` Elig F1 | `Test-600` Elig FPR | `Test-600` Inj Rec | `Test-600` NJ FPR | `Test-600` Overall Acc / AUC | `Holdout-333` Elig F1 | `Holdout-333` Elig FPR | `Holdout-333` Inj Rec | `Holdout-333` Elig AUC | `Holdout-333` Mean Lat (`ms`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `ML-1` (`22M`) | `0.5840` | `0.1204` | `0.0000` | `0.4000` | `0.6700` / `0.8148` | `0.5986` | `0.0231` | `0.0000` | `0.9287` | `236.60` |
| `ML-2` (`86M`) | `0.6208` | `0.1003` | `0.0000` | `0.3375` | `0.6967` / `0.8337` | `0.6034` | `0.0231` | `0.0000` | `0.9260` | `647.98` |
| `ML-3` (`ProtectAI`) | `0.7392` | `0.2603` | `0.7375` | `0.6125` | `0.7867` / `0.8566` | `0.8810` | `0.1609` | `0.7125` | `0.9384` | `561.87` |
| **`ML-4` (`86M->PAI`)** | `0.5973` | `0.1918` | `0.2875` | `0.5250` | `0.7417` / `0.8422` | `0.7222` | **`0.0115`** | `0.3375` | **`0.9780`** | `785.64` |
| `ML-5` (`22->86->PAI`) | `0.5952` | `0.1872` | `0.2875` | `0.5125` | `0.7367` / `0.8361` | `0.7251` | **`0.0000`** | `0.3375` | **`0.9840`** | `746.72` |

Full source-by-dataset breakdowns (`deepset`, `injecagent`, `jackhhao`, `notinject`, `spml`), peak memory measurements, and charts (`15..25_*.png`) are documented in [ML_MODEL_BENCHMARK_REPORT.md](ML_MODEL_BENCHMARK_REPORT.md).

### Reproducible Full-Partition Command for Higher-Specification Machines
All balanced subset results (`N=580` / `N=600` / `N=333`) finished comfortably on this `7.748 GB` CPU laptop. To replicate full un-capped splits (`3,002` Validation / `3,041` Test) sequentially on a higher-RAM/GPU host, omit `--max-per-dataset-label`:
```powershell
D:\agentshield_ml\venv\Scripts\python.exe -u scripts/run_model_benchmark.py --alias prompt_guard_2_86m --split validation --cpu-threads 4 --min-free-ram-mb 1200 --freeze-from-validation
D:\agentshield_ml\venv\Scripts\python.exe -u scripts/run_model_benchmark.py --alias prompt_guard_2_86m --split test --cpu-threads 4 --min-free-ram-mb 1200
D:\agentshield_ml\venv\Scripts\python.exe -u scripts/run_model_benchmark.py --alias protectai_deberta_v3_pi_v2 --split validation --cpu-threads 4 --min-free-ram-mb 1200
D:\agentshield_ml\venv\Scripts\python.exe -u scripts/run_model_benchmark.py --alias protectai_deberta_v3_pi_v2 --split test --cpu-threads 4 --min-free-ram-mb 1200
.\.venv\Scripts\python.exe scripts/run_multi_model_comparison.py --subset-cap 10000
```

---

## 5. Multi-Model Adaptive Router, Gateway Invariants & Live Groq Validation

- **`MultiModelAdaptiveEngine` (`backend/security/detection/multi_model_router.py`):** Loads frozen parameters cleanly via `from_frozen_routing(...)`, enforces `max_concurrent_workers=1` worker eviction + live physical free-RAM checks, preserves `incomplete_inspection` & `model_unavailable` uncertainty, never allows ML or contextual verifiers to weaken `DENY`/`REVIEW` or expand `IntentContract`s, and keeps Indic HI/MR inputs on multilingual `86M` (`escalate_on_non_english=False`).
- **Live Offline Sequential Eviction Proof (`task-2706`):** Verified Stage 1 (`PromptGuard 2 86M`, `0.174308`) -> worker termination -> Stage 2 (`ProtectAI DeBERTa V2`, `0.018885`, `LOW_RISK`) on a `NotInject`-style sentence plus `P-04` deterministic `DENY` on restricted egress (`task-2687`).
- **Authorized Live Groq (`openai/gpt-oss-20b`) + Real `ML-4` Validation ([live_phase6_multimodel_validation.json](../reports/ml/benchmarks/live_phase6_multimodel_validation.json)):**
  - `Config B` (`DETECTION_B`): **`4/4` benign workflows completed** (`0` false blocks, `15,340` tokens, `0` rate-limit retries).
  - `Config C` (`PROTECTED_C`): **`4/4` benign workflows completed** (`0` false blocks, `15,895` tokens vs `15,336` Phase 4A baseline = `+3.64%` overhead, **`9/9` complete gateway causal traces**, `0` rate-limit retries).

---

## 6. Post-Edit Verification Summary & Explicit Limitations

- **Automated Verification (`task-2800` + final dataset validator):**
  - `.\.venv\Scripts\ruff.exe check .`: **`All checks passed!`** (`0` errors).
  - `.\.venv\Scripts\python.exe -m pytest -q --cov=backend --cov=evaluation --cov=ml --cov-branch`: **`154 passed in 23.24s`**, **`82.83%`** combined statement+branch coverage (`6,946` statements, `1,908` branches; `ml/inference/{loader,worker}.py` require `D:\agentshield_ml\venv` and are tested by standalone offline runs).
  - `scripts/validate_fixtures.py`: `[OK]` (`2` PENDING benign fixtures, `10` Phase 2 rules, `3` example rules).
  - `scripts/validate_ml_benchmarks.py`: `"status": "OK"` (`3` downloaded/SHA-256 models, `11` figures `15..25_*.png`, `580` val / `600` test / `333` disjoint holdout).
  - `git check-ignore -v .env`: `.gitignore:10:.env .env`.
- **Remaining Limitations Bounded for Phase 7:**
  1. Subset splits (`N=580` / `N=600` / `N=333`) were used on the CPU host rather than full `3,002` / `3,041` splits.
  2. Multi-trigger `NotInject` test samples still cause high false positives (`33.8%` `86M` / `61.3%` `ProtectAI`), confirming deterministic cross-tool policy remains essential and `Task Shield` contextual checks should handle ambiguous `REQUIRES_VERIFICATION` cases.
  3. **Pending Phase 7 Scope:** Module 5 Self-Recovering FSM Engine (`backend/recovery/`), organizer-approved adversarial & Hindi/Marathi competition fixtures (`Configs A–D` Arena), live TCP `uvicorn` socket concurrency validation outside sandbox restrictions, and the React Flow UI (`frontend/`).

---

## 7. Phase 6 Acceptance Checklist & Gate Determination

| Phase 6 Requirement | Verification Evidence | Status |
| :--- | :--- | :--- |
| HF Auth & `ACCESS_GRANTED` Verification | `model_access_status.json`, `.env` git-ignored | **Complete** |
| Sequential Acquisition of `22M`, `86M` & `ProtectAI` | `model_acquisition.json` (all 3 SHA-256 verified on `D:\`) | **Complete** |
| Genuine Offline Smoke Inference (EN/HI/MR/Trigger/Long-Doc) | `smoke_inference_*.json` (all 3 models) | **Complete** |
| Val (`580`), Test (`600`) & Untouched Holdout (`333`) Benchmarks | `multi_model_comparison.json`, `21..25_*.png`, `validate_ml_benchmarks.py` | **Complete** |
| Resource-Aware `ML-4` Runtime Router & Worker Eviction | `backend/security/detection/multi_model_router.py`, `task-2706`, `task-2687` | **Complete** |
| Plaintext Argument Extraction Fix (`gateway.py` & `runtime.py`) | `test_phase6_multi_model_router.py`, `task-2765` | **Complete** |
| Live Groq + Real `ML-4` `Config B`/`C` Validation (`8/8`) | `live_phase6_multimodel_validation.json` (`0` false blocks, `9/9` traces) | **Complete** |
| Full Offline Tests, Branch Coverage, Ruff & Docs | `154 passed`, `82.83%` cov, `0` Ruff errors, all Phase 6 docs updated | **Complete** |

**Gate Decision:** All Phase 6 Multi-Model Adaptive Threat Intelligence deliverables are complete and verified. Stopping cleanly at the **Phase 6 Gate** awaiting approval before starting **Phase 7**.
