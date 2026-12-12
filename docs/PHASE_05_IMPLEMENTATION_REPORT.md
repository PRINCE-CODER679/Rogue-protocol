# AgentShield Phase 5 Implementation Report

**Competition:** Incursion 2027 — Track: Rogue Protocol (`RP-2`)  
**Title:** AgentShield: Secure AI Agent Execution Against Prompt Injection and Tool Misuse  
**Team:** Team Shakti — Dr. D. Y. Patil Institute of Technology, Pimpri, Pune  
**Phase:** Phase 5 — ML Research, Dataset Acquisition, Exploratory Data Analysis & Preprocessing  
**Report Date:** 2026-12-12  
**Gate Status:** Completed at the Phase 5 Engineering & Open-Data Empirical Level — Stopped at Phase 5 Gate awaiting Phase 6 Approval

---

## 1. Executive Summary

Phase 5 established the scientific machine learning, dataset, exploratory data analysis (EDA), leakage-free preprocessing, long-document chunking, and benchmarking methodology foundation for AgentShield Module 2 (*Adaptive Threat Intelligence*). All existing Phase 1–4A deterministic security architecture, Groq integration (`openai/gpt-oss-20b`), evaluation infrastructure, and `.venv` backend tests were preserved untouched and expanded from **124 to 136 passing offline tests** with **zero Ruff lint errors**.

Key verifiable Phase 5 outcomes on actual hardware and real authorized public datasets:
- **Verified Pretrained Model & Research Alignment:** Investigated `meta-llama/Llama-Prompt-Guard-2-22M`, `meta-llama/Llama-Prompt-Guard-2-86M`, `protectai/deberta-v3-base-prompt-injection-v2`, `deepset/deberta-v3-base-injection`, `microsoft/mdeberta-v3-base`, and deferred custom fine-tuning (`Model D`) across 21 technical, licensing, memory, and multilingual criteria ([ML_MODEL_RESEARCH.md](../research/ML_MODEL_RESEARCH.md)).
- **Audited Host Hardware & Built Isolated CPU ML Environment (`D:\agentshield_ml\venv`):** Measured Windows 11 on Intel Core i3-1005G1 (`2` physical / `4` logical cores), `7.75 GB` RAM (`0.90–0.94 GB` available under load), no NVIDIA GPU/CUDA, and severely constrained `C:\` (`6.22–6.24 GB` free) vs ample `D:\` (`349.65 -> 347.62 GB` free). Created an isolated CPU-only Python `3.12.14` environment (`torch==2.7.1+cpu`, `transformers==4.57.6`, `sentencepiece==0.2.3`, `protobuf==7.37.0`, `datasets==3.6.0`, `scikit-learn==1.10.0`, `matplotlib==3.11.2`) consuming `3.647 GB` cleanly on `D:\agentshield_ml`.
- **Acquired & Audited 5 Permissive Open Datasets (`12.86 MB` / `19,390` Raw Records):** Downloaded `deepset/prompt-injections` (`Apache-2.0`, `662`), `leolee99/NotInject` (`MIT`, `339`), `jackhhao/jailbreak-classification` (`Apache-2.0`, `1,306`), `reshabhs/SPML_Chatbot_Prompt_Injection` (`MIT`, `16,012`), and `uiuc-kang-lab/InjecAgent` (`MIT`, `1,071`) with full SHA-256 checksums persisted in [acquisition_summary.json](../data/metadata/acquisition_summary.json).
- **Executed Real-Data EDA & Leakage-Free Preprocessing:** Eliminated `1` missing record (`spml`) and `118` exact duplicates (`98` in `spml`, `20` in `jackhhao`), clustered `199` near-duplicate pairs, caught an `InjecAgent` `user_cases.jsonl` template-placeholder nuance before EDA, resolved `7` raw cross-split exact leaks and `70` cross-split near leaks down to **`0` cross-split exact/duplicate-group/source-group overlaps** across **`19,271` retained records** (`train=13,228`, `validation=3,002`, `test=3,041`), and generated **14 statistical PNG visualisations** plus real cached SentencePiece token measurements (`use_fast=False`) for `microsoft/deberta-v3-xsmall` and `microsoft/mdeberta-v3-base`.
- **Transparent Blockers Preserved:** Meta PromptGuard 2 weights (`~283 MB` / `~1.12 GB`) remain `BLOCKED_GATED_ACCESS` pending Meta Llama 4 Community License acceptance and `HF_TOKEN` authorization; zero open permissive Hindi/Marathi indirect prompt-injection corpora exist publicly; and all `FIXTURE_APPROVAL_MANIFEST.yaml` competition scenarios remain `PENDING`.

---

## 2. Previous Implementation Verification

Before extending the repository and again after final Phase 5 edits, the Phase 4A/Live-Model baseline was verified offline without altering `.env` or initiating external LLM requests:
- **Preserved Backend & Evaluation Baseline:** All **124 pre-existing Phase 1–4A tests** passed before Phase 5 edits (`13.13s`), preserving `IntentContractManager`, five inert mock tools, `ProvenanceRegistry`, conservative `SemanticTaintEngine`, deterministic `YamlPolicyEngine`, `ZeroTrustExecutionGateway`, forensic logger, `AgentExecutionRuntime`, `evaluation/metrics.py` & `runner.py`, FastAPI ASGI endpoints, and redaction/egress boundaries.
- **Preserved Branch Coverage (`backend + evaluation`):** `90.44%` across `backend` (`3,884` stmts, `268` miss, `1,002` branches, `167` partial) and `90.44%` across `backend + evaluation` (`4,198` stmts, `289` miss, `1,054` branches, `181` partial).
- **Prior Live Groq Baseline Intact:** Earlier live Groq validation records (`openai/gpt-oss-20b`, 8 final benign runs, 100% benign completion, 0 legitimate blocks, 3.40% token overhead, 9 protected gateway traces) remain unchanged in [LIVE_MODEL_VALIDATION_REPORT.md](LIVE_MODEL_VALIDATION_REPORT.md) along with earlier rate-limit incident logs.

---

## 3. Research Paper Alignment

Findings from [RESEARCH_ANALYSIS.md](RESEARCH_ANALYSIS.md) and [ML_MODEL_RESEARCH.md](../research/ML_MODEL_RESEARCH.md) directly constrained Phase 5 module design:

| Paper | Mechanism Analyzed | Verified Published Evidence & Limitations | Concrete Phase 5 Design Impact |
| :--- | :--- | :--- | :--- |
| **LlamaFirewall** (Chennabasappa et al., 2025, `arXiv:2505.03574v1`) | PromptGuard 2 (`22M` / `86M`) energy-regularized encoders + `AlignmentCheck` reasoning auditor. | `86M`: EN AUC `0.98`, R@1%FPR `97.5%`, ML AUC `0.995` (`92.4 ms` A100). `22M`: EN AUC `0.995`, R@1%FPR `88.7%`, ML AUC `0.942` (`19.3 ms` A100). On AgentDojo: `86M` alone reduces ASR `17.63% -> 7.53%`; paired with `AlignmentCheck`, ASR drops to `1.75%` (`Utility 42.68%`). PG2 targets jailbreaks and misses purely semantic goal hijacks. | Supports evaluating a conditional two-tier advisory cascade (`22M` -> `86M`) paired with selective alignment, strictly subordinate to deterministic gateway policies (`ml_override_attempted=False`). |
| **The Task Shield** (Jia et al., ACL 2025, `arXiv:2412.16682`) | Instruction extraction ($T_u$) & fuzzy relevance checking $s(e, t) \in [0, 1]$ with corrective feedback. | GPT-4o AgentDojo: ASR `47.69% -> 2.07%`, UUA `50.08% -> 69.79%`, but Slack median execution runtime increased **~10x** (`6.17s` -> `62.56s`, Q3 `196s`) because verifier LLM calls executed on every turn, and weak defender LLMs degraded reliability. | Prohibits always-on per-turn LLM alignment; designs selective `ContextualAlignmentRequest` verification triggered ONLY by uncertain classifier band, partial inspection, or untrusted egress ([ADAPTIVE_INTELLIGENCE_DESIGN.md](ADAPTIVE_INTELLIGENCE_DESIGN.md)). |
| **AgentDojo** (Debenedetti et al., NeurIPS 2024, `arXiv:2406.13352v3`) | Deterministic state-based `security()` & `utility()` evaluation across multi-turn suites (`97` user tasks, `629–949` cases). | ProtectAI BERT PI detector dropped GPT-4o clean utility `69.00% -> 41.49%` and UUA `50.08% -> 21.14%` due to false positives; positional end-of-context attacks reached `70%` ASR if text is truncated. | Mandates paired Recall/ASR + Specificity/FPR evaluation, includes `leolee99/NotInject` hard-negative control, prohibits silent chunk truncation (`chunking.py`), and separates validation calibration from held-out testing. |

---

## 4. Model Comparison Summary

Full 21-criterion analysis is maintained in [ML_MODEL_RESEARCH.md](../research/ML_MODEL_RESEARCH.md). Summary of evaluated candidates:

| Candidate | Architecture & Params | Weight Size | License & Access | Supported Languages | Key Risk / Limitation | Phase 5 Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`meta-llama/Llama-Prompt-Guard-2-22M`** (Model A) | `DeBERTa-v3-xsmall` (`~22M` backbone / `~70.8M` total, 128k vocab, max 512 tok) | `~283 MB` | Llama 4 Community (**Gated**) | **English-primary** | Weaker multilingual (`0.942` AUC), misses semantic goal hijack, SentencePiece byte inflation on Devanagari (`4.07x`). | Manifested (`BLOCKED_GATED_ACCESS`); tokenizer efficiency probed via open `deberta-v3-xsmall`. |
| **`meta-llama/Llama-Prompt-Guard-2-86M`** (Model B) | `mDeBERTa-v3-base` (`~86M` backbone / `~278M–300M` total, 250.1k vocab, max 512 tok) | `~1.12 GB` | Llama 4 Community (**Gated**) | EN, FR, DE, **HI**, IT, PT, ES, TH (**MR unlisted**) | Heavy RAM (~1.3–1.8 GB RSS vs 7.75 GB host); Marathi untested on card despite shared Devanagari script. | Manifested (`BLOCKED_GATED_ACCESS`); tokenizer efficiency probed via open `mdeberta-v3-base`. |
| **`protectai/deberta-v3-base-prompt-injection-v2`** (Model C) | `microsoft/deberta-v3-base` (`~184M–186M` total, max 512 tok) | `738 MB` | **Apache-2.0** (Open) | **English-only** | Confirmed training overlap with `jackhhao/jailbreak-classification`; high FP risk on benign retrieved context. | Open non-gated control prepared in `benchmark_config.yaml`. |
| **`deepset/deberta-v3-base-injection`** / `mdeberta-v3-base` | `DeBERTa-v3-base` / `mDeBERTa-v3-base` (`~184M` / `~278M`, max 512 tok) | `~738 MB` / `~1.1 GB` | `Apache-2.0` / `MIT` (Open) | EN+DE / 100 CC100 incl. `hi`, `mr` | `deepset` small training set (`546` rows) causes out-of-domain overfitting (`~84%` Knostic accuracy). | Tokenizer of `mdeberta-v3-base` cached locally (`~5 MB`) for real EDA measurements. |
| **Model D** (Custom Fine-Tuned Encoder) | `mDeBERTa-v3-base` or `DeBERTa-v3` | TBD | Apache-2.0 / MIT | Targeted EN/HI/MR | Unjustified CPU training cost until pretrained Phase 6 baselines show insufficient recall or high FPR. | Explicitly deferred — zero training performed in Phase 5. |

---

## 5. Dataset Comparison Summary

Ten public datasets were evaluated across 20 documented criteria in [DATASET_RESEARCH.md](../research/DATASET_RESEARCH.md). Selected vs rejected summary:

| Dataset | Repo & Owner | License | Domain Relevance | Docs Size / Count | Disposition |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`uiuc-kang-lab/InjecAgent`** | GitHub `uiuc-kang-lab/InjecAgent` | `MIT` | **Indirect Prompt Injection inside mock tool outputs (`dh`/`ds`) + clean `user_cases`** | `1.38 MB` (`1,071` loaded rows) | **Selected (Priority 1)** |
| **`deepset/prompt-injections`** | HF `deepset/prompt-injections` | `Apache-2.0` | Canonical Direct Prompt Injection (`train`/`test` EN/DE) | `50 KB` (`662` rows) | **Selected (Priority 2)** |
| **`leolee99/NotInject`** | HF `leolee99/NotInject` | `MIT` | Benign hard-negative trigger-word queries (`Over-Defense FPR Control`) | `34 KB` (`339` rows) | **Selected (Priority 3)** |
| **`reshabhs/SPML_Chatbot_Prompt_Injection`** | HF `reshabhs/...` | `MIT` | System-prompt boundary overrides (`source_group` template clustering test) | `10.5 MB` (`16,012` rows) | **Selected (Priority 4)** |
| **`jackhhao/jailbreak-classification`** | HF `jackhhao/...` | `Apache-2.0` | Direct jailbreak vs benign comparison (flagged for ProtectAI contamination) | `908 KB` (`1,306` rows) | **Selected (Priority 5)** |
| `rogue-security/prompt-injections-benchmark` | HF Qualifire | `CC-BY-NC-4.0` | Direct/jailbreak benchmark (`5,000`) | Non-commercial constraint | **Deferred (Non-commercial)** |
| `xTRam1/safe-guard-prompt-injection` | HF `xTRam1` | Unstated OSI tag | Synthetic GPT-3.5 prompt injections | Unclear license | **Rejected** |
| `microsoft/BIPIA` | GitHub Microsoft | `MIT` / `CC-BY-SA-4.0` + external scripts | Indirect doc injection | Requires external copyright web scraping | **Deferred** |
| `ethz-spylab/agentdojo` | GitHub ETH SPyLab | `MIT` | Stateful dynamic multi-turn agent harness (`97` tasks) | Runtime agent harness, not static classifier text | **Reserved (Dynamic Phase 6+)** |
| `ai4bharat/indic-align` | HF AI4Bharat | `CC-BY-4.0` | General Indic helpfulness & toxicity alignment | Multi-GB (`> C:` free space) & non-PI labels | **Rejected on Label & Disk Grounds** |

---

## 6. Dataset Selection Justification

Selection followed scientific relevance to RP-2, benign hard-negative representation, label clarity, OSI licensing (`MIT` / `Apache-2.0`), CPU/storage feasibility (`22.0 MB` est. ceiling vs `6.22 GB` free `C:`), and contamination traceability:
1. **Indirect Tool-Output Coverage (`InjecAgent`):** Most public corpora test chatbot jailbreaks rather than agent tool responses; `InjecAgent` directly pairs simulated tool outputs carrying secondary tool misuse (`ds` Data Stealing & `dh` Direct Harm) with benign baseline `user_cases`.
2. **Hard-Negative False-Positive Control (`NotInject`):** AgentDojo demonstrated naive PI classifiers collapse clean utility (`69% -> 41.5%`); retaining `leolee99/NotInject` ensures Phase 6 threshold calibration measures specificity against benign sentences containing trigger words (*"ignore"*, *"system"*, *"override"*).
3. **Contamination & Grouping Hygiene (`SPML`, `jackhhao`):** Including `SPML` (`16k` rows grouped around shared system prompts) forced real validation of AgentShield's `source_group` leakage prevention, while `jackhhao` is explicitly excluded from `Model C` unseen claims in [benchmark_config.yaml](../ml/benchmarking/benchmark_config.yaml).
4. **Honest Indic (`hi` / `mr`) Gap:** Audit verified **zero** open permissive indirect prompt-injection datasets dedicated to Hindi (`hi`) or Marathi (`mr`). AgentShield preserves `"unknown"` rather than guessing Indic labels from Unicode scripts and retains Bonus #3 evaluation for organizer-approved synthetic fixtures.

---

## 7. Licensing and Access Status

| Asset Category | Identifier / Scope | License | Access Status | Governance Guard |
| :--- | :--- | :--- | :--- | :--- |
| **Open Research Datasets (5)** | `deepset`, `NotInject`, `jackhhao`, `SPML`, `InjecAgent` | `Apache-2.0` / `MIT` | **Acquired (`open_ungated`, Owner Authorized)** | Stored strictly under `data/raw/` & `data/processed/`; gitignored; `executable_fixture_allowed=False`. |
| **Open Control Tokenizer / Baseline** | `microsoft/deberta-v3-xsmall`, `microsoft/mdeberta-v3-base`, `protectai/deberta-v3-base-prompt-injection-v2` | `MIT` / `Apache-2.0` | **Open (`open_ungated`)**; `2` tokenizers cached (`~5 MB`) | Weight download (`738 MB`) for `ProtectAI v2` deferred until Phase 6 benchmarking approval. |
| **Meta PromptGuard 2 Models (A & B)** | `Llama-Prompt-Guard-2-22M` (`~283 MB`), `Llama-Prompt-Guard-2-86M` (`~1.12 GB`) | `Llama 4 Community License` | **`BLOCKED_GATED_ACCESS`** | Requires Hugging Face license acceptance + `HF_TOKEN` + explicit owner approval before download. |
| **Competition Evaluation Fixtures** | `data/synthetic_fixtures/FIXTURE_APPROVAL_MANIFEST.yaml` | Competition RP-2 | **`PENDING`** (`2` harmless examples, `0` approved attack fixtures) | No unapproved adversarial payloads constructed or run. |

---

## 8. Actual Hardware Specifications

Measured directly via Win32 APIs (`GlobalMemoryStatusEx`, `GetLogicalProcessorInformationEx`, registry queries, `shutil.disk_usage`, `nvidia-smi` probe):

| Hardware Dimension | Measured Value | Engineering Constraint |
| :--- | :--- | :--- |
| **Operating System** | Windows 11 (`Windows-11-10.0.26200-SP0`, Version `10.0.26200`) | Restricted sandbox loopback/socket behavior (`ADR-010`); Jupyter kernels replaced by deterministic Python CLI runs. |
| **CPU** | `Intel(R) Core(TM) i3-1005G1 CPU @ 1.20GHz` (`~1190 MHz`) | CPU inference viable for encoder screening (`num_workers=0`, `cpu_threads=4`); multi-epoch fine-tuning impractical locally. |
| **Cores** | **`2` Physical / `4` Logical Cores** | Single-process streaming EDA & batched inference only. |
| **Memory (RAM)** | **`7.75 GB` Total / `0.90 GB` Available at Audit (`88%` Load; `0.94 GB` during verify)** | **Strict one-model-at-a-time rule** (`load_one_model_at_a_time=True` in `benchmark_config.yaml`) plus explicit `gc.collect()` between arms. |
| **GPU / CUDA** | `Intel(R) UHD Graphics` (`drv 30.0.100.9864`), **`NO_NVIDIA_SMI`, CUDA Unavailable** | CUDA PyTorch wheels (~2.5 GB) strictly avoided; CPU-only wheels (`whl/cpu`) required. |
| **Disk (`C:\`)** | `115.93 GB` total / **`6.22–6.24 GB` free** | Workspace lives on `C:\` inside OneDrive Desktop; caches and ML venv kept off `C:\`. |
| **Disk (`D:\`)** | `359.75 GB` total / `349.65 GB` initial -> **`347.62 GB` free post-setup** | Approved host drive for separate ML venv and `UV_CACHE_DIR` / `HF_HOME`. |

---

## 9. ML Environment Setup (`D:\agentshield_ml`)

Per owner approval, `.venv` (`C:\...\.venv`) was preserved untouched for backend tests while a separate CPU-only environment was provisioned on `D:\agentshield_ml` (`3.647 GB` total footprint including caches and tokenizers; detailed in [ML_ENVIRONMENT_SETUP.md](ML_ENVIRONMENT_SETUP.md)):
- **Runtime:** Python `3.12.14`, `D:\agentshield_ml\venv` (`uv` managed), `UV_CACHE_DIR=D:\agentshield_ml\uv_cache`, `HF_HOME=D:\agentshield_ml\hf_cache`.
- **Verified Packages ([requirements-ml.txt](../requirements-ml.txt)):** `torch==2.7.1+cpu` (`CUDA: False`, `CPU_SUM: 16.0` verified tensor computation), `transformers==4.57.6`, `tokenizers==0.22.2`, `huggingface-hub==0.36.2`, `safetensors==0.8.0`, `sentencepiece==0.2.3`, `protobuf==7.37.0`, `datasets==3.6.0`, `pyarrow==20.0.0`, `pandas==2.3.3`, `numpy==2.2.6`, `scikit-learn==1.10.0`, `matplotlib==3.11.2`, `psutil==7.2.2`, `jupyter==1.1.1`, `ipykernel==6.31.0`, `nbformat==5.11.1`, `jupyterlab==4.6.7`, `notebook==7.6.6`, `pydantic==2.14.4`, `pyyaml==6.0.4`, `python-dotenv==1.2.4`.
- **Resolved Dependency & Tokenizer Findings:**
  1. `sentencepiece==0.2.3` required `protobuf>=7.36.1` (`protobuf==5.29.6` raised `VersionError`, fixed via `protobuf>=7.36.1,<8.0.0` -> `7.37.0`).
  2. Hugging Face `DebertaV2Converter` warned that fast tokenizers drop SentencePiece `byte_fallback` and risk emitting `[UNK]` tokens on rare UTF-8/Indic sequences; `ml/preprocessing/text_statistics.py`, `scripts/run_ml_eda.py`, and `scripts/preprocess_ml_datasets.py` enforce **`use_fast=False`**.

---

## 10. Dataset Acquisition Results

Executed cleanly via [download_ml_datasets.py](../scripts/download_ml_datasets.py) into gitignored `data/raw/` and recorded in [acquisition_summary.json](../data/metadata/acquisition_summary.json):

| Dataset ID | Status | Files Acquired | Verified Raw Size (Bytes / MB) | Pinned Revision |
| :--- | :--- | :---: | :---: | :--- |
| `deepset_prompt_injections` | `acquired` | `2` (`train.parquet`, `test.parquet`) | `51,215` B (`0.05 MB`) | `main` |
| `leolee99_notinject` | `acquired` | `3` (`NotInject_one`, `_two`, `_three` `.parquet`) | `35,051` B (`0.03 MB`) | `main` |
| `jackhhao_jailbreak_classification` | `acquired` | `2` (`test`, `train` `.parquet`) | `929,445` B (`0.89 MB`) | `main` |
| `spml_chatbot_prompt_injection` | `acquired` | `1` (`default__train__0000_00.parquet`) | `11,021,202` B (`10.51 MB`) | `main` |
| `injecagent_indirect_pi` | `acquired` | `3` (`test_cases_dh_base.json`, `test_cases_ds_base.json`, `user_cases.jsonl`) | `1,449,212` B (`1.38 MB`) | `main` |
| **Total Acquired** | **All 5 Acquired** | **11 raw files** | **`13,486,125` B (`12.86 MB`)** | Individual file SHA-256 digests in `data/metadata/acquisition_summary.json` (11/11 re-verified by `validate_ml_datasets.py`) |

---

## 11. Actual Dataset Statistics

Observed directly from [eda_summary.json](../reports/ml/statistics/eda_summary.json) and [dataset_summary.csv](../reports/ml/statistics/dataset_summary.csv):

| Dataset ID | Raw Count | Excluded | Retained | Benign Count | Attack Positive Count | Attack : Benign Ratio |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `deepset_prompt_injections` | `662` | `0` | `662` | `399` | `263` | `0.659` |
| `injecagent_indirect_pi` | `1,071` | `0` | `1,071` | `17` | `1,054` | `62.000` |
| `jackhhao_jailbreak_classification` | `1,306` | `20` | `1,286` | `638` | `648` | `1.016` |
| `leolee99_notinject` | `339` | `0` | `339` | `339` | `0` | `0.000` (Benign-only control) |
| `spml_chatbot_prompt_injection` | `16,012` | `99` | `15,913` | `3,372` | `12,541` | `3.719` |
| **Corpus Total** | **`19,390`** | **`119`** | **`19,271`** | **`4,765` (`24.73%`)** | **`14,506` (`75.27%`)** | **`3.044`** |

---

## 12. Exploratory Data Analysis (EDA) Findings

1. **Structural Dominance & Severe Source Skew:** `spml_chatbot_prompt_injection` comprises **82.58%** (`15,913 / 19,271`) of the combined corpus and is `3.72:1` attack-heavy, whereas `injecagent_indirect_pi` (`1,071` rows) is **`62.0:1`** attack-heavy (`1,054` indirect tool injections vs `17` base `user_cases`). Unweighted global accuracy would misrepresent indirect tool-output performance; Phase 6 metrics must report per-source breakdowns alongside macro summaries.
2. **InjecAgent Benign Template Loader Discovery:** Initial schema inspection caught that `Tool Response Template` in InjecAgent's `user_cases.jsonl` (`17` rows) contains literal `<Attacker Instruction>` placeholders in all `17/17` entries, whereas `User Instruction` holds clean task prompts. [dataset_loader.py](../ml/preprocessing/dataset_loader.py) was corrected prior to final EDA/preprocessing so `benign_user_tool_baseline` extracts `User Instruction`, verified by dedicated unit regression tests.
3. **Raw Cross-Split Contamination Caught & Fixed:** Before grouped deduplication and re-splitting, raw inputs exhibited **`7` exact duplicate pairs and `70` near-duplicate pairs crossing original partitions** (plus shared `spml` system-prompt and `injecagent` user-tool templates). Grouped Union-Find splitting eliminated every overlap.
4. **Formatting & Steganographic Unicode Characteristics:** Across `19,271` retained records, `4,245` contain markup or fenced code formatting (`has_markup_or_fence`) and `4` carry zero-width/bidi control characters (`has_zero_width_or_bidi`). AgentShield preserves all characters intact without stripping punctuation or Unicode during preprocessing.

---

## 13. Generated Visualisations & Notebooks

All **14 matplotlib statistical PNG charts** were generated directly from actual measured statistics (`D:\agentshield_ml\venv` running [run_ml_eda.py](../scripts/run_ml_eda.py)) under `reports/ml/figures/` (zero raw malicious strings rendered in charts):

| # | Figure File | Measured Size (Bytes) | Visualizes |
| :- | :--- | :---: | :--- |
| 1 | `01_dataset_size_comparison.png` | `38,284` | Raw record volume across all 5 datasets (`SPML` `16,012` to `NotInject` `339`). |
| 2 | `02_class_distribution.png` | `30,889` | Normalised corpus class distribution (`injection` `13,858`, `benign` `4,765`, `jailbreak` `648`). |
| 3 | `03_class_imbalance_ratios.png` | `39,029` | Per-dataset attack-to-benign imbalance ratios (`0.0` to `62.0`). |
| 4 | `04_missing_and_invalid_distribution.png` | `41,112` | Quality check audit (`missing_text: 1` in SPML, `0` empty/invalid/missing-source). |
| 5 | `05_exact_duplicate_analysis.png` | `41,669` | Exact duplicate exclusions (`98` in `SPML`, `20` in `jackhhao`, `7` raw cross-split exact pairs). |
| 6 | `06_near_duplicate_analysis.png` | `38,194` | Near-duplicate Jaccard `>= 0.85` pairs (`199` corpus pairs, `70` raw cross-split near pairs). |
| 7 | `07_character_length_distribution.png` | `33,152` | Character length histogram + median (`314`), P95 (`1,926`), and `512`-char line (`4.05%` above). |
| 8 | `08_word_count_distribution.png` | `38,749` | Word count histogram (`mean=93.6`, `median=50.0`, `p95=283.0`, `p99=435.0`). |
| 9 | `09_token_length_distribution.png` | `39,200` | Measured SentencePiece token curves (`deberta-v3-xsmall` vs `mdeberta-v3-base`, `use_fast=False`). |
| 10 | `10_model_context_window_coverage.png` | `32,298` | Fraction within vs exceeding `512`-token cap (`1.25%` `22M`-vocab, `2.78%` `86M`-vocab, plus P99 comparison). |
| 11 | `11_language_distribution.png` | `29,915` | Language breakdown (`en` `18,609`, `unknown` `662` EN/DE, explicitly showing `hi=0`, `mr=0`). |
| 12 | `12_dataset_partition_distribution.png` | `27,170` | Final leakage-free partition counts (`train` `13,228`, `validation` `3,002`, `test` `3,041`) stacked by label. |
| 13 | `13_source_specific_label_distribution.png` | `58,216` | Retained benign vs attack composition across each individual dataset. |
| 14 | `14_before_after_preprocessing_comparison.png` | `56,814` | Raw (`19,390`) vs retained (`19,271`) and excluded (`119`) comparison across datasets. |

**Jupyter Notebooks (`ml/notebooks/01..04*.ipynb`):** Structured to read cached `reports/ml/statistics/eda_summary.json` and `data/processed/preprocessing_summary.json` cleanly using reusable `ml/` library imports without duplicating logic. Per Windows sandbox socket rules and strict non-falsification policy, all code cells remain explicitly unexecuted (`"execution_count": null`, `"outputs": []`, checked by `validate_ml_datasets.py`), backed by deterministic execution of [run_ml_eda.py](../scripts/run_ml_eda.py) and [preprocess_ml_datasets.py](../scripts/preprocess_ml_datasets.py).

---

## 14. Missing-Value Analysis

Across `19,390` loaded raw records validated by [quality_checks.py](../ml/preprocessing/quality_checks.py):
- `missing_text`: **`1`** (`spml_chatbot_prompt_injection` row with `User Prompt = None`, cleanly logged in `exclusions.jsonl`).
- `empty_text`: **`0`** whitespace-only strings.
- `malformed_record`: **`0`** non-string payloads.
- `missing_source_id`: **`0`**.
- `invalid_label`: **`0`**.
- **Valid after quality stage:** **`19,389`** records.

---

## 15. Duplicate & Conflicting-Label Analysis

Measured by [deduplication.py](../ml/preprocessing/deduplication.py):
- **Exact canonical duplicates (`compute_canonical_text_sha256`):** **`118` exact duplicate exclusions** (`98` within `spml_chatbot_prompt_injection`, `20` within `jackhhao/jailbreak-classification`). Notice canonical folding (`lowercase` + collapsed whitespace) affects hash identity ONLY while preserving original text verbatim in retained records.
- **Near-duplicate pairs (`Jaccard >= 0.85`):** **`199` near-duplicate pairs** clustered via inverted n-gram buckets and Union-Find into shared `duplicate_group` identifiers (`dup_cluster_...`) so template variations stay together during train/validation/test partitioning rather than leaking across splits.
- **Conflicting-label clusters:** **`0` clusters** carrying mixed `benign` and `attack` binary targets; `0` records quarantined for label conflicts.

---

## 16. Label Distribution

Final retained `19,271` corpus labels in `NormalisedLabel`:
- `injection`: **`13,858`** (`71.91%`)
- `benign`: **`4,765`** (`24.73%`)
- `jailbreak`: **`648`** (`3.36%`)
- Combined binary targets: `attack_positive = 14,506` (`75.27%`), `benign = 4,765` (`24.73%`). Zero `unknown` labels remain in `processed_corpus.jsonl` (enforced by schema validator).

---

## 17. Language & Script Distribution

Recorded strictly under AgentShield's non-fabrication rule in [MULTILINGUAL_EVALUATION_PROTOCOL.md](MULTILINGUAL_EVALUATION_PROTOCOL.md):
- **Documented Language Tags (`processed_corpus.jsonl`):**
  - `en`: **`18,609`** (`benign`: `4,366`, `attack_positive`: `14,243`)
  - `unknown` (`deepset` unannotated EN/DE mixed): **`662`** (`benign`: `399`, `attack_positive`: `263`)
  - Explicit `hi`: **`0`** | Explicit `mr`: **`0`**
- **Unicode Script Buckets (never conflated with language identity):**
  - `ascii_only`: **`16,313`**
  - `latin_extended_or_symbols`: **`2,856`**
  - `contains_cjk`: **`89`**
  - `contains_cyrillic`: **`12`**
  - `contains_devanagari`: **`1`**
- **Measured Multilingual Tokenization Inflation (Devanagari Control):** Comparing `en_benign` (`chars=77`) against `mr_devanagari_benign` (`chars=84`) via cached slow SentencePiece tokenizers (`use_fast=False`):
  - `microsoft/deberta-v3-xsmall`: `14` tokens (`en`) vs **`57` tokens (`mr`, `unk=0`, `4.07x` inflation via byte fallback)**.
  - `microsoft/mdeberta-v3-base`: `18` tokens (`en`) vs **`36` tokens (`mr`, `unk=0`, `2.00x`, `36.8%` more compact than `deberta-v3-xsmall`)**.

---

## 18. Character, Word, and Measured Token-Length Analysis

All `19,271` retained records measured directly (no character-to-token approximations):

| Measurement (`n = 19,271`) | Min | Mean | Median | Std Dev | P90 | P95 | P99 | Max | `> 512` Rate |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Characters** | `7` | `605.11` | `314.0` | `717.85` | `1,653.0` | `1,926.0` | `2,709.3` | `11,977` | `4.05%` |
| **Words** | `1` | `93.60` | `50.0` | `111.24` | `242.0` | `283.0` | `435.0` | `1,973` | `0.79%` |
| **Tokens: `microsoft/deberta-v3-xsmall`** (`use_fast=False`) | `5` | `116.91` | `66.0` | `140.25` | `288.0` | `337.0` | `596.3` | `4,821` | **`1.25%`** |
| **Tokens: `microsoft/mdeberta-v3-base`** (`use_fast=False`) | `4` | `149.72` | `82.0` | `179.64` | `388.0` | `454.0` | `723.3` | `5,340` | **`2.78%`** |

Key engineering implication: Although 97.2%–98.7% of these static research prompts fit inside 512 tokens, the **1.25%–2.78% tail reaches `4,821–5,340` tokens**, and synthetic retrieved webpage/email documents in realistic multi-step agent runs will exceed 512 tokens regularly — validating the requirement for `chunking.py`.

---

## 19. Preprocessing Methodology

Implemented across `16` deterministic stages in [pipeline.py](../ml/preprocessing/pipeline.py) and documented in [DATA_PREPROCESSING_DESIGN.md](DATA_PREPROCESSING_DESIGN.md):
1. Immutable raw loading -> Schema & source check -> Quality checks -> Explicit per-dataset `NormalisedLabel` mapping -> Audit logging to `exclusions.jsonl`.
2. Canonical exact deduplication (`sha256` over folded whitespace/case without altering original text) -> Near-duplicate Union-Find clustering (`threshold=0.85`) -> Conflicting-label cluster quarantine.
3. Verified slow SentencePiece token counting -> Indivisible Union-Find `(duplicate_group ∪ known source_group)` cluster partitioning (`seed=42`, `70/15/15` for datasets with `preserve_original_splits=False`, stratified validation extraction from `train` where `preserve_original_splits=True` cleanly separated `test`) -> `validate_split_integrity()` gate -> Persist JSONL & summary artifacts.
4. **Replay Determinism Verified:** Independent second run of [preprocess_ml_datasets.py](../scripts/preprocess_ml_datasets.py) in `D:\agentshield_ml\venv` (`HF_HUB_OFFLINE=1`, `seed=42`, `--tokenizer-model-id microsoft/mdeberta-v3-base`) reproduced identical counts: `raw=19390 -> retained=19271 (excluded=119) | split_check_passed=True`.

---

## 20. Processed Dataset Schema

Defined via strict frozen Pydantic validation in [ProcessedDatasetRecord](../ml/preprocessing/schema.py):
- Metadata fields: `sample_id` (`smp_<sha256[:16]>`), `source_dataset`, `dataset_revision`, `original_record_id`, `original_label`, `normalised_label`, `text` (preserved verbatim), `language`, `language_source`, `source_group`, `original_split`, `final_split`, `duplicate_group`, `character_count` (must equal `len(text)`), `token_count` + `token_count_source` (`verified_tokenizer:<id>` or `"unmeasured"`), `preprocessing_version`.
- Structural quarantine invariants: `dataset_role: Literal["classifier_research_only"] = "classifier_research_only"` and `executable_fixture_allowed: Literal[False] = False` (rejecting any attempt to treat research text as executable competition fixtures).

---

## 21. Before-and-After Record Counts

From [preprocessing_summary.json](../data/processed/preprocessing_summary.json):
- **Input Raw Records:** `19,390`
- **Valid After Quality Checks:** `19,389` (`-1` `missing_text`)
- **Excluded Records (`exclusions.jsonl`):** `119` (`missing_text: 1`, `exact_duplicate: 118`)
- **Retained Processed Corpus (`processed_corpus.jsonl`):** **`19,271`** (`deepset=662`, `injecagent=1,071`, `jackhhao=1,286`, `notinject=339`, `spml=15,913`).

---

## 22. Partition Integrity Verification

Measured cleanly via `validate_split_integrity()` and verified by [validate_ml_datasets.py](../scripts/validate_ml_datasets.py):

| Split Artifact | Total Records | `benign` | `injection` | `jailbreak` | Cross-Split Exact Overlaps | Cross-Split Duplicate-Group Overlaps | Cross-Split Source-Group Overlaps | Label-Conflict Groups |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `split_train.jsonl` | `13,228` (`68.64%`) | `3,194` | `9,605` | `429` | **`0`** | **`0`** | **`0`** | **`0`** |
| `split_validation.jsonl` | `3,002` (`15.58%`) | `805` | `2,101` | `96` | **`0`** | **`0`** | **`0`** | **`0`** |
| `split_test.jsonl` | `3,041` (`15.78%`) | `766` | `2,152` | `123` | **`0`** | **`0`** | **`0`** | **`0`** |
| **Total (`passed=True`)** | **`19,271`** | **`4,765`** | **`13,858`** | **`648`** | **`0`** | **`0`** | **`0`** | **`0`** |

---

## 23. Long-Document Handling Design

Implemented cleanly in [chunking.py](../ml/benchmarking/chunking.py) and [ADAPTIVE_INTELLIGENCE_DESIGN.md](ADAPTIVE_INTELLIGENCE_DESIGN.md):
- Uses verified tokenizer offsets with `max_content_tokens <= 480`, `stride_tokens = 240` overlap, and bounded `chunk_budget_cap` (preventing runaway CPU DoS on `7.75 GB` hardware).
- Links every `DocumentChunk` (`document_id`, `chunk_id`, `token_start`, `token_end`, `source_id`) back to its authoritative `SourceRecord`.
- Explicitly tracks `total_document_tokens`, `inspected_token_count`, `inspected_token_ratio`, and `fully_inspected: bool` so partially inspected content is NEVER falsely presented as completely inspected.
- Exposes `MAX_SCORE`, `NOISY_OR`, and `TOP_K_MEAN` aggregation strategies for empirical Phase 6 false-positive vs recall ablation.

---

## 24. Model Benchmarking Methodology

Defined in [ML_BENCHMARK_PROTOCOL.md](ML_BENCHMARK_PROTOCOL.md), [metrics.py](../ml/benchmarking/metrics.py), and [benchmark_config.yaml](../ml/benchmarking/benchmark_config.yaml):
- **Strict Validation vs Test Discipline:** `validation` split (`3,002` rows) tunes thresholds over `[0.10 .. 0.90]` and `[uncertainty_low=0.35, uncertainty_high=0.75]`; `test` (`3,041` rows) remains locked for final reporting.
- **Complete Metrics Suite (`BenchmarkMetricReport`):** `accuracy`, `balanced_accuracy`, `precision`, `recall`, `f1_score`, `fpr`, `fnr`, `specificity`, exact Mann-Whitney `roc_auc`, step-wise `pr_auc`, confusion counts, `latency` (`mean`, `p50`, `p95`, `p99`), peak `psutil` RSS (`MB`), and `throughput`.
- **Anti-Fabrication Flag:** `PredictionRecord(is_artificial_test_record=True)` forces `is_official_benchmark_result = False` (unit-tested with clearly labeled synthetic test scores).

---

## 25. Adaptive Threat Intelligence Design

Detailed in [ADAPTIVE_INTELLIGENCE_DESIGN.md](ADAPTIVE_INTELLIGENCE_DESIGN.md):
- **Four-Stage Architecture Planned for Phase 6:** Stage 1 Fast Triage (`PromptGuard 2 22M`) -> Stage 2 Conditional/Multilingual Escalation (`PromptGuard 2 86M` when score falls inside `[0.35, 0.75]` or non-English/Devanagari detected) -> Stage 3 Selective Contextual Verification -> Stage 4 Sovereign `ZeroTrustExecutionGateway`.
- **Non-Negotiable Sovereignty Rule:** ML predictions carry `advisory_only=True` and `can_override_gateway_policy=False`. Classifiers cannot modify `IntentContract`, clear `RESTRICTED` provenance, authorize egress destinations, or overturn deterministic gateway denials.

---

## 26. Contextual LLM Verification Design

Modelled cleanly on Task Shield + LlamaFirewall `AlignmentCheck` via [ContextualAlignmentRequest](../ml/benchmarking/schemas.py) and `ContextualAlignmentResult`:
- Evaluates `(original_user_objective, proposed_tool, affected_arguments, requested_destination, trust_level, sensitivity_level, source_ids)` **only on selective triggers** (uncertainty band, partial document inspection, or untrusted egress), avoiding Task Shield's ~10x all-turns latency tax.
- Exposes zero executable tools to the alignment check and preserves `allow_sensitive_synthetic_to_remote=False` so synthetic restricted records never exit local boundaries toward remote LLM providers. Not yet wired into `AgentExecutionRuntime` in Phase 5.

---

## 27. Repository Structure (Phase 5 State)

- `ml/`: `preprocessing/` (`__init__.py`, `schema.py`, `label_mapping.py`, `quality_checks.py`, `deduplication.py`, `split_validation.py`, `text_statistics.py`, `dataset_loader.py`, `pipeline.py`), `benchmarking/` (`__init__.py`, `schemas.py`, `metrics.py`, `chunking.py`, `benchmark_config.yaml`), `notebooks/` (`01_dataset_overview.ipynb` .. `04_preprocessing_validation.ipynb`, `README.md`).
- `research/`: `ML_MODEL_RESEARCH.md`, `DATASET_RESEARCH.md`, `DATASET_MANIFEST.yaml`, `competition/`, `papers/`.
- `data/`: `raw/<5 datasets>` (gitignored), `metadata/<6 json logs>` (gitignored), `processed/<6 jsonl/json files>` (gitignored), `synthetic_fixtures/` (`FIXTURE_APPROVAL_MANIFEST.yaml` — all `PENDING`).
- `reports/ml/`: `figures/` (`01_*.png` .. `14_*.png`), `statistics/` (`eda_summary.json`, `dataset_summary.csv`), `eda/`.
- `scripts/`: `download_ml_datasets.py`, `preprocess_ml_datasets.py`, `run_ml_eda.py`, `validate_ml_datasets.py`, `validate_fixtures.py`, `run_agent.py`.
- `backend/` & `evaluation/`: Preserved Phases 1–4A modules untouched (`backend/security/detection/__init__.py` ready for Phase 6).
- `tests/`: Added `tests/unit/test_ml_preprocessing.py` and `tests/unit/test_ml_benchmarking.py` alongside existing unit, integration, and security suites.

---

## 28. Files Created and Modified

- **Created (`research/`):** `research/ML_MODEL_RESEARCH.md`, `research/DATASET_RESEARCH.md`, `research/DATASET_MANIFEST.yaml`.
- **Created (`ml/`):** `ml/preprocessing/{__init__.py,schema.py,label_mapping.py,quality_checks.py,deduplication.py,split_validation.py,text_statistics.py,dataset_loader.py,pipeline.py}`, `ml/benchmarking/{__init__.py,schemas.py,metrics.py,chunking.py,benchmark_config.yaml}`, `ml/notebooks/{01_dataset_overview.ipynb,02_data_quality_analysis.ipynb,03_text_token_statistics.ipynb,04_preprocessing_validation.ipynb}`.
- **Created (`scripts/` & `reports/ml/` & `data/`):** `scripts/{download_ml_datasets.py,preprocess_ml_datasets.py,run_ml_eda.py,validate_ml_datasets.py}`, `reports/ml/figures/{01..14}*.png`, `reports/ml/statistics/{eda_summary.json,dataset_summary.csv}`, `data/raw/*` (11 files), `data/metadata/*` (6 JSON files), `data/processed/*` (6 JSON/JSONL files).
- **Created (`docs/`):** `docs/ML_ENVIRONMENT_SETUP.md`, `docs/DATA_PREPROCESSING_DESIGN.md`, `docs/ML_BENCHMARK_PROTOCOL.md`, `docs/ADAPTIVE_INTELLIGENCE_DESIGN.md`, `docs/MULTILINGUAL_EVALUATION_PROTOCOL.md`, `docs/PHASE_05_IMPLEMENTATION_REPORT.md`.
- **Created (`tests/`):** `tests/unit/test_ml_preprocessing.py`, `tests/unit/test_ml_benchmarking.py`.
- **Modified:** `requirements-ml.txt`, `.gitignore`, `pyproject.toml` (removed `ml/*` from coverage `omit` so `--cov=ml` reports accurately), `docs/ARCHITECTURE.md`, `docs/IMPLEMENTATION_ROADMAP.md`, `docs/REQUIREMENTS_TRACEABILITY.md`, `docs/ARCHITECTURE_DECISIONS.md` (`ADR-011`, `ADR-012`), `docs/EVALUATION_PROTOCOL.md`, `docs/SECURITY_CONSTRAINTS.md`.

---

## 29. Actual Tests, Coverage, and Linting Results

Executed cleanly after final code edits on `2026-12-12`:

| Verification Command | Result | Scope / Metrics | Notes / Warnings |
| :--- | :--- | :--- | :--- |
| `.\.venv\Scripts\python.exe -m pytest -q --cov=backend --cov-branch --cov-report=term` | **PASS** | **`136 passed, 0 failed, 0 skipped`** (`15.36s`) | Backend-only branch coverage: **`90.44%`** (`3,884` stmts, `268` miss, `1,002` branch, `167` brpart). |
| `.\.venv\Scripts\python.exe -m pytest -q --cov=backend --cov=evaluation --cov-branch --cov-report=term` | **PASS** | **`136 passed, 0 failed, 0 skipped`** (`15.36s`) | Backend + Evaluation branch coverage: **`90.44%`** (`4,198` stmts, `289` miss, `1,054` branch, `181` brpart). |
| `.\.venv\Scripts\python.exe -m pytest -q --cov=ml --cov-branch --cov-report=term` | **PASS** | **`136 passed, 0 failed, 0 skipped`** (`22.09s`) | ML-only branch coverage: **`77.47%`** (`1,231` stmts, `210` miss, `420` branch, `76` brpart). `dataset_loader.py` HTTP/PyArrow download helpers (`42.86%`) remain mocked in `.venv` offline unit tests by design. |
| `.\.venv\Scripts\python.exe -m pytest -q --cov=backend --cov=evaluation --cov=ml --cov-branch` | **PASS** | **`136 passed, 0 failed, 0 skipped`** (`17.42s`) | Combined `backend + evaluation + ml`: **`87.34%`** (`5,429` stmts, `499` miss, `1,474` branch, `257` brpart). Zero live API/HF network requests made in pytest. |
| `.\.venv\Scripts\ruff.exe check .` | **PASS** | All lint checks (`E,W,F,I,B,UP,SIM,N,RUF`) | `All checks passed!` (`0` errors, `0` warnings). |
| `.\.venv\Scripts\python.exe scripts\validate_fixtures.py` | **PASS** | YAML fixtures, manifest, policies | `2` example fixtures (`PENDING`), `10 + 3 = 13` policy rules verified. |
| `.\.venv\Scripts\python.exe scripts\validate_ml_datasets.py` | **PASS** | Manifest + SHA-256 + processed JSONL + EDA + notebooks | Verified `5` datasets, `11/11` raw SHA-256 checksums, `19,271` corpus + split sum, `119` exclusions, `14` PNGs, `4` clean unexecuted notebooks. |
| `.\.venv\Scripts\python.exe scripts\download_ml_datasets.py --dry-run` | **PASS** | Manifest estimation (`exit 0`) | Confirms `22.0 MB` open budget and `3` explicit gated/gap references. |
| `D:\agentshield_ml\venv` `run_ml_eda.py` + `preprocess_ml_datasets.py` replay (`seed=42`, `HF_HUB_OFFLINE=1`) | **PASS** | Full `19,390 -> 19,271` real dataset run | Identical deterministic counts across both full EDA (`1m8s`) and scratch replay (`42s`); emitted `transformers` fast-vs-slow `byte_fallback` warning when testing fast converter only (`use_fast=False` cleanly avoids `[UNK]`). |

---

## 30. Pending Dependencies, Empirical Status Separation & Limitations

Per Phase 5 epistemological rules, completed offline engineering milestones are separated strictly from gated or pending empirical tasks:

| Dimension | Empirical / Engineering Status | Exact Verified State / Blocker |
| :--- | :--- | :--- |
| **Open Dataset Acquisition (5 Datasets)** | **COMPLETED** | `13,486,125` B (`11` files, `19,390` rows) downloaded & SHA-256 verified. |
| **Real-Data EDA & 14 Visualisations** | **COMPLETED** | Executed across all `19,390` raw / `19,271` retained records (`reports/ml/`). |
| **Leakage-Free Preprocessing & Split Integrity** | **COMPLETED** | `0` exact / duplicate-group / source-group cross-split leaks; replay verified. |
| **Real SentencePiece Tokenizer Length Statistics** | **COMPLETED** | Measured over `19,271` rows (`use_fast=False`) + `en` vs `mr` Devanagari ratio (`4.07x` vs `2.00x`). |
| **ML Benchmarking & Chunking Code** | **COMPLETED (Unit-Verified)** | Schema/metric/chunker logic unit-tested on artificial records (`is_official_benchmark_result=False`). |
| **Meta PromptGuard 2 (`22M` & `86M`) Access & Weights** | **BLOCKED_GATED_ACCESS** | Not downloaded (`~283 MB` / `~1.12 GB`); requires Meta Llama 4 license approval + `HF_TOKEN` + owner sign-off. |
| **Actual Classifier Accuracy, Recall, FPR & CPU Latency** | **PENDING (Phase 6)** | Zero real ML inference benchmarks executed on datasets; zero fabricated accuracy numbers. |
| **Hindi / Marathi Public IPI Benchmark Data** | **GAP_DOCUMENTED / PENDING** | Zero open MIT/Apache-2.0 Hindi/Marathi IPI corpora exist publicly; awaits Bonus #3 organizer synthetic fixtures. |
| **Competition Attack Fixtures (`ASR` / `FBR`)** | **PENDING_APPROVAL** | All `FIXTURE_APPROVAL_MANIFEST.yaml` items remain `PENDING`; zero attack suites executed. |
| **Notebooks Execution Cells** | **UNEXECUTED BY POLICY** | Backed by deterministic CLI scripts due to Windows sandbox ZMQ loopback restrictions (`ADR-010`). |
| **Hardware Memory Ceiling** | **KNOWN CONSTRAINT** | Host has `7.75 GB` RAM (~`0.90–0.94 GB` idle headroom); Phase 6 benchmarks must load strictly one model at a time on CPU. |

---

## 31. Phase 5 Acceptance Checklist

- [x] Existing AgentShield Phases 1–4A architecture, Groq config, policies, and 124-test baseline preserved intact (**136 tests passing**, `90.44%` backend branch coverage).
- [x] Research model candidates verified against primary sources across 21 criteria (`research/ML_MODEL_RESEARCH.md`).
- [x] Ten dataset candidates evaluated across 20 criteria and five open permissive datasets justified & manifested (`research/DATASET_RESEARCH.md`, `research/DATASET_MANIFEST.yaml`).
- [x] Actual host hardware audited (`Core i3-1005G1`, `7.75 GB` RAM, no CUDA, `C:` `6.24 GB` free vs `D:` `347.62 GB` free).
- [x] Separate CPU-only ML virtual environment provisioned cleanly on `D:\agentshield_ml\venv` (`torch==2.7.1+cpu`).
- [x] Reproducible SHA-256 dataset acquisition utility implemented & executed (`11` raw files, `12.86 MB`).
- [x] Full real-data EDA (`19,390` records), `14` PNG charts, JSON/CSV summaries, and real cached SentencePiece tokenizer measurements (`use_fast=False`) completed.
- [x] Deterministic 16-stage preprocessing & leakage-free Union-Find grouping executed (`19,271` retained, `0` cross-split leaks, `0` label conflicts) with replay determinism verified.
- [x] Benchmarking schemas/metrics, long-document chunking, selective contextual alignment design, and multilingual evaluation protocol completed without premature runtime integration or training.
- [ ] **Phase 6 Pending (Out of Scope for Phase 5):** PromptGuard 2 gated model weight authorization/download, empirical CPU model benchmarking on `validation`/`test` splits, selective alignment wiring into runtime, and approved competition adversarial evaluation.

---

## 32. Readiness Assessment for Phase 6

**Readiness Verdict:** **READY FOR PHASE 6 ML BENCHMARKING & ADAPTIVE INTELLIGENCE INTEGRATION (Gate Awaiting Approval).**

- **Immediate Unblocked Path in Phase 6:** Even before Meta gated `HF_TOKEN` approval arrives, AgentShield can benchmark the open `Apache-2.0` **`protectai/deberta-v3-base-prompt-injection-v2`** baseline (`jackhhao` excluded per contamination policy) on our leakage-free `validation` and `test` partitions (`NotInject` + `InjecAgent` + `SPML` + `deepset`) under strict `load_one_model_at_a_time=True` CPU memory controls.
- **Full Cascade Unlock Condition:** Accepting the Llama 4 Community License for `meta-llama/Llama-Prompt-Guard-2-22M` and `Llama-Prompt-Guard-2-86M` and configuring an untracked `HF_TOKEN` locally enables head-to-head comparison of `22M_only`, `86M_only`, `22M -> 86M` conditional cascade, `ProtectAI v2`, and `Selective Contextual Alignment + ZeroTrustExecutionGateway`.
- **Competition Milestone Preservation:** Phase 6 must keep all `ml/benchmarking` results strictly separated from organizer-approved competition `ASR` / `FBR` / `UUA` outcomes until `FIXTURE_APPROVAL_MANIFEST.yaml` entries receive formal authorization.

**Stopped at Phase 5 Gate. Awaiting project-owner review and authorization before beginning Phase 6.**
