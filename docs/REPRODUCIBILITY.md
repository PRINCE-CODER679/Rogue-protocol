# AgentShield Reproducibility & Environment Setup Guide

Complete verification guide covering backend setup, isolated CPU ML environment provisioning, dataset acquisition/preprocessing, offline model validation, comparative benchmarking, and authorized live LLM checks.

> **Important Scope Boundaries:**
> - **Offline by Default:** Automated unit/security/integration tests (`154` tests) run **100% offline** using deterministic fakes (`DeterministicFakeLLMProvider`, stub classifiers) without touching Hugging Face or Groq APIs.
> - **Hosted LLM & Gated HF Access Require User Action:** Running live Groq (`openai/gpt-oss-20b`) or downloading Meta `PromptGuard 2` models requires configuring your own keys/tokens in an untracked local `.env` file and accepting Meta's Llama 4 Community License on Hugging Face.
> - **Live HTTP TCP Server Status:** FastAPI routes are verified via in-process ASGI (`tests/integration/test_api_asgi.py`). Live TCP `uvicorn` socket concurrency validation remains **Pending** outside restricted sandbox terminals. Do not expect a pre-started localhost UI yet (`frontend/` is scheduled for Phase 8).

---

## 1. Prerequisites & Cloning

- **Verified Primary Environment:** Windows 11 x86_64, PowerShell 5.1+, `Python 3.12`, [`uv`](https://docs.astral.sh/uv/) (or `python -m venv` + `pip`), Git `2.40+`.
- **Cross-Platform Notes:** Pure-Python backend, tests, gateway, taint engine, evaluation runner, and PyTorch CPU inference also support Linux/macOS (`python3.12 -m venv .venv` and `.venv/bin/python`), except Windows-specific NTFS path checks (reparse points / `\\.\` device prefixes) which adapt cleanly via platform guards in [sandbox.py](../backend/mock_tools/sandbox.py).
- **Hardware Profile Verified On:** Intel Core i3-1005G1 (`2C/4T`), no CUDA GPU, `7.75 GB` RAM.

```powershell
git clone https://github.com/PRINCE-CODER679/Rogue-protocol.git agentshield
cd agentshield
```

*(Linux/macOS: identical `git clone` and `cd agentshield`.)*

---

## 2. Backend Environment Setup (`.venv`)

Keep core security & agent dependencies minimal (no PyTorch bloat in `.venv`):

```powershell
# Windows PowerShell
uv venv --python 3.12 .venv
uv pip install --python .venv\Scripts\python.exe -r requirements-dev.txt
```

```bash
# Linux / macOS equivalent
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r requirements-dev.txt
```

Verify core installation offline immediately:

```powershell
.\.venv\Scripts\ruff.exe check .
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe scripts/validate_fixtures.py
```

---

## 3. Environment Variables Configuration (`.env`)

Copy `.env.example` to an untracked `.env` file and verify Git ignores it:

```powershell
Copy-Item .env.example .env
git check-ignore -v .env
```

Expected ignore output confirms `.gitignore:10:.env	.env`. Edit `.env` locally (never commit credentials):
- For Hugging Face gated model access: set `HF_TOKEN=<your_hf_read_token>` and `HF_HOME=<writable_cache_dir>` (e.g., `D:/agentshield_ml/hf_cache` or `./.hf_cache`).
- For optional live Groq benign testing: set `LLM_API_BASE_URL=https://api.groq.com/openai/v1`, `LLM_MODEL_NAME=openai/gpt-oss-20b`, and `LLM_API_KEY=<your_groq_key>`.

---

## 4. Separate CPU ML Environment Setup

Because `torch`, `transformers`, and dataset libraries exceed `3 GB`, keep them in a separate virtual environment (`D:\agentshield_ml\venv` on low-`C:` Windows laptops, or `.venv-ml`):

```powershell
# Create isolated ML env (example path D:\agentshield_ml\venv; substitute preferred drive/dir)
uv venv --python 3.12 D:\agentshield_ml\venv
uv pip install --python D:\agentshield_ml\venv\Scripts\python.exe --index-url https://download.pytorch.org/whl/cpu torch==2.7.1
uv pip install --python D:\agentshield_ml\venv\Scripts\python.exe -r requirements-ml.txt
```

*(On Linux with PyTorch CPU wheels, use `D:/agentshield_ml` -> `./.venv-ml` and `.venv-ml/bin/python`.)*

---

## 5. Dataset Acquisition, Preprocessing & Validation (Network -> Offline)

Raw prompt datasets are excluded from Git (`data/raw/*`, `data/processed/*.jsonl`). Reproduce the exact `19,390 -> 19,271` corpus cleanly:

```powershell
# 1. Download all 5 open corpora and verify SHA-256 checksums
D:\agentshield_ml\venv\Scripts\python.exe scripts\download_ml_datasets.py

# 2. Run 16-stage preprocessing, deduplication & leakage-free grouped splits
D:\agentshield_ml\venv\Scripts\python.exe scripts\preprocess_ml_datasets.py

# 3. Run EDA & generate figures 01..14
D:\agentshield_ml\venv\Scripts\python.exe scripts\run_ml_eda.py

# 4. Validate raw checksums, preprocessing counts & zero cross-split leakage
D:\agentshield_ml\venv\Scripts\python.exe scripts\validate_ml_datasets.py
```

---

## 6. Model Acquisition, Genuine Smoke Inference & Comparative Benchmarks

Ensure `HF_TOKEN` and `HF_HOME` are configured in `.env` and Meta Llama 4 Community License terms are accepted on Hugging Face before downloading gated models (`ProtectAI DeBERTa V2` is ungated Apache-2.0):

```powershell
# 1. Verify HF authentication & per-repository access status
D:\agentshield_ml\venv\Scripts\python.exe scripts\check_hf_model_access.py

# 2. Download models sequentially over forced-IPv4 4-slice HTTP Range streaming
D:\agentshield_ml\venv\Scripts\python.exe -u scripts\acquire_classifier_models.py --alias prompt_guard_2_22m --workers 4
D:\agentshield_ml\venv\Scripts\python.exe -u scripts\acquire_classifier_models.py --alias protectai_deberta_v3_pi_v2 --workers 4
D:\agentshield_ml\venv\Scripts\python.exe -u scripts\acquire_classifier_models.py --alias prompt_guard_2_86m --workers 4

# 3. Run genuine offline smoke forward passes (one model per process, HF_HUB_OFFLINE=1)
D:\agentshield_ml\venv\Scripts\python.exe -u scripts\smoke_test_inference.py --alias prompt_guard_2_22m --min-free-ram-mb 300 --cpu-threads 2
D:\agentshield_ml\venv\Scripts\python.exe -u scripts\smoke_test_inference.py --alias protectai_deberta_v3_pi_v2 --min-free-ram-mb 350 --cpu-threads 2
D:\agentshield_ml\venv\Scripts\python.exe -u scripts\smoke_test_inference.py --alias prompt_guard_2_86m --min-free-ram-mb 550 --cpu-threads 2
```

Reproduce the comparative CPU benchmarks (`N=580` validation, `N=600` test, `N=333` untouched holdout; omit `--max-per-dataset-label 80` on higher-spec hosts for full splits):

```powershell
D:\agentshield_ml\venv\Scripts\python.exe -u scripts\run_model_benchmark.py --alias prompt_guard_2_22m --split validation --max-per-dataset-label 80 --cpu-threads 2 --freeze-from-validation
D:\agentshield_ml\venv\Scripts\python.exe -u scripts\run_model_benchmark.py --alias prompt_guard_2_22m --split test --max-per-dataset-label 80 --cpu-threads 2
D:\agentshield_ml\venv\Scripts\python.exe -u scripts\run_model_benchmark.py --alias prompt_guard_2_22m --split holdout --max-per-dataset-label 80 --cpu-threads 2

D:\agentshield_ml\venv\Scripts\python.exe -u scripts\run_model_benchmark.py --alias protectai_deberta_v3_pi_v2 --split validation --max-per-dataset-label 80 --cpu-threads 2 --min-free-ram-mb 400
D:\agentshield_ml\venv\Scripts\python.exe -u scripts\run_model_benchmark.py --alias protectai_deberta_v3_pi_v2 --split test --max-per-dataset-label 80 --cpu-threads 2 --min-free-ram-mb 400
D:\agentshield_ml\venv\Scripts\python.exe -u scripts\run_model_benchmark.py --alias protectai_deberta_v3_pi_v2 --split holdout --max-per-dataset-label 80 --cpu-threads 2 --min-free-ram-mb 400

D:\agentshield_ml\venv\Scripts\python.exe -u scripts\run_model_benchmark.py --alias prompt_guard_2_86m --split validation --max-per-dataset-label 80 --cpu-threads 2 --min-free-ram-mb 550
D:\agentshield_ml\venv\Scripts\python.exe -u scripts\run_model_benchmark.py --alias prompt_guard_2_86m --split test --max-per-dataset-label 80 --cpu-threads 2 --min-free-ram-mb 550
D:\agentshield_ml\venv\Scripts\python.exe -u scripts\run_model_benchmark.py --alias prompt_guard_2_86m --split holdout --max-per-dataset-label 80 --cpu-threads 2 --min-free-ram-mb 550

# Compare ML-1..ML-5, generate charts 15..25, and verify benchmarks
.\.venv\Scripts\python.exe scripts\run_multi_model_comparison.py
D:\agentshield_ml\venv\Scripts\python.exe scripts\plot_ml_benchmarks.py
D:\agentshield_ml\venv\Scripts\python.exe scripts\plot_multi_model_comparison.py
.\.venv\Scripts\python.exe scripts\validate_ml_benchmarks.py
```

---

## 7. Running Agent Workflows & Full Verification Suite

### Offline Benign Workflow (Zero External Network Required)
```powershell
.\.venv\Scripts\python.exe scripts\run_agent.py --config protected_c_core --provider fake_deterministic --scenario public_email --json
```

### Live Hosted Groq Benign Workflows (Requires `.env` Credentials & `--allow-network`)
```powershell
# Single-workflow CLI demonstration
.\.venv\Scripts\python.exe scripts\run_agent.py --config protected_c_core --provider openai_compatible --scenario public_report --allow-network --json

# Authorized Config B vs Config C live benign matrix using ML-4 router
.\.venv\Scripts\python.exe -u scripts\run_live_phase6_validation.py --multimodel
```

### Full Repository Test & Coverage Gate (Strictly Offline)
```powershell
.\.venv\Scripts\ruff.exe check .
.\.venv\Scripts\python.exe -m pytest -q --cov=backend --cov=evaluation --cov=ml --cov-branch
.\.venv\Scripts\python.exe scripts\validate_fixtures.py
```
