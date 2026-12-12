# AgentShield ML Environment Setup & Hardware Audit

**Audit Date:** 2026-12-12  
**Project:** AgentShield (Incursion 2027 — Track: Rogue Protocol `RP-2`)  
**Scope:** Actual host hardware measurements, CPU-only separate virtual environment architecture, storage planning, and credential rules.

---

## 1. Verified Host Hardware Specifications

All hardware telemetry below was measured directly from Windows APIs (`GlobalMemoryStatusEx`, `GetLogicalProcessorInformationEx`, Windows Registry processor/display nodes, `shutil.disk_usage`, and `nvidia-smi` lookup) on the active development machine:

| Component | Measured Value | Engineering Implication |
| :--- | :--- | :--- |
| **Operating System** | `Windows 11` (`Windows-11-10.0.26200-SP0`, Version `10.0.26200`) | Subject to previously documented Windows sandbox socketpair/loopback limits (`ADR-010`); Jupyter `.ipynb` execution cannot rely on ZMQ sockets inside the restricted sandbox and must be backed by deterministic CLI scripts. |
| **CPU Model** | `Intel(R) Core(TM) i3-1005G1 CPU @ 1.20GHz` (`~1190 MHz`) | Entry dual-core mobile Ice Lake processor (`x86_64` / `AMD64`). Suitable for lightweight encoder **inference** (22M/86M batched offline evaluation) with patience; **unsuitable for multi-epoch transformer training**. |
| **CPU Core Count** | **`2` Physical Cores / `4` Logical Cores** | Keep `num_workers=0` in DataLoaders/EDA scripts and limit intra-op threads carefully (`torch.set_num_threads(2..4)`). |
| **System RAM** | **`7.75 GB` Installed / `0.90 GB` Available at Audit (`88%` Memory Load)** | Tight active memory ceiling! Heavy datasets (>1 GB in memory) or loading `Llama-Prompt-Guard-2-86M` (~1.12 GB weights) alongside `ProtectAI-v2` (738 MB) simultaneously will trigger OS paging/OOM. **Load at most one model at a time and stream/process compact datasets.** |
| **GPU & CUDA** | `Intel(R) UHD Graphics` (Driver `30.0.100.9864`, integrated shared memory `0x40000000` / 1 GB nominal) — **NO NVIDIA GPU / `NO_NVIDIA_SMI` / CUDA Unavailable** | **Do NOT install CUDA PyTorch builds** (~2.5–3.5 GB dead weight with zero GPU acceleration). Strictly target **PyTorch CPU wheels (`whl/cpu`)**. |
| **Disk Storage (`C:\`)** | `115.93 GB` total / `109.71 GB` used / **`6.22 GB` free** | Workspace repository and `.venv` live on `C:\`. Disk headroom on `C:\` is severely constrained! Large caches (`HF_HOME`, `uv` cache) and heavyweight weights must stay off `C:\` or use `D:\`. |
| **Disk Storage (`D:\`)** | `359.75 GB` total / `10.10 GB` used / **`349.65 GB` free** | Ample local SSD/HDD capacity for separate ML virtualenv / `uv` / Hugging Face caches (`D:\agentshield_ml_env` or `D:\hf_cache`) if approved by owner. |
| **Python & Package Manager** | Python `3.12.14` (`.venv`), `uv` (`<user-home>\.local\bin\uv.exe`) | Preserve `.venv` cleanly (`124` passing tests); use `uv venv` with Python `3.12.14` to isolate ML packages cleanly. |

---

## 2. Recommended Separate ML Environment Architecture

To preserve the lightweight backend `.venv` (FastAPI, Pydantic, PyYAML, NetworkX, pytest, Ruff) while enabling scientific EDA, PyArrow Parquet parsing, scikit-learn metrics, Matplotlib plotting, and future CPU PyTorch inference:

1. **Keep `.venv` untouched:** Zero PyTorch/NumPy/Pandas/Transformers packages are installed into `.venv`.
2. **Installed Separate CPU-Only ML Environment (`D:\agentshield_ml\venv`):**
   - Python: `3.12.14` (created cleanly via `uv venv --python 3.12` on `D:\agentshield_ml\venv`, preserving `.venv` untouched).
   - PyTorch CPU-only wheel index: `https://download.pytorch.org/whl/cpu` (installed `torch==2.7.1+cpu`, avoiding ~2.5 GB of unused NVIDIA CUDA libraries).
   - Verified installed stack (matching [requirements-ml.txt](../requirements-ml.txt)):
     - `torch==2.7.1+cpu` (`torch.cuda.is_available() == False`), `transformers==4.57.6`, `tokenizers==0.22.2`, `huggingface-hub==0.36.2`, `safetensors==0.8.0`, `sentencepiece==0.2.3`, `protobuf==7.37.0`
     - `datasets==3.6.0`, `pyarrow==20.0.0`, `pandas==2.3.3`, `numpy==2.2.6`, `scikit-learn==1.10.0` (`scikit-learn` / `1.x` pin), `matplotlib==3.11.2`, `psutil==7.2.2`
     - `jupyter==1.1.1`, `ipykernel==6.31.0`, `nbformat==5.11.1`, `jupyterlab==4.6.7`, `notebook==7.6.6`
     - Shared workspace serialization: `pydantic==2.14.4`, `PyYAML==6.0.4`, `python-dotenv==1.2.4`
   - **Verified Dependency Nuance (`protobuf >= 7.36.1`):** `sentencepiece==0.2.3` was compiled against protobuf gencode `7.36.1`; earlier `protobuf==5.29.6` failed with `google.protobuf.runtime_version.VersionError`, which was resolved by pinning `protobuf>=7.36.1,<8.0.0` (`7.37.0` installed).
   - **Verified SentencePiece Tokenizer Nuance (`use_fast=False`):** `transformers` emits a `UserWarning` when converting SentencePiece tokenizers with `byte_fallback` to fast tokenizers (`DebertaV2Converter`), noting fast tokenizers do not implement `byte_fallback` and may emit `[UNK]` on rare UTF-8 bytes. `ml/preprocessing/text_statistics.py` and `scripts/run_ml_eda.py` therefore pin `use_fast=False` for exact SentencePiece measurement.
3. **Cache & Storage Isolation (`D:\agentshield_ml`):**
   - `UV_CACHE_DIR=D:\agentshield_ml\uv_cache` and `HF_HOME=D:\agentshield_ml\hf_cache`.
   - Measured post-setup storage (`D_ML_GB`): `3.647 GB` total across `D:\agentshield_ml` (`venv` + caches + open tokenizer files), keeping `C:\` free space intact (`6.24 GB` free) and `D:\` at `347.62 GB` free.
4. **Credential Hygiene:**
   - Hugging Face gated models (`meta-llama/Llama-Prompt-Guard-2-22M`, `Llama-Prompt-Guard-2-86M`) require explicit license acceptance at Hugging Face plus an authenticated `HF_TOKEN` configured purely in untracked `.env` or Hugging Face credential cache — never logged or committed.
   - Existing `LLM_API_KEY` (Groq) remains strictly isolated in `.env` and is **never** accessed by offline dataset EDA/preprocessing utilities.

---

## 3. Verification Procedure (Zero Training)

Once authorized, verify the ML environment using a non-network, non-training local computation checking CPU tensor execution, package versions, and available RAM:

```powershell
# Example verification inside separate ML environment:
<ml_python> -c "import torch, transformers, datasets, sklearn, pandas, numpy, matplotlib, pyarrow, psutil; x=torch.ones((2,2)); print('TORCH_CPU:', torch.__version__, 'CUDA:', torch.cuda.is_available(), 'SUM:', float(x.sum())); print('RAM_AVAIL_GB:', round(psutil.virtual_memory().available/(1024**3), 2))"
```
