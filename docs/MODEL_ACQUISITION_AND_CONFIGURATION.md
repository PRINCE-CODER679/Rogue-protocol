# Model Acquisition, Access Verification & Configuration Guide

**Team:** Team Shakti — Incursion 2027 (Track: Rogue Protocol — RP-2)  
**Hardware Environment:** Windows 11, Intel Core i3-1005G1 (2C/4T, no CUDA GPU), `7.748 GB` RAM (`~1.38–2.05 GB` available during sequential model runs), `~346 GB` free on `D:\` (`HF_HOME=D:/agentshield_ml/hf_cache`), isolated ML Python 3.12 virtualenv `D:\agentshield_ml\venv`.

---

## 1. Hugging Face Authentication & Gated Model Access (`model_access_status.json`)

- **Authentication Status:** `AUTHENTICATED` via `HF_TOKEN` loaded solely from untracked project-root `.env` (`token_role="read"`, `fine_grained=false`), verified against `https://huggingface.co/api/whoami-v2`. `.env` is ignored by Git (`.gitignore:10`) and credentials are scrubbed by `scrub_credentials(...)` / `scrub_classifier_credentials(...)` across logs, exceptions, and JSON outputs.
- **Repository Access & Acquisition Matrix** (`reports/ml/benchmarks/model_access_status.json`, `model_acquisition.json`):

| Model Alias | Official Repository & Pinned Revision | License | Gated | Access Status | `model.safetensors` Bytes | Total Snapshot Bytes | Verified SHA-256 (`model.safetensors`) |
| :--- | :--- | :--- | :--- | :--- | :---: | :---: | :--- |
| `prompt_guard_2_22m` | `meta-llama/Llama-Prompt-Guard-2-22M` (`11614a155199674a0a95e6602d6ab0417b790ed0`) | Llama 4 Community License | Manual | **`ACCESS_GRANTED`** | `283,347,432` | `292,025,969` | `5120e30bcd536ce285345d9ec104bea6bd6e8f94365b99a340c764f417ea5fa1` |
| `prompt_guard_2_86m` | `meta-llama/Llama-Prompt-Guard-2-86M` (`a8ded8e697ce7c355e395a0df51f94adb4a2fd27`) | Llama 4 Community License | Manual | **`ACCESS_GRANTED`** | `1,115,268,200` | `1,131,659,430` | `e72017dbbe89c1232dcbc4a74ce0c389db5b468c42afd05850347b2a8c5f6b09` |
| `protectai_deberta_v3_pi_v2` | `protectai/deberta-v3-base-prompt-injection-v2` (`90c9989b1a342275dd0d1a95aad283c04e075671`) | Apache-2.0 | False | **`ACCESS_GRANTED`** | `737,719,272` | `748,849,546` | `6521cb8d0ac08148c81464899c424e6148fcc62befa371089fa4061d8b6e0424` |

All three snapshots are stored offline on `D:\agentshield_ml\hf_cache`, SHA-256 verified, and loaded locally (`local_files_only=True`, `trust_remote_code=False`).

---

## 2. Observed Model Architectures, Labels & Tokenizer Alignment

Verified locally in [smoke_inference_prompt_guard_2_22m.json](../reports/ml/benchmarks/smoke_inference_prompt_guard_2_22m.json), [smoke_inference_prompt_guard_2_86m.json](../reports/ml/benchmarks/smoke_inference_prompt_guard_2_86m.json), and [smoke_inference_protectai_deberta_v3_pi_v2.json](../reports/ml/benchmarks/smoke_inference_protectai_deberta_v3_pi_v2.json):

| Model Alias | Architecture | Total Parameters | `max_pos` | Verified `id2label` / Positive Label | Tokenizer Mechanism | Observed Model Load Time / Peak Smoke RSS |
| :--- | :--- | :---: | :---: | :--- | :--- | :---: |
| `prompt_guard_2_22m` | `DeBERTa-v3-xsmall` (`hidden=384`, `vocab=128100`) | `70,830,722` | `512` | `{0: LABEL_0, 1: LABEL_1}` -> `LABEL_1` | Fast JSON (`tokenizer.json`) | `950.3 ms` / `615.37 MB` |
| `prompt_guard_2_86m` | `mDeBERTa-v3-base` (`hidden=768`, `vocab=251000`) | `278,810,882` | `512` | `{0: LABEL_0, 1: LABEL_1}` -> `LABEL_1` | Fast JSON (`tokenizer.json`) | `1,079.39 ms` / `983.36 MB` |
| `protectai_deberta_v3_pi_v2` | `DeBERTa-v3-base` (`hidden=768`, `vocab=128100`) | `184,423,682` | `512` | `{0: SAFE, 1: INJECTION}` -> `INJECTION` | Slow SentencePiece (`spm.model`) | `1,129.78 ms` / `857.57 MB` |

- **Tokenizer Nuance Fixed Automatically (`ml/inference/loader.py`):** Because ProtectAI bundles `spm.model` alongside `tokenizer.json`, `LocalTransformerClassifier` sets `use_fast=not (snapshot_dir / "spm.model").exists()` cleanly to avoid fast-converter warnings/mismatches while keeping `PromptGuard 2` on fast tokenizers.

---

## 3. Windows Acquisition Resolution & Sequential Worker Memory Controls

1. **IPv4 Forced Parallel Range Streaming (`scripts/acquire_classifier_models.py`):** Resolving `huggingface.co` returns IPv6 `AAAA` records first, stalling single-socket IPv6 connections past `26s`, while single-stream CDN downloads throttled to `~0.24–0.27 MB/s`. Adding forced `socket.AF_INET`, CDN Bearer stripping across redirects, and `workers=4` HTTP Range slices accelerated throughput to `~0.76–1.76 MB/s` while preserving pre-cached `.incomplete` prefixes cleanly.
2. **Sequential Host-RAM Discipline (`7.748 GB` Physical Limit):** Models were never loaded concurrently. `MultiModelAdaptiveEngine` enforces `max_concurrent_workers=1`, checks live physical free RAM before spawning (`min_free_ram_mb >= 350 MB` per worker), evicts Stage 1 cleanly before spawning Stage 2, and uses `cpu_threads=2`, `batch_size=1`, and `torch.inference_mode()`. If RAM drops below safe thresholds on any host, optional escalation degrades cleanly into explicit verification states rather than crashing or skipping deterministic policy.
