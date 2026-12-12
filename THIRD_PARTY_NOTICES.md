# Third-Party Licenses & Research Attributions

> **Repository License Status:** No repository-wide open-source or proprietary software license file (`LICENSE`) has been assigned yet for original Team Shakti code, pending explicit owner selection. This notice documents third-party research, model weights, datasets, and libraries referenced or used locally.

---

## 1. Pretrained ML Classifier Candidates (Not Redistributed)

Binary model weights (`.safetensors`, tokenizers, and Hugging Face snapshots) are **excluded from this repository** via `.gitignore` and stored only in the developer's external local cache (`HF_HOME`). Reviewers must acquire weights independently under upstream license terms:

| Model Identifier | Pinned Revision | License | Redistribution Status | Source |
| :--- | :--- | :--- | :--- | :--- |
| `meta-llama/Llama-Prompt-Guard-2-22M` | `11614a155199674a0a95e6602d6ab0417b790ed0` | Meta Llama 4 Community License (gated) | **Not redistributed** (`scripts/acquire_classifier_models.py`) | [Hugging Face](https://huggingface.co/meta-llama/Llama-Prompt-Guard-2-22M) |
| `meta-llama/Llama-Prompt-Guard-2-86M` | `a8ded8e697ce7c355e395a0df51f94adb4a2fd27` | Meta Llama 4 Community License (gated) | **Not redistributed** (`scripts/acquire_classifier_models.py`) | [Hugging Face](https://huggingface.co/meta-llama/Llama-Prompt-Guard-2-86M) |
| `protectai/deberta-v3-base-prompt-injection-v2` | `90c9989b1a342275dd0d1a95aad283c04e075671` | Apache-2.0 | **Not redistributed** (`scripts/acquire_classifier_models.py`) | [Hugging Face](https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2) |

---

## 2. Public Research Datasets (Raw Records Excluded)

Raw parquet/JSONL downloads and processed splits (`processed_corpus.jsonl`, `split_*.jsonl`, `exclusions.jsonl`) are **excluded from version control** to keep this repository lightweight and respect upstream distributions. Non-text checksum/count metadata (`data/metadata/*.json`, `data/processed/preprocessing_summary.json`), acquisition scripts, and aggregate benchmark summaries are included for reproducibility:

| Dataset ID | Upstream Source | License | Inclusion Policy | Source URL |
| :--- | :--- | :--- | :--- | :--- |
| `deepset_prompt_injections` | `deepset/prompt-injections` | Apache-2.0 | Metadata + checksums only | [Hugging Face](https://huggingface.co/datasets/deepset/prompt-injections) |
| `leolee99_notinject` | `leolee99/NotInject` | MIT | Metadata + checksums only | [Hugging Face](https://huggingface.co/datasets/leolee99/NotInject) |
| `jackhhao_jailbreak_classification` | `jackhhao/jailbreak-classification` | Apache-2.0 | Metadata + checksums only | [Hugging Face](https://huggingface.co/datasets/jackhhao/jailbreak-classification) |
| `spml_chatbot_prompt_injection` | `reshabhs/SPML_Chatbot_Prompt_Injection` | MIT | Metadata + checksums only | [Hugging Face](https://huggingface.co/datasets/reshabhs/SPML_Chatbot_Prompt_Injection) |
| `injecagent_indirect_pi` | `uiuc-kang-lab/InjecAgent` | MIT | Metadata + checksums only | [GitHub](https://github.com/uiuc-kang-lab/InjecAgent) |

---

## 3. Core Software Dependencies

Backend core ([requirements.txt](requirements.txt) / [requirements-dev.txt](requirements-dev.txt)):
- `FastAPI`, `Pydantic`, `python-dotenv`, `Pytest`, `pytest-cov`, `Ruff`, `PyYAML`, `NetworkX` (permissive MIT / BSD licenses).

Isolated CPU ML environment ([requirements-ml.txt](requirements-ml.txt)):
- `PyTorch` (CPU index), `Transformers`, `huggingface-hub`, `safetensors`, `sentencepiece`, `protobuf`, `datasets`, `pyarrow`, `numpy`, `pandas`, `scikit-learn`, `matplotlib`, `psutil`, `jupyter` (permissive BSD / Apache-2.0 / MIT / PSF licenses).

Hosted inference API (optional user-configured key in local untracked `.env`):
- Groq OpenAI-compatible API hosting `openai/gpt-oss-20b` (governed by Groq terms of service and user credentials).

---

## 4. Academic Research Citations

1. **AgentDojo:** Edoardo Debenedetti, Jie Zhang, Mislav Balunovic, Luca Beurer-Kellner, Marc Fischer, and Florian Tramer. *"AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses for LLM Agents."* NeurIPS 2024 ([arXiv:2406.13352](https://arxiv.org/abs/2406.13352), benchmark MIT).
2. **The Task Shield:** Feiran Jia, Tong Wu, Xin Qin, and Anna Squicciarini. *"The Task Shield: Enforcing Task Alignment to Defend Against Indirect Prompt Injection in LLM Agents."* ACL 2025 ([arXiv:2412.16682](https://arxiv.org/abs/2412.16682)).
3. **CaMeL:** Edoardo Debenedetti, Ilia Shumailov, Tianqi Fan, Jamie Hayes, Nicholas Carlini, Daniel Fabian, Christoph Kern, Chongyang Shi, Andreas Terzis, and Florian Tramer. *"Defeating Prompt Injections by Design."* 2025 ([arXiv:2503.18813](https://arxiv.org/abs/2503.18813)).
4. **LlamaFirewall:** Sahana Chennabasappa et al. *"LlamaFirewall: An open source guardrail system for building secure AI agents."* 2025 ([arXiv:2505.03574](https://arxiv.org/abs/2505.03574)).
5. **AgentSentry:** Tian Zhang et al. *"AgentSentry: Mitigating Indirect Prompt Injection in LLM Agents via Temporal Causal Diagnostics and Context Purification."* NDSS 2027 ([arXiv:2602.22724](https://arxiv.org/abs/2602.22724)).
