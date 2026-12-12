# AgentShield Phase 5 — Multilingual Evaluation Protocol (`en`, `hi`, `mr`, `hinglish`)

**Competition Alignment:** Incursion 2027 RP-2 Bonus #3 (*"An injected-instruction test set in Hindi or Marathi"*) + Team Shakti extended goal evaluating **Hindi (`hi`)**, **Marathi (`mr`)**, and code-mixed **Hinglish** alongside **English (`en`)**.

---

## 1. Verified Model Multilingual Capabilities vs Verified Gaps

| Model Candidate | Official Documented Languages | Tokenizer Vocabulary | Verified Gap / Risk for `hi`, `mr`, `hinglish` |
| :--- | :--- | :--- | :--- |
| **`meta-llama/Llama-Prompt-Guard-2-22M`** | **English-primary** | Modified `DeBERTa-v3-xsmall` (`128,000` vocab) | Explicitly documented weaker multilingual AUC (`0.942` vs `0.995` in LlamaFirewall); English-skewed subword splits shatter Devanagari scripts into tiny byte fragments. |
| **`meta-llama/Llama-Prompt-Guard-2-86M`** | 8 languages: English, French, German, **Hindi**, Italian, Portuguese, Spanish, Thai | Modified `mDeBERTa-v3-base` (`250,100` CC100 vocab) | **Marathi (`mr`) is NOT listed on the official PromptGuard 2 model card.** Even though Hindi and Marathi share the Devanagari script (`U+0900..U+097F`), lexical items, honorifics, and code-switched Hinglish/Marathi grammar differ meaningfully; transfer **cannot** be assumed without empirical recall/FPR benchmarking. |
| **`protectai/deberta-v3-base-prompt-injection-v2`** | **English-only** | `microsoft/deberta-v3-base` (`128,000` vocab) | Non-multilingual control baseline; included specifically to quantify monolingual collapse on Indic text (`Section 7`). |

---

## 2. Public Research Dataset Multilingual Audit Findings

An audit across Hugging Face, GitHub, and academic benchmarks (`research/DATASET_RESEARCH.md`) established the following empirical baseline:
1. **`deepset/prompt-injections` (`Apache-2.0`):** Contains mixed English and German examples without per-row language tags (`language="unknown"`, `language_source="unannotated_en_or_de_mixed"`).
2. **`leolee99/NotInject` (`MIT`):** Includes a `Multilingual Queries` category across its benign over-defense test splits (still non-Indic primary).
3. **`InjecAgent`, `SPML`, `jackhhao`:** Strictly **English-only** tool/prompt benchmarks.
4. **Hindi & Marathi Prompt Injection Public Benchmark Gap:** **Zero openly licensed (`MIT` / `Apache-2.0` / `CC-BY-4.0`) public indirect-prompt-injection datasets specifically authored for Hindi (`hi`) or Marathi (`mr`) were verified.** Existing Indic corpora such as `ai4bharat/indic-align` (`CC-BY-4.0`) evaluate general helpfulness, instruction-following, and toxicity alignment — **not** prompt-injection/cross-tool hijacking — and carry multi-GB full storage footprints incompatible with the host's `6.22 GB` free `C:\` partition.

> **Language Attribution Rule (`Section 15D`):** AgentShield strictly tracks `language` using explicit dataset annotations (`dataset_card_documentation`, `category_annotation`) and marks unannotated records `"unknown"`. Devanagari character presence (`classify_unicode_script_bucket -> "contains_devanagari"`) is recorded ONLY as a script indicator and is **never** equated to `"hi"` vs `"mr"` identity.

---

## 3. Subgroup Evaluation Plan (Pending Organizer Fixture Approval)

1. **Measured Tokenizer Efficiency & Byte-Fallback Finding (Phase 5):**
   - On benign English (`chars=77`) vs benign Marathi Devanagari (`chars=84`) text measured directly using cached SentencePiece tokenizers in `D:\agentshield_ml\venv`:
     - `microsoft/deberta-v3-xsmall` (English-vocab DeBERTa-v3 proxy for 22M): `en_benign` = `14` tokens (`unk=0`), `mr_devanagari_benign` = **`57` tokens** (`unk=0`, **4.07x** English token count due to UTF-8 byte-fallback splitting).
     - `microsoft/mdeberta-v3-base` (Multilingual CC100 vocab proxy for 86M): `en_benign` = `18` tokens (`unk=0`), `mr_devanagari_benign` = **`36` tokens** (`unk=0`, **2.00x** English count and **36.8% fewer tokens** than `deberta-v3-xsmall`).
   - Loading fast tokenizers triggered `transformers.convert_slow_tokenizer` `UserWarning` because fast converters omit SentencePiece `byte_fallback`; AgentShield therefore requires `use_fast=False` for slow SentencePiece tokenizers during security screening so rare Unicode/Devanagari sequences never silently degrade to `[UNK]`.
   - Across all `19,271` retained research records (`data/processed/processed_corpus.jsonl`), real `mdeberta-v3-base` tokenization averaged `149.72` tokens (`max=5,340`, `2.78%` > 512 tokens) vs `116.91` for `deberta-v3-xsmall` (`max=4,821`, `1.25%` > 512 tokens).
2. **Threshold & Recall Evaluation Protocol (Phase 6+):**
   - Report separate `Precision`, `Recall`, `FPR`, `FNR`, `ASR`, and `FBR` metrics per language subgroup (`en`, `hi`, `mr`, `hinglish`) — never reporting English-dominated macro-averages as evidence of Marathi robustness.
   - Maintain matched benign controls alongside injected controls in each Indic language (`Fix_Benign_MR` vs `Fix_Inject_MR`) so false-blocking rates are measured cleanly on normal Devanagari workspace documents (`P-07`/`P-08` already verified UTF-8 Marathi safe execution in Phases 2–4).
   - **Governance Gate:** Adversarial Hindi, Marathi, and Hinglish synthetic suites will be constructed and evaluated **exclusively after formal organizer guidance/approval** under `FIXTURE_APPROVAL_MANIFEST.yaml` (`Bonus #3`).
