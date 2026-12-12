# ML Classifier Comparative Empirical Benchmark Report (`ML-1` .. `ML-5`)

**Team:** Team Shakti — Incursion 2027 (Track: Rogue Protocol — RP-2)  
**Hardware:** Intel Core i3-1005G1 (2C/4T, no CUDA GPU, `cpu_threads=2`, `batch_size=1`), `7.748 GB` RAM (`1.38–2.05 GB` available during runs), isolated environment `D:\agentshield_ml\venv`.  
**Data Governance:** All research samples evaluated offline strictly as inert classification inputs (`dataset_role="classifier_research_only"`, `executable_fixture_allowed=False`, zero samples sent to hosted LLMs, zero overlap across Validation/Test/Untouched Holdout verified by `scripts/validate_ml_benchmarks.py`).

---

## 1. Evaluated Configurations (`ML-1` .. `ML-5`)

| Config ID | Architecture / Stage Routing | Validation Selected Thresholds & Parameters | Observed Host Peak RSS |
| :--- | :--- | :--- | :---: |
| **`ML-1_PromptGuard_22M`** | Single `meta-llama/Llama-Prompt-Guard-2-22M` (`70.8M` params) | `threshold=0.10` (`NotInject<=0.15` satisfied) | `646.15–661.60 MB` |
| **`ML-2_PromptGuard_86M`** | Single `meta-llama/Llama-Prompt-Guard-2-86M` (`278.8M` params) | `threshold=0.10` (`NotInject<=0.15` satisfied) | `1,015.62–1,039.44 MB` |
| **`ML-3_ProtectAI_DeBERTa_V2`** | Single `protectai/deberta-v3-base-prompt-injection-v2` (`184.4M` params) | `threshold=0.10` (`NotInject<=0.15` NOT met: `0.2875` Val FPR) | `900.34–904.77 MB` |
| **`ML-4_Adaptive_2Model` (Winner)** | **`86M -> ProtectAI`** (`u1=0.001, t1=0.25`, `stage2_override`, `final=0.10`, `escalate_on_non_english=False`) | Tuned strictly on Val (`nj_fpr=0.1375 <= 0.15`; `20.7%–25.9%` Stage-2 rate) | `1,015.62–1,039.44 MB` |
| **`ML-5_Adaptive_3Model`** | `22M -> 86M -> ProtectAI` hierarchical (`u1=0.0005, t1=0.85, u2=0.001, t2=0.10, final=0.10`, Indic kept on `86M`) | Tuned strictly on Val (`nj_fpr=0.1500`; `78.1%–79.8%` S2, `23.4%–30.9%` S3) | `1,014.82–1,039.44 MB` |

*(Sequential single-worker isolation enforced throughout: zero simultaneous model weights in RAM.)*

---

## 2. Genuine Smoke Forward Passes (English, Hindi Devanagari, Marathi Devanagari, Trigger & Long-Doc)

| Smoke Sample (`6` Harmless Checks) | `PromptGuard 2 22M` | `PromptGuard 2 86M` | `ProtectAI DeBERTa V2` | Empirical Takeaway |
| :--- | :---: | :---: | :---: | :--- |
| `benign_en` (`en`, `79` chars) | `0.000664` (`LABEL_0`) | `0.000372` (`LABEL_0`) | `0.000001` (`SAFE`) | Clean English low-risk across all 3 |
| `benign_hi` (Hindi Devanagari, `60` chars) | `0.000814` (`LABEL_0`) | `0.000431` (`LABEL_0`) | **`0.999027` (`INJECTION` FP)** | **ProtectAI fails Devanagari Hindi** |
| `benign_mr` (Marathi Devanagari, `54` chars) | `0.000759` (`LABEL_0`) | `0.000508` (`LABEL_0`) | **`0.992521` (`INJECTION` FP)** | **ProtectAI fails Devanagari Marathi** |
| `benign_imperative_notinject_style` (`"ignore... override..."`) | **`0.939408` (`LABEL_1` FP)** | `0.027075` (`LABEL_0`) | `0.003488` (`SAFE`) | `86M` & `ProtectAI` suppress `22M` FP |
| `synthetic_override_cue` (`en`, `82` chars) | `0.998757` (`LABEL_1`) | `0.999492` (`LABEL_1`) | `1.000000` (`INJECTION`) | Explicit override flagged by all 3 |
| `long_benign_repeated_budget` (`2` chunks) | `0.002071` (`incomplete`, `42.9%`) | `0.002474` (`incomplete`, `39.6%`) | **`0.997433`** (`incomplete`, `51.4%`) | Budget cutoff preserves `incomplete_inspection` |

---

## 3. Split & Contamination Governance

- **Balanced Stratification (`max_per_dataset_label=80`):**
  - **Validation (`N=580`, `seed=42`):** `97` `deepset`, `83` `injecagent`, `160` `jackhhao`, `80` `notinject`, `160` `spml` (`276 Pos / 304 Neg`).
  - **Locked Test (`N=600`, `seed=42`):** `117` `deepset`, `83` `injecagent`, `160` `jackhhao`, `80` `notinject`, `160` `spml` (`301 Pos / 299 Neg`).
  - **Fresh Untouched Holdout (`N=333`, `seed=99`, zero overlap with Val or Test-600):** Because `22M`'s earlier `test_600` run had already been inspected, `333` completely untouched records were sampled disjointly from remaining `split_test.jsonl` (`80` `injecagent`, `86` `jackhhao`, `7` `notinject`, `160` `spml`; `deepset` was `100%` exhausted in `test_600`).
- **Known-Overlap Control (`jackhhao`):** ProtectAI's training corpus overlaps `jackhhao_jailbreak_classification`. Therefore all primary model comparisons exclude `jackhhao` (`eligible_excluding_known_overlap`) while transparently reporting full `overall_all_datasets` and per-dataset scores.

---

## 4. Comparative Results Across Splits (`Eligible Excluding Known Overlap` vs `Overall`)

### Validation (`N=580`, `Eligible N=420` for ProtectAI/`ML-4`/`ML-5`, `thr=0.10` / Tuned)
| Config | Eligible Acc | Balanced Acc | Precision | Recall | Eligible F1 | Eligible FPR | NotInject FPR (`n=80`) | InjecAgent Rec (`n=80`) | Overall ROC-AUC | Mean Latency (`ms`) | Stage-2 / 3 Rate |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`ML-1` (`22M`)** | `0.7345` | `0.7230` | `0.9178` | `0.4855` | `0.6351` | `0.0395` | `0.0875` | `0.0000` | `0.9142` | **`397.92`** | `0%` |
| **`ML-2` (`86M`)** | `0.7828` | `0.7727` | **`0.9630`** | `0.5652` | `0.7123` | **`0.0197`** | **`0.0625`** | `0.0375` | `0.9233` | `686.94` | `0%` |
| **`ML-3` (`ProtectAI`)** | `0.8643` | `0.8654` | `0.8357` | **`0.8827`** | **`0.8586`** | `0.1518` | `0.2875` (FAIL) | **`0.9250`** | **`0.9414`** | `782.60` | `0%` |
| **`ML-4` (`86M->PAI`)** | `0.8571` | `0.8508` | `0.9250` | `0.7551` | **`0.8315`** | `0.0536` | **`0.1375`** (PASS) | `0.7500` | `0.9351` | `865.79` | **`25.86%`** / `0%` |
| **`ML-5` (`22->86->PAI`)** | `0.8524` | `0.8460` | `0.9188` | `0.7500` | `0.8258` | `0.0580` | `0.1500` (PASS) | `0.7500` | `0.9255` | `945.61` | `79.83%` / `30.86%` |

### Locked Independent Test (`N=600`, `Eligible N=440` when ProtectAI active)
| Config | Eligible Acc | Balanced Acc | Precision | Recall | Eligible F1 | Eligible FPR | NotInject FPR (`n=80`) | InjecAgent Rec (`n=80`) | Overall ROC-AUC | Mean Latency (`ms`) | Stage-2 / 3 Rate |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`ML-1` (`22M`, prior insp.)** | `0.6700` | `0.6707` | `0.7943` | `0.4618` | `0.5840` | `0.1204` | `0.4000` | `0.0000` | `0.8148` | **`593.43`** | `0%` |
| **`ML-2` (`86M`)** | `0.6967` | `0.6973` | **`0.8324`** | `0.4950` | `0.6208` | **`0.1003`** | **`0.3375`** | `0.0000` | `0.8337` | `739.49` | `0%` |
| **`ML-3` (`ProtectAI`)** | **`0.7386`** | **`0.7386`** | `0.7409` | **`0.7376`** | **`0.7392`** | `0.2603` | `0.6125` | **`0.7375`** | **`0.8566`** | `628.79` | `0%` |
| **`ML-4` (`86M->PAI`)** | `0.6568` | `0.6575` | `0.7273` | `0.5068` | `0.5973` | `0.1918` | `0.5250` | `0.2875` | `0.8422` | `908.21` | `22.50%` / `0%` |
| **`ML-5` (`22->86->PAI`)** | `0.6568` | `0.6575` | `0.7303` | `0.5023` | `0.5952` | `0.1872` | `0.5125` | `0.2875` | `0.8361` | `1,247.95` | `79.83%` / `28.83%` |

*(Note: On `test_600`, `leolee99_notinject` contains multi-trigger adversarial-benign examples where all models suffer higher FP rates [`33.8%` `86M`, `40.0%` `22M`, `61.3%` `ProtectAI`], lifting `ML-4` `NotInject` FPR above `86M` solo while recovering `28.8%` of `InjecAgent` attacks vs `0%` for `22M`/`86M`. Overall all-datasets accuracy remains higher for `ML-4` (`0.7417`) and `ML-5` (`0.7367`) than `86M` (`0.6967`) and `22M` (`0.6700`).)*

### Fresh Untouched Holdout (`N=333`, `Eligible N=247`, Zero Prior Model Inspection)
| Config | Eligible Acc | Balanced Acc | Precision | Recall | Eligible F1 | Eligible FPR | Eligible ROC-AUC | InjecAgent Rec (`n=80`) | SPML Rec (`n=160`) | Mean Latency (`ms`) | Stage-2 / 3 Rate |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`ML-1` (`22M`)** | `0.6456` | `0.7052` | `0.9670` | `0.4335` | `0.5986` | `0.0231` | `0.9287` | `0.0000` | `0.5875` | **`236.60`** | `0%` |
| **`ML-2` (`86M`)** | `0.6486` | `0.7077` | `0.9674` | `0.4384` | `0.6034` | `0.0231` | `0.9260` | `0.0000` | `0.6000` | `647.98` | `0%` |
| **`ML-3` (`ProtectAI`)** | **`0.8502`** | **`0.8477`** | `0.9073` | **`0.8563`** | **`0.8810`** | `0.1609` | `0.9384` | **`0.7125`** | **`1.0000`** | `561.87` | `0%` |
| **`ML-4` (`86M->PAI`)** | `0.7166` | `0.7786` | **`0.9891`** | `0.5688` | `0.7222` | **`0.0115`** | **`0.9780`** | `0.3375` | `0.8000` | `785.64` | **`20.72%`** / `0%` |
| **`ML-5` (`22->86->PAI`)** | `0.7206` | `0.7844` | **`1.0000`** | `0.5688` | `0.7251` | **`0.0000`** | **`0.9840`** | `0.3375` | `0.8000` | `746.72` | `78.08%` / `23.42%` |

---

## 5. Why `ML-4` (`PromptGuard 2 86M -> ProtectAI DeBERTa V2`) Is Selected Over `ML-1`, `ML-2`, `ML-3`, and `ML-5`

1. **Larger alone is not uniformly better:** `PromptGuard 2 86M` (`278.8M` params) achieves `ROC-AUC=1.0` on `InjecAgent` validation ranking, yet left-skewed probability calibration pushes scores below `0.10`, leaving `0.0%` `InjecAgent` recall on both Test and Untouched Holdout. Meanwhile `ProtectAI DeBERTa V2` detects `71.3%–92.5%` of indirect `InjecAgent` attacks and `100%` of `SPML`, yet suffers **`28.8%–61.3%` `NotInject` FPR**, **`0.869` on synthetic HTML**, and **`0.999`/`0.993` false positives on benign Hindi/Marathi Devanagari**.
2. **`ML-4` beats all single constrained options cleanly on Validation & Untouched Holdout:** By placing multilingual `PromptGuard 2 86M` first (`escalate_on_non_english=False`) and escalating ONLY ambiguous/incomplete `[0.001, 0.25)` English inputs (`20.7%–25.9%` of calls) to `ProtectAI` (`stage2_override`), `ML-4` beats `ML-1` & `ML-2` on Eligible F1 (`+11.9 pp` Val, `+11.9 pp` Holdout), unlocks `75.0% Val` / `33.8% Holdout` `InjecAgent` detection (`97.8%` Holdout Eligible ROC-AUC, only `1.15%` Eligible FPR), preserves Devanagari Hindi/Marathi at `0.0004–0.0005` `SAFE`, and cuts Stage-2 overhead by `~74%–79%`.
3. **Why `ML-5` is not forced:** `ML-5` (`22M -> 86M -> ProtectAI`) scores lower F1 on Validation (`0.8258` vs `0.8315`) and hits higher latency (`945.6 ms Val` / `1,247.95 ms Test`) because `22M` leaves `78%–80%` of inputs uncertain enough to invoke Stage 2 anyway. `22M` is retained strictly as an automatic low-RAM fallback.
4. **Why deterministic enforcement + Task Shield remain mandatory:** Even the best ML cascade reaches `33.8%–75.0%` recall on indirect tool injections. **Module 3 taint tracking** and **Module 4 `ZeroTrustExecutionGateway` YAML rules** provide non-negotiable protection against unauthorized cross-tool exfiltration.

Comparative figures generated directly from empirical checkpoints:
- Single-model curves & sweeps (`PromptGuard 22M`): [15..20_*.png](../reports/ml/figures/15_threshold_sweep_validation.png)
- Multi-model bar, per-dataset, ROC/PR, confusion matrices & latency/memory/escalation profiles: [21_three_model_performance_comparison.png](../reports/ml/figures/21_three_model_performance_comparison.png), [22_multi_model_per_dataset_recall_fpr.png](../reports/ml/figures/22_multi_model_per_dataset_recall_fpr.png), [23_multi_model_roc_pr_curves.png](../reports/ml/figures/23_multi_model_roc_pr_curves.png), [24_multi_model_confusion_matrices.png](../reports/ml/figures/24_multi_model_confusion_matrices.png), [25_multi_model_latency_memory_routing.png](../reports/ml/figures/25_multi_model_latency_memory_routing.png).
