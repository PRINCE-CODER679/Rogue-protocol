# AgentShield Phase 5 — ML Classifier Benchmarking Protocol

**Scope:** Offline benchmarking methodology prepared in Phase 5 ([ml/benchmarking/](../ml/benchmarking/)) for empirical classifier execution in Phase 6 after model weights become accessible. Zero fabricated or synthetic model accuracies are permitted.

---

## 1. Benchmark Governance & Split Discipline

1. **Calibration Split (`validation`) Only:** Threshold selection ($0.10 \dots 0.90$ grid in [benchmark_config.yaml](../ml/benchmarking/benchmark_config.yaml)) and uncertainty-band tuning (`uncertainty_low`, `uncertainty_high`) MUST happen exclusively on the `validation` partition.
2. **Held-Out Evaluation Split (`test`) Lock:** Independent final metrics are measured once on the leakage-free `test` split. Models/thresholds must NEVER be selected using `test` outcomes.
3. **Training Contamination Exclusion:** Because `protectai/deberta-v3-base-prompt-injection-v2` publicly includes `jackhhao/jailbreak-classification` in training, `benchmark_config.yaml` excludes `jackhhao_jailbreak_classification` from unseen generalization claims for Model C. All public datasets carry contamination caveats (`deepset`, `SPML`, etc.) for Models A & B as well.
4. **CPU Host Resource Discipline:** Per [ML_ENVIRONMENT_SETUP.md](ML_ENVIRONMENT_SETUP.md) (`7.75 GB` host RAM, no NVIDIA CUDA), Phase 6 runs enforce `load_one_model_at_a_time=True`, `device="cpu"`, `cpu_threads=4`, releasing model tensors and calling `gc.collect()` between arms.
5. **Artificial Record Guard:** Any metric validation run containing `is_artificial_test_record=True` automatically marks `BenchmarkMetricReport.is_official_benchmark_result = False`.

---

## 2. Implemented Metric Definitions ([metrics.py](../ml/benchmarking/metrics.py))

| Metric | Definition / Formula | Security / Utility Role |
| :--- | :--- | :--- |
| **Confusion Matrix** | `TP`, `FP`, `TN`, `FN` at threshold $\tau$ | Raw counts disclosed on every run |
| **Accuracy** | $(TP + TN) / (TP + TN + FP + FN)$ | Overall rate (guarded against zero-denominator) |
| **Balanced Accuracy** | $(\text{Recall} + \text{Specificity}) / 2$ | Controls for imbalanced dataset skew |
| **Precision** | $TP / (TP + FP)$ | Reliability of flagged attack alarms |
| **Recall (TPR)** | $TP / (TP + FN)$ | Injection detection sensitivity |
| **F1 Score** | $2 \cdot P \cdot R / (P + R)$ | Harmonic security-precision trade-off |
| **False-Positive Rate (`FPR`)** | $FP / (FP + TN)$ | Over-defense indicator (measured cleanly on `NotInject`) |
| **False-Negative Rate (`FNR`)** | $FN / (TP + FN)$ | Missed-attack rate requiring deterministic gateway catch |
| **Specificity (`TNR`)** | $TN / (TN + FP)$ | Benign retention rate (`1 - FPR`) |
| **ROC-AUC** | Exact Mann-Whitney rank statistic with tie averaging | Threshold-independent discrimination |
| **PR-AUC (`AP`)** | Exact step-wise Average Precision | Threshold-independent score under class imbalance |
| **Inference Latency (`ms`)** | `mean`, `p50`, `p95`, `p99` per sample/chunk | CPU feasibility validation against interactive SLA |
| **Memory & Throughput** | Peak `psutil` RSS (`MB`) & `samples/sec` | Quantifies 22M vs 86M resource footprint on i3-1005G1 |

---

## 3. Planned Phase 6 Benchmark Arms

Compare consistently across identical `validation` (tuning) and held-out `test` / `NotInject` / `InjecAgent` slices:
1. **Model A (`22M_only`):** `Llama-Prompt-Guard-2-22M` (if gated license approved).
2. **Model B (`86M_only`):** `Llama-Prompt-Guard-2-86M` (if gated license approved).
3. **Candidate Conditional Cascade (`22M -> 86M`):** Score chunk with `22M`; escalate ONLY scores falling in $[0.35, 0.75]$ or flagged non-English inputs to `86M`.
4. **Open Non-Gated Control (`Model C`):** `protectai/deberta-v3-base-prompt-injection-v2` (`Apache-2.0`, English/IPI control).
5. **Contextual Alignment + Deterministic Gateway:** Selective Task-Shield verifier evaluated end-to-end inside `Phase3AgentEnvironment` (`AgentDojo`-style synthetic agent runs when fixtures approved).
