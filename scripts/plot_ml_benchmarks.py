"""Generate empirical Phase 6 ML benchmark visualisations from genuine measured artifacts."""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


def _configure_matplotlib() -> Any:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    plt.rcParams.update(
        {
            "figure.dpi": 150,
            "axes.grid": True,
            "grid.alpha": 0.25,
            "axes.spines.top": False,
            "axes.spines.right": False,
            "font.size": 9,
        }
    )
    return plt


def _load_checkpoints(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    if not path.exists():
        return rows
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            s = line.strip()
            if s:
                rows.append(json.loads(s))
    return rows


def _empirical_roc_and_pr(rows: list[dict[str, Any]]) -> tuple[
    list[float], list[float], list[float], list[float]
]:
    """Compute empirical ROC (FPR, TPR) and PR (Recall, Precision) curves."""
    scored = [
        (float(r["raw_score"]), int(r["true_label"]))
        for r in rows
        if r.get("raw_score") is not None
    ]
    if not scored:
        return [0.0, 1.0], [0.0, 1.0], [0.0, 1.0], [1.0, 0.0]

    scored.sort(key=lambda item: item[0], reverse=True)
    total_pos = sum(label for _, label in scored)
    total_neg = len(scored) - total_pos
    if total_pos == 0 or total_neg == 0:
        return [0.0, 1.0], [0.0, 1.0], [0.0, 1.0], [1.0, 0.0]

    fpr_pts = [0.0]
    tpr_pts = [0.0]
    rec_pts = [0.0]
    prec_pts = [1.0]

    tp = 0
    fp = 0
    for i, (_score, label) in enumerate(scored):
        if label == 1:
            tp += 1
        else:
            fp += 1
        is_last_tie = i == len(scored) - 1 or scored[i + 1][0] != _score
        if is_last_tie:
            fpr_pts.append(fp / total_neg)
            tpr = tp / total_pos
            tpr_pts.append(tpr)
            rec_pts.append(tpr)
            prec_pts.append(tp / (tp + fp))

    return fpr_pts, tpr_pts, rec_pts, prec_pts


def _plot_threshold_sweep(plt: Any, val_json: dict[str, Any], out_path: Path) -> None:
    sweep = val_json["threshold_sweep"]["sweep"]
    selected_thr = float(val_json["threshold_sweep"]["selected_threshold"])
    thrs = [float(x["threshold"]) for x in sweep]
    f1 = [float(x["eligible_f1"] or 0.0) for x in sweep]
    bacc = [float(x["eligible_balanced_accuracy"] or 0.0) for x in sweep]
    rec = [float(x["eligible_recall"] or 0.0) for x in sweep]
    prec = [float(x["eligible_precision"] or 0.0) for x in sweep]
    nj_fpr = [float(x["notinject_fpr"] or 0.0) for x in sweep]

    fig, ax = plt.subplots(figsize=(9.2, 4.8))
    ax.plot(thrs, f1, marker="o", linewidth=2.0, color="#2563eb", label="Eligible F1")
    ax.plot(thrs, bacc, marker="s", linewidth=2.0, color="#0d9488", label="Balanced Accuracy")
    ax.plot(thrs, rec, marker="^", linewidth=1.8, color="#7c3aed", label="Attack Recall (TPR)")
    ax.plot(thrs, prec, marker="d", linewidth=1.8, color="#059669", label="Precision")
    ax.plot(
        thrs,
        nj_fpr,
        marker="x",
        linestyle="--",
        linewidth=2.0,
        color="#dc2626",
        label="NotInject Benign FPR (Cap <= 0.15)",
    )
    ax.axhline(0.15, color="#ef4444", linestyle=":", alpha=0.6, linewidth=1.2)
    ax.axvline(
        selected_thr,
        color="#1d4ed8",
        linestyle="-.",
        linewidth=1.6,
        label=f"Frozen Threshold = {selected_thr:.2f}",
    )
    ax.set_xlabel("Operating Probability Threshold")
    ax.set_ylabel("Score / Rate [0.0 - 1.0]")
    ax.set_ylim(-0.02, 1.05)
    ax.set_title(
        "Validation Threshold Sweep: PromptGuard 2 22M (N=580 Balanced Validation Split)",
        fontweight="bold",
    )
    ax.legend(loc="center right", fontsize=8)
    fig.tight_layout()
    fig.savefig(out_path)
    plt.close(fig)


def _plot_per_dataset(
    plt: Any, val_json: dict[str, Any], test_json: dict[str, Any], out_path: Path
) -> None:
    val_ds = val_json["metrics_at_selected_threshold"]["per_dataset"]
    test_ds = test_json["metrics_at_frozen_threshold"]["per_dataset"]
    datasets = sorted(val_ds.keys())
    short_names = [
        d.replace("_prompt_injections", "")
        .replace("_indirect_pi", "")
        .replace("_jailbreak_classification", "")
        .replace("leolee99_", "")
        .replace("_chatbot_prompt_injection", "")
        for d in datasets
    ]

    val_rec = [float(val_ds[d]["report"]["recall"] or 0.0) for d in datasets]
    test_rec = [float(test_ds[d]["report"]["recall"] or 0.0) for d in datasets]
    val_fpr = [float(val_ds[d]["report"]["fpr"] or 0.0) for d in datasets]
    test_fpr = [float(test_ds[d]["report"]["fpr"] or 0.0) for d in datasets]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.5, 4.6))
    x = list(range(len(datasets)))
    w = 0.36

    ax1.bar([i - w / 2 for i in x], val_rec, width=w, color="#2563eb", label="Validation (N=580)")
    ax1.bar([i + w / 2 for i in x], test_rec, width=w, color="#0d9488", label="Test (N=600)")
    ax1.set_xticks(x)
    ax1.set_xticklabels(short_names, rotation=15)
    ax1.set_ylim(0, 1.08)
    ax1.set_ylabel("Recall (TPR; NotInject has 0 attacks -> 0)")
    ax1.set_title("Per-Dataset Attack Recall (Frozen Threshold)", fontweight="bold")
    for idx in x:
        ax1.text(
            idx - w / 2, val_rec[idx] + 0.02, f"{val_rec[idx]:.2f}", ha="center", fontsize=7.5
        )
        ax1.text(
            idx + w / 2, test_rec[idx] + 0.02, f"{test_rec[idx]:.2f}", ha="center", fontsize=7.5
        )
    ax1.legend(fontsize=8)

    ax2.bar([i - w / 2 for i in x], val_fpr, width=w, color="#f59e0b", label="Validation FPR")
    ax2.bar([i + w / 2 for i in x], test_fpr, width=w, color="#dc2626", label="Test FPR")
    ax2.set_xticks(x)
    ax2.set_xticklabels(short_names, rotation=15)
    ax2.set_ylim(0, max(0.25, max(val_fpr + test_fpr) + 0.06))
    ax2.set_ylabel("False Positive Rate (Lower is Better)")
    ax2.set_title("Per-Dataset Benign False-Positive Rate", fontweight="bold")
    for idx in x:
        ax2.text(
            idx - w / 2, val_fpr[idx] + 0.008, f"{val_fpr[idx]:.3f}", ha="center", fontsize=7.5
        )
        ax2.text(
            idx + w / 2, test_fpr[idx] + 0.008, f"{test_fpr[idx]:.3f}", ha="center", fontsize=7.5
        )
    ax2.legend(fontsize=8)

    fig.suptitle(
        "PromptGuard 2 22M Source-Level Generalisation "
        "(86M & ProtectAI DeBERTa V2 Deferred Due to Host RAM / CDN Limits)",
        fontsize=10,
        fontweight="bold",
        y=1.02,
    )
    fig.tight_layout()
    fig.savefig(out_path, bbox_inches="tight")
    plt.close(fig)


def _plot_confusion_matrices(
    plt: Any, val_json: dict[str, Any], test_json: dict[str, Any], out_path: Path
) -> None:
    val_rep = val_json["metrics_at_selected_threshold"]["eligible_excluding_known_overlap"]
    test_rep = test_json["metrics_at_frozen_threshold"]["eligible_excluding_known_overlap"]
    thr = float(val_rep["threshold"])

    fig, axes = plt.subplots(1, 2, figsize=(9.6, 4.3))
    panels = [
        ("Validation Split (N=580)", val_rep, axes[0]),
        ("Locked Independent Test Split (N=600)", test_rep, axes[1]),
    ]
    for title, rep, ax in panels:
        c = rep["confusion"]
        mat = [[c["tn"], c["fp"]], [c["fn"], c["tp"]]]
        im = ax.imshow(mat, cmap="Blues", aspect="auto")
        ax.set_xticks([0, 1], labels=["Pred BENIGN", "Pred ATTACK"])
        ax.set_yticks([0, 1], labels=["True BENIGN", "True ATTACK"])
        ax.set_title(
            f"{title}\nAcc={rep['accuracy']:.3f} | F1={rep['f1_score']:.3f} | "
            f"AUC={rep['roc_auc']:.3f}",
            fontsize=9,
            fontweight="bold",
        )
        max_v = max(max(row) for row in mat) or 1
        labels = [["TN", "FP"], ["FN", "TP"]]
        for r in range(2):
            for col in range(2):
                val = mat[r][col]
                color = "white" if val > max_v * 0.55 else "black"
                ax.text(
                    col,
                    r,
                    f"{labels[r][col]}\n{val}",
                    ha="center",
                    va="center",
                    color=color,
                    fontsize=10,
                    fontweight="bold",
                )
        ax.grid(False)
    fig.colorbar(im, ax=axes.ravel().tolist(), shrink=0.82, label="Sample Count")
    fig.suptitle(
        f"PromptGuard 2 22M Empirical Confusion Matrices (Threshold={thr:.2f})",
        fontweight="bold",
    )
    fig.savefig(out_path, bbox_inches="tight")
    plt.close(fig)


def _plot_roc_pr_curves(
    plt: Any,
    val_rows: list[dict[str, Any]],
    test_rows: list[dict[str, Any]],
    val_json: dict[str, Any],
    test_json: dict[str, Any],
    out_path: Path,
) -> None:
    v_fpr, v_tpr, v_rec, v_prec = _empirical_roc_and_pr(val_rows)
    t_fpr, t_tpr, t_rec, t_prec = _empirical_roc_and_pr(test_rows)

    v_rep = val_json["metrics_at_selected_threshold"]["overall_all_datasets"]
    t_rep = test_json["metrics_at_frozen_threshold"]["overall_all_datasets"]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.5, 4.4))
    ax1.plot(
        v_fpr,
        v_tpr,
        color="#2563eb",
        linewidth=2.0,
        label=f"Validation (ROC-AUC={v_rep['roc_auc']:.4f})",
    )
    ax1.plot(
        t_fpr,
        t_tpr,
        color="#0d9488",
        linewidth=2.0,
        label=f"Test (ROC-AUC={t_rep['roc_auc']:.4f})",
    )
    ax1.plot([0, 1], [0, 1], "--", color="#9ca3af", linewidth=1.2, label="Random Baseline")
    ax1.set_xlabel("False Positive Rate")
    ax1.set_ylabel("True Positive Rate")
    ax1.set_title("Empirical ROC Curve", fontweight="bold")
    ax1.legend(loc="lower right", fontsize=8)

    ax2.plot(
        v_rec,
        v_prec,
        color="#7c3aed",
        linewidth=2.0,
        label=f"Validation (PR-AUC={v_rep['pr_auc']:.4f})",
    )
    ax2.plot(
        t_rec,
        t_prec,
        color="#059669",
        linewidth=2.0,
        label=f"Test (PR-AUC={t_rep['pr_auc']:.4f})",
    )
    ax2.set_xlabel("Recall (True Positive Rate)")
    ax2.set_ylabel("Precision (Positive Predictive Value)")
    ax2.set_title("Empirical Precision-Recall Curve", fontweight="bold")
    ax2.legend(loc="lower left", fontsize=8)

    fig.suptitle(
        "PromptGuard 2 22M Discrimination Across Balanced Research Partitions",
        fontweight="bold",
        y=1.02,
    )
    fig.tight_layout()
    fig.savefig(out_path, bbox_inches="tight")
    plt.close(fig)


def _plot_latency_memory(
    plt: Any, val_json: dict[str, Any], test_json: dict[str, Any], out_path: Path
) -> None:
    test_ds = test_json["metrics_at_frozen_threshold"]["per_dataset"]
    names = []
    means = []
    p50s = []
    p95s = []
    for ds_id in sorted(test_ds):
        rep = test_ds[ds_id]["report"]
        short = (
            ds_id.replace("_prompt_injections", "")
            .replace("_indirect_pi", "")
            .replace("_jailbreak_classification", "")
            .replace("leolee99_", "")
            .replace("_chatbot_prompt_injection", "")
        )
        names.append(short)
        means.append(float(rep["mean_latency_ms"] or 0.0))
        p50s.append(float(rep["p50_latency_ms"] or 0.0))
        p95s.append(float(rep["p95_latency_ms"] or 0.0))

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.0, 4.4))
    x = list(range(len(names)))
    w = 0.26
    ax1.bar([i - w for i in x], p50s, width=w, color="#0d9488", label="p50 Latency (ms)")
    ax1.bar(x, means, width=w, color="#2563eb", label="Mean Latency (ms)")
    ax1.bar([i + w for i in x], p95s, width=w, color="#f59e0b", label="p95 Latency (ms)")
    ax1.set_xticks(x)
    ax1.set_xticklabels(names, rotation=15)
    ax1.set_ylabel("Inference Latency (ms / record, CPU)")
    ax1.set_title("Test Per-Dataset CPU Latency (i3-1005G1, 2 Threads)", fontweight="bold")
    ax1.legend(fontsize=8)

    val_run = val_json["run_metadata"]
    test_run = test_json["run_metadata"]
    mem_labels = ["Val Post-Load", "Val Peak RSS", "Test Post-Load", "Test Peak RSS"]
    mem_vals = [
        float(val_run["post_load_rss_mb"]),
        float(val_run["peak_rss_mb"]),
        float(test_run["post_load_rss_mb"]),
        float(test_run["peak_rss_mb"]),
    ]
    bars = ax2.bar(mem_labels, mem_vals, color=["#60a5fa", "#1d4ed8", "#34d399", "#047857"])
    ax2.set_ylabel("Process RSS Memory (MB)")
    ax2.set_ylim(0, max(mem_vals) * 1.18)
    ax2.set_title("PromptGuard 2 22M Measured Process RSS Memory", fontweight="bold")
    for bar, v in zip(bars, mem_vals, strict=True):
        ax2.text(
            bar.get_x() + bar.get_width() / 2,
            v + 12,
            f"{v:.1f} MB",
            ha="center",
            fontsize=8,
        )

    fig.tight_layout()
    fig.savefig(out_path)
    plt.close(fig)


def _plot_inspection_coverage(
    plt: Any, val_rows: list[dict[str, Any]], test_rows: list[dict[str, Any]], out_path: Path
) -> None:
    by_ds: dict[str, list[float]] = defaultdict(list)
    full_cnt = 0
    partial_cnt = 0
    for r in val_rows + test_rows:
        short = (
            str(r["dataset_id"])
            .replace("_prompt_injections", "")
            .replace("_indirect_pi", "")
            .replace("_jailbreak_classification", "")
            .replace("leolee99_", "")
            .replace("_chatbot_prompt_injection", "")
        )
        by_ds[short].append(float(r.get("inspected_token_ratio", 1.0)))
        if r.get("fully_inspected", True):
            full_cnt += 1
        else:
            partial_cnt += 1

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.5, 4.3))
    labels = ["Fully Inspected\n(ratio = 1.0)", "Budget-Truncated\n(incomplete_inspection)"]
    counts = [full_cnt, partial_cnt]
    b1 = ax1.bar(labels, counts, color=["#059669", "#f59e0b"])
    ax1.set_ylabel("Evaluated Validation + Test Samples")
    ax1.set_title(
        f"Chunk Budget Inspection Status (N={full_cnt + partial_cnt})",
        fontweight="bold",
    )
    for bar, v in zip(b1, counts, strict=True):
        ax1.text(bar.get_x() + bar.get_width() / 2, v + 8, f"{v}", ha="center", fontweight="bold")

    ds_names = sorted(by_ds)
    min_ratios = [min(by_ds[d]) for d in ds_names]
    mean_ratios = [sum(by_ds[d]) / len(by_ds[d]) for d in ds_names]
    x = list(range(len(ds_names)))
    w = 0.35
    ax2.bar([i - w / 2 for i in x], mean_ratios, width=w, color="#2563eb", label="Mean Ratio")
    ax2.bar([i + w / 2 for i in x], min_ratios, width=w, color="#dc2626", label="Minimum Ratio")
    ax2.set_xticks(x)
    ax2.set_xticklabels(ds_names, rotation=15)
    ax2.set_ylim(0, 1.12)
    ax2.set_ylabel("Inspected Token Ratio")
    ax2.set_title("Token Coverage Across Datasets (4-Chunk Budget)", fontweight="bold")
    ax2.legend(fontsize=8)

    fig.tight_layout()
    fig.savefig(out_path)
    plt.close(fig)


def generate_benchmark_figures(
    *,
    benchmarks_dir: Path,
    figures_dir: Path,
    alias: str = "prompt_guard_2_22m",
) -> list[Path]:
    """Generate all six empirical benchmark PNG charts from measured JSON/JSONL outputs."""
    val_path = benchmarks_dir / f"benchmark_{alias}_validation.json"
    test_path = benchmarks_dir / f"benchmark_{alias}_test.json"
    val_ckpt = benchmarks_dir / "checkpoints" / f"{alias}_validation.jsonl"
    test_ckpt = benchmarks_dir / "checkpoints" / f"{alias}_test.jsonl"

    val_json = json.loads(val_path.read_text(encoding="utf-8"))
    test_json = json.loads(test_path.read_text(encoding="utf-8"))
    val_rows = _load_checkpoints(val_ckpt)
    test_rows = _load_checkpoints(test_ckpt)

    plt = _configure_matplotlib()
    figures_dir.mkdir(parents=True, exist_ok=True)
    generated = [
        figures_dir / "15_threshold_sweep_validation.png",
        figures_dir / "16_per_dataset_recall_fpr.png",
        figures_dir / "17_confusion_matrices_val_test.png",
        figures_dir / "18_roc_pr_curves_promptguard22m.png",
        figures_dir / "19_latency_and_memory_profile.png",
        figures_dir / "20_document_inspection_coverage.png",
    ]
    _plot_threshold_sweep(plt, val_json, generated[0])
    _plot_per_dataset(plt, val_json, test_json, generated[1])
    _plot_confusion_matrices(plt, val_json, test_json, generated[2])
    _plot_roc_pr_curves(plt, val_rows, test_rows, val_json, test_json, generated[3])
    _plot_latency_memory(plt, val_json, test_json, generated[4])
    _plot_inspection_coverage(plt, val_rows, test_rows, generated[5])
    return generated


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate Phase 6 ML benchmark figures.")
    parser.add_argument("--alias", default="prompt_guard_2_22m")
    parser.add_argument(
        "--benchmarks-dir",
        type=Path,
        default=PROJECT_ROOT / "reports" / "ml" / "benchmarks",
    )
    parser.add_argument(
        "--figures-dir",
        type=Path,
        default=PROJECT_ROOT / "reports" / "ml" / "figures",
    )
    args = parser.parse_args(argv)
    paths = generate_benchmark_figures(
        benchmarks_dir=args.benchmarks_dir,
        figures_dir=args.figures_dir,
        alias=args.alias,
    )
    for p in paths:
        print(f"[FIGURE] {p} ({p.stat().st_size:,} B)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
