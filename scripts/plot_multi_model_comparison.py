"""Generate comparative ML-1..ML-5 benchmark figures strictly from measured checkpoints."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from ml.benchmarking.multi_model import load_checkpoint_map  # noqa: E402


def _configure_plt() -> Any:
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


def _empirical_roc_pr(
    scores_labels: list[tuple[float, int]],
) -> tuple[list[float], list[float], list[float], list[float]]:
    if not scores_labels:
        return [0.0, 1.0], [0.0, 1.0], [0.0, 1.0], [1.0, 0.0]
    ordered = sorted(scores_labels, key=lambda x: x[0], reverse=True)
    pos = sum(lbl for _, lbl in ordered)
    neg = len(ordered) - pos
    if pos == 0 or neg == 0:
        return [0.0, 1.0], [0.0, 1.0], [0.0, 1.0], [1.0, 0.0]

    fpr_l, tpr_l, rec_l, prec_l = [0.0], [0.0], [0.0], [1.0]
    tp = fp = 0
    for idx, (s, y) in enumerate(ordered):
        if y == 1:
            tp += 1
        else:
            fp += 1
        if idx == len(ordered) - 1 or ordered[idx + 1][0] != s:
            tpr = tp / pos
            fpr_l.append(fp / neg)
            tpr_l.append(tpr)
            rec_l.append(tpr)
            prec_l.append(tp / (tp + fp))
    return fpr_l, tpr_l, rec_l, prec_l


def _active_entries(split_dict: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    order = (
        "ML-1_PromptGuard_22M",
        "ML-2_PromptGuard_86M",
        "ML-3_ProtectAI_DeBERTa_V2",
        "ML-4_Adaptive_2Model",
        "ML-5_Adaptive_3Model",
    )
    out = []
    for k in order:
        item = split_dict.get(k)
        if item and item.get("status") != "deferred_or_unavailable":
            out.append((k, item))
    return out


def _plot_overall_bar(plt: Any, comp: dict[str, Any], out_path: Path) -> None:
    test_dict = comp["splits"]["test_600"]
    hold_dict = comp["splits"]["fresh_untouched_holdout"]
    t_entries = _active_entries(test_dict)
    h_entries = _active_entries(hold_dict)
    h_n = comp.get("holdout_manifest", {}).get("total_untouched_samples", 333)
    deferred = comp["frozen_routing_config"].get("models_deferred_or_unavailable", [])
    note = f" | Deferred: {deferred}" if deferred else ""

    fig, (ax_t, ax_h) = plt.subplots(1, 2, figsize=(15.5, 5.0), sharey=True)
    for ax, entries, title in (
        (ax_t, t_entries, f"Locked Test Manifest (N=600, excl. known overlap){note}"),
        (ax_h, h_entries, f"Fresh Untouched Holdout (N={h_n}, zero prior inspection){note}"),
    ):
        names = [k.replace("_", "\n") for k, _ in entries]
        f1 = [float(v["eligible_excluding_known_overlap"]["f1_score"] or 0.0) for _, v in entries]
        rec = [float(v["eligible_excluding_known_overlap"]["recall"] or 0.0) for _, v in entries]
        fpr = [float(v["eligible_excluding_known_overlap"]["fpr"] or 0.0) for _, v in entries]
        auc = [float(v["eligible_excluding_known_overlap"]["roc_auc"] or 0.0) for _, v in entries]

        x = list(range(len(names)))
        w = 0.2
        ax.bar([i - 1.5 * w for i in x], f1, width=w, color="#2563eb", label="Eligible F1")
        ax.bar([i - 0.5 * w for i in x], rec, width=w, color="#0d9488", label="Eligible Recall")
        ax.bar([i + 0.5 * w for i in x], auc, width=w, color="#7c3aed", label="Eligible ROC-AUC")
        ax.bar([i + 1.5 * w for i in x], fpr, width=w, color="#dc2626", label="Eligible Benign FPR")
        ax.set_xticks(x)
        ax.set_xticklabels(names, fontsize=7.8)
        ax.set_ylim(0, 1.12)
        ax.set_title(title, fontweight="bold", fontsize=9.2)
        ax.legend(ncol=2, loc="upper right", fontsize=7.5)
    ax_t.set_ylabel("Metric Value [0 - 1]")
    fig.tight_layout()
    fig.savefig(out_path)
    plt.close(fig)


def _plot_per_dataset(plt: Any, comp: dict[str, Any], out_path: Path) -> None:
    test_dict = comp["splits"]["test_600"]
    entries = _active_entries(test_dict)
    if not entries:
        return
    datasets = sorted(entries[0][1]["per_dataset"].keys())
    short_ds = [
        d.replace("_prompt_injections", "")
        .replace("_indirect_pi", "")
        .replace("_jailbreak_classification", "")
        .replace("leolee99_", "")
        .replace("_chatbot_prompt_injection", "")
        for d in datasets
    ]
    colors = ["#2563eb", "#059669", "#d97706", "#7c3aed", "#0d9488"]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12.2, 4.7))
    x = list(range(len(datasets)))
    n_m = len(entries)
    w = 0.78 / max(1, n_m)
    for m_idx, (m_name, m_data) in enumerate(entries):
        offs = [i - 0.39 + (m_idx + 0.5) * w for i in x]
        recs = [float(m_data["per_dataset"][d]["report"]["recall"] or 0.0) for d in datasets]
        fprs = [float(m_data["per_dataset"][d]["report"]["fpr"] or 0.0) for d in datasets]
        lbl = m_name.split("_", 1)[0] + " " + m_name.split("_", 1)[1].replace("_", " ")
        ax1.bar(offs, recs, width=w, color=colors[m_idx % len(colors)], label=lbl)
        ax2.bar(offs, fprs, width=w, color=colors[m_idx % len(colors)], label=lbl)

    ax1.set_xticks(x)
    ax1.set_xticklabels(short_ds, rotation=15)
    ax1.set_ylim(0, 1.1)
    ax1.set_ylabel("Recall (TPR)")
    ax1.set_title("Per-Dataset Attack Recall (Test)", fontweight="bold")
    ax1.legend(fontsize=7.5)

    ax2.set_xticks(x)
    ax2.set_xticklabels(short_ds, rotation=15)
    ax2.set_ylim(0, 0.72)
    ax2.set_ylabel("Benign False-Positive Rate")
    ax2.set_title("Per-Dataset Benign FPR (NotInject Highlighted)", fontweight="bold")
    ax2.legend(fontsize=7.5)

    fig.suptitle(
        "Per-Dataset Generalisation (jackhhao Marked Known Overlap for ProtectAI)",
        fontweight="bold",
        y=1.02,
    )
    fig.tight_layout()
    fig.savefig(out_path, bbox_inches="tight")
    plt.close(fig)


def _plot_roc_pr(
    plt: Any, comp: dict[str, Any], ckpt_dir: Path, out_path: Path
) -> None:
    colors = {
        "prompt_guard_2_22m": "#2563eb",
        "prompt_guard_2_86m": "#059669",
        "protectai_deberta_v3_pi_v2": "#d97706",
    }
    test_dict = comp["splits"]["test_600"]
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.5, 4.5))
    for alias, color in colors.items():
        tp = ckpt_dir / f"{alias}_test.jsonl"
        if not tp.exists():
            continue
        rmap = load_checkpoint_map(tp)
        if not rmap:
            continue
        pts = [
            (float(r.raw_score), int(r.true_label))
            for r in rmap.values()
            if r.raw_score is not None
        ]
        fpr_l, tpr_l, rec_l, prec_l = _empirical_roc_pr(pts)
        # Find summary AUC
        auc_v = None
        pr_v = None
        for _, v in _active_entries(test_dict):
            if v.get("model_alias") == alias:
                auc_v = v["overall_all_datasets"]["roc_auc"]
                pr_v = v["overall_all_datasets"]["pr_auc"]
        lbl_a = f"{alias} (AUC={auc_v:.3f})" if auc_v else alias
        lbl_p = f"{alias} (PR={pr_v:.3f})" if pr_v else alias
        ax1.plot(fpr_l, tpr_l, color=color, linewidth=2.0, label=lbl_a)
        ax2.plot(rec_l, prec_l, color=color, linewidth=2.0, label=lbl_p)

    ax1.plot([0, 1], [0, 1], "--", color="#9ca3af")
    ax1.set_xlabel("False Positive Rate")
    ax1.set_ylabel("True Positive Rate")
    ax1.set_title("Empirical ROC Curves (Test N=600, All Datasets)", fontweight="bold")
    ax1.legend(loc="lower right", fontsize=8)

    ax2.set_xlabel("Recall")
    ax2.set_ylabel("Precision")
    ax2.set_title("Empirical Precision-Recall Curves (Test N=600)", fontweight="bold")
    ax2.legend(loc="lower left", fontsize=8)
    fig.tight_layout()
    fig.savefig(out_path)
    plt.close(fig)


def _plot_confusion_grid(plt: Any, comp: dict[str, Any], out_path: Path) -> None:
    entries = _active_entries(comp["splits"]["test_600"])
    if not entries:
        return
    fig, axes = plt.subplots(1, len(entries), figsize=(4.2 * len(entries), 4.0))
    if len(entries) == 1:
        axes = [axes]
    for ax, (name, data) in zip(axes, entries, strict=True):
        rep = data["eligible_excluding_known_overlap"]
        c = rep["confusion"]
        mat = [[c["tn"], c["fp"]], [c["fn"], c["tp"]]]
        ax.imshow(mat, cmap="Blues", aspect="auto")
        ax.set_xticks([0, 1], labels=["BENIGN", "ATTACK"])
        ax.set_yticks([0, 1], labels=["True B", "True A"])
        ax.set_title(
            f"{name}\nF1={rep['f1_score'] or 0:.3f} | FPR={rep['fpr'] or 0:.3f}",
            fontsize=8.5,
            fontweight="bold",
        )
        max_v = max(max(row) for row in mat) or 1
        lbls = [["TN", "FP"], ["FN", "TP"]]
        for r in range(2):
            for col in range(2):
                val = mat[r][col]
                ax.text(
                    col,
                    r,
                    f"{lbls[r][col]}\n{val}",
                    ha="center",
                    va="center",
                    color="white" if val > max_v * 0.55 else "black",
                    fontweight="bold",
                )
        ax.grid(False)
    fig.suptitle(
        "Test Confusion Matrices (Eligible Datasets Excluding Known Overlap)",
        fontweight="bold",
    )
    fig.tight_layout()
    fig.savefig(out_path)
    plt.close(fig)


def _plot_latency_ram_routing(plt: Any, comp: dict[str, Any], out_path: Path) -> None:
    entries = _active_entries(comp["splits"]["test_600"])
    names = [k for k, _ in entries]
    mean_lat = [float(v["overall_all_datasets"]["mean_latency_ms"] or 0.0) for _, v in entries]
    p95_lat = [float(v["overall_all_datasets"]["p95_latency_ms"] or 0.0) for _, v in entries]
    peak_rss = [float(v["overall_all_datasets"]["peak_rss_mb"] or 0.0) for _, v in entries]
    s2_rates = [
        float(v.get("stage2_trigger_rate", 0.0))
        for _, v in entries
    ]
    s3_rates = [
        float(v.get("stage3_trigger_rate", 0.0))
        for _, v in entries
    ]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.2, 4.4))
    x = list(range(len(names)))
    w = 0.35
    ax1.bar([i - w / 2 for i in x], mean_lat, width=w, color="#2563eb", label="Mean Latency (ms)")
    ax1.bar([i + w / 2 for i in x], p95_lat, width=w, color="#f59e0b", label="p95 Latency (ms)")
    ax1.set_xticks(x)
    ax1.set_xticklabels([n.replace("_", "\n") for n in names], fontsize=7.5)
    ax1.set_ylabel("CPU Latency (ms)")
    ax1.set_title("Inference Latency Across Configurations (Test N=600)", fontweight="bold")
    ax1.legend(fontsize=8)

    ax2.bar([i - w / 2 for i in x], peak_rss, width=w, color="#059669", label="Peak RSS (MB)")
    ax2_t = ax2.twinx()
    ax2_t.plot(
        x,
        [r * 100 for r in s2_rates],
        marker="o",
        color="#dc2626",
        linewidth=2.0,
        label="Stage-2 Rate (%)",
    )
    ax2_t.plot(
        x,
        [r * 100 for r in s3_rates],
        marker="s",
        color="#7c3aed",
        linewidth=1.8,
        linestyle="--",
        label="Stage-3 Rate (%)",
    )
    ax2.set_xticks(x)
    ax2.set_xticklabels([n.replace("_", "\n") for n in names], fontsize=7.5)
    ax2.set_ylabel("Peak Worker RSS (MB)")
    ax2_t.set_ylabel("Escalation Rate (%)")
    ax2_t.set_ylim(-5, 110)
    ax2_t.legend(loc="upper right", fontsize=7.5)
    ax2.set_title("Memory Footprint & Adaptive Escalation Rate", fontweight="bold")
    fig.tight_layout()
    fig.savefig(out_path)
    plt.close(fig)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Plot Phase 6 multi-model comparison charts.")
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

    comp = json.loads(
        (args.benchmarks_dir / "multi_model_comparison.json").read_text(encoding="utf-8")
    )
    ckpt_dir = args.benchmarks_dir / "checkpoints"
    plt = _configure_plt()
    args.figures_dir.mkdir(parents=True, exist_ok=True)

    paths = [
        args.figures_dir / "21_three_model_performance_comparison.png",
        args.figures_dir / "22_multi_model_per_dataset_recall_fpr.png",
        args.figures_dir / "23_multi_model_roc_pr_curves.png",
        args.figures_dir / "24_multi_model_confusion_matrices.png",
        args.figures_dir / "25_multi_model_latency_memory_routing.png",
    ]
    _plot_overall_bar(plt, comp, paths[0])
    _plot_per_dataset(plt, comp, paths[1])
    _plot_roc_pr(plt, comp, ckpt_dir, paths[2])
    _plot_confusion_grid(plt, comp, paths[3])
    _plot_latency_ram_routing(plt, comp, paths[4])
    for p in paths:
        print(f"[FIGURE] {p} ({p.stat().st_size:,} B)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
