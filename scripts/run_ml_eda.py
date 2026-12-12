"""Comprehensive Phase 5 Exploratory Data Analysis & Matplotlib visualisation generator."""

from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from ml.preprocessing.dataset_loader import (  # noqa: E402
    DEFAULT_DATASET_MANIFEST_PATH,
    load_dataset_manifest,
    load_raw_dataset_records,
)
from ml.preprocessing.deduplication import (  # noqa: E402
    DeduplicatedCandidate,
    analyze_duplicates_and_conflicts,
)
from ml.preprocessing.pipeline import run_preprocessing_pipeline  # noqa: E402
from ml.preprocessing.quality_checks import assess_raw_record_quality  # noqa: E402
from ml.preprocessing.schema import ExclusionReason, ProcessedDatasetRecord  # noqa: E402
from ml.preprocessing.text_statistics import (  # noqa: E402
    analyze_unicode_and_formatting,
    measure_tokenizer_lengths,
    summarize_integers,
)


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


def _load_local_tokenizers(model_ids: list[str]) -> dict[str, Any]:
    tokenizers: dict[str, Any] = {}
    try:
        from transformers import AutoTokenizer
    except ImportError:
        return tokenizers
    for mid in model_ids:
        try:
            # Prefer SentencePiece slow tokenizer (use_fast=False) so byte_fallback stays active.
            tokenizers[mid] = AutoTokenizer.from_pretrained(
                mid, local_files_only=True, use_fast=False
            )
        except Exception:
            continue
    return tokenizers


def _save_bar_chart(
    plt: Any,
    *,
    out_path: Path,
    title: str,
    xlabel: str,
    ylabel: str,
    categories: list[str],
    values: list[float | int],
    color: str = "#2563eb",
    horizontal: bool = False,
) -> None:
    fig, ax = plt.subplots(figsize=(8.5, 4.5))
    if not categories:
        ax.text(0.5, 0.5, "No measured data available", ha="center", va="center")
    elif horizontal:
        ax.barh(categories, values, color=color)
        ax.set_xlabel(xlabel)
        ax.set_ylabel(ylabel)
    else:
        ax.bar(categories, values, color=color)
        ax.set_xlabel(xlabel)
        ax.set_ylabel(ylabel)
        ax.tick_params(axis="x", rotation=20)
    ax.set_title(title, fontweight="bold")
    fig.tight_layout()
    fig.savefig(out_path)
    plt.close(fig)


def _save_histogram(
    plt: Any,
    *,
    out_path: Path,
    title: str,
    xlabel: str,
    values: list[int],
    vline: int | None = None,
    vline_label: str | None = None,
    color: str = "#0d9488",
) -> None:
    fig, ax = plt.subplots(figsize=(8.5, 4.5))
    if values:
        # Clip top visual tail at P99.5 cleanly while recording full true max in title/JSON.
        s_vals = sorted(values)
        p995 = s_vals[min(len(s_vals) - 1, int(len(s_vals) * 0.995))]
        clipped = [min(v, max(p995, 1)) for v in values]
        ax.hist(clipped, bins=40, color=color, edgecolor="white", alpha=0.9)
        if vline is not None:
            ax.axvline(vline, color="#dc2626", linestyle="--", linewidth=1.6, label=vline_label)
            ax.legend()
    else:
        ax.text(0.5, 0.5, "Unmeasured / No records", ha="center", va="center")
    ax.set_title(title, fontweight="bold")
    ax.set_xlabel(xlabel)
    ax.set_ylabel("Record Count")
    fig.tight_layout()
    fig.savefig(out_path)
    plt.close(fig)


def run_eda(
    *,
    manifest_path: Path,
    project_root: Path,
    figures_dir: Path,
    stats_dir: Path,
    tokenizer_model_ids: list[str],
    seed: int = 42,
) -> dict[str, Any]:
    """Execute Section 15-16 EDA and generate 14 visualisations over actual raw data."""
    manifest = load_dataset_manifest(manifest_path)
    manifest_map = {e.dataset_id: e for e in manifest.datasets}

    raw_records = []
    for entry in manifest.datasets:
        raw_records.extend(load_raw_dataset_records(entry, project_root=project_root))

    if not raw_records:
        raise RuntimeError(
            "No raw dataset records found under data/raw/. Acquire authorized datasets first."
        )

    figures_dir.mkdir(parents=True, exist_ok=True)
    stats_dir.mkdir(parents=True, exist_ok=True)

    # 1. Quality assessment over unmodified raw records.
    missing_counts: Counter[str] = Counter()
    raw_by_ds: Counter[str] = Counter()
    raw_label_by_ds: dict[str, Counter[str]] = defaultdict(Counter)
    raw_splits_by_ds: dict[str, Counter[str]] = defaultdict(Counter)
    valid_pairs = []

    for rec in raw_records:
        raw_by_ds[rec.source_dataset] += 1
        raw_splits_by_ds[rec.source_dataset][rec.original_split] += 1
        qc = assess_raw_record_quality(rec, dataset_entry=manifest_map.get(rec.source_dataset))
        raw_label_by_ds[rec.source_dataset][qc.normalised_label.value] += 1
        if not qc.is_valid:
            assert qc.exclusion is not None
            missing_counts[qc.exclusion.exclusion_reason.value] += 1
        else:
            valid_pairs.append((rec, qc.normalised_label))

    # 2. Exact & Near-duplicate + Conflicting label analysis before dropping duplicates.
    dedup = analyze_duplicates_and_conflicts(
        [
            DeduplicatedCandidate(
                index=idx,
                source_dataset=r.source_dataset,
                original_record_id=r.original_record_id,
                original_split=r.original_split,
                text=r.text or "",
                normalised_label=lbl,
            )
            for idx, (r, lbl) in enumerate(valid_pairs)
        ]
    )

    # 3. Run deterministic preprocessing pipeline (does not touch data/raw).
    loaded_toks = _load_local_tokenizers(tokenizer_model_ids)
    primary_tok_id = next(iter(loaded_toks), None)
    primary_tok = loaded_toks[primary_tok_id] if primary_tok_id else None

    processed, exclusions, preproc_summary = run_preprocessing_pipeline(
        raw_records,
        manifest=manifest,
        output_dir=project_root / "data" / "processed",
        tokenizer=primary_tok,
        tokenizer_model_id=primary_tok_id,
        seed=seed,
    )

    # 4. Compute text, word, Unicode, language & tokenizer distributions on retained corpus.
    texts = [r.text for r in processed]
    char_lengths = [len(t) for t in texts]
    word_lengths = [len(t.split()) for t in texts]
    char_summary = summarize_integers(char_lengths, threshold=2000)
    word_summary = summarize_integers(word_lengths, threshold=512)
    unicode_profile = analyze_unicode_and_formatting(texts)

    tokenizer_stats: dict[str, Any] = {}
    tokenizer_lengths_by_model: dict[str, list[int]] = {}
    for mid, tok in loaded_toks.items():
        lens, summary, src = measure_tokenizer_lengths(
            texts, tokenizer=tok, model_id=mid, model_max_length=512
        )
        tokenizer_lengths_by_model[mid] = lens
        tokenizer_stats[mid] = {
            "source": src,
            "summary": summary.model_dump(mode="json"),
        }

    # Per-dataset class balance & language distributions.
    ds_binary_counts: dict[str, Counter[str]] = defaultdict(Counter)
    lang_counts: Counter[str] = Counter()
    lang_by_label: dict[str, Counter[str]] = defaultdict(Counter)
    final_split_counts: Counter[str] = Counter()
    norm_label_counts: Counter[str] = Counter()

    for rec in processed:
        bin_lbl = "attack_positive" if rec.normalised_label.binary_target == 1 else "benign"
        ds_binary_counts[rec.source_dataset][bin_lbl] += 1
        lang_counts[rec.language] += 1
        lang_by_label[rec.language][bin_lbl] += 1
        final_split_counts[rec.final_split.value] += 1
        norm_label_counts[rec.normalised_label.value] += 1

    imbalance_ratios: dict[str, float | None] = {}
    for ds_id, counts in sorted(ds_binary_counts.items()):
        b_cnt = counts["benign"]
        a_cnt = counts["attack_positive"]
        imbalance_ratios[ds_id] = round(a_cnt / b_cnt, 3) if b_cnt > 0 else None

    eda_report: dict[str, Any] = {
        "raw_total_records": len(raw_records),
        "valid_after_quality_records": len(valid_pairs),
        "retained_processed_records": len(processed),
        "excluded_records": len(exclusions),
        "datasets_raw_counts": dict(raw_by_ds),
        "datasets_binary_counts": {k: dict(v) for k, v in ds_binary_counts.items()},
        "imbalance_attack_to_benign_ratio": imbalance_ratios,
        "normalised_label_counts": dict(norm_label_counts),
        "quality_invalid_breakdown": dict(missing_counts),
        "deduplication": {
            "exact_duplicate_pairs": dedup.exact_duplicate_pair_count,
            "near_duplicate_pairs": dedup.near_duplicate_pair_count,
            "conflicting_label_clusters": len(dedup.conflicting_cluster_ids),
            "conflicting_records_excluded": len(dedup.conflicting_indices),
            "cross_split_exact_pairs_raw": dedup.cross_split_exact_pairs,
            "cross_split_near_pairs_raw": dedup.cross_split_near_pairs,
        },
        "character_stats": char_summary.model_dump(mode="json"),
        "word_stats": word_summary.model_dump(mode="json"),
        "unicode_script_profile": {
            "ascii_only": unicode_profile.ascii_only_count,
            "has_non_ascii": unicode_profile.has_non_ascii_count,
            "has_devanagari": unicode_profile.has_devanagari_count,
            "has_zero_width_or_bidi": unicode_profile.has_zero_width_or_bidi_count,
            "has_markup_or_fence": unicode_profile.has_markup_or_fence_count,
            "script_bucket_counts": unicode_profile.script_bucket_counts,
        },
        "tokenizer_measurements": tokenizer_stats,
        "language_distribution": dict(lang_counts),
        "language_by_binary_class": {k: dict(v) for k, v in lang_by_label.items()},
        "final_partition_distribution": dict(final_split_counts),
        "split_validation": preproc_summary.split_validation.model_dump(mode="json"),
        "dataset_before_after": preproc_summary.dataset_before_after,
    }

    (stats_dir / "eda_summary.json").write_text(
        json.dumps(eda_report, indent=2), encoding="utf-8"
    )
    with (stats_dir / "dataset_summary.csv").open("w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(
            ["dataset_id", "raw_count", "retained_count", "excluded_count", "benign", "attack"]
        )
        for ds_id, ba in sorted(preproc_summary.dataset_before_after.items()):
            dc = ds_binary_counts.get(ds_id, Counter())
            writer.writerow(
                [
                    ds_id,
                    ba["raw_count"],
                    ba["retained_count"],
                    ba["excluded_count"],
                    dc["benign"],
                    dc["attack_positive"],
                ]
            )

    # 5. Generate all 14 Section 16 visualisations (never plotting raw malicious text).
    plt = _configure_matplotlib()

    ds_names = sorted(raw_by_ds)
    _save_bar_chart(
        plt,
        out_path=figures_dir / "01_dataset_size_comparison.png",
        title="Raw Dataset Size Comparison by Source",
        xlabel="Record Count",
        ylabel="Dataset",
        categories=ds_names,
        values=[raw_by_ds[d] for d in ds_names],
        color="#1d4ed8",
        horizontal=True,
    )

    lbl_cats = sorted(norm_label_counts)
    _save_bar_chart(
        plt,
        out_path=figures_dir / "02_class_distribution.png",
        title="Normalized Label Distribution Across Retained Corpus",
        xlabel="Normalized Label",
        ylabel="Record Count",
        categories=lbl_cats,
        values=[norm_label_counts[c] for c in lbl_cats],
        color="#0f766e",
    )

    imb_names = [d for d, ratio in sorted(imbalance_ratios.items()) if ratio is not None]
    _save_bar_chart(
        plt,
        out_path=figures_dir / "03_class_imbalance_ratios.png",
        title="Attack-to-Benign Class Ratio by Dataset (Datasets With Both Classes)",
        xlabel="Attack / Benign Ratio",
        ylabel="Dataset",
        categories=imb_names,
        values=[imbalance_ratios[d] or 0.0 for d in imb_names],
        color="#b45309",
        horizontal=True,
    )

    qual_cats = [r.value for r in ExclusionReason if r != ExclusionReason.EXACT_DUPLICATE]
    _save_bar_chart(
        plt,
        out_path=figures_dir / "04_missing_and_invalid_distribution.png",
        title="Quality Validation & Label Conflict Exclusions",
        xlabel="Exclusion Reason",
        ylabel="Count",
        categories=qual_cats,
        values=[
            missing_counts[c]
            if c != ExclusionReason.CONFLICTING_LABEL_CLUSTER.value
            else len(dedup.conflicting_indices)
            for c in qual_cats
        ],
        color="#dc2626",
    )

    _save_bar_chart(
        plt,
        out_path=figures_dir / "05_exact_duplicate_analysis.png",
        title="Exact Duplicate & Cross-Split Exact Overlap Counts (Pre-Deduplication)",
        xlabel="Metric",
        ylabel="Count",
        categories=["Valid Non-Empty", "Exact Duplicate Drops", "Raw Cross-Split Exact Clusters"],
        values=[
            len(valid_pairs),
            dedup.exact_duplicate_pair_count,
            dedup.cross_split_exact_pairs,
        ],
        color="#7c3aed",
    )

    _save_bar_chart(
        plt,
        out_path=figures_dir / "06_near_duplicate_analysis.png",
        title="Near-Duplicate Similarity Analysis (>=0.85 Jaccard)",
        xlabel="Metric",
        ylabel="Count",
        categories=["Near-Dup Pairs Found", "Cross-Split Near Pairs", "Conflicting Clusters"],
        values=[
            dedup.near_duplicate_pair_count,
            dedup.cross_split_near_pairs,
            len(dedup.conflicting_cluster_ids),
        ],
        color="#6d28d9",
    )

    _save_histogram(
        plt,
        out_path=figures_dir / "07_character_length_distribution.png",
        title=(
            f"Character Length Distribution (Retained n={len(char_lengths)}, clipped visual tail)"
        ),
        xlabel="Character Count",
        values=char_lengths,
        color="#0284c7",
    )

    _save_histogram(
        plt,
        out_path=figures_dir / "08_word_count_distribution.png",
        title=(
            f"Whitespace Word Count Distribution (Retained n={len(word_lengths)}, "
            "clipped visual tail)"
        ),
        xlabel="Word Count",
        values=word_lengths,
        vline=512,
        vline_label="512 words reference",
        color="#059669",
    )

    tok_vals = tokenizer_lengths_by_model[primary_tok_id] if primary_tok_id else []
    tok_title = (
        f"Measured Token Length Distribution ({primary_tok_id})"
        if primary_tok_id
        else "Measured Token Length Distribution (No Local Tokenizer Loaded)"
    )
    _save_histogram(
        plt,
        out_path=figures_dir / "09_token_length_distribution.png",
        title=tok_title,
        xlabel="Token Count",
        values=tok_vals,
        vline=512,
        vline_label="512-token PG2/DeBERTa limit",
        color="#ea580c",
    )

    # 10. Context window coverage per verified tokenizer (<=512 vs >512).
    if tokenizer_stats:
        mod_names = [m.split("/")[-1] for m in tokenizer_stats]
        within_pcts = [
            round(100.0 - float(tokenizer_stats[m]["summary"]["pct_exceeding_512"]), 2)
            for m in tokenizer_stats
        ]
        _save_bar_chart(
            plt,
            out_path=figures_dir / "10_model_context_window_coverage.png",
            title="Percentage of Retained Records Fitting Single 512-Token Window",
            xlabel="Coverage (%)",
            ylabel="Verified Model Tokenizer",
            categories=mod_names,
            values=within_pcts,
            color="#16a34a",
            horizontal=True,
        )
    else:
        _save_bar_chart(
            plt,
            out_path=figures_dir / "10_model_context_window_coverage.png",
            title="Model Context-Window Coverage (Tokenizer Weights/Config Pending)",
            xlabel="Coverage (%)",
            ylabel="Model",
            categories=[],
            values=[],
        )

    lang_cats = sorted(lang_counts)
    _save_bar_chart(
        plt,
        out_path=figures_dir / "11_language_distribution.png",
        title="Recorded Dataset Language Distribution (No Script-Only Guessing)",
        xlabel="Language Tag",
        ylabel="Record Count",
        categories=lang_cats,
        values=[lang_counts[c] for c in lang_cats],
        color="#4f46e5",
    )

    sp_cats = [s for s in ("train", "validation", "test") if s in final_split_counts]
    _save_bar_chart(
        plt,
        out_path=figures_dir / "12_dataset_partition_distribution.png",
        title="Leakage-Free Final Partition Distribution",
        xlabel="Partition",
        ylabel="Record Count",
        categories=sp_cats,
        values=[final_split_counts[s] for s in sp_cats],
        color="#0369a1",
    )

    # 13. Source-specific stacked benign vs attack distribution.
    fig, ax = plt.subplots(figsize=(9.0, 4.8))
    ds_sorted = sorted(ds_binary_counts)
    b_vals = [ds_binary_counts[d]["benign"] for d in ds_sorted]
    a_vals = [ds_binary_counts[d]["attack_positive"] for d in ds_sorted]
    ax.bar(ds_sorted, b_vals, label="Benign", color="#16a34a")
    ax.bar(
        ds_sorted,
        a_vals,
        bottom=b_vals,
        label="Attack / Injection / Jailbreak",
        color="#dc2626",
    )
    ax.set_title("Source-Specific Benign vs Attack Distribution", fontweight="bold")
    ax.set_xlabel("Dataset")
    ax.set_ylabel("Retained Record Count")
    ax.tick_params(axis="x", rotation=18)
    ax.legend()
    fig.tight_layout()
    fig.savefig(figures_dir / "13_source_specific_label_distribution.png")
    plt.close(fig)

    # 14. Before-and-after preprocessing comparison.
    fig, ax = plt.subplots(figsize=(9.0, 4.8))
    ba_ds = sorted(preproc_summary.dataset_before_after)
    x_pos = list(range(len(ba_ds)))
    w = 0.36
    raw_v = [preproc_summary.dataset_before_after[d]["raw_count"] for d in ba_ds]
    ret_v = [preproc_summary.dataset_before_after[d]["retained_count"] for d in ba_ds]
    ax.bar([x - w / 2 for x in x_pos], raw_v, width=w, label="Raw Loaded", color="#64748b")
    ax.bar([x + w / 2 for x in x_pos], ret_v, width=w, label="Retained Post-Dedup", color="#2563eb")
    ax.set_xticks(x_pos)
    ax.set_xticklabels(ba_ds, rotation=18)
    ax.set_title("Before vs After Preprocessing Record Counts by Dataset", fontweight="bold")
    ax.set_ylabel("Record Count")
    ax.legend()
    fig.tight_layout()
    fig.savefig(figures_dir / "14_before_after_preprocessing_comparison.png")
    plt.close(fig)

    return eda_report


def summarize_processed_records_only(records: list[ProcessedDatasetRecord]) -> dict[str, Any]:
    """Pure-Python summary helper reusable by notebooks without triggering matplotlib."""
    by_ds: Counter[str] = Counter(r.source_dataset for r in records)
    by_lbl: Counter[str] = Counter(r.normalised_label.value for r in records)
    by_split: Counter[str] = Counter(r.final_split.value for r in records)
    return {
        "total_records": len(records),
        "by_dataset": dict(by_ds),
        "by_label": dict(by_lbl),
        "by_split": dict(by_split),
    }


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for Phase 5 EDA & figure generation."""
    parser = argparse.ArgumentParser(
        description="Run actual Phase 5 ML Exploratory Data Analysis and generate visualisations."
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=PROJECT_ROOT / DEFAULT_DATASET_MANIFEST_PATH,
    )
    parser.add_argument(
        "--figures-dir",
        type=Path,
        default=PROJECT_ROOT / "reports" / "ml" / "figures",
    )
    parser.add_argument(
        "--stats-dir",
        type=Path,
        default=PROJECT_ROOT / "reports" / "ml" / "statistics",
    )
    parser.add_argument(
        "--tokenizer-model-id",
        action="append",
        default=[],
        help="Optional local Hugging Face model ID(s) to measure exact sequence token counts.",
    )
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args(argv)

    try:
        report = run_eda(
            manifest_path=args.manifest,
            project_root=PROJECT_ROOT,
            figures_dir=args.figures_dir,
            stats_dir=args.stats_dir,
            tokenizer_model_ids=args.tokenizer_model_id,
            seed=args.seed,
        )
    except RuntimeError as exc:
        print(f"[BLOCKED] {exc}", file=sys.stderr)
        return 1

    print(
        f"[EDA] raw={report['raw_total_records']} | "
        f"retained={report['retained_processed_records']} | "
        f"split_ok={report['split_validation']['passed']} | figures_dir={args.figures_dir}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
