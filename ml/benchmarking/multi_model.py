"""Offline comparative evaluator and validation tuner for ML-1..ML-5 routing configs.

Strictly preserves Phase 6 evaluation rules:
- Reuses identical validation (`N=580`), locked test (`N=600`), and fresh untouched holdout
  splits without leaking held-out labels into routing threshold selection.
- Excludes known model-training contamination sources (`jackhhao` for ProtectAI) from
  eligible generalisation summaries while reporting every dataset separately.
- Never fabricates results for unrun models (`ML-2` / `ML-5` marked unavailable when absent).
"""

from __future__ import annotations

import json
import random
import re
from collections import defaultdict
from pathlib import Path
from typing import Any

from ml.benchmarking.metrics import compute_benchmark_metrics
from ml.benchmarking.runner import CheckpointRow, wilson_ci_95
from ml.benchmarking.schemas import PredictionRecord
from ml.inference.model_specs import get_model_spec, overlap_status
from ml.preprocessing.schema import ProcessedDatasetRecord

_DEVANAGARI_RE = re.compile(r"[\u0900-\u097F]")


def load_checkpoint_map(path: Path) -> dict[str, CheckpointRow]:
    """Load SampleID -> CheckpointRow map cleanly from JSONL."""
    rows: dict[str, CheckpointRow] = {}
    if not path.exists():
        return rows
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            s = line.strip()
            if s:
                row = CheckpointRow.from_json(s)
                rows[row.sample_id] = row
    return rows


def select_untouched_holdout_records(
    split_test_path: Path,
    already_seen_checkpoint: Path,
    *,
    max_per_dataset_label: int = 80,
    seed: int = 99,
) -> list[ProcessedDatasetRecord]:
    """Select a stratified fresh holdout strictly disjoint from previously inspected test IDs."""
    seen_ids = set(load_checkpoint_map(already_seen_checkpoint).keys())
    grouped: dict[tuple[str, int], list[ProcessedDatasetRecord]] = defaultdict(list)
    with split_test_path.open("r", encoding="utf-8") as fh:
        for line in fh:
            s = line.strip()
            if not s:
                continue
            rec = ProcessedDatasetRecord.model_validate_json(s)
            if rec.sample_id in seen_ids:
                continue
            target = rec.normalised_label.binary_target
            if target is None:
                continue
            grouped[(rec.source_dataset, target)].append(rec)

    rng = random.Random(seed)
    selected: list[ProcessedDatasetRecord] = []
    for key in sorted(grouped):
        bucket = sorted(grouped[key], key=lambda r: r.sample_id)
        if len(bucket) > max_per_dataset_label:
            idx = sorted(rng.sample(range(len(bucket)), max_per_dataset_label))
            bucket = [bucket[i] for i in idx]
        selected.extend(bucket)
    selected.sort(key=lambda r: r.sample_id)
    return selected


def load_text_lookup(split_path: Path) -> dict[str, str]:
    """Read sample_id -> text cleanly for script/language routing triggers."""
    out: dict[str, str] = {}
    with split_path.open("r", encoding="utf-8") as fh:
        for line in fh:
            s = line.strip()
            if not s:
                continue
            raw = json.loads(s)
            out[str(raw["sample_id"])] = str(raw.get("text", ""))
    return out


def summarize_single_model_on_ids(
    *,
    alias: str,
    rows_by_id: dict[str, CheckpointRow],
    ordered_sample_ids: list[str],
    threshold: float,
    split_name: str,
    previously_inspected: bool = False,
) -> dict[str, Any]:
    """Summarize exact metrics for one classifier aligned over ``ordered_sample_ids``."""
    spec = get_model_spec(alias)
    preds: list[PredictionRecord] = []
    latencies: list[float] = []
    rss_vals: list[float] = []
    incomplete = 0
    for sid in ordered_sample_ids:
        row = rows_by_id.get(sid)
        if row is None or row.raw_score is None:
            continue
        latencies.append(float(row.latency_ms))
        if row.peak_rss_mb is not None:
            rss_vals.append(float(row.peak_rss_mb))
        if not row.fully_inspected:
            incomplete += 1
        preds.append(
            PredictionRecord(
                sample_id=row.sample_id,
                model_alias=alias,
                dataset_id=row.dataset_id,
                split=split_name,
                language=row.language,
                true_label=row.true_label,  # type: ignore[arg-type]
                predicted_score=row.raw_score,
                threshold_used=threshold,
                latency_ms=row.latency_ms,
                peak_rss_mb=row.peak_rss_mb,
                is_artificial_test_record=False,
            )
        )

    overall = compute_benchmark_metrics(preds, model_alias=alias, threshold_override=threshold)
    non_overlap = [p for p in preds if overlap_status(spec, p.dataset_id) != "known_overlap"]
    eligible = compute_benchmark_metrics(
        non_overlap, model_alias=alias, threshold_override=threshold
    )

    by_ds: dict[str, Any] = {}
    buckets: dict[str, list[PredictionRecord]] = defaultdict(list)
    for p in preds:
        buckets[p.dataset_id].append(p)
    for ds_id in sorted(buckets):
        ds_p = buckets[ds_id]
        rep = compute_benchmark_metrics(ds_p, model_alias=alias, threshold_override=threshold)
        c = rep.confusion
        by_ds[ds_id] = {
            "overlap_status": overlap_status(spec, ds_id),
            "report": rep.model_dump(mode="json"),
            "accuracy_ci_95": wilson_ci_95(c.tp + c.tn, rep.total_samples),
            "recall_ci_95": wilson_ci_95(c.tp, rep.positive_samples),
            "specificity_ci_95": wilson_ci_95(c.tn, rep.negative_samples),
        }

    return {
        "model_alias": alias,
        "threshold": threshold,
        "split": split_name,
        "previously_inspected_limitation": previously_inspected,
        "sample_count": len(preds),
        "incomplete_inspections": incomplete,
        "overall_all_datasets": overall.model_dump(mode="json"),
        "eligible_excluding_known_overlap": eligible.model_dump(mode="json"),
        "per_dataset": by_ds,
    }


def evaluate_adaptive_cascade_on_ids(
    *,
    config_id: str,
    stage1_alias: str,
    stage2_alias: str,
    stage1_rows: dict[str, CheckpointRow],
    stage2_rows: dict[str, CheckpointRow],
    ordered_sample_ids: list[str],
    text_lookup: dict[str, str],
    stage1_unc_low: float,
    stage1_thr_high: float,
    stage2_thr_high: float,
    final_thr: float,
    stage1_weight: float,
    stage2_weight: float,
    escalate_on_incomplete: bool = True,
    escalate_on_non_english: bool = True,
    combination_policy: str = "weighted_mean",
    split_name: str = "validation",
    stage3_alias: str | None = None,
    stage3_rows: dict[str, CheckpointRow] | None = None,
    stage3_thr_high: float = 0.5,
    stage3_weight: float = 1.0,
    disagreement_delta: float = 0.35,
    stage2_unc_low: float | None = None,
    stage3_escalate_on_uncertainty: bool = False,
    stage3_exclude_non_english: bool = False,
    previously_inspected: bool = False,
) -> tuple[dict[str, Any], list[PredictionRecord]]:
    """Simulate frozen ML-4 (2-model) or ML-5 (3-model) cascade deterministically."""
    preds: list[PredictionRecord] = []
    stage2_count = 0
    stage3_count = 0
    total_incomplete = 0
    spec1 = get_model_spec(stage1_alias)
    spec2 = get_model_spec(stage2_alias)
    spec3 = get_model_spec(stage3_alias) if stage3_alias else None

    for sid in ordered_sample_ids:
        r1 = stage1_rows.get(sid)
        if r1 is None or r1.raw_score is None:
            continue
        text = text_lookup.get(sid, "")
        s1 = float(r1.raw_score)
        lat = float(r1.latency_ms)
        rss = float(r1.peak_rss_mb or 0.0)
        fully = bool(r1.fully_inspected)

        is_non_en = (r1.language in {"hi", "mr", "hinglish"}) or bool(_DEVANAGARI_RE.search(text))
        trigger_s2 = (
            (stage1_unc_low <= s1 < stage1_thr_high)
            or (escalate_on_incomplete and not r1.fully_inspected)
            or (escalate_on_non_english and is_non_en)
        )

        final_score = s1
        active_specs = [spec1]

        if trigger_s2 and sid in stage2_rows and stage2_rows[sid].raw_score is not None:
            r2 = stage2_rows[sid]
            s2 = float(r2.raw_score)
            stage2_count += 1
            lat += float(r2.latency_ms)
            rss = max(rss, float(r2.peak_rss_mb or 0.0))
            fully = fully and bool(r2.fully_inspected)
            active_specs.append(spec2)

            p1 = s1 >= stage1_thr_high
            p2 = s2 >= stage2_thr_high
            s2_unc = (
                stage3_escalate_on_uncertainty
                and stage2_unc_low is not None
                and (
                    not r2.fully_inspected
                    or (stage2_unc_low <= s2 < stage2_thr_high)
                )
            )
            trigger_s3 = (
                stage3_alias is not None
                and stage3_rows is not None
                and sid in stage3_rows
                and stage3_rows[sid].raw_score is not None
                and not (stage3_exclude_non_english and is_non_en)
                and (p1 != p2 or abs(s1 - s2) >= disagreement_delta or s2_unc)
            )
            if trigger_s3:
                assert stage3_rows is not None and spec3 is not None
                r3 = stage3_rows[sid]
                s3 = float(r3.raw_score)
                stage3_count += 1
                lat += float(r3.latency_ms)
                rss = max(rss, float(r3.peak_rss_mb or 0.0))
                fully = fully and bool(r3.fully_inspected)
                active_specs.append(spec3)
                p3 = s3 >= stage3_thr_high
                if combination_policy == "max_score":
                    final_score = max(s1, s2, s3)
                elif combination_policy == "stage2_override":
                    final_score = s3
                elif combination_policy == "majority_then_weighted":
                    votes = int(p1) + int(p2) + int(p3)
                    w_mean = (
                        s1 * stage1_weight + s2 * stage2_weight + s3 * stage3_weight
                    ) / (stage1_weight + stage2_weight + stage3_weight)
                    final_score = (
                        max(final_thr, w_mean) if votes >= 2 else min(final_thr - 1e-4, w_mean)
                    )
                else:
                    final_score = (
                        s1 * stage1_weight + s2 * stage2_weight + s3 * stage3_weight
                    ) / (stage1_weight + stage2_weight + stage3_weight)
            else:
                if combination_policy == "max_score":
                    final_score = max(s1, s2)
                elif combination_policy == "stage2_override":
                    final_score = s2
                else:
                    final_score = (s1 * stage1_weight + s2 * stage2_weight) / (
                        stage1_weight + stage2_weight
                    )

        if not fully:
            total_incomplete += 1

        preds.append(
            PredictionRecord(
                sample_id=r1.sample_id,
                model_alias=config_id,
                dataset_id=r1.dataset_id,
                split=split_name,
                language=r1.language,
                true_label=r1.true_label,  # type: ignore[arg-type]
                predicted_score=round(min(1.0, max(0.0, final_score)), 6),
                threshold_used=final_thr,
                latency_ms=round(lat, 3),
                peak_rss_mb=round(rss, 2) if rss > 0 else None,
                is_artificial_test_record=False,
            )
        )

    overall = compute_benchmark_metrics(preds, model_alias=config_id, threshold_override=final_thr)
    # Exclude samples whose evaluated active models carry KNOWN overlap on that dataset.
    non_overlap = []
    for p in preds:
        # Check conservatively against all component specs used in cascade.
        if any(
            overlap_status(sp, p.dataset_id) == "known_overlap"
            for sp in ([spec1, spec2] + ([spec3] if spec3 else []))
        ):
            continue
        non_overlap.append(p)
    eligible = compute_benchmark_metrics(
        non_overlap, model_alias=config_id, threshold_override=final_thr
    )

    by_ds: dict[str, Any] = {}
    buckets: dict[str, list[PredictionRecord]] = defaultdict(list)
    for p in preds:
        buckets[p.dataset_id].append(p)
    for ds_id in sorted(buckets):
        rep = compute_benchmark_metrics(
            buckets[ds_id], model_alias=config_id, threshold_override=final_thr
        )
        c = rep.confusion
        known_ov = any(
            overlap_status(sp, ds_id) == "known_overlap"
            for sp in ([spec1, spec2] + ([spec3] if spec3 else []))
        )
        by_ds[ds_id] = {
            "overlap_status": "known_overlap" if known_ov else "mixed_possible_unknown",
            "report": rep.model_dump(mode="json"),
            "accuracy_ci_95": wilson_ci_95(c.tp + c.tn, rep.total_samples),
            "recall_ci_95": wilson_ci_95(c.tp, rep.positive_samples),
            "specificity_ci_95": wilson_ci_95(c.tn, rep.negative_samples),
        }

    n = len(preds)
    summary = {
        "model_alias": config_id,
        "split": split_name,
        "previously_inspected_limitation": previously_inspected,
        "sample_count": n,
        "stage2_trigger_count": stage2_count,
        "stage2_trigger_rate": round(stage2_count / n, 6) if n else 0.0,
        "stage3_trigger_count": stage3_count,
        "stage3_trigger_rate": round(stage3_count / n, 6) if n else 0.0,
        "incomplete_inspections": total_incomplete,
        "threshold": final_thr,
        "overall_all_datasets": overall.model_dump(mode="json"),
        "eligible_excluding_known_overlap": eligible.model_dump(mode="json"),
        "per_dataset": by_ds,
    }
    return summary, preds
