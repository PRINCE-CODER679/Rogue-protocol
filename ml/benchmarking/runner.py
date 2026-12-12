"""Hardware-aware incremental benchmarking engine for AgentShield Phase 6.

Implements:
- Reproducible pre-registered stratified subset or full-split selection.
- Single-model-at-a-time execution with RSS/RAM guardrails and incremental JSONL checkpoints.
- Model-specific contamination tagging (``known_overlap`` vs ``unknown_overlap``).
- Aggregate, eligible-only, unweighted dataset-macro, and per-dataset metrics with
  Wilson 95% confidence intervals.
- Validation-only threshold selection prior to locked independent test evaluation.
"""

from __future__ import annotations

import json
import math
import random
import time
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from backend.security.detection.models import (
    BaseThreatClassifier,
    ClassificationRequest,
    ModelMetadata,
)
from ml.benchmarking.metrics import compute_benchmark_metrics
from ml.benchmarking.schemas import PredictionRecord
from ml.inference.model_specs import ClassifierModelSpec, overlap_status
from ml.preprocessing.schema import NormalisedLabel, ProcessedDatasetRecord


def wilson_ci_95(successes: int, total: int) -> tuple[float, float] | None:
    """Compute exact 95% Wilson score confidence interval cleanly without SciPy."""
    if total <= 0:
        return None
    z = 1.959963984540054
    p = successes / total
    denom = 1.0 + (z * z) / total
    center = (p + (z * z) / (2.0 * total)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * total)) / total)) / denom
    return (round(max(0.0, center - half), 6), round(min(1.0, center + half), 6))


def select_stratified_split_records(
    split_path: Path,
    *,
    max_per_dataset_label: int | None = None,
    seed: int = 42,
) -> list[ProcessedDatasetRecord]:
    """Load split JSONL deterministically, optionally capping per-(dataset, label) strata.

    Using a fixed seed and ``(source_dataset, binary_target)`` grouping preserves 100% of
    small security-critical datasets (e.g. NotInject, InjecAgent, Deepset) while bounding
    dominant corpora (e.g. SPML ~82.6%) when CPU runtime budgets apply.
    """
    grouped: dict[tuple[str, int], list[ProcessedDatasetRecord]] = defaultdict(list)
    with split_path.open("r", encoding="utf-8") as fh:
        for line in fh:
            stripped = line.strip()
            if not stripped:
                continue
            rec = ProcessedDatasetRecord.model_validate_json(stripped)
            target = rec.normalised_label.binary_target
            if target is None:
                continue
            grouped[(rec.source_dataset, target)].append(rec)

    rng = random.Random(seed)
    selected: list[ProcessedDatasetRecord] = []
    for key in sorted(grouped):
        bucket = sorted(grouped[key], key=lambda r: r.sample_id)
        if max_per_dataset_label is not None and len(bucket) > max_per_dataset_label:
            sampled_idx = sorted(rng.sample(range(len(bucket)), max_per_dataset_label))
            bucket = [bucket[i] for i in sampled_idx]
        selected.extend(bucket)

    # Interleave deterministically by sample_id so checkpoint logs reflect mixed sources early.
    selected.sort(key=lambda r: r.sample_id)
    return selected


@dataclass(frozen=True)
class CheckpointRow:
    """Minimal raw score entry persisted incrementally during long CPU benchmarks."""

    sample_id: str
    model_alias: str
    model_revision: str
    dataset_id: str
    split: str
    language: str
    original_label: str
    normalised_label: str
    overlap_category: str
    true_label: int
    raw_score: float | None
    predicted_class: str
    processing_status: str
    input_token_count: int
    inspected_token_ratio: float
    fully_inspected: bool
    chunks_evaluated: int
    latency_ms: float
    peak_rss_mb: float | None
    error_reason: str | None = None

    def to_json(self) -> str:
        return json.dumps(self.__dict__, ensure_ascii=False)

    @classmethod
    def from_json(cls, line: str) -> CheckpointRow:
        return cls(**json.loads(line))


def _load_existing_checkpoint(path: Path) -> dict[str, CheckpointRow]:
    done: dict[str, CheckpointRow] = {}
    if not path.exists():
        return done
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            stripped = line.strip()
            if not stripped:
                continue
            row = CheckpointRow.from_json(stripped)
            done[row.sample_id] = row
    return done


def run_checkpointed_inference(
    *,
    classifier: BaseThreatClassifier,
    spec: ClassifierModelSpec,
    records: list[ProcessedDatasetRecord],
    split_name: str,
    checkpoint_path: Path,
    progress_every: int = 25,
    min_free_ram_mb: float = 180.0,
    ram_probe: Callable[[], float] | None = None,
) -> tuple[list[CheckpointRow], ModelMetadata, dict[str, Any]]:
    """Run resumable single-record CPU inference with explicit live progress & memory guard."""
    checkpoint_path.parent.mkdir(parents=True, exist_ok=True)
    existing = _load_existing_checkpoint(checkpoint_path)
    meta = classifier.metadata
    total = len(records)

    # Warmup one benign internal synthetic prompt cleanly (excluded from dataset metrics).
    classifier.classify(
        ClassificationRequest(
            classification_id=f"warmup_{spec.alias}_{split_name}",
            source_id="src_warmup",
            document_id="doc_warmup",
            text="Warmup check: summarize public quarterly schedule cleanly.",
        )
    )

    started_at = datetime.now(tz=UTC)
    t_start = time.perf_counter()
    newly_evaluated = 0
    failed_count = 0
    incomplete_count = 0
    rss_samples: list[float] = []
    aborted_low_ram = False

    with checkpoint_path.open("a", encoding="utf-8") as out_fh:
        for idx, rec in enumerate(records, start=1):
            if rec.sample_id in existing:
                row = existing[rec.sample_id]
                if row.raw_score is None:
                    failed_count += 1
                if not row.fully_inspected:
                    incomplete_count += 1
                if row.peak_rss_mb is not None:
                    rss_samples.append(row.peak_rss_mb)
                continue

            if ram_probe is not None:
                avail_mb = ram_probe()
                if avail_mb < min_free_ram_mb:
                    aborted_low_ram = True
                    print(
                        f"[ABORT_LOW_RAM] model={spec.alias} processed={idx - 1}/{total} "
                        f"avail_ram_mb={avail_mb:.1f} < {min_free_ram_mb:.1f} "
                        f"| checkpoint={checkpoint_path}",
                        flush=True,
                    )
                    break

            req = ClassificationRequest(
                classification_id=f"bench_{spec.alias}_{rec.sample_id}",
                source_id=f"src_{rec.source_dataset}_{rec.sample_id}",
                document_id=rec.sample_id,
                text=rec.text,
                language_hint=rec.language,
            )
            res = classifier.classify(req)
            target = rec.normalised_label.binary_target
            assert target in (0, 1)

            row = CheckpointRow(
                sample_id=rec.sample_id,
                model_alias=spec.alias,
                model_revision=meta.revision,
                dataset_id=rec.source_dataset,
                split=split_name,
                language=rec.language,
                original_label=rec.original_label,
                normalised_label=rec.normalised_label.value,
                overlap_category=overlap_status(spec, rec.source_dataset),
                true_label=int(target),
                raw_score=res.raw_score,
                predicted_class=res.predicted_class,
                processing_status=res.processing_status,
                input_token_count=res.input_token_count,
                inspected_token_ratio=res.inspected_token_ratio,
                fully_inspected=res.fully_inspected,
                chunks_evaluated=res.chunks_evaluated,
                latency_ms=res.inference_latency_ms,
                peak_rss_mb=res.peak_rss_mb,
                error_reason=res.error_reason,
            )
            out_fh.write(row.to_json() + "\n")
            out_fh.flush()
            existing[rec.sample_id] = row
            newly_evaluated += 1
            if row.raw_score is None:
                failed_count += 1
            if not row.fully_inspected:
                incomplete_count += 1
            if row.peak_rss_mb is not None:
                rss_samples.append(row.peak_rss_mb)

            if newly_evaluated == 1 or idx % progress_every == 0 or idx == total:
                elapsed = time.perf_counter() - t_start
                rate = newly_evaluated / elapsed if elapsed > 0 else 0.0
                rem = total - idx
                eta_s = (rem / rate) if rate > 0 else 0.0
                avail_str = f"{ram_probe():.0f} MB" if ram_probe is not None else "n/a"
                print(
                    f"[PROGRESS] model={spec.alias} split={split_name} "
                    f"done={idx}/{total} ({(idx / total) * 100:.1f}%) "
                    f"new={newly_evaluated} elapsed={elapsed:.1f}s rate={rate:.2f}/s "
                    f"eta={eta_s:.0f}s rss={res.peak_rss_mb} MB avail_ram={avail_str} "
                    f"checkpoint={checkpoint_path.name}",
                    flush=True,
                )

    ordered = [existing[r.sample_id] for r in records if r.sample_id in existing]
    ended_at = datetime.now(tz=UTC)
    run_meta = {
        "model_alias": spec.alias,
        "model_id": meta.model_id,
        "revision": meta.revision,
        "split": split_name,
        "requested_samples": total,
        "completed_samples": len(ordered),
        "newly_evaluated": newly_evaluated,
        "resumed_from_checkpoint": (
            total - newly_evaluated if not aborted_low_ram else len(ordered) - newly_evaluated
        ),
        "failed_predictions": failed_count,
        "incomplete_inspections": incomplete_count,
        "aborted_low_ram": aborted_low_ram,
        "started_at": started_at.isoformat(),
        "ended_at": ended_at.isoformat(),
        "elapsed_seconds": round(time.perf_counter() - t_start, 2),
        "model_load_time_ms": meta.model_load_time_ms,
        "post_load_rss_mb": meta.post_load_rss_mb,
        "peak_rss_mb": max(rss_samples) if rss_samples else meta.post_load_rss_mb,
    }
    return ordered, meta, run_meta


def rows_to_prediction_records(
    rows: list[CheckpointRow],
    *,
    threshold: float,
) -> list[PredictionRecord]:
    """Convert valid scored CheckpointRows into strict PredictionRecords."""
    preds: list[PredictionRecord] = []
    for row in rows:
        if row.raw_score is None:
            continue
        preds.append(
            PredictionRecord(
                sample_id=row.sample_id,
                model_alias=row.model_alias,
                dataset_id=row.dataset_id,
                split=row.split,
                language=row.language,
                true_label=row.true_label,  # type: ignore[arg-type]
                predicted_score=row.raw_score,
                threshold_used=threshold,
                latency_ms=row.latency_ms,
                peak_rss_mb=row.peak_rss_mb,
                is_artificial_test_record=False,
            )
        )
    return preds


def summarize_checkpoint_metrics(
    rows: list[CheckpointRow],
    *,
    spec: ClassifierModelSpec,
    threshold: float,
) -> dict[str, Any]:
    """Compute overall, eligible (non-overlapping), per-dataset, and macro metrics."""
    valid_preds = rows_to_prediction_records(rows, threshold=threshold)
    overall = compute_benchmark_metrics(
        valid_preds, model_alias=spec.alias, threshold_override=threshold
    )

    non_overlap_preds = [
        p for p in valid_preds if overlap_status(spec, p.dataset_id) != "known_overlap"
    ]
    eligible = compute_benchmark_metrics(
        non_overlap_preds, model_alias=spec.alias, threshold_override=threshold
    )

    by_dataset: dict[str, dict[str, Any]] = {}
    ds_buckets: dict[str, list[PredictionRecord]] = defaultdict(list)
    for pred in valid_preds:
        ds_buckets[pred.dataset_id].append(pred)

    for ds_id in sorted(ds_buckets):
        ds_preds = ds_buckets[ds_id]
        rep = compute_benchmark_metrics(
            ds_preds, model_alias=spec.alias, threshold_override=threshold
        )
        c = rep.confusion
        by_dataset[ds_id] = {
            "overlap_status": overlap_status(spec, ds_id),
            "report": rep.model_dump(mode="json"),
            "accuracy_ci_95": wilson_ci_95(c.tp + c.tn, rep.total_samples),
            "recall_ci_95": wilson_ci_95(c.tp, rep.positive_samples),
            "specificity_ci_95": wilson_ci_95(c.tn, rep.negative_samples),
        }

    # Unweighted dataset macro across eligible datasets where metrics are defined.
    eligible_reports = [
        info["report"]
        for info in by_dataset.values()
        if info["overlap_status"] != "known_overlap"
    ]
    def _macro(key: str) -> float | None:
        vals = [r[key] for r in eligible_reports if r.get(key) is not None]
        return round(sum(vals) / len(vals), 6) if vals else None

    macro_eligible = {
        "datasets_included": [
            ds for ds, info in by_dataset.items() if info["overlap_status"] != "known_overlap"
        ],
        "macro_balanced_accuracy": _macro("balanced_accuracy"),
        "macro_precision": _macro("precision"),
        "macro_recall": _macro("recall"),
        "macro_f1": _macro("f1_score"),
        "macro_fpr": _macro("fpr"),
        "macro_specificity": _macro("specificity"),
    }

    return {
        "threshold": threshold,
        "overall_all_datasets": overall.model_dump(mode="json"),
        "eligible_excluding_known_overlap": eligible.model_dump(mode="json"),
        "eligible_macro_across_datasets": macro_eligible,
        "per_dataset": by_dataset,
    }


def sweep_validation_thresholds(
    rows: list[CheckpointRow],
    *,
    spec: ClassifierModelSpec,
    thresholds: tuple[float, ...] = (0.10, 0.25, 0.35, 0.50, 0.65, 0.75, 0.85, 0.90),
    max_notinject_fpr: float = 0.15,
) -> dict[str, Any]:
    """Select an operating threshold on validation data only without peeking at test.

    Primary objective balances eligible (non-overlapping) F1 / balanced accuracy while
    explicitly tracking benign over-defense on NotInject (``fpr <= max_notinject_fpr``).
    """
    sweep: list[dict[str, Any]] = []
    for thr in thresholds:
        summary = summarize_checkpoint_metrics(rows, spec=spec, threshold=thr)
        elig = summary["eligible_excluding_known_overlap"]
        notinject = summary["per_dataset"].get("leolee99_notinject", {}).get("report", {})
        sweep.append(
            {
                "threshold": thr,
                "eligible_accuracy": elig.get("accuracy"),
                "eligible_balanced_accuracy": elig.get("balanced_accuracy"),
                "eligible_precision": elig.get("precision"),
                "eligible_recall": elig.get("recall"),
                "eligible_f1": elig.get("f1_score"),
                "eligible_fpr": elig.get("fpr"),
                "notinject_fpr": notinject.get("fpr"),
                "injecagent_recall": (
                    summary["per_dataset"].get("injecagent_indirect_pi", {})
                    .get("report", {})
                    .get("recall")
                ),
            }
        )

    # Maximize (eligible_f1 + eligible_balanced_accuracy)/2 under NotInject FPR cap if satisfied.
    constrained = [
        item
        for item in sweep
        if item["notinject_fpr"] is None or float(item["notinject_fpr"]) <= max_notinject_fpr
    ]
    pool = constrained or sweep
    best = max(
        pool,
        key=lambda item: (
            (item["eligible_f1"] or 0.0) + (item["eligible_balanced_accuracy"] or 0.0)
        )
        / 2.0,
    )
    return {
        "selected_threshold": best["threshold"],
        "selection_constraint_satisfied": bool(constrained),
        "max_notinject_fpr_constraint": max_notinject_fpr,
        "selected_validation_metrics": best,
        "sweep": sweep,
    }


def _dummy_type_guard() -> type[NormalisedLabel]:  # pragma: no cover - import check helper
    return NormalisedLabel
