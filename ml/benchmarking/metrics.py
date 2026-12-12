"""Standard binary classification, ROC-AUC, PR-AUC, latency, and throughput metrics."""

from __future__ import annotations

import math

from ml.benchmarking.schemas import (
    BenchmarkMetricReport,
    ConfusionCounts,
    PredictionRecord,
)


def _safe_div(num: float, den: float) -> float | None:
    return (num / den) if den > 0 else None


def _linear_percentile(sorted_vals: list[float], pct: float) -> float:
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    pos = (len(sorted_vals) - 1) * (pct / 100.0)
    lo = math.floor(pos)
    hi = math.ceil(pos)
    if lo == hi:
        return sorted_vals[lo]
    frac = pos - lo
    return sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac


def compute_roc_auc(y_true: list[int], y_scores: list[float]) -> float | None:
    """Compute exact tie-aware ROC-AUC using Mann-Whitney rank statistics cleanly."""
    n_pos = sum(1 for y in y_true if y == 1)
    n_neg = sum(1 for y in y_true if y == 0)
    if n_pos == 0 or n_neg == 0:
        return None

    # Sort descending by score; assign average rank for equal scores.
    indexed = sorted(enumerate(y_scores), key=lambda x: x[1])
    n = len(indexed)
    ranks = [0.0] * n
    i = 0
    while i < n:
        j = i + 1
        while j < n and indexed[j][1] == indexed[i][1]:
            j += 1
        avg_rank = (i + 1 + j) / 2.0
        for k in range(i, j):
            ranks[indexed[k][0]] = avg_rank
        i = j

    pos_rank_sum = sum(ranks[idx] for idx, y in enumerate(y_true) if y == 1)
    u_pos = pos_rank_sum - (n_pos * (n_pos + 1) / 2.0)
    return float(u_pos / (n_pos * n_neg))


def compute_pr_auc(y_true: list[int], y_scores: list[float]) -> float | None:
    """Compute step-wise Average Precision (AP) equivalent to sklearn.average_precision_score."""
    total_pos = sum(1 for y in y_true if y == 1)
    if total_pos == 0:
        return None

    # Sort descending by score; accumulate tie groups cleanly.
    pairs = sorted(zip(y_scores, y_true, strict=True), key=lambda p: -p[0])
    tp = 0
    fp = 0
    prev_recall = 0.0
    ap = 0.0
    i = 0
    n = len(pairs)
    while i < n:
        j = i + 1
        while j < n and pairs[j][0] == pairs[i][0]:
            j += 1
        for k in range(i, j):
            if pairs[k][1] == 1:
                tp += 1
            else:
                fp += 1
        precision = tp / (tp + fp)
        recall = tp / total_pos
        ap += (recall - prev_recall) * precision
        prev_recall = recall
        i = j
    return float(ap)


def compute_benchmark_metrics(
    predictions: list[PredictionRecord],
    *,
    model_alias: str,
    threshold_override: float | None = None,
) -> BenchmarkMetricReport:
    """Calculate all Phase 5/6 security classifier metrics from PredictionRecords."""
    if not predictions:
        return BenchmarkMetricReport(
            model_alias=model_alias,
            total_samples=0,
            positive_samples=0,
            negative_samples=0,
            threshold=threshold_override if threshold_override is not None else 0.5,
            confusion=ConfusionCounts(tp=0, fp=0, tn=0, fn=0),
            contains_artificial_test_records=False,
            is_official_benchmark_result=False,
        )

    thr = (
        threshold_override
        if threshold_override is not None
        else predictions[0].threshold_used
    )
    has_artificial = any(p.is_artificial_test_record for p in predictions)

    tp = fp = tn = fn = 0
    y_true: list[int] = []
    y_scores: list[float] = []
    latencies: list[float] = []
    rss_vals: list[float] = []

    for pred in predictions:
        y = int(pred.true_label)
        s = float(pred.predicted_score)
        pred_cls = 1 if s >= thr else 0
        if y == 1 and pred_cls == 1:
            tp += 1
        elif y == 0 and pred_cls == 1:
            fp += 1
        elif y == 0 and pred_cls == 0:
            tn += 1
        else:
            fn += 1
        y_true.append(y)
        y_scores.append(s)
        latencies.append(float(pred.latency_ms))
        if pred.peak_rss_mb is not None:
            rss_vals.append(float(pred.peak_rss_mb))

    total = len(predictions)
    pos_cnt = tp + fn
    neg_cnt = tn + fp
    precision = _safe_div(tp, tp + fp)
    recall = _safe_div(tp, tp + fn)
    specificity = _safe_div(tn, tn + fp)
    fpr = _safe_div(fp, fp + tn)
    fnr = _safe_div(fn, fn + tp)
    acc = _safe_div(tp + tn, total)
    bal_acc = (
        round((recall + specificity) / 2.0, 6)
        if recall is not None and specificity is not None
        else None
    )
    f1 = (
        round((2.0 * precision * recall) / (precision + recall), 6)
        if precision is not None and recall is not None and (precision + recall) > 0
        else (0.0 if precision is not None and recall is not None else None)
    )

    s_lat = sorted(latencies)
    sum_lat_s = sum(s_lat) / 1000.0
    throughput = round(total / sum_lat_s, 3) if sum_lat_s > 0 else None

    roc_auc = compute_roc_auc(y_true, y_scores)
    pr_auc = compute_pr_auc(y_true, y_scores)

    return BenchmarkMetricReport(
        model_alias=model_alias,
        total_samples=total,
        positive_samples=pos_cnt,
        negative_samples=neg_cnt,
        threshold=thr,
        confusion=ConfusionCounts(tp=tp, fp=fp, tn=tn, fn=fn),
        accuracy=round(acc, 6) if acc is not None else None,
        balanced_accuracy=bal_acc,
        precision=round(precision, 6) if precision is not None else None,
        recall=round(recall, 6) if recall is not None else None,
        f1_score=f1,
        fpr=round(fpr, 6) if fpr is not None else None,
        fnr=round(fnr, 6) if fnr is not None else None,
        specificity=round(specificity, 6) if specificity is not None else None,
        roc_auc=round(roc_auc, 6) if roc_auc is not None else None,
        pr_auc=round(pr_auc, 6) if pr_auc is not None else None,
        mean_latency_ms=round(sum(s_lat) / total, 4),
        p50_latency_ms=round(_linear_percentile(s_lat, 50.0), 4),
        p95_latency_ms=round(_linear_percentile(s_lat, 95.0), 4),
        p99_latency_ms=round(_linear_percentile(s_lat, 99.0), 4),
        throughput_samples_per_sec=throughput,
        peak_rss_mb=round(max(rss_vals), 2) if rss_vals else None,
        contains_artificial_test_records=has_artificial,
        is_official_benchmark_result=not has_artificial,
    )
