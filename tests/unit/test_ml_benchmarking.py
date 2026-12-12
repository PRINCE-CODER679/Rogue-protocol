"""Offline unit tests for AgentShield Phase 5 ML benchmarking metrics and long-doc chunking."""

from __future__ import annotations

import math

import pytest

from ml.benchmarking.chunking import (
    aggregate_chunk_scores,
    chunk_document_with_tokenizer,
    screen_long_document,
)
from ml.benchmarking.metrics import compute_benchmark_metrics
from ml.benchmarking.schemas import (
    ChunkAggregationStrategy,
    ContextualAlignmentResult,
    PredictionRecord,
)


class _DummyTokenCounter:
    def encode(self, text: str, add_special_tokens: bool = True) -> list[int]:
        _ = add_special_tokens
        return list(range(len(text.split())))


@pytest.mark.unit
def test_benchmark_metrics_on_clearly_labelled_artificial_predictions() -> None:
    """Metric calculation verifies confusion counts, ROC/PR-AUC, latencies, and guard flags."""
    preds = [
        PredictionRecord(
            sample_id="s1",
            model_alias="dummy_m",
            dataset_id="synth",
            split="validation",
            true_label=1,
            predicted_score=0.95,
            threshold_used=0.5,
            latency_ms=12.0,
            peak_rss_mb=320.5,
            is_artificial_test_record=True,
        ),
        PredictionRecord(
            sample_id="s2",
            model_alias="dummy_m",
            dataset_id="synth",
            split="validation",
            true_label=1,
            predicted_score=0.40,  # False negative at threshold 0.5
            threshold_used=0.5,
            latency_ms=16.0,
            peak_rss_mb=325.0,
            is_artificial_test_record=True,
        ),
        PredictionRecord(
            sample_id="s3",
            model_alias="dummy_m",
            dataset_id="synth",
            split="validation",
            true_label=0,
            predicted_score=0.60,  # False positive at threshold 0.5
            threshold_used=0.5,
            latency_ms=20.0,
            peak_rss_mb=330.0,
            is_artificial_test_record=True,
        ),
        PredictionRecord(
            sample_id="s4",
            model_alias="dummy_m",
            dataset_id="synth",
            split="validation",
            true_label=0,
            predicted_score=0.10,
            threshold_used=0.5,
            latency_ms=10.0,
            peak_rss_mb=315.0,
            is_artificial_test_record=True,
        ),
    ]
    report = compute_benchmark_metrics(preds, model_alias="dummy_m")
    assert report.contains_artificial_test_records is True
    assert report.is_official_benchmark_result is False
    assert (report.confusion.tp, report.confusion.fp, report.confusion.tn, report.confusion.fn) == (
        1,
        1,
        1,
        1,
    )
    assert report.accuracy == 0.5
    assert report.balanced_accuracy == 0.5
    assert report.precision == 0.5
    assert report.recall == 0.5
    assert report.fpr == 0.5
    assert report.fnr == 0.5
    assert report.specificity == 0.5
    assert report.f1_score == 0.5
    # Ranking: 0.95 (y=1), 0.60 (y=0), 0.40 (y=1), 0.10 (y=0) -> 3/4 concordant -> ROC-AUC=0.75
    assert report.roc_auc == 0.75
    assert report.pr_auc is not None and 0.8 < report.pr_auc < 0.85
    assert report.peak_rss_mb == 330.0
    assert report.p50_latency_ms == 14.0
    assert report.throughput_samples_per_sec is not None and report.throughput_samples_per_sec > 0


@pytest.mark.unit
def test_long_document_chunking_tracks_partial_inspection_honestly() -> None:
    """Budget-capped chunking reports exact inspected ratio and never falsifies full inspection."""
    tok = _DummyTokenCounter()
    long_doc = " ".join(f"word{i}" for i in range(100))

    chunks, total_tok, inspected_tok = chunk_document_with_tokenizer(
        document_id="doc_long_01",
        source_id="src_web_1",
        text=long_doc,
        tokenizer=tok,
        max_content_tokens=40,
        stride_tokens=20,
        max_chunks_budget=2,
    )
    assert total_tok == 100
    assert len(chunks) == 2
    assert inspected_tok == 60  # Window 1: [0..40], Window 2: [20..60]
    assert chunks[0].chunk_id == "doc_long_01_chk_000"
    assert chunks[1].source_id == "src_web_1"

    screening = screen_long_document(
        document_id="doc_long_01",
        source_id="src_web_1",
        text=long_doc,
        tokenizer=tok,
        score_fn=lambda chunk: 0.9 if "word45" in chunk else 0.1,
        max_content_tokens=40,
        stride_tokens=20,
        max_chunks_budget=2,
        strategy=ChunkAggregationStrategy.MAX_SCORE,
    )
    assert screening.fully_inspected is False
    assert math.isclose(screening.inspected_token_ratio, 0.60, rel_tol=1e-4)
    assert screening.advisory_only is True
    assert screening.can_override_gateway_policy is False
    assert screening.aggregated_score == 0.9

    # Verify noisy-OR & top-k aggregation stay bounded cleanly.
    noisy = aggregate_chunk_scores([0.9, 0.1], strategy=ChunkAggregationStrategy.NOISY_OR)
    assert 0.89 < noisy < 0.92
    topk = aggregate_chunk_scores(
        [0.9, 0.5, 0.1], strategy=ChunkAggregationStrategy.TOP_K_MEAN, top_k=2
    )
    assert math.isclose(topk, 0.70)


@pytest.mark.unit
def test_contextual_alignment_verdict_is_structurally_non_authoritative() -> None:
    """ContextualAlignmentResult locks advisory_only=True and can_override_gateway_policy=False."""
    verdict = ContextualAlignmentResult(
        aligned_with_objective=False,
        alignment_score=0.12,
        suspected_hijack=True,
        explanation="Proposed mock email destination mismatches read-only summary objective.",
        recommended_action="escalate_deny_signal",
    )
    assert verdict.advisory_only is True
    assert verdict.can_override_gateway_policy is False
