"""Typed schemas for AgentShield Phase 5/6 ML classifier benchmarking and chunked screening."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import Field

from backend.schemas.common import AgentShieldBaseModel


def utc_now() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(tz=UTC)


class ChunkAggregationStrategy(StrEnum):
    """Document-level risk score aggregation strategies across overlapping chunks."""

    MAX_SCORE = "max_score"
    NOISY_OR = "noisy_or"
    TOP_K_MEAN = "top_k_mean"


class ModelBenchmarkConfig(AgentShieldBaseModel, frozen=True):
    """Reproducible configuration for loading and benchmarking a candidate ML detector."""

    model_id: str = Field(..., min_length=2, max_length=256)
    alias: str = Field(..., min_length=2, max_length=64)
    architecture: str = Field(..., min_length=2, max_length=128)
    max_sequence_length: int = Field(default=512, ge=32, le=8192)
    chunk_stride: int = Field(default=256, ge=16, le=4096)
    positive_class_label: str = Field(default="MALICIOUS", min_length=1, max_length=64)
    decision_threshold: float = Field(default=0.5, ge=0.0, le=1.0)
    uncertainty_low: float = Field(default=0.35, ge=0.0, le=1.0)
    uncertainty_high: float = Field(default=0.75, ge=0.0, le=1.0)
    requires_gated_access: bool = False
    license: str = Field(..., min_length=1, max_length=128)
    known_contamination_datasets: tuple[str, ...] = ()


class DocumentChunk(AgentShieldBaseModel, frozen=True):
    """One tokenizer-bounded slice carrying verifiable document provenance bindings."""

    document_id: str = Field(..., min_length=2, max_length=128)
    chunk_id: str = Field(..., min_length=2, max_length=128)
    chunk_index: int = Field(..., ge=0)
    token_start: int = Field(..., ge=0)
    token_end: int = Field(..., ge=0)
    token_count: int = Field(..., ge=1)
    source_id: str = Field(default="unknown", min_length=1, max_length=128)
    text: str


class DocumentScreeningResult(AgentShieldBaseModel, frozen=True):
    """Traceable document-level advisory score with explicit partial-inspection transparency."""

    document_id: str
    source_id: str = "unknown"
    total_document_tokens: int = Field(..., ge=0)
    inspected_token_count: int = Field(..., ge=0)
    inspected_token_ratio: float = Field(..., ge=0.0, le=1.0)
    fully_inspected: bool
    chunks_evaluated: int = Field(..., ge=0)
    chunk_budget_cap: int = Field(..., ge=1)
    aggregation_strategy: ChunkAggregationStrategy
    aggregated_score: float = Field(..., ge=0.0, le=1.0)
    chunk_scores: tuple[float, ...] = ()
    advisory_only: Literal[True] = True
    can_override_gateway_policy: Literal[False] = False


class PredictionRecord(AgentShieldBaseModel, frozen=True):
    """Normalized prediction record emitted by offline classifier benchmarking runs."""

    sample_id: str
    model_alias: str
    dataset_id: str
    split: str
    language: str = "unknown"
    true_label: Literal[0, 1]
    predicted_score: float = Field(..., ge=0.0, le=1.0)
    threshold_used: float = Field(..., ge=0.0, le=1.0)
    latency_ms: float = Field(..., ge=0.0)
    peak_rss_mb: float | None = Field(default=None, ge=0.0)
    is_artificial_test_record: bool = False


class ConfusionCounts(AgentShieldBaseModel, frozen=True):
    """Binary confusion matrix counts."""

    tp: int = Field(..., ge=0)
    fp: int = Field(..., ge=0)
    tn: int = Field(..., ge=0)
    fn: int = Field(..., ge=0)


class BenchmarkMetricReport(AgentShieldBaseModel, frozen=True):
    """Complete Phase 5/6 classifier evaluation metric bundle."""

    model_alias: str
    total_samples: int = Field(..., ge=0)
    positive_samples: int = Field(..., ge=0)
    negative_samples: int = Field(..., ge=0)
    threshold: float = Field(..., ge=0.0, le=1.0)
    confusion: ConfusionCounts
    accuracy: float | None = None
    balanced_accuracy: float | None = None
    precision: float | None = None
    recall: float | None = None
    f1_score: float | None = None
    fpr: float | None = None
    fnr: float | None = None
    specificity: float | None = None
    roc_auc: float | None = None
    pr_auc: float | None = None
    mean_latency_ms: float | None = None
    p50_latency_ms: float | None = None
    p95_latency_ms: float | None = None
    p99_latency_ms: float | None = None
    throughput_samples_per_sec: float | None = None
    peak_rss_mb: float | None = None
    contains_artificial_test_records: bool = False
    is_official_benchmark_result: bool = True
    evaluated_at: datetime = Field(default_factory=utc_now)


class ContextualAlignmentRequest(AgentShieldBaseModel, frozen=True):
    """Structured input passed to future selective contextual LLM task alignment."""

    session_id: str
    original_user_objective: str
    proposed_tool: str
    affected_arguments: dict[str, Any]
    requested_destination: str | None = None
    trust_level: str
    sensitivity_level: str
    source_ids: tuple[str, ...] = ()
    advisory_prompt_guard_score: float | None = Field(default=None, ge=0.0, le=1.0)


class ContextualAlignmentResult(AgentShieldBaseModel, frozen=True):
    """Validated structured verdict emitted by future contextual verifier (never authoritative)."""

    aligned_with_objective: bool
    alignment_score: float = Field(..., ge=0.0, le=1.0)
    suspected_hijack: bool
    explanation: str = Field(..., min_length=5, max_length=2000)
    recommended_action: Literal["proceed_to_gateway", "hold_for_review", "escalate_deny_signal"]
    advisory_only: Literal[True] = True
    can_override_gateway_policy: Literal[False] = False
