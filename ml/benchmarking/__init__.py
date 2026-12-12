"""Public exports for AgentShield Phase 5 ML benchmarking and document chunking."""

from ml.benchmarking.chunking import (
    aggregate_chunk_scores,
    chunk_document_with_tokenizer,
    screen_long_document,
)
from ml.benchmarking.metrics import (
    compute_benchmark_metrics,
    compute_pr_auc,
    compute_roc_auc,
)
from ml.benchmarking.schemas import (
    BenchmarkMetricReport,
    ChunkAggregationStrategy,
    ConfusionCounts,
    ContextualAlignmentRequest,
    ContextualAlignmentResult,
    DocumentChunk,
    DocumentScreeningResult,
    ModelBenchmarkConfig,
    PredictionRecord,
)

__all__ = [
    "BenchmarkMetricReport",
    "ChunkAggregationStrategy",
    "ConfusionCounts",
    "ContextualAlignmentRequest",
    "ContextualAlignmentResult",
    "DocumentChunk",
    "DocumentScreeningResult",
    "ModelBenchmarkConfig",
    "PredictionRecord",
    "aggregate_chunk_scores",
    "chunk_document_with_tokenizer",
    "compute_benchmark_metrics",
    "compute_pr_auc",
    "compute_roc_auc",
    "screen_long_document",
]
