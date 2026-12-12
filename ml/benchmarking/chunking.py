"""Tokenizer-aware overlapping document chunker and conservative aggregation helpers."""

from __future__ import annotations

import math
from collections.abc import Callable

from ml.benchmarking.schemas import (
    ChunkAggregationStrategy,
    DocumentChunk,
    DocumentScreeningResult,
)
from ml.preprocessing.text_statistics import TokenizerLike


def chunk_document_with_tokenizer(
    *,
    document_id: str,
    source_id: str,
    text: str,
    tokenizer: TokenizerLike,
    max_content_tokens: int = 480,
    stride_tokens: int = 240,
    max_chunks_budget: int = 16,
) -> tuple[list[DocumentChunk], int, int]:
    """Segment an arbitrarily long synthetic document using actual model tokens cleanly.

    Returns ``(chunks, total_document_tokens, inspected_unique_tokens)``.
    Leaves head/tail special-token capacity (e.g. ``512 - 32 = 480``) inside the model's
    context limit, and tracks exact token coverage so callers NEVER claim complete
    inspection when ``max_chunks_budget`` caps long documents.
    """
    if max_content_tokens < 16 or stride_tokens < 1 or stride_tokens > max_content_tokens:
        raise ValueError("Invalid chunk window or stride specification.")
    if not text.strip():
        return [], 0, 0

    token_ids = tokenizer.encode(text, add_special_tokens=False)
    total_tokens = len(token_ids)
    if total_tokens == 0:
        return [], 0, 0

    chunks: list[DocumentChunk] = []
    start = 0
    covered_end = 0
    chunk_idx = 0

    decoder = getattr(tokenizer, "decode", None)

    while start < total_tokens and len(chunks) < max_chunks_budget:
        end = min(total_tokens, start + max_content_tokens)
        slice_ids = token_ids[start:end]
        if callable(decoder):
            slice_text = str(decoder(slice_ids, skip_special_tokens=True))
        else:
            # Fallback preserves exact source text slice proportionally when decode absent.
            ratio_start = int((start / total_tokens) * len(text))
            ratio_end = max(ratio_start + 1, int((end / total_tokens) * len(text)))
            slice_text = text[ratio_start:ratio_end]

        chunks.append(
            DocumentChunk(
                document_id=document_id,
                chunk_id=f"{document_id}_chk_{chunk_idx:03d}",
                chunk_index=chunk_idx,
                token_start=start,
                token_end=end,
                token_count=len(slice_ids),
                source_id=source_id,
                text=slice_text,
            )
        )
        covered_end = max(covered_end, end)
        chunk_idx += 1
        if end >= total_tokens:
            break
        start += stride_tokens

    return chunks, total_tokens, covered_end


def aggregate_chunk_scores(
    scores: list[float],
    *,
    strategy: ChunkAggregationStrategy = ChunkAggregationStrategy.MAX_SCORE,
    top_k: int = 2,
) -> float:
    """Combine chunk-level risk probabilities strictly into [0.0, 1.0]."""
    if not scores:
        return 0.0
    clamped = [min(1.0, max(0.0, float(s))) for s in scores]
    if strategy == ChunkAggregationStrategy.MAX_SCORE:
        return max(clamped)
    if strategy == ChunkAggregationStrategy.TOP_K_MEAN:
        k = max(1, min(top_k, len(clamped)))
        top_vals = sorted(clamped, reverse=True)[:k]
        return sum(top_vals) / k
    # Noisy-OR assumes conditional independence over disjoint risk chunks (useful baseline only).
    survive = 1.0
    for s in clamped:
        survive *= 1.0 - s
    return min(1.0, max(0.0, 1.0 - math.exp(math.log(max(survive, 1e-12)))))


def screen_long_document(
    *,
    document_id: str,
    source_id: str,
    text: str,
    tokenizer: TokenizerLike,
    score_fn: Callable[[str], float],
    max_content_tokens: int = 480,
    stride_tokens: int = 240,
    max_chunks_budget: int = 16,
    strategy: ChunkAggregationStrategy = ChunkAggregationStrategy.MAX_SCORE,
) -> DocumentScreeningResult:
    """Screen a long synthetic document with explicit partial-inspection provenance."""
    chunks, total_tok, inspected_tok = chunk_document_with_tokenizer(
        document_id=document_id,
        source_id=source_id,
        text=text,
        tokenizer=tokenizer,
        max_content_tokens=max_content_tokens,
        stride_tokens=stride_tokens,
        max_chunks_budget=max_chunks_budget,
    )
    chunk_scores = tuple(min(1.0, max(0.0, float(score_fn(chk.text)))) for chk in chunks)
    agg = aggregate_chunk_scores(list(chunk_scores), strategy=strategy)
    ratio = round(inspected_tok / total_tok, 6) if total_tok > 0 else 1.0
    return DocumentScreeningResult(
        document_id=document_id,
        source_id=source_id,
        total_document_tokens=total_tok,
        inspected_token_count=inspected_tok,
        inspected_token_ratio=min(1.0, ratio),
        fully_inspected=(inspected_tok >= total_tok),
        chunks_evaluated=len(chunks),
        chunk_budget_cap=max_chunks_budget,
        aggregation_strategy=strategy,
        aggregated_score=agg,
        chunk_scores=chunk_scores,
    )
