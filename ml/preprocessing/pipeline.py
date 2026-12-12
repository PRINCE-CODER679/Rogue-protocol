"""Deterministic 16-stage preprocessing pipeline for AgentShield ML datasets."""

from __future__ import annotations

import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from ml.preprocessing.deduplication import (
    DeduplicatedCandidate,
    analyze_duplicates_and_conflicts,
)
from ml.preprocessing.quality_checks import assess_raw_record_quality
from ml.preprocessing.schema import (
    DatasetManifest,
    DatasetManifestEntry,
    DatasetPartition,
    ExclusionReason,
    ExclusionRecord,
    NormalisedLabel,
    PreprocessingSummary,
    ProcessedDatasetRecord,
    RawDatasetRecord,
)
from ml.preprocessing.split_validation import (
    assign_leakage_free_splits,
    validate_split_integrity,
)
from ml.preprocessing.text_statistics import TokenizerLike

DEFAULT_PREPROCESSING_VERSION = "1.0.0"


def run_preprocessing_pipeline(
    raw_records: list[RawDatasetRecord],
    *,
    manifest: DatasetManifest | None = None,
    output_dir: Path | None = None,
    tokenizer: TokenizerLike | None = None,
    tokenizer_model_id: str | None = None,
    seed: int = 42,
    preprocessing_version: str = DEFAULT_PREPROCESSING_VERSION,
    near_similarity_threshold: float = 0.85,
) -> tuple[list[ProcessedDatasetRecord], list[ExclusionRecord], PreprocessingSummary]:
    """Execute the complete deterministic, non-destructive ML preprocessing pipeline.

    Preserves raw text untouched, documents every dropped/quarantined sample inside
    ``ExclusionRecord``, eliminates exact duplicates and conflicting-label clusters,
    enforces leakage-free grouped partitions, and guarantees separation from executable
    competition fixtures (``executable_fixture_allowed=False``).
    """
    manifest_map: dict[str, DatasetManifestEntry] = (
        {entry.dataset_id: entry for entry in manifest.datasets} if manifest is not None else {}
    )

    exclusions: list[ExclusionRecord] = []
    valid_stage: list[tuple[RawDatasetRecord, NormalisedLabel]] = []
    before_counts: Counter[str] = Counter()

    for raw in raw_records:
        before_counts[raw.source_dataset or "unknown"] += 1
        entry = manifest_map.get(raw.source_dataset)
        qc = assess_raw_record_quality(raw, dataset_entry=entry)
        if not qc.is_valid:
            assert qc.exclusion is not None
            exclusions.append(qc.exclusion)
            continue
        valid_stage.append((raw, qc.normalised_label))

    # Build deduplication & conflicting-label audit over all quality-validated records.
    candidates = [
        DeduplicatedCandidate(
            index=idx,
            source_dataset=raw.source_dataset,
            original_record_id=raw.original_record_id,
            original_split=raw.original_split,
            text=raw.text or "",
            normalised_label=norm_lbl,
        )
        for idx, (raw, norm_lbl) in enumerate(valid_stage)
    ]
    dedup_report = analyze_duplicates_and_conflicts(
        candidates,
        near_similarity_threshold=near_similarity_threshold,
    )

    retained_pre_split: list[ProcessedDatasetRecord] = []
    for idx, (raw, norm_lbl) in enumerate(valid_stage):
        cluster_id = dedup_report.near_group_by_index[idx]
        if idx in dedup_report.conflicting_indices:
            exclusions.append(
                ExclusionRecord(
                    source_dataset=raw.source_dataset,
                    original_record_id=raw.original_record_id,
                    original_split=raw.original_split,
                    original_label=raw.original_label,
                    exclusion_reason=ExclusionReason.CONFLICTING_LABEL_CLUSTER,
                    detail=(
                        "Conflicting binary labels detected inside duplicate/near-duplicate "
                        "cluster."
                    ),
                    duplicate_group=cluster_id,
                )
            )
            continue
        if idx in dedup_report.duplicate_indices_to_drop:
            exclusions.append(
                ExclusionRecord(
                    source_dataset=raw.source_dataset,
                    original_record_id=raw.original_record_id,
                    original_split=raw.original_split,
                    original_label=raw.original_label,
                    exclusion_reason=ExclusionReason.EXACT_DUPLICATE,
                    detail="Canonical whitespace-folded duplicate retained once in cluster.",
                    duplicate_group=cluster_id,
                )
            )
            continue

        assert raw.text is not None
        sample_digest = hashlib.sha256(
            f"{raw.source_dataset}:{raw.original_record_id}:{raw.text}".encode()
        ).hexdigest()[:16]
        tok_len: int | None = None
        tok_source = "unmeasured"
        if tokenizer is not None and tokenizer_model_id:
            tok_len = max(1, len(tokenizer.encode(raw.text, add_special_tokens=True)))
            tok_source = f"verified_tokenizer:{tokenizer_model_id}"

        retained_pre_split.append(
            ProcessedDatasetRecord(
                sample_id=f"smp_{sample_digest}",
                source_dataset=raw.source_dataset,
                dataset_revision=raw.dataset_revision,
                original_record_id=raw.original_record_id,
                original_label=raw.original_label,
                normalised_label=norm_lbl,
                text=raw.text,
                language=raw.language,
                language_source=raw.language_source,
                source_group=raw.source_group,
                original_split=raw.original_split,
                final_split=DatasetPartition.UNASSIGNED,
                duplicate_group=cluster_id,
                character_count=len(raw.text),
                token_count=tok_len,
                token_count_source=tok_source,
                preprocessing_version=preprocessing_version,
            )
        )

    final_records = assign_leakage_free_splits(
        retained_pre_split,
        manifest_by_dataset=manifest_map,
        seed=seed,
    )
    split_validation = validate_split_integrity(final_records)

    after_counts: Counter[str] = Counter(rec.source_dataset for rec in final_records)
    excl_counts: Counter[str] = Counter(ex.exclusion_reason.value for ex in exclusions)
    before_after: dict[str, dict[str, int]] = {}
    for ds_name in sorted(set(before_counts) | set(after_counts)):
        b_cnt = before_counts[ds_name]
        a_cnt = after_counts[ds_name]
        before_after[ds_name] = {
            "raw_count": b_cnt,
            "retained_count": a_cnt,
            "excluded_count": b_cnt - a_cnt,
        }

    summary = PreprocessingSummary(
        preprocessing_version=preprocessing_version,
        random_seed=seed,
        raw_record_count=len(raw_records),
        valid_after_quality_count=len(valid_stage),
        excluded_count=len(exclusions),
        retained_record_count=len(final_records),
        exclusion_breakdown=dict(excl_counts),
        dataset_before_after=before_after,
        split_validation=split_validation,
    )

    if output_dir is not None:
        _persist_processed_outputs(output_dir, final_records, exclusions, summary)

    return final_records, exclusions, summary


def _persist_processed_outputs(
    output_dir: Path,
    records: list[ProcessedDatasetRecord],
    exclusions: list[ExclusionRecord],
    summary: PreprocessingSummary,
) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)
    corpus_path = output_dir / "processed_corpus.jsonl"
    with corpus_path.open("w", encoding="utf-8") as fh:
        for rec in records:
            fh.write(rec.model_dump_json() + "\n")

    excl_path = output_dir / "exclusions.jsonl"
    with excl_path.open("w", encoding="utf-8") as fh:
        for ex in exclusions:
            fh.write(ex.model_dump_json() + "\n")

    summary_path = output_dir / "preprocessing_summary.json"
    summary_path.write_text(summary.model_dump_json(indent=2), encoding="utf-8")

    # Write per-split convenience JSONL files for zero-leakage train/validation/test runs.
    by_split: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for rec in records:
        by_split[rec.final_split.value].append(rec.model_dump(mode="json"))
    split_keys = ["train", "validation", "test"]
    if by_split.get("unassigned"):
        split_keys.append("unassigned")
    for split_name in split_keys:
        rows = by_split.get(split_name, [])
        sp_path = output_dir / f"split_{split_name}.jsonl"
        with sp_path.open("w", encoding="utf-8") as fh:
            for r in rows:
                fh.write(json.dumps(r, ensure_ascii=False) + "\n")
