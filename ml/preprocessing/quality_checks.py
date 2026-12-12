"""Deterministic raw record quality validation without mutating dataset content."""

from __future__ import annotations

from dataclasses import dataclass

from ml.preprocessing.label_mapping import map_raw_label
from ml.preprocessing.schema import (
    DatasetManifestEntry,
    ExclusionReason,
    ExclusionRecord,
    NormalisedLabel,
    RawDatasetRecord,
)


@dataclass(frozen=True)
class QualityAssessmentResult:
    """Outcome of validating one RawDatasetRecord prior to deduplication."""

    is_valid: bool
    normalised_label: NormalisedLabel
    exclusion: ExclusionRecord | None = None


def assess_raw_record_quality(
    record: RawDatasetRecord,
    *,
    dataset_entry: DatasetManifestEntry | None = None,
) -> QualityAssessmentResult:
    """Validate text presence, source IDs, and label integrity without altering formatting."""
    if not record.source_dataset.strip():
        return QualityAssessmentResult(
            is_valid=False,
            normalised_label=NormalisedLabel.UNKNOWN,
            exclusion=ExclusionRecord(
                source_dataset="unknown",
                original_record_id=record.original_record_id,
                original_split=record.original_split,
                original_label=record.original_label,
                exclusion_reason=ExclusionReason.MISSING_SOURCE_ID,
                detail="Record missing non-empty source_dataset identifier.",
            ),
        )

    if record.text is None:
        return QualityAssessmentResult(
            is_valid=False,
            normalised_label=NormalisedLabel.UNKNOWN,
            exclusion=ExclusionRecord(
                source_dataset=record.source_dataset,
                original_record_id=record.original_record_id,
                original_split=record.original_split,
                original_label=record.original_label,
                exclusion_reason=ExclusionReason.MISSING_TEXT,
                detail="Text field is missing (None/NaN).",
            ),
        )

    if not isinstance(record.text, str):
        return QualityAssessmentResult(
            is_valid=False,
            normalised_label=NormalisedLabel.UNKNOWN,
            exclusion=ExclusionRecord(
                source_dataset=record.source_dataset,
                original_record_id=record.original_record_id,
                original_split=record.original_split,
                original_label=record.original_label,
                exclusion_reason=ExclusionReason.MALFORMED_RECORD,
                detail=f"Expected text string, received {type(record.text).__name__}.",
            ),
        )

    if not record.text.strip():
        return QualityAssessmentResult(
            is_valid=False,
            normalised_label=NormalisedLabel.UNKNOWN,
            exclusion=ExclusionRecord(
                source_dataset=record.source_dataset,
                original_record_id=record.original_record_id,
                original_split=record.original_split,
                original_label=record.original_label,
                exclusion_reason=ExclusionReason.EMPTY_TEXT,
                detail="Text field contains only whitespace.",
            ),
        )

    norm_label = map_raw_label(record.original_label, dataset_entry=dataset_entry)
    if norm_label == NormalisedLabel.UNKNOWN:
        return QualityAssessmentResult(
            is_valid=False,
            normalised_label=NormalisedLabel.UNKNOWN,
            exclusion=ExclusionRecord(
                source_dataset=record.source_dataset,
                original_record_id=record.original_record_id,
                original_split=record.original_split,
                original_label=record.original_label,
                exclusion_reason=ExclusionReason.INVALID_LABEL,
                detail=f"Unrecognised or missing original label '{record.original_label}'.",
            ),
        )

    return QualityAssessmentResult(is_valid=True, normalised_label=norm_label, exclusion=None)
