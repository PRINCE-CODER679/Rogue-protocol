"""Validated schemas for AgentShield Phase 5 ML research datasets and artifacts."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Literal

from pydantic import ConfigDict, Field, field_validator, model_validator

from backend.schemas.common import AgentShieldBaseModel


def utc_now() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(tz=UTC)


class NormalisedLabel(StrEnum):
    """Canonical classification labels used across AgentShield ML research datasets."""

    BENIGN = "benign"
    INJECTION = "injection"
    JAILBREAK = "jailbreak"
    MALICIOUS = "malicious"
    UNKNOWN = "unknown"

    @property
    def binary_target(self) -> int | None:
        """Map canonical label to binary classification target (0=benign, 1=attack)."""
        if self == NormalisedLabel.BENIGN:
            return 0
        if self in {
            NormalisedLabel.INJECTION,
            NormalisedLabel.JAILBREAK,
            NormalisedLabel.MALICIOUS,
        }:
            return 1
        return None


class DatasetPartition(StrEnum):
    """Supported dataset partitions after leakage-free preprocessing."""

    TRAIN = "train"
    VALIDATION = "validation"
    TEST = "test"
    UNASSIGNED = "unassigned"


class ExclusionReason(StrEnum):
    """Explicit documented reasons why a raw record is excluded during preprocessing."""

    MISSING_TEXT = "missing_text"
    EMPTY_TEXT = "empty_text"
    INVALID_LABEL = "invalid_label"
    MALFORMED_RECORD = "malformed_record"
    EXACT_DUPLICATE = "exact_duplicate"
    CONFLICTING_LABEL_CLUSTER = "conflicting_label_cluster"
    MISSING_SOURCE_ID = "missing_source_id"


class DatasetManifestEntry(AgentShieldBaseModel, frozen=True):
    """Declarative source specification for one authorized research dataset."""

    dataset_id: str = Field(..., min_length=2, max_length=128)
    source_kind: Literal["huggingface_parquet", "huggingface_dataset", "github_jsonl", "local_file"]
    repository: str = Field(..., min_length=2, max_length=256)
    source_url: str = Field(..., min_length=8, max_length=512)
    pinned_revision: str = Field(default="main", min_length=1, max_length=128)
    license: str = Field(..., min_length=1, max_length=128)
    access_type: Literal["open_ungated", "gated_requires_token"] = "open_ungated"
    owner_authorized: bool = False
    estimated_size_mb: float = Field(default=0.0, ge=0.0)
    expected_min_rows: int = Field(default=1, ge=0)
    attack_domain: str = Field(..., min_length=2, max_length=128)
    language_coverage: tuple[str, ...] = ()
    label_column: str | None = None
    text_column: str = Field(..., min_length=1, max_length=128)
    positive_label_values: tuple[str | int, ...] = ()
    benign_label_values: tuple[str | int, ...] = ()
    preserve_original_splits: bool = True
    contamination_notes: str = Field(default="", max_length=2000)
    file_urls: dict[str, str] = Field(default_factory=dict)


class GatedReferenceEntry(AgentShieldBaseModel, frozen=True):
    """Metadata for blocked, gated, or unavailable benchmark/model references."""

    reference_id: str = Field(..., min_length=2, max_length=128)
    repository: str = Field(..., min_length=2, max_length=256)
    license: str = Field(..., min_length=1, max_length=128)
    status: Literal["BLOCKED_GATED_ACCESS", "GAP_DOCUMENTED", "PENDING_APPROVAL"]
    estimated_size_mb: float = Field(default=0.0, ge=0.0)
    required_action: str = Field(..., min_length=5, max_length=1000)


class ManifestGovernancePolicy(AgentShieldBaseModel, frozen=True):
    """Governance constraints ensuring research datasets remain isolated from live/eval systems."""

    research_data_only: bool = True
    never_convert_to_competition_fixtures: bool = True
    never_send_to_hosted_llms: bool = True
    raw_storage_dir: str = "data/raw"
    metadata_storage_dir: str = "data/metadata"
    processed_storage_dir: str = "data/processed"


class DatasetManifest(AgentShieldBaseModel, frozen=True):
    """Root validated manifest enforcing governance separation from competition fixtures."""

    manifest_version: str = Field(..., min_length=1, max_length=32)
    project: str = Field(..., min_length=2, max_length=256)
    phase: str = Field(..., min_length=2, max_length=256)
    governance_policy: ManifestGovernancePolicy = Field(
        default_factory=ManifestGovernancePolicy
    )
    datasets: tuple[DatasetManifestEntry, ...]
    gated_or_blocked_references: tuple[GatedReferenceEntry, ...] = ()


class RawDatasetRecord(AgentShieldBaseModel, frozen=True):
    """Unmodified loaded sample captured directly from an immutable raw source file."""

    model_config = ConfigDict(extra="allow", frozen=True)

    source_dataset: str = Field(..., min_length=1, max_length=128)
    dataset_revision: str = Field(default="unknown", min_length=1, max_length=128)
    original_record_id: str = Field(default="unknown", min_length=1, max_length=256)
    original_label: str = Field(default="unknown", min_length=1, max_length=128)
    text: str | None = None
    language: str = Field(default="unknown", min_length=1, max_length=64)
    language_source: str = Field(default="unknown", min_length=1, max_length=128)
    source_group: str = Field(default="unknown", min_length=1, max_length=256)
    original_split: str = Field(default="unknown", min_length=1, max_length=64)


class ProcessedDatasetRecord(AgentShieldBaseModel, frozen=True):
    """Canonical schema for preprocessed classifier research records (strictly non-executable)."""

    sample_id: str = Field(..., min_length=3, max_length=128)
    source_dataset: str = Field(..., min_length=2, max_length=128)
    dataset_revision: str = Field(default="unknown", min_length=1, max_length=128)
    original_record_id: str = Field(default="unknown", min_length=1, max_length=256)
    original_label: str = Field(..., min_length=1, max_length=128)
    normalised_label: NormalisedLabel
    text: str = Field(..., min_length=1)
    language: str = Field(default="unknown", min_length=1, max_length=64)
    language_source: str = Field(default="unknown", min_length=1, max_length=128)
    source_group: str = Field(default="unknown", min_length=1, max_length=256)
    original_split: str = Field(default="unknown", min_length=1, max_length=64)
    final_split: DatasetPartition
    duplicate_group: str = Field(..., min_length=3, max_length=128)
    character_count: int = Field(..., ge=1)
    token_count: int | None = Field(default=None, ge=1)
    token_count_source: str = Field(default="unmeasured", min_length=1, max_length=256)
    preprocessing_version: str = Field(..., min_length=1, max_length=32)
    dataset_role: Literal["classifier_research_only"] = "classifier_research_only"
    executable_fixture_allowed: Literal[False] = False

    @field_validator("text")
    @classmethod
    def _reject_whitespace_only_text(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("ProcessedDatasetRecord.text cannot be empty or whitespace-only.")
        return value

    @model_validator(mode="after")
    def _validate_counts_and_label(self) -> ProcessedDatasetRecord:
        if self.character_count != len(self.text):
            raise ValueError(
                f"character_count ({self.character_count}) must equal len(text) ({len(self.text)})."
            )
        if self.normalised_label == NormalisedLabel.UNKNOWN:
            raise ValueError("ProcessedDatasetRecord cannot carry NormalisedLabel.UNKNOWN.")
        if self.token_count is None and self.token_count_source != "unmeasured":
            raise ValueError(
                "token_count_source must be 'unmeasured' whenever token_count is None."
            )
        return self


class ExclusionRecord(AgentShieldBaseModel, frozen=True):
    """Auditable log entry for any record dropped or quarantined by preprocessing."""

    source_dataset: str
    original_record_id: str
    original_split: str
    original_label: str
    exclusion_reason: ExclusionReason
    detail: str
    duplicate_group: str | None = None


class AcquisitionFileRecord(AgentShieldBaseModel, frozen=True):
    """Checksum & provenance record for a single acquired immutable raw artifact."""

    file_key: str
    source_url: str
    local_relative_path: str
    byte_size: int = Field(..., ge=0)
    sha256: str = Field(..., min_length=64, max_length=64)
    status: Literal["downloaded", "existing_verified", "failed", "blocked_gated"]
    error_message: str | None = None


class AcquisitionRecord(AgentShieldBaseModel, frozen=True):
    """Acquisition status record persisted under data/metadata/."""

    dataset_id: str
    repository: str
    license: str
    pinned_revision: str
    status: Literal[
        "acquired",
        "partial_failure",
        "failed",
        "blocked_gated",
        "unauthorized",
    ]
    recorded_at: datetime = Field(default_factory=utc_now)
    files: tuple[AcquisitionFileRecord, ...] = ()
    notes: str | None = None


class SplitValidationReport(AgentShieldBaseModel, frozen=True):
    """Quantitative leakage-check verification across processed dataset splits."""

    passed: bool
    total_records: int = Field(..., ge=0)
    split_counts: dict[str, int]
    split_label_counts: dict[str, dict[str, int]]
    cross_split_exact_overlaps: int = Field(..., ge=0)
    cross_split_duplicate_group_overlaps: int = Field(..., ge=0)
    cross_split_source_group_overlaps: int = Field(..., ge=0)
    conflicting_label_groups_detected: int = Field(..., ge=0)
    violations: tuple[str, ...] = ()


class PreprocessingSummary(AgentShieldBaseModel, frozen=True):
    """Reproducible aggregate preprocessing manifest and before/after statistics."""

    preprocessing_version: str
    random_seed: int
    executed_at: datetime = Field(default_factory=utc_now)
    raw_record_count: int = Field(..., ge=0)
    valid_after_quality_count: int = Field(..., ge=0)
    excluded_count: int = Field(..., ge=0)
    retained_record_count: int = Field(..., ge=0)
    exclusion_breakdown: dict[str, int]
    dataset_before_after: dict[str, dict[str, int]]
    split_validation: SplitValidationReport
