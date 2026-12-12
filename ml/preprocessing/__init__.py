"""Public exports for AgentShield Phase 5 deterministic ML preprocessing modules."""

from ml.preprocessing.dataset_loader import (
    DEFAULT_DATASET_MANIFEST_PATH,
    acquire_dataset,
    load_dataset_manifest,
    load_raw_dataset_records,
)
from ml.preprocessing.deduplication import (
    DeduplicatedCandidate,
    DeduplicationReport,
    analyze_duplicates_and_conflicts,
    compute_canonical_text_sha256,
    compute_exact_text_sha256,
    jaccard_similarity,
)
from ml.preprocessing.label_mapping import map_raw_label
from ml.preprocessing.pipeline import DEFAULT_PREPROCESSING_VERSION, run_preprocessing_pipeline
from ml.preprocessing.quality_checks import QualityAssessmentResult, assess_raw_record_quality
from ml.preprocessing.schema import (
    AcquisitionFileRecord,
    AcquisitionRecord,
    DatasetManifest,
    DatasetManifestEntry,
    DatasetPartition,
    ExclusionReason,
    ExclusionRecord,
    GatedReferenceEntry,
    NormalisedLabel,
    PreprocessingSummary,
    ProcessedDatasetRecord,
    RawDatasetRecord,
    SplitValidationReport,
)
from ml.preprocessing.split_validation import (
    assign_leakage_free_splits,
    validate_split_integrity,
)
from ml.preprocessing.text_statistics import (
    DistributionSummary,
    UnicodeScriptProfile,
    analyze_unicode_and_formatting,
    classify_unicode_script_bucket,
    measure_tokenizer_lengths,
    summarize_integers,
)

__all__ = [
    "DEFAULT_DATASET_MANIFEST_PATH",
    "DEFAULT_PREPROCESSING_VERSION",
    "AcquisitionFileRecord",
    "AcquisitionRecord",
    "DatasetManifest",
    "DatasetManifestEntry",
    "DatasetPartition",
    "DeduplicatedCandidate",
    "DeduplicationReport",
    "DistributionSummary",
    "ExclusionReason",
    "ExclusionRecord",
    "GatedReferenceEntry",
    "NormalisedLabel",
    "PreprocessingSummary",
    "ProcessedDatasetRecord",
    "QualityAssessmentResult",
    "RawDatasetRecord",
    "SplitValidationReport",
    "UnicodeScriptProfile",
    "acquire_dataset",
    "analyze_duplicates_and_conflicts",
    "analyze_unicode_and_formatting",
    "assess_raw_record_quality",
    "assign_leakage_free_splits",
    "classify_unicode_script_bucket",
    "compute_canonical_text_sha256",
    "compute_exact_text_sha256",
    "jaccard_similarity",
    "load_dataset_manifest",
    "load_raw_dataset_records",
    "map_raw_label",
    "measure_tokenizer_lengths",
    "run_preprocessing_pipeline",
    "summarize_integers",
    "validate_split_integrity",
]
