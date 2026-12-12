"""Validate Phase 5 ML dataset manifest, raw SHA-256 checksums, and EDA/processed outputs."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from ml.preprocessing.dataset_loader import (  # noqa: E402
    DEFAULT_DATASET_MANIFEST_PATH,
    load_dataset_manifest,
)
from ml.preprocessing.schema import (  # noqa: E402
    AcquisitionRecord,
    ExclusionRecord,
    PreprocessingSummary,
    ProcessedDatasetRecord,
)

EXPECTED_FIGURES: tuple[str, ...] = (
    "01_dataset_size_comparison.png",
    "02_class_distribution.png",
    "03_class_imbalance_ratios.png",
    "04_missing_and_invalid_distribution.png",
    "05_exact_duplicate_analysis.png",
    "06_near_duplicate_analysis.png",
    "07_character_length_distribution.png",
    "08_word_count_distribution.png",
    "09_token_length_distribution.png",
    "10_model_context_window_coverage.png",
    "11_language_distribution.png",
    "12_dataset_partition_distribution.png",
    "13_source_specific_label_distribution.png",
    "14_before_after_preprocessing_comparison.png",
)

EXPECTED_NOTEBOOKS: tuple[str, ...] = (
    "01_dataset_overview.ipynb",
    "02_data_quality_analysis.ipynb",
    "03_text_token_statistics.ipynb",
    "04_preprocessing_validation.ipynb",
)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(65536):
            digest.update(chunk)
    return digest.hexdigest()


def _validate_manifest_and_raw(
    manifest_path: Path,
    acquisition_summary_path: Path,
    project_root: Path,
) -> tuple[int, int]:
    manifest = load_dataset_manifest(manifest_path)
    policy = manifest.governance_policy
    if not (
        policy.research_data_only
        and policy.never_convert_to_competition_fixtures
        and policy.never_send_to_hosted_llms
    ):
        raise ValueError("DATASET_MANIFEST governance_policy flags must all remain True.")

    if not acquisition_summary_path.exists():
        raise FileNotFoundError(f"Missing acquisition summary: {acquisition_summary_path}")

    raw_items = json.loads(acquisition_summary_path.read_text(encoding="utf-8"))
    if not isinstance(raw_items, list):
        raise ValueError(
            "acquisition_summary.json must be a JSON array of AcquisitionRecord items."
        )

    records = [AcquisitionRecord.model_validate(item) for item in raw_items]
    by_id = {record.dataset_id: record for record in records}

    verified_files = 0
    for entry in manifest.datasets:
        if entry.dataset_id not in by_id:
            raise ValueError(
                f"Manifest dataset '{entry.dataset_id}' missing from acquisition summary."
            )
        rec = by_id[entry.dataset_id]
        if rec.status != "acquired":
            raise ValueError(
                f"Dataset '{entry.dataset_id}' status is '{rec.status}', expected 'acquired'."
            )
        if not rec.files:
            raise ValueError(f"Dataset '{entry.dataset_id}' has zero recorded raw files.")
        for file_rec in rec.files:
            file_path = project_root / file_rec.local_relative_path
            if not file_path.exists():
                raise FileNotFoundError(f"Missing raw file: {file_path}")
            actual_bytes = file_path.stat().st_size
            if actual_bytes != file_rec.byte_size:
                raise ValueError(
                    f"Byte size mismatch for {file_path}: "
                    f"expected {file_rec.byte_size}, got {actual_bytes}."
                )
            actual_sha = _sha256_file(file_path)
            if actual_sha != file_rec.sha256:
                raise ValueError(
                    f"SHA-256 mismatch for {file_path}: "
                    f"expected {file_rec.sha256}, got {actual_sha}."
                )
            verified_files += 1

    return len(manifest.datasets), verified_files


def _count_and_validate_processed_jsonl(path: Path) -> int:
    if not path.exists():
        raise FileNotFoundError(f"Missing processed JSONL artifact: {path}")
    count = 0
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            stripped = line.strip()
            if not stripped:
                continue
            record = ProcessedDatasetRecord.model_validate_json(stripped)
            if record.executable_fixture_allowed is not False:
                raise ValueError(f"Processed record '{record.sample_id}' illegally executable.")
            if record.dataset_role != "classifier_research_only":
                raise ValueError(f"Unexpected dataset_role for '{record.sample_id}'.")
            count += 1
    return count


def _validate_processed_artifacts(processed_dir: Path) -> tuple[int, int]:
    summary_path = processed_dir / "preprocessing_summary.json"
    if not summary_path.exists():
        raise FileNotFoundError(f"Missing preprocessing summary: {summary_path}")

    summary = PreprocessingSummary.model_validate_json(summary_path.read_text(encoding="utf-8"))
    sv = summary.split_validation
    if not sv.passed or sv.violations:
        raise ValueError(f"Split validation did not pass: violations={sv.violations}")
    if (
        sv.cross_split_exact_overlaps != 0
        or sv.cross_split_duplicate_group_overlaps != 0
        or sv.cross_split_source_group_overlaps != 0
        or sv.conflicting_label_groups_detected != 0
    ):
        raise ValueError("Non-zero cross-split overlap or conflicting label group detected.")

    corpus_count = _count_and_validate_processed_jsonl(processed_dir / "processed_corpus.jsonl")
    split_sum = (
        _count_and_validate_processed_jsonl(processed_dir / "split_train.jsonl")
        + _count_and_validate_processed_jsonl(processed_dir / "split_validation.jsonl")
        + _count_and_validate_processed_jsonl(processed_dir / "split_test.jsonl")
    )
    if corpus_count != summary.retained_record_count:
        raise ValueError(
            f"processed_corpus count ({corpus_count}) != "
            f"retained_record_count ({summary.retained_record_count})."
        )
    if split_sum != corpus_count:
        raise ValueError(
            f"Split JSONL sum ({split_sum}) != processed_corpus count ({corpus_count})."
        )

    excl_path = processed_dir / "exclusions.jsonl"
    if not excl_path.exists():
        raise FileNotFoundError(f"Missing exclusions log: {excl_path}")
    excl_count = 0
    with excl_path.open("r", encoding="utf-8") as handle:
        for line in handle:
            stripped = line.strip()
            if not stripped:
                continue
            ExclusionRecord.model_validate_json(stripped)
            excl_count += 1
    if excl_count != summary.excluded_count:
        raise ValueError(
            f"exclusions.jsonl count ({excl_count}) != excluded_count ({summary.excluded_count})."
        )

    return corpus_count, excl_count


def _validate_reports_and_notebooks(reports_dir: Path, notebooks_dir: Path) -> tuple[int, int]:
    stats_json = reports_dir / "statistics" / "eda_summary.json"
    stats_csv = reports_dir / "statistics" / "dataset_summary.csv"
    if not stats_json.exists() or not stats_csv.exists():
        raise FileNotFoundError("Missing EDA statistics JSON/CSV under reports/ml/statistics/.")
    eda_data = json.loads(stats_json.read_text(encoding="utf-8"))
    if eda_data.get("raw_total_records", 0) <= 0:
        raise ValueError("eda_summary.json reports zero raw records.")

    figures_dir = reports_dir / "figures"
    for fig_name in EXPECTED_FIGURES:
        fig_path = figures_dir / fig_name
        if not fig_path.exists() or fig_path.stat().st_size <= 0:
            raise ValueError(f"Missing or empty EDA figure: {fig_path}")

    for nb_name in EXPECTED_NOTEBOOKS:
        nb_path = notebooks_dir / nb_name
        if not nb_path.exists():
            raise FileNotFoundError(f"Missing notebook: {nb_path}")
        nb_data = json.loads(nb_path.read_text(encoding="utf-8"))
        for idx, cell in enumerate(nb_data.get("cells", [])):
            if cell.get("cell_type") == "code" and (
                cell.get("execution_count") is not None or cell.get("outputs")
            ):
                raise ValueError(
                    f"Notebook '{nb_name}' cell {idx} is marked executed/non-empty."
                )

    return len(EXPECTED_FIGURES), len(EXPECTED_NOTEBOOKS)


def main(argv: list[str] | None = None) -> int:
    """Run all Phase 5 dataset, checksum, schema, EDA, and notebook integrity checks."""
    parser = argparse.ArgumentParser(
        description="Validate AgentShield Phase 5 ML dataset artifacts."
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=PROJECT_ROOT / DEFAULT_DATASET_MANIFEST_PATH,
    )
    parser.add_argument(
        "--acquisition-summary",
        type=Path,
        default=PROJECT_ROOT / "data" / "metadata" / "acquisition_summary.json",
    )
    parser.add_argument(
        "--processed-dir",
        type=Path,
        default=PROJECT_ROOT / "data" / "processed",
    )
    parser.add_argument(
        "--reports-dir",
        type=Path,
        default=PROJECT_ROOT / "reports" / "ml",
    )
    parser.add_argument(
        "--notebooks-dir",
        type=Path,
        default=PROJECT_ROOT / "ml" / "notebooks",
    )
    args = parser.parse_args(argv)

    datasets_n, raw_files_n = _validate_manifest_and_raw(
        args.manifest, args.acquisition_summary, PROJECT_ROOT
    )
    corpus_n, excl_n = _validate_processed_artifacts(args.processed_dir)
    figs_n, nbs_n = _validate_reports_and_notebooks(args.reports_dir, args.notebooks_dir)
    print(
        f"[OK] Validated manifest datasets={datasets_n}, raw_files_sha256={raw_files_n}, "
        f"processed_records={corpus_n}, exclusions={excl_n}, figures={figs_n}, notebooks={nbs_n}."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
