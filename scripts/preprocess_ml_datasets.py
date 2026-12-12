"""Run deterministic Phase 5 ML preprocessing pipeline over acquired raw datasets."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from ml.preprocessing.dataset_loader import (  # noqa: E402
    DEFAULT_DATASET_MANIFEST_PATH,
    load_dataset_manifest,
    load_raw_dataset_records,
)
from ml.preprocessing.pipeline import (  # noqa: E402
    DEFAULT_PREPROCESSING_VERSION,
    run_preprocessing_pipeline,
)
from ml.preprocessing.text_statistics import TokenizerLike  # noqa: E402


def _load_optional_hf_tokenizer(model_id: str) -> TokenizerLike | None:
    try:
        from transformers import AutoTokenizer

        return AutoTokenizer.from_pretrained(model_id, local_files_only=True, use_fast=False)
    except Exception:
        return None


def main(argv: list[str] | None = None) -> int:
    """Load data/raw/ records, validate, deduplicate, split leak-free, and persist artifacts."""
    parser = argparse.ArgumentParser(
        description="Run deterministic AgentShield ML dataset preprocessing pipeline."
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=PROJECT_ROOT / DEFAULT_DATASET_MANIFEST_PATH,
        help="Path to DATASET_MANIFEST.yaml",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=PROJECT_ROOT / "data" / "processed",
        help="Directory for processed JSONL artifacts and summary.",
    )
    parser.add_argument("--seed", type=int, default=42, help="Deterministic split seed.")
    parser.add_argument(
        "--version",
        default=DEFAULT_PREPROCESSING_VERSION,
        help="Preprocessing pipeline schema version.",
    )
    parser.add_argument(
        "--tokenizer-model-id",
        default=None,
        help="Optional locally cached Hugging Face model ID for verified token counts.",
    )
    args = parser.parse_args(argv)

    manifest = load_dataset_manifest(args.manifest)
    raw_records = []
    for entry in manifest.datasets:
        loaded = load_raw_dataset_records(entry, project_root=PROJECT_ROOT)
        print(f"[LOAD] {entry.dataset_id}: {len(loaded)} raw records", flush=True)
        raw_records.extend(loaded)

    if not raw_records:
        print(
            "[BLOCKED] No raw datasets found under data/raw/. Run scripts/download_ml_datasets.py "
            "after acquiring authorized datasets.",
            file=sys.stderr,
        )
        return 1

    tok = _load_optional_hf_tokenizer(args.tokenizer_model_id) if args.tokenizer_model_id else None
    if args.tokenizer_model_id and tok is None:
        print(
            f"[WARN] Local cached tokenizer '{args.tokenizer_model_id}' unavailable; leaving "
            "token_count='unmeasured'.",
            flush=True,
        )

    _processed, exclusions, summary = run_preprocessing_pipeline(
        raw_records,
        manifest=manifest,
        output_dir=args.output_dir,
        tokenizer=tok,
        tokenizer_model_id=args.tokenizer_model_id if tok is not None else None,
        seed=args.seed,
        preprocessing_version=args.version,
    )
    print(
        f"[PREPROCESS] raw={summary.raw_record_count} -> retained={summary.retained_record_count} "
        f"(excluded={len(exclusions)}) | split_check_passed={summary.split_validation.passed}"
    )
    print(summary.model_dump_json(indent=2))
    return 0 if summary.split_validation.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
