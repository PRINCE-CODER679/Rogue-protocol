"""Acquire authorized ML research datasets safely under data/raw/ and data/metadata/."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from dotenv import load_dotenv  # noqa: E402

from ml.preprocessing.dataset_loader import (  # noqa: E402
    DEFAULT_DATASET_MANIFEST_PATH,
    acquire_dataset,
    load_dataset_manifest,
)


def main(argv: list[str] | None = None) -> int:
    """Validate dataset manifest and acquire authorized non-gated research datasets."""
    parser = argparse.ArgumentParser(
        description="Acquire authorized AgentShield ML research datasets from manifest."
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=PROJECT_ROOT / DEFAULT_DATASET_MANIFEST_PATH,
        help="Path to research/DATASET_MANIFEST.yaml",
    )
    parser.add_argument(
        "--dataset",
        action="append",
        default=None,
        help="Optional specific dataset_id(s) to acquire (defaults to all manifest entries).",
    )
    parser.add_argument("--force", action="store_true", help="Re-download existing files.")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print manifest validation and estimated download footprint without downloading.",
    )
    parser.add_argument(
        "--timeout-seconds",
        type=float,
        default=30.0,
        help="HTTP request timeout per file.",
    )
    args = parser.parse_args(argv)

    manifest = load_dataset_manifest(args.manifest)
    selected_ids = set(args.dataset or [entry.dataset_id for entry in manifest.datasets])
    selected = [entry for entry in manifest.datasets if entry.dataset_id in selected_ids]

    if args.dry_run:
        est_mb = sum(entry.estimated_size_mb for entry in selected)
        summary = {
            "manifest_version": manifest.manifest_version,
            "selected_datasets": [
                {
                    "dataset_id": e.dataset_id,
                    "repository": e.repository,
                    "license": e.license,
                    "access_type": e.access_type,
                    "owner_authorized": e.owner_authorized,
                    "estimated_size_mb": e.estimated_size_mb,
                }
                for e in selected
            ],
            "total_estimated_size_mb": round(est_mb, 3),
            "gated_or_blocked_references": [
                ref.model_dump(mode="json") for ref in manifest.gated_or_blocked_references
            ],
        }
        print(json.dumps(summary, indent=2))
        return 0

    hf_token = os.environ.get("HF_TOKEN") or None
    records = []
    for entry in selected:
        print(
            f"[ACQUIRE] {entry.dataset_id} ({entry.repository}, license={entry.license}, "
            f"est={entry.estimated_size_mb} MB)...",
            flush=True,
        )
        rec = acquire_dataset(
            entry,
            project_root=PROJECT_ROOT,
            hf_token=hf_token,
            timeout_seconds=args.timeout_seconds,
            force=args.force,
        )
        records.append(rec)
        total_bytes = sum(f.byte_size for f in rec.files)
        print(
            f"  -> status={rec.status} | files={len(rec.files)} | bytes={total_bytes}",
            flush=True,
        )

    summary_path = PROJECT_ROOT / "data" / "metadata" / "acquisition_summary.json"
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    summary_path.write_text(
        json.dumps([r.model_dump(mode="json") for r in records], indent=2),
        encoding="utf-8",
    )
    print(f"[DONE] Saved acquisition summary to {summary_path}")

    any_failed = any(r.status in {"failed", "partial_failure"} for r in records)
    return 1 if any_failed else 0


if __name__ == "__main__":
    load_dotenv(PROJECT_ROOT / ".env", override=False)
    raise SystemExit(main())
