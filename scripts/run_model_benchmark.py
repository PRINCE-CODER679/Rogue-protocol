"""Hardware-aware single-model CPU benchmark & validation threshold-freezing CLI.

Strictly enforces Phase 6 methodological rules:
- Loads at most ONE pinned classifier per process (isolated CPU inference).
- Supports reproducible pre-registered stratified subset selection BEFORE scoring.
- Persists incremental per-sample checkpoints under ``reports/ml/benchmarks/checkpoints/``.
- Sweeps thresholds ONLY on ``validation`` and freezes ``frozen_selection.json``.
- Refuses ``--split test`` unless ``frozen_selection.json`` is already frozen.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.security.detection.models import ClassifierConfig  # noqa: E402
from ml.benchmarking.multi_model import select_untouched_holdout_records  # noqa: E402
from ml.benchmarking.runner import (  # noqa: E402
    CheckpointRow,
    run_checkpointed_inference,
    select_stratified_split_records,
    summarize_checkpoint_metrics,
    sweep_validation_thresholds,
)
from ml.inference.loader import LocalTransformerClassifier  # noqa: E402
from ml.inference.model_specs import MODEL_SPECS, get_model_spec  # noqa: E402


def _load_checkpoint_rows(path: Path) -> list[CheckpointRow]:
    if not path.exists():
        return []
    rows = []
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            stripped = line.strip()
            if stripped:
                rows.append(CheckpointRow.from_json(stripped))
    return rows


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Benchmark one AgentShield classifier on CPU.")
    parser.add_argument("--alias", required=True, choices=sorted(MODEL_SPECS))
    parser.add_argument("--split", required=True, choices=["validation", "test", "holdout"])
    parser.add_argument(
        "--max-per-dataset-label",
        type=int,
        default=None,
        help="Optional reproducible stratified cap per (dataset, binary_label).",
    )
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--cpu-threads", type=int, default=2)
    parser.add_argument("--min-free-ram-mb", type=float, default=250.0)
    parser.add_argument("--max-chunks-budget", type=int, default=4)
    parser.add_argument("--progress-every", type=int, default=20)
    parser.add_argument(
        "--freeze-from-validation",
        action="store_true",
        help="When --split validation completes, freeze selected threshold cleanly.",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=PROJECT_ROOT / "reports" / "ml" / "benchmarks",
    )
    args = parser.parse_args(argv)

    import psutil

    frozen_path = args.output_dir / "frozen_selection.json"
    if args.split in {"test", "holdout"} and not frozen_path.exists():
        print(
            f"[BLOCKED] Refusing independent {args.split} run because '{frozen_path}' is not yet "
            "frozen from validation results.",
            file=sys.stderr,
        )
        return 2

    if args.split == "holdout":
        split_path = PROJECT_ROOT / "data" / "processed" / "split_test.jsonl"
        seen_ckpt = args.output_dir / "checkpoints" / "prompt_guard_2_22m_test.jsonl"
        records = select_untouched_holdout_records(
            split_path,
            seen_ckpt,
            max_per_dataset_label=args.max_per_dataset_label or 80,
            seed=args.seed if args.seed != 42 else 99,
        )
    else:
        split_path = PROJECT_ROOT / "data" / "processed" / f"split_{args.split}.jsonl"
        records = select_stratified_split_records(
            split_path,
            max_per_dataset_label=args.max_per_dataset_label,
            seed=args.seed,
        )
    spec = get_model_spec(args.alias)
    ckpt_path = args.output_dir / "checkpoints" / f"{args.alias}_{args.split}.jsonl"

    def _avail_mb() -> float:
        return psutil.virtual_memory().available / (1024 * 1024)

    cfg = ClassifierConfig(
        model_alias=spec.alias,
        model_id=spec.repo_id,
        revision=spec.revision,
        cpu_threads=args.cpu_threads,
        min_free_ram_mb=args.min_free_ram_mb,
        max_chunks_budget=args.max_chunks_budget,
    )
    print(
        f"[START] model={spec.alias} split={args.split} target_records={len(records)} "
        f"subset_cap={args.max_per_dataset_label} avail_ram={_avail_mb():.1f} MB",
        flush=True,
    )
    clf = LocalTransformerClassifier(cfg)
    try:
        rows, meta, run_meta = run_checkpointed_inference(
            classifier=clf,
            spec=spec,
            records=records,
            split_name=args.split,
            checkpoint_path=ckpt_path,
            progress_every=args.progress_every,
            min_free_ram_mb=max(160.0, args.min_free_ram_mb * 0.6),
            ram_probe=_avail_mb,
        )
    finally:
        clf.close()

    run_meta["subset_cap_per_dataset_label"] = args.max_per_dataset_label
    run_meta["random_seed"] = args.seed
    run_meta["cpu_threads"] = args.cpu_threads
    run_meta["max_chunks_budget"] = args.max_chunks_budget

    summary_payload: dict[str, Any] = {
        "recorded_at": datetime.now(tz=UTC).isoformat(),
        "model_metadata": meta.model_dump(mode="json"),
        "run_metadata": run_meta,
    }

    if args.split == "validation":
        sweep = sweep_validation_thresholds(rows, spec=spec)
        selected_thr = float(sweep["selected_threshold"])
        metrics_at_selected = summarize_checkpoint_metrics(rows, spec=spec, threshold=selected_thr)
        metrics_at_default = summarize_checkpoint_metrics(rows, spec=spec, threshold=0.50)
        summary_payload.update(
            {
                "threshold_sweep": sweep,
                "metrics_at_default_0_50": metrics_at_default,
                "metrics_at_selected_threshold": metrics_at_selected,
            }
        )
        if args.freeze_from_validation:
            uncertainty_low = round(max(0.05, min(0.35, selected_thr * 0.6)), 2)
            frozen = {
                "frozen_at": datetime.now(tz=UTC).isoformat(),
                "config_version": f"phase6_val_{args.alias}",
                "selected_model_alias": args.alias,
                "selected_model_id": spec.repo_id,
                "selected_revision": spec.revision,
                "selected_threshold": selected_thr,
                "uncertainty_low": uncertainty_low,
                "threshold_high": selected_thr,
                "max_chunks_budget": args.max_chunks_budget,
                "aggregation_strategy": "max_score",
                "validation_records_evaluated": len(rows),
                "validation_subset_cap": args.max_per_dataset_label,
                "selection_rationale": sweep["selected_validation_metrics"],
            }
            frozen_path.write_text(json.dumps(frozen, indent=2) + "\n", encoding="utf-8")
            print(f"[FROZEN] Saved {frozen_path} (threshold={selected_thr})", flush=True)
    else:
        frozen = json.loads(frozen_path.read_text(encoding="utf-8"))
        selected_thr = float(frozen["selected_threshold"])
        metrics_at_frozen = summarize_checkpoint_metrics(rows, spec=spec, threshold=selected_thr)
        metrics_at_default = summarize_checkpoint_metrics(rows, spec=spec, threshold=0.50)
        summary_payload.update(
            {
                "frozen_selection_used": frozen,
                "metrics_at_frozen_threshold": metrics_at_frozen,
                "metrics_at_default_0_50": metrics_at_default,
            }
        )

    out_path = args.output_dir / f"benchmark_{args.alias}_{args.split}.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(summary_payload, indent=2) + "\n", encoding="utf-8")
    print(f"[DONE] Saved benchmark summary to {out_path}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
