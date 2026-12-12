"""Validate Phase 6 HF access metadata, model acquisition, checkpoints, and benchmark charts."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.security.detection.adaptive_engine import AdaptiveIntelligenceConfig  # noqa: E402

EXPECTED_BENCHMARK_FIGURES: tuple[str, ...] = (
    "15_threshold_sweep_validation.png",
    "16_per_dataset_recall_fpr.png",
    "17_confusion_matrices_val_test.png",
    "18_roc_pr_curves_promptguard22m.png",
    "19_latency_and_memory_profile.png",
    "20_document_inspection_coverage.png",
    "21_three_model_performance_comparison.png",
    "22_multi_model_per_dataset_recall_fpr.png",
    "23_multi_model_roc_pr_curves.png",
    "24_multi_model_confusion_matrices.png",
    "25_multi_model_latency_memory_routing.png",
)

_CRED_LEAK_RE = re.compile(r"(hf_[A-Za-z0-9]{10,}|gsk_[A-Za-z0-9]{10,}|sk-[A-Za-z0-9]{10,})")


def _load_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        raise FileNotFoundError(f"Missing benchmark checkpoint JSONL: {path}")
    rows = []
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            s = line.strip()
            if s:
                rows.append(json.loads(s))
    return rows


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate Phase 6 ML benchmark deliverables.")
    parser.add_argument(
        "--benchmarks-dir",
        type=Path,
        default=PROJECT_ROOT / "reports" / "ml" / "benchmarks",
    )
    parser.add_argument(
        "--figures-dir",
        type=Path,
        default=PROJECT_ROOT / "reports" / "ml" / "figures",
    )
    args = parser.parse_args(argv)

    # 1. Credential leak check across benchmark outputs.
    for json_file in sorted(args.benchmarks_dir.rglob("*.json")) + sorted(
        args.benchmarks_dir.rglob("*.jsonl")
    ):
        text = json_file.read_text(encoding="utf-8", errors="ignore")
        if _CRED_LEAK_RE.search(text):
            raise ValueError(f"Potential credential token leaked inside {json_file}!")

    # 2. Access & Acquisition checks.
    access = json.loads(
        (args.benchmarks_dir / "model_access_status.json").read_text(encoding="utf-8")
    )
    if access.get("authentication", {}).get("status") != "AUTHENTICATED":
        raise ValueError("Hugging Face authentication status is not AUTHENTICATED.")

    acq_list = json.loads(
        (args.benchmarks_dir / "model_acquisition.json").read_text(encoding="utf-8")
    )
    acq_by_alias = {item["alias"]: item for item in acq_list}
    for req_alias in ("prompt_guard_2_22m", "prompt_guard_2_86m", "protectai_deberta_v3_pi_v2"):
        entry = acq_by_alias.get(req_alias)
        if not entry or entry.get("status") != "downloaded":
            raise ValueError(f"{req_alias} must be status='downloaded'.")
        sha = entry.get("files", {}).get("model.safetensors", {}).get("sha256")
        if not sha or len(sha) != 64:
            raise ValueError(f"{req_alias} missing verified 64-hex model.safetensors sha256.")

    # 3. Genuine smoke inference checks across all 3 acquired models.
    for req_alias in ("prompt_guard_2_22m", "prompt_guard_2_86m", "protectai_deberta_v3_pi_v2"):
        smoke = json.loads(
            (args.benchmarks_dir / f"smoke_inference_{req_alias}.json").read_text(
                encoding="utf-8"
            )
        )
        if not smoke.get("smoke_observations"):
            raise ValueError(f"Missing smoke_observations in smoke_inference_{req_alias}.json.")
        for obs in smoke["smoke_observations"]:
            if not obs.get("is_genuine_ml_inference"):
                raise ValueError(f"{req_alias} smoke observation flagged non-genuine inference.")
            score = float(obs["raw_score"])
            if not (0.0 <= score <= 1.0):
                raise ValueError(f"{req_alias} smoke score out of bounds: {score}")

    # 4. Frozen selection & AdaptiveIntelligenceConfig invariant validation.
    frozen_path = args.benchmarks_dir / "frozen_selection.json"
    frozen = json.loads(frozen_path.read_text(encoding="utf-8"))
    cfg = AdaptiveIntelligenceConfig.from_frozen_selection(frozen_path)
    if cfg.selected_model_alias != frozen["selected_model_alias"]:
        raise ValueError("Mismatch loading AdaptiveIntelligenceConfig from frozen_selection.json.")

    # 5. Validation & Independent Test benchmark + zero split leakage verification.
    val_summary = json.loads(
        (args.benchmarks_dir / "benchmark_prompt_guard_2_22m_validation.json").read_text(
            encoding="utf-8"
        )
    )
    test_summary = json.loads(
        (args.benchmarks_dir / "benchmark_prompt_guard_2_22m_test.json").read_text(
            encoding="utf-8"
        )
    )
    val_rows = _load_jsonl(
        args.benchmarks_dir / "checkpoints" / "prompt_guard_2_22m_validation.jsonl"
    )
    test_rows = _load_jsonl(args.benchmarks_dir / "checkpoints" / "prompt_guard_2_22m_test.jsonl")

    for name, summ, rows in (
        ("validation", val_summary, val_rows),
        ("test", test_summary, test_rows),
    ):
        rm = summ["run_metadata"]
        if rm.get("aborted_low_ram") or rm.get("failed_predictions", 0) != 0:
            raise ValueError(f"{name} run has aborted_low_ram or failed predictions.")
        if len(rows) < int(rm["completed_samples"]):
            raise ValueError(f"{name} checkpoint has fewer rows than completed_samples.")
        key = (
            "metrics_at_selected_threshold"
            if name == "validation"
            else "metrics_at_frozen_threshold"
        )
        ov = summ[key]["overall_all_datasets"]
        if not ov.get("is_official_benchmark_result") or ov.get("contains_artificial_test_records"):
            raise ValueError(f"{name} summary has invalid provenance flags.")

    overlap_ids = {r["sample_id"] for r in val_rows} & {r["sample_id"] for r in test_rows}
    if overlap_ids:
        raise ValueError(f"Cross-split sample leakage detected: {len(overlap_ids)} shared IDs!")

    # 5b. Multi-model checkpoints, fresh untouched holdout & comparison integrity.
    mm_cfg = json.loads(
        (args.benchmarks_dir / "multi_model_routing_config.json").read_text(encoding="utf-8")
    )
    mm_comp = json.loads(
        (args.benchmarks_dir / "multi_model_comparison.json").read_text(encoding="utf-8")
    )
    if not mm_comp.get("holdout_manifest", {}).get("disjoint_from_test_600"):
        raise ValueError("Untouched holdout manifest is not disjoint from test_600.")
    for req_alias in ("prompt_guard_2_22m", "prompt_guard_2_86m", "protectai_deberta_v3_pi_v2"):
        for req_split in ("validation", "test", "holdout"):
            p = args.benchmarks_dir / "checkpoints" / f"{req_alias}_{req_split}.jsonl"
            rows = _load_jsonl(p)
            if req_split == "validation" and len(rows) < 580:
                raise ValueError(f"{p} incomplete ({len(rows)} < 580).")
            if req_split == "test" and len(rows) < 600:
                raise ValueError(f"{p} incomplete ({len(rows)} < 600).")
            if req_split == "holdout" and len(rows) < 333:
                raise ValueError(f"{p} incomplete ({len(rows)} < 333).")

    # 6. Figures check.
    for fname in EXPECTED_BENCHMARK_FIGURES:
        fpath = args.figures_dir / fname
        if not fpath.exists() or fpath.stat().st_size < 10_000:
            raise ValueError(f"Missing or invalid benchmark figure: {fpath}")

    print(
        json.dumps(
            {
                "status": "OK",
                "hf_auth": "AUTHENTICATED",
                "acquired_models": list(acq_by_alias.keys()),
                "selected_multimodel_winner": (
                    (mm_cfg.get("selected_runtime_winner") or {}).get("config_id")
                ),
                "validation_samples": val_summary["run_metadata"]["completed_samples"],
                "test_samples": test_summary["run_metadata"]["completed_samples"],
                "holdout_samples": mm_comp["holdout_manifest"]["total_untouched_samples"],
                "cross_split_sample_overlap": 0,
                "benchmark_figures_verified": len(EXPECTED_BENCHMARK_FIGURES),
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
