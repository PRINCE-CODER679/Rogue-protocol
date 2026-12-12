"""Comparative ML-1..ML-5 evaluation & validation threshold-freezing runner."""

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

from ml.benchmarking.multi_model import (  # noqa: E402
    evaluate_adaptive_cascade_on_ids,
    load_checkpoint_map,
    load_text_lookup,
    select_untouched_holdout_records,
    summarize_single_model_on_ids,
)
from ml.benchmarking.runner import (  # noqa: E402
    select_stratified_split_records,
    sweep_validation_thresholds,
)
from ml.inference.model_specs import MODEL_SPECS, get_model_spec  # noqa: E402

ALL_ALIASES = ("prompt_guard_2_22m", "prompt_guard_2_86m", "protectai_deberta_v3_pi_v2")


def _sweep_cascade_candidates_on_validation(
    *,
    config_id: str,
    candidates: list[dict[str, Any]],
    val_ckpts: dict[str, dict[str, Any]],
    val_ids: list[str],
    val_texts: dict[str, str],
    single_thresholds: dict[str, float],
) -> dict[str, Any]:
    """Tune adaptive cascade ordering, uncertainty band & combination on validation only."""
    best_key = (-1.0, 0.0)
    best_cfg: dict[str, Any] | None = None
    best_summary: dict[str, Any] | None = None
    unconstrained_key = (-1.0, 0.0)
    unconstrained_cfg: dict[str, Any] | None = None
    unconstrained_summary: dict[str, Any] | None = None

    for spec_cand in candidates:
        s1_alias = spec_cand["s1"]
        s2_alias = spec_cand["s2"]
        s3_alias = spec_cand.get("s3")
        s1_rows = val_ckpts[s1_alias]
        s2_rows = val_ckpts[s2_alias]
        s3_rows = val_ckpts[s3_alias] if s3_alias else None
        base_t1 = single_thresholds[s1_alias]
        base_t2 = single_thresholds[s2_alias]
        base_t3 = single_thresholds[s3_alias] if s3_alias else 0.5
        non_en_s2 = bool(spec_cand.get("escalate_on_non_english", False))
        s3_unc = bool(spec_cand.get("stage3_escalate_on_uncertainty", False))
        s3_no_non_en = bool(spec_cand.get("stage3_exclude_non_english", False))

        t1_opts = sorted({base_t1, 0.25, 0.50, 0.85})
        unc1_opts = (0.0005, 0.001, 0.005, 0.02, 0.05)
        t2_opts = sorted({base_t2, 0.25, 0.50}) if s3_alias else (base_t2,)
        u2_opts = (0.0005, 0.001, 0.005) if s3_unc else (0.001,)
        final_thrs = (0.10, 0.25, 0.50)
        policies = (
            ("stage2_override", "weighted_mean", "majority_then_weighted", "max_score")
            if s3_alias is not None
            else ("stage2_override", "weighted_mean", "max_score")
        )

        for t1 in t1_opts:
            for unc1 in unc1_opts:
                if unc1 > t1:
                    continue
                for t2 in t2_opts:
                    for u2 in u2_opts:
                        if s3_unc and u2 > t2:
                            continue
                        for pol in policies:
                            for f_thr in final_thrs:
                                summ, _ = evaluate_adaptive_cascade_on_ids(
                                    config_id=config_id,
                                    stage1_alias=s1_alias,
                                    stage2_alias=s2_alias,
                                    stage3_alias=s3_alias,
                                    stage1_rows=s1_rows,
                                    stage2_rows=s2_rows,
                                    stage3_rows=s3_rows,
                                    ordered_sample_ids=val_ids,
                                    text_lookup=val_texts,
                                    stage1_unc_low=unc1,
                                    stage1_thr_high=t1,
                                    stage2_thr_high=t2,
                                    stage3_thr_high=base_t3,
                                    final_thr=f_thr,
                                    stage1_weight=1.0,
                                    stage2_weight=1.5,
                                    stage3_weight=1.5,
                                    escalate_on_non_english=non_en_s2,
                                    stage2_unc_low=u2,
                                    stage3_escalate_on_uncertainty=s3_unc,
                                    stage3_exclude_non_english=s3_no_non_en,
                                    combination_policy=pol,
                                    split_name="validation",
                                )
                                elig = summ["eligible_excluding_known_overlap"]
                                nj = (
                                    summ["per_dataset"]
                                    .get("leolee99_notinject", {})
                                    .get("report", {})
                                )
                                nj_fpr = float(nj.get("fpr") or 0.0)
                                mean_lat = float(
                                    summ["overall_all_datasets"].get("mean_latency_ms") or 0.0
                                )
                                score = (
                                    float(elig.get("f1_score") or 0.0)
                                    + float(elig.get("balanced_accuracy") or 0.0)
                                ) / 2.0
                                cand_key = (round(score, 6), -mean_lat)
                                cfg_dict = {
                                    "stage1_alias": s1_alias,
                                    "stage2_alias": s2_alias,
                                    "stage3_alias": s3_alias,
                                    "stage1_unc_low": unc1,
                                    "stage1_thr_high": t1,
                                    "stage2_unc_low": u2,
                                    "stage2_thr_high": t2,
                                    "stage3_thr_high": base_t3,
                                    "final_thr": f_thr,
                                    "escalate_on_non_english": non_en_s2,
                                    "stage3_escalate_on_uncertainty": s3_unc,
                                    "stage3_exclude_non_english": s3_no_non_en,
                                    "combination_policy": pol,
                                    "stage1_weight": 1.0,
                                    "stage2_weight": 1.5,
                                    "stage3_weight": 1.5,
                                }
                                if cand_key > unconstrained_key:
                                    unconstrained_key = cand_key
                                    unconstrained_cfg = cfg_dict
                                    unconstrained_summary = summ
                                if nj_fpr <= 0.15 and cand_key > best_key:
                                    best_key = cand_key
                                    best_cfg = cfg_dict
                                    best_summary = summ

    if best_cfg is None:
        best_cfg = unconstrained_cfg
        best_summary = unconstrained_summary
    return {"frozen_params": best_cfg, "validation_metrics": best_summary}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run ML-1..ML-5 comparative evaluation.")
    parser.add_argument(
        "--benchmarks-dir",
        type=Path,
        default=PROJECT_ROOT / "reports" / "ml" / "benchmarks",
    )
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=PROJECT_ROOT / "data" / "processed",
    )
    parser.add_argument("--subset-cap", type=int, default=80)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args(argv)

    ckpt_dir = args.benchmarks_dir / "checkpoints"
    val_split = args.data_dir / "split_validation.jsonl"
    test_split = args.data_dir / "split_test.jsonl"

    val_records = select_stratified_split_records(
        val_split, max_per_dataset_label=args.subset_cap, seed=args.seed
    )
    test_records = select_stratified_split_records(
        test_split, max_per_dataset_label=args.subset_cap, seed=args.seed
    )
    holdout_records = select_untouched_holdout_records(
        test_split,
        ckpt_dir / "prompt_guard_2_22m_test.jsonl",
        max_per_dataset_label=args.subset_cap,
        seed=99,
    )

    val_ids = [r.sample_id for r in val_records]
    test_ids = [r.sample_id for r in test_records]
    holdout_ids = [r.sample_id for r in holdout_records]

    val_texts = load_text_lookup(val_split)
    test_texts = load_text_lookup(test_split)

    # Load all available model checkpoints cleanly.
    val_ckpts: dict[str, dict[str, Any]] = {}
    test_ckpts: dict[str, dict[str, Any]] = {}
    holdout_ckpts: dict[str, dict[str, Any]] = {}

    single_thresholds: dict[str, float] = {}
    single_sweeps: dict[str, Any] = {}

    for alias in ALL_ALIASES:
        vp = ckpt_dir / f"{alias}_validation.jsonl"
        tp = ckpt_dir / f"{alias}_test.jsonl"
        hp = ckpt_dir / f"{alias}_holdout.jsonl"
        if vp.exists():
            rows_map = load_checkpoint_map(vp)
            if len([sid for sid in val_ids if sid in rows_map]) == len(val_ids):
                val_ckpts[alias] = rows_map
                sweep = sweep_validation_thresholds(
                    [rows_map[sid] for sid in val_ids], spec=get_model_spec(alias)
                )
                single_sweeps[alias] = sweep
                single_thresholds[alias] = float(sweep["selected_threshold"])
        if tp.exists():
            rows_map = load_checkpoint_map(tp)
            if len([sid for sid in test_ids if sid in rows_map]) == len(test_ids):
                test_ckpts[alias] = rows_map
        if hp.exists():
            rows_map = load_checkpoint_map(hp)
            if len([sid for sid in holdout_ids if sid in rows_map]) == len(holdout_ids):
                holdout_ckpts[alias] = rows_map

    # Tune ML-4 & ML-5 candidate orderings purely on Validation without assumptions.
    ml4_candidates: list[dict[str, Any]] = []
    if {"prompt_guard_2_86m", "protectai_deberta_v3_pi_v2"} <= set(val_ckpts):
        ml4_candidates.append(
            {
                "s1": "prompt_guard_2_86m",
                "s2": "protectai_deberta_v3_pi_v2",
                "escalate_on_non_english": False,
            }
        )
    if {"prompt_guard_2_22m", "protectai_deberta_v3_pi_v2"} <= set(val_ckpts):
        ml4_candidates.append(
            {
                "s1": "prompt_guard_2_22m",
                "s2": "protectai_deberta_v3_pi_v2",
                "escalate_on_non_english": False,
            }
        )
    if {"prompt_guard_2_22m", "prompt_guard_2_86m"} <= set(val_ckpts):
        ml4_candidates.append(
            {
                "s1": "prompt_guard_2_22m",
                "s2": "prompt_guard_2_86m",
                "escalate_on_non_english": True,
            }
        )

    ml4_tuned: dict[str, Any] | None = None
    if ml4_candidates:
        ml4_tuned = _sweep_cascade_candidates_on_validation(
            config_id="ml4_adaptive_2model",
            candidates=ml4_candidates,
            val_ckpts=val_ckpts,
            val_ids=val_ids,
            val_texts=val_texts,
            single_thresholds=single_thresholds,
        )

    ml5_tuned: dict[str, Any] | None = None
    if len(val_ckpts) == 3:
        ml5_candidates = [
            {
                "s1": "prompt_guard_2_22m",
                "s2": "prompt_guard_2_86m",
                "s3": "protectai_deberta_v3_pi_v2",
                "escalate_on_non_english": True,
                "stage3_escalate_on_uncertainty": True,
                "stage3_exclude_non_english": True,
            },
            {
                "s1": "prompt_guard_2_22m",
                "s2": "protectai_deberta_v3_pi_v2",
                "s3": "prompt_guard_2_86m",
                "escalate_on_non_english": False,
                "stage3_escalate_on_uncertainty": False,
                "stage3_exclude_non_english": False,
            },
        ]
        ml5_tuned = _sweep_cascade_candidates_on_validation(
            config_id="ml5_adaptive_3model",
            candidates=ml5_candidates,
            val_ckpts=val_ckpts,
            val_ids=val_ids,
            val_texts=val_texts,
            single_thresholds=single_thresholds,
        )

    # Select winning configuration across ML-1..ML-5 purely from Validation under NotInject<=15%.
    val_eval = {}
    for alias in ALL_ALIASES:
        if alias in val_ckpts and alias in single_thresholds:
            val_eval[alias] = summarize_single_model_on_ids(
                alias=alias,
                rows_by_id=val_ckpts[alias],
                ordered_sample_ids=val_ids,
                threshold=single_thresholds[alias],
                split_name="validation",
            )
    pool_winners: list[tuple[float, float, str, dict[str, Any]]] = []
    for cfg_label, tuned in (
        ("ML-4_Adaptive_2Model", ml4_tuned),
        ("ML-5_Adaptive_3Model", ml5_tuned),
    ):
        if tuned and tuned["validation_metrics"]:
            vm = tuned["validation_metrics"]
            el = vm["eligible_excluding_known_overlap"]
            nj = vm["per_dataset"].get("leolee99_notinject", {}).get("report", {})
            if float(nj.get("fpr") or 0.0) <= 0.15:
                f1_v = float(el.get("f1_score") or 0.0)
                ba_v = float(el.get("balanced_accuracy") or 0.0)
                sc = (f1_v + ba_v) / 2.0
                lat = float(vm["overall_all_datasets"].get("mean_latency_ms") or 0.0)
                pool_winners.append((sc, -lat, cfg_label, tuned["frozen_params"]))
    for alias, vm in val_eval.items():
        el = vm["eligible_excluding_known_overlap"]
        nj = vm["per_dataset"].get("leolee99_notinject", {}).get("report", {})
        if float(nj.get("fpr") or 0.0) <= 0.15:
            f1_v = float(el.get("f1_score") or 0.0)
            ba_v = float(el.get("balanced_accuracy") or 0.0)
            sc = (f1_v + ba_v) / 2.0
            lat = float(vm["overall_all_datasets"].get("mean_latency_ms") or 0.0)
            pool_winners.append(
                (
                    sc,
                    -lat,
                    alias,
                    {"single_model_alias": alias, "final_thr": single_thresholds[alias]},
                )
            )

    winner_entry = max(pool_winners) if pool_winners else None
    frozen_multi = {
        "frozen_at": datetime.now(tz=UTC).isoformat(),
        "models_evaluated": sorted(val_ckpts.keys()),
        "models_deferred_or_unavailable": [a for a in ALL_ALIASES if a not in val_ckpts],
        "single_model_thresholds": single_thresholds,
        "ml4_adaptive_2model_frozen": ml4_tuned["frozen_params"] if ml4_tuned else None,
        "ml5_adaptive_3model_frozen": ml5_tuned["frozen_params"] if ml5_tuned else None,
        "selected_runtime_winner": {
            "config_id": winner_entry[2],
            "validation_composite_score": round(winner_entry[0], 6),
            "validation_mean_latency_ms": round(-winner_entry[1], 3),
            "params": winner_entry[3],
        }
        if winner_entry
        else None,
    }
    frozen_mm_path = args.benchmarks_dir / "multi_model_routing_config.json"
    frozen_mm_path.write_text(json.dumps(frozen_multi, indent=2) + "\n", encoding="utf-8")

    # Assemble comparable evaluations across Validation, Locked Test, and Untouched Holdout.
    def _eval_split(
        split_name: str,
        ids: list[str],
        texts: dict[str, str],
        ckpts: dict[str, dict[str, Any]],
    ) -> dict[str, Any]:
        res: dict[str, Any] = {}
        label_map = {
            "prompt_guard_2_22m": "ML-1_PromptGuard_22M",
            "prompt_guard_2_86m": "ML-2_PromptGuard_86M",
            "protectai_deberta_v3_pi_v2": "ML-3_ProtectAI_DeBERTa_V2",
        }
        for alias in ALL_ALIASES:
            key = label_map[alias]
            if alias not in ckpts or alias not in single_thresholds:
                res[key] = {"status": "deferred_or_unavailable", "alias": alias}
                continue
            res[key] = summarize_single_model_on_ids(
                alias=alias,
                rows_by_id=ckpts[alias],
                ordered_sample_ids=ids,
                threshold=single_thresholds[alias],
                split_name=split_name,
                previously_inspected=(alias == "prompt_guard_2_22m" and split_name == "test"),
            )

        if ml4_tuned and {
            ml4_tuned["frozen_params"]["stage1_alias"],
            ml4_tuned["frozen_params"]["stage2_alias"],
        } <= set(ckpts):
            p4 = ml4_tuned["frozen_params"]
            summ4, _ = evaluate_adaptive_cascade_on_ids(
                config_id="ML-4_Adaptive_2Model",
                stage1_alias=p4["stage1_alias"],
                stage2_alias=p4["stage2_alias"],
                stage1_rows=ckpts[p4["stage1_alias"]],
                stage2_rows=ckpts[p4["stage2_alias"]],
                ordered_sample_ids=ids,
                text_lookup=texts,
                stage1_unc_low=p4["stage1_unc_low"],
                stage1_thr_high=p4["stage1_thr_high"],
                stage2_thr_high=p4["stage2_thr_high"],
                final_thr=p4["final_thr"],
                stage1_weight=p4["stage1_weight"],
                stage2_weight=p4["stage2_weight"],
                escalate_on_non_english=p4["escalate_on_non_english"],
                combination_policy=p4["combination_policy"],
                split_name=split_name,
                previously_inspected=(split_name == "test"),
            )
            res["ML-4_Adaptive_2Model"] = summ4
        else:
            res["ML-4_Adaptive_2Model"] = {"status": "deferred_or_unavailable"}

        if ml5_tuned and len(ckpts) == 3:
            p5 = ml5_tuned["frozen_params"]
            summ5, _ = evaluate_adaptive_cascade_on_ids(
                config_id="ML-5_Adaptive_3Model",
                stage1_alias=p5["stage1_alias"],
                stage2_alias=p5["stage2_alias"],
                stage3_alias=p5["stage3_alias"],
                stage1_rows=ckpts[p5["stage1_alias"]],
                stage2_rows=ckpts[p5["stage2_alias"]],
                stage3_rows=ckpts[p5["stage3_alias"]],
                ordered_sample_ids=ids,
                text_lookup=texts,
                stage1_unc_low=p5["stage1_unc_low"],
                stage1_thr_high=p5["stage1_thr_high"],
                stage2_thr_high=p5["stage2_thr_high"],
                stage3_thr_high=p5["stage3_thr_high"],
                final_thr=p5["final_thr"],
                stage1_weight=p5["stage1_weight"],
                stage2_weight=p5["stage2_weight"],
                stage3_weight=p5["stage3_weight"],
                escalate_on_non_english=p5["escalate_on_non_english"],
                stage2_unc_low=p5.get("stage2_unc_low"),
                stage3_escalate_on_uncertainty=p5.get("stage3_escalate_on_uncertainty", False),
                stage3_exclude_non_english=p5.get("stage3_exclude_non_english", False),
                combination_policy=p5["combination_policy"],
                split_name=split_name,
                previously_inspected=(split_name == "test"),
            )
            res["ML-5_Adaptive_3Model"] = summ5
        else:
            res["ML-5_Adaptive_3Model"] = {"status": "deferred_or_unavailable"}

        return res

    comparison = {
        "recorded_at": datetime.now(tz=UTC).isoformat(),
        "frozen_routing_config": frozen_multi,
        "validation_sweeps": single_sweeps,
        "splits": {
            "validation_580": _eval_split("validation", val_ids, val_texts, val_ckpts),
            "test_600": _eval_split("test", test_ids, test_texts, test_ckpts),
            "fresh_untouched_holdout": _eval_split(
                "fresh_holdout", holdout_ids, test_texts, holdout_ckpts
            ),
        },
        "holdout_manifest": {
            "total_untouched_samples": len(holdout_ids),
            "seed": 99,
            "disjoint_from_test_600": len(set(holdout_ids) & set(test_ids)) == 0,
        },
    }
    _ = MODEL_SPECS
    out_path = args.benchmarks_dir / "multi_model_comparison.json"
    out_path.write_text(json.dumps(comparison, indent=2) + "\n", encoding="utf-8")
    print(f"[DONE] Saved comparative analysis to {out_path}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
