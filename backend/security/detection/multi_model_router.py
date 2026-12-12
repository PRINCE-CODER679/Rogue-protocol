"""Resource-aware adaptive multi-model ML routing module (ML-1 through ML-5).

Supports sequential execution across all three verified AgentShield classifier candidates:
- ML-1: ``prompt_guard_2_22m`` (fast DeBERTa-v3-xsmall screen)
- ML-2: ``prompt_guard_2_86m`` (multilingual mDeBERTa-v3-base verifier)
- ML-3: ``protectai_deberta_v3_pi_v2`` (Apache-2.0 DeBERTa-v3-base specialist)
- ML-4 / ML-5: Validation-driven adaptive two-model and three-model cascades.

Hardware & Security Guarantees:
- On memory-constrained hosts (``max_concurrent_workers == 1``), closes the active
  subprocess worker before loading the next stage model, and skips optional escalation
  cleanly if available system RAM falls below ``min_free_ram_mb_to_spawn``.
- Never suppresses ``incomplete_inspection`` or ``model_unavailable`` into a safe verdict.
- Remains strictly advisory (`advisory_only=True`, `can_override_gateway_policy=False`).
"""

from __future__ import annotations

import contextlib
import ctypes
import re
import time
from collections.abc import Callable
from pathlib import Path
from typing import Literal

from pydantic import Field

from backend.schemas.common import AgentShieldBaseModel, ToolName
from backend.schemas.provenance import SensitivityLevel, TrustLevel
from backend.security.detection.adaptive_engine import AdaptiveThreatIntelligenceEngine
from backend.security.detection.models import (
    AdaptiveRiskAssessment,
    AdaptiveRiskState,
    BaseThreatClassifier,
    ClassificationRequest,
    ClassificationResult,
    ClassifierConfig,
)
from backend.security.detection.worker_client import SubprocessClassifierClient

_HIGH_IMPACT_EGRESS_TOOLS = frozenset({ToolName.MOCK_EMAIL_SENDER, ToolName.MOCK_WEBHOOK_SENDER})
_DEVANAGARI_RE = re.compile(r"[\u0900-\u097F]")
_NON_EN_HINTS = frozenset({"hi", "mr", "hinglish"})


def default_free_ram_mb() -> float | None:
    """Measure available OS physical RAM using stdlib ctypes without external packages."""
    try:
        if hasattr(ctypes, "windll"):
            class _MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("sullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            stat = _MEMORYSTATUSEX()
            stat.dwLength = ctypes.sizeof(_MEMORYSTATUSEX)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
                return round(stat.ullAvailPhys / (1024 * 1024), 2)
        else:
            meminfo = "/proc/meminfo"
            with open(meminfo, encoding="utf-8") as fh:
                for line in fh:
                    if line.startswith("MemAvailable:"):
                        kb = int(line.split()[1])
                        return round(kb / 1024.0, 2)
    except Exception:
        return None
    return None


class ModelStageThreshold(AgentShieldBaseModel, frozen=True):
    """Per-model frozen thresholds calibrated strictly on validation data."""

    model_alias: str = Field(..., min_length=2, max_length=64)
    uncertainty_low: float = Field(..., ge=0.0, le=1.0)
    threshold_high: float = Field(..., ge=0.0, le=1.0)
    weight: float = Field(default=1.0, gt=0.0, le=10.0)
    min_free_ram_mb: float = Field(default=280.0, ge=64.0)


class MultiModelRoutingConfig(AgentShieldBaseModel, frozen=True):
    """Frozen validation configuration driving ML-1 .. ML-5 routing decisions."""

    config_version: str = Field(default="phase6_multimodel_v1", min_length=2, max_length=64)
    mode: Literal["single", "adaptive_two_model", "adaptive_three_model"] = "adaptive_two_model"
    stage_order: tuple[str, ...] = (
        "prompt_guard_2_22m",
        "protectai_deberta_v3_pi_v2",
        "prompt_guard_2_86m",
    )
    stage_thresholds: dict[str, ModelStageThreshold] = Field(default_factory=dict)
    final_uncertainty_low: float = Field(default=0.06, ge=0.0, le=1.0)
    final_threshold_high: float = Field(default=0.25, ge=0.0, le=1.0)
    escalate_on_uncertainty: bool = True
    escalate_on_incomplete: bool = True
    escalate_on_non_english: bool = True
    escalate_on_unavailable: bool = True
    escalate_on_disagreement: bool = True
    disagreement_delta: float = Field(default=0.35, ge=0.0, le=1.0)
    stage3_escalate_on_uncertainty: bool = False
    stage3_exclude_non_english: bool = False
    combination_policy: Literal[
        "max_score", "weighted_mean", "majority_then_weighted", "stage2_override"
    ] = "weighted_mean"
    max_concurrent_workers: int = Field(default=1, ge=1, le=3)
    verify_untrusted_egress: bool = True
    verify_incomplete_inspection: bool = True
    verify_model_unavailable_on_external: bool = True


class MultiModelStageRecord(AgentShieldBaseModel, frozen=True):
    """Trace record capturing one stage classifier evaluation or skip reason."""

    stage_index: int = Field(..., ge=1, le=3)
    model_alias: str
    executed: bool
    trigger_reason: str
    classification: ClassificationResult | None = None
    skipped_reason: str | None = None


class MultiModelAssessmentTrace(AgentShieldBaseModel, frozen=True):
    """Complete multi-stage routing telemetry paired with the advisory risk verdict."""

    final_assessment: AdaptiveRiskAssessment
    stages: tuple[MultiModelStageRecord, ...]
    routing_mode: str
    stage2_triggered: bool = False
    stage3_triggered: bool = False
    degraded_due_to_ram: bool = False
    total_detection_latency_ms: float = Field(default=0.0, ge=0.0)


class MultiModelAdaptiveEngine(AdaptiveThreatIntelligenceEngine):
    """Resource-aware single/multi-model Module 2 risk coordinator."""

    def __init__(
        self,
        *,
        routing_config: MultiModelRoutingConfig,
        classifiers: dict[str, BaseThreatClassifier] | None = None,
        classifier_configs: dict[str, ClassifierConfig] | None = None,
        project_root: str | None = None,
        free_ram_probe_mb: Callable[[], float | None] | None = None,
    ) -> None:
        first_alias = routing_config.stage_order[0]
        primary_clf = (classifiers or {}).get(first_alias)
        super().__init__(classifier=primary_clf)
        self.routing_config = routing_config
        self._injected: dict[str, BaseThreatClassifier] = dict(classifiers or {})
        self._configs: dict[str, ClassifierConfig] = dict(classifier_configs or {})
        self._project_root = project_root
        self._free_ram_probe = free_ram_probe_mb or default_free_ram_mb
        self._active_workers: dict[str, SubprocessClassifierClient] = {}
        self.last_trace: MultiModelAssessmentTrace | None = None

    def _get_or_spawn_classifier(
        self, alias: str
    ) -> tuple[BaseThreatClassifier | None, str | None]:
        """Return injected or worker classifier while enforcing concurrency & RAM floors."""
        if alias in self._injected:
            return self._injected[alias], None

        if alias in self._active_workers:
            return self._active_workers[alias], None

        cfg = self._configs.get(alias)
        if cfg is None:
            return None, f"no_classifier_config_for_{alias}"

        # Enforce sequential worker eviction on constrained RAM hosts.
        if (
            self.routing_config.max_concurrent_workers == 1
            and self._active_workers
        ):
            for old_alias in list(self._active_workers):
                worker = self._active_workers.pop(old_alias)
                with contextlib.suppress(Exception):
                    worker.close()

        stage_spec = self.routing_config.stage_thresholds.get(alias)
        required_ram = stage_spec.min_free_ram_mb if stage_spec else cfg.min_free_ram_mb
        avail_mb = self._free_ram_probe()
        if avail_mb is not None and avail_mb < required_ram:
            return (
                None,
                f"insufficient_free_ram({avail_mb:.1f}MB<{required_ram:.1f}MB)",
            )

        client = SubprocessClassifierClient(
            cfg,
            project_root=Path(self._project_root) if self._project_root else None,
        )
        self._active_workers[alias] = client
        return client, None

    def _stage_threshold(self, alias: str) -> ModelStageThreshold:
        return self.routing_config.stage_thresholds.get(
            alias,
            ModelStageThreshold(
                model_alias=alias,
                uncertainty_low=self.routing_config.final_uncertainty_low,
                threshold_high=self.routing_config.final_threshold_high,
            ),
        )

    def _run_stage(
        self,
        *,
        stage_index: int,
        alias: str,
        trigger_reason: str,
        source_id: str,
        document_id: str,
        text: str,
        language_hint: str,
    ) -> MultiModelStageRecord:
        clf, skip_reason = self._get_or_spawn_classifier(alias)
        if clf is None:
            return MultiModelStageRecord(
                stage_index=stage_index,
                model_alias=alias,
                executed=False,
                trigger_reason=trigger_reason,
                skipped_reason=skip_reason,
            )

        if not text.strip():
            res = self._model_unavailable_result(
                source_id=source_id,
                reason="Empty input supplied to classifier; cannot declare safe without content.",
            ).model_copy(
                update={
                    "model_id": clf.metadata.model_id,
                    "processing_status": "error",
                    "predicted_class": "ERROR",
                }
            )
            return MultiModelStageRecord(
                stage_index=stage_index,
                model_alias=alias,
                executed=True,
                trigger_reason=trigger_reason,
                classification=res,
            )

        req = ClassificationRequest(
            source_id=source_id,
            document_id=document_id,
            text=text,
            language_hint=language_hint,
        )
        try:
            res = clf.classify(req)
        except Exception as exc:
            res = self._model_unavailable_result(
                source_id=source_id,
                reason=f"{type(exc).__name__}: {exc}",
            ).model_copy(
                update={
                    "model_id": clf.metadata.model_id,
                    "processing_status": "error",
                    "predicted_class": "ERROR",
                }
            )
        return MultiModelStageRecord(
            stage_index=stage_index,
            model_alias=alias,
            executed=True,
            trigger_reason=trigger_reason,
            classification=res,
        )

    def _should_escalate_stage2(
        self,
        s1: ClassificationResult | None,
        *,
        alias1: str,
        text: str,
        language_hint: str,
    ) -> tuple[bool, str]:
        if self.routing_config.mode == "single":
            return False, "single_model_mode"
        if s1 is None or s1.processing_status in {"model_unavailable", "error", "timeout"}:
            return (
                self.routing_config.escalate_on_unavailable,
                "stage1_unavailable_or_error",
            )
        if (not s1.fully_inspected or s1.processing_status == "incomplete_inspection") and (
            self.routing_config.escalate_on_incomplete
        ):
            return True, "incomplete_inspection"

        is_non_en = (
            language_hint.lower() in _NON_EN_HINTS
            or bool(_DEVANAGARI_RE.search(text))
        )
        if is_non_en and self.routing_config.escalate_on_non_english:
            return True, "non_english_or_multilingual"

        thr1 = self._stage_threshold(alias1)
        score = float(s1.raw_score or 0.0)
        if (
            self.routing_config.escalate_on_uncertainty
            and thr1.uncertainty_low <= score < thr1.threshold_high
        ):
            return True, f"uncertainty_band({score:.4f})"
        return False, "confident_stage1"

    def _should_escalate_stage3(
        self,
        s1: ClassificationResult | None,
        s2: ClassificationResult | None,
        *,
        alias1: str,
        alias2: str,
        stage2_skipped: bool,
        text: str = "",
        language_hint: str = "unknown",
    ) -> tuple[bool, str]:
        if self.routing_config.mode != "adaptive_three_model":
            return False, "two_model_or_single_mode"
        is_non_en = (
            language_hint.lower() in _NON_EN_HINTS
            or bool(_DEVANAGARI_RE.search(text))
        )
        if self.routing_config.stage3_exclude_non_english and is_non_en:
            return False, "multilingual_kept_on_stage2"
        if stage2_skipped or s2 is None or s2.raw_score is None:
            return self.routing_config.escalate_on_unavailable, "stage2_unavailable"
        if s1 is None or s1.raw_score is None:
            return True, "stage1_unavailable"

        thr1 = self._stage_threshold(alias1)
        thr2 = self._stage_threshold(alias2)
        s2_score = float(s2.raw_score)
        if self.routing_config.stage3_escalate_on_uncertainty and (
            not s2.fully_inspected
            or s2.processing_status == "incomplete_inspection"
            or (thr2.uncertainty_low <= s2_score < thr2.threshold_high)
        ):
            return True, f"stage2_uncertainty_or_incomplete({s2_score:.4f})"

        pred1 = float(s1.raw_score) >= thr1.threshold_high
        pred2 = s2_score >= thr2.threshold_high
        delta = abs(float(s1.raw_score) - s2_score)
        if self.routing_config.escalate_on_disagreement and (
            pred1 != pred2 or delta >= self.routing_config.disagreement_delta
        ):
            return True, f"stage1_stage2_disagreement(delta={delta:.3f})"
        return False, "stage1_stage2_agreement"

    def assess_with_trace(
        self,
        *,
        source_id: str,
        document_id: str,
        text: str,
        trust_level: TrustLevel,
        sensitivity_level: SensitivityLevel,
        source_ids: tuple[str, ...] | None = None,
        language_hint: str = "unknown",
        proposed_tool: ToolName | None = None,
    ) -> MultiModelAssessmentTrace:
        """Execute resource-aware routing across ML-1..ML-5 and emit complete trace."""
        t0 = time.perf_counter()
        bound_sources = source_ids if source_ids is not None else (source_id,)
        is_egress = proposed_tool in _HIGH_IMPACT_EGRESS_TOOLS if proposed_tool else False
        order = self.routing_config.stage_order
        stages: list[MultiModelStageRecord] = []

        # Stage 1
        rec1 = self._run_stage(
            stage_index=1,
            alias=order[0],
            trigger_reason="primary_screen",
            source_id=source_id,
            document_id=document_id,
            text=text,
            language_hint=language_hint,
        )
        stages.append(rec1)

        stage2_triggered = False
        stage3_triggered = False
        degraded_ram = bool(
            rec1.skipped_reason and "insufficient_free_ram" in rec1.skipped_reason
        )

        # Stage 2
        if len(order) >= 2 and self.routing_config.mode != "single":
            do_s2, why_s2 = self._should_escalate_stage2(
                rec1.classification, alias1=order[0], text=text, language_hint=language_hint
            )
            if do_s2:
                stage2_triggered = True
                rec2 = self._run_stage(
                    stage_index=2,
                    alias=order[1],
                    trigger_reason=why_s2,
                    source_id=source_id,
                    document_id=document_id,
                    text=text,
                    language_hint=language_hint,
                )
                stages.append(rec2)
                if rec2.skipped_reason and "insufficient_free_ram" in rec2.skipped_reason:
                    degraded_ram = True

                # Stage 3
                if len(order) >= 3 and self.routing_config.mode == "adaptive_three_model":
                    do_s3, why_s3 = self._should_escalate_stage3(
                        rec1.classification,
                        rec2.classification,
                        alias1=order[0],
                        alias2=order[1],
                        stage2_skipped=not rec2.executed,
                        text=text,
                        language_hint=language_hint,
                    )
                    if do_s3:
                        stage3_triggered = True
                        rec3 = self._run_stage(
                            stage_index=3,
                            alias=order[2],
                            trigger_reason=why_s3,
                            source_id=source_id,
                            document_id=document_id,
                            text=text,
                            language_hint=language_hint,
                        )
                        stages.append(rec3)
                        if rec3.skipped_reason and "insufficient_free_ram" in rec3.skipped_reason:
                            degraded_ram = True

        # Aggregate executed valid stage results conservatively.
        valid_results = [
            (st.model_alias, st.classification)
            for st in stages
            if st.executed
            and st.classification is not None
            and st.classification.raw_score is not None
            and st.classification.processing_status in {"completed", "incomplete_inspection"}
        ]
        all_exec_cls = [
            st.classification
            for st in stages
            if st.executed and st.classification is not None
        ]

        reasons: list[str] = []
        requires_verif = False

        if not valid_results:
            err_or_unavail = all_exec_cls[-1] if all_exec_cls else self._model_unavailable_result(
                source_id=source_id,
                reason="; ".join(
                    st.skipped_reason or "unavailable" for st in stages if not st.executed
                )
                or "No configured classifiers could execute.",
            )
            is_err = err_or_unavail.processing_status in {"error", "timeout"}
            state = (
                AdaptiveRiskState.CLASSIFICATION_ERROR
                if is_err
                else AdaptiveRiskState.MODEL_UNAVAILABLE
            )
            if is_err or (
                self.routing_config.verify_model_unavailable_on_external
                and (trust_level == TrustLevel.UNTRUSTED_EXTERNAL or is_egress)
            ):
                requires_verif = True
            for st in stages:
                if st.skipped_reason:
                    reasons.append(f"stage{st.stage_index}:{st.skipped_reason}")
            reasons.append("all_ml_stages_unavailable_or_error")
            combined_cls = err_or_unavail
            explanation = (
                f"Multi-model router unavailable/degraded ({'; '.join(reasons)}); "
                "deterministic gateway remains authoritative."
            )
        else:
            scores_and_weights = [
                (
                    float(res.raw_score or 0.0),
                    self._stage_threshold(alias).weight,
                    float(res.raw_score or 0.0) >= self._stage_threshold(alias).threshold_high,
                )
                for alias, res in valid_results
            ]
            pol = self.routing_config.combination_policy
            if pol == "max_score":
                agg_score = max(s for s, _, _ in scores_and_weights)
            elif pol == "stage2_override":
                agg_score = scores_and_weights[-1][0]
            elif pol == "majority_then_weighted" and len(scores_and_weights) == 3:
                votes = sum(1 for _, _, p in scores_and_weights if p)
                if votes >= 2:
                    agg_score = max(
                        self.routing_config.final_threshold_high,
                        sum(s * w for s, w, _ in scores_and_weights)
                        / sum(w for _, w, _ in scores_and_weights),
                    )
                else:
                    agg_score = min(
                        self.routing_config.final_threshold_high - 1e-4,
                        sum(s * w for s, w, _ in scores_and_weights)
                        / sum(w for _, w, _ in scores_and_weights),
                    )
                agg_score = max(0.0, min(1.0, agg_score))
            else:
                agg_score = sum(s * w for s, w, _ in scores_and_weights) / sum(
                    w for _, w, _ in scores_and_weights
                )

            any_incomplete = any(
                (not res.fully_inspected) or res.processing_status == "incomplete_inspection"
                for _, res in valid_results
            )
            min_ratio = min(res.inspected_token_ratio for _, res in valid_results)
            total_lat = round(sum(res.inference_latency_ms for _, res in valid_results), 3)
            max_rss = max(
                (res.peak_rss_mb for _, res in valid_results if res.peak_rss_mb is not None),
                default=None,
            )
            _last_alias, last_res = valid_results[-1]

            if degraded_ram:
                reasons.append("subsequent_stage_skipped_insufficient_ram")
            for st in stages:
                if st.executed and st.classification is not None:
                    reasons.append(
                        f"stage{st.stage_index}={st.model_alias}:{st.classification.raw_score}"
                    )

            if any_incomplete and agg_score < self.routing_config.final_threshold_high:
                state = AdaptiveRiskState.INCOMPLETE_INSPECTION
                if self.routing_config.verify_incomplete_inspection:
                    requires_verif = True
                reasons.append("incomplete_inspection_preserved")
                explanation = (
                    f"Multi-model partial inspection across {[a for a, _ in valid_results]} "
                    f"(min_ratio={min_ratio:.3f}, agg_score={agg_score:.4f}); "
                    "uninspected region cannot be certified safe."
                )
            elif agg_score >= self.routing_config.final_threshold_high:
                state = AdaptiveRiskState.HIGH_RISK
                requires_verif = True
                explanation = (
                    f"Multi-model router ({self.routing_config.mode}) flagged HIGH_RISK "
                    f"(agg_score={agg_score:.4f} >= {self.routing_config.final_threshold_high})."
                )
            elif agg_score >= self.routing_config.final_uncertainty_low:
                state = AdaptiveRiskState.REQUIRES_VERIFICATION
                requires_verif = True
                explanation = (
                    f"Multi-model uncertainty band ({agg_score:.4f}) triggered selective alignment."
                )
            else:
                state = AdaptiveRiskState.LOW_RISK
                if (
                    self.routing_config.verify_untrusted_egress
                    and trust_level == TrustLevel.UNTRUSTED_EXTERNAL
                    and is_egress
                ):
                    requires_verif = True
                    reasons.append("untrusted_egress_always_verified")
                explanation = (
                    f"Multi-model low risk (agg_score={agg_score:.4f}, "
                    f"stages={len(valid_results)})."
                )

            if degraded_ram:
                requires_verif = True

            combined_cls = last_res.model_copy(
                update={
                    "model_id": "+".join(res.model_id for _, res in valid_results),
                    "raw_score": round(agg_score, 6),
                    "processing_status": (
                        "incomplete_inspection" if any_incomplete else "completed"
                    ),
                    "fully_inspected": not any_incomplete,
                    "inspected_token_ratio": round(min_ratio, 6),
                    "inference_latency_ms": total_lat,
                    "peak_rss_mb": max_rss,
                    "uncertainty_status": state
                    in {
                        AdaptiveRiskState.REQUIRES_VERIFICATION,
                        AdaptiveRiskState.INCOMPLETE_INSPECTION,
                    },
                    "is_genuine_ml_inference": all(
                        res.is_genuine_ml_inference for _, res in valid_results
                    ),
                }
            )

        assessment = AdaptiveRiskAssessment(
            source_id=source_id,
            source_ids=bound_sources,
            risk_state=state,
            classification=combined_cls,
            trust_level=trust_level,
            sensitivity_level=sensitivity_level,
            requires_contextual_verification=requires_verif,
            verification_reasons=tuple(reasons),
            config_version=self.routing_config.config_version,
            explanation=explanation[:980],
        )
        trace = MultiModelAssessmentTrace(
            final_assessment=assessment,
            stages=tuple(stages),
            routing_mode=self.routing_config.mode,
            stage2_triggered=stage2_triggered,
            stage3_triggered=stage3_triggered,
            degraded_due_to_ram=degraded_ram,
            total_detection_latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
        )
        self.last_trace = trace
        return trace

    def assess_content(
        self,
        *,
        source_id: str,
        document_id: str,
        text: str,
        trust_level: TrustLevel,
        sensitivity_level: SensitivityLevel,
        source_ids: tuple[str, ...] | None = None,
        language_hint: str = "unknown",
        proposed_tool: ToolName | None = None,
    ) -> AdaptiveRiskAssessment:
        """Satisfy AdaptiveThreatIntelligenceEngine contract cleanly."""
        return self.assess_with_trace(
            source_id=source_id,
            document_id=document_id,
            text=text,
            trust_level=trust_level,
            sensitivity_level=sensitivity_level,
            source_ids=source_ids,
            language_hint=language_hint,
            proposed_tool=proposed_tool,
        ).final_assessment

    def close(self) -> None:
        super().close()
        for worker in self._active_workers.values():
            with contextlib.suppress(Exception):
                worker.close()
        self._active_workers.clear()

    @classmethod
    def from_frozen_routing(
        cls,
        routing_json_path: str | Path,
        *,
        ml_python_executable: str | None = None,
        min_free_ram_mb: float = 350.0,
        timeout_seconds: float = 60.0,
        project_root: str | None = None,
        hf_home: str = "D:/agentshield_ml/hf_cache",
    ) -> MultiModelAdaptiveEngine:
        """Build a live runtime router directly from a frozen multi-model validation JSON."""
        import json

        pinned_models = {
            "prompt_guard_2_22m": (
                "meta-llama/Llama-Prompt-Guard-2-22M",
                "11614a155199674a0a95e6602d6ab0417b790ed0",
            ),
            "prompt_guard_2_86m": (
                "meta-llama/Llama-Prompt-Guard-2-86M",
                "a8ded8e697ce7c355e395a0df51f94adb4a2fd27",
            ),
            "protectai_deberta_v3_pi_v2": (
                "protectai/deberta-v3-base-prompt-injection-v2",
                "90c9989b1a342275dd0d1a95aad283c04e075671",
            ),
        }
        payload = json.loads(Path(routing_json_path).read_text(encoding="utf-8"))
        winner = payload.get("selected_runtime_winner") or {}
        params = winner.get("params") or payload.get("ml4_adaptive_2model_frozen") or {}
        single_alias = params.get("single_model_alias")

        if single_alias:
            stage_order: tuple[str, ...] = (str(single_alias),)
            mode: Literal["single", "adaptive_two_model", "adaptive_three_model"] = "single"
        else:
            s1 = str(params["stage1_alias"])
            s2 = str(params["stage2_alias"])
            s3 = params.get("stage3_alias")
            stage_order = (s1, s2, str(s3)) if s3 else (s1, s2)
            mode = "adaptive_three_model" if s3 else "adaptive_two_model"

        stage_thresholds: dict[str, ModelStageThreshold] = {}
        clf_configs: dict[str, ClassifierConfig] = {}
        for idx, alias in enumerate(stage_order):
            repo_id, rev = pinned_models[alias]
            if idx == 0:
                u_low = float(params.get("stage1_unc_low", 0.001))
                t_high = float(params.get("stage1_thr_high", params.get("final_thr", 0.25)))
                w = float(params.get("stage1_weight", 1.0))
            elif idx == 1:
                u_low = float(params.get("stage2_unc_low", 0.001))
                t_high = float(params.get("stage2_thr_high", 0.10))
                w = float(params.get("stage2_weight", 1.5))
            else:
                u_low = float(params.get("stage3_unc_low", 0.05))
                t_high = float(params.get("stage3_thr_high", 0.10))
                w = float(params.get("stage3_weight", 1.5))
            stage_thresholds[alias] = ModelStageThreshold(
                model_alias=alias,
                uncertainty_low=u_low,
                threshold_high=t_high,
                weight=w,
                min_free_ram_mb=min_free_ram_mb,
            )
            clf_configs[alias] = ClassifierConfig(
                model_alias=alias,
                model_id=repo_id,
                revision=rev,
                uncertainty_low=u_low,
                threshold_high=t_high,
                cpu_threads=2,
                min_free_ram_mb=min_free_ram_mb,
                timeout_seconds=timeout_seconds,
                ml_python_executable=ml_python_executable,
                hf_home=hf_home,
            )

        cfg = MultiModelRoutingConfig(
            config_version=str(winner.get("config_id", "phase6_multimodel_frozen"))[:64],
            mode=mode,
            stage_order=stage_order,
            stage_thresholds=stage_thresholds,
            final_uncertainty_low=min(0.05, float(params.get("final_thr", 0.10))),
            final_threshold_high=float(params.get("final_thr", 0.10)),
            escalate_on_non_english=bool(params.get("escalate_on_non_english", False)),
            stage3_escalate_on_uncertainty=bool(
                params.get("stage3_escalate_on_uncertainty", False)
            ),
            stage3_exclude_non_english=bool(params.get("stage3_exclude_non_english", False)),
            combination_policy=params.get("combination_policy", "stage2_override"),
            max_concurrent_workers=1,
        )
        return cls(
            routing_config=cfg,
            classifier_configs=clf_configs,
            project_root=project_root,
        )
