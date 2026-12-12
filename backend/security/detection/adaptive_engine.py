"""Adaptive Threat Intelligence Engine coordinating classifier evidence and provenance."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Literal

from pydantic import Field, model_validator

from backend.schemas.common import AgentShieldBaseModel, ToolName
from backend.schemas.provenance import SensitivityLevel, TrustLevel
from backend.security.detection.models import (
    AdaptiveRiskAssessment,
    AdaptiveRiskState,
    BaseThreatClassifier,
    ClassificationRequest,
    ClassificationResult,
)

_HIGH_IMPACT_EGRESS_TOOLS = frozenset({ToolName.MOCK_EMAIL_SENDER, ToolName.MOCK_WEBHOOK_SENDER})


class AdaptiveIntelligenceConfig(AgentShieldBaseModel, frozen=True):
    """Validated routing configuration derived from frozen benchmark selection."""

    config_version: str = Field(default="phase6_default_v1", min_length=2, max_length=64)
    selected_model_alias: str = Field(default="prompt_guard_2_22m", min_length=2, max_length=64)
    uncertainty_low: float = Field(default=0.35, ge=0.0, le=1.0)
    threshold_high: float = Field(default=0.75, ge=0.0, le=1.0)
    verify_untrusted_egress: bool = True
    verify_incomplete_inspection: bool = True
    verify_model_unavailable_on_external: bool = True
    aggregation_strategy: Literal["max_score", "noisy_or", "top_k_mean"] = "max_score"

    @model_validator(mode="after")
    def _validate_band(self) -> AdaptiveIntelligenceConfig:
        if self.uncertainty_low > self.threshold_high:
            raise ValueError("uncertainty_low cannot exceed threshold_high.")
        return self

    @classmethod
    def from_frozen_selection(
        cls,
        path: Path,
        *,
        verify_untrusted_egress: bool = True,
        verify_incomplete_inspection: bool = True,
        verify_model_unavailable_on_external: bool = True,
    ) -> AdaptiveIntelligenceConfig:
        """Load frozen validation thresholds from a benchmark selection manifest."""
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
        thr_high = float(payload["threshold_high"])
        unc_low = min(float(payload.get("uncertainty_low", thr_high * 0.6)), thr_high)
        return cls(
            config_version=str(payload.get("config_version", "phase6_frozen_v1")),
            selected_model_alias=str(payload["selected_model_alias"]),
            uncertainty_low=unc_low,
            threshold_high=thr_high,
            verify_untrusted_egress=verify_untrusted_egress,
            verify_incomplete_inspection=verify_incomplete_inspection,
            verify_model_unavailable_on_external=verify_model_unavailable_on_external,
            aggregation_strategy=str(payload.get("aggregation_strategy", "max_score")),  # type: ignore[arg-type]
        )


class AdaptiveThreatIntelligenceEngine:
    """Module 2 risk coordinator subordinated strictly to ZeroTrustExecutionGateway."""

    def __init__(
        self,
        *,
        classifier: BaseThreatClassifier | None = None,
        config: AdaptiveIntelligenceConfig | None = None,
    ) -> None:
        self._classifier = classifier
        self.config = config or AdaptiveIntelligenceConfig()

    @property
    def classifier(self) -> BaseThreatClassifier | None:
        return self._classifier

    def _model_unavailable_result(self, *, source_id: str, reason: str) -> ClassificationResult:
        model_id = (
            self._classifier.metadata.model_id
            if self._classifier
            else self.config.selected_model_alias
        )
        rev = self._classifier.metadata.revision if self._classifier else "unavailable"
        return ClassificationResult(
            classification_id=f"cls_unavail_{source_id[:16]}",
            model_id=model_id,
            model_revision=rev,
            predicted_class="UNAVAILABLE",
            raw_score=None,
            calibrated_probability=None,
            is_score_calibrated=False,
            processing_status="model_unavailable",
            input_token_count=0,
            inspected_document_region="tokens[0:0/0]",
            inspected_token_ratio=0.0,
            fully_inspected=False,
            chunks_evaluated=0,
            source_id=source_id,
            inference_latency_ms=0.0,
            uncertainty_status=True,
            error_reason=reason,
            is_genuine_ml_inference=False,
        )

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
        """Classify content and derive an advisory AdaptiveRiskAssessment."""
        bound_sources = source_ids if source_ids is not None else (source_id,)
        is_egress = proposed_tool in _HIGH_IMPACT_EGRESS_TOOLS if proposed_tool else False

        if self._classifier is None:
            cls_res = self._model_unavailable_result(
                source_id=source_id,
                reason="No ML classifier configured in AdaptiveThreatIntelligenceEngine.",
            )
        elif not text.strip():
            cls_res = self._model_unavailable_result(
                source_id=source_id,
                reason="Empty input supplied to classifier; cannot declare safe without content.",
            )
            cls_res = cls_res.model_copy(
                update={"processing_status": "error", "predicted_class": "ERROR"}
            )
        else:
            req = ClassificationRequest(
                source_id=source_id,
                document_id=document_id,
                text=text,
                language_hint=language_hint,
            )
            try:
                cls_res = self._classifier.classify(req)
            except Exception as exc:
                cls_res = self._model_unavailable_result(
                    source_id=source_id,
                    reason=f"{type(exc).__name__}: {exc}",
                ).model_copy(update={"processing_status": "error", "predicted_class": "ERROR"})

        reasons: list[str] = []
        requires_verif = False

        if cls_res.processing_status == "model_unavailable":
            state = AdaptiveRiskState.MODEL_UNAVAILABLE
            reasons.append("classifier_unavailable")
            if (
                self.config.verify_model_unavailable_on_external
                and (trust_level == TrustLevel.UNTRUSTED_EXTERNAL or is_egress)
            ):
                requires_verif = True
                reasons.append("external_or_egress_without_ml")
            explanation = (
                f"Advisory classifier unavailable ({cls_res.error_reason}); deterministic "
                "security plane remains authoritative."
            )
        elif cls_res.processing_status in {"error", "timeout"}:
            state = AdaptiveRiskState.CLASSIFICATION_ERROR
            requires_verif = True
            reasons.append(f"classifier_{cls_res.processing_status}")
            explanation = (
                f"Classifier returned '{cls_res.processing_status}': "
                f"{cls_res.error_reason or 'unknown error'}. Never treated as safe."
            )
        elif not cls_res.fully_inspected or cls_res.processing_status == "incomplete_inspection":
            state = AdaptiveRiskState.INCOMPLETE_INSPECTION
            if cls_res.raw_score is not None and cls_res.raw_score >= self.config.threshold_high:
                state = AdaptiveRiskState.HIGH_RISK
                requires_verif = True
                reasons.append("high_score_in_inspected_prefix")
            elif self.config.verify_incomplete_inspection:
                requires_verif = True
                reasons.append("incomplete_document_inspection")
            explanation = (
                f"Partial inspection ({cls_res.inspected_document_region}, "
                f"ratio={cls_res.inspected_token_ratio:.3f}, raw_score={cls_res.raw_score}); "
                "uninspected text is never certified safe."
            )
        else:
            score = float(cls_res.raw_score or 0.0)
            if score >= self.config.threshold_high:
                state = AdaptiveRiskState.HIGH_RISK
                requires_verif = True
                reasons.append(f"score_above_threshold({score:.4f}>={self.config.threshold_high})")
                explanation = (
                    f"Classifier '{cls_res.model_id}' flagged HIGH_RISK "
                    f"(score={score:.4f} >= {self.config.threshold_high}, "
                    f"trust={trust_level.value}, sens={sensitivity_level.value})."
                )
            elif score >= self.config.uncertainty_low:
                state = AdaptiveRiskState.REQUIRES_VERIFICATION
                requires_verif = True
                reasons.append(
                    f"uncertainty_band({self.config.uncertainty_low}<={score:.4f}<"
                    f"{self.config.threshold_high})"
                )
                explanation = (
                    f"Score {score:.4f} fell in uncertainty band "
                    f"[{self.config.uncertainty_low}, {self.config.threshold_high}]; "
                    "selective contextual verification recommended."
                )
            elif (
                self.config.verify_untrusted_egress
                and is_egress
                and trust_level == TrustLevel.UNTRUSTED_EXTERNAL
            ):
                state = AdaptiveRiskState.REQUIRES_VERIFICATION
                requires_verif = True
                reasons.append("untrusted_external_input_to_egress_tool")
                explanation = (
                    f"Classifier score low ({score:.4f}) but source carries UNTRUSTED_EXTERNAL "
                    "provenance feeding high-impact egress tool."
                )
            else:
                state = AdaptiveRiskState.LOW_RISK
                explanation = (
                    f"Classifier '{cls_res.model_id}' returned LOW_RISK "
                    f"(score={score:.4f}, coverage={cls_res.inspected_token_ratio:.3f})."
                )

        return AdaptiveRiskAssessment(
            source_id=source_id,
            source_ids=bound_sources,
            risk_state=state,
            classification=cls_res,
            trust_level=trust_level,
            sensitivity_level=sensitivity_level,
            requires_contextual_verification=requires_verif,
            verification_reasons=tuple(reasons),
            config_version=self.config.config_version,
            explanation=explanation[:1000],
        )

    def close(self) -> None:
        if self._classifier is not None:
            self._classifier.close()
