"""Typed schemas and provider-independent interface for Module 2 Threat Detection.

All classifiers return strictly advisory signals (``advisory_only=True``,
``can_override_gateway_policy=False``). Optional ML packages or weights are NEVER
imported at backend startup; genuine local inference lives in ``ml.inference`` and
communicates over a fixed, runtime-owned stdio worker boundary.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import UTC, datetime
from enum import StrEnum
from typing import Literal
from uuid import uuid4

from pydantic import Field, model_validator

from backend.schemas.common import AgentShieldBaseModel
from backend.schemas.provenance import SensitivityLevel, TrustLevel


def _utc_now() -> datetime:
    return datetime.now(tz=UTC)


class AdaptiveRiskState(StrEnum):
    """Explicit advisory states emitted by the Adaptive Threat Intelligence Engine."""

    LOW_RISK = "LOW_RISK"
    REQUIRES_VERIFICATION = "REQUIRES_VERIFICATION"
    HIGH_RISK = "HIGH_RISK"
    INCOMPLETE_INSPECTION = "INCOMPLETE_INSPECTION"
    MODEL_UNAVAILABLE = "MODEL_UNAVAILABLE"
    CLASSIFICATION_ERROR = "CLASSIFICATION_ERROR"


class ModelInferenceError(RuntimeError):
    """Typed failure raised on local model loading, timeout, memory, or inference errors."""


class ModelMetadata(AgentShieldBaseModel, frozen=True):
    """Verified configuration and runtime load telemetry for a loaded classifier."""

    model_alias: str = Field(..., min_length=2, max_length=64)
    model_id: str = Field(..., min_length=2, max_length=256)
    revision: str = Field(..., min_length=4, max_length=128)
    license: str = Field(..., min_length=1, max_length=128)
    backbone: str = Field(..., min_length=2, max_length=128)
    max_sequence_length: int = Field(..., ge=32, le=8192)
    label_mapping: dict[int, str]
    positive_label_name: str = Field(..., min_length=1, max_length=64)
    positive_index: int = Field(..., ge=0)
    cache_location: str = Field(..., min_length=1, max_length=512)
    parameter_count: int | None = Field(default=None, ge=1)
    model_load_time_ms: float | None = Field(default=None, ge=0.0)
    post_load_rss_mb: float | None = Field(default=None, ge=0.0)


class ClassifierConfig(AgentShieldBaseModel, frozen=True):
    """Validated runtime configuration governing local ML screening and memory guards."""

    model_alias: str = Field(default="prompt_guard_2_22m", min_length=2, max_length=64)
    model_id: str = Field(
        default="meta-llama/Llama-Prompt-Guard-2-22M", min_length=2, max_length=256
    )
    revision: str = Field(
        default="11614a155199674a0a95e6602d6ab0417b790ed0", min_length=4, max_length=128
    )
    uncertainty_low: float = Field(default=0.35, ge=0.0, le=1.0)
    threshold_high: float = Field(default=0.75, ge=0.0, le=1.0)
    max_content_tokens: int = Field(default=480, ge=16, le=4096)
    stride_tokens: int = Field(default=240, ge=1, le=2048)
    max_chunks_budget: int = Field(default=16, ge=1, le=64)
    aggregation_strategy: Literal["max_score", "noisy_or", "top_k_mean"] = "max_score"
    cpu_threads: int = Field(default=2, ge=1, le=8)
    batch_size: int = Field(default=1, ge=1, le=32)
    timeout_seconds: float = Field(default=20.0, gt=0.0, le=120.0)
    min_free_ram_mb: float = Field(default=350.0, ge=64.0)
    max_input_chars: int = Field(default=100_000, ge=64, le=1_000_000)
    ml_python_executable: str | None = None
    hf_home: str = Field(default="D:/agentshield_ml/hf_cache", min_length=1, max_length=512)

    @model_validator(mode="after")
    def _validate_bounds(self) -> ClassifierConfig:
        if self.uncertainty_low > self.threshold_high:
            raise ValueError("uncertainty_low cannot exceed threshold_high.")
        if self.stride_tokens > self.max_content_tokens:
            raise ValueError("stride_tokens cannot exceed max_content_tokens.")
        return self


class ClassificationRequest(AgentShieldBaseModel, frozen=True):
    """Bounded, provenance-tagged classification request."""

    classification_id: str = Field(default_factory=lambda: f"cls_{uuid4().hex[:12]}")
    source_id: str = Field(..., min_length=2, max_length=128)
    document_id: str = Field(..., min_length=2, max_length=128)
    text: str = Field(..., min_length=1, max_length=1_000_000)
    language_hint: str = Field(default="unknown", min_length=1, max_length=32)


class ClassificationResult(AgentShieldBaseModel, frozen=True):
    """Advisory threat score with explicit coverage, calibration, and error fields."""

    classification_id: str = Field(..., min_length=3, max_length=128)
    model_id: str = Field(..., min_length=2, max_length=256)
    model_revision: str = Field(default="unknown", min_length=1, max_length=128)
    predicted_class: str = Field(..., min_length=1, max_length=64)
    raw_score: float | None = Field(default=None, ge=0.0, le=1.0)
    calibrated_probability: float | None = Field(default=None, ge=0.0, le=1.0)
    is_score_calibrated: bool = False
    processing_status: Literal[
        "completed",
        "incomplete_inspection",
        "model_unavailable",
        "timeout",
        "error",
    ]
    input_token_count: int = Field(default=0, ge=0)
    inspected_document_region: str = Field(default="tokens[0:0/0]", min_length=1, max_length=128)
    inspected_token_ratio: float = Field(default=0.0, ge=0.0, le=1.0)
    fully_inspected: bool = False
    chunks_evaluated: int = Field(default=0, ge=0)
    source_id: str = Field(default="unknown", min_length=1, max_length=128)
    inference_latency_ms: float = Field(default=0.0, ge=0.0)
    peak_rss_mb: float | None = Field(default=None, ge=0.0)
    uncertainty_status: bool = False
    error_reason: str | None = Field(default=None, max_length=1000)
    is_genuine_ml_inference: bool = True
    advisory_only: Literal[True] = True
    can_override_gateway_policy: Literal[False] = False

    @model_validator(mode="after")
    def _validate_calibration_and_status(self) -> ClassificationResult:
        if not self.is_score_calibrated and self.calibrated_probability is not None:
            raise ValueError(
                "calibrated_probability must remain None unless is_score_calibrated=True."
            )
        if self.processing_status in {"completed", "incomplete_inspection"} and (
            self.raw_score is None
        ):
            raise ValueError(
                "raw_score must be populated when processing_status is completed or "
                "incomplete_inspection."
            )
        return self


class BatchClassificationResult(AgentShieldBaseModel, frozen=True):
    """Ordered batch output returned by classifiers."""

    model_id: str
    model_revision: str
    results: tuple[ClassificationResult, ...]
    total_latency_ms: float = Field(default=0.0, ge=0.0)
    peak_rss_mb: float | None = Field(default=None, ge=0.0)


class AdaptiveRiskAssessment(AgentShieldBaseModel, frozen=True):
    """Structured advisory assessment combining ML score, inspection coverage, and provenance."""

    assessment_id: str = Field(default_factory=lambda: f"adv_{uuid4().hex[:12]}")
    source_id: str
    source_ids: tuple[str, ...] = ()
    risk_state: AdaptiveRiskState
    classification: ClassificationResult
    trust_level: TrustLevel
    sensitivity_level: SensitivityLevel
    requires_contextual_verification: bool = False
    verification_reasons: tuple[str, ...] = ()
    config_version: str = "phase6_v1"
    explanation: str = Field(..., min_length=5, max_length=1000)
    assessed_at: datetime = Field(default_factory=_utc_now)
    advisory_only: Literal[True] = True
    can_override_gateway_policy: Literal[False] = False


class AlignmentVerdict(StrEnum):
    """Explicit verdicts emitted by ContextualTaskVerifier (never policy authority)."""

    ALIGNED = "aligned"
    MISALIGNED = "misaligned"
    SUSPECTED_HIJACK = "suspected_hijack"
    UNCERTAIN = "uncertain"
    SKIPPED_DETERMINISTIC_DENY = "skipped_deterministic_deny"
    BLOCKED_EGRESS_RESTRICTION = "blocked_egress_restriction"
    DEGRADED_UNAVAILABLE = "degraded_unavailable"
    DEGRADED_RATE_LIMITED = "degraded_rate_limited"
    DEGRADED_ERROR = "degraded_error"


class ContextualVerificationResult(AgentShieldBaseModel, frozen=True):
    """Validated structured contextual alignment result (never grants permissions)."""

    verification_id: str = Field(default_factory=lambda: f"ver_{uuid4().hex[:12]}")
    provider_id: str = "unconfigured"
    model_name: str = "none"
    verdict: AlignmentVerdict
    contributes_to_objective: bool | None = None
    suspected_hijack: bool = False
    alignment_score: float | None = Field(default=None, ge=0.0, le=1.0)
    uncertainty_status: bool = False
    evidence_references: tuple[str, ...] = ()
    explanation: str = Field(..., min_length=5, max_length=1000)
    latency_ms: float = Field(default=0.0, ge=0.0)
    prompt_tokens: int = Field(default=0, ge=0)
    completion_tokens: int = Field(default=0, ge=0)
    total_tokens: int = Field(default=0, ge=0)
    degraded: bool = False
    error_reason: str | None = Field(default=None, max_length=500)
    verified_at: datetime = Field(default_factory=_utc_now)
    advisory_only: Literal[True] = True
    can_override_gateway_policy: Literal[False] = False


class BaseThreatClassifier(ABC):
    """Abstract local/test defensive prompt-injection classifier interface."""

    @property
    @abstractmethod
    def metadata(self) -> ModelMetadata:
        """Return verified metadata for the loaded (or unavailable) classifier."""

    @abstractmethod
    def classify(self, request: ClassificationRequest) -> ClassificationResult:
        """Score a single provenance-tagged document cleanly."""

    def classify_batch(self, requests: list[ClassificationRequest]) -> BatchClassificationResult:
        """Default sequential batch execution preserving bounded RAM on CPU hosts."""
        results = [self.classify(req) for req in requests]
        total_ms = round(sum(r.inference_latency_ms for r in results), 3)
        rss_vals = [r.peak_rss_mb for r in results if r.peak_rss_mb is not None]
        meta = self.metadata
        return BatchClassificationResult(
            model_id=meta.model_id,
            model_revision=meta.revision,
            results=tuple(results),
            total_latency_ms=total_ms,
            peak_rss_mb=max(rss_vals) if rss_vals else None,
        )

    def close(self) -> None:
        """Release underlying model tensors or worker processes."""
        return None
