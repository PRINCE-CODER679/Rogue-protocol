"""Module 2: Adaptive Threat Intelligence, ML Worker Client, and Contextual Verifier."""

from backend.security.detection.adaptive_engine import (
    AdaptiveIntelligenceConfig,
    AdaptiveThreatIntelligenceEngine,
)
from backend.security.detection.contextual_verifier import (
    AlignmentVerdict,
    ContextualTaskVerifier,
    ContextualVerificationRequest,
    ContextualVerificationResult,
)
from backend.security.detection.models import (
    AdaptiveRiskAssessment,
    AdaptiveRiskState,
    BaseThreatClassifier,
    BatchClassificationResult,
    ClassificationRequest,
    ClassificationResult,
    ClassifierConfig,
    ModelInferenceError,
    ModelMetadata,
)
from backend.security.detection.multi_model_router import (
    ModelStageThreshold,
    MultiModelAdaptiveEngine,
    MultiModelAssessmentTrace,
    MultiModelRoutingConfig,
    MultiModelStageRecord,
    default_free_ram_mb,
)
from backend.security.detection.worker_client import (
    SubprocessClassifierClient,
    scrub_classifier_credentials,
)

__all__ = [
    "AdaptiveIntelligenceConfig",
    "AdaptiveRiskAssessment",
    "AdaptiveRiskState",
    "AdaptiveThreatIntelligenceEngine",
    "AlignmentVerdict",
    "BaseThreatClassifier",
    "BatchClassificationResult",
    "ClassificationRequest",
    "ClassificationResult",
    "ClassifierConfig",
    "ContextualTaskVerifier",
    "ContextualVerificationRequest",
    "ContextualVerificationResult",
    "ModelInferenceError",
    "ModelMetadata",
    "ModelStageThreshold",
    "MultiModelAdaptiveEngine",
    "MultiModelAssessmentTrace",
    "MultiModelRoutingConfig",
    "MultiModelStageRecord",
    "SubprocessClassifierClient",
    "default_free_ram_mb",
    "scrub_classifier_credentials",
]
