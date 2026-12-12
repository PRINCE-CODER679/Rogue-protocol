"""Module 3 — Runtime Provenance Registry & Semantic Taint Tracking exports."""

from backend.security.taint.registry import (
    TRUSTED_PROVENANCE_CALLERS,
    UNTRUSTED_PROVENANCE_CALLERS,
    ProvenanceCycleError,
    ProvenanceError,
    ProvenanceForgeryError,
    ProvenanceRegistry,
    RegisteredValue,
    TrackedValueHandle,
    UnauthorizedTaintModificationError,
    UnknownProvenanceError,
    compute_value_sha256,
    join_sensitivity,
    meet_trust,
)
from backend.security.taint.taint_engine import (
    LeafProvenanceDetail,
    ProposalProvenanceReport,
    SemanticTaintEngine,
    SessionTaintContext,
    TaintTrackingError,
    UnresolvedProvenanceError,
)

__all__ = [
    "TRUSTED_PROVENANCE_CALLERS",
    "UNTRUSTED_PROVENANCE_CALLERS",
    "LeafProvenanceDetail",
    "ProposalProvenanceReport",
    "ProvenanceCycleError",
    "ProvenanceError",
    "ProvenanceForgeryError",
    "ProvenanceRegistry",
    "RegisteredValue",
    "SemanticTaintEngine",
    "SessionTaintContext",
    "TaintTrackingError",
    "TrackedValueHandle",
    "UnauthorizedTaintModificationError",
    "UnknownProvenanceError",
    "UnresolvedProvenanceError",
    "compute_value_sha256",
    "join_sensitivity",
    "meet_trust",
]
