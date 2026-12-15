"""Dependency-aware context quarantine backed by NetworkX ProvenanceRegistry."""

from __future__ import annotations

from typing import Any

from backend.recovery.models import QuarantinePartition
from backend.schemas.provenance import TrustLevel
from backend.security.taint.taint_engine import SemanticTaintEngine


def quarantine_suspicious_context(
    *,
    session_id: str,
    recovery_attempt_id: str,
    taint_engine: SemanticTaintEngine,
    direct_source_ids: tuple[str, ...] | set[str],
    reason: str,
    unresolved_source_ids: tuple[str, ...] = (),
) -> QuarantinePartition:
    """Isolate tainted sources and transitive NetworkX descendants without stripping labels.

    Design guarantees:
        - Every directly quarantined source and all transitive DAG descendants move out of
          ``SessionTaintContext.active_source_ids`` into ``quarantined_source_ids``.
        - ``SourceRecord`` entries and ``TrackedValueHandle`` references remain intact inside
          ``ProvenanceRegistry`` so redaction and forensic tracing never lose labels.
        - Verified trustworthy sources with zero dependency on quarantined sources remain
          available for safe checkpoint restoration and replanning.
    """
    ctx = taint_engine.get_or_create_session(session_id)
    prior_active = tuple(dict.fromkeys(ctx.active_source_ids))

    direct_quarantined, derived_quarantined = taint_engine.quarantine_sources_with_descendants(
        session_id,
        set(direct_source_ids),
        caller_role="runtime_recovery_quarantine",
    )
    quarantined_all = set(direct_quarantined) | set(derived_quarantined)
    unresolved_set = set(unresolved_source_ids)

    verified: list[str] = []
    untrusted: list[str] = []
    unresolved: list[str] = list(dict.fromkeys(unresolved_source_ids))
    event_refs: list[str] = []
    preserved_labels: dict[str, dict[str, Any]] = {}

    all_examined = tuple(dict.fromkeys([*prior_active, *direct_quarantined, *derived_quarantined]))
    for sid in all_examined:
        if not taint_engine.registry.has_source(sid):
            if sid not in unresolved and sid not in quarantined_all:
                unresolved.append(sid)
            continue
        rec = taint_engine.registry.get_source(sid)
        preserved_labels[sid] = {
            "trust": rec.trust.level.value,
            "sensitivity": rec.sensitivity.level.value,
            "restrictions": sorted(
                rec.data_flow_restrictions | rec.sensitivity.handling_restrictions
            ),
        }
        if sid in quarantined_all:
            event_refs.append(rec.runtime_event_id)
            continue
        if sid in unresolved_set:
            continue
        ancestors = set(taint_engine.registry.get_ancestors(sid))
        if ancestors & quarantined_all:
            # Conservative fallback: if an ancestor is quarantined, isolate this node too.
            taint_engine.quarantine_sources_with_descendants(
                session_id,
                {sid},
                caller_role="runtime_recovery_quarantine",
            )
            quarantined_all.add(sid)
            event_refs.append(rec.runtime_event_id)
            continue

        if rec.trust.level in {
            TrustLevel.TRUSTED_SYSTEM,
            TrustLevel.TRUSTED_USER,
            TrustLevel.VERIFIED_INTERNAL,
        }:
            verified.append(sid)
        elif rec.trust.level == TrustLevel.UNTRUSTED_EXTERNAL:
            untrusted.append(sid)

    return QuarantinePartition(
        session_id=session_id,
        recovery_attempt_id=recovery_attempt_id,
        verified_source_ids=tuple(dict.fromkeys(verified)),
        untrusted_source_ids=tuple(dict.fromkeys(untrusted)),
        quarantined_source_ids=direct_quarantined,
        derived_from_quarantined_source_ids=tuple(
            sorted(quarantined_all - set(direct_quarantined))
        ),
        unresolved_dependency_source_ids=tuple(dict.fromkeys(unresolved)),
        quarantined_event_refs=tuple(dict.fromkeys(event_refs)),
        preserved_labels_by_source=preserved_labels,
        reason=reason[:1000],
    )
