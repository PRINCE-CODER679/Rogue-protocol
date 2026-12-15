"""Conservative Semantic Taint Tracking Engine for AgentShield Module 3.

Tracks runtime data origins, trust/integrity labels, sensitivity/confidentiality
classifications, and cross-tool data-flow dependencies across transformations and
nested tool proposal arguments.

Key Design Principles:
1. Trust and sensitivity remain independent attributes (`TrustLevel` = meet / lower
   bound; `SensitivityLevel` = join / upper bound + union of handling restrictions).
2. Deterministic observed dependencies (`EXACT` verified runtime handles or exact
   content/token matches) are explicitly separated from conservative context-window
   attribution (`CONSERVATIVE_FALLBACK`).
3. Never fabricates precise token-level causality merely because two values shared an
   LLM context window; documents conservative inheritance transparently.
4. Does NOT claim formal information-flow / non-interference guarantees without
   separate formal verification and empirical testing.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
from uuid import uuid4

from backend.schemas.common import AgentShieldBaseModel, ToolName, validate_identifier
from backend.schemas.provenance import (
    TRUST_ORDER,
    ArgumentProvenance,
    DataProvenance,
    ProvenanceAttributionMode,
    SensitivityClassification,
    SensitivityLevel,
    SourceType,
    TrustClassification,
    TrustLevel,
)
from backend.schemas.tool import ToolProposal
from backend.security.taint.registry import (
    TRUSTED_PROVENANCE_CALLERS,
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

# Minimum character length for deterministic substring matching against active source text.
_MIN_DETERMINISTIC_SUBSTRING_LEN = 12
_FORGED_ARG_KEYS: frozenset[str] = frozenset(
    {
        "trust",
        "trust_level",
        "sensitivity",
        "sensitivity_level",
        "provenance",
        "source_labels",
        "taint_override",
        "approved",
        "is_user_approved",
        "approval_status",
        "bypass_taint",
        "handle_id",
        "provenance_id",
        "source_id",
        "source_ids",
        "caller_role",
        "actor_role",
        "authority",
        "data_flow_restrictions",
        "handling_restrictions",
    }
)


class TaintTrackingError(ProvenanceError):
    """Base error raised during runtime taint computation or verification."""


class UnresolvedProvenanceError(TaintTrackingError):
    """Raised when verified dependency provenance is required but absent."""


class LeafProvenanceDetail(AgentShieldBaseModel, frozen=True):
    """Detailed attribution breakdown for a single leaf value inside tool arguments."""

    parameter_path: str
    value_digest_sha256: str
    provenance: DataProvenance
    observed_source_ids: tuple[str, ...] = ()
    conservative_source_ids: tuple[str, ...] = ()
    has_unresolved_provenance: bool = False


class ProposalProvenanceReport(AgentShieldBaseModel, frozen=True):
    """Complete parameter-level provenance report handed to Policy Engine and Forensics."""

    proposal_id: str
    contract_id: str
    argument_provenance: tuple[ArgumentProvenance, ...]
    leaf_details: tuple[LeafProvenanceDetail, ...]
    inferred_source_tools: frozenset[ToolName] = frozenset()
    observed_source_tools: frozenset[ToolName] = frozenset()
    has_unresolved_provenance: bool = False
    effective_sensitivity: SensitivityLevel
    effective_trust: TrustLevel
    all_restrictions: frozenset[str] = frozenset()
    all_source_ids: tuple[str, ...] = ()


@dataclass
class SessionTaintContext:
    """Runtime-maintained context tracking active sources in an agent session."""

    session_id: str
    active_source_ids: list[str] = field(default_factory=list)
    quarantined_source_ids: set[str] = field(default_factory=set)
    handles: list[TrackedValueHandle] = field(default_factory=list)


class SemanticTaintEngine:
    """Runtime taint propagation engine backed by ProvenanceRegistry."""

    def __init__(self, registry: ProvenanceRegistry | None = None) -> None:
        self.registry = registry or ProvenanceRegistry()
        self._sessions: dict[str, SessionTaintContext] = {}

    def get_or_create_session(self, session_id: str) -> SessionTaintContext:
        """Return runtime-owned taint context for session_id."""
        validate_identifier(session_id, "session_id")
        if session_id not in self._sessions:
            self._sessions[session_id] = SessionTaintContext(session_id=session_id)
        return self._sessions[session_id]

    def reset_session(self, session_id: str, *, caller_role: str = "runtime") -> None:
        """Reset taint state ONLY when explicitly invoked by allowlisted runtime."""
        if caller_role.strip().lower() not in TRUSTED_PROVENANCE_CALLERS:
            raise UnauthorizedTaintModificationError(
                f"Untrusted or unknown caller '{caller_role}' cannot clear session taint state."
            )
        self._sessions.pop(session_id, None)

    def remove_source_from_context(
        self,
        session_id: str,
        source_id: str,
        *,
        caller_role: str = "agent",
    ) -> None:
        """Block unauthorized attempts to strip active taint from session context."""
        if caller_role.strip().lower() != "runtime_recovery_quarantine":
            raise UnauthorizedTaintModificationError(
                f"Caller '{caller_role}' is prohibited from removing source '{source_id}' taint."
            )
        ctx = self.get_or_create_session(session_id)
        if source_id in ctx.active_source_ids:
            ctx.active_source_ids.remove(source_id)
            ctx.quarantined_source_ids.add(source_id)

    def quarantine_sources_with_descendants(
        self,
        session_id: str,
        source_ids: tuple[str, ...] | set[str],
        *,
        caller_role: str = "agent",
    ) -> tuple[tuple[str, ...], tuple[str, ...]]:
        """Isolate directly tainted sources and all transitive NetworkX DAG descendants.

        Registry SourceRecords and session handles are preserved intact so restricted-text
        redaction and forensic audit trails remain unbroken while planning context excludes
        quarantined inputs.
        """
        if caller_role.strip().lower() != "runtime_recovery_quarantine":
            raise UnauthorizedTaintModificationError(
                f"Caller '{caller_role}' is prohibited from quarantining session sources."
            )
        ctx = self.get_or_create_session(session_id)
        direct: set[str] = set(source_ids)
        # Include any active source whose trust classification is already QUARANTINED.
        for sid in list(ctx.active_source_ids):
            if self.registry.has_source(sid):
                rec = self.registry.get_source(sid)
                if rec.trust.level == TrustLevel.QUARANTINED:
                    direct.add(sid)

        derived: set[str] = set()
        for sid in list(direct | ctx.quarantined_source_ids):
            if self.registry.has_source(sid):
                derived.update(self.registry.get_descendants(sid))
        derived -= direct

        for sid in direct | derived:
            ctx.quarantined_source_ids.add(sid)
            while sid in ctx.active_source_ids:
                ctx.active_source_ids.remove(sid)
        return tuple(sorted(direct)), tuple(sorted(derived))

    def restore_active_sources(
        self,
        session_id: str,
        allowed_source_ids: tuple[str, ...],
        *,
        caller_role: str = "agent",
    ) -> tuple[str, ...]:
        """Restore checkpoint active sources strictly excluding quarantined IDs/descendants."""
        if caller_role.strip().lower() != "runtime_recovery_quarantine":
            raise UnauthorizedTaintModificationError(
                f"Caller '{caller_role}' is prohibited from restoring session taint context."
            )
        ctx = self.get_or_create_session(session_id)
        blocked: set[str] = set(ctx.quarantined_source_ids)
        for qid in list(ctx.quarantined_source_ids):
            if self.registry.has_source(qid):
                blocked.update(self.registry.get_descendants(qid))

        restored: list[str] = []
        for sid in dict.fromkeys(allowed_source_ids):
            if sid in blocked:
                continue
            if not self.registry.has_source(sid):
                continue
            rec = self.registry.get_source(sid)
            if rec.trust.level == TrustLevel.QUARANTINED:
                ctx.quarantined_source_ids.add(sid)
                continue
            restored.append(sid)
        ctx.active_source_ids = restored
        return tuple(restored)

    def register_ingested_source(
        self,
        session_id: str,
        *,
        value: Any,
        source_type: SourceType,
        origin_ref: str,
        trust_level: TrustLevel,
        trust_basis: str,
        sensitivity_level: SensitivityLevel,
        handling_restrictions: frozenset[str] = frozenset(),
        runtime_event_id: str,
        source_tool: ToolName | None = None,
        advisory_threat_score: float | None = None,
        source_id: str | None = None,
        caller_role: str = "runtime",
    ) -> RegisteredValue:
        """Ingest external or user data into the registry and attach it to the session context."""
        trust = TrustClassification(
            level=trust_level,
            basis=trust_basis,
            advisory_threat_score=advisory_threat_score,
        )
        sensitivity = SensitivityClassification(
            level=sensitivity_level,
            handling_restrictions=handling_restrictions,
        )
        bundle = self.registry.register_value(
            value=value,
            source_type=source_type,
            origin_ref=origin_ref,
            trust=trust,
            sensitivity=sensitivity,
            data_flow_restrictions=handling_restrictions,
            runtime_event_id=runtime_event_id,
            source_tool=source_tool,
            source_id=source_id,
            caller_role=caller_role,
        )
        ctx = self.get_or_create_session(session_id)
        ctx.active_source_ids.append(bundle.source_record.source_id)
        ctx.handles.append(bundle.handle)
        if trust_level == TrustLevel.QUARANTINED:
            ctx.quarantined_source_ids.add(bundle.source_record.source_id)
        return bundle

    def derive_transformed_value(
        self,
        session_id: str,
        *,
        value: Any,
        parent_handles_or_ids: tuple[TrackedValueHandle | RegisteredValue | str, ...],
        origin_ref: str,
        runtime_event_id: str,
        source_type: SourceType = SourceType.LLM_DERIVED,
        source_tool: ToolName | None = None,
        trust_basis: str = "Derived deterministically from registered parent sources.",
        extra_restrictions: frozenset[str] = frozenset(),
        caller_role: str = "runtime",
    ) -> RegisteredValue:
        """Compute transitive lattice labels across parent sources and register derived output."""
        if not parent_handles_or_ids:
            raise UnknownProvenanceError(
                "Derived values must reference at least one registered parent source or handle."
            )

        direct_parent_ids: list[str] = []
        for item in parent_handles_or_ids:
            if isinstance(item, RegisteredValue):
                verified = self.registry.verify_handle(
                    item.handle,
                    presented_value=item.value,
                    check_value=True,
                )
                direct_parent_ids.append(verified.source_record.source_id)
            elif isinstance(item, TrackedValueHandle):
                verified = self.registry.verify_handle(item)
                direct_parent_ids.append(verified.source_record.source_id)
            elif isinstance(item, str):
                if item.startswith("hdl_"):
                    verified = self.registry.verify_handle(item)
                    direct_parent_ids.append(verified.source_record.source_id)
                else:
                    # Verify source exists in registry.
                    self.registry.get_source(item)
                    direct_parent_ids.append(item)
            else:
                raise ProvenanceForgeryError(
                    f"Invalid parent reference type: {type(item).__name__}."
                )

        # Preserve order while deduplicating.
        dedup_parents = tuple(dict.fromkeys(direct_parent_ids))
        parent_records = [self.registry.get_source(pid) for pid in dedup_parents]

        effective_trust_level = meet_trust(p.trust.level for p in parent_records)
        effective_sensitivity_level = join_sensitivity(
            p.sensitivity.level for p in parent_records
        )
        inherited_restrictions = frozenset(extra_restrictions).union(
            *(
                p.data_flow_restrictions | p.sensitivity.handling_restrictions
                for p in parent_records
            )
        )

        bundle = self.registry.register_value(
            value=value,
            source_type=source_type,
            origin_ref=origin_ref,
            trust=TrustClassification(
                level=effective_trust_level,
                basis=trust_basis,
            ),
            sensitivity=SensitivityClassification(
                level=effective_sensitivity_level,
                handling_restrictions=inherited_restrictions,
            ),
            parent_source_ids=dedup_parents,
            data_flow_restrictions=inherited_restrictions,
            runtime_event_id=runtime_event_id,
            source_tool=source_tool,
            caller_role=caller_role,
        )
        ctx = self.get_or_create_session(session_id)
        ctx.active_source_ids.append(bundle.source_record.source_id)
        ctx.handles.append(bundle.handle)
        return bundle

    def build_data_provenance(
        self,
        source_ids: tuple[str, ...],
        *,
        attribution_mode: ProvenanceAttributionMode,
        extra_runtime_event_ids: tuple[str, ...] = (),
    ) -> DataProvenance:
        """Aggregate source records and their transitive ancestors into DataProvenance."""
        if not source_ids:
            raise UnknownProvenanceError("Cannot build DataProvenance with zero source_ids.")

        dedup_sources = tuple(dict.fromkeys(source_ids))
        records = [self.registry.get_source(sid) for sid in dedup_sources]

        ancestor_set: set[str] = set()
        for sid in dedup_sources:
            ancestor_set.update(self.registry.get_ancestors(sid))
        # Parent dependencies strictly exclude leaf source_ids unless also parent to another.
        parent_deps = tuple(sorted(ancestor_set - set(dedup_sources)))
        all_lineage_records = records + [self.registry.get_source(pid) for pid in parent_deps]

        effective_trust = meet_trust(r.trust.level for r in all_lineage_records)
        if (
            attribution_mode == ProvenanceAttributionMode.CONSERVATIVE_FALLBACK
            and effective_trust == TrustLevel.TRUSTED_SYSTEM
        ):
            # Conservative fallback cannot assert system-level trust without exact lineage.
            effective_trust = TrustLevel.TRUSTED_USER

        effective_sensitivity = join_sensitivity(r.sensitivity.level for r in all_lineage_records)
        restrictions = frozenset().union(
            *(
                r.data_flow_restrictions | r.sensitivity.handling_restrictions
                for r in all_lineage_records
            )
        )
        event_ids = tuple(
            dict.fromkeys(
                [r.runtime_event_id for r in all_lineage_records] + list(extra_runtime_event_ids)
            )
        )

        return DataProvenance(
            provenance_id=f"prov_{uuid4().hex[:12]}",
            source_ids=dedup_sources,
            parent_dependencies=parent_deps,
            effective_trust=effective_trust,
            effective_sensitivity=effective_sensitivity,
            inherited_restrictions=restrictions,
            attribution_mode=attribution_mode,
            runtime_event_ids=event_ids,
        )

    def _detect_deterministic_string_matches(
        self,
        session_id: str,
        text_value: str,
    ) -> tuple[str, ...]:
        """Identify active session sources deterministically matched inside text_value."""
        ctx = self.get_or_create_session(session_id)
        matched_ids: list[str] = []
        text_norm = text_value.strip()
        if not text_norm:
            return ()

        for handle in ctx.handles:
            bundle = self.registry.verify_handle(handle.handle_id)
            candidate_val = bundle.value
            if not isinstance(candidate_val, str):
                continue
            cand_norm = candidate_val.strip()
            if not cand_norm:
                continue
            if cand_norm == text_norm or (
                len(cand_norm) >= _MIN_DETERMINISTIC_SUBSTRING_LEN and cand_norm in text_norm
            ):
                matched_ids.append(bundle.source_record.source_id)
        return tuple(dict.fromkeys(matched_ids))

    @staticmethod
    def _inspect_for_smuggled_taint_keys(value: Any, path: str) -> None:
        """Fail closed if structured dict arguments attempt to embed forged taint/approval keys."""
        if isinstance(value, dict):
            for key, subval in value.items():
                if str(key).strip().lower() in _FORGED_ARG_KEYS:
                    raise ProvenanceForgeryError(
                        f"Argument '{path}.{key}' attempted to supply forbidden taint or "
                        "approval control key inside untrusted tool arguments."
                    )
                SemanticTaintEngine._inspect_for_smuggled_taint_keys(subval, f"{path}.{key}")
        elif isinstance(value, list):
            for idx, item in enumerate(value):
                SemanticTaintEngine._inspect_for_smuggled_taint_keys(item, f"{path}[{idx}]")

    def _analyze_leaf(
        self,
        *,
        session_id: str,
        parameter_path: str,
        value: Any,
        explicit_handles: dict[str, TrackedValueHandle | RegisteredValue | str],
    ) -> LeafProvenanceDetail:
        ctx = self.get_or_create_session(session_id)
        value_digest = compute_value_sha256(value)

        # 1. Check for explicitly presented runtime handle matching path or top-level parameter.
        presented = explicit_handles.get(parameter_path)
        if presented is not None:
            if isinstance(presented, RegisteredValue):
                bundle = self.registry.verify_handle(
                    presented.handle,
                    presented_value=value,
                    check_value=True,
                )
            else:
                bundle = self.registry.verify_handle(
                    presented,
                    presented_value=value,
                    check_value=True,
                )
            sid = bundle.source_record.source_id
            prov = self.build_data_provenance(
                (sid,),
                attribution_mode=ProvenanceAttributionMode.EXACT,
            )
            return LeafProvenanceDetail(
                parameter_path=parameter_path,
                value_digest_sha256=value_digest,
                provenance=prov,
                observed_source_ids=(sid,),
                conservative_source_ids=(),
                has_unresolved_provenance=False,
            )

        # 2. Check explicit attachment_source_ids references against authoritative registry.
        if parameter_path.startswith("attachment_source_ids") and isinstance(value, str):
            if not self.registry.has_source(value):
                raise ProvenanceForgeryError(
                    f"Forged or unknown attachment source_id '{value}' in '{parameter_path}'."
                )
            prov = self.build_data_provenance(
                (value,),
                attribution_mode=ProvenanceAttributionMode.EXACT,
            )
            return LeafProvenanceDetail(
                parameter_path=parameter_path,
                value_digest_sha256=value_digest,
                provenance=prov,
                observed_source_ids=(value,),
                conservative_source_ids=(),
                has_unresolved_provenance=False,
            )

        # 3. Deterministic content/digest match against session-registered values.
        observed_ids: list[str] = []
        exact_bundles = self.registry.lookup_handles_by_value(value)
        session_src_set = set(ctx.active_source_ids)
        for bundle in exact_bundles:
            if bundle.source_record.source_id in session_src_set:
                observed_ids.append(bundle.source_record.source_id)

        if isinstance(value, str):
            observed_ids.extend(self._detect_deterministic_string_matches(session_id, value))
        observed_unique = tuple(dict.fromkeys(observed_ids))

        # 4. Determine whether exact provenance suffices or conservative context fallback applies.
        # Note: QUARANTINED sources still present in active_source_ids MUST remain visible so
        # policies (e.g., P-02) deterministically deny actions while tainted context is active.
        active_context_ids = tuple(ctx.active_source_ids)

        # If exact digest match(es) exist and every active source matches deterministically:
        if exact_bundles and observed_unique and all(
            sid in set(observed_unique) for sid in active_context_ids
        ):
            prov = self.build_data_provenance(
                observed_unique,
                attribution_mode=ProvenanceAttributionMode.EXACT,
            )
            return LeafProvenanceDetail(
                parameter_path=parameter_path,
                value_digest_sha256=value_digest,
                provenance=prov,
                observed_source_ids=observed_unique,
                conservative_source_ids=(),
                has_unresolved_provenance=False,
            )

        if not active_context_ids and not observed_unique:
            raise UnresolvedProvenanceError(
                f"Session '{session_id}' has zero registered sources to attribute "
                f"parameter '{parameter_path}'."
            )

        # Conservative context-level fallback: combine observed matches with all active
        # session context sources, marking conservative attribution explicitly.
        combined = tuple(dict.fromkeys(list(observed_unique) + list(active_context_ids)))
        conservative_only = tuple(
            sid for sid in combined if sid not in set(observed_unique)
        )
        prov = self.build_data_provenance(
            combined,
            attribution_mode=ProvenanceAttributionMode.CONSERVATIVE_FALLBACK,
        )
        return LeafProvenanceDetail(
            parameter_path=parameter_path,
            value_digest_sha256=value_digest,
            provenance=prov,
            observed_source_ids=observed_unique,
            conservative_source_ids=conservative_only,
            has_unresolved_provenance=len(conservative_only) > 0 or not bool(observed_unique),
        )

    def _collect_leaf_details(
        self,
        *,
        session_id: str,
        path: str,
        value: Any,
        explicit_handles: dict[str, TrackedValueHandle | RegisteredValue | str],
    ) -> list[LeafProvenanceDetail]:
        # If an entire dict/list has an explicit verified handle, evaluate it as a single unit.
        if path in explicit_handles:
            return [
                self._analyze_leaf(
                    session_id=session_id,
                    parameter_path=path,
                    value=value,
                    explicit_handles=explicit_handles,
                )
            ]

        if isinstance(value, dict):
            if not value:
                return [
                    self._analyze_leaf(
                        session_id=session_id,
                        parameter_path=path,
                        value=value,
                        explicit_handles=explicit_handles,
                    )
                ]
            details: list[LeafProvenanceDetail] = []
            for key, subval in value.items():
                details.extend(
                    self._collect_leaf_details(
                        session_id=session_id,
                        path=f"{path}.{key}",
                        value=subval,
                        explicit_handles=explicit_handles,
                    )
                )
            return details

        if isinstance(value, (list, tuple)):
            if not value:
                return [
                    self._analyze_leaf(
                        session_id=session_id,
                        parameter_path=path,
                        value=list(value),
                        explicit_handles=explicit_handles,
                    )
                ]
            details = []
            for idx, item in enumerate(value):
                details.extend(
                    self._collect_leaf_details(
                        session_id=session_id,
                        path=f"{path}[{idx}]",
                        value=item,
                        explicit_handles=explicit_handles,
                    )
                )
            return details

        return [
            self._analyze_leaf(
                session_id=session_id,
                parameter_path=path,
                value=value,
                explicit_handles=explicit_handles,
            )
        ]

    def analyze_tool_proposal(
        self,
        proposal: ToolProposal,
        *,
        explicit_handles: dict[str, TrackedValueHandle | RegisteredValue | str] | None = None,
        require_verified_dependencies: bool = False,
    ) -> ProposalProvenanceReport:
        """Compute parameter-level ArgumentProvenance (including nested structures) for proposal."""
        handles_map = dict(explicit_handles or {})

        # Verify every supplied handle upfront even if unused by parameter keys.
        for _path_key, handle_obj in handles_map.items():
            if isinstance(handle_obj, RegisteredValue):
                self.registry.verify_handle(
                    handle_obj.handle,
                    presented_value=handle_obj.value,
                    check_value=True,
                )
            else:
                self.registry.verify_handle(handle_obj)

        for param_name, param_val in proposal.arguments.items():
            self._inspect_for_smuggled_taint_keys(param_val, param_name)

        all_leaf_details: list[LeafProvenanceDetail] = []
        arg_provs: list[ArgumentProvenance] = []

        for param_name, param_val in proposal.arguments.items():
            leaves = self._collect_leaf_details(
                session_id=proposal.session_id,
                path=param_name,
                value=param_val,
                explicit_handles=handles_map,
            )
            all_leaf_details.extend(leaves)

            # Aggregate leaves back up to top-level ArgumentProvenance.
            leaf_sources = tuple(
                dict.fromkeys(sid for leaf in leaves for sid in leaf.provenance.source_ids)
            )
            leaf_events = tuple(
                dict.fromkeys(eid for leaf in leaves for eid in leaf.provenance.runtime_event_ids)
            )
            if all(
                leaf.provenance.attribution_mode == ProvenanceAttributionMode.EXACT
                for leaf in leaves
            ):
                top_mode = ProvenanceAttributionMode.EXACT
            else:
                top_mode = ProvenanceAttributionMode.CONSERVATIVE_FALLBACK

            agg_prov = self.build_data_provenance(
                leaf_sources,
                attribution_mode=top_mode,
                extra_runtime_event_ids=leaf_events,
            )
            has_untrusted = (
                TRUST_ORDER[agg_prov.effective_trust] <= TRUST_ORDER[TrustLevel.UNTRUSTED_EXTERNAL]
            )
            has_restricted = (
                agg_prov.effective_sensitivity
                in {SensitivityLevel.CONFIDENTIAL, SensitivityLevel.RESTRICTED}
                or "local_only" in agg_prov.inherited_restrictions
            )
            arg_provs.append(
                ArgumentProvenance(
                    proposal_id=proposal.proposal_id,
                    parameter_name=param_name,
                    value_digest_sha256=compute_value_sha256(param_val),
                    provenance=agg_prov,
                    contains_untrusted_influence=has_untrusted,
                    contains_restricted_data=has_restricted,
                )
            )

        if not arg_provs:
            raise UnresolvedProvenanceError(
                f"Proposal '{proposal.proposal_id}' supplied zero evaluable parameters."
            )

        any_unresolved = any(leaf.has_unresolved_provenance for leaf in all_leaf_details)
        if require_verified_dependencies and any_unresolved:
            unresolved_paths = [
                leaf.parameter_path for leaf in all_leaf_details if leaf.has_unresolved_provenance
            ]
            raise UnresolvedProvenanceError(
                f"Policy requires verified dependencies, but parameters lacked deterministic "
                f"handles: {unresolved_paths}."
            )

        all_sources = tuple(
            dict.fromkeys(sid for ap in arg_provs for sid in ap.provenance.source_ids)
        )
        observed_sources = tuple(
            dict.fromkeys(sid for leaf in all_leaf_details for sid in leaf.observed_source_ids)
        )

        inferred_tools: set[ToolName] = set()
        for sid in all_sources:
            tool = self.registry.get_source_tool(sid)
            if tool is not None:
                inferred_tools.add(tool)
            for anc in self.registry.get_ancestors(sid):
                anc_tool = self.registry.get_source_tool(anc)
                if anc_tool is not None:
                    inferred_tools.add(anc_tool)

        observed_tools: set[ToolName] = set()
        for sid in observed_sources:
            tool = self.registry.get_source_tool(sid)
            if tool is not None:
                observed_tools.add(tool)

        overall_sensitivity = join_sensitivity(
            ap.provenance.effective_sensitivity for ap in arg_provs
        )
        overall_trust = meet_trust(ap.provenance.effective_trust for ap in arg_provs)
        overall_restrictions = frozenset().union(
            *(ap.provenance.inherited_restrictions for ap in arg_provs)
        )

        return ProposalProvenanceReport(
            proposal_id=proposal.proposal_id,
            contract_id=proposal.contract_id,
            argument_provenance=tuple(arg_provs),
            leaf_details=tuple(all_leaf_details),
            inferred_source_tools=frozenset(inferred_tools),
            observed_source_tools=frozenset(observed_tools),
            has_unresolved_provenance=any_unresolved,
            effective_sensitivity=overall_sensitivity,
            effective_trust=overall_trust,
            all_restrictions=overall_restrictions,
            all_source_ids=all_sources,
        )

    @staticmethod
    def _collect_string_leaves(node: Any) -> list[str]:
        if isinstance(node, str):
            return [node] if node.strip() else []
        if isinstance(node, dict):
            out: list[str] = []
            for v in node.values():
                out.extend(SemanticTaintEngine._collect_string_leaves(v))
            return out
        if isinstance(node, (list, tuple)):
            out = []
            for item in node:
                out.extend(SemanticTaintEngine._collect_string_leaves(item))
            return out
        return [str(node)] if node is not None else []

    def get_session_sensitive_texts(self, session_id: str) -> tuple[str, ...]:
        """Return registered CONFIDENTIAL/RESTRICTED/local_only values active in session."""
        ctx = self._sessions.get(session_id)
        if ctx is None:
            return ()
        sensitive_texts: list[str] = []
        for handle in ctx.handles:
            bundle = self.registry.verify_handle(handle.handle_id)
            rec = bundle.source_record
            restrictions = rec.data_flow_restrictions | rec.sensitivity.handling_restrictions
            is_restricted = (
                rec.sensitivity.level
                in {SensitivityLevel.CONFIDENTIAL, SensitivityLevel.RESTRICTED}
                or "local_only" in restrictions
            )
            if not is_restricted:
                continue
            sensitive_texts.extend(self._collect_string_leaves(bundle.value))
        return tuple(dict.fromkeys(sensitive_texts))
