"""Authoritative runtime provenance registry and dependency DAG for AgentShield Module 3.

Maintains runtime-owned metadata independently of untrusted LLM planners:
- Immutable SourceRecords with strictly separate TrustClassification and
  SensitivityClassification attributes.
- NetworkX directed acyclic graph (DAG) tracking parent -> derived dependencies.
- Structured TrackedValueHandle bindings linking data values via SHA-256 digests to
  authoritative SourceRecord lineages so forged/tampered provenance claims fail closed.

Security Boundary Notice:
    This module enforces monotonic lattice propagation for registered derivations and
    blocks untrusted callers from mutating or downgrading provenance labels. Like all
    in-process runtime controls, it assumes the Python runtime itself is trusted.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from datetime import datetime
from typing import Any, Literal
from uuid import uuid4

import networkx as nx
from pydantic import Field, field_validator

from backend.schemas.common import (
    RESERVED_NON_HUMAN_APPROVERS,
    AgentShieldBaseModel,
    ToolName,
    ensure_utc_datetime,
    utc_now,
    validate_identifier,
    validate_sha256_hex,
)
from backend.schemas.provenance import (
    SENSITIVITY_ORDER,
    TRUST_ORDER,
    SensitivityClassification,
    SensitivityLevel,
    SourceRecord,
    SourceType,
    TrustClassification,
    TrustLevel,
)

TRUSTED_PROVENANCE_CALLERS: frozenset[str] = frozenset(
    {
        "runtime",
        "runtime_gateway",
        "runtime_agent",
        "runtime_recovery",
    }
)

UNTRUSTED_PROVENANCE_CALLERS: frozenset[str] = (
    frozenset(
        {
            *RESERVED_NON_HUMAN_APPROVERS,
            "untrusted_agent",
            "tool_proposal",
            "planner",
        }
    )
    - TRUSTED_PROVENANCE_CALLERS
)


class ProvenanceError(Exception):
    """Base error raised for runtime provenance and lineage violations."""


class UnknownProvenanceError(ProvenanceError):
    """Raised when a source ID or tracked value handle is unknown to the registry."""


class ProvenanceForgeryError(ProvenanceError):
    """Raised when an untrusted actor supplies or tampers with authoritative provenance."""


class ProvenanceCycleError(ProvenanceError):
    """Raised if registering dependencies would create a cycle in the provenance DAG."""


class UnauthorizedTaintModificationError(ProvenanceError):
    """Raised on any attempt to weaken sensitivity, strip restrictions, or forge trust."""


def compute_value_sha256(value: Any) -> str:
    """Compute canonical SHA-256 hex digest for arbitrary JSON-compatible tool arguments."""
    if isinstance(value, str):
        raw = value.encode("utf-8")
    else:
        raw = json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            default=str,
        ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def meet_trust(levels: Iterable[TrustLevel]) -> TrustLevel:
    """Compute integrity greatest lower bound (least trusted level among dependencies)."""
    items = list(levels)
    if not items:
        return TrustLevel.UNTRUSTED_EXTERNAL
    return min(items, key=lambda lvl: TRUST_ORDER[lvl])


def join_sensitivity(levels: Iterable[SensitivityLevel]) -> SensitivityLevel:
    """Compute confidentiality least upper bound (highest sensitivity among dependencies)."""
    items = list(levels)
    if not items:
        return SensitivityLevel.PUBLIC
    return max(items, key=lambda lvl: SENSITIVITY_ORDER[lvl])


class TrackedValueHandle(AgentShieldBaseModel, frozen=True):
    """Structured runtime handle binding a registered value digest to an authoritative source."""

    handle_id: str
    source_id: str
    value_digest_sha256: str
    origin_ref: str
    source_tool: ToolName | None = None
    registered_at: datetime = Field(default_factory=utc_now)
    authority: Literal["runtime"] = "runtime"

    @field_validator("handle_id", "source_id")
    @classmethod
    def _validate_ids(cls, value: str, info: Any) -> str:
        return validate_identifier(value, field_name=info.field_name or "identifier")

    @field_validator("value_digest_sha256")
    @classmethod
    def _validate_digest(cls, value: str) -> str:
        return validate_sha256_hex(value, field_name="value_digest_sha256")

    @field_validator("registered_at")
    @classmethod
    def _validate_registered_at(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)


class RegisteredValue(AgentShieldBaseModel, frozen=True):
    """Bundle returned to trusted runtime components pairing a handle with its SourceRecord."""

    handle: TrackedValueHandle
    value: Any
    source_record: SourceRecord
    authority: Literal["runtime"] = "runtime"


class ProvenanceRegistry:
    """Trusted runtime store for SourceRecords, TrackedValueHandles, and the NetworkX DAG."""

    def __init__(self) -> None:
        self._sources: dict[str, SourceRecord] = {}
        self._source_tools: dict[str, ToolName | None] = {}
        self._handles: dict[str, RegisteredValue] = {}
        self._digest_to_handles: dict[str, list[str]] = {}
        self._graph: nx.DiGraph = nx.DiGraph()

    @staticmethod
    def _assert_runtime_caller(caller_role: str) -> None:
        role_norm = caller_role.strip().lower()
        if role_norm not in TRUSTED_PROVENANCE_CALLERS or role_norm in UNTRUSTED_PROVENANCE_CALLERS:
            raise ProvenanceForgeryError(
                f"Untrusted or unapproved caller role '{caller_role}' cannot modify "
                "runtime provenance."
            )

    def reject_agent_provenance_claim(
        self,
        claimed_metadata: object,
        *,
        caller_role: str = "agent",
    ) -> None:
        """Fail closed whenever an agent proposal attempts to supply authoritative taint labels."""
        raise ProvenanceForgeryError(
            f"Rejected agent-supplied provenance claim from caller_role='{caller_role}': "
            f"{type(claimed_metadata).__name__}. Only runtime-assigned provenance is accepted."
        )

    def register_source(
        self,
        *,
        source_id: str | None = None,
        source_type: SourceType,
        origin_ref: str,
        trust: TrustClassification,
        sensitivity: SensitivityClassification,
        parent_source_ids: tuple[str, ...] = (),
        data_flow_restrictions: frozenset[str] = frozenset(),
        runtime_event_id: str,
        content_sha256: str | None = None,
        source_tool: ToolName | None = None,
        caller_role: str = "runtime",
    ) -> SourceRecord:
        """Register an immutable SourceRecord after validating lineage and monotonic labels."""
        self._assert_runtime_caller(caller_role)

        resolved_id = source_id or f"src_{source_type.value}_{uuid4().hex[:12]}"
        if resolved_id in self._sources:
            raise ProvenanceForgeryError(
                f"Duplicate registration attempted for existing source_id '{resolved_id}'."
            )

        # Verify all parent sources exist and propagate minimum lattice bounds.
        parent_records: list[SourceRecord] = []
        for parent_id in parent_source_ids:
            if parent_id == resolved_id:
                raise ProvenanceCycleError(
                    f"Source '{resolved_id}' cannot reference itself as parent."
                )
            if parent_id not in self._sources:
                raise UnknownProvenanceError(
                    f"Unknown parent source_id '{parent_id}' referenced by '{resolved_id}'."
                )
            parent_records.append(self._sources[parent_id])

        if parent_records:
            min_parent_sensitivity = join_sensitivity(
                p.sensitivity.level for p in parent_records
            )
            if SENSITIVITY_ORDER[sensitivity.level] < SENSITIVITY_ORDER[min_parent_sensitivity]:
                raise UnauthorizedTaintModificationError(
                    f"Child sensitivity '{sensitivity.level.value}' cannot downgrade below "
                    f"parent bound '{min_parent_sensitivity.value}'."
                )

            max_parent_trust = meet_trust(p.trust.level for p in parent_records)
            if TRUST_ORDER[trust.level] > TRUST_ORDER[max_parent_trust]:
                raise UnauthorizedTaintModificationError(
                    f"Child trust '{trust.level.value}' cannot elevate above "
                    f"parent bound '{max_parent_trust.value}'."
                )

            required_restrictions = frozenset().union(
                *(
                    p.data_flow_restrictions | p.sensitivity.handling_restrictions
                    for p in parent_records
                )
            )
            effective_child_restrictions = (
                data_flow_restrictions | sensitivity.handling_restrictions
            )
            if not required_restrictions.issubset(effective_child_restrictions):
                missing = sorted(required_restrictions - effective_child_restrictions)
                raise UnauthorizedTaintModificationError(
                    f"Derived SourceRecord '{resolved_id}' attempted to drop inherited "
                    f"data-flow restrictions: {missing}."
                )

        combined_restrictions = (
            frozenset(data_flow_restrictions)
            | frozenset(sensitivity.handling_restrictions)
            | frozenset().union(
                *(
                    p.data_flow_restrictions | p.sensitivity.handling_restrictions
                    for p in parent_records
                )
            )
        )

        record = SourceRecord(
            source_id=resolved_id,
            source_type=source_type,
            origin_ref=origin_ref,
            trust=trust,
            sensitivity=sensitivity,
            parent_source_ids=tuple(parent_source_ids),
            data_flow_restrictions=combined_restrictions,
            runtime_event_id=runtime_event_id,
            content_sha256=content_sha256,
            recorded_at=utc_now(),
        )

        self._graph.add_node(
            record.source_id,
            source_type=record.source_type.value,
            origin_ref=record.origin_ref,
            trust=record.trust.level.value,
            sensitivity=record.sensitivity.level.value,
            restrictions=sorted(record.data_flow_restrictions),
            runtime_event_id=record.runtime_event_id,
            source_tool=source_tool.value if source_tool else None,
        )
        for parent_id in record.parent_source_ids:
            self._graph.add_edge(parent_id, record.source_id, relationship="derived_from")

        if not nx.is_directed_acyclic_graph(self._graph):
            self._graph.remove_node(record.source_id)
            raise ProvenanceCycleError(
                f"Registering '{record.source_id}' would violate provenance DAG acyclicity."
            )

        self._sources[record.source_id] = record
        self._source_tools[record.source_id] = source_tool
        return record

    def register_value(
        self,
        *,
        value: Any,
        source_type: SourceType,
        origin_ref: str,
        trust: TrustClassification,
        sensitivity: SensitivityClassification,
        parent_source_ids: tuple[str, ...] = (),
        data_flow_restrictions: frozenset[str] = frozenset(),
        runtime_event_id: str,
        source_tool: ToolName | None = None,
        source_id: str | None = None,
        caller_role: str = "runtime",
    ) -> RegisteredValue:
        """Register both a SourceRecord and a SHA-256-bound TrackedValueHandle for value."""
        self._assert_runtime_caller(caller_role)
        value_digest = compute_value_sha256(value)
        record = self.register_source(
            source_id=source_id,
            source_type=source_type,
            origin_ref=origin_ref,
            trust=trust,
            sensitivity=sensitivity,
            parent_source_ids=parent_source_ids,
            data_flow_restrictions=data_flow_restrictions,
            runtime_event_id=runtime_event_id,
            content_sha256=value_digest,
            source_tool=source_tool,
            caller_role=caller_role,
        )
        handle = TrackedValueHandle(
            handle_id=f"hdl_{uuid4().hex[:12]}",
            source_id=record.source_id,
            value_digest_sha256=value_digest,
            origin_ref=origin_ref,
            source_tool=source_tool,
            registered_at=record.recorded_at,
        )
        bundle = RegisteredValue(handle=handle, value=value, source_record=record)
        self._handles[handle.handle_id] = bundle
        self._digest_to_handles.setdefault(value_digest, []).append(handle.handle_id)
        return bundle

    def verify_handle(
        self,
        handle_or_id: TrackedValueHandle | str,
        *,
        presented_value: Any | None = None,
        check_value: bool = False,
    ) -> RegisteredValue:
        """Verify that a handle exists in runtime registry and matches any presented payload."""
        if isinstance(handle_or_id, TrackedValueHandle):
            handle_id = handle_or_id.handle_id
            presented_handle: TrackedValueHandle | None = handle_or_id
        elif isinstance(handle_or_id, str):
            handle_id = handle_or_id
            presented_handle = None
        else:
            raise ProvenanceForgeryError(
                f"Invalid provenance handle type: {type(handle_or_id).__name__}."
            )

        bundle = self._handles.get(handle_id)
        if bundle is None:
            raise ProvenanceForgeryError(
                f"Forged or unregistered provenance handle '{handle_id}'."
            )

        if presented_handle is not None and presented_handle != bundle.handle:
            raise ProvenanceForgeryError(
                f"Presented handle '{handle_id}' fields do not match authoritative runtime handle."
            )

        if check_value:
            actual_digest = compute_value_sha256(presented_value)
            if actual_digest != bundle.handle.value_digest_sha256:
                raise ProvenanceForgeryError(
                    f"Value digest mismatch for handle '{handle_id}': expected "
                    f"{bundle.handle.value_digest_sha256}, observed {actual_digest}."
                )
        return bundle

    def get_source(self, source_id: str) -> SourceRecord:
        """Look up a registered SourceRecord by ID or fail closed."""
        if source_id not in self._sources:
            raise UnknownProvenanceError(f"Unknown source_id '{source_id}'.")
        return self._sources[source_id]

    def has_source(self, source_id: str) -> bool:
        """Return True if source_id exists in the runtime registry."""
        return source_id in self._sources

    def get_source_tool(self, source_id: str) -> ToolName | None:
        """Return the tool that produced a registered SourceRecord, if any."""
        if source_id not in self._sources:
            raise UnknownProvenanceError(f"Unknown source_id '{source_id}'.")
        return self._source_tools.get(source_id)

    def get_ancestors(self, source_id: str) -> tuple[str, ...]:
        """Return all transitive ancestor source_ids in deterministic sorted order."""
        if source_id not in self._sources:
            raise UnknownProvenanceError(f"Unknown source_id '{source_id}'.")
        return tuple(sorted(nx.ancestors(self._graph, source_id)))

    def get_descendants(self, source_id: str) -> tuple[str, ...]:
        """Return all transitive descendant source_ids in deterministic sorted order."""
        if source_id not in self._sources:
            raise UnknownProvenanceError(f"Unknown source_id '{source_id}'.")
        return tuple(sorted(nx.descendants(self._graph, source_id)))

    def lookup_handles_by_value(self, value: Any) -> tuple[RegisteredValue, ...]:
        """Return all RegisteredValues whose SHA-256 digest matches value exactly."""
        digest = compute_value_sha256(value)
        handle_ids = self._digest_to_handles.get(digest, [])
        return tuple(self._handles[hid] for hid in handle_ids if hid in self._handles)

    def list_handles(self) -> tuple[RegisteredValue, ...]:
        """Return all RegisteredValue entries stored by the runtime."""
        return tuple(self._handles.values())

    def get_graph_copy(self) -> nx.DiGraph:
        """Return a defensive copy of the NetworkX provenance DAG."""
        return self._graph.copy()
