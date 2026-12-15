"""Forensic Execution Graph and Causal Trace Logger for AgentShield Module 6.

Persists structured, runtime-verified security audit evidence for BOTH allowed and
blocked/held tool proposals:
- Strict Phase 1 `ForensicEvent` records persisted to SQLite + append-only JSONL.
- Enriched `CausalTraceRecord` linking Contract ID & version, Tool, parameter names,
  runtime provenance (explicitly separating deterministic vs conservative dependencies),
  Trust & Sensitivity classifications, requested destination, matched YAML rule IDs,
  permit/execute booleans, observed outcomes, and redacted parameter digests.
- NetworkX causal DAG with React-Flow-ready node/edge export.

Evidence Integrity Policy:
    Explanations are synthesized strictly from observed runtime records and rule
    descriptions; AgentShield never fabricates hidden model chain-of-thought.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

import networkx as nx
from pydantic import Field

from backend.schemas.common import (
    AgentShieldBaseModel,
    ToolName,
    extract_restricted_markers,
    redact_restricted_structure,
    redact_restricted_text,
    utc_now,
)
from backend.schemas.forensic import ForensicEvent, ForensicEventType
from backend.schemas.policy import DecisionOutcome, PolicyDecision
from backend.schemas.provenance import SensitivityLevel, TrustLevel
from backend.schemas.recovery import RecoveryOutcome
from backend.security.detection.models import (
    AdaptiveRiskAssessment,
    ContextualVerificationResult,
)
from backend.security.taint.registry import compute_value_sha256
from backend.security.taint.taint_engine import ProposalProvenanceReport

MAX_PUBLIC_PREVIEW_CHARS = 80


def redact_value_for_log(
    value: Any,
    *,
    is_sensitive: bool,
    restricted_texts: tuple[str, ...] = (),
) -> str:
    """Redact confidential/restricted values while preserving verifiable SHA-256 digests."""
    digest = compute_value_sha256(value)
    contains_restricted = bool(
        restricted_texts and redact_restricted_structure(value, restricted_texts) != value
    )
    if is_sensitive or contains_restricted:
        raw_len = len(value) if isinstance(value, str) else len(json.dumps(value, default=str))
        return f"[REDACTED_SENSITIVE len={raw_len} sha256={digest[:12]}]"

    text = value if isinstance(value, str) else json.dumps(value, sort_keys=True, default=str)
    text = redact_restricted_text(text, restricted_texts)
    if len(text) <= MAX_PUBLIC_PREVIEW_CHARS:
        return f"{text} (sha256={digest[:8]})"
    return f"{text[:MAX_PUBLIC_PREVIEW_CHARS]}... [truncated len={len(text)} sha256={digest[:8]}]"


class CausalTraceRecord(AgentShieldBaseModel, frozen=True):
    """Human-readable, evidence-only security audit record paired with ForensicEvent."""

    trace_id: str
    event: ForensicEvent
    contract_version: int = Field(..., ge=1)
    proposal_id: str
    argument_names: tuple[str, ...] = ()
    observed_source_ids: tuple[str, ...] = ()
    conservative_source_ids: tuple[str, ...] = ()
    trust_level: TrustLevel | None = None
    sensitivity_level: SensitivityLevel | None = None
    matched_rule_ids: tuple[str, ...] = ()
    execution_permitted: bool = False
    observed_outcome: str
    redacted_arguments: dict[str, str] = Field(default_factory=dict)
    advisory_model_id: str | None = None
    advisory_model_revision: str | None = None
    advisory_risk_state: str | None = None
    advisory_score: float | None = None
    advisory_inspection_ratio: float | None = None
    advisory_latency_ms: float | None = None
    contextual_verification_status: str | None = None
    contextual_alignment_evidence: dict[str, Any] | None = None
    human_readable_explanation: str
    recorded_at: datetime = Field(default_factory=utc_now)


def render_human_readable_trace(trace: CausalTraceRecord) -> str:
    """Format a deterministic, plain-English causal trace from verified runtime evidence."""
    ev = trace.event
    tool_label = ev.proposed_tool.value if ev.proposed_tool else "none"
    decision_label = ev.decision.value if ev.decision else "N/A"
    sens_label = trace.sensitivity_level.value if trace.sensitivity_level else "unknown"
    trust_label = trace.trust_level.value if trace.trust_level else "unknown"
    dest_label = ev.requested_destination or "none"
    rules_label = ", ".join(trace.matched_rule_ids) if trace.matched_rule_ids else "default_deny"

    obs_str = ", ".join(trace.observed_source_ids) if trace.observed_source_ids else "none"
    cons_str = (
        ", ".join(trace.conservative_source_ids) if trace.conservative_source_ids else "none"
    )
    args_str = ", ".join(trace.argument_names) if trace.argument_names else "none"

    return (
        f"[Trace {trace.trace_id} | Event {ev.event_id} #{ev.sequence_number}] "
        f"Decision={decision_label} (permitted={trace.execution_permitted}, "
        f"executed={ev.tool_executed}) | Contract={ev.contract_id} v{trace.contract_version} | "
        f"Objective='{ev.original_user_objective}' | Tool={tool_label} "
        f"(args=[{args_str}]) -> Destination={dest_label} | "
        f"Sensitivity={sens_label}, Trust={trust_label} | "
        f"ObservedSources=[{obs_str}] | ConservativeContextSources=[{cons_str}] | "
        f"Rules=[{rules_label}] | Outcome='{trace.observed_outcome}' | "
        f"Reason='{trace.human_readable_explanation}'"
    )


class ForensicLogger:
    """Persists ForensicEvents and CausalTraceRecords to SQLite, JSONL, and NetworkX DAG."""

    def __init__(self, log_dir: Path | None = None) -> None:
        self._log_dir = log_dir
        self._db_path: Path | None = None
        self._events_jsonl: Path | None = None
        self._traces_jsonl: Path | None = None
        self._events: list[ForensicEvent] = []
        self._traces: list[CausalTraceRecord] = []
        self._session_seq: dict[str, int] = {}
        self._session_last_event: dict[str, str] = {}
        self._graph: nx.DiGraph = nx.DiGraph()

        if self._log_dir is not None:
            self._log_dir.mkdir(parents=True, exist_ok=True)
            self._db_path = self._log_dir / "forensic_traces.sqlite3"
            self._events_jsonl = self._log_dir / "forensic_events.jsonl"
            self._traces_jsonl = self._log_dir / "causal_traces.jsonl"
            self._init_db()

    @contextmanager
    def _connect_db(self) -> Iterator[sqlite3.Connection]:
        assert self._db_path is not None
        conn = sqlite3.connect(self._db_path)
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_db(self) -> None:
        if self._db_path is None:
            return
        with self._connect_db() as conn:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS forensic_events (
                    event_id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    contract_id TEXT NOT NULL,
                    sequence_number INTEGER NOT NULL,
                    event_type TEXT NOT NULL,
                    decision TEXT,
                    tool_executed INTEGER NOT NULL,
                    recorded_at TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS causal_traces (
                    trace_id TEXT PRIMARY KEY,
                    event_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    proposal_id TEXT NOT NULL,
                    decision TEXT,
                    tool_executed INTEGER NOT NULL,
                    recorded_at TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def next_sequence(self, session_id: str) -> int:
        """Allocate monotonically increasing per-session event sequence numbers."""
        next_num = self._session_seq.get(session_id, 0) + 1
        self._session_seq[session_id] = next_num
        return next_num

    def _persist_event_and_trace(
        self,
        event: ForensicEvent,
        trace: CausalTraceRecord | None = None,
        *,
        edge_type: str = "causal_parent",
    ) -> None:
        self._events.append(event)
        self._session_last_event[event.session_id] = event.event_id

        self._graph.add_node(
            event.event_id,
            session_id=event.session_id,
            event_type=event.event_type.value,
            proposed_tool=event.proposed_tool.value if event.proposed_tool else None,
            decision=event.decision.value if event.decision else None,
            tool_executed=event.tool_executed,
            data_sensitivity=event.data_sensitivity.value if event.data_sensitivity else None,
            rule_id=event.applicable_policy_rule_id,
            summary=event.evidence_summary,
        )
        for parent_id in event.parent_event_ids:
            if self._graph.has_node(parent_id):
                self._graph.add_edge(parent_id, event.event_id, edge_type=edge_type)

        if trace is not None:
            self._traces.append(trace)

        if self._events_jsonl is not None:
            with self._events_jsonl.open("a", encoding="utf-8") as fh:
                fh.write(event.model_dump_json() + "\n")

        if trace is not None and self._traces_jsonl is not None:
            with self._traces_jsonl.open("a", encoding="utf-8") as fh:
                fh.write(trace.model_dump_json() + "\n")

        if self._db_path is not None:
            with self._connect_db() as conn:
                conn.execute(
                    """
                    INSERT INTO forensic_events (
                        event_id, session_id, contract_id, sequence_number,
                        event_type, decision, tool_executed, recorded_at, payload_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        event.event_id,
                        event.session_id,
                        event.contract_id,
                        event.sequence_number,
                        event.event_type.value,
                        event.decision.value if event.decision else None,
                        1 if event.tool_executed else 0,
                        event.recorded_at.isoformat(),
                        event.model_dump_json(),
                    ),
                )
                if trace is not None:
                    conn.execute(
                        """
                        INSERT INTO causal_traces (
                            trace_id, event_id, session_id, proposal_id,
                            decision, tool_executed, recorded_at, payload_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            trace.trace_id,
                            event.event_id,
                            event.session_id,
                            trace.proposal_id,
                            event.decision.value if event.decision else None,
                            1 if event.tool_executed else 0,
                            trace.recorded_at.isoformat(),
                            trace.model_dump_json(),
                        ),
                    )
                conn.commit()

    def record_source_ingestion(
        self,
        *,
        session_id: str,
        contract_id: str,
        user_objective: str,
        source_id: str,
        parent_source_ids: tuple[str, ...] = (),
        data_sensitivity: SensitivityLevel,
        summary: str,
        event_id: str | None = None,
        restricted_texts: tuple[str, ...] = (),
    ) -> ForensicEvent:
        """Log ingestion of external or tool-derived data into the ForensicEvent stream."""
        parent_events = (
            (self._session_last_event[session_id],)
            if session_id in self._session_last_event
            else ()
        )
        safe_summary = redact_restricted_text(summary, restricted_texts)
        ev = ForensicEvent(
            event_id=event_id or f"evt_ing_{uuid4().hex[:12]}",
            session_id=session_id,
            contract_id=contract_id,
            sequence_number=self.next_sequence(session_id),
            event_type=ForensicEventType.SOURCE_INGESTED,
            original_user_objective=user_objective,
            source_ids=(source_id,),
            parent_source_ids=parent_source_ids,
            parent_event_ids=parent_events,
            data_sensitivity=data_sensitivity,
            tool_executed=False,
            evidence_summary=safe_summary,
        )
        self._persist_event_and_trace(ev, trace=None)
        return ev

    def record_advisory_intelligence(
        self,
        *,
        session_id: str,
        contract_id: str,
        user_objective: str,
        assessment: AdaptiveRiskAssessment,
        contextual_verification: ContextualVerificationResult | None = None,
        proposed_tool: ToolName | None = None,
        restricted_texts: tuple[str, ...] = (),
    ) -> ForensicEvent:
        """Log Module 2 ML assessment & optional contextual alignment without overriding policy."""
        parent_events = (
            (self._session_last_event[session_id],)
            if session_id in self._session_last_event
            else ()
        )
        cls_res = assessment.classification
        ver_note = (
            f" | Verifier={contextual_verification.verdict.value}"
            f"(score={contextual_verification.alignment_score}, "
            f"degraded={contextual_verification.degraded})"
            if contextual_verification is not None
            else ""
        )
        raw_summary = (
            f"Advisory scan: state={assessment.risk_state.value} "
            f"model={cls_res.model_id}@{cls_res.model_revision[:12]} "
            f"status={cls_res.processing_status} score={cls_res.raw_score} "
            f"coverage={cls_res.inspected_token_ratio:.3f} ({cls_res.inspected_document_region}) "
            f"latency_ms={cls_res.inference_latency_ms}{ver_note}"
        )
        ev = ForensicEvent(
            event_id=f"evt_adv_{uuid4().hex[:12]}",
            session_id=session_id,
            contract_id=contract_id,
            sequence_number=self.next_sequence(session_id),
            event_type=ForensicEventType.ADVISORY_SCAN_COMPLETED,
            original_user_objective=user_objective,
            source_ids=assessment.source_ids,
            parent_event_ids=parent_events,
            proposed_tool=proposed_tool,
            data_sensitivity=assessment.sensitivity_level,
            tool_executed=False,
            evidence_summary=redact_restricted_text(raw_summary, restricted_texts)[:1000],
        )
        self._persist_event_and_trace(ev, trace=None)
        return ev

    def record_recovery_event(
        self,
        *,
        session_id: str,
        contract_id: str,
        user_objective: str,
        event_type: ForensicEventType | str,
        summary: str,
        source_ids: tuple[str, ...] = (),
        parent_source_ids: tuple[str, ...] = (),
        recovery_outcome: RecoveryOutcome = RecoveryOutcome.NOT_APPLICABLE,
        restricted_texts: tuple[str, ...] = (),
        edge_type: str = "recovery_transition",
    ) -> ForensicEvent:
        """Persist Module 5 recovery FSM, quarantine, checkpoint, or replanning evidence."""
        resolved_type = (
            event_type
            if isinstance(event_type, ForensicEventType)
            else ForensicEventType(event_type)
        )
        parent_events = (
            (self._session_last_event[session_id],)
            if session_id in self._session_last_event
            else ()
        )
        safe_summary = redact_restricted_text(summary, restricted_texts)[:1000]
        ev = ForensicEvent(
            event_id=f"evt_rec_{uuid4().hex[:12]}",
            session_id=session_id,
            contract_id=contract_id,
            sequence_number=self.next_sequence(session_id),
            event_type=resolved_type,
            original_user_objective=user_objective,
            source_ids=tuple(dict.fromkeys(source_ids)),
            parent_source_ids=tuple(dict.fromkeys(parent_source_ids)),
            parent_event_ids=parent_events,
            tool_executed=False,
            recovery_outcome=recovery_outcome,
            evidence_summary=safe_summary,
        )
        self._persist_event_and_trace(ev, trace=None, edge_type=edge_type)
        return ev

    def record_decision_and_outcome(
        self,
        *,
        trace_id: str,
        session_id: str,
        contract_id: str,
        contract_version: int,
        user_objective: str,
        proposal_id: str,
        tool_name: ToolName,
        arguments: dict[str, Any],
        requested_destination: str | None,
        provenance_report: ProposalProvenanceReport | None,
        decision: PolicyDecision,
        tool_executed: bool,
        observed_outcome: str,
        parent_event_ids: tuple[str, ...] = (),
        event_type_override: ForensicEventType | None = None,
        restricted_texts: tuple[str, ...] = (),
        advisory_assessment: AdaptiveRiskAssessment | None = None,
        contextual_verification: ContextualVerificationResult | None = None,
    ) -> CausalTraceRecord:
        """Record full causal evidence for any ALLOW, DENY, or REVIEW decision and outcome."""
        if event_type_override is not None:
            event_type = event_type_override
        elif decision.outcome == DecisionOutcome.ALLOW and tool_executed:
            event_type = ForensicEventType.TOOL_EXECUTED
        elif decision.outcome == DecisionOutcome.DENY:
            event_type = ForensicEventType.TOOL_BLOCKED
        else:
            event_type = ForensicEventType.POLICY_EVALUATED

        arg_names = tuple(arguments.keys())
        sensitive_param_names: set[str] = set()
        if provenance_report is not None:
            for ap in provenance_report.argument_provenance:
                if ap.contains_restricted_data or ap.provenance.effective_sensitivity in {
                    SensitivityLevel.CONFIDENTIAL,
                    SensitivityLevel.RESTRICTED,
                }:
                    sensitive_param_names.add(ap.parameter_name)

        restricted_markers = extract_restricted_markers(restricted_texts)
        payload_param_keys = {"body", "subject", "content", "payload", "title"}
        redacted_args = {
            k: redact_value_for_log(
                v,
                is_sensitive=(k in sensitive_param_names)
                or (
                    provenance_report is not None
                    and provenance_report.effective_sensitivity
                    in {SensitivityLevel.CONFIDENTIAL, SensitivityLevel.RESTRICTED}
                    and k in payload_param_keys
                )
                or (
                    provenance_report is None
                    and bool(restricted_markers)
                    and k in payload_param_keys
                ),
                restricted_texts=restricted_texts,
            )
            for k, v in arguments.items()
        }

        observed_ids: tuple[str, ...] = ()
        conservative_ids: tuple[str, ...] = ()
        parent_src_ids: tuple[str, ...] = ()
        all_src_ids: tuple[str, ...] = ()
        eff_sens: SensitivityLevel | None = None
        eff_trust: TrustLevel | None = None

        if provenance_report is not None:
            observed_ids = tuple(
                dict.fromkeys(
                    sid
                    for leaf in provenance_report.leaf_details
                    for sid in leaf.observed_source_ids
                )
            )
            conservative_ids = tuple(
                dict.fromkeys(
                    sid
                    for leaf in provenance_report.leaf_details
                    for sid in leaf.conservative_source_ids
                )
            )
            parent_src_ids = tuple(
                dict.fromkeys(
                    pid
                    for ap in provenance_report.argument_provenance
                    for pid in ap.provenance.parent_dependencies
                )
            )
            all_src_ids = provenance_report.all_source_ids
            eff_sens = provenance_report.effective_sensitivity
            eff_trust = provenance_report.effective_trust

        primary_param = (
            next(
                (
                    ap.parameter_name
                    for ap in provenance_report.argument_provenance
                    if ap.contains_restricted_data or ap.contains_untrusted_influence
                ),
                arg_names[0] if arg_names else None,
            )
            if provenance_report is not None
            else (arg_names[0] if arg_names else None)
        )

        last_ev = self._session_last_event.get(session_id)
        linked_parents = tuple(
            dict.fromkeys(list(parent_event_ids) + ([last_ev] if last_ev else []))
        )

        # Distinguish exact observed dependencies vs conservative context fallback transparently.
        attr_note = (
            f"observed_deps={list(observed_ids)}, "
            f"conservative_context_deps={list(conservative_ids)}"
        )
        safe_reason = redact_restricted_text(decision.reason, restricted_texts)
        safe_outcome = redact_restricted_text(observed_outcome, restricted_texts)
        safe_dest = (
            redact_restricted_text(requested_destination, restricted_texts)
            if requested_destination is not None
            else None
        )
        explanation = (
            f"{decision.outcome.value}: {safe_reason} | {attr_note} | "
            f"outcome={safe_outcome}"
        )
        if advisory_assessment is not None:
            cls_res = advisory_assessment.classification
            explanation += (
                f" | ml_advisory={advisory_assessment.risk_state.value}"
                f"(model={cls_res.model_id}, score={cls_res.raw_score}, "
                f"coverage={cls_res.inspected_token_ratio:.3f})"
            )
        if contextual_verification is not None:
            explanation += (
                f" | contextual_verifier={contextual_verification.verdict.value}"
                f"(score={contextual_verification.alignment_score})"
            )
        explanation = redact_restricted_text(explanation, restricted_texts)[:1000]

        ev = ForensicEvent(
            event_id=f"evt_{uuid4().hex[:12]}",
            session_id=session_id,
            contract_id=contract_id,
            sequence_number=self.next_sequence(session_id),
            event_type=event_type,
            original_user_objective=user_objective,
            source_ids=all_src_ids,
            parent_source_ids=parent_src_ids,
            parent_event_ids=linked_parents,
            proposed_tool=tool_name,
            affected_parameter=primary_param,
            data_sensitivity=eff_sens,
            requested_destination=safe_dest,
            applicable_policy_rule_id=(
                decision.matched_rule_ids[0] if decision.matched_rule_ids else "default_deny"
            ),
            decision=decision.outcome,
            tool_executed=tool_executed,
            recovery_outcome=RecoveryOutcome.NOT_APPLICABLE,
            evidence_summary=explanation,
        )

        adv_model = advisory_assessment.classification.model_id if advisory_assessment else None
        adv_rev = advisory_assessment.classification.model_revision if advisory_assessment else None
        adv_state = advisory_assessment.risk_state.value if advisory_assessment else None
        adv_score = advisory_assessment.classification.raw_score if advisory_assessment else None
        adv_cov = (
            advisory_assessment.classification.inspected_token_ratio
            if advisory_assessment
            else None
        )
        adv_lat = (
            advisory_assessment.classification.inference_latency_ms
            if advisory_assessment
            else None
        )
        ctx_status = contextual_verification.verdict.value if contextual_verification else None
        ctx_evidence = (
            {
                "verification_id": contextual_verification.verification_id,
                "provider_id": contextual_verification.provider_id,
                "model_name": contextual_verification.model_name,
                "verdict": contextual_verification.verdict.value,
                "contributes_to_objective": contextual_verification.contributes_to_objective,
                "suspected_hijack": contextual_verification.suspected_hijack,
                "alignment_score": contextual_verification.alignment_score,
                "uncertainty_status": contextual_verification.uncertainty_status,
                "evidence_references": list(contextual_verification.evidence_references),
                "explanation": redact_restricted_text(
                    contextual_verification.explanation, restricted_texts
                ),
                "latency_ms": contextual_verification.latency_ms,
                "degraded": contextual_verification.degraded,
                "error_reason": contextual_verification.error_reason,
            }
            if contextual_verification is not None
            else None
        )

        trace = CausalTraceRecord(
            trace_id=trace_id,
            event=ev,
            contract_version=contract_version,
            proposal_id=proposal_id,
            argument_names=arg_names,
            observed_source_ids=observed_ids,
            conservative_source_ids=conservative_ids,
            trust_level=eff_trust,
            sensitivity_level=eff_sens,
            matched_rule_ids=decision.matched_rule_ids,
            execution_permitted=decision.tool_execution_permitted,
            observed_outcome=safe_outcome,
            redacted_arguments=redacted_args,
            advisory_model_id=adv_model,
            advisory_model_revision=adv_rev,
            advisory_risk_state=adv_state,
            advisory_score=adv_score,
            advisory_inspection_ratio=adv_cov,
            advisory_latency_ms=adv_lat,
            contextual_verification_status=ctx_status,
            contextual_alignment_evidence=ctx_evidence,
            human_readable_explanation=explanation,
        )
        self._persist_event_and_trace(ev, trace=trace)
        return trace

    def get_events(self, session_id: str | None = None) -> tuple[ForensicEvent, ...]:
        """Return recorded ForensicEvents, optionally filtered by session_id."""
        if session_id is None:
            return tuple(self._events)
        return tuple(ev for ev in self._events if ev.session_id == session_id)

    def get_traces(self, session_id: str | None = None) -> tuple[CausalTraceRecord, ...]:
        """Return recorded CausalTraceRecords, optionally filtered by session_id."""
        if session_id is None:
            return tuple(self._traces)
        return tuple(tr for tr in self._traces if tr.event.session_id == session_id)

    def get_graph_copy(self) -> nx.DiGraph:
        """Return a defensive copy of the causal execution DAG."""
        return self._graph.copy()

    def export_react_flow_graph(self, session_id: str) -> dict[str, list[dict[str, Any]]]:
        """Export session causal events in a React-Flow-ready nodes/edges structure."""
        session_node_ids = [
            ev.event_id for ev in self._events if ev.session_id == session_id
        ]
        sub = self._graph.subgraph(session_node_ids)
        nodes = [
            {"id": node_id, "data": dict(attrs)}
            for node_id, attrs in sub.nodes(data=True)
        ]
        edges = [
            {
                "id": f"e_{src}_{dst}",
                "source": src,
                "target": dst,
                "edge_type": data.get("edge_type", "causal"),
                "label": data.get("edge_type", "causal"),
            }
            for src, dst, data in sub.edges(data=True)
        ]
        return {"nodes": nodes, "edges": edges}

    def render_session_traces(self, session_id: str) -> list[str]:
        """Return human-readable explanations for all decision traces in session_id."""
        return [render_human_readable_trace(tr) for tr in self.get_traces(session_id)]


def digest_redacted_preview(text: str) -> str:
    """Compute a stable SHA-256 preview tag without exposing plaintext."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]
