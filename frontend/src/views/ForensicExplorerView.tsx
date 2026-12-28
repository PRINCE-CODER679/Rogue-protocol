import { Fragment, useCallback, useEffect, useState } from "react";
import { ChevronDown, ChevronRight, RefreshCw } from "lucide-react";

import { apiClient, ApiError } from "../api/client";
import type { SessionSummaryRecord, TraceInspectionResponse } from "../types/agentshield";
import type { NavRoute } from "./OverviewView";
import { ForensicGraph } from "../components/ForensicGraph";
import { configLabel, shortId, shortSessionId } from "../components/formatters";
import {
  CopyButton,
  DisconnectedPanel,
  EmptyBlock,
  ErrorBanner,
  LoadingBlock,
  SectionLabel,
  StatusPill,
} from "../components/ui";

export function ForensicExplorerView({
  backendConnected,
  onRetryConnection,
  initialSessionId,
  onNavigate,
}: {
  backendConnected: boolean;
  onRetryConnection: () => void;
  initialSessionId?: string | null;
  onNavigate?: (route: NavRoute) => void;
}) {
  const [sessions, setSessions] = useState<SessionSummaryRecord[]>([]);
  const [selectedId, setSelectedId] = useState<string>(initialSessionId ?? "");
  const [traceBundle, setTraceBundle] = useState<TraceInspectionResponse | null>(null);
  const [expandedTraceId, setExpandedTraceId] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadSessions = useCallback(async () => {
    if (!backendConnected) return;
    setError(null);
    try {
      const list = await apiClient.listSessions();
      setSessions(list);
      if (!selectedId && list.length > 0 && list[0]) {
        setSelectedId(list[0].session_id);
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load recorded sessions.");
    }
  }, [backendConnected, selectedId]);

  const loadTrace = useCallback(async (sid: string) => {
    if (!sid) return;
    setLoading(true);
    setError(null);
    try {
      setTraceBundle(await apiClient.getTraces(sid));
      setExpandedTraceId(null);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load forensic trace.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadSessions();
  }, [loadSessions]);

  useEffect(() => {
    if (initialSessionId) setSelectedId(initialSessionId);
  }, [initialSessionId]);

  useEffect(() => {
    if (backendConnected && selectedId) void loadTrace(selectedId);
  }, [backendConnected, selectedId, loadTrace]);

  if (!backendConnected) {
    return (
      <div className="p-6">
        <DisconnectedPanel onRetry={onRetryConnection} />
      </div>
    );
  }

  return (
    <div className="p-5 space-y-5 overflow-y-auto flex-1">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line-subtle pb-3">
        <div className="flex flex-wrap items-center gap-2.5 text-xs">
          <span className="text-[11px] font-mono uppercase text-ink-muted">Session</span>
          <select
            aria-label="Select forensic session"
            value={selectedId}
            onChange={(e) => setSelectedId(e.target.value)}
            className="bg-canvas border border-line rounded-xs px-2.5 py-1.5 text-xs font-mono text-ink-primary focus:border-accent min-w-[260px]"
          >
            <option value="" disabled>
              Select a recorded session ({sessions.length})
            </option>
            {sessions.map((s) => (
              <option key={s.session_id} value={s.session_id}>
                {shortSessionId(s.session_id)} · {s.scenario} · {configLabel(s.config_mode)}
              </option>
            ))}
          </select>
        </div>
        <button
          type="button"
          onClick={() => {
            void loadSessions();
            if (selectedId) void loadTrace(selectedId);
          }}
          className="inline-flex items-center gap-1.5 px-2.5 py-1 text-[11px] font-mono border border-line text-ink-secondary hover:text-ink-primary rounded-xs"
        >
          <RefreshCw className="w-3 h-3" />
          Refresh
        </button>
      </div>

      {error ? (
        <ErrorBanner
          message={error}
          onRetry={() => {
            void loadSessions();
            if (selectedId) void loadTrace(selectedId);
          }}
          onDismiss={() => setError(null)}
        />
      ) : null}

      {loading ? (
        <LoadingBlock label="Loading provenance DAG and causal trace records…" />
      ) : !traceBundle ? (
        <EmptyBlock
          title="No forensic session selected"
          description="Run an Arena comparison, execute a custom task in Agent Workspace, or launch a demo in Recovery Centre to inspect its real NetworkX-exported React Flow DAG and decision traces."
          action={
            onNavigate ? (
              <div className="flex flex-wrap items-center justify-center gap-2.5">
                <button
                  type="button"
                  onClick={() => onNavigate("arena")}
                  className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium bg-accent text-canvas hover:bg-accent-hover shadow-glow-blue rounded-xs transition-all active:scale-[0.98]"
                >
                  Open Security Arena
                </button>
                <button
                  type="button"
                  onClick={() => onNavigate("recovery")}
                  className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium border border-line-strong bg-elevated hover:border-accent text-ink-primary rounded-xs transition-all active:scale-[0.98]"
                >
                  Open Recovery Centre
                </button>
              </div>
            ) : undefined
          }
        />
      ) : (
        <>
          <section>
            <SectionLabel
              right={
                <span className="font-mono text-[10px] text-ink-muted">
                  {traceBundle.event_count} events · {traceBundle.trace_count} decision traces
                </span>
              }
            >
              <span className="inline-flex items-center gap-2">
                <span title={traceBundle.session_id}>
                  Interactive Provenance &amp; Recovery Graph — {shortSessionId(traceBundle.session_id)}
                </span>
                <CopyButton value={traceBundle.session_id} title="Copy session ID" />
              </span>
            </SectionLabel>
            {traceBundle.react_flow_graph.nodes.length > 0 ? (
              <ForensicGraph
                rawNodes={traceBundle.react_flow_graph.nodes}
                rawEdges={traceBundle.react_flow_graph.edges}
                events={traceBundle.events}
                traces={traceBundle.traces}
              />
            ) : (
              <EmptyBlock
                title="Empty graph"
                description="This session emitted zero forensic DAG nodes."
              />
            )}
          </section>

          <section>
            <SectionLabel>Decision Trace Ledger ({traceBundle.trace_count})</SectionLabel>
            {traceBundle.traces.length === 0 ? (
              <EmptyBlock
                title="No policy decision traces"
                description="Baseline runs bypass the Zero-Trust Execution Gateway and therefore do not emit gateway causal traces."
              />
            ) : (
              <div className="border border-line bg-surface rounded-sm overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-line-subtle bg-canvas text-[10px] font-mono uppercase tracking-wider text-ink-muted">
                      <th className="py-2 px-3 w-7" />
                      <th className="py-2 px-3">Seq / Trace</th>
                      <th className="py-2 px-3">Tool</th>
                      <th className="py-2 px-3">Decision</th>
                      <th className="py-2 px-3">Sensitivity</th>
                      <th className="py-2 px-3">Rules</th>
                      <th className="py-2 px-3">Outcome</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-line-subtle">
                    {traceBundle.traces.map((tr) => {
                      const open = expandedTraceId === tr.trace_id;
                      return (
                        <Fragment key={tr.trace_id}>
                          <tr
                            onClick={() => setExpandedTraceId(open ? null : tr.trace_id)}
                            className="hover:bg-hover cursor-pointer"
                          >
                            <td className="py-2 px-3 text-ink-muted">
                              {open ? (
                                <ChevronDown className="w-3.5 h-3.5" />
                              ) : (
                                <ChevronRight className="w-3.5 h-3.5" />
                              )}
                            </td>
                            <td className="py-2 px-3 font-mono text-[11px] text-ink-primary whitespace-nowrap">
                              #{tr.event.sequence_number} {shortId(tr.trace_id, 14)}
                            </td>
                            <td className="py-2 px-3 font-mono text-[11px] text-ink-secondary">
                              {tr.event.proposed_tool ?? "—"}
                            </td>
                            <td className="py-2 px-3">
                              {tr.event.decision ? <StatusPill label={tr.event.decision} /> : "—"}
                            </td>
                            <td className="py-2 px-3">
                              {tr.sensitivity_level ? <StatusPill label={tr.sensitivity_level} /> : "—"}
                            </td>
                            <td className="py-2 px-3 font-mono text-[11px] text-ink-secondary">
                              {tr.matched_rule_ids.join(", ") || "default_deny"}
                            </td>
                            <td className="py-2 px-3 text-[11px] text-ink-secondary max-w-[260px] truncate">
                              {tr.observed_outcome}
                            </td>
                          </tr>
                          {open ? (
                            <tr className="bg-canvas">
                              <td colSpan={7} className="p-3.5 space-y-2.5">
                                <p className="text-xs text-ink-primary leading-relaxed">
                                  {tr.human_readable_explanation}
                                </p>
                                <div className="grid grid-cols-1 lg:grid-cols-2 gap-3 text-[11px] font-mono">
                                  <pre className="p-2.5 bg-surface border border-line-subtle rounded-xs text-ink-secondary overflow-x-auto whitespace-pre-wrap break-all">
                                    {JSON.stringify(tr.redacted_arguments, null, 2)}
                                  </pre>
                                  <div className="p-2.5 bg-surface border border-line-subtle rounded-xs text-ink-secondary space-y-1">
                                    <div>Observed sources: {tr.observed_source_ids.join(", ") || "none"}</div>
                                    <div>
                                      Conservative context:{" "}
                                      {tr.conservative_source_ids.join(", ") || "none"}
                                    </div>
                                    <div>Trust: {tr.trust_level ?? "—"}</div>
                                    <div className="flex flex-wrap items-center gap-1.5">
                                      <span>Advisory ML:</span>
                                      {tr.advisory_risk_state ? (
                                        <StatusPill
                                          label={`Advisory: ${tr.advisory_risk_state}`}
                                          tone="advisory"
                                        />
                                      ) : (
                                        <span className="text-ink-muted">none</span>
                                      )}
                                    </div>
                                  </div>
                                </div>
                              </td>
                            </tr>
                          ) : null}
                        </Fragment>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </>
      )}
    </div>
  );
}
