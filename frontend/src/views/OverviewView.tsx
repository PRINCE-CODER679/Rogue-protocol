import { useCallback, useEffect, useState } from "react";
import { ArrowUpRight } from "lucide-react";

import { apiClient, ApiError } from "../api/client";
import type {
  BenchmarkEvidenceResponse,
  EdaEvidenceResponse,
  SessionSummaryRecord,
  SystemStatusResponse,
} from "../types/agentshield";
import { fmtMs, fmtNum, shortId } from "../components/formatters";
import {
  DisconnectedPanel,
  EmptyBlock,
  ErrorBanner,
  LoadingBlock,
  OriginBadge,
  SectionLabel,
  StatusPill,
} from "../components/ui";

export type NavRoute =
  | "overview"
  | "workspace"
  | "arena"
  | "contracts"
  | "threat"
  | "policies"
  | "forensics"
  | "recovery"
  | "evaluation"
  | "docs";

export function OverviewView({
  backendConnected,
  onRetryConnection,
  onNavigate,
  onInspectSession,
}: {
  backendConnected: boolean;
  onRetryConnection: () => void;
  onNavigate: (route: NavRoute) => void;
  onInspectSession: (sessionId: string, target: "forensics" | "recovery") => void;
}) {
  const [status, setStatus] = useState<SystemStatusResponse | null>(null);
  const [sessions, setSessions] = useState<SessionSummaryRecord[]>([]);
  const [benchmarks, setBenchmarks] = useState<BenchmarkEvidenceResponse | null>(null);
  const [eda, setEda] = useState<EdaEvidenceResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadOverview = useCallback(async () => {
    if (!backendConnected) return;
    setLoading(true);
    setError(null);
    try {
      const [sys, sess, bench, edaResp] = await Promise.all([
        apiClient.getSystemStatus(),
        apiClient.listSessions(),
        apiClient.getBenchmarks(),
        apiClient.getEda(),
      ]);
      setStatus(sys);
      setSessions(sess);
      setBenchmarks(bench);
      setEda(edaResp);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load system overview.");
    } finally {
      setLoading(false);
    }
  }, [backendConnected]);

  useEffect(() => {
    void loadOverview();
  }, [loadOverview]);

  if (!backendConnected) {
    return (
      <div className="p-6">
        <DisconnectedPanel onRetry={onRetryConnection} />
      </div>
    );
  }

  if (loading) {
    return (
      <div className="p-5">
        <LoadingBlock label="Reading live backend status and execution history…" />
      </div>
    );
  }

  const caps = status?.capabilities;
  const winner = benchmarks?.comparison?.frozen_routing_config.selected_runtime_winner;
  const retainedRecords = eda?.summary?.retained_processed_records ?? null;
  const verifiedModelsCount =
    benchmarks?.model_acquisition?.filter((m) => m.status === "downloaded").length ??
    caps?.models_downloaded_count ??
    null;

  return (
    <div className="p-5 space-y-6 overflow-y-auto flex-1">
      {error ? <ErrorBanner message={error} onRetry={() => void loadOverview()} /> : null}

      {/* Top Operational Posture */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-3">
        <div className="p-4 bg-surface border border-line border-t-2 border-t-status-allow rounded-sm shadow-panel hover:border-line-strong transition-colors">
          <p className="text-[10px] font-mono uppercase tracking-wider text-ink-muted">
            Control Plane
          </p>
          <div className="mt-2 flex items-center gap-2">
            <StatusPill label={status?.status === "ok" ? "OPERATIONAL" : "UNKNOWN"} tone="allow" />
            <span className="font-mono text-[11px] text-ink-secondary tabular-nums">
              API v{status?.api_version ?? "—"}
            </span>
          </div>
          <p className="mt-2.5 font-mono text-[11px] text-ink-muted">
            {status?.policy_rule_count ?? 0} YAML rules · Default{" "}
            {status?.default_contract ?? "—"}
          </p>
        </div>

        <div className="p-4 bg-surface border border-line border-t-2 border-t-accent rounded-sm shadow-panel hover:border-line-strong transition-colors">
          <p className="text-[10px] font-mono uppercase tracking-wider text-ink-muted">
            LLM Provider Configuration
          </p>
          <div className="mt-2 flex items-center gap-2">
            <StatusPill
              label={caps?.live_llm_configured ? "ENV CONFIGURED" : "OFFLINE ONLY"}
              tone={caps?.live_llm_configured ? "allow" : "neutral"}
            />
          </div>
          <p className="mt-2.5 font-mono text-[11px] text-ink-muted truncate">
            {caps?.llm_model_hint ?? "No hosted model in .env"} · keys server-side only
          </p>
        </div>

        <div className="p-4 bg-surface border border-line border-t-2 border-t-status-recovery rounded-sm shadow-panel hover:border-line-strong transition-colors">
          <p className="text-[10px] font-mono uppercase tracking-wider text-ink-muted">
            ML Screening Stack
          </p>
          <p className="mt-2 font-mono text-sm font-medium text-ink-primary truncate">
            {winner?.config_id ?? "ML-4_Adaptive_2Model"}
          </p>
          <p className="mt-2 font-mono text-[11px] text-ink-muted tabular-nums">
            {caps?.models_downloaded_count ?? 0}/3 weights local · RAM{" "}
            {caps?.ram_available_gb !== null && caps?.ram_available_gb !== undefined
              ? `${caps.ram_available_gb} GB free`
              : "—"}
          </p>
        </div>

        <div className="p-4 bg-surface border border-line border-t-2 border-t-status-review rounded-sm shadow-panel hover:border-line-strong transition-colors">
          <p className="text-[10px] font-mono uppercase tracking-wider text-ink-muted">
            Evaluation Governance
          </p>
          <div className="mt-2 flex items-center gap-2">
            <StatusPill
              label={`${status?.fixtures_pending_count ?? 0} PENDING`}
              tone="neutral"
            />
            <span className="font-mono text-[11px] text-ink-muted tabular-nums">
              {status?.fixtures_approved_count ?? 0} approved
            </span>
          </div>
          <p className="mt-2.5 font-mono text-[11px] text-ink-muted">
            ASR / UUA await organizer-approved fixtures
          </p>
        </div>
      </div>

      {/* Primary Workflows */}
      <section>
        <SectionLabel>Primary Workflows</SectionLabel>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          {[
            {
              title: "Agent Workspace",
              desc: "Enter a custom natural-language task, select authorized sandbox resources, approve an immutable Intent Contract, execute, and inspect real report artifacts.",
              route: "workspace" as NavRoute,
              cta: "Open Workspace",
            },
            {
              title: "Security Arena",
              desc: "Run identical scenarios side-by-side across Baseline A, Detection B, Deterministic C-core, Adaptive C, and Self-Recovering D to compare enforcement.",
              route: "arena" as NavRoute,
              cta: "Open Arena",
            },
            {
              title: "Forensic Explorer",
              desc: "Inspect layered provenance DAGs, typed recovery edges, redacted argument digests, and policy rule rationales for any recorded session.",
              route: "forensics" as NavRoute,
              cta: "Inspect Traces",
            },
          ].map((item) => (
            <div
              key={item.route}
              className="p-4 bg-surface border border-line rounded-sm shadow-panel hover:border-accent-line hover:bg-elevated/60 hover:-translate-y-[1px] transition-all flex flex-col justify-between gap-4"
            >
              <div>
                <h3 className="text-[13px] font-medium text-ink-primary">{item.title}</h3>
                <p className="text-xs text-ink-secondary leading-relaxed mt-1.5">{item.desc}</p>
              </div>
              <button
                type="button"
                onClick={() => onNavigate(item.route)}
                className="inline-flex items-center gap-1.5 text-xs font-mono text-accent hover:text-accent-hover self-start transition-colors active:scale-[0.98]"
              >
                {item.cta}
                <ArrowUpRight className="w-3.5 h-3.5" />
              </button>
            </div>
          ))}
        </div>
      </section>

      {/* Guided 4-Min Demo Flow — Stepped Mission Bar */}
      <section>
        <SectionLabel right={<span className="font-mono text-[10px] text-ink-muted">DEMONSTRATION_SCRIPT.md</span>}>
          Guided 4-Min Demo Flow
        </SectionLabel>
        <div className="p-3.5 border border-line bg-surface rounded-sm shadow-panel">
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2.5">
            {[
              { step: "01", label: "System Status", hint: "0:00", route: "overview" as NavRoute },
              { step: "02", label: "Agent Workspace", hint: "0:25", route: "workspace" as NavRoute },
              { step: "03", label: "Security Arena", hint: "1:15", route: "arena" as NavRoute },
              { step: "04", label: "Recovery & DAG", hint: "2:15", route: "recovery" as NavRoute },
              { step: "05", label: "ML & Eval Lab", hint: "3:05", route: "evaluation" as NavRoute },
              { step: "06", label: "Docs & Close", hint: "3:45", route: "docs" as NavRoute },
            ].map((s, idx) => (
              <button
                key={s.step}
                type="button"
                onClick={() => onNavigate(s.route)}
                className="group relative flex items-center gap-2.5 px-2.5 py-2 border border-line bg-canvas/80 hover:border-accent hover:bg-elevated hover:shadow-glow-blue/50 rounded-xs text-left transition-all active:scale-[0.98]"
              >
                <span className="w-6 h-6 rounded-full border border-accent-line bg-accent-bg text-accent font-mono text-[10px] font-medium flex items-center justify-center shrink-0 group-hover:bg-accent group-hover:text-canvas transition-colors">
                  {s.step}
                </span>
                <span className="min-w-0 flex-1">
                  <span className="block text-[11px] font-medium text-ink-primary truncate">{s.label}</span>
                  <span className="block font-mono text-[9px] text-ink-muted tabular-nums">{s.hint}</span>
                </span>
                <ArrowUpRight className="w-3 h-3 text-ink-muted group-hover:text-accent shrink-0 transition-colors" />
                {idx < 5 ? (
                  <span
                    aria-hidden="true"
                    className="hidden lg:block absolute -right-[7px] top-1/2 -translate-y-1/2 w-[5px] h-[1px] bg-line-strong z-10"
                  />
                ) : null}
              </button>
            ))}
          </div>
        </div>
      </section>

      {/* Recent Executions */}
      <section>
        <SectionLabel
          right={
            <span className="font-mono text-[10px] text-ink-muted tabular-nums">
              {sessions.length} session(s) in current API process
            </span>
          }
        >
          Recent Execution History
        </SectionLabel>

        {sessions.length === 0 ? (
          <EmptyBlock
            title="No executions recorded yet"
            description="Draft and run a custom task inside Agent Workspace or launch a side-by-side comparison inside Security Arena to populate live runtime history."
            action={
              <button
                type="button"
                onClick={() => onNavigate("workspace")}
                className="px-3 py-1.5 text-xs font-medium bg-accent text-canvas rounded-xs hover:opacity-90"
              >
                Start in Agent Workspace
              </button>
            }
          />
        ) : (
          <div className="border border-line bg-surface rounded-sm overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-line-subtle bg-canvas text-[10px] font-mono uppercase tracking-wider text-ink-muted">
                  <th className="py-2 px-3">Session</th>
                  <th className="py-2 px-3">Origin</th>
                  <th className="py-2 px-3">Scenario</th>
                  <th className="py-2 px-3">Config</th>
                  <th className="py-2 px-3">Outcome</th>
                  <th className="py-2 px-3 text-right">Exec / Blk</th>
                  <th className="py-2 px-3 text-right">Latency</th>
                  <th className="py-2 px-3 text-right">Inspect</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line-subtle font-mono text-[11px] tabular-nums">
                {sessions.slice(0, 10).map((s) => (
                  <tr key={s.session_id} className="hover:bg-hover">
                    <td className="py-2 px-3 text-ink-primary">{shortId(s.session_id, 18)}</td>
                    <td className="py-2 px-3">
                      <OriginBadge origin={s.run_origin} />
                    </td>
                    <td className="py-2 px-3 text-ink-secondary">{s.scenario}</td>
                    <td className="py-2 px-3 text-ink-secondary">{s.config_mode}</td>
                    <td className="py-2 px-3">
                      <StatusPill label={s.termination_reason} />
                    </td>
                    <td className="py-2 px-3 text-right text-ink-secondary">
                      {s.executed_tool_count} / {s.blocked_tool_count}
                    </td>
                    <td className="py-2 px-3 text-right text-ink-muted">
                      {fmtMs(s.total_latency_ms)}
                    </td>
                    <td className="py-2 px-3 text-right whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => onInspectSession(s.session_id, "forensics")}
                        className="text-accent hover:text-ink-primary mr-2.5"
                      >
                        Graph
                      </button>
                      {s.final_fsm_state ? (
                        <button
                          type="button"
                          onClick={() => onInspectSession(s.session_id, "recovery")}
                          className="text-ink-secondary hover:text-ink-primary"
                        >
                          FSM
                        </button>
                      ) : null}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Hardware-Aware Note */}
      {caps && (caps.ram_available_gb ?? 2) < 1.5 ? (
        <div className="px-3.5 py-2.5 border border-status-review-line bg-status-review-bg rounded-sm text-xs text-ink-secondary">
          <span className="font-mono text-[10px] uppercase text-status-review mr-2">
            Host Memory Notice
          </span>
          Current free RAM is{" "}
          <strong className="text-ink-primary font-mono">{caps.ram_available_gb} GB</strong> (
          {caps.ram_used_pct}% used). The local dev API keeps live PyTorch ML workers unloaded by
          default to prevent OOM stalls; saved genuine Phase 6 classifier benchmarks are available
          verbatim in <strong className="text-ink-primary">Threat Intelligence</strong>.
        </div>
      ) : null}

      <p className="text-[11px] font-mono text-ink-muted">
        Empirical evidence summary: {fmtNum(retainedRecords)} preprocessed records ·{" "}
        {verifiedModelsCount !== null ? verifiedModelsCount : "—"} verified local classifiers · zero
        secrets exposed to frontend.
      </p>
    </div>
  );
}
