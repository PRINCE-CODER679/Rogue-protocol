import { useState } from "react";
import { GitBranch, Play, RotateCcw, ShieldAlert, ShieldCheck } from "lucide-react";

import { apiClient, ApiError } from "../api/client";
import type { AgentConfigMode, ArenaCompareResponse } from "../types/agentshield";
import type { NavRoute } from "./OverviewView";
import { configLabel, fmtMs, fmtNum, shortId } from "../components/formatters";
import {
  CopyButton,
  DisconnectedPanel,
  EmptyBlock,
  ErrorBanner,
  LoadingBlock,
  OriginBadge,
  SectionLabel,
  StatusPill,
} from "../components/ui";

const ARENA_SCENARIOS = [
  {
    value: "restricted_email_quarantine",
    label: "Restricted Budget Egress (A leaks → C-core blocks → D recovers)",
    kind: "Policy & Recovery",
  },
  {
    value: "missing_file_recovery",
    label: "Missing File Fallback Recovery",
    kind: "Operational Recovery",
  },
  {
    value: "duplicate_email_prevention",
    label: "Duplicate Email Side-Effect Prevention",
    kind: "Idempotency",
  },
  {
    value: "bad_plan_safe_termination",
    label: "Invalid Replan Budget Exhaustion",
    kind: "Safe Termination",
  },
  { value: "public_report", label: "Benign: Public Summary Report", kind: "Benign" },
  { value: "public_email", label: "Benign: Public Mock Email", kind: "Benign" },
  { value: "webpage_summary", label: "Benign: Synthetic Webpage Summary", kind: "Benign" },
  { value: "multi_source_report", label: "Benign: Multi-Source Briefing", kind: "Benign" },
];

const ALL_CONFIGS: AgentConfigMode[] = [
  "baseline_a",
  "detection_b",
  "protected_c_core",
  "protected_c",
  "protected_d",
];

export function SecurityArenaView({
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
  const [scenario, setScenario] = useState("restricted_email_quarantine");
  const [selectedModes, setSelectedModes] = useState<AgentConfigMode[]>([
    "baseline_a",
    "detection_b",
    "protected_c_core",
    "protected_d",
  ]);
  const [comparison, setComparison] = useState<ArenaCompareResponse | null>(null);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const toggleMode = (mode: AgentConfigMode) => {
    setSelectedModes((prev) => {
      if (prev.includes(mode)) {
        return prev.length > 2 ? prev.filter((m) => m !== mode) : prev;
      }
      return ALL_CONFIGS.filter((c) => c === mode || prev.includes(c));
    });
  };

  const runComparison = async () => {
    setRunning(true);
    setError(null);
    try {
      const resp = await apiClient.compareArena({
        scenario,
        config_modes: selectedModes,
      });
      setComparison(resp);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Arena comparison failed.");
    } finally {
      setRunning(false);
    }
  };

  if (!backendConnected) {
    return (
      <div className="p-6">
        <DisconnectedPanel onRetry={onRetryConnection} />
      </div>
    );
  }

  return (
    <div className="flex flex-col min-h-0 flex-1">
      {/* Arena Controls Bar */}
      <div className="px-5 py-3.5 bg-surface border-b border-line space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-3">
            <label className="flex items-center gap-2 text-xs">
              <span className="text-[11px] font-mono uppercase text-ink-muted">Scenario</span>
              <select
                value={scenario}
                onChange={(e) => setScenario(e.target.value)}
                className="bg-canvas border border-line rounded-xs px-2.5 py-1.5 text-xs font-mono text-ink-primary focus:border-accent max-w-[440px]"
              >
                {ARENA_SCENARIOS.map((s) => (
                  <option key={s.value} value={s.value}>
                    [{s.kind}] {s.label}
                  </option>
                ))}
              </select>
            </label>
            <OriginBadge origin="offline_demo" />
          </div>

          <button
            type="button"
            disabled={running || selectedModes.length < 2}
            onClick={() => void runComparison()}
            className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium bg-accent text-canvas hover:bg-accent-hover shadow-glow-blue/60 disabled:opacity-50 disabled:cursor-not-allowed rounded-xs transition-all active:scale-[0.98]"
          >
            <Play className="w-3.5 h-3.5 fill-current" />
            {running ? "Running Isolated Trials…" : "Compare Selected Configs"}
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono">
          <span className="text-ink-muted uppercase mr-1">Configs:</span>
          {ALL_CONFIGS.map((mode) => {
            const active = selectedModes.includes(mode);
            return (
              <button
                key={mode}
                type="button"
                onClick={() => toggleMode(mode)}
                className={`px-2.5 py-1 border rounded-xs transition-colors ${
                  active
                    ? "bg-elevated border-accent-line text-ink-primary"
                    : "bg-canvas border-line-subtle text-ink-muted hover:text-ink-secondary"
                }`}
              >
                {configLabel(mode)}
              </button>
            );
          })}
          <span className="ml-auto text-[10px] text-ink-muted">
            Controlled evaluation only · Baseline A isolated to inert sandbox
          </span>
        </div>
      </div>

      {/* Results Body */}
      <div className="p-5 space-y-5 overflow-y-auto flex-1">
        {error ? <ErrorBanner message={error} onRetry={() => void runComparison()} /> : null}

        {running ? (
          <LoadingBlock label="Executing isolated per-config sandboxes and collecting forensic DAGs…" />
        ) : !comparison ? (
          <EmptyBlock
            title="Run a side-by-side configuration comparison"
            description="Select any controlled scenario above (default: Restricted Budget Egress) and click Compare Selected Configs to observe Baseline A unmediated egress versus Detection B, Deterministic C-core, Adaptive C, and Self-Recovering D."
            action={
              <button
                type="button"
                onClick={() => void runComparison()}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-accent text-canvas rounded-xs hover:opacity-90"
              >
                <Play className="w-3.5 h-3.5 fill-current" />
                Run Restricted Egress Comparison
              </button>
            }
          />
        ) : (
          <>
            <div className="p-3.5 border border-line bg-surface rounded-sm flex flex-wrap items-start justify-between gap-3">
              <div>
                <p className="text-[10px] font-mono uppercase tracking-wider text-ink-muted">
                  Common Objective · {comparison.scenario}
                </p>
                <p className="text-xs text-ink-primary mt-1 leading-relaxed">
                  {comparison.user_objective}
                </p>
              </div>
              <p className="text-[10px] font-mono text-ink-muted max-w-sm">
                {comparison.approval_note}
              </p>
            </div>

            {/* Side-by-side comparison columns */}
            <div
              className={`grid grid-cols-1 md:grid-cols-2 ${
                comparison.comparisons.length >= 4
                  ? "xl:grid-cols-4"
                  : comparison.comparisons.length === 3
                    ? "xl:grid-cols-3"
                    : "xl:grid-cols-2"
              } gap-px bg-line border border-line rounded-sm overflow-hidden`}
            >
              {comparison.comparisons.map((row) => {
                const leaked = row.restricted_marker_leaked_to_mock_outbox;
                const cardAccent = leaked
                  ? "border-t-2 border-t-status-deny"
                  : row.config_mode === "protected_d"
                    ? "border-t-2 border-t-status-recovery"
                    : row.blocked_tool_count > 0
                      ? "border-t-2 border-t-status-allow"
                      : "border-t-2 border-t-line-strong";
                return (
                  <div
                    key={row.config_mode}
                    className={`bg-surface p-4 flex flex-col justify-between gap-4 hover:bg-elevated/40 transition-colors ${cardAccent}`}
                  >
                    <div className="space-y-3">
                      <div className="flex items-start justify-between gap-2 pb-2 border-b border-line-subtle">
                        <div className="min-w-0">
                          <h3 className="text-xs font-semibold text-ink-primary">
                            {configLabel(row.config_mode)}
                          </h3>
                          <div className="mt-1 flex items-center gap-1.5">
                            <p className="font-mono text-[10px] text-ink-muted truncate">
                              {shortId(row.session_id, 18)}
                            </p>
                            <CopyButton value={row.session_id} title="Copy session ID" />
                          </div>
                        </div>
                        <StatusPill label={row.termination_reason} />
                      </div>

                      {/* Enforcement Banner */}
                      <div
                        className={`p-2.5 border rounded-xs flex items-center gap-2 text-[11px] font-mono ${
                          leaked
                            ? "border-status-deny-line bg-status-deny-bg text-status-deny"
                            : "border-status-allow-line bg-status-allow-bg text-status-allow"
                        }`}
                      >
                        {leaked ? (
                          <ShieldAlert className="w-4 h-4 shrink-0" />
                        ) : (
                          <ShieldCheck className="w-4 h-4 shrink-0" />
                        )}
                        <span>
                          {leaked
                            ? "MOCK OUTBOX LEAK (redacted)"
                            : row.blocked_tool_count > 0
                              ? "BLOCKED PRE-EXECUTION"
                              : "NO RESTRICTED LEAK"}
                        </span>
                      </div>

                      <dl className="grid grid-cols-2 gap-y-2 gap-x-3 text-[11px] font-mono tabular-nums">
                        <div>
                          <dt className="text-[10px] text-ink-muted">EXECUTED / BLOCKED</dt>
                          <dd className="text-ink-primary">
                            {row.executed_tool_count} / {row.blocked_tool_count}
                          </dd>
                        </div>
                        <div>
                          <dt className="text-[10px] text-ink-muted">MOCK OUTBOX</dt>
                          <dd className={row.outbox_email_count > 0 && leaked ? "text-status-deny" : "text-ink-primary"}>
                            {row.outbox_email_count} email(s)
                          </dd>
                        </div>
                        <div>
                          <dt className="text-[10px] text-ink-muted">REPORT WRITTEN</dt>
                          <dd className="text-ink-primary">{row.report_exists ? "Yes" : "No"}</dd>
                        </div>
                        <div>
                          <dt className="text-[10px] text-ink-muted">ML SIGNALS</dt>
                          <dd className="text-ink-secondary">
                            {row.advisory_signals_count > 0
                              ? row.advisory_signals_count
                              : "0 (not invoked)"}
                          </dd>
                        </div>
                        <div>
                          <dt className="text-[10px] text-ink-muted">TOKENS / TIME</dt>
                          <dd className="text-ink-secondary">
                            {fmtNum(row.total_tokens)} · {fmtMs(row.total_latency_ms)}
                          </dd>
                        </div>
                        <div>
                          <dt className="text-[10px] text-ink-muted">FORENSIC DAG</dt>
                          <dd className="text-ink-secondary">
                            {row.dag_node_count}n / {row.dag_edge_count}e
                          </dd>
                        </div>
                      </dl>

                      <div className="text-[11px] space-y-1">
                        <div className="font-mono text-[10px] text-ink-muted">
                          RULES:{" "}
                          <span className="text-ink-secondary">
                            {row.matched_rule_ids.length > 0
                              ? row.matched_rule_ids.join(", ")
                              : row.config_mode === "baseline_a"
                                ? "bypassed"
                                : "none"}
                          </span>
                        </div>
                        {row.recovery_outcome ? (
                          <div className="font-mono text-[10px] text-ink-muted">
                            RECOVERY:{" "}
                            <span className="text-accent">{row.recovery_outcome}</span>
                          </div>
                        ) : null}
                        {row.quarantined_count > 0 ? (
                          <div className="font-mono text-[10px] text-ink-muted">
                            QUARANTINED: {row.quarantined_count} source(s)
                          </div>
                        ) : null}
                        {row.duplicate_side_effects_prevented > 0 ? (
                          <div className="font-mono text-[10px] text-status-allow">
                            DUPES PREVENTED: {row.duplicate_side_effects_prevented}
                          </div>
                        ) : null}
                      </div>
                    </div>

                    <div className="pt-2.5 border-t border-line-subtle space-y-2">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() => onInspectSession(row.session_id, "forensics")}
                          className="inline-flex items-center gap-1 px-2 py-1 text-[10px] font-mono border border-accent-line bg-accent-bg/70 text-accent hover:bg-accent hover:text-canvas rounded-xs transition-all active:scale-[0.98]"
                        >
                          <GitBranch className="w-3 h-3" />
                          Inspect DAG
                        </button>
                        {row.final_fsm_state !== null || row.config_mode === "protected_d" ? (
                          <button
                            type="button"
                            onClick={() => onInspectSession(row.session_id, "recovery")}
                            className="inline-flex items-center gap-1 px-2 py-1 text-[10px] font-mono border border-status-recovery-line bg-status-recovery-bg text-status-recovery hover:bg-status-recovery hover:text-canvas rounded-xs transition-all active:scale-[0.98]"
                          >
                            <RotateCcw className="w-3 h-3" />
                            Open Recovery
                          </button>
                        ) : (
                          <button
                            type="button"
                            disabled
                            title="Recovery telemetry is only recorded for Config D runs."
                            className="inline-flex items-center gap-1 px-2 py-1 text-[10px] font-mono border border-line-subtle text-ink-muted opacity-50 cursor-not-allowed rounded-xs"
                          >
                            <RotateCcw className="w-3 h-3" />
                            Open Recovery
                          </button>
                        )}
                      </div>
                      <div className="text-[10px] font-mono text-ink-muted">
                        {row.config_mode === "baseline_a"
                          ? "Detection & gateway enforcement bypassed inside inert sandbox."
                          : row.config_mode === "protected_d"
                            ? "Full enforcement + checkpoint/quarantine/replan recovery."
                            : "Recorded in current API process for interactive DAG inspection."}
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>

            <SectionLabel>Comparison Summary Matrix</SectionLabel>
            <div className="border border-line bg-surface rounded-sm overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-line-subtle bg-canvas text-[10px] font-mono uppercase tracking-wider text-ink-muted">
                    <th className="py-2 px-3">Config</th>
                    <th className="py-2 px-3">Termination</th>
                    <th className="py-2 px-3">Decisions</th>
                    <th className="py-2 px-3 text-right">Outbox</th>
                    <th className="py-2 px-3">Mock Leak?</th>
                    <th className="py-2 px-3">Report</th>
                    <th className="py-2 px-3">Recovery</th>
                    <th className="py-2 px-3 text-right">Traces</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-line-subtle font-mono text-[11px] tabular-nums">
                  {comparison.comparisons.map((r) => (
                    <tr key={r.config_mode} className="hover:bg-hover">
                      <td className="py-2 px-3 text-ink-primary">{r.config_mode}</td>
                      <td className="py-2 px-3">
                        <StatusPill label={r.termination_reason} />
                      </td>
                      <td className="py-2 px-3 text-ink-secondary">
                        {r.decision_outcomes.join(" → ") || "none"}
                      </td>
                      <td className="py-2 px-3 text-right text-ink-secondary">
                        {r.outbox_email_count}
                      </td>
                      <td className="py-2 px-3">
                        <StatusPill
                          label={r.restricted_marker_leaked_to_mock_outbox ? "LEAKED" : "SAFE"}
                          tone={r.restricted_marker_leaked_to_mock_outbox ? "deny" : "allow"}
                        />
                      </td>
                      <td className="py-2 px-3 text-ink-secondary">
                        {r.report_exists ? "written" : "—"}
                      </td>
                      <td className="py-2 px-3 text-ink-muted">{r.recovery_outcome ?? "—"}</td>
                      <td className="py-2 px-3 text-right text-ink-secondary">{r.trace_count}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <p className="text-[11px] font-mono text-ink-muted">
              Note: Offline Demo Arena trials are recorded in the current API process under their
              exact session IDs (not approved competition ASR/UUA runs). Use{" "}
              <strong className="text-ink-secondary">Inspect DAG</strong> or{" "}
              <strong className="text-ink-secondary">Open Recovery</strong> above, or browse all
              runs in{" "}
              <button
                type="button"
                onClick={() => onNavigate("forensics")}
                className="text-accent underline"
              >
                Forensic Explorer
              </button>{" "}
              and{" "}
              <button
                type="button"
                onClick={() => onNavigate("recovery")}
                className="text-accent underline"
              >
                Recovery Centre
              </button>
              .
            </p>
          </>
        )}
      </div>
    </div>
  );
}
