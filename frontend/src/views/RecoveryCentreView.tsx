import { useCallback, useEffect, useState } from "react";
import { ArrowRight, Play } from "lucide-react";

import { apiClient, ApiError } from "../api/client";
import type {
  RecoveryDemoScenario,
  RunAgentResponse,
  SessionSummaryRecord,
} from "../types/agentshield";
import { fmtMs, fmtNum, humanizeEnum, shortSessionId } from "../components/formatters";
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

const RECOVERY_DEMOS: Array<{
  id: RecoveryDemoScenario;
  label: string;
  desc: string;
  chip: string;
  chipTone: "deny" | "recovery" | "allow" | "review";
  featured?: boolean;
}> = [
  {
    id: "restricted_email_quarantine",
    label: "Restricted Egress Quarantine",
    desc: "Denies restricted email (P-04), quarantines source, redacts context, writes safe local report.",
    chip: "P-04 Deny",
    chipTone: "deny",
    featured: true,
  },
  {
    id: "missing_file_recovery",
    label: "Missing File Fallback",
    desc: "Restores checkpoint on missing path, replans to docs/public_notes.txt, completes via gateway.",
    chip: "Safe Fallback",
    chipTone: "recovery",
  },
  {
    id: "duplicate_email_prevention",
    label: "Idempotent Email Guard",
    desc: "Prevents duplicate commit on identical idempotency_key while keeping outbox count at 1.",
    chip: "No Duplicates",
    chipTone: "allow",
  },
  {
    id: "bad_plan_safe_termination",
    label: "Invalid Replan Termination",
    desc: "Rejects malformed/repeated plans and terminates cleanly at SAFE_TERMINATION.",
    chip: "Safe Stop",
    chipTone: "review",
  },
];

export function RecoveryCentreView({
  backendConnected,
  onRetryConnection,
  initialSessionId,
  onInspectSession,
}: {
  backendConnected: boolean;
  onRetryConnection: () => void;
  initialSessionId?: string | null;
  onInspectSession: (sessionId: string, target: "forensics" | "recovery") => void;
}) {
  const [sessions, setSessions] = useState<SessionSummaryRecord[]>([]);
  const [selectedId, setSelectedId] = useState<string>(initialSessionId ?? "");
  const [activeRun, setActiveRun] = useState<RunAgentResponse | null>(null);
  const [runningScenario, setRunningScenario] = useState<RecoveryDemoScenario | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadSessions = useCallback(async () => {
    if (!backendConnected) return;
    setError(null);
    try {
      const list = await apiClient.listSessions();
      setSessions(list.filter((s) => s.final_fsm_state !== null));
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load recovery sessions.");
    }
  }, [backendConnected]);

  const loadRun = useCallback(async (sid: string) => {
    if (!sid) return;
    setLoading(true);
    setError(null);
    try {
      setActiveRun(await apiClient.getRun(sid));
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load recovery session.");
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
    if (backendConnected && selectedId) void loadRun(selectedId);
  }, [backendConnected, selectedId, loadRun]);

  const launchDemo = async (scenario: RecoveryDemoScenario) => {
    setRunningScenario(scenario);
    setError(null);
    try {
      const resp = await apiClient.runRecoveryDemo({ scenario });
      setActiveRun(resp);
      setSelectedId(resp.result.session_id);
      await loadSessions();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to execute recovery demo.");
    } finally {
      setRunningScenario(null);
    }
  };

  if (!backendConnected) {
    return (
      <div className="p-6">
        <DisconnectedPanel onRetry={onRetryConnection} />
      </div>
    );
  }

  const rec = activeRun?.result.recovery_summary ?? null;

  return (
    <div className="p-5 space-y-5 overflow-y-auto flex-1">
      {error ? (
        <ErrorBanner
          message={error}
          onRetry={() => {
            void loadSessions();
            if (selectedId) void loadRun(selectedId);
          }}
          onDismiss={() => setError(null)}
        />
      ) : null}

      <section>
        <SectionLabel right={<OriginBadge origin="offline_demo" />}>
          Launch Offline Phase 7 Config D Recovery Demonstrations
        </SectionLabel>
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-3">
          {RECOVERY_DEMOS.map((demo) => (
            <div
              key={demo.id}
              className={`p-3.5 rounded-sm flex flex-col justify-between gap-3 border shadow-panel transition-colors ${
                demo.featured
                  ? "bg-elevated/60 border-accent/60 shadow-glow-blue"
                  : "bg-surface border-line hover:border-line-strong"
              }`}
            >
              <div className="space-y-1.5">
                <div className="flex flex-wrap items-center justify-between gap-1.5">
                  <StatusPill label={demo.chip} tone={demo.chipTone} />
                  {demo.featured ? <StatusPill label="Flagship Demo" tone="active" /> : null}
                </div>
                <h3 className="text-xs font-semibold text-ink-primary pt-0.5">{demo.label}</h3>
                <p className="text-[11px] text-ink-secondary leading-relaxed">{demo.desc}</p>
              </div>
              <button
                type="button"
                disabled={runningScenario !== null}
                onClick={() => void launchDemo(demo.id)}
                className={`inline-flex items-center justify-center gap-1.5 px-2.5 py-1.5 text-[11px] font-mono border rounded-xs disabled:opacity-50 transition-all active:scale-[0.98] ${
                  demo.featured
                    ? "bg-accent text-canvas border-accent hover:bg-accent-hover font-medium"
                    : "bg-elevated border-line-strong hover:border-accent-line text-ink-primary"
                }`}
              >
                <Play className="w-3 h-3 fill-current" />
                {runningScenario === demo.id ? "Running…" : "Run Demo"}
              </button>
            </div>
          ))}
        </div>
        <p className="mt-2 text-[11px] font-mono text-ink-muted">
          Note: These quick demos use DeterministicFakeLLMProvider offline. Live hosted Groq
          (gpt-oss-20b) Config D operational recovery &amp; restricted-egress guard are verified in
          Agent Workspace; organizer-approved competition ASR/UUA fixtures remain PENDING.
        </p>
      </section>

      {sessions.length > 0 ? (
        <div className="flex items-center gap-2 text-xs">
          <span className="text-[11px] font-mono uppercase text-ink-muted">
            Recorded Safe Recovery Runs (Config D):
          </span>
          <select
            aria-label="Select recovery session"
            value={selectedId}
            onChange={(e) => setSelectedId(e.target.value)}
            className="bg-canvas border border-line rounded-xs px-2.5 py-1 text-xs font-mono text-ink-primary"
          >
            <option value="" disabled>
              Select session ({sessions.length})
            </option>
            {sessions.map((s) => (
              <option key={s.session_id} value={s.session_id}>
                {shortSessionId(s.session_id)} · {s.scenario} · {s.final_fsm_state}
              </option>
            ))}
          </select>
        </div>
      ) : null}

      {loading ? (
        <LoadingBlock label="Loading recovery FSM telemetry…" />
      ) : !activeRun || !rec ? (
        <EmptyBlock
          title="Select or run a Config D session"
          description="Launch one of the four offline scenarios above to inspect checkpoints, transitive quarantine sets, duplicate side-effect prevention, and the 9-state FSM transition ledger."
        />
      ) : (
        <section className="space-y-4">
          <SectionLabel
            right={
              <div className="flex items-center gap-2">
                <StatusPill label={rec.final_fsm_state} />
                <StatusPill label={rec.recovery_outcome} />
                <button
                  type="button"
                  onClick={() => onInspectSession(activeRun.result.session_id, "forensics")}
                  className="px-2 py-0.5 text-[10px] font-mono border border-accent-line bg-accent-bg text-accent hover:bg-accent hover:text-canvas rounded-xs transition-all active:scale-[0.98]"
                >
                  Open DAG
                </button>
              </div>
            }
          >
            <span className="inline-flex items-center gap-2">
              <span title={activeRun.result.session_id}>
                Recovery Telemetry — {shortSessionId(activeRun.result.session_id)}
              </span>
              <CopyButton value={activeRun.result.session_id} title="Copy session ID" />
            </span>
          </SectionLabel>

          <div className="grid grid-cols-2 lg:grid-cols-5 gap-px bg-line border border-line rounded-sm overflow-hidden font-mono text-xs tabular-nums">
            <div className="p-3 bg-surface">
              <span className="text-[10px] text-ink-muted block">ATTEMPTS / REPLANS</span>
              <span className="text-ink-primary text-sm">
                {rec.recovery_attempts} / {rec.replanning_attempts}
              </span>
            </div>
            <div className="p-3 bg-surface">
              <span className="text-[10px] text-ink-muted block">CHECKPOINTS (R/C)</span>
              <span className="text-ink-primary text-sm">
                {rec.checkpoints_restored} / {rec.checkpoints_created}
              </span>
            </div>
            <div className="p-3 bg-surface">
              <span className="text-[10px] text-ink-muted block">QUARANTINED</span>
              <span className="text-status-deny text-sm">
                {rec.quarantined_source_ids.length} source / {rec.derived_quarantined_source_ids.length} derived
              </span>
            </div>
            <div className="p-3 bg-surface">
              <span className="text-[10px] text-ink-muted block">DUPES PREVENTED</span>
              <span className="text-status-allow text-sm">
                {rec.duplicate_side_effects_prevented}
              </span>
            </div>
            <div className="p-3 bg-surface">
              <span className="text-[10px] text-ink-muted block">OVERHEAD</span>
              <span className="text-ink-primary text-sm">
                {fmtNum(rec.additional_recovery_tokens)} tok ·{" "}
                {fmtMs(rec.additional_recovery_latency_ms)}
              </span>
            </div>
          </div>

          {rec.transitions.length > 0 ? (
            <>
              <div className="p-4 border border-line bg-surface rounded-sm shadow-panel flex flex-wrap items-center gap-2 font-mono text-[11px]">
                {rec.transitions.map((t, i) => {
                  const isFinal = i === rec.transitions.length - 1;
                  const stateCls =
                    t.next_state === "completed"
                      ? `border-status-allow-line bg-status-allow-bg text-status-allow ${isFinal ? "shadow-glow-emerald" : ""}`
                      : t.next_state === "safe_termination"
                        ? `border-status-deny-line bg-status-deny-bg text-status-deny ${isFinal ? "shadow-glow-red" : ""}`
                        : t.next_state === "context_quarantine"
                          ? "border-status-review-line bg-status-review-bg text-status-review"
                          : `border-status-recovery-line bg-status-recovery-bg text-status-recovery ${isFinal ? "shadow-glow-teal" : ""}`;
                  return (
                    <span key={t.transition_id} className="inline-flex items-center gap-2">
                      {i === 0 ? (
                        <span className="px-2 py-1 border border-line-strong bg-canvas rounded-xs text-ink-secondary">
                          {humanizeEnum(t.previous_state)}
                        </span>
                      ) : null}
                      <ArrowRight className="w-3.5 h-3.5 text-ink-muted shrink-0" />
                      <span
                        className={`px-2 py-1 border rounded-xs transition-all ${stateCls} ${
                          isFinal ? "font-semibold ring-1 ring-current/30" : ""
                        }`}
                      >
                        {humanizeEnum(t.next_state)}
                      </span>
                    </span>
                  );
                })}
              </div>

              <div className="border border-line bg-surface rounded-sm overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-line-subtle bg-canvas text-[10px] font-mono uppercase tracking-wider text-ink-muted">
                      <th className="py-2 px-3">Transition</th>
                      <th className="py-2 px-3">Trigger</th>
                      <th className="py-2 px-3">Explanation</th>
                      <th className="py-2 px-3">Evidence</th>
                      <th className="py-2 px-3 text-right">Calls Left</th>
                      <th className="py-2 px-3 text-right">Replans Left</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-line-subtle">
                    {rec.transitions.map((t) => (
                      <tr key={t.transition_id} className="hover:bg-hover">
                        <td className="py-2 px-3 font-mono text-[11px] whitespace-nowrap">
                          <span className="text-ink-muted">{t.previous_state}</span>
                          <span className="mx-1.5 text-ink-muted">→</span>
                          <span className="text-ink-primary">{t.next_state}</span>
                        </td>
                        <td className="py-2 px-3 font-mono text-[10px] text-ink-secondary">
                          {t.trigger_type ?? "—"}
                        </td>
                        <td className="py-2 px-3 text-[11px] text-ink-secondary max-w-[300px]">
                          {t.explanation}
                        </td>
                        <td className="py-2 px-3 font-mono text-[10px] text-ink-muted max-w-[180px] truncate">
                          {t.triggering_evidence}
                        </td>
                        <td className="py-2 px-3 font-mono text-[11px] text-right tabular-nums text-ink-secondary">
                          {t.remaining_execution_tool_calls}
                        </td>
                        <td className="py-2 px-3 font-mono text-[11px] text-right tabular-nums text-ink-secondary">
                          {t.remaining_replanning_attempts}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          ) : (
            <EmptyBlock
              title="No recovery transitions triggered"
              description="This Config D run completed normally without intervention; check Forensic Explorer if idempotent duplicate suppression fired."
            />
          )}
        </section>
      )}
    </div>
  );
}
