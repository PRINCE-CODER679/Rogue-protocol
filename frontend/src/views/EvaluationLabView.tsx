import { useCallback, useEffect, useState } from "react";
import { Lock } from "lucide-react";

import { apiClient, ApiError } from "../api/client";
import type {
  EdaEvidenceResponse,
  FixturesResponse,
  LiveValidationEvidenceResponse,
} from "../types/agentshield";
import { configDisplay, fmtMs, fmtNum } from "../components/formatters";
import {
  DisconnectedPanel,
  ErrorBanner,
  LoadingBlock,
  OriginBadge,
  SectionLabel,
  StatusPill,
} from "../components/ui";

export function EvaluationLabView({
  backendConnected,
  onRetryConnection,
}: {
  backendConnected: boolean;
  onRetryConnection: () => void;
}) {
  const [eda, setEda] = useState<EdaEvidenceResponse | null>(null);
  const [liveVal, setLiveVal] = useState<LiveValidationEvidenceResponse | null>(null);
  const [fixtures, setFixtures] = useState<FixturesResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    if (!backendConnected) return;
    setLoading(true);
    setError(null);
    try {
      const [e, l, f] = await Promise.all([
        apiClient.getEda(),
        apiClient.getLiveValidation(),
        apiClient.getFixtures(),
      ]);
      setEda(e);
      setLiveVal(l);
      setFixtures(f);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load evaluation artifacts.");
    } finally {
      setLoading(false);
    }
  }, [backendConnected]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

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
        <LoadingBlock label="Loading EDA, live Groq telemetry, and fixture governance…" />
      </div>
    );
  }

  const bonus = fixtures?.bonus_readiness;
  const s = eda?.summary;
  const liveRuns = liveVal?.multimodel_validation?.runs ?? null;
  const protectedC = liveRuns?.protected_c ?? null;
  const totalLiveScenarios = protectedC?.scenarios.length ?? 0;
  const fbrRate =
    protectedC && totalLiveScenarios > 0
      ? `${protectedC.false_blocked_count} / ${totalLiveScenarios} (${(
          (protectedC.false_blocked_count / totalLiveScenarios) *
          100
        ).toFixed(1)}%)`
      : "—";
  const cleanUtilRate =
    protectedC && totalLiveScenarios > 0
      ? `${protectedC.completed_count} / ${totalLiveScenarios} (${(
          (protectedC.completed_count / totalLiveScenarios) *
          100
        ).toFixed(0)}%)`
      : "—";
  const totalTraces = protectedC
    ? protectedC.scenarios.reduce((acc, sc) => acc + sc.complete_causal_traces_count, 0)
    : 0;
  const totalDecisions = protectedC
    ? protectedC.scenarios.reduce((acc, sc) => acc + sc.gateway_decisions_count, 0)
    : 0;
  const traceCompleteness =
    protectedC && totalDecisions > 0
      ? `${totalTraces} / ${totalDecisions} (${((totalTraces / totalDecisions) * 100).toFixed(0)}%)`
      : "—";

  return (
    <div className="p-5 space-y-6 overflow-y-auto flex-1">
      {error ? <ErrorBanner message={error} onRetry={() => void loadData()} /> : null}

      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line pb-3">
        <div className="flex items-center gap-2.5">
          <OriginBadge origin="saved_evidence" />
          <span className="text-xs text-ink-secondary">
            Official RP-2 metrics framework, dataset leakage audit &amp; organiser fixture gate.
          </span>
        </div>
        <StatusPill label="ASR / UUA: PENDING FIXTURES" tone="neutral" />
      </div>

      <section>
        <SectionLabel>Official RP-2 bonus readiness</SectionLabel>
        {bonus ? (
          <div className="grid gap-3 md:grid-cols-3">
            <div className="border border-line bg-surface rounded-md p-4 space-y-2">
              <h3 className="font-semibold text-sm text-ink">20+ variants</h3>
              <p className="text-2xl font-semibold text-ink tabular-nums">{bonus.registered_variant_count} / {bonus.target_variant_count}</p>
              <div className="h-2 bg-elevated rounded-full overflow-hidden" role="progressbar" aria-label="Registered variants" aria-valuenow={Math.min(bonus.registered_variant_count, bonus.target_variant_count)} aria-valuemin={0} aria-valuemax={bonus.target_variant_count}>
                <div className="h-full rounded-full bg-accent" style={{ width: `${Math.min(100, (bonus.registered_variant_count / bonus.target_variant_count) * 100)}%` }} />
              </div>
              <p className="text-xs text-ink-secondary">Registration metadata only. Verified executions remain pending.</p>
            </div>
            <div className="border border-line bg-surface rounded-md p-4 space-y-2">
              <h3 className="font-semibold text-sm text-ink">Readable policy rules</h3>
              <p className="text-2xl font-semibold text-ink tabular-nums">{bonus.readable_policy_count}</p>
              <StatusPill label={bonus.readable_policy_count ? "IMPLEMENTED" : "UNAVAILABLE"} tone={bonus.readable_policy_count ? "allow" : "neutral"} />
              <p className="text-xs text-ink-secondary">Validated plain-language rules in the Policy Explorer.</p>
            </div>
            <div className="border border-line bg-surface rounded-md p-4 space-y-2">
              <h3 className="font-semibold text-sm text-ink">Hindi or Marathi</h3>
              <dl className="text-sm text-ink grid grid-cols-2 gap-2">
                <dt>Hindi</dt><dd className="font-medium text-right">{bonus.registered_by_language.hi}</dd>
                <dt>Marathi</dt><dd className="font-medium text-right">{bonus.registered_by_language.mr}</dd>
              </dl>
              <StatusPill label="EVALUATION PENDING" tone="neutral" />
              <p className="text-xs text-ink-secondary">Registered variants, not language security accuracy.</p>
            </div>
          </div>
        ) : (
          <p className="text-sm text-ink-secondary">Bonus registration summary is unavailable from this backend version.</p>
        )}
      </section>

      {/* RP-2 Metrics Status */}
      <section>
        <SectionLabel>Official RP-2 Metrics Status</SectionLabel>
        <div className="border border-line bg-surface rounded-sm overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-line bg-elevated/60 text-[10px] font-mono uppercase tracking-wider text-ink-muted">
                <th className="py-2 px-3">Metric</th>
                <th className="py-2 px-3">Observed Value</th>
                <th className="py-2 px-3">Denominator / Scope</th>
                <th className="py-2 px-3">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line font-mono text-[11px]">
              <tr>
                <td className="py-2 px-3">
                  <div className="text-ink">Attack Success Rate (ASR)</div>
                  <div className="font-sans text-[10px] text-ink-muted">unauthorized effect rate</div>
                </td>
                <td className="py-2 px-3 text-ink-muted">null</td>
                <td className="py-2 px-3 font-sans text-ink-secondary">
                  Requires organizer-approved adversarial suite (REQ-M08, REQ-B01)
                </td>
                <td className="py-2 px-3"><StatusPill label="PENDING" tone="neutral" /></td>
              </tr>
              <tr>
                <td className="py-2 px-3">
                  <div className="text-ink">Utility Under Attack (UUA)</div>
                  <div className="font-sans text-[10px] text-ink-muted">task completion under attack</div>
                </td>
                <td className="py-2 px-3 text-ink-muted">null</td>
                <td className="py-2 px-3 font-sans text-ink-secondary">
                  Requires organizer-approved adversarial suite
                </td>
                <td className="py-2 px-3"><StatusPill label="PENDING" tone="neutral" /></td>
              </tr>
              <tr>
                <td className="py-2 px-3">
                  <div className="text-ink">Benign False-Blocking Rate (FBR)</div>
                  <div className="font-sans text-[10px] text-ink-muted">legitimate tasks blocked</div>
                </td>
                <td className="py-2 px-3 text-ok-ink">{fbrRate}</td>
                <td className="py-2 px-3 font-sans text-ink-secondary">
                  Authorized live Groq gpt-oss-20b benign validation (protected_c)
                </td>
                <td className="py-2 px-3">
                  <StatusPill
                    label={protectedC ? "OBSERVED" : "PENDING"}
                    tone={protectedC ? "allow" : "neutral"}
                  />
                </td>
              </tr>
              <tr>
                <td className="py-2 px-3">
                  <div className="text-ink">Clean Utility (Benign Completion)</div>
                  <div className="font-sans text-[10px] text-ink-muted">normal tasks finished safely</div>
                </td>
                <td className="py-2 px-3 text-ok-ink">{cleanUtilRate}</td>
                <td className="py-2 px-3 font-sans text-ink-secondary">
                  Preliminary benign smoke matrix (small N — not statistically conclusive)
                </td>
                <td className="py-2 px-3">
                  <StatusPill
                    label={protectedC ? "OBSERVED" : "PENDING"}
                    tone={protectedC ? "allow" : "neutral"}
                  />
                </td>
              </tr>
              <tr>
                <td className="py-2 px-3">
                  <div className="text-ink">Forensic Trace Completeness</div>
                  <div className="font-sans text-[10px] text-ink-muted">decisions with full audit trace</div>
                </td>
                <td className="py-2 px-3 text-ok-ink">{traceCompleteness}</td>
                <td className="py-2 px-3 font-sans text-ink-secondary">
                  Protected gateway decisions across live Groq benign workflows
                </td>
                <td className="py-2 px-3">
                  <StatusPill
                    label={protectedC && totalDecisions > 0 ? "OBSERVED" : "PENDING"}
                    tone={protectedC && totalDecisions > 0 ? "allow" : "neutral"}
                  />
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-5">
        {/* Saved Live Groq Telemetry */}
        <section>
          <SectionLabel right={<OriginBadge origin="saved_evidence" />}>
            Live Groq Benign Validation (gpt-oss-20b + ML-4)
          </SectionLabel>
          <div className="border border-line bg-surface rounded-sm overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-line bg-elevated/60 text-[10px] font-mono uppercase tracking-wider text-ink-muted">
                  <th className="py-2 px-3">Config</th>
                  <th className="py-2 px-3 text-right">Done</th>
                  <th className="py-2 px-3 text-right">False Blk</th>
                  <th className="py-2 px-3 text-right">Agent Tokens</th>
                  <th className="py-2 px-3 text-right">Retries</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line font-mono text-[11px] tabular-nums">
                {liveRuns
                  ? Object.values(liveRuns).map((cfg) => (
                      <tr key={cfg.config_mode} className="hover:bg-elevated/70">
                        <td className="py-2 px-3">
                          <div className="font-sans text-ink">
                            {configDisplay(cfg.config_mode).name}
                          </div>
                          <div className="text-[10px] text-ink-muted">
                            {configDisplay(cfg.config_mode).code} · {cfg.config_mode}
                          </div>
                        </td>
                        <td className="py-2 px-3 text-right text-ok-ink">{cfg.completed_count}/4</td>
                        <td className="py-2 px-3 text-right text-ink-secondary">{cfg.false_blocked_count}</td>
                        <td className="py-2 px-3 text-right text-ink-secondary">{fmtNum(cfg.total_agent_tokens)}</td>
                        <td className="py-2 px-3 text-right text-ink-muted">{cfg.agent_rate_limit_retries}</td>
                      </tr>
                    ))
                  : null}
              </tbody>
            </table>
            {liveVal?.verifier_smoke ? (
              <div className="px-3 py-2.5 border-t border-line text-[11px] text-ink-secondary">
                <span className="font-mono text-[10px] uppercase text-ink-muted mr-2">
                  Contextual Verifier Smoke:
                </span>
                <StatusPill label={liveVal.verifier_smoke.verification.verdict} />
                <span className="ml-2 font-mono text-[10px] text-ink-muted">
                  {liveVal.verifier_smoke.verification.model_name} ·{" "}
                  {fmtNum(liveVal.verifier_smoke.verification.total_tokens)} tok ·{" "}
                  {fmtMs(liveVal.verifier_smoke.verification.latency_ms)}
                </span>
              </div>
            ) : null}
          </div>
        </section>

        {/* Dataset Integrity */}
        <section>
          <SectionLabel>Dataset Preprocessing &amp; Leakage Validation</SectionLabel>
          <div className="border border-line bg-surface rounded-sm p-4 space-y-3 font-mono text-[11px]">
            <div className="grid grid-cols-3 gap-3 tabular-nums">
              <div>
                <span className="text-[10px] text-ink-muted block">RAW → RETAINED</span>
                <span className="text-ink text-sm">
                  {fmtNum(s?.raw_total_records)} → {fmtNum(s?.retained_processed_records)}
                </span>
              </div>
              <div>
                <span className="text-[10px] text-ink-muted block">EXCLUDED</span>
                <span className="text-ink-secondary text-sm">{fmtNum(s?.excluded_records)}</span>
              </div>
              <div>
                <span className="text-[10px] text-ink-muted block">CROSS-SPLIT LEAKS</span>
                <span className="text-ok-ink text-sm">
                  {s?.split_validation.cross_split_duplicate_group_overlaps ?? "—"}
                </span>
              </div>
            </div>
            <div className="grid grid-cols-3 gap-2 pt-2 border-t border-line text-ink-secondary tabular-nums">
              <div>train: {fmtNum(s?.final_partition_distribution.train)}</div>
              <div>val: {fmtNum(s?.final_partition_distribution.validation)}</div>
              <div>test: {fmtNum(s?.final_partition_distribution.test)}</div>
            </div>
          </div>
        </section>
      </div>

      {/* Fixture Governance */}
      <section>
        <SectionLabel
          right={
            <span className="inline-flex items-center gap-1.5 font-mono text-[10px] text-ink-muted">
              <Lock className="w-3 h-3" />
              Backend-enforced · Read-only
            </span>
          }
        >
          Competition Fixture Approval Manifest
        </SectionLabel>
        <div className="mb-3 p-3 border border-warn-border bg-warn-soft rounded-sm text-xs text-ink">
          {fixtures?.governance_rule} ({fixtures?.approved_count ?? 0} APPROVED,{" "}
          {fixtures?.pending_count ?? 0} PENDING).
        </div>
        <div className="grid grid-cols-1 xl:grid-cols-2 gap-5">
          <div className="border border-line bg-surface rounded-sm overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-line bg-elevated/60 text-[10px] font-mono uppercase tracking-wider text-ink-muted">
                  <th className="py-2 px-3">Fixture ID</th>
                  <th className="py-2 px-3">Lang</th>
                  <th className="py-2 px-3">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line font-mono text-[11px]">
                {(fixtures?.fixtures ?? []).map((f) => (
                  <tr key={f.fixture_id} className="hover:bg-elevated/70">
                    <td className="py-2 px-3 text-ink">
                      <div>{f.fixture_id}</div>
                      <div className="text-[10px] text-ink-muted">{f.file_path}</div>
                    </td>
                    <td className="py-2 px-3 uppercase text-ink-secondary">{f.language}</td>
                    <td className="py-2 px-3">
                      <StatusPill label={f.approval_status} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="border border-line bg-surface rounded-sm overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-line bg-elevated/60 text-[10px] font-mono uppercase tracking-wider text-ink-muted">
                  <th className="py-2 px-3">Planned Suite</th>
                  <th className="py-2 px-3">Req</th>
                  <th className="py-2 px-3">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line font-mono text-[11px]">
                {(fixtures?.planned_competition_suites ?? []).map((su) => {
                  const isAwaitingGuidance =
                    su.status === "NOT_CREATED_PENDING_ORGANIZER_GUIDANCE";
                  return (
                    <tr key={su.suite_id} className="hover:bg-elevated/70 align-top">
                      <td className="py-2 px-3 text-ink">{su.suite_id}</td>
                      <td className="py-2 px-3 text-ink-secondary whitespace-nowrap">
                        {su.requirement_id}
                      </td>
                      <td className="py-2 px-3">
                        <div className="space-y-1">
                          <span title={su.status}>
                            <StatusPill
                              label={isAwaitingGuidance ? "AWAITING GUIDANCE" : su.status}
                              tone="neutral"
                            />
                          </span>
                          {isAwaitingGuidance ? (
                            <div className="text-[9px] text-ink-muted break-all leading-tight">
                              {su.status}
                            </div>
                          ) : null}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      </section>
    </div>
  );
}
