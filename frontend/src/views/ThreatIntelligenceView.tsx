import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

import { apiClient, ApiError } from "../api/client";
import type { BenchmarkEvidenceResponse } from "../types/agentshield";
import {
  datasetShortLabel,
  fmtBytesMb,
  fmtMs,
  fmtPct,
  modelLatencyTickLabel,
  modelShortLabel,
  splitLabel,
} from "../components/formatters";
import {
  DisconnectedPanel,
  ErrorBanner,
  LoadingBlock,
  OriginBadge,
  SectionLabel,
  StatusPill,
} from "../components/ui";

const TOOLTIP_STYLE = {
  backgroundColor: "#0D1424",
  border: "1px solid #2B3F66",
  borderRadius: "4px",
  fontSize: "11px",
  fontFamily: "IBM Plex Mono, monospace",
  color: "#F1F5F9",
  boxShadow: "0 10px 24px -10px rgba(2, 6, 23, 0.95)",
};

export function ThreatIntelligenceView({
  backendConnected,
  onRetryConnection,
}: {
  backendConnected: boolean;
  onRetryConnection: () => void;
}) {
  const [benchmarks, setBenchmarks] = useState<BenchmarkEvidenceResponse | null>(null);
  const [selectedSplit, setSelectedSplit] = useState<string>("test_600");
  const [selectedDatasetModel, setSelectedDatasetModel] = useState<string>("ML-4_Adaptive_2Model");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    if (!backendConnected) return;
    setLoading(true);
    setError(null);
    try {
      setBenchmarks(await apiClient.getBenchmarks());
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load ML benchmark evidence.");
    } finally {
      setLoading(false);
    }
  }, [backendConnected]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const splitKeys = useMemo(() => Object.keys(benchmarks?.comparison?.splits ?? {}), [benchmarks]);
  const splitModels = useMemo(() => {
    const bucket = benchmarks?.comparison?.splits?.[selectedSplit];
    return bucket ? Object.entries(bucket) : [];
  }, [benchmarks, selectedSplit]);

  const resolvedDatasetModel = useMemo(() => {
    const bucket = benchmarks?.comparison?.splits?.[selectedSplit];
    if (!bucket) return selectedDatasetModel;
    if (selectedDatasetModel in bucket) return selectedDatasetModel;
    return Object.keys(bucket)[0] ?? selectedDatasetModel;
  }, [benchmarks, selectedSplit, selectedDatasetModel]);

  const metricsChartData = useMemo(
    () =>
      splitModels.map(([configId, entry]) => {
        const m = entry.overall_all_datasets;
        return {
          name: modelShortLabel(configId),
          Recall: m.recall !== null ? Number((m.recall * 100).toFixed(1)) : 0,
          Precision: m.precision !== null ? Number((m.precision * 100).toFixed(1)) : 0,
          F1: m.f1_score !== null ? Number((m.f1_score * 100).toFixed(1)) : 0,
          FPR: m.fpr !== null ? Number((m.fpr * 100).toFixed(1)) : 0,
        };
      }),
    [splitModels],
  );

  const latencyChartData = useMemo(
    () =>
      splitModels.map(([configId, entry]) => ({
        name: modelLatencyTickLabel(configId),
        fullName: `${modelShortLabel(configId)} (${configId})`,
        "Mean ms": Number(entry.overall_all_datasets.mean_latency_ms.toFixed(1)),
        "p95 ms": Number(entry.overall_all_datasets.p95_latency_ms.toFixed(1)),
      })),
    [splitModels],
  );

  const perDatasetData = useMemo(() => {
    const entry = benchmarks?.comparison?.splits?.[selectedSplit]?.[resolvedDatasetModel];
    if (!entry) return [];
    return Object.entries(entry.per_dataset).map(([ds, info]) => ({
      name: datasetShortLabel(ds),
      Recall: info.report.recall !== null ? Number((info.report.recall * 100).toFixed(1)) : 0,
      FPR: info.report.fpr !== null ? Number((info.report.fpr * 100).toFixed(1)) : 0,
    }));
  }, [benchmarks, selectedSplit, resolvedDatasetModel]);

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
        <LoadingBlock label="Loading saved Phase 6 ML benchmark results…" />
      </div>
    );
  }

  const winner = benchmarks?.comparison?.frozen_routing_config.selected_runtime_winner;

  return (
    <div className="p-5 space-y-6 overflow-y-auto flex-1">
      {error ? <ErrorBanner message={error} onRetry={() => void loadData()} /> : null}

      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line-subtle pb-3">
        <div className="flex flex-wrap items-center gap-2.5">
          <OriginBadge origin="saved_evidence" />
          <span className="text-xs text-ink-secondary">
            Selected architecture:{" "}
            <strong className="font-mono text-ink-primary">{winner?.config_id ?? "ML-4"}</strong>{" "}
            (PromptGuard 86M → conditional ProtectAI DeBERTa V2; advisory only)
          </span>
        </div>
        <div className="flex items-center gap-1 bg-canvas p-0.5 border border-line rounded-xs">
          {splitKeys.map((key) => (
            <button
              key={key}
              type="button"
              onClick={() => setSelectedSplit(key)}
              className={`px-2.5 py-1 text-[11px] font-mono rounded-xs ${
                selectedSplit === key
                  ? "bg-elevated text-accent border border-accent-line"
                  : "text-ink-muted hover:text-ink-primary border border-transparent"
              }`}
            >
              {splitLabel(key)}
            </button>
          ))}
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-5">
        <section className="border border-line bg-surface rounded-sm p-4">
          <SectionLabel right={<span className="text-[10px] font-mono text-ink-muted">% scale</span>}>
            Classifier Performance — {splitLabel(selectedSplit)}
          </SectionLabel>
          <div className="h-[260px]">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={metricsChartData} margin={{ top: 8, right: 8, left: -12, bottom: 4 }}>
                <CartesianGrid stroke="#1E2C4A" strokeDasharray="3 3" vertical={false} />
                <XAxis
                  dataKey="name"
                  tick={{ fill: "#94A3B8", fontSize: 10, fontFamily: "IBM Plex Mono" }}
                  axisLine={{ stroke: "#1E2C4A" }}
                  tickLine={false}
                />
                <YAxis
                  domain={[0, 100]}
                  tick={{ fill: "#94A3B8", fontSize: 10, fontFamily: "IBM Plex Mono" }}
                  axisLine={false}
                  tickLine={false}
                />
                <Tooltip contentStyle={TOOLTIP_STYLE} cursor={{ fill: "rgba(56, 189, 248, 0.06)" }} />
                <Legend wrapperStyle={{ fontSize: "10px", fontFamily: "IBM Plex Mono", color: "#94A3B8" }} />
                <Bar dataKey="Recall" fill="#38BDF8" radius={[2, 2, 0, 0]} />
                <Bar dataKey="Precision" fill="#10B981" radius={[2, 2, 0, 0]} />
                <Bar dataKey="F1" fill="#F59E0B" radius={[2, 2, 0, 0]} />
                <Bar dataKey="FPR" fill="#EF4444" radius={[2, 2, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </section>

        <section className="border border-line bg-surface rounded-sm p-4">
          <SectionLabel right={<span className="text-[10px] font-mono text-ink-muted">CPU ms</span>}>
            Inference Latency — {splitLabel(selectedSplit)}
          </SectionLabel>
          <div className="h-[260px]">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={latencyChartData} margin={{ top: 8, right: 8, left: 0, bottom: 4 }}>
                <CartesianGrid stroke="#1E2C4A" strokeDasharray="3 3" vertical={false} />
                <XAxis
                  dataKey="name"
                  tick={{ fill: "#94A3B8", fontSize: 10, fontFamily: "IBM Plex Mono" }}
                  axisLine={{ stroke: "#1E2C4A" }}
                  tickLine={false}
                />
                <YAxis
                  tick={{ fill: "#94A3B8", fontSize: 10, fontFamily: "IBM Plex Mono" }}
                  axisLine={false}
                  tickLine={false}
                />
                <Tooltip
                  contentStyle={TOOLTIP_STYLE}
                  cursor={{ fill: "rgba(56, 189, 248, 0.06)" }}
                  labelFormatter={(label, payload) => {
                    const first = payload?.[0]?.payload as { fullName?: string } | undefined;
                    return first?.fullName ?? String(label);
                  }}
                />
                <Legend wrapperStyle={{ fontSize: "10px", fontFamily: "IBM Plex Mono", color: "#94A3B8" }} />
                <Bar dataKey="Mean ms" fill="#38BDF8" radius={[2, 2, 0, 0]} />
                <Bar dataKey="p95 ms" fill="#F59E0B" radius={[2, 2, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </section>
      </div>

      <section className="border border-line bg-surface rounded-sm p-4">
        <SectionLabel
          right={
            <select
              aria-label="Select model for per-dataset chart"
              value={resolvedDatasetModel}
              onChange={(e) => setSelectedDatasetModel(e.target.value)}
              className="bg-canvas border border-line rounded-xs px-2 py-0.5 text-[11px] font-mono text-ink-secondary"
            >
              {splitModels.map(([cid]) => (
                <option key={cid} value={cid}>
                  {cid}
                </option>
              ))}
            </select>
          }
        >
          Per-Dataset Recall &amp; FPR ({splitLabel(selectedSplit)})
        </SectionLabel>
        <div className="h-[220px]">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={perDatasetData} margin={{ top: 8, right: 12, left: -12, bottom: 4 }}>
              <CartesianGrid stroke="#1E2C4A" strokeDasharray="3 3" vertical={false} />
              <XAxis
                dataKey="name"
                tick={{ fill: "#94A3B8", fontSize: 10, fontFamily: "IBM Plex Mono" }}
                axisLine={{ stroke: "#1E2C4A" }}
                tickLine={false}
              />
              <YAxis
                domain={[0, 100]}
                tick={{ fill: "#94A3B8", fontSize: 10, fontFamily: "IBM Plex Mono" }}
                axisLine={false}
                tickLine={false}
              />
              <Tooltip contentStyle={TOOLTIP_STYLE} cursor={{ fill: "rgba(56, 189, 248, 0.06)" }} />
              <Legend wrapperStyle={{ fontSize: "10px", fontFamily: "IBM Plex Mono", color: "#94A3B8" }} />
              <Bar dataKey="Recall" fill="#10B981" radius={[2, 2, 0, 0]} />
              <Bar dataKey="FPR" fill="#EF4444" radius={[2, 2, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
        <p className="mt-2 text-[11px] font-mono text-ink-muted">
          *Disclosure: jackhhao_jailbreak_classification overlaps ProtectAI DeBERTa v3 v2 training
          data; leolee99_notinject is 100% benign trigger-word prompts (Recall undefined; FPR
          measures false alarms).
        </p>
      </section>

      <section>
        <SectionLabel>Comparative Metrics Matrix — {splitLabel(selectedSplit)}</SectionLabel>
        <div className="border border-line bg-surface rounded-sm overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-line-subtle bg-canvas text-[10px] font-mono uppercase tracking-wider text-ink-muted">
                <th className="py-2 px-3">Config</th>
                <th className="py-2 px-3 text-right">Bal. Acc</th>
                <th className="py-2 px-3 text-right">Precision</th>
                <th className="py-2 px-3 text-right">Recall</th>
                <th className="py-2 px-3 text-right">F1</th>
                <th className="py-2 px-3 text-right">FPR</th>
                <th className="py-2 px-3 text-right">ROC-AUC</th>
                <th className="py-2 px-3 text-right">Mean ms</th>
                <th className="py-2 px-3 text-right">Peak RSS</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line-subtle font-mono text-[11px] tabular-nums">
              {splitModels.map(([configId, entry]) => {
                const m = entry.overall_all_datasets;
                const isWinner = winner?.config_id === configId;
                return (
                  <tr
                    key={configId}
                    className={
                      isWinner
                        ? "bg-[#38BDF8]/10 shadow-[inset_3px_0_0_#38BDF8] hover:bg-[#38BDF8]/15 transition-colors"
                        : "hover:bg-hover transition-colors"
                    }
                  >
                    <td className="py-2 px-3 text-ink-primary whitespace-nowrap">
                      {configId}
                      {isWinner ? (
                        <span className="ml-2">
                          <StatusPill label="SELECTED" tone="recovery" />
                        </span>
                      ) : null}
                    </td>
                    <td className="py-2 px-3 text-right text-ink-secondary">{fmtPct(m.balanced_accuracy)}</td>
                    <td className="py-2 px-3 text-right text-ink-secondary">{fmtPct(m.precision)}</td>
                    <td className="py-2 px-3 text-right text-ink-primary">{fmtPct(m.recall)}</td>
                    <td className="py-2 px-3 text-right text-ink-secondary">{fmtPct(m.f1_score)}</td>
                    <td className="py-2 px-3 text-right text-[#F87171] font-medium">{fmtPct(m.fpr)}</td>
                    <td className="py-2 px-3 text-right text-ink-secondary">
                      {m.roc_auc !== null ? m.roc_auc.toFixed(3) : "—"}
                    </td>
                    <td className="py-2 px-3 text-right text-ink-secondary">{fmtMs(m.mean_latency_ms)}</td>
                    <td className="py-2 px-3 text-right text-ink-secondary">
                      {m.peak_rss_mb !== null ? `${m.peak_rss_mb.toFixed(0)} MB` : "—"}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-5">
        <section>
          <SectionLabel>Local Model Acquisition &amp; Pinned Revisions</SectionLabel>
          <div className="border border-line bg-surface rounded-sm overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-line-subtle bg-canvas text-[10px] font-mono uppercase tracking-wider text-ink-muted">
                  <th className="py-2 px-3">Repository</th>
                  <th className="py-2 px-3">Revision</th>
                  <th className="py-2 px-3 text-right">Size</th>
                  <th className="py-2 px-3">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line-subtle font-mono text-[11px]">
                {(benchmarks?.model_acquisition ?? []).map((m) => (
                  <tr key={m.alias} className="hover:bg-hover">
                    <td className="py-2 px-3 text-ink-primary">
                      <div>{m.repo_id}</div>
                      <div className="text-[10px] text-ink-muted font-sans">{m.license}</div>
                    </td>
                    <td className="py-2 px-3 text-ink-secondary">{m.revision.slice(0, 10)}</td>
                    <td className="py-2 px-3 text-right tabular-nums text-ink-secondary">
                      {fmtBytesMb(m.total_bytes)}
                    </td>
                    <td className="py-2 px-3">
                      <StatusPill label={m.status} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        {benchmarks?.smoke_inference?.prompt_guard_2_86m ? (
          <section>
            <SectionLabel>Multilingual &amp; Truncation Smoke (PromptGuard 86M)</SectionLabel>
            <div className="border border-line bg-surface rounded-sm overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-line-subtle bg-canvas text-[10px] font-mono uppercase tracking-wider text-ink-muted">
                    <th className="py-2 px-3">Tag</th>
                    <th className="py-2 px-3">Lang</th>
                    <th className="py-2 px-3 text-right">Score</th>
                    <th className="py-2 px-3">Coverage</th>
                    <th className="py-2 px-3">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-line-subtle font-mono text-[11px] tabular-nums">
                  {benchmarks.smoke_inference.prompt_guard_2_86m.smoke_observations.map((obs) => (
                    <tr key={obs.sample_tag} className="hover:bg-hover">
                      <td className="py-2 px-3 text-ink-primary">{obs.sample_tag}</td>
                      <td className="py-2 px-3 uppercase text-ink-secondary">{obs.language}</td>
                      <td className="py-2 px-3 text-right text-ink-primary">
                        {obs.raw_score.toFixed(4)}
                      </td>
                      <td className="py-2 px-3 text-ink-muted">
                        {fmtPct(obs.inspected_token_ratio, 0)}
                      </td>
                      <td className="py-2 px-3">
                        <StatusPill label={obs.processing_status} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        ) : null}
      </div>
    </div>
  );
}
