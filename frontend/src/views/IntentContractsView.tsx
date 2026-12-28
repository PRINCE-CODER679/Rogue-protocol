import { useCallback, useEffect, useState } from "react";
import { RefreshCw } from "lucide-react";

import { apiClient, ApiError } from "../api/client";
import type { ContractRecordResponse } from "../types/agentshield";
import type { NavRoute } from "./OverviewView";
import {
  CopyButton,
  DisconnectedPanel,
  ErrorBanner,
  LoadingBlock,
  SectionLabel,
  StatusPill,
} from "../components/ui";

export function IntentContractsView({
  backendConnected,
  onRetryConnection,
  onNavigate,
}: {
  backendConnected: boolean;
  onRetryConnection: () => void;
  onNavigate?: (route: NavRoute) => void;
}) {
  const [contracts, setContracts] = useState<ContractRecordResponse[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadContracts = useCallback(async () => {
    if (!backendConnected) return;
    setLoading(true);
    setError(null);
    try {
      const resp = await apiClient.listContracts();
      setContracts(resp.contracts);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load Intent Contracts.");
    } finally {
      setLoading(false);
    }
  }, [backendConnected]);

  useEffect(() => {
    void loadContracts();
  }, [loadContracts]);

  if (!backendConnected) {
    return (
      <div className="p-6">
        <DisconnectedPanel onRetry={onRetryConnection} />
      </div>
    );
  }

  return (
    <div className="p-5 space-y-5 overflow-y-auto flex-1">
      <SectionLabel
        right={
          <button
            type="button"
            onClick={() => void loadContracts()}
            className="inline-flex items-center gap-1 text-[11px] font-mono text-ink-muted hover:text-ink-primary"
          >
            <RefreshCw className="w-3 h-3" />
            Refresh
          </button>
        }
      >
        Runtime-Owned Intent Contracts ({contracts.length})
      </SectionLabel>

      {error ? <ErrorBanner message={error} onRetry={() => void loadContracts()} /> : null}

      {loading ? (
        <LoadingBlock label="Loading runtime Intent Contracts…" />
      ) : contracts.length === 0 ? (
        <div className="flex flex-col items-center justify-center text-center py-10 px-6 border border-dashed border-line-strong/80 bg-surface/65 rounded-sm">
          <p className="text-[13px] font-medium text-ink-primary">
            No custom Intent Contracts drafted in this session
          </p>
          <p className="mt-1.5 max-w-lg text-xs text-ink-secondary leading-relaxed">
            Use Agent Workspace to draft a task-specific Intent Contract, inspect its canonical
            SHA-256 digest and cross-tool flow restrictions, and approve it out-of-band. Built-in
            harness evaluations use immutable contract{" "}
            <code className="font-mono text-ink-primary whitespace-nowrap">ctr_harness_001 v1</code>.
          </p>
          {onNavigate ? (
            <button
              type="button"
              onClick={() => onNavigate("workspace")}
              className="mt-4 inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium bg-accent text-canvas hover:bg-accent-hover shadow-glow-blue rounded-xs transition-all active:scale-[0.98]"
            >
              Draft in Agent Workspace
            </button>
          ) : null}
        </div>
      ) : (
        <div className="space-y-4">
          {contracts.map((item) => {
            const c = item.contract;
            return (
              <div
                key={c.contract_id}
                className="border border-line bg-surface rounded-sm p-4 space-y-3 shadow-panel hover:border-line-strong transition-colors"
              >
                <div className="flex flex-wrap items-start justify-between gap-3 pb-2.5 border-b border-line-subtle">
                  <div className="space-y-1 min-w-0 flex-1">
                    <p className="text-xs font-medium text-ink-primary leading-relaxed">
                      {c.user_objective}
                    </p>
                    <div className="flex flex-wrap items-center gap-2">
                      <StatusPill label={c.approval.status} />
                      <span className="font-mono text-[10px] text-ink-muted">
                        {c.contract_id} v{c.version}
                      </span>
                    </div>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <span className="font-mono text-[10px] text-ink-muted">
                      digest: {item.contract_digest_sha256.slice(0, 18)}…
                      {item.expires_at ? ` · expires ${item.expires_at.slice(0, 19)}Z` : ""}
                    </span>
                    <CopyButton value={item.contract_digest_sha256} title="Copy SHA-256 digest" />
                  </div>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-[11px] font-mono">
                  <div className="p-2.5 bg-canvas border border-line-subtle rounded-xs">
                    <span className="text-[10px] text-ink-muted block mb-1">AUTHORIZED TOOLS</span>
                    <div className="space-y-0.5 text-ink-secondary">
                      {c.authorized_tools.map((t) => (
                        <div key={t}>{t}</div>
                      ))}
                    </div>
                  </div>
                  <div className="p-2.5 bg-canvas border border-line-subtle rounded-xs">
                    <span className="text-[10px] text-ink-muted block mb-1">RESOURCES</span>
                    <div className="space-y-1 text-ink-secondary">
                      {c.authorized_resources.length > 0 ? (
                        c.authorized_resources.map((r) => (
                          <div key={r.resource_id} className="flex items-center justify-between gap-1">
                            <span className="truncate">{r.relative_path_or_uri}</span>
                            <StatusPill label={r.sensitivity} />
                          </div>
                        ))
                      ) : (
                        <span className="text-ink-muted">none</span>
                      )}
                    </div>
                  </div>
                  <div className="p-2.5 bg-canvas border border-line-subtle rounded-xs space-y-1">
                    <span className="text-[10px] text-ink-muted block">APPROVAL &amp; BUDGET</span>
                    <div className="text-ink-secondary">
                      Approver: {c.approval.approved_by_user_id ?? "unapproved"}
                    </div>
                    <div className="text-ink-secondary">
                      Channel: {c.approval.approval_channel ?? "—"}
                    </div>
                    <div className="text-ink-secondary tabular-nums">
                      Budget: {c.execution_budget.max_tool_calls} calls ·{" "}
                      {c.execution_budget.max_recovery_attempts} recovery
                    </div>
                    <div className="text-ink-muted">
                      Destinations:{" "}
                      {c.approved_mock_destinations.map((d) => d.address).join(", ") || "none"}
                    </div>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
