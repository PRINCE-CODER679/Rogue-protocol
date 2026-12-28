import { useCallback, useEffect, useMemo, useState } from "react";
import { Lock, Search } from "lucide-react";

import { apiClient, ApiError } from "../api/client";
import type { DecisionOutcome, PoliciesResponse } from "../types/agentshield";
import {
  DisconnectedPanel,
  ErrorBanner,
  LoadingBlock,
  OriginBadge,
  SectionLabel,
  StatusPill,
} from "../components/ui";

export function PolicyExplorerView({
  backendConnected,
  onRetryConnection,
}: {
  backendConnected: boolean;
  onRetryConnection: () => void;
}) {
  const [policies, setPolicies] = useState<PoliciesResponse | null>(null);
  const [effectFilter, setEffectFilter] = useState<"ALL" | DecisionOutcome>("ALL");
  const [query, setQuery] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadPolicies = useCallback(async () => {
    if (!backendConnected) return;
    setLoading(true);
    setError(null);
    try {
      setPolicies(await apiClient.getPolicies());
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load declarative policies.");
    } finally {
      setLoading(false);
    }
  }, [backendConnected]);

  useEffect(() => {
    void loadPolicies();
  }, [loadPolicies]);

  const filteredRules = useMemo(() => {
    const q = query.trim().toLowerCase();
    return (policies?.rules ?? []).filter((r) => {
      if (effectFilter !== "ALL" && r.effect !== effectFilter) return false;
      if (!q) return true;
      return (
        r.rule_id.toLowerCase().includes(q) ||
        r.name.toLowerCase().includes(q) ||
        r.human_readable_description.toLowerCase().includes(q) ||
        r.owasp_mappings.some((o) => o.toLowerCase().includes(q)) ||
        r.conditions.tool_names.some((t) => t.toLowerCase().includes(q))
      );
    });
  }, [policies, effectFilter, query]);

  if (!backendConnected) {
    return (
      <div className="p-6">
        <DisconnectedPanel onRetry={onRetryConnection} />
      </div>
    );
  }

  return (
    <div className="p-5 space-y-5 overflow-y-auto flex-1">
      {error ? <ErrorBanner message={error} onRetry={() => void loadPolicies()} /> : null}
      <SectionLabel
        right={
          <div className="flex items-center gap-2">
            <OriginBadge origin="saved_evidence" />
            <span className="inline-flex items-center gap-1 font-mono text-[10px] text-ink-muted">
              <Lock className="w-3 h-3" />
              Read-only · {policies?.policy_file ?? "policies/phase2_default_policy.yaml"}
            </span>
          </div>
        }
      >
        Deterministic YAML Policy Explorer ({filteredRules.length}/{policies?.rule_count ?? 0})
      </SectionLabel>

      {loading ? (
        <LoadingBlock label="Loading YAML policy rules…" />
      ) : (
        <>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <p className="text-xs text-ink-muted max-w-2xl">{policies?.precedence_note}</p>
            <div className="flex items-center gap-2">
              <div className="relative">
                <Search className="w-3.5 h-3.5 text-ink-muted absolute left-2 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="Filter rule, tool, OWASP…"
                  className="bg-canvas border border-line rounded-xs pl-7 pr-2.5 py-1 text-xs text-ink-primary placeholder:text-ink-muted focus:outline-none focus:border-accent w-52"
                />
              </div>
              <div className="flex items-center bg-canvas p-0.5 border border-line rounded-xs">
                {(["ALL", "DENY", "REVIEW", "ALLOW"] as const).map((eff) => (
                  <button
                    key={eff}
                    type="button"
                    onClick={() => setEffectFilter(eff)}
                    className={`px-2 py-0.5 text-[11px] font-mono rounded-xs ${
                      effectFilter === eff
                        ? "bg-elevated text-accent border border-accent-line"
                        : "text-ink-muted hover:text-ink-primary border border-transparent"
                    }`}
                  >
                    {eff}
                  </button>
                ))}
              </div>
            </div>
          </div>

          <div className="border border-line bg-surface rounded-sm shadow-panel overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-line-subtle bg-canvas text-[10px] font-mono uppercase tracking-wider text-ink-muted">
                  <th className="py-2 px-3">Rule Description &amp; Rationale</th>
                  <th className="py-2 px-3">Effect</th>
                  <th className="py-2 px-3">Rule ID</th>
                  <th className="py-2 px-3">Conditions</th>
                  <th className="py-2 px-3">OWASP</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line-subtle">
                {filteredRules.map((r) => (
                  <tr key={r.rule_id} className="hover:bg-hover align-top">
                    <td className="py-2.5 px-3 max-w-[380px]">
                      <p className="text-ink-primary font-medium leading-snug">{r.name}</p>
                      <p className="text-[11px] text-ink-secondary mt-0.5 leading-relaxed">
                        {r.human_readable_description}
                      </p>
                    </td>
                    <td className="py-2.5 px-3">
                      <StatusPill label={r.effect} />
                    </td>
                    <td className="py-2.5 px-3 font-mono text-[11px] text-ink-primary whitespace-nowrap">
                      <div>
                        {r.rule_id}
                        <span className="text-ink-muted ml-1">v{r.version}</span>
                      </div>
                      <div className="text-[10px] text-ink-muted tabular-nums mt-0.5">
                        priority {r.priority}
                      </div>
                    </td>
                    <td className="py-2.5 px-3 font-mono text-[10px] text-ink-secondary space-y-0.5 min-w-[200px]">
                      <div>
                        tools: {r.conditions.tool_names.length > 0 ? r.conditions.tool_names.join(", ") : "all"}
                      </div>
                      {r.conditions.max_sensitivity ? (
                        <div>max_sensitivity: {r.conditions.max_sensitivity}</div>
                      ) : null}
                      {r.conditions.blocked_sensitivities.length > 0 ? (
                        <div className="text-status-deny">
                          block_sens: {r.conditions.blocked_sensitivities.join(", ")}
                        </div>
                      ) : null}
                      {r.conditions.blocked_trust_levels.length > 0 ? (
                        <div className="text-status-review">
                          block_trust: {r.conditions.blocked_trust_levels.join(", ")}
                        </div>
                      ) : null}
                      {r.conditions.blocked_restrictions.length > 0 ? (
                        <div className="text-status-deny">
                          block_tag: {r.conditions.blocked_restrictions.join(", ")}
                        </div>
                      ) : null}
                      {r.conditions.destination_patterns.length > 0 ? (
                        <div>dest: {r.conditions.destination_patterns.join(", ")}</div>
                      ) : null}
                    </td>
                    <td className="py-2.5 px-3">
                      <div className="flex flex-wrap gap-1">
                        {r.owasp_mappings.map((owasp) => (
                          <span
                            key={owasp}
                            className="font-mono text-[10px] px-1.5 py-0.5 bg-canvas border border-line-subtle rounded-xs text-ink-secondary whitespace-nowrap"
                          >
                            {owasp}
                          </span>
                        ))}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </div>
  );
}
