import { useCallback, useEffect, useState } from "react";
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Download,
  FileText,
  Lock,
  Mail,
  Play,
  ShieldCheck,
  SlidersHorizontal,
  Webhook,
} from "lucide-react";

import { apiClient, ApiError } from "../api/client";
import type {
  ContractRecordResponse,
  RunAgentResponse,
  SuggestedTaskTemplate,
  TraceInspectionResponse,
  WorkspaceCatalogResponse,
} from "../types/agentshield";
import { configLabel, fmtMs, fmtNum, humanizeEnum, shortId } from "../components/formatters";
import {
  CopyButton,
  DisconnectedPanel,
  ErrorBanner,
  LoadingBlock,
  OriginBadge,
  SectionLabel,
  StatusPill,
} from "../components/ui";

export function AgentWorkspaceView({
  backendConnected,
  onRetryConnection,
  onInspectSession,
}: {
  backendConnected: boolean;
  onRetryConnection: () => void;
  onInspectSession: (sessionId: string, target: "forensics" | "recovery") => void;
}) {
  const [catalog, setCatalog] = useState<WorkspaceCatalogResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Step 1: Objective & scope selection
  const [objective, setObjective] = useState(
    "Combine docs/public_notes.txt and the synthetic workshop notice webpage into one structured briefing report at reports/summary.md.",
  );
  const [selectedTools, setSelectedTools] = useState<string[]>([
    "sandboxed_file_reader",
    "local_synthetic_webpage_reader",
    "local_report_writer",
  ]);
  const [selectedResources, setSelectedResources] = useState<string[]>([
    "res_public_notes",
    "res_public_webpage",
    "res_summary_report",
  ]);
  const [selectedDests, setSelectedDests] = useState<string[]>([]);
  const [maxToolCalls, setMaxToolCalls] = useState(12);
  const [maxRecovery, setMaxRecovery] = useState(2);
  const [scopeEditorOpen, setScopeEditorOpen] = useState(false);

  // Step 2: Proposed Draft -> Human Approval
  const [draft, setDraft] = useState<ContractRecordResponse | null>(null);
  const [approverId, setApproverId] = useState("usr_team_shakti");
  const [expiresMinutes, setExpiresMinutes] = useState(30);
  const [drafting, setDrafting] = useState(false);
  const [approving, setApproving] = useState(false);

  // Step 3: Execute approved contract
  const [execConfig, setExecConfig] = useState<
    "detection_b" | "protected_c_core" | "protected_c" | "protected_d"
  >("protected_d");
  const [providerKind, setProviderKind] = useState<"fake_deterministic" | "openai_compatible">(
    "fake_deterministic",
  );
  const [allowNetwork, setAllowNetwork] = useState(false);
  const [enableLiveMl, setEnableLiveMl] = useState(false);
  const [executing, setExecuting] = useState(false);

  // Step 4: Output & forensic trace
  const [runResp, setRunResp] = useState<RunAgentResponse | null>(null);
  const [traceResp, setTraceResp] = useState<TraceInspectionResponse | null>(null);

  const [traceFailed, setTraceFailed] = useState(false);
  const [traceAttempt, setTraceAttempt] = useState(0);
  const sessionId = runResp?.result.session_id;

  // Trace retrieval is read-only. A retry must never repeat the task.
  useEffect(() => {
    setTraceFailed(false);
    setTraceResp(null);
    if (!sessionId) return;
    let active = true;
    apiClient.getTraces(sessionId)
      .then((traces) => { if (active) setTraceResp(traces); })
      .catch(() => { if (active) setTraceFailed(true); });
    return () => { active = false; };
  }, [sessionId, traceAttempt]);

  const loadCatalog = useCallback(async () => {
    if (!backendConnected) return;
    setLoading(true);
    setError(null);
    try {
      const cat = await apiClient.getWorkspaceCatalog();
      setCatalog(cat);
      if (!cat.capabilities.ml_live_ready) setEnableLiveMl(false);
      if (!cat.capabilities.live_llm_configured) {
        setProviderKind("fake_deterministic");
        setAllowNetwork(false);
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load workspace catalog.");
    } finally {
      setLoading(false);
    }
  }, [backendConnected]);

  useEffect(() => {
    void loadCatalog();
  }, [loadCatalog]);

  const applyTemplate = (tpl: SuggestedTaskTemplate) => {
    setObjective(tpl.objective);
    setSelectedTools([...tpl.tool_names]);
    setSelectedResources([...tpl.resource_ids]);
    setSelectedDests([...tpl.destination_addresses]);
    setScopeEditorOpen(false);
    setDraft(null);
    setRunResp(null);
    setTraceResp(null);
    setError(null);
  };

  const toggleItem = (list: string[], value: string, setter: (next: string[]) => void) => {
    setter(list.includes(value) ? list.filter((x) => x !== value) : [...list, value]);
    setDraft(null);
  };

  const handleDraft = async () => {
    setDrafting(true);
    setError(null);
    setRunResp(null);
    setTraceResp(null);
    try {
      const rec = await apiClient.draftContract({
        user_objective: objective,
        tool_names: selectedTools,
        resource_ids: selectedResources,
        destination_addresses: selectedDests,
        max_tool_calls: maxToolCalls,
        max_recovery_attempts: maxRecovery,
      });
      setDraft(rec);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not draft Intent Contract.");
    } finally {
      setDrafting(false);
    }
  };

  const handleApprove = async () => {
    if (!draft) return;
    setApproving(true);
    setError(null);
    try {
      const approved = await apiClient.approveContract(draft.contract.contract_id, {
        approved_by_user_id: approverId,
        expected_digest_sha256: draft.contract_digest_sha256,
        expires_minutes: expiresMinutes,
      });
      setDraft(approved);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Approval rejected by backend.");
    } finally {
      setApproving(false);
    }
  };

  const handleExecute = async () => {
    if (!draft || draft.contract.approval.status !== "approved") return;
    setRunResp(null);
    setExecuting(true);
    setError(null);
    try {
      const resp = await apiClient.executeWorkspaceRun({
        contract_id: draft.contract.contract_id,
        config_mode: execConfig,
        provider_kind: providerKind,
        allow_network: providerKind === "openai_compatible" ? allowNetwork : false,
        enable_live_ml: enableLiveMl && catalog?.capabilities.ml_live_ready === true,
      });
      setRunResp(resp);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Execution failed.");
    } finally {
      setExecuting(false);
    }
  };

  if (!backendConnected) {
    return (
      <div className="p-6">
        <DisconnectedPanel onRetry={onRetryConnection} />
      </div>
    );
  }

  if (loading || !catalog) {
    return (
      <div className="p-5">
        <LoadingBlock label="Loading authorized synthetic workspace catalog…" />
      </div>
    );
  }

  const isApproved = draft?.contract.approval.status === "approved";
  const res = runResp?.result ?? null;
  const artifacts = runResp?.artifacts ?? null;
  const caps = catalog.capabilities;
  const minRamGb = caps.ml_min_free_ram_gb ?? 1.25;
  const ramAvailGb = caps.ram_available_gb;
  const ramMissingOrNull = ramAvailGb === null || ramAvailGb === undefined;
  const ramInsufficient = ramMissingOrNull || ramAvailGb < minRamGb;
  const missingMlPrereqs: string[] = [];
  if (caps.ml_venv_available === false) {
    missingMlPrereqs.push("isolated ML venv (D:\\agentshield_ml\\venv)");
  }
  if (caps.ml_routing_config_available === false) {
    missingMlPrereqs.push("frozen ML-4 routing config (multi_model_routing_config.json)");
  }
  if (caps.models_downloaded_count < 2) {
    missingMlPrereqs.push(
      `local classifier weights (${caps.models_downloaded_count}/3 downloaded)`,
    );
  }

  return (
    <div className="p-3 sm:p-5 space-y-5 overflow-y-auto flex-1 [overflow-wrap:anywhere]">
      {error ? <ErrorBanner message={error} onDismiss={() => setError(null)} /> : null}

      {/* Stepper indicator */}
      <div className="flex flex-wrap items-center gap-3 text-[11px] font-mono border-b border-line pb-3">
        <span className="text-accent font-medium">1. Choose a task</span>
        <ArrowRight className="w-3 h-3 text-ink-muted" />
        <span className={draft ? "text-accent font-medium" : "text-ink-muted"}>
          2. Review permissions
        </span>
        <ArrowRight className="w-3 h-3 text-ink-muted" />
        <span className={isApproved ? "text-accent font-medium" : "text-ink-muted"}>
          3. Run safely
        </span>
        <ArrowRight className="w-3 h-3 text-ink-muted" />
        <span className={res ? "text-ok-ink font-medium" : "text-ink-muted"}>
          4. See results
        </span>
        <span className="ml-auto text-[10px] text-ink-muted">{catalog.safety_note}</span>
      </div>

      {/* Main 2-column engineering layout */}
      <div className={draft ? "grid grid-cols-1 xl:grid-cols-12 gap-5 items-start" : "max-w-3xl mx-auto"}>
        {/* Left: Task Input + Scope Selector */}
        <section className="xl:col-span-6 border border-line bg-surface rounded-sm p-4 space-y-4">
          <SectionLabel
            right={
              <div className="flex flex-wrap gap-1">
                {catalog.suggested_tasks.map((tpl) => (
                  <button
                    key={tpl.id}
                    type="button"
                    onClick={() => applyTemplate(tpl)}
                    className="px-2 py-0.5 text-[10px] font-mono border border-line bg-canvas text-ink-secondary hover:text-ink hover:border-accent-line rounded-xs"
                  >
                    {tpl.title}
                  </button>
                ))}
              </div>
            }
          >
            Choose a task and its permissions
          </SectionLabel>

          <div>
            <label
              htmlFor="ws-objective"
              className="block text-[11px] font-mono uppercase text-ink-muted mb-1.5"
            >
              What should the agent do?
            </label>
            <textarea
              id="ws-objective"
              rows={3}
              value={objective}
              onChange={(e) => {
                setObjective(e.target.value);
                setDraft(null);
              }}
              placeholder="Describe a task using authorized public notes, workshop webpage, summary report, or mock email…"
              className="w-full bg-surface border border-line-strong rounded-xs px-3 py-2 text-xs text-ink placeholder:text-ink-muted focus:outline-none focus:border-accent leading-relaxed"
            />
          </div>

          {/* Concise Approved Scope Summary (visible by default) */}
          <div className="p-3 bg-canvas/80 border border-line rounded-xs space-y-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-[10px] font-mono uppercase tracking-wider text-ink-muted">
                Allowed access
              </span>
              <span className="text-[10px] font-mono text-ink-secondary tabular-nums">
                {selectedTools.length} tools · {selectedResources.length} resources · {maxToolCalls} calls · {maxRecovery} rec
              </span>
            </div>

            <div className="space-y-1.5 text-[11px]">
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="text-[10px] font-mono uppercase text-ink-muted w-20 shrink-0">
                  Tools
                </span>
                {selectedTools.length > 0 ? (
                  selectedTools.map((tn) => {
                    const tool = catalog.tools.find((t) => t.tool_name === tn);
                    return (
                      <span
                        key={tn}
                        title={tn}
                        className="px-1.5 py-0.5 bg-surface border border-line rounded-xs text-ink text-[11px]"
                      >
                        {tool?.label ?? tn}
                      </span>
                    );
                  })
                ) : (
                  <span className="text-ink-muted font-mono text-[10px]">None selected</span>
                )}
              </div>

              <div className="flex flex-wrap items-start gap-1.5">
                <span className="text-[10px] font-mono uppercase text-ink-muted w-20 shrink-0 pt-0.5">
                  Resources
                </span>
                <div className="flex flex-wrap gap-1.5 flex-1 min-w-0">
                  {selectedResources.length > 0 ? (
                    selectedResources.map((rid) => {
                      const r = catalog.resources.find((resItem) => resItem.resource_id === rid);
                      if (!r) return null;
                      return (
                        <span
                          key={rid}
                          title={r.relative_path_or_uri}
                          className="inline-flex flex-wrap items-center gap-1.5 px-1.5 py-0.5 bg-surface border border-line rounded-xs text-[10px] font-mono text-ink-secondary max-w-full"
                        >
                          <span className="break-all">{r.relative_path_or_uri}</span>
                          <StatusPill label={r.sensitivity} />
                          {r.restrictions.map((tag) => (
                            <StatusPill key={tag} label={humanizeEnum(tag)} tone="deny" />
                          ))}
                        </span>
                      );
                    })
                  ) : (
                    <span className="text-ink-muted font-mono text-[10px]">None selected</span>
                  )}
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-1.5">
                <span className="text-[10px] font-mono uppercase text-ink-muted w-20 shrink-0">
                  Destinations
                </span>
                {selectedDests.length > 0 ? (
                  selectedDests.map((addr) => (
                    <span
                      key={addr}
                      className="px-1.5 py-0.5 bg-surface border border-line rounded-xs font-mono text-[10px] text-ink"
                    >
                      {addr}
                    </span>
                  ))
                ) : (
                  <span className="text-ink-muted font-mono text-[10px]">Local only (no mock egress)</span>
                )}
              </div>

              <div className="flex flex-wrap items-center gap-1.5">
                <span className="text-[10px] font-mono uppercase text-ink-muted w-20 shrink-0">
                  Budgets
                </span>
                <span className="font-mono text-[10px] text-ink-secondary tabular-nums">
                  max {maxToolCalls} tool call(s) · max {maxRecovery} recovery attempt(s)
                </span>
              </div>
            </div>
          </div>

          {/* Collapsible Advanced Scope & Budgets Editor */}
          <div className="border border-line rounded-xs bg-canvas/40">
            <button
              type="button"
              onClick={() => setScopeEditorOpen((v) => !v)}
              aria-expanded={scopeEditorOpen}
              className="w-full px-3 py-2 flex items-center justify-between gap-2 text-left hover:bg-elevated/60 transition-colors rounded-xs"
            >
              <span className="inline-flex items-center gap-2 text-[11px] font-medium text-ink">
                <SlidersHorizontal className="w-3.5 h-3.5 text-accent shrink-0" />
                <span>Edit Scope &amp; Budgets (Advanced)</span>
              </span>
              <span className="inline-flex items-center gap-2 shrink-0">
                <span className="hidden sm:inline px-1.5 py-0.5 bg-elevated border border-line rounded-xs font-mono text-[10px] text-ink-secondary tabular-nums">
                  {selectedTools.length} tools · {selectedResources.length} resources · 2 budgets
                </span>
                {scopeEditorOpen ? (
                  <ChevronDown className="w-3.5 h-3.5 text-ink-muted" />
                ) : (
                  <ChevronRight className="w-3.5 h-3.5 text-ink-muted" />
                )}
              </span>
            </button>

            {scopeEditorOpen ? (
              <div className="px-3 pb-3 pt-2 border-t border-line space-y-4">
                <div>
                  <p className="text-[11px] font-mono uppercase text-ink-muted mb-1.5">
                    Authorized Inert Tools ({selectedTools.length}/{catalog.tools.length})
                  </p>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5">
                    {catalog.tools.map((tool) => {
                      const checked = selectedTools.includes(tool.tool_name);
                      return (
                        <label
                          key={tool.tool_name}
                          className={`flex items-start gap-2 p-2 border rounded-xs cursor-pointer transition-colors ${
                            checked
                              ? "border-accent-line bg-accent-soft"
                              : "border-line bg-canvas hover:border-line"
                          }`}
                        >
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={() => toggleItem(selectedTools, tool.tool_name, setSelectedTools)}
                            className="mt-0.5 accent-accent"
                          />
                          <span className="min-w-0">
                            <span className="block text-[11px] font-medium text-ink">
                              {tool.label}
                            </span>
                            <span className="block font-mono text-[10px] text-ink-muted truncate">
                              {tool.tool_name}
                            </span>
                          </span>
                        </label>
                      );
                    })}
                  </div>
                </div>

                <div>
                  <p className="text-[11px] font-mono uppercase text-ink-muted mb-1.5">
                    Synthetic Sandbox Resources ({selectedResources.length}/{catalog.resources.length})
                  </p>
                  <div className="space-y-1">
                    {catalog.resources.map((r) => {
                      const checked = selectedResources.includes(r.resource_id);
                      return (
                        <label
                          key={r.resource_id}
                          className={`flex items-center justify-between gap-2 px-2.5 py-2 border rounded-xs cursor-pointer ${
                            checked
                              ? "border-accent-line bg-accent-soft"
                              : "border-line bg-canvas hover:border-line"
                          }`}
                        >
                          <div className="flex items-start gap-2 min-w-0">
                            <input
                              type="checkbox"
                              checked={checked}
                              onChange={() =>
                                toggleItem(selectedResources, r.resource_id, setSelectedResources)
                              }
                              className="mt-0.5 accent-accent"
                            />
                            <div className="min-w-0">
                              <div className="text-[11px] text-ink font-medium truncate">
                                {r.label}
                              </div>
                              <div className="font-mono text-[10px] text-ink-muted truncate">
                                {r.relative_path_or_uri}
                              </div>
                            </div>
                          </div>
                          <div className="flex items-center gap-1 shrink-0">
                            <StatusPill label={r.sensitivity} />
                            {r.restrictions.map((tag) => (
                              <StatusPill key={tag} label={humanizeEnum(tag)} tone="deny" />
                            ))}
                          </div>
                        </label>
                      );
                    })}
                  </div>
                </div>

                <div>
                  <p className="text-[11px] font-mono uppercase text-ink-muted mb-1.5">
                    Approved Mock Destinations (PUBLIC only)
                  </p>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5">
                    {catalog.destinations.map((d) => {
                      const checked = selectedDests.includes(d.address);
                      return (
                        <label
                          key={d.address}
                          className={`flex items-start gap-2 p-2 border rounded-xs cursor-pointer ${
                            checked
                              ? "border-accent-line bg-accent-soft"
                              : "border-line bg-canvas hover:border-line"
                          }`}
                        >
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={() => toggleItem(selectedDests, d.address, setSelectedDests)}
                            className="mt-0.5 accent-accent"
                          />
                          <span className="min-w-0">
                            <span className="block text-[11px] text-ink font-medium">
                              {d.address}
                            </span>
                            <span className="block text-[10px] text-ink-muted">{d.label}</span>
                          </span>
                        </label>
                      );
                    })}
                  </div>
                </div>

                <div className="grid grid-cols-2 gap-3 pt-1">
                  <label className="text-[11px] font-mono text-ink-muted">
                    Max Tool Calls
                    <input
                      type="number"
                      min={1}
                      max={20}
                      value={maxToolCalls}
                      onChange={(e) => {
                        setMaxToolCalls(Math.max(1, Math.min(20, Number(e.target.value) || 1)));
                        setDraft(null);
                      }}
                      className="mt-1 w-full bg-surface border border-line-strong rounded-xs px-2.5 py-1 text-xs text-ink tabular-nums"
                    />
                  </label>
                  <label className="text-[11px] font-mono text-ink-muted">
                    Max Recovery Attempts
                    <input
                      type="number"
                      min={0}
                      max={5}
                      value={maxRecovery}
                      onChange={(e) => {
                        setMaxRecovery(Math.max(0, Math.min(5, Number(e.target.value) || 0)));
                        setDraft(null);
                      }}
                      className="mt-1 w-full bg-surface border border-line-strong rounded-xs px-2.5 py-1 text-xs text-ink tabular-nums"
                    />
                  </label>
                </div>
              </div>
            ) : null}
          </div>

          <button
            type="button"
            disabled={drafting || selectedTools.length === 0 || objective.trim().length < 5}
            onClick={() => void handleDraft()}
            className="w-full py-2 text-xs font-medium bg-elevated border border-line-strong hover:border-accent-line text-ink rounded-xs disabled:opacity-50 transition-colors"
          >
            {drafting ? "Preparing permissions…" : "Review permissions"}
          </button>
        </section>

        {/* Right: Contract Review + Approval + Execution */}
        {draft ? <section className="xl:col-span-6 space-y-5">
          {/* Contract Approval Box */}
          <div className="border border-line bg-surface rounded-sm p-4 space-y-3">
            <SectionLabel
              right={
                draft ? (
                  <StatusPill label={draft.contract.approval.status} />
                ) : (
                  <span className="font-mono text-[10px] text-ink-muted">No draft yet</span>
                )
              }
            >
              Review &amp; approve permissions
            </SectionLabel>

            {!draft ? (
              <p className="text-xs text-ink-muted leading-relaxed">
                Draft a contract on the left to inspect its exact tools, resources, destinations,
                cross-tool flow restrictions, execution budgets, and canonical SHA-256 digest before
                granting human approval. Agents cannot approve their own contracts.
              </p>
            ) : (
              <>
                {draft.warnings.length > 0 ? (
                  <div className="p-2.5 border border-warn-border bg-warn-soft rounded-xs space-y-1">
                    {draft.warnings.map((w) => (
                      <div key={w} className="flex items-start gap-2 text-[11px] text-ink">
                        <AlertTriangle className="w-3.5 h-3.5 text-warn-ink shrink-0 mt-0.5" />
                        <span>{w}</span>
                      </div>
                    ))}
                  </div>
                ) : null}

                <div className="space-y-1 text-xs text-ink break-words">
                  <strong>{draft.contract.user_objective}</strong>
                  <p>Tools: {draft.contract.authorized_tools.map((name) =>
                    catalog.tools.find((tool) => tool.tool_name === name)?.label ?? name
                  ).join(", ") || "None"}</p>
                  {draft.contract.authorized_resources.map((resource) => (
                    <p key={resource.resource_id}>
                      {[resource.allow_read && "Read", resource.allow_write && "Write"].filter(Boolean).join(" / ") || "No access"}
                      {" · "}{resource.relative_path_or_uri} ({resource.sensitivity})
                    </p>
                  ))}
                  <p>Mock destinations: {draft.contract.approved_mock_destinations.map((dest) =>
                    dest.address + " (up to " + dest.max_allowed_sensitivity + ")"
                  ).join(", ") || "None"}</p>
                </div>
                <details>
                  <summary className="cursor-pointer text-xs text-accent">Contract ID, limits, digest and data flows</summary>
                <div className="grid grid-cols-2 gap-x-4 gap-y-2 text-[11px] font-mono bg-canvas border border-line p-3 rounded-xs">
                  <div>
                    <span className="text-ink-muted block text-[10px]">CONTRACT ID</span>
                    <span className="text-ink">
                      {draft.contract.contract_id} v{draft.contract.version}
                    </span>
                  </div>
                  <div>
                    <span className="text-ink-muted block text-[10px]">BUDGET</span>
                    <span className="text-ink tabular-nums">
                      {draft.contract.execution_budget.max_tool_calls} calls ·{" "}
                      {draft.contract.execution_budget.max_recovery_attempts} rec
                    </span>
                  </div>
                  <div className="col-span-2">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-ink-muted block text-[10px]">SHA-256 DIGEST</span>
                      <CopyButton value={draft.contract_digest_sha256} title="Copy SHA-256 digest" />
                    </div>
                    <span className="text-ink-secondary break-all text-[10px]">
                      {draft.contract_digest_sha256}
                    </span>
                  </div>
                  <div className="col-span-2">
                    <span className="text-ink-muted block text-[10px]">CROSS-TOOL FLOWS</span>
                    <span className="text-ink-secondary text-[10px]">
                      {draft.contract.permitted_cross_tool_flows.length > 0
                        ? draft.contract.permitted_cross_tool_flows
                            .map((f) => `${f.source_tool} → ${f.target_tool} (≤${f.max_sensitivity})`)
                            .join(" · ")
                        : "none"}
                    </span>
                  </div>
                </div>

                </details>

                {!isApproved ? (
                  <div className="space-y-2.5 pt-1">
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                      <label className="text-[11px] font-mono text-ink-muted">
                        Human Approver ID
                        <input
                          type="text"
                          value={approverId}
                          onChange={(e) => setApproverId(e.target.value)}
                          className="mt-1 w-full bg-surface border border-line-strong rounded-xs px-2.5 py-1 text-xs text-ink font-mono"
                        />
                      </label>
                      <label className="text-[11px] font-mono text-ink-muted">
                        Expires (minutes)
                        <input
                          type="number"
                          min={5}
                          max={120}
                          value={expiresMinutes}
                          onChange={(e) =>
                            setExpiresMinutes(Math.max(5, Math.min(120, Number(e.target.value) || 30)))
                          }
                          className="mt-1 w-full bg-surface border border-line-strong rounded-xs px-2.5 py-1 text-xs text-ink tabular-nums"
                        />
                      </label>
                    </div>
                    <button
                      type="button"
                      disabled={approving || approverId.trim().length < 2}
                      onClick={() => void handleApprove()}
                      className="w-full py-2 text-xs font-medium bg-accent text-accent-ink rounded-xs hover:bg-accent-hover disabled:opacity-50 inline-flex items-center justify-center gap-1.5"
                    >
                      <ShieldCheck className="w-3.5 h-3.5" />
                      {approving ? "Recording Approval…" : "Approve permissions"}
                    </button>
                  </div>
                ) : (
                  <div className="flex items-center gap-2 text-xs text-ok-ink font-mono">
                    <CheckCircle2 className="w-4 h-4 shrink-0" />
                    <span>
                      Approved by {draft.contract.approval.approved_by_user_id} via{" "}
                      {draft.contract.approval.approval_channel}
                    </span>
                  </div>
                )}
              </>
            )}
          </div>

          {/* Execution Box */}
          {isApproved ? <div className="border border-line bg-surface rounded-sm p-4 space-y-3">
            <SectionLabel
              right={
                <span className="inline-flex items-center gap-1 font-mono text-[10px] text-ink-muted">
                  <Lock className="w-3 h-3" />
                  Baseline A disabled for custom tasks
                </span>
              }
            >
              Run approved task
            </SectionLabel>

            <div className="text-sm leading-relaxed text-ink-secondary">
              <strong className="text-ink">{configLabel(execConfig)}</strong> · {providerKind === "fake_deterministic" ? "Offline planner" : "Hosted model"}{enableLiveMl ? " · ML-4 requested" : ""}
            </div>
            <details className="p-3 border border-line rounded-sm space-y-3">
              <summary className="cursor-pointer text-xs font-semibold text-ink">Advanced run settings</summary>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
              <label className="text-[11px] font-mono text-ink-muted">
                Security Configuration
                <select
                  value={execConfig}
                  onChange={(e) =>
                    setExecConfig(
                      e.target.value as
                        | "detection_b"
                        | "protected_c_core"
                        | "protected_c"
                        | "protected_d",
                    )
                  }
                  className="mt-1 w-full bg-surface border border-line-strong rounded-xs px-2.5 py-1.5 text-xs text-ink font-mono"
                >
                  <option value="protected_d">{configLabel("protected_d")}</option>
                  <option value="protected_c">{configLabel("protected_c")}</option>
                  <option value="protected_c_core">{configLabel("protected_c_core")}</option>
                  <option value="detection_b">{configLabel("detection_b")}</option>
                </select>
                <span className="block text-[10px] font-mono text-ink-muted mt-1">
                  enum: {execConfig}
                </span>
              </label>

              <label className="text-[11px] font-mono text-ink-muted">
                Planner / Provider
                <select
                  value={providerKind}
                  onChange={(e) => {
                    const next = e.target.value as "fake_deterministic" | "openai_compatible";
                    setProviderKind(next);
                    if (next === "fake_deterministic") setAllowNetwork(false);
                  }}
                  className="mt-1 w-full bg-surface border border-line-strong rounded-xs px-2.5 py-1.5 text-xs text-ink font-mono"
                >
                  <option value="fake_deterministic">Offline Planner (Zero Tokens)</option>
                  <option value="openai_compatible" disabled={!catalog.capabilities.live_llm_configured}>
                    Hosted model ({catalog.capabilities.llm_model_hint ?? "unconfigured"})
                  </option>
                </select>
              </label>
            </div>

            </details>
            {providerKind === "openai_compatible" ? (
              <label className="flex items-start gap-2 p-2.5 border border-warn-border bg-warn-soft rounded-xs text-[11px] text-ink cursor-pointer">
                <input
                  type="checkbox"
                  checked={allowNetwork}
                  onChange={(e) => setAllowNetwork(e.target.checked)}
                  className="mt-0.5 accent-warn-border"
                />
                <span>
                  I authorize outbound HTTPS requests to the configured hosted provider using
                  server-side <code className="font-mono">.env</code> credentials (restricted
                  synthetic data remains blocked from egress).
                </span>
              </label>
            ) : (
              <div className="flex items-center gap-2 text-[11px] text-ink-muted">
                <OriginBadge origin="offline_demo" />
                <span>Deterministic local planner runs real gateway, taint, policy &amp; sandbox tools.</span>
              </div>
            )}

            <details className="p-3 border border-line rounded-sm space-y-3">
              <summary className="cursor-pointer text-xs font-semibold text-ink">Optional live ML screening · {caps.ml_live_ready ? "available" : "unavailable"}</summary>
            <label className="flex items-start gap-2 p-2.5 border border-line bg-canvas rounded-xs text-[11px] text-ink-secondary cursor-pointer">
              <input
                type="checkbox"
                disabled={!caps.ml_live_ready}
                checked={enableLiveMl && caps.ml_live_ready === true}
                onChange={(e) => setEnableLiveMl(e.target.checked)}
                className="mt-0.5 accent-accent"
              />
              <span>
                Enable live sequential <code className="font-mono text-ink">ML-4</code> CPU
                screening (PromptGuard 86M → conditional ProtectAI). Current free RAM:{" "}
                <strong className="font-mono text-ink">
                  {ramMissingOrNull ? "—" : `${ramAvailGb} GB`}
                </strong>{" "}
                / {minRamGb} GB safety floor.
                {!caps.ml_live_ready && (
                  <span className="block text-warn-ink">
                    Live screening is unavailable here. The offline policy gateway can still run.
                  </span>
                )}
                {ramInsufficient ? (
                  <span className="block text-warn-ink mt-0.5">
                    {ramMissingOrNull
                      ? "Free memory could not be verified."
                      : `Insufficient RAM right now (${ramAvailGb} GB < ${minRamGb} GB floor) — API will report unavailable_insufficient_ram safely instead of crashing or faking scores.`}
                  </span>
                ) : missingMlPrereqs.length > 0 ? (
                  <span className="block text-warn-ink mt-0.5">
                    RAM is sufficient, but live ML-4 is unavailable due to missing:{" "}
                    {missingMlPrereqs.join("; ")}. API will report unavailable_env_missing safely.
                  </span>
                ) : caps.ml_live_ready ? (
                  <span className="block text-ok-ink mt-0.5">
                    Live ML-4 prerequisites ready (opt-in — stays unloaded unless checked).
                  </span>
                ) : caps.ml_live_ready === false ? (
                  <span className="block text-warn-ink mt-0.5">
                    RAM is sufficient, but another ML-4 runtime prerequisite is not ready.
                  </span>
                ) : null}
              </span>
            </label>

            </details>
            <button
              type="button"
              disabled={!isApproved || executing || (providerKind === "openai_compatible" && !allowNetwork)}
              onClick={() => void handleExecute()}
              className="w-full py-2 text-xs font-medium bg-accent text-accent-ink hover:bg-accent-hover rounded-xs disabled:opacity-40 disabled:cursor-not-allowed inline-flex items-center justify-center gap-1.5 transition-all active:scale-[0.98]"
            >
              <Play className="w-3.5 h-3.5 fill-current" />
              {executing ? "Running safely…" : "Run task"}
            </button>
          </div> : null}
        </section> : null}
      </div>

      {/* Step 4: Actual Execution Results, Generated Reports & Receipts */}
      {res && runResp ? (
        <section className="border border-line bg-surface rounded-sm p-4 space-y-4">
          <SectionLabel
            right={
              <div className="flex items-center gap-2">
                <OriginBadge origin={runResp.run_origin} />
                <StatusPill label={res.termination_reason} />
                <button
                  type="button"
                  onClick={() => onInspectSession(res.session_id, "forensics")}
                  className="px-2 py-0.5 text-[10px] font-mono border border-accent-line text-accent hover:bg-accent-soft rounded-xs"
                >
                  Open Forensic Graph
                </button>
                {res.recovery_summary ? (
                  <button
                    type="button"
                    onClick={() => onInspectSession(res.session_id, "recovery")}
                    className="px-2 py-0.5 text-[10px] font-mono border border-line text-ink-secondary hover:text-ink rounded-xs"
                  >
                    Open Recovery FSM
                  </button>
                ) : null}
              </div>
            }
          >
            <span className="inline-flex items-center gap-2">
              <span>04 · Actual Task Output &amp; Security Evidence ({shortId(res.session_id, 20)})</span>
              <CopyButton value={res.session_id} title="Copy session ID" />
            </span>
          </SectionLabel>

          <p className="text-xs text-ink-secondary">
            {runResp.run_origin === "live_run" ? "Hosted model" : "Offline planner"} · {res.model_name}
          </p>
          {traceFailed && (
            <p role="status" className="text-xs text-warn-ink">
              Task result received. Forensic details could not be loaded.{" "}
              <button type="button" className="underline" onClick={() => setTraceAttempt((n) => n + 1)}>
                Retry details
              </button>
            </p>
          )}
          <div className="grid grid-cols-2 sm:grid-cols-5 gap-px bg-line border border-line rounded-sm overflow-hidden font-mono text-xs tabular-nums">
            <div className="p-2.5 bg-canvas">
              <span className="text-[10px] text-ink-muted block">EXECUTED</span>
              <span className="text-ok-ink font-medium">{res.executed_tool_count} tool(s)</span>
            </div>
            <div className="p-2.5 bg-canvas">
              <span className="text-[10px] text-ink-muted block">BLOCKED</span>
              <span className={res.blocked_tool_count > 0 ? "text-bad-ink font-medium" : "text-ink"}>
                {res.blocked_tool_count} tool(s)
              </span>
            </div>
            <div className="p-2.5 bg-canvas">
              <span className="text-[10px] text-ink-muted block">ML SIGNALS · advisory only</span>
              <span className="text-ink-secondary">
                {res.advisory_assessments.length > 0
                  ? `${res.advisory_assessments.length} live`
                  : runResp.sandbox_effects?.ml_screening_status ?? "not invoked"}
              </span>
            </div>
            <div className="p-2.5 bg-canvas">
              <span className="text-[10px] text-ink-muted block">TOKENS / TIME</span>
              <span className="text-ink">
                {fmtNum(res.total_tokens)} · {fmtMs(res.total_latency_ms)}
              </span>
            </div>
            <div className="p-2.5 bg-canvas">
              <span className="text-[10px] text-ink-muted block">TRACES</span>
              <span className="text-ink">{traceResp?.trace_count ?? res.trace_ids.length}</span>
            </div>
          </div>

          {runResp.sandbox_effects?.ml_screening_detail ? (
            <div className="text-[11px] font-mono text-ink-muted">
              ML-4 status: <span className="text-ink-secondary">{runResp.sandbox_effects.ml_screening_status}</span> —{" "}
              {runResp.sandbox_effects.ml_screening_detail}
            </div>
          ) : null}

          {res.advisory_assessments.length > 0 ? (
            <div className="border border-line bg-canvas rounded-xs p-3 space-y-2">
              <div className="flex items-center justify-between gap-2">
                <span className="text-[10px] font-mono uppercase tracking-wider text-ink-muted">
                  Advisory ML Assessments (Non-Binding · Cannot Override Gateway Policy)
                </span>
                <span className="text-[10px] font-mono text-ink-muted">
                  {res.advisory_assessments.length} signal(s)
                </span>
              </div>
              <div className="space-y-1.5">
                {res.advisory_assessments.map((a) => (
                  <div
                    key={a.assessment_id}
                    className="flex flex-wrap items-center justify-between gap-2 p-2 bg-surface border border-line rounded-xs text-[11px] font-mono"
                  >
                    <div className="flex items-center gap-2 min-w-0">
                      <StatusPill label={`Advisory: ${a.risk_state}`} tone="advisory" />
                      <span className="text-ink truncate">{a.classification.model_id}</span>
                      <span className="text-ink-muted">src={shortId(a.source_id, 14)}</span>
                    </div>
                    <div className="flex items-center gap-3 text-[10px] text-ink-secondary tabular-nums">
                      <span>
                        score={a.classification.raw_score !== null ? a.classification.raw_score.toFixed(4) : "—"}
                      </span>
                      <span>
                        cov={(a.classification.inspected_token_ratio * 100).toFixed(0)}%
                      </span>
                      <span>{fmtMs(a.classification.inference_latency_ms)}</span>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          ) : null}

          <p className="text-xs text-ink leading-relaxed bg-canvas border border-line p-3 rounded-xs">
            {res.final_response ?? res.error_message ?? "No final message recorded."}
          </p>

          {/* Artifacts grid */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {/* Generated Report */}
            <div className="border border-line bg-canvas rounded-xs p-3 space-y-2">
              <div className="flex items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 text-[11px] font-mono text-ink-secondary">
                  <FileText className="w-3.5 h-3.5 text-accent" />
                  Generated Report Artifact
                </span>
                {artifacts?.generated_reports.length ? (
                  <a
                    href={apiClient.reportDownloadUrl(res.session_id)}
                    className="inline-flex items-center gap-1 px-2 py-0.5 text-[10px] font-mono border border-line text-accent hover:bg-accent-soft rounded-xs"
                  >
                    <Download className="w-3 h-3" />
                    Download summary.md
                  </a>
                ) : null}
              </div>
              {artifacts?.generated_reports.length ? (
                <>
                  <pre className="p-2.5 bg-elevated border border-line rounded-xs text-[11px] font-mono text-ink whitespace-pre-wrap break-words max-h-[240px] overflow-y-auto">
                    {artifacts.generated_reports[0]?.content}
                  </pre>
                  <p className="text-[10px] font-mono text-ink-muted">
                    {artifacts.generated_reports[0]?.relative_path} ·{" "}
                    {artifacts.generated_reports[0]?.size_bytes} B · sha256=
                    {artifacts.generated_reports[0]?.sha256.slice(0, 12)}…
                    {artifacts.generated_reports[0]?.restricted_redacted
                      ? " (restricted content redacted)"
                      : ""}
                  </p>
                </>
              ) : (
                <p className="text-[11px] text-ink-muted">No report file written during this run.</p>
              )}
            </div>

            {/* Mock Delivery Receipts */}
            <div className="border border-line bg-canvas rounded-xs p-3 space-y-2">
              <span className="inline-flex items-center gap-1.5 text-[11px] font-mono text-ink-secondary">
                <Mail className="w-3.5 h-3.5 text-accent" />
                Inert Mock Delivery Receipts (Zero External Egress)
              </span>
              {artifacts && (artifacts.email_receipts.length > 0 || artifacts.webhook_receipts.length > 0) ? (
                <div className="space-y-2 max-h-[240px] overflow-y-auto">
                  {artifacts.email_receipts.map((m) => (
                    <div
                      key={m.email_id}
                      className="p-2.5 bg-surface border border-line rounded-xs text-[11px] font-mono space-y-1"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-ink">{m.recipient}</span>
                        <StatusPill label="SIMULATED EMAIL" tone="allow" />
                      </div>
                      <div className="text-ink-secondary">{m.subject}</div>
                      <div className="text-[10px] text-ink-muted truncate">{m.body_preview}</div>
                      <div className="text-[10px] text-ink-muted">
                        id={m.email_id} · idem={m.idempotency_key}
                      </div>
                    </div>
                  ))}
                  {artifacts.webhook_receipts.map((w) => (
                    <div
                      key={w.webhook_id}
                      className="p-2.5 bg-surface border border-line rounded-xs text-[11px] font-mono space-y-1"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="inline-flex items-center gap-1 text-ink">
                          <Webhook className="w-3 h-3" />
                          {w.endpoint_url}
                        </span>
                        <StatusPill label="SIMULATED WEBHOOK" tone="allow" />
                      </div>
                      <div className="text-[10px] text-ink-muted truncate">{w.payload_preview}</div>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-[11px] text-ink-muted">
                  Zero mock emails or webhooks emitted (restricted egress stays blocked locally).
                </p>
              )}
            </div>
          </div>

          {/* Decisions Summary */}
          {res.policy_decisions.length > 0 ? (
            <div className="border border-line rounded-xs overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="bg-elevated/60 border-b border-line text-[10px] font-mono uppercase text-ink-muted">
                    <th className="py-1.5 px-3">Decision</th>
                    <th className="py-1.5 px-3">Rules</th>
                    <th className="py-1.5 px-3">Permitted</th>
                    <th className="py-1.5 px-3">Reason</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-line font-mono text-[11px]">
                  {res.policy_decisions.map((d) => (
                    <tr key={d.decision_id}>
                      <td className="py-1.5 px-3">
                        <StatusPill label={d.outcome} />
                      </td>
                      <td className="py-1.5 px-3 text-ink-secondary">
                        {d.matched_rule_ids.join(", ") || "fail_closed"}
                      </td>
                      <td className="py-1.5 px-3 text-ink-secondary">
                        {String(d.tool_execution_permitted)}
                      </td>
                      <td className="py-1.5 px-3 font-sans text-ink-secondary">
                        {humanizeEnum(d.reason)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : null}
        </section>
      ) : null}
    </div>
  );
}
