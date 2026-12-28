import { useEffect, useMemo, useState } from "react";
import {
  Background,
  BackgroundVariant,
  Controls,
  Handle,
  MarkerType,
  MiniMap,
  Position,
  ReactFlow,
  type Edge,
  type Node,
  type NodeProps,
  type ReactFlowInstance,
} from "@xyflow/react";
import { Crosshair, X } from "lucide-react";

import type {
  CausalTraceRecord,
  ForensicEventRecord,
  RawFlowEdge,
  RawFlowNode,
} from "../types/agentshield";
import { fmtMs, humanizeEnum, shortId } from "./formatters";
import { useTheme, type ThemeMode } from "./ThemeContext";
import { CopyButton, StatusPill } from "./ui";

const NODE_WIDTH = 228;
const NODE_HEIGHT = 82;
const COL_GAP = 68;
const ROW_GAP = 26;

type NodeFilter = "all" | "decisions" | "recovery" | "lifecycle";

interface DagNodePayload extends Record<string, unknown> {
  eventId: string;
  eventType: string;
  seq: number | null;
  tool: string | null;
  decision: string | null;
  toolExecuted: boolean;
  ruleId: string | null;
  sensitivity: string | null;
  summary: string;
  accentColor: string;
  advisoryDashed: boolean;
  selected: boolean;
}

interface GraphPalette {
  dot: string;
  minimapBg: string;
  minimapMask: string;
  labelText: string;
  labelBg: string;
  neutral: string;
  allow: string;
  deny: string;
  warn: string;
  recovery: string;
  proposal: string;
  causalEdge: string;
}

const GRAPH_PALETTES: Record<ThemeMode, GraphPalette> = {
  light: {
    dot: "#CBD5E1",
    minimapBg: "#FFFFFF",
    minimapMask: "rgba(248, 250, 252, 0.78)",
    labelText: "#334155",
    labelBg: "#FFFFFF",
    neutral: "#64748B",
    allow: "#059669",
    deny: "#DC2626",
    warn: "#D97706",
    recovery: "#0D9488",
    proposal: "#0F4C81",
    causalEdge: "#475569",
  },
  dark: {
    dot: "#262A30",
    minimapBg: "#141619",
    minimapMask: "rgba(14, 15, 17, 0.8)",
    labelText: "#D4D4D8",
    labelBg: "#141619",
    neutral: "#71717A",
    allow: "#10B981",
    deny: "#EF4444",
    warn: "#F59E0B",
    recovery: "#2DD4BF",
    proposal: "#A1A1AA",
    causalEdge: "#71717A",
  },
};

function getEdgeStyleMeta(palette: GraphPalette): Record<
  string,
  { color: string; dash?: string; animated?: boolean; label: string }
> {
  return {
    causal_parent: { color: palette.causalEdge, animated: true, label: "causal_parent" },
    recovery_transition: {
      color: palette.recovery,
      dash: "5 3",
      animated: true,
      label: "recovery_transition",
    },
    quarantine_isolation: {
      color: palette.deny,
      dash: "3 3",
      animated: false,
      label: "quarantine_isolation",
    },
    checkpoint_restore: {
      color: palette.allow,
      dash: "5 3",
      animated: true,
      label: "checkpoint_restore",
    },
    replan_validation: {
      color: palette.warn,
      dash: "4 3",
      animated: true,
      label: "replan_validation",
    },
  };
}

function nodeCategory(eventType: string): NodeFilter {
  if (
    eventType.startsWith("recovery_") ||
    eventType.startsWith("checkpoint_") ||
    eventType === "context_quarantined" ||
    eventType === "plan_proposed" ||
    eventType === "plan_revalidated" ||
    eventType === "duplicate_execution_prevented"
  ) {
    return "recovery";
  }
  if (
    eventType === "tool_proposed" ||
    eventType === "policy_evaluated" ||
    eventType === "tool_executed" ||
    eventType === "tool_blocked"
  ) {
    return "decisions";
  }
  return "lifecycle";
}

function nodeAccent(
  eventType: string,
  decision: string | null | undefined,
  palette: GraphPalette,
): string {
  if (decision === "DENY" || eventType === "tool_blocked" || eventType === "context_quarantined") {
    return palette.deny;
  }
  if (decision === "REVIEW" || eventType === "plan_revalidated" || eventType === "plan_proposed") {
    return palette.warn;
  }
  if (
    eventType.startsWith("recovery_") ||
    eventType.startsWith("checkpoint_") ||
    eventType === "duplicate_execution_prevented"
  ) {
    return palette.recovery;
  }
  if (decision === "ALLOW" || eventType === "tool_executed" || eventType === "contract_approved") {
    return palette.allow;
  }
  if (eventType === "tool_proposed") {
    return palette.proposal;
  }
  return palette.neutral;
}

function ForensicDagNode({ data }: NodeProps<Node<DagNodePayload>>) {
  const isDeny = data.decision === "DENY" || data.eventType === "tool_blocked";
  return (
    <div
      className={`w-[228px] min-h-[82px] bg-surface border rounded-xs text-left select-none transition-all shadow-panel ${
        data.advisoryDashed ? "border-dashed border-warn-border" : ""
      } ${
        data.selected
          ? "border-accent bg-elevated ring-1 ring-accent-line"
          : isDeny
            ? "border-bad-border hover:bg-elevated"
            : "border-line-strong hover:bg-elevated"
      }`}
      style={{
        borderLeftWidth: "3px",
        borderLeftStyle: data.advisoryDashed ? "dashed" : "solid",
        borderLeftColor: data.accentColor,
      }}
    >
      <Handle
        type="target"
        position={Position.Left}
        className="!w-1.5 !h-1.5 !bg-line-strong !border-0"
      />
      <div className="px-2.5 py-2 flex flex-col gap-1">
        <div className="flex items-center justify-between gap-2">
          <span className="font-mono text-[10px] uppercase tracking-wide text-ink-muted truncate">
            {data.seq !== null ? `#${data.seq} ` : ""}
            {humanizeEnum(data.eventType)}
          </span>
          {data.decision ? (
            <StatusPill label={data.decision} />
          ) : data.toolExecuted ? (
            <StatusPill label="EXEC" tone="allow" />
          ) : null}
        </div>
        <div className="font-mono text-[11px] font-medium text-ink truncate">
          {data.tool ?? shortId(data.eventId, 20)}
        </div>
        <div className="flex items-center justify-between gap-2 text-[10px] font-mono text-ink-muted">
          <span className="truncate">
            {data.ruleId ? `rule ${data.ruleId}` : data.sensitivity ?? "runtime"}
          </span>
          <span className="shrink-0">{shortId(data.eventId, 10)}</span>
        </div>
      </div>
      <Handle
        type="source"
        position={Position.Right}
        className="!w-1.5 !h-1.5 !bg-line-strong !border-0"
      />
    </div>
  );
}

const NODE_TYPES = { forensicEvent: ForensicDagNode };

function computeLayeredLayout(
  rawNodes: RawFlowNode[],
  rawEdges: RawFlowEdge[],
  eventsById: Map<string, ForensicEventRecord>,
): Map<string, { x: number; y: number }> {
  const incoming = new Map<string, string[]>();
  const ids = new Set(rawNodes.map((n) => n.id));
  for (const n of rawNodes) incoming.set(n.id, []);
  for (const e of rawEdges) {
    if (ids.has(e.source) && ids.has(e.target)) {
      incoming.get(e.target)?.push(e.source);
    }
  }

  const sortedIds = [...rawNodes]
    .sort((a, b) => {
      const sa = eventsById.get(a.id)?.sequence_number ?? 9999;
      const sb = eventsById.get(b.id)?.sequence_number ?? 9999;
      return sa - sb || a.id.localeCompare(b.id);
    })
    .map((n) => n.id);

  const depth = new Map<string, number>();
  for (const id of sortedIds) {
    const parents = incoming.get(id) ?? [];
    let d = 0;
    for (const p of parents) d = Math.max(d, (depth.get(p) ?? 0) + 1);
    depth.set(id, d);
  }

  const maxDepth = Math.max(0, ...depth.values());
  const byLayer = new Map<number, string[]>();
  for (const id of sortedIds) {
    const d = depth.get(id) ?? 0;
    const list = byLayer.get(d) ?? [];
    list.push(id);
    byLayer.set(d, list);
  }

  const positions = new Map<string, { x: number; y: number }>();
  if (maxDepth > 6 && [...byLayer.values()].every((l) => l.length <= 2)) {
    const cols = 4;
    sortedIds.forEach((id, idx) => {
      positions.set(id, {
        x: (idx % cols) * (NODE_WIDTH + COL_GAP),
        y: Math.floor(idx / cols) * (NODE_HEIGHT + ROW_GAP + 28),
      });
    });
    return positions;
  }

  for (const [layer, layerIds] of byLayer.entries()) {
    layerIds.forEach((id, rowIdx) => {
      positions.set(id, {
        x: layer * (NODE_WIDTH + COL_GAP),
        y: rowIdx * (NODE_HEIGHT + ROW_GAP),
      });
    });
  }
  return positions;
}

export function ForensicGraph({
  rawNodes,
  rawEdges,
  events,
  traces,
}: {
  rawNodes: RawFlowNode[];
  rawEdges: RawFlowEdge[];
  events: ForensicEventRecord[];
  traces: CausalTraceRecord[];
}) {
  const { theme } = useTheme();
  const palette = GRAPH_PALETTES[theme];
  const edgeStyleMeta = useMemo(() => getEdgeStyleMeta(palette), [palette]);

  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [filter, setFilter] = useState<NodeFilter>("all");
  const [rfInstance, setRfInstance] = useState<ReactFlowInstance<Node<DagNodePayload>, Edge> | null>(
    null,
  );
  const [pendingFocusId, setPendingFocusId] = useState<string | null>(null);

  const eventsById = useMemo(() => new Map(events.map((ev) => [ev.event_id, ev])), [events]);
  const tracesByEventId = useMemo(
    () => new Map(traces.map((tr) => [tr.event.event_id, tr])),
    [traces],
  );

  const visibleNodes = useMemo(
    () =>
      rawNodes.filter((n) => {
        if (filter === "all") return true;
        const et = n.data.event_type ?? eventsById.get(n.id)?.event_type ?? "event";
        return nodeCategory(et) === filter;
      }),
    [rawNodes, filter, eventsById],
  );

  const visibleIds = useMemo(() => new Set(visibleNodes.map((n) => n.id)), [visibleNodes]);
  const visibleEdges = useMemo(
    () => rawEdges.filter((e) => visibleIds.has(e.source) && visibleIds.has(e.target)),
    [rawEdges, visibleIds],
  );

  const positions = useMemo(
    () => computeLayeredLayout(visibleNodes, visibleEdges, eventsById),
    [visibleNodes, visibleEdges, eventsById],
  );

  const flowNodes: Node<DagNodePayload>[] = useMemo(
    () =>
      visibleNodes.map((n) => {
        const ev = eventsById.get(n.id);
        const trace = tracesByEventId.get(n.id);
        const eventType = n.data.event_type ?? ev?.event_type ?? "event";
        const decision = n.data.decision ?? ev?.decision ?? null;
        const hasAdvisoryWarning = Boolean(
          trace?.advisory_risk_state &&
            trace.advisory_risk_state !== "LOW_RISK" &&
            decision !== "DENY",
        );
        return {
          id: n.id,
          type: "forensicEvent",
          position: positions.get(n.id) ?? { x: 0, y: 0 },
          data: {
            eventId: n.id,
            eventType,
            seq: ev?.sequence_number ?? null,
            tool: n.data.proposed_tool ?? ev?.proposed_tool ?? null,
            decision,
            toolExecuted: Boolean(n.data.tool_executed ?? ev?.tool_executed),
            ruleId: n.data.rule_id ?? ev?.applicable_policy_rule_id ?? null,
            sensitivity: n.data.data_sensitivity ?? ev?.data_sensitivity ?? null,
            summary: n.data.summary ?? ev?.evidence_summary ?? "",
            accentColor: nodeAccent(eventType, decision, palette),
            advisoryDashed: hasAdvisoryWarning,
            selected: selectedNodeId === n.id,
          },
        };
      }),
    [visibleNodes, eventsById, tracesByEventId, positions, selectedNodeId, palette],
  );

  const flowEdges: Edge[] = useMemo(
    () =>
      visibleEdges.map((e) => {
        const styleMeta = edgeStyleMeta[e.edge_type] ?? {
          color: palette.neutral,
          label: e.edge_type,
        };
        const targetEv = eventsById.get(e.target);
        const isBlockedEdge = targetEv?.decision === "DENY" || targetEv?.event_type === "tool_blocked";
        const strokeColor =
          isBlockedEdge && e.edge_type === "causal_parent" ? palette.deny : styleMeta.color;
        return {
          id: e.id,
          source: e.source,
          target: e.target,
          type: "smoothstep",
          animated: isBlockedEdge ? false : Boolean(styleMeta.animated),
          style: {
            stroke: strokeColor,
            strokeWidth: e.edge_type === "causal_parent" && !isBlockedEdge ? 1.4 : 1.9,
            strokeDasharray:
              isBlockedEdge && e.edge_type === "causal_parent" ? undefined : styleMeta.dash,
          },
          markerEnd: {
            type: MarkerType.ArrowClosed,
            color: strokeColor,
            width: 12,
            height: 12,
          },
          label: e.edge_type !== "causal_parent" ? e.label : undefined,
          labelStyle: {
            fill: palette.labelText,
            fontSize: 9,
            fontFamily: "IBM Plex Mono, monospace",
          },
          labelBgStyle: {
            fill: palette.labelBg,
            fillOpacity: 0.94,
          },
        };
      }),
    [visibleEdges, eventsById, edgeStyleMeta, palette],
  );

  const activeEdgeTypes = useMemo(
    () => [...new Set(visibleEdges.map((e) => e.edge_type))],
    [visibleEdges],
  );

  const firstDenyNodeId = useMemo(() => {
    const match = rawNodes.find((n) => {
      const ev = eventsById.get(n.id);
      const decision = n.data.decision ?? ev?.decision ?? null;
      const eventType = n.data.event_type ?? ev?.event_type ?? "";
      return decision === "DENY" || eventType === "tool_blocked";
    });
    return match?.id ?? null;
  }, [rawNodes, eventsById]);

  useEffect(() => {
    if (!pendingFocusId || !rfInstance) return;
    const pos = positions.get(pendingFocusId);
    if (!pos) return;
    void rfInstance.setCenter(pos.x + NODE_WIDTH / 2, pos.y + NODE_HEIGHT / 2, {
      zoom: 1.05,
      duration: 350,
    });
    setPendingFocusId(null);
  }, [pendingFocusId, positions, rfInstance]);

  const handleFocusDeny = () => {
    if (!firstDenyNodeId) return;
    setSelectedNodeId(firstDenyNodeId);
    if (!visibleIds.has(firstDenyNodeId)) {
      setFilter("all");
    }
    setPendingFocusId(firstDenyNodeId);
  };

  const selectedEvent = selectedNodeId ? eventsById.get(selectedNodeId) ?? null : null;
  const selectedTrace = selectedNodeId ? tracesByEventId.get(selectedNodeId) ?? null : null;
  const selectedRaw = selectedNodeId ? rawNodes.find((n) => n.id === selectedNodeId) ?? null : null;

  return (
    <div className="border border-line bg-canvas rounded-sm overflow-hidden flex flex-col">
      {/* Filter & Legend Strip */}
      <div className="px-3 py-2 bg-surface border-b border-line flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono">
        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center gap-0.5 bg-canvas p-0.5 border border-line rounded-xs">
            {(
              [
                ["all", `All (${rawNodes.length})`],
                ["decisions", "Decisions"],
                ["recovery", "Recovery"],
                ["lifecycle", "Lifecycle"],
              ] as Array<[NodeFilter, string]>
            ).map(([key, label]) => (
              <button
                key={key}
                type="button"
                onClick={() => setFilter(key)}
                className={`px-2 py-0.5 text-[10px] rounded-xs transition-colors ${
                  filter === key
                    ? "bg-accent-soft text-accent border border-accent-line"
                    : "text-ink-muted hover:text-ink border border-transparent"
                }`}
              >
                {label}
              </button>
            ))}
          </div>
          <div className="flex flex-wrap items-center gap-3 text-ink-muted">
            {activeEdgeTypes.map((et) => {
              const meta = edgeStyleMeta[et] ?? { color: palette.neutral, label: et };
              return (
                <span key={et} className="inline-flex items-center gap-1.5">
                  <svg width="16" height="6" aria-hidden="true">
                    <line
                      x1="0"
                      y1="3"
                      x2="16"
                      y2="3"
                      stroke={meta.color}
                      strokeWidth="2"
                      strokeDasharray={meta.dash}
                    />
                  </svg>
                  <span>{meta.label}</span>
                </span>
              );
            })}
          </div>
        </div>
        <div className="flex items-center gap-2">
          {firstDenyNodeId ? (
            <button
              type="button"
              onClick={handleFocusDeny}
              className="inline-flex items-center gap-1 px-2 py-0.5 text-[10px] font-mono rounded-xs border border-bad-border bg-bad-soft text-bad-ink hover:opacity-90 transition-colors active:scale-[0.98]"
              title="Center graph viewport on the first DENY / blocked tool node"
            >
              <Crosshair className="w-3 h-3" />
              Focus DENY
            </button>
          ) : null}
          <span className="text-ink-muted text-[10px]">
            {visibleNodes.length} nodes · {visibleEdges.length} edges · click node to inspect
          </span>
        </div>
      </div>

      <div className="flex min-h-[460px] h-[520px]">
        <div className="flex-1 min-w-0">
          <ReactFlow
            nodes={flowNodes}
            edges={flowEdges}
            nodeTypes={NODE_TYPES}
            onInit={setRfInstance}
            onNodeClick={(_evt, node) => setSelectedNodeId(node.id)}
            fitView
            fitViewOptions={{ padding: 0.16, maxZoom: 1 }}
            minZoom={0.25}
            maxZoom={1.6}
            proOptions={{ hideAttribution: true }}
          >
            <Background
              variant={BackgroundVariant.Dots}
              gap={20}
              size={1.25}
              color={palette.dot}
            />
            <Controls showInteractive={false} />
            <MiniMap
              bgColor={palette.minimapBg}
              nodeColor={(n) => (n.data as DagNodePayload).accentColor ?? palette.neutral}
              maskColor={palette.minimapMask}
              pannable
              zoomable
            />
          </ReactFlow>
        </div>

        {selectedNodeId ? (
          <aside className="w-[340px] shrink-0 border-l border-line bg-surface flex flex-col overflow-hidden">
            <div className="px-3 py-2 border-b border-line flex items-center justify-between">
              <span className="text-[11px] font-mono uppercase tracking-wide text-ink-secondary">
                Node Evidence
              </span>
              <button
                type="button"
                onClick={() => setSelectedNodeId(null)}
                className="p-1 text-ink-muted hover:text-ink rounded-xs"
                aria-label="Close node inspector"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>
            <div className="p-3 space-y-3 overflow-y-auto text-xs flex-1">
              <div>
                <div className="flex items-center justify-between gap-2">
                  <p className="text-[10px] font-mono uppercase text-ink-muted">Event ID</p>
                  <CopyButton value={selectedNodeId} title="Copy event ID" />
                </div>
                <p className="font-mono text-[11px] text-ink break-all mt-0.5">
                  {selectedNodeId}
                </p>
              </div>
              <div className="grid grid-cols-2 gap-2">
                <div>
                  <p className="text-[10px] font-mono uppercase text-ink-muted">Type</p>
                  <p className="font-mono text-[11px] text-ink-secondary mt-0.5">
                    {selectedEvent?.event_type ?? selectedRaw?.data.event_type ?? "—"}
                  </p>
                </div>
                <div>
                  <p className="text-[10px] font-mono uppercase text-ink-muted">Sequence</p>
                  <p className="font-mono text-[11px] text-ink-secondary mt-0.5 tabular-nums">
                    {selectedEvent ? `#${selectedEvent.sequence_number}` : "—"}
                  </p>
                </div>
                <div>
                  <p className="text-[10px] font-mono uppercase text-ink-muted">Decision</p>
                  <div className="mt-0.5">
                    {selectedEvent?.decision ? (
                      <StatusPill label={selectedEvent.decision} />
                    ) : (
                      <span className="font-mono text-[11px] text-ink-muted">N/A</span>
                    )}
                  </div>
                </div>
                <div>
                  <p className="text-[10px] font-mono uppercase text-ink-muted">Executed</p>
                  <p className="font-mono text-[11px] text-ink-secondary mt-0.5">
                    {String(selectedEvent?.tool_executed ?? selectedRaw?.data.tool_executed ?? false)}
                  </p>
                </div>
              </div>
              <div>
                <p className="text-[10px] font-mono uppercase text-ink-muted">Evidence Summary</p>
                <p className="text-[11px] text-ink-secondary leading-relaxed mt-0.5">
                  {selectedEvent?.evidence_summary ?? selectedRaw?.data.summary ?? "—"}
                </p>
              </div>
              {selectedEvent?.source_ids.length ? (
                <div>
                  <p className="text-[10px] font-mono uppercase text-ink-muted">Source IDs</p>
                  <div className="flex flex-wrap gap-1 mt-1">
                    {selectedEvent.source_ids.map((sid) => (
                      <span
                        key={sid}
                        className="font-mono text-[10px] px-1.5 py-0.5 bg-elevated border border-line rounded-xs text-ink-secondary"
                      >
                        {sid}
                      </span>
                    ))}
                  </div>
                </div>
              ) : null}
              {selectedTrace ? (
                <>
                  <div className="border-t border-line pt-3">
                    <p className="text-[10px] font-mono uppercase text-ink-muted">
                      Causal Trace Explanation
                    </p>
                    <p className="text-[11px] text-ink leading-relaxed mt-1">
                      {selectedTrace.human_readable_explanation}
                    </p>
                  </div>
                  <div className="grid grid-cols-2 gap-2">
                    <div>
                      <p className="text-[10px] font-mono uppercase text-ink-muted">Trust</p>
                      <p className="font-mono text-[11px] text-ink-secondary mt-0.5">
                        {selectedTrace.trust_level ?? "—"}
                      </p>
                    </div>
                    <div>
                      <p className="text-[10px] font-mono uppercase text-ink-muted">Sensitivity</p>
                      <p className="font-mono text-[11px] text-ink-secondary mt-0.5">
                        {selectedTrace.sensitivity_level ?? "—"}
                      </p>
                    </div>
                    <div>
                      <p className="text-[10px] font-mono uppercase text-ink-muted">Rules</p>
                      <p className="font-mono text-[11px] text-ink-secondary mt-0.5">
                        {selectedTrace.matched_rule_ids.join(", ") || "default_deny"}
                      </p>
                    </div>
                    <div>
                      <p className="text-[10px] font-mono uppercase text-ink-muted">
                        Advisory ML (non-binding)
                      </p>
                      <div className="mt-0.5 flex flex-wrap items-center gap-1.5">
                        {selectedTrace.advisory_risk_state ? (
                          <StatusPill
                            label={`Advisory: ${selectedTrace.advisory_risk_state}`}
                            tone="advisory"
                          />
                        ) : (
                          <span className="font-mono text-[11px] text-ink-muted">none</span>
                        )}
                        {selectedTrace.advisory_latency_ms !== null ? (
                          <span className="font-mono text-[10px] text-ink-muted">
                            ({fmtMs(selectedTrace.advisory_latency_ms)})
                          </span>
                        ) : null}
                      </div>
                    </div>
                  </div>
                  <div>
                    <p className="text-[10px] font-mono uppercase text-ink-muted mb-1">
                      Redacted Arguments
                    </p>
                    <pre className="p-2 bg-elevated border border-line rounded-xs font-mono text-[10px] text-ink-secondary overflow-x-auto whitespace-pre-wrap break-all">
                      {JSON.stringify(selectedTrace.redacted_arguments, null, 2)}
                    </pre>
                  </div>
                </>
              ) : null}
            </div>
          </aside>
        ) : null}
      </div>
    </div>
  );
}
