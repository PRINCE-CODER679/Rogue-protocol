import { lazy, Suspense, useCallback, useEffect, useState } from "react";
import {
  Activity,
  BarChart3,
  BookOpen,
  ChevronDown,
  ChevronRight,
  FileSignature,
  FlaskConical,
  GitBranch,
  LayoutDashboard,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  Sun,
  TerminalSquare,
} from "lucide-react";

import { apiClient } from "./api/client";
import { useTheme } from "./components/ThemeContext";
import type { HealthResponse } from "./types/agentshield";
import type { NavRoute } from "./views/OverviewView";
import { StartHereView } from "./views/StartHereView";

const AgentWorkspaceView = lazy(() => import("./views/AgentWorkspaceView").then((m) => ({ default: m.AgentWorkspaceView })));
const DocumentationView = lazy(() => import("./views/DocumentationView").then((m) => ({ default: m.DocumentationView })));
const EvaluationLabView = lazy(() => import("./views/EvaluationLabView").then((m) => ({ default: m.EvaluationLabView })));
const ForensicExplorerView = lazy(() => import("./views/ForensicExplorerView").then((m) => ({ default: m.ForensicExplorerView })));
const IntentContractsView = lazy(() => import("./views/IntentContractsView").then((m) => ({ default: m.IntentContractsView })));
const OverviewView = lazy(() => import("./views/OverviewView").then((m) => ({ default: m.OverviewView })));
const PolicyExplorerView = lazy(() => import("./views/PolicyExplorerView").then((m) => ({ default: m.PolicyExplorerView })));
const RecoveryCentreView = lazy(() => import("./views/RecoveryCentreView").then((m) => ({ default: m.RecoveryCentreView })));
const SecurityArenaView = lazy(() => import("./views/SecurityArenaView").then((m) => ({ default: m.SecurityArenaView })));
const ThreatIntelligenceView = lazy(() => import("./views/ThreatIntelligenceView").then((m) => ({ default: m.ThreatIntelligenceView })));

type NavItem = { id: NavRoute; label: string; icon: typeof LayoutDashboard };

const PRIMARY_NAV: NavItem[] = [
  { id: "overview", label: "Start here", icon: LayoutDashboard },
  { id: "workspace", label: "Run a task", icon: TerminalSquare },
  { id: "arena", label: "Security comparison", icon: Activity },
  { id: "evaluation", label: "Results & evidence", icon: FlaskConical },
  { id: "docs", label: "Help & documentation", icon: BookOpen },
];

const ADVANCED_NAV: NavItem[] = [
  { id: "contracts", label: "Intent Contracts", icon: FileSignature },
  { id: "threat", label: "Threat Intelligence", icon: BarChart3 },
  { id: "policies", label: "Policy Explorer", icon: ShieldCheck },
  { id: "forensics", label: "Forensic Explorer", icon: GitBranch },
  { id: "recovery", label: "Recovery Centre", icon: RotateCcw },
];

const ROUTE_META: Record<NavRoute, { title: string; subtitle: string }> = {
  overview: {
    title: "Start here",
    subtitle: "Choose a task, inspect protection, or review the evidence.",
  },
  workspace: {
    title: "Run a task",
    subtitle: "Choose a task, review its permissions, approve, and run.",
  },
  arena: {
    title: "Security comparison",
    subtitle: "Side-by-side comparison of Baseline A, Detection B, Deterministic C-core, C, and D.",
  },
  contracts: {
    title: "Intent Contracts",
    subtitle: "Immutable versioned permission scopes, digests, budgets, and human approvals.",
  },
  threat: {
    title: "Threat Intelligence",
    subtitle: "Saved Phase 6 ML benchmarks, ML-4 routing selection, and overlap disclosures.",
  },
  policies: {
    title: "Policy Explorer",
    subtitle: "Read-only declarative YAML rules mapped to OWASP LLM (2026) and ASI (Dec 2025).",
  },
  forensics: {
    title: "Forensic Explorer",
    subtitle: "Interactive React Flow provenance DAG, typed recovery edges, and redacted traces.",
  },
  recovery: {
    title: "Recovery Centre",
    subtitle: "9-state FSM transitions, context quarantine, checkpoints, and idempotency guards.",
  },
  evaluation: {
    title: "Results & evidence",
    subtitle: "RP-2 metric status, dataset integrity, live Groq benign telemetry, and fixture gates.",
  },
  docs: {
    title: "Help & documentation",
    subtitle: "Architecture overview, capabilities, research foundations, and startup commands.",
  },
};

export default function App() {
  const { theme, toggleTheme } = useTheme();
  const [route, setRoute] = useState<NavRoute>("overview");
  const [collapsed, setCollapsed] = useState(() => typeof window !== "undefined" && window.innerWidth < 768);
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [technicalOverview, setTechnicalOverview] = useState(false);
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [checkingHealth, setCheckingHealth] = useState(true);
  const [focusedSessionId, setFocusedSessionId] = useState<string | null>(null);
  const [arenaAutoRunToken, setArenaAutoRunToken] = useState(0);

  const checkHealth = useCallback(async () => {
    setCheckingHealth(true);
    try {
      const resp = await apiClient.getHealth();
      setHealth(resp);
    } catch {
      setHealth(null);
    } finally {
      setCheckingHealth(false);
    }
  }, []);

  useEffect(() => {
    void checkHealth();
    const timer = window.setInterval(() => {
      void apiClient.getHealth().then(setHealth).catch(() => setHealth(null));
    }, 20_000);
    return () => window.clearInterval(timer);
  }, [checkHealth]);

  const inspectSession = (sessionId: string, target: "forensics" | "recovery") => {
    if (sessionId) setFocusedSessionId(sessionId);
    setRoute(target);
  };

  const startArenaDemo = () => {
    setArenaAutoRunToken((n) => n + 1);
    setRoute("arena");
  };

  const connected = health !== null;
  const meta = ROUTE_META[route];
  const showAdvanced = advancedOpen;
  useEffect(() => {
    if (ADVANCED_NAV.some((item) => item.id === route)) setAdvancedOpen(true);
  }, [route]);
  const navigate = (next: NavRoute) => {
    if (next === "overview") setTechnicalOverview(false);
    if (window.innerWidth < 768) setCollapsed(true);
    setRoute(next);
  };

  const navItem = (item: NavItem) => {
    const Icon = item.icon;
    const active = route === item.id;
    return (
      <button
        key={item.id}
        type="button"
        title={item.label}
        aria-label={item.label}
        aria-current={active ? "page" : undefined}
        onClick={() => navigate(item.id)}
        className={`relative w-full flex items-center gap-2.5 px-2.5 py-2 rounded-sm border text-xs transition-colors ${
          active
            ? "bg-accent-soft border-accent-line text-ink font-medium"
            : "border-transparent text-ink-secondary hover:bg-elevated hover:text-ink"
        } ${collapsed ? "justify-center px-0" : ""}`}
      >
        <Icon className={`w-4 h-4 shrink-0 ${active ? "text-accent" : "text-ink-muted"}`} />
        {!collapsed ? <span className="truncate">{item.label}</span> : null}
      </button>
    );
  };

  return (
    <div className="flex h-screen w-screen overflow-hidden bg-canvas text-ink">
      {/* Collapsible Sidebar */}
      <aside
        className={`${
          collapsed ? "w-[58px]" : "w-[228px]"
        } shrink-0 bg-surface border-r border-line flex flex-col transition-[width] duration-150`}
      >
        <div
          className={`border-b border-line flex shrink-0 ${
            collapsed
              ? "flex-col items-center justify-center gap-2 py-2.5 px-2"
              : "h-[54px] px-3.5 items-center justify-between gap-2"
          }`}
        >
          <button
            type="button"
            onClick={() => navigate("overview")}
            title="AgentShield — Overview"
            aria-label="AgentShield — Overview"
            className="flex items-center gap-2.5 min-w-0 text-left group shrink-0"
          >
            <span className="w-7 h-7 rounded-xs bg-elevated border border-line-strong flex items-center justify-center shrink-0 group-hover:border-accent transition-colors">
              <svg width="16" height="16" viewBox="0 0 20 20" fill="none" aria-hidden="true">
                <path
                  d="M10 1.75L3 4.75V9.6C3 14.05 6.02 17.55 10 18.75C13.98 17.55 17 14.05 17 9.6V4.75L10 1.75Z"
                  className="stroke-ink"
                  strokeWidth="1.5"
                />
                <path
                  d="M10 5.5V14.5M6.5 9.5H13.5"
                  className="stroke-accent"
                  strokeWidth="1.6"
                />
              </svg>
            </span>
            {!collapsed ? (
              <div className="leading-tight min-w-0">
                <div className="text-[13px] font-semibold tracking-tight text-ink truncate">
                  AgentShield
                </div>
                <div className="text-[10px] font-mono text-ink-muted truncate">
                  RP-2 · Team Shakti
                </div>
              </div>
            ) : null}
          </button>
          <button
            type="button"
            onClick={() => setCollapsed((v) => !v)}
            className="p-1.5 text-ink-muted hover:text-ink hover:bg-elevated rounded-xs shrink-0 transition-colors"
            title={collapsed ? "Expand navigation" : "Collapse navigation"}
            aria-label={collapsed ? "Expand navigation" : "Collapse navigation"}
          >
            {collapsed ? (
              <PanelLeftOpen className="w-3.5 h-3.5" />
            ) : (
              <PanelLeftClose className="w-3.5 h-3.5" />
            )}
          </button>
        </div>

        <nav className="p-2.5 space-y-4 overflow-y-auto flex-1" aria-label="Primary navigation">
          <div className="space-y-1">{PRIMARY_NAV.map(navItem)}</div>
          <div className="border-t border-line pt-3 space-y-1">
            <button
              type="button"
              aria-expanded={showAdvanced}
              aria-controls="advanced-navigation"
              aria-label="Advanced tools"
              title="Advanced tools"
              onClick={() => {
                if (collapsed) {
                  setCollapsed(false);
                  setAdvancedOpen(true);
                } else setAdvancedOpen((open) => !open);
              }}
              className={`w-full flex items-center gap-2 rounded-sm px-2.5 py-2 text-xs font-medium text-ink-secondary hover:bg-elevated ${collapsed ? "justify-center px-0" : ""}`}
            >
              {showAdvanced ? <ChevronDown className="h-4 w-4 shrink-0" /> : <ChevronRight className="h-4 w-4 shrink-0" />}
              {!collapsed ? "Advanced tools" : null}
            </button>
            {showAdvanced ? <div id="advanced-navigation" className="space-y-1">{ADVANCED_NAV.map(navItem)}</div> : null}
          </div>
        </nav>

        <div className="p-3 border-t border-line bg-elevated/40 text-[10px] font-mono space-y-1.5">
          <div className={`flex items-center ${collapsed ? "justify-center" : "justify-between"} gap-2`}>
            <span className="inline-flex items-center gap-1.5">
              <span
                className={`w-2 h-2 rounded-full ${
                  connected ? "bg-ok-border animate-pulse-soft" : "bg-bad-border"
                }`}
              />
              {!collapsed ? (
                <span className={connected ? "text-ok-ink font-medium" : "text-bad-ink font-medium"}>
                  {checkingHealth && !health ? "Checking…" : connected ? "API Connected" : "API Offline"}
                </span>
              ) : null}
            </span>
            {!collapsed ? (
              <button
                type="button"
                onClick={() => void checkHealth()}
                className="p-0.5 text-ink-muted hover:text-ink transition-colors"
                aria-label="Reconnect API"
                title="Recheck API health"
              >
                <RefreshCw className={`w-3 h-3 ${checkingHealth ? "animate-spin" : ""}`} />
              </button>
            ) : null}
          </div>
          {!collapsed ? (
            <div className="text-ink-muted truncate">
              {health?.default_contract ?? "ctr_harness_001"} · Local
            </div>
          ) : null}
        </div>
      </aside>

      {/* Main Content */}
      <main className="flex-1 min-w-0 flex flex-col overflow-hidden">
        <header className="h-[54px] shrink-0 px-5 border-b border-line bg-surface flex items-center justify-between gap-4">
          <div className="flex items-baseline gap-3 min-w-0">
            <h1 className="text-[14px] font-semibold tracking-tight text-ink shrink-0">
              {meta.title}
            </h1>
            <p className="text-xs text-ink-secondary truncate hidden md:block">{meta.subtitle}</p>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={toggleTheme}
              title={
                theme === "light"
                  ? "Switch to dark mode (Graphite)"
                  : "Switch to light mode (Editorial)"
              }
              aria-label={
                theme === "light"
                  ? "Switch to dark mode (Graphite)"
                  : "Switch to light mode (Editorial)"
              }
              className="inline-flex items-center gap-1.5 text-[10px] font-mono font-medium px-2 py-1 rounded-xs border border-line-strong bg-surface text-ink-secondary hover:bg-elevated hover:text-ink transition-colors active:scale-[0.98]"
            >
              {theme === "light" ? (
                <>
                  <Moon className="w-3 h-3" />
                  <span>Dark</span>
                </>
              ) : (
                <>
                  <Sun className="w-3 h-3" />
                  <span>Light</span>
                </>
              )}
            </button>
            <span
              className={`hidden sm:inline-flex items-center gap-1.5 text-[10px] font-mono px-2 py-0.5 rounded-xs border ${
                connected
                  ? "border-ok-border bg-ok-soft text-ok-ink"
                  : "border-bad-border bg-bad-soft text-bad-ink"
              }`}
            >
              <span
                className={`w-1.5 h-1.5 rounded-full ${
                  connected ? "bg-ok-border" : "bg-bad-border"
                }`}
              />
              {connected ? "ZERO-TRUST ONLINE" : "API OFFLINE"}
            </span>
            <span className="hidden lg:inline text-[10px] font-mono text-ink-secondary border border-line bg-elevated px-2 py-0.5 rounded-xs">
              Incursion 2027
            </span>
          </div>
        </header>

        <div key={route} className="flex-1 min-h-0 flex flex-col overflow-hidden animate-fade-in-up">
          <Suspense fallback={<div className="p-6 text-sm text-ink-secondary" role="status">Loading workspace…</div>}>
          {route === "overview" && !technicalOverview ? (
            <StartHereView
              backendConnected={connected}
              checkingHealth={checkingHealth}
              onRetryConnection={() => void checkHealth()}
              onNavigate={navigate}
              onTechnicalOverview={() => setTechnicalOverview(true)}
            />
          ) : null}
          {route === "overview" && technicalOverview ? (
            <>
              <div className="shrink-0 px-5 pt-3">
                <button type="button" onClick={() => setTechnicalOverview(false)} className="text-sm font-medium text-accent hover:underline">← Back to start</button>
              </div>
              <OverviewView
              backendConnected={connected}
              onRetryConnection={() => void checkHealth()}
              onNavigate={navigate}
              onInspectSession={inspectSession}
              onRunArenaDemo={startArenaDemo}
              />
            </>
          ) : null}
          {route === "workspace" ? (
            <AgentWorkspaceView
              backendConnected={connected}
              onRetryConnection={() => void checkHealth()}
              onInspectSession={inspectSession}
            />
          ) : null}
          {route === "arena" ? (
            <SecurityArenaView
              backendConnected={connected}
              onRetryConnection={() => void checkHealth()}
              onNavigate={navigate}
              onInspectSession={inspectSession}
              autoRunToken={arenaAutoRunToken}
              onConsumeAutoRun={() => setArenaAutoRunToken(0)}
            />
          ) : null}
          {route === "contracts" ? (
            <IntentContractsView
              backendConnected={connected}
              onRetryConnection={() => void checkHealth()}
              onNavigate={navigate}
            />
          ) : null}
          {route === "threat" ? (
            <ThreatIntelligenceView
              backendConnected={connected}
              onRetryConnection={() => void checkHealth()}
            />
          ) : null}
          {route === "policies" ? (
            <PolicyExplorerView
              backendConnected={connected}
              onRetryConnection={() => void checkHealth()}
            />
          ) : null}
          {route === "forensics" ? (
            <ForensicExplorerView
              backendConnected={connected}
              onRetryConnection={() => void checkHealth()}
              initialSessionId={focusedSessionId}
              onNavigate={navigate}
            />
          ) : null}
          {route === "recovery" ? (
            <RecoveryCentreView
              backendConnected={connected}
              onRetryConnection={() => void checkHealth()}
              initialSessionId={focusedSessionId}
              onInspectSession={inspectSession}
            />
          ) : null}
          {route === "evaluation" ? (
            <EvaluationLabView
              backendConnected={connected}
              onRetryConnection={() => void checkHealth()}
            />
          ) : null}
          {route === "docs" ? <DocumentationView /> : null}
          </Suspense>
        </div>
      </main>
    </div>
  );
}
