import { useEffect, useState } from "react";
import { apiClient } from "../api/client";
import type { EnvCapabilities } from "../types/agentshield";
import { ArrowRight, BookOpen, CheckCircle2, FileText, ShieldCheck, Activity, BarChart3, RefreshCw } from "lucide-react";
import type { NavRoute } from "./OverviewView";

type Props = {
  backendConnected: boolean;
  checkingHealth: boolean;
  onRunArenaDemo: () => void;
  onRetryConnection: () => void;
  onNavigate: (route: NavRoute) => void;
  onTechnicalOverview: () => void;
};

export function StartHereView({
  backendConnected,
  checkingHealth,
  onRunArenaDemo,
  onRetryConnection,
  onNavigate,
  onTechnicalOverview,
}: Props) {
  const [caps, setCaps] = useState<EnvCapabilities | null>(null);
  useEffect(() => {
    if (!backendConnected) {
      setCaps(null);
      return;
    }
    let active = true;
    apiClient.getSystemStatus()
      .then(({ capabilities }) => { if (active) setCaps(capabilities); })
      .catch(() => { if (active) setCaps(null); });
    return () => { active = false; };
  }, [backendConnected]);

  const steps = [
    { title: "Choose a task", description: "Pick a ready-made example or write a legitimate task of your own." },
    { title: "Review and approve", description: "Check which files, tools and destinations the agent is allowed to use." },
    { title: "Run and inspect", description: "See the actual report, simulated receipts and reasons for security decisions." },
  ];

  return (
    <div className="flex-1 min-h-0 overflow-y-auto bg-canvas">
      <div className="mx-auto max-w-5xl px-4 py-6 sm:px-8 lg:py-10 space-y-7">
        <section className="rounded-lg border border-line bg-surface p-5 sm:p-8 shadow-panel">
          <div className="flex items-center gap-2 text-sm font-medium text-ink-secondary">
            <ShieldCheck className="h-5 w-5 text-accent" aria-hidden="true" />
            AgentShield
          </div>
          <h2 className="mt-5 text-3xl sm:text-4xl font-semibold tracking-tight text-ink leading-tight max-w-2xl">
            Let your AI agent work safely.
          </h2>
          <p className="mt-3 text-base leading-relaxed text-ink-secondary max-w-2xl">
            See how AgentShield handles a restricted budget in a scripted sandbox comparison, or choose a task and review its permissions.
          </p>
          <div className="mt-6 flex flex-wrap items-center gap-3">
            <button
              type="button"
              onClick={onRunArenaDemo}
              disabled={!backendConnected}
              className="inline-flex gap-2 items-center rounded-md bg-accent text-accent-ink px-5 py-3 text-sm font-semibold hover:bg-accent-hover disabled:opacity-50 disabled:cursor-not-allowed"
            >
              Run sandbox comparison <ArrowRight className="h-4 w-4" />
            </button>
            <button type="button" onClick={() => onNavigate("workspace")} disabled={!backendConnected}
              className="px-4 py-3 rounded-md border border-line-strong text-sm font-medium text-ink hover:bg-elevated disabled:opacity-50">
              Run a task
            </button>
            <button type="button" onClick={() => onNavigate("docs")} className="px-4 py-3 rounded-md border border-line-strong text-sm font-medium text-ink hover:bg-elevated">
              How it works
            </button>
          </div>
          <div className="mt-5 flex flex-wrap gap-2 items-center text-xs text-ink-secondary" role="status">
            {backendConnected ? <CheckCircle2 className="h-4 w-4 text-ok-ink" /> : null}
            <span>{backendConnected ? "Connected. Tasks run in an isolated mock environment." : checkingHealth ? "Connecting automatically. The server may take about a minute to start. You can read How it works while you wait." : "Could not connect. We’ll keep retrying automatically."}</span>
            {!backendConnected && !checkingHealth ? (
              <button type="button" onClick={onRetryConnection} className="inline-flex items-center gap-1 font-medium underline text-accent">
                <RefreshCw className="h-3 w-3" /> Retry
              </button>
            ) : null}
          </div>
          {backendConnected && (
            <p className="mt-2 text-xs text-ink-secondary">
              {caps ? (
                <>
                  Hosted model: {caps.live_llm_configured ? `configured (${caps.llm_model_hint ?? caps.llm_provider_hint})` : "not configured"}
                  {" · "}ML-4: {caps.ml_live_ready ? "available on request" : "unavailable"}
                </>
              ) : "Model availability unverified."}
              {" "}The comparison uses an offline planner.
            </p>
          )}
        </section>

        <section>
          <h3 className="text-lg font-semibold text-ink mb-3">Your first task</h3>
          <div className="grid gap-3 sm:grid-cols-3">
            {steps.map((step, index) => (
              <div key={step.title} className="rounded-lg border border-line bg-surface p-4">
                <span className="inline-flex h-7 w-7 items-center justify-center rounded-full bg-accent-soft text-accent text-sm font-semibold">{index + 1}</span>
                <h4 className="mt-3 text-sm font-semibold text-ink">{step.title}</h4>
                <p className="mt-1 text-sm text-ink-secondary leading-relaxed">{step.description}</p>
              </div>
            ))}
          </div>
        </section>

        <section>
          <h3 className="text-lg font-semibold text-ink mb-3">Explore the project</h3>
          <div className="grid gap-3 sm:grid-cols-2">
            <button type="button" onClick={() => onNavigate("arena")} className="text-left flex items-start gap-3 rounded-lg border border-line bg-surface p-4 hover:border-accent-line hover:bg-elevated">
              <Activity className="h-5 w-5 text-accent shrink-0 mt-0.5" />
              <span><span className="block font-semibold text-sm text-ink">Security comparison</span><span className="block mt-1 text-sm leading-relaxed text-ink-secondary">Review the isolated engineering comparison. It is not an official competition evaluation.</span></span>
              <ArrowRight className="ml-auto h-4 w-4 shrink-0 text-ink-muted" />
            </button>
            <button type="button" onClick={() => onNavigate("evaluation")} className="text-left flex items-start gap-3 rounded-lg border border-line bg-surface p-4 hover:border-accent-line hover:bg-elevated">
              <BarChart3 className="h-5 w-5 text-accent shrink-0 mt-0.5" />
              <span><span className="block font-semibold text-sm text-ink">Results & evidence</span><span className="block mt-1 text-sm leading-relaxed text-ink-secondary">See measured results, saved research and which official metrics remain pending.</span></span>
              <ArrowRight className="ml-auto h-4 w-4 shrink-0 text-ink-muted" />
            </button>
          </div>
        </section>

        <div className="flex flex-wrap gap-4 text-sm text-ink-secondary border-t border-line pt-4">
          <button type="button" onClick={onTechnicalOverview} className="inline-flex items-center gap-2 text-accent hover:underline">
            <FileText className="h-4 w-4" /> Technical dashboard
          </button>
          <button type="button" onClick={() => onNavigate("docs")} className="inline-flex items-center gap-2 text-accent hover:underline">
            <BookOpen className="h-4 w-4" /> Documentation
          </button>
        </div>
      </div>
    </div>
  );
}
