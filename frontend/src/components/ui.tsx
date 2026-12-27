import type { ReactNode } from "react";
import { AlertTriangle, Loader2, RefreshCw, Terminal, WifiOff, X } from "lucide-react";

type BadgeTone = "allow" | "deny" | "review" | "recovery" | "advisory" | "neutral";

const TONE_CLASSES: Record<BadgeTone, string> = {
  allow: "bg-status-allow-bg text-status-allow border-status-allow-line",
  deny: "bg-status-deny-bg text-status-deny border-status-deny-line",
  review: "bg-status-review-bg text-status-review border-status-review-line",
  recovery: "bg-accent-bg text-accent border-accent-line",
  advisory: "bg-[rgba(139,124,184,0.12)] text-[#C4B5FD] border-[rgba(139,124,184,0.45)] border-dashed",
  neutral: "bg-status-neutral-bg text-ink-secondary border-status-neutral-line",
};

export function statusTone(raw: string | null | undefined): BadgeTone {
  const val = (raw ?? "").toLowerCase();
  if (
    val === "allow" ||
    val === "completed" ||
    val === "executed" ||
    val === "aligned" ||
    val === "low_risk" ||
    val === "downloaded" ||
    val === "approved" ||
    val === "recovered_within_contract" ||
    val === "passed" ||
    val === "ok"
  ) {
    return "allow";
  }
  if (
    val === "high_risk" ||
    val === "requires_verification" ||
    val === "incomplete_inspection" ||
    val === "model_unavailable" ||
    val === "classification_error" ||
    val === "suspected_hijack" ||
    val === "misaligned" ||
    val === "uncertain" ||
    val.startsWith("degraded_")
  ) {
    return "advisory";
  }
  if (
    val === "deny" ||
    val === "denied" ||
    val === "quarantined" ||
    val === "safe_terminated" ||
    val === "safe_termination" ||
    val === "provider_error" ||
    val === "contract_invalid" ||
    val.startsWith("safe_terminated_") ||
    val === "error" ||
    val === "revoked"
  ) {
    return "deny";
  }
  if (
    val === "review" ||
    val === "review_required" ||
    val === "pending" ||
    val === "pending_user_approval" ||
    val === "draft" ||
    val === "restricted" ||
    val === "confidential" ||
    val === "budget_exhausted" ||
    val === "wall_time_exceeded" ||
    val === "provider_timeout" ||
    val === "expired" ||
    val.includes("not_created")
  ) {
    return "review";
  }
  if (
    val === "security_intervention" ||
    val === "context_quarantine" ||
    val === "checkpoint_restore" ||
    val === "safe_replanning" ||
    val === "plan_revalidation" ||
    val === "resumed_execution" ||
    val === "offline_demo"
  ) {
    return "recovery";
  }
  return "neutral";
}

export function StatusPill({
  label,
  tone,
  mono = true,
}: {
  label: string;
  tone?: BadgeTone;
  mono?: boolean;
}) {
  const resolved = tone ?? statusTone(label);
  return (
    <span
      className={`inline-flex items-center px-1.5 py-0.5 text-[10px] leading-none font-medium border rounded-xs whitespace-nowrap ${
        mono ? "font-mono" : "font-sans"
      } ${TONE_CLASSES[resolved]}`}
    >
      {label}
    </span>
  );
}

export function OriginBadge({
  origin,
}: {
  origin: "live_run" | "offline_demo" | "saved_evidence";
}) {
  if (origin === "live_run") {
    return (
      <span className="inline-flex items-center gap-1.5 px-2 py-0.5 text-[10px] font-mono font-medium uppercase tracking-wide border rounded-xs bg-status-allow-bg text-status-allow border-status-allow-line">
        <span className="w-1.5 h-1.5 rounded-full bg-status-allow" />
        Live Run
      </span>
    );
  }
  if (origin === "offline_demo") {
    return (
      <span className="inline-flex items-center gap-1.5 px-2 py-0.5 text-[10px] font-mono font-medium uppercase tracking-wide border rounded-xs bg-accent-bg text-accent border-accent-line">
        <span className="w-1.5 h-1.5 rounded-full bg-accent" />
        Offline Demo
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 px-2 py-0.5 text-[10px] font-mono font-medium uppercase tracking-wide border rounded-xs bg-status-neutral-bg text-ink-secondary border-status-neutral-line">
      <span className="w-1.5 h-1.5 rounded-full bg-ink-muted" />
      Saved Evidence
    </span>
  );
}

export function SectionLabel({
  children,
  right,
}: {
  children: ReactNode;
  right?: ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-2 pb-2 mb-3 border-b border-line-subtle">
      <h2 className="text-[11px] font-mono font-medium uppercase tracking-[0.06em] text-ink-secondary">
        {children}
      </h2>
      {right}
    </div>
  );
}

export function LoadingBlock({ label = "Loading backend data…" }: { label?: string }) {
  return (
    <div className="flex items-center justify-center gap-2.5 py-10 px-4 border border-line bg-surface rounded-sm text-xs text-ink-secondary font-mono">
      <Loader2 className="w-3.5 h-3.5 animate-spin text-accent" />
      <span>{label}</span>
    </div>
  );
}

export function EmptyBlock({
  title,
  description,
  action,
}: {
  title: string;
  description: string;
  action?: ReactNode;
}) {
  return (
    <div className="flex flex-col items-center justify-center text-center py-10 px-6 border border-dashed border-line bg-surface/60 rounded-sm">
      <p className="text-[13px] font-medium text-ink-primary">{title}</p>
      <p className="mt-1 max-w-md text-xs text-ink-muted leading-relaxed">{description}</p>
      {action ? <div className="mt-4">{action}</div> : null}
    </div>
  );
}

export function ErrorBanner({
  message,
  onRetry,
  onDismiss,
}: {
  message: string;
  onRetry?: () => void;
  onDismiss?: () => void;
}) {
  return (
    <div className="flex items-start justify-between gap-3 p-3 border border-status-deny-line bg-status-deny-bg rounded-sm text-xs">
      <div className="flex items-start gap-2 min-w-0">
        <AlertTriangle className="w-4 h-4 text-status-deny shrink-0 mt-0.5" />
        <div className="min-w-0">
          <p className="font-medium text-status-deny">Operation failed</p>
          <p className="text-ink-secondary mt-0.5 break-words font-mono text-[11px]">{message}</p>
        </div>
      </div>
      <div className="flex items-center gap-1.5 shrink-0">
        {onRetry ? (
          <button
            type="button"
            onClick={onRetry}
            className="inline-flex items-center gap-1.5 px-2 py-1 text-[11px] font-mono border border-status-deny-line text-ink-primary hover:bg-hover rounded-xs"
          >
            <RefreshCw className="w-3 h-3" />
            Retry
          </button>
        ) : null}
        {onDismiss ? (
          <button
            type="button"
            onClick={onDismiss}
            className="p-1 text-ink-muted hover:text-ink-primary rounded-xs"
            aria-label="Dismiss error"
            title="Dismiss error"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        ) : null}
      </div>
    </div>
  );
}

export function DisconnectedPanel({ onRetry }: { onRetry: () => void }) {
  return (
    <div className="border border-line bg-surface rounded-sm p-6 max-w-2xl">
      <div className="flex items-center gap-2 text-status-deny mb-2">
        <WifiOff className="w-4 h-4" />
        <h3 className="text-[13px] font-medium text-ink-primary">Backend API Disconnected</h3>
      </div>
      <p className="text-xs text-ink-secondary leading-relaxed">
        AgentShield refuses to fabricate execution events, contracts, security decisions, or
        benchmark metrics when the local FastAPI server is unreachable. Start the servers and retry.
      </p>
      <div className="mt-4 p-3 bg-canvas border border-line-subtle rounded-xs font-mono text-[11px] text-ink-secondary flex items-start gap-2">
        <Terminal className="w-3.5 h-3.5 text-ink-muted shrink-0 mt-0.5" />
        <code className="break-all">.\scripts\start_agentshield.ps1</code>
      </div>
      <button
        type="button"
        onClick={onRetry}
        className="mt-4 inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium border border-line-strong bg-elevated hover:bg-hover text-ink-primary rounded-xs transition-colors"
      >
        <RefreshCw className="w-3.5 h-3.5" />
        Reconnect to API
      </button>
    </div>
  );
}
