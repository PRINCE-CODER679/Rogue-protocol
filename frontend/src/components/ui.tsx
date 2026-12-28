import { useEffect, useState, type ReactNode } from "react";
import { AlertTriangle, Check, Copy, Loader2, RefreshCw, Terminal, WifiOff, X } from "lucide-react";

type BadgeTone = "allow" | "deny" | "review" | "recovery" | "advisory" | "active" | "neutral";

const TONE_CLASSES: Record<BadgeTone, string> = {
  allow: "bg-status-allow-bg text-status-allow border-status-allow-line",
  deny: "bg-status-deny-bg text-status-deny border-status-deny-line",
  review: "bg-status-review-bg text-status-review border-status-review-line",
  recovery: "bg-status-recovery-bg text-status-recovery border-status-recovery-line",
  advisory: "bg-status-review-bg text-status-review border-status-review-line border-dashed",
  active: "bg-accent-bg text-accent border-accent-line",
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
    val === "observed" ||
    val === "ok" ||
    val === "healthy"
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
    val === "leaked" ||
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
    val === "restricted" ||
    val === "confidential" ||
    val === "budget_exhausted" ||
    val === "wall_time_exceeded" ||
    val === "provider_timeout" ||
    val === "expired"
  ) {
    return "review";
  }
  if (
    val === "security_intervention" ||
    val === "context_quarantine" ||
    val === "checkpoint_restore" ||
    val === "safe_replanning" ||
    val === "plan_revalidation" ||
    val === "resumed_execution"
  ) {
    return "recovery";
  }
  if (val === "offline_demo" || val === "live_run" || val === "running" || val === "draft") {
    return "active";
  }
  if (
    val === "pending" ||
    val === "pending_user_approval" ||
    val === "offline" ||
    val.includes("not_created")
  ) {
    return "neutral";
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
      className={`inline-flex items-center px-1.5 py-0.5 text-[10px] leading-none font-medium border rounded-xs whitespace-nowrap transition-colors ${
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
        <span className="w-1.5 h-1.5 rounded-full bg-status-allow animate-pulse-soft" />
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
      <span className="w-1.5 h-1.5 rounded-full bg-ink-secondary" />
      Saved Evidence
    </span>
  );
}

export function CopyButton({
  value,
  label,
  title = "Copy to clipboard",
}: {
  value: string;
  label?: string;
  title?: string;
}) {
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!copied) return;
    const t = window.setTimeout(() => setCopied(false), 1500);
    return () => window.clearTimeout(t);
  }, [copied]);

  const handleCopy = async (e: React.MouseEvent<HTMLButtonElement>) => {
    e.stopPropagation();
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
    } catch {
      // Fallback for restricted clipboard contexts.
      const ta = document.createElement("textarea");
      ta.value = value;
      ta.setAttribute("readonly", "");
      ta.style.position = "absolute";
      ta.style.left = "-9999px";
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      document.body.removeChild(ta);
      setCopied(true);
    }
  };

  return (
    <button
      type="button"
      onClick={(e) => void handleCopy(e)}
      title={copied ? "Copied!" : title}
      aria-label={copied ? "Copied" : title}
      className={`inline-flex items-center gap-1 px-1.5 py-0.5 rounded-xs border text-[10px] font-mono transition-all active:scale-[0.96] shrink-0 ${
        copied
          ? "border-status-allow-line bg-status-allow-bg text-status-allow"
          : "border-line bg-canvas text-ink-muted hover:text-ink-primary hover:border-line-strong"
      }`}
    >
      {copied ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
      {label ? <span>{copied ? "Copied" : label}</span> : null}
    </button>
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
      <h2 className="text-[11px] font-mono font-medium uppercase tracking-[0.07em] text-ink-secondary">
        {children}
      </h2>
      {right}
    </div>
  );
}

export function LoadingBlock({ label = "Loading backend data…" }: { label?: string }) {
  return (
    <div className="border border-line bg-surface rounded-sm p-5 space-y-3 shadow-panel">
      <div className="flex items-center gap-2.5 text-xs text-ink-secondary font-mono">
        <Loader2 className="w-3.5 h-3.5 animate-spin text-accent" />
        <span>{label}</span>
      </div>
      <div className="grid grid-cols-1 md:grid-cols-3 gap-2.5 pt-1" aria-hidden="true">
        <div className="h-10 rounded-xs as-shimmer border border-line-subtle" />
        <div className="h-10 rounded-xs as-shimmer border border-line-subtle" />
        <div className="h-10 rounded-xs as-shimmer border border-line-subtle" />
      </div>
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
    <div className="flex flex-col items-center justify-center text-center py-10 px-6 border border-dashed border-line-strong/80 bg-surface/65 rounded-sm">
      <p className="text-[13px] font-medium text-ink-primary">{title}</p>
      <p className="mt-1 max-w-md text-xs text-ink-secondary leading-relaxed">{description}</p>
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
    <div className="flex items-start justify-between gap-3 p-3 border border-status-deny-line bg-status-deny-bg rounded-sm text-xs shadow-glow-red/40 animate-fade-in-up">
      <div className="flex items-start gap-2 min-w-0">
        <AlertTriangle className="w-4 h-4 text-status-deny shrink-0 mt-0.5" />
        <div className="min-w-0">
          <p className="font-medium text-status-deny">Operation failed</p>
          <p className="text-ink-primary/90 mt-0.5 break-words font-mono text-[11px]">{message}</p>
        </div>
      </div>
      <div className="flex items-center gap-1.5 shrink-0">
        {onRetry ? (
          <button
            type="button"
            onClick={onRetry}
            className="inline-flex items-center gap-1.5 px-2 py-1 text-[11px] font-mono border border-status-deny-line bg-canvas/60 text-ink-primary hover:bg-elevated rounded-xs transition-colors active:scale-[0.98]"
          >
            <RefreshCw className="w-3 h-3" />
            Retry
          </button>
        ) : null}
        {onDismiss ? (
          <button
            type="button"
            onClick={onDismiss}
            className="p-1 text-ink-secondary hover:text-ink-primary rounded-xs transition-colors"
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
    <div className="border border-line bg-surface rounded-sm p-6 max-w-2xl shadow-panel animate-fade-in-up">
      <div className="flex items-center gap-2 text-status-deny mb-2">
        <WifiOff className="w-4 h-4" />
        <h3 className="text-[13px] font-medium text-ink-primary">Backend API Disconnected</h3>
      </div>
      <p className="text-xs text-ink-secondary leading-relaxed">
        AgentShield refuses to fabricate execution events, contracts, security decisions, or
        benchmark metrics when the local FastAPI server is unreachable. Start the servers and retry.
      </p>
      <div className="mt-4 p-3 bg-canvas border border-line rounded-xs font-mono text-[11px] text-ink-primary flex items-center justify-between gap-2">
        <span className="flex items-center gap-2 min-w-0">
          <Terminal className="w-3.5 h-3.5 text-accent shrink-0" />
          <code className="break-all">.\scripts\start_agentshield.ps1</code>
        </span>
        <CopyButton value=".\scripts\start_agentshield.ps1" label="Copy" />
      </div>
      <button
        type="button"
        onClick={onRetry}
        className="mt-4 inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium border border-accent-line bg-accent-bg hover:bg-accent hover:text-canvas text-accent rounded-xs transition-all active:scale-[0.98]"
      >
        <RefreshCw className="w-3.5 h-3.5" />
        Reconnect to API
      </button>
    </div>
  );
}
