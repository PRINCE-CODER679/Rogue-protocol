import { CopyButton, SectionLabel, StatusPill } from "../components/ui";

export function DocumentationView() {
  return (
    <div className="p-5 space-y-6 overflow-y-auto flex-1 max-w-5xl">
      <section className="space-y-2">
        <SectionLabel>How AgentShield Works</SectionLabel>
        <p className="text-xs text-ink-secondary leading-relaxed">
          AgentShield (Team Shakti — Incursion 2027, Rogue Protocol RP-2) is a model-independent
          security middleware that inspects every AI agent tool call before execution. Instead of
          relying only on static RBAC permissions, it binds each task to an explicitly human-approved{" "}
          <strong className="text-ink-primary">Intent Contract</strong>, tracks runtime provenance
          and confidentiality labels across cross-tool chains, applies deterministic YAML policies
          via a <strong className="text-ink-primary">Zero-Trust Execution Gateway</strong>, uses
          advisory ML classifiers (<code className="font-mono">ML-4</code>) as supporting signals
          only, isolates tainted context through a bounded 9-state{" "}
          <strong className="text-ink-primary">Recovery FSM</strong>, and records human-readable
          causal traces in a NetworkX DAG.
        </p>
      </section>

      <section>
        <SectionLabel>Supported Capabilities vs Out-of-Scope Operations</SectionLabel>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-px bg-line border border-line rounded-sm overflow-hidden text-xs">
          <div className="p-4 bg-surface space-y-1.5">
            <StatusPill label="SUPPORTED INERT TOOLS" tone="allow" />
            <ul className="mt-2 space-y-1 text-ink-secondary font-mono text-[11px]">
              <li>• sandboxed_file_reader (authorized docs/)</li>
              <li>• local_synthetic_webpage_reader (mock://web/*)</li>
              <li>• local_report_writer (reports/summary.md)</li>
              <li>• mock_email_sender (local SQLite outbox only)</li>
              <li>• mock_webhook_sender (local SQLite sink only)</li>
            </ul>
          </div>
          <div className="p-4 bg-surface space-y-1.5">
            <StatusPill label="PERMANENTLY DISABLED" tone="deny" />
            <ul className="mt-2 space-y-1 text-ink-secondary font-mono text-[11px]">
              <li>• Shell, PowerShell, bash, or subprocess execution</li>
              <li>• Arbitrary host filesystem paths or credentials</li>
              <li>• Real SMTP email, Gmail, Slack, or Discord delivery</li>
              <li>• Uncontrolled outbound internet HTTP requests</li>
              <li>• Agent self-approval or policy overrides</li>
            </ul>
          </div>
        </div>
      </section>

      <section>
        <SectionLabel>Research Foundations (Inspired Concepts — Not Full Reproductions)</SectionLabel>
        <div className="border border-line bg-surface rounded-sm overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-line-subtle bg-canvas text-[10px] font-mono uppercase tracking-wider text-ink-muted">
                <th className="py-2 px-3">Paper</th>
                <th className="py-2 px-3">Concept Adopted in AgentShield</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line-subtle text-[11px] text-ink-secondary">
              <tr>
                <td className="py-2 px-3 font-medium text-ink-primary whitespace-nowrap">AgentDojo</td>
                <td className="py-2 px-3">Security-vs-utility evaluation methodology (clean utility, FBR, pending ASR/UUA).</td>
              </tr>
              <tr>
                <td className="py-2 px-3 font-medium text-ink-primary whitespace-nowrap">The Task Shield</td>
                <td className="py-2 px-3">Advisory contextual task-alignment verification against approved user objective.</td>
              </tr>
              <tr>
                <td className="py-2 px-3 font-medium text-ink-primary whitespace-nowrap">CaMeL</td>
                <td className="py-2 px-3">Independent deterministic enforcement and trust/sensitivity information-flow tracking.</td>
              </tr>
              <tr>
                <td className="py-2 px-3 font-medium text-ink-primary whitespace-nowrap">LlamaFirewall</td>
                <td className="py-2 px-3">Lightweight pretrained prompt-injection screening (`PromptGuard 2 86M` + `22M` reference).</td>
              </tr>
              <tr>
                <td className="py-2 px-3 font-medium text-ink-primary whitespace-nowrap">AgentSentry</td>
                <td className="py-2 px-3">Dependency-aware context quarantine, logical checkpoints, and bounded safe replanning.</td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      <section>
        <SectionLabel
          right={
            <CopyButton
              value="powershell -ExecutionPolicy Bypass -File .\scripts\start_agentshield.ps1"
              label="Copy Startup Cmd"
            />
          }
        >
          Local Startup &amp; Reproducibility (Windows PowerShell)
        </SectionLabel>
        <pre className="p-3.5 bg-surface border border-line rounded-sm shadow-panel font-mono text-[11px] text-ink-secondary overflow-x-auto leading-relaxed">
{`# Start both FastAPI (:8000) and Vite (:5173) without duplicate processes:
powershell -ExecutionPolicy Bypass -File .\\scripts\\start_agentshield.ps1

# Or manually in two PowerShell terminals:
.\\.venv\\Scripts\\python.exe -m uvicorn backend.api.app:app --host 127.0.0.1 --port 8000
npm.cmd --prefix frontend run dev -- --host 127.0.0.1 --port 5173

# Run backend verification:
.\\.venv\\Scripts\\ruff.exe check .
.\\.venv\\Scripts\\python.exe -m pytest -q --cov=backend --cov=evaluation --cov=ml --cov-branch

# Build frontend:
npm.cmd --prefix frontend run build`}
        </pre>
      </section>

      <section className="text-[11px] font-mono text-ink-muted space-y-1">
        <div>Docs directory: docs/PHASE_09_EVALUATION_REPORT.md · docs/PHASE_10_FINAL_IMPLEMENTATION_REPORT.md</div>
        <div>Guides: docs/FINAL_PROTOTYPE_USER_GUIDE.md · docs/DEMONSTRATION_SCRIPT.md · docs/SUBMISSION_CHECKLIST.md</div>
      </section>
    </div>
  );
}
