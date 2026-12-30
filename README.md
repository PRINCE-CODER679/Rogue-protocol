# AgentShield

**Secure AI agents that finish legitimate tasks without allowing unauthorized actions.**

Team Shakti · Incursion 2027 · Rogue Protocol RP-2

AgentShield checks tool calls against explicit user permissions and tracks where sensitive information came from. It blocks unauthorized flows before execution, records the reason, and can recover safely from a disruption.

[Open the deployed console](https://rogue-protocol-kappa.vercel.app/) · [API documentation](https://agentshield-api-nnmy.onrender.com/docs) · [Technical report](reports/AGENTSHIELD_FINAL_TECHNICAL_REPORT.pdf)

## Try it in three steps

1. Open **Run a task**, choose a preset or describe a legitimate task.
2. Review the allowed tools and resources, then approve the permissions.
3. Run the task and inspect the output and security decisions.

Start with the offline planner: no API key or external model is required for this local engineering workflow. The hosted model and live ML screening are optional advanced settings. Every tool is isolated and simulated; nothing is actually delivered outside the sandbox.

**Security comparison** and **Results & evidence** provide engineering demonstrations and measured results, clearly distinguished from official competition evaluation. Additional technical workspaces are under **Advanced tools**.

## Run locally (Windows)

Requires Python 3.12 and Node.js. From the repository root:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-deploy.txt -r requirements-dev.txt
npm.cmd --prefix frontend ci
```

In separate terminals:

```powershell
.\.venv\Scripts\python.exe -m uvicorn backend.api.app:app --host 127.0.0.1 --port 8000
```

```powershell
npm.cmd --prefix frontend run dev -- --host 127.0.0.1 --port 5173
```

Open [the local console](http://127.0.0.1:5173/). On an existing installation, `scripts/start_agentshield.ps1` starts both services. The [operator guide](docs/FINAL_PROTOTYPE_USER_GUIDE.md) has full instructions. Copy `.env.example` only if configuring an optional hosted model; never commit secrets.

## How protection works

```mermaid
flowchart LR
    A[User task] --> B[Human-approved permissions]
    B --> C[AI agent proposes tool action]
    C --> D{Policy and provenance check}
    D -->|Allowed| E[Inert tool executes]
    D -->|Blocked| F[Safe stop or recovery]
    E --> G[Output and evidence]
    F --> G
```

- **Intent contracts:** bind execution to approved scope and budgets.
- **Policy and taint tracking:** check tool arguments and data provenance before execution.
- **Advisory ML:** threat scores inform decisions but cannot override security policy.
- **Recovery and forensic records:** preserve safe task utility and explain every protected decision.

## What has been verified?

The [integrated engineering checks](docs/ENGINEERING_VALIDATION.md) cover all repository Python tests and the frontend build. The workflow measurements below come from four earlier matched benign scenarios.

| Measurement | Result |
|---|---|
| Python unit, integration and security tests | 178/178 passed on Linux |
| TypeScript and production build | Passed |
| Benign workflows | 4/4 baseline, 4/4 protected |
| Benign false blocking | 0/4 per configuration |
| Protected trace coverage | 9/9 |
| Actual external email deliveries observed | 0 |

These small engineering runs used a deterministic provider. Historical live benign and classifier results are documented separately in the [evaluation summary](docs/FINAL_EVALUATION_SUMMARY.md) and [ML benchmarks](docs/ML_MODEL_BENCHMARK_REPORT.md). Classifier performance is not agent attack success rate.

The standalone ML benchmark validator requires local checkpoint files. See [bonus reporting](docs/BONUS_EVALUATION_READINESS.md) for the distinction between registered and evaluated cases.

The [paired evaluation guide](docs/PAIRED_EVALUATION.md) covers local model setup, scoring and limits. The offline demo passed the Chromium walkthrough on mobile and desktop.

**Official competition status:** The genuine indirect injection demonstration, official before/after ASR and multilingual/20+ variant evaluation remain pending authorized fixtures and configured scenario execution. No self-created attack bundle is used for official evaluation. See the [fixture manifest](data/synthetic_fixtures/FIXTURE_APPROVAL_MANIFEST.yaml).

## Project map

| Folder | Purpose |
|---|---|
| [frontend/](frontend/) | User console, guided task workflow, results |
| [backend/](backend/) | Agent runtime, API, security, mock tools, recovery, forensic traces |
| [policies/](policies/) | Readable enforcement rules |
| [evaluation/](evaluation/) | Metrics and controlled evaluation |
| [ml/](ml/) · [data/](data/) | Classifier research, preprocessing and fixture governance |
| [tests/](tests/) | Unit, integration and security tests |
| [scripts/](scripts/) | Setup, validation and benchmark utilities |
| [docs/](docs/) · [reports/](reports/) | Technical documentation, empirical evidence and reports |
| [research/](research/) | Research and dataset references |

## Read next

- [Operator guide](docs/FINAL_PROTOTYPE_USER_GUIDE.md) — use the application.
- [Detailed architecture and trust boundaries](docs/ARCHITECTURE.md) — understand the system.
- [Requirements traceability](docs/REQUIREMENTS_TRACEABILITY.md) — check RP-2 coverage.
- [Submission checklist](docs/SUBMISSION_CHECKLIST.md) — confirm what is ready and pending.
- [Full documentation index](docs/README.md) — find the remaining specifications and historical reports.
- [Detailed technical overview](docs/TECHNICAL_OVERVIEW.md) — prior expanded README with model tables, diagrams, API routes and deployment notes.

Third-party licenses and notices: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
