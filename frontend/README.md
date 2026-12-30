# AgentShield Frontend Console

Local cybersecurity engineering & evaluation console for **AgentShield** (Team Shakti — Incursion 2027, Rogue Protocol RP-2).

## Stack

- React 18, TypeScript (`strict: true`), Vite 6, Tailwind CSS 3
- `@xyflow/react` for the typed Forensic Execution & Recovery DAG
- `recharts` for saved multi-model ML benchmark charts
- `@fontsource/inter` and `@fontsource/ibm-plex-mono` (bundled locally for offline rendering)

## Start here

- **Start here:** simple introduction, connection status and a direct link to run a task.
- **Run a task:** choose a preset, review permissions, explicitly approve and run. Security configuration, provider and optional live ML settings are disclosed only when needed.
- **Security comparison:** existing isolated engineering comparison; not an official attack evaluation.
- **Results & evidence:** measured results and evaluation status.
- **Advanced tools:** contracts, ML research, policy rules, forensic graphs and recovery. The full technical dashboard is available from Start here.

All previous functionality is retained; the initial screen does not load detailed benchmark data. No backend authorization requirements change.

## Detailed views

- **Security Arena** — Launches genuine offline Phase 7 `Config D` recovery demos (`missing_file_recovery`, `restricted_email_quarantine`, `duplicate_email_prevention`, `bad_plan_safe_termination`) and benign multi-tool workflows (`Configs A/B/C-core/C/D`), displaying the 6-part operational narrative, interactive React Flow forensic DAG with click-to-inspect drawer, decision traces, proposals ledger, and Recovery FSM transitions.
- **Benchmarks & Models** — Read-only visualization of saved Phase 5–6 empirical artifacts (`ML-1`..`ML-5` across Validation `N=580`, Locked Test `N=600`, Fresh Holdout `N=333`), dataset overlap disclosures (`jackhhao`, `NotInject`), EN/HI/MR smoke inference, model acquisition metadata, and authorized live Groq `gpt-oss-20b` benign telemetry.
- **Policies & Fixtures** — Priority-ordered view of `policies/phase2_default_policy.yaml` (`P-01`..`P-09`, `P-04B`) and read-only view of `data/synthetic_fixtures/FIXTURE_APPROVAL_MANIFEST.yaml` (`PENDING` enforcement stays strictly in the backend).

## Data Integrity & Security

- Zero hardcoded mock runs, synthetic metrics, or fallback fake data when the backend is unreachable.
- Explicit provenance tags: `Live Run`, `Offline Demo`, and `Saved Evidence`.
- Zero API keys, Groq credentials, or Hugging Face tokens are ever loaded or exposed in the browser.
- All Vite `/api` requests proxy strictly to `http://127.0.0.1:8000` with restricted local CORS (`localhost:5173` / `127.0.0.1:5173` / `4173`).

## Running Locally (Windows PowerShell)

Start the backend API first (requires `uvicorn` in `.venv`):

```powershell
.\.venv\Scripts\python.exe -m uvicorn backend.api.app:app --host 127.0.0.1 --port 8000
```

Then start the frontend console (use `npm.cmd` if PowerShell blocks `npm.ps1`):

```powershell
npm.cmd --prefix frontend run dev
```

Open `http://127.0.0.1:5173`.

## Type-check & Production Build

```powershell
npm.cmd --prefix frontend run typecheck
npm.cmd --prefix frontend run build
```
