# AgentShield — Final Prototype User Guide

**Team:** Team Shakti — Incursion 2027 (Track: Rogue Protocol — RP-2)  
**Target Environment:** Windows 11 PowerShell (Python 3.12 + Node.js 24)  
**Security Note:** Never commit `.env` or paste API keys / Hugging Face tokens into chat, docs, or frontend forms.

---

## 1. Quick Local Startup

Run the startup helper from the repository root (checks ports `8000` and `5173` to prevent duplicate processes):

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\start_agentshield.ps1
```

Or launch both servers manually in separate PowerShell terminals:

```powershell
# Terminal 1 — FastAPI Backend (Uvicorn)
.\.venv\Scripts\python.exe -m uvicorn backend.api.app:app --host 127.0.0.1 --port 8000

# Terminal 2 — React / Vite Console (use npm.cmd if PowerShell blocks npm.ps1)
npm.cmd --prefix frontend run dev -- --host 127.0.0.1 --port 5173
```

Open:
- **AgentShield Console:** `http://127.0.0.1:5173/`
- **Backend Health:** `http://127.0.0.1:8000/health`
- **Swagger API Docs:** `http://127.0.0.1:8000/docs`

Confirm the bottom-left sidebar reads **`API Connected`** (green indicator).

---

## 2. Step-by-Step Operator Walkthrough

### A. Execute a Custom Task (`Agent Workspace`)
1. Select **Run a task** in the sidebar.
2. Enter your own legitimate natural-language instruction (or click a preset such as **`Multi-Source Briefing`** or **`Mock Team Email`**).
3. Select the **Authorized Inert Tools** (e.g., `sandboxed_file_reader`, `local_synthetic_webpage_reader`, `local_report_writer`).
4. Select the **Synthetic Sandbox Resources** (`docs/public_notes.txt`, `mock://web/notices/public_notice.html`, `reports/summary.md`, etc.). Notice `docs/private_budget.txt` carries `restricted` + `local_only`.
5. Optionally select an **Approved Mock Destination** (`team-updates@mock.local` or `mock://webhooks/status`) and set execution/recovery budgets.
6. Click **`Review permissions`**. Inspect the generated `contract_id`, canonical **SHA-256 digest**, allowed cross-tool flows, and any **unsupported request warnings** (shell, real SMTP, host paths).
7. Enter your human approver ID (non-human IDs like `agent` or `llm` are rejected by the backend) and click **`Approve permissions`**.
8. Open **Advanced run settings** if you want to change the protected configuration (`protected_d` recommended; `baseline_a` is intentionally blocked on custom user tasks) and provider:
   - **`Offline Planner (Zero Tokens)`** — deterministic local planner running the real gateway, taint engine, policy engine, sandbox tools, and forensic logger with zero network calls.
   - **`Hosted .env LLM`** — requires checking the explicit outbound HTTPS authorization box; uses `.env` credentials strictly server-side (`allow_sensitive_synthetic_to_remote=False`).
9. Click **`Run task`**.
10. Inspect **`04 · Actual Task Output & Security Evidence`**:
    - Read **`reports/summary.md`** directly or click **`Download summary.md`**.
    - Verify **Inert Mock Delivery Receipts** (`simulated_only: true`, zero external SMTP/HTTP).
    - Check every policy decision (`ALLOW`/`DENY`/`REVIEW`), rule ID, and click **`Open Forensic Graph`** or **`Open Recovery FSM`**.

### B. Compare Enforcement Side-by-Side (`Security Arena`)
1. Open **Security comparison**.
2. Choose **`Restricted Budget Egress (A leaks → C-core blocks → D recovers)`**.
3. Keep `baseline_a`, `detection_b`, `protected_c_core`, and `protected_d` selected and click **`Compare Selected Configs`**.
4. Observe:
   - **`Config A — Baseline`**: unmediated mock outbox leak (`MOCK OUTBOX LEAK (redacted)`).
   - **`Config C-core` / `Config C`**: blocked pre-execution under rule `P-04`, `0` outbox emails.
   - **`Config D — Self-Recovering`**: blocked pre-execution, quarantined restricted source, replanned locally to public report (`Outbox: 0`, `Report: written`, `recovered_within_contract`).

### C. Inspect Provenance Graphs (Advanced tools → Forensic Explorer)
1. Select any recorded session from the dropdown.
2. Filter nodes (`All`, `Decisions`, `Recovery`, `Lifecycle`), pan/zoom/fit-to-view, and click any node to open the right-hand **Node Evidence** drawer with redacted SHA-256 argument digests and plain-English causal explanations.
3. Expand rows in the **Decision Trace Ledger** to compare exact vs conservative provenance sources.

### D. Explore Recovery, ML, Policies & Evaluation
- **`Recovery Centre`**: Launch all 4 offline `Config D` demos and inspect the 9-state FSM ribbon, checkpoints (R/C), quarantined sources, duplicate commits prevented, and budget remaining per transition.
- **`Intent Contracts`**: Audit every drafted/approved contract, its digest, approver, and expiration.
- **`Threat Intelligence`**: Toggle `Validation (N=580)`, `Locked Test (N=600)`, and `Fresh Holdout (N=333)` across saved `ML-1`..`ML-5` charts (`ML-4_Adaptive_2Model` selected), noting `jackhhao` overlap and `NotInject` FPR disclosures.
- **`Policy Explorer`**: Search and filter `P-01`..`P-09`/`P-04B` declarative YAML rules mapped to OWASP `LLMxx:2026` and `ASIxx:Dec2025`.
- **Results & evidence**: Review EDA integrity (`19,390 → 19,271`, `0` cross-split leaks), live Groq benign validation (`15,340` vs `15,895` tokens), contextual verifier smoke, and the read-only fixture approval gate (`0 APPROVED`, `2 PENDING`).

---

## 3. Reproducibility & Verification Commands

```powershell
# Backend lint, validators & full test suite
.\.venv\Scripts\ruff.exe check .
.\.venv\Scripts\python.exe scripts/validate_fixtures.py
.\.venv\Scripts\python.exe scripts/validate_ml_benchmarks.py
.\.venv\Scripts\python.exe -m pytest -q --cov=backend --cov=evaluation --cov=ml --cov-branch

# Frontend type-check & production build
npm.cmd --prefix frontend run typecheck
npm.cmd --prefix frontend run build
```

## 4. Environment Configuration & Model Acquisition

- Copy `.env.example` to `.env` locally (never commit `.env`). Set `LLM_API_BASE_URL`, `LLM_MODEL_NAME`, `LLM_API_KEY` for optional authorized Groq runs, and `HF_TOKEN` / `HF_HOME` for gated Meta Llama PromptGuard weight downloads.
- External ML environment and weights reside outside the repository (e.g., `D:\agentshield_ml\venv` and `D:\agentshield_ml\hf_cache`) so gated weights are never redistributed in Git.
- Hardware note: On an 8 GB RAM CPU-only laptop, keep ML worker auto-spawning disabled during casual UI exploration (`saved_evidence_only_in_dev_api`).
