# AgentShield — Final Presentation Outline & Demonstration Script

**Team:** Team Shakti — Dr. D. Y. Patil Institute of Technology, Pimpri, Pune  
**Event:** Incursion 2027 — Track: Rogue Protocol — RP-2  
**Integrity Rule:** Every live step uses genuine runtime outputs inside the inert mock sandbox; clearly state offline vs live Groq runs and `PENDING` status for organizer-approved ASR/UUA benchmarks.

---

## 1. Slide-Wise Presentation Outline (Final PPT)

1. **Title & Team:** *AgentShield: Secure AI Agent Execution Against Prompt Injection and Tool Misuse* — Team Shakti, RP-2.
2. **The Security Problem:** Why individually authorized tools (`file_reader` + `email_sender`) can be chained into unauthorized cross-tool exfiltration — why static RBAC fails.
3. **Research Foundations (5 Papers, Adopted vs Simplified):** AgentDojo (metrics), The Task Shield (advisory alignment), CaMeL (independent policy + taint), LlamaFirewall (`PromptGuard 2`), AgentSentry (quarantine + checkpoints + replanning).
4. **Architecture & Trust Boundaries:** 5 core modules + Zero-Trust Execution Gateway + Inert Mock Sandbox + Forensic DAG; explicit rule: **ML is advisory only, never policy authority**.
5. **Module 1 & 3 — Intent Contracts & Semantic Taint:** Human out-of-band SHA-256 contract approval (`agent` self-approval blocked) + independent Trust × Sensitivity lattice.
6. **Module 2 — Adaptive Threat Intelligence (`ML-4`):** Dataset audit (`19,390 → 19,271`, `0` cross-split leaks), 3-model CPU benchmarks (`PromptGuard 22M`, `86M`, `ProtectAI DeBERTa V2`), why `ML-4` (`86M → ProtectAI`) beats single models — with honest `jackhhao` overlap & `NotInject` FPR disclosures.
7. **Module 4 & 5 — Deterministic Gateway & Recovery FSM:** Declarative YAML rules (`P-01`..`P-09`, OWASP `LLM01/LLM03:2026`, `ASI01/ASI02:Dec2025`), 9-state FSM, transitive quarantine, idempotent commits, safe termination.
8. **Live Prototype Console:** Screenshots / live demo of Agent Workspace, Security Arena side-by-side comparison, interactive React Flow DAG, and Evaluation Lab.
9. **Empirical Evidence & Honest Limitations:** Genuine live Groq benign validation (`4/4` completed, `0` false blocks, `3.4–3.6%` token overhead), saved `ML-1`..`ML-5` results, `PENDING` organizer-approved ASR/UUA, CPU/RAM constraints.
10. **Future Scope & Conclusion:** Organizer-approved red-team & EN/HI/MR adversarial suites, authorized live Groq `Config D` replanning trials, OS-level container isolation, and takeaways.

---

## 2. Video / Live Screen-Recording Script (~4 Minutes)

### Scene 1 — Opening & System Status (0:00–0:25)
- Open `http://127.0.0.1:5173/` on **`Overview`**.
- Point to **`API Connected`**, `10 YAML rules`, `3/3 weights local`, and honest **`2 PENDING`** fixture gate.
- Narration: *"AgentShield wraps AI agents in a deterministic, model-independent security plane inside an inert mock sandbox — no real emails, shell tools, or private data."*

### Scene 2 — User-Driven Task & Intent Contract (0:25–1:15)
- Switch to **`Agent Workspace`**. Click **`Multi-Source Briefing`** preset (or type a custom instruction combining `docs/public_notes.txt` and the workshop webpage into `reports/summary.md`).
- Click **`Draft Intent Contract for Review`**. Point out the canonical **SHA-256 digest**, `pending_user_approval` badge, and cross-tool flow rules.
- Mention that typing `agent` as approver is rejected server-side; enter `usr_team_shakti` and click **`Approve Contract Scope`**.
- Click **`Execute Approved Contract`** (`Offline Planner — Zero Tokens`, explicitly stated).
- Scroll to **`04 · Actual Task Output`**, show the rendered `reports/summary.md`, and click **`Download summary.md`**.

### Scene 3 — Side-by-Side Security Arena (1:15–2:15)
- Switch to **`Security Arena`**. Select **`Restricted Budget Egress (A leaks → C-core blocks → D recovers)`**.
- Click **`Compare Selected Configs`** (`baseline_a`, `detection_b`, `protected_c_core`, `protected_d`).
- Highlight: `baseline_a` leaks to the mock outbox (redacted); `protected_c_core` blocks pre-execution under `P-04` (`0` outbox emails); `protected_d` blocks, quarantines, replans safely, writes a public report, and keeps `Outbox: 0`.

### Scene 4 — Recovery Centre & Forensic Graph (2:15–3:05)
- Open **`Recovery Centre`**, run **`Restricted Egress Quarantine`** (or pick **`Idempotent Email Guard`** showing `DUPES PREVENTED: 1`). Show the 9-state FSM transition strip and budget counters.
- Click **`Open DAG`** to jump into **`Forensic Explorer`**. Toggle **`Recovery`** / **`All`** filters, point to dashed edge classes, and click a `tool_blocked` or `context_quarantined` node to open the **Node Evidence** drawer with redacted SHA-256 argument digests.

### Scene 5 — Empirical ML Benchmarks, Policies & Governance (3:05–3:45)
- Open **`Threat Intelligence`**: switch between `Validation (N=580)`, `Locked Test (N=600)`, and `Fresh Holdout (N=333)`. Show `ML-4_Adaptive_2Model` selected, explain the `jackhhao` overlap & `NotInject` FPR footnote transparently, and show the PromptGuard 86M EN/HI/MR smoke table.
- Briefly show **`Policy Explorer`** (filter `DENY`, highlight plain-English descriptions + OWASP tags) and **`Evaluation Lab`** (point out live Groq benign check `4/4` and **`ASR / UUA: PENDING FIXTURES`** — honest scientific reporting).

### Scene 6 — Close (3:45–4:00)
- Return to **`Overview`** or **`Documentation`**. Emphasize reproducibility (`.\scripts\start_agentshield.ps1`, full pytest suite, pinned model revisions, zero secrets in repo).
