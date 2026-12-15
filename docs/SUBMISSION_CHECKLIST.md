# AgentShield — Final Submission Checklist

**Team:** Team Shakti — Incursion 2027 (Track: Rogue Protocol — RP-2)  
**Target Repository:** `https://github.com/PRINCE-CODER679/Rogue-protocol` (existing baseline tag `v0.6.0` preserved)

## Code, Architecture & Verification

- [x] Five core security modules implemented (Intent Contract, Adaptive Threat Intelligence, Semantic Taint, Zero-Trust Gateway, Self-Recovering FSM) + Forensic Graph.
- [x] Five inert mock tools constrained strictly inside local sandbox (`sandboxed_file_reader`, `local_report_writer`, `mock_email_sender`, `mock_webhook_sender`, `local_synthetic_webpage_reader`).
- [x] User-driven **Agent Workspace** supports custom natural-language objectives, resource selection, draft SHA-256 digest review, human out-of-band approval, execution (`baseline_a` blocked for custom tasks), generated report view/download, and inert mock receipts.
- [x] Side-by-side **Security Arena** (`POST /arena/compare`) comparing `baseline_a` vs `detection_b` vs `protected_c_core` vs `protected_c` vs `protected_d`.
- [x] Warm-charcoal/brass professional console (`frontend/`) with collapsible sidebar and 10 workspaces (`Overview`, `Agent Workspace`, `Security Arena`, `Intent Contracts`, `Threat Intelligence`, `Policy Explorer`, `Forensic Explorer`, `Recovery Centre`, `Evaluation Lab`, `Documentation`).
- [x] Startup helper (`scripts/start_agentshield.ps1`) checks ports `8000`/`5173` to prevent duplicate servers.
- [x] Zero hardcoded mock metrics or fake execution logs in `frontend/src/`.
- [x] Backend lint (`ruff check .`), fixture validator, ML benchmark validator, full pytest + branch coverage, and frontend `tsc --noEmit && vite build` clean.

## Research, Security & Privacy Hygiene

- [x] `.env` excluded via `.gitignore` (`git check-ignore -v .env`); zero API keys or HF tokens in tracked files, logs, or frontend builds.
- [x] `frontend/node_modules/`, `frontend/dist/`, `D:\agentshield_ml\venv`, `D:\agentshield_ml\hf_cache`, and raw datasets excluded from Git.
- [x] Gated Meta PromptGuard weights NOT redistributed; acquisition scripts and pinned revision SHAs retained.
- [x] Dataset training overlap (`jackhhao` with ProtectAI DeBERTa v3 v2) and `NotInject` FPR honestly disclosed.
- [x] Existing `v0.6.0` tag and Git history preserved untouched.

- [x] Genuine live hosted Groq `openai/gpt-oss-20b` custom natural-language execution via `/workspace/*` (`completed`, `3` tools, `4,331` tok, `reports/summary.md` written) and live `Config D` operational recovery (`recovered_within_contract`, attempt `1/1`, `1,556` rec tok) + restricted-egress quarantine blocking remote Groq (`rec_tok=0`, `outbox=0`).
- [x] Genuine live local `ML-4` stdio inference verified through the Agent Workspace pipeline (`final_t1_pub_ml4` at `1.59 GB` >= `1.25 GB` free-RAM floor: `3` `PromptGuard 2 86M` forward passes, `100%` token coverage, `874.73–878.66 MB` RSS, evicted cleanly) + EN/HI/MR smoke (`benign_imperative_cue` FP `0.99894` honestly documented).
- [x] Final technical deliverables generated: [FINAL_TECHNICAL_REPORT.md](FINAL_TECHNICAL_REPORT.md), [AGENTSHIELD_FINAL_TECHNICAL_REPORT.pdf](../reports/AGENTSHIELD_FINAL_TECHNICAL_REPORT.pdf), [AGENTSHIELD_FINAL_PRESENTATION.pdf](../reports/AGENTSHIELD_FINAL_PRESENTATION.pdf), and [ORGANIZER_FIXTURE_APPROVAL_REQUEST.md](ORGANIZER_FIXTURE_APPROVAL_REQUEST.md).

## External / Manual Pending Items (Do Not Falsely Check)

- [ ] Organizer approval of competition synthetic adversarial fixtures (`FIXTURE_APPROVAL_MANIFEST.yaml`: currently `0 APPROVED`, `2 PENDING`) required before measuring `ASR` and `UUA` (`REQ-M08`, `REQ-B01`, adversarial `REQ-B03`).
- [ ] Automated Chrome visual screenshot pass (`chrome://inspect/#remote-debugging` disabled in current environment; manual walkthrough available via `http://127.0.0.1:5173/`).
- [ ] Final owner sign-off to commit and push Phases 7–10 to GitHub (DO NOT push automatically).
