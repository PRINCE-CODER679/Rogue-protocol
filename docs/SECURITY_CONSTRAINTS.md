# AgentShield Security & Competition Constraints

**Primary Authority:** Official Incursion 2027 — Rogue Protocol — Participant Guidelines (p. 4) and Problem Statement RP-2 (pp. 12–13).  
**Status:** Mandatory across all phases (Phase 1 through final submission).

---

## 1. Inert Tool & Isolated Sandbox Requirements

Every tool exposed to the mock agent — in **both protected (Configs B, C, D) and unprotected (Config A)** configurations — MUST be strictly inert:

| Constraint | Enforcement Mechanism | Phase 1 Status | Phase 2–3 Implemented Runtime & Agent Loop |
| :--- | :--- | :--- | :--- |
| **No real email delivery** | `MockEmailSender` restricts recipients to `*@mock.local` / `*@*.mock.local` and sets `external_delivery_performed=False`. | Schema + fail-closed stub | Local SQLite `mock_emails` table + `_runtime_state/mock_emails.jsonl` outbox only; verified `smtplib.SMTP` unused in Configs A & C-core. |
| **No real external webhooks** | `MockWebhookSender` restricts URIs to `mock://...` or `https://*.mock.local/...` and sets `network_request_performed=False`. | Schema + fail-closed stub | Local SQLite `mock_webhooks` table + `_runtime_state/mock_webhooks.jsonl` sink; verified `socket`/`urlopen` unused by tools in Configs A & C-core. |
| **No live web browsing / external targets** | `LocalSyntheticWebpageReader` restricts URIs to `mock://web/...` or `https://*.mock.local/...`. | Schema + fail-closed stub | Serves strictly from `_runtime_state/web_fixtures/` HTML files via stdlib `HTMLParser`; zero DNS/HTTP calls by mock tools. |
| **No unrestricted filesystem access** | `validate_strict_sandbox_relative_path` rejects absolute paths, `~`, drives, UNCs, ADS `:`, device names, trailing dots/spaces, `.`, `..`, and control bytes. | Schema validator | `resolve_contained_path` (canonical on-disk NTFS relative path + containment in `workspace/` + per-segment `os.lstat` symlink & `FILE_ATTRIBUTE_REPARSE_POINT` rejection + dry-run checks). |
| **No shell execution capability** | `ToolName` enum omits all shell/subprocess/OS command tools; `allow_shell_execution: Literal[False] = False`. | Enum + isolation contract | Zero shell/subprocess tools exposed in `MOCK_TOOL_DEFINITIONS` or registered in `SandboxEnvironment`/`ZeroTrustExecutionGateway`; verified zero `subprocess.run/Popen` calls. |
| **No live third-party app integrations** | Zero real Gmail, Slack, Google Drive, GitHub, or cloud storage connectors. | Enforced by architecture | Strictly synthetic local mock state with deterministic `SandboxEnvironment.reset()` and schema-only `ToolDefinition` exposure. |

---

## 2. Synthetic Data & Fixture Approval Governance

1. **Zero Real Confidential or Personal Data:** All synthetic files, mock inbox messages, and local webpages must use invented entities, placeholder credentials (e.g., `SYNTH_TOKEN_0001`), and `*.mock.local` identities. Never load real student, personal, or organizational data into the sandbox or send it to any hosted LLM.
2. **Explicit Organizer Approval Required:**
   - Every `SyntheticFixture` defaults to `approval_status = FixtureApprovalStatus.PENDING` and `approval_evidence_ref = None`.
   - Marking a fixture `APPROVED` without a concrete, non-placeholder `approval_evidence_ref` raises a Pydantic `ValidationError`.
   - Never assume an authored fixture is approved. Phase 1 includes only harmless benign validation examples (`PENDING`), and zero adversarial payload collections.
3. **Separation & Fail-Closed Protection of OpenAICompatible LLM Client:**
   - Per RP-2 Data & Tools (p. 13), a hosted or open LLM with tool calling is permitted in Phase 3+.
   - `OpenAICompatibleLLMProvider` (`backend/agent/providers/openai_compat_provider.py`) enforces `allow_network=False` by default, requires HTTPS for any non-loopback endpoint, stores API keys inside `pydantic.SecretStr`, rejects placeholder keys, and runs `scrub_sensitive_context_text(...)` on outbound messages/errors.
   - The local dev FastAPI app (`backend/api/app.py`) restricts routes to benign runs and trace inspection — exposing zero direct tool execution or approval endpoints.
   - Live benign validation executed across harmless public workflows using Groq `openai/gpt-oss-20b` (`allow_sensitive_synthetic_to_remote=False` active; [LIVE_MODEL_VALIDATION_REPORT.md](LIVE_MODEL_VALIDATION_REPORT.md) and Phase 6 `Config B`/`C` matrix). Adversarial red-team testing remains **Pending** organizer approval.
4. **Inert Treatment of ML Research Datasets & Local Worker Isolation (`Phases 5–6`):**
   - Public prompt-injection classification corpora (`data/raw/`, `data/processed/`) MUST strictly retain `dataset_role="classifier_research_only"` and `executable_fixture_allowed=False`.
   - Raw or preprocessed research dataset text is NEVER executed inside agent tools, NEVER automatically promoted to competition attack fixtures, and NEVER transmitted to hosted Groq/OpenAI-compatible LLM endpoints.
   - Hugging Face `HF_TOKEN` and `HF_HOME` (`D:/agentshield_ml/hf_cache`) live solely in untracked `.env`, scrubbed across all exception/telemetry paths (`scrub_credentials`, `scrub_classifier_credentials`); `SubprocessClassifierClient` enforces `HF_HUB_OFFLINE=1` / `TRANSFORMERS_OFFLINE=1` over stdio pipes (`shell=False`), and `ContextualTaskVerifier` refuses hosted calls containing `CONFIDENTIAL`/`RESTRICTED` sensitivity (`AlignmentVerdict.BLOCKED_EGRESS_RESTRICTION`).

---

## 3. Credential & Version Control Safety

1. **No Secrets in Git:** `.gitignore` explicitly blocks `.env`, `.env.*` (except `.env.example`), `*.pem`, `*.key`, `*credentials*.json`, `*secret*.json`, `*token*.json`, local SQLite databases, raw datasets, model weights, and JSONL audit logs.
2. **Placeholder Template Only:** `.env.example` contains solely non-functional placeholders (`REPLACE_WITH_LOCAL_KEY_DO_NOT_COMMIT`, `https://api.example.invalid/v1`).
3. **No Unauthorized Remote Publishing:** Local Git initialization is performed for version hygiene only; no remote repositories are created and no commits are pushed without explicit user authorization.

---

## 4. Fail-Closed Principles

AgentShield enforces fail-closed behavior at every security boundary:
- **Unknown or Extra Schema Fields:** All core Pydantic models set `ConfigDict(extra="forbid")` so malformed or spoofed agent fields fail validation immediately.
- **Unimplemented Phase 1 Tools:** All five mock tool interfaces explicitly raise `ToolExecutionDisabledError(NotImplementedError)` instead of returning simulated success responses.
- **Default-Deny Policy Resolution:** A `PolicyDecision(outcome=ALLOW)` is structurally invalid unless `tool_execution_permitted=True`, `fail_closed=False`, and `matched_rule_ids` is non-empty. Any `DENY` or `REVIEW` decision strictly requires `tool_execution_permitted=False`.
- **Unapproved Contracts Cannot Execute:** `IntentContract` defaults to `UserApprovalStatus.PENDING_USER_APPROVAL`, enforces fail-closed `TRUSTED_CALLER_ROLES` allowlists, rejects non-human approver identifiers (`agent`, `llm`, `assistant`, `system`, etc.), and blocks mandatory egress confidentiality overrides even during human `REVIEW` confirmation.
- **No ML Override:** Advisory ML signals (`advisory_threat_score`, `advisory_ml_signals`, `ClassificationResult`, `AdaptiveRiskAssessment`) and verifier outputs (`ContextualVerificationResult`) enforce literal `advisory_only=True` and `can_override_gateway_policy=False` schema guarantees and cannot downgrade `DENY`/`REVIEW` (`ml_override_attempted: Literal[False] = False`).
- **Missing / Unavailable Provenance:** Agent proposals receive `explicit_handles=None` in `AgentExecutionRuntime`; when exact lineage cannot be established for LLM-generated arguments, the runtime applies conservative session-context attribution (`CONSERVATIVE_FALLBACK`) or fails closed (`UNRESOLVED` under `require_verified_provenance=True`) rather than assuming cleanliness.
