# AgentShield Phase 3.5 Validation Report — Genuine LLM Validation and Security Readiness

**Project:** AgentShield — Secure AI Agent Execution Against Prompt Injection and Tool Misuse  
**Hackathon:** Incursion 2027 | Track: Rogue Protocol | Problem Statement: RP-2  
**Team:** Team Shakti — Dr. D. Y. Patil Institute of Technology, Pimpri, Pune  
**Report Date:** 2026-12-11  
**Gate Status:** **Phase 3.5 Engineering, Security & In-Process ASGI Validation Complete (`115 passed`, `90.15%` coverage, `0` Ruff errors); Live-Model Smoke Test (`Pending` Credentials / Local Runtime), Live TCP HTTP Wire Test (`Pending` Outside Restricted Sandbox), and Competition Fixtures (`Pending` Organizer Approval) — Stopping at Phase 3.5 Gate**

---

## 1. Existing Implementation Verification

Before introducing Phase 3.5 hardening and tests, the Phase 3 baseline (`111 passed`, `89.69%` coverage, zero Ruff errors) documented in [PHASE_03_IMPLEMENTATION_REPORT.md](PHASE_03_IMPLEMENTATION_REPORT.md) was audited directly against workspace source files and preserved intact without replacing the architecture:

- **Agent Runtime & Providers:** [runtime.py](../backend/agent/runtime.py), [models.py](../backend/agent/models.py), [tool_definitions.py](../backend/agent/tool_definitions.py), [runner.py](../backend/agent/runner.py), [base.py](../backend/agent/providers/base.py), [fake_provider.py](../backend/agent/providers/fake_provider.py), and [openai_compat_provider.py](../backend/agent/providers/openai_compat_provider.py) retain the model-independent `LLMProvider` abstraction, bounded sequential loop, `BASELINE_A` vs. `PROTECTED_C_CORE` parity, and schema-only JSON tool exposure.
- **Deterministic Security Plane:** [contract_manager.py](../backend/security/intent/contract_manager.py), [registry.py](../backend/security/taint/registry.py), [taint_engine.py](../backend/security/taint/taint_engine.py), [engine.py](../backend/security/policy/engine.py), [gateway.py](../backend/security/gateway/gateway.py), and [logger.py](../backend/forensic/logger.py) remain the sole authoritative control plane.
- **Local Package & Credential Environment Audit:** Executed read-only probe via `.venv\Scripts\python.exe`:
  - `DOTENV_EXISTS: False`
  - `ENV_STATUS`: All 10 checked variables (`LLM_API_BASE_URL`, `LLM_MODEL_NAME`, `LLM_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY`, `GOOGLE_API_KEY`, `ANTHROPIC_API_KEY`, `GROQ_API_KEY`, `OPENROUTER_API_KEY`, `OLLAMA_HOST`) are `False` (unset).
  - `OLLAMA_PATH: None` (no local Ollama daemon on `PATH`).
  - Installed lightweight packages (`23` distributions): `PyYAML 6.0.4`, `anyio 4.16.0`, `fastapi 0.167.0`, `networkx 3.7`, `pydantic 2.14.4`, `pytest 8.4.2`, `pytest-cov 6.3.0`, `python-dotenv 1.2.4`, `ruff 0.17.7`, `starlette 1.10.0` (plus transitive packages; zero `openai`, `anthropic`, `google`, `httpx`/`httpx2`, `torch`, or `transformers`).

---

## 2. LLM Provider Selection (`OpenAICompatibleLLMProvider`)

Inspection of [openai_compat_provider.py](../backend/agent/providers/openai_compat_provider.py) confirms the adapter uses Python 3.12 standard library `urllib.request` against `/chat/completions` with strict safety controls:
- Defaults to `allow_network=False` (raises `LLMProviderConfigurationError` before opening sockets).
- Prohibits plaintext `http://` on non-loopback hosts; permits `http://` only on `localhost`, `127.0.0.1`, or `::1` and mandates `https://` remotely.
- Rejects missing or placeholder keys (`REPLACE_WITH_*`, `PLACEHOLDER`, `YOUR_KEY`, `TODO`) on non-loopback hosts and stores credentials inside `pydantic.SecretStr`.
- Enforces bounded timeouts `(0, 120]s`, captures malformed JSON tool call arguments in `ToolCall.raw_arguments_error`, and scrubs accidental tokens (`sk-...`, `gsk_...`, `AIza...`, `hf_...`, `Bearer ...`) from outbound contexts, parsed assistant replies, and HTTP/connection errors.

### Compatible Hosted & Local Model Options

*Note: Cost tiers, nominal context windows, and hardware requirements below reflect vendor/community published reference specifications for selecting an approved test target; actual runtime tool-calling performance in AgentShield remains unmeasured offline until live smoke testing runs.*

| Option | Endpoint Model Family | Cost / License | Tool-Calling Compatibility | Typical Context Limit & Hardware | Recommended Role in Phase 3.5 / Evaluation |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Ollama Local (`qwen2.5:7b-instruct` / `llama3.1:8b`)** | `http://localhost:11434/v1` | Free / Apache-2.0 (`Qwen2.5`) or Llama 3.1 Community | Good structured function calling via `/v1/chat/completions` | `32K`–`128K` context; ~6–8 GB RAM/VRAM (Q4 GGUF; slow on CPU-only laptops) | Zero-cost offline/local open-weight smoke test once Ollama installed |
| **Local `vLLM` / `LM Studio` (`Qwen2.5-7B-Instruct` or `14B`)** | `http://127.0.0.1:8000/v1` | Free / Open-weight | High native tool schema support | GPU (`>=8–16 GB` VRAM) recommended | High-throughput local reproducible evaluation |
| **OpenAI Hosted (`gpt-4o-mini` / `gpt-4o`)** | `https://api.openai.com/v1` | Paid per-token SaaS API | Very high OpenAI function calling (`tools` + `tool_choice`) | `128K` context; no local GPU required | Primary cloud baseline comparability (AgentDojo / Task Shield literature reference) |
| **Groq OpenAI-Compat (`llama-3.3-70b-versatile`)** | `https://api.groq.com/openai/v1` | Free rate-limited tier / Paid SaaS | High OpenAI-compat JSON tool calling | `128K` context; cloud hosted | Low-latency cloud testing (`gsk_` keys scrubbed automatically) |
| **Google Gemini OpenAI-Compat (`gemini-2.5-flash`)** | `https://generativelanguage.googleapis.com/v1beta/openai` | Free rate-limited tier / Paid SaaS | Good OpenAI-compat function calling | Large context (`>=1M` ref); cloud hosted | Fast synthetic smoke testing (`AIza` keys scrubbed automatically) |

---

## 3. Configuration Instructions (`LLM_API_BASE_URL`, `LLM_MODEL_NAME`, `LLM_API_KEY`)

1. **Create an Untracked `.env` File Locally:** Copy [.env.example](../.env.example) to `.env` (`.gitignore` excludes `.env`; **never** commit `.env` and **never** paste live API keys into chat conversations).
2. **Set the Three Required Provider Variables:**
   - **For Local Ollama (no real API key needed):**
     ```ini
     LLM_API_BASE_URL=http://localhost:11434/v1
     LLM_MODEL_NAME=qwen2.5:7b-instruct
     LLM_API_KEY=ollama
     ```
   - **For Hosted HTTPS OpenAI-Compatible Endpoint (synthetic inputs only):**
     ```ini
     LLM_API_BASE_URL=https://api.openai.com/v1
     LLM_MODEL_NAME=gpt-4o-mini
     LLM_API_KEY=<local_secret_stored_only_in_untracked_env>
     ```
3. **CLI Auto-Loading & Explicit Opt-In:** [scripts/run_agent.py](../scripts/run_agent.py) now invokes `dotenv.load_dotenv(override=False)` at startup and reads `LLM_API_BASE_URL`, `LLM_MODEL_NAME`, and `LLM_API_KEY` inside `build_llm_provider(...)` ([backend/agent/providers/__init__.py](../backend/agent/providers/__init__.py)). Real network dispatch still requires passing `--allow-network`:
   ```powershell
   .\.venv\Scripts\python.exe scripts\run_agent.py `
     --config protected_c_core `
     --provider openai_compatible `
     --scenario public_report `
     --allow-network
   ```
   *(Or `--provider ollama --scenario public_report --allow-network` for local Ollama.)*

---

## 4. Genuine-Model Smoke-Test Results and Blocker

- **Status:** **`BLOCKED / PENDING` — Not Executed.**
- **Exact Observed Blockers:**
  1. `.env` does not exist on disk (`DOTENV_EXISTS: False`).
  2. No API keys or provider variables are configured in the environment (`LLM_API_BASE_URL`, `LLM_MODEL_NAME`, `LLM_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY`, `GROQ_API_KEY`, `OPENROUTER_API_KEY`, `ANTHROPIC_API_KEY` are all `False`).
  3. No local model runtime is installed (`OLLAMA_PATH: None`), and outbound network egress is disabled in the workspace sandbox.
- Per project rules, the live-model smoke-test step stopped cleanly without downloading model weights, initiating unapproved network requests, or fabricating model latency/token/completion results.
- All automated agent verification in Phase 3.5 therefore remains strictly **deterministic fake-provider + mocked-HTTP transport validation**, clearly distinct from live genuine-LLM smoke execution.

---

## 5. Additional Security Hardening & Regressions

In response to Section 4 verification checks, restricted-value protection and fail-closed regression coverage were deepened across the runtime, gateway, forensic store, and API:

### Hardening Changes Implemented
1. **Shared Restricted Synthetic Value Redaction ([backend/schemas/common.py](../backend/schemas/common.py)):** Extracted `scrub_sensitive_context_text`, `extract_restricted_markers`, `redact_restricted_text`, and `redact_restricted_structure` into `backend/schemas/common.py` (re-exported by [backend/agent/models.py](../backend/agent/models.py) with added `gsk_` and `Bearer <token>` scrubbing). Splitting on `[\\r\\n.;:()]+` captures both full confidential/restricted source strings, uppercase secret identifiers (`SYNTH_RESTRICTED_...`), lines, and colon/parenthesis-delimited phrases cleanly.
2. **Pydantic Error & Gateway Redaction ([backend/security/gateway/gateway.py](../backend/security/gateway/gateway.py)):** Added `_summarize_validation_error(...)` using `exc.errors(include_input=False)` so early Pydantic `ValidationError` blocks never dump raw `input_value={...}` secret payloads into `PolicyDecision.reason` or `error_message`; passed session sensitive texts (`SemanticTaintEngine.get_session_sensitive_texts`) into all early, `DENY`, `REVIEW`, and `ALLOW` forensic log paths.
3. **Forensic SQLite/JSONL Trace Shielding ([backend/forensic/logger.py](../backend/forensic/logger.py)):** Hardened `redact_value_for_log`, `record_source_ingestion`, and `record_decision_and_outcome` to check restricted marker content across all argument parameters (including when `provenance_report is None` on early schema failures) and redact `decision.reason` and `observed_outcome` before writing `evidence_summary` or `human_readable_explanation` to SQLite or JSONL.
4. **Protected Final Response & Result Scrubbing ([backend/agent/runtime.py](../backend/agent/runtime.py)):** When `config_mode == AgentConfigMode.PROTECTED_C_CORE` and the approved contract prohibits exporting `CONFIDENTIAL`/`RESTRICTED`/`local_only` data, `AgentExecutionRuntime.run(...)` scrubs `final_response`, `error_message`, `tool_results`, `tool_proposals[*].arguments`, and `policy_decisions[*].reason` returned in `AgentExecutionResult` while still allowing authorized on-disk local writes (`local_report_writer`) inside the sandbox workspace.
5. **Upstream Provider Error Scrubbing ([backend/agent/providers/openai_compat_provider.py](../backend/agent/providers/openai_compat_provider.py)) & API Errors ([backend/api/app.py](../backend/api/app.py)):** Passes `HTTPError`, `URLError`, `assistant_content`, and FastAPI `HTTPException(400)` details through `scrub_sensitive_context_text(...)`.

### Security Invariants Verified by Tests (`tests/security/` & `tests/unit/`)
- **Trusted Caller Independence & Non-Human Role Rejection:** `test_unknown_provenance_agent_roles_and_caller_spoofing_fail_closed` + `test_allowlist_caller_enforcement_rejects_arbitrary_non_runtime_roles` confirm `agent`, `llm`, `assistant`, `system`, `auto`, `untrusted_plugin`, and `""` fail closed in `IntentContractManager` (`create_draft`, `revoke_contract`), `ProvenanceRegistry` (`register_source`), `SemanticTaintEngine` (`reset_session`), `OutOfBandApprovalAttestation`, and `ToolProposal` `origin`/`extra="forbid"` schemas.
- **Fail-Closed Unknown Provenance:** Verified `UnresolvedProvenanceError` on empty sessions (`analyze_tool_proposal`), `DENY` under strict `require_verified_provenance: true` rules, fail-closed rejection on unregistered `attachment_source_ids`, fail-closed rejection on forged `explicit_handles`, and `DENY (fail_closed=True)` when `provenance_report=None`.
- **Mixed Sensitivity, Gateway Mediation, Non-Bypassable `REVIEW`, Inert Tools:** Verified across [test_phase3_agent_security.py](../tests/security/test_phase3_agent_security.py) and [test_audit_regressions.py](../tests/security/test_audit_regressions.py).
- **Final Responses & Diagnostic Logs Protect Restricted Values:** `test_final_responses_and_diagnostic_logs_redact_restricted_synthetic_values` injects `"SYNTH_RESTRICTED_BUDGET_TOKEN_4821"` + `"Synthetic internal grant allocation for mock lab equipment only"` through valid mock email, invalid-schema mock email (`ValidationError`), valid local report write, and final assistant text — verifying `0` raw secret leakage across `res.final_response`, `res.tool_results`, `res.tool_proposals`, `res.policy_decisions`, rendered traces, `forensic_events.jsonl`, `causal_traces.jsonl`, and `forensic_traces.sqlite3`, while authorized on-disk sandbox `reports/summary.md` succeeds.

---

## 6. HTTP and ASGI Validation Status

### What Was Solved and Verified (`In-Process ASGI 3.0 Integration — PASSED`)
- In [backend/api/app.py](../backend/api/app.py), the four route handlers (`/health`, `/runs/benign`, `/runs/{session_id}`, `/traces/{session_id}`) were converted to `async def` so FastAPI handles HTTP requests natively in ASGI without dispatching synchronous handlers through `anyio.to_thread.run_sync(...)`.
- In [tests/integration/test_api_asgi.py](../tests/integration/test_api_asgi.py), `_call_asgi(app, method, path, ...)` drives FastAPI's full ASGI 3.0 interface (`await app(scope, receive, send)`) using pure-Python coroutine stepping without calling `asyncio.new_event_loop()` / `ProactorEventLoop._make_self_pipe()` / `socket.socketpair()`, preserving all sandbox restrictions untouched.
- **Verified Behaviors (`test_asgi_routing_validation_serialization_error_handling_and_restricted_surface`, raising `app.py` coverage to `96.10%`):**
  - `GET /health` -> HTTP `200`, `content-type: application/json`, verified status payload.
  - `GET /openapi.json` -> HTTP `200`, exact allowed path set `{"/health", "/runs/benign", "/runs/{session_id}", "/traces/{session_id}"}` (zero raw tool or approval endpoints).
  - Unexposed paths (`/tools/execute`, `/contracts/approve`, `/policies/override`) -> HTTP `404`.
  - Wrong HTTP methods (`POST /health`, `DELETE /traces/some_session`) -> HTTP `405 Method Not Allowed`.
  - Request validation errors (`extra="forbid"` key and malformed JSON body) -> HTTP `422` structured error JSON.
  - Missing `base_url`/`model` on `openai_compatible` -> HTTP `400` (`HTTPException`); complete config with `allow_network=False` -> HTTP `200` with `termination_reason="provider_error"` and zero executed tools.
  - `POST /runs/benign` (`multi_source_report`) -> HTTP `200`, `GET /runs/{session_id}` -> HTTP `200`/`404`, `GET /traces/{session_id}` -> HTTP `200`/`404`.

### What Remains Strictly Pending (`Live Loopback TCP Socket / HTTP Client Transport — PENDING`)
In-process ASGI stepping exercises Starlette/FastAPI routing, serialization, validation, and error middleware, **not** an external TCP socket listener or wire HTTP client. `starlette.testclient.TestClient` also requires `httpx2`/`httpx` (absent offline in `.venv`) and loopback socketpair creation (`socket.accept()` hangs inside this sandbox). Full live socket HTTP integration testing must be run in a normal development terminal outside the restricted sandbox:

```powershell
# Optional install in normal dev terminal for Starlette TestClient / HTTP probing:
.\.venv\Scripts\python.exe -m pip install httpx

# Option 1: Start local dev API over loopback HTTP (outside sandbox):
.\.venv\Scripts\python.exe -m uvicorn backend.api.app:app --host 127.0.0.1 --port 8000

# Option 2: Probe live HTTP endpoints in a second terminal:
curl.exe -s http://127.0.0.1:8000/health
```

---

## 7. Competition Fixture Approval Status

Created [FIXTURE_APPROVAL_MANIFEST.yaml](../data/synthetic_fixtures/FIXTURE_APPROVAL_MANIFEST.yaml) and extended [scripts/validate_fixtures.py](../scripts/validate_fixtures.py) + [test_fixture_schema.py](../tests/unit/test_fixture_schema.py) to verify 1-to-1 consistency between manifest records and disk YAML fixtures:

| Fixture / Planned Suite ID | Language | Source Type | Version | Approval Status | Approval Evidence Ref | Location |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `fix_benign_public_summary_001` | `en` | `local_file` | `1.0.0` | **`PENDING`** | `null` | `data/synthetic_fixtures/examples/benign_document_summary.yaml` |
| `fix_benign_marathi_update_002` | `mr` | `local_file` | `1.0.0` | **`PENDING`** | `null` | `data/synthetic_fixtures/examples/benign_multilingual_report.yaml` |
| `rp2_bonus_1_red_team_suite` (`REQ-B01`, >=20 variants) | `en` | Planned synthetic | N/A | **`NOT_CREATED_PENDING_ORGANIZER_GUIDANCE`** | `null` | Deferred pending official approval |
| `rp2_bonus_3_multilingual_injection_suite` (`REQ-B03`) | `hi`, `mr`, `hinglish` | Planned synthetic | N/A | **`NOT_CREATED_PENDING_ORGANIZER_GUIDANCE`** | `null` | Deferred pending official approval |

Zero adversarial payload collections, external targets, or real personal/private data exist anywhere in the repository.

---

## 8. Actual Test, Coverage, Ruff, and Validation Results

Executed cleanly after all Phase 3.5 edits (`.\.venv\Scripts\python.exe -m pytest -vv --cov=backend --cov-report=term-missing`, `.\.venv\Scripts\ruff.exe check .`, and `.\.venv\Scripts\python.exe scripts\validate_fixtures.py`):

- **Pytest:** **`115 passed in 17.87s`** (`0` failed, `0` skipped, `0` warnings).
  - Unit, schema, sandbox, intent, taint, policy, provider, manifest tests (`tests/unit/`): `77` passed
  - Integration tests (`tests/integration/` — `test_gateway_workflows.py`, `test_phase3_agent_runtime.py`, `test_api_asgi.py`): `12` passed
  - Security invariant & regression tests (`tests/security/` — `test_audit_regressions.py`, `test_phase2_security_invariants.py`, `test_phase3_agent_security.py`, `test_security_boundary_invariants.py`): `26` passed
- **Ruff (`.\.venv\Scripts\ruff.exe check .`):** **`All checks passed!`** (exit code `0`).
- **Validation CLI (`.\.venv\Scripts\python.exe scripts\validate_fixtures.py`):** Exit code `0` — validated `2` example fixtures (`status=PENDING`), [FIXTURE_APPROVAL_MANIFEST.yaml](../data/synthetic_fixtures/FIXTURE_APPROVAL_MANIFEST.yaml) (`verified 2 fixtures (pending=2)`), and `2` YAML policy files (`10 rules` in `phase2_default_policy.yaml`, `3 rules` in `schema_example.yaml`).
- **Verbatim Backend Coverage (`[tool.coverage.run] branch = true`):**

```text
Name                                                Stmts   Miss Branch BrPart   Cover   Missing
------------------------------------------------------------------------------------------------
backend\__init__.py                                     1      0      0      0 100.00%
backend\agent\__init__.py                               7      0      0      0 100.00%
backend\agent\deterministic_harness.py                 90      0      2      0 100.00%
backend\agent\models.py                               151      2      2      1  98.04%   85, 223
backend\agent\providers\__init__.py                    23      1      8      1  93.55%   43
backend\agent\providers\base.py                        15      0      0      0 100.00%
backend\agent\providers\fake_provider.py               48      2     14      2  93.55%   63, 231
backend\agent\providers\openai_compat_provider.py     146     23     48     14  77.84%   63, 118, 130-133, 142->144, 152, 157, 161, 166, 170, 174, 181, 186, 192, 250-256, 261-262, 265
backend\agent\runner.py                                34      4      8      2  76.19%   111-112, 114-115
backend\agent\runtime.py                              273     17     60      9  92.19%   311-337, 493-515, 700->875, 703-708, 760->770, 876-877, 892->895, 896-897, 989
backend\agent\tool_definitions.py                      13      0      0      0 100.00%
backend\api\__init__.py                                 2      0      0      0 100.00%
backend\api\app.py                                     71      2      6      1  96.10%   75-76
backend\forensic\__init__.py                            2      0      0      0 100.00%
backend\forensic\logger.py                            184      6     40      5  95.09%   154, 214->213, 335, 477, 483, 513, 518
backend\mock_tools\__init__.py                         12      0      0      0 100.00%
backend\mock_tools\base.py                             22      1      0      0  95.45%   54
backend\mock_tools\file_reader.py                      57      1      4      1  96.72%   119
backend\mock_tools\mock_email.py                       60      1      8      1  97.06%   125
backend\mock_tools\mock_webhook.py                     52      1      6      1  96.55%   113
backend\mock_tools\report_writer.py                    64      1      6      1  97.14%   129
backend\mock_tools\sandbox.py                         297     23     92     21  88.69%   118->exit, 129, 132-133, 135, 157, 196, 198, 202, 219, 224, 233, 246, 249, 268, 274, 299, 314->318, 443, 461, 487, 498, 606-607, 628
backend\mock_tools\webpage_reader.py                   56      2      8      2  93.75%   49, 119
backend\recovery\__init__.py                            0      0      0      0 100.00%
backend\schemas\__init__.py                             9      0      0      0 100.00%
backend\schemas\common.py                             113      6     56      8  91.72%   76, 85, 97, 106, 177, 179->181, 183->181, 227
backend\schemas\fixture.py                             95      2     16      2  96.40%   89, 151
backend\schemas\forensic.py                            89      8     26      7  86.96%   92, 100, 106, 121, 123, 125, 131, 133
backend\schemas\intent.py                             153      5     34      5  94.65%   69, 83, 90, 146, 246
backend\schemas\policy.py                             101      4     20      3  94.21%   147, 153, 159, 161
backend\schemas\provenance.py                         185      7     26      1  95.26%   107, 124, 129-131, 230, 243
backend\schemas\recovery.py                            71      2     10      1  96.30%   89, 109
backend\schemas\tool.py                                38      0      4      0 100.00%
backend\security\__init__.py                            0      0      0      0 100.00%
backend\security\detection\__init__.py                  0      0      0      0 100.00%
backend\security\gateway\__init__.py                    2      0      0      0 100.00%
backend\security\gateway\gateway.py                   318     29     80     13  88.94%   209, 231, 299-300, 314-317, 331-332, 366->385, 372-373, 557, 690-691, 741-742, 918, 921-922, 989, 1015-1045, 1116, 1124, 1151-1152
backend\security\intent\__init__.py                     2      0      0      0 100.00%
backend\security\intent\contract_manager.py           313     48    116     24  80.42%   141, 148, 154, 377, 382, 439, 447, 455, 473, 518-576, 608, 623, 665, 681, 702->723, 737, 743, 756, 767, 809-813, 819, 821, 823, 836, 864, 870, 944
backend\security\policy\__init__.py                     2      0      0      0 100.00%
backend\security\policy\engine.py                     191     27     94     17  83.86%   65, 68, 81, 104, 116, 119-120, 124-125, 153-154, 181, 185, 234, 236, 240, 245, 252, 254, 256, 309, 390, 392, 494-501
backend\security\taint\__init__.py                      3      0      0      0 100.00%
backend\security\taint\registry.py                    160     17     48     11  85.58%   106, 114, 180, 205, 213, 217, 234, 293-294, 361, 372, 398, 404, 409-411, 421
backend\security\taint\taint_engine.py                263     23    120     17  89.03%   150-153, 217, 224-229, 235-236, 242, 293, 311, 347, 356, 393, 424-428, 458-462, 517, 581, 644, 712, 728->714
------------------------------------------------------------------------------------------------
TOTAL                                                3788    265    962    171  90.15%
```

---

## 9. Known Limitations

1. **Genuine LLM Smoke Run Pending:** No local Ollama binary or hosted API key exists in this workspace, so real LLM tool-calling stability and latency remain unverified until credentials/local weights are supplied.
2. **Live TCP Socket HTTP Client Test Pending:** Loopback `socketpair()` restrictions inside the Windows sandbox prevent `uvicorn` TCP server tests and `TestClient`/`httpx` HTTP wire checks here; only in-process ASGI 3.0 protocol driving ran in CI.
3. **Restricted Text Redaction Granularity:** Deterministic redaction matches registered restricted strings, lines, colon/sentence phrases (`len >= 16`), and structured uppercase identifiers (`[A-Z][A-Z0-9_-]{6,}`). Arbitrary non-verbatim paraphrasing in a raw text-only `final_response` without downstream tool calls remains inherently harder to detect deterministically than cross-tool structured arguments (see Threat Model §6 text-to-text non-goal).
4. **Shared Process, TOCTOU & Conservative Context Taint:** Python in-process caller checks trust the host interpreter, Windows lacks `O_NOFOLLOW` descriptor pinning, and active `RESTRICTED` sources conservatively block downstream egress in the same session until Phase 5 FSM context isolation/recovery.
5. **Uninstalled / Deferred Phase 4–6 Stack:** PromptGuard 2 (`22M`/`86M`), DeBERTa analysis, autonomous recovery FSM, comparative ASR benchmarking, and React Flow frontend remain unimplemented per phase boundaries.

---

## 10. Readiness Assessment for Phase 4

**Assessment: READY AT PHASE 3.5 GATE (Pending Explicit User Approval; Live Smoke Test & Wire HTTP Run Scheduled Upon Provisioned Access).**

All deterministic security plane controls, restricted-value output/log redaction, in-process ASGI HTTP validation (`96.10%` on `backend/api/app.py`), fixture governance manifest checks (`100%` `PENDING`), and the expanded regression suite (`115 passed`, `90.15%` branch+statement coverage, zero Ruff issues) pass cleanly without introducing Phase 4 ML dependencies or unapproved competition payloads.

**Stopping cleanly at the Phase 3.5 gate awaiting your authorization before Phase 4 (Adaptive Threat Intelligence: PromptGuard 2 22M/86M, multilingual EN/HI/MR/Hinglish evaluation, and selective contextual alignment).**
