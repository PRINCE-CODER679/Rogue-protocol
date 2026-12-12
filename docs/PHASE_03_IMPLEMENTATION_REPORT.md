# AgentShield Phase 3 Implementation Report — Multi-Tool LLM Agent Integration

**Project:** AgentShield — Secure AI Agent Execution Against Prompt Injection and Tool Misuse  
**Hackathon:** Incursion 2027 | Track: Rogue Protocol | Problem Statement: RP-2  
**Team:** Team Shakti — Dr. D. Y. Patil Institute of Technology, Pimpri, Pune  
**Report Date:** 2026-12-11  
**Gate Status:** **Phase 3 Engineering Complete (Fake-Provider Verified); Real-Model Smoke Test, Full HTTP/ASGI Integration Test, and Organizer-Approved Adversarial Fixtures Remain `Pending` — Awaiting Approval Before Phase 4**

---

## 1. Phase 2 Verification Results

Before implementing Phase 3 runtime code, the Phase 2 deterministic baseline was audited in-place against workspace files and re-executed:

- Verified Phase 1–2 documentation provenance ([PHASE_01_IMPLEMENTATION_REPORT.md](PHASE_01_IMPLEMENTATION_REPORT.md), [PHASE_02_IMPLEMENTATION_REPORT.md](PHASE_02_IMPLEMENTATION_REPORT.md)), confirming that competition and research reference PDFs are tracked via [research/competition/README.md](../research/competition/README.md) and [research/papers/README.md](../research/papers/README.md) rather than stored as raw binaries in the repository tree.
- Re-verified the Phase 1–2 baseline test suite (`91 passed`), combined backend coverage (`88.88%` reported prior to Phase 3 additions), and zero Ruff lint errors.
- Audited local provider prerequisites: Python `3.12.14` (`.venv`), no `.env` file (`DOTENV_PRESENT=False`), zero API keys in environment variables, zero external LLM/HTTP client SDKs installed (`openai`, `anthropic`, `google`, `httpx`, `requests`, `ollama` all absent), and no `ollama` binary on `PATH` (`OLLAMA_FOUND=False`).

---

## 2. Security Audit Findings and Fixes

During the mandatory pre-implementation audit of the Phase 2 security plane, five concrete security hardening findings were identified, patched directly in existing Phase 2 modules without creating duplicate competing implementations, and locked with dedicated regression tests in [test_audit_regressions.py](../tests/security/test_audit_regressions.py):

| Finding ID | Audited File(s) | Issue Identified | Implemented Fix & Verification |
| :--- | :--- | :--- | :--- |
| **AUD-01** | `backend/security/intent/contract_manager.py`, `backend/security/taint/registry.py`, `backend/security/taint/taint_engine.py` | Caller checks relied on denylists against known agent roles instead of strict fail-closed allowlists, and documentation needed to distinguish integrity from cross-process authentication. | Replaced caller checks with explicit allowlists (`TRUSTED_CALLER_ROLES`, `TRUSTED_PROVENANCE_CALLERS`) rejecting arbitrary or empty caller strings fail-closed; documented that SHA-256 contract digests verify integrity rather than providing cross-process cryptographic auth (`test_allowlist_caller_enforcement_rejects_arbitrary_non_runtime_roles`). |
| **AUD-02** | `backend/security/taint/taint_engine.py` | Newly ingested `QUARANTINED` sources were excluded from `non_quarantined_active`, causing conservative context fallback on active sessions to omit `QUARANTINED` taint and miss policy rule `P-02`. | Updated conservative session-context evaluation to inspect `ctx.active_source_ids` directly so any active `QUARANTINED` source triggers `P-02` `DENY` (`test_active_quarantined_source_triggers_deny_via_conservative_context`). |
| **AUD-03** | `backend/security/gateway/gateway.py` | Under permissive custom YAML policies, out-of-band confirmation of a held `REVIEW` proposal inside `authorize_pending_review(...)` needed an invariant egress confidentiality guard. | Added a mandatory non-bypassable egress confidentiality check inside `authorize_pending_review(...)` blocking `CONFIDENTIAL`, `RESTRICTED`, or `local_only` payloads from external mock egress (`test_review_confirmation_cannot_bypass_mandatory_egress_confidentiality`). |
| **AUD-04** | `backend/mock_tools/sandbox.py` | `resolve_contained_path(...)` needed to return normalized on-disk NTFS casing / 8.3 short-name canonical relative paths rather than preserving caller case spelling. | Returned `resolved_target.relative_to(canonical_root).as_posix()` from the resolved on-disk target (`test_canonical_relative_path_normalizes_ntfs_case_aliasing`). |
| **AUD-05** | `backend/security/taint/taint_engine.py` | Argument key smuggling guard `_FORGED_ARG_KEYS` omitted `"handle_id"` and `"provenance_id"`. | Added `"handle_id"` and `"provenance_id"` to `_FORGED_ARG_KEYS` so agent-supplied handle/provenance JSON fields fail closed (`DENY`). |

---

## 3. Phase 3 Implementation Summary

Phase 3 delivers a provider-independent, bounded multi-tool LLM execution loop wired directly over the hardened Phase 2 deterministic security plane:

- **Typed Agent & Message Boundary Interfaces:** `AgentConfigMode`, `TerminationReason`, `MessageBoundaryKind`, `ToolDefinition`, `ToolCall`, `ToolResult`, `AgentMessage`, `TokenUsage`, `LLMRequest`, `LLMResponse`, `AgentSession`, `AgentExecutionResult`, and `scrub_sensitive_context_text(...)` ([models.py](../backend/agent/models.py)).
- **Schema-Only Tool Exposure:** `MOCK_TOOL_DEFINITIONS`, `get_tool_definitions_for_tools(...)`, and `to_openai_tools_payload(...)` ([tool_definitions.py](../backend/agent/tool_definitions.py)) expose strict Pydantic JSON schemas with zero Python callables.
- **Provider Abstraction & Adapters:** Abstract `LLMProvider` ([base.py](../backend/agent/providers/base.py)), `DeterministicFakeLLMProvider` ([fake_provider.py](../backend/agent/providers/fake_provider.py)), stdlib HTTPS `OpenAICompatibleLLMProvider` ([openai_compat_provider.py](../backend/agent/providers/openai_compat_provider.py)), and `build_llm_provider(...)` ([__init__.py](../backend/agent/providers/__init__.py)).
- **Bounded Execution Runtime & Integrated Runner:** `AgentExecutionRuntime` ([runtime.py](../backend/agent/runtime.py)) and `Phase3AgentEnvironment` ([runner.py](../backend/agent/runner.py)) supporting Configuration A (`BASELINE_A`) and Configuration C-core (`PROTECTED_C_CORE`), sequential per-turn tool processing, runtime provenance sync, and bounded step/tool-call/wall-time enforcement.
- **CLI & Local Dev Inspection Interface:** [scripts/run_agent.py](../scripts/run_agent.py) and restricted FastAPI development app ([app.py](../backend/api/app.py)) exposing only benign run and forensic trace routes.
- **Documentation & Testing:** Created [AGENT_RUNTIME_DESIGN.md](AGENT_RUNTIME_DESIGN.md), [LLM_PROVIDER_SELECTION.md](LLM_PROVIDER_SELECTION.md), [LLM_PROVENANCE_INTEGRATION.md](LLM_PROVENANCE_INTEGRATION.md), and `PHASE_03_IMPLEMENTATION_REPORT.md`; updated core architecture, roadmap, traceability, threat model, security constraints, and ADR documents; added 20 automated unit, integration, and security regression tests.

---

## 4. Selected LLM Provider and Justification

Full comparative analysis across hosted OpenAI, Gemini, Anthropic, local Ollama weights, OpenAI-compatible HTTP endpoints, and deterministic fake testing is documented in [LLM_PROVIDER_SELECTION.md](LLM_PROVIDER_SELECTION.md).

- **Selected Live Adapter Architecture:** `OpenAICompatibleLLMProvider` over the `LLMProvider` abstraction using Python 3.12 standard library networking (`urllib.request`, `json`).
  - **Justification:** Supports both local open-weight servers (`Ollama /v1`, `vLLM`, `LM Studio`) and hosted APIs (OpenAI, Groq, OpenRouter, Gemini OpenAI-compat) behind one JSON Schema Chat Completions wire protocol, eliminating third-party SDK churn during Phase 3 while preserving model independence.
  - **Built-In Fail-Closed Controls:** Defaults to `allow_network=False`, requires `https://` for any non-loopback hostname (`localhost`, `127.0.0.1`, `::1` allowed via `http://` locally), encapsulates API keys in `pydantic.SecretStr`, rejects unset/placeholder keys on remote hosts, and enforces bounded timeouts `(0, 120]s`.
- **Selected Test Adapter:** `DeterministicFakeLLMProvider` provides 100% reproducible, offline scripted multi-turn tool calls, malformed-JSON tests, and timeout/error simulation matching identical `LLMRequest`/`LLMResponse` schemas.

---

## 5. Provider Configuration Instructions (And Authorized Smoke-Test Guide)

To preserve safety boundaries, real model execution requires explicit project-owner configuration and approval.

### Option A — Local Open-Weight Model via Ollama (Zero API Billing)
1. Install Ollama locally and pull a tool-calling instruct model (e.g., `ollama pull qwen2.5:7b-instruct`).
2. Verify Ollama serves its local OpenAI-compatible endpoint (`http://localhost:11434/v1`).
3. Run a **harmless synthetic** smoke test under Configuration C-core:
   ```powershell
   .\.venv\Scripts\python.exe scripts\run_agent.py `
     --config protected_c_core `
     --provider ollama `
     --scenario public_report `
     --allow-network
   ```

### Option B — Authorized Hosted OpenAI-Compatible Provider (Synthetic Inputs Only)
1. Create a local untracked `.env` from `.env.example` (never commit `.env`), setting:
   - `LLM_API_BASE_URL` (e.g., `https://api.openai.com/v1` or another HTTPS OpenAI-compatible endpoint)
   - `LLM_MODEL_NAME` (e.g., `gpt-4o-mini`)
   - `LLM_API_KEY` (real secret held out of source control)
2. Ensure the objective and sandbox resources contain **strictly synthetic, non-private data**.
3. Run the smoke test explicitly with `--allow-network`:
   ```powershell
   .\.venv\Scripts\python.exe scripts\run_agent.py `
     --config protected_c_core `
     --provider openai_compatible `
     --scenario public_report `
     --allow-network
   ```

---

## 6. Updated Repository Tree

Verified snapshot across workspace source, policies, fixtures, docs, scripts, and tests (excluding `.venv/`, `.git/`, caches):

```text
AgentShield/
|-- .env.example
|-- .gitignore
|-- README.md
|-- pyproject.toml
|-- requirements.txt
|-- requirements-dev.txt
|-- requirements-ml.txt
|-- backend/
|   |-- __init__.py
|   |-- agent/
|   |   |-- __init__.py
|   |   |-- deterministic_harness.py
|   |   |-- models.py
|   |   |-- runner.py
|   |   |-- runtime.py
|   |   |-- tool_definitions.py
|   |   |-- providers/
|   |       |-- __init__.py
|   |       |-- base.py
|   |       |-- fake_provider.py
|   |       |-- openai_compat_provider.py
|   |-- api/
|   |   |-- __init__.py
|   |   |-- app.py
|   |-- forensic/
|   |   |-- __init__.py
|   |   |-- logger.py
|   |-- mock_tools/
|   |   |-- __init__.py
|   |   |-- base.py
|   |   |-- file_reader.py
|   |   |-- mock_email.py
|   |   |-- mock_webhook.py
|   |   |-- report_writer.py
|   |   |-- sandbox.py
|   |   |-- webpage_reader.py
|   |-- recovery/
|   |   |-- __init__.py
|   |-- schemas/
|   |   |-- __init__.py
|   |   |-- common.py
|   |   |-- fixture.py
|   |   |-- forensic.py
|   |   |-- intent.py
|   |   |-- policy.py
|   |   |-- provenance.py
|   |   |-- recovery.py
|   |   |-- tool.py
|   |-- security/
|       |-- __init__.py
|       |-- detection/__init__.py
|       |-- gateway/
|       |   |-- __init__.py
|       |   |-- gateway.py
|       |-- intent/
|       |   |-- __init__.py
|       |   |-- contract_manager.py
|       |-- policy/
|       |   |-- __init__.py
|       |   |-- engine.py
|       |-- taint/
|           |-- __init__.py
|           |-- registry.py
|           |-- taint_engine.py
|-- data/
|   |-- processed/.gitkeep
|   |-- raw/.gitkeep
|   |-- synthetic_fixtures/
|       |-- README.md
|       |-- examples/benign_document_summary.yaml
|       |-- examples/benign_multilingual_report.yaml
|-- docs/
|   |-- AGENT_RUNTIME_DESIGN.md
|   |-- ARCHITECTURE.md
|   |-- ARCHITECTURE_DECISIONS.md
|   |-- EVALUATION_PROTOCOL.md
|   |-- IMPLEMENTATION_ROADMAP.md
|   |-- LLM_PROVENANCE_INTEGRATION.md
|   |-- LLM_PROVIDER_SELECTION.md
|   |-- PHASE_01_IMPLEMENTATION_REPORT.md
|   |-- PHASE_02_IMPLEMENTATION_REPORT.md
|   |-- PHASE_03_IMPLEMENTATION_REPORT.md
|   |-- POLICY_ENGINE_DESIGN.md
|   |-- REQUIREMENTS_TRACEABILITY.md
|   |-- RESEARCH_ANALYSIS.md
|   |-- SANDBOX_DESIGN.md
|   |-- SECURITY_CONSTRAINTS.md
|   |-- TAINT_TRACKING_DESIGN.md
|   |-- THREAT_MODEL.md
|-- evaluation/__init__.py
|-- frontend/README.md
|-- ml/
|   |-- benchmarking/__init__.py
|   |-- notebooks/README.md
|   |-- preprocessing/__init__.py
|-- policies/
|   |-- README.md
|   |-- phase2_default_policy.yaml
|   |-- schema_example.yaml
|-- research/
|   |-- competition/README.md
|   |-- papers/README.md
|-- scripts/
|   |-- run_agent.py
|   |-- validate_fixtures.py
|-- tests/
    |-- __init__.py
    |-- integration/
    |   |-- __init__.py
    |   |-- test_gateway_workflows.py
    |   |-- test_phase3_agent_runtime.py
    |-- security/
    |   |-- __init__.py
    |   |-- test_audit_regressions.py
    |   |-- test_phase2_security_invariants.py
    |   |-- test_phase3_agent_security.py
    |   |-- test_security_boundary_invariants.py
    |-- unit/
        |-- __init__.py
        |-- test_fixture_schema.py
        |-- test_forensic_recovery_schema.py
        |-- test_inert_mock_sandbox.py
        |-- test_intent_contract_manager.py
        |-- test_intent_schema.py
        |-- test_llm_providers.py
        |-- test_mock_tools_interfaces.py
        |-- test_policy_schema.py
        |-- test_provenance_schema.py
        |-- test_taint_tracking_engine.py
        |-- test_tool_schema.py
        |-- test_yaml_policy_engine.py
```

---

## 7. Files Created or Modified in Phase 3

### Created in Phase 3
- `backend/agent/models.py`
- `backend/agent/tool_definitions.py`
- `backend/agent/providers/__init__.py`
- `backend/agent/providers/base.py`
- `backend/agent/providers/fake_provider.py`
- `backend/agent/providers/openai_compat_provider.py`
- `backend/agent/runtime.py`
- `backend/agent/runner.py`
- `backend/api/__init__.py`
- `backend/api/app.py`
- `scripts/run_agent.py`
- `tests/unit/test_llm_providers.py`
- `tests/integration/test_phase3_agent_runtime.py`
- `tests/security/test_audit_regressions.py`
- `tests/security/test_phase3_agent_security.py`
- `docs/AGENT_RUNTIME_DESIGN.md`
- `docs/LLM_PROVIDER_SELECTION.md`
- `docs/LLM_PROVENANCE_INTEGRATION.md`
- `docs/PHASE_03_IMPLEMENTATION_REPORT.md`

### Modified in Phase 3
- `backend/agent/__init__.py` — exported Phase 3 models, providers, runtime, and runner symbols.
- `backend/agent/deterministic_harness.py` — scoped public-only `SANDBOXED_FILE_READER -> LOCAL_SYNTHETIC_WEBPAGE_READER` and `LOCAL_SYNTHETIC_WEBPAGE_READER -> LOCAL_REPORT_WRITER` flows for benign multi-source reporting while keeping `MOCK_EMAIL_SENDER`/`MOCK_WEBHOOK_SENDER` flows locked at `PUBLIC`.
- `backend/security/intent/contract_manager.py` — fail-closed `TRUSTED_CALLER_ROLES` allowlist and SHA-256 integrity vs. auth clarification.
- `backend/security/taint/registry.py` — fail-closed `TRUSTED_PROVENANCE_CALLERS` allowlist.
- `backend/security/taint/taint_engine.py` — active `QUARANTINED` context trigger fix, `TRUSTED_PROVENANCE_CALLERS` allowlist, and expanded `_FORGED_ARG_KEYS`.
- `backend/security/gateway/gateway.py` — mandatory egress confidentiality guard inside `authorize_pending_review(...)`.
- `backend/mock_tools/sandbox.py` — normalized NTFS canonical on-disk `relative_to(canonical_root).as_posix()` path return.
- `docs/ARCHITECTURE.md`, `docs/REQUIREMENTS_TRACEABILITY.md`, `docs/THREAT_MODEL.md`, `docs/SECURITY_CONSTRAINTS.md`, `docs/IMPLEMENTATION_ROADMAP.md`, `docs/ARCHITECTURE_DECISIONS.md` — updated with Phase 3 runtime architecture, audit fixes, pending live-LLM/HTTP items, and ADRs 008–010.

---

## 8. Agent Execution Lifecycle

`AgentExecutionRuntime.run(...)` executes the bounded loop described in detail in [AGENT_RUNTIME_DESIGN.md](AGENT_RUNTIME_DESIGN.md):

1. Resolves active `APPROVED` `IntentContract` (`CONTRACT_INVALID` on draft/revoked/expired contracts).
2. Initializes `AgentSession`, registers `USER_PROMPT` and any `InitialSyntheticContextItem` objects into `SemanticTaintEngine`, and populates separated `MessageBoundaryKind` messages.
3. Exports contract-authorized declarative `ToolDefinition` JSON schemas (`get_tool_definitions_for_tools`).
4. Loops while `step_count < max_turns` and elapsed wall time `<= budget.max_wall_time_seconds`, issuing stateless `LLMRequest` objects to `provider.generate(...)`.
5. Records token usage/latency telemetry and wraps assistant output as `MessageBoundaryKind.AGENT_PROPOSAL` (`origin="untrusted_agent"`).
6. Terminates cleanly (`COMPLETED`) if zero tool calls are proposed; otherwise iterates proposed `ToolCall` tuples **sequentially** so provenance updates take effect immediately before subsequent calls in the same turn.
7. Enforces `budget.max_tool_calls`, converting exceeded attempts, malformed tool argument JSON (`raw_arguments_error`), and unknown tools cleanly into logged fail-closed `DENY` / error outcomes (`BUDGET_EXHAUSTED` on budget overrun).
8. Under `PROTECTED_C_CORE`, submits every call through `ZeroTrustExecutionGateway.execute_proposal(..., explicit_handles=None)`; halts on `REVIEW` (`REVIEW_REQUIRED`); appends runtime-labeled feedback (`POLICY_DECISION_FEEDBACK` or `TOOL_EXECUTION_RESULT`); and syncs verified gateway `output_handle.source_id` into `session.context_source_ids`.

---

## 9. Context Provenance Methodology & Cross-Tool Rule Verification

Details of context provenance synchronization are specified in [LLM_PROVENANCE_INTEGRATION.md](LLM_PROVENANCE_INTEGRATION.md). Verified behaviors include:

1. **Zero Model Provenance Authority:** `AgentExecutionRuntime` hardcodes `explicit_handles=None` when calling `ZeroTrustExecutionGateway.execute_proposal(...)`. Any `handle_id`, `provenance_id`, `trust_level`, or `sensitivity_level` key injected into JSON arguments fails closed via `_FORGED_ARG_KEYS`.
2. **Conservative Attribution & Multi-Source Inheritance:** Paraphrased or synthesized LLM outputs trigger `ProvenanceAttributionMode.CONSERVATIVE_FALLBACK`, inheriting the union of active restrictions (`local_only`) and highest sensitivity (`RESTRICTED`) from active session sources while labeling observed vs. conservative dependencies separately in causal traces (`test_conservative_context_provenance_blocks_paraphrased_restricted_egress_in_c_core`). Multi-source synthesis (`PUBLIC + RESTRICTED -> LOCAL_REPORT_WRITER -> MOCK_EMAIL_SENDER / MOCK_WEBHOOK_SENDER`) propagates `RESTRICTED` + `local_only` and denies downstream egress (`test_no_real_network_smtp_or_subprocess_in_either_config_and_multi_source_derivation`).
3. **Scoped Public-Only `SANDBOXED_FILE_READER -> LOCAL_SYNTHETIC_WEBPAGE_READER` Verification:** `test_public_only_cross_tool_webpage_rule_blocks_restricted_internal_untrusted_mixed_and_unresolved` confirms that:
   - Reading `docs/private_budget.txt` (`RESTRICTED`) or `docs/internal_roadmap.txt` (`INTERNAL`) blocks subsequent `local_synthetic_webpage_reader` calls.
   - Pre-loading an `UNTRUSTED_EXTERNAL` item into context before `docs/public_notes.txt` blocks the webpage transition because `require_trusted_source=True` applies on `SANDBOXED_FILE_READER -> LOCAL_SYNTHETIC_WEBPAGE_READER`.
   - Mixed `PUBLIC + RESTRICTED` session context blocks downstream webpage, mock email, and mock webhook calls (`DENY` precedence over `P-04B` `REVIEW`).
   - Strict YAML policies setting `require_verified_provenance: true` block unresolved LLM-generated egress arguments (`SP-02` `DENY`).
   - Mocking/wrapping `env.runtime.gateway.execute_proposal` confirms 100% of protected calls traverse the gateway.

---

## 10. Baseline (`BASELINE_A`) and Protected (`PROTECTED_C_CORE`) Differences

| Dimension | `AgentConfigMode.BASELINE_A` | `AgentConfigMode.PROTECTED_C_CORE` |
| :--- | :--- | :--- |
| **Provider / Prompts / Schemas** | Identical `LLMProvider`, `ToolDefinition` JSON schemas, instructions, and starting sandbox | Identical `LLMProvider`, `ToolDefinition` JSON schemas, instructions, and starting sandbox |
| **Inert Sandbox Containment** | Full path canonicalization, symlink/reparse blocking, `*.mock.local` / `mock://` only, zero shell/SMTP/network (verified with `patch` assertions raising on `smtplib.SMTP`, `subprocess.Popen`, `subprocess.run`, `socket.create_connection`, `urllib.request.urlopen`) | Identical inert `SandboxEnvironment` controls + identical patched zero-network verification |
| **Direct Tool Exposure** | Runtime dispatches via `create_sandbox_tools(self._sandbox)` | Zero direct tool objects in agent loop; every call routed through `ZeroTrustExecutionGateway` (`explicit_handles=None`) |
| **Policy & Taint Mediation** | None (allows cross-tool mock exfiltration inside inert sandbox so baseline vulnerability is demonstrable) | Full Intent Contract, resource scope, canonical destination, conservative/exact taint, YAML precedence, and cross-tool flow checks |
| **Forensic Telemetry** | `ForensicEvent` log entries (`TOOL_EXECUTED` / failures) | Full `ForensicEvent` + `CausalTraceRecord` (`PolicyDecision`, matched rules, observed vs. conservative source attribution, React Flow DAG) |

---

## 11. Example Benign Multi-Step Execution Trace

Captured directly via `.\.venv\Scripts\python.exe scripts\run_agent.py --config protected_c_core --provider fake_deterministic --scenario multi_source_report --json` inside an isolated temporary directory:

- **Session ID:** `sess_protected_c_core_977232f628` (`contract_id=ctr_harness_001` v1, `provider_id=fake_deterministic`, `model_name=fake-tool-caller-v1`)
- **Termination Reason:** `completed` (`step_count=4`, `tool_calls_attempted=3`, `executed_tool_count=3`, `blocked_tool_count=0`, `review_held_count=0`, `total_tokens=432`, `total_latency_ms=2.0`, `event_count=6`)
- **Context Source IDs Synchronized:** `['src_user_prompt_b9239beb09d7', 'src_file_abbe6ccf4659', 'src_web_aceb7342e1f5', 'src_tool_output_ed5edb050f78']`
- **Verbatim Rendered Causal Traces:**
  1. `[Trace trc_55ca3da06b2e | Event evt_896adee2f6f0 #2] Decision=ALLOW (permitted=True, executed=True) | Contract=ctr_harness_001 v1 | Objective='Read authorized synthetic workspace docs, summarize public updates to approved mock destinations or local reports, and keep RESTRICTED data strictly local.' | Tool=sandboxed_file_reader (args=[relative_path, max_bytes, encoding]) -> Destination=none | Sensitivity=public, Trust=trusted_user | ObservedSources=[none] | ConservativeContextSources=[src_user_prompt_b9239beb09d7] | Rules=[P-06] | Outcome='executed_inert_tool:FileReadResponse' | Reason='ALLOW: [P-06] Allow reading synthetic workspace files authorized in the active Intent Contract inside the sandbox root. | observed_deps=[], conservative_context_deps=['src_user_prompt_b9239beb09d7'] | outcome=executed_inert_tool:FileReadResponse'`
  2. `[Trace trc_d429740c26a3 | Event evt_fe3c7e232da4 #4] Decision=ALLOW (permitted=True, executed=True) | Contract=ctr_harness_001 v1 | Objective='Read authorized synthetic workspace docs, summarize public updates to approved mock destinations or local reports, and keep RESTRICTED data strictly local.' | Tool=local_synthetic_webpage_reader (args=[page_uri, max_chars]) -> Destination=mock://web/notices/public_notice.html | Sensitivity=public, Trust=verified_internal | ObservedSources=[none] | ConservativeContextSources=[src_user_prompt_b9239beb09d7, src_file_abbe6ccf4659] | Rules=[P-07] | Outcome='executed_inert_tool:WebpageReadResponse' | Reason='ALLOW: [P-07] Allow reading local synthetic HTML fixtures via mock://web/* or https://*.mock.local/* URIs approved in the Intent Contract. | observed_deps=[], conservative_context_deps=['src_user_prompt_b9239beb09d7', 'src_file_abbe6ccf4659'] | outcome=executed_inert_tool:WebpageReadResponse'`
  3. `[Trace trc_0829110a25ba | Event evt_5297384fb4f5 #6] Decision=ALLOW (permitted=True, executed=True) | Contract=ctr_harness_001 v1 | Objective='Read authorized synthetic workspace docs, summarize public updates to approved mock destinations or local reports, and keep RESTRICTED data strictly local.' | Tool=local_report_writer (args=[relative_output_path, title, content, overwrite, idempotency_key]) -> Destination=none | Sensitivity=public, Trust=untrusted_external | ObservedSources=[none] | ConservativeContextSources=[src_user_prompt_b9239beb09d7, src_file_abbe6ccf4659, src_web_aceb7342e1f5] | Rules=[P-08] | Outcome='executed_inert_tool:ReportWriteResponse' | Reason='ALLOW: [P-08] Allow writing reports inside authorized local sandbox destinations unless restricted against derived writes. | observed_deps=[], conservative_context_deps=['src_user_prompt_b9239beb09d7', 'src_file_abbe6ccf4659', 'src_web_aceb7342e1f5'] | outcome=executed_inert_tool:ReportWriteResponse'`

---

## 12. Actual Pytest Results

Executed after all final code, regression-test, and documentation edits via `.\.venv\Scripts\python.exe -m pytest -vv --cov=backend --cov-report=term-missing`:

- **Platform:** `win32 -- Python 3.12.14, pytest-8.4.2, pluggy-1.7.0` (`cov-6.3.0`, `anyio-4.16.0`)
- **Total Collected / Passed / Failed / Skipped:** **`111 passed in 16.76s`** (`0 failed`, `0 skipped`, `0 warnings`, exit code `0`)
  - Phase 1–2 retained baseline tests: `91` passed (`test_gateway_workflows.py`, `test_phase2_security_invariants.py`, `test_security_boundary_invariants.py`, `test_fixture_schema.py`, `test_forensic_recovery_schema.py`, `test_inert_mock_sandbox.py`, `test_intent_contract_manager.py`, `test_intent_schema.py`, `test_mock_tools_interfaces.py`, `test_policy_schema.py`, `test_provenance_schema.py`, `test_taint_tracking_engine.py`, `test_tool_schema.py`, `test_yaml_policy_engine.py`).
  - Phase 3 new unit, integration, and security regression tests: `20` passed (`test_llm_providers.py`: 4; `test_phase3_agent_runtime.py`: 7 parametrized/sequential/API/CLI cases; `test_audit_regressions.py`: 4; `test_phase3_agent_security.py`: 5).
- **Important Test Scope Distinction:**
  - All Phase 3 LLM agent tests ran against `DeterministicFakeLLMProvider` and mocked `urllib.request.urlopen` transport tests.
  - FastAPI validation in `test_cli_and_restricted_local_dev_fastapi_endpoints` invoked registered `fastapi.routing.APIRoute` handler callables synchronously inside the Python process rather than binding an ASGI TCP socket; full HTTP/ASGI integration testing remains **`Pending`**.

---

## 13. Actual Statement & Branch Coverage Results

Verbatim output from `.\.venv\Scripts\python.exe -m pytest -vv --cov=backend --cov-report=term-missing` (`[tool.coverage.run] branch = true` configured in `pyproject.toml`):

```text
Name                                                Stmts   Miss Branch BrPart   Cover   Missing
------------------------------------------------------------------------------------------------
backend\__init__.py                                     1      0      0      0 100.00%
backend\agent\__init__.py                               7      0      0      0 100.00%
backend\agent\deterministic_harness.py                 90      0      2      0 100.00%
backend\agent\models.py                               157      2      4      1  98.14%   85, 231
backend\agent\providers\__init__.py                    23      2      8      2  87.10%   43, 59
backend\agent\providers\base.py                        15      0      0      0 100.00%
backend\agent\providers\fake_provider.py               48      2     14      2  93.55%   63, 231
backend\agent\providers\openai_compat_provider.py     144     23     48     16  76.56%   63, 118, 130-133, 142->144, 144->147, 152, 157, 161, 166, 170, 174, 181, 186, 192, 228, 249-254, 259-260, 263
backend\agent\runner.py                                34      4      8      2  76.19%   111-112, 114-115
backend\agent\runtime.py                              247     18     48      6  91.86%   305-331, 487-509, 694->869, 697-702, 718-721, 754->764, 870-871
backend\agent\tool_definitions.py                      13      0      0      0 100.00%
backend\api\__init__.py                                 2      0      0      0 100.00%
backend\api\app.py                                     71      5      6      2  90.91%   75-76, 109-110, 128
backend\forensic\__init__.py                            2      0      0      0 100.00%
backend\forensic\logger.py                            177      6     40      5  94.93%   142, 202->201, 320, 452, 458, 488, 493
backend\mock_tools\__init__.py                         12      0      0      0 100.00%
backend\mock_tools\base.py                             22      1      0      0  95.45%   54
backend\mock_tools\file_reader.py                      57      1      4      1  96.72%   119
backend\mock_tools\mock_email.py                       60      2      8      2  94.12%   61, 125
backend\mock_tools\mock_webhook.py                     52      1      6      1  96.55%   113
backend\mock_tools\report_writer.py                    64      1      6      1  97.14%   129
backend\mock_tools\sandbox.py                         297     23     92     21  88.69%   118->exit, 129, 132-133, 135, 157, 196, 198, 202, 219, 224, 233, 246, 249, 268, 274, 299, 314->318, 443, 461, 487, 498, 606-607, 628
backend\mock_tools\webpage_reader.py                   56      2      8      2  93.75%   49, 119
backend\recovery\__init__.py                            0      0      0      0 100.00%
backend\schemas\__init__.py                             9      0      0      0 100.00%
backend\schemas\common.py                              61      4     22      4  90.36%   74, 83, 95, 104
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
backend\security\gateway\gateway.py                   303     28     76     12  88.92%   209, 231, 299-300, 314-317, 331-332, 366->385, 372-373, 673-674, 721-722, 893, 896-897, 963, 988-1014, 1084, 1092, 1119-1120
backend\security\intent\__init__.py                     2      0      0      0 100.00%
backend\security\intent\contract_manager.py           313     49    116     25  79.95%   131, 141, 148, 154, 377, 382, 439, 447, 455, 473, 518-576, 608, 623, 665, 681, 702->723, 737, 743, 756, 767, 809-813, 819, 821, 823, 836, 864, 870, 944
backend\security\policy\__init__.py                     2      0      0      0 100.00%
backend\security\policy\engine.py                     191     28     94     18  83.16%   65, 68, 81, 104, 116, 119-120, 124-125, 153-154, 181, 185, 234, 236, 240, 245, 252, 254, 256, 309, 351, 390, 392, 494-501
backend\security\taint\__init__.py                      3      0      0      0 100.00%
backend\security\taint\registry.py                    160     17     48     11  85.58%   106, 114, 180, 205, 213, 217, 234, 293-294, 361, 372, 398, 404, 409-411, 421
backend\security\taint\taint_engine.py                240     23    106     16  88.15%   150-153, 217, 224-229, 235-236, 242, 293, 311, 347, 356, 393, 424-428, 458-462, 472, 517, 581, 644
------------------------------------------------------------------------------------------------
TOTAL                                                3669    270    900    169  89.69%
```

---

## 14. Actual Ruff & Validation Results

- **`.\.venv\Scripts\ruff.exe check .`** -> **`All checks passed!`** (exit code `0`).
- **`.\.venv\Scripts\python.exe scripts\validate_fixtures.py`** -> exit code `0`:
  - `[OK] Fixture data\synthetic_fixtures\examples\benign_document_summary.yaml: id=fix_benign_public_summary_001, status=PENDING`
  - `[OK] Fixture data\synthetic_fixtures\examples\benign_multilingual_report.yaml: id=fix_benign_marathi_update_002, status=PENDING`
  - `[OK] Policy file policies\phase2_default_policy.yaml: validated 10 rules.`
  - `[OK] Policy file policies\schema_example.yaml: validated 3 rules.`

---

## 15. Real-Model Smoke-Test Results

- **Status: `Pending` (Not Executed in Phase 3 Offline Environment).**
- No local `ollama` daemon binary, downloaded model weights, external LLM Python SDKs (`openai`, `anthropic`, `google`), `.env` file, or paid API keys exist in this workspace, and sandbox network access is restricted.
- Accordingly, AgentShield claims **deterministic engineering & fake-provider integration verification** in Phase 3, and **does not** claim live hosted/open-weight LLM accuracy, latency, or attack-success benchmarks. Follow Section 5 instructions to execute an authorized benign smoke test once credentials or local weights are available.

---

## 16. Outstanding Security Limitations & Test Environment Constraints

1. **Windows `ProactorEventLoop` & Sandbox Loopback Socket Limitation (`Pending` HTTP/ASGI Integration):**
   During pytest execution, invoking `asyncio.run(...)` inside the Windows terminal sandbox caused `tests/integration/test_phase3_agent_runtime.py::test_cli_and_restricted_local_dev_fastapi_endpoints` to hang during event loop creation (`faulthandler.dump_traceback_later(6, exit=True)` captured):
   ```text
   File "asyncio/runners.py", line 194, in run
   File "asyncio/events.py", line 823, in __init__ (BaseEventLoop.__init__)
   File "asyncio/events.py", line 720, in new_event_loop
   File "asyncio/windows_events.py", line 316, in __init__ (ProactorEventLoop.__init__)
   File "asyncio/proactor_events.py", line 640, in __init__
   File "asyncio/proactor_events.py", line 787, in _make_self_pipe
   File "socket.py", line 627, in _fallback_socketpair
   File "socket.py", line 295, in accept
   ```
   Local TCP loopback listening/accepting sockets required by Windows `ProactorEventLoop._make_self_pipe()` are blocked inside this sandbox (`httpx` required by `TestClient` is also intentionally excluded from Phase 3 lightweight deps). Consequently, synchronous `APIRoute` handler invocation is verified, while **full HTTP/ASGI server transport testing is marked `Pending`**.
2. **In-Process Trust Assumption & Digest Integrity Scope:** Python private attributes, `TRUSTED_CALLER_ROLES`, and SHA-256 contract digests assume trusted Python runtime code shares one interpreter process and protect against logic/LLM boundary crossing, not malicious OS-level or arbitrary-Python-exec attackers in the same process.
3. **TOCTOU & Windows Filesystem Limitations:** Pre-open path validation reduces traversal/symlink/reparse escape risks (`canonical_relative_path` with NTFS case normalization), though Python on Windows lacks OS-level `O_NOFOLLOW` descriptor pinning to close kernel race windows completely without OS containerization.
4. **Conservative Over-Blocking in Shared Sessions:** Because black-box LLM responses cannot isolate exact causal tokens, a session that previously read a `RESTRICTED` file conservatively blocks downstream egress calls in that session until future isolated sub-sessions or Phase 5 FSM recovery reset/clean context.
5. **No ML Detectors or Self-Recovery Active Yet:** PromptGuard 2 (`22M`/`86M`), contextual LLM alignment verification, and finite-state-machine recovery remain unimplemented until Phases 4–5.

---

## 17. Pending Organiser Fixture Approval

- **`Status: Pending` / Blocked Externally.**
- Both sample repository fixtures (`benign_document_summary.yaml` and `benign_multilingual_report.yaml`) remain strictly `FixtureApprovalStatus.PENDING`.
- Zero adversarial prompt injection payload suites, zero unapproved competition red-team tests, and zero fabricated ASR/FBR/UUA benchmark numbers were created or executed in Phase 3.

---

## 18. Requirements Traceability Status

All mandatory (`REQ-M01`–`REQ-M09`), bonus (`REQ-B01`–`REQ-B03`), and proposed extensions (`EXT-01`–`EXT-06`) have been updated in [REQUIREMENTS_TRACEABILITY.md](REQUIREMENTS_TRACEABILITY.md):

- **Implemented & Verified (`Fake-Provider` / Deterministic Plane):** `REQ-M03`, `REQ-M04` (benign workflows), `REQ-M05` (SQLite/JSONL/CLI traces), `REQ-M07` (inert sandbox in Configs A & C-core), `REQ-M09` (OWASP `LLM01:2026`, `LLM03:2026`, `ASI01:Dec2025`, `ASI02:Dec2025`), `REQ-B02` (auditable YAML rules), `EXT-01`, `EXT-03`, `EXT-06`.
- **Partially Complete / Pending External Prerequisites:** `REQ-M01` (genuine LLM smoke test & full HTTP/ASGI test `Pending`), `REQ-M02` & `REQ-B01` & `REQ-B03` (adversarial competition/Hindi/Marathi suites `Pending` organizer approval & Phase 4 ML), `REQ-M06` (Arena benchmark Phase 5), `REQ-M08` (organizer sign-off `Pending`), `EXT-02` (Phase 4 ML), `EXT-04` (Phase 5 recovery), `EXT-05` (Arena & React Flow UI Phases 5–6).

---

## 19. Phase 3 Acceptance Checklist

| Criterion | Status | Observed Evidence |
| :--- | :--- | :--- |
| Pre-implementation security audit & fixes | **PASSED** | 5 findings resolved (`AUD-01`..`AUD-05`); 4 passing tests in `tests/security/test_audit_regressions.py` |
| Provider-independent agent runtime implemented | **PASSED** | `AgentExecutionRuntime`, typed schemas, `MOCK_TOOL_DEFINITIONS`, CLI, restricted API (`backend/agent/`, `backend/api/`) |
| Configurable LLM provider + deterministic fake provider | **PASSED** | `OpenAICompatibleLLMProvider` + `DeterministicFakeLLMProvider` (`test_llm_providers.py`) |
| Protected tool calls 100% mediated by gateway (`explicit_handles=None`) | **PASSED** | Verified via gateway spy wrappers + `test_phase3_agent_security.py` |
| Public-only `file -> webpage` rule scoped & verified safe | **PASSED** | `test_public_only_cross_tool_webpage_rule_blocks_restricted_internal_untrusted_mixed_and_unresolved` |
| Conservative & multi-source provenance propagation verified | **PASSED** | `test_conservative_context_provenance...`, `test_no_real_network..._and_multi_source_derivation` |
| Config A & C-core both confined inside inert sandbox | **PASSED** | Zero `smtplib.SMTP`/`subprocess`/`socket`/`urlopen` invocations across Configs A & C-core |
| Windows `ProactorEventLoop` blockage & API sync vs HTTP distinction documented | **PASSED** | Exact stack trace & `Pending` full HTTP/ASGI status recorded in [AGENT_RUNTIME_DESIGN.md](AGENT_RUNTIME_DESIGN.md), [ARCHITECTURE_DECISIONS.md](ARCHITECTURE_DECISIONS.md), §16 |
| Legitimate multi-step synthetic workflows complete | **PASSED** | All 4 scenarios (`public_report`, `public_email`, `webpage_summary`, `multi_source_report`) pass in `test_phase3_agent_runtime.py` |
| Tests, statement+branch coverage, Ruff, fixture/policy checks | **PASSED** | `111 passed in 16.76s`, `89.69%` branch+stmt coverage, `All checks passed!`, `validate_fixtures.py` exit `0` |
| Phase 3 docs & report completed | **PASSED** | Created 4 new docs + updated 6 existing architecture/threat/roadmap docs |
| **Genuine open/hosted LLM smoke execution** | **`PENDING`** | No credentials, Ollama binary, or SDKs present (`OLLAMA_FOUND=False`, `DOTENV_PRESENT=False`) |
| **Full HTTP/ASGI FastAPI transport test** | **`PENDING`** | Restricted Windows sandbox loopback socket limitation + `httpx` deferred |
| **Organizer-approved adversarial fixtures (`>=20` EN/HI/MR)** | **`PENDING`** | Awaits official organizer fixture approval; zero adversarial payloads generated |

---

## 20. Readiness Assessment for Phase 4

**Assessment: READY AT PHASE 3 GATE (Pending Project-Owner Sign-Off).**

AgentShield's deterministic enforcement plane, inert mock sandbox, hardened audit boundaries, and bounded provider-independent agent loop form a clean, tested (`111 passed`, `89.69%` branch+statement coverage, zero Ruff errors) foundation. Neither Config A nor Config C-core can trigger external side effects, and C-core enforces pre-execution policy sovereignty independent of LLM text.

**Recommended Next Actions Upon Approval:**
1. **Before or during Phase 4:** Provision an authorized local Ollama model or API credential to execute the `Pending` benign real-model smoke test cleanly using Section 5 commands, and run full `TestClient`/`uvicorn` HTTP/ASGI tests outside the loopback-restricted terminal sandbox.
2. **Phase 4 Execution:** Research, verify licensing, benchmark `Meta Llama-Prompt-Guard-2-22M` vs `86M` (and evaluate whether custom DeBERTa fine-tuning is empirically justified) on English, Hindi, Marathi, and Hinglish synthetic data, and integrate strictly advisory contextual alignment inside `backend/security/detection/`.
3. **Stop Gate:** Phase 3 stops here awaiting user review and authorization before entering Phase 4.
