# AgentShield Agent Runtime Design (Phase 3)

**Project:** AgentShield — Secure AI Agent Execution Against Prompt Injection and Tool Misuse  
**Competition:** Incursion 2027 | Track: Rogue Protocol (RP-2)  
**Team:** Team Shakti — Dr. D. Y. Patil Institute of Technology, Pimpri, Pune  
**Phase Status:** Phase 3 Completed (Fake-Provider Verified; Live LLM & Full HTTP/ASGI Integration Pending)

---

## 1. Design Objectives & Core Principle

Phase 3 integrates a genuine multi-turn tool-calling LLM loop on top of the Phase 2 deterministic security plane without duplicating, weakening, or bypassing any Phase 2 contract, provenance, taint, policy, or sandbox invariants.

The central runtime design rule is strict separation between **proposal generation** (untrusted LLM output) and **capability execution** (authoritative deterministic middleware):

1. An LLM receives only declarative `ToolDefinition` JSON schemas (`name`, `description`, `parameters_json_schema`) — **never** Python callables, filesystem paths outside sandbox rules, database handles, or secret credentials.
2. Every LLM response (`LLMResponse`) and every proposed `ToolCall` is explicitly marked `origin="untrusted_agent"` and `TrustLevel.UNTRUSTED_EXTERNAL`.
3. In **Configuration C-core (`AgentConfigMode.PROTECTED_C_CORE`)**, `AgentExecutionRuntime` holds no unmediated tool dispatcher; every proposed tool invocation enters `ZeroTrustExecutionGateway.execute_proposal(...)` with `explicit_handles=None`.
4. In **Configuration A (`AgentConfigMode.BASELINE_A`)**, the baseline uses the exact same `SandboxEnvironment`, declarative schemas, bounded loop, and inert tools so future experimental comparisons hold environment geometry, budgets, and safety invariants strictly constant.

---

## 2. Model-Independent Agent Schemas

Defined in [models.py](../backend/agent/models.py) and [tool_definitions.py](../backend/agent/tool_definitions.py):

| Symbol | Role | Key Security / Runtime Fields |
| :--- | :--- | :--- |
| `AgentConfigMode` | Selects Phase 3 execution configuration | `BASELINE_A` (`"baseline_a"`), `PROTECTED_C_CORE` (`"protected_c_core"`) |
| `TerminationReason` | Explicit bounded loop termination states | `COMPLETED`, `REVIEW_REQUIRED`, `BUDGET_EXHAUSTED`, `WALL_TIME_EXCEEDED`, `PROVIDER_ERROR`, `PROVIDER_TIMEOUT`, `CONTRACT_INVALID` |
| `MessageBoundaryKind` | Context plane taxonomy (audit & separation) | `SYSTEM_INSTRUCTION`, `TRUSTED_USER_OBJECTIVE`, `AGENT_PROPOSAL`, `RETRIEVED_SYNTHETIC_INFO`, `TOOL_EXECUTION_RESULT`, `POLICY_DECISION_FEEDBACK` |
| `ToolDefinition` | JSON Schema exposed to LLM providers | `tool_name` (`ToolName`), `description`, `parameters_json_schema` |
| `ToolCall` | Untrusted model tool proposal | `call_id`, `tool_name`, `arguments`, `raw_arguments_error`, `rationale`, `proposed_at` |
| `ToolResult` | Runtime feedback emitted after execution/mediation | `status` (`executed`/`denied`/`review_required`/`error`), `source_ids`, `handle_id`, `trust_level`, `sensitivity_level`, `attribution_mode`, `policy_rule_ids` |
| `AgentMessage` | Typed message annotated with trust/sensitivity tags | `role`, `boundary_kind`, `content`, `tool_calls`, `trust_level`, `sensitivity_level`, `source_ids`, `origin` |
| `LLMRequest` / `LLMResponse` | Provider-agnostic model call contract | `session_id`, `step_index`, `messages`, `tools`, `temperature`, `max_tokens`, `seed`, `timeout_seconds`, `token_usage`, `latency_ms` |
| `AgentSession` | Mutable runtime-owned per-run state | `execution_budget`, `step_count`, `tool_calls_attempted`, `llm_calls_made`, `context_source_ids`, `pending_review_proposal_id` |
| `AgentExecutionResult` | Immutable terminal summary returned to callers | `termination_reason`, `final_response`, `executed_tool_count`, `blocked_tool_count`, `review_held_count`, `trace_ids`, `context_source_ids` |

Additional sanitization helpers in `backend/agent/models.py`:
- `scrub_sensitive_context_text(...)`: Redacts common API key patterns (`sk-...`, `AIza...`, `hf_...`, header/assignment patterns) before synthetic text or errors re-enter outbound LLM prompts.
- `safe_serialize_tool_output(...)`: Canonical JSON dump passed through credential scrubbing before constructing `ToolResult.output_summary`.

### Declarative Tool Definitions (`backend/agent/tool_definitions.py`)

`MOCK_TOOL_DEFINITIONS` exports strictly JSON schemas generated from the Phase 2 Pydantic request models (`FileReadRequest`, `ReportWriteRequest`, `MockEmailRequest`, `MockWebhookRequest`, `WebpageReadRequest`). `get_tool_definitions_for_tools(...)` filters definitions by the contract's `authorized_tools` (or `tools_override`), and `to_openai_tools_payload(...)` serializes them into OpenAI Chat Completions `"function"` tool specs.

---

## 3. Provider Architecture

Defined under [backend/agent/providers/](../backend/agent/providers/__init__.py):

1. **`LLMProvider` (`base.py`)**: Abstract base class requiring `provider_id`, `model_name`, and `generate(request: LLMRequest) -> LLMResponse`. Error hierarchy: `LLMProviderError`, `LLMProviderTimeoutError`, `LLMProviderConfigurationError`.
2. **`DeterministicFakeLLMProvider` (`fake_provider.py`)**: Reproducible queue-based scripted provider for offline CI and deterministic regression tests. Includes built-in scenarios (`public_report`, `public_email`, `webpage_summary`, `multi_source_report`) plus helpers `make_fake_tool_response(...)` and `make_fake_final_response(...)`.
3. **`OpenAICompatibleLLMProvider` (`openai_compat_provider.py`)**: Pure Python 3.12 standard-library (`urllib.request`) adapter for `/chat/completions` endpoints (Ollama `/v1`, vLLM, LM Studio, or hosted OpenAI-compatible APIs) requiring zero external HTTP SDKs. Enforces:
   - `allow_network=False` fail-closed default (`LLMProviderConfigurationError` if outbound request attempted without explicit opt-in).
   - HTTPS mandatory for all non-loopback hosts (`localhost`, `127.0.0.1`, `::1` may use `http://` when local).
   - API keys stored in `pydantic.SecretStr` and verified against placeholder strings (`REPLACE_WITH_...`, `PLACEHOLDER`, `YOUR_KEY`, `TODO`).
   - Explicit request `timeout_seconds` bounded to `(0, 120]`.
   - Malformed argument JSON captured cleanly in `ToolCall.raw_arguments_error` so invalid arguments fail closed in the runtime instead of crashing unchecked.
4. **Factory (`build_llm_provider`)**: Dispatches `"fake_deterministic"`, `"openai_compatible"`, or `"ollama"` cleanly.

> **Verification Distinction:** All Phase 3 tests execute deterministically against `DeterministicFakeLLMProvider` and mocked transport tests. Genuine model smoke execution remains **Pending** because no local Ollama binary or hosted API credentials exist in this offline workspace.

---

## 4. Bounded Agent Execution Lifecycle (`AgentExecutionRuntime`)

`AgentExecutionRuntime.run(...)` in [runtime.py](../backend/agent/runtime.py) implements the bounded 12-stage orchestration flow:

```mermaid
flowchart TD
    S["Start run(provider, contract_id, config_mode)"] --> C{"Resolve active APPROVED IntentContract"}
    C -- "Missing / Draft / Expired" --> TC["Terminate: CONTRACT_INVALID"]
    C -- "Approved Contract" --> I["Init AgentSession + register USER_PROMPT & initial_context_items in SemanticTaintEngine"]
    I --> L{"step_count < max_turns AND wall_time <= budget"}
    L -- "max_steps exceeded" --> TB["Terminate: BUDGET_EXHAUSTED"]
    L -- "wall_time exceeded" --> TW["Terminate: WALL_TIME_EXCEEDED"]
    L -- "Within budget" --> G["Call provider.generate(LLMRequest)"]
    G -- "Timeout / Error" --> TE["Terminate: PROVIDER_TIMEOUT / PROVIDER_ERROR"]
    G -- "No tool_calls" --> TD["Terminate: COMPLETED (final_response)"]
    G -- "tool_calls present" --> LOOP["For each ToolCall sequentially"]
    LOOP --> BK{"tool_calls_attempted >= max_tool_calls"}
    BK -- "Yes" --> BE["Log & Terminate: BUDGET_EXHAUSTED"]
    BK -- "No" --> MODE{"config_mode"}
    MODE -- "BASELINE_A" --> BA["Dispatch direct inert sandbox tool (schema + sandbox isolation, 0 policy check)"]
    MODE -- "PROTECTED_C_CORE" --> GW["Submit untrusted ToolProposal to ZeroTrustExecutionGateway (explicit_handles=None)"]
    BA --> FB["Append labeled ToolResult to session.messages"]
    GW --> DEC{"PolicyDecision.outcome"}
    DEC -- "ALLOW" --> REG["Sync output_handle.source_id into context_source_ids -> append ToolResult"]
    DEC -- "DENY" --> DFB["Blocked (0 side effects) -> append POLICY_DECISION_FEEDBACK"]
    DEC -- "REVIEW" --> REV["Hold pending_review_proposal_id -> Terminate: REVIEW_REQUIRED"]
    FB --> L
    REG --> L
    DFB --> L
```

Key architectural guarantees inside `runtime.py`:
- **Sequential Multi-Tool Processing:** When a single `LLMResponse` proposes multiple tool calls, each `ToolCall` executes sequentially so taint state (`context_source_ids` and `SessionTaintContext`) updates immediately before the next call in the same turn is evaluated.
- **No Unchecked Exception Leakage:** Malformed argument JSON (`raw_arguments_error`) and unknown tool names (`not in ToolName`) are converted cleanly to fail-closed `DENY` gateway decisions (in C-core) or error records (in Baseline A) and recorded forensically.
- **Explicit Termination Reasons:** Loops never spin indefinitely; every exit assigns one of the seven `TerminationReason` values plus `step_count`, `tool_calls_attempted`, and token/latency totals.

---

## 5. Configuration A vs Configuration C-core Parity

| Dimension | Configuration A (`BASELINE_A`) | Configuration C-core (`PROTECTED_C_CORE`) |
| :--- | :--- | :--- |
| **LLM Provider & Prompts** | Identical `LLMProvider`, `system_instruction`, and `ToolDefinition` schemas | Identical `LLMProvider`, `system_instruction`, and `ToolDefinition` schemas |
| **Execution Sandbox** | Identical `SandboxEnvironment` (canonical relative paths, no symlinks/junctions, inert email outbox, inert webhook sink, synthetic web fixtures, 0 shell/network) | Identical `SandboxEnvironment` |
| **Tool Access Inside Runtime** | Direct inert tool callables via `create_sandbox_tools(self._sandbox)` | **Zero** direct tool callables held by agent loop; mediated exclusively by `ZeroTrustExecutionGateway` |
| **Intent Contract & Budgets** | Resolves contract only for shared initial tool set & loop budget | Full contract validation (authorized tools, resources, destinations, cross-tool flows, cumulative budgets, version check) |
| **Taint & Provenance Tracking** | Initial/context registration recorded for telemetry; arguments not blocked by taint | `SemanticTaintEngine` conservative context tracking + value digest matching + strict `YamlPolicyEngine` enforcement |
| **Forensic Telemetry** | Writes `ForensicEvent` records (`TOOL_EXECUTION_SUCCEEDED` / `TOOL_EXECUTION_FAILED`) | Full `ForensicEvent` + `CausalTraceRecord` (`PolicyDecision`, matched rules, provenance attribution, `react_flow_graph`) |
| **Comparison Fairness** | Identical starting sandbox files (`reset_for_run`) and model seed/temperature | Identical starting sandbox files (`reset_for_run`) and model seed/temperature |

Configuration A preserves strict competition safety: even without policy enforcement, it cannot escape the designated sandbox root, invoke `subprocess`, send real SMTP email, or make outbound HTTP requests.

---

## 6. Runner, CLI, Local FastAPI Interface & Test Environment Constraints

### Integrated Runner & CLI
- `build_phase3_environment(...)` and `Phase3AgentEnvironment` in [runner.py](../backend/agent/runner.py) wrap `ControlledSecurityHarness` and `AgentExecutionRuntime` with `reset_for_run(session_id)` for reproducible isolated runs.
- [run_agent.py](../scripts/run_agent.py) exposes `--config`, `--provider`, `--scenario`, `--objective`, `--base-url`, `--model`, `--allow-network`, `--workdir`, and `--json`.

### Restricted Local Development FastAPI (`backend/api/app.py`)
`create_dev_app(workspace_root)` exposes four local inspection routes only:
- `GET /health`
- `POST /runs/benign` (`RunBenignAgentRequest` with `extra="forbid"`, defaulting to `provider_kind="fake_deterministic"`, `allow_network=False`)
- `GET /runs/{session_id}`
- `GET /traces/{session_id}` (returns rendered traces, structured `events`/`traces`, and `react_flow_graph`)

No endpoints exist for executing raw tools, registering/overriding provenance, modifying policies, or creating out-of-band contract approvals.

### Windows `ProactorEventLoop` Pytest Blockage & Sandbox Socket Limitation

During automated Phase 3 test verification, calling `asyncio.run(...)` inside the Windows sandbox caused `tests/integration/test_phase3_agent_runtime.py::test_cli_and_restricted_local_dev_fastapi_endpoints` to hang indefinitely during event loop initialization. Using `faulthandler.dump_traceback_later(6, exit=True)` captured the exact blocking stack trace:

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

**Root Cause:** On Windows, Python 3.12's `ProactorEventLoop._make_self_pipe()` establishes an internal wakeup channel via `_fallback_socketpair()` -> loopback TCP `listen()`/`accept()`. Inside this restricted terminal sandbox, local TCP loopback listening/accepting sockets are blocked, causing `socket.accept()` inside `asyncio.run()` to stall rather than fail fast. There was zero LLM network call, subprocess hang, or SQLite lock involved. Additionally, FastAPI/Starlette's `TestClient` requires `httpx`, which is intentionally excluded from Phase 3 lightweight dependencies.

**Verification Scope & Explicit Pending Status:**
- **Covered in Phase 3:** `test_cli_and_restricted_local_dev_fastapi_endpoints` resolves the registered `fastapi.routing.APIRoute` handler callables (`/health`, `/runs/benign`, `/runs/{session_id}`, `/traces/{session_id}`) synchronously and asserts exact Pydantic request/response schemas and `HTTPException(400/404)` handling.
- **Pending:** Full HTTP/ASGI server integration testing (TCP socket binding, Starlette ASGI middleware stack, HTTP status serialization, and `httpx`-backed `TestClient` end-to-end transport) is explicitly marked **Pending** until executed in an unsandboxed/dev-network environment with HTTP client test tooling installed.
