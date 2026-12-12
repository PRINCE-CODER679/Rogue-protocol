# AgentShield LLM Provider Selection & Adapter Strategy

**Phase:** Phase 3 — Multi-Tool LLM Agent Integration  
**Competition Track:** Incursion 2027 — Rogue Protocol — Problem Statement RP-2  
**Audit Date:** 2026-12-11

---

## 1. Environment & Credential Audit

Before selecting or implementing a provider adapter, the local workspace was verified:
- **Python Runtime:** CPython `3.12.14` (`.venv`).
- **Installed LLM SDKs:** None (`openai`, `anthropic`, `google`, `httpx`, `requests`, and `ollama` are all absent from `.venv`).
- **Local Model Runtime:** `ollama` executable is **not** installed on `PATH` (`OLLAMA_FOUND=False`).
- **Credentials & `.env`:** No `.env` file is present (`DOTENV_PRESENT=False`), and zero provider environment variables (`OPENAI_API_KEY`, `GEMINI_API_KEY`, `GOOGLE_API_KEY`, `ANTHROPIC_API_KEY`, `OLLAMA_HOST`) are set.

Accordingly, per project constraints:
- Automated verification in Phase 3 runs strictly offline via `DeterministicFakeLLMProvider`.
- Zero model weights are downloaded and zero live hosted API calls or synthetic external transmissions occur without explicit project-owner configuration and approval.

---

## 2. Candidate Provider Comparison

All candidates were evaluated specifically for **JSON Schema tool-calling compatibility**, **deterministic reproducibility**, **cost/access feasibility**, **data privacy with synthetic inputs**, and **Python 3.12 compatibility without heavy SDK lock-in**:

| Candidate Family | Tool-Calling Reliability | Structured JSON Support | Deployment / API Needs | License | Cost | Typical Latency | Reproducibility | Python 3.12 Compat |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **OpenAI-Compatible Chat Completions (`OpenAICompatibleLLMProvider` via stdlib `urllib`)** | High across GPT-4o/4o-mini, Qwen 2.5, Llama 3.1, Gemini compat endpoints | Native `tools: [{type: "function", function: {parameters: JSONSchema}}]` + `tool_choice: "auto"` | Single HTTPS endpoint (remote) or HTTP `localhost`/`127.0.0.1` (Ollama/vLLM) | Provider-specific (or Apache-2.0 local weights via Ollama/vLLM) | Free local via Ollama/vLLM; token billing on hosted tiers | ~0.5–3s (hosted/GPU); slow on CPU-only local 7B+ | Good (`temperature=0.0`, optional `seed`) | 100% native via Python 3.12 stdlib (`json`, `urllib.request`) |
| **Local Open-Weight Models via Ollama (`/v1/chat/completions`)** *(e.g. `qwen2.5:7b-instruct`, `llama3.1:8b`)* | Medium-High (`qwen2.5` & `llama3.1` support native function calling) | Native JSON tool calls via OpenAI-compat endpoint | Local Ollama daemon + local GGUF weights (~4.7–8 GB) | Apache-2.0 (`Qwen 2.5`), Llama 3.1 Community | Zero API cost | High variance on CPU; fast on GPU | High locally if model digest & seed pinned | Clean via `OpenAICompatibleLLMProvider` |
| **OpenAI Hosted Models** *(e.g. `gpt-4o-mini`, `gpt-4o`)* | Very High (widely benchmarked in AgentDojo & Task Shield) | Native tool calling + `strict` JSON Schema mode | Paid API key (`LLM_API_KEY`) + HTTPS access | Proprietary SaaS | Paid per 1M tokens | Low (~0.5–2.5s) | Moderate-High (`seed`, `system_fingerprint`, though snapshots update) | Clean via OpenAI-compat REST or `openai` SDK |
| **Google Gemini API** *(e.g. `gemini-2.5-flash`)* | High (supports function calling) | OpenAI-compatible endpoint + native Gemini schema | Google AI API key (`GEMINI_API_KEY`) + HTTPS | Proprietary SaaS | Free rate-limited tier / paid billing | Low-Medium | Moderate (`temperature=0.0`, no guaranteed cross-day snapshot stability on free alias) | Clean via OpenAI-compat endpoint or `google-genai` |
| **Anthropic Claude Messages API** *(e.g. `claude-3.5-haiku` / `sonnet`)* | Very High | Native `tool_use` / `input_schema` wire format (differs from OpenAI wire format) | Paid Anthropic API key + HTTPS | Proprietary SaaS | Paid per token | Low-Medium | Moderate (`temperature=0.0`, no `seed`) | Requires Anthropic adapter (different JSON schema) |
| **`DeterministicFakeLLMProvider` (Offline Test Adapter)** | 100% deterministic scripted behavior | Native `LLMResponse` & `ToolCall` models matching identical schema | Zero external binary, key, or network socket | Project internal (MIT/hackathon) | Zero | < 1 ms | 100% bitwise deterministic | 100% native Python 3.12 |

---

## 3. Architectural Decision: Why Stdlib `OpenAICompatibleLLMProvider` + `DeterministicFakeLLMProvider`

We select an **abstract `LLMProvider` interface paired with two concrete built-in adapters**:

1. **`OpenAICompatibleLLMProvider`** (`provider_name="openai_compatible"`):
   - Uses only Python 3.12 standard library networking (`urllib.request`) over the de facto standard OpenAI Chat Completions JSON tool-calling protocol.
   - **Zero lock-in and zero heavy dependency churn:** One configurable URL (`base_url`) switches seamlessly between local open-weight servers (`http://localhost:11434/v1` Ollama, vLLM, LM Studio, llama.cpp server) and hosted OpenAI-compatible APIs (OpenAI, Groq, OpenRouter, Gemini OpenAI-compat) **without changing the agent runtime, security gateway, policies, or mock tools**.
   - **Explicit Security Controls Built Into the Adapter:**
     - **Explicit Activation Opt-In:** Refuses outbound calls by default unless `allow_network=True` is explicitly configured by the operator.
     - **Scheme Restriction:** Allows plaintext `http://` **only** on loopback hosts (`127.0.0.1`, `localhost`, `::1`); requires `https://` for any non-local endpoint.
     - **Credential Hygiene:** API keys stay in private runtime adapter config (`_api_key` or `SecretStr` / masked repr), are never serialized into `AgentSession`, `LLMRequest` logs, `ForensicEvent`, or model context messages, and are rejected if placeholder strings (`REPLACE_WITH_*`) are left unset on remote endpoints.
     - **Bounded Timeouts:** Every network request enforces strict `timeout_seconds` cleanly surfacing `LLMProviderTimeoutError` / `LLMProviderError`.
2. **`DeterministicFakeLLMProvider`** (`provider_name="fake_deterministic"`):
   - Supports scripted `LLMResponse` sequences, dynamic callback functions, and timeout/error injection so the entire bounded agent runtime, multi-step workflows, Config A vs Config C-core isolation, and budget termination are tested reproducibly with zero external dependencies.

---

## 4. Reproducibility & Competition Safety Rules

- **Strict Synthetic-Only Policy:** Even when configured against a hosted endpoint in later phases, ONLY synthetic non-private inputs approved by Team Shakti / competition organizers may be sent. Real secrets, host paths, or private personal data must never enter `LLMRequest.messages`.
- **Same Wire Schema Guarantee:** Both `DeterministicFakeLLMProvider` and `OpenAICompatibleLLMProvider` accept the exact same `LLMRequest(messages, tools, max_tokens, temperature, ...)` contract and return normalized `LLMResponse(message, tool_calls, usage, finish_reason, latency_ms)`.
- **Independent Security Enforcement:** As proved by `ZeroTrustExecutionGateway` and `YamlPolicyEngine`, model provider swaps affect reasoning quality and clean utility only—never deterministic policy sovereignty, taint propagation, or sandbox containment.
