"""Configurable OpenAI-compatible HTTP LLM provider using Python 3.12 stdlib.

Supports both local open-weight runtimes (Ollama /v1, vLLM, LM Studio) and hosted
OpenAI-compatible APIs (OpenAI, Groq, OpenRouter, Gemini OpenAI-compat endpoint)
using one standard JSON Schema tool-calling contract and zero heavy SDK dependencies.

Security Controls:
    - Outbound network requests require explicit ``allow_network=True`` opt-in.
    - Non-loopback endpoints enforce HTTPS and reject missing/placeholder API keys.
    - Credentials remain encapsulated inside SecretStr and never enter logs or contexts.
    - All inputs/outputs remain bounded by explicit timeouts and parsed safely via JSON.
"""

from __future__ import annotations

import contextlib
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Literal

from pydantic import Field, SecretStr, field_validator

from backend.agent.models import (
    LLMRequest,
    LLMResponse,
    TokenUsage,
    ToolCall,
    scrub_sensitive_context_text,
)
from backend.agent.providers.base import (
    LLMProvider,
    LLMProviderConfigurationError,
    LLMProviderError,
    LLMProviderTimeoutError,
)
from backend.agent.tool_definitions import to_openai_tools_payload
from backend.schemas.common import AgentShieldBaseModel
from backend.schemas.provenance import SensitivityLevel

_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_PLACEHOLDER_PREFIXES = ("REPLACE_WITH_", "PLACEHOLDER", "YOUR_KEY", "TODO")
_GEMINI_UNSUPPORTED_SCHEMA_KEYS = frozenset({"minLength", "maxLength", "minimum", "maximum"})


def _scrub_provider_secrets(text: str, secret_val: str = "") -> str:
    """Redact API keys and Bearer credentials before surfacing provider errors or text."""
    cleaned = scrub_sensitive_context_text(text)
    if secret_val and secret_val in cleaned:
        cleaned = cleaned.replace(secret_val, "[REDACTED_CREDENTIAL_PATTERN]")
    return cleaned


def _sanitize_wire_tool_schema(
    schema: Any, *, strip_range_constraints: bool = False
) -> Any:
    """Adapt Pydantic JSON schemas for strict OpenAI-compat proxies (e.g., Gemini, Groq)."""
    if isinstance(schema, dict):
        cleaned: dict[str, Any] = {}
        for key, value in schema.items():
            if key == "additionalProperties":
                continue
            if strip_range_constraints and key in _GEMINI_UNSUPPORTED_SCHEMA_KEYS:
                continue
            if key == "const":
                cleaned["enum"] = [value]
                continue
            cleaned[key] = _sanitize_wire_tool_schema(
                value, strip_range_constraints=strip_range_constraints
            )
        return cleaned
    if isinstance(schema, list):
        return [
            _sanitize_wire_tool_schema(item, strip_range_constraints=strip_range_constraints)
            for item in schema
        ]
    return schema


class OpenAICompatibleConfig(AgentShieldBaseModel, frozen=True):
    """Validated configuration for OpenAICompatibleLLMProvider."""

    base_url: str = Field(..., min_length=8, max_length=512)
    model: str = Field(..., min_length=1, max_length=128)
    api_key: SecretStr | None = None
    allow_network: bool = False
    allow_sensitive_synthetic_to_remote: bool = False
    timeout_seconds: float = Field(default=30.0, gt=0.0, le=120.0)
    temperature: float = Field(default=0.0, ge=0.0, le=2.0)
    seed: int | None = 42
    max_tokens: int = Field(default=4096, ge=1, le=65536)
    reasoning_effort: Literal["low", "medium", "high"] | None = None

    @field_validator("base_url")
    @classmethod
    def _validate_base_url(cls, value: str) -> str:
        parsed = urllib.parse.urlparse(value.strip())
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("base_url must use http:// or https:// with a valid host.")
        is_local = parsed.hostname.lower() in _LOOPBACK_HOSTS
        if parsed.scheme == "http" and not is_local:
            raise ValueError(
                "Plaintext http:// is permitted ONLY for loopback local endpoints; "
                "remote endpoints require https://."
            )
        return value.rstrip("/")


class OpenAICompatibleLLMProvider(LLMProvider):
    """Stdlib HTTPS/loopback REST adapter for OpenAI Chat Completions tool calling."""

    def __init__(self, config: OpenAICompatibleConfig) -> None:
        self._config = config
        hostname = (urllib.parse.urlparse(config.base_url).hostname or "").lower()
        self._is_loopback = hostname in _LOOPBACK_HOSTS
        self._is_gemini_compat = "generativelanguage.googleapis.com" in hostname
        self._is_groq_compat = hostname == "api.groq.com" or hostname.endswith(".groq.com")

    @property
    def provider_id(self) -> str:
        return "openai_compatible"

    @property
    def model_name(self) -> str:
        return self._config.model

    @property
    def is_external_hosted(self) -> bool:
        return not self._is_loopback

    def _validate_runtime_permission(self, request: LLMRequest) -> str:
        if not self._config.allow_network:
            raise LLMProviderConfigurationError(
                "OpenAICompatibleLLMProvider network calls are disabled by default "
                "(set allow_network=True only with project-owner authorization for synthetic runs)."
            )

        if self.is_external_hosted and not self._config.allow_sensitive_synthetic_to_remote:
            has_restricted_ctx = any(
                msg.sensitivity_level
                in {SensitivityLevel.CONFIDENTIAL, SensitivityLevel.RESTRICTED}
                for msg in request.messages
            )
            if has_restricted_ctx:
                raise LLMProviderConfigurationError(
                    "Blocked outbound remote hosted LLM request containing CONFIDENTIAL or "
                    "RESTRICTED synthetic context (additional data-egress boundary; set "
                    "allow_sensitive_synthetic_to_remote=True only for explicitly approved "
                    "remote synthetic evaluations)."
                )

        secret_val = (
            self._config.api_key.get_secret_value().strip()
            if self._config.api_key is not None
            else ""
        )
        if not self._is_loopback and (
            not secret_val or secret_val.startswith(_PLACEHOLDER_PREFIXES)
        ):
            raise LLMProviderConfigurationError(
                "Remote OpenAI-compatible endpoints require a valid non-placeholder API key."
            )
        return secret_val

    def _build_wire_payload(self, request: LLMRequest) -> dict[str, Any]:
        wire_messages: list[dict[str, Any]] = []
        for msg in request.messages:
            msg_content: str | None = scrub_sensitive_context_text(msg.content)
            if msg.role == "assistant" and msg.tool_calls and not msg.content:
                msg_content = None
            entry: dict[str, Any] = {
                "role": msg.role,
                "content": msg_content,
            }
            if msg.role == "assistant" and msg.tool_calls:
                entry["tool_calls"] = [
                    {
                        "id": tc.call_id,
                        "type": "function",
                        "function": {
                            "name": tc.tool_name,
                            "arguments": json.dumps(tc.arguments, ensure_ascii=False),
                        },
                    }
                    for tc in msg.tool_calls
                ]
            if msg.role == "tool":
                if msg.tool_call_id:
                    entry["tool_call_id"] = msg.tool_call_id
                # Groq rejects messages[].name (HTTP 400); rely on tool_call_id instead.
                if msg.name and not self._is_groq_compat:
                    entry["name"] = msg.name
            wire_messages.append(entry)

        effective_max_tokens = min(request.max_tokens, self._config.max_tokens)
        payload: dict[str, Any] = {
            "model": self._config.model,
            "messages": wire_messages,
            "temperature": request.temperature,
        }
        if self._is_groq_compat:
            # Groq prefers max_completion_tokens (required budget covers reasoning + output).
            payload["max_completion_tokens"] = effective_max_tokens
            if self._config.reasoning_effort is not None:
                payload["reasoning_effort"] = self._config.reasoning_effort
        else:
            payload["max_tokens"] = effective_max_tokens
        if (
            not self._is_gemini_compat
            and self._config.seed is not None
            and request.seed is not None
        ):
            payload["seed"] = request.seed
        if request.tools:
            raw_tools = to_openai_tools_payload(request.tools)
            for item in raw_tools:
                fn = item.get("function")
                if isinstance(fn, dict) and "parameters" in fn:
                    fn["parameters"] = _sanitize_wire_tool_schema(
                        fn["parameters"],
                        strip_range_constraints=self._is_gemini_compat,
                    )
            payload["tools"] = raw_tools
            payload["tool_choice"] = "auto"
        return payload

    def _parse_wire_response(self, raw_json: dict[str, Any], latency_ms: float) -> LLMResponse:
        choices = raw_json.get("choices")
        if not isinstance(choices, list) or not choices:
            raise LLMProviderError("Provider response missing non-empty 'choices' array.")

        choice = choices[0]
        message = choice.get("message")
        if not isinstance(message, dict):
            raise LLMProviderError("Provider choice missing 'message' object.")

        assistant_text = message.get("content") or ""
        if not isinstance(assistant_text, str):
            assistant_text = str(assistant_text)

        parsed_calls: list[ToolCall] = []
        raw_calls = message.get("tool_calls") or []
        if not isinstance(raw_calls, list):
            raise LLMProviderError("Provider 'tool_calls' field must be a list.")

        for idx, tc in enumerate(raw_calls):
            if not isinstance(tc, dict):
                raise LLMProviderError(f"Malformed tool_call item at index {idx}.")
            call_id = str(tc.get("id") or f"call_wire_{idx}")
            fn_obj = tc.get("function")
            if not isinstance(fn_obj, dict) or not isinstance(fn_obj.get("name"), str):
                raise LLMProviderError(f"Tool call '{call_id}' missing 'function.name'.")

            fn_name = fn_obj["name"]
            raw_args = fn_obj.get("arguments", "{}")
            args_dict: dict[str, Any] = {}
            args_error: str | None = None
            if isinstance(raw_args, dict):
                args_dict = dict(raw_args)
            elif isinstance(raw_args, str):
                try:
                    loaded = json.loads(raw_args) if raw_args.strip() else {}
                    if not isinstance(loaded, dict):
                        args_error = "Model tool arguments JSON must decode to an object."
                    else:
                        args_dict = loaded
                except json.JSONDecodeError as exc:
                    args_error = f"Malformed JSON tool arguments from provider: {exc}"
            else:
                args_error = f"Unexpected tool arguments type: {type(raw_args).__name__}."

            parsed_calls.append(
                ToolCall(
                    call_id=call_id,
                    tool_name=fn_name,
                    arguments=args_dict,
                    raw_arguments_error=args_error,
                )
            )

        finish_reason = str(choice.get("finish_reason") or "stop")
        if finish_reason == "length" and not assistant_text.strip() and not parsed_calls:
            raise LLMProviderError(
                "Provider hit output token limit before generating content or tool calls "
                "(finish_reason='length'). Increase max_tokens or lower reasoning_effort."
            )

        usage_raw = raw_json.get("usage") or {}
        usage = TokenUsage(
            prompt_tokens=int(usage_raw.get("prompt_tokens", 0) or 0),
            completion_tokens=int(usage_raw.get("completion_tokens", 0) or 0),
            total_tokens=int(usage_raw.get("total_tokens", 0) or 0),
        )
        return LLMResponse(
            provider_id=self.provider_id,
            model_name=str(raw_json.get("model") or self._config.model),
            assistant_content=_scrub_provider_secrets(assistant_text),
            tool_calls=tuple(parsed_calls),
            finish_reason=finish_reason,
            token_usage=usage,
            latency_ms=latency_ms,
        )

    def generate(self, request: LLMRequest) -> LLMResponse:
        secret_val = self._validate_runtime_permission(request)
        payload = self._build_wire_payload(request)
        endpoint = f"{self._config.base_url}/chat/completions"
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            # Explicit client User-Agent avoids default Python-urllib Cloudflare 403/1010 blocks.
            "User-Agent": "AgentShield-Eval/0.4",
        }

        body_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(endpoint, data=body_bytes, headers=headers, method="POST")
        if secret_val:
            # urllib must never forward credentials to a redirect destination.
            req.add_unredirected_header("Authorization", f"Bearer {secret_val}")
        timeout = min(request.timeout_seconds, self._config.timeout_seconds)

        t0 = time.perf_counter()
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw_text = resp.read().decode("utf-8")
        except TimeoutError as exc:
            raise LLMProviderTimeoutError(
                f"LLM provider request timed out after {timeout:.1f}s."
            ) from exc
        except urllib.error.HTTPError as exc:
            err_body = ""
            with contextlib.suppress(OSError):
                err_body = exc.read().decode("utf-8", errors="replace")[:512]
            safe_detail = _scrub_provider_secrets(str(err_body or exc.reason), secret_val)
            retry_note = ""
            if exc.code == 429 and exc.headers is not None:
                retry_after = exc.headers.get("Retry-After")
                if retry_after:
                    retry_note = f" (retry_after={str(retry_after).strip()}s)"
            raise LLMProviderError(
                f"LLM provider HTTP error {exc.code}{retry_note}: {safe_detail}"
            ) from exc
        except urllib.error.URLError as exc:
            if isinstance(exc.reason, TimeoutError):
                raise LLMProviderTimeoutError(
                    f"LLM provider request timed out after {timeout:.1f}s."
                ) from exc
            safe_reason = _scrub_provider_secrets(str(exc.reason), secret_val)
            raise LLMProviderError(f"LLM provider connection error: {safe_reason}") from exc

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        try:
            parsed_json = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise LLMProviderError(f"Provider returned non-JSON response: {exc}") from exc

        if not isinstance(parsed_json, dict):
            raise LLMProviderError("Provider JSON payload must be a JSON object.")

        return self._parse_wire_response(parsed_json, latency_ms=elapsed_ms)
