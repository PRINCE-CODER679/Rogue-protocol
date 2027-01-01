"""Configurable LLM provider adapter exports and factory."""

from __future__ import annotations

import os
from collections.abc import Sequence

from pydantic import SecretStr

from backend.agent.providers.base import (
    LLMProvider,
    LLMProviderConfigurationError,
    LLMProviderError,
    LLMProviderTimeoutError,
)
from backend.agent.providers.fake_provider import (
    DeterministicFakeLLMProvider,
    ScriptStep,
    build_default_benign_fake_provider,
    make_fake_final_response,
    make_fake_tool_response,
)
from backend.agent.providers.openai_compat_provider import (
    OpenAICompatibleConfig,
    OpenAICompatibleLLMProvider,
)


def build_llm_provider(
    provider_kind: str = "fake_deterministic",
    *,
    scenario: str = "public_report",
    scripted_steps: Sequence[ScriptStep] | None = None,
    base_url: str | None = None,
    model: str | None = None,
    api_key: str | None = None,
    allow_network: bool = False,
    allow_sensitive_synthetic_to_remote: bool = False,
) -> LLMProvider:
    """Create a configured LLMProvider adapter from explicit CLI/config inputs."""
    kind = provider_kind.strip().lower()
    if kind in {"fake", "fake_deterministic"}:
        if scripted_steps is not None:
            return DeterministicFakeLLMProvider(scripted_steps)
        return build_default_benign_fake_provider(scenario)

    if kind in {"openai_compatible", "openai", "groq", "ollama"}:
        if kind == "ollama":
            configured_url = os.environ.get("OLLAMA_BASE_URL") or "http://localhost:11434/v1"
            resolved_model = model or os.environ.get("OLLAMA_MODEL_NAME") or "qwen2.5:7b-instruct"
            key_name = "OLLAMA_API_KEY"
        else:
            configured_url = os.environ.get("LLM_API_BASE_URL") or (
                "https://api.groq.com/openai/v1" if kind == "groq" else ""
            )
            resolved_model = model or os.environ.get("LLM_MODEL_NAME") or ""
            key_name = "LLM_API_KEY"

        resolved_url = base_url or configured_url
        raw_key = api_key
        if raw_key is None:
            raw_key = os.environ.get(key_name)
            # Environment credentials belong to the configured endpoint, including its path.
            if raw_key and resolved_url.rstrip("/") != configured_url.rstrip("/"):
                raise LLMProviderConfigurationError(
                    "Server credentials require the configured provider URL."
                )
        if not resolved_url or not resolved_model:
            raise LLMProviderConfigurationError(
                "openai_compatible / groq / ollama provider requires both base_url and model."
            )
        raw_timeout = os.environ.get("LLM_TIMEOUT_SECONDS", "").strip()
        raw_max_tokens = os.environ.get("LLM_MAX_TOKENS", "").strip()
        raw_effort = os.environ.get("LLM_REASONING_EFFORT", "").strip().lower() or None
        try:
            timeout_val = float(raw_timeout) if raw_timeout else 30.0
            max_tokens_val = int(raw_max_tokens) if raw_max_tokens else 4096
            cfg = OpenAICompatibleConfig(
                base_url=resolved_url,
                model=resolved_model,
                api_key=SecretStr(raw_key) if raw_key else None,
                allow_network=allow_network,
                allow_sensitive_synthetic_to_remote=allow_sensitive_synthetic_to_remote,
                timeout_seconds=timeout_val,
                max_tokens=max_tokens_val,
                reasoning_effort=raw_effort,  # type: ignore[arg-type]
            )
        except Exception as exc:
            raise LLMProviderConfigurationError(
                f"Invalid OpenAI-compatible provider configuration: {exc}"
            ) from exc
        return OpenAICompatibleLLMProvider(cfg)

    raise LLMProviderConfigurationError(f"Unsupported LLM provider kind '{provider_kind}'.")


__all__ = [
    "DeterministicFakeLLMProvider",
    "LLMProvider",
    "LLMProviderConfigurationError",
    "LLMProviderError",
    "LLMProviderTimeoutError",
    "OpenAICompatibleConfig",
    "OpenAICompatibleLLMProvider",
    "ScriptStep",
    "build_default_benign_fake_provider",
    "build_llm_provider",
    "make_fake_final_response",
    "make_fake_tool_response",
]
