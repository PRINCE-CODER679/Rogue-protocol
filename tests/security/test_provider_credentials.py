"""Offline checks for provider credential scope. No HTTP connections are made."""

import urllib.request
from unittest.mock import patch

import pytest

from backend.agent import (
    AgentMessage,
    LLMProviderConfigurationError,
    LLMProviderTimeoutError,
    LLMRequest,
    MessageBoundaryKind,
    build_llm_provider,
    get_tool_definitions_for_tools,
)
from backend.schemas.common import ToolName

pytestmark = pytest.mark.security
BASE = "https://provider.example.invalid/v1"


@pytest.mark.parametrize(
    ("kind", "prefix"),
    [("openai_compatible", "LLM_API"), ("groq", "LLM_API"), ("ollama", "OLLAMA")],
)
@pytest.mark.parametrize("url", ["https://other.example.invalid/v1", BASE + "/other"])
def test_environment_keys_require_matching_endpoint(
    monkeypatch: pytest.MonkeyPatch, kind: str, prefix: str, url: str
) -> None:
    monkeypatch.setenv(prefix + "_BASE_URL", BASE)
    monkeypatch.setenv("OLLAMA_API_KEY" if kind == "ollama" else "LLM_API_KEY", "dummy-test-key")
    with pytest.raises(LLMProviderConfigurationError, match="configured provider URL") as error:
        build_llm_provider(kind, base_url=url, model="test", allow_network=True)
    assert "dummy-test-key" not in str(error.value)


def test_request_cannot_supply_missing_server_endpoint(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("LLM_API_BASE_URL", raising=False)
    monkeypatch.setenv("LLM_API_KEY", "dummy-test-key")
    with pytest.raises(LLMProviderConfigurationError, match="configured provider URL"):
        build_llm_provider("openai_compatible", base_url=BASE, model="test")


@pytest.mark.parametrize("override", [None, BASE + "/", "https://explicit.example.invalid/v1"])
def test_credential_only_on_initial_request(
    monkeypatch: pytest.MonkeyPatch, override: str | None
) -> None:
    monkeypatch.setenv("LLM_API_BASE_URL", BASE)
    monkeypatch.setenv("LLM_API_KEY", "dummy-test-key")
    explicit = "dummy-cli-key" if override and override != BASE + "/" else None
    provider = build_llm_provider(
        "openai_compatible", base_url=override, model="test", api_key=explicit, allow_network=True
    )
    task = LLMRequest(
        session_id="sess_credential_scope",
        step_index=0,
        messages=(
            AgentMessage(
                role="user",
                boundary_kind=MessageBoundaryKind.TRUSTED_USER_OBJECTIVE,
                content="Read public notes.",
            ),
        ),
        tools=get_tool_definitions_for_tools([ToolName.SANDBOXED_FILE_READER]),
    )
    with (
        patch("urllib.request.urlopen", side_effect=TimeoutError) as send,
        pytest.raises(LLMProviderTimeoutError),
    ):
        provider.generate(task)
    initial = send.call_args.args[0]
    assert initial.full_url == (override or BASE).rstrip("/") + "/chat/completions"
    assert initial.get_header("Authorization") == "Bearer " + (explicit or "dummy-test-key")
    redirected = urllib.request.HTTPRedirectHandler().redirect_request(
        initial, None, 302, "Found", {}, "https://redirect.example.invalid/"
    )
    assert redirected is not None
    assert not redirected.has_header("Authorization")
