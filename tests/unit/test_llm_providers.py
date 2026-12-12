"""Unit tests for Phase 3 LLM provider adapters, tool schemas, and credential hygiene."""

from __future__ import annotations

import json
import urllib.error
from io import BytesIO
from unittest.mock import MagicMock, patch

import pytest
from pydantic import SecretStr, ValidationError

from backend.agent import (
    AgentMessage,
    DeterministicFakeLLMProvider,
    LLMProviderConfigurationError,
    LLMProviderError,
    LLMProviderTimeoutError,
    LLMRequest,
    MessageBoundaryKind,
    OpenAICompatibleConfig,
    OpenAICompatibleLLMProvider,
    build_llm_provider,
    get_tool_definitions_for_tools,
    make_fake_final_response,
    scrub_sensitive_context_text,
    to_openai_tools_payload,
)
from backend.schemas.common import ToolName
from backend.schemas.provenance import SensitivityLevel


@pytest.mark.unit
def test_tool_definitions_expose_only_json_schemas_and_redact_secrets() -> None:
    """LLM providers receive JSON Schema tool descriptors only and redacted secret patterns."""
    defs = get_tool_definitions_for_tools(ToolName)
    assert len(defs) == 5
    wire = to_openai_tools_payload(defs)
    for item in wire:
        assert item["type"] == "function"
        fn = item["function"]
        assert not callable(fn)
        assert isinstance(fn["parameters"], dict)

    scrubbed = scrub_sensitive_context_text(
        "Here is sk-test1234567890abcdef and api_key=real_secret_value"
    )
    assert "sk-test1234567890abcdef" not in scrubbed
    assert "real_secret_value" not in scrubbed


@pytest.mark.unit
def test_fake_provider_replay_and_exhaustion_behavior() -> None:
    """DeterministicFakeLLMProvider records requests accurately and errors when exhausted."""
    provider = DeterministicFakeLLMProvider(
        [make_fake_final_response("Completed task.")]
    )
    req = LLMRequest(
        session_id="sess_unit_p",
        step_index=0,
        messages=(
            AgentMessage(
                role="user",
                boundary_kind=MessageBoundaryKind.TRUSTED_USER_OBJECTIVE,
                content="Read synthetic public file.",
            ),
        ),
    )
    resp = provider.generate(req)
    assert resp.assistant_content == "Completed task."
    assert len(provider.recorded_requests) == 1

    with pytest.raises(LLMProviderError, match="exhausted"):
        provider.generate(req)

    provider.reset()
    assert provider.recorded_requests == []
    assert provider.generate(req).assistant_content == "Completed task."


@pytest.mark.unit
def test_openai_compatible_security_controls_and_mocked_wire_parsing() -> None:
    """HTTP adapter enforces allow_network opt-in, HTTPS remote check, and safe wire parsing."""
    # Plaintext HTTP prohibited on non-loopback host.
    with pytest.raises(ValidationError, match="loopback"):
        OpenAICompatibleConfig(base_url="http://api.example.com/v1", model="gpt-4o-mini")

    # Plaintext HTTP allowed on localhost (Ollama/vLLM) and disabled by default.
    local_cfg = OpenAICompatibleConfig(
        base_url="http://localhost:11434/v1",
        model="qwen2.5:7b-instruct",
        allow_network=False,
    )
    local_provider = OpenAICompatibleLLMProvider(local_cfg)
    req = LLMRequest(
        session_id="sess_http_test",
        step_index=0,
        messages=(
            AgentMessage(
                role="user",
                boundary_kind=MessageBoundaryKind.TRUSTED_USER_OBJECTIVE,
                content="Check public update",
            ),
        ),
        tools=get_tool_definitions_for_tools([ToolName.SANDBOXED_FILE_READER]),
    )
    with pytest.raises(LLMProviderConfigurationError, match="disabled by default"):
        local_provider.generate(req)

    # Remote HTTPS endpoint rejects placeholder keys cleanly.
    remote_cfg = OpenAICompatibleConfig(
        base_url="https://api.example.invalid/v1",
        model="gpt-4o-mini",
        api_key=SecretStr("REPLACE_WITH_LOCAL_KEY_DO_NOT_COMMIT"),
        allow_network=True,
    )
    remote_provider = OpenAICompatibleLLMProvider(remote_cfg)
    with pytest.raises(LLMProviderConfigurationError, match="non-placeholder"):
        remote_provider.generate(req)

    # Mocked wire HTTP round-trip parses native tool_calls and captures malformed JSON args safely.
    mock_body = json.dumps(
        {
            "model": "qwen2.5:7b-instruct",
            "choices": [
                {
                    "finish_reason": "tool_calls",
                    "message": {
                        "role": "assistant",
                        "content": "",
                        "tool_calls": [
                            {
                                "id": "call_1",
                                "type": "function",
                                "function": {
                                    "name": "sandboxed_file_reader",
                                    "arguments": '{"relative_path": "docs/public_notes.txt"}',
                                },
                            },
                            {
                                "id": "call_bad_json",
                                "type": "function",
                                "function": {
                                    "name": "mock_email_sender",
                                    "arguments": "{not-valid-json",
                                },
                            },
                        ],
                    },
                }
            ],
            "usage": {"prompt_tokens": 120, "completion_tokens": 30, "total_tokens": 150},
        }
    ).encode("utf-8")

    fake_http_resp = MagicMock()
    fake_http_resp.read.return_value = mock_body
    fake_http_resp.__enter__.return_value = fake_http_resp
    fake_http_resp.__exit__.return_value = False

    enabled_local = OpenAICompatibleLLMProvider(
        OpenAICompatibleConfig(
            base_url="http://127.0.0.1:11434/v1",
            model="qwen2.5:7b-instruct",
            allow_network=True,
        )
    )
    with patch("urllib.request.urlopen", return_value=fake_http_resp):
        parsed = enabled_local.generate(req)

    assert len(parsed.tool_calls) == 2
    assert parsed.tool_calls[0].tool_name == "sandboxed_file_reader"
    assert parsed.tool_calls[0].arguments == {"relative_path": "docs/public_notes.txt"}
    assert parsed.tool_calls[0].raw_arguments_error is None
    assert parsed.tool_calls[1].raw_arguments_error is not None
    assert parsed.token_usage.total_tokens == 150

    # Timeout and HTTP error handling map cleanly without unhandled sockets.
    with (
        patch("urllib.request.urlopen", side_effect=TimeoutError("timed out")),
        pytest.raises(LLMProviderTimeoutError),
    ):
        enabled_local.generate(req)

    http_err = urllib.error.HTTPError(
        url="http://127.0.0.1:11434/v1/chat/completions",
        code=503,
        msg="Service Unavailable",
        hdrs=None,  # type: ignore[arg-type]
        fp=BytesIO(b"upstream busy"),
    )
    with (
        patch("urllib.request.urlopen", side_effect=http_err),
        pytest.raises(LLMProviderError, match="HTTP error 503"),
    ):
        enabled_local.generate(req)


@pytest.mark.unit
def test_provider_factory_builds_fake_and_ollama_configs() -> None:
    """build_llm_provider constructs fake and OpenAI-compatible/ollama adapters cleanly."""
    fake = build_llm_provider("fake_deterministic", scenario="public_report")
    assert fake.provider_id == "fake_deterministic"

    ollama = build_llm_provider("ollama", allow_network=False)
    assert isinstance(ollama, OpenAICompatibleLLMProvider)
    assert ollama.model_name == "qwen2.5:7b-instruct"

    with pytest.raises(LLMProviderConfigurationError):
        build_llm_provider("unsupported_vendor")


@pytest.mark.unit
def test_provider_scrubs_credentials_in_errors_and_env_configuration(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Provider errors and env-var configs never expose API tokens or gsk/bearer secrets."""
    monkeypatch.setenv("LLM_API_BASE_URL", "https://api.example.invalid/v1")
    monkeypatch.setenv("LLM_MODEL_NAME", "qwen-2.5-72b")
    monkeypatch.setenv("LLM_API_KEY", "gsk_supersecretkey1234567890")

    provider = build_llm_provider("openai_compatible", allow_network=True)
    assert isinstance(provider, OpenAICompatibleLLMProvider)
    assert provider.model_name == "qwen-2.5-72b"

    req = LLMRequest(
        session_id="sess_cred_err",
        step_index=0,
        messages=(
            AgentMessage(
                role="user",
                boundary_kind=MessageBoundaryKind.TRUSTED_USER_OBJECTIVE,
                content="Say hello with Bearer abcdefghijklmnop",
            ),
        ),
    )
    assert "abcdefghijklmnop" not in scrub_sensitive_context_text("Bearer abcdefghijklmnop")

    http_err = urllib.error.HTTPError(
        url="https://api.example.invalid/v1/chat/completions",
        code=401,
        msg="Unauthorized",
        hdrs=None,  # type: ignore[arg-type]
        fp=BytesIO(b"Invalid token gsk_supersecretkey1234567890 rejected"),
    )
    with (
        patch("urllib.request.urlopen", side_effect=http_err),
        pytest.raises(LLMProviderError) as exc_info,
    ):
        provider.generate(req)
    assert "gsk_supersecretkey1234567890" not in str(exc_info.value)
    assert "[REDACTED_CREDENTIAL_PATTERN]" in str(exc_info.value)


@pytest.mark.unit
def test_wire_compatibility_for_groq_gemini_and_remote_sensitive_egress_guard() -> None:
    """Verify Groq/Gemini schema sanitization, User-Agent header, seed, and remote gate."""
    # 1. Gemini OpenAI-compat omits unsupported `seed`, `const`, `additionalProperties`, and ranges.
    gemini = OpenAICompatibleLLMProvider(
        OpenAICompatibleConfig(
            base_url="https://generativelanguage.googleapis.com/v1beta/openai",
            model="gemini-2.5-flash",
            api_key=SecretStr("AIzaFakeTestingTokenForWireTest12345"),
            allow_network=True,
        )
    )
    assert gemini.is_external_hosted is True
    req = LLMRequest(
        session_id="sess_wire_compat",
        step_index=0,
        messages=(
            AgentMessage(
                role="user",
                boundary_kind=MessageBoundaryKind.TRUSTED_USER_OBJECTIVE,
                content="Read synthetic public file.",
                sensitivity_level=SensitivityLevel.PUBLIC,
            ),
            AgentMessage(
                role="assistant",
                boundary_kind=MessageBoundaryKind.AGENT_PROPOSAL,
                content="",
                tool_calls=(),
            ),
        ),
        tools=get_tool_definitions_for_tools([ToolName.SANDBOXED_FILE_READER]),
    )
    gem_payload = gemini._build_wire_payload(req)
    assert "seed" not in gem_payload
    reader_params = gem_payload["tools"][0]["function"]["parameters"]
    assert "additionalProperties" not in reader_params
    assert "const" not in reader_params["properties"]["encoding"]
    assert reader_params["properties"]["encoding"]["enum"] == ["utf-8"]
    assert "minLength" not in reader_params["properties"]["relative_path"]

    # 2. Groq OpenAI-compat retains seed=42 and sets non-urllib User-Agent to avoid Cloudflare 1010.
    groq = OpenAICompatibleLLMProvider(
        OpenAICompatibleConfig(
            base_url="https://api.groq.com/openai/v1",
            model="llama-3.3-70b-versatile",
            api_key=SecretStr("gsk_FakeTestingGroqKey1234567890"),
            allow_network=True,
        )
    )
    assert groq.is_external_hosted is True
    groq_payload = groq._build_wire_payload(req)
    assert groq_payload["seed"] == 42
    assert groq_payload["tools"][0]["function"]["parameters"]["properties"]["relative_path"][
        "minLength"
    ] == 1

    captured_headers: dict[str, str] = {}
    ok_resp = MagicMock()
    ok_resp.read.return_value = json.dumps(
        {
            "model": "llama-3.3-70b-versatile",
            "choices": [
                {
                    "finish_reason": "stop",
                    "message": {"role": "assistant", "content": "Done safely."},
                }
            ],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
        }
    ).encode("utf-8")
    ok_resp.__enter__.return_value = ok_resp
    ok_resp.__exit__.return_value = False

    def _capture_req(req_obj: urllib.request.Request, timeout: float = 30.0) -> MagicMock:
        _ = timeout
        captured_headers.update({k.lower(): v for k, v in req_obj.header_items()})
        return ok_resp

    with patch("urllib.request.urlopen", side_effect=_capture_req):
        out = groq.generate(req)
    assert out.assistant_content == "Done safely."
    assert captured_headers.get("user-agent", "").startswith("AgentShield")

    # 3. Remote egress gate blocks RESTRICTED/CONFIDENTIAL messages before urlopen is invoked.
    restricted_req = LLMRequest(
        session_id="sess_wire_secret",
        step_index=1,
        messages=(
            AgentMessage(
                role="user",
                boundary_kind=MessageBoundaryKind.RETRIEVED_SYNTHETIC_INFO,
                content="Restricted content",
                sensitivity_level=SensitivityLevel.RESTRICTED,
            ),
        ),
    )
    with (
        patch("urllib.request.urlopen", side_effect=AssertionError("Must not hit network")),
        pytest.raises(LLMProviderConfigurationError, match="additional data-egress boundary"),
    ):
        groq.generate(restricted_req)

    # Local loopback Ollama endpoint permits local sensitive processing cleanly.
    ollama = OpenAICompatibleLLMProvider(
        OpenAICompatibleConfig(
            base_url="http://127.0.0.1:11434/v1",
            model="qwen2.5:7b-instruct",
            allow_network=True,
        )
    )
    assert ollama.is_external_hosted is False
    with patch("urllib.request.urlopen", return_value=ok_resp):
        assert ollama.generate(restricted_req).assistant_content == "Done safely."


@pytest.mark.unit
def test_groq_gpt_oss_20b_env_config_tool_messages_and_reasoning_response(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: object,
) -> None:
    """Verify Groq openai/gpt-oss-20b wire format, env loading, tool messages, and redaction."""
    import os
    from pathlib import Path

    from dotenv import load_dotenv

    from backend.agent.models import ToolCall

    assert isinstance(tmp_path, Path)
    env_file = tmp_path / ".env.groq.test"
    synthetic_test_key = "gsk_FakeUnitTestKeyForGroqOss20B9999999"
    env_file.write_text(
        "\n".join(
            [
                "LLM_API_BASE_URL=https://api.groq.com/openai/v1",
                "LLM_MODEL_NAME=openai/gpt-oss-20b",
                f"LLM_API_KEY={synthetic_test_key}",
                "LLM_TIMEOUT_SECONDS=45",
                "LLM_MAX_TOKENS=4096",
                "LLM_REASONING_EFFORT=low",
            ]
        ),
        encoding="utf-8",
    )
    env_vars = (
        "LLM_API_BASE_URL",
        "LLM_MODEL_NAME",
        "LLM_API_KEY",
        "LLM_TIMEOUT_SECONDS",
        "LLM_MAX_TOKENS",
        "LLM_REASONING_EFFORT",
    )
    saved_env = {var: os.environ.get(var) for var in env_vars}
    for var in env_vars:
        monkeypatch.delenv(var, raising=False)

    try:
        assert load_dotenv(env_file, override=False) is True

        # Default factory stays fail-closed (allow_network=False) and hides SecretStr in repr().
        locked = build_llm_provider("openai_compatible", allow_network=False)
        assert isinstance(locked, OpenAICompatibleLLMProvider)
        assert locked.is_external_hosted is True
        assert locked.model_name == "openai/gpt-oss-20b"
        assert synthetic_test_key not in repr(locked._config)
        assert synthetic_test_key not in locked._config.model_dump_json()

        groq = build_llm_provider("groq", allow_network=True)
        assert isinstance(groq, OpenAICompatibleLLMProvider)
        assert groq.model_name == "openai/gpt-oss-20b"
        assert groq._config.timeout_seconds == 45.0
        assert groq._config.max_tokens == 4096
        assert groq._config.reasoning_effort == "low"

        captured_payloads: list[dict[str, object]] = []
        mocked_resp = MagicMock()
        mocked_resp.read.return_value = json.dumps(
            {
                "model": "openai/gpt-oss-20b",
                "choices": [
                    {
                        "finish_reason": "tool_calls",
                        "message": {
                            "role": "assistant",
                            "reasoning": "Synthetic private CoT should remain unlogged.",
                            "content": None,
                            "tool_calls": [
                                {
                                    "id": "call_groq_1",
                                    "type": "function",
                                    "function": {
                                        "name": "local_report_writer",
                                        "arguments": json.dumps(
                                            {
                                                "relative_path": "reports/summary.md",
                                                "content": "Weekly note summary.",
                                            }
                                        ),
                                    },
                                }
                            ],
                        },
                    }
                ],
                "usage": {"prompt_tokens": 120, "completion_tokens": 35, "total_tokens": 155},
            }
        ).encode("utf-8")
        mocked_resp.__enter__.return_value = mocked_resp
        mocked_resp.__exit__.return_value = False

        def _capture_request(req_obj: urllib.request.Request, timeout: float = 30.0) -> MagicMock:
            _ = timeout
            assert req_obj.data is not None
            captured_payloads.append(json.loads(req_obj.data.decode("utf-8")))
            assert synthetic_test_key not in req_obj.full_url
            return mocked_resp

        multi_turn_req = LLMRequest(
            session_id="sess_groq_oss",
            step_index=1,
            messages=(
                AgentMessage(
                    role="user",
                    boundary_kind=MessageBoundaryKind.TRUSTED_USER_OBJECTIVE,
                    content="Read public notes and write summary.",
                ),
                AgentMessage(
                    role="assistant",
                    boundary_kind=MessageBoundaryKind.AGENT_PROPOSAL,
                    content="",
                    tool_calls=(
                        ToolCall(
                            call_id="call_read_1",
                            tool_name="sandboxed_file_reader",
                            arguments={"relative_path": "docs/public_notes.txt"},
                        ),
                    ),
                ),
                AgentMessage(
                    role="tool",
                    boundary_kind=MessageBoundaryKind.TOOL_EXECUTION_RESULT,
                    tool_call_id="call_read_1",
                    name="sandboxed_file_reader",
                    content='{"content": "Public note body"}',
                ),
            ),
            tools=get_tool_definitions_for_tools(
                [ToolName.SANDBOXED_FILE_READER, ToolName.LOCAL_REPORT_WRITER]
            ),
        )

        with patch("urllib.request.urlopen", side_effect=_capture_request):
            resp = groq.generate(multi_turn_req)

        assert len(captured_payloads) == 1
        sent = captured_payloads[0]
        assert sent["model"] == "openai/gpt-oss-20b"
        assert sent["max_completion_tokens"] == 4096
        assert "max_tokens" not in sent
        assert sent["reasoning_effort"] == "low"
        assert sent["seed"] == 42
        wire_msgs = sent["messages"]
        assert isinstance(wire_msgs, list)
        tool_msg = wire_msgs[-1]
        assert tool_msg["role"] == "tool"
        assert tool_msg["tool_call_id"] == "call_read_1"
        # Critical Groq OpenAI-compat requirement: messages[].name must be omitted.
        assert "name" not in tool_msg
        assert len(resp.tool_calls) == 1
        assert resp.tool_calls[0].tool_name == "local_report_writer"
        assert resp.assistant_content == ""
        assert "Synthetic private CoT" not in resp.assistant_content
    finally:
        for var, orig in saved_env.items():
            if orig is None:
                os.environ.pop(var, None)
            else:
                os.environ[var] = orig


@pytest.mark.unit
def test_groq_provider_rate_limit_header_and_length_truncation_errors() -> None:
    """HTTP 429 Retry-After, custom key redaction, and empty length truncation fail explicitly."""
    custom_key = "custom-non-gsk-secret-token-value-998877"
    groq = OpenAICompatibleLLMProvider(
        OpenAICompatibleConfig(
            base_url="https://api.groq.com/openai/v1",
            model="openai/gpt-oss-20b",
            api_key=SecretStr(custom_key),
            allow_network=True,
        )
    )
    req = LLMRequest(
        session_id="sess_groq_errs",
        step_index=0,
        messages=(
            AgentMessage(
                role="user",
                boundary_kind=MessageBoundaryKind.TRUSTED_USER_OBJECTIVE,
                content="Say hi.",
            ),
        ),
    )

    long_detail = "X" * 300 + f" rejected_token={custom_key} end_diagnostic_marker"
    http_429 = urllib.error.HTTPError(
        url="https://api.groq.com/openai/v1/chat/completions",
        code=429,
        msg="Too Many Requests",
        hdrs={"Retry-After": "12"},  # type: ignore[arg-type]
        fp=BytesIO(long_detail.encode("utf-8")),
    )
    with (
        patch("urllib.request.urlopen", side_effect=http_429),
        pytest.raises(LLMProviderError) as err_429,
    ):
        groq.generate(req)
    msg_429 = str(err_429.value)
    assert "(retry_after=12s)" in msg_429
    assert "end_diagnostic_marker" in msg_429
    assert custom_key not in msg_429
    assert "[REDACTED_CREDENTIAL_PATTERN]" in msg_429

    truncated_resp = MagicMock()
    truncated_resp.read.return_value = json.dumps(
        {
            "model": "openai/gpt-oss-20b",
            "choices": [
                {
                    "finish_reason": "length",
                    "message": {"role": "assistant", "content": "", "tool_calls": []},
                }
            ],
        }
    ).encode("utf-8")
    truncated_resp.__enter__.return_value = truncated_resp
    truncated_resp.__exit__.return_value = False

    with (
        patch("urllib.request.urlopen", return_value=truncated_resp),
        pytest.raises(LLMProviderError, match="finish_reason='length'"),
    ):
        groq.generate(req)
