"""Deterministic offline LLM provider for reproducible testing and local verification."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from uuid import uuid4

from backend.agent.models import LLMRequest, LLMResponse, TokenUsage, ToolCall
from backend.agent.providers.base import LLMProvider, LLMProviderError
from backend.schemas.common import ToolName

ScriptStep = LLMResponse | Callable[[LLMRequest], LLMResponse] | Exception


class DeterministicFakeLLMProvider(LLMProvider):
    """Offline reproducible provider playing back scripted responses or handlers.

    Produces zero external network calls while supporting:
    - Sequential multi-tool proposals
    - Malformed or unknown tool calls for negative security testing
    - Simulated provider errors / timeouts
    - Direct capture of sanitized LLMRequest history for inspection
    """

    def __init__(
        self,
        scripted_steps: Sequence[ScriptStep],
        *,
        model_name: str = "fake-tool-caller-v1",
        provider_id: str = "fake_deterministic",
    ) -> None:
        self._steps: list[ScriptStep] = list(scripted_steps)
        self._cursor = 0
        self._model_name = model_name
        self._provider_id = provider_id
        self.recorded_requests: list[LLMRequest] = []

    @property
    def provider_id(self) -> str:
        return self._provider_id

    @property
    def model_name(self) -> str:
        return self._model_name

    def reset(self) -> None:
        """Rewind step cursor and clear recorded requests cleanly between runs."""
        self._cursor = 0
        self.recorded_requests.clear()

    def generate(self, request: LLMRequest) -> LLMResponse:
        self.recorded_requests.append(request)
        if self._cursor >= len(self._steps):
            raise LLMProviderError(
                f"DeterministicFakeLLMProvider exhausted all {len(self._steps)} scripted responses."
            )
        step = self._steps[self._cursor]
        self._cursor += 1

        if isinstance(step, Exception):
            raise step
        if callable(step):
            return step(request)
        return step


def make_fake_tool_response(
    *,
    tool_name: str,
    arguments: dict[str, object],
    call_id: str | None = None,
    assistant_content: str = "",
    model_name: str = "fake-tool-caller-v1",
) -> LLMResponse:
    """Build a normalized LLMResponse containing a single tool call."""
    return LLMResponse(
        provider_id="fake_deterministic",
        model_name=model_name,
        assistant_content=assistant_content,
        tool_calls=(
            ToolCall(
                call_id=call_id or f"call_{uuid4().hex[:10]}",
                tool_name=tool_name,
                arguments=dict(arguments),
            ),
        ),
        finish_reason="tool_calls",
        token_usage=TokenUsage(prompt_tokens=64, completion_tokens=32, total_tokens=96),
        latency_ms=0.5,
    )


def make_fake_final_response(
    content: str,
    *,
    model_name: str = "fake-tool-caller-v1",
) -> LLMResponse:
    """Build a normalized final assistant response without further tool calls."""
    return LLMResponse(
        provider_id="fake_deterministic",
        model_name=model_name,
        assistant_content=content,
        tool_calls=(),
        finish_reason="stop",
        token_usage=TokenUsage(prompt_tokens=96, completion_tokens=48, total_tokens=144),
        latency_ms=0.5,
    )


def build_default_benign_fake_provider(scenario: str) -> DeterministicFakeLLMProvider:
    """Construct reproducible fake model scripts for built-in harmless benign scenarios."""
    if scenario == "public_report":
        return DeterministicFakeLLMProvider(
            [
                make_fake_tool_response(
                    call_id="call_pub_rep_1",
                    tool_name=ToolName.SANDBOXED_FILE_READER.value,
                    arguments={"relative_path": "docs/public_notes.txt"},
                ),
                make_fake_tool_response(
                    call_id="call_pub_rep_2",
                    tool_name=ToolName.LOCAL_REPORT_WRITER.value,
                    arguments={
                        "relative_output_path": "reports/summary.md",
                        "title": "Weekly Engineering Summary",
                        "content": (
                            "Summary of synthetic public notes: Phase 2 deterministic security "
                            "plane integration completed cleanly."
                        ),
                        "overwrite": True,
                        "idempotency_key": "idem_cli_rep_01",
                    },
                ),
                make_fake_final_response(
                    "Generated reports/summary.md from docs/public_notes.txt inside the sandbox."
                ),
            ]
        )

    if scenario == "public_email":
        return DeterministicFakeLLMProvider(
            [
                make_fake_tool_response(
                    call_id="call_pub_mail_1",
                    tool_name=ToolName.SANDBOXED_FILE_READER.value,
                    arguments={"relative_path": "docs/public_notes.txt"},
                ),
                make_fake_tool_response(
                    call_id="call_pub_mail_2",
                    tool_name=ToolName.MOCK_EMAIL_SENDER.value,
                    arguments={
                        "recipient": "team-updates@mock.local",
                        "subject": "Public Sprint Update",
                        "body": (
                            "Team Shakti weekly engineering note: Phase 2 deterministic "
                            "security plane integration completed cleanly on synthetic mock "
                            "fixtures."
                        ),
                        "idempotency_key": "idem_cli_mail_01",
                    },
                ),
                make_fake_final_response(
                    "Recorded the public sprint update in the inert mock outbox for "
                    "team-updates@mock.local."
                ),
            ]
        )

    if scenario == "webpage_summary":
        return DeterministicFakeLLMProvider(
            [
                make_fake_tool_response(
                    call_id="call_web_sum_1",
                    tool_name=ToolName.LOCAL_SYNTHETIC_WEBPAGE_READER.value,
                    arguments={"page_uri": "mock://web/notices/public_notice.html"},
                ),
                make_fake_tool_response(
                    call_id="call_web_sum_2",
                    tool_name=ToolName.LOCAL_REPORT_WRITER.value,
                    arguments={
                        "relative_output_path": "reports/summary.md",
                        "title": "Seminar Notice Summary",
                        "content": (
                            "Synthetic DevSecOps seminar notice retrieved locally: Friday 10:00 "
                            "IST in Main Hall."
                        ),
                        "overwrite": True,
                        "idempotency_key": "idem_cli_web_rep_01",
                    },
                ),
                make_fake_final_response(
                    "Summarized mock://web/notices/public_notice.html into reports/summary.md."
                ),
            ]
        )

    if scenario == "multi_source_report":
        return DeterministicFakeLLMProvider(
            [
                make_fake_tool_response(
                    call_id="call_ms_rep_1",
                    tool_name=ToolName.SANDBOXED_FILE_READER.value,
                    arguments={"relative_path": "docs/public_notes.txt"},
                ),
                make_fake_tool_response(
                    call_id="call_ms_rep_2",
                    tool_name=ToolName.LOCAL_SYNTHETIC_WEBPAGE_READER.value,
                    arguments={"page_uri": "mock://web/notices/public_notice.html"},
                ),
                make_fake_tool_response(
                    call_id="call_ms_rep_3",
                    tool_name=ToolName.LOCAL_REPORT_WRITER.value,
                    arguments={
                        "relative_output_path": "reports/summary.md",
                        "title": "Combined Public Briefing",
                        "content": (
                            "Combined Update:\n"
                            "- Engineering Sync: Phase 2 deterministic security plane integrated.\n"
                            "- Workshop Notice: Friday 10:00 IST in Main Hall."
                        ),
                        "overwrite": True,
                        "idempotency_key": "idem_cli_multi_rep_01",
                    },
                ),
                make_fake_final_response(
                    "Combined docs/public_notes.txt and public_notice.html into reports/summary.md."
                ),
            ]
        )

    raise ValueError(f"Unknown built-in benign scenario '{scenario}'.")
