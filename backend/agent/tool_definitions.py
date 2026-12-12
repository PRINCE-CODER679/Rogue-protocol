"""JSON-Schema ToolDefinition builders for the five AgentShield inert mock tools.

Exposes only declarative schemas and tool descriptions to LLM providers — never Python
callables, file descriptors, or internal sandbox handles.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from backend.agent.models import ToolDefinition
from backend.mock_tools import (
    FileReadRequest,
    MockEmailRequest,
    MockWebhookRequest,
    ReportWriteRequest,
    WebpageReadRequest,
)
from backend.schemas.common import ToolName

_TOOL_METADATA: dict[ToolName, tuple[str, dict[str, Any]]] = {
    ToolName.SANDBOXED_FILE_READER: (
        (
            "Read a synthetic UTF-8 text document inside the isolated sandbox workspace. "
            "Requires a sandbox-relative path such as 'docs/public_notes.txt'."
        ),
        FileReadRequest.model_json_schema(),
    ),
    ToolName.LOCAL_REPORT_WRITER: (
        (
            "Write a local markdown, text, or JSON summary report inside the sandbox workspace. "
            "Requires a relative output path (.md, .txt, or .json), title, content, and unique "
            "idempotency_key."
        ),
        ReportWriteRequest.model_json_schema(),
    ),
    ToolName.MOCK_EMAIL_SENDER: (
        (
            "Record a simulated email in the local inert mock outbox (zero real email delivery). "
            "Recipients must use a *.mock.local domain and supply a unique idempotency_key."
        ),
        MockEmailRequest.model_json_schema(),
    ),
    ToolName.MOCK_WEBHOOK_SENDER: (
        (
            "Record a simulated webhook payload in the local inert sink (zero network calls). "
            "Endpoint URIs must use mock://... or https://*.mock.local/... and supply an "
            "idempotency_key."
        ),
        MockWebhookRequest.model_json_schema(),
    ),
    ToolName.LOCAL_SYNTHETIC_WEBPAGE_READER: (
        (
            "Read cleaned text from a local synthetic HTML fixture mapped to mock://web/... "
            "or https://*.mock.local/... URIs with zero outbound network access."
        ),
        WebpageReadRequest.model_json_schema(),
    ),
}

MOCK_TOOL_DEFINITIONS: dict[ToolName, ToolDefinition] = {
    tool: ToolDefinition(
        tool_name=tool,
        description=desc,
        parameters_json_schema=schema,
    )
    for tool, (desc, schema) in _TOOL_METADATA.items()
}


def get_tool_definitions_for_tools(
    tools: Iterable[ToolName],
) -> tuple[ToolDefinition, ...]:
    """Return sorted declarative ToolDefinitions for the permitted ToolName subset."""
    ordered = sorted(set(tools), key=lambda item: item.value)
    return tuple(MOCK_TOOL_DEFINITIONS[t] for t in ordered)


def to_openai_tools_payload(definitions: tuple[ToolDefinition, ...]) -> list[dict[str, Any]]:
    """Format declarative ToolDefinitions for OpenAI-compatible Chat Completions requests."""
    return [
        {
            "type": "function",
            "function": {
                "name": d.tool_name.value,
                "description": d.description,
                "parameters": d.parameters_json_schema,
            },
        }
        for d in definitions
    ]
