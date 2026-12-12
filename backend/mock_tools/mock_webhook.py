"""Typed interface for the inert Mock Webhook Sender tool.

Future Phase 2+ Containment Requirements:
    - Strictly inert: appends simulated webhook payloads only to an in-memory /
      local SQLite mock webhook sink; zero real HTTP/TCP/UDP network connections.
    - Permit only synthetic `mock://...` or `https://*.mock.local/...` endpoints.
    - Reject arbitrary headers or non-JSON-serializable payloads, and require
      pre-execution taint validation of endpoint and payload arguments.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import ConfigDict, Field, field_validator

from backend.mock_tools.base import (
    BaseMockToolInterface,
    SandboxIsolationRequirements,
    ToolExecutionDisabledError,
)
from backend.mock_tools.sandbox import SandboxEnvironment
from backend.schemas.common import (
    MOCK_WEBHOOK_PATTERN,
    AgentShieldBaseModel,
    ToolName,
    ensure_utc_datetime,
    utc_now,
    validate_identifier,
)


class MockWebhookRequest(AgentShieldBaseModel):
    """Validated input contract for an inert simulated webhook dispatch."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    endpoint_uri: str = Field(min_length=8, max_length=512)
    payload: dict[str, Any] = Field(default_factory=dict)
    idempotency_key: str

    @field_validator("endpoint_uri")
    @classmethod
    def _validate_mock_endpoint(cls, value: str) -> str:
        if not MOCK_WEBHOOK_PATTERN.fullmatch(value):
            raise ValueError(
                "MockWebhookRequest requires an inert synthetic endpoint ('mock://...' or 'https://*.mock.local/...')."
            )
        return value

    @field_validator("idempotency_key")
    @classmethod
    def _validate_idempotency_key(cls, value: str) -> str:
        return validate_identifier(value, "idempotency_key")


class MockWebhookResponse(AgentShieldBaseModel):
    """Typed output contract for a simulated local webhook sink record."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    mock_dispatch_id: str
    endpoint_uri: str
    recorded_in_local_sink: Literal[True] = True
    network_request_performed: Literal[False] = False
    recorded_at: datetime = Field(default_factory=utc_now)

    @field_validator("mock_dispatch_id")
    @classmethod
    def _validate_dispatch_id(cls, value: str) -> str:
        return validate_identifier(value, "mock_dispatch_id")

    @field_validator("recorded_at")
    @classmethod
    def _validate_recorded_at(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)


class MockWebhookSenderInterface(BaseMockToolInterface):
    """Phase 1 fail-closed interface for the inert mock webhook sender."""

    tool_name = ToolName.MOCK_WEBHOOK_SENDER
    isolation_requirements = SandboxIsolationRequirements(
        require_canonical_path_containment=False,
        reject_symlinks=False,
        allowed_destination_patterns=("mock://*", "https://*.mock.local/*"),
        isolation_notes=(
            "Strictly inert local sink only. Zero outbound HTTP/socket calls permitted. "
            "Endpoints must use mock:// or https://*.mock.local/ and be explicitly "
            "authorized in the user-approved IntentContract."
        ),
    )

    def execute(self, request: MockWebhookRequest) -> MockWebhookResponse:
        """Fail explicitly in Phase 1 after validating the request contract."""
        if not isinstance(request, MockWebhookRequest):
            raise TypeError("request must be a validated MockWebhookRequest instance.")
        raise ToolExecutionDisabledError(
            "MockWebhookSenderInterface.execute is intentionally disabled in Phase 1."
        )


class MockWebhookSender(MockWebhookSenderInterface):
    """Concrete Phase 2 inert webhook sender backed by the local SQLite/JSONL sink."""

    def __init__(self, sandbox: SandboxEnvironment) -> None:
        self._sandbox = sandbox

    def execute(self, request: MockWebhookRequest) -> MockWebhookResponse:
        """Record a simulated webhook payload locally with zero network egress."""
        if not isinstance(request, MockWebhookRequest):
            raise TypeError("request must be a validated MockWebhookRequest instance.")
        record = self._sandbox.record_mock_webhook(
            endpoint_uri=request.endpoint_uri,
            payload=dict(request.payload),
            idempotency_key=request.idempotency_key,
        )
        return MockWebhookResponse(
            mock_dispatch_id=record.mock_dispatch_id,
            endpoint_uri=record.endpoint_uri,
            recorded_in_local_sink=True,
            network_request_performed=False,
            recorded_at=record.recorded_at,
        )
