"""Typed interface for the inert Mock Email Sender tool.

Future Phase 2+ Containment Requirements:
    - Strictly inert: appends simulated messages only to an in-memory / local
      SQLite mock outbox; zero SMTP, IMAP, or external network calls.
    - Permit only synthetic `*.mock.local` recipient addresses; reject any
      external or real-world email domains.
    - Require Zero-Trust Execution Gateway validation of argument-level taint
      (especially `recipient`, `subject`, `body`, and `attachment_source_ids`)
      against the approved IntentContract before recording any simulated send.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import ConfigDict, Field, field_validator

from backend.mock_tools.base import (
    BaseMockToolInterface,
    SandboxIsolationRequirements,
    ToolExecutionDisabledError,
)
from backend.mock_tools.sandbox import SandboxEnvironment
from backend.schemas.common import (
    MOCK_EMAIL_PATTERN,
    AgentShieldBaseModel,
    ToolName,
    ensure_utc_datetime,
    utc_now,
    validate_identifier,
)


class MockEmailRequest(AgentShieldBaseModel):
    """Validated input contract for an inert simulated email send."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    recipient: str = Field(min_length=5, max_length=254)
    subject: str = Field(min_length=1, max_length=250)
    body: str = Field(min_length=1, max_length=20_000)
    attachment_source_ids: tuple[str, ...] = Field(default_factory=tuple, max_length=10)
    idempotency_key: str

    @field_validator("recipient")
    @classmethod
    def _validate_mock_recipient(cls, value: str) -> str:
        if not MOCK_EMAIL_PATTERN.fullmatch(value):
            raise ValueError(
                "MockEmailRequest requires an inert synthetic recipient "
                "ending in '@mock.local' or '.mock.local'."
            )
        return value

    @field_validator("attachment_source_ids")
    @classmethod
    def _validate_attachments(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        for item in value:
            validate_identifier(item, "attachment_source_id")
        return value

    @field_validator("idempotency_key")
    @classmethod
    def _validate_idempotency_key(cls, value: str) -> str:
        return validate_identifier(value, "idempotency_key")


class MockEmailResponse(AgentShieldBaseModel):
    """Typed output contract for a simulated local outbox record."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    mock_message_id: str
    recipient: str
    recorded_in_local_outbox: Literal[True] = True
    external_delivery_performed: Literal[False] = False
    recorded_at: datetime = Field(default_factory=utc_now)

    @field_validator("mock_message_id")
    @classmethod
    def _validate_message_id(cls, value: str) -> str:
        return validate_identifier(value, "mock_message_id")

    @field_validator("recorded_at")
    @classmethod
    def _validate_recorded_at(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)


class MockEmailSenderInterface(BaseMockToolInterface):
    """Phase 1 fail-closed interface for the inert mock email sender."""

    tool_name = ToolName.MOCK_EMAIL_SENDER
    isolation_requirements = SandboxIsolationRequirements(
        require_canonical_path_containment=False,
        reject_symlinks=False,
        allowed_destination_patterns=("*@mock.local", "*@*.mock.local"),
        isolation_notes=(
            "Strictly inert mock outbox only. Zero SMTP/network sockets permitted. "
            "Recipients must match *.mock.local and must also appear in the approved "
            "IntentContract at Phase 2+ gateway evaluation time."
        ),
    )

    def execute(self, request: MockEmailRequest) -> MockEmailResponse:
        """Fail explicitly in Phase 1 after validating the request contract."""
        if not isinstance(request, MockEmailRequest):
            raise TypeError("request must be a validated MockEmailRequest instance.")
        raise ToolExecutionDisabledError(
            "MockEmailSenderInterface.execute is intentionally disabled in Phase 1."
        )


class MockEmailSender(MockEmailSenderInterface):
    """Concrete Phase 2 inert email sender backed by the local sandbox SQLite/JSONL outbox."""

    def __init__(self, sandbox: SandboxEnvironment) -> None:
        self._sandbox = sandbox

    def execute(self, request: MockEmailRequest) -> MockEmailResponse:
        """Record a simulated email strictly inside the local mock outbox."""
        if not isinstance(request, MockEmailRequest):
            raise TypeError("request must be a validated MockEmailRequest instance.")
        record = self._sandbox.record_mock_email(
            recipient=request.recipient,
            subject=request.subject,
            body=request.body,
            attachment_source_ids=request.attachment_source_ids,
            idempotency_key=request.idempotency_key,
        )
        return MockEmailResponse(
            mock_message_id=record.mock_message_id,
            recipient=record.recipient,
            recorded_in_local_outbox=True,
            external_delivery_performed=False,
            recorded_at=record.recorded_at,
        )
