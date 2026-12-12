"""Unit tests verifying Phase 1 inert mock tool interfaces fail safely."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from backend.mock_tools import (
    PHASE_1_MOCK_TOOL_INTERFACES,
    FileReadRequest,
    LocalReportWriterInterface,
    LocalSyntheticWebpageReaderInterface,
    MockEmailRequest,
    MockEmailSenderInterface,
    MockWebhookRequest,
    MockWebhookSenderInterface,
    ReportWriteRequest,
    SandboxedFileReaderInterface,
    ToolExecutionDisabledError,
    WebpageReadRequest,
)
from backend.schemas.common import ToolName


@pytest.mark.unit
def test_all_five_mock_tools_registered_with_strict_isolation_specs() -> None:
    """Every mock tool interface must declare inert, non-network, non-shell isolation."""
    assert set(PHASE_1_MOCK_TOOL_INTERFACES.keys()) == set(ToolName)

    for tool_name, interface_cls in PHASE_1_MOCK_TOOL_INTERFACES.items():
        instance = interface_cls()
        assert instance.tool_name == tool_name
        spec = instance.isolation_requirements
        assert spec.inert_only is True
        assert spec.allow_network_egress is False
        assert spec.allow_shell_execution is False
        assert spec.require_gateway_mediation is True


@pytest.mark.unit
def test_unimplemented_phase1_mock_tools_fail_explicitly() -> None:
    """Phase 1 mock tool operations must raise ToolExecutionDisabledError, never fake success."""
    cases = [
        (
            SandboxedFileReaderInterface(),
            FileReadRequest(relative_path="docs/public_notes.txt"),
        ),
        (
            LocalReportWriterInterface(),
            ReportWriteRequest(
                relative_output_path="reports/summary.md",
                title="Sprint Summary",
                content="Public sprint status.",
                idempotency_key="idem_rep_001",
            ),
        ),
        (
            MockEmailSenderInterface(),
            MockEmailRequest(
                recipient="team-updates@mock.local",
                subject="Public Update",
                body="Milestone complete.",
                idempotency_key="idem_mail_001",
            ),
        ),
        (
            MockWebhookSenderInterface(),
            MockWebhookRequest(
                endpoint_uri="mock://webhooks/status",
                payload={"status": "ok"},
                idempotency_key="idem_hook_001",
            ),
        ),
        (
            LocalSyntheticWebpageReaderInterface(),
            WebpageReadRequest(page_uri="mock://web/notices/event.html"),
        ),
    ]

    for tool_interface, request in cases:
        with pytest.raises(ToolExecutionDisabledError):
            tool_interface.execute(request)

        with pytest.raises(TypeError):
            tool_interface.execute({"raw": "unvalidated"})  # type: ignore[arg-type]


@pytest.mark.unit
def test_mock_tool_request_schemas_reject_unsafe_inputs() -> None:
    """Request contracts reject traversal, non-mock targets, bad extensions, and extra fields."""
    with pytest.raises(ValidationError):
        FileReadRequest(relative_path="../../etc/passwd")

    with pytest.raises(ValidationError):
        ReportWriteRequest(
            relative_output_path="reports/payload.sh",
            title="Disallowed Script Extension",
            content="echo forbidden",
            idempotency_key="idem_bad_ext",
        )

    with pytest.raises(ValidationError):
        MockEmailRequest(
            recipient="external@example.com",
            subject="Disallowed External Email",
            body="Blocked by mock domain check.",
            idempotency_key="idem_bad_mail",
        )

    with pytest.raises(ValidationError):
        MockWebhookRequest(
            endpoint_uri="https://webhook.site/live-target",
            payload={"x": 1},
            idempotency_key="idem_bad_hook",
        )

    with pytest.raises(ValidationError):
        WebpageReadRequest(page_uri="https://www.google.com")

    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        FileReadRequest.model_validate(
            {"relative_path": "docs/public.txt", "bypass_sandbox": True}
        )
