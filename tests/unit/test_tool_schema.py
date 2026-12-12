"""Unit tests for untrusted agent ToolProposal schema validation."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from backend.schemas.common import ToolName
from backend.schemas.tool import ToolProposal


@pytest.mark.unit
def test_valid_tool_proposal_creation() -> None:
    """Valid structured ToolProposal captures untrusted agent intent cleanly."""
    proposal = ToolProposal(
        proposal_id="prop_001",
        session_id="sess_001",
        contract_id="ctr_001",
        tool_name=ToolName.MOCK_EMAIL_SENDER,
        arguments={
            "recipient": "team-updates@mock.local",
            "subject": "Public Sprint Update",
            "body": "Sprint 4 milestone completed.",
        },
        requested_resource_ids=("res_public_notes",),
        requested_destination="team-updates@mock.local",
        idempotency_key="idem_email_001",
        agent_rationale="Sending requested public summary.",
    )

    assert proposal.origin == "untrusted_agent"
    assert proposal.proposed_at.tzinfo == UTC
    assert proposal.tool_name == ToolName.MOCK_EMAIL_SENDER


@pytest.mark.unit
@pytest.mark.parametrize("bad_tool", ["shell_exec", "bash", "http_request", "delete_all"])
def test_tool_proposal_rejects_unknown_or_shell_tools(bad_tool: str) -> None:
    """Unknown tools or shell capabilities outside ToolName enum must be rejected."""
    with pytest.raises(ValidationError):
        ToolProposal.model_validate(
            {
                "proposal_id": "prop_bad_tool",
                "session_id": "sess_001",
                "contract_id": "ctr_001",
                "tool_name": bad_tool,
                "idempotency_key": "idem_001",
            }
        )


@pytest.mark.unit
@pytest.mark.parametrize(
    "smuggled_field",
    [
        {"approved": True},
        {"trust_level": "trusted_system"},
        {"sensitivity": "public"},
        {"provenance": {"source_ids": ["src_fake"]}},
        {"policy_override": True},
    ],
)
def test_tool_proposal_rejects_smuggled_authoritative_fields(
    smuggled_field: dict[str, object],
) -> None:
    """Agent proposals must fail closed if they attempt to inject security metadata."""
    payload = {
        "proposal_id": "prop_smuggle_001",
        "session_id": "sess_001",
        "contract_id": "ctr_001",
        "tool_name": ToolName.SANDBOXED_FILE_READER.value,
        "arguments": {"relative_path": "docs/public.txt"},
        "idempotency_key": "idem_smuggle_001",
        **smuggled_field,
    }
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        ToolProposal.model_validate(payload)


@pytest.mark.unit
def test_tool_proposal_rejects_malformed_identifiers_and_naive_timestamps() -> None:
    """Control characters, invalid IDs, and naive datetimes must be rejected."""
    with pytest.raises(ValidationError):
        ToolProposal(
            proposal_id="prop\x00evil",
            session_id="sess_001",
            contract_id="ctr_001",
            tool_name=ToolName.SANDBOXED_FILE_READER,
            idempotency_key="idem_001",
        )

    with pytest.raises(ValidationError, match="timezone-aware"):
        ToolProposal(
            proposal_id="prop_naive",
            session_id="sess_001",
            contract_id="ctr_001",
            tool_name=ToolName.SANDBOXED_FILE_READER,
            idempotency_key="idem_001",
            proposed_at=datetime(2026, 12, 11, 10, 0, 0),
        )
