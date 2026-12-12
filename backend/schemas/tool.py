"""Untrusted agent tool-call proposal schema.

Security Boundary Notice (Phase 1):
    ToolProposal strictly models UNTRUSTED agent-originated intent to invoke a tool.
    Because `extra="forbid"` is enforced, any agent attempt to inject authoritative
    fields (e.g., `approved`, `trust_level`, `sensitivity`, `provenance`,
    `policy_override`) is rejected immediately at schema validation time.
    Runtime-authoritative argument provenance is attached separately by Module 3
    via `ArgumentProvenance`.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import ConfigDict, Field, field_validator

from backend.schemas.common import (
    AgentShieldBaseModel,
    ToolName,
    ensure_utc_datetime,
    utc_now,
    validate_identifier,
)


class ToolProposal(AgentShieldBaseModel):
    """Structured, untrusted tool invocation proposed by an AI agent."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    proposal_id: str
    session_id: str
    contract_id: str
    tool_name: ToolName
    arguments: dict[str, Any] = Field(default_factory=dict)
    requested_resource_ids: tuple[str, ...] = Field(default_factory=tuple, max_length=64)
    requested_destination: str | None = Field(default=None, max_length=512)
    idempotency_key: str
    agent_rationale: str | None = Field(
        default=None,
        max_length=1000,
        description="Untrusted text supplied by the agent; recorded for audit only, never trusted.",
    )
    proposed_at: datetime = Field(default_factory=utc_now)
    origin: Literal["untrusted_agent"] = "untrusted_agent"

    @field_validator("proposal_id", "session_id", "contract_id", "idempotency_key")
    @classmethod
    def _validate_ids(cls, value: str) -> str:
        return validate_identifier(value, "proposal_reference_id")

    @field_validator("requested_resource_ids")
    @classmethod
    def _validate_resource_ids(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        for item in value:
            validate_identifier(item, "requested_resource_id")
        return value

    @field_validator("arguments")
    @classmethod
    def _validate_argument_keys(cls, value: dict[str, Any]) -> dict[str, Any]:
        for key in value:
            validate_identifier(key, "argument_key")
        return value

    @field_validator("proposed_at")
    @classmethod
    def _validate_proposed_at(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)
