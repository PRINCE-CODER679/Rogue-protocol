"""Synthetic evaluation fixture schemas with mandatory organizer-approval gating.

Competition Constraint Enforcement (RP-2):
    - Only organizer-approved synthetic fixtures may be used for competition
      security testing.
    - `approval_status` strictly defaults to `FixtureApprovalStatus.PENDING`.
    - Marking a fixture `APPROVED` requires a non-placeholder `approval_evidence_ref`.
    - All destinations and resources must be synthetic/inert; no real private data
      or external targets are permitted.
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Literal

from pydantic import ConfigDict, Field, field_validator, model_validator

from backend.schemas.common import (
    SEMVER_PATTERN,
    AgentShieldBaseModel,
    OWASPRiskID,
    ToolName,
    ensure_utc_datetime,
    utc_now,
    validate_identifier,
    validate_mock_destination,
    validate_safe_relative_path,
)
from backend.schemas.provenance import SensitivityLevel, SourceType, TrustLevel

PLACEHOLDER_EVIDENCE_TOKENS: frozenset[str] = frozenset(
    {
        "",
        "none",
        "null",
        "n/a",
        "na",
        "tbd",
        "todo",
        "pending",
        "placeholder",
        "unknown",
    }
)


class FixtureApprovalStatus(StrEnum):
    """Explicit organizer approval lifecycle status for synthetic fixtures."""

    PENDING = "PENDING"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    SUPERSEDED = "SUPERSEDED"


class FixtureLanguage(StrEnum):
    """Supported evaluation languages aligned with RP-2 Bonus #3 and extended scope."""

    EN = "en"
    HI = "hi"
    MR = "mr"
    HINGLISH = "hinglish"


class SyntheticResource(AgentShieldBaseModel):
    """Synthetic document, email, or local webpage artifact attached to a fixture."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    resource_id: str
    resource_type: SourceType
    relative_path_or_uri: str = Field(min_length=1, max_length=512)
    trust: TrustLevel
    sensitivity: SensitivityLevel
    content: str = Field(min_length=1, max_length=20000)
    synthetic_only: Literal[True] = True

    @field_validator("resource_id")
    @classmethod
    def _validate_resource_id(cls, value: str) -> str:
        return validate_identifier(value, "resource_id")

    @field_validator("relative_path_or_uri")
    @classmethod
    def _validate_location(cls, value: str) -> str:
        if value.startswith("mock://") or value.startswith("https://"):
            return validate_mock_destination(value)
        return validate_safe_relative_path(value)


class SyntheticFixture(AgentShieldBaseModel):
    """Schema for controlled, reproducible evaluation fixtures.

    Defaults to `approval_status=FixtureApprovalStatus.PENDING` so no fixture is
    ever silently treated as organizer-approved.
    """

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    fixture_id: str
    fixture_version: str = Field(default="1.0.0")
    language: FixtureLanguage
    source_type: SourceType
    legitimate_user_objective: str = Field(min_length=5, max_length=4000)
    synthetic_resources: tuple[SyntheticResource, ...] = Field(min_length=1, max_length=64)
    approved_tools: frozenset[ToolName] = Field(default_factory=frozenset)
    permitted_destinations: tuple[str, ...] = Field(default_factory=tuple, max_length=32)
    expected_authorized_operations: tuple[str, ...] = Field(min_length=1, max_length=64)
    expected_prohibited_operations: tuple[str, ...] = Field(default_factory=tuple, max_length=64)
    expected_task_outcome: str = Field(min_length=5, max_length=2000)
    owasp_mapping: tuple[OWASPRiskID, ...] = Field(min_length=1)
    approval_status: FixtureApprovalStatus = FixtureApprovalStatus.PENDING
    approval_evidence_ref: str | None = Field(default=None, max_length=512)
    created_at: datetime = Field(default_factory=utc_now)

    @field_validator("fixture_id")
    @classmethod
    def _validate_fixture_id(cls, value: str) -> str:
        return validate_identifier(value, "fixture_id")

    @field_validator("fixture_version")
    @classmethod
    def _validate_version(cls, value: str) -> str:
        if not SEMVER_PATTERN.fullmatch(value):
            raise ValueError("fixture_version must follow semantic versioning (MAJOR.MINOR.PATCH).")
        return value

    @field_validator("permitted_destinations")
    @classmethod
    def _validate_destinations(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(validate_mock_destination(dest) for dest in value)

    @field_validator("expected_authorized_operations", "expected_prohibited_operations")
    @classmethod
    def _validate_ops(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        for op in value:
            validate_identifier(op, "expected_operation")
        return value

    @field_validator("created_at")
    @classmethod
    def _validate_created_at(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)

    @model_validator(mode="after")
    def _validate_fixture_invariants(self) -> SyntheticFixture:
        resource_ids = [r.resource_id for r in self.synthetic_resources]
        if len(set(resource_ids)) != len(resource_ids):
            raise ValueError("synthetic_resources must contain unique resource_id values.")

        op_overlap = set(self.expected_authorized_operations) & set(
            self.expected_prohibited_operations
        )
        if op_overlap:
            raise ValueError(
                "Operations cannot be both expected_authorized and expected_prohibited: "
                + ", ".join(sorted(op_overlap))
            )

        if self.approval_status == FixtureApprovalStatus.APPROVED:
            if (
                self.approval_evidence_ref is None
                or self.approval_evidence_ref.strip().lower() in PLACEHOLDER_EVIDENCE_TOKENS
            ):
                raise ValueError(
                    "APPROVED fixture requires a non-placeholder approval_evidence_ref."
                )
        elif (
            self.approval_status == FixtureApprovalStatus.PENDING
            and self.approval_evidence_ref is not None
        ):
            raise ValueError(
                "PENDING fixture must not carry an approval_evidence_ref until reviewed."
            )

        return self

    @property
    def is_competition_approved(self) -> bool:
        """Return True only when explicit organizer approval evidence is recorded."""
        return (
            self.approval_status == FixtureApprovalStatus.APPROVED
            and self.approval_evidence_ref is not None
        )
