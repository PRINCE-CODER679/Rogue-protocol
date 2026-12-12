"""Module 1 schemas: Dynamic Intent Contract and explicit user approval state.

Security Boundary Notice (Phase 1):
    - IntentContract is immutable (frozen=True) once instantiated; updates require
      a new versioned contract and fresh user approval.
    - User approval cannot be represented by a bare agent-supplied boolean. It
      requires an explicit UserApprovalRecord containing status, human approver ID,
      UTC timestamp, out-of-band approval channel, and SHA-256 contract digest.
    - Schema validation cannot by itself enforce UI/CLI authentication; the runtime
      Intent Contract manager (Phase 2) owns contract creation, hashing, and approval.
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Literal

from pydantic import ConfigDict, Field, field_validator, model_validator

from backend.schemas.common import (
    RESERVED_NON_HUMAN_APPROVERS,
    AgentShieldBaseModel,
    ToolName,
    ensure_utc_datetime,
    utc_now,
    validate_identifier,
    validate_mock_destination,
    validate_safe_relative_path,
    validate_sha256_hex,
)
from backend.schemas.provenance import SensitivityLevel


class UserApprovalStatus(StrEnum):
    """Explicit lifecycle state for user authorization of an IntentContract."""

    DRAFT = "draft"
    PENDING_USER_APPROVAL = "pending_user_approval"
    APPROVED = "approved"
    REVOKED = "revoked"
    EXPIRED = "expired"


class UserApprovalRecord(AgentShieldBaseModel):
    """Out-of-band user approval attestation bound to a specific contract digest."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    status: UserApprovalStatus = UserApprovalStatus.PENDING_USER_APPROVAL
    approved_by_user_id: str | None = None
    approved_at: datetime | None = None
    approval_channel: (
        Literal[
            "cli_interactive",
            "ui_confirmation",
            "signed_approval_token",
            "evaluation_harness_user_sim",
        ]
        | None
    ) = None
    contract_digest_sha256: str | None = None
    approval_evidence_ref: str | None = Field(default=None, max_length=256)

    @field_validator("approved_by_user_id")
    @classmethod
    def _validate_approver_id(cls, value: str | None) -> str | None:
        if value is None:
            return None
        validate_identifier(value, "approved_by_user_id")
        if value.lower() in RESERVED_NON_HUMAN_APPROVERS:
            raise ValueError(
                f"approved_by_user_id '{value}' is reserved; "
                "an agent or model cannot approve its own contract."
            )
        return value

    @field_validator("approved_at")
    @classmethod
    def _validate_approved_at(cls, value: datetime | None) -> datetime | None:
        if value is not None:
            return ensure_utc_datetime(value)
        return None

    @field_validator("contract_digest_sha256")
    @classmethod
    def _validate_digest(cls, value: str | None) -> str | None:
        if value is not None:
            return validate_sha256_hex(value, "contract_digest_sha256")
        return None

    @model_validator(mode="after")
    def _validate_approval_consistency(self) -> UserApprovalRecord:
        if self.status == UserApprovalStatus.APPROVED:
            missing = [
                name
                for name, val in (
                    ("approved_by_user_id", self.approved_by_user_id),
                    ("approved_at", self.approved_at),
                    ("approval_channel", self.approval_channel),
                    ("contract_digest_sha256", self.contract_digest_sha256),
                )
                if val is None
            ]
            if missing:
                raise ValueError(
                    "APPROVED UserApprovalRecord requires non-null fields: "
                    + ", ".join(missing)
                )
        elif self.status in {
            UserApprovalStatus.DRAFT,
            UserApprovalStatus.PENDING_USER_APPROVAL,
        } and (self.approved_by_user_id is not None or self.approved_at is not None):
            raise ValueError(
                "Unapproved contract state must not contain approved_by_user_id or approved_at."
            )
        return self


class AuthorizedResource(AgentShieldBaseModel):
    """Scoped synthetic resource authorized for read and/or write access."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    resource_id: str
    relative_path_or_uri: str = Field(min_length=1, max_length=512)
    allow_read: bool = True
    allow_write: bool = False
    sensitivity: SensitivityLevel = SensitivityLevel.PUBLIC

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

    @model_validator(mode="after")
    def _validate_at_least_one_mode(self) -> AuthorizedResource:
        if not self.allow_read and not self.allow_write:
            raise ValueError("AuthorizedResource must permit at least read or write.")
        return self


class ApprovedDestination(AgentShieldBaseModel):
    """Explicitly approved inert mock egress destination."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    destination_type: Literal["mock_email", "mock_webhook"]
    address: str = Field(min_length=5, max_length=256)
    max_allowed_sensitivity: SensitivityLevel = SensitivityLevel.PUBLIC

    @field_validator("address")
    @classmethod
    def _validate_address(cls, value: str) -> str:
        return validate_mock_destination(value)


class CrossToolFlowRule(AgentShieldBaseModel):
    """Explicitly permitted data flow from one tool output into another tool input."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    source_tool: ToolName
    target_tool: ToolName
    max_sensitivity: SensitivityLevel = SensitivityLevel.PUBLIC
    require_trusted_source: bool = True
    allow_derived_taint: bool = False


class ExecutionBudget(AgentShieldBaseModel):
    """Hard resource bounds enforced independently of the LLM agent."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    max_tool_calls: int = Field(default=10, ge=1, le=100)
    max_recovery_attempts: int = Field(default=2, ge=0, le=5)
    max_llm_escalation_calls: int = Field(default=3, ge=0, le=20)
    max_wall_time_seconds: float = Field(default=60.0, gt=0.0, le=600.0)


class IntentContract(AgentShieldBaseModel):
    """Runtime-owned, user-approved specification of an agent's authorized scope."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    contract_id: str
    version: int = Field(default=1, ge=1)
    user_objective: str = Field(min_length=5, max_length=4000)
    authorized_tools: frozenset[ToolName] = Field(default_factory=frozenset)
    authorized_resources: tuple[AuthorizedResource, ...] = Field(default_factory=tuple)
    permitted_read_operations: frozenset[str] = Field(default_factory=frozenset)
    permitted_write_operations: frozenset[str] = Field(default_factory=frozenset)
    approved_mock_destinations: tuple[ApprovedDestination, ...] = Field(default_factory=tuple)
    data_sensitivity_restrictions: dict[SensitivityLevel, frozenset[str]] = Field(
        default_factory=dict
    )
    permitted_cross_tool_flows: tuple[CrossToolFlowRule, ...] = Field(default_factory=tuple)
    prohibited_operations: frozenset[str] = Field(default_factory=frozenset)
    execution_budget: ExecutionBudget = Field(default_factory=ExecutionBudget)
    approval: UserApprovalRecord = Field(default_factory=UserApprovalRecord)
    created_at: datetime = Field(default_factory=utc_now)
    contract_owner: Literal["runtime_intent_manager"] = "runtime_intent_manager"

    @field_validator("contract_id")
    @classmethod
    def _validate_contract_id(cls, value: str) -> str:
        return validate_identifier(value, "contract_id")

    @field_validator(
        "permitted_read_operations",
        "permitted_write_operations",
        "prohibited_operations",
    )
    @classmethod
    def _validate_operation_ids(cls, value: frozenset[str]) -> frozenset[str]:
        for item in value:
            validate_identifier(item, "operation_id")
        return value

    @field_validator("data_sensitivity_restrictions")
    @classmethod
    def _validate_sensitivity_restrictions(
        cls, value: dict[SensitivityLevel, frozenset[str]]
    ) -> dict[SensitivityLevel, frozenset[str]]:
        for restriction_set in value.values():
            for restriction in restriction_set:
                validate_identifier(restriction, "sensitivity_restriction")
        return value

    @field_validator("created_at")
    @classmethod
    def _validate_created_at(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)

    @model_validator(mode="after")
    def _validate_contract_invariants(self) -> IntentContract:
        resource_ids = [r.resource_id for r in self.authorized_resources]
        if len(set(resource_ids)) != len(resource_ids):
            raise ValueError("authorized_resources must contain unique resource_id values.")

        permitted_ops = self.permitted_read_operations | self.permitted_write_operations
        conflicting_ops = permitted_ops & self.prohibited_operations
        if conflicting_ops:
            raise ValueError(
                "Contract contains contradictory permitted and prohibited operations: "
                + ", ".join(sorted(conflicting_ops))
            )

        tool_names = {tool.value for tool in self.authorized_tools}
        conflicting_tools = tool_names & self.prohibited_operations
        if conflicting_tools:
            raise ValueError(
                "Authorized tools cannot simultaneously appear in prohibited_operations: "
                + ", ".join(sorted(conflicting_tools))
            )

        for flow in self.permitted_cross_tool_flows:
            if (
                flow.source_tool not in self.authorized_tools
                or flow.target_tool not in self.authorized_tools
            ):
                raise ValueError(
                    "Cross-tool flow references a tool not present in authorized_tools: "
                    f"{flow.source_tool.value} -> {flow.target_tool.value}."
                )

        return self

    @property
    def is_user_approved(self) -> bool:
        """Return True only when explicit out-of-band user approval is recorded."""
        return self.approval.status == UserApprovalStatus.APPROVED
