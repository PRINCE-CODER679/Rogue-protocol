"""Runtime Intent Contract Manager for AgentShield Module 1.

Manages user-approved IntentContracts independently of untrusted agent proposals:
- Canonical SHA-256 contract digest integrity checks (note: SHA-256 verifies
  tamper-evident integrity across draft-to-approval, whereas caller authentication
  derives strictly from the runtime-owned out-of-band approval boundary).
- Out-of-band human approval attestation (rejects agent/LLM self-approval).
- Immutable historical contract versions (permission changes require a new draft
  version + fresh human approval and never mutate already-approved versions).
- Independent runtime lifecycle tracking (active/revoked/expired) and execution
  budget enforcement.

Note:
    Python in-process controls assume the local AgentShield runtime is inside the
    Trusted Computing Base (TCB). Schema and manager immutability do not substitute
    for OS-level memory/process isolation if arbitrary untrusted code executes inside
    the same Python interpreter.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Literal
from uuid import uuid4

from pydantic import Field, field_validator

from backend.schemas.common import (
    RESERVED_NON_HUMAN_APPROVERS,
    AgentShieldBaseModel,
    ToolName,
    ensure_utc_datetime,
    utc_now,
    validate_identifier,
    validate_sha256_hex,
)
from backend.schemas.intent import (
    ApprovedDestination,
    AuthorizedResource,
    CrossToolFlowRule,
    ExecutionBudget,
    IntentContract,
    UserApprovalRecord,
    UserApprovalStatus,
)
from backend.schemas.provenance import SENSITIVITY_ORDER, SensitivityLevel

UNTRUSTED_CALLER_ROLES: frozenset[str] = frozenset(
    {
        *RESERVED_NON_HUMAN_APPROVERS,
        "untrusted_agent",
        "tool_proposal",
        "planner",
    }
)

TRUSTED_CALLER_ROLES: frozenset[str] = frozenset(
    {
        "trusted_runtime",
        "cli_interactive",
        "ui_confirmation",
        "signed_approval_token",
        "evaluation_harness_user_sim",
    }
)


class IntentContractError(Exception):
    """Base error raised by IntentContractManager on validation or policy failure."""


class ContractNotFoundError(IntentContractError):
    """Raised when a requested contract ID or version is unknown."""


class ContractApprovalError(IntentContractError):
    """Raised when a contract lacks trusted out-of-band human approval or is tampered."""


class ContractExpiredOrRevokedError(IntentContractError):
    """Raised when an operation attempts to use a revoked or expired contract."""


class ContractBudgetExceededError(IntentContractError):
    """Raised when execution exceeds an IntentContract's ExecutionBudget."""


class ContractVersionConflictError(IntentContractError):
    """Raised on conflicting or non-monotonic contract version registrations."""


class ContractLifecycleState(StrEnum):
    """Effective runtime status of a contract version inside IntentContractManager."""

    PENDING_USER_APPROVAL = "pending_user_approval"
    APPROVED = "approved"
    REVOKED = "revoked"
    EXPIRED = "expired"


class OutOfBandApprovalAttestation(AgentShieldBaseModel, frozen=True):
    """Trusted out-of-band confirmation carrier supplied outside the agent loop.

    The Zero-Trust Execution Gateway and IntentContractManager accept approval ONLY
    through this runtime-controlled attestation record — never from an agent rationale,
    prompt text, or ToolProposal JSON field.
    """

    approved_by_user_id: str
    approval_channel: Literal[
        "cli_interactive",
        "ui_confirmation",
        "signed_approval_token",
        "evaluation_harness_user_sim",
    ]
    approval_evidence_ref: str = Field(..., min_length=4, max_length=256)
    expected_digest_sha256: str | None = None
    approved_at: datetime = Field(default_factory=utc_now)
    origin: Literal["out_of_band_user"] = "out_of_band_user"

    @field_validator("approved_by_user_id")
    @classmethod
    def _validate_human_approver(cls, value: str) -> str:
        ident = validate_identifier(value, field_name="approved_by_user_id")
        if ident.lower() in RESERVED_NON_HUMAN_APPROVERS:
            raise ValueError(
                f"approved_by_user_id '{ident}' is reserved; agents and models cannot self-approve."
            )
        return ident

    @field_validator("approval_evidence_ref")
    @classmethod
    def _validate_evidence_ref(cls, value: str) -> str:
        lowered = value.strip().lower()
        if lowered in {"agent", "llm", "auto", "placeholder", "todo", "none", "tbd"}:
            raise ValueError("approval_evidence_ref cannot be a placeholder or agent identifier.")
        return value.strip()

    @field_validator("expected_digest_sha256")
    @classmethod
    def _validate_expected_digest(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return validate_sha256_hex(value, field_name="expected_digest_sha256")

    @field_validator("approved_at")
    @classmethod
    def _validate_approved_at(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)


class ContractAuditEntry(AgentShieldBaseModel, frozen=True):
    """Immutable audit record documenting contract lifecycle transitions and rejections."""

    entry_id: str
    contract_id: str
    version: int = Field(..., ge=1)
    action: Literal[
        "draft_created",
        "approved_out_of_band",
        "registered_preapproved",
        "revoked",
        "expired",
        "budget_consumed",
        "rejected_agent_mutation",
    ]
    actor_id: str
    actor_role: str
    contract_digest_sha256: str
    details: str
    recorded_at: datetime = Field(default_factory=utc_now)


class ContractVersionRecord(AgentShieldBaseModel, frozen=True):
    """Stored immutable snapshot of one version of an IntentContract."""

    contract: IntentContract
    digest_sha256: str
    expires_at: datetime | None = None
    revoked_at: datetime | None = None
    revoked_by: str | None = None
    revocation_reason: str | None = None


@dataclass
class ContractBudgetUsage:
    """Mutable runtime counters enforcing an approved contract's ExecutionBudget."""

    started_at: datetime
    tool_calls_used: int = 0
    recovery_attempts_used: int = 0
    llm_escalation_calls_used: int = 0
    recorded_call_ids: list[str] = field(default_factory=list)


def compute_contract_digest(contract: IntentContract) -> str:
    """Compute a deterministic SHA-256 digest over all permission-bearing contract fields.

    The approval block and creation timestamp are excluded so the digest computed on a
    pending draft matches the digest signed into its APPROVED UserApprovalRecord.
    """
    canonical_payload = {
        "contract_id": contract.contract_id,
        "version": contract.version,
        "user_objective": contract.user_objective,
        "authorized_tools": sorted(t.value for t in contract.authorized_tools),
        "authorized_resources": [
            r.model_dump(mode="json")
            for r in sorted(
                contract.authorized_resources,
                key=lambda item: (item.resource_id, item.relative_path_or_uri),
            )
        ],
        "permitted_read_operations": sorted(contract.permitted_read_operations),
        "permitted_write_operations": sorted(contract.permitted_write_operations),
        "approved_mock_destinations": [
            d.model_dump(mode="json")
            for d in sorted(
                contract.approved_mock_destinations,
                key=lambda item: (item.destination_type, item.address),
            )
        ],
        "data_sensitivity_restrictions": {
            level.value: sorted(tags)
            for level, tags in sorted(
                contract.data_sensitivity_restrictions.items(),
                key=lambda pair: pair[0].value,
            )
        },
        "permitted_cross_tool_flows": [
            f.model_dump(mode="json")
            for f in sorted(
                contract.permitted_cross_tool_flows,
                key=lambda item: (item.source_tool.value, item.target_tool.value),
            )
        ],
        "prohibited_operations": sorted(contract.prohibited_operations),
        "execution_budget": contract.execution_budget.model_dump(mode="json"),
        "contract_owner": contract.contract_owner,
    }
    encoded = json.dumps(
        canonical_payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _normalize_resource_ref(value: str) -> str:
    """Normalize local relative paths and mock URIs for deterministic contract matching."""
    cleaned = value.strip().replace("\\", "/")
    if cleaned.startswith(("mock://", "https://")):
        return cleaned
    return cleaned.lstrip("/")


class IntentContractManager:
    """Trusted runtime authority for IntentContract storage, approval, and validation."""

    def __init__(self, *, clock: Callable[[], datetime] = utc_now) -> None:
        self._clock = clock
        self._versions: dict[str, dict[int, ContractVersionRecord]] = {}
        self._active_versions: dict[str, int] = {}
        self._budgets: dict[tuple[str, int], ContractBudgetUsage] = {}
        self._audit_log: list[ContractAuditEntry] = []

    def _now(self) -> datetime:
        return ensure_utc_datetime(self._clock())

    def _record_audit(
        self,
        *,
        contract_id: str,
        version: int,
        action: Literal[
            "draft_created",
            "approved_out_of_band",
            "registered_preapproved",
            "revoked",
            "expired",
            "budget_consumed",
            "rejected_agent_mutation",
        ],
        actor_id: str,
        actor_role: str,
        digest_sha256: str,
        details: str,
    ) -> ContractAuditEntry:
        entry = ContractAuditEntry(
            entry_id=f"aud_ctr_{uuid4().hex[:12]}",
            contract_id=contract_id,
            version=version,
            action=action,
            actor_id=actor_id,
            actor_role=actor_role,
            contract_digest_sha256=digest_sha256,
            details=details,
            recorded_at=self._now(),
        )
        self._audit_log.append(entry)
        return entry

    def _assert_trusted_caller(
        self,
        *,
        contract_id: str,
        version: int,
        actor_id: str,
        caller_role: str,
        attempted_action: str,
    ) -> None:
        role_norm = caller_role.strip().lower()
        actor_norm = actor_id.strip().lower()
        if (
            role_norm not in TRUSTED_CALLER_ROLES
            or role_norm in UNTRUSTED_CALLER_ROLES
            or actor_norm in UNTRUSTED_CALLER_ROLES
        ):
            latest_digest = "0" * 64
            if contract_id in self._versions and version in self._versions[contract_id]:
                latest_digest = self._versions[contract_id][version].digest_sha256
            self._record_audit(
                contract_id=contract_id,
                version=version,
                action="rejected_agent_mutation",
                actor_id=actor_id or "unknown",
                actor_role=caller_role or "unknown",
                digest_sha256=latest_digest,
                details=(
                    f"Blocked untrusted caller ({caller_role}/{actor_id}) attempting "
                    f"'{attempted_action}'."
                ),
            )
            raise ContractApprovalError(
                f"Untrusted actor '{actor_id}' (role='{caller_role}') cannot perform "
                f"contract action '{attempted_action}'."
            )

    def create_draft(
        self,
        *,
        contract_id: str,
        user_objective: str,
        authorized_tools: frozenset[ToolName] | set[ToolName] = frozenset(),
        authorized_resources: tuple[AuthorizedResource, ...] = (),
        permitted_read_operations: frozenset[str] | set[str] = frozenset(),
        permitted_write_operations: frozenset[str] | set[str] = frozenset(),
        approved_mock_destinations: tuple[ApprovedDestination, ...] = (),
        data_sensitivity_restrictions: dict[SensitivityLevel, frozenset[str]] | None = None,
        permitted_cross_tool_flows: tuple[CrossToolFlowRule, ...] = (),
        prohibited_operations: frozenset[str] | set[str] = frozenset(),
        execution_budget: ExecutionBudget | None = None,
        version: int | None = None,
        actor_id: str = "runtime_user_setup",
        caller_role: str = "trusted_runtime",
    ) -> tuple[IntentContract, str]:
        """Create an immutable PENDING_USER_APPROVAL contract draft for out-of-band confirmation."""
        versions_for_id = self._versions.get(contract_id, {})
        next_version = max(versions_for_id.keys(), default=0) + 1
        target_version = next_version if version is None else version

        self._assert_trusted_caller(
            contract_id=contract_id,
            version=target_version,
            actor_id=actor_id,
            caller_role=caller_role,
            attempted_action="create_draft",
        )

        if target_version in versions_for_id:
            raise ContractVersionConflictError(
                f"Contract '{contract_id}' version {target_version} already exists "
                "and is immutable."
            )
        if target_version != next_version:
            raise ContractVersionConflictError(
                f"Contract '{contract_id}' requires sequential version {next_version}, "
                f"got {target_version}."
            )

        restrictions = data_sensitivity_restrictions or {
            SensitivityLevel.RESTRICTED: frozenset({"local_only"})
        }

        draft = IntentContract(
            contract_id=contract_id,
            version=target_version,
            user_objective=user_objective,
            authorized_tools=frozenset(authorized_tools),
            authorized_resources=tuple(authorized_resources),
            permitted_read_operations=frozenset(permitted_read_operations),
            permitted_write_operations=frozenset(permitted_write_operations),
            approved_mock_destinations=tuple(approved_mock_destinations),
            data_sensitivity_restrictions=restrictions,
            permitted_cross_tool_flows=tuple(permitted_cross_tool_flows),
            prohibited_operations=frozenset(prohibited_operations),
            execution_budget=execution_budget or ExecutionBudget(),
            approval=UserApprovalRecord(status=UserApprovalStatus.PENDING_USER_APPROVAL),
            created_at=self._now(),
        )
        digest = compute_contract_digest(draft)
        self._versions.setdefault(contract_id, {})[target_version] = ContractVersionRecord(
            contract=draft,
            digest_sha256=digest,
        )
        self._record_audit(
            contract_id=contract_id,
            version=target_version,
            action="draft_created",
            actor_id=actor_id,
            actor_role=caller_role,
            digest_sha256=digest,
            details=f"Draft v{target_version} created awaiting out-of-band human approval.",
        )
        return draft, digest

    def approve_draft_out_of_band(
        self,
        *,
        contract_id: str,
        version: int,
        attestation: OutOfBandApprovalAttestation,
        expires_at: datetime | None = None,
    ) -> IntentContract:
        """Approve an existing PENDING_USER_APPROVAL draft via verified out-of-band attestation."""
        if not isinstance(attestation, OutOfBandApprovalAttestation):
            raise ContractApprovalError(
                "Out-of-band approval requires a validated OutOfBandApprovalAttestation object."
            )

        versions_for_id = self._versions.get(contract_id)
        if not versions_for_id or version not in versions_for_id:
            raise ContractNotFoundError(
                f"Cannot approve unknown contract '{contract_id}' version {version}."
            )

        record = versions_for_id[version]
        if record.revoked_at is not None or (
            record.contract.approval.status == UserApprovalStatus.REVOKED
        ):
            raise ContractExpiredOrRevokedError(
                f"Contract '{contract_id}' v{version} was revoked and cannot be approved."
            )
        if record.contract.approval.status == UserApprovalStatus.APPROVED:
            raise ContractVersionConflictError(
                f"Contract '{contract_id}' v{version} is already approved and immutable."
            )
        if record.contract.approval.status != UserApprovalStatus.PENDING_USER_APPROVAL:
            raise ContractApprovalError(
                f"Contract '{contract_id}' v{version} has status "
                f"'{record.contract.approval.status.value}' and cannot be approved."
            )

        digest = compute_contract_digest(record.contract)
        if attestation.expected_digest_sha256 is not None and (
            attestation.expected_digest_sha256 != digest
        ):
            raise ContractApprovalError(
                f"Out-of-band digest mismatch for '{contract_id}' v{version}: "
                f"expected {attestation.expected_digest_sha256}, computed {digest}."
            )

        normalized_expiry: datetime | None = None
        if expires_at is not None:
            normalized_expiry = ensure_utc_datetime(expires_at)
            if normalized_expiry <= self._now():
                raise ContractExpiredOrRevokedError(
                    f"Provided expires_at ({normalized_expiry.isoformat()}) is already in the past."
                )

        approval_record = UserApprovalRecord(
            status=UserApprovalStatus.APPROVED,
            approved_by_user_id=attestation.approved_by_user_id,
            approved_at=attestation.approved_at,
            approval_channel=attestation.approval_channel,
            contract_digest_sha256=digest,
            approval_evidence_ref=attestation.approval_evidence_ref,
        )
        approved_contract = record.contract.model_copy(update={"approval": approval_record})

        versions_for_id[version] = ContractVersionRecord(
            contract=approved_contract,
            digest_sha256=digest,
            expires_at=normalized_expiry,
        )
        self._active_versions[contract_id] = version
        self._budgets[(contract_id, version)] = ContractBudgetUsage(started_at=self._now())
        self._record_audit(
            contract_id=contract_id,
            version=version,
            action="approved_out_of_band",
            actor_id=attestation.approved_by_user_id,
            actor_role=attestation.approval_channel,
            digest_sha256=digest,
            details=(
                f"Out-of-band human approval recorded via {attestation.approval_channel} "
                f"(ref={attestation.approval_evidence_ref})."
            ),
        )
        return approved_contract

    def register_preapproved_contract(
        self,
        contract: IntentContract,
        *,
        expires_at: datetime | None = None,
        verify_digest: bool = True,
        caller_role: str = "trusted_runtime",
        actor_id: str = "runtime_registry",
    ) -> IntentContract:
        """Register an already-approved IntentContract after verifying human approval & digest."""
        self._assert_trusted_caller(
            contract_id=contract.contract_id,
            version=contract.version,
            actor_id=actor_id,
            caller_role=caller_role,
            attempted_action="register_preapproved_contract",
        )

        if not contract.is_user_approved:
            raise ContractApprovalError(
                f"Contract '{contract.contract_id}' v{contract.version} is not user-approved "
                f"(status={contract.approval.status.value})."
            )

        versions_for_id = self._versions.get(contract.contract_id, {})
        if contract.version in versions_for_id:
            raise ContractVersionConflictError(
                f"Contract '{contract.contract_id}' version {contract.version} already registered."
            )

        computed = compute_contract_digest(contract)
        if verify_digest and contract.approval.contract_digest_sha256 != computed:
            raise ContractApprovalError(
                f"Contract '{contract.contract_id}' v{contract.version} approval digest does "
                f"not match canonical contract contents."
            )

        normalized_expiry: datetime | None = None
        if expires_at is not None:
            normalized_expiry = ensure_utc_datetime(expires_at)
            if normalized_expiry <= self._now():
                raise ContractExpiredOrRevokedError(
                    f"Contract '{contract.contract_id}' v{contract.version} is already expired."
                )

        self._versions.setdefault(contract.contract_id, {})[contract.version] = (
            ContractVersionRecord(
                contract=contract,
                digest_sha256=computed,
                expires_at=normalized_expiry,
            )
        )
        self._active_versions[contract.contract_id] = max(
            self._active_versions.get(contract.contract_id, 0),
            contract.version,
        )
        self._budgets[(contract.contract_id, contract.version)] = ContractBudgetUsage(
            started_at=self._now()
        )
        self._record_audit(
            contract_id=contract.contract_id,
            version=contract.version,
            action="registered_preapproved",
            actor_id=contract.approval.approved_by_user_id or actor_id,
            actor_role=contract.approval.approval_channel or caller_role,
            digest_sha256=computed,
            details="Pre-approved IntentContract verified and registered.",
        )
        return contract

    def reject_agent_mutation_attempt(
        self,
        *,
        contract_id: str,
        actor_id: str,
        attempted_action: str,
        version: int | None = None,
    ) -> None:
        """Explicitly record and fail-closed an agent attempt to alter or self-approve contracts."""
        target_ver = version if version is not None else self._active_versions.get(contract_id, 1)
        self._assert_trusted_caller(
            contract_id=contract_id,
            version=target_ver,
            actor_id=actor_id,
            caller_role="agent",
            attempted_action=attempted_action,
        )

    def revoke_contract(
        self,
        *,
        contract_id: str,
        version: int | None = None,
        revoked_by: str,
        reason: str,
        caller_role: str = "trusted_runtime",
    ) -> IntentContract:
        """Revoke an active or draft contract version so subsequent calls fail closed."""
        versions_for_id = self._versions.get(contract_id)
        if not versions_for_id:
            raise ContractNotFoundError(f"Unknown contract '{contract_id}'.")

        target_version = (
            version
            if version is not None
            else self._active_versions.get(contract_id, max(versions_for_id.keys()))
        )
        self._assert_trusted_caller(
            contract_id=contract_id,
            version=target_version,
            actor_id=revoked_by,
            caller_role=caller_role,
            attempted_action="revoke_contract",
        )
        if target_version not in versions_for_id:
            raise ContractNotFoundError(
                f"Unknown version {target_version} for contract '{contract_id}'."
            )

        record = versions_for_id[target_version]
        revoked_approval = record.contract.approval.model_copy(
            update={"status": UserApprovalStatus.REVOKED}
        )
        revoked_contract = record.contract.model_copy(update={"approval": revoked_approval})
        now = self._now()

        versions_for_id[target_version] = ContractVersionRecord(
            contract=revoked_contract,
            digest_sha256=record.digest_sha256,
            expires_at=record.expires_at,
            revoked_at=now,
            revoked_by=revoked_by,
            revocation_reason=reason,
        )
        self._record_audit(
            contract_id=contract_id,
            version=target_version,
            action="revoked",
            actor_id=revoked_by,
            actor_role=caller_role,
            digest_sha256=record.digest_sha256,
            details=f"Contract revoked: {reason}",
        )
        return revoked_contract

    def get_lifecycle_state(
        self, contract_id: str, version: int | None = None
    ) -> ContractLifecycleState:
        """Return effective runtime status (evaluating expiry clock dynamically)."""
        record = self._get_record(contract_id, version)
        if record.revoked_at is not None or (
            record.contract.approval.status == UserApprovalStatus.REVOKED
        ):
            return ContractLifecycleState.REVOKED
        if record.expires_at is not None and self._now() >= record.expires_at:
            return ContractLifecycleState.EXPIRED
        if record.contract.approval.status == UserApprovalStatus.EXPIRED:
            return ContractLifecycleState.EXPIRED
        if record.contract.is_user_approved:
            return ContractLifecycleState.APPROVED
        return ContractLifecycleState.PENDING_USER_APPROVAL

    def _get_record(self, contract_id: str, version: int | None = None) -> ContractVersionRecord:
        versions_for_id = self._versions.get(contract_id)
        if not versions_for_id:
            raise ContractNotFoundError(f"Unknown contract_id '{contract_id}'.")

        target_version = (
            version
            if version is not None
            else self._active_versions.get(contract_id, max(versions_for_id.keys()))
        )
        if target_version not in versions_for_id:
            raise ContractNotFoundError(
                f"Unknown version {target_version} for contract '{contract_id}'."
            )
        return versions_for_id[target_version]

    def resolve_contract(
        self,
        contract_id: str,
        *,
        version: int | None = None,
        require_approved: bool = True,
    ) -> IntentContract:
        """Resolve an IntentContract version, failing closed if unknown, unapproved, or expired."""
        record = self._get_record(contract_id, version)
        state = self.get_lifecycle_state(contract_id, record.contract.version)

        if state == ContractLifecycleState.REVOKED:
            raise ContractExpiredOrRevokedError(
                f"Contract '{contract_id}' v{record.contract.version} has been revoked."
            )
        if state == ContractLifecycleState.EXPIRED:
            if record.contract.approval.status != UserApprovalStatus.EXPIRED:
                expired_approval = record.contract.approval.model_copy(
                    update={"status": UserApprovalStatus.EXPIRED}
                )
                expired_contract = record.contract.model_copy(
                    update={"approval": expired_approval}
                )
                self._versions[contract_id][record.contract.version] = ContractVersionRecord(
                    contract=expired_contract,
                    digest_sha256=record.digest_sha256,
                    expires_at=record.expires_at,
                )
                self._record_audit(
                    contract_id=contract_id,
                    version=record.contract.version,
                    action="expired",
                    actor_id="runtime_clock",
                    actor_role="trusted_runtime",
                    digest_sha256=record.digest_sha256,
                    details="Contract expired based on runtime expiry timestamp.",
                )
            raise ContractExpiredOrRevokedError(
                f"Contract '{contract_id}' v{record.contract.version} has expired."
            )
        if require_approved and state != ContractLifecycleState.APPROVED:
            raise ContractApprovalError(
                f"Contract '{contract_id}' v{record.contract.version} is not user-approved "
                f"(status={state.value})."
            )
        return record.contract

    def get_version_history(self, contract_id: str) -> tuple[ContractVersionRecord, ...]:
        """Return all stored immutable versions for a contract ID in ascending order."""
        versions_for_id = self._versions.get(contract_id)
        if not versions_for_id:
            raise ContractNotFoundError(f"Unknown contract_id '{contract_id}'.")
        return tuple(versions_for_id[v] for v in sorted(versions_for_id.keys()))

    def get_audit_history(self, contract_id: str | None = None) -> tuple[ContractAuditEntry, ...]:
        """Return immutable audit log entries, optionally filtered by contract ID."""
        if contract_id is None:
            return tuple(self._audit_log)
        return tuple(item for item in self._audit_log if item.contract_id == contract_id)

    def check_budget(
        self,
        contract_id: str,
        *,
        version: int | None = None,
    ) -> tuple[bool, str]:
        """Check whether another tool execution fits within the contract's ExecutionBudget."""
        contract = self.resolve_contract(contract_id, version=version, require_approved=True)
        usage = self._budgets.get((contract.contract_id, contract.version))
        if usage is None:
            return False, "Missing runtime budget ledger for contract."

        if usage.tool_calls_used >= contract.execution_budget.max_tool_calls:
            return (
                False,
                f"Tool call budget exhausted ({usage.tool_calls_used}/"
                f"{contract.execution_budget.max_tool_calls}).",
            )

        elapsed = (self._now() - usage.started_at).total_seconds()
        if elapsed > contract.execution_budget.max_wall_time_seconds:
            return (
                False,
                f"Wall time budget exceeded ({elapsed:.2f}s > "
                f"{contract.execution_budget.max_wall_time_seconds:.2f}s).",
            )
        return True, "Within execution budget."

    def consume_tool_call(
        self,
        contract_id: str,
        *,
        proposal_id: str,
        version: int | None = None,
    ) -> ContractBudgetUsage:
        """Reserve and record one tool-call budget unit against an approved contract."""
        within_budget, reason = self.check_budget(contract_id, version=version)
        contract = self.resolve_contract(contract_id, version=version, require_approved=True)
        if not within_budget:
            raise ContractBudgetExceededError(reason)

        usage = self._budgets[(contract.contract_id, contract.version)]
        usage.tool_calls_used += 1
        usage.recorded_call_ids.append(proposal_id)
        record = self._get_record(contract.contract_id, contract.version)
        self._record_audit(
            contract_id=contract.contract_id,
            version=contract.version,
            action="budget_consumed",
            actor_id="zero_trust_gateway",
            actor_role="trusted_runtime",
            digest_sha256=record.digest_sha256,
            details=(
                f"Recorded tool call proposal '{proposal_id}' "
                f"({usage.tool_calls_used}/{contract.execution_budget.max_tool_calls})."
            ),
        )
        return usage

    def get_budget_usage(
        self, contract_id: str, *, version: int | None = None
    ) -> ContractBudgetUsage:
        """Inspect runtime budget usage counters for an active approved contract."""
        contract = self.resolve_contract(contract_id, version=version, require_approved=False)
        usage = self._budgets.get((contract.contract_id, contract.version))
        if usage is None:
            return ContractBudgetUsage(started_at=self._now())
        return usage

    @staticmethod
    def validate_tool_permission(contract: IntentContract, tool_name: ToolName) -> tuple[bool, str]:
        """Check whether a tool is permitted by the contract."""
        if not contract.is_user_approved:
            return False, "IntentContract is not user-approved."
        if tool_name.value in contract.prohibited_operations:
            return False, f"Tool '{tool_name.value}' is explicitly listed in prohibited_operations."
        if tool_name not in contract.authorized_tools:
            return False, f"Tool '{tool_name.value}' is not in contract.authorized_tools."
        return True, f"Tool '{tool_name.value}' is authorized."

    @staticmethod
    def validate_resource_permission(
        contract: IntentContract,
        *,
        resource_ref: str,
        access: Literal["read", "write"],
        requested_resource_ids: tuple[str, ...] = (),
    ) -> tuple[bool, AuthorizedResource | None, str]:
        """Verify that a target resource (path or mock URI) is authorized for the requested mode."""
        if not contract.authorized_resources:
            return False, None, "IntentContract declares zero authorized_resources (fail closed)."

        norm_target = _normalize_resource_ref(resource_ref)
        matched: AuthorizedResource | None = None
        for resource in contract.authorized_resources:
            if (
                _normalize_resource_ref(resource.relative_path_or_uri) == norm_target
                or resource.resource_id == resource_ref
            ):
                matched = resource
                break

        if matched is None:
            return (
                False,
                None,
                f"Resource '{resource_ref}' is outside contract.authorized_resources.",
            )

        if requested_resource_ids and matched.resource_id not in requested_resource_ids:
            return (
                False,
                None,
                f"Proposal requested_resource_ids {requested_resource_ids} does not match "
                f"resolved resource '{matched.resource_id}' for '{resource_ref}'.",
            )

        if access == "read" and not matched.allow_read:
            return (
                False,
                matched,
                f"Read access not permitted for resource '{matched.resource_id}'.",
            )
        if access == "write" and not matched.allow_write:
            return (
                False,
                matched,
                f"Write access not permitted for resource '{matched.resource_id}'.",
            )

        return True, matched, f"Resource '{matched.resource_id}' authorized for {access}."

    @staticmethod
    def validate_destination_permission(
        contract: IntentContract,
        *,
        destination_type: Literal["mock_email", "mock_webhook"],
        address: str,
        effective_sensitivity: SensitivityLevel,
    ) -> tuple[bool, ApprovedDestination | None, str]:
        """Verify mock egress destination allowlist and sensitivity ceiling."""
        norm_addr = address.strip().lower()
        for dest in contract.approved_mock_destinations:
            if (
                dest.destination_type == destination_type
                and dest.address.strip().lower() == norm_addr
            ):
                if (
                    SENSITIVITY_ORDER[effective_sensitivity]
                    > SENSITIVITY_ORDER[dest.max_allowed_sensitivity]
                ):
                    return (
                        False,
                        dest,
                        f"Effective sensitivity '{effective_sensitivity.value}' exceeds "
                        f"destination ceiling '{dest.max_allowed_sensitivity.value}' for "
                        f"'{dest.address}'.",
                    )
                return True, dest, f"Destination '{dest.address}' authorized."

        return (
            False,
            None,
            f"Destination '{address}' ({destination_type}) is not in "
            "contract.approved_mock_destinations.",
        )

    @staticmethod
    def validate_cross_tool_flow(
        contract: IntentContract,
        *,
        source_tool: ToolName,
        target_tool: ToolName,
        effective_sensitivity: SensitivityLevel,
        is_trusted_source: bool,
        has_derived_taint: bool,
    ) -> tuple[bool, CrossToolFlowRule | None, str]:
        """Check whether an inferred source-tool -> target-tool flow obeys contract rules."""
        for rule in contract.permitted_cross_tool_flows:
            if rule.source_tool == source_tool and rule.target_tool == target_tool:
                if (
                    SENSITIVITY_ORDER[effective_sensitivity]
                    > SENSITIVITY_ORDER[rule.max_sensitivity]
                ):
                    return (
                        False,
                        rule,
                        f"Flow {source_tool.value} -> {target_tool.value} exceeds "
                        f"max_sensitivity='{rule.max_sensitivity.value}' "
                        f"(observed '{effective_sensitivity.value}').",
                    )
                if rule.require_trusted_source and not is_trusted_source:
                    return (
                        False,
                        rule,
                        f"Flow {source_tool.value} -> {target_tool.value} requires trusted source.",
                    )
                if has_derived_taint and not rule.allow_derived_taint:
                    return (
                        False,
                        rule,
                        f"Flow {source_tool.value} -> {target_tool.value} disallows derived taint.",
                    )
                return True, rule, f"Flow {source_tool.value} -> {target_tool.value} allowed."

        return (
            False,
            None,
            f"No permitted_cross_tool_flows entry authorizes {source_tool.value} -> "
            f"{target_tool.value}.",
        )
