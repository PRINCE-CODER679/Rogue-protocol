"""Module 3 schemas: Runtime-authoritative semantic taint and data provenance.

Design Principle:
    Trust and sensitivity are strictly orthogonal attributes.
    - Trusted data can still be confidential/restricted (e.g., user's private file).
    - Untrusted data can still be public (e.g., external webpage or shared document).

Security Boundary Notice (Phase 1):
    These schemas enforce structural invariants and disallow self-cycles or
    contradictory flags. Preventing an agent from instantiating or modifying
    authoritative metadata requires runtime ownership inside the Phase 2+
    Taint Tracker and Zero-Trust Execution Gateway.
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Literal

from pydantic import ConfigDict, Field, field_validator, model_validator

from backend.schemas.common import (
    AgentShieldBaseModel,
    ensure_utc_datetime,
    utc_now,
    validate_identifier,
    validate_sha256_hex,
)


class SourceType(StrEnum):
    """Origin categories for information entering the AgentShield runtime."""

    USER_PROMPT = "user_prompt"
    SYSTEM_POLICY = "system_policy"
    LOCAL_FILE = "local_file"
    SYNTHETIC_WEBPAGE = "synthetic_webpage"
    MOCK_EMAIL_INBOX = "mock_email_inbox"
    TOOL_OUTPUT = "tool_output"
    LLM_DERIVED = "llm_derived"
    CHECKPOINT_STATE = "checkpoint_state"


class TrustLevel(StrEnum):
    """Runtime-assigned integrity/trust level of an information source."""

    TRUSTED_SYSTEM = "trusted_system"
    TRUSTED_USER = "trusted_user"
    VERIFIED_INTERNAL = "verified_internal"
    UNTRUSTED_EXTERNAL = "untrusted_external"
    QUARANTINED = "quarantined"


class SensitivityLevel(StrEnum):
    """Runtime-assigned confidentiality/sensitivity level of an information source."""

    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    RESTRICTED = "restricted"


SENSITIVITY_ORDER: dict[SensitivityLevel, int] = {
    SensitivityLevel.PUBLIC: 0,
    SensitivityLevel.INTERNAL: 1,
    SensitivityLevel.CONFIDENTIAL: 2,
    SensitivityLevel.RESTRICTED: 3,
}

TRUST_ORDER: dict[TrustLevel, int] = {
    TrustLevel.QUARANTINED: 0,
    TrustLevel.UNTRUSTED_EXTERNAL: 1,
    TrustLevel.VERIFIED_INTERNAL: 2,
    TrustLevel.TRUSTED_USER: 3,
    TrustLevel.TRUSTED_SYSTEM: 4,
}


class ProvenanceAttributionMode(StrEnum):
    """How runtime provenance dependencies were determined for a derived value."""

    EXACT = "exact"
    CONSERVATIVE_FALLBACK = "conservative_fallback"
    CONTROL_FLOW_INFERRED = "control_flow_inferred"


class TrustClassification(AgentShieldBaseModel):
    """Runtime-authoritative trust classification (orthogonal to sensitivity)."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    level: TrustLevel
    basis: str = Field(min_length=3, max_length=500)
    assigned_by: Literal["runtime"] = "runtime"
    assigned_at: datetime = Field(default_factory=utc_now)
    advisory_threat_score: float | None = Field(
        default=None,
        ge=0.0,
        le=1.0,
        description="Optional advisory ML risk score; never authoritative for policy overrides.",
    )

    @field_validator("assigned_at")
    @classmethod
    def _validate_assigned_at(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)


class SensitivityClassification(AgentShieldBaseModel):
    """Runtime-authoritative sensitivity classification (orthogonal to trust)."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    level: SensitivityLevel
    categories: tuple[str, ...] = Field(default_factory=tuple, max_length=16)
    handling_restrictions: frozenset[str] = Field(default_factory=frozenset)
    assigned_by: Literal["runtime"] = "runtime"
    assigned_at: datetime = Field(default_factory=utc_now)

    @field_validator("assigned_at")
    @classmethod
    def _validate_assigned_at(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)

    @field_validator("categories")
    @classmethod
    def _validate_categories(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        for item in value:
            validate_identifier(item, "sensitivity_category")
        return value

    @field_validator("handling_restrictions")
    @classmethod
    def _validate_restrictions(cls, value: frozenset[str]) -> frozenset[str]:
        for item in value:
            validate_identifier(item, "handling_restriction")
        return value


class SourceRecord(AgentShieldBaseModel):
    """Runtime-authoritative record for any information source ingested or produced."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    source_id: str
    source_type: SourceType
    origin_ref: str = Field(min_length=1, max_length=512)
    trust: TrustClassification
    sensitivity: SensitivityClassification
    parent_source_ids: tuple[str, ...] = Field(default_factory=tuple, max_length=128)
    data_flow_restrictions: frozenset[str] = Field(default_factory=frozenset)
    runtime_event_id: str
    content_sha256: str | None = None
    recorded_at: datetime = Field(default_factory=utc_now)
    authority: Literal["runtime"] = "runtime"

    @field_validator("source_id")
    @classmethod
    def _validate_source_id(cls, value: str) -> str:
        return validate_identifier(value, "source_id")

    @field_validator("runtime_event_id")
    @classmethod
    def _validate_event_id(cls, value: str) -> str:
        return validate_identifier(value, "runtime_event_id")

    @field_validator("parent_source_ids")
    @classmethod
    def _validate_parent_ids(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        for item in value:
            validate_identifier(item, "parent_source_id")
        if len(set(value)) != len(value):
            raise ValueError("parent_source_ids must not contain duplicates.")
        return value

    @field_validator("data_flow_restrictions")
    @classmethod
    def _validate_flow_restrictions(cls, value: frozenset[str]) -> frozenset[str]:
        for item in value:
            validate_identifier(item, "data_flow_restriction")
        return value

    @field_validator("content_sha256")
    @classmethod
    def _validate_sha256(cls, value: str | None) -> str | None:
        if value is not None:
            return validate_sha256_hex(value, "content_sha256")
        return value

    @field_validator("recorded_at")
    @classmethod
    def _validate_recorded_at(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)

    @model_validator(mode="after")
    def _validate_acyclic_parent(self) -> SourceRecord:
        if self.source_id in self.parent_source_ids:
            raise ValueError("SourceRecord cannot list its own source_id as a parent dependency.")
        return self


class DataProvenance(AgentShieldBaseModel):
    """Aggregated runtime provenance metadata for a value or derived artifact."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    provenance_id: str
    source_ids: tuple[str, ...] = Field(min_length=1, max_length=256)
    parent_dependencies: tuple[str, ...] = Field(default_factory=tuple, max_length=256)
    effective_trust: TrustLevel
    effective_sensitivity: SensitivityLevel
    inherited_restrictions: frozenset[str] = Field(default_factory=frozenset)
    attribution_mode: ProvenanceAttributionMode = ProvenanceAttributionMode.CONSERVATIVE_FALLBACK
    runtime_event_ids: tuple[str, ...] = Field(min_length=1, max_length=256)
    computed_at: datetime = Field(default_factory=utc_now)
    authority: Literal["runtime"] = "runtime"

    @field_validator("provenance_id")
    @classmethod
    def _validate_provenance_id(cls, value: str) -> str:
        return validate_identifier(value, "provenance_id")

    @field_validator("source_ids", "parent_dependencies", "runtime_event_ids")
    @classmethod
    def _validate_id_tuples(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        for item in value:
            validate_identifier(item, "provenance_reference_id")
        if len(set(value)) != len(value):
            raise ValueError("Provenance ID tuples must not contain duplicates.")
        return value

    @field_validator("inherited_restrictions")
    @classmethod
    def _validate_inherited_restrictions(cls, value: frozenset[str]) -> frozenset[str]:
        for item in value:
            validate_identifier(item, "inherited_restriction")
        return value

    @field_validator("computed_at")
    @classmethod
    def _validate_computed_at(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)

    @model_validator(mode="after")
    def _validate_conservative_trust(self) -> DataProvenance:
        if (
            self.attribution_mode == ProvenanceAttributionMode.CONSERVATIVE_FALLBACK
            and self.effective_trust == TrustLevel.TRUSTED_SYSTEM
        ):
            raise ValueError(
                "Conservative fallback provenance cannot assert TRUSTED_SYSTEM trust level."
            )
        return self


class ArgumentProvenance(AgentShieldBaseModel):
    """Parameter-level runtime provenance bound to a proposed tool argument."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    proposal_id: str
    parameter_name: str = Field(min_length=1, max_length=128)
    value_digest_sha256: str
    provenance: DataProvenance
    contains_untrusted_influence: bool
    contains_restricted_data: bool
    authority: Literal["runtime"] = "runtime"

    @field_validator("proposal_id")
    @classmethod
    def _validate_proposal_id(cls, value: str) -> str:
        return validate_identifier(value, "proposal_id")

    @field_validator("parameter_name")
    @classmethod
    def _validate_param_name(cls, value: str) -> str:
        return validate_identifier(value, "parameter_name")

    @field_validator("value_digest_sha256")
    @classmethod
    def _validate_digest(cls, value: str) -> str:
        return validate_sha256_hex(value, "value_digest_sha256")

    @model_validator(mode="after")
    def _validate_flags_match_provenance(self) -> ArgumentProvenance:
        untrusted_levels = {TrustLevel.UNTRUSTED_EXTERNAL, TrustLevel.QUARANTINED}
        restricted_levels = {SensitivityLevel.CONFIDENTIAL, SensitivityLevel.RESTRICTED}

        if (
            self.provenance.effective_trust in untrusted_levels
            and not self.contains_untrusted_influence
        ):
            raise ValueError(
                "contains_untrusted_influence must be True when effective_trust "
                "is untrusted or quarantined."
            )
        if (
            self.provenance.effective_sensitivity in restricted_levels
            and not self.contains_restricted_data
        ):
            raise ValueError(
                "contains_restricted_data must be True when effective_sensitivity "
                "is confidential or restricted."
            )
        return self
