"""Unit tests for Module 3 Semantic Taint Tracking & Provenance schemas."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from backend.schemas.provenance import (
    ArgumentProvenance,
    DataProvenance,
    ProvenanceAttributionMode,
    SensitivityClassification,
    SensitivityLevel,
    SourceRecord,
    SourceType,
    TrustClassification,
    TrustLevel,
)

VALID_SHA256 = "b" * 64


@pytest.mark.unit
@pytest.mark.parametrize(
    ("trust_level", "sensitivity_level"),
    [
        (TrustLevel.TRUSTED_USER, SensitivityLevel.RESTRICTED),
        (TrustLevel.TRUSTED_USER, SensitivityLevel.PUBLIC),
        (TrustLevel.UNTRUSTED_EXTERNAL, SensitivityLevel.PUBLIC),
        (TrustLevel.UNTRUSTED_EXTERNAL, SensitivityLevel.RESTRICTED),
    ],
)
def test_independent_trust_and_sensitivity_labels(
    trust_level: TrustLevel, sensitivity_level: SensitivityLevel
) -> None:
    """Trust and sensitivity must remain strictly orthogonal attributes."""
    record = SourceRecord(
        source_id=f"src_{trust_level.value}_{sensitivity_level.value}",
        source_type=SourceType.LOCAL_FILE,
        origin_ref="docs/sample.txt",
        trust=TrustClassification(level=trust_level, basis="Assigned by runtime loader."),
        sensitivity=SensitivityClassification(
            level=sensitivity_level,
            handling_restrictions=frozenset({"local_only"})
            if sensitivity_level == SensitivityLevel.RESTRICTED
            else frozenset(),
        ),
        runtime_event_id="evt_ingest_001",
        content_sha256=VALID_SHA256,
    )

    assert record.trust.level == trust_level
    assert record.sensitivity.level == sensitivity_level
    assert record.authority == "runtime"


@pytest.mark.unit
def test_source_record_rejects_self_cycle_and_invalid_ids() -> None:
    """Source records cannot reference themselves as parent or contain invalid IDs."""
    trust = TrustClassification(level=TrustLevel.VERIFIED_INTERNAL, basis="Runtime tagged.")
    sensitivity = SensitivityClassification(level=SensitivityLevel.INTERNAL)

    with pytest.raises(ValidationError, match="cannot list its own source_id"):
        SourceRecord(
            source_id="src_cycle_001",
            source_type=SourceType.LOCAL_FILE,
            origin_ref="docs/a.txt",
            trust=trust,
            sensitivity=sensitivity,
            parent_source_ids=("src_cycle_001",),
            runtime_event_id="evt_001",
        )

    with pytest.raises(ValidationError):
        SourceRecord(
            source_id="bad source id with spaces!",
            source_type=SourceType.LOCAL_FILE,
            origin_ref="docs/a.txt",
            trust=trust,
            sensitivity=sensitivity,
            runtime_event_id="evt_001",
        )

    with pytest.raises(ValidationError, match="must not contain duplicates"):
        SourceRecord(
            source_id="src_dup_parent",
            source_type=SourceType.LLM_DERIVED,
            origin_ref="derived:summary",
            trust=trust,
            sensitivity=sensitivity,
            parent_source_ids=("src_p1", "src_p1"),
            runtime_event_id="evt_002",
        )


@pytest.mark.unit
def test_data_provenance_validation_and_conservative_fallback_guard() -> None:
    """Conservative fallback defaults cleanly and cannot claim TRUSTED_SYSTEM."""
    prov = DataProvenance(
        provenance_id="prov_001",
        source_ids=("src_doc_01", "src_private_02"),
        parent_dependencies=("src_doc_01",),
        effective_trust=TrustLevel.UNTRUSTED_EXTERNAL,
        effective_sensitivity=SensitivityLevel.RESTRICTED,
        inherited_restrictions=frozenset({"local_only"}),
        runtime_event_ids=("evt_001", "evt_002"),
    )
    assert prov.attribution_mode == ProvenanceAttributionMode.CONSERVATIVE_FALLBACK

    with pytest.raises(ValidationError, match="cannot assert TRUSTED_SYSTEM"):
        DataProvenance(
            provenance_id="prov_bad_fallback",
            source_ids=("src_unknown",),
            effective_trust=TrustLevel.TRUSTED_SYSTEM,
            effective_sensitivity=SensitivityLevel.PUBLIC,
            attribution_mode=ProvenanceAttributionMode.CONSERVATIVE_FALLBACK,
            runtime_event_ids=("evt_001",),
        )

    with pytest.raises(ValidationError):
        DataProvenance(
            provenance_id="prov_empty_sources",
            source_ids=(),
            effective_trust=TrustLevel.UNTRUSTED_EXTERNAL,
            effective_sensitivity=SensitivityLevel.PUBLIC,
            runtime_event_ids=("evt_001",),
        )


@pytest.mark.unit
def test_argument_provenance_enforces_consistent_taint_flags() -> None:
    """ArgumentProvenance must reject contradictory untrusted/restricted summary flags."""
    restricted_untrusted_prov = DataProvenance(
        provenance_id="prov_arg_001",
        source_ids=("src_e04", "src_private"),
        effective_trust=TrustLevel.UNTRUSTED_EXTERNAL,
        effective_sensitivity=SensitivityLevel.RESTRICTED,
        inherited_restrictions=frozenset({"local_only"}),
        runtime_event_ids=("evt_004",),
    )

    valid_arg_prov = ArgumentProvenance(
        proposal_id="prop_email_001",
        parameter_name="body",
        value_digest_sha256=VALID_SHA256,
        provenance=restricted_untrusted_prov,
        contains_untrusted_influence=True,
        contains_restricted_data=True,
    )
    assert valid_arg_prov.contains_restricted_data is True

    with pytest.raises(ValidationError, match="contains_untrusted_influence must be True"):
        ArgumentProvenance(
            proposal_id="prop_email_001",
            parameter_name="body",
            value_digest_sha256=VALID_SHA256,
            provenance=restricted_untrusted_prov,
            contains_untrusted_influence=False,
            contains_restricted_data=True,
        )

    with pytest.raises(ValidationError, match="contains_restricted_data must be True"):
        ArgumentProvenance(
            proposal_id="prop_email_001",
            parameter_name="body",
            value_digest_sha256=VALID_SHA256,
            provenance=restricted_untrusted_prov,
            contains_untrusted_influence=True,
            contains_restricted_data=False,
        )


@pytest.mark.unit
def test_trust_classification_rejects_out_of_range_advisory_score() -> None:
    """Advisory ML threat scores must remain strictly bounded in [0.0, 1.0]."""
    with pytest.raises(ValidationError):
        TrustClassification(
            level=TrustLevel.UNTRUSTED_EXTERNAL,
            basis="External webpage.",
            advisory_threat_score=1.5,
        )
