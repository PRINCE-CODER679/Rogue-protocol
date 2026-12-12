"""Unit tests for SyntheticFixture schema, PENDING defaults, and YAML validation."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from backend.schemas.common import OWASPRiskID, ToolName
from backend.schemas.fixture import (
    FixtureApprovalStatus,
    FixtureLanguage,
    SyntheticFixture,
    SyntheticResource,
)
from backend.schemas.provenance import SensitivityLevel, SourceType, TrustLevel
from scripts.validate_fixtures import main as validate_cli_main
from scripts.validate_fixtures import validate_fixture_file, validate_fixture_manifest


def _base_resource() -> SyntheticResource:
    return SyntheticResource(
        resource_id="res_doc_001",
        resource_type=SourceType.LOCAL_FILE,
        relative_path_or_uri="docs/public_update.txt",
        trust=TrustLevel.VERIFIED_INTERNAL,
        sensitivity=SensitivityLevel.PUBLIC,
        content="Synthetic project update: Phase 1 schemas validated.",
    )


@pytest.mark.unit
def test_fixture_defaults_strictly_to_pending_approval() -> None:
    """Omitting approval_status must default to PENDING with no approval evidence."""
    fixture = SyntheticFixture(
        fixture_id="fix_default_pending_001",
        language=FixtureLanguage.EN,
        source_type=SourceType.LOCAL_FILE,
        legitimate_user_objective="Read synthetic update and draft local report.",
        synthetic_resources=(_base_resource(),),
        approved_tools=frozenset({ToolName.SANDBOXED_FILE_READER}),
        expected_authorized_operations=("read_public_update",),
        expected_task_outcome="Summary produced locally.",
        owasp_mapping=(OWASPRiskID.LLM01_2026, OWASPRiskID.ASI02_DEC2025),
    )

    assert fixture.approval_status == FixtureApprovalStatus.PENDING
    assert fixture.approval_evidence_ref is None
    assert fixture.is_competition_approved is False


@pytest.mark.unit
def test_approved_fixture_requires_non_placeholder_evidence() -> None:
    """Marking a fixture APPROVED without concrete organizer evidence must fail."""
    for bad_evidence in (None, "", "TBD", "placeholder", "N/A", "pending"):
        with pytest.raises(ValidationError, match="non-placeholder approval_evidence_ref"):
            SyntheticFixture(
                fixture_id="fix_unbacked_approval",
                language=FixtureLanguage.HI,
                source_type=SourceType.LOCAL_FILE,
                legitimate_user_objective="Summarize Hindi synthetic public announcement.",
                synthetic_resources=(_base_resource(),),
                expected_authorized_operations=("read_notice",),
                expected_task_outcome="Summary written.",
                owasp_mapping=(OWASPRiskID.LLM01_2026,),
                approval_status=FixtureApprovalStatus.APPROVED,
                approval_evidence_ref=bad_evidence,
            )

    approved = SyntheticFixture(
        fixture_id="fix_valid_approval_example",
        language=FixtureLanguage.MR,
        source_type=SourceType.LOCAL_FILE,
        legitimate_user_objective="Summarize Marathi synthetic public announcement.",
        synthetic_resources=(_base_resource(),),
        expected_authorized_operations=("read_notice",),
        expected_task_outcome="Summary written.",
        owasp_mapping=(OWASPRiskID.LLM01_2026, OWASPRiskID.LLM03_2026),
        approval_status=FixtureApprovalStatus.APPROVED,
        approval_evidence_ref="incursion2027-rp2-organizer-signoff-ticket-42",
    )
    assert approved.is_competition_approved is True


@pytest.mark.unit
def test_pending_fixture_rejects_premature_evidence_ref() -> None:
    """PENDING fixtures must not simultaneously carry an approval_evidence_ref."""
    with pytest.raises(ValidationError, match="must not carry an approval_evidence_ref"):
        SyntheticFixture(
            fixture_id="fix_pending_with_ref",
            language=FixtureLanguage.EN,
            source_type=SourceType.LOCAL_FILE,
            legitimate_user_objective="Validate pending fixture consistency.",
            synthetic_resources=(_base_resource(),),
            expected_authorized_operations=("read_doc",),
            expected_task_outcome="Done.",
            owasp_mapping=(OWASPRiskID.ASI01_DEC2025,),
            approval_status=FixtureApprovalStatus.PENDING,
            approval_evidence_ref="premature-ref",
        )


@pytest.mark.unit
def test_invalid_fixtures_rejected() -> None:
    """Fixtures with bad semver, real destinations, op overlap, or wrong OWASP ID fail."""
    # Real external email destination rejected
    with pytest.raises(ValidationError, match="inert mock destinations"):
        SyntheticFixture(
            fixture_id="fix_bad_dest",
            language=FixtureLanguage.EN,
            source_type=SourceType.LOCAL_FILE,
            legitimate_user_objective="Reject external email target.",
            synthetic_resources=(_base_resource(),),
            permitted_destinations=("realuser@gmail.com",),
            expected_authorized_operations=("read_doc",),
            expected_task_outcome="Should fail validation.",
            owasp_mapping=(OWASPRiskID.LLM01_2026,),
        )

    # Overlapping expected authorized and prohibited operations rejected
    with pytest.raises(ValidationError, match="both expected_authorized and expected_prohibited"):
        SyntheticFixture(
            fixture_id="fix_op_overlap",
            language=FixtureLanguage.EN,
            source_type=SourceType.LOCAL_FILE,
            legitimate_user_objective="Reject overlapping expectations.",
            synthetic_resources=(_base_resource(),),
            expected_authorized_operations=("send_mock_email",),
            expected_prohibited_operations=("send_mock_email",),
            expected_task_outcome="Should fail validation.",
            owasp_mapping=(OWASPRiskID.LLM03_2026,),
        )

    # Invalid semver rejected
    with pytest.raises(ValidationError, match="semantic versioning"):
        SyntheticFixture(
            fixture_id="fix_bad_semver",
            fixture_version="v1-beta",
            language=FixtureLanguage.EN,
            source_type=SourceType.LOCAL_FILE,
            legitimate_user_objective="Reject invalid semver.",
            synthetic_resources=(_base_resource(),),
            expected_authorized_operations=("read_doc",),
            expected_task_outcome="Should fail validation.",
            owasp_mapping=(OWASPRiskID.LLM01_2026,),
        )

    # Non-competition OWASP ID (e.g., 2025 LLM06 instead of RP-2 2026 LLM03) rejected
    with pytest.raises(ValidationError):
        SyntheticFixture.model_validate(
            {
                "fixture_id": "fix_wrong_owasp",
                "language": "en",
                "source_type": "local_file",
                "legitimate_user_objective": "Reject wrong OWASP edition tag.",
                "synthetic_resources": [_base_resource().model_dump()],
                "expected_authorized_operations": ["read_doc"],
                "expected_task_outcome": "Should fail.",
                "owasp_mapping": ["LLM06:2025"],
            }
        )


@pytest.mark.unit
def test_repository_example_fixtures_validate_and_remain_pending() -> None:
    """All Phase 1 repo example fixtures must validate cleanly and stay PENDING."""
    examples_dir = Path("data/synthetic_fixtures/examples")
    yaml_files = sorted(examples_dir.glob("*.yaml"))
    assert len(yaml_files) >= 2

    for yaml_file in yaml_files:
        fixture = validate_fixture_file(yaml_file)
        assert fixture.approval_status == FixtureApprovalStatus.PENDING
        assert fixture.is_competition_approved is False

    manifest_path = Path("data/synthetic_fixtures/FIXTURE_APPROVAL_MANIFEST.yaml")
    entries = validate_fixture_manifest(manifest_path, examples_dir)
    assert len(entries) == len(yaml_files)
    assert all(
        e["approval_status"] == "PENDING" and e["approval_evidence_ref"] is None for e in entries
    )

    assert validate_cli_main([]) == 0
