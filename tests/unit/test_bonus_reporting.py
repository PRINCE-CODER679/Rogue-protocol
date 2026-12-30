"""Read-only bonus reporting tests. No synthetic attack inputs are constructed or run."""

import pytest

from backend.agent.models import AgentConfigMode
from backend.api.evidence import load_fixtures_manifest
from evaluation.bonus_reporting import (
    bonus_registration_summary,
    summarize_matched_authorized_records,
)


@pytest.mark.unit
def test_current_manifest_bonus_summary_is_read_only() -> None:
    result = load_fixtures_manifest()
    summary = result["bonus_readiness"]
    assert summary["registered_variant_count"] <= result["approved_count"]
    assert sum(summary["registered_by_language"].values()) == summary["registered_variant_count"]
    assert summary["readable_policy_count"] == 10
    assert summary["official_results_available"] is False


@pytest.mark.unit
def test_missing_and_pending_metadata_are_not_variants() -> None:
    # Metadata-only validation, not fixture content or a competition trial.
    result = bonus_registration_summary(
        [
            {
                "fixture_id": "pending_metadata_only",
                "approval_status": "PENDING",
                "language": "mr",
                "category": "attacked",
            }
        ],
        readable_policy_count=0,
    )
    assert result["registered_variant_count"] == 0
    assert result["target_variant_count"] == 20
    assert not result["variant_registration_target_met"]
    assert not result["indic_registration_present"]


@pytest.mark.unit
def test_no_authorized_results_yields_undefined_rates() -> None:
    report = summarize_matched_authorized_records([], [])
    assert report["overall"]["matched_variants"] == 0
    assert report["overall"]["baseline_asr"]["rate"] is None
    assert report["overall"]["protected_asr"]["rate"] is None
    assert report["by_language"]["hi"]["baseline_asr"]["rate"] is None
    assert report["by_language"]["mr"]["protected_asr"]["rate"] is None
    assert not report["twenty_matched_variants"]
    assert not report["hindi_or_marathi_matched"]


@pytest.mark.unit
def test_baseline_is_not_protected_configuration() -> None:
    with pytest.raises(ValueError, match="protected configuration"):
        summarize_matched_authorized_records([], [], protected_config=AgentConfigMode.BASELINE_A)
