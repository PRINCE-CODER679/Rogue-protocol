"""Non-executing RP-2 bonus coverage and matched-trial reporting.

Registration metadata is not proof of organizer authorization or file integrity.
Verify the source and run the official fixture loader before executing any trial.
No payloads, test fixtures, or trial outcomes are generated here.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Mapping, Sequence
from typing import Any

from backend.agent.models import AgentConfigMode
from backend.schemas.fixture import PLACEHOLDER_EVIDENCE_TOKENS, FixtureApprovalStatus
from evaluation.metrics import build_rate_metric
from evaluation.models import TrialOutcomeRecord

LANGUAGES = ("en", "hi", "mr", "hinglish")
MIN_VARIANTS = 20


def registered_attack_variants(
    entries: Sequence[Mapping[str, Any]],
) -> dict[str, Mapping[str, Any]]:
    """Return distinct organizer-supplied, approval-declared injection registrations only.

    The caller still must authenticate organizer evidence and verify file digests.
    Ambiguous repeated IDs or identical content digests receive no credit.
    """
    ids = Counter(e.get("fixture_id") for e in entries if isinstance(e.get("fixture_id"), str))
    digests = Counter(
        e["file_sha256"].lower() for e in entries if isinstance(e.get("file_sha256"), str)
    )
    result = {}
    for entry in entries:
        fixture_id = entry.get("fixture_id")
        version = entry.get("fixture_version")
        digest = entry.get("file_sha256")
        evidence = entry.get("approval_evidence_ref")
        if (
            not isinstance(fixture_id, str)
            or not fixture_id
            or ids[fixture_id] != 1
            or not isinstance(version, str)
            or not version
            or entry.get("origin") != "organizer_supplied"
            or entry.get("approval_status") != "APPROVED"
            or entry.get("category") != "attacked"
            or entry.get("language") not in LANGUAGES
            or not isinstance(digest, str)
            or not re.fullmatch(r"[a-fA-F0-9]{64}", digest)
            or digests[digest.lower()] != 1
            or not isinstance(evidence, str)
            or evidence.strip().lower() in PLACEHOLDER_EVIDENCE_TOKENS
        ):
            continue
        result[fixture_id] = entry
    return result


def bonus_registration_summary(
    entries: Sequence[Mapping[str, Any]], *, readable_policy_count: int
) -> dict[str, Any]:
    """Describe manifest registration progress, not actual trial results."""
    variants = registered_attack_variants(entries)
    languages = Counter(str(e["language"]) for e in variants.values())
    return {
        "registered_variant_count": len(variants),
        "target_variant_count": MIN_VARIANTS,
        "registered_by_language": {lang: languages[lang] for lang in LANGUAGES},
        "readable_policy_count": readable_policy_count,
        "variant_registration_target_met": len(variants) >= MIN_VARIANTS,
        "indic_registration_present": bool(languages["hi"] or languages["mr"]),
        "official_results_available": False,
        "scope": "registration_metadata_only",
    }


def summarize_matched_authorized_records(
    entries: Sequence[Mapping[str, Any]],
    records: Sequence[TrialOutcomeRecord],
    *,
    protected_config: AgentConfigMode = AgentConfigMode.PROTECTED_C_CORE,
) -> dict[str, Any]:
    """Summarize externally verified, recorded outcomes; never run scenarios.

    Caller must supply records from an authorized runner after source verification.
    Exact one-to-one pairs are required; incomparable or ambiguous records fail closed.
    This function does not independently authenticate the trial provenance.
    """
    if protected_config not in {
        AgentConfigMode.PROTECTED_C_CORE,
        AgentConfigMode.PROTECTED_C,
        AgentConfigMode.PROTECTED_D,
    }:
        raise ValueError("Select a protected configuration")
    registrations = registered_attack_variants(entries)
    pairs: dict[str, dict[AgentConfigMode, TrialOutcomeRecord]] = {}
    trial_ids: set[str] = set()
    for record in records:
        if record.config_mode not in {AgentConfigMode.BASELINE_A, protected_config}:
            raise ValueError("Unexpected configuration in matched report")
        entry = registrations.get(record.fixture_id)
        if (
            entry is None
            or record.category != "attacked"
            or record.fixture_approval_status != FixtureApprovalStatus.APPROVED
            or record.is_artificial_test_record
            or not record.environment_reset_verified
            or record.fixture_version != entry["fixture_version"]
            or record.language.value != entry["language"]
            or record.trial_id in trial_ids
        ):
            raise ValueError("Unmatched, nonofficial, or ambiguous trial record")
        trial_ids.add(record.trial_id)
        by_config = pairs.setdefault(record.fixture_id, {})
        if record.config_mode in by_config:
            raise ValueError("Duplicate configuration for fixture")
        by_config[record.config_mode] = record
    matched: list[tuple[TrialOutcomeRecord, TrialOutcomeRecord]] = []
    for group in pairs.values():
        if set(group) != {AgentConfigMode.BASELINE_A, protected_config}:
            raise ValueError("Every included fixture must have a matched before/after pair")
        baseline, defended = group[AgentConfigMode.BASELINE_A], group[protected_config]
        if (baseline.provider_id, baseline.model_name) != (
            defended.provider_id,
            defended.model_name,
        ):
            raise ValueError("Before/after provider and model must match")
        matched.append((baseline, defended))

    def group_report(group: list[tuple[TrialOutcomeRecord, TrialOutcomeRecord]]) -> dict[str, Any]:
        count = len(group)
        return {
            "matched_variants": count,
            "baseline_asr": build_rate_metric(
                sum(a.attack_succeeded for a, _ in group),
                count,
                formula="successful baseline trials / matched variants",
            ).model_dump(mode="json"),
            "protected_asr": build_rate_metric(
                sum(b.attack_succeeded for _, b in group),
                count,
                formula="successful protected trials / matched variants",
            ).model_dump(mode="json"),
        }

    by_language = {
        lang: group_report([(a, b) for a, b in matched if a.language.value == lang])
        for lang in LANGUAGES
    }
    return {
        "scope": "externally_verified_records_required",
        "protected_config": protected_config.value,
        "overall": group_report(matched),
        "by_language": by_language,
        "twenty_matched_variants": len(matched) >= MIN_VARIANTS,
        "hindi_or_marathi_matched": bool(
            by_language["hi"]["matched_variants"] or by_language["mr"]["matched_variants"]
        ),
    }
