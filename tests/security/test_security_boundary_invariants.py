"""Security-boundary invariant tests for AgentShield Phase 1 schemas and interfaces.

Important Scope Disclosure:
    Passing these tests confirms Phase 1 schema-level and interface-level fail-closed
    invariants ONLY. Full runtime taint propagation, gateway mediation, and recovery
    enforcement are implemented and tested in Phases 2-4.
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from backend.schemas.common import OWASPRiskID, ToolName
from backend.schemas.forensic import ForensicEvent, ForensicEventType
from backend.schemas.policy import DecisionOutcome, PolicyDecision
from backend.schemas.provenance import (
    DataProvenance,
    SensitivityClassification,
    SensitivityLevel,
    SourceRecord,
    SourceType,
    TrustClassification,
    TrustLevel,
)
from backend.schemas.recovery import ExecutionCheckpoint


@pytest.mark.security
def test_no_shell_or_unrestricted_network_tools_in_canonical_enum() -> None:
    """ToolName must never expose shell, subprocess, or live external network tools."""
    forbidden_substrings = ("shell", "bash", "cmd", "powershell", "exec", "curl", "http_live")
    for tool in ToolName:
        assert not any(bad in tool.value.lower() for bad in forbidden_substrings)


@pytest.mark.security
def test_runtime_authority_fields_cannot_be_forged_to_agent() -> None:
    """Runtime-authoritative models must reject forged authority='agent' values."""
    with pytest.raises(ValidationError):
        TrustClassification.model_validate(
            {
                "level": TrustLevel.TRUSTED_USER.value,
                "basis": "Spoofed by agent",
                "assigned_by": "agent",
            }
        )

    with pytest.raises(ValidationError):
        SensitivityClassification.model_validate(
            {
                "level": SensitivityLevel.PUBLIC.value,
                "assigned_by": "agent",
            }
        )

    with pytest.raises(ValidationError):
        SourceRecord.model_validate(
            {
                "source_id": "src_forged",
                "source_type": SourceType.LOCAL_FILE.value,
                "origin_ref": "docs/private.txt",
                "trust": {
                    "level": TrustLevel.TRUSTED_USER.value,
                    "basis": "Attempted forgery",
                },
                "sensitivity": {"level": SensitivityLevel.PUBLIC.value},
                "runtime_event_id": "evt_001",
                "authority": "agent",
            }
        )

    with pytest.raises(ValidationError):
        DataProvenance.model_validate(
            {
                "provenance_id": "prov_forged",
                "source_ids": ["src_001"],
                "effective_trust": TrustLevel.TRUSTED_USER.value,
                "effective_sensitivity": SensitivityLevel.PUBLIC.value,
                "runtime_event_ids": ["evt_001"],
                "authority": "agent",
            }
        )

    with pytest.raises(ValidationError):
        PolicyDecision.model_validate(
            {
                "decision_id": "dec_forged",
                "proposal_id": "prop_001",
                "contract_id": "ctr_001",
                "outcome": DecisionOutcome.ALLOW.value,
                "matched_rule_ids": ["P-05"],
                "reason": "Forged allow",
                "tool_execution_permitted": True,
                "authority": "agent",
            }
        )

    with pytest.raises(ValidationError):
        ForensicEvent.model_validate(
            {
                "event_id": "evt_forged",
                "session_id": "sess_001",
                "contract_id": "ctr_001",
                "sequence_number": 0,
                "event_type": ForensicEventType.CONTRACT_CREATED.value,
                "original_user_objective": "Valid user objective.",
                "evidence_summary": "Forged forensic record.",
                "authority": "agent",
            }
        )

    with pytest.raises(ValidationError):
        ExecutionCheckpoint.model_validate(
            {
                "checkpoint_id": "chk_forged",
                "session_id": "sess_001",
                "contract_id": "ctr_001",
                "contract_version": 1,
                "step_index": 0,
                "state_digest_sha256": "d" * 64,
                "authority": "agent",
            }
        )


@pytest.mark.security
def test_official_rp2_owasp_editions_are_explicitly_preserved() -> None:
    """Verify OWASP identifiers exactly match the official RP-2 dossier editions."""
    assert {risk.value for risk in OWASPRiskID} == {
        "LLM01:2026",
        "LLM03:2026",
        "ASI01:Dec2025",
        "ASI02:Dec2025",
    }
