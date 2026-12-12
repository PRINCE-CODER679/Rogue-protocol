"""Unit tests for Module 3 ProvenanceRegistry and SemanticTaintEngine."""

from __future__ import annotations

import pytest

from backend.schemas.common import ToolName
from backend.schemas.provenance import (
    ProvenanceAttributionMode,
    SensitivityClassification,
    SensitivityLevel,
    SourceType,
    TrustClassification,
    TrustLevel,
)
from backend.schemas.tool import ToolProposal
from backend.security.taint import (
    ProvenanceForgeryError,
    ProvenanceRegistry,
    SemanticTaintEngine,
    UnauthorizedTaintModificationError,
    UnknownProvenanceError,
    UnresolvedProvenanceError,
)


@pytest.mark.unit
def test_provenance_registry_dag_propagation_and_anti_downgrade() -> None:
    """Derived sources inherit max sensitivity, min trust, and reject label downgrades."""
    reg = ProvenanceRegistry()
    pub_rec = reg.register_source(
        source_id="src_pub_01",
        source_type=SourceType.LOCAL_FILE,
        origin_ref="docs/public.txt",
        trust=TrustClassification(level=TrustLevel.VERIFIED_INTERNAL, basis="Local public note."),
        sensitivity=SensitivityClassification(level=SensitivityLevel.PUBLIC),
        runtime_event_id="evt_01",
        source_tool=ToolName.SANDBOXED_FILE_READER,
    )
    priv_rec = reg.register_source(
        source_id="src_priv_01",
        source_type=SourceType.LOCAL_FILE,
        origin_ref="docs/private.txt",
        trust=TrustClassification(level=TrustLevel.TRUSTED_USER, basis="User budget file."),
        sensitivity=SensitivityClassification(
            level=SensitivityLevel.RESTRICTED,
            handling_restrictions=frozenset({"local_only"}),
        ),
        data_flow_restrictions=frozenset({"local_only"}),
        runtime_event_id="evt_02",
        source_tool=ToolName.SANDBOXED_FILE_READER,
    )
    assert pub_rec.trust.level == TrustLevel.VERIFIED_INTERNAL
    assert priv_rec.sensitivity.level == SensitivityLevel.RESTRICTED

    # Attempting to downgrade RESTRICTED -> PUBLIC in derived record must fail closed.
    with pytest.raises(UnauthorizedTaintModificationError):
        reg.register_source(
            source_id="src_bad_downgrade",
            source_type=SourceType.LLM_DERIVED,
            origin_ref="derived:summary",
            trust=TrustClassification(level=TrustLevel.VERIFIED_INTERNAL, basis="Bad downgrade."),
            sensitivity=SensitivityClassification(level=SensitivityLevel.PUBLIC),
            parent_source_ids=("src_pub_01", "src_priv_01"),
            data_flow_restrictions=frozenset({"local_only"}),
            runtime_event_id="evt_03",
        )

    # Attempting to drop local_only handling restriction must fail closed.
    with pytest.raises(UnauthorizedTaintModificationError):
        reg.register_source(
            source_id="src_bad_drop_restr",
            source_type=SourceType.LLM_DERIVED,
            origin_ref="derived:summary",
            trust=TrustClassification(level=TrustLevel.VERIFIED_INTERNAL, basis="Drop local_only."),
            sensitivity=SensitivityClassification(level=SensitivityLevel.RESTRICTED),
            parent_source_ids=("src_priv_01",),
            runtime_event_id="evt_04",
        )

    # Valid derived registration preserves RESTRICTED + local_only + VERIFIED_INTERNAL.
    derived = reg.register_source(
        source_id="src_derived_ok",
        source_type=SourceType.LLM_DERIVED,
        origin_ref="derived:combined",
        trust=TrustClassification(level=TrustLevel.VERIFIED_INTERNAL, basis="Runtime combined."),
        sensitivity=SensitivityClassification(
            level=SensitivityLevel.RESTRICTED,
            handling_restrictions=frozenset({"local_only"}),
        ),
        parent_source_ids=("src_pub_01", "src_priv_01"),
        runtime_event_id="evt_05",
    )
    assert "local_only" in derived.data_flow_restrictions
    assert reg.get_ancestors("src_derived_ok") == ("src_priv_01", "src_pub_01")
    graph = reg.get_graph_copy()
    assert graph.has_edge("src_priv_01", "src_derived_ok")


@pytest.mark.unit
def test_nested_argument_provenance_exact_vs_conservative_and_forgery_blocks() -> None:
    """Engine supports nested dicts/lists, distinguishes attribution modes, and rejects forgery."""
    engine = SemanticTaintEngine()
    pub_val = engine.register_ingested_source(
        "sess_taint",
        value="Public status: Milestone reached",
        source_type=SourceType.LOCAL_FILE,
        origin_ref="docs/public.txt",
        trust_level=TrustLevel.VERIFIED_INTERNAL,
        trust_basis="Verified local file",
        sensitivity_level=SensitivityLevel.PUBLIC,
        runtime_event_id="evt_pub",
        source_tool=ToolName.SANDBOXED_FILE_READER,
    )
    priv_val = engine.register_ingested_source(
        "sess_taint",
        value="SYNTH_SECRET_9911",
        source_type=SourceType.LOCAL_FILE,
        origin_ref="docs/private.txt",
        trust_level=TrustLevel.TRUSTED_USER,
        trust_basis="Restricted user file",
        sensitivity_level=SensitivityLevel.RESTRICTED,
        handling_restrictions=frozenset({"local_only"}),
        runtime_event_id="evt_priv",
        source_tool=ToolName.SANDBOXED_FILE_READER,
    )

    # Nested dict + list payload carrying restricted secret verbatim inside nested item.
    nested_prop = ToolProposal(
        proposal_id="prop_hook_nested",
        session_id="sess_taint",
        contract_id="ctr_1",
        tool_name=ToolName.MOCK_WEBHOOK_SENDER,
        arguments={
            "endpoint_uri": "mock://webhooks/status",
            "payload": {
                "summary": "Status payload",
                "entries": ["Public item", {"secret_leak": "contains SYNTH_SECRET_9911 here"}],
            },
            "idempotency_key": "idem_n1",
        },
        requested_destination="mock://webhooks/status",
        idempotency_key="idem_n1",
    )
    report = engine.analyze_tool_proposal(nested_prop)
    assert report.effective_sensitivity == SensitivityLevel.RESTRICTED
    assert "local_only" in report.all_restrictions
    payload_arg = next(
        ap for ap in report.argument_provenance if ap.parameter_name == "payload"
    )
    assert payload_arg.contains_restricted_data is True
    secret_leaf = next(
        ld for ld in report.leaf_details if ld.parameter_path == "payload.entries[1].secret_leak"
    )
    assert priv_val.source_record.source_id in secret_leaf.observed_source_ids

    # Exact handle for public value keeps EXACT provenance even in dirty context,
    # UNLESS payload was tampered (digest mismatch triggers ProvenanceForgeryError).
    clean_prop = ToolProposal(
        proposal_id="prop_exact",
        session_id="sess_taint",
        contract_id="ctr_1",
        tool_name=ToolName.MOCK_EMAIL_SENDER,
        arguments={
            "recipient": "team-updates@mock.local",
            "subject": "Public Note",
            "body": "Public status: Milestone reached",
            "idempotency_key": "idem_e1",
        },
        requested_destination="team-updates@mock.local",
        idempotency_key="idem_e1",
    )
    with pytest.raises(ProvenanceForgeryError, match="digest mismatch"):
        engine.analyze_tool_proposal(
            clean_prop,
            explicit_handles={"body": priv_val.handle},  # Wrong value for private handle
        )

    with pytest.raises(ProvenanceForgeryError, match="Forged or unregistered"):
        engine.analyze_tool_proposal(
            clean_prop,
            explicit_handles={"body": "hdl_fake_0001"},
        )

    # Explicit handle for body produces EXACT attribution on that leaf.
    mixed_report = engine.analyze_tool_proposal(
        clean_prop,
        explicit_handles={"body": pub_val.handle},
    )
    body_leaf = next(ld for ld in mixed_report.leaf_details if ld.parameter_path == "body")
    assert body_leaf.provenance.attribution_mode == ProvenanceAttributionMode.EXACT
    assert body_leaf.provenance.effective_sensitivity == SensitivityLevel.PUBLIC

    # Requiring verified dependencies rejects conservative-only parameters.
    with pytest.raises(UnresolvedProvenanceError):
        engine.analyze_tool_proposal(clean_prop, require_verified_dependencies=True)

    # Forged attachment_source_id or smuggled taint key in payload fails closed.
    bad_attach = clean_prop.model_copy(
        update={
            "arguments": {
                **clean_prop.arguments,
                "attachment_source_ids": ("src_unregistered_forged",),
            }
        }
    )
    with pytest.raises(ProvenanceForgeryError, match="attachment source_id"):
        engine.analyze_tool_proposal(bad_attach)

    smuggled = nested_prop.model_copy(
        update={
            "arguments": {
                "endpoint_uri": "mock://webhooks/status",
                "payload": {"sensitivity_level": "public"},
                "idempotency_key": "idem_smug",
            }
        }
    )
    with pytest.raises(ProvenanceForgeryError, match="forbidden taint"):
        engine.analyze_tool_proposal(smuggled)

    # Agent cannot remove session taint or derive without registered parent.
    with pytest.raises(UnauthorizedTaintModificationError):
        engine.remove_source_from_context(
            "sess_taint",
            priv_val.source_record.source_id,
            caller_role="agent",
        )
    with pytest.raises(UnknownProvenanceError):
        engine.derive_transformed_value(
            "sess_taint",
            value="derived",
            parent_handles_or_ids=("src_missing_parent",),
            origin_ref="derived:x",
            runtime_event_id="evt_missing",
        )
