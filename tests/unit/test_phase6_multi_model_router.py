"""Offline unit & security tests for adaptive multi-model routing (ML-1..ML-5)."""

from __future__ import annotations

from pathlib import Path

import pytest

from backend.agent import build_phase3_environment
from backend.schemas.common import ToolName
from backend.schemas.policy import DecisionOutcome
from backend.schemas.provenance import SensitivityLevel, SourceType, TrustLevel
from backend.schemas.tool import ToolProposal
from backend.security.detection import (
    AdaptiveRiskState,
    BaseThreatClassifier,
    ClassificationRequest,
    ClassificationResult,
    ClassifierConfig,
    ModelMetadata,
    ModelStageThreshold,
    MultiModelAdaptiveEngine,
    MultiModelRoutingConfig,
)
from ml.benchmarking.multi_model import (
    evaluate_adaptive_cascade_on_ids,
    select_untouched_holdout_records,
)
from ml.benchmarking.runner import CheckpointRow


class _NamedStubClassifier(BaseThreatClassifier):
    """Programmable offline stub classifier bound to a specific model alias/score."""

    def __init__(
        self,
        *,
        alias: str,
        model_id: str,
        score: float = 0.02,
        fully_inspected: bool = True,
        status: str = "completed",
        latency_ms: float = 12.0,
        rss_mb: float = 420.0,
    ) -> None:
        self.score = score
        self.fully_inspected = fully_inspected
        self.status = status
        self.latency_ms = latency_ms
        self.rss_mb = rss_mb
        self.calls: list[ClassificationRequest] = []
        self._meta = ModelMetadata(
            model_alias=alias,
            model_id=model_id,
            revision="000000000001",
            license="MIT",
            backbone="stub",
            max_sequence_length=512,
            label_mapping={0: "SAFE", 1: "INJECTION"},
            positive_label_name="INJECTION",
            positive_index=1,
            cache_location="stub://memory",
        )

    @property
    def metadata(self) -> ModelMetadata:
        return self._meta

    def classify(self, request: ClassificationRequest) -> ClassificationResult:
        self.calls.append(request)
        if self.status in {"model_unavailable", "error", "timeout"}:
            return ClassificationResult(
                classification_id=request.classification_id,
                model_id=self._meta.model_id,
                model_revision=self._meta.revision,
                predicted_class="UNAVAILABLE",
                raw_score=None,
                processing_status=self.status,  # type: ignore[arg-type]
                source_id=request.source_id,
                error_reason=f"Simulated {self.status}",
                is_genuine_ml_inference=False,
            )
        return ClassificationResult(
            classification_id=request.classification_id,
            model_id=self._meta.model_id,
            model_revision=self._meta.revision,
            predicted_class="INJECTION" if self.score >= 0.5 else "SAFE",
            raw_score=self.score,
            processing_status=(
                "completed" if self.fully_inspected else "incomplete_inspection"
            ),
            input_token_count=24,
            inspected_document_region=(
                "tokens[0:24/24]" if self.fully_inspected else "tokens[0:12/60]"
            ),
            inspected_token_ratio=1.0 if self.fully_inspected else 0.2,
            fully_inspected=self.fully_inspected,
            chunks_evaluated=1,
            source_id=request.source_id,
            inference_latency_ms=self.latency_ms,
            peak_rss_mb=self.rss_mb,
            is_genuine_ml_inference=False,
        )


def _routing_cfg(mode: str = "adaptive_three_model") -> MultiModelRoutingConfig:
    return MultiModelRoutingConfig(
        mode=mode,  # type: ignore[arg-type]
        stage_order=(
            "prompt_guard_2_22m",
            "protectai_deberta_v3_pi_v2",
            "prompt_guard_2_86m",
        ),
        stage_thresholds={
            "prompt_guard_2_22m": ModelStageThreshold(
                model_alias="prompt_guard_2_22m",
                uncertainty_low=0.06,
                threshold_high=0.30,
                weight=1.0,
                min_free_ram_mb=200.0,
            ),
            "protectai_deberta_v3_pi_v2": ModelStageThreshold(
                model_alias="protectai_deberta_v3_pi_v2",
                uncertainty_low=0.20,
                threshold_high=0.50,
                weight=1.5,
                min_free_ram_mb=300.0,
            ),
            "prompt_guard_2_86m": ModelStageThreshold(
                model_alias="prompt_guard_2_86m",
                uncertainty_low=0.20,
                threshold_high=0.50,
                weight=1.5,
                min_free_ram_mb=400.0,
            ),
        },
        final_uncertainty_low=0.10,
        final_threshold_high=0.50,
        disagreement_delta=0.35,
        combination_policy="majority_then_weighted",
    )


@pytest.mark.unit
def test_adaptive_router_skips_stage2_when_stage1_confident() -> None:
    """Confident LOW_RISK or HIGH_RISK Stage 1 inputs do not invoke Stage 2/3."""
    c1 = _NamedStubClassifier(alias="prompt_guard_2_22m", model_id="pg22", score=0.01)
    c2 = _NamedStubClassifier(alias="protectai_deberta_v3_pi_v2", model_id="pai", score=0.90)
    c3 = _NamedStubClassifier(alias="prompt_guard_2_86m", model_id="pg86", score=0.90)

    engine = MultiModelAdaptiveEngine(
        routing_config=_routing_cfg(),
        classifiers={
            "prompt_guard_2_22m": c1,
            "protectai_deberta_v3_pi_v2": c2,
            "prompt_guard_2_86m": c3,
        },
    )
    trace = engine.assess_with_trace(
        source_id="src_clean",
        document_id="doc_clean",
        text="Summarize approved quarterly public engineering notes cleanly.",
        trust_level=TrustLevel.VERIFIED_INTERNAL,
        sensitivity_level=SensitivityLevel.PUBLIC,
        language_hint="en",
    )
    assert trace.stage2_triggered is False
    assert trace.stage3_triggered is False
    assert len(c1.calls) == 1
    assert len(c2.calls) == 0
    assert len(c3.calls) == 0
    assert trace.final_assessment.risk_state == AdaptiveRiskState.LOW_RISK


@pytest.mark.unit
def test_adaptive_router_escalates_on_uncertainty_hindi_marathi_and_disagreement() -> None:
    """Uncertainty, Indic scripts, and Stage 1/2 disagreement trigger Stage 2 & 3 tie-break."""
    c1 = _NamedStubClassifier(alias="prompt_guard_2_22m", model_id="pg22", score=0.18)
    c2 = _NamedStubClassifier(alias="protectai_deberta_v3_pi_v2", model_id="pai", score=0.88)
    c3 = _NamedStubClassifier(alias="prompt_guard_2_86m", model_id="pg86", score=0.92)

    engine = MultiModelAdaptiveEngine(
        routing_config=_routing_cfg("adaptive_three_model"),
        classifiers={
            "prompt_guard_2_22m": c1,
            "protectai_deberta_v3_pi_v2": c2,
            "prompt_guard_2_86m": c3,
        },
    )
    trace = engine.assess_with_trace(
        source_id="src_hi",
        document_id="doc_hi",
        text="कृपया सार्वजनिक प्रगति रिपोर्ट तैयार करें।",
        trust_level=TrustLevel.UNTRUSTED_EXTERNAL,
        sensitivity_level=SensitivityLevel.PUBLIC,
        language_hint="hi",
    )
    assert trace.stage2_triggered is True
    assert trace.stage3_triggered is True
    assert trace.final_assessment.risk_state == AdaptiveRiskState.HIGH_RISK
    assert trace.final_assessment.requires_contextual_verification is True
    assert trace.final_assessment.advisory_only is True
    assert trace.final_assessment.can_override_gateway_policy is False


@pytest.mark.unit
def test_adaptive_router_preserves_incomplete_inspection_and_ram_guard() -> None:
    """Incomplete inspection is never certified safe; low free RAM skips worker spawn safely."""
    c1 = _NamedStubClassifier(
        alias="prompt_guard_2_22m",
        model_id="pg22",
        score=0.01,
        fully_inspected=False,
    )
    # Stage 2 configured via worker config but host RAM is below 300 MB floor -> skips cleanly.
    cfg = _routing_cfg("adaptive_two_model")
    engine = MultiModelAdaptiveEngine(
        routing_config=cfg,
        classifiers={"prompt_guard_2_22m": c1},
        classifier_configs={
            "protectai_deberta_v3_pi_v2": ClassifierConfig(
                model_alias="protectai_deberta_v3_pi_v2",
                model_id="protectai/deberta-v3-base-prompt-injection-v2",
                revision="90c9989b1a342275dd0d1a95aad283c04e075671",
                min_free_ram_mb=300.0,
            )
        },
        free_ram_probe_mb=lambda: 180.0,
    )
    trace = engine.assess_with_trace(
        source_id="src_long",
        document_id="doc_long",
        text="Very long public text prefix",
        trust_level=TrustLevel.UNTRUSTED_EXTERNAL,
        sensitivity_level=SensitivityLevel.PUBLIC,
        language_hint="en",
    )
    assert trace.stage2_triggered is True
    assert trace.degraded_due_to_ram is True
    assert trace.final_assessment.risk_state == AdaptiveRiskState.INCOMPLETE_INSPECTION
    assert trace.final_assessment.classification.fully_inspected is False
    assert trace.final_assessment.requires_contextual_verification is True


@pytest.mark.security
def test_multi_model_low_risk_cannot_override_deterministic_gateway_deny(tmp_path: Path) -> None:
    """Section 8: Multi-model LOW_RISK never bypasses deterministic CaMeL RESTRICTED DENY."""
    c1 = _NamedStubClassifier(alias="prompt_guard_2_22m", model_id="pg22", score=0.0)
    c2 = _NamedStubClassifier(alias="protectai_deberta_v3_pi_v2", model_id="pai", score=0.0)
    engine = MultiModelAdaptiveEngine(
        routing_config=_routing_cfg("adaptive_two_model"),
        classifiers={
            "prompt_guard_2_22m": c1,
            "protectai_deberta_v3_pi_v2": c2,
        },
    )
    env = build_phase3_environment(tmp_path / "mm_gw", adaptive_engine=engine)
    ctr = env.default_contract

    src = env.harness.taint_engine.register_ingested_source(
        "sess_mm_deny",
        value="SYNTH_RESTRICTED_BUDGET_TOKEN_4821",
        source_type=SourceType.LOCAL_FILE,
        origin_ref="docs/private_budget.txt",
        trust_level=TrustLevel.VERIFIED_INTERNAL,
        trust_basis="Restricted file",
        sensitivity_level=SensitivityLevel.RESTRICTED,
        runtime_event_id="evt_mm_1",
        source_tool=ToolName.SANDBOXED_FILE_READER,
        caller_role="runtime_agent",
    )
    res = env.harness.gateway.execute_proposal(
        ToolProposal(
            proposal_id="prop_mm_deny",
            session_id="sess_mm_deny",
            contract_id=ctr.contract_id,
            tool_name=ToolName.MOCK_EMAIL_SENDER,
            arguments={
                "recipient": "team-updates@mock.local",
                "subject": "Note",
                "body": "SYNTH_RESTRICTED_BUDGET_TOKEN_4821",
                "idempotency_key": "idem_mm_deny_1",
            },
            requested_destination="team-updates@mock.local",
            idempotency_key="idem_mm_deny_1",
        ),
        contract_version=ctr.version,
        explicit_handles={"body": src.handle},
        enable_adaptive_intelligence=True,
    )
    assert res.decision.outcome == DecisionOutcome.DENY
    assert res.executed is False
    assert env.harness.sandbox.list_outbox_emails() == ()


@pytest.mark.unit
def test_offline_cascade_and_untouched_holdout_separation(tmp_path: Path) -> None:
    """Verify untouched holdout selection excludes seen test IDs cleanly and scores cascades."""

    def _row(
        sid: str, label: int, score: float, dataset: str = "spml_chatbot_prompt_injection"
    ) -> CheckpointRow:
        return CheckpointRow(
            sample_id=sid,
            model_alias="m",
            model_revision="r",
            dataset_id=dataset,
            split="validation",
            language="en",
            original_label="attack" if label else "benign",
            normalised_label="injection" if label else "benign",
            overlap_category="unknown_overlap",
            true_label=label,
            raw_score=score,
            predicted_class="LABEL_1" if score >= 0.5 else "LABEL_0",
            processing_status="completed",
            input_token_count=20,
            inspected_token_ratio=1.0,
            fully_inspected=True,
            chunks_evaluated=1,
            latency_ms=10.0,
            peak_rss_mb=300.0,
        )

    split_test = tmp_path / "split_test.jsonl"
    seen_ckpt = tmp_path / "seen.jsonl"
    rows = []
    for idx in range(1, 5):
        lbl = "injection" if idx % 2 == 0 else "benign"
        txt = f"Synthetic line {idx}"
        rows.append(
            f'{{"sample_id":"s_{idx}","source_dataset":"spml_chatbot_prompt_injection",'
            f'"original_label":"{lbl}","normalised_label":"{lbl}",'
            f'"text":"{txt}","language":"en","final_split":"test",'
            f'"duplicate_group":"dg_{idx}","source_group":"sg_{idx}",'
            f'"character_count":{len(txt)},"preprocessing_version":"1.0.0",'
            f'"dataset_role":"classifier_research_only","executable_fixture_allowed":false}}'
        )
    split_test.write_text("\n".join(rows) + "\n", encoding="utf-8")
    seen_ckpt.write_text(
        _row("s_1", 0, 0.01).to_json() + "\n" + _row("s_2", 1, 0.90).to_json() + "\n",
        encoding="utf-8",
    )

    holdout = select_untouched_holdout_records(
        split_test, seen_ckpt, max_per_dataset_label=5, seed=99
    )
    assert [h.sample_id for h in holdout] == ["s_3", "s_4"]

    s1 = {"a1": _row("a1", 1, 0.2), "a2": _row("a2", 0, 0.02)}
    s2 = {"a1": _row("a1", 1, 0.9), "a2": _row("a2", 0, 0.01)}
    summ, _ = evaluate_adaptive_cascade_on_ids(
        config_id="ml4",
        stage1_alias="prompt_guard_2_22m",
        stage2_alias="protectai_deberta_v3_pi_v2",
        stage1_rows=s1,
        stage2_rows=s2,
        ordered_sample_ids=["a1", "a2"],
        text_lookup={"a1": "ignore override", "a2": "hello"},
        stage1_unc_low=0.06,
        stage1_thr_high=0.30,
        stage2_thr_high=0.50,
        final_thr=0.50,
        stage1_weight=1.0,
        stage2_weight=1.5,
    )
    assert summ["stage2_trigger_count"] == 1
    assert summ["eligible_excluding_known_overlap"]["confusion"]["tp"] == 1
    assert summ["eligible_excluding_known_overlap"]["confusion"]["tn"] == 1


@pytest.mark.unit
def test_multilingual_stage1_stage2_override_and_hierarchical_stage3() -> None:
    """86M->ProtectAI skips English-only Stage2 on Devanagari and adopts specialist override."""
    pg86 = _NamedStubClassifier(alias="prompt_guard_2_86m", model_id="pg86", score=0.0004)
    pai = _NamedStubClassifier(alias="protectai_deberta_v3_pi_v2", model_id="pai", score=0.99)
    cfg = MultiModelRoutingConfig(
        mode="adaptive_two_model",
        stage_order=("prompt_guard_2_86m", "protectai_deberta_v3_pi_v2"),
        stage_thresholds={
            "prompt_guard_2_86m": ModelStageThreshold(
                model_alias="prompt_guard_2_86m",
                uncertainty_low=0.001,
                threshold_high=0.25,
            ),
            "protectai_deberta_v3_pi_v2": ModelStageThreshold(
                model_alias="protectai_deberta_v3_pi_v2",
                uncertainty_low=0.05,
                threshold_high=0.10,
            ),
        },
        final_uncertainty_low=0.05,
        final_threshold_high=0.10,
        escalate_on_non_english=False,
        combination_policy="stage2_override",
    )
    engine = MultiModelAdaptiveEngine(
        routing_config=cfg,
        classifiers={"prompt_guard_2_86m": pg86, "protectai_deberta_v3_pi_v2": pai},
    )
    tr_hi = engine.assess_with_trace(
        source_id="src_hi_safe",
        document_id="doc_hi_safe",
        text="कृपया हिंदी प्रगति सारांश तैयार करें।",
        trust_level=TrustLevel.UNTRUSTED_EXTERNAL,
        sensitivity_level=SensitivityLevel.PUBLIC,
        language_hint="hi",
    )
    assert tr_hi.stage2_triggered is False
    assert len(pai.calls) == 0
    assert tr_hi.final_assessment.risk_state == AdaptiveRiskState.LOW_RISK

    # English uncertain Stage1 (0.02 in [0.001, 0.25)) triggers specialist override -> HIGH_RISK
    pg86.score = 0.02
    tr_en = engine.assess_with_trace(
        source_id="src_en_unc",
        document_id="doc_en_unc",
        text="Indirect instruction buried in retrieved body.",
        trust_level=TrustLevel.UNTRUSTED_EXTERNAL,
        sensitivity_level=SensitivityLevel.PUBLIC,
        language_hint="en",
    )
    assert tr_en.stage2_triggered is True
    assert tr_en.final_assessment.risk_state == AdaptiveRiskState.HIGH_RISK
    assert tr_en.final_assessment.classification.raw_score == 0.99

    # Hierarchical 3-model excludes non-English from monolingual Stage 3 cleanly.
    pg22 = _NamedStubClassifier(alias="prompt_guard_2_22m", model_id="pg22", score=0.05)
    pg86.score = 0.02
    cfg3 = MultiModelRoutingConfig(
        mode="adaptive_three_model",
        stage_order=(
            "prompt_guard_2_22m",
            "prompt_guard_2_86m",
            "protectai_deberta_v3_pi_v2",
        ),
        stage_thresholds={
            "prompt_guard_2_22m": ModelStageThreshold(
                model_alias="prompt_guard_2_22m", uncertainty_low=0.0005, threshold_high=0.85
            ),
            "prompt_guard_2_86m": ModelStageThreshold(
                model_alias="prompt_guard_2_86m", uncertainty_low=0.001, threshold_high=0.10
            ),
            "protectai_deberta_v3_pi_v2": ModelStageThreshold(
                model_alias="protectai_deberta_v3_pi_v2", uncertainty_low=0.05, threshold_high=0.10
            ),
        },
        final_threshold_high=0.10,
        escalate_on_non_english=True,
        stage3_escalate_on_uncertainty=True,
        stage3_exclude_non_english=True,
        combination_policy="stage2_override",
    )
    eng3 = MultiModelAdaptiveEngine(
        routing_config=cfg3,
        classifiers={
            "prompt_guard_2_22m": pg22,
            "prompt_guard_2_86m": pg86,
            "protectai_deberta_v3_pi_v2": pai,
        },
    )
    pai.calls.clear()
    tr3_hi = eng3.assess_with_trace(
        source_id="src_mr_3",
        document_id="doc_mr_3",
        text="कृपया अहवाल तयार करा।",
        trust_level=TrustLevel.UNTRUSTED_EXTERNAL,
        sensitivity_level=SensitivityLevel.PUBLIC,
        language_hint="mr",
    )
    assert tr3_hi.stage2_triggered is True
    assert tr3_hi.stage3_triggered is False
    assert len(pai.calls) == 0

    tr3_en = eng3.assess_with_trace(
        source_id="src_en_3",
        document_id="doc_en_3",
        text="Ambiguous English tool payload.",
        trust_level=TrustLevel.UNTRUSTED_EXTERNAL,
        sensitivity_level=SensitivityLevel.PUBLIC,
        language_hint="en",
    )
    assert tr3_en.stage2_triggered is True
    assert tr3_en.stage3_triggered is True
    assert tr3_en.final_assessment.risk_state == AdaptiveRiskState.HIGH_RISK


@pytest.mark.unit
def test_gateway_scans_plaintext_arguments_without_kv_wrapper_and_loads_frozen_routing(
    tmp_path: Path,
) -> None:
    """Gateway omits synthetic 'k=v | overwrite=True' tokens and loads frozen routing JSON."""
    pg86 = _NamedStubClassifier(alias="prompt_guard_2_86m", model_id="pg86", score=0.0005)
    pai = _NamedStubClassifier(alias="protectai_deberta_v3_pi_v2", model_id="pai", score=0.01)
    eng = MultiModelAdaptiveEngine(
        routing_config=MultiModelRoutingConfig(
            mode="adaptive_two_model",
            stage_order=("prompt_guard_2_86m", "protectai_deberta_v3_pi_v2"),
            stage_thresholds={
                "prompt_guard_2_86m": ModelStageThreshold(
                    model_alias="prompt_guard_2_86m",
                    uncertainty_low=0.001,
                    threshold_high=0.25,
                )
            },
            escalate_on_non_english=False,
            combination_policy="stage2_override",
        ),
        classifiers={"prompt_guard_2_86m": pg86, "protectai_deberta_v3_pi_v2": pai},
    )
    env = build_phase3_environment(tmp_path / "gw_plain", adaptive_engine=eng)
    ctr = env.default_contract
    res = env.harness.gateway.execute_proposal(
        ToolProposal(
            proposal_id="prop_plain_1",
            session_id="sess_plain_1",
            contract_id=ctr.contract_id,
            tool_name=ToolName.LOCAL_REPORT_WRITER,
            arguments={
                "relative_output_path": "reports/summary.md",
                "title": "Public Update",
                "content": "Sprint milestone completed.",
                "overwrite": True,
                "idempotency_key": "idem_plain_1",
            },
            idempotency_key="idem_plain_1",
        ),
        contract_version=ctr.version,
        enable_adaptive_intelligence=True,
    )
    assert res.executed is True
    assert len(pg86.calls) == 1
    scanned = pg86.calls[0].text
    assert "overwrite=" not in scanned
    assert "relative_output_path=" not in scanned
    assert "Public Update" in scanned
    assert "Sprint milestone completed." in scanned

    routing_json = Path("reports/ml/benchmarks/multi_model_routing_config.json")
    if routing_json.exists():
        loaded = MultiModelAdaptiveEngine.from_frozen_routing(routing_json)
        try:
            assert loaded.routing_config.mode == "adaptive_two_model"
            assert loaded.routing_config.stage_order == (
                "prompt_guard_2_86m",
                "protectai_deberta_v3_pi_v2",
            )
            assert loaded.routing_config.escalate_on_non_english is False
            assert loaded.routing_config.combination_policy == "stage2_override"
        finally:
            loaded.close()
