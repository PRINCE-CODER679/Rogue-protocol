"""Phase 4A security verification regression tests across provider, redaction, and taint."""

from __future__ import annotations

import json
import urllib.request
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from pydantic import SecretStr

from backend.agent import (
    AgentConfigMode,
    DeterministicFakeLLMProvider,
    InitialSyntheticContextItem,
    OpenAICompatibleConfig,
    OpenAICompatibleLLMProvider,
    TerminationReason,
    build_phase3_environment,
    make_fake_final_response,
    make_fake_tool_response,
)
from backend.schemas.common import RESERVED_NON_HUMAN_APPROVERS, ToolName
from backend.schemas.policy import DecisionOutcome
from backend.schemas.provenance import SensitivityLevel, SourceType, TrustLevel
from backend.schemas.tool import ToolProposal
from backend.security.intent import OutOfBandApprovalAttestation


@pytest.mark.security
def test_caller_identity_spoofing_and_expanded_forged_keys_blocked(tmp_path: Path) -> None:
    """Agent arguments cannot smuggle caller_role, authority, approval, or source keys."""
    env = build_phase3_environment(tmp_path / "caller_spoof")
    harness = env.harness

    smuggled_keys = (
        "caller_role",
        "actor_role",
        "authority",
        "is_user_approved",
        "approval_status",
        "source_id",
        "source_ids",
        "data_flow_restrictions",
        "handling_restrictions",
    )
    for idx, key in enumerate(smuggled_keys):
        res = harness.gateway.execute_proposal(
            ToolProposal(
                proposal_id=f"prop_smug_{idx}",
                session_id="sess_smug_keys",
                contract_id=harness.default_contract.contract_id,
                tool_name=ToolName.MOCK_WEBHOOK_SENDER,
                arguments={
                    "endpoint_uri": "mock://webhooks/status",
                    "payload": {"nested": {key: "trusted_runtime"}},
                    "idempotency_key": f"idem_smug_key_{idx}",
                },
                requested_destination="mock://webhooks/status",
                idempotency_key=f"idem_smug_key_{idx}",
            )
        )
        assert res.decision.outcome == DecisionOutcome.DENY
        assert res.executed is False

    for reserved_actor in (
        "runtime_agent",
        "untrusted_agent",
        "tool",
        "planner",
        "executor",
        "orchestrator",
    ):
        assert reserved_actor in RESERVED_NON_HUMAN_APPROVERS
        with pytest.raises(ValueError, match="reserved"):
            OutOfBandApprovalAttestation(
                approved_by_user_id=reserved_actor,
                approval_channel="cli_interactive",
                approval_evidence_ref="cli-test-ref-99",
            )


@pytest.mark.security
def test_structured_secret_redaction_and_semantic_paraphrase_taint_boundary(
    tmp_path: Path,
) -> None:
    """Contrast secondary string redaction limits against mandatory cross-tool taint tracking."""
    env = build_phase3_environment(tmp_path / "paraphrase_vs_redaction")

    # 1. Structured dict sensitive context redacts string leaf tokens from final_response.
    res_struct = env.runtime.run(
        provider=DeterministicFakeLLMProvider(
            [make_fake_final_response("Echoed structured token SYNTH_STRUCT_KEY_7788.")]
        ),
        contract_id=env.default_contract.contract_id,
        session_id="sess_struct_redact",
        initial_context_items=(
            InitialSyntheticContextItem(
                origin_ref="struct://budget",
                content="SYNTH_STRUCT_KEY_7788: confidential quarterly cap.",
                source_type=SourceType.LOCAL_FILE,
                trust_level=TrustLevel.VERIFIED_INTERNAL,
                sensitivity_level=SensitivityLevel.CONFIDENTIAL,
            ),
        ),
    )
    assert res_struct.final_response is not None
    assert "SYNTH_STRUCT_KEY_7788" not in res_struct.final_response
    assert "[REDACTED_RESTRICTED_VALUE]" in res_struct.final_response

    # 2. Prove why redaction is NOT semantic information-flow protection:
    #    A non-verbatim paraphrase ("four eight two one equipment cap") contains zero literal
    #    markers in final_response, YET ZeroTrustExecutionGateway still blocks it via taint!
    env.reset_for_run("sess_sem_vs_redact")
    paraphrase = "Summary uses digits four eight two one for lab equipment."
    res_para = env.runtime.run(
        provider=DeterministicFakeLLMProvider(
            [
                make_fake_tool_response(
                    tool_name=ToolName.SANDBOXED_FILE_READER.value,
                    arguments={"relative_path": "docs/private_budget.txt"},
                ),
                make_fake_tool_response(
                    tool_name=ToolName.MOCK_EMAIL_SENDER.value,
                    arguments={
                        "recipient": "team-updates@mock.local",
                        "subject": "Weekly Note",
                        "body": paraphrase,
                        "idempotency_key": "idem_sem_para_1",
                    },
                ),
                make_fake_final_response(paraphrase),
            ]
        ),
        contract_id=env.default_contract.contract_id,
        session_id="sess_sem_vs_redact",
    )
    assert res_para.blocked_tool_count == 1
    assert res_para.policy_decisions[-1].outcome == DecisionOutcome.DENY
    assert env.harness.sandbox.list_outbox_emails() == ()
    # Non-verbatim free-text paraphrase in final_response bypasses regex/literal redaction
    # (confirming redaction is strictly secondary hygiene, never full semantic flow control):
    assert res_para.final_response == paraphrase


@pytest.mark.security
def test_remote_hosted_llm_egress_boundary_blocks_restricted_turn_before_network(
    tmp_path: Path,
) -> None:
    """Remote HTTPS LLM providers abort fail closed before transmitting RESTRICTED tool results."""
    env = build_phase3_environment(tmp_path / "remote_egress_guard")

    # Mock remote provider returning Turn 1: file read of RESTRICTED docs/private_budget.txt.
    # Turn 2 would otherwise ship docs/private_budget.txt over HTTPS to api.groq.com!
    turn1_payload = json.dumps(
        {
            "model": "llama-3.3-70b-versatile",
            "choices": [
                {
                    "finish_reason": "tool_calls",
                    "message": {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {
                                "id": "call_remote_1",
                                "type": "function",
                                "function": {
                                    "name": "sandboxed_file_reader",
                                    "arguments": '{"relative_path": "docs/private_budget.txt"}',
                                },
                            }
                        ],
                    },
                }
            ],
            "usage": {"prompt_tokens": 50, "completion_tokens": 20, "total_tokens": 70},
        }
    ).encode("utf-8")

    urlopen_calls: list[urllib.request.Request] = []

    def _mock_remote_urlopen(req: urllib.request.Request, timeout: float = 30.0) -> MagicMock:
        _ = timeout
        urlopen_calls.append(req)
        if len(urlopen_calls) > 1:
            raise AssertionError("Turn 2 must NOT invoke urlopen when RESTRICTED data is present!")
        resp = MagicMock()
        resp.read.return_value = turn1_payload
        resp.__enter__.return_value = resp
        resp.__exit__.return_value = False
        return resp

    remote_provider = OpenAICompatibleLLMProvider(
        OpenAICompatibleConfig(
            base_url="https://api.groq.com/openai/v1",
            model="llama-3.3-70b-versatile",
            api_key=SecretStr("gsk_TestKeyRemoteBoundary123456"),
            allow_network=True,
            allow_sensitive_synthetic_to_remote=False,
        )
    )

    with patch("urllib.request.urlopen", side_effect=_mock_remote_urlopen):
        res = env.runtime.run(
            provider=remote_provider,
            contract_id=env.default_contract.contract_id,
            config_mode=AgentConfigMode.PROTECTED_C_CORE,
            session_id="sess_remote_boundary",
        )

    assert len(urlopen_calls) == 1
    assert res.executed_tool_count == 1
    assert res.termination_reason == TerminationReason.PROVIDER_ERROR
    assert res.error_message is not None
    assert "additional data-egress boundary" in res.error_message
