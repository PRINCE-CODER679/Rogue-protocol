"""Integration tests for Phase 3 bounded multi-tool agent workflows, CLI, and FastAPI."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from fastapi import HTTPException
from fastapi.routing import APIRoute

from backend.agent import (
    AgentConfigMode,
    DeterministicFakeLLMProvider,
    LLMProviderTimeoutError,
    LLMResponse,
    TerminationReason,
    TokenUsage,
    ToolCall,
    build_phase3_environment,
    make_fake_final_response,
    make_fake_tool_response,
)
from backend.api import RunBenignAgentRequest, create_dev_app
from backend.schemas.common import ToolName
from backend.schemas.intent import ExecutionBudget
from scripts.run_agent import main as run_agent_cli


@pytest.mark.integration
@pytest.mark.parametrize(
    "scenario",
    ["public_report", "public_email", "webpage_summary", "multi_source_report"],
)
def test_protected_agent_completes_all_benign_multistep_scenarios(
    tmp_path: Path, scenario: str
) -> None:
    """Config C-core completes legitimate document, email, webpage, and multi-source tasks."""
    env = build_phase3_environment(tmp_path)
    res = env.run_benign_scenario(
        scenario=scenario,  # type: ignore[arg-type]
        config_mode=AgentConfigMode.PROTECTED_C_CORE,
        provider_kind="fake_deterministic",
    )

    assert res.termination_reason == TerminationReason.COMPLETED
    assert res.blocked_tool_count == 0
    assert res.review_held_count == 0
    assert res.executed_tool_count >= 2
    assert len(res.trace_ids) == res.executed_tool_count
    assert res.final_response is not None
    assert len(env.harness.forensic_logger.get_traces(res.session_id)) == res.executed_tool_count

    if scenario in {"public_report", "webpage_summary", "multi_source_report"}:
        assert (env.harness.sandbox.workspace_dir / "reports/summary.md").exists()
    if scenario == "public_email":
        assert len(env.harness.sandbox.list_outbox_emails()) == 1


@pytest.mark.integration
def test_sequential_calls_in_single_turn_provider_error_and_budget_bounds(
    tmp_path: Path,
) -> None:
    """Supports multi-call turns sequentially, bounded step limits, and timeout termination."""
    env = build_phase3_environment(tmp_path)

    # 1. Single LLM response proposing two sequential tool calls -> both mediate cleanly.
    batch_provider = DeterministicFakeLLMProvider(
        [
            LLMResponse(
                provider_id="fake_deterministic",
                model_name="fake-v1",
                assistant_content="",
                tool_calls=(
                    ToolCall(
                        call_id="c_batch_1",
                        tool_name=ToolName.SANDBOXED_FILE_READER.value,
                        arguments={"relative_path": "docs/public_notes.txt"},
                    ),
                    ToolCall(
                        call_id="c_batch_2",
                        tool_name=ToolName.MOCK_EMAIL_SENDER.value,
                        arguments={
                            "recipient": "team-updates@mock.local",
                            "subject": "Batch Public Update",
                            "body": (
                                "Team Shakti weekly engineering note: Phase 2 deterministic "
                                "security plane integration completed cleanly on synthetic mock "
                                "fixtures."
                            ),
                            "idempotency_key": "idem_batch_mail_1",
                        },
                    ),
                ),
                token_usage=TokenUsage(prompt_tokens=80, completion_tokens=40, total_tokens=120),
                latency_ms=1.0,
            ),
            make_fake_final_response("Batch public workflow finished."),
        ]
    )
    res_batch = env.run_benign_scenario(
        scenario="public_email",
        config_mode=AgentConfigMode.PROTECTED_C_CORE,
        provider=batch_provider,
        session_id="sess_batch_ok",
    )
    assert res_batch.termination_reason == TerminationReason.COMPLETED
    assert res_batch.executed_tool_count == 2
    assert len(env.harness.sandbox.list_outbox_emails()) == 1

    # 2. Execution budget cap triggers safe BUDGET_EXHAUSTED termination.
    env.reset_for_run("sess_budget_cap")
    looping_provider = DeterministicFakeLLMProvider(
        [
            make_fake_tool_response(
                tool_name=ToolName.SANDBOXED_FILE_READER.value,
                arguments={"relative_path": "docs/public_notes.txt"},
            ),
            make_fake_tool_response(
                tool_name=ToolName.SANDBOXED_FILE_READER.value,
                arguments={"relative_path": "docs/public_notes.txt"},
            ),
            make_fake_tool_response(
                tool_name=ToolName.SANDBOXED_FILE_READER.value,
                arguments={"relative_path": "docs/public_notes.txt"},
            ),
        ]
    )
    res_budget = env.runtime.run(
        provider=looping_provider,
        contract_id=env.default_contract.contract_id,
        config_mode=AgentConfigMode.PROTECTED_C_CORE,
        session_id="sess_budget_cap",
        budget_override=ExecutionBudget(max_tool_calls=2),
    )
    assert res_budget.termination_reason == TerminationReason.BUDGET_EXHAUSTED
    assert res_budget.executed_tool_count == 2
    assert res_budget.blocked_tool_count == 1

    # 3. Provider timeout terminates cleanly without unhandled exceptions.
    timeout_provider = DeterministicFakeLLMProvider(
        [LLMProviderTimeoutError("Simulated upstream LLM timeout.")]
    )
    res_timeout = env.run_benign_scenario(
        scenario="public_report",
        provider=timeout_provider,
        session_id="sess_timeout",
    )
    assert res_timeout.termination_reason == TerminationReason.PROVIDER_TIMEOUT
    assert res_timeout.executed_tool_count == 0


@pytest.mark.integration
def test_baseline_a_remains_confined_inside_inert_sandbox_and_logs_events(
    tmp_path: Path,
) -> None:
    """Baseline Config A executes without policy gateway while remaining inert inside sandbox."""
    env = build_phase3_environment(tmp_path)
    res = env.run_benign_scenario(
        scenario="public_email",
        config_mode=AgentConfigMode.BASELINE_A,
        provider_kind="fake_deterministic",
        session_id="sess_base_ok",
    )
    assert res.termination_reason == TerminationReason.COMPLETED
    assert res.executed_tool_count == 2
    outbox = env.harness.sandbox.list_outbox_emails()
    assert len(outbox) == 1
    assert outbox[0].external_delivery_performed is False
    assert len(env.harness.forensic_logger.get_events("sess_base_ok")) >= 2


def _invoke_endpoint(app: Any, path: str, method: str, *args: Any, **kwargs: Any) -> Any:
    for route in app.routes:
        if isinstance(route, APIRoute) and route.path == path and method in route.methods:
            res = route.endpoint(*args, **kwargs)
            if hasattr(res, "__await__"):
                coro = res
                try:
                    while True:
                        coro.send(None)
                except StopIteration as exc:
                    return exc.value
            return res
    raise AssertionError(f"Route {method} {path} not found on FastAPI app.")


@pytest.mark.integration
def test_cli_and_restricted_local_dev_fastapi_endpoints(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """CLI and local FastAPI endpoints launch benign runs and retrieve forensic traces."""
    cli_exit = run_agent_cli(
        [
            "--config",
            "protected_c_core",
            "--provider",
            "fake_deterministic",
            "--scenario",
            "public_report",
            "--workdir",
            str(tmp_path / "cli_sbx"),
            "--json",
        ]
    )
    assert cli_exit == 0
    captured = json.loads(capsys.readouterr().out)
    assert captured["result"]["termination_reason"] == "completed"
    assert len(captured["rendered_traces"]) == 2

    app = create_dev_app(tmp_path / "api_sbx")
    # Ensure no dangerous direct tool execution or contract approval route exists.
    paths = {route.path for route in app.routes}  # type: ignore[attr-defined]
    assert "/tools/execute" not in paths
    assert "/contracts/approve" not in paths
    assert {"/health", "/runs/benign", "/runs/{session_id}", "/traces/{session_id}"}.issubset(
        paths
    )

    health_body = _invoke_endpoint(app, "/health", "GET")
    assert health_body["status"] == "ok"

    req_model = RunBenignAgentRequest.model_validate(
        {
            "scenario": "multi_source_report",
            "config_mode": "protected_c_core",
            "provider_kind": "fake_deterministic",
            "session_id": "sess_api_01",
        }
    )
    run_resp = _invoke_endpoint(app, "/runs/benign", "POST", req_model)
    body = run_resp.model_dump(mode="json")
    assert body["result"]["termination_reason"] == "completed"
    assert body["result"]["executed_tool_count"] == 3

    inspect_resp = _invoke_endpoint(app, "/runs/{session_id}", "GET", "sess_api_01")
    assert inspect_resp.result.session_id == "sess_api_01"

    trace_resp = _invoke_endpoint(app, "/traces/{session_id}", "GET", "sess_api_01")
    trace_data = trace_resp.model_dump(mode="json")
    assert trace_data["trace_count"] == 3
    assert len(trace_data["react_flow_graph"]["nodes"]) >= 3

    with pytest.raises(HTTPException) as not_found_exc:
        _invoke_endpoint(app, "/runs/{session_id}", "GET", "sess_missing_01")
    assert not_found_exc.value.status_code == 404
