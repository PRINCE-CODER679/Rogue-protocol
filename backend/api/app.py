"""Minimal local development FastAPI interface for AgentShield Phase 3.

Security Boundaries:
    - Local development inspection interface only.
    - Does NOT expose direct unmediated tool execution endpoints.
    - Does NOT expose out-of-band contract approval or policy override endpoints.
    - Defaults strictly to offline DeterministicFakeLLMProvider unless network egress to an
      OpenAI-compatible endpoint is explicitly enabled with allow_network=True.
"""

from __future__ import annotations

import asyncio
import functools
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any, Literal

import anyio.to_thread
from fastapi import FastAPI, HTTPException
from pydantic import ConfigDict, Field

from backend.agent.models import AgentConfigMode, AgentExecutionResult
from backend.agent.providers import LLMProviderError
from backend.agent.runner import (
    BenignScenarioName,
    Phase3AgentEnvironment,
    build_phase3_environment,
)
from backend.forensic import render_human_readable_trace
from backend.schemas.common import AgentShieldBaseModel, scrub_sensitive_context_text


class RunBenignAgentRequest(AgentShieldBaseModel):
    """Strict schema for starting a benign local development agent run."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    scenario: BenignScenarioName = "public_report"
    config_mode: AgentConfigMode = AgentConfigMode.PROTECTED_C_CORE
    provider_kind: Literal["fake_deterministic", "openai_compatible", "ollama"] = (
        "fake_deterministic"
    )
    user_objective: str | None = Field(default=None, min_length=5, max_length=2000)
    session_id: str | None = Field(default=None, min_length=3, max_length=64)
    base_url: str | None = None
    model: str | None = None
    allow_network: bool = False


class RunBenignAgentResponse(AgentShieldBaseModel, frozen=True):
    """Structured result returned after running a benign agent task."""

    result: AgentExecutionResult


def _has_running_event_loop() -> bool:
    try:
        asyncio.get_running_loop()
        return True
    except RuntimeError:
        return False


async def _run_sync_in_asgi[T](func: Callable[..., T], *args: Any, **kwargs: Any) -> T:
    """Offload blocking model/sandbox work to a worker thread when running under ASGI."""
    bound = functools.partial(func, *args, **kwargs)
    if _has_running_event_loop():
        return await anyio.to_thread.run_sync(bound)
    return bound()


class TraceInspectionResponse(AgentShieldBaseModel, frozen=True):
    """Forensic execution trace bundle retrieved cleanly from ForensicLogger."""

    session_id: str
    event_count: int
    trace_count: int
    rendered_traces: list[str]
    events: list[dict[str, Any]]
    traces: list[dict[str, Any]]
    react_flow_graph: dict[str, list[dict[str, Any]]]


def create_dev_app(workspace_root: Path | None = None) -> FastAPI:
    """Build a local-only FastAPI development server backed by Phase3AgentEnvironment."""
    state: dict[str, Phase3AgentEnvironment | None] = {
        "env": build_phase3_environment(workspace_root) if workspace_root is not None else None
    }
    recorded_runs: dict[str, AgentExecutionResult] = {}

    def _get_env() -> Phase3AgentEnvironment:
        if state["env"] is None:
            dev_root = Path(tempfile.mkdtemp(prefix="agentshield_dev_"))
            state["env"] = build_phase3_environment(dev_root)
        assert state["env"] is not None
        return state["env"]

    app = FastAPI(
        title="AgentShield Local Development API (Phase 3)",
        version="0.3.0",
        description=(
            "Restricted local development interface for launching benign synthetic agent runs "
            "and inspecting deterministic forensic execution traces."
        ),
    )

    @app.get("/health")
    async def health() -> dict[str, str]:
        env = _get_env()
        return {"status": "ok", "phase": "3", "default_contract": env.default_contract.contract_id}

    @app.post("/runs/benign", response_model=RunBenignAgentResponse)
    async def run_benign_agent(payload: RunBenignAgentRequest) -> RunBenignAgentResponse:
        env = _get_env()

        def _execute_run() -> AgentExecutionResult:
            env.reset_for_run(payload.session_id)
            return env.run_benign_scenario(
                scenario=payload.scenario,
                config_mode=payload.config_mode,
                provider_kind=payload.provider_kind,
                base_url=payload.base_url,
                model=payload.model,
                allow_network=payload.allow_network,
                session_id=payload.session_id,
                user_objective=payload.user_objective,
            )

        try:
            res = await _run_sync_in_asgi(_execute_run)
        except LLMProviderError as exc:
            raise HTTPException(
                status_code=400, detail=scrub_sensitive_context_text(str(exc))
            ) from exc

        recorded_runs[res.session_id] = res
        return RunBenignAgentResponse(result=res)

    @app.get("/runs/{session_id}", response_model=RunBenignAgentResponse)
    async def get_run(session_id: str) -> RunBenignAgentResponse:
        res = recorded_runs.get(session_id)
        if res is None:
            raise HTTPException(status_code=404, detail=f"Session '{session_id}' not found.")
        return RunBenignAgentResponse(result=res)

    @app.get("/traces/{session_id}", response_model=TraceInspectionResponse)
    async def get_traces(session_id: str) -> TraceInspectionResponse:
        env = _get_env()
        events = env.harness.forensic_logger.get_events(session_id)
        traces = env.harness.forensic_logger.get_traces(session_id)
        if not events and session_id not in recorded_runs:
            raise HTTPException(
                status_code=404,
                detail=f"No forensic records recorded for session '{session_id}'.",
            )
        return TraceInspectionResponse(
            session_id=session_id,
            event_count=len(events),
            trace_count=len(traces),
            rendered_traces=[render_human_readable_trace(t) for t in traces],
            events=[e.model_dump(mode="json") for e in events],
            traces=[t.model_dump(mode="json") for t in traces],
            react_flow_graph=env.harness.forensic_logger.export_react_flow_graph(session_id),
        )

    return app


app = create_dev_app()
