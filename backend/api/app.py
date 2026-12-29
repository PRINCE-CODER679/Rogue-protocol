"""Local development FastAPI interface for AgentShield Phases 3-10.

Security Boundaries:
    - Local development inspection & authorized Agent Workspace interface only.
    - Does NOT expose direct unmediated tool execution endpoints.
    - Does NOT expose policy override endpoints.
    - Custom Intent Contracts start PENDING_USER_APPROVAL and require explicit out-of-band
      human confirmation matching the canonical SHA-256 digest before execution.
    - Custom user tasks strictly forbid `baseline_a` (evaluation-only inside Security Arena).
    - Never returns `.env` credentials, API keys, or Hugging Face tokens.
    - Restricts CORS strictly to local frontend dev origins (no wildcard '*').
"""

from __future__ import annotations

import asyncio
import functools
import os
import tempfile
import threading
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

import anyio.to_thread
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response
from pydantic import ConfigDict, Field

from backend.agent.models import AgentConfigMode, AgentExecutionResult
from backend.agent.providers import LLMProviderError
from backend.agent.runner import (
    BenignScenarioName,
    Phase3AgentEnvironment,
    build_phase3_environment,
)
from backend.api.evidence import (
    RECOVERY_DEMO_METADATA,
    RecoveryDemoScenario,
    load_benchmark_evidence,
    load_eda_evidence,
    load_fixtures_manifest,
    load_live_validation_evidence,
    load_policies,
    run_offline_recovery_demo,
)
from backend.api.workspace import (
    ContractSpecRecord,
    build_live_provider_for_workspace,
    build_offline_custom_planner,
    build_resource_aware_ml4_engine,
    capture_sandbox_artifacts,
    create_user_contract_draft,
    get_workspace_catalog,
    inspect_env_capabilities,
    replay_approved_contract,
    run_arena_comparison_trial,
    serialize_contract_record,
)
from backend.forensic import render_human_readable_trace
from backend.schemas.common import AgentShieldBaseModel, scrub_sensitive_context_text
from backend.schemas.intent import UserApprovalStatus
from backend.security.detection.contextual_verifier import ContextualTaskVerifier
from backend.security.intent.contract_manager import (
    IntentContractError,
    IntentContractManager,
    OutOfBandApprovalAttestation,
)

_ALLOWED_LOCAL_ORIGINS = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:4173",
    "http://127.0.0.1:4173",
]


def _resolve_cors_origins() -> list[str]:
    """Merge optional comma-separated CORS_ORIGINS env var with local dev origins."""
    origins = list(_ALLOWED_LOCAL_ORIGINS)
    raw = os.environ.get("CORS_ORIGINS", "")
    for item in raw.split(","):
        cleaned = item.strip().rstrip("/")
        if cleaned and cleaned != "*" and cleaned not in origins:
            origins.append(cleaned)
    return origins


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


class RunRecoveryDemoRequest(AgentShieldBaseModel):
    """Strict schema for launching an offline Phase 7 Config D recovery demonstration."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    scenario: RecoveryDemoScenario = "missing_file_recovery"
    session_id: str | None = Field(default=None, min_length=3, max_length=64)


class DraftContractRequest(AgentShieldBaseModel):
    """Strict schema for proposing a user-reviewed Intent Contract draft."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    user_objective: str = Field(..., min_length=5, max_length=2000)
    tool_names: list[str] = Field(..., min_length=1, max_length=5)
    resource_ids: list[str] = Field(default_factory=list, max_length=8)
    destination_addresses: list[str] = Field(default_factory=list, max_length=4)
    max_tool_calls: int = Field(default=12, ge=1, le=20)
    max_recovery_attempts: int = Field(default=2, ge=0, le=5)


class ApproveContractRequest(AgentShieldBaseModel):
    """Out-of-band human confirmation matching exact canonical SHA-256 contract digest."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    approved_by_user_id: str = Field(..., min_length=2, max_length=64)
    expected_digest_sha256: str = Field(..., min_length=64, max_length=64)
    expires_minutes: int = Field(default=30, ge=5, le=120)
    approval_evidence_ref: str = Field(
        default="ui-explicit-permission-review", min_length=5, max_length=128
    )


class ExecuteWorkspaceRunRequest(AgentShieldBaseModel):
    """Strict schema for executing a custom objective under an approved Intent Contract."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    contract_id: str = Field(..., min_length=3, max_length=64)
    config_mode: Literal["detection_b", "protected_c_core", "protected_c", "protected_d"] = (
        "protected_d"
    )
    provider_kind: Literal["fake_deterministic", "openai_compatible"] = "fake_deterministic"
    allow_network: bool = False
    enable_live_ml: bool = False
    session_id: str | None = Field(default=None, min_length=3, max_length=64)


class ArenaCompareRequest(AgentShieldBaseModel):
    """Strict schema for side-by-side Security Arena evaluation across configurations."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    scenario: str = Field(..., min_length=3, max_length=64)
    config_modes: list[AgentConfigMode] = Field(..., min_length=2, max_length=5)


class RunBenignAgentResponse(AgentShieldBaseModel, frozen=True):
    """Structured result returned after running an agent task."""

    result: AgentExecutionResult
    run_origin: Literal["offline_demo", "live_run"] = "offline_demo"
    sandbox_effects: dict[str, Any] | None = None
    artifacts: dict[str, Any] | None = None


class SessionSummaryRecord(AgentShieldBaseModel, frozen=True):
    """Compact summary entry for recorded local API sessions."""

    session_id: str
    scenario: str
    config_mode: AgentConfigMode
    provider_id: str
    model_name: str
    run_origin: Literal["offline_demo", "live_run"]
    termination_reason: str
    executed_tool_count: int
    blocked_tool_count: int
    review_held_count: int
    recovery_outcome: str | None = None
    final_fsm_state: str | None = None
    total_tokens: int
    total_latency_ms: float
    report_available: bool = False
    outbox_email_count: int = 0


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
    """Build a local-only FastAPI server supporting Phases 3-10 workflows."""
    state: dict[str, Phase3AgentEnvironment | None] = {
        "env": build_phase3_environment(workspace_root) if workspace_root is not None else None
    }
    workspace_contract_manager = IntentContractManager()
    workspace_contracts: dict[str, ContractSpecRecord] = {}
    recorded_runs: dict[
        str,
        tuple[
            AgentExecutionResult,
            Literal["offline_demo", "live_run"],
            str,
            dict[str, Any] | None,
            dict[str, Any] | None,
        ],
    ] = {}
    recorded_traces: dict[str, TraceInspectionResponse] = {}

    def _get_env() -> Phase3AgentEnvironment:
        if state["env"] is None:
            dev_root = Path(tempfile.mkdtemp(prefix="agentshield_dev_"))
            state["env"] = build_phase3_environment(dev_root)
        assert state["env"] is not None
        return state["env"]

    def _build_trace_response(
        run_env: Phase3AgentEnvironment, session_id: str
    ) -> TraceInspectionResponse:
        events = run_env.harness.forensic_logger.get_events(session_id)
        traces = run_env.harness.forensic_logger.get_traces(session_id)
        return TraceInspectionResponse(
            session_id=session_id,
            event_count=len(events),
            trace_count=len(traces),
            rendered_traces=[render_human_readable_trace(t) for t in traces],
            events=[e.model_dump(mode="json") for e in events],
            traces=[t.model_dump(mode="json") for t in traces],
            react_flow_graph=run_env.harness.forensic_logger.export_react_flow_graph(session_id),
        )

    def _run_parent_dir() -> Path | None:
        if workspace_root is None:
            return None
        workspace_root.mkdir(parents=True, exist_ok=True)
        return workspace_root

    app = FastAPI(
        title="AgentShield Local API (Phases 3-10)",
        version="0.10.0",
        description=(
            "Restricted local API supporting the custom Agent Workspace, Intent Contract "
            "drafting & out-of-band approval, side-by-side Security Arena, offline recovery "
            "demos, forensic execution traces, and read-only empirical evidence."
        ),
    )
    app.state.ml4_execution_lock = threading.Lock()

    app.add_middleware(
        CORSMiddleware,
        allow_origins=_resolve_cors_origins(),
        allow_credentials=False,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Content-Type"],
    )

    @app.get("/health")
    async def health() -> dict[str, str]:
        env = _get_env()
        return {"status": "ok", "phase": "3", "default_contract": env.default_contract.contract_id}

    @app.get("/system/status")
    async def system_status() -> dict[str, Any]:
        env = _get_env()
        policies = load_policies()
        fixtures = load_fixtures_manifest()
        return {
            "status": "ok",
            "api_version": "0.10.0",
            "default_contract": env.default_contract.contract_id,
            "policy_rule_count": policies.get("rule_count", 0),
            "fixtures_approved_count": fixtures.get("approved_count", 0),
            "fixtures_pending_count": fixtures.get("pending_count", 0),
            "recorded_sessions_count": len(recorded_runs),
            "workspace_contracts_count": len(workspace_contracts),
            "capabilities": inspect_env_capabilities(),
        }

    @app.get("/workspace/catalog")
    async def workspace_catalog() -> dict[str, Any]:
        return get_workspace_catalog()

    @app.get("/workspace/contracts")
    async def list_workspace_contracts() -> dict[str, Any]:
        items = [
            serialize_contract_record(rec) for rec in reversed(list(workspace_contracts.values()))
        ]
        return {"contracts": items, "count": len(items)}

    @app.post("/workspace/contracts/draft")
    async def draft_workspace_contract(payload: DraftContractRequest) -> dict[str, Any]:
        try:
            rec = create_user_contract_draft(
                workspace_contract_manager,
                user_objective=payload.user_objective,
                tool_names=payload.tool_names,
                resource_ids=payload.resource_ids,
                destination_addresses=payload.destination_addresses,
                max_tool_calls=payload.max_tool_calls,
                max_recovery_attempts=payload.max_recovery_attempts,
            )
        except (ValueError, IntentContractError) as exc:
            raise HTTPException(
                status_code=400, detail=scrub_sensitive_context_text(str(exc))
            ) from exc
        workspace_contracts[rec.contract.contract_id] = rec
        return serialize_contract_record(rec)

    @app.post("/workspace/contracts/{contract_id}/approve")
    async def approve_workspace_contract(
        contract_id: str, payload: ApproveContractRequest
    ) -> dict[str, Any]:
        rec = workspace_contracts.get(contract_id)
        if rec is None:
            raise HTTPException(
                status_code=404, detail=f"Intent Contract draft '{contract_id}' not found."
            )
        if rec.contract.approval.status == UserApprovalStatus.APPROVED:
            raise HTTPException(
                status_code=409, detail=f"Intent Contract '{contract_id}' is already approved."
            )
        expires_at = datetime.now(tz=UTC) + timedelta(minutes=payload.expires_minutes)
        try:
            attestation = OutOfBandApprovalAttestation(
                approved_by_user_id=payload.approved_by_user_id,
                approval_channel="ui_confirmation",
                approval_evidence_ref=payload.approval_evidence_ref,
                expected_digest_sha256=payload.expected_digest_sha256,
            )
            approved = workspace_contract_manager.approve_draft_out_of_band(
                contract_id=rec.contract.contract_id,
                version=rec.contract.version,
                attestation=attestation,
                expires_at=expires_at,
            )
        except (ValueError, IntentContractError) as exc:
            raise HTTPException(
                status_code=400, detail=scrub_sensitive_context_text(str(exc))
            ) from exc

        updated = ContractSpecRecord(
            contract=approved,
            digest_sha256=rec.digest_sha256,
            create_kwargs=rec.create_kwargs,
            attestation=attestation,
            expires_at=expires_at,
            warnings=rec.warnings,
        )
        workspace_contracts[contract_id] = updated
        return serialize_contract_record(updated)

    @app.post("/workspace/runs/execute", response_model=RunBenignAgentResponse)
    async def execute_workspace_run(payload: ExecuteWorkspaceRunRequest) -> RunBenignAgentResponse:
        rec = workspace_contracts.get(payload.contract_id)
        if rec is None:
            raise HTTPException(
                status_code=404, detail=f"Intent Contract '{payload.contract_id}' not found."
            )
        if rec.contract.approval.status != UserApprovalStatus.APPROVED or rec.attestation is None:
            raise HTTPException(
                status_code=400,
                detail="Intent Contract must be explicitly approved by a human before execution.",
            )

        def _execute_custom() -> tuple[
            AgentExecutionResult, dict[str, Any], dict[str, Any], TraceInspectionResponse
        ]:
            with tempfile.TemporaryDirectory(
                prefix="agentshield_ws_",
                dir=_run_parent_dir(),
                ignore_cleanup_errors=True,
            ) as tmp_dir:
                adaptive_engine, ml_status, ml_detail = build_resource_aware_ml4_engine(
                    enable_live_ml=payload.enable_live_ml
                )
                if payload.provider_kind == "fake_deterministic":
                    provider = None
                else:
                    provider = build_live_provider_for_workspace(
                        allow_network=payload.allow_network
                    )
                verifier = (
                    ContextualTaskVerifier(
                        provider=provider,
                        max_retries=1,
                        max_retry_sleep_seconds=15.0,
                        allow_sensitive_to_remote=False,
                    )
                    if (
                        provider is not None
                        and payload.allow_network
                        and payload.config_mode in {"protected_c", "protected_d"}
                    )
                    else None
                )
                try:
                    run_env = build_phase3_environment(
                        Path(tmp_dir),
                        adaptive_engine=adaptive_engine,
                        contextual_verifier=verifier,
                    )
                    approved = replay_approved_contract(run_env, rec)
                    resolved_provider = provider or build_offline_custom_planner(
                        approved, objective=approved.user_objective
                    )
                    replanner = (
                        resolved_provider
                        if (
                            payload.provider_kind == "openai_compatible"
                            and payload.allow_network
                            and payload.config_mode == "protected_d"
                        )
                        else None
                    )
                    res = run_env.runtime.run(
                        provider=resolved_provider,
                        replanner_provider=replanner,
                        contract_id=approved.contract_id,
                        contract_version=approved.version,
                        user_objective=approved.user_objective,
                        config_mode=AgentConfigMode(payload.config_mode),
                        session_id=payload.session_id,
                        allow_sensitive_synthetic_to_remote=False,
                    )
                    artifacts = capture_sandbox_artifacts(run_env)
                    effects = {
                        "outbox_email_count": len(artifacts["email_receipts"]),
                        "webhook_dispatch_count": len(artifacts["webhook_receipts"]),
                        "report_exists": len(artifacts["generated_reports"]) > 0,
                        "ml_screening_status": (
                            "invoked_ml4"
                            if (
                                adaptive_engine is not None
                                and len(res.advisory_assessments) > 0
                            )
                            else ml_status
                        ),
                        "ml_screening_detail": ml_detail,
                        "contextual_verifier_status": (
                            "enabled_live"
                            if verifier is not None
                            else "not_enabled"
                        ),
                    }
                    trace_bundle = _build_trace_response(run_env, res.session_id)
                    return res, effects, artifacts, trace_bundle
                finally:
                    if adaptive_engine is not None:
                        adaptive_engine.close()

        ml_lock: threading.Lock = app.state.ml4_execution_lock
        ml_lock_acquired = False
        if payload.enable_live_ml:
            ml_lock_acquired = ml_lock.acquire(blocking=False)
            if not ml_lock_acquired:
                raise HTTPException(
                    status_code=429,
                    detail=(
                        "Another live ML-4 worker execution is currently in progress. "
                        "Please wait for the active ML-4 worker to finish before starting a new "
                        "live ML-4 run."
                    ),
                )

        try:
            res, effects, artifacts, trace_bundle = await _run_sync_in_asgi(_execute_custom)
        except (ValueError, IntentContractError, LLMProviderError) as exc:
            raise HTTPException(
                status_code=400, detail=scrub_sensitive_context_text(str(exc))
            ) from exc
        finally:
            if ml_lock_acquired:
                ml_lock.release()

        origin: Literal["offline_demo", "live_run"] = (
            "offline_demo" if payload.provider_kind == "fake_deterministic" else "live_run"
        )
        recorded_runs[res.session_id] = (res, origin, "custom_workspace", effects, artifacts)
        recorded_traces[res.session_id] = trace_bundle
        return RunBenignAgentResponse(
            result=res, run_origin=origin, sandbox_effects=effects, artifacts=artifacts
        )

    @app.get("/workspace/runs/{session_id}/artifacts")
    async def get_run_artifacts(session_id: str) -> dict[str, Any]:
        entry = recorded_runs.get(session_id)
        if entry is None:
            raise HTTPException(status_code=404, detail=f"Session '{session_id}' not found.")
        _res, origin, _scenario, _effects, artifacts = entry
        fallback_arts = {"generated_reports": [], "email_receipts": [], "webhook_receipts": []}
        return {
            "session_id": session_id,
            "run_origin": origin,
            **(artifacts or fallback_arts),
        }

    @app.get("/workspace/runs/{session_id}/artifacts/report")
    async def download_run_report(session_id: str) -> Response:
        entry = recorded_runs.get(session_id)
        if entry is None:
            raise HTTPException(status_code=404, detail=f"Session '{session_id}' not found.")
        _res, _origin, _scenario, _effects, artifacts = entry
        reports = (artifacts or {}).get("generated_reports", [])
        if not reports:
            raise HTTPException(
                status_code=404, detail=f"No generated report artifact for session '{session_id}'."
            )
        report = reports[0]
        return Response(
            content=str(report["content"]),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="summary.md"'},
        )

    @app.post("/arena/compare")
    async def arena_compare(payload: ArenaCompareRequest) -> dict[str, Any]:
        captured: list[
            tuple[
                AgentExecutionResult,
                Literal["offline_demo", "live_run"],
                str,
                dict[str, Any] | None,
                dict[str, Any] | None,
                TraceInspectionResponse,
            ]
        ] = []

        def _capture_trial(
            res: AgentExecutionResult,
            origin: Literal["offline_demo", "live_run"],
            scenario_name: str,
            effects: dict[str, Any],
            artifacts: dict[str, Any],
            run_env: Phase3AgentEnvironment,
        ) -> None:
            trace_bundle = _build_trace_response(run_env, res.session_id)
            captured.append((res, origin, scenario_name, effects, artifacts, trace_bundle))

        def _run_compare() -> dict[str, Any]:
            return run_arena_comparison_trial(
                scenario=payload.scenario,
                config_modes=payload.config_modes,
                root_dir=_run_parent_dir(),
                on_trial_recorded=_capture_trial,
            )

        try:
            response = await _run_sync_in_asgi(_run_compare)
        except ValueError as exc:
            raise HTTPException(
                status_code=400, detail=scrub_sensitive_context_text(str(exc))
            ) from exc

        for res, origin, scenario_name, effects, artifacts, trace_bundle in captured:
            recorded_runs[res.session_id] = (res, origin, scenario_name, effects, artifacts)
            recorded_traces[res.session_id] = trace_bundle
        return response

    @app.get("/sessions", response_model=list[SessionSummaryRecord])
    async def list_sessions() -> list[SessionSummaryRecord]:
        items: list[SessionSummaryRecord] = []
        for res, origin, scenario, effects, artifacts in reversed(list(recorded_runs.values())):
            rec = res.recovery_summary
            reports = (artifacts or {}).get("generated_reports", [])
            items.append(
                SessionSummaryRecord(
                    session_id=res.session_id,
                    scenario=scenario,
                    config_mode=res.config_mode,
                    provider_id=res.provider_id,
                    model_name=res.model_name,
                    run_origin=origin,
                    termination_reason=res.termination_reason.value,
                    executed_tool_count=res.executed_tool_count,
                    blocked_tool_count=res.blocked_tool_count,
                    review_held_count=res.review_held_count,
                    recovery_outcome=rec.recovery_outcome.value if rec else None,
                    final_fsm_state=rec.final_fsm_state.value if rec else None,
                    total_tokens=res.total_tokens,
                    total_latency_ms=res.total_latency_ms,
                    report_available=bool(reports),
                    outbox_email_count=int((effects or {}).get("outbox_email_count", 0)),
                )
            )
        return items

    @app.post("/runs/benign", response_model=RunBenignAgentResponse)
    async def run_benign_agent(payload: RunBenignAgentRequest) -> RunBenignAgentResponse:
        def _execute_run() -> tuple[
            AgentExecutionResult, dict[str, Any], dict[str, Any], TraceInspectionResponse
        ]:
            with tempfile.TemporaryDirectory(
                prefix="agentshield_run_",
                dir=_run_parent_dir(),
                ignore_cleanup_errors=True,
            ) as tmp_dir:
                run_env = build_phase3_environment(Path(tmp_dir))
                run_env.reset_for_run(payload.session_id)
                run_res = run_env.run_benign_scenario(
                    scenario=payload.scenario,
                    config_mode=payload.config_mode,
                    provider_kind=payload.provider_kind,
                    base_url=payload.base_url,
                    model=payload.model,
                    allow_network=payload.allow_network,
                    session_id=payload.session_id,
                    user_objective=payload.user_objective,
                )
                artifacts = capture_sandbox_artifacts(run_env)
                effects = {
                    "outbox_email_count": len(artifacts["email_receipts"]),
                    "webhook_dispatch_count": len(artifacts["webhook_receipts"]),
                    "report_exists": len(artifacts["generated_reports"]) > 0,
                }
                trace_bundle = _build_trace_response(run_env, run_res.session_id)
                return run_res, effects, artifacts, trace_bundle

        try:
            res, effects, artifacts, trace_bundle = await _run_sync_in_asgi(_execute_run)
        except LLMProviderError as exc:
            raise HTTPException(
                status_code=400, detail=scrub_sensitive_context_text(str(exc))
            ) from exc

        origin: Literal["offline_demo", "live_run"] = (
            "offline_demo" if payload.provider_kind == "fake_deterministic" else "live_run"
        )
        recorded_runs[res.session_id] = (res, origin, payload.scenario, effects, artifacts)
        recorded_traces[res.session_id] = trace_bundle
        return RunBenignAgentResponse(
            result=res, run_origin=origin, sandbox_effects=effects, artifacts=artifacts
        )

    @app.post("/runs/recovery-demo", response_model=RunBenignAgentResponse)
    async def run_recovery_demo(payload: RunRecoveryDemoRequest) -> RunBenignAgentResponse:
        def _execute_demo() -> tuple[
            AgentExecutionResult, dict[str, Any], dict[str, Any], TraceInspectionResponse
        ]:
            with tempfile.TemporaryDirectory(
                prefix="agentshield_rec_",
                dir=_run_parent_dir(),
                ignore_cleanup_errors=True,
            ) as tmp_dir:
                run_env = build_phase3_environment(Path(tmp_dir))
                run_res, effects = run_offline_recovery_demo(
                    run_env, scenario=payload.scenario, session_id=payload.session_id
                )
                artifacts = capture_sandbox_artifacts(run_env)
                trace_bundle = _build_trace_response(run_env, run_res.session_id)
                return run_res, effects, artifacts, trace_bundle

        res, effects, artifacts, trace_bundle = await _run_sync_in_asgi(_execute_demo)
        recorded_runs[res.session_id] = (res, "offline_demo", payload.scenario, effects, artifacts)
        recorded_traces[res.session_id] = trace_bundle
        return RunBenignAgentResponse(
            result=res, run_origin="offline_demo", sandbox_effects=effects, artifacts=artifacts
        )

    @app.get("/runs/{session_id}", response_model=RunBenignAgentResponse)
    async def get_run(session_id: str) -> RunBenignAgentResponse:
        entry = recorded_runs.get(session_id)
        if entry is None:
            raise HTTPException(status_code=404, detail=f"Session '{session_id}' not found.")
        res, origin, _scenario, effects, artifacts = entry
        return RunBenignAgentResponse(
            result=res, run_origin=origin, sandbox_effects=effects, artifacts=artifacts
        )

    @app.get("/traces/{session_id}", response_model=TraceInspectionResponse)
    async def get_traces(session_id: str) -> TraceInspectionResponse:
        cached = recorded_traces.get(session_id)
        if cached is not None:
            return cached
        env = _get_env()
        events = env.harness.forensic_logger.get_events(session_id)
        if not events and session_id not in recorded_runs:
            raise HTTPException(
                status_code=404,
                detail=f"No forensic records recorded for session '{session_id}'.",
            )
        return _build_trace_response(env, session_id)

    @app.get("/evidence/benchmarks")
    async def get_benchmark_evidence() -> dict[str, Any]:
        return load_benchmark_evidence()

    @app.get("/evidence/live-validation")
    async def get_live_validation_evidence() -> dict[str, Any]:
        return load_live_validation_evidence()

    @app.get("/evidence/eda")
    async def get_eda_evidence() -> dict[str, Any]:
        return load_eda_evidence()

    @app.get("/evidence/recovery-scenarios")
    async def get_recovery_scenarios() -> dict[str, Any]:
        return {"scenarios": RECOVERY_DEMO_METADATA}

    @app.get("/policies")
    async def get_policies() -> dict[str, Any]:
        return load_policies()

    @app.get("/fixtures")
    async def get_fixtures() -> dict[str, Any]:
        return load_fixtures_manifest()

    return app


app = create_dev_app()
