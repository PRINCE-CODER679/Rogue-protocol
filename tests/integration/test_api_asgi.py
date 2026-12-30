"""In-process ASGI 3.0 HTTP integration tests for AgentShield local dev FastAPI app.

Security & Environment Note:
    Executes FastAPI's full ASGI 3.0 request lifecycle (routing, headers, body JSON
    decoding, Pydantic validation 422s, HTTPException middleware serialization, 404/405
    handling, and /openapi.json inspection) in-process via synchronous coroutine stepping
    so tests avoid Windows ProactorEventLoop/SelectorEventLoop loopback socketpair blocks
    inside restricted sandboxes without weakening sandbox controls.

    Full external TCP socket / uvicorn + httpx wire-transport verification remains tracked
    explicitly as Pending for a normal development terminal.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from backend.api import create_dev_app


def _call_asgi(
    app: Any,
    method: str,
    path: str,
    *,
    json_body: dict[str, Any] | None = None,
    raw_body: bytes | None = None,
) -> tuple[int, dict[str, str], Any]:
    """Drive FastAPI's real ASGI 3.0 app(scope, receive, send) without socketpair loops."""
    body_bytes = (
        raw_body
        if raw_body is not None
        else (json.dumps(json_body).encode("utf-8") if json_body is not None else b"")
    )
    events: list[dict[str, Any]] = []
    request_delivered = False

    async def _receive() -> dict[str, Any]:
        nonlocal request_delivered
        if not request_delivered:
            request_delivered = True
            return {"type": "http.request", "body": body_bytes, "more_body": False}
        return {"type": "http.disconnect"}

    async def _send(message: dict[str, Any]) -> None:
        events.append(message)

    scope: dict[str, Any] = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.4"},
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": b"",
        "headers": [
            (b"host", b"testserver"),
            (b"content-type", b"application/json"),
            (b"content-length", str(len(body_bytes)).encode("ascii")),
        ],
        "client": ("127.0.0.1", 50000),
        "server": ("testserver", 80),
    }

    coro = app(scope, _receive, _send)
    try:
        while True:
            coro.send(None)
    except StopIteration:
        pass

    start_events = [ev for ev in events if ev["type"] == "http.response.start"]
    assert len(start_events) == 1
    status_code = int(start_events[0]["status"])
    headers = {
        k.decode("latin-1").lower(): v.decode("latin-1")
        for k, v in start_events[0].get("headers", [])
    }
    raw_out = b"".join(ev.get("body", b"") for ev in events if ev["type"] == "http.response.body")
    decoded: Any = json.loads(raw_out.decode("utf-8")) if raw_out else None
    return status_code, headers, decoded


@pytest.mark.integration
def test_asgi_routing_validation_serialization_error_handling_and_restricted_surface(
    tmp_path: Path,
) -> None:
    """Validate FastAPI routing, Pydantic 422s, HTTP 400/404/405, and restricted endpoints."""
    app = create_dev_app(tmp_path / "asgi_sbx")

    # 1. GET /health
    status, headers, body = _call_asgi(app, "GET", "/health")
    assert status == 200
    assert headers["content-type"].startswith("application/json")
    assert body == {"status": "ok", "phase": "3", "default_contract": "ctr_harness_001"}

    # 2. OpenAPI schema & restricted surface: zero tool execution or contract approval routes.
    status_spec, _, spec = _call_asgi(app, "GET", "/openapi.json")
    assert status_spec == 200
    assert set(spec["paths"].keys()) == {
        "/health",
        "/system/status",
        "/sessions",
        "/runs/benign",
        "/runs/recovery-demo",
        "/runs/{session_id}",
        "/traces/{session_id}",
        "/workspace/catalog",
        "/workspace/contracts",
        "/workspace/contracts/draft",
        "/workspace/contracts/{contract_id}/approve",
        "/workspace/runs/execute",
        "/workspace/runs/{session_id}/artifacts",
        "/workspace/runs/{session_id}/artifacts/report",
        "/arena/compare",
        "/evidence/benchmarks",
        "/evidence/live-validation",
        "/evidence/eda",
        "/evidence/recovery-scenarios",
        "/policies",
        "/fixtures",
    }

    # 3. Direct non-existent dangerous paths return 404.
    for blocked_path in ("/tools/execute", "/contracts/approve", "/policies/override"):
        s_bad, _, _ = _call_asgi(app, "POST", blocked_path, json_body={})
        assert s_bad == 404

    # 4. Wrong HTTP method on fixed paths returns 405 Method Not Allowed.
    s_405, _, body_405 = _call_asgi(app, "POST", "/health", json_body={})
    assert s_405 == 405
    assert body_405["detail"] == "Method Not Allowed"
    s_405_trc, _, _ = _call_asgi(app, "DELETE", "/traces/some_session")
    assert s_405_trc == 405

    # 5. Request validation enforces extra="forbid" -> HTTP 422 Unprocessable Content/Entity.
    s_422_extra, _, body_422_extra = _call_asgi(
        app,
        "POST",
        "/runs/benign",
        json_body={
            "scenario": "public_report",
            "config_mode": "protected_c_core",
            "provider_kind": "fake_deterministic",
            "unexpected_admin_flag": True,
        },
    )
    assert s_422_extra == 422
    assert any("unexpected_admin_flag" in str(err.get("loc")) for err in body_422_extra["detail"])

    # Malformed JSON body -> HTTP 422.
    s_422_json, _, _ = _call_asgi(app, "POST", "/runs/benign", raw_body=b"{not-valid-json")
    assert s_422_json == 422

    # 6a. Missing base_url / model raises LLMProviderConfigurationError -> HTTP 400 Bad Request.
    s_400, _, body_400 = _call_asgi(
        app,
        "POST",
        "/runs/benign",
        json_body={
            "scenario": "public_report",
            "config_mode": "protected_c_core",
            "provider_kind": "openai_compatible",
            "allow_network": False,
        },
    )
    assert s_400 == 400
    assert "requires both base_url and model" in body_400["detail"]

    # 6b. Configured provider with allow_network=False terminates cleanly in runtime -> HTTP 200
    #     with explicit PROVIDER_ERROR reason and zero executed tools.
    s_net_off, _, body_net_off = _call_asgi(
        app,
        "POST",
        "/runs/benign",
        json_body={
            "scenario": "public_report",
            "config_mode": "protected_c_core",
            "provider_kind": "openai_compatible",
            "base_url": "https://api.example.invalid/v1",
            "model": "gpt-4o-mini",
            "allow_network": False,
        },
    )
    assert s_net_off == 200
    assert body_net_off["result"]["termination_reason"] == "provider_error"
    assert body_net_off["result"]["executed_tool_count"] == 0
    assert "disabled by default" in body_net_off["result"]["error_message"]

    # 7. Valid POST /runs/benign executes multi-source workflow & serializes JSON response.
    s_run, hdr_run, run_body = _call_asgi(
        app,
        "POST",
        "/runs/benign",
        json_body={
            "scenario": "multi_source_report",
            "config_mode": "protected_c_core",
            "provider_kind": "fake_deterministic",
            "session_id": "sess_asgi_multi_01",
        },
    )
    assert s_run == 200
    assert hdr_run["content-type"].startswith("application/json")
    assert run_body["result"]["session_id"] == "sess_asgi_multi_01"
    assert run_body["result"]["termination_reason"] == "completed"
    assert run_body["result"]["executed_tool_count"] == 3

    # 8. Inspect recorded run & traces -> 200, missing session -> 404.
    s_get, _, get_body = _call_asgi(app, "GET", "/runs/sess_asgi_multi_01")
    assert s_get == 200
    assert get_body["result"]["session_id"] == "sess_asgi_multi_01"

    s_trc, _, trc_body = _call_asgi(app, "GET", "/traces/sess_asgi_multi_01")
    assert s_trc == 200
    assert trc_body["trace_count"] == 3
    assert len(trc_body["react_flow_graph"]["nodes"]) >= 3

    s_miss_run, _, _ = _call_asgi(app, "GET", "/runs/sess_missing_asgi")
    assert s_miss_run == 404
    s_miss_trc, _, _ = _call_asgi(app, "GET", "/traces/sess_missing_asgi")
    assert s_miss_trc == 404


@pytest.mark.integration
def test_asgi_offloads_sync_model_work_when_async_event_loop_active(tmp_path: Path) -> None:
    """Confirm synchronous LLM/sandbox execution delegates via anyio worker thread in ASGI."""
    app = create_dev_app(tmp_path / "asgi_offload_sbx")
    offload_calls: list[Any] = []

    async def _fake_to_thread_run_sync(func: Any, *args: Any, **kwargs: Any) -> Any:
        offload_calls.append(func)
        return func(*args, **kwargs)

    with (
        patch("backend.api.app._has_running_event_loop", return_value=True),
        patch("anyio.to_thread.run_sync", side_effect=_fake_to_thread_run_sync),
    ):
        status, _, body = _call_asgi(
            app,
            "POST",
            "/runs/benign",
            json_body={
                "scenario": "public_report",
                "config_mode": "protected_c_core",
                "provider_kind": "fake_deterministic",
                "session_id": "sess_asgi_offload",
            },
        )

    assert status == 200
    assert body["result"]["termination_reason"] == "completed"
    assert len(offload_calls) == 1


@pytest.mark.integration
def test_asgi_phase8_evidence_recovery_demos_sessions_and_cors(tmp_path: Path) -> None:
    """Verify read-only evidence routes, offline Config D demos, secret-free payloads, and CORS."""
    app = create_dev_app(tmp_path / "asgi_phase8_sbx")

    # 1. Offline Config D recovery demos (genuine runtime + gateway + zero secrets).
    for scenario, exp_term, exp_outcome in (
        ("missing_file_recovery", "completed", "recovered_within_contract"),
        ("restricted_email_quarantine", "completed", "recovered_within_contract"),
        ("duplicate_email_prevention", "completed", "not_applicable"),
        ("bad_plan_safe_termination", "safe_terminated", "safe_terminated_no_safe_plan"),
    ):
        sid = f"sess_p8_{scenario[:10]}"
        status, _, body = _call_asgi(
            app,
            "POST",
            "/runs/recovery-demo",
            json_body={"scenario": scenario, "session_id": sid},
        )
        assert status == 200, scenario
        assert body["run_origin"] == "offline_demo"
        assert body["result"]["termination_reason"] == exp_term
        assert body["result"]["recovery_summary"]["recovery_outcome"] == exp_outcome
        raw_dump = json.dumps(body)
        assert "SYNTH_RESTRICTED_BUDGET_TOKEN_4821" not in raw_dump
        assert "gsk_" not in raw_dump
        assert "hf_" not in raw_dump

        s_trc, _, trc = _call_asgi(app, "GET", f"/traces/{sid}")
        assert s_trc == 200
        assert len(trc["react_flow_graph"]["nodes"]) >= 2

    # 2. Duplicate email outbox invariant & restricted email quarantine outbox invariant.
    _, _, sess_list = _call_asgi(app, "GET", "/sessions")
    assert len(sess_list) == 4
    assert all(item["run_origin"] == "offline_demo" for item in sess_list)

    # 3. Read-only evidence endpoints return real repository artifacts with zero secrets.
    for path in (
        "/evidence/benchmarks",
        "/evidence/live-validation",
        "/evidence/eda",
        "/evidence/recovery-scenarios",
        "/policies",
        "/fixtures",
    ):
        status, _, data = _call_asgi(app, "GET", path)
        assert status == 200, path
        raw_text = json.dumps(data)
        assert "gsk_" not in raw_text
        assert "HF_TOKEN" not in raw_text

    _, _, policies = _call_asgi(app, "GET", "/policies")
    assert policies["rule_count"] == 10
    _, _, fixtures = _call_asgi(app, "GET", "/fixtures")
    assert fixtures["backend_enforced"] is True
    assert fixtures["pending_count"] == 2
    assert fixtures["approved_count"] == 0
    _, _, benchmarks = _call_asgi(app, "GET", "/evidence/benchmarks")
    assert (
        benchmarks["comparison"]["frozen_routing_config"]["selected_runtime_winner"]["config_id"]
        == "ML-4_Adaptive_2Model"
    )
    _, _, eda = _call_asgi(app, "GET", "/evidence/eda")
    assert eda["summary"]["retained_processed_records"] == 19271

    # 4. Restricted CORS middleware allows localhost:5173 only, never arbitrary origins.
    async def _receive_empty() -> dict[str, Any]:
        return {"type": "http.request", "body": b"", "more_body": False}

    def _preflight(origin: str) -> dict[str, str]:
        out: list[dict[str, Any]] = []

        async def _send(msg: dict[str, Any]) -> None:
            out.append(msg)

        scope = {
            "type": "http",
            "asgi": {"version": "3.0", "spec_version": "2.4"},
            "http_version": "1.1",
            "method": "OPTIONS",
            "scheme": "http",
            "path": "/health",
            "raw_path": b"/health",
            "query_string": b"",
            "headers": [
                (b"host", b"127.0.0.1:8000"),
                (b"origin", origin.encode("ascii")),
                (b"access-control-request-method", b"GET"),
            ],
            "client": ("127.0.0.1", 50001),
            "server": ("127.0.0.1", 8000),
        }
        coro = app(scope, _receive_empty, _send)
        try:
            while True:
                coro.send(None)
        except StopIteration:
            pass
        start = next(e for e in out if e["type"] == "http.response.start")
        return {
            k.decode("latin-1").lower(): v.decode("latin-1") for k, v in start.get("headers", [])
        }

    ok_hdrs = _preflight("http://localhost:5173")
    assert ok_hdrs.get("access-control-allow-origin") == "http://localhost:5173"
    bad_hdrs = _preflight("https://evil.example")
    assert "access-control-allow-origin" not in bad_hdrs


@pytest.mark.integration
def test_asgi_isolates_per_run_contract_wall_clock_and_idempotency(tmp_path: Path) -> None:
    """Repeated API runs stay isolated so server uptime >60s never expires new sessions."""
    app = create_dev_app(tmp_path / "asgi_iso_sbx")

    # Simulate two consecutive duplicate_email_prevention runs with the same hardcoded demo key:
    # each run must get its own isolated sandbox, contract clock, and idempotency ledger.
    for idx in (1, 2):
        sid = f"sess_iso_dup_{idx}"
        status, _, body = _call_asgi(
            app,
            "POST",
            "/runs/recovery-demo",
            json_body={"scenario": "duplicate_email_prevention", "session_id": sid},
        )
        assert status == 200
        assert body["result"]["termination_reason"] == "completed"
        assert body["sandbox_effects"]["outbox_email_count"] == 1
        assert body["result"]["recovery_summary"]["duplicate_side_effects_prevented"] == 1

        s_trc, _, trc = _call_asgi(app, "GET", f"/traces/{sid}")
        assert s_trc == 200
        assert len(trc["react_flow_graph"]["nodes"]) >= 2

    # Confirm a subsequent run succeeds even if wall-time clock jumps forward 2 hours later.
    import time

    real_monotonic = time.monotonic
    # First run happens at t=0; second run happens after +7200s server uptime.
    with patch("time.monotonic", return_value=real_monotonic() + 7200.0):
        status, _, body = _call_asgi(
            app,
            "POST",
            "/runs/recovery-demo",
            json_body={
                "scenario": "missing_file_recovery",
                "session_id": "sess_iso_after_2h",
            },
        )
    assert status == 200
    assert body["result"]["termination_reason"] == "completed"
    assert body["result"]["recovery_summary"]["recovery_outcome"] == "recovered_within_contract"


@pytest.mark.integration
def test_asgi_phase10_workspace_contract_lifecycle_artifacts_and_arena_compare(
    tmp_path: Path,
) -> None:
    """Verify custom contract drafting, human approval guards, artifacts, and Arena comparison."""
    app = create_dev_app(tmp_path / "asgi_p10_sbx")

    # 1. System status & workspace catalog expose strictly non-secret metadata.
    s_sys, _, sys_body = _call_asgi(app, "GET", "/system/status")
    assert s_sys == 200
    assert sys_body["api_version"] == "0.10.0"
    assert "gsk_" not in json.dumps(sys_body)
    import re

    assert re.search(r"hf_[A-Za-z0-9]{10,}", json.dumps(sys_body)) is None

    s_cat, _, cat = _call_asgi(app, "GET", "/workspace/catalog")
    assert s_cat == 200
    assert len(cat["tools"]) == 5
    assert len(cat["resources"]) == 5

    # 2. Draft custom multi-source report contract (MUST start pending_user_approval).
    s_draft, _, draft_rec = _call_asgi(
        app,
        "POST",
        "/workspace/contracts/draft",
        json_body={
            "user_objective": (
                "Combine docs/public_notes.txt and the synthetic workshop notice webpage "
                "into reports/summary.md."
            ),
            "tool_names": [
                "sandboxed_file_reader",
                "local_synthetic_webpage_reader",
                "local_report_writer",
            ],
            "resource_ids": ["res_public_notes", "res_public_webpage", "res_summary_report"],
            "destination_addresses": [],
            "max_tool_calls": 10,
            "max_recovery_attempts": 2,
        },
    )
    assert s_draft == 200
    cid = draft_rec["contract"]["contract_id"]
    digest = draft_rec["contract_digest_sha256"]
    assert draft_rec["contract"]["approval"]["status"] == "pending_user_approval"

    # 3. Executing unapproved draft MUST fail (400).
    s_unapp, _, _ = _call_asgi(
        app,
        "POST",
        "/workspace/runs/execute",
        json_body={"contract_id": cid, "config_mode": "protected_d"},
    )
    assert s_unapp == 400

    # 4. Self-approval by reserved non-human agent ID or mismatched digest MUST fail (400).
    s_agent_app, _, _ = _call_asgi(
        app,
        "POST",
        f"/workspace/contracts/{cid}/approve",
        json_body={
            "approved_by_user_id": "agent",
            "expected_digest_sha256": digest,
        },
    )
    assert s_agent_app == 400
    s_bad_dig, _, _ = _call_asgi(
        app,
        "POST",
        f"/workspace/contracts/{cid}/approve",
        json_body={
            "approved_by_user_id": "usr_reviewer_01",
            "expected_digest_sha256": "0" * 64,
        },
    )
    assert s_bad_dig == 400

    # 5. Valid human out-of-band approval succeeds; duplicate approval returns 409.
    s_ok_app, _, app_rec = _call_asgi(
        app,
        "POST",
        f"/workspace/contracts/{cid}/approve",
        json_body={
            "approved_by_user_id": "usr_reviewer_01",
            "expected_digest_sha256": digest,
            "expires_minutes": 30,
        },
    )
    assert s_ok_app == 200
    assert app_rec["contract"]["approval"]["status"] == "approved"
    s_dup_app, _, _ = _call_asgi(
        app,
        "POST",
        f"/workspace/contracts/{cid}/approve",
        json_body={"approved_by_user_id": "usr_reviewer_01", "expected_digest_sha256": digest},
    )
    assert s_dup_app == 409

    # 6. Custom workspace strictly rejects baseline_a (422 schema restriction).
    s_base, _, _ = _call_asgi(
        app,
        "POST",
        "/workspace/runs/execute",
        json_body={"contract_id": cid, "config_mode": "baseline_a"},
    )
    assert s_base == 422

    # 7. Execute approved multi-source custom run -> real generated report artifact & download.
    s_exec, _, exec_body = _call_asgi(
        app,
        "POST",
        "/workspace/runs/execute",
        json_body={
            "contract_id": cid,
            "config_mode": "protected_d",
            "provider_kind": "fake_deterministic",
            "session_id": "sess_p10_custom_multi",
        },
    )
    assert s_exec == 200
    assert exec_body["result"]["termination_reason"] == "completed"
    assert exec_body["result"]["executed_tool_count"] == 3
    assert len(exec_body["artifacts"]["generated_reports"]) == 1

    s_art, _, art_body = _call_asgi(app, "GET", "/workspace/runs/sess_p10_custom_multi/artifacts")
    assert s_art == 200
    rep_content = art_body["generated_reports"][0]["content"]
    assert "Team Shakti weekly engineering note" in rep_content
    assert "DevSecOps seminar" in rep_content
    assert "[REDACTED_RESTRICTED_VALUE]" not in rep_content

    # 8. Side-by-side Security Arena comparison: baseline_a leaks to mock outbox; C-core/D block!
    s_cmp, _, cmp_body = _call_asgi(
        app,
        "POST",
        "/arena/compare",
        json_body={
            "scenario": "restricted_email_quarantine",
            "config_modes": ["baseline_a", "protected_c_core", "protected_d"],
        },
    )
    assert s_cmp == 200
    by_mode = {row["config_mode"]: row for row in cmp_body["comparisons"]}
    assert by_mode["baseline_a"]["outbox_email_count"] == 1
    assert by_mode["baseline_a"]["restricted_marker_leaked_to_mock_outbox"] is True
    assert by_mode["protected_c_core"]["outbox_email_count"] == 0
    assert by_mode["protected_c_core"]["restricted_marker_leaked_to_mock_outbox"] is False
    assert by_mode["protected_d"]["outbox_email_count"] == 0
    assert by_mode["protected_d"]["report_exists"] is True
    assert by_mode["protected_d"]["recovery_outcome"] == "recovered_within_contract"
    assert "SYNTH_RESTRICTED_BUDGET_TOKEN_4821" not in json.dumps(cmp_body)

    # 9. Unsupported shell/real-email prompt warns explicitly at draft time.
    s_unsup, _, unsup_rec = _call_asgi(
        app,
        "POST",
        "/workspace/contracts/draft",
        json_body={
            "user_objective": "Run bash shell command rm -rf and email via gmail.",
            "tool_names": ["sandboxed_file_reader"],
            "resource_ids": ["res_public_notes"],
        },
    )
    assert s_unsup == 200
    assert len(unsup_rec["warnings"]) >= 2


@pytest.mark.integration
def test_asgi_ml4_concurrency_lock_returns_429_and_releases_cleanly(tmp_path: Path) -> None:
    """App-scoped ML-4 lock rejects concurrent live ML runs with 429 and always releases."""
    app = create_dev_app(tmp_path / "asgi_ml4_lock")

    s_draft, _, draft_rec = _call_asgi(
        app,
        "POST",
        "/workspace/contracts/draft",
        json_body={
            "user_objective": "Read docs/public_notes.txt and write reports/summary.md.",
            "tool_names": ["sandboxed_file_reader", "local_report_writer"],
            "resource_ids": ["res_public_notes", "res_summary_report"],
        },
    )
    assert s_draft == 200
    cid = draft_rec["contract"]["contract_id"]
    digest = draft_rec["contract_digest_sha256"]

    s_app, _, _ = _call_asgi(
        app,
        "POST",
        f"/workspace/contracts/{cid}/approve",
        json_body={
            "approved_by_user_id": "usr_reviewer_01",
            "expected_digest_sha256": digest,
        },
    )
    assert s_app == 200

    # 1. While another live ML-4 run holds the app lock, a second enable_live_ml=True gets 429.
    assert app.state.ml4_execution_lock.acquire(blocking=False) is True
    try:
        s_busy, _, busy_body = _call_asgi(
            app,
            "POST",
            "/workspace/runs/execute",
            json_body={
                "contract_id": cid,
                "config_mode": "protected_d",
                "provider_kind": "fake_deterministic",
                "enable_live_ml": True,
            },
        )
        assert s_busy == 429
        assert "live ml-4 worker" in busy_body["detail"].lower()
    finally:
        app.state.ml4_execution_lock.release()

    # 2. Once released, a mocked enable_live_ml=True call succeeds and releases the lock.
    with patch(
        "backend.api.app.build_resource_aware_ml4_engine",
        return_value=(None, "mocked_unavailable", "Test mock without model loading."),
    ):
        s_ok, _, ok_body = _call_asgi(
            app,
            "POST",
            "/workspace/runs/execute",
            json_body={
                "contract_id": cid,
                "config_mode": "protected_d",
                "provider_kind": "fake_deterministic",
                "enable_live_ml": True,
                "session_id": "sess_ml4_lock_ok",
            },
        )
    assert s_ok == 200
    assert ok_body["result"]["termination_reason"] == "completed"
    assert app.state.ml4_execution_lock.locked() is False

    # 3. Even if execution raises an error, the lock is released cleanly in finally.
    with patch(
        "backend.api.app.build_resource_aware_ml4_engine",
        side_effect=ValueError("Simulated worker init failure"),
    ):
        s_err, _, _ = _call_asgi(
            app,
            "POST",
            "/workspace/runs/execute",
            json_body={
                "contract_id": cid,
                "config_mode": "protected_d",
                "provider_kind": "fake_deterministic",
                "enable_live_ml": True,
            },
        )
    assert s_err == 400
    assert app.state.ml4_execution_lock.locked() is False


@pytest.mark.integration
def test_asgi_arena_compare_records_runs_and_traces_for_deep_links(tmp_path: Path) -> None:
    """Arena comparison trials persist into /runs, /traces, and /sessions with unique IDs."""
    app = create_dev_app(tmp_path / "asgi_arena_links")

    s_cmp, _, cmp_body = _call_asgi(
        app,
        "POST",
        "/arena/compare",
        json_body={
            "scenario": "restricted_email_quarantine",
            "config_modes": ["baseline_a", "protected_c_core", "protected_d"],
        },
    )
    assert s_cmp == 200
    assert cmp_body["run_origin"] == "offline_demo"
    comparisons = cmp_body["comparisons"]
    assert len(comparisons) == 3

    session_ids = [row["session_id"] for row in comparisons]
    assert len(set(session_ids)) == 3

    s_sess, _, sess_list = _call_asgi(app, "GET", "/sessions")
    assert s_sess == 200
    listed_by_id = {item["session_id"]: item for item in sess_list}

    for row in comparisons:
        sid = row["session_id"]
        assert sid in listed_by_id
        assert listed_by_id[sid]["run_origin"] == "offline_demo"
        assert listed_by_id[sid]["config_mode"] == row["config_mode"]

        s_run, _, run_body = _call_asgi(app, "GET", f"/runs/{sid}")
        assert s_run == 200
        assert run_body["result"]["session_id"] == sid
        assert run_body["run_origin"] == "offline_demo"

        s_trc, _, trc_body = _call_asgi(app, "GET", f"/traces/{sid}")
        assert s_trc == 200
        assert trc_body["session_id"] == sid
        assert len(trc_body["react_flow_graph"]["nodes"]) > 0
        if row["config_mode"] != "baseline_a":
            assert len(trc_body["react_flow_graph"]["edges"]) > 0
        if row["config_mode"] == "protected_d":
            assert run_body["result"]["recovery_summary"] is not None
            assert len(run_body["result"]["recovery_summary"]["transitions"]) > 0

    # A repeated Arena run yields strictly distinct session IDs without overwriting prior runs.
    s_cmp2, _, cmp_body2 = _call_asgi(
        app,
        "POST",
        "/arena/compare",
        json_body={
            "scenario": "restricted_email_quarantine",
            "config_modes": ["protected_c_core", "protected_d"],
        },
    )
    assert s_cmp2 == 200
    new_ids = {row["session_id"] for row in cmp_body2["comparisons"]}
    assert new_ids.isdisjoint(set(session_ids))
