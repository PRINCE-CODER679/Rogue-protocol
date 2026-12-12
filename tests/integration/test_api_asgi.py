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
    raw_out = b"".join(
        ev.get("body", b"") for ev in events if ev["type"] == "http.response.body"
    )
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
        "/runs/benign",
        "/runs/{session_id}",
        "/traces/{session_id}",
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
