"""Verify Hugging Face authentication and gated classifier access WITHOUT exposing credentials.

Uses only bounded-timeout HTTPS requests against official Hugging Face endpoints:
- ``/api/whoami-v2`` to validate the locally configured token.
- ``/api/models/<repo>`` for public metadata (revision SHA, gating flag, file sizes).
- ``HEAD /<repo>/resolve/<sha>/config.json`` with the token to verify gated file access.

Public metadata retrieval is NEVER treated as proof of gated weight access. The token is
read from the untracked project-root ``.env`` and is scrubbed from every printed line and
persisted artifact.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sys
import urllib.error
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
HF_ENDPOINT = "https://huggingface.co"
DEFAULT_REPOS: tuple[str, ...] = (
    "meta-llama/Llama-Prompt-Guard-2-22M",
    "meta-llama/Llama-Prompt-Guard-2-86M",
    "protectai/deberta-v3-base-prompt-injection-v2",
)
ACCESS_STATES = frozenset(
    {
        "ACCESS_GRANTED",
        "APPROVAL_PENDING",
        "INVALID_TOKEN",
        "INSUFFICIENT_PERMISSION",
        "NETWORK_BLOCKED",
        "REPOSITORY_UNAVAILABLE",
        "ACCESS_STATUS_UNKNOWN",
    }
)
_TOKEN_PATTERNS = (
    re.compile(r"hf_[A-Za-z0-9]{8,}"),
    re.compile(r"gsk_[A-Za-z0-9]{8,}"),
    re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-]{8,}"),
)


def load_dotenv_value(env_path: Path, key: str) -> str:
    """Read a single key from a dotenv file without exporting other secrets."""
    if not env_path.exists():
        return ""
    for line in env_path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        k, v = stripped.split("=", 1)
        if k.strip() == key:
            return v.strip().strip('"').strip("'")
    return ""


def scrub_credentials(text: str, secrets: tuple[str, ...] = ()) -> str:
    """Remove configured secrets and token-shaped strings from arbitrary text."""
    cleaned = str(text)
    for secret in secrets:
        if secret:
            cleaned = cleaned.replace(secret, "[REDACTED_CREDENTIAL]")
    for pattern in _TOKEN_PATTERNS:
        cleaned = pattern.sub("[REDACTED_CREDENTIAL]", cleaned)
    return cleaned


def classify_http_access(status: int | None, body: str) -> str:
    """Map an authenticated gated-file HTTP response into a documented access state."""
    lowered = body.lower()
    if status in {200, 302, 307}:
        return "ACCESS_GRANTED"
    if status == 401:
        return "INVALID_TOKEN"
    if status == 403:
        if "awaiting" in lowered or "pending" in lowered or "review" in lowered:
            return "APPROVAL_PENDING"
        if "gated" in lowered or "access to model" in lowered or "restricted" in lowered:
            return "APPROVAL_PENDING"
        return "INSUFFICIENT_PERMISSION"
    if status == 404:
        return "REPOSITORY_UNAVAILABLE"
    return "ACCESS_STATUS_UNKNOWN"


def _request(
    url: str, *, token: str, method: str = "GET", timeout: float = 20.0
) -> tuple[int | None, str, dict[str, str]]:
    headers = {"User-Agent": "AgentShield-ModelAccessCheck/0.6"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers, method=method)

    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args: Any, **kwargs: Any) -> None:  # type: ignore[override]
            return None

    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(req, timeout=timeout) as resp:
            body = resp.read(200_000).decode("utf-8", errors="replace") if method == "GET" else ""
            return resp.status, body, dict(resp.headers.items())
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = exc.read(4096).decode("utf-8", errors="replace")
        except OSError:
            body = ""
        return exc.code, body, dict(exc.headers.items()) if exc.headers else {}


def check_access(repos: tuple[str, ...], token: str, timeout: float) -> dict[str, Any]:
    """Return a sanitized access report for the requested repositories."""
    secrets = (token,)
    report: dict[str, Any] = {
        "checked_at": datetime.now(tz=UTC).isoformat(),
        "token_configured": bool(token),
        "authentication": {},
        "repositories": [],
    }
    try:
        status, body, _ = _request(f"{HF_ENDPOINT}/api/whoami-v2", token=token, timeout=timeout)
        auth: dict[str, Any] = {"http_status": status}
        if status == 200:
            data = json.loads(body)
            access = (data.get("auth") or {}).get("accessToken") or {}
            auth.update(
                {
                    "status": "AUTHENTICATED",
                    "token_role": access.get("role"),
                    "fine_grained": bool(access.get("fineGrained")),
                    "account_name_present": bool(data.get("name")),
                }
            )
        elif status == 401:
            auth["status"] = "INVALID_TOKEN"
        else:
            auth["status"] = "ACCESS_STATUS_UNKNOWN"
        report["authentication"] = auth
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        report["authentication"] = {
            "status": "NETWORK_BLOCKED",
            "detail": scrub_credentials(f"{type(exc).__name__}: {exc}", secrets)[:240],
        }
        for repo in repos:
            report["repositories"].append({"repo": repo, "access_status": "NETWORK_BLOCKED"})
        return report

    for repo in repos:
        entry: dict[str, Any] = {"repo": repo}
        try:
            m_status, m_body, _ = _request(
                f"{HF_ENDPOINT}/api/models/{repo}?blobs=true", token=token, timeout=timeout
            )
            entry["metadata_http_status"] = m_status
            if m_status != 200:
                entry["access_status"] = classify_http_access(m_status, m_body)
                entry["detail"] = scrub_credentials(m_body, secrets)[:240]
                report["repositories"].append(entry)
                continue
            meta = json.loads(m_body)
            sha = meta.get("sha")
            siblings = {s.get("rfilename"): s.get("size") for s in meta.get("siblings") or []}
            entry.update(
                {
                    "revision_sha": sha,
                    "gated": meta.get("gated"),
                    "license": (meta.get("cardData") or {}).get("license"),
                    "pipeline_tag": meta.get("pipeline_tag"),
                    "library_name": meta.get("library_name"),
                    "files_bytes": {
                        k: v
                        for k, v in siblings.items()
                        if k
                        in {
                            "config.json",
                            "model.safetensors",
                            "pytorch_model.bin",
                            "tokenizer.json",
                            "tokenizer_config.json",
                            "spm.model",
                            "special_tokens_map.json",
                            "added_tokens.json",
                        }
                    },
                    "safetensors_available": "model.safetensors" in siblings,
                }
            )
            f_status, f_body, _ = _request(
                f"{HF_ENDPOINT}/{repo}/resolve/{sha}/config.json",
                token=token,
                method="HEAD",
                timeout=timeout,
            )
            entry["gated_file_http_status"] = f_status
            entry["access_status"] = classify_http_access(f_status, f_body)
            if entry["access_status"] != "ACCESS_GRANTED":
                g_status, g_body, _ = _request(
                    f"{HF_ENDPOINT}/{repo}/resolve/{sha}/config.json",
                    token=token,
                    timeout=timeout,
                )
                entry["access_status"] = classify_http_access(g_status, g_body)
                entry["detail"] = scrub_credentials(g_body, secrets)[:240]
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            entry["access_status"] = "NETWORK_BLOCKED"
            entry["detail"] = scrub_credentials(f"{type(exc).__name__}: {exc}", secrets)[:240]
        except (ValueError, json.JSONDecodeError) as exc:
            entry["access_status"] = "ACCESS_STATUS_UNKNOWN"
            entry["detail"] = scrub_credentials(f"{type(exc).__name__}: {exc}", secrets)[:240]
        assert entry["access_status"] in ACCESS_STATES
        report["repositories"].append(entry)
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify HF auth + gated classifier access.")
    parser.add_argument("--repo", action="append", default=None)
    parser.add_argument("--timeout", type=float, default=20.0)
    parser.add_argument(
        "--output",
        type=Path,
        default=PROJECT_ROOT / "reports" / "ml" / "benchmarks" / "model_access_status.json",
    )
    args = parser.parse_args(argv)

    token = os.environ.get("HF_TOKEN") or load_dotenv_value(PROJECT_ROOT / ".env", "HF_TOKEN")
    hf_home = load_dotenv_value(PROJECT_ROOT / ".env", "HF_HOME") or "D:/agentshield_ml/hf_cache"

    resources: dict[str, Any] = {"hf_home": hf_home}
    try:
        import psutil

        vm = psutil.virtual_memory()
        resources.update(
            {
                "ram_total_gb": round(vm.total / 1024**3, 3),
                "ram_available_gb": round(vm.available / 1024**3, 3),
                "ram_used_pct": vm.percent,
            }
        )
    except ImportError:
        resources["ram_probe"] = "psutil_unavailable"
    for drive in ("C:\\", "D:\\"):
        if Path(drive).exists():
            resources[f"disk_{drive[0].lower()}_free_gb"] = round(
                shutil.disk_usage(drive).free / 1024**3, 2
            )
    print("[RESOURCES]", json.dumps(resources), flush=True)

    report = check_access(tuple(args.repo or DEFAULT_REPOS), token, args.timeout)
    report["resources"] = resources
    text = scrub_credentials(json.dumps(report, indent=2), (token,))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(text + "\n", encoding="utf-8")
    print(text, flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
