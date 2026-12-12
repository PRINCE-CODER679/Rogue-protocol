"""Sequentially acquire owner-authorised pinned classifier snapshots onto the D: drive.

Safety and integrity controls:
- Only aliases from ``ml.inference.model_specs.MODEL_SPECS`` (pinned revisions) are allowed.
- Restricts downloads to config/tokenizer/README files and ``model.safetensors``
  (no pickle ``*.bin`` weights, no repository Python code execution).
- Streams ``model.safetensors`` with strict per-read socket timeouts (``25s``), automatic
  ``HTTP Range`` resumption from existing ``.incomplete`` blobs, live progress telemetry,
  and final SHA-256 verification against Hugging Face Hub metadata.
- Token is read solely from untracked ``.env`` and scrubbed from every output.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import UTC, datetime
from pathlib import Path
from threading import Event, Lock

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from ml.inference.model_specs import MODEL_SPECS, get_model_spec  # noqa: E402
from scripts.check_hf_model_access import load_dotenv_value, scrub_credentials  # noqa: E402


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def _resolve_cdn_url(url: str, token: str, *, timeout: tuple[float, float]) -> str:
    """Resolve authenticated Hugging Face URL redirects cleanly to signed CDN URL."""
    import requests

    curr_url = url
    headers = {"User-Agent": "AgentShield-Acquirer/0.6"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    with requests.Session() as sess:
        for _ in range(8):
            resp = sess.head(curr_url, headers=headers, allow_redirects=False, timeout=timeout)
            status = resp.status_code
            loc = resp.headers.get("Location")
            resp.close()
            if status in {301, 302, 303, 307, 308} and loc:
                if not loc.startswith("http"):
                    from urllib.parse import urljoin

                    loc = urljoin(curr_url, loc)
                if "huggingface.co" not in loc:
                    headers.pop("Authorization", None)
                curr_url = loc
                continue
            break
    return curr_url


def _download_parallel_ranges(
    *,
    url: str,
    incomplete_path: Path,
    have_prefix: int,
    expected_bytes: int,
    token: str,
    workers: int,
    connect_timeout_s: float,
    read_timeout_s: float,
    max_seconds: float,
) -> dict[str, float | int | str]:
    """Fetch [have_prefix, expected_bytes-1] via parallel HTTP Range slice files cleanly."""
    import requests

    total_rem = expected_bytes - have_prefix
    slice_size = (total_rem + workers - 1) // workers
    slices: list[tuple[int, int, Path]] = []
    cur = have_prefix
    for idx in range(workers):
        if cur >= expected_bytes:
            break
        end = min(expected_bytes - 1, cur + slice_size - 1)
        part_p = incomplete_path.with_name(f"{incomplete_path.name}.part{idx}_{cur}_{end}")
        slices.append((cur, end, part_p))
        cur = end + 1

    stop_event = Event()
    lock = Lock()
    t0 = time.perf_counter()
    existing_part_bytes = sum(
        min(p.stat().st_size, (e - s + 1)) if p.exists() else 0 for s, e, p in slices
    )
    session_bytes = [0]
    last_log_t = [t0]

    def _fetch_slice(s: int, e: int, part_p: Path) -> None:
        target_len = e - s + 1
        for attempt in range(1, 7):
            if stop_event.is_set():
                return
            part_have = part_p.stat().st_size if part_p.exists() else 0
            if part_have > target_len:
                part_p.unlink()
                part_have = 0
            if part_have == target_len:
                return
            try:
                cdn_url = _resolve_cdn_url(url, token, timeout=(connect_timeout_s, read_timeout_s))
                hdrs = {
                    "User-Agent": "AgentShield-Acquirer/0.6",
                    "Range": f"bytes={s + part_have}-{e}",
                }
                if "huggingface.co" in cdn_url and token:
                    hdrs["Authorization"] = f"Bearer {token}"
                with requests.get(
                    cdn_url,
                    headers=hdrs,
                    stream=True,
                    timeout=(connect_timeout_s, read_timeout_s),
                ) as r:
                    if r.status_code >= 400:
                        raise RuntimeError(f"HTTP {r.status_code}")
                    mode = "ab" if (part_have > 0 and r.status_code == 206) else "wb"
                    if mode == "wb" and part_have > 0:
                        part_have = 0
                    with part_p.open(mode) as fh:
                        for chunk in r.iter_content(chunk_size=262144):
                            if not chunk:
                                continue
                            fh.write(chunk)
                            part_have += len(chunk)
                            now_t = time.perf_counter()
                            with lock:
                                session_bytes[0] += len(chunk)
                                if (now_t - last_log_t[0]) >= 6.0:
                                    cur_parts = sum(
                                        p.stat().st_size if p.exists() else 0
                                        for _, _, p in slices
                                    )
                                    total_have = have_prefix + cur_parts
                                    dt = max(0.01, now_t - t0)
                                    mbps = (session_bytes[0] / (1024 * 1024)) / dt
                                    pct = (total_have / expected_bytes) * 100.0
                                    rem_s = (
                                        ((expected_bytes - total_have) / (1024 * 1024)) / mbps
                                        if mbps > 0
                                        else 0.0
                                    )
                                    tot_mb = expected_bytes / (1024 * 1024)
                                    print(
                                        f"    [DL-MP x{len(slices)}] "
                                        f"{total_have / (1024 * 1024):.2f}/{tot_mb:.1f} MB "
                                        f"({pct:.2f}%) | {mbps:.4f} MB/s | eta={rem_s:.0f}s",
                                        flush=True,
                                    )
                                    last_log_t[0] = now_t
                            if max_seconds > 0 and (now_t - t0) >= max_seconds:
                                stop_event.set()
                                return
                if part_p.stat().st_size == target_len:
                    return
            except Exception as exc:
                if stop_event.is_set():
                    return
                if attempt == 6:
                    raise
                msg = scrub_credentials(f"{type(exc).__name__}: {exc}", (token,))[:120]
                print(f"    [SLICE {s}..{e} RETRY {attempt}/6] {msg}", flush=True)
                time.sleep(min(8, attempt * 1.5))

    with ThreadPoolExecutor(max_workers=len(slices)) as pool:
        futs = [pool.submit(_fetch_slice, s, e, p) for s, e, p in slices]
        for f in as_completed(futs):
            f.result()

    cur_parts = sum(p.stat().st_size if p.exists() else 0 for _, _, p in slices)
    total_have = have_prefix + cur_parts
    dt = max(0.01, time.perf_counter() - t0)
    mbps = round((session_bytes[0] / (1024 * 1024)) / dt, 4)
    if stop_event.is_set() or total_have < expected_bytes:
        _ = existing_part_bytes
        return {
            "downloaded_bytes": total_have,
            "throughput_mbps": mbps,
            "stopped_reason": "time_budget_exceeded",
        }

    with incomplete_path.open("ab" if have_prefix > 0 else "wb") as out_fh:
        for s, e, p in slices:
            exp_len = e - s + 1
            if not p.exists() or p.stat().st_size != exp_len:
                raise RuntimeError(f"Slice {p.name} incomplete: expected {exp_len} B.")
            with p.open("rb") as pf:
                while buf := pf.read(1 << 20):
                    out_fh.write(buf)
    for _, _, p in slices:
        p.unlink(missing_ok=True)
    return {
        "downloaded_bytes": expected_bytes,
        "throughput_mbps": mbps,
        "stopped_reason": "completed",
    }


def _download_resumable_weight(
    *,
    url: str,
    dest_path: Path,
    incomplete_path: Path,
    expected_bytes: int,
    token: str,
    expected_sha256: str | None = None,
    connect_timeout_s: float = 10.0,
    read_timeout_s: float = 15.0,
    max_attempts: int = 8,
    max_seconds: float = 0.0,
    force_ipv4: bool = True,
    workers: int = 4,
) -> dict[str, float | int | str]:
    """Stream large safetensors cleanly over IPv4 with Range resume and strict timeouts."""
    if dest_path.exists() and dest_path.stat().st_size == expected_bytes:
        return {
            "downloaded_bytes": expected_bytes,
            "throughput_mbps": 0.0,
            "stopped_reason": "already_complete",
        }

    import socket

    import requests
    import urllib3.util.connection

    dest_path.parent.mkdir(parents=True, exist_ok=True)
    incomplete_path.parent.mkdir(parents=True, exist_ok=True)

    orig_gai = urllib3.util.connection.allowed_gai_family
    if force_ipv4:
        urllib3.util.connection.allowed_gai_family = lambda: socket.AF_INET

    t_overall = time.perf_counter()
    last_mbps = 0.0
    stopped_reason = "completed"
    have = incomplete_path.stat().st_size if incomplete_path.exists() else 0

    try:
        if workers > 1 and (expected_bytes - have) >= 4_194_304:
            res = _download_parallel_ranges(
                url=url,
                incomplete_path=incomplete_path,
                have_prefix=have,
                expected_bytes=expected_bytes,
                token=token,
                workers=workers,
                connect_timeout_s=connect_timeout_s,
                read_timeout_s=read_timeout_s,
                max_seconds=max_seconds,
            )
            if res["stopped_reason"] != "completed":
                return res
            if expected_sha256:
                actual_sha = _sha256(incomplete_path)
                if actual_sha != expected_sha256:
                    raise RuntimeError(
                        f"SHA-256 mismatch on downloaded weight: {actual_sha} != {expected_sha256}."
                    )
            shutil.move(str(incomplete_path), str(dest_path))
            return res

        with requests.Session() as sess:
            for attempt in range(1, max_attempts + 1):
                have = incomplete_path.stat().st_size if incomplete_path.exists() else 0
                if have > expected_bytes:
                    incomplete_path.unlink()
                    have = 0
                if have == expected_bytes:
                    break

                headers = {"User-Agent": "AgentShield-Acquirer/0.6"}
                if token:
                    headers["Authorization"] = f"Bearer {token}"
                if have > 0:
                    headers["Range"] = f"bytes={have}-"

                try:
                    t_seg = time.perf_counter()
                    bytes_seg = 0
                    last_log_t = t_seg
                    last_log_mb = have / (1024 * 1024)

                    # Follow redirects manually so HF Bearer token is stripped on CDN hosts.
                    curr_url = url
                    curr_headers = dict(headers)
                    resp = None
                    for _hop in range(8):
                        resp = sess.get(
                            curr_url,
                            headers=curr_headers,
                            stream=True,
                            allow_redirects=False,
                            timeout=(connect_timeout_s, read_timeout_s),
                        )
                        if resp.status_code in {301, 302, 303, 307, 308}:
                            loc = resp.headers.get("Location")
                            resp.close()
                            if not loc:
                                msg = f"Redirect without Location ({resp.status_code})"
                                raise RuntimeError(msg)
                            if not loc.startswith("http"):
                                from urllib.parse import urljoin

                                loc = urljoin(curr_url, loc)
                            if "huggingface.co" not in loc:
                                curr_headers.pop("Authorization", None)
                            curr_url = loc
                            continue
                        break
                    assert resp is not None
                    if resp.status_code >= 400:
                        status_code = resp.status_code
                        resp.close()
                        raise RuntimeError(f"HTTP {status_code} fetching model weights")

                    if have > 0 and resp.status_code == 200:
                        have = 0
                        mode = "wb"
                    else:
                        mode = "ab" if have > 0 else "wb"

                    with resp, incomplete_path.open(mode) as out_fh:
                        for chunk in resp.iter_content(chunk_size=262144):
                            if not chunk:
                                continue
                            out_fh.write(chunk)
                            have += len(chunk)
                            bytes_seg += len(chunk)
                            now_t = time.perf_counter()
                            now_mb = have / (1024 * 1024)
                            if (
                                (now_mb - last_log_mb) >= 2.0
                                or (now_t - last_log_t) >= 8.0
                                or have >= expected_bytes
                            ):
                                elapsed = max(0.01, now_t - t_seg)
                                last_mbps = (bytes_seg / (1024 * 1024)) / elapsed
                                pct = (have / expected_bytes) * 100.0
                                rem_s = (
                                    ((expected_bytes - have) / (1024 * 1024)) / last_mbps
                                    if last_mbps > 0
                                    else 0.0
                                )
                                tot_mb = expected_bytes / (1024 * 1024)
                                print(
                                    f"    [DL] {now_mb:.2f}/{tot_mb:.1f} MB "
                                    f"({pct:.2f}%) | {last_mbps:.4f} MB/s | eta={rem_s:.0f}s",
                                    flush=True,
                                )
                                last_log_mb = now_mb
                                last_log_t = now_t
                            if max_seconds > 0 and (now_t - t_overall) >= max_seconds:
                                stopped_reason = "time_budget_exceeded"
                                print(
                                    f"    [STOP] Foreground budget {max_seconds:.0f}s reached at "
                                    f"{now_mb:.2f} MB; partial blob preserved for Range resume.",
                                    flush=True,
                                )
                                return {
                                    "downloaded_bytes": have,
                                    "throughput_mbps": round(last_mbps, 4),
                                    "stopped_reason": stopped_reason,
                                }
                    if incomplete_path.stat().st_size == expected_bytes:
                        break
                except Exception as exc:
                    msg = scrub_credentials(f"{type(exc).__name__}: {exc}", (token,))[:160]
                    have_mb = have / (1024 * 1024)
                    print(
                        f"    [RETRY {attempt}/{max_attempts}] @ {have_mb:.2f} MB: {msg}",
                        flush=True,
                    )
                    if max_seconds > 0 and (time.perf_counter() - t_overall) >= max_seconds:
                        return {
                            "downloaded_bytes": have,
                            "throughput_mbps": round(last_mbps, 4),
                            "stopped_reason": "time_budget_exceeded",
                        }
                    if attempt == max_attempts:
                        raise
                    time.sleep(min(10, 2 * attempt))
    finally:
        urllib3.util.connection.allowed_gai_family = orig_gai

    if incomplete_path.stat().st_size != expected_bytes:
        raise RuntimeError(
            f"Download incomplete: got {incomplete_path.stat().st_size} / {expected_bytes} bytes."
        )
    if expected_sha256:
        actual_sha = _sha256(incomplete_path)
        if actual_sha != expected_sha256:
            raise RuntimeError(
                f"SHA-256 mismatch on downloaded weight: {actual_sha} != {expected_sha256}."
            )
    shutil.move(str(incomplete_path), str(dest_path))
    return {
        "downloaded_bytes": expected_bytes,
        "throughput_mbps": round(last_mbps, 4),
        "stopped_reason": stopped_reason,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Acquire pinned AgentShield classifiers.")
    parser.add_argument("--alias", action="append", default=None, choices=sorted(MODEL_SPECS))
    parser.add_argument(
        "--output",
        type=Path,
        default=PROJECT_ROOT / "reports" / "ml" / "benchmarks" / "model_acquisition.json",
    )
    parser.add_argument(
        "--max-seconds",
        type=float,
        default=0.0,
        help="Optional per-model wall-clock cap (0 = unbounded); preserves .incomplete on exit.",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=4,
        help="Concurrent IPv4 HTTP Range streams per large file (1=single stream).",
    )
    args = parser.parse_args(argv)

    token = os.environ.get("HF_TOKEN") or load_dotenv_value(PROJECT_ROOT / ".env", "HF_TOKEN")
    hf_home = load_dotenv_value(PROJECT_ROOT / ".env", "HF_HOME") or "D:/agentshield_ml/hf_cache"
    os.environ["HF_HOME"] = hf_home
    os.environ.setdefault("HF_HUB_DISABLE_TELEMETRY", "1")
    os.environ.setdefault("HF_HUB_DISABLE_SYMLINKS_WARNING", "1")

    from huggingface_hub import HfApi, file_download, hf_hub_download, hf_hub_url

    api = HfApi(token=token or None)
    hub_cache = Path(hf_home) / "hub"
    hub_cache.mkdir(parents=True, exist_ok=True)
    file_download.are_symlinks_supported(str(hub_cache))

    import socket

    import urllib3.util.connection

    urllib3.util.connection.allowed_gai_family = lambda: socket.AF_INET

    existing: dict[str, dict] = {}
    if args.output.exists():
        for item in json.loads(args.output.read_text(encoding="utf-8")):
            existing[item["alias"]] = item

    for alias in args.alias or list(MODEL_SPECS):
        spec = get_model_spec(alias)
        disk_d_gb = round(shutil.disk_usage("D:\\").free / 1024**3, 2)
        print(
            f"[ACQUIRE] {alias} -> {spec.repo_id}@{spec.revision[:12]} | D_free={disk_d_gb} GB",
            flush=True,
        )
        t0 = time.perf_counter()
        record: dict = {
            "alias": alias,
            "repo_id": spec.repo_id,
            "revision": spec.revision,
            "license": spec.license,
            "gated": spec.gated,
            "started_at": datetime.now(tz=UTC).isoformat(),
        }
        try:
            repo_cache_dir = hub_cache / ("models--" + spec.repo_id.replace("/", "--"))
            file_download.are_symlinks_supported(str(repo_cache_dir))

            info = api.model_info(
                spec.repo_id, revision=spec.revision, files_metadata=True, token=token or None
            )
            wanted = set(spec.allow_patterns) | {"README.md"}
            target_siblings = [s for s in (info.siblings or []) if s.rfilename in wanted]
            expected_sizes = {s.rfilename: s.size for s in target_siblings}
            if "model.safetensors" not in expected_sizes:
                raise RuntimeError("Repository snapshot missing required model.safetensors file.")

            snap_dir = repo_cache_dir / "snapshots" / spec.revision
            refs_dir = repo_cache_dir / "refs"
            refs_dir.mkdir(parents=True, exist_ok=True)
            (refs_dir / "main").write_text(spec.revision, encoding="utf-8")

            downloaded_paths: dict[str, Path] = {}
            weight_partial = False
            for sib in sorted(target_siblings, key=lambda s: s.size or 0):
                if sib.rfilename == "model.safetensors":
                    dest_w = snap_dir / "model.safetensors"
                    lfs_sha = getattr(getattr(sib, "lfs", None), "sha256", None)
                    blobs_dir = repo_cache_dir / "blobs"
                    incomplete_w = (
                        blobs_dir / f"{lfs_sha}.incomplete"
                        if lfs_sha
                        else blobs_dir / "model.safetensors.incomplete"
                    )
                    print(
                        f"  [WEIGHT] model.safetensors ({sib.size or 0:,} bytes)...",
                        flush=True,
                    )
                    dl_info = _download_resumable_weight(
                        url=hf_hub_url(spec.repo_id, "model.safetensors", revision=spec.revision),
                        dest_path=dest_w,
                        incomplete_path=incomplete_w,
                        expected_bytes=int(sib.size or 0),
                        token=token,
                        expected_sha256=lfs_sha,
                        max_seconds=args.max_seconds,
                        workers=max(1, args.workers),
                    )
                    if dl_info["stopped_reason"] == "time_budget_exceeded":
                        weight_partial = True
                        record.update(
                            {
                                "status": "partial",
                                "incomplete_file": str(incomplete_w),
                                "downloaded_bytes": dl_info["downloaded_bytes"],
                                "expected_bytes": int(sib.size or 0),
                                "measured_throughput_mbps": dl_info["throughput_mbps"],
                                "error": (
                                    f"Stopped at {args.max_seconds:.0f}s budget; "
                                    f"throughput={dl_info['throughput_mbps']} MB/s."
                                ),
                            }
                        )
                        existing[alias] = record
                        args.output.parent.mkdir(parents=True, exist_ok=True)
                        clean_json = scrub_credentials(
                            json.dumps(list(existing.values()), indent=2), (token,)
                        )
                        args.output.write_text(clean_json + "\n", encoding="utf-8")
                        break
                    downloaded_paths["model.safetensors"] = dest_w.resolve()
                else:
                    local_candidate = snap_dir / sib.rfilename
                    if (
                        local_candidate.exists()
                        and sib.size
                        and local_candidate.stat().st_size == sib.size
                    ):
                        downloaded_paths[sib.rfilename] = local_candidate.resolve()
                        continue
                    print(f"  [FILE] {sib.rfilename} ({sib.size or 0:,} bytes)...", flush=True)
                    local_fp = Path(
                        hf_hub_download(
                            repo_id=spec.repo_id,
                            filename=sib.rfilename,
                            revision=spec.revision,
                            token=token or None,
                            cache_dir=str(hub_cache),
                            etag_timeout=20,
                        )
                    )
                    downloaded_paths[sib.rfilename] = local_fp.resolve()

            if weight_partial:
                continue

            cfg_file = snap_dir / "config.json"
            cfg = json.loads(cfg_file.read_text(encoding="utf-8"))
            files = {
                name: {
                    "bytes": real_fp.stat().st_size,
                    "sha256": _sha256(real_fp) if name == "model.safetensors" else None,
                }
                for name, real_fp in sorted(downloaded_paths.items())
            }
            record.update(
                {
                    "status": "downloaded",
                    "snapshot_dir": str(snap_dir),
                    "files": files,
                    "total_bytes": sum(f["bytes"] for f in files.values()),
                    "architectures": cfg.get("architectures"),
                    "model_type": cfg.get("model_type"),
                    "id2label": cfg.get("id2label"),
                    "max_position_embeddings": cfg.get("max_position_embeddings"),
                    "hidden_size": cfg.get("hidden_size"),
                    "num_hidden_layers": cfg.get("num_hidden_layers"),
                    "vocab_size": cfg.get("vocab_size"),
                    "weight_format": "safetensors",
                    "download_seconds": round(time.perf_counter() - t0, 2),
                }
            )
            sha_short = files["model.safetensors"]["sha256"][:16]
            print(
                f"  -> OK {record['total_bytes']:,} bytes in {record['download_seconds']}s | "
                f"id2label={record['id2label']} | sha256={sha_short}",
                flush=True,
            )
        except Exception as exc:
            record.update(
                {
                    "status": "failed",
                    "error": scrub_credentials(f"{type(exc).__name__}: {exc}", (token,))[:400],
                }
            )
            print(f"  -> FAILED: {record['error']}", flush=True)
        if record.get("status") != "partial":
            existing[alias] = record
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(
                scrub_credentials(json.dumps(list(existing.values()), indent=2), (token,)) + "\n",
                encoding="utf-8",
            )
    return 0 if all(r.get("status") == "downloaded" for r in existing.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
