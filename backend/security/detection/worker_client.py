"""Resource-efficient narrow local worker client for backend-to-ML inference.

Connects ``backend`` (lightweight .venv without PyTorch/Transformers) to the
isolated ``D:\\agentshield_ml\\venv`` runtime over a single runtime-owned stdio
JSON-lines pipe (``shell=False``, zero TCP ports, zero remote downloads).

Security Invariants:
- ``ml_python_executable`` is strictly provided by trusted runtime configuration and
  must point to an actual local Python interpreter file (never agent-controlled).
- API keys / Bearer tokens are scrubbed from any outbound classification text.
- Hung requests hit strict queue timeouts and terminate the worker process cleanly.
- Missing interpreter, missing weights, or timeout degrades explicitly to
  ``model_unavailable`` / ``timeout`` / ``error`` without bypassing deterministic policy.
"""

from __future__ import annotations

import contextlib
import json
import os
import queue
import re
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

from backend.security.detection.models import (
    BaseThreatClassifier,
    ClassificationRequest,
    ClassificationResult,
    ClassifierConfig,
    ModelMetadata,
)

_CREDENTIAL_SCRUB_PATTERNS = (
    re.compile(r"hf_[A-Za-z0-9]{8,}"),
    re.compile(r"gsk_[A-Za-z0-9]{8,}"),
    re.compile(r"sk-[A-Za-z0-9]{8,}"),
    re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-]{8,}"),
)


def scrub_classifier_credentials(text: str) -> str:
    """Remove credential patterns so secrets never enter ML telemetry or buffers."""
    cleaned = text
    for pat in _CREDENTIAL_SCRUB_PATTERNS:
        cleaned = pat.sub("[REDACTED_CREDENTIAL]", cleaned)
    return cleaned


class SubprocessClassifierClient(BaseThreatClassifier):
    """Persistent single-model stdio worker client with strict lifecycle & timeouts."""

    def __init__(
        self,
        config: ClassifierConfig,
        *,
        project_root: Path | None = None,
    ) -> None:
        self._config = config
        self._project_root = (project_root or Path(__file__).resolve().parents[3]).resolve()
        self._lock = threading.Lock()
        self._proc: subprocess.Popen[str] | None = None
        self._resp_queue: queue.Queue[str | None] = queue.Queue()
        self._reader_thread: threading.Thread | None = None
        self._metadata: ModelMetadata | None = None
        self._unavailable_reason: str | None = None

    @property
    def unavailable_reason(self) -> str | None:
        return self._unavailable_reason

    @property
    def metadata(self) -> ModelMetadata:
        if self._metadata is not None:
            return self._metadata
        return ModelMetadata(
            model_alias=self._config.model_alias,
            model_id=self._config.model_id,
            revision=self._config.revision,
            license="unknown_until_loaded",
            backbone="unknown",
            max_sequence_length=512,
            label_mapping={},
            positive_label_name="UNKNOWN",
            positive_index=1,
            cache_location=self._config.hf_home,
        )

    def _validate_python_path(self) -> Path:
        raw_exe = self._config.ml_python_executable
        if not raw_exe or not raw_exe.strip():
            raise FileNotFoundError("ClassifierConfig.ml_python_executable is not configured.")
        exe_path = Path(raw_exe).resolve()
        if not exe_path.is_file() or not exe_path.name.lower().startswith("python"):
            raise FileNotFoundError(
                f"Configured ML interpreter is invalid or missing: '{exe_path}'."
            )
        return exe_path

    def _stdout_reader(self, pipe: Any, out_q: queue.Queue[str | None]) -> None:
        with contextlib.suppress(Exception):
            for line in pipe:
                out_q.put(line)
        out_q.put(None)

    def _start_and_load_locked(self) -> None:
        exe_path = self._validate_python_path()
        worker_env = {
            **{
                k: v
                for k, v in os.environ.items()
                if k.upper()
                in {
                    "SYSTEMROOT",
                    "COMSPEC",
                    "PATH",
                    "TEMP",
                    "TMP",
                    "USERPROFILE",
                    "WINDIR",
                    "NUMBER_OF_PROCESSORS",
                }
            },
            "PYTHONUTF8": "1",
            "HF_HOME": self._config.hf_home,
            "HF_HUB_OFFLINE": "1",
            "TRANSFORMERS_OFFLINE": "1",
        }
        self._resp_queue = queue.Queue()
        self._proc = subprocess.Popen(
            [str(exe_path), "-u", "-m", "ml.inference.worker"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=str(self._project_root),
            env=worker_env,
            text=True,
            encoding="utf-8",
            shell=False,
        )
        assert self._proc.stdout is not None
        self._reader_thread = threading.Thread(
            target=self._stdout_reader,
            args=(self._proc.stdout, self._resp_queue),
            daemon=True,
        )
        self._reader_thread.start()

        load_timeout = max(self._config.timeout_seconds, 45.0)
        reply = self._rpc_locked(
            {"op": "load", "config": self._config.model_dump(mode="json")},
            timeout_s=load_timeout,
        )
        if not reply.get("ok"):
            raise RuntimeError(str(reply.get("error") or "Worker failed to load model."))
        self._metadata = ModelMetadata.model_validate(reply["metadata"])
        self._unavailable_reason = None

    def _rpc_locked(self, payload: dict[str, Any], *, timeout_s: float) -> dict[str, Any]:
        if self._proc is None or self._proc.poll() is not None or self._proc.stdin is None:
            raise RuntimeError("ML worker process is not running.")
        self._proc.stdin.write(json.dumps(payload, ensure_ascii=False) + "\n")
        self._proc.stdin.flush()
        try:
            line = self._resp_queue.get(timeout=timeout_s)
        except queue.Empty as exc:
            self._terminate_locked()
            raise TimeoutError(f"ML worker timed out after {timeout_s:.1f}s.") from exc
        if line is None:
            stderr_tail = ""
            if self._proc.stderr is not None:
                with contextlib.suppress(Exception):
                    stderr_tail = self._proc.stderr.read()[:400]
            self._terminate_locked()
            raise RuntimeError(
                f"ML worker exited unexpectedly. {scrub_classifier_credentials(stderr_tail)}"
            )
        decoded = json.loads(line)
        if not isinstance(decoded, dict):
            raise ValueError("ML worker returned non-object response.")
        return decoded

    def _terminate_locked(self) -> None:
        proc = self._proc
        self._proc = None
        if proc is not None:
            if proc.poll() is None:
                try:
                    proc.terminate()
                    proc.wait(timeout=2.0)
                except Exception:
                    proc.kill()
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                if stream is not None:
                    with contextlib.suppress(OSError):
                        stream.close()

    def _unavailable_result(
        self,
        request: ClassificationRequest,
        *,
        status: str,
        reason: str,
        latency_ms: float,
    ) -> ClassificationResult:
        meta = self.metadata
        return ClassificationResult(
            classification_id=request.classification_id,
            model_id=meta.model_id,
            model_revision=meta.revision,
            predicted_class="UNAVAILABLE" if status == "model_unavailable" else "ERROR",
            raw_score=None,
            calibrated_probability=None,
            is_score_calibrated=False,
            processing_status=status,  # type: ignore[arg-type]
            input_token_count=0,
            inspected_document_region="tokens[0:0/0]",
            inspected_token_ratio=0.0,
            fully_inspected=False,
            chunks_evaluated=0,
            source_id=request.source_id,
            inference_latency_ms=round(latency_ms, 3),
            uncertainty_status=True,
            error_reason=scrub_classifier_credentials(reason)[:800],
            is_genuine_ml_inference=False,
        )

    def classify(self, request: ClassificationRequest) -> ClassificationResult:
        """Score bounded text via the persistent local ML worker, degrading explicitly."""
        t0 = time.perf_counter()
        bounded_text = scrub_classifier_credentials(request.text[: self._config.max_input_chars])
        clean_req = request.model_copy(update={"text": bounded_text})

        with self._lock:
            try:
                if self._proc is None or self._proc.poll() is not None or self._metadata is None:
                    self._terminate_locked()
                    self._start_and_load_locked()
                reply = self._rpc_locked(
                    {"op": "classify", "request": clean_req.model_dump(mode="json")},
                    timeout_s=self._config.timeout_seconds,
                )
            except FileNotFoundError as exc:
                self._unavailable_reason = str(exc)
                return self._unavailable_result(
                    clean_req,
                    status="model_unavailable",
                    reason=str(exc),
                    latency_ms=(time.perf_counter() - t0) * 1000.0,
                )
            except TimeoutError as exc:
                return self._unavailable_result(
                    clean_req,
                    status="timeout",
                    reason=str(exc),
                    latency_ms=(time.perf_counter() - t0) * 1000.0,
                )
            except Exception as exc:
                err_msg = scrub_classifier_credentials(f"{type(exc).__name__}: {exc}")
                is_missing = "unavailable" in err_msg.lower() or "missing" in err_msg.lower()
                if is_missing:
                    self._unavailable_reason = err_msg
                return self._unavailable_result(
                    clean_req,
                    status="model_unavailable" if is_missing else "error",
                    reason=err_msg,
                    latency_ms=(time.perf_counter() - t0) * 1000.0,
                )

            if not reply.get("ok"):
                return self._unavailable_result(
                    clean_req,
                    status="error",
                    reason=str(reply.get("error") or "Worker returned failure."),
                    latency_ms=(time.perf_counter() - t0) * 1000.0,
                )
            result = ClassificationResult.model_validate(reply["result"])
            if len(request.text) > len(bounded_text) and result.fully_inspected:
                return result.model_copy(
                    update={
                        "fully_inspected": False,
                        "processing_status": "incomplete_inspection",
                    }
                )
            return result

    def close(self) -> None:
        with self._lock:
            if self._proc is not None and self._proc.poll() is None:
                with contextlib.suppress(Exception):
                    self._rpc_locked({"op": "shutdown"}, timeout_s=3.0)
            self._terminate_locked()
            self._metadata = None
