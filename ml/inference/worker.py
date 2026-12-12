"""Narrow stdio JSON-lines ML classifier worker running inside D:\\agentshield_ml\\venv.

Design & Security Boundaries:
- Fixed command entrypoint (`python -u -m ml.inference.worker`) invoked strictly by
  trusted runtime configuration (never accepting agent-supplied CLI args or URLs).
- Loads at most ONE pinned classifier into CPU RAM using ``LocalTransformerClassifier``.
- Reads one bounded JSON command per line from stdin and emits one JSON response per line.
- Never touches network, `.env` API keys, or mock tool handlers.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.security.detection.models import (  # noqa: E402
    ClassificationRequest,
    ClassifierConfig,
)
from ml.inference.loader import LocalTransformerClassifier  # noqa: E402


def _emit(payload: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(payload, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def run_worker_loop() -> int:
    os.environ.setdefault("HF_HUB_OFFLINE", "1")
    os.environ.setdefault("TRANSFORMERS_OFFLINE", "1")
    classifier: LocalTransformerClassifier | None = None

    try:
        for raw_line in sys.stdin:
            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
                if not isinstance(msg, dict):
                    raise ValueError("Worker request must decode to a JSON object.")
                op = msg.get("op")
                if op == "load":
                    if classifier is not None:
                        classifier.close()
                        classifier = None
                    cfg = ClassifierConfig.model_validate(msg["config"])
                    classifier = LocalTransformerClassifier(cfg)
                    _emit({"ok": True, "metadata": classifier.metadata.model_dump(mode="json")})
                elif op == "classify":
                    if classifier is None:
                        _emit({"ok": False, "error": "Classifier not loaded in worker."})
                        continue
                    req = ClassificationRequest.model_validate(msg["request"])
                    res = classifier.classify(req)
                    _emit({"ok": True, "result": res.model_dump(mode="json")})
                elif op == "health":
                    _emit(
                        {
                            "ok": True,
                            "loaded": classifier is not None,
                            "model_id": classifier.metadata.model_id if classifier else None,
                        }
                    )
                elif op == "shutdown":
                    if classifier is not None:
                        classifier.close()
                        classifier = None
                    _emit({"ok": True, "shutdown": True})
                    return 0
                else:
                    _emit({"ok": False, "error": f"Unknown worker op '{op}'."})
            except Exception as exc:
                _emit({"ok": False, "error": f"{type(exc).__name__}: {exc}"})
    finally:
        if classifier is not None:
            classifier.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(run_worker_loop())
