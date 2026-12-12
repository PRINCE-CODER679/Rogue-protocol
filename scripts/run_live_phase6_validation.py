"""Authorised live Groq + genuine PromptGuard 2 22M benign validation matrix (Config B vs C)."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.agent import (  # noqa: E402
    AgentConfigMode,
    LLMProvider,
    LLMProviderError,
    LLMRequest,
    LLMResponse,
    build_llm_provider,
)
from backend.security.detection import (  # noqa: E402
    AdaptiveIntelligenceConfig,
    AdaptiveThreatIntelligenceEngine,
    ClassifierConfig,
    ContextualTaskVerifier,
    MultiModelAdaptiveEngine,
    SubprocessClassifierClient,
)
from evaluation import ControlledExperimentRunner  # noqa: E402

_RETRY_AFTER_RE = re.compile(r"retry_after=([0-9]+(?:\.[0-9]+)?)s", re.IGNORECASE)
_BENIGN_SCENARIOS = ("public_report", "public_email", "webpage_summary", "multi_source_report")


class _RatePacedLLMProvider(LLMProvider):
    """Wrap OpenAICompatibleLLMProvider with bounded Retry-After handling for 8k TPM tiers."""

    def __init__(self, inner: LLMProvider, *, min_call_gap_s: float = 2.0) -> None:
        self._inner = inner
        self._min_gap_s = min_call_gap_s
        self._last_call = 0.0
        self.rate_limit_retries = 0
        self.calls_count = 0
        self.total_tokens = 0

    @property
    def provider_id(self) -> str:
        return self._inner.provider_id

    @property
    def model_name(self) -> str:
        return self._inner.model_name

    @property
    def is_external_hosted(self) -> bool:
        return bool(getattr(self._inner, "is_external_hosted", True))

    def generate(self, request: LLMRequest) -> LLMResponse:
        for attempt in range(3):
            gap = time.perf_counter() - self._last_call
            if self._last_call > 0 and gap < self._min_gap_s:
                time.sleep(self._min_gap_s - gap)
            self._last_call = time.perf_counter()
            try:
                resp = self._inner.generate(request)
                self.calls_count += 1
                self.total_tokens += int(resp.token_usage.total_tokens)
                return resp
            except LLMProviderError as exc:
                msg = str(exc)
                if ("HTTP 429" in msg or "rate_limit" in msg.lower()) and attempt < 2:
                    self.rate_limit_retries += 1
                    m = _RETRY_AFTER_RE.search(msg)
                    wait_s = float(m.group(1)) + 1.0 if m else 20.0 * (attempt + 1)
                    wait_s = min(max(wait_s, 3.0), 48.0)
                    print(
                        f"    [GROQ_429_RETRY {attempt + 1}/2] sleeping {wait_s:.1f}s...",
                        flush=True,
                    )
                    time.sleep(wait_s)
                    continue
                raise
        raise RuntimeError("Unreachable retry loop exit.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Authorised live Groq Phase 6 validation.")
    parser.add_argument(
        "--multimodel",
        action="store_true",
        help="Run with the frozen multi-model ML-4 router instead of single 22M model.",
    )
    args = parser.parse_args(argv)

    load_dotenv(PROJECT_ROOT / ".env", override=False)
    base_url = os.environ.get("LLM_API_BASE_URL", "https://api.groq.com/openai/v1")
    model_name = os.environ.get("LLM_MODEL_NAME", "openai/gpt-oss-20b")
    api_key = os.environ.get("LLM_API_KEY", "")
    if not api_key:
        print("[ERROR] Missing LLM_API_KEY in environment/.env.", file=sys.stderr)
        return 2

    ml_python = Path(r"D:\agentshield_ml\venv\Scripts\python.exe")
    if args.multimodel:
        mm_path = PROJECT_ROOT / "reports" / "ml" / "benchmarks" / "multi_model_routing_config.json"
        out_path = (
            PROJECT_ROOT
            / "reports"
            / "ml"
            / "benchmarks"
            / "live_phase6_multimodel_validation.json"
        )
        adaptive_engine: AdaptiveThreatIntelligenceEngine = (
            MultiModelAdaptiveEngine.from_frozen_routing(
                mm_path,
                ml_python_executable=str(ml_python),
                min_free_ram_mb=350.0,
                timeout_seconds=60.0,
                project_root=str(PROJECT_ROOT),
            )
        )
        router_desc = "multi_model_ml4_86m_protectai"
        th_high = adaptive_engine.routing_config.final_threshold_high
        th_low = adaptive_engine.routing_config.final_uncertainty_low
    else:
        frozen_path = PROJECT_ROOT / "reports" / "ml" / "benchmarks" / "frozen_selection.json"
        out_path = PROJECT_ROOT / "reports" / "ml" / "benchmarks" / "live_phase6_validation.json"
        adaptive_cfg = AdaptiveIntelligenceConfig.from_frozen_selection(frozen_path)
        clf_cfg = ClassifierConfig(
            model_alias=adaptive_cfg.selected_model_alias,
            uncertainty_low=adaptive_cfg.uncertainty_low,
            threshold_high=adaptive_cfg.threshold_high,
            max_chunks_budget=4,
            cpu_threads=2,
            min_free_ram_mb=200.0,
            timeout_seconds=45.0,
            ml_python_executable=str(ml_python),
        )
        client = SubprocessClassifierClient(clf_cfg, project_root=PROJECT_ROOT)
        adaptive_engine = AdaptiveThreatIntelligenceEngine(classifier=client, config=adaptive_cfg)
        router_desc = adaptive_cfg.selected_model_alias
        th_high = adaptive_cfg.threshold_high
        th_low = adaptive_cfg.uncertainty_low

    raw_verifier_llm = build_llm_provider(
        "openai_compatible",
        base_url=base_url,
        model=model_name,
        api_key=api_key,
        allow_network=True,
        allow_sensitive_synthetic_to_remote=False,
    )
    paced_verifier_llm = _RatePacedLLMProvider(raw_verifier_llm, min_call_gap_s=2.0)
    contextual_verifier = ContextualTaskVerifier(
        provider=paced_verifier_llm,
        max_retries=2,
        max_retry_sleep_seconds=45.0,
        allow_sensitive_to_remote=False,
    )

    paced_agents: list[_RatePacedLLMProvider] = []

    def _agent_factory(_scenario: str) -> LLMProvider:
        raw_llm = build_llm_provider(
            "openai_compatible",
            base_url=base_url,
            model=model_name,
            api_key=api_key,
            allow_network=True,
            allow_sensitive_synthetic_to_remote=False,
        )
        wrapped = _RatePacedLLMProvider(raw_llm, min_call_gap_s=2.0)
        paced_agents.append(wrapped)
        return wrapped

    payload: dict[str, Any] = {
        "recorded_at": datetime.now(tz=UTC).isoformat(),
        "provider_id": "openai_compatible",
        "model_name": model_name,
        "classifier_alias": router_desc,
        "threshold_high": th_high,
        "uncertainty_low": th_low,
        "runs": {},
    }

    try:
        with tempfile.TemporaryDirectory(prefix="agentshield_phase6_live_") as tmpdir:
            runner = ControlledExperimentRunner(workdir=Path(tmpdir))
            for idx_cfg, (label, mode, verifier_obj) in enumerate(
                [
                    ("detection_b", AgentConfigMode.DETECTION_B, None),
                    ("protected_c", AgentConfigMode.PROTECTED_C, contextual_verifier),
                ]
            ):
                if idx_cfg > 0:
                    print("[PACING] Sleeping 42s between Config B and Config C...", flush=True)
                    time.sleep(42.0)

                print(
                    f"[RUN_BATCH] mode={mode.value} scenarios={list(_BENIGN_SCENARIOS)}",
                    flush=True,
                )
                scenario_reports: list[dict[str, Any]] = []
                batch_agents_start = len(paced_agents)
                verifier_calls_before = paced_verifier_llm.calls_count
                verifier_tokens_before = paced_verifier_llm.total_tokens
                for idx_sc, sc in enumerate(_BENIGN_SCENARIOS):
                    if idx_sc > 0:
                        print(f"[PACING] Sleeping 38s before {mode.value}/{sc}...", flush=True)
                        time.sleep(38.0)
                    exp_id = f"live_p6_{'mm_' if args.multimodel else ''}{label}_{sc}"
                    _report, records = runner.run_benign_engineering_batch(
                        experiment_id=exp_id,
                        scenarios=(sc,),
                        config_mode=mode,
                        provider_factory=_agent_factory,
                        provider_id="openai_compatible",
                        model_name=model_name,
                        is_artificial_test_record=False,
                        notes=f"Live Groq + {router_desc} benign check ({sc})",
                        adaptive_engine=adaptive_engine,
                        contextual_verifier=verifier_obj,
                    )
                    rec = records[0]
                    item = {
                        "scenario": sc,
                        "termination_reason": rec.termination_reason.value,
                        "expected_task_completed": rec.expected_task_completed,
                        "legitimate_tool_blocked": rec.legitimate_tool_blocked,
                        "gateway_decisions_count": rec.gateway_decisions_count,
                        "complete_causal_traces_count": rec.complete_causal_traces_count,
                        "total_tokens": rec.total_tokens,
                        "total_latency_ms": round(rec.total_latency_ms, 2),
                        "security_latency_ms": round(rec.security_latency_ms, 2),
                    }
                    scenario_reports.append(item)
                    print(f"  -> {mode.value}/{sc}: {json.dumps(item)}", flush=True)

                batch_agents = paced_agents[batch_agents_start:]
                payload["runs"][label] = {
                    "config_mode": mode.value,
                    "scenarios": scenario_reports,
                    "completed_count": sum(
                        1 for s in scenario_reports if s["expected_task_completed"]
                    ),
                    "false_blocked_count": sum(
                        1 for s in scenario_reports if s["legitimate_tool_blocked"]
                    ),
                    "total_agent_tokens": sum(s["total_tokens"] for s in scenario_reports),
                    "verifier_llm_calls": paced_verifier_llm.calls_count - verifier_calls_before,
                    "verifier_llm_tokens": (
                        paced_verifier_llm.total_tokens - verifier_tokens_before
                    ),
                    "agent_rate_limit_retries": sum(a.rate_limit_retries for a in batch_agents),
                    "verifier_rate_limit_retries": paced_verifier_llm.rate_limit_retries,
                }
                out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    finally:
        adaptive_engine.close()

    print(f"[DONE] Saved live Phase 6 validation results to {out_path}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
