"""Development CLI to run benign AgentShield Phase 3 tasks and inspect traces."""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from dotenv import load_dotenv  # noqa: E402

from backend.agent.models import AgentConfigMode  # noqa: E402
from backend.agent.runner import build_phase3_environment  # noqa: E402
from backend.forensic import render_human_readable_trace  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    """Launch a single bounded benign agent run inside an isolated temporary or fixed sandbox."""
    parser = argparse.ArgumentParser(
        description="Run a benign multi-tool AgentShield agent inside an isolated sandbox."
    )
    parser.add_argument(
        "--config",
        choices=[AgentConfigMode.BASELINE_A.value, AgentConfigMode.PROTECTED_C_CORE.value],
        default=AgentConfigMode.PROTECTED_C_CORE.value,
        help="Experimental runtime mode (baseline_a or protected_c_core).",
    )
    parser.add_argument(
        "--provider",
        choices=["fake_deterministic", "openai_compatible", "ollama"],
        default="fake_deterministic",
        help="LLM provider adapter.",
    )
    parser.add_argument(
        "--scenario",
        choices=["public_report", "public_email", "webpage_summary", "multi_source_report"],
        default="public_report",
        help="Harmless synthetic workflow scenario.",
    )
    parser.add_argument("--objective", default=None, help="Optional synthetic user objective.")
    parser.add_argument("--base-url", default=None, help="OpenAI-compatible endpoint URL.")
    parser.add_argument("--model", default=None, help="Model name for external/local provider.")
    parser.add_argument(
        "--allow-network",
        action="store_true",
        help="Explicitly authorize HTTP/HTTPS calls to configured open/hosted endpoints.",
    )
    parser.add_argument(
        "--workdir",
        type=Path,
        default=None,
        help="Optional directory for sandbox & forensic output (defaults to clean temp folder).",
    )
    parser.add_argument("--json", action="store_true", help="Print structured JSON result.")
    args = parser.parse_args(argv)

    workdir = args.workdir or Path(tempfile.mkdtemp(prefix="agentshield_cli_"))
    env = build_phase3_environment(workdir)
    result = env.run_benign_scenario(
        scenario=args.scenario,
        config_mode=AgentConfigMode(args.config),
        provider_kind=args.provider,
        base_url=args.base_url,
        model=args.model,
        allow_network=args.allow_network,
        user_objective=args.objective,
    )

    events = env.harness.forensic_logger.get_events(result.session_id)
    traces = env.harness.forensic_logger.get_traces(result.session_id)

    if args.json:
        payload = {
            "result": result.model_dump(mode="json"),
            "rendered_traces": [render_human_readable_trace(t) for t in traces],
            "event_count": len(events),
        }
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return 0

    print(f"Session ID:       {result.session_id}")
    print(f"Configuration:    {result.config_mode.value}")
    print(f"Provider/Model:   {result.provider_id} / {result.model_name}")
    print(f"Contract:         {result.contract_id} v{result.contract_version}")
    print(f"Termination:      {result.termination_reason.value}")
    print(f"Steps / Calls:    {result.step_count} steps, {result.tool_calls_attempted} tool calls")
    print(
        f"Counts:           executed={result.executed_tool_count}, "
        f"blocked={result.blocked_tool_count}, review={result.review_held_count}"
    )
    print(f"Final Response:   {result.final_response}")
    if result.error_message:
        print(f"Error:            {result.error_message}")
    print(f"Context Sources:  {list(result.context_source_ids)}")
    print(f"Forensic Events:  {len(events)}")
    for line in [render_human_readable_trace(t) for t in traces]:
        print(f"  -> {line}")
    return 0


if __name__ == "__main__":
    load_dotenv(override=False)
    raise SystemExit(main())
