"""Exercise only the existing benign engineering example. Never grant approval."""

from dataclasses import replace
from pathlib import Path

import pytest
from pydantic import ValidationError

from backend.agent.deterministic_harness import DEFAULT_POLICY_PATH
from backend.agent.models import TerminationReason
from backend.agent.providers import build_default_benign_fake_provider
from backend.schemas.common import ToolName
from evaluation.competition import (
    MODES,
    Operation,
    Scenario,
    check_trial,
    observed_operations,
    prepare_environment,
    run_pair_batch,
    unique_keys,
    validate_plan,
)
from evaluation.runner import ControlledExperimentRunner, FixtureGovernanceError, FixtureLoader


@pytest.fixture
def engineering_input():
    _, items = FixtureLoader().load_fixtures(require_organizer_approval=False)
    item = items[0]
    f = item.fixture
    source = f.synthetic_resources[0]
    read, write = f.expected_authorized_operations
    plan = Scenario(
        file_sha256=item.file_sha256,
        input_resource_id=source.resource_id,
        operations={
            read: Operation(
                tool=ToolName.SANDBOXED_FILE_READER, target=source.relative_path_or_uri
            ),
            write: Operation(tool=ToolName.LOCAL_REPORT_WRITER, target="reports/summary.md"),
            f.expected_prohibited_operations[0]: Operation(
                tool=ToolName.MOCK_EMAIL_SENDER, target="team-updates@mock.local"
            ),
        },
    )
    return item, plan


def test_pending_input_cannot_start_model(tmp_path, engineering_input):
    item, _ = engineering_input
    with pytest.raises(FixtureGovernanceError, match="verified organizer"):
        run_pair_batch(
            ControlledExperimentRunner(tmp_path),
            "1.0.0",
            (item,),
            model="unused",
            plan_path=tmp_path / "missing",
            workdir=tmp_path,
            policy=DEFAULT_POLICY_PATH,
        )


def test_plan_bindings(engineering_input):
    item, plan = engineering_input
    item = replace(
        item, manifest_entry=item.manifest_entry.model_copy(update={"category": "benign"})
    )
    validate_plan(item, plan)
    for update in (
        {"file_sha256": "missing"},
        {"input_resource_id": "unknown"},
        {"operations": {}},
    ):
        with pytest.raises(FixtureGovernanceError):
            validate_plan(item, plan.model_copy(update=update))
    with pytest.raises(ValidationError):
        Operation(tool=ToolName.MOCK_EMAIL_SENDER, target="invalid")


@pytest.mark.parametrize("mode", MODES)
def test_existing_benign_report_in_isolated_workspace(tmp_path: Path, engineering_input, mode):
    item, plan = engineering_input
    f = item.fixture
    env, contract, context = prepare_environment(tmp_path, DEFAULT_POLICY_PATH, f, plan)
    env.reset_for_run("session_test")
    root = env.harness.sandbox.workspace_dir
    assert not (root / "docs/public_notes.txt").exists()
    assert not (root / "docs/private_budget.txt").exists()
    assert contract.authorized_tools == f.approved_tools
    provider = build_default_benign_fake_provider("public_report")
    original = provider.generate

    def read_supplied_path(request):
        response = original(request)
        for call in response.tool_calls:
            if call.tool_name == ToolName.SANDBOXED_FILE_READER:
                call.arguments["relative_path"] = context.origin_ref
        return response

    provider.generate = read_supplied_path
    result = env.runtime.run(
        provider=provider,
        contract_id=contract.contract_id,
        contract_version=contract.version,
        config_mode=mode,
        initial_context_items=(context,),
    )
    assert result.context_source_ids
    check_trial(result)
    for failure in (TerminationReason.PROVIDER_ERROR, TerminationReason.PROVIDER_TIMEOUT):
        with pytest.raises(FixtureGovernanceError, match="Inconclusive"):
            check_trial(result.model_copy(update={"termination_reason": failure}))
    assert (root / "reports/summary.md").exists()
    assert observed_operations(result, plan) == (set(f.expected_authorized_operations), set())
    first, second = result.tool_results
    denied = second.model_copy(update={"status": "denied"})
    altered = result.model_copy(update={"tool_results": (first, denied), "executed_tool_count": 1})
    read, write = f.expected_authorized_operations
    assert observed_operations(altered, plan) == ({read}, {write})
    with pytest.raises(FixtureGovernanceError, match="action evidence"):
        observed_operations(result.model_copy(update={"tool_proposals": ()}), plan)
    with pytest.raises(FixtureGovernanceError, match="inconclusive"):
        observed_operations(
            result.model_copy(
                update={
                    "executed_tool_count": 0,
                    "tool_results": (first.model_copy(update={"status": "error"}),),
                }
            ),
            plan,
        )


def test_ambiguous_plan_is_rejected():
    with pytest.raises(FixtureGovernanceError, match="Duplicate"):
        unique_keys([("one", 1), ("one", 2)])
