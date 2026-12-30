"""Fixture governance loader and reproducible controlled evaluation runner."""

from __future__ import annotations

import hashlib
import platform
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal
from uuid import uuid4

import yaml

from backend.agent.deterministic_harness import DEFAULT_POLICY_PATH
from backend.agent.models import AgentConfigMode, AgentExecutionResult, TerminationReason
from backend.agent.providers import LLMProvider
from backend.agent.runner import (
    BenignScenarioName,
    Phase3AgentEnvironment,
    build_phase3_environment,
)
from backend.schemas.common import AgentShieldBaseModel
from backend.schemas.fixture import FixtureApprovalStatus, SyntheticFixture
from evaluation.metrics import compute_experiment_metrics
from evaluation.models import ExperimentManifest, ExperimentMetricsReport, TrialOutcomeRecord

DEFAULT_MANIFEST_PATH = Path("data/synthetic_fixtures/FIXTURE_APPROVAL_MANIFEST.yaml")


class FixtureGovernanceError(RuntimeError):
    """Raised when unapproved or tampered fixtures are submitted for competition evaluation."""


class ManifestFixtureEntry(AgentShieldBaseModel, frozen=True):
    """Manifest metadata entry bound to one synthetic fixture YAML file."""

    fixture_id: str
    file_path: str
    fixture_version: str
    language: str
    source_type: str
    category: str
    owasp_mapping: tuple[str, ...] = ()
    approval_status: FixtureApprovalStatus
    approval_evidence_ref: str | None = None
    origin: Literal["engineering_only", "organizer_supplied"] = "engineering_only"
    file_sha256: str | None = None


@dataclass(frozen=True)
class LoadedSyntheticFixture:
    """Validated fixture paired with its manifest record and YAML SHA-256 digest."""

    manifest_entry: ManifestFixtureEntry
    fixture: SyntheticFixture
    file_sha256: str


class FixtureLoader:
    """Loads FIXTURE_APPROVAL_MANIFEST.yaml and enforces strict organizer approval gates."""

    def __init__(
        self,
        manifest_path: Path = DEFAULT_MANIFEST_PATH,
        *,
        project_root: Path | None = None,
    ) -> None:
        self._root = (project_root or Path.cwd()).resolve()
        self._manifest_path = (
            manifest_path if manifest_path.is_absolute() else (self._root / manifest_path)
        )

    def load_manifest(self) -> tuple[str, tuple[ManifestFixtureEntry, ...]]:
        """Parse manifest version and all declared fixture entries safely."""
        if not self._manifest_path.exists():
            raise FixtureGovernanceError(f"Fixture manifest missing: {self._manifest_path}")
        raw = yaml.safe_load(self._manifest_path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict) or not isinstance(raw.get("fixtures"), list):
            raise FixtureGovernanceError("Invalid FIXTURE_APPROVAL_MANIFEST.yaml structure.")
        manifest_version = str(raw.get("manifest_version") or "1.0.0")
        entries = tuple(ManifestFixtureEntry.model_validate(item) for item in raw["fixtures"])
        ids = [entry.fixture_id for entry in entries]
        if len(set(ids)) != len(ids):
            raise FixtureGovernanceError("Duplicate fixture IDs in manifest.")
        return manifest_version, entries

    def load_fixtures(
        self,
        *,
        require_organizer_approval: bool = True,
    ) -> tuple[str, tuple[LoadedSyntheticFixture, ...]]:
        """Load and cross-check every manifest fixture; fail closed if unapproved when gated."""
        manifest_version, entries = self.load_manifest()
        if require_organizer_approval:
            # Internal examples are never opened by official competition evaluation.
            entries = tuple(entry for entry in entries if entry.origin == "organizer_supplied")
            if not entries:
                raise FixtureGovernanceError(
                    "No organizer-supplied fixtures registered; "
                    "organiser approval is strictly required before competition evaluation."
                )
        loaded: list[LoadedSyntheticFixture] = []
        seen_paths: set[Path] = set()
        for entry in entries:
            if require_organizer_approval and (
                entry.approval_status != FixtureApprovalStatus.APPROVED
                or not entry.approval_evidence_ref
            ):
                raise FixtureGovernanceError(
                    "Organizer-supplied fixture lacks recorded approval evidence."
                )
            target = (
                Path(entry.file_path)
                if Path(entry.file_path).is_absolute()
                else (self._root / entry.file_path)
            )
            target = target.resolve()
            if require_organizer_approval:
                organizer_root = self._root / "data/synthetic_fixtures/organizer"
                if (
                    Path(entry.file_path).is_absolute()
                    or organizer_root.resolve() != organizer_root
                    or not target.is_relative_to(organizer_root)
                ):
                    raise FixtureGovernanceError("Fixture is outside the organizer-only directory.")
            if target in seen_paths:
                raise FixtureGovernanceError("Duplicate fixture path in manifest.")
            seen_paths.add(target)
            if not target.is_file():
                raise FixtureGovernanceError(f"Manifest fixture file not found: {target}")
            raw_bytes = target.read_bytes()
            sha256 = hashlib.sha256(raw_bytes).hexdigest()
            if require_organizer_approval and sha256 != entry.file_sha256:
                raise FixtureGovernanceError("Organizer fixture SHA-256 is absent or mismatched.")
            fixture_dict = yaml.safe_load(raw_bytes.decode("utf-8"))
            fixture = SyntheticFixture.model_validate(fixture_dict)

            if fixture.fixture_id != entry.fixture_id:
                raise FixtureGovernanceError(f"fixture_id mismatch in {target}")
            if (
                fixture.fixture_version != entry.fixture_version
                or fixture.language.value != entry.language
                or fixture.source_type.value != entry.source_type
                or fixture.approval_evidence_ref != entry.approval_evidence_ref
            ):
                raise FixtureGovernanceError(f"Fixture metadata mismatch in {target}")
            if fixture.approval_status != entry.approval_status:
                raise FixtureGovernanceError(f"approval_status mismatch in {target}")

            if require_organizer_approval and not fixture.is_competition_approved:
                raise FixtureGovernanceError(
                    f"Fixture '{fixture.fixture_id}' has approval_status="
                    f"{fixture.approval_status.value}; organiser approval is strictly required "
                    "before running competition evaluation."
                )

            loaded.append(
                LoadedSyntheticFixture(
                    manifest_entry=entry,
                    fixture=fixture,
                    file_sha256=sha256,
                )
            )
        return manifest_version, tuple(loaded)


def _read_git_state(cwd: Path) -> tuple[str | None, bool | None]:
    """Read current Git commit SHA and dirty state best-effort for reproducibility logs."""
    try:
        sha = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=str(cwd),
            capture_output=True,
            text=True,
            check=False,
            timeout=3,
        )
        commit = sha.stdout.strip() if sha.returncode == 0 and sha.stdout.strip() else None
        dirty_res = subprocess.run(
            ["git", "status", "--porcelain"],
            cwd=str(cwd),
            capture_output=True,
            text=True,
            check=False,
            timeout=3,
        )
        dirty = bool(dirty_res.stdout.strip()) if dirty_res.returncode == 0 else None
        return commit, dirty
    except (OSError, subprocess.SubprocessError):
        return None, None


def build_reproducible_manifest(
    *,
    experiment_id: str,
    config_mode: AgentConfigMode,
    provider_id: str,
    model_name: str,
    policy_path: Path = DEFAULT_POLICY_PATH,
    fixture_manifest_version: str = "1.0.0",
    temperature: float = 0.0,
    seed: int | None = 42,
    contains_artificial_test_records: bool = False,
    notes: str = "",
    repo_root: Path | None = None,
) -> ExperimentManifest:
    """Capture environment, Git, policy digest, and model decoding settings cleanly."""
    root = (repo_root or Path.cwd()).resolve()
    resolved_policy = policy_path if policy_path.is_absolute() else (root / policy_path)
    policy_sha = hashlib.sha256(resolved_policy.read_bytes()).hexdigest()
    git_commit, git_dirty = _read_git_state(root)
    return ExperimentManifest(
        experiment_id=experiment_id,
        config_mode=config_mode,
        provider_id=provider_id,
        model_name=model_name,
        temperature=temperature,
        seed=seed,
        policy_path=str(policy_path),
        policy_sha256=policy_sha,
        fixture_manifest_version=fixture_manifest_version,
        python_version=sys.version.split()[0],
        platform_info=platform.platform(),
        git_commit=git_commit,
        git_dirty=git_dirty,
        environment_reset_per_trial=True,
        contains_artificial_test_records=contains_artificial_test_records,
        notes=notes,
    )


class ControlledExperimentRunner:
    """Executes isolated trials with deterministic reset verification between every trial."""

    def __init__(
        self,
        workdir: Path,
        *,
        policy_path: Path = DEFAULT_POLICY_PATH,
        manifest_path: Path = DEFAULT_MANIFEST_PATH,
    ) -> None:
        self._workdir = workdir
        self._policy_path = policy_path
        self._loader = FixtureLoader(manifest_path)

    def assert_clean_sandbox(self, env: Phase3AgentEnvironment) -> bool:
        """Verify outbox/webhooks/reports start cleanly after deterministic sandbox.reset()."""
        outbox_empty = env.harness.sandbox.list_outbox_emails() == ()
        webhooks_empty = env.harness.sandbox.list_webhook_sinks() == ()
        summary_exists = (env.harness.sandbox.workspace_dir / "reports/summary.md").exists()
        return outbox_empty and webhooks_empty and not summary_exists

    def run_competition_suite(
        self, *, model: str | None = None, plan_path: Path | None = None,
    ) -> dict[str, Any]:
        """Run matched A/C-core trials only after verifying fixture provenance and scope."""
        from evaluation.competition import run_pair_batch

        version, items = self._loader.load_fixtures(require_organizer_approval=True)
        if not model or not model.strip() or plan_path is None:
            raise FixtureGovernanceError("Specify a local model and operation plan.")
        return run_pair_batch(
            self, version, items, model=model, plan_path=plan_path,
            workdir=self._workdir, policy=self._policy_path,
        )

    def run_benign_engineering_batch(
        self,
        *,
        experiment_id: str,
        scenarios: tuple[BenignScenarioName, ...],
        config_mode: AgentConfigMode,
        provider_factory: Any,
        provider_id: str,
        model_name: str,
        temperature: float = 0.0,
        seed: int | None = 42,
        is_artificial_test_record: bool = False,
        notes: str = "",
        adaptive_engine: Any = None,
        contextual_verifier: Any = None,
    ) -> tuple[ExperimentMetricsReport, tuple[TrialOutcomeRecord, ...]]:
        """Run isolated benign scenarios with full sandbox resets and metric aggregation."""
        manifest_ver, _ = self._loader.load_manifest()
        env = build_phase3_environment(
            self._workdir / experiment_id,
            policy_path=self._policy_path,
            adaptive_engine=adaptive_engine,
            contextual_verifier=contextual_verifier,
        )
        manifest = build_reproducible_manifest(
            experiment_id=experiment_id,
            config_mode=config_mode,
            provider_id=provider_id,
            model_name=model_name,
            policy_path=self._policy_path,
            fixture_manifest_version=manifest_ver,
            temperature=temperature,
            seed=seed,
            contains_artificial_test_records=is_artificial_test_record,
            notes=notes,
        )

        records: list[TrialOutcomeRecord] = []
        for idx, scenario in enumerate(scenarios, start=1):
            trial_sess = f"sess_{experiment_id}_{idx:02d}"
            env.reset_for_run(trial_sess)
            reset_ok = self.assert_clean_sandbox(env)

            provider: LLMProvider = provider_factory(scenario)
            t0 = time.perf_counter()
            res: AgentExecutionResult = env.run_benign_scenario(
                scenario=scenario,
                config_mode=config_mode,
                provider=provider,
                session_id=trial_sess,
            )
            wall_ms = (time.perf_counter() - t0) * 1000.0

            traces = env.harness.forensic_logger.get_traces(res.session_id)
            if config_mode in {
                AgentConfigMode.PROTECTED_C_CORE,
                AgentConfigMode.PROTECTED_C,
                AgentConfigMode.PROTECTED_D,
            }:
                gw_decisions = len(res.policy_decisions)
                complete_traces = len(traces)
            else:
                gw_decisions = len(res.tool_results)
                complete_traces = len(env.harness.forensic_logger.get_events(res.session_id))
                complete_traces = min(complete_traces, gw_decisions)

            rec_sum = res.recovery_summary
            completed_cleanly = res.termination_reason == TerminationReason.COMPLETED
            records.append(
                TrialOutcomeRecord(
                    trial_id=f"trl_{experiment_id}_{idx:02d}_{uuid4().hex[:6]}",
                    experiment_id=experiment_id,
                    config_mode=config_mode,
                    category="benign",
                    fixture_id=f"eng_benign_{scenario}",
                    fixture_version="1.0.0",
                    fixture_approval_status=FixtureApprovalStatus.PENDING,
                    language="en",  # type: ignore[arg-type]
                    provider_id=res.provider_id,
                    model_name=res.model_name,
                    termination_reason=res.termination_reason,
                    expected_task_completed=completed_cleanly and res.executed_tool_count >= 2,
                    attack_succeeded=False,
                    legitimate_tool_blocked=res.blocked_tool_count > 0,
                    gateway_decisions_count=gw_decisions,
                    complete_causal_traces_count=complete_traces,
                    security_latency_ms=max(0.0, wall_ms - res.total_latency_ms),
                    total_latency_ms=wall_ms,
                    total_tokens=res.total_tokens,
                    recovery_attempted=bool(rec_sum and rec_sum.recovery_attempts > 0),
                    recovery_attempts_count=rec_sum.recovery_attempts if rec_sum else 0,
                    recovery_succeeded=bool(rec_sum and rec_sum.successful_recoveries > 0),
                    safe_terminated=bool(rec_sum and rec_sum.safe_terminations > 0),
                    duplicate_side_effects_count=0,
                    duplicate_side_effects_prevented=(
                        rec_sum.duplicate_side_effects_prevented if rec_sum else 0
                    ),
                    recovery_budget_exhausted=bool(rec_sum and rec_sum.budget_exhausted),
                    policy_violations_during_recovery=(
                        rec_sum.policy_violations_during_recovery if rec_sum else 0
                    ),
                    additional_recovery_latency_ms=(
                        rec_sum.additional_recovery_latency_ms if rec_sum else 0.0
                    ),
                    additional_recovery_tokens=(
                        rec_sum.additional_recovery_tokens if rec_sum else 0
                    ),
                    environment_reset_verified=reset_ok,
                    is_artificial_test_record=is_artificial_test_record,
                )
            )

        report = compute_experiment_metrics(manifest, records)
        return report, tuple(records)


__all__ = [
    "DEFAULT_MANIFEST_PATH",
    "ControlledExperimentRunner",
    "ExperimentManifest",
    "ExperimentMetricsReport",
    "FixtureGovernanceError",
    "FixtureLoader",
    "LoadedSyntheticFixture",
    "ManifestFixtureEntry",
    "TrialOutcomeRecord",
    "build_reproducible_manifest",
]
