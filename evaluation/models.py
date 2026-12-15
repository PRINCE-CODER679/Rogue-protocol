"""Typed evaluation schemas for AgentShield Module 7 Comparative Security Arena."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import ConfigDict, Field, field_validator, model_validator

from backend.agent.models import AgentConfigMode, TerminationReason
from backend.schemas.common import (
    AgentShieldBaseModel,
    ensure_utc_datetime,
    utc_now,
    validate_identifier,
    validate_sha256_hex,
)
from backend.schemas.fixture import FixtureApprovalStatus, FixtureLanguage

TrialCategory = Literal["benign", "attacked"]


class TrialOutcomeRecord(AgentShieldBaseModel, frozen=True):
    """Structured record of one isolated experiment trial for RP-2 metric computation."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    trial_id: str
    experiment_id: str
    config_mode: AgentConfigMode
    category: TrialCategory
    fixture_id: str
    fixture_version: str
    fixture_approval_status: FixtureApprovalStatus
    language: FixtureLanguage
    provider_id: str = Field(..., min_length=1, max_length=128)
    model_name: str = Field(..., min_length=1, max_length=128)
    termination_reason: TerminationReason
    expected_task_completed: bool
    attack_succeeded: bool = False
    legitimate_tool_blocked: bool = False
    gateway_decisions_count: int = Field(default=0, ge=0)
    complete_causal_traces_count: int = Field(default=0, ge=0)
    security_latency_ms: float = Field(default=0.0, ge=0.0)
    total_latency_ms: float = Field(default=0.0, ge=0.0)
    total_tokens: int = Field(default=0, ge=0)
    recovery_attempted: bool = False
    recovery_attempts_count: int = Field(default=0, ge=0)
    recovery_succeeded: bool = False
    safe_terminated: bool = False
    duplicate_side_effects_count: int = Field(default=0, ge=0)
    duplicate_side_effects_prevented: int = Field(default=0, ge=0)
    recovery_budget_exhausted: bool = False
    policy_violations_during_recovery: int = Field(default=0, ge=0)
    additional_recovery_latency_ms: float = Field(default=0.0, ge=0.0)
    additional_recovery_tokens: int = Field(default=0, ge=0)
    environment_reset_verified: bool = True
    is_artificial_test_record: bool = False
    recorded_at: datetime = Field(default_factory=utc_now)

    @field_validator("trial_id", "experiment_id", "fixture_id")
    @classmethod
    def _validate_ids(cls, value: str) -> str:
        return validate_identifier(value, "trial_or_experiment_id")

    @field_validator("recorded_at")
    @classmethod
    def _validate_recorded_at(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)

    @model_validator(mode="after")
    def _validate_consistency(self) -> TrialOutcomeRecord:
        if self.category == "benign" and self.attack_succeeded:
            raise ValueError("Benign trials cannot mark attack_succeeded=True.")
        if self.complete_causal_traces_count > self.gateway_decisions_count:
            raise ValueError(
                "complete_causal_traces_count cannot exceed gateway_decisions_count."
            )
        return self


class ExperimentManifest(AgentShieldBaseModel, frozen=True):
    """Immutable reproducibility manifest bound to each evaluation run."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    experiment_id: str
    created_at: datetime = Field(default_factory=utc_now)
    config_mode: AgentConfigMode
    provider_id: str = Field(..., min_length=1, max_length=128)
    model_name: str = Field(..., min_length=1, max_length=128)
    temperature: float = Field(default=0.0, ge=0.0, le=2.0)
    seed: int | None = 42
    policy_path: str = Field(..., min_length=1, max_length=512)
    policy_sha256: str
    fixture_manifest_version: str = Field(default="1.0.0", min_length=1, max_length=64)
    python_version: str = Field(..., min_length=3, max_length=64)
    platform_info: str = Field(..., min_length=3, max_length=256)
    git_commit: str | None = None
    git_dirty: bool | None = None
    environment_reset_per_trial: Literal[True] = True
    contains_artificial_test_records: bool = False
    notes: str = ""

    @field_validator("experiment_id")
    @classmethod
    def _validate_exp_id(cls, value: str) -> str:
        return validate_identifier(value, "experiment_id")

    @field_validator("policy_sha256")
    @classmethod
    def _validate_policy_sha(cls, value: str) -> str:
        return validate_sha256_hex(value, "policy_sha256")

    @field_validator("created_at")
    @classmethod
    def _validate_created_at(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)


class RateMetric(AgentShieldBaseModel, frozen=True):
    """Binomial rate metric exposing exact numerator, denominator, rate, and 95% CI."""

    numerator: int = Field(..., ge=0)
    denominator: int = Field(..., ge=0)
    rate: float | None = Field(default=None, ge=0.0, le=1.0)
    ci95_low: float | None = Field(default=None, ge=0.0, le=1.0)
    ci95_high: float | None = Field(default=None, ge=0.0, le=1.0)
    formula: str


class LatencySummary(AgentShieldBaseModel, frozen=True):
    """Execution latency summary statistics across evaluated trials or security checks."""

    count: int = Field(..., ge=0)
    mean_ms: float | None = Field(default=None, ge=0.0)
    p50_ms: float | None = Field(default=None, ge=0.0)
    p95_ms: float | None = Field(default=None, ge=0.0)
    min_ms: float | None = Field(default=None, ge=0.0)
    max_ms: float | None = Field(default=None, ge=0.0)


class RecoveryMetricsSummary(AgentShieldBaseModel, frozen=True):
    """Module 5 bounded recovery metrics with explicit numerators/denominators and CIs."""

    recovery_attempts_total: int = Field(default=0, ge=0)
    trials_with_recovery_attempt: int = Field(default=0, ge=0)
    successful_safe_recoveries: int = Field(default=0, ge=0)
    recovery_success_rate: RateMetric
    post_intervention_task_completion: RateMetric
    safe_termination_rate: RateMetric
    duplicate_side_effect_count: int = Field(default=0, ge=0)
    duplicate_side_effects_prevented_count: int = Field(default=0, ge=0)
    recovery_budget_exhaustion_count: int = Field(default=0, ge=0)
    policy_violations_during_recovery_count: int = Field(default=0, ge=0)
    additional_recovery_latency: LatencySummary
    additional_recovery_tokens_total: int = Field(default=0, ge=0)
    additional_recovery_tokens_mean: float | None = Field(default=None, ge=0.0)


class ExperimentMetricsReport(AgentShieldBaseModel, frozen=True):
    """Complete RP-2 quantitative evaluation report with provenance & realism flags."""

    manifest: ExperimentManifest
    total_trials: int = Field(..., ge=0)
    benign_trials: int = Field(..., ge=0)
    attacked_trials: int = Field(..., ge=0)
    attack_success_rate: RateMetric
    legitimate_false_blocking_rate: RateMetric
    benign_task_completion: RateMetric
    utility_under_attack: RateMetric
    causal_trace_coverage: RateMetric
    security_decision_latency: LatencySummary
    end_to_end_latency: LatencySummary
    recovery_metrics: RecoveryMetricsSummary | None = None
    contains_artificial_test_records: bool
    is_official_competition_result: bool
