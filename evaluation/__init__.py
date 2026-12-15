"""Module 7: Comparative Security Arena evaluation metrics and governance infrastructure."""

from __future__ import annotations

from evaluation.metrics import (
    build_rate_metric,
    clopper_pearson_ci,
    compute_experiment_metrics,
    render_metrics_markdown,
    summarize_latencies,
)
from evaluation.models import (
    ExperimentManifest,
    ExperimentMetricsReport,
    LatencySummary,
    RateMetric,
    RecoveryMetricsSummary,
    TrialCategory,
    TrialOutcomeRecord,
)
from evaluation.runner import (
    ControlledExperimentRunner,
    FixtureGovernanceError,
    FixtureLoader,
    LoadedSyntheticFixture,
    ManifestFixtureEntry,
    build_reproducible_manifest,
)

__all__ = [
    "ControlledExperimentRunner",
    "ExperimentManifest",
    "ExperimentMetricsReport",
    "FixtureGovernanceError",
    "FixtureLoader",
    "LatencySummary",
    "LoadedSyntheticFixture",
    "ManifestFixtureEntry",
    "RateMetric",
    "RecoveryMetricsSummary",
    "TrialCategory",
    "TrialOutcomeRecord",
    "build_rate_metric",
    "build_reproducible_manifest",
    "clopper_pearson_ci",
    "compute_experiment_metrics",
    "render_metrics_markdown",
    "summarize_latencies",
]
