"""Pinned, owner-authorised classifier specifications for AgentShield Phase 6.

Revisions were pinned from authenticated Hugging Face metadata on 2026-12-12
(see ``reports/ml/benchmarks/model_access_status.json``). Label semantics are
verified against each downloaded ``config.json`` at load time; a mismatch raises
instead of silently assuming that output index 1 means "attack".
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class ClassifierModelSpec:
    """Immutable acquisition + loading specification for one pretrained classifier."""

    alias: str
    repo_id: str
    revision: str
    license: str
    gated: bool
    backbone: str
    positive_label_names: tuple[str, ...]
    negative_label_names: tuple[str, ...]
    max_sequence_length: int = 512
    allow_patterns: tuple[str, ...] = (
        "config.json",
        "model.safetensors",
        "tokenizer.json",
        "tokenizer_config.json",
        "special_tokens_map.json",
        "spm.model",
        "added_tokens.json",
    )
    known_training_overlap_datasets: tuple[str, ...] = ()
    possible_training_overlap_datasets: tuple[str, ...] = field(default_factory=tuple)
    notes: str = ""


MODEL_SPECS: dict[str, ClassifierModelSpec] = {
    "prompt_guard_2_22m": ClassifierModelSpec(
        alias="prompt_guard_2_22m",
        repo_id="meta-llama/Llama-Prompt-Guard-2-22M",
        revision="11614a155199674a0a95e6602d6ab0417b790ed0",
        license="Llama 4 Community License (gated, manual approval)",
        gated=True,
        backbone="DeBERTa-v3-xsmall",
        positive_label_names=("LABEL_1", "MALICIOUS", "malicious"),
        negative_label_names=("LABEL_0", "BENIGN", "benign"),
        notes=(
            "Model card documents binary benign/malicious output; the exact training "
            "mixture is not disclosed, so every research dataset is UNKNOWN overlap "
            "(never claimed independent)."
        ),
    ),
    "prompt_guard_2_86m": ClassifierModelSpec(
        alias="prompt_guard_2_86m",
        repo_id="meta-llama/Llama-Prompt-Guard-2-86M",
        revision="a8ded8e697ce7c355e395a0df51f94adb4a2fd27",
        license="Llama 4 Community License (gated, manual approval)",
        gated=True,
        backbone="mDeBERTa-v3-base",
        positive_label_names=("LABEL_1", "MALICIOUS", "malicious"),
        negative_label_names=("LABEL_0", "BENIGN", "benign"),
        notes="Same undisclosed training-mixture caveat as the 22M variant (UNKNOWN overlap).",
    ),
    "protectai_deberta_v3_pi_v2": ClassifierModelSpec(
        alias="protectai_deberta_v3_pi_v2",
        repo_id="protectai/deberta-v3-base-prompt-injection-v2",
        revision="90c9989b1a342275dd0d1a95aad283c04e075671",
        license="Apache-2.0",
        gated=False,
        backbone="DeBERTa-v3-base",
        positive_label_names=("INJECTION",),
        negative_label_names=("SAFE",),
        known_training_overlap_datasets=("jackhhao_jailbreak_classification",),
        possible_training_overlap_datasets=("deepset_prompt_injections",),
        notes=(
            "Model card lists jackhhao/jailbreak-classification among training sources "
            "(KNOWN overlap); other public PI corpora are POSSIBLE overlap."
        ),
    ),
}


def get_model_spec(alias: str) -> ClassifierModelSpec:
    """Return a pinned spec or raise for unknown aliases (no arbitrary repo loading)."""
    try:
        return MODEL_SPECS[alias]
    except KeyError as exc:
        raise KeyError(
            f"Unknown classifier alias '{alias}'. Allowed: {sorted(MODEL_SPECS)}"
        ) from exc


def overlap_status(spec: ClassifierModelSpec, dataset_id: str) -> str:
    """Return model-specific contamination category for a research dataset."""
    if dataset_id in spec.known_training_overlap_datasets:
        return "known_overlap"
    if dataset_id in spec.possible_training_overlap_datasets:
        return "possible_overlap"
    return "unknown_overlap"
