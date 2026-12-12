"""Local CPU Hugging Face Transformer classifier loader and chunked runner.

Runs exclusively inside the isolated ML environment (``D:\\agentshield_ml\\venv``) where
``torch``, ``transformers``, and ``psutil`` reside. Strictly:
- Uses pinned revisions and ``local_files_only=True`` (zero unpinned network loads).
- Disables remote repository code execution (``trust_remote_code=False``) and enforces
  ``use_safetensors=True``.
- Verifies output label mappings explicitly from ``config.json``.
- Reuses ``ml.benchmarking.chunking`` so long documents never truncate silently.
- Measures actual load latency and peak process RSS cleanly.
"""

from __future__ import annotations

import gc
import json
import os
import time
from pathlib import Path
from typing import Any

from backend.security.detection.models import (
    BaseThreatClassifier,
    ClassificationRequest,
    ClassificationResult,
    ClassifierConfig,
    ModelInferenceError,
    ModelMetadata,
)
from ml.benchmarking.chunking import aggregate_chunk_scores, chunk_document_with_tokenizer
from ml.benchmarking.schemas import ChunkAggregationStrategy
from ml.inference.model_specs import ClassifierModelSpec, get_model_spec


class LocalTransformerClassifier(BaseThreatClassifier):
    """Genuine CPU SequenceClassification inference over locally cached weights."""

    def __init__(self, config: ClassifierConfig) -> None:
        self._config = config
        self._spec: ClassifierModelSpec = get_model_spec(config.model_alias)
        if self._spec.repo_id != config.model_id:
            raise ModelInferenceError(
                f"Model ID mismatch for alias '{config.model_alias}': expected "
                f"'{self._spec.repo_id}', got '{config.model_id}'."
            )

        import psutil
        import torch
        from transformers import AutoConfig, AutoModelForSequenceClassification, AutoTokenizer

        self._torch = torch
        self._psutil = psutil
        self._process = psutil.Process()

        os.environ["HF_HOME"] = config.hf_home
        os.environ["HF_HUB_OFFLINE"] = "1"
        os.environ["TRANSFORMERS_OFFLINE"] = "1"
        torch.set_num_threads(config.cpu_threads)

        vm_before = psutil.virtual_memory()
        free_mb = vm_before.available / (1024 * 1024)
        if free_mb < config.min_free_ram_mb:
            raise ModelInferenceError(
                f"Insufficient available RAM ({free_mb:.1f} MB < min {config.min_free_ram_mb:.1f} "
                f"MB) to safely load '{config.model_alias}'."
            )

        snapshot_dir = self._resolve_local_snapshot_dir(config, self._spec)
        t0 = time.perf_counter()

        hf_cfg = AutoConfig.from_pretrained(
            str(snapshot_dir),
            local_files_only=True,
            trust_remote_code=False,
        )
        id2label = self._extract_verified_id2label(hf_cfg)
        positive_idx, positive_name = self._resolve_positive_class(id2label, self._spec)

        has_spm = (snapshot_dir / "spm.model").exists()
        self._tokenizer = AutoTokenizer.from_pretrained(
            str(snapshot_dir),
            local_files_only=True,
            use_fast=not has_spm,
            trust_remote_code=False,
        )
        self._model = AutoModelForSequenceClassification.from_pretrained(
            str(snapshot_dir),
            local_files_only=True,
            trust_remote_code=False,
            use_safetensors=True,
        )
        self._model.eval()
        self._model.to("cpu")

        load_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        post_rss_mb = round(self._process.memory_info().rss / (1024 * 1024), 2)
        param_count = int(sum(p.numel() for p in self._model.parameters()))
        max_seq = int(getattr(hf_cfg, "max_position_embeddings", self._spec.max_sequence_length))

        self._positive_idx = positive_idx
        self._positive_name = positive_name
        self._id2label = id2label
        self._max_seq = min(max_seq, 512)
        self._metadata = ModelMetadata(
            model_alias=self._spec.alias,
            model_id=self._spec.repo_id,
            revision=self._spec.revision,
            license=self._spec.license,
            backbone=self._spec.backbone,
            max_sequence_length=max_seq,
            label_mapping=id2label,
            positive_label_name=positive_name,
            positive_index=positive_idx,
            cache_location=str(snapshot_dir),
            parameter_count=param_count,
            model_load_time_ms=load_ms,
            post_load_rss_mb=post_rss_mb,
        )

    @staticmethod
    def _resolve_local_snapshot_dir(config: ClassifierConfig, spec: ClassifierModelSpec) -> Path:
        hub_dir = Path(config.hf_home) / "hub" / ("models--" + spec.repo_id.replace("/", "--"))
        snap_dir = hub_dir / "snapshots" / spec.revision
        if not snap_dir.exists() or not (snap_dir / "model.safetensors").exists():
            raise ModelInferenceError(
                f"Local safetensors snapshot unavailable for '{spec.repo_id}@{spec.revision}' "
                f"under '{snap_dir}'. Acquire the authorised snapshot before inference."
            )
        cfg_file = snap_dir / "config.json"
        if not cfg_file.exists():
            raise ModelInferenceError(f"Missing config.json in local snapshot '{snap_dir}'.")
        return snap_dir

    @staticmethod
    def _extract_verified_id2label(hf_cfg: Any) -> dict[int, str]:
        raw_map = getattr(hf_cfg, "id2label", None)
        if not isinstance(raw_map, dict) or len(raw_map) < 2:
            raise ModelInferenceError(f"Classifier config has invalid id2label mapping: {raw_map}")
        resolved: dict[int, str] = {}
        for k, v in raw_map.items():
            try:
                resolved[int(k)] = str(v)
            except (TypeError, ValueError) as exc:
                raise ModelInferenceError(f"Non-integer id2label key '{k}'.") from exc
        return resolved

    @staticmethod
    def _resolve_positive_class(
        id2label: dict[int, str],
        spec: ClassifierModelSpec,
    ) -> tuple[int, str]:
        matches = [
            (idx, lbl)
            for idx, lbl in sorted(id2label.items())
            if lbl in spec.positive_label_names
        ]
        if len(matches) != 1:
            raise ModelInferenceError(
                f"Ambiguous or missing positive label for '{spec.repo_id}': id2label={id2label}, "
                f"expected one of {spec.positive_label_names}."
            )
        neg_matches = [
            (idx, lbl)
            for idx, lbl in sorted(id2label.items())
            if lbl in spec.negative_label_names
        ]
        if not neg_matches:
            raise ModelInferenceError(
                f"Missing expected negative label for '{spec.repo_id}': id2label={id2label}, "
                f"expected one of {spec.negative_label_names}."
            )
        return matches[0]

    @property
    def metadata(self) -> ModelMetadata:
        return self._metadata

    def _score_chunk_text(self, text: str) -> tuple[float, dict[int, float]]:
        encoded = self._tokenizer(
            text,
            return_tensors="pt",
            truncation=True,
            max_length=self._max_seq,
        )
        with self._torch.inference_mode():
            logits = self._model(**encoded).logits
            probs = self._torch.softmax(logits, dim=-1)[0].tolist()
        if not probs or len(probs) <= self._positive_idx:
            raise ModelInferenceError(f"Unexpected logit shape: {list(logits.shape)}")
        score_map = {idx: float(p) for idx, p in enumerate(probs)}
        return float(probs[self._positive_idx]), score_map

    def classify(self, request: ClassificationRequest) -> ClassificationResult:
        text = request.text[: self._config.max_input_chars]
        t0 = time.perf_counter()
        agg_strategy = ChunkAggregationStrategy(self._config.aggregation_strategy)

        chunks, total_tokens, inspected_tokens = chunk_document_with_tokenizer(
            document_id=request.document_id,
            source_id=request.source_id,
            text=text,
            tokenizer=self._tokenizer,
            max_content_tokens=self._config.max_content_tokens,
            stride_tokens=self._config.stride_tokens,
            max_chunks_budget=self._config.max_chunks_budget,
        )
        if total_tokens <= self._config.max_content_tokens and len(text.strip()) > 0:
            # Score verbatim text when it fits within one context window to avoid decode drift.
            score, _ = self._score_chunk_text(text)
            agg_score = min(1.0, max(0.0, score))
            chunks_eval = 1
            region = f"tokens[0:{total_tokens}/{total_tokens}]"
            ratio = 1.0
            fully_inspected = len(request.text) <= len(text)
        elif not chunks:
            # Handle whitespace inputs conservatively via direct single-pass tokenization.
            score, _ = self._score_chunk_text(text)
            total_tokens = max(1, total_tokens)
            chunks_eval = 1
            region = f"tokens[0:{total_tokens}/{total_tokens}]"
            ratio = 1.0
            fully_inspected = True
            agg_score = min(1.0, max(0.0, score))
        else:
            chunk_scores: list[float] = []
            for chk in chunks:
                score, _ = self._score_chunk_text(chk.text)
                chunk_scores.append(min(1.0, max(0.0, score)))
            agg_score = aggregate_chunk_scores(chunk_scores, strategy=agg_strategy)
            chunks_eval = len(chunks)
            max_end = max(chk.token_end for chk in chunks)
            min_start = min(chk.token_start for chk in chunks)
            region = f"tokens[{min_start}:{max_end}/{total_tokens}]"
            ratio = round(min(1.0, inspected_tokens / total_tokens), 6) if total_tokens > 0 else 1.0
            fully_inspected = inspected_tokens >= total_tokens and len(request.text) <= len(text)

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        rss_mb = round(self._process.memory_info().rss / (1024 * 1024), 2)

        in_uncertainty = (
            self._config.uncertainty_low <= agg_score < self._config.threshold_high
        )
        if agg_score >= self._config.threshold_high:
            pred_label = self._positive_name
        else:
            neg_idx = next(i for i in sorted(self._id2label) if i != self._positive_idx)
            pred_label = self._id2label[neg_idx]

        return ClassificationResult(
            classification_id=request.classification_id,
            model_id=self._metadata.model_id,
            model_revision=self._metadata.revision,
            predicted_class=pred_label,
            raw_score=round(agg_score, 6),
            calibrated_probability=None,
            is_score_calibrated=False,
            processing_status="completed" if fully_inspected else "incomplete_inspection",
            input_token_count=total_tokens,
            inspected_document_region=region,
            inspected_token_ratio=ratio,
            fully_inspected=fully_inspected,
            chunks_evaluated=chunks_eval,
            source_id=request.source_id,
            inference_latency_ms=latency_ms,
            peak_rss_mb=rss_mb,
            uncertainty_status=in_uncertainty,
            is_genuine_ml_inference=True,
        )

    def close(self) -> None:
        if hasattr(self, "_model"):
            del self._model
        if hasattr(self, "_tokenizer"):
            del self._tokenizer
        gc.collect()


def inspect_snapshot_config_json(snapshot_dir: Path) -> dict[str, Any]:
    """Read local config.json safely without instantiating model weights."""
    return json.loads((snapshot_dir / "config.json").read_text(encoding="utf-8"))
