# AgentShield Phase 5 — Data Preprocessing Design

**Scope:** Deterministic, non-destructive preprocessing and leakage-free splitting for defensive prompt-injection classifier research datasets (`ml/preprocessing/`). Strictly separated from `data/synthetic_fixtures/` and live `AgentExecutionRuntime`.

---

## 1. Pipeline Architecture (16 Deterministic Stages)

Implemented in [pipeline.py](../ml/preprocessing/pipeline.py), [dataset_loader.py](../ml/preprocessing/dataset_loader.py), [quality_checks.py](../ml/preprocessing/quality_checks.py), [deduplication.py](../ml/preprocessing/deduplication.py), [split_validation.py](../ml/preprocessing/split_validation.py), and [text_statistics.py](../ml/preprocessing/text_statistics.py):

1. **Load Immutable Raw Records:** Read original `.parquet` / `.json` / `.jsonl` files under `data/raw/<dataset_id>/` without modifying bytes on disk.
2. **Schema & Source Validation:** Validate each entry against [RawDatasetRecord](../ml/preprocessing/schema.py) and `research/DATASET_MANIFEST.yaml`.
3. **Text Integrity Checks:** Reject `None`/`NaN` (`missing_text`), whitespace-only strings (`empty_text`), or non-string payloads (`malformed_record`) while leaving valid prompt punctuation, capitalization, formatting fences, and Unicode intact.
4. **Source Identifier Verification:** Enforce non-empty `source_dataset` and traceable `original_record_id`.
5. **Label Validation & Normalization:** Map explicit per-dataset raw labels strictly to `NormalisedLabel` (`benign`, `injection`, `jailbreak`, `malicious`) via [label_mapping.py](../ml/preprocessing/label_mapping.py); drop unrecognised/null labels (`invalid_label`) rather than guessing.
6. **Audit Exclusions:** Persist every dropped record inside `data/processed/exclusions.jsonl` with exact `ExclusionReason`.
7. **Exact Canonical Deduplication:** Fold whitespace/case solely inside SHA-256 hash keys (`compute_canonical_text_sha256`), retaining one canonical representative (`exact_duplicate` exclusions logged for repeats).
8. **Near-Duplicate Clustering:** Compute word 3-gram (or character 5-gram) Jaccard similarities (`threshold = 0.85`) over inverted posting buckets and merge connected components via Union-Find into shared `duplicate_group` identifiers.
9. **Conflicting-Label Cluster Quarantine:** Reject entire duplicate/near-duplicate clusters whose members carry both `benign` (`0`) and attack (`1`) binary targets (`conflicting_label_cluster`).
10. **Source-Group Preservation:** Retain structural lineage tags (`spml_sys_<hash>`, `inj_tool_<tool>_<hash>`, `notinject_<category>`) in `source_group`.
11. **Tokenizer-Measured Length Annotation:** Populate `token_count` and `token_count_source="verified_tokenizer:<model_id>"` only when a verified Hugging Face tokenizer actually executes; otherwise keep `token_count=None` and `token_count_source="unmeasured"`.
12. **Leakage-Free Grouped Partitioning:** Group connected components sharing either `duplicate_group` or known `source_group` into indivisible units, preserve verified non-leaking official `test` splits (`preserve_original_splits=True`), stratify validation splits deterministically (`seed=42`), and repartition multi-template corpora (`70/15/15` train/validation/test) by `(dataset, label)`.
13. **Cross-Split Integrity Audit:** Run `validate_split_integrity()` verifying `0` cross-split exact overlaps, `0` cross-split `duplicate_group` overlaps, `0` cross-split `source_group` overlaps, and `0` conflicting label groups.
14. **Persist Processed Artifacts:** Write `processed_corpus.jsonl`, `split_train.jsonl`, `split_validation.jsonl`, `split_test.jsonl`, `exclusions.jsonl`, and `preprocessing_summary.json` under `data/processed/`.
15. **Preserve Research vs Competition Boundary:** Every `ProcessedDatasetRecord` locks `dataset_role="classifier_research_only"` and `executable_fixture_allowed=False`.

---

## 2. Processed Dataset Record Schema

| Field | Semantics & Constraints | Fallback Rule |
| :--- | :--- | :--- |
| `sample_id` | Deterministic `smp_<sha256[:16]>` ID | Required |
| `source_dataset` | Dataset identifier from `DATASET_MANIFEST.yaml` | Required |
| `dataset_revision` | Verified revision or branch pin | `"unknown"` if absent |
| `original_record_id` | Raw shard/file index (`stem:row_idx`) | `"unknown"` if absent |
| `original_label` | Untouched raw label value string | Required |
| `normalised_label` | Canonical `NormalisedLabel` (`benign`/`injection`/`jailbreak`/`malicious`) | Reject `unknown` into exclusions |
| `text` | Unmodified text preserving spacing, code fences, Unicode | Never stripped/evaded |
| `language` / `language_source` | Dataset-documented language + origin annotation | `"unknown"` when unannotated |
| `source_group` | Shared system-prompt or agent-task template cluster | `"unknown"` if ungrouped |
| `original_split` / `final_split` | Source split vs verified leakage-free `DatasetPartition` | Validated by `SplitValidationReport` |
| `duplicate_group` | Exact + near-duplicate cluster identifier | `dup_exact_...` / `dup_cluster_...` |
| `character_count` | Exact `len(text)` validated by schema | Required (`>= 1`) |
| `token_count` / `token_count_source` | Measured token count ONLY if real tokenizer ran | `None` / `"unmeasured"` otherwise |
| `preprocessing_version` | Pipeline version string (`"1.0.0"`) | Required |
