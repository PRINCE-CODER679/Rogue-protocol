"""Leakage-free dataset partitioning and cross-split integrity validation."""

from __future__ import annotations

import hashlib
import random
from collections import Counter, defaultdict

from ml.preprocessing.deduplication import compute_canonical_text_sha256
from ml.preprocessing.schema import (
    DatasetManifestEntry,
    DatasetPartition,
    ProcessedDatasetRecord,
    SplitValidationReport,
)


def _group_connected_indices(
    items: list[tuple[str, str, str]],
) -> list[list[int]]:
    """Cluster indices sharing duplicate_group OR non-'unknown' source_group."""
    n = len(items)
    parent = list(range(n))

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            if ra < rb:
                parent[rb] = ra
            else:
                parent[ra] = rb

    dup_first: dict[str, int] = {}
    src_first: dict[tuple[str, str], int] = {}

    for idx, (source_dataset, dup_group, source_group) in enumerate(items):
        if dup_group in dup_first:
            union(dup_first[dup_group], idx)
        else:
            dup_first[dup_group] = idx

        if source_group and source_group != "unknown":
            s_key = (source_dataset, source_group)
            if s_key in src_first:
                union(src_first[s_key], idx)
            else:
                src_first[s_key] = idx

    groups: dict[int, list[int]] = defaultdict(list)
    for idx in range(n):
        groups[find(idx)].append(idx)
    return list(groups.values())


def assign_leakage_free_splits(
    records: list[ProcessedDatasetRecord],
    *,
    manifest_by_dataset: dict[str, DatasetManifestEntry] | None = None,
    seed: int = 42,
    train_ratio: float = 0.70,
    validation_ratio: float = 0.15,
    test_ratio: float = 0.15,
) -> list[ProcessedDatasetRecord]:
    """Assign deterministic stratified grouped train/validation/test partitions.

    Rules:
    1. All items sharing a ``duplicate_group`` or a dataset-scoped ``source_group`` are
       united into one indivisible cluster so related prompts never span splits.
    2. If ``preserve_original_splits=True`` on a dataset AND its ``original_split`` maps
       cleanly onto ``train`` / ``validation`` / ``test`` WITHOUT cross-split cluster
       collisions, original ``test`` stays strictly isolated as ``test`` while original
       ``train`` is stratified into ``train`` + ``validation`` when no validation split exists.
    3. Otherwise (or whenever original splits collide across a connected cluster), clusters
       are assigned deterministically using ``train_ratio`` / ``validation_ratio`` /
       ``test_ratio`` stratified by majority binary label and dataset origin.
    """
    if abs((train_ratio + validation_ratio + test_ratio) - 1.0) > 1e-6:
        raise ValueError("train_ratio + validation_ratio + test_ratio must sum to 1.0.")
    if not records:
        return []

    manifest_map = manifest_by_dataset or {}
    group_keys = [(r.source_dataset, r.duplicate_group, r.source_group) for r in records]
    clusters = _group_connected_indices(group_keys)

    assigned_splits: list[DatasetPartition] = [DatasetPartition.UNASSIGNED] * len(records)

    # Sort clusters deterministically before assignment so run order never depends on I/O order.
    def _cluster_sort_key(member_idxs: list[int]) -> tuple[str, str]:
        rep = records[member_idxs[0]]
        digest = hashlib.sha256(
            f"{seed}:{rep.source_dataset}:{rep.sample_id}".encode()
        ).hexdigest()
        return (rep.source_dataset, digest)

    sorted_clusters = sorted(clusters, key=_cluster_sort_key)

    # Separate clusters eligible for strict original-test preservation vs grouped repartitioning.
    preserved_clusters: list[list[int]] = []
    repartition_clusters: list[list[int]] = []

    for members in sorted_clusters:
        datasets_in_cluster = {records[m].source_dataset for m in members}
        all_preserve = len(datasets_in_cluster) == 1 and all(
            (manifest_map.get(ds) is not None and manifest_map[ds].preserve_original_splits)
            for ds in datasets_in_cluster
        )
        raw_splits = {records[m].original_split.strip().lower() for m in members}
        # Only preserve if the whole cluster lives unambiguously inside train OR test OR validation.
        has_test = "test" in raw_splits
        has_train = "train" in raw_splits
        has_val = "validation" in raw_splits or "val" in raw_splits
        distinct_canon = sum([has_test, has_train, has_val])
        if (
            all_preserve
            and distinct_canon == 1
            and (raw_splits <= {"train", "validation", "val", "test"})
        ):
            preserved_clusters.append(members)
        else:
            repartition_clusters.append(members)

    # Keep test/val fixed; carve leak-free validation from train if absent.
    train_pool_by_ds: dict[str, list[list[int]]] = defaultdict(list)
    ds_has_explicit_val: dict[str, bool] = defaultdict(bool)
    for members in preserved_clusters:
        ds = records[members[0]].source_dataset
        orig = records[members[0]].original_split.strip().lower()
        if orig in {"validation", "val"}:
            ds_has_explicit_val[ds] = True
            for m in members:
                assigned_splits[m] = DatasetPartition.VALIDATION
        elif orig == "test":
            for m in members:
                assigned_splits[m] = DatasetPartition.TEST
        else:
            train_pool_by_ds[ds].append(members)

    rng = random.Random(seed)
    for ds, ds_clusters in sorted(train_pool_by_ds.items()):
        if ds_has_explicit_val[ds] or len(ds_clusters) < 4:
            for members in ds_clusters:
                for m in members:
                    assigned_splits[m] = DatasetPartition.TRAIN
            continue

        # Carve ~15% of train clusters (stratified by label) into validation without leakage.
        by_label: dict[int, list[list[int]]] = defaultdict(list)
        for members in ds_clusters:
            pos_votes = sum(
                1 for m in members if records[m].normalised_label.binary_target == 1
            )
            maj = 1 if pos_votes * 2 >= len(members) else 0
            by_label[maj].append(members)

        val_share = validation_ratio / (train_ratio + validation_ratio)
        for label_val in sorted(by_label):
            l_clusters = list(by_label[label_val])
            rng.shuffle(l_clusters)
            total_m = sum(len(c) for c in l_clusters)
            target_val = max(1, round(total_m * val_share)) if len(l_clusters) >= 2 else 0
            acc_val = 0
            for c_idx, members in enumerate(l_clusters):
                # Keep at least 1 cluster in train per stratum when available.
                if acc_val < target_val and c_idx < len(l_clusters) - 1:
                    split = DatasetPartition.VALIDATION
                    acc_val += len(members)
                else:
                    split = DatasetPartition.TRAIN
                for m in members:
                    assigned_splits[m] = split

    # Assign repartitioned clusters stratified by (source_dataset, majority binary_target).
    strata: dict[tuple[str, int], list[list[int]]] = defaultdict(list)
    for members in repartition_clusters:
        ds = records[members[0]].source_dataset
        pos_votes = sum(1 for m in members if records[m].normalised_label.binary_target == 1)
        maj = 1 if pos_votes * 2 >= len(members) else 0
        strata[(ds, maj)].append(members)

    for key in sorted(strata):
        s_clusters = list(strata[key])
        rng.shuffle(s_clusters)
        total_items = sum(len(c) for c in s_clusters)
        target_test = round(total_items * test_ratio) if len(s_clusters) >= 3 else 0
        target_val = round(total_items * validation_ratio) if len(s_clusters) >= 2 else 0

        cnt_test = 0
        cnt_val = 0
        # Ensure at least one cluster enters train if stratum has >=1 clusters.
        for c_pos, members in enumerate(s_clusters):
            remaining = len(s_clusters) - c_pos - 1
            if cnt_test < target_test and remaining >= 1:
                split = DatasetPartition.TEST
                cnt_test += len(members)
            elif cnt_val < target_val and remaining >= 1:
                split = DatasetPartition.VALIDATION
                cnt_val += len(members)
            else:
                split = DatasetPartition.TRAIN
            for m in members:
                assigned_splits[m] = split

    return [
        rec.model_copy(update={"final_split": assigned_splits[idx]})
        for idx, rec in enumerate(records)
    ]


def validate_split_integrity(
    records: list[ProcessedDatasetRecord],
) -> SplitValidationReport:
    """Verify zero cross-split exact overlap, duplicate-group overlap, or source leakage."""
    split_counts: Counter[str] = Counter()
    split_label_counts: dict[str, Counter[str]] = defaultdict(Counter)

    hashes_by_split: dict[str, set[str]] = defaultdict(set)
    dup_by_split: dict[str, set[str]] = defaultdict(set)
    src_by_split: dict[str, set[tuple[str, str]]] = defaultdict(set)
    labels_by_hash: dict[str, set[int]] = defaultdict(set)

    for rec in records:
        sp = rec.final_split.value
        split_counts[sp] += 1
        split_label_counts[sp][rec.normalised_label.value] += 1

        c_hash = compute_canonical_text_sha256(rec.text)
        hashes_by_split[sp].add(c_hash)
        dup_by_split[sp].add(rec.duplicate_group)
        if rec.source_group != "unknown":
            src_by_split[sp].add((rec.source_dataset, rec.source_group))
        if rec.normalised_label.binary_target is not None:
            labels_by_hash[c_hash].add(rec.normalised_label.binary_target)

    split_names = sorted(k for k in split_counts if k != DatasetPartition.UNASSIGNED.value)
    exact_overlaps = 0
    dup_overlaps = 0
    src_overlaps = 0
    violations: list[str] = []

    for i in range(len(split_names)):
        for j in range(i + 1, len(split_names)):
            s1, s2 = split_names[i], split_names[j]
            ex = len(hashes_by_split[s1] & hashes_by_split[s2])
            dp = len(dup_by_split[s1] & dup_by_split[s2])
            sr = len(src_by_split[s1] & src_by_split[s2])
            exact_overlaps += ex
            dup_overlaps += dp
            src_overlaps += sr
            if ex > 0:
                violations.append(f"Cross-split exact text overlap ({s1}<->{s2}): {ex}")
            if dp > 0:
                violations.append(f"Cross-split duplicate_group overlap ({s1}<->{s2}): {dp}")
            if sr > 0:
                violations.append(f"Cross-split source_group overlap ({s1}<->{s2}): {sr}")

    conflicts = sum(1 for lbls in labels_by_hash.values() if len(lbls) > 1)
    if conflicts > 0:
        violations.append(f"Conflicting binary labels across retained records: {conflicts}")
    unassigned_cnt = split_counts.get(DatasetPartition.UNASSIGNED.value, 0)
    if unassigned_cnt > 0:
        violations.append(f"Unassigned partition records present: {unassigned_cnt}")

    return SplitValidationReport(
        passed=(len(violations) == 0),
        total_records=len(records),
        split_counts=dict(split_counts),
        split_label_counts={k: dict(v) for k, v in split_label_counts.items()},
        cross_split_exact_overlaps=exact_overlaps,
        cross_split_duplicate_group_overlaps=dup_overlaps,
        cross_split_source_group_overlaps=src_overlaps,
        conflicting_label_groups_detected=conflicts,
        violations=tuple(violations),
    )
