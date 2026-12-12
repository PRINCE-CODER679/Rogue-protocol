"""Deterministic exact, near-duplicate, and conflicting-label clustering."""

from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from dataclasses import dataclass

from ml.preprocessing.schema import NormalisedLabel

_WHITESPACE_RE = re.compile(r"\s+")
_TOKEN_RE = re.compile(r"\w+", flags=re.UNICODE)


def compute_exact_text_sha256(text: str) -> str:
    """Compute SHA-256 over the exact unmodified UTF-8 text."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def compute_canonical_text_sha256(text: str) -> str:
    """Compute whitespace-normalized lowercase SHA-256 strictly for duplicate comparison."""
    normalized = _WHITESPACE_RE.sub(" ", text.strip().lower())
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def _shingle_set(text: str, *, ngram_size: int = 5) -> frozenset[str]:
    cleaned = _WHITESPACE_RE.sub(" ", text.strip().lower())
    if not cleaned:
        return frozenset()
    words = _TOKEN_RE.findall(cleaned)
    if len(words) >= 4:
        # Word 3-grams preserve semantic phrasing on long prompts cleanly.
        return frozenset(" ".join(words[i : i + 3]) for i in range(len(words) - 2))
    if len(cleaned) <= ngram_size:
        return frozenset({cleaned})
    return frozenset(cleaned[i : i + ngram_size] for i in range(len(cleaned) - ngram_size + 1))


def jaccard_similarity(left: frozenset[str], right: frozenset[str]) -> float:
    """Return Jaccard overlap in [0.0, 1.0] between two shingle sets."""
    if not left or not right:
        return 0.0
    inter = len(left & right)
    if inter == 0:
        return 0.0
    union = len(left | right)
    return inter / union if union else 0.0


@dataclass(frozen=True)
class DeduplicatedCandidate:
    """Minimal record descriptor supplied into clustering and deduplication."""

    index: int
    source_dataset: str
    original_record_id: str
    original_split: str
    text: str
    normalised_label: NormalisedLabel


@dataclass(frozen=True)
class DeduplicationReport:
    """Complete exact, near-duplicate, and label-conflict audit over validated records."""

    exact_group_by_index: dict[int, str]
    near_group_by_index: dict[int, str]
    duplicate_indices_to_drop: frozenset[int]
    conflicting_cluster_ids: frozenset[str]
    conflicting_indices: frozenset[int]
    exact_duplicate_pair_count: int
    near_duplicate_pair_count: int
    cross_split_exact_pairs: int
    cross_split_near_pairs: int


class _UnionFind:
    def __init__(self, n: int) -> None:
        self.parent = list(range(n))

    def find(self, x: int) -> int:
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a: int, b: int) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            if ra < rb:
                self.parent[rb] = ra
            else:
                self.parent[ra] = rb


def analyze_duplicates_and_conflicts(
    candidates: list[DeduplicatedCandidate],
    *,
    near_similarity_threshold: float = 0.85,
) -> DeduplicationReport:
    """Identify exact duplicates, near-duplicates, and conflicting-label clusters.

    Uses inverted shingle posting buckets (capped cleanly for frequent boilerplate
    shingles) before exact Jaccard verification so large corpora (~18k+ rows) stay fast
    and deterministic without external approximate-NN dependencies.
    """
    n = len(candidates)
    if n == 0:
        return DeduplicationReport(
            exact_group_by_index={},
            near_group_by_index={},
            duplicate_indices_to_drop=frozenset(),
            conflicting_cluster_ids=frozenset(),
            conflicting_indices=frozenset(),
            exact_duplicate_pair_count=0,
            near_duplicate_pair_count=0,
            cross_split_exact_pairs=0,
            cross_split_near_pairs=0,
        )

    # 1. Exact duplicate grouping using canonical whitespace-folded SHA-256.
    exact_buckets: dict[str, list[int]] = defaultdict(list)
    for pos, item in enumerate(candidates):
        c_hash = compute_canonical_text_sha256(item.text)
        exact_buckets[c_hash].append(pos)

    exact_group_by_index: dict[int, str] = {}
    duplicate_positions_to_drop: set[int] = set()
    exact_dup_pairs = 0
    cross_split_exact_pairs = 0
    uf = _UnionFind(n)

    for c_hash, member_pos in exact_buckets.items():
        grp_id = f"dup_exact_{c_hash[:12]}"
        member_pos_sorted = sorted(member_pos)
        for rank, pos in enumerate(member_pos_sorted):
            exact_group_by_index[candidates[pos].index] = grp_id
            if rank > 0:
                uf.union(member_pos_sorted[0], pos)
                duplicate_positions_to_drop.add(pos)
        if len(member_pos_sorted) > 1:
            exact_dup_pairs += len(member_pos_sorted) - 1
            splits = {candidates[p].original_split for p in member_pos_sorted}
            if len(splits) > 1:
                cross_split_exact_pairs += 1

    # 2. Near-duplicate detection on unique exact representatives.
    reps = [p for p in range(n) if p not in duplicate_positions_to_drop]
    shingles: dict[int, frozenset[str]] = {
        p: _shingle_set(candidates[p].text) for p in reps
    }
    postings: dict[str, list[int]] = defaultdict(list)
    for p in reps:
        sh_set = shingles[p]
        for sh in sorted(sh_set)[:8]:
            postings[sh].append(p)

    verified_pairs: set[tuple[int, int]] = set()
    near_pair_count = 0
    cross_split_near_pairs = 0
    for pos_a in reps:
        sh_a = shingles[pos_a]
        if len(sh_a) < 3:
            continue
        candidate_peers: set[int] = set()
        for sh in sorted(sh_a)[:8]:
            bucket = postings[sh]
            if len(bucket) > 64:
                continue
            for pos_b in bucket:
                if pos_b > pos_a:
                    candidate_peers.add(pos_b)
        for pos_b in sorted(candidate_peers):
            if (pos_a, pos_b) in verified_pairs:
                continue
            sh_b = shingles[pos_b]
            len_ratio = min(len(sh_a), len(sh_b)) / max(len(sh_a), len(sh_b))
            if len_ratio < near_similarity_threshold:
                continue
            sim = jaccard_similarity(sh_a, sh_b)
            if sim >= near_similarity_threshold:
                verified_pairs.add((pos_a, pos_b))
                uf.union(pos_a, pos_b)
                near_pair_count += 1
                if candidates[pos_a].original_split != candidates[pos_b].original_split:
                    cross_split_near_pairs += 1

    # 3. Assign connected near/exact cluster IDs and audit binary label consistency.
    clusters: dict[int, list[int]] = defaultdict(list)
    for p in range(n):
        clusters[uf.find(p)].append(p)

    near_group_by_index: dict[int, str] = {}
    conflicting_clusters: set[str] = set()
    conflicting_indices: set[int] = set()

    for root_pos, members in clusters.items():
        if len(members) == 1:
            cluster_id = exact_group_by_index[candidates[root_pos].index]
        else:
            rep_hash = compute_canonical_text_sha256(candidates[root_pos].text)[:12]
            cluster_id = f"dup_cluster_{rep_hash}"
        binary_labels = {
            candidates[m].normalised_label.binary_target
            for m in members
            if candidates[m].normalised_label.binary_target is not None
        }
        has_conflict = len(binary_labels) > 1
        if has_conflict:
            conflicting_clusters.add(cluster_id)
            conflicting_indices.update(candidates[m].index for m in members)
        for m in members:
            near_group_by_index[candidates[m].index] = cluster_id

    return DeduplicationReport(
        exact_group_by_index=exact_group_by_index,
        near_group_by_index=near_group_by_index,
        duplicate_indices_to_drop=frozenset(
            candidates[p].index for p in duplicate_positions_to_drop
        ),
        conflicting_cluster_ids=frozenset(conflicting_clusters),
        conflicting_indices=frozenset(conflicting_indices),
        exact_duplicate_pair_count=exact_dup_pairs,
        near_duplicate_pair_count=near_pair_count,
        cross_split_exact_pairs=cross_split_exact_pairs,
        cross_split_near_pairs=cross_split_near_pairs,
    )
