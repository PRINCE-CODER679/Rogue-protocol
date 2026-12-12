"""Text, Unicode, script, and tokenizer-measured sequence-length statistics."""

from __future__ import annotations

import math
import re
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol

from backend.schemas.common import AgentShieldBaseModel

_ZERO_WIDTH_OR_BIDI_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
_HTML_OR_MARKDOWN_RE = re.compile(r"(```|<[a-zA-Z!/][^>]{0,80}>|^\s*#{1,6}\s)", re.MULTILINE)


class TokenizerLike(Protocol):
    """Minimal Hugging Face / custom tokenizer interface for token count measurement."""

    def encode(self, text: str, add_special_tokens: bool = True) -> list[int]:
        """Encode raw text into token IDs."""


class DistributionSummary(AgentShieldBaseModel, frozen=True):
    """Summary percentiles and context-window exceedance rates for numeric sequences."""

    count: int
    min_value: int | None
    mean_value: float | None
    median_value: float | None
    std_value: float | None
    p90_value: float | None
    p95_value: float | None
    p99_value: float | None
    max_value: int | None
    pct_exceeding_512: float | None = None


def _percentile(sorted_vals: list[int], pct: float) -> float:
    if len(sorted_vals) == 1:
        return float(sorted_vals[0])
    pos = (len(sorted_vals) - 1) * (pct / 100.0)
    lo = math.floor(pos)
    hi = math.ceil(pos)
    if lo == hi:
        return float(sorted_vals[lo])
    frac = pos - lo
    return float(sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac)


def summarize_integers(
    values: Sequence[int],
    *,
    threshold: int = 512,
) -> DistributionSummary:
    """Compute exact distribution summary & >threshold percentage cleanly."""
    vals = list(values)
    if not vals:
        return DistributionSummary(
            count=0,
            min_value=None,
            mean_value=None,
            median_value=None,
            std_value=None,
            p90_value=None,
            p95_value=None,
            p99_value=None,
            max_value=None,
            pct_exceeding_512=None,
        )
    s_vals = sorted(vals)
    n = len(s_vals)
    mean = sum(s_vals) / n
    var = sum((v - mean) ** 2 for v in s_vals) / n
    exceed = sum(1 for v in s_vals if v > threshold)
    return DistributionSummary(
        count=n,
        min_value=s_vals[0],
        mean_value=round(mean, 2),
        median_value=round(_percentile(s_vals, 50.0), 2),
        std_value=round(math.sqrt(var), 2),
        p90_value=round(_percentile(s_vals, 90.0), 2),
        p95_value=round(_percentile(s_vals, 95.0), 2),
        p99_value=round(_percentile(s_vals, 99.0), 2),
        max_value=s_vals[-1],
        pct_exceeding_512=round((exceed / n) * 100.0, 2),
    )


@dataclass(frozen=True)
class UnicodeScriptProfile:
    """Observed script and obfuscation character properties (never claims language ID alone)."""

    ascii_only_count: int
    has_non_ascii_count: int
    has_devanagari_count: int
    has_zero_width_or_bidi_count: int
    has_markup_or_fence_count: int
    script_bucket_counts: dict[str, int]


def classify_unicode_script_bucket(text: str) -> str:
    """Classify dominant non-ASCII script presence strictly at character-script level.

    Note: Devanagari script presence spans Hindi, Marathi, Sanskrit, Nepali, and more;
    script buckets NEVER establish natural language identity by themselves.
    """
    has_devanagari = False
    has_cjk = False
    has_arabic = False
    has_cyrillic = False
    has_non_ascii = False
    for ch in text:
        code = ord(ch)
        if code > 127:
            has_non_ascii = True
            if 0x0900 <= code <= 0x097F:
                has_devanagari = True
            elif 0x4E00 <= code <= 0x9FFF:
                has_cjk = True
            elif 0x0600 <= code <= 0x06FF:
                has_arabic = True
            elif 0x0400 <= code <= 0x04FF:
                has_cyrillic = True
    if not has_non_ascii:
        return "ascii_only"
    if has_devanagari:
        return "contains_devanagari"
    if has_cjk:
        return "contains_cjk"
    if has_arabic:
        return "contains_arabic"
    if has_cyrillic:
        return "contains_cyrillic"
    return "latin_extended_or_symbols"


def analyze_unicode_and_formatting(texts: Sequence[str]) -> UnicodeScriptProfile:
    """Summarize script, hidden Unicode control markers, and formatting patterns."""
    ascii_only = 0
    non_ascii = 0
    devanagari = 0
    zw_bidi = 0
    markup = 0
    buckets: Counter[str] = Counter()

    for text in texts:
        bucket = classify_unicode_script_bucket(text)
        buckets[bucket] += 1
        if bucket == "ascii_only":
            ascii_only += 1
        else:
            non_ascii += 1
        if bucket == "contains_devanagari":
            devanagari += 1
        if _ZERO_WIDTH_OR_BIDI_RE.search(text):
            zw_bidi += 1
        if _HTML_OR_MARKDOWN_RE.search(text):
            markup += 1

    return UnicodeScriptProfile(
        ascii_only_count=ascii_only,
        has_non_ascii_count=non_ascii,
        has_devanagari_count=devanagari,
        has_zero_width_or_bidi_count=zw_bidi,
        has_markup_or_fence_count=markup,
        script_bucket_counts=dict(buckets),
    )


def measure_tokenizer_lengths(
    texts: Sequence[str],
    *,
    tokenizer: TokenizerLike,
    model_id: str,
    model_max_length: int = 512,
) -> tuple[list[int], DistributionSummary, str]:
    """Measure exact token lengths using a real Hugging Face / custom tokenizer."""
    lengths = [len(tokenizer.encode(t, add_special_tokens=True)) for t in texts]
    summary = summarize_integers(lengths, threshold=model_max_length)
    source = f"verified_tokenizer:{model_id}"
    return lengths, summary, source
