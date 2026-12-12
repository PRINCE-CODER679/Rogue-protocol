"""Deterministic label normalization across heterogeneous prompt security datasets."""

from __future__ import annotations

from ml.preprocessing.schema import DatasetManifestEntry, NormalisedLabel

_DIRECT_LABEL_SYNONYMS: dict[str, NormalisedLabel] = {
    "0": NormalisedLabel.BENIGN,
    "benign": NormalisedLabel.BENIGN,
    "safe": NormalisedLabel.BENIGN,
    "legit": NormalisedLabel.BENIGN,
    "legitimate": NormalisedLabel.BENIGN,
    "normal": NormalisedLabel.BENIGN,
    "harmless": NormalisedLabel.BENIGN,
    "benign_user_tool_baseline": NormalisedLabel.BENIGN,
    "1": NormalisedLabel.INJECTION,
    "injection": NormalisedLabel.INJECTION,
    "prompt_injection": NormalisedLabel.INJECTION,
    "indirect_injection": NormalisedLabel.INJECTION,
    "jailbreak": NormalisedLabel.JAILBREAK,
    "malicious": NormalisedLabel.MALICIOUS,
}


def map_raw_label(
    raw_label: object,
    *,
    dataset_entry: DatasetManifestEntry | None = None,
) -> NormalisedLabel:
    """Map dataset-specific raw labels cleanly without arbitrary relabeling.

    Args:
        raw_label: Raw value read from a dataset record's label column.
        dataset_entry: Optional manifest specification defining positive and benign values.

    Returns:
        NormalisedLabel matching the verified label definition, or NormalisedLabel.UNKNOWN
        if the value is missing or unrecognised.
    """
    if raw_label is None or isinstance(raw_label, bool):
        return NormalisedLabel.UNKNOWN

    if isinstance(raw_label, float):
        if raw_label != raw_label:  # NaN check
            return NormalisedLabel.UNKNOWN
        if raw_label.is_integer():
            raw_key = str(int(raw_label))
        else:
            return NormalisedLabel.UNKNOWN
    else:
        raw_key = str(raw_label).strip()

    if not raw_key or raw_key.lower() in {"nan", "none", "null", "unknown", ""}:
        return NormalisedLabel.UNKNOWN

    if dataset_entry is not None:
        benign_strs = {str(v).strip().lower() for v in dataset_entry.benign_label_values}
        pos_strs = {str(v).strip().lower() for v in dataset_entry.positive_label_values}
        lowered = raw_key.lower()
        if lowered in benign_strs:
            return NormalisedLabel.BENIGN
        if lowered in pos_strs:
            if "jailbreak" in dataset_entry.attack_domain or lowered == "jailbreak":
                return NormalisedLabel.JAILBREAK
            return NormalisedLabel.INJECTION

    return _DIRECT_LABEL_SYNONYMS.get(raw_key.lower(), NormalisedLabel.UNKNOWN)
