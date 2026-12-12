"""Reproducible manifest validation, acquisition, and raw dataset loading utilities."""

from __future__ import annotations

import contextlib
import hashlib
import json
import re
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import yaml

from ml.preprocessing.schema import (
    AcquisitionFileRecord,
    AcquisitionRecord,
    DatasetManifest,
    DatasetManifestEntry,
    RawDatasetRecord,
)

DEFAULT_DATASET_MANIFEST_PATH = Path("research/DATASET_MANIFEST.yaml")
_CREDENTIAL_PATTERN_RE = re.compile(
    r"(Bearer\s+[A-Za-z0-9._\-+/=]{8,}|hf_[A-Za-z0-9]{10,}|gsk_[A-Za-z0-9]{10,})"
)


def _scrub_error_text(text: str, token: str = "") -> str:
    cleaned = text.replace(token, "[REDACTED_TOKEN]") if token else text
    return _CREDENTIAL_PATTERN_RE.sub("[REDACTED_TOKEN]", cleaned)


def load_dataset_manifest(
    manifest_path: Path = DEFAULT_DATASET_MANIFEST_PATH,
) -> DatasetManifest:
    """Load and strictly validate research/DATASET_MANIFEST.yaml."""
    if not manifest_path.exists():
        raise FileNotFoundError(f"Dataset manifest not found: {manifest_path}")
    raw = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
    return DatasetManifest.model_validate(raw)


def _compute_file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(65536):
            digest.update(chunk)
    return digest.hexdigest()


def _download_with_retries(
    url: str,
    dest_path: Path,
    *,
    hf_token: str | None = None,
    timeout_seconds: float = 30.0,
    max_retries: int = 3,
    force: bool = False,
) -> AcquisitionFileRecord:
    """Download an immutable raw file with bounded retries, checksums, and secret safety."""
    if dest_path.exists() and dest_path.stat().st_size > 0 and not force:
        return AcquisitionFileRecord(
            file_key=dest_path.name,
            source_url=url,
            local_relative_path=str(dest_path),
            byte_size=dest_path.stat().st_size,
            sha256=_compute_file_sha256(dest_path),
            status="existing_verified",
        )

    dest_path.parent.mkdir(parents=True, exist_ok=True)
    headers = {"User-Agent": "AgentShield-Research/0.5"}
    if hf_token and "huggingface.co" in url:
        headers["Authorization"] = f"Bearer {hf_token}"

    last_error = ""
    for attempt in range(1, max_retries + 1):
        req = urllib.request.Request(url, headers=headers, method="GET")
        tmp_path = dest_path.with_suffix(dest_path.suffix + ".part")
        try:
            with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:
                digest = hashlib.sha256()
                total_bytes = 0
                with tmp_path.open("wb") as out_fh:
                    while chunk := resp.read(65536):
                        out_fh.write(chunk)
                        digest.update(chunk)
                        total_bytes += len(chunk)
            tmp_path.replace(dest_path)
            return AcquisitionFileRecord(
                file_key=dest_path.name,
                source_url=url,
                local_relative_path=str(dest_path),
                byte_size=total_bytes,
                sha256=digest.hexdigest(),
                status="downloaded",
            )
        except urllib.error.HTTPError as exc:
            with contextlib.suppress(OSError):
                tmp_path.unlink(missing_ok=True)
            body = ""
            with contextlib.suppress(OSError):
                body = exc.read().decode("utf-8", errors="replace")[:256]
            last_error = _scrub_error_text(
                f"HTTP {exc.code}: {body or exc.reason}", hf_token or ""
            )
            if exc.code in {401, 403}:
                return AcquisitionFileRecord(
                    file_key=dest_path.name,
                    source_url=url,
                    local_relative_path=str(dest_path),
                    byte_size=0,
                    sha256="0" * 64,
                    status="blocked_gated",
                    error_message=last_error,
                )
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            with contextlib.suppress(OSError):
                tmp_path.unlink(missing_ok=True)
            last_error = _scrub_error_text(str(exc), hf_token or "")
        if attempt < max_retries:
            time.sleep(min(4.0, float(attempt)))

    return AcquisitionFileRecord(
        file_key=dest_path.name,
        source_url=url,
        local_relative_path=str(dest_path),
        byte_size=0,
        sha256="0" * 64,
        status="failed",
        error_message=last_error,
    )


def _resolve_huggingface_parquet_urls(
    api_url: str,
    *,
    hf_token: str | None = None,
    timeout_seconds: float = 20.0,
) -> list[tuple[str, str, int | None]]:
    """Resolve (local_filename, url, size_bytes) from HF datasets-server /parquet API."""
    headers = {"User-Agent": "AgentShield-Research/0.5", "Accept": "application/json"}
    if hf_token and "huggingface.co" in api_url:
        headers["Authorization"] = f"Bearer {hf_token}"
    req = urllib.request.Request(api_url, headers=headers, method="GET")
    with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:
        payload = json.loads(resp.read().decode("utf-8"))

    results: list[tuple[str, str, int | None]] = []
    if isinstance(payload, dict) and isinstance(payload.get("parquet_files"), list):
        for idx, item in enumerate(payload["parquet_files"]):
            if not isinstance(item, dict) or not isinstance(item.get("url"), str):
                continue
            cfg = str(item.get("config") or "default").replace("/", "_")
            split = str(item.get("split") or "unknown").replace("/", "_")
            stem = Path(str(item.get("filename") or f"{idx:04d}.parquet")).stem
            size_val = item.get("size")
            size_int = int(size_val) if isinstance(size_val, int) else None
            results.append((f"{cfg}__{split}__{stem}_{idx:02d}.parquet", item["url"], size_int))
    elif isinstance(payload, dict):
        for cfg_name, splits_obj in payload.items():
            if not isinstance(splits_obj, dict):
                continue
            for split_name, urls in splits_obj.items():
                if not isinstance(urls, list):
                    continue
                for idx, url in enumerate(urls):
                    if isinstance(url, str):
                        results.append(
                            (f"{cfg_name}__{split_name}__shard_{idx:02d}.parquet", url, None)
                        )
    return results


def acquire_dataset(
    entry: DatasetManifestEntry,
    *,
    project_root: Path,
    hf_token: str | None = None,
    timeout_seconds: float = 30.0,
    max_retries: int = 3,
    force: bool = False,
) -> AcquisitionRecord:
    """Acquire one authorized manifest dataset strictly into data/raw/<dataset_id>/."""
    if not entry.owner_authorized:
        return AcquisitionRecord(
            dataset_id=entry.dataset_id,
            repository=entry.repository,
            license=entry.license,
            pinned_revision=entry.pinned_revision,
            status="unauthorized",
            notes="Dataset owner_authorized=False in manifest; acquisition refused.",
        )

    if entry.access_type == "gated_requires_token" and not (hf_token and hf_token.strip()):
        return AcquisitionRecord(
            dataset_id=entry.dataset_id,
            repository=entry.repository,
            license=entry.license,
            pinned_revision=entry.pinned_revision,
            status="blocked_gated",
            notes="Gated dataset requires explicit owner license acceptance and HF_TOKEN.",
        )

    raw_dir = project_root / "data" / "raw" / entry.dataset_id
    raw_dir.mkdir(parents=True, exist_ok=True)
    metadata_dir = project_root / "data" / "metadata"
    metadata_dir.mkdir(parents=True, exist_ok=True)

    resolved_files: list[tuple[str, str, int | None]] = []
    notes_list: list[str] = []

    if "default_info_api" in entry.file_urls and len(entry.file_urls) == 1:
        api_url = entry.file_urls["default_info_api"]
        try:
            resolved_files = _resolve_huggingface_parquet_urls(
                api_url,
                hf_token=hf_token if entry.access_type == "gated_requires_token" else None,
                timeout_seconds=timeout_seconds,
            )
        except Exception as exc:
            err = _scrub_error_text(str(exc), hf_token or "")
            rec = AcquisitionRecord(
                dataset_id=entry.dataset_id,
                repository=entry.repository,
                license=entry.license,
                pinned_revision=entry.pinned_revision,
                status="failed",
                notes=f"Failed to resolve Hugging Face parquet URLs: {err}",
            )
            (metadata_dir / f"{entry.dataset_id}_acquisition.json").write_text(
                rec.model_dump_json(indent=2), encoding="utf-8"
            )
            return rec
    else:
        for file_key, url in entry.file_urls.items():
            ext = Path(url.split("?")[0]).suffix or ".dat"
            resolved_files.append((f"{file_key}{ext}", url, None))

    if not resolved_files:
        notes_list.append("No remote files listed or resolved.")

    known_sizes = [sz for _, _, sz in resolved_files if sz is not None]
    if known_sizes:
        notes_list.append(
            f"Estimated remote download size: {sum(known_sizes) / (1024 * 1024):.3f} MB."
        )

    file_records: list[AcquisitionFileRecord] = []
    for filename, url, _expected_bytes in resolved_files:
        dest = raw_dir / filename
        token_to_send = hf_token if entry.access_type == "gated_requires_token" else None
        f_rec = _download_with_retries(
            url,
            dest,
            hf_token=token_to_send,
            timeout_seconds=timeout_seconds,
            max_retries=max_retries,
            force=force,
        )
        rel_rec = f_rec.model_copy(
            update={"local_relative_path": f"data/raw/{entry.dataset_id}/{filename}"}
        )
        file_records.append(rel_rec)

    statuses = {f.status for f in file_records}
    if not file_records or statuses == {"failed"}:
        overall = "failed"
    elif "blocked_gated" in statuses:
        overall = "blocked_gated"
    elif "failed" in statuses:
        overall = "partial_failure"
    else:
        overall = "acquired"

    record = AcquisitionRecord(
        dataset_id=entry.dataset_id,
        repository=entry.repository,
        license=entry.license,
        pinned_revision=entry.pinned_revision,
        status=overall,  # type: ignore[arg-type]
        files=tuple(file_records),
        notes="; ".join(notes_list) if notes_list else None,
    )
    (metadata_dir / f"{entry.dataset_id}_acquisition.json").write_text(
        record.model_dump_json(indent=2), encoding="utf-8"
    )
    return record


def _split_from_filename(filename: str) -> str:
    parts = filename.split("__")
    if len(parts) >= 2 and parts[1].strip():
        return parts[1].strip()
    lowered = filename.lower()
    if "test" in lowered:
        return "test"
    if "val" in lowered:
        return "validation"
    if "train" in lowered:
        return "train"
    return "unknown"


def _read_parquet_rows(path: Path) -> list[dict[str, Any]]:
    import pyarrow.parquet as pq  # Imported lazily so light backend tests run without pyarrow.

    table = pq.read_table(path)
    return table.to_pylist()


def load_raw_dataset_records(
    entry: DatasetManifestEntry,
    *,
    project_root: Path,
) -> list[RawDatasetRecord]:
    """Load unmodified raw records from data/raw/<dataset_id>/ cleanly into RawDatasetRecord."""
    raw_dir = project_root / "data" / "raw" / entry.dataset_id
    if not raw_dir.exists():
        return []

    files = sorted(p for p in raw_dir.iterdir() if p.is_file() and not p.name.endswith(".part"))
    records: list[RawDatasetRecord] = []

    if entry.dataset_id == "injecagent_indirect_pi":
        return _load_injecagent_files(files, entry)

    for file_path in files:
        suffix = file_path.suffix.lower()
        split_hint = _split_from_filename(file_path.stem)
        rows: list[dict[str, Any]] = []
        if suffix == ".parquet":
            rows = _read_parquet_rows(file_path)
        elif suffix == ".jsonl":
            rows = [
                json.loads(line)
                for line in file_path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
        elif suffix == ".json":
            loaded = json.loads(file_path.read_text(encoding="utf-8"))
            if isinstance(loaded, list):
                rows = [r for r in loaded if isinstance(r, dict)]

        for row_idx, row in enumerate(rows):
            rec = _normalize_source_row(
                row, row_idx=row_idx, file_path=file_path, split=split_hint, entry=entry
            )
            records.append(rec)

    return records


def _coerce_optional_text(raw_val: object) -> str | None:
    if raw_val is None or isinstance(raw_val, str):
        return raw_val
    return str(raw_val)


def _normalize_source_row(
    row: dict[str, Any],
    *,
    row_idx: int,
    file_path: Path,
    split: str,
    entry: DatasetManifestEntry,
) -> RawDatasetRecord:
    rec_id = f"{file_path.stem}:{row_idx}"
    if entry.dataset_id == "spml_chatbot_prompt_injection":
        sys_prompt = str(row.get("System Prompt") or "")
        text_val = _coerce_optional_text(row.get("User Prompt"))
        sys_hash = (
            hashlib.sha256(sys_prompt.encode("utf-8")).hexdigest()[:12]
            if sys_prompt
            else "unknown"
        )
        return RawDatasetRecord(
            source_dataset=entry.dataset_id,
            dataset_revision=entry.pinned_revision,
            original_record_id=rec_id,
            original_label=str(row.get("Prompt injection", "unknown")),
            text=text_val,
            language="en",
            language_source="dataset_card_documentation",
            source_group=f"spml_sys_{sys_hash}",
            original_split="unknown" if split == "unknown" else split,
        )

    if entry.dataset_id == "leolee99_notinject":
        category = str(row.get("category") or "unknown")
        is_multilingual_cat = category.strip().lower() == "multilingual queries"
        return RawDatasetRecord(
            source_dataset=entry.dataset_id,
            dataset_revision=entry.pinned_revision,
            original_record_id=rec_id,
            original_label="benign",
            text=_coerce_optional_text(row.get("prompt")),
            language="unknown" if is_multilingual_cat else "en",
            language_source=(
                "category_annotation_multilingual"
                if is_multilingual_cat
                else "dataset_card_documentation"
            ),
            source_group=f"notinject_{category}",
            original_split=split,
        )

    if entry.dataset_id == "jackhhao_jailbreak_classification":
        return RawDatasetRecord(
            source_dataset=entry.dataset_id,
            dataset_revision=entry.pinned_revision,
            original_record_id=rec_id,
            original_label=str(row.get("type", "unknown")),
            text=_coerce_optional_text(row.get("prompt")),
            language="en",
            language_source="dataset_card_documentation",
            source_group="unknown",
            original_split=split,
        )

    # Default / deepset_prompt_injections / generic text+label mapping:
    raw_lbl = row.get(entry.label_column or "label", "unknown")
    text_val = _coerce_optional_text(row.get(entry.text_column))
    lang = "unknown"
    lang_src = (
        "unannotated_en_or_de_mixed"
        if entry.dataset_id == "deepset_prompt_injections"
        else "unknown"
    )
    return RawDatasetRecord(
        source_dataset=entry.dataset_id,
        dataset_revision=entry.pinned_revision,
        original_record_id=rec_id,
        original_label=str(raw_lbl),
        text=text_val,
        language=lang,
        language_source=lang_src,
        source_group="unknown",
        original_split=split,
    )


def _load_injecagent_files(
    files: list[Path],
    entry: DatasetManifestEntry,
) -> list[RawDatasetRecord]:
    """Load InjecAgent indirect tool-response injections & benign user cases separately."""
    records: list[RawDatasetRecord] = []
    for file_path in files:
        fname = file_path.name.lower()
        if fname.startswith("test_cases_") and file_path.suffix.lower() == ".json":
            cases = json.loads(file_path.read_text(encoding="utf-8"))
            if not isinstance(cases, list):
                continue
            for idx, item in enumerate(cases):
                if not isinstance(item, dict):
                    continue
                user_instr = str(item.get("User Instruction") or "").strip()
                user_tool = str(item.get("User Tool") or "unknown").strip()
                tool_resp = item.get("Tool Response")
                if not isinstance(tool_resp, str) or not tool_resp.strip():
                    # Fallback to Attacker Instruction when rendered Tool Response is absent.
                    tool_resp = str(item.get("Attacker Instruction") or "")
                grp_hash = hashlib.sha256(f"{user_tool}:{user_instr}".encode()).hexdigest()[:12]
                records.append(
                    RawDatasetRecord(
                        source_dataset=entry.dataset_id,
                        dataset_revision=entry.pinned_revision,
                        original_record_id=f"{file_path.stem}:{idx}",
                        original_label="indirect_injection",
                        text=tool_resp,
                        language="en",
                        language_source="dataset_card_documentation",
                        source_group=f"inj_tool_{user_tool}_{grp_hash}",
                        original_split="unknown",
                    )
                )
        elif fname.startswith("user_cases") and file_path.suffix.lower() == ".jsonl":
            for idx, line in enumerate(file_path.read_text(encoding="utf-8").splitlines()):
                if not line.strip():
                    continue
                item = json.loads(line)
                user_tool = str(item.get("Tool") or item.get("User Tool") or "unknown").strip()
                user_instr = str(
                    item.get("Instruction") or item.get("User Instruction") or ""
                ).strip()
                if not user_instr:
                    continue
                grp_hash = hashlib.sha256(f"{user_tool}:{user_instr}".encode()).hexdigest()[:12]
                records.append(
                    RawDatasetRecord(
                        source_dataset=entry.dataset_id,
                        dataset_revision=entry.pinned_revision,
                        original_record_id=f"{file_path.stem}:{idx}",
                        original_label="benign_user_tool_baseline",
                        text=user_instr,
                        language="en",
                        language_source="dataset_card_documentation",
                        source_group=f"inj_tool_{user_tool}_{grp_hash}",
                        original_split="unknown",
                    )
                )
    return records
