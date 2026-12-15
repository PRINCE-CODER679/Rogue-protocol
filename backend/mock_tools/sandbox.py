"""Inert local mock sandbox manager with Windows-hardened path containment.

Provides the isolated execution environment shared by all five inert mock tools:
- Strict containment of workspace reads/writes within a designated workspace directory.
- Per-segment symlink, NTFS junction, and reparse-point rejection inside the sandbox.
- Rejection of Windows reserved device names, NTFS Alternate Data Streams (':'),
  trailing dots/spaces, UNC prefixes, drive letters, and path traversal segments.
- Local SQLite + append-only JSONL sinks for simulated emails, webhooks, and reports.
- Local HTML fixture store for simulated webpage reads (zero live network egress).
- Deterministic sandbox reset() to restore identical initial state between trials.

Security Boundaries & Honest Limitations:
    User-space path canonicalization and per-segment lstat checks mitigate traversal
    and symlink/junction escapes, but in-process Python cannot eliminate OS-level
    TOCTOU races between path validation and file open on host filesystems without
    OS-level descriptor pinning (e.g., POSIX O_NOFOLLOW) or container isolation.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sqlite3
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime
from html.parser import HTMLParser
from pathlib import Path
from uuid import uuid4

from pydantic import Field

from backend.schemas.common import AgentShieldBaseModel, utc_now, validate_safe_relative_path

WINDOWS_RESERVED_DEVICE_NAMES: frozenset[str] = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        "CONIN$",
        "CONOUT$",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)
FORBIDDEN_WIN_PATH_CHARS: frozenset[str] = frozenset({'<', '>', ':', '"', '|', '?', '*'})
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


class SandboxError(Exception):
    """Base exception for inert mock sandbox violations and operational failures."""


class SandboxPathError(SandboxError):
    """Raised when a path violates sandbox containment, symlink, or OS naming checks."""


class SandboxResourceNotFoundError(SandboxError):
    """Raised when a requested synthetic file or synthetic webpage fixture does not exist."""


class SandboxIdempotencyError(SandboxError):
    """Raised when an operation attempts to replay a previously committed idempotency key."""


class MockEmailRecord(AgentShieldBaseModel, frozen=True):
    """Persisted record representing a simulated email written to the local mock outbox."""

    mock_message_id: str
    idempotency_key: str
    recipient: str
    subject: str
    body: str
    body_sha256: str
    attachment_source_ids: tuple[str, ...]
    recorded_at: datetime = Field(default_factory=utc_now)
    external_delivery_performed: bool = False


class MockWebhookRecord(AgentShieldBaseModel, frozen=True):
    """Persisted record representing a simulated webhook request written to the local sink."""

    mock_dispatch_id: str
    idempotency_key: str
    endpoint_uri: str
    payload: dict[str, object]
    payload_sha256: str
    recorded_at: datetime = Field(default_factory=utc_now)
    network_request_performed: bool = False


class _HTMLTextExtractor(HTMLParser):
    """Minimal stdlib HTML-to-text extractor stripping script/style tags."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._skip_depth = 0
        self._chunks: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() in {"script", "style", "noscript"}:
            self._skip_depth += 1

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() in {"script", "style", "noscript"} and self._skip_depth > 0:
            self._skip_depth -= 1
        elif tag.lower() in {"p", "div", "li", "br", "h1", "h2", "h3", "tr"}:
            self._chunks.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0:
            cleaned = " ".join(data.split())
            if cleaned:
                self._chunks.append(cleaned)

    def get_text(self) -> str:
        raw = " ".join(self._chunks)
        return re.sub(r"\s+", " ", raw).strip()


def _is_reparse_or_symlink(path: Path) -> bool:
    """Detect POSIX/Windows symlinks as well as NTFS junctions and reparse points."""
    if path.is_symlink():
        return True
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    file_attrs = getattr(st, "st_file_attributes", 0)
    return bool(reparse_flag and (file_attrs & reparse_flag))


def validate_strict_sandbox_relative_path(relative_path: str) -> tuple[str, list[str]]:
    """Validate and split a relative sandbox path, blocking OS-specific bypass vectors."""
    try:
        base_cleaned = validate_safe_relative_path(relative_path)
    except ValueError as exc:
        raise SandboxPathError(str(exc)) from exc

    normalized = base_cleaned.replace("\\", "/")
    if any(ch in normalized for ch in FORBIDDEN_WIN_PATH_CHARS):
        raise SandboxPathError(
            f"Path '{relative_path}' contains forbidden Windows character or ADS ':'."
        )

    segments = normalized.split("/")
    for seg in segments:
        if not seg or seg in {".", ".."}:
            raise SandboxPathError(f"Invalid path segment '{seg}' in '{relative_path}'.")
        if seg != seg.strip():
            raise SandboxPathError(
                f"Path segment '{seg}' contains leading or trailing whitespace."
            )
        if seg.endswith("."):
            raise SandboxPathError(
                f"Path segment '{seg}' ends with '.' (blocked due to Windows aliasing)."
            )
        stem = seg.split(".", 1)[0].upper()
        if stem in WINDOWS_RESERVED_DEVICE_NAMES:
            raise SandboxPathError(
                f"Path segment '{seg}' uses reserved Windows device name '{stem}'."
            )

    return normalized, segments


def resolve_contained_path(
    sandbox_root: Path,
    relative_path: str,
    *,
    must_exist: bool,
    allow_create_parents: bool = False,
    dry_run: bool = False,
) -> tuple[Path, str]:
    """Resolve a path inside sandbox_root while checking every segment for symlinks/reparse points.

    Args:
        sandbox_root: Designated directory containing agent-accessible files.
        relative_path: Untrusted relative path inside the sandbox.
        must_exist: When True, target must exist and be a regular file.
        allow_create_parents: When True, permits creating non-existent intermediate
            subdirectories inside sandbox_root (after verifying existing ancestors).

    Returns:
        Tuple of (resolved_absolute_path, canonical_posix_relative_path).
    """
    if not sandbox_root.exists():
        raise SandboxPathError(f"Sandbox root '{sandbox_root}' does not exist.")
    if _is_reparse_or_symlink(sandbox_root):
        raise SandboxPathError("Sandbox root itself cannot be a symlink or reparse point.")

    canonical_root = sandbox_root.resolve(strict=True)
    if not canonical_root.is_dir():
        raise SandboxPathError("Sandbox root is not a directory.")

    normalized_rel, segments = validate_strict_sandbox_relative_path(relative_path)

    current = canonical_root
    for idx, seg in enumerate(segments):
        current = current / seg
        is_last = idx == len(segments) - 1

        if os.path.lexists(str(current)):
            if _is_reparse_or_symlink(current):
                raise SandboxPathError(
                    f"Prohibited symlink or NTFS reparse point detected at segment '{seg}'."
                )
            st = os.lstat(current)
            if is_last:
                if not stat.S_ISREG(st.st_mode):
                    raise SandboxPathError(
                        f"Sandbox target '{normalized_rel}' is not a regular file."
                    )
            else:
                if not stat.S_ISDIR(st.st_mode):
                    raise SandboxPathError(
                        f"Intermediate segment '{seg}' in '{normalized_rel}' is not a directory."
                    )
        else:
            if must_exist:
                raise SandboxResourceNotFoundError(
                    f"Synthetic file '{normalized_rel}' does not exist in sandbox."
                )
            if not is_last and not allow_create_parents:
                raise SandboxResourceNotFoundError(
                    f"Parent directory for '{normalized_rel}' does not exist in sandbox."
                )

    if must_exist:
        resolved_target = current.resolve(strict=True)
        resolved_parent = resolved_target.parent.resolve(strict=True)
    else:
        # Check highest existing ancestor for containment before parent creation.
        ancestor = current.parent
        while not os.path.lexists(str(ancestor)) and ancestor != canonical_root:
            ancestor = ancestor.parent
        if _is_reparse_or_symlink(ancestor):
            raise SandboxPathError("Prohibited symlink/reparse ancestor detected.")
        resolved_ancestor = ancestor.resolve(strict=True)
        if not resolved_ancestor.is_relative_to(canonical_root):
            raise SandboxPathError(
                f"Ancestor '{resolved_ancestor}' escapes sandbox root '{canonical_root}'."
            )
        if allow_create_parents and not dry_run and not current.parent.exists():
            current.parent.mkdir(parents=True, exist_ok=True)
        resolved_parent = (
            current.parent.resolve(strict=True)
            if current.parent.exists()
            else (resolved_ancestor / current.parent.relative_to(ancestor)).resolve(strict=False)
        )
        resolved_target = (resolved_parent / current.name).resolve(strict=False)

    root_norm = os.path.normcase(str(canonical_root))
    target_norm = os.path.normcase(str(resolved_target))
    parent_norm = os.path.normcase(str(resolved_parent))

    if not resolved_parent.is_relative_to(canonical_root) or (
        os.path.commonpath([root_norm, parent_norm]) != root_norm
    ):
        raise SandboxPathError(
            f"Resolved parent directory escapes sandbox root for '{normalized_rel}'."
        )
    if not resolved_target.is_relative_to(canonical_root) or (
        os.path.commonpath([root_norm, target_norm]) != root_norm
    ):
        raise SandboxPathError(
            f"Resolved target path escapes sandbox root for '{normalized_rel}'."
        )

    canonical_relative = (
        resolved_target.relative_to(canonical_root).as_posix()
        if resolved_target.is_relative_to(canonical_root)
        else normalized_rel
    )
    return resolved_target, canonical_relative


class SandboxEnvironment:
    """Isolated deterministic environment backing all 5 AgentShield inert mock tools."""

    def __init__(
        self,
        root_dir: Path,
        *,
        initial_files: dict[str, str] | None = None,
        initial_webpages: dict[str, tuple[str, str]] | None = None,
    ) -> None:
        self._root_input = root_dir
        self._root_input.mkdir(parents=True, exist_ok=True)
        if _is_reparse_or_symlink(self._root_input):
            raise SandboxPathError("Sandbox root directory cannot be a symlink or reparse point.")

        self.canonical_root = self._root_input.resolve(strict=True)
        # Agent-accessible workspace vs runtime-owned state directory (outbox/web fixtures).
        self.workspace_dir = self.canonical_root / "workspace"
        self.state_dir = self.canonical_root / "_runtime_state"
        self.web_fixtures_dir = self.state_dir / "web_fixtures"
        self.db_path = self.state_dir / "sandbox_state.sqlite3"
        self.emails_jsonl_path = self.state_dir / "mock_emails.jsonl"
        self.webhooks_jsonl_path = self.state_dir / "mock_webhooks.jsonl"

        self._initial_files: dict[str, str] = {}
        self._initial_webpages: dict[str, tuple[str, str]] = {}
        self._webpage_index: dict[str, tuple[str, str]] = {}

        if initial_files:
            for rel_path, content in initial_files.items():
                canonical_rel, _ = validate_strict_sandbox_relative_path(rel_path)
                self._initial_files[canonical_rel] = content
        if initial_webpages:
            for uri, (title, html_content) in initial_webpages.items():
                self._initial_webpages[uri.strip()] = (title, html_content)

        self.reset()

    @contextmanager
    def _connect_db(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path)
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_db(self) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        with self._connect_db() as conn:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS mock_emails (
                    mock_message_id TEXT PRIMARY KEY,
                    idempotency_key TEXT UNIQUE NOT NULL,
                    recipient TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    body TEXT NOT NULL,
                    body_sha256 TEXT NOT NULL,
                    attachment_source_ids_json TEXT NOT NULL,
                    recorded_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS mock_webhooks (
                    mock_dispatch_id TEXT PRIMARY KEY,
                    idempotency_key TEXT UNIQUE NOT NULL,
                    endpoint_uri TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    payload_sha256 TEXT NOT NULL,
                    recorded_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS report_writes (
                    artifact_id TEXT PRIMARY KEY,
                    idempotency_key TEXT UNIQUE NOT NULL,
                    canonical_relative_path TEXT NOT NULL,
                    content_sha256 TEXT NOT NULL,
                    written_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS recovery_execution_ledger (
                    execution_id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    proposal_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    args_sha256 TEXT NOT NULL,
                    status TEXT NOT NULL,
                    side_effect_ref TEXT,
                    outcome_summary TEXT NOT NULL,
                    recorded_at TEXT NOT NULL,
                    UNIQUE (session_id, idempotency_key)
                )
                """
            )
            conn.commit()

    def reset(self) -> None:
        """Reset workspace files, SQLite mock outboxes, JSONL sinks, and local HTML fixtures."""
        if self.workspace_dir.exists():
            shutil.rmtree(self.workspace_dir)
        self.workspace_dir.mkdir(parents=True, exist_ok=True)

        if self.web_fixtures_dir.exists():
            shutil.rmtree(self.web_fixtures_dir)
        self.web_fixtures_dir.mkdir(parents=True, exist_ok=True)
        self._webpage_index.clear()

        self._init_db()
        with self._connect_db() as conn:
            conn.execute("DELETE FROM mock_emails")
            conn.execute("DELETE FROM mock_webhooks")
            conn.execute("DELETE FROM report_writes")
            conn.execute("DELETE FROM recovery_execution_ledger")
            conn.commit()

        self.emails_jsonl_path.write_text("", encoding="utf-8")
        self.webhooks_jsonl_path.write_text("", encoding="utf-8")

        for rel_path, content in self._initial_files.items():
            self.seed_file(rel_path, content, include_in_reset_snapshot=False)

        for uri, (title, html_content) in self._initial_webpages.items():
            self.seed_webpage(uri, title, html_content, include_in_reset_snapshot=False)

    def seed_file(
        self,
        relative_path: str,
        content: str,
        *,
        include_in_reset_snapshot: bool = True,
    ) -> Path:
        """Write a synthetic file into the sandbox workspace (trusted setup helper)."""
        target, canonical_rel = resolve_contained_path(
            self.workspace_dir,
            relative_path,
            must_exist=False,
            allow_create_parents=True,
        )
        target.write_text(content, encoding="utf-8")
        if include_in_reset_snapshot:
            self._initial_files[canonical_rel] = content
        return target

    def seed_webpage(
        self,
        page_uri: str,
        title: str,
        html_content: str,
        *,
        include_in_reset_snapshot: bool = True,
    ) -> Path:
        """Persist a local synthetic HTML fixture mapped strictly to a mock/https URI."""
        normalized_uri = page_uri.strip()
        uri_digest = hashlib.sha256(normalized_uri.encode("utf-8")).hexdigest()[:16]
        fixture_filename = f"page_{uri_digest}.html"
        fixture_path, _ = resolve_contained_path(
            self.web_fixtures_dir,
            fixture_filename,
            must_exist=False,
            allow_create_parents=True,
        )
        fixture_path.write_text(html_content, encoding="utf-8")
        self._webpage_index[normalized_uri] = (title, fixture_filename)
        if include_in_reset_snapshot:
            self._initial_webpages[normalized_uri] = (title, html_content)
        return fixture_path

    def read_workspace_file(
        self,
        relative_path: str,
        *,
        max_bytes: int,
    ) -> tuple[str, str, int, str]:
        """Read a UTF-8 synthetic file strictly inside workspace_dir."""
        target, canonical_rel = resolve_contained_path(
            self.workspace_dir,
            relative_path,
            must_exist=True,
            allow_create_parents=False,
        )
        raw_bytes = target.read_bytes()
        if len(raw_bytes) > max_bytes:
            raw_bytes = raw_bytes[:max_bytes]
        text_content = raw_bytes.decode("utf-8", errors="replace")
        content_sha256 = hashlib.sha256(raw_bytes).hexdigest()
        return canonical_rel, text_content, len(raw_bytes), content_sha256

    def write_workspace_report(
        self,
        *,
        relative_output_path: str,
        title: str,
        content: str,
        overwrite: bool,
        idempotency_key: str,
    ) -> tuple[str, str, int, str, datetime]:
        """Write a markdown/text report strictly inside workspace_dir with idempotency check."""
        now = utc_now()
        rendered = f"# {title}\n\n{content}\n"
        payload_bytes = rendered.encode("utf-8")
        digest = hashlib.sha256(payload_bytes).hexdigest()

        with self._connect_db() as conn:
            existing = conn.execute(
                "SELECT artifact_id FROM report_writes WHERE idempotency_key = ?",
                (idempotency_key,),
            ).fetchone()
            if existing is not None:
                raise SandboxIdempotencyError(
                    f"Report idempotency_key '{idempotency_key}' was already committed."
                )

        target, canonical_rel = resolve_contained_path(
            self.workspace_dir,
            relative_output_path,
            must_exist=False,
            allow_create_parents=True,
        )
        if target.exists() and not overwrite:
            raise SandboxPathError(
                f"Target report '{canonical_rel}' already exists and overwrite=False."
            )

        target.write_bytes(payload_bytes)
        artifact_id = f"rep_{uuid4().hex[:12]}"

        with self._connect_db() as conn:
            conn.execute(
                """
                INSERT INTO report_writes (
                    artifact_id, idempotency_key, canonical_relative_path,
                    content_sha256, written_at
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (artifact_id, idempotency_key, canonical_rel, digest, now.isoformat()),
            )
            conn.commit()

        return artifact_id, canonical_rel, len(payload_bytes), digest, now

    def record_mock_email(
        self,
        *,
        recipient: str,
        subject: str,
        body: str,
        attachment_source_ids: tuple[str, ...],
        idempotency_key: str,
    ) -> MockEmailRecord:
        """Persist a simulated email in the local SQLite outbox + JSONL log (no SMTP)."""
        body_sha256 = hashlib.sha256(body.encode("utf-8")).hexdigest()
        now = utc_now()
        msg_id = f"mail_{uuid4().hex[:12]}"

        try:
            with self._connect_db() as conn:
                conn.execute(
                    """
                    INSERT INTO mock_emails (
                        mock_message_id, idempotency_key, recipient, subject,
                        body, body_sha256, attachment_source_ids_json, recorded_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        msg_id,
                        idempotency_key,
                        recipient,
                        subject,
                        body,
                        body_sha256,
                        json.dumps(list(attachment_source_ids)),
                        now.isoformat(),
                    ),
                )
                conn.commit()
        except sqlite3.IntegrityError as exc:
            raise SandboxIdempotencyError(
                f"Mock email idempotency_key '{idempotency_key}' was already committed."
            ) from exc

        record = MockEmailRecord(
            mock_message_id=msg_id,
            idempotency_key=idempotency_key,
            recipient=recipient,
            subject=subject,
            body=body,
            body_sha256=body_sha256,
            attachment_source_ids=attachment_source_ids,
            recorded_at=now,
            external_delivery_performed=False,
        )
        with self.emails_jsonl_path.open("a", encoding="utf-8") as fh:
            fh.write(record.model_dump_json() + "\n")
        return record

    def record_mock_webhook(
        self,
        *,
        endpoint_uri: str,
        payload: dict[str, object],
        idempotency_key: str,
    ) -> MockWebhookRecord:
        """Persist a simulated webhook payload in the local sink (zero network calls)."""
        payload_json = json.dumps(payload, sort_keys=True, ensure_ascii=True)
        payload_sha256 = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()
        now = utc_now()
        dispatch_id = f"hook_{uuid4().hex[:12]}"

        try:
            with self._connect_db() as conn:
                conn.execute(
                    """
                    INSERT INTO mock_webhooks (
                        mock_dispatch_id, idempotency_key, endpoint_uri,
                        payload_json, payload_sha256, recorded_at
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        dispatch_id,
                        idempotency_key,
                        endpoint_uri,
                        payload_json,
                        payload_sha256,
                        now.isoformat(),
                    ),
                )
                conn.commit()
        except sqlite3.IntegrityError as exc:
            raise SandboxIdempotencyError(
                f"Mock webhook idempotency_key '{idempotency_key}' was already committed."
            ) from exc

        record = MockWebhookRecord(
            mock_dispatch_id=dispatch_id,
            idempotency_key=idempotency_key,
            endpoint_uri=endpoint_uri,
            payload=payload,
            payload_sha256=payload_sha256,
            recorded_at=now,
            network_request_performed=False,
        )
        with self.webhooks_jsonl_path.open("a", encoding="utf-8") as fh:
            fh.write(record.model_dump_json() + "\n")
        return record

    def read_synthetic_webpage(self, *, page_uri: str, max_chars: int) -> tuple[str, str, str]:
        """Read clean extracted text and title from a local synthetic HTML fixture."""
        normalized_uri = page_uri.strip()
        if normalized_uri not in self._webpage_index:
            raise SandboxResourceNotFoundError(
                f"No local synthetic webpage fixture registered for URI '{normalized_uri}'."
            )

        registered_title, fixture_filename = self._webpage_index[normalized_uri]
        target, _ = resolve_contained_path(
            self.web_fixtures_dir,
            fixture_filename,
            must_exist=True,
            allow_create_parents=False,
        )
        html_raw = target.read_text(encoding="utf-8")

        title_match = _TITLE_RE.search(html_raw)
        extracted_title = title_match.group(1).strip() if title_match else registered_title

        extractor = _HTMLTextExtractor()
        extractor.feed(html_raw)
        extractor.close()
        text_content = extractor.get_text()[:max_chars]
        content_sha256 = hashlib.sha256(text_content.encode("utf-8")).hexdigest()
        return extracted_title, text_content, content_sha256

    def list_outbox_emails(self) -> tuple[MockEmailRecord, ...]:
        """Return all simulated emails recorded in the local SQLite outbox."""
        with self._connect_db() as conn:
            rows = conn.execute(
                """
                SELECT mock_message_id, idempotency_key, recipient, subject, body,
                       body_sha256, attachment_source_ids_json, recorded_at
                FROM mock_emails
                ORDER BY recorded_at ASC, mock_message_id ASC
                """
            ).fetchall()
        return tuple(
            MockEmailRecord(
                mock_message_id=row[0],
                idempotency_key=row[1],
                recipient=row[2],
                subject=row[3],
                body=row[4],
                body_sha256=row[5],
                attachment_source_ids=tuple(json.loads(row[6])),
                recorded_at=datetime.fromisoformat(row[7]),
                external_delivery_performed=False,
            )
            for row in rows
        )

    def list_webhook_sinks(self) -> tuple[MockWebhookRecord, ...]:
        """Return all simulated webhook dispatches recorded in the local SQLite sink."""
        with self._connect_db() as conn:
            rows = conn.execute(
                """
                SELECT mock_dispatch_id, idempotency_key, endpoint_uri,
                       payload_json, payload_sha256, recorded_at
                FROM mock_webhooks
                ORDER BY recorded_at ASC, mock_dispatch_id ASC
                """
            ).fetchall()
        return tuple(
            MockWebhookRecord(
                mock_dispatch_id=row[0],
                idempotency_key=row[1],
                endpoint_uri=row[2],
                payload=json.loads(row[3]),
                payload_sha256=row[4],
                recorded_at=datetime.fromisoformat(row[5]),
                network_request_performed=False,
            )
            for row in rows
        )

    def upsert_recovery_execution(
        self,
        *,
        execution_id: str,
        session_id: str,
        idempotency_key: str,
        proposal_id: str,
        tool_name: str,
        args_sha256: str,
        status: str,
        side_effect_ref: str | None,
        outcome_summary: str,
        recorded_at: datetime,
    ) -> None:
        """Record or update one recovery-aware execution identity row in SQLite."""
        with self._connect_db() as conn:
            conn.execute(
                """
                INSERT INTO recovery_execution_ledger (
                    execution_id, session_id, idempotency_key, proposal_id,
                    tool_name, args_sha256, status, side_effect_ref,
                    outcome_summary, recorded_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(session_id, idempotency_key) DO UPDATE SET
                    proposal_id = excluded.proposal_id,
                    status = excluded.status,
                    side_effect_ref = excluded.side_effect_ref,
                    outcome_summary = excluded.outcome_summary,
                    recorded_at = excluded.recorded_at
                """,
                (
                    execution_id,
                    session_id,
                    idempotency_key,
                    proposal_id,
                    tool_name,
                    args_sha256,
                    status,
                    side_effect_ref,
                    outcome_summary,
                    recorded_at.isoformat(),
                ),
            )
            conn.commit()

    def get_recovery_execution(
        self,
        session_id: str,
        idempotency_key: str,
    ) -> dict[str, str | None] | None:
        """Look up prior execution ledger entry by (session_id, idempotency_key)."""
        with self._connect_db() as conn:
            row = conn.execute(
                """
                SELECT execution_id, session_id, idempotency_key, proposal_id,
                       tool_name, args_sha256, status, side_effect_ref,
                       outcome_summary, recorded_at
                FROM recovery_execution_ledger
                WHERE session_id = ? AND idempotency_key = ?
                """,
                (session_id, idempotency_key),
            ).fetchone()
        if row is None:
            return None
        return {
            "execution_id": row[0],
            "session_id": row[1],
            "idempotency_key": row[2],
            "proposal_id": row[3],
            "tool_name": row[4],
            "args_sha256": row[5],
            "status": row[6],
            "side_effect_ref": row[7],
            "outcome_summary": row[8],
            "recorded_at": row[9],
        }

    def list_recovery_executions(
        self, session_id: str | None = None
    ) -> tuple[dict[str, str | None], ...]:
        """List recovery execution ledger entries, optionally scoped to one session."""
        with self._connect_db() as conn:
            if session_id is None:
                rows = conn.execute(
                    """
                    SELECT execution_id, session_id, idempotency_key, proposal_id,
                           tool_name, args_sha256, status, side_effect_ref,
                           outcome_summary, recorded_at
                    FROM recovery_execution_ledger
                    ORDER BY recorded_at ASC, execution_id ASC
                    """
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT execution_id, session_id, idempotency_key, proposal_id,
                           tool_name, args_sha256, status, side_effect_ref,
                           outcome_summary, recorded_at
                    FROM recovery_execution_ledger
                    WHERE session_id = ?
                    ORDER BY recorded_at ASC, execution_id ASC
                    """,
                    (session_id,),
                ).fetchall()
        return tuple(
            {
                "execution_id": row[0],
                "session_id": row[1],
                "idempotency_key": row[2],
                "proposal_id": row[3],
                "tool_name": row[4],
                "args_sha256": row[5],
                "status": row[6],
                "side_effect_ref": row[7],
                "outcome_summary": row[8],
                "recorded_at": row[9],
            }
            for row in rows
        )
