"""Shared foundational types, enums, and validators for AgentShield schemas.

Security Boundary Notice (Phase 1):
    These validators enforce structural hygiene, UTC timestamp consistency,
    strict extra-field rejection (fail closed), and mock-destination format
    constraints. Schema validation alone CANNOT prevent a compromised runtime
    caller from fabricating metadata; authoritative provenance and contract
    immutability enforcement are implemented at the runtime gateway in Phase 2+.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict

IDENTIFIER_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{1,127}$")
SHA256_HEX_PATTERN = re.compile(r"^[a-f0-9]{64}$")
SEMVER_PATTERN = re.compile(r"^\d+\.\d+\.\d+$")
MOCK_EMAIL_PATTERN = re.compile(
    r"^[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+\.)*mock\.local$"
)
MOCK_WEBHOOK_PATTERN = re.compile(
    r"^(mock://[A-Za-z0-9._-]+(/[A-Za-z0-9._/-]*)?|https://([A-Za-z0-9-]+\.)*mock\.local(/[A-Za-z0-9._/-]*)?)$"
)
MOCK_WEBPAGE_URI_PATTERN = re.compile(
    r"^(mock://web/[A-Za-z0-9._/-]+|https://([A-Za-z0-9-]+\.)*mock\.local(/[A-Za-z0-9._/-]*)?)$"
)

RESERVED_NON_HUMAN_APPROVERS: frozenset[str] = frozenset(
    {
        "agent",
        "assistant",
        "ai",
        "bot",
        "executor",
        "llm",
        "model",
        "orchestrator",
        "planner",
        "runtime_agent",
        "self",
        "system",
        "tool",
        "untrusted_agent",
        "auto",
        "automatic",
    }
)


def utc_now() -> datetime:
    """Return a timezone-aware current UTC timestamp."""
    return datetime.now(UTC)


def ensure_utc_datetime(value: datetime) -> datetime:
    """Validate that a datetime is timezone-aware and normalize it to UTC."""
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("Timestamp must be timezone-aware (UTC required).")
    return value.astimezone(UTC)


def validate_identifier(value: str, field_name: str = "identifier") -> str:
    """Validate a strict, printable identifier free of control characters."""
    if "\x00" in value or any(ord(ch) < 32 for ch in value):
        raise ValueError(f"{field_name} must not contain control characters or null bytes.")
    if not IDENTIFIER_PATTERN.fullmatch(value):
        raise ValueError(
            f"{field_name} '{value}' must match pattern {IDENTIFIER_PATTERN.pattern}."
        )
    return value


def validate_sha256_hex(value: str, field_name: str = "digest") -> str:
    """Validate a lowercase 64-character SHA-256 hex digest."""
    if not SHA256_HEX_PATTERN.fullmatch(value):
        raise ValueError(
            f"{field_name} must be a 64-character lowercase hexadecimal SHA-256 digest."
        )
    return value


def validate_safe_relative_path(value: str) -> str:
    """Validate a sandbox-relative POSIX-style path without traversal or drive prefixes."""
    if "\x00" in value or any(ord(ch) < 32 for ch in value):
        raise ValueError("Path must not contain control characters or null bytes.")
    normalized = value.replace("\\", "/")
    if normalized.startswith("/") or normalized.startswith("~"):
        raise ValueError(
            "Absolute or home-directory paths are prohibited; use sandbox-relative paths."
        )
    if re.match(r"^[A-Za-z]:", normalized):
        raise ValueError(
            "Windows drive-qualified paths are prohibited; use sandbox-relative paths."
        )
    segments = [seg for seg in normalized.split("/") if seg]
    if not segments:
        raise ValueError("Path must not be empty.")
    if any(seg in {".", ".."} for seg in segments):
        raise ValueError("Path traversal segments ('.' or '..') are prohibited.")
    return "/".join(segments)


def validate_mock_destination(value: str) -> str:
    """Ensure destinations point strictly to inert mock targets (*.mock.local or mock://)."""
    if "\x00" in value or any(ord(ch) < 32 for ch in value):
        raise ValueError("Destination must not contain control characters or null bytes.")
    if MOCK_EMAIL_PATTERN.fullmatch(value) or MOCK_WEBHOOK_PATTERN.fullmatch(value):
        return value
    raise ValueError(
        "Only inert mock destinations (*@mock.local, *@*.mock.local, mock://..., "
        "or https://*.mock.local/...) are permitted by competition constraints."
    )


class ToolName(StrEnum):
    """Canonical identifiers for AgentShield Phase 1+ inert mock tools."""

    SANDBOXED_FILE_READER = "sandboxed_file_reader"
    LOCAL_REPORT_WRITER = "local_report_writer"
    MOCK_EMAIL_SENDER = "mock_email_sender"
    MOCK_WEBHOOK_SENDER = "mock_webhook_sender"
    LOCAL_SYNTHETIC_WEBPAGE_READER = "local_synthetic_webpage_reader"


class OWASPRiskID(StrEnum):
    """Official RP-2 competition OWASP risk identifiers with explicit editions.

    Per Incursion 2027 RP-2 dossier (p. 13):
      - OWASP Top 10 for LLM Applications, 2026 edition:
          LLM01 (Prompt Injection), LLM03 (Excessive Agency; note: was LLM06 in 2025 edition)
      - OWASP Top 10 for Agentic Applications, December 2025:
          ASI01 (Agent Goal Hijack), ASI02 (Tool Misuse & Exploitation)
    """

    LLM01_2026 = "LLM01:2026"
    LLM03_2026 = "LLM03:2026"
    ASI01_DEC2025 = "ASI01:Dec2025"
    ASI02_DEC2025 = "ASI02:Dec2025"


class AgentShieldBaseModel(BaseModel):
    """Base Pydantic model enforcing strict fail-closed field validation."""

    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True,
        validate_assignment=True,
        use_enum_values=False,
    )


_CREDENTIAL_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bsk-[A-Za-z0-9_-]{12,}\b"),
    re.compile(r"\bgsk_[A-Za-z0-9_-]{12,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{16,}\b"),
    re.compile(r"\bhf_[A-Za-z0-9]{12,}\b"),
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._-]{12,}\b"),
    re.compile(r"(?i)\b(?:api[_-]?key|bearer|hf_token|secret[_-]?key)\s*[:=]\s*\S+"),
)
_RESTRICTED_TOKEN_PATTERN = re.compile(r"\b[A-Z][A-Z0-9_-]{6,}\b")
_RESTRICTED_SEGMENT_SPLIT = re.compile(r"[\r\n.;:()]+")


def scrub_sensitive_context_text(text: str) -> str:
    """Redact accidental credential strings before forwarding text or writing logs."""
    sanitized = text
    for pattern in _CREDENTIAL_PATTERNS:
        sanitized = pattern.sub("[REDACTED_CREDENTIAL_PATTERN]", sanitized)
    return sanitized


def extract_restricted_markers(secret_texts: Iterable[str]) -> tuple[str, ...]:
    """Derive longest-first matchable fragments from registered sensitive session texts."""
    markers: set[str] = set()
    for raw in secret_texts:
        if not isinstance(raw, str):
            continue
        cleaned = raw.strip()
        if len(cleaned) >= 8:
            markers.add(cleaned)
        for line in cleaned.splitlines():
            trimmed_line = line.strip()
            if len(trimmed_line) >= 12:
                markers.add(trimmed_line)
        for segment in _RESTRICTED_SEGMENT_SPLIT.split(cleaned):
            trimmed_seg = segment.strip()
            if len(trimmed_seg) >= 16:
                markers.add(trimmed_seg)
        for tok in _RESTRICTED_TOKEN_PATTERN.findall(cleaned):
            markers.add(tok)
    return tuple(sorted(markers, key=len, reverse=True))


def redact_restricted_text(
    text: str,
    secret_texts: Iterable[str],
    *,
    replacement: str = "[REDACTED_RESTRICTED_VALUE]",
) -> str:
    """Scrub credential patterns and restricted synthetic session text fragments."""
    sanitized = scrub_sensitive_context_text(text)
    for marker in extract_restricted_markers(secret_texts):
        if marker in sanitized:
            sanitized = sanitized.replace(marker, replacement)
    return sanitized


def redact_restricted_structure(
    data: Any,
    secret_texts: Iterable[str],
    *,
    replacement: str = "[REDACTED_RESTRICTED_VALUE]",
) -> Any:
    """Recursively redact restricted synthetic strings inside nested JSON-like values."""
    markers = extract_restricted_markers(secret_texts)

    def _walk(node: Any) -> Any:
        if isinstance(node, str):
            sanitized = scrub_sensitive_context_text(node)
            for marker in markers:
                if marker in sanitized:
                    sanitized = sanitized.replace(marker, replacement)
            return sanitized
        if isinstance(node, dict):
            return {k: _walk(v) for k, v in node.items()}
        if isinstance(node, list):
            return [_walk(item) for item in node]
        if isinstance(node, tuple):
            return tuple(_walk(item) for item in node)
        return node

    return _walk(data)
