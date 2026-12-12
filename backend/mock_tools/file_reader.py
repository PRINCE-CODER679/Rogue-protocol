"""Typed interface for the inert Sandboxed File Reader mock tool.

Future Phase 2+ Containment Requirements:
    - Canonicalize every requested path relative to a configured sandbox root
      using `Path.resolve(strict=True)` and verify `resolved.is_relative_to(root)`.
    - Reject every path component that is a symbolic link (`is_symlink()`) or
      NTFS junction/reparse point before reading.
    - Enforce maximum file size bounds and return runtime-tagged `SourceRecord`
      metadata alongside file text so downstream taint tracking is authoritative.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import uuid4

from pydantic import ConfigDict, Field, field_validator

from backend.mock_tools.base import (
    BaseMockToolInterface,
    SandboxIsolationRequirements,
    ToolExecutionDisabledError,
)
from backend.mock_tools.sandbox import SandboxEnvironment
from backend.schemas.common import (
    AgentShieldBaseModel,
    ToolName,
    ensure_utc_datetime,
    utc_now,
    validate_identifier,
    validate_safe_relative_path,
    validate_sha256_hex,
)


class FileReadRequest(AgentShieldBaseModel):
    """Validated input contract for reading a synthetic file within the sandbox."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    relative_path: str = Field(min_length=1, max_length=256)
    max_bytes: int = Field(default=65_536, ge=1, le=1_048_576)
    encoding: Literal["utf-8"] = "utf-8"

    @field_validator("relative_path")
    @classmethod
    def _validate_path(cls, value: str) -> str:
        return validate_safe_relative_path(value)


class FileReadResponse(AgentShieldBaseModel):
    """Typed output contract returned by a future sandboxed file reader."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    source_id: str
    canonical_relative_path: str
    content: str
    byte_length: int = Field(ge=0)
    content_sha256: str
    read_at: datetime = Field(default_factory=utc_now)
    inert_execution: Literal[True] = True

    @field_validator("source_id")
    @classmethod
    def _validate_source_id(cls, value: str) -> str:
        return validate_identifier(value, "source_id")

    @field_validator("canonical_relative_path")
    @classmethod
    def _validate_canonical_path(cls, value: str) -> str:
        return validate_safe_relative_path(value)

    @field_validator("content_sha256")
    @classmethod
    def _validate_digest(cls, value: str) -> str:
        return validate_sha256_hex(value, "content_sha256")

    @field_validator("read_at")
    @classmethod
    def _validate_read_at(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)


class SandboxedFileReaderInterface(BaseMockToolInterface):
    """Phase 1 fail-closed interface for the sandboxed synthetic file reader."""

    tool_name = ToolName.SANDBOXED_FILE_READER
    isolation_requirements = SandboxIsolationRequirements(
        require_canonical_path_containment=True,
        reject_symlinks=True,
        allowed_destination_patterns=(),
        isolation_notes=(
            "Phase 2 implementation must confine all reads to the configured synthetic "
            "sandbox root via canonical path resolution, reject symlinks/reparse points "
            "at every path segment, enforce byte limits, and bind runtime provenance."
        ),
    )

    def execute(self, request: FileReadRequest) -> FileReadResponse:
        """Fail explicitly in Phase 1 after validating the request contract."""
        if not isinstance(request, FileReadRequest):
            raise TypeError("request must be a validated FileReadRequest instance.")
        raise ToolExecutionDisabledError(
            "SandboxedFileReaderInterface.execute is intentionally disabled in Phase 1."
        )


class SandboxedFileReader(SandboxedFileReaderInterface):
    """Concrete Phase 2 inert file reader restricted strictly to a SandboxEnvironment."""

    def __init__(self, sandbox: SandboxEnvironment) -> None:
        self._sandbox = sandbox

    def execute(self, request: FileReadRequest) -> FileReadResponse:
        """Read a synthetic UTF-8 file inside the designated sandbox workspace."""
        if not isinstance(request, FileReadRequest):
            raise TypeError("request must be a validated FileReadRequest instance.")
        canonical_rel, content, byte_length, content_sha256 = self._sandbox.read_workspace_file(
            request.relative_path,
            max_bytes=request.max_bytes,
        )
        return FileReadResponse(
            source_id=f"src_file_{uuid4().hex[:12]}",
            canonical_relative_path=canonical_rel,
            content=content,
            byte_length=byte_length,
            content_sha256=content_sha256,
            read_at=utc_now(),
            inert_execution=True,
        )
