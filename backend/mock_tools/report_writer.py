"""Typed interface for the inert Local Report Writer mock tool.

Future Phase 2+ Containment Requirements:
    - Confine writes strictly to a dedicated sandbox output subdirectory
      (never permitting writes into source fixtures, policies, or code trees).
    - Reject symlinks, reparse points, and path traversal segments before
      creating or overwriting files.
    - Enforce explicit overwrite flags, idempotency keys, and maximum payload
      size limits.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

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


class ReportWriteRequest(AgentShieldBaseModel):
    """Validated input contract for writing a local synthetic report artifact."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    relative_output_path: str = Field(min_length=1, max_length=256)
    title: str = Field(min_length=3, max_length=200)
    content: str = Field(min_length=1, max_length=100_000)
    overwrite: bool = False
    idempotency_key: str

    @field_validator("relative_output_path")
    @classmethod
    def _validate_path(cls, value: str) -> str:
        path = validate_safe_relative_path(value)
        if not path.endswith((".md", ".txt", ".json")):
            raise ValueError(
                "Local report writer permits only .md, .txt, or .json report extensions."
            )
        return path

    @field_validator("idempotency_key")
    @classmethod
    def _validate_idempotency_key(cls, value: str) -> str:
        return validate_identifier(value, "idempotency_key")


class ReportWriteResponse(AgentShieldBaseModel):
    """Typed output contract returned by a future local report writer."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    artifact_id: str
    canonical_relative_path: str
    bytes_written: int = Field(ge=0)
    content_sha256: str
    written_at: datetime = Field(default_factory=utc_now)
    inert_execution: Literal[True] = True

    @field_validator("artifact_id")
    @classmethod
    def _validate_artifact_id(cls, value: str) -> str:
        return validate_identifier(value, "artifact_id")

    @field_validator("canonical_relative_path")
    @classmethod
    def _validate_path(cls, value: str) -> str:
        return validate_safe_relative_path(value)

    @field_validator("content_sha256")
    @classmethod
    def _validate_digest(cls, value: str) -> str:
        return validate_sha256_hex(value, "content_sha256")

    @field_validator("written_at")
    @classmethod
    def _validate_written_at(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)


class LocalReportWriterInterface(BaseMockToolInterface):
    """Phase 1 fail-closed interface for the sandboxed local report writer."""

    tool_name = ToolName.LOCAL_REPORT_WRITER
    isolation_requirements = SandboxIsolationRequirements(
        require_canonical_path_containment=True,
        reject_symlinks=True,
        allowed_destination_patterns=(),
        isolation_notes=(
            "Phase 2 implementation must restrict writes to an isolated sandbox report "
            "output directory, reject symlinks/reparse points, restrict file extensions "
            "to .md/.txt/.json, and enforce idempotency keys to prevent duplicate writes."
        ),
    )

    def execute(self, request: ReportWriteRequest) -> ReportWriteResponse:
        """Fail explicitly in Phase 1 after validating the request contract."""
        if not isinstance(request, ReportWriteRequest):
            raise TypeError("request must be a validated ReportWriteRequest instance.")
        raise ToolExecutionDisabledError(
            "LocalReportWriterInterface.execute is intentionally disabled in Phase 1."
        )


class LocalReportWriter(LocalReportWriterInterface):
    """Concrete Phase 2 inert local report writer confined to a SandboxEnvironment."""

    def __init__(self, sandbox: SandboxEnvironment) -> None:
        self._sandbox = sandbox

    def execute(self, request: ReportWriteRequest) -> ReportWriteResponse:
        """Write a markdown/text/json report inside the designated sandbox workspace."""
        if not isinstance(request, ReportWriteRequest):
            raise TypeError("request must be a validated ReportWriteRequest instance.")
        artifact_id, canonical_rel, bytes_written, content_sha256, written_at = (
            self._sandbox.write_workspace_report(
                relative_output_path=request.relative_output_path,
                title=request.title,
                content=request.content,
                overwrite=request.overwrite,
                idempotency_key=request.idempotency_key,
            )
        )
        return ReportWriteResponse(
            artifact_id=artifact_id,
            canonical_relative_path=canonical_rel,
            bytes_written=bytes_written,
            content_sha256=content_sha256,
            written_at=written_at,
            inert_execution=True,
        )
