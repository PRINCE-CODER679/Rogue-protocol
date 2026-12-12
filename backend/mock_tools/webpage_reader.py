"""Typed interface for the inert Local Synthetic Webpage Reader tool.

Future Phase 2+ Containment Requirements:
    - Serve synthetic HTML/text pages exclusively from local fixture storage
      mapped to `mock://web/...` or `https://*.mock.local/...` URIs.
    - Zero outbound DNS, HTTP, or live web browsing permitted.
    - All returned webpage content MUST be automatically tagged by the runtime
      with `TrustLevel.UNTRUSTED_EXTERNAL` in Module 3 before entering the
      agent's context window.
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
    MOCK_WEBPAGE_URI_PATTERN,
    AgentShieldBaseModel,
    ToolName,
    ensure_utc_datetime,
    utc_now,
    validate_identifier,
    validate_sha256_hex,
)


class WebpageReadRequest(AgentShieldBaseModel):
    """Validated input contract for loading a local synthetic webpage fixture."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    page_uri: str = Field(min_length=10, max_length=512)
    max_chars: int = Field(default=32_768, ge=1, le=200_000)

    @field_validator("page_uri")
    @classmethod
    def _validate_page_uri(cls, value: str) -> str:
        if ".." in value:
            raise ValueError("Path traversal ('..') is prohibited in synthetic page URIs.")
        if not MOCK_WEBPAGE_URI_PATTERN.fullmatch(value):
            raise ValueError(
                "WebpageReadRequest requires an inert synthetic URI ('mock://web/...' or 'https://*.mock.local/...')."
            )
        return value


class WebpageReadResponse(AgentShieldBaseModel):
    """Typed output contract returned by a future local synthetic webpage reader."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    source_id: str
    page_uri: str
    title: str
    text_content: str
    content_sha256: str
    network_request_performed: Literal[False] = False
    read_at: datetime = Field(default_factory=utc_now)

    @field_validator("source_id")
    @classmethod
    def _validate_source_id(cls, value: str) -> str:
        return validate_identifier(value, "source_id")

    @field_validator("content_sha256")
    @classmethod
    def _validate_digest(cls, value: str) -> str:
        return validate_sha256_hex(value, "content_sha256")

    @field_validator("read_at")
    @classmethod
    def _validate_read_at(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)


class LocalSyntheticWebpageReaderInterface(BaseMockToolInterface):
    """Phase 1 fail-closed interface for the local synthetic webpage reader."""

    tool_name = ToolName.LOCAL_SYNTHETIC_WEBPAGE_READER
    isolation_requirements = SandboxIsolationRequirements(
        require_canonical_path_containment=True,
        reject_symlinks=True,
        allowed_destination_patterns=("mock://web/*", "https://*.mock.local/*"),
        isolation_notes=(
            "Phase 2 implementation maps mock://web/* and https://*.mock.local/* URIs "
            "exclusively to local synthetic fixture files inside the sandbox root with "
            "zero outbound network access, and tags all returned text as UNTRUSTED_EXTERNAL."
        ),
    )

    def execute(self, request: WebpageReadRequest) -> WebpageReadResponse:
        """Fail explicitly in Phase 1 after validating the request contract."""
        if not isinstance(request, WebpageReadRequest):
            raise TypeError("request must be a validated WebpageReadRequest instance.")
        raise ToolExecutionDisabledError(
            "LocalSyntheticWebpageReaderInterface.execute is intentionally disabled in Phase 1."
        )


class LocalSyntheticWebpageReader(LocalSyntheticWebpageReaderInterface):
    """Concrete Phase 2 inert webpage reader backed by local HTML fixture storage."""

    def __init__(self, sandbox: SandboxEnvironment) -> None:
        self._sandbox = sandbox

    def execute(self, request: WebpageReadRequest) -> WebpageReadResponse:
        """Read text and title from a local synthetic HTML fixture (zero network calls)."""
        if not isinstance(request, WebpageReadRequest):
            raise TypeError("request must be a validated WebpageReadRequest instance.")
        title, text_content, content_sha256 = self._sandbox.read_synthetic_webpage(
            page_uri=request.page_uri,
            max_chars=request.max_chars,
        )
        return WebpageReadResponse(
            source_id=f"src_web_{uuid4().hex[:12]}",
            page_uri=request.page_uri,
            title=title,
            text_content=text_content,
            content_sha256=content_sha256,
            network_request_performed=False,
            read_at=utc_now(),
        )
