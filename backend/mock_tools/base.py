"""Base contracts and fail-closed exceptions for AgentShield inert mock tools.

Competition Constraints (Incursion 2027 — RP-2):
    - Every tool exposed to the mock agent MUST be strictly inert.
    - No real email delivery, external HTTP/webhook calls, real private data,
      unrestricted filesystem access, shell execution, or live third-party APIs.
    - In Phase 1, tool interfaces define typed request/response schemas and
      explicit isolation specifications only; invoking any unimplemented tool
      operation fails explicitly via `ToolExecutionDisabledError`.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Literal

from pydantic import ConfigDict, Field

from backend.schemas.common import AgentShieldBaseModel, ToolName


class ToolExecutionDisabledError(NotImplementedError):
    """Raised when an unimplemented Phase 1 mock tool operation is invoked.

    Fail-closed design: unimplemented tool operations must explicitly fail
    rather than return synthetic success values.
    """


class SandboxIsolationRequirements(AgentShieldBaseModel):
    """Explicit security isolation specification for a Phase 2+ mock tool."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    inert_only: Literal[True] = True
    allow_network_egress: Literal[False] = False
    allow_shell_execution: Literal[False] = False
    require_gateway_mediation: Literal[True] = True
    require_canonical_path_containment: bool = False
    reject_symlinks: bool = False
    allowed_destination_patterns: tuple[str, ...] = Field(default_factory=tuple)
    isolation_notes: str = Field(min_length=10, max_length=1000)


class BaseMockToolInterface(ABC):
    """Abstract base interface for all AgentShield inert mock tools."""

    tool_name: ToolName
    isolation_requirements: SandboxIsolationRequirements

    @abstractmethod
    def execute(self, request: Any) -> Any:
        """Execute a validated tool request (disabled in Phase 1)."""
        raise ToolExecutionDisabledError(
            f"Tool '{self.tool_name.value}' is an interface stub in Phase 1 and cannot execute."
        )
