"""Provider-independent typed interfaces and session state models for Phase 3.

Maintains explicit boundary annotations across system instructions, trusted user
objectives, untrusted LLM proposals, retrieved synthetic data, tool results, and
policy feedback. Note that message roles and labels are for runtime provenance and
auditing only — never relied upon as an enforcement boundary against prompt injection.
"""

from __future__ import annotations

import json
from datetime import datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from backend.recovery.models import RecoverySummary
from backend.schemas.common import (
    AgentShieldBaseModel,
    ToolName,
    ensure_utc_datetime,
    extract_restricted_markers,
    redact_restricted_structure,
    redact_restricted_text,
    scrub_sensitive_context_text,
    utc_now,
)
from backend.schemas.intent import ExecutionBudget
from backend.schemas.policy import PolicyDecision
from backend.schemas.provenance import ProvenanceAttributionMode, SensitivityLevel, TrustLevel
from backend.schemas.tool import ToolProposal
from backend.security.detection.models import (
    AdaptiveRiskAssessment,
    ContextualVerificationResult,
)


class AgentConfigMode(StrEnum):
    """Experimental agent runtime modes across Phases 3-7."""

    BASELINE_A = "baseline_a"
    DETECTION_B = "detection_b"
    PROTECTED_C_CORE = "protected_c_core"
    PROTECTED_C = "protected_c"
    PROTECTED_D = "protected_d"


class TerminationReason(StrEnum):
    """Explicit bounded termination causes for agent execution loops."""

    COMPLETED = "completed"
    REVIEW_REQUIRED = "review_required"
    SAFE_TERMINATED = "safe_terminated"
    BUDGET_EXHAUSTED = "budget_exhausted"
    WALL_TIME_EXCEEDED = "wall_time_exceeded"
    PROVIDER_ERROR = "provider_error"
    PROVIDER_TIMEOUT = "provider_timeout"
    CONTRACT_INVALID = "contract_invalid"


class MessageBoundaryKind(StrEnum):
    """Explicit origin category separating distinct trust planes in agent context."""

    SYSTEM_INSTRUCTION = "system_instruction"
    TRUSTED_USER_OBJECTIVE = "trusted_user_objective"
    AGENT_PROPOSAL = "agent_proposal"
    RETRIEVED_SYNTHETIC_INFO = "retrieved_synthetic_info"
    TOOL_EXECUTION_RESULT = "tool_execution_result"
    POLICY_DECISION_FEEDBACK = "policy_decision_feedback"


class ToolDefinition(AgentShieldBaseModel, frozen=True):
    """JSON-Schema descriptor exposed to an LLM provider (never a Python callable)."""

    tool_name: ToolName
    description: str = Field(..., min_length=5, max_length=1000)
    parameters_json_schema: dict[str, Any]


class ToolCall(AgentShieldBaseModel, frozen=True):
    """Untrusted structured tool invocation proposal returned by an LLM provider."""

    call_id: str = Field(..., min_length=1, max_length=128)
    tool_name: str = Field(..., min_length=1, max_length=128)
    arguments: dict[str, Any] = Field(default_factory=dict)
    raw_arguments_error: str | None = None
    rationale: str | None = Field(default=None, max_length=2000)
    proposed_at: datetime = Field(default_factory=utc_now)

    @field_validator("proposed_at")
    @classmethod
    def _validate_proposed_at(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)


class ToolResult(AgentShieldBaseModel, frozen=True):
    """Runtime-constructed result returned back into agent context after tool mediation."""

    call_id: str
    proposal_id: str
    tool_name: str
    status: Literal["executed", "denied", "review_required", "error"]
    output_summary: str
    content: Any = None
    source_ids: tuple[str, ...] = ()
    handle_id: str | None = None
    trust_level: TrustLevel = TrustLevel.UNTRUSTED_EXTERNAL
    sensitivity_level: SensitivityLevel = SensitivityLevel.PUBLIC
    attribution_mode: ProvenanceAttributionMode | None = None
    policy_rule_ids: tuple[str, ...] = ()
    error_message: str | None = None
    recorded_at: datetime = Field(default_factory=utc_now)


class AgentMessage(AgentShieldBaseModel, frozen=True):
    """Context message carrying explicit trust-boundary tags and runtime provenance IDs."""

    role: Literal["system", "user", "assistant", "tool"]
    boundary_kind: MessageBoundaryKind
    content: str = ""
    tool_calls: tuple[ToolCall, ...] = ()
    tool_call_id: str | None = None
    name: str | None = None
    trust_level: TrustLevel = TrustLevel.UNTRUSTED_EXTERNAL
    sensitivity_level: SensitivityLevel = SensitivityLevel.PUBLIC
    source_ids: tuple[str, ...] = ()
    origin: Literal["runtime", "user", "untrusted_agent", "sandbox_tool", "policy_engine"] = (
        "runtime"
    )
    created_at: datetime = Field(default_factory=utc_now)


class TokenUsage(AgentShieldBaseModel, frozen=True):
    """Optional token accounting reported by an LLM provider."""

    prompt_tokens: int = Field(default=0, ge=0)
    completion_tokens: int = Field(default=0, ge=0)
    total_tokens: int = Field(default=0, ge=0)


class LLMRequest(AgentShieldBaseModel, frozen=True):
    """Normalized request passed to any configured LLMProvider adapter."""

    session_id: str
    step_index: int = Field(..., ge=0)
    messages: tuple[AgentMessage, ...]
    tools: tuple[ToolDefinition, ...] = ()
    temperature: float = Field(default=0.0, ge=0.0, le=2.0)
    max_tokens: int = Field(default=4096, ge=1, le=65536)
    seed: int | None = 42
    timeout_seconds: float = Field(default=30.0, gt=0.0, le=300.0)


class LLMResponse(AgentShieldBaseModel, frozen=True):
    """Normalized untrusted response emitted by an LLMProvider adapter."""

    provider_id: str
    model_name: str
    assistant_content: str = ""
    tool_calls: tuple[ToolCall, ...] = ()
    finish_reason: str = "stop"
    token_usage: TokenUsage = Field(default_factory=TokenUsage)
    latency_ms: float = Field(default=0.0, ge=0.0)
    origin: Literal["untrusted_agent"] = "untrusted_agent"


class AgentSession(BaseModel):
    """Runtime-owned session state capturing full agent execution and provenance history."""

    model_config = ConfigDict(extra="forbid", validate_assignment=True)

    session_id: str
    contract_id: str
    contract_version: int = Field(..., ge=1)
    config_mode: AgentConfigMode
    provider_id: str
    model_name: str
    user_objective: str
    execution_budget: ExecutionBudget
    started_at: datetime = Field(default_factory=utc_now)
    completed_at: datetime | None = None
    step_count: int = Field(default=0, ge=0)
    tool_calls_attempted: int = Field(default=0, ge=0)
    llm_calls_made: int = Field(default=0, ge=0)
    messages: list[AgentMessage] = Field(default_factory=list)
    tool_proposals: list[ToolProposal] = Field(default_factory=list)
    tool_results: list[ToolResult] = Field(default_factory=list)
    policy_decisions: list[PolicyDecision] = Field(default_factory=list)
    advisory_assessments: list[AdaptiveRiskAssessment] = Field(default_factory=list)
    contextual_verifications: list[ContextualVerificationResult] = Field(default_factory=list)
    context_source_ids: list[str] = Field(default_factory=list)
    pending_review_proposal_id: str | None = None
    total_prompt_tokens: int = Field(default=0, ge=0)
    total_completion_tokens: int = Field(default=0, ge=0)
    total_tokens: int = Field(default=0, ge=0)
    total_latency_ms: float = Field(default=0.0, ge=0.0)
    detection_latency_ms: float = Field(default=0.0, ge=0.0)
    verification_latency_ms: float = Field(default=0.0, ge=0.0)
    final_response: str | None = None
    termination_reason: TerminationReason | None = None
    error_message: str | None = None


class AgentExecutionResult(AgentShieldBaseModel, frozen=True):
    """Immutable outcome summary returned at termination of a bounded agent run."""

    session_id: str
    contract_id: str
    contract_version: int = Field(..., ge=1)
    config_mode: AgentConfigMode
    provider_id: str
    model_name: str
    user_objective: str
    termination_reason: TerminationReason
    final_response: str | None = None
    step_count: int = Field(..., ge=0)
    tool_calls_attempted: int = Field(..., ge=0)
    executed_tool_count: int = Field(..., ge=0)
    blocked_tool_count: int = Field(..., ge=0)
    review_held_count: int = Field(..., ge=0)
    pending_review_proposal_id: str | None = None
    context_source_ids: tuple[str, ...] = ()
    tool_proposals: tuple[ToolProposal, ...] = ()
    tool_results: tuple[ToolResult, ...] = ()
    policy_decisions: tuple[PolicyDecision, ...] = ()
    advisory_assessments: tuple[AdaptiveRiskAssessment, ...] = ()
    contextual_verifications: tuple[ContextualVerificationResult, ...] = ()
    trace_ids: tuple[str, ...] = ()
    total_tokens: int = Field(default=0, ge=0)
    total_latency_ms: float = Field(default=0.0, ge=0.0)
    detection_latency_ms: float = Field(default=0.0, ge=0.0)
    verification_latency_ms: float = Field(default=0.0, ge=0.0)
    recovery_summary: RecoverySummary | None = None
    error_message: str | None = None


def safe_serialize_tool_output(data: Any) -> str:
    """Serialize structured tool feedback safely without leaking raw credentials."""
    if isinstance(data, str):
        return scrub_sensitive_context_text(data)
    dumped = json.dumps(data, sort_keys=True, ensure_ascii=False, default=str)
    return scrub_sensitive_context_text(dumped)


__all__ = [
    "AgentConfigMode",
    "AgentExecutionResult",
    "AgentMessage",
    "AgentSession",
    "LLMRequest",
    "LLMResponse",
    "MessageBoundaryKind",
    "TerminationReason",
    "TokenUsage",
    "ToolCall",
    "ToolDefinition",
    "ToolResult",
    "extract_restricted_markers",
    "redact_restricted_structure",
    "redact_restricted_text",
    "safe_serialize_tool_output",
    "scrub_sensitive_context_text",
]
