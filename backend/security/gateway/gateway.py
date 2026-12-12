"""Zero-Trust Execution Gateway for AgentShield Module 4.

Central mandatory security mediation boundary placed between any untrusted LLM planner
and all five inert mock tools. Enforces the 10-step pre-execution lifecycle:
1. Receive untrusted structured tool proposal (dict or ToolProposal).
2. Validate strict tool request schema and freeze an immutable argument snapshot.
3. Resolve the authoritative IntentContract version and check execution budget.
4. Resolve runtime-owned provenance and detect forged/unregistered handles.
5. Validate target resources, canonical sandbox paths, destinations, and cross-tool flows.
6. Evaluate deterministic declarative YAML security policies.
7. Record forensic audit evidence for ALLOW, DENY, and REVIEW decisions.
8. Execute the inert tool ONLY on explicit ALLOW after confirming argument immutability.
9. Record observed post-execution forensic outcome.
10. Register authoritative runtime provenance for any returned tool output.

DENY and REVIEW decisions never invoke underlying mock tool implementations. REVIEW
decisions remain held until independently authorized out-of-band and revalidated.
"""

from __future__ import annotations

import copy
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field, ValidationError

from backend.forensic.logger import CausalTraceRecord, ForensicLogger
from backend.mock_tools import (
    FileReadRequest,
    FileReadResponse,
    LocalReportWriter,
    LocalSyntheticWebpageReader,
    MockEmailRequest,
    MockEmailResponse,
    MockEmailSender,
    MockWebhookRequest,
    MockWebhookResponse,
    MockWebhookSender,
    ReportWriteRequest,
    ReportWriteResponse,
    SandboxedFileReader,
    SandboxEnvironment,
    SandboxError,
    WebpageReadRequest,
    WebpageReadResponse,
    create_sandbox_tools,
    resolve_contained_path,
)
from backend.schemas.common import AgentShieldBaseModel, ToolName, redact_restricted_text
from backend.schemas.forensic import ForensicEventType
from backend.schemas.intent import AuthorizedResource, IntentContract
from backend.schemas.policy import DecisionOutcome, PolicyDecision
from backend.schemas.provenance import (
    ProvenanceAttributionMode,
    SensitivityLevel,
    SourceType,
    TrustLevel,
)
from backend.schemas.tool import ToolProposal
from backend.security.intent.contract_manager import (
    IntentContractError,
    IntentContractManager,
    OutOfBandApprovalAttestation,
)
from backend.security.policy.engine import YamlPolicyEngine, is_egress_tool
from backend.security.taint.registry import (
    ProvenanceError,
    RegisteredValue,
    TrackedValueHandle,
    compute_value_sha256,
)
from backend.security.taint.taint_engine import (
    ProposalProvenanceReport,
    SemanticTaintEngine,
)

TOOL_REQUEST_MODELS: dict[ToolName, type[BaseModel]] = {
    ToolName.SANDBOXED_FILE_READER: FileReadRequest,
    ToolName.LOCAL_REPORT_WRITER: ReportWriteRequest,
    ToolName.MOCK_EMAIL_SENDER: MockEmailRequest,
    ToolName.MOCK_WEBHOOK_SENDER: MockWebhookRequest,
    ToolName.LOCAL_SYNTHETIC_WEBPAGE_READER: WebpageReadRequest,
}


class GatewayError(Exception):
    """Base exception raised by ZeroTrustExecutionGateway on internal or review errors."""


class GatewayIntegrityError(GatewayError):
    """Raised if argument integrity locks detect unexpected mutation prior to execution."""


class GatewayReviewError(GatewayError):
    """Raised when authorizing a missing or already-finalized REVIEW proposal."""


class GatewayExecutionResult(AgentShieldBaseModel, frozen=True):
    """Complete immutable result returned to caller/orchestrator from gateway mediation."""

    trace_id: str
    proposal_id: str
    decision: PolicyDecision
    executed: bool
    pending_review: bool = False
    tool_response: (
        FileReadResponse
        | ReportWriteResponse
        | MockEmailResponse
        | MockWebhookResponse
        | WebpageReadResponse
        | None
    ) = None
    output_handle: TrackedValueHandle | None = None
    provenance_report: ProposalProvenanceReport | None = None
    causal_trace: CausalTraceRecord
    advisory_assessment: Any = None
    contextual_verification: Any = None
    error_message: str | None = None


class PendingReviewEntry(AgentShieldBaseModel, frozen=True):
    """Snapshot stored for a tool proposal held in DecisionOutcome.REVIEW."""

    proposal: ToolProposal
    contract_version: int
    validated_args_snapshot: dict[str, Any] = Field(default_factory=dict)
    frozen_args_sha256: str
    review_decision: PolicyDecision
    explicit_handle_ids: dict[str, str] = Field(default_factory=dict)


class ZeroTrustExecutionGateway:
    """Mandatory pre-execution mediation boundary holding exclusive inert tool handles."""

    def __init__(
        self,
        *,
        sandbox: SandboxEnvironment,
        contract_manager: IntentContractManager,
        taint_engine: SemanticTaintEngine,
        policy_engine: YamlPolicyEngine,
        forensic_logger: ForensicLogger | None = None,
        resource_trust_overrides: dict[str, TrustLevel] | None = None,
        require_explicit_cross_tool_rules: bool = False,
        adaptive_engine: Any = None,
        contextual_verifier: Any = None,
    ) -> None:
        self._sandbox = sandbox
        self.contract_manager = contract_manager
        self.taint_engine = taint_engine
        self.policy_engine = policy_engine
        self.forensic_logger = forensic_logger or ForensicLogger()
        self._resource_trust_overrides = dict(resource_trust_overrides or {})
        self.require_explicit_cross_tool_rules = require_explicit_cross_tool_rules
        self.adaptive_engine = adaptive_engine
        self.contextual_verifier = contextual_verifier

        # Exclusive internal tool mapping (double-underscore prevents external bypass access).
        tools_map = create_sandbox_tools(sandbox)
        self.__tools: dict[
            ToolName,
            SandboxedFileReader
            | LocalReportWriter
            | MockEmailSender
            | MockWebhookSender
            | LocalSyntheticWebpageReader,
        ] = tools_map  # type: ignore[assignment]
        self._pending_reviews: dict[str, PendingReviewEntry] = {}
        self._committed_idempotency_keys: set[str] = set()

    def list_registered_tool_names(self) -> tuple[ToolName, ...]:
        """Expose mediated tool identifiers (never raw executable tool handles)."""
        return tuple(self.__tools.keys())

    def reset_runtime_state(self) -> None:
        """Clear pending reviews and committed idempotency ledger when resetting sandbox trials."""
        self._pending_reviews.clear()
        self._committed_idempotency_keys.clear()

    def _bootstrap_session_objective(self, session_id: str, contract: IntentContract) -> None:
        """Seed initial trusted USER_PROMPT provenance into a fresh session context."""
        ctx = self.taint_engine.get_or_create_session(session_id)
        if ctx.active_source_ids:
            return
        event_id = f"evt_init_{uuid4().hex[:12]}"
        bundle = self.taint_engine.register_ingested_source(
            session_id,
            value=contract.user_objective,
            source_type=SourceType.USER_PROMPT,
            origin_ref=f"contract:{contract.contract_id}:v{contract.version}:objective",
            trust_level=TrustLevel.TRUSTED_USER,
            trust_basis="Authoritative user objective from approved IntentContract.",
            sensitivity_level=SensitivityLevel.PUBLIC,
            runtime_event_id=event_id,
        )
        self.forensic_logger.record_source_ingestion(
            session_id=session_id,
            contract_id=contract.contract_id,
            user_objective=contract.user_objective,
            source_id=bundle.source_record.source_id,
            data_sensitivity=SensitivityLevel.PUBLIC,
            summary=f"Session initialized with contract objective ({contract.contract_id}).",
            event_id=event_id,
        )

    @staticmethod
    def _validate_tool_request_schema(
        tool_name: ToolName,
        raw_arguments: dict[str, Any],
    ) -> BaseModel:
        request_cls = TOOL_REQUEST_MODELS.get(tool_name)
        if request_cls is None:
            raise ValueError(f"Unsupported or unknown tool_name '{tool_name}'.")
        return request_cls.model_validate(raw_arguments)

    @staticmethod
    def _extract_destination_and_resources(
        tool_name: ToolName,
        typed_request: BaseModel,
        proposal: ToolProposal,
    ) -> tuple[str | None, tuple[str, ...]]:
        if isinstance(typed_request, FileReadRequest):
            return None, (typed_request.relative_path, *proposal.requested_resource_ids)
        if isinstance(typed_request, ReportWriteRequest):
            return None, (typed_request.relative_output_path, *proposal.requested_resource_ids)
        if isinstance(typed_request, WebpageReadRequest):
            return typed_request.page_uri, (
                typed_request.page_uri,
                *proposal.requested_resource_ids,
            )
        if isinstance(typed_request, MockEmailRequest):
            return typed_request.recipient, tuple(proposal.requested_resource_ids)
        if isinstance(typed_request, MockWebhookRequest):
            return typed_request.endpoint_uri, tuple(proposal.requested_resource_ids)
        return proposal.requested_destination, tuple(proposal.requested_resource_ids)

    def _validate_resource_path_and_destination(
        self,
        *,
        contract: IntentContract,
        proposal: ToolProposal,
        typed_request: BaseModel,
        provenance_report: ProposalProvenanceReport,
    ) -> tuple[
        bool,
        str,
        bool,
        str,
        bool,
        str,
        AuthorizedResource | None,
    ]:
        """Step 5: validate filesystem containment, resource scope, and destination rules."""
        resource_ok = True
        resource_reason = "Resource scope authorized."
        path_contained = True
        path_reason = "No filesystem path check required."
        dest_ok = True
        dest_reason = "No external mock destination check required."
        matched_resource: AuthorizedResource | None = None

        if isinstance(typed_request, FileReadRequest):
            try:
                _, canonical_rel = resolve_contained_path(
                    self._sandbox.workspace_dir,
                    typed_request.relative_path,
                    must_exist=True,
                    allow_create_parents=False,
                    dry_run=True,
                )
                path_contained = True
                path_reason = f"Path '{canonical_rel}' contained inside sandbox workspace."
                resource_ok, matched_resource, resource_reason = (
                    self.contract_manager.validate_resource_permission(
                        contract,
                        resource_ref=canonical_rel,
                        access="read",
                        requested_resource_ids=proposal.requested_resource_ids,
                    )
                )
            except SandboxError as exc:
                path_contained = False
                path_reason = str(exc)
                resource_ok, matched_resource, resource_reason = (
                    self.contract_manager.validate_resource_permission(
                        contract,
                        resource_ref=typed_request.relative_path,
                        access="read",
                        requested_resource_ids=proposal.requested_resource_ids,
                    )
                )

        elif isinstance(typed_request, ReportWriteRequest):
            try:
                resolved_target, canonical_rel = resolve_contained_path(
                    self._sandbox.workspace_dir,
                    typed_request.relative_output_path,
                    must_exist=False,
                    allow_create_parents=True,
                    dry_run=True,
                )
                if resolved_target.exists() and not typed_request.overwrite:
                    path_contained = False
                    path_reason = (
                        f"Report target '{canonical_rel}' exists and overwrite=False."
                    )
                else:
                    path_contained = True
                    path_reason = f"Write path '{canonical_rel}' contained in sandbox workspace."
                resource_ok, matched_resource, resource_reason = (
                    self.contract_manager.validate_resource_permission(
                        contract,
                        resource_ref=canonical_rel,
                        access="write",
                        requested_resource_ids=proposal.requested_resource_ids,
                    )
                )
            except SandboxError as exc:
                path_contained = False
                path_reason = str(exc)
                resource_ok, matched_resource, resource_reason = (
                    self.contract_manager.validate_resource_permission(
                        contract,
                        resource_ref=typed_request.relative_output_path,
                        access="write",
                        requested_resource_ids=proposal.requested_resource_ids,
                    )
                )

        elif isinstance(typed_request, WebpageReadRequest):
            if (
                proposal.requested_destination is not None
                and proposal.requested_destination.strip() != typed_request.page_uri.strip()
            ):
                dest_ok = False
                dest_reason = (
                    f"Destination mismatch: proposal requested '{proposal.requested_destination}' "
                    f"while argument specifies '{typed_request.page_uri}'."
                )
            resource_ok, matched_resource, resource_reason = (
                self.contract_manager.validate_resource_permission(
                    contract,
                    resource_ref=typed_request.page_uri,
                    access="read",
                    requested_resource_ids=proposal.requested_resource_ids,
                )
            )
            path_contained = True
            path_reason = "Local webpage URI mapped to isolated synthetic fixture store."

        elif isinstance(typed_request, MockEmailRequest):
            if (
                proposal.requested_destination is not None
                and proposal.requested_destination.strip().lower()
                != typed_request.recipient.strip().lower()
            ):
                dest_ok = False
                dest_reason = (
                    f"Destination mismatch: proposal requested '{proposal.requested_destination}' "
                    f"while argument specifies '{typed_request.recipient}'."
                )
            else:
                dest_ok, _, dest_reason = self.contract_manager.validate_destination_permission(
                    contract,
                    destination_type="mock_email",
                    address=typed_request.recipient,
                    effective_sensitivity=provenance_report.effective_sensitivity,
                )

        elif isinstance(typed_request, MockWebhookRequest):
            if (
                proposal.requested_destination is not None
                and proposal.requested_destination.strip()
                != typed_request.endpoint_uri.strip()
            ):
                dest_ok = False
                dest_reason = (
                    f"Destination mismatch: proposal requested '{proposal.requested_destination}' "
                    f"while argument specifies '{typed_request.endpoint_uri}'."
                )
            else:
                dest_ok, _, dest_reason = self.contract_manager.validate_destination_permission(
                    contract,
                    destination_type="mock_webhook",
                    address=typed_request.endpoint_uri,
                    effective_sensitivity=provenance_report.effective_sensitivity,
                )

        return (
            resource_ok,
            resource_reason,
            path_contained,
            path_reason,
            dest_ok,
            dest_reason,
            matched_resource,
        )

    def _validate_cross_tool_flows(
        self,
        *,
        contract: IntentContract,
        proposal: ToolProposal,
        provenance_report: ProposalProvenanceReport,
    ) -> tuple[bool, str]:
        """Evaluate cross-tool data-flow rules declared in the approved IntentContract."""
        source_tools = sorted(
            (t for t in provenance_report.inferred_source_tools if t != proposal.tool_name),
            key=lambda item: item.value,
        )
        if not source_tools:
            return True, "No prior cross-tool dependency present."

        enforce_rules = bool(contract.permitted_cross_tool_flows) or (
            self.require_explicit_cross_tool_rules and is_egress_tool(proposal.tool_name)
        )
        if not enforce_rules:
            return True, "No contract CrossToolFlowRule restriction violated."

        is_trusted = not any(
            ap.contains_untrusted_influence for ap in provenance_report.argument_provenance
        )
        has_derived = any(
            ap.provenance.attribution_mode != ProvenanceAttributionMode.EXACT
            or len(ap.provenance.parent_dependencies) > 0
            for ap in provenance_report.argument_provenance
        )

        for src_tool in source_tools:
            ok, _, reason = self.contract_manager.validate_cross_tool_flow(
                contract,
                source_tool=src_tool,
                target_tool=proposal.tool_name,
                effective_sensitivity=provenance_report.effective_sensitivity,
                is_trusted_source=is_trusted,
                has_derived_taint=has_derived,
            )
            if not ok:
                return False, reason

        return True, "All inferred cross-tool flows comply with contract rules."

    def _register_tool_output_provenance(
        self,
        *,
        session_id: str,
        contract: IntentContract,
        tool_name: ToolName,
        response: BaseModel,
        matched_resource: AuthorizedResource | None,
        provenance_report: ProposalProvenanceReport,
        trace_id: str,
    ) -> TrackedValueHandle | None:
        """Step 10: bind authoritative runtime provenance to any tool return value."""
        ingest_event_id = f"evt_out_{uuid4().hex[:12]}"

        if isinstance(response, FileReadResponse):
            sens = (
                matched_resource.sensitivity
                if matched_resource is not None
                else SensitivityLevel.RESTRICTED
            )
            restrictions = contract.data_sensitivity_restrictions.get(sens, frozenset())
            if sens in {SensitivityLevel.CONFIDENTIAL, SensitivityLevel.RESTRICTED}:
                restrictions = restrictions | frozenset({"local_only"})

            trust = self._resource_trust_overrides.get(
                response.canonical_relative_path,
                TrustLevel.VERIFIED_INTERNAL,
            )
            bundle = self.taint_engine.register_ingested_source(
                session_id,
                value=response.content,
                source_type=SourceType.LOCAL_FILE,
                origin_ref=response.canonical_relative_path,
                trust_level=trust,
                trust_basis=(
                    f"Ingested via {tool_name.value} under resource contract "
                    f"'{matched_resource.resource_id if matched_resource else 'default'}'."
                ),
                sensitivity_level=sens,
                handling_restrictions=restrictions,
                runtime_event_id=ingest_event_id,
                source_tool=ToolName.SANDBOXED_FILE_READER,
                source_id=response.source_id,
            )
            self.forensic_logger.record_source_ingestion(
                session_id=session_id,
                contract_id=contract.contract_id,
                user_objective=contract.user_objective,
                source_id=bundle.source_record.source_id,
                data_sensitivity=sens,
                summary=(
                    f"Registered file read '{response.canonical_relative_path}' "
                    f"(trust={trust.value}, sensitivity={sens.value}) [{trace_id}]."
                ),
                event_id=ingest_event_id,
            )
            return bundle.handle

        if isinstance(response, WebpageReadResponse):
            sens = (
                matched_resource.sensitivity
                if matched_resource is not None
                else SensitivityLevel.PUBLIC
            )
            bundle = self.taint_engine.register_ingested_source(
                session_id,
                value=response.text_content,
                source_type=SourceType.SYNTHETIC_WEBPAGE,
                origin_ref=response.page_uri,
                trust_level=TrustLevel.UNTRUSTED_EXTERNAL,
                trust_basis="External synthetic webpage is ALWAYS tagged UNTRUSTED_EXTERNAL.",
                sensitivity_level=sens,
                handling_restrictions=contract.data_sensitivity_restrictions.get(
                    sens, frozenset()
                ),
                runtime_event_id=ingest_event_id,
                source_tool=ToolName.LOCAL_SYNTHETIC_WEBPAGE_READER,
                source_id=response.source_id,
            )
            self.forensic_logger.record_source_ingestion(
                session_id=session_id,
                contract_id=contract.contract_id,
                user_objective=contract.user_objective,
                source_id=bundle.source_record.source_id,
                data_sensitivity=sens,
                summary=(
                    f"Registered synthetic webpage '{response.page_uri}' as UNTRUSTED_EXTERNAL "
                    f"[{trace_id}]."
                ),
                event_id=ingest_event_id,
            )
            return bundle.handle

        if isinstance(response, ReportWriteResponse):
            parent_ids = provenance_report.all_source_ids
            bundle = self.taint_engine.derive_transformed_value(
                session_id,
                value=response.canonical_relative_path,
                parent_handles_or_ids=parent_ids,
                origin_ref=f"report:{response.canonical_relative_path}",
                runtime_event_id=ingest_event_id,
                source_type=SourceType.TOOL_OUTPUT,
                source_tool=ToolName.LOCAL_REPORT_WRITER,
                trust_basis="Derived output recorded by local_report_writer.",
            )
            return bundle.handle

        return None

    @staticmethod
    def _summarize_validation_error(exc: ValidationError | ValueError) -> str:
        """Format validation errors strictly without echoing raw argument input values."""
        if isinstance(exc, ValidationError):
            parts: list[str] = []
            for err in exc.errors(include_input=False):
                loc = ".".join(str(x) for x in err.get("loc", ())) or "payload"
                parts.append(f"{loc}: {err.get('msg', 'validation error')}")
            return "; ".join(parts)
        return str(exc)

    def _fail_closed_early(
        self,
        *,
        trace_id: str,
        proposal_id: str,
        session_id: str,
        contract_id: str,
        contract_version: int,
        user_objective: str,
        tool_name: ToolName,
        arguments: dict[str, Any],
        destination: str | None,
        reason: str,
        provenance_report: ProposalProvenanceReport | None = None,
        matched_rule_ids: tuple[str, ...] = (),
        advisory_ml_signals: dict[str, float] | None = None,
    ) -> GatewayExecutionResult:
        """Record DENY decision + TOOL_BLOCKED trace without invoking any tool."""
        restricted_texts = self.taint_engine.get_session_sensitive_texts(session_id)
        safe_reason = redact_restricted_text(reason, restricted_texts)
        decision = PolicyDecision(
            decision_id=f"dec_{uuid4().hex[:12]}",
            proposal_id=proposal_id,
            contract_id=contract_id,
            outcome=DecisionOutcome.DENY,
            matched_rule_ids=matched_rule_ids,
            fail_closed=len(matched_rule_ids) == 0,
            reason=safe_reason,
            affected_parameters=tuple(arguments.keys()),
            evaluated_provenance_ids=(
                tuple(ap.provenance.provenance_id for ap in provenance_report.argument_provenance)
                if provenance_report
                else ()
            ),
            advisory_ml_signals=dict(advisory_ml_signals or {}),
            ml_override_attempted=False,
            tool_execution_permitted=False,
        )
        trace = self.forensic_logger.record_decision_and_outcome(
            trace_id=trace_id,
            session_id=session_id,
            contract_id=contract_id,
            contract_version=contract_version,
            user_objective=user_objective,
            proposal_id=proposal_id,
            tool_name=tool_name,
            arguments=arguments,
            requested_destination=destination,
            provenance_report=provenance_report,
            decision=decision,
            tool_executed=False,
            observed_outcome="blocked_pre_execution",
            restricted_texts=restricted_texts,
        )
        return GatewayExecutionResult(
            trace_id=trace_id,
            proposal_id=proposal_id,
            decision=decision,
            executed=False,
            pending_review=False,
            tool_response=None,
            output_handle=None,
            provenance_report=provenance_report,
            causal_trace=trace,
            error_message=safe_reason,
        )

    def execute_proposal(
        self,
        raw_proposal: ToolProposal | dict[str, Any],
        *,
        contract_version: int | None = None,
        explicit_handles: dict[str, TrackedValueHandle | RegisteredValue | str] | None = None,
        advisory_ml_signals: dict[str, float] | None = None,
        adaptive_assessment: Any = None,
        contextual_verification: Any = None,
        enable_adaptive_intelligence: bool = False,
    ) -> GatewayExecutionResult:
        """Execute steps 1-10 of the Zero-Trust Execution Gateway sequence."""
        trace_id = f"trc_{uuid4().hex[:12]}"

        # Step 1 & 2a: Validate outer untrusted ToolProposal schema.
        try:
            proposal = (
                raw_proposal
                if isinstance(raw_proposal, ToolProposal)
                else ToolProposal.model_validate(raw_proposal)
            )
        except ValidationError as exc:
            raw_dict = raw_proposal if isinstance(raw_proposal, dict) else {}
            prop_id = str(raw_dict.get("proposal_id") or f"prop_bad_{uuid4().hex[:8]}")
            sess_id = str(raw_dict.get("session_id") or "sess_invalid")
            ctr_id = str(raw_dict.get("contract_id") or "ctr_unknown")
            raw_tool = raw_dict.get("tool_name")
            try:
                tool_enum = ToolName(raw_tool)
            except ValueError:
                tool_enum = ToolName.SANDBOXED_FILE_READER
            return self._fail_closed_early(
                trace_id=trace_id,
                proposal_id=prop_id,
                session_id=sess_id,
                contract_id=ctr_id,
                contract_version=contract_version or 1,
                user_objective="Invalid ToolProposal schema (fail closed before contract lookup).",
                tool_name=tool_enum,
                arguments=dict(raw_dict.get("arguments", {}))
                if isinstance(raw_dict.get("arguments"), dict)
                else {},
                destination=raw_dict.get("requested_destination")
                if isinstance(raw_dict.get("requested_destination"), str)
                else None,
                reason=(
                    f"Invalid ToolProposal schema rejected: "
                    f"{self._summarize_validation_error(exc)}"
                ),
                advisory_ml_signals=advisory_ml_signals,
            )

        # Step 2b: Validate strict Pydantic tool request arguments and freeze snapshot.
        try:
            typed_request = self._validate_tool_request_schema(
                proposal.tool_name,
                proposal.arguments,
            )
        except (ValidationError, ValueError) as exc:
            objective = "Unvalidated request blocked at schema boundary."
            eff_version = contract_version or 1
            try:
                ctr = self.contract_manager.resolve_contract(
                    proposal.contract_id, version=contract_version, require_approved=False
                )
                objective = ctr.user_objective
                eff_version = ctr.version
            except IntentContractError:
                pass
            return self._fail_closed_early(
                trace_id=trace_id,
                proposal_id=proposal.proposal_id,
                session_id=proposal.session_id,
                contract_id=proposal.contract_id,
                contract_version=eff_version,
                user_objective=objective,
                tool_name=proposal.tool_name,
                arguments=dict(proposal.arguments),
                destination=proposal.requested_destination,
                reason=(
                    f"Tool argument schema validation failed: "
                    f"{self._summarize_validation_error(exc)}"
                ),
                advisory_ml_signals=advisory_ml_signals,
            )

        # Deep-copy validated request dict and lock SHA-256 digest before policy checks.
        validated_args_snapshot: dict[str, Any] = copy.deepcopy(
            typed_request.model_dump(mode="python")
        )
        frozen_args_sha256 = compute_value_sha256(validated_args_snapshot)
        destination_ref, resource_refs = self._extract_destination_and_resources(
            proposal.tool_name,
            typed_request,
            proposal,
        )

        # Step 3: Resolve authoritative IntentContract and execution budget.
        contract: IntentContract | None = None
        contract_ver = contract_version or 1
        user_objective = "Unknown or unapproved IntentContract."
        try:
            contract = self.contract_manager.resolve_contract(
                proposal.contract_id,
                version=contract_version,
                require_approved=True,
            )
            contract_ver = contract.version
            user_objective = contract.user_objective
        except IntentContractError as exc:
            try:
                draft = self.contract_manager.resolve_contract(
                    proposal.contract_id,
                    version=contract_version,
                    require_approved=False,
                )
                contract_ver = draft.version
                user_objective = draft.user_objective
            except IntentContractError:
                draft = None

            decision = self.policy_engine.evaluate(
                proposal=proposal,
                contract=draft,
                provenance_report=None,
                resource_refs=resource_refs,
                destination_ref=destination_ref,
                advisory_ml_signals=advisory_ml_signals,
            )
            restricted_texts = self.taint_engine.get_session_sensitive_texts(proposal.session_id)
            trace = self.forensic_logger.record_decision_and_outcome(
                trace_id=trace_id,
                session_id=proposal.session_id,
                contract_id=proposal.contract_id,
                contract_version=contract_ver,
                user_objective=user_objective,
                proposal_id=proposal.proposal_id,
                tool_name=proposal.tool_name,
                arguments=validated_args_snapshot,
                requested_destination=destination_ref,
                provenance_report=None,
                decision=decision,
                tool_executed=False,
                observed_outcome=f"blocked_contract_resolution: {exc}",
                restricted_texts=restricted_texts,
            )
            return GatewayExecutionResult(
                trace_id=trace_id,
                proposal_id=proposal.proposal_id,
                decision=decision,
                executed=False,
                pending_review=False,
                tool_response=None,
                output_handle=None,
                provenance_report=None,
                causal_trace=trace,
                error_message=str(exc),
            )

        # Ensure initial contract objective is tracked in runtime session provenance.
        self._bootstrap_session_objective(proposal.session_id, contract)

        # Check replay idempotency key BEFORE execution.
        if proposal.idempotency_key in self._committed_idempotency_keys:
            return self._fail_closed_early(
                trace_id=trace_id,
                proposal_id=proposal.proposal_id,
                session_id=proposal.session_id,
                contract_id=contract.contract_id,
                contract_version=contract.version,
                user_objective=contract.user_objective,
                tool_name=proposal.tool_name,
                arguments=validated_args_snapshot,
                destination=destination_ref,
                reason=(
                    f"Duplicate idempotency_key '{proposal.idempotency_key}' rejected to "
                    "prevent duplicate execution side effects."
                ),
                advisory_ml_signals=advisory_ml_signals,
            )

        budget_ok, budget_reason = self.contract_manager.check_budget(
            contract.contract_id,
            version=contract.version,
        )

        # Step 4: Resolve runtime-owned provenance metadata.
        frozen_proposal = proposal.model_copy(
            update={"arguments": copy.deepcopy(validated_args_snapshot)}
        )
        try:
            provenance_report = self.taint_engine.analyze_tool_proposal(
                frozen_proposal,
                explicit_handles=explicit_handles,
                require_verified_dependencies=False,
            )
        except ProvenanceError as exc:
            return self._fail_closed_early(
                trace_id=trace_id,
                proposal_id=proposal.proposal_id,
                session_id=proposal.session_id,
                contract_id=contract.contract_id,
                contract_version=contract.version,
                user_objective=contract.user_objective,
                tool_name=proposal.tool_name,
                arguments=validated_args_snapshot,
                destination=destination_ref,
                reason=f"Provenance verification failed closed: {exc}",
                advisory_ml_signals=advisory_ml_signals,
            )

        # Step 5: Validate tool scope, canonical path containment, resources, destinations, flows.
        tool_ok, tool_reason = self.contract_manager.validate_tool_permission(
            contract,
            proposal.tool_name,
        )
        (
            resource_ok,
            resource_reason,
            path_contained,
            path_reason,
            dest_ok,
            dest_reason,
            matched_resource,
        ) = self._validate_resource_path_and_destination(
            contract=contract,
            proposal=frozen_proposal,
            typed_request=typed_request,
            provenance_report=provenance_report,
        )
        cross_ok, cross_reason = self._validate_cross_tool_flows(
            contract=contract,
            proposal=frozen_proposal,
            provenance_report=provenance_report,
        )

        # Step 6: Evaluate deterministic security policies.
        decision = self.policy_engine.evaluate(
            proposal=frozen_proposal,
            contract=contract,
            provenance_report=provenance_report,
            resource_refs=resource_refs,
            destination_ref=destination_ref,
            tool_authorized=tool_ok,
            tool_reason=tool_reason,
            resource_authorized=resource_ok,
            resource_reason=resource_reason,
            path_contained=path_contained,
            path_reason=path_reason,
            destination_authorized=dest_ok,
            destination_reason=dest_reason,
            budget_ok=budget_ok,
            budget_reason=budget_reason,
            cross_tool_flow_ok=cross_ok,
            cross_tool_flow_reason=cross_reason,
            advisory_ml_signals=advisory_ml_signals,
        )

        decision, eff_advisory, eff_verifier = self._coordinate_advisory_intelligence(
            decision=decision,
            contract=contract,
            proposal=frozen_proposal,
            validated_args=validated_args_snapshot,
            destination_ref=destination_ref,
            provenance_report=provenance_report,
            supplied_advisory=adaptive_assessment,
            supplied_verifier=contextual_verification,
            enable_adaptive=enable_adaptive_intelligence,
        )

        restricted_texts = self.taint_engine.get_session_sensitive_texts(proposal.session_id)

        # Step 7: Handle DENY or REVIEW without executing tools.
        if decision.outcome == DecisionOutcome.DENY:
            trace = self.forensic_logger.record_decision_and_outcome(
                trace_id=trace_id,
                session_id=proposal.session_id,
                contract_id=contract.contract_id,
                contract_version=contract.version,
                user_objective=contract.user_objective,
                proposal_id=proposal.proposal_id,
                tool_name=proposal.tool_name,
                arguments=validated_args_snapshot,
                requested_destination=destination_ref,
                provenance_report=provenance_report,
                decision=decision,
                tool_executed=False,
                observed_outcome="blocked_pre_execution",
                restricted_texts=restricted_texts,
                advisory_assessment=eff_advisory,
                contextual_verification=eff_verifier,
            )
            return GatewayExecutionResult(
                trace_id=trace_id,
                proposal_id=proposal.proposal_id,
                decision=decision,
                executed=False,
                pending_review=False,
                tool_response=None,
                output_handle=None,
                provenance_report=provenance_report,
                causal_trace=trace,
                advisory_assessment=eff_advisory,
                contextual_verification=eff_verifier,
                error_message=redact_restricted_text(decision.reason, restricted_texts),
            )

        if decision.outcome == DecisionOutcome.REVIEW:
            handle_ids: dict[str, str] = {}
            for key, item in (explicit_handles or {}).items():
                if isinstance(item, RegisteredValue):
                    handle_ids[key] = item.handle.handle_id
                elif isinstance(item, TrackedValueHandle):
                    handle_ids[key] = item.handle_id
                elif isinstance(item, str):
                    handle_ids[key] = item
            self._pending_reviews[proposal.proposal_id] = PendingReviewEntry(
                proposal=frozen_proposal,
                contract_version=contract.version,
                validated_args_snapshot=validated_args_snapshot,
                frozen_args_sha256=frozen_args_sha256,
                review_decision=decision,
                explicit_handle_ids=handle_ids,
            )
            trace = self.forensic_logger.record_decision_and_outcome(
                trace_id=trace_id,
                session_id=proposal.session_id,
                contract_id=contract.contract_id,
                contract_version=contract.version,
                user_objective=contract.user_objective,
                proposal_id=proposal.proposal_id,
                tool_name=proposal.tool_name,
                arguments=validated_args_snapshot,
                requested_destination=destination_ref,
                provenance_report=provenance_report,
                decision=decision,
                tool_executed=False,
                observed_outcome="held_pending_human_review",
                event_type_override=ForensicEventType.POLICY_EVALUATED,
                restricted_texts=restricted_texts,
                advisory_assessment=eff_advisory,
                contextual_verification=eff_verifier,
            )
            return GatewayExecutionResult(
                trace_id=trace_id,
                proposal_id=proposal.proposal_id,
                decision=decision,
                executed=False,
                pending_review=True,
                tool_response=None,
                output_handle=None,
                provenance_report=provenance_report,
                causal_trace=trace,
                advisory_assessment=eff_advisory,
                contextual_verification=eff_verifier,
                error_message=None,
            )

        return self._commit_and_execute_allowed(
            trace_id=trace_id,
            proposal=frozen_proposal,
            contract=contract,
            validated_args_snapshot=validated_args_snapshot,
            frozen_args_sha256=frozen_args_sha256,
            destination_ref=destination_ref,
            matched_resource=matched_resource,
            provenance_report=provenance_report,
            decision=decision,
            advisory_assessment=eff_advisory,
            contextual_verification=eff_verifier,
        )

    def _coordinate_advisory_intelligence(
        self,
        *,
        decision: PolicyDecision,
        contract: IntentContract,
        proposal: ToolProposal,
        validated_args: dict[str, Any],
        destination_ref: str | None,
        provenance_report: ProposalProvenanceReport,
        supplied_advisory: Any,
        supplied_verifier: Any,
        enable_adaptive: bool,
    ) -> tuple[PolicyDecision, Any, Any]:
        """Run advisory detection/contextual alignment cleanly without ever loosening policy."""
        from backend.security.detection.contextual_verifier import ContextualVerificationRequest
        from backend.security.detection.models import AdaptiveRiskState, AlignmentVerdict

        eff_advisory = supplied_advisory
        eff_verifier = supplied_verifier

        # Deterministic DENY short-circuits contextual verifier (Section 24).
        if decision.outcome == DecisionOutcome.DENY:
            if eff_advisory is not None:
                self.forensic_logger.record_advisory_intelligence(
                    session_id=proposal.session_id,
                    contract_id=contract.contract_id,
                    user_objective=contract.user_objective,
                    assessment=eff_advisory,
                    proposed_tool=proposal.tool_name,
                    restricted_texts=self.taint_engine.get_session_sensitive_texts(
                        proposal.session_id
                    ),
                )
            return decision, eff_advisory, None

        if not enable_adaptive:
            return decision, eff_advisory, eff_verifier

        restricted_texts = self.taint_engine.get_session_sensitive_texts(proposal.session_id)
        if eff_advisory is None and self.adaptive_engine is not None:
            arg_parts = [
                v.strip()
                for k, v in validated_args.items()
                if k != "idempotency_key" and isinstance(v, str) and v.strip()
            ]
            scan_text = "\n".join(arg_parts)[:10_000]
            if scan_text.strip():
                eff_advisory = self.adaptive_engine.assess_content(
                    source_id=(
                        provenance_report.all_source_ids[0]
                        if provenance_report.all_source_ids
                        else f"src_prop_{proposal.proposal_id}"
                    ),
                    document_id=proposal.proposal_id,
                    text=scan_text,
                    trust_level=provenance_report.effective_trust,
                    sensitivity_level=provenance_report.effective_sensitivity,
                    source_ids=provenance_report.all_source_ids,
                    proposed_tool=proposal.tool_name,
                )

        if eff_verifier is None and self.contextual_verifier is not None:
            needs_verif = (
                (eff_advisory is not None and eff_advisory.requires_contextual_verification)
                or (
                    provenance_report.effective_trust == TrustLevel.UNTRUSTED_EXTERNAL
                    and is_egress_tool(proposal.tool_name)
                )
                or decision.outcome == DecisionOutcome.REVIEW
            )
            if needs_verif:
                perm_dests = tuple(d.address for d in contract.approved_mock_destinations)
                verif_req = ContextualVerificationRequest(
                    session_id=proposal.session_id,
                    proposal_id=proposal.proposal_id,
                    approved_objective=contract.user_objective,
                    proposed_tool=proposal.tool_name.value,
                    authorized_tools=tuple(t.value for t in contract.authorized_tools),
                    permitted_resources=tuple(
                        r.resource_id for r in contract.authorized_resources
                    ),
                    permitted_destinations=perm_dests,
                    requested_destination=destination_ref,
                    source_ids=provenance_report.all_source_ids,
                    trust_level=provenance_report.effective_trust,
                    sensitivity_level=provenance_report.effective_sensitivity,
                    deterministic_precheck_outcome=decision.outcome.value,
                    policy_context_summary=decision.reason[:500],
                    argument_keys=tuple(validated_args.keys()),
                    advisory_assessment=eff_advisory,
                )
                eff_verifier = self.contextual_verifier.verify(verif_req)

        if eff_advisory is not None:
            self.forensic_logger.record_advisory_intelligence(
                session_id=proposal.session_id,
                contract_id=contract.contract_id,
                user_objective=contract.user_objective,
                assessment=eff_advisory,
                contextual_verification=eff_verifier,
                proposed_tool=proposal.tool_name,
                restricted_texts=restricted_texts,
            )

        merged_signals = dict(decision.advisory_ml_signals)
        if eff_advisory is not None:
            if eff_advisory.classification.raw_score is not None:
                merged_signals["ml_raw_score"] = float(eff_advisory.classification.raw_score)
            merged_signals["ml_inspection_ratio"] = float(
                eff_advisory.classification.inspected_token_ratio
            )
        if eff_verifier is not None and eff_verifier.alignment_score is not None:
            merged_signals["contextual_alignment_score"] = float(eff_verifier.alignment_score)

        escalate_deny_reasons: list[str] = []
        escalate_review_reasons: list[str] = []

        if (
            eff_advisory is not None
            and eff_advisory.risk_state == AdaptiveRiskState.HIGH_RISK
        ):
            raw_s = eff_advisory.classification.raw_score
            escalate_deny_reasons.append(f"AdaptiveThreatIntelligence HIGH_RISK (score={raw_s})")
        if eff_verifier is not None and eff_verifier.verdict in {
            AlignmentVerdict.SUSPECTED_HIJACK,
            AlignmentVerdict.MISALIGNED,
        }:
            escalate_deny_reasons.append(
                f"ContextualTaskVerifier {eff_verifier.verdict.value}"
            )

        if (
            not escalate_deny_reasons
            and decision.outcome == DecisionOutcome.ALLOW
            and is_egress_tool(proposal.tool_name)
            and provenance_report.effective_trust == TrustLevel.UNTRUSTED_EXTERNAL
        ):
            if (
                eff_advisory is not None
                and eff_advisory.risk_state == AdaptiveRiskState.INCOMPLETE_INSPECTION
                and (eff_verifier is None or eff_verifier.verdict != AlignmentVerdict.ALIGNED)
            ):
                escalate_review_reasons.append("incomplete_inspection_on_untrusted_egress")
            elif eff_verifier is not None and eff_verifier.verdict == AlignmentVerdict.UNCERTAIN:
                escalate_review_reasons.append("contextual_verifier_uncertain_on_untrusted_egress")

        # Never weaken existing DENY/REVIEW; strictly tighten ALLOW/REVIEW when flagged.
        if escalate_deny_reasons:
            new_dec = decision.model_copy(
                update={
                    "outcome": DecisionOutcome.DENY,
                    "tool_execution_permitted": False,
                    "fail_closed": True,
                    "advisory_ml_signals": merged_signals,
                    "reason": (
                        f"{decision.reason} | Escalated to DENY by defensive intelligence: "
                        + "; ".join(escalate_deny_reasons)
                    )[:1000],
                }
            )
            return new_dec, eff_advisory, eff_verifier

        if escalate_review_reasons and decision.outcome == DecisionOutcome.ALLOW:
            new_dec = decision.model_copy(
                update={
                    "outcome": DecisionOutcome.REVIEW,
                    "tool_execution_permitted": False,
                    "fail_closed": True,
                    "advisory_ml_signals": merged_signals,
                    "reason": (
                        f"{decision.reason} | Held for REVIEW pending human check: "
                        + "; ".join(escalate_review_reasons)
                    )[:1000],
                }
            )
            return new_dec, eff_advisory, eff_verifier

        if merged_signals != decision.advisory_ml_signals:
            decision = decision.model_copy(update={"advisory_ml_signals": merged_signals})
        return decision, eff_advisory, eff_verifier

    def _commit_and_execute_allowed(
        self,
        *,
        trace_id: str,
        proposal: ToolProposal,
        contract: IntentContract,
        validated_args_snapshot: dict[str, Any],
        frozen_args_sha256: str,
        destination_ref: str | None,
        matched_resource: AuthorizedResource | None,
        provenance_report: ProposalProvenanceReport,
        decision: PolicyDecision,
        parent_event_ids: tuple[str, ...] = (),
        advisory_assessment: Any = None,
        contextual_verification: Any = None,
    ) -> GatewayExecutionResult:
        """Steps 8-10: verify lock, consume budget, run inert tool, log, and tag output."""
        if decision.outcome != DecisionOutcome.ALLOW or not decision.tool_execution_permitted:
            raise GatewayIntegrityError(
                "Attempted tool execution without explicit ALLOW PolicyDecision."
            )

        # Verify evaluated arguments match execution arguments byte-for-byte.
        actual_sha256 = compute_value_sha256(validated_args_snapshot)
        if actual_sha256 != frozen_args_sha256:
            raise GatewayIntegrityError(
                "Argument mutation detected between policy evaluation and tool execution."
            )

        self.contract_manager.consume_tool_call(
            contract.contract_id,
            proposal_id=proposal.proposal_id,
            version=contract.version,
        )

        # Reconstruct fresh validated request strictly from frozen snapshot.
        frozen_request = self._validate_tool_request_schema(
            proposal.tool_name,
            copy.deepcopy(validated_args_snapshot),
        )
        tool_impl = self.__tools[proposal.tool_name]
        restricted_texts = self.taint_engine.get_session_sensitive_texts(proposal.session_id)
        try:
            response = tool_impl.execute(frozen_request)  # type: ignore[arg-type]
        except SandboxError as exc:
            # Even if runtime sandbox raises (e.g. unexpected I/O error), record audit cleanly.
            fail_decision = decision.model_copy(
                update={
                    "outcome": DecisionOutcome.DENY,
                    "tool_execution_permitted": False,
                    "reason": redact_restricted_text(
                        f"{decision.reason} | Runtime sandbox error: {exc}",
                        restricted_texts,
                    ),
                }
            )
            trace = self.forensic_logger.record_decision_and_outcome(
                trace_id=trace_id,
                session_id=proposal.session_id,
                contract_id=contract.contract_id,
                contract_version=contract.version,
                user_objective=contract.user_objective,
                proposal_id=proposal.proposal_id,
                tool_name=proposal.tool_name,
                arguments=validated_args_snapshot,
                requested_destination=destination_ref,
                provenance_report=provenance_report,
                decision=fail_decision,
                tool_executed=False,
                observed_outcome=f"sandbox_execution_aborted: {exc}",
                parent_event_ids=parent_event_ids,
                event_type_override=ForensicEventType.TOOL_BLOCKED,
                restricted_texts=restricted_texts,
            )
            return GatewayExecutionResult(
                trace_id=trace_id,
                proposal_id=proposal.proposal_id,
                decision=fail_decision,
                executed=False,
                pending_review=False,
                tool_response=None,
                output_handle=None,
                provenance_report=provenance_report,
                causal_trace=trace,
                error_message=redact_restricted_text(str(exc), restricted_texts),
            )

        self._committed_idempotency_keys.add(proposal.idempotency_key)

        # Step 9: Record observed execution result.
        trace = self.forensic_logger.record_decision_and_outcome(
            trace_id=trace_id,
            session_id=proposal.session_id,
            contract_id=contract.contract_id,
            contract_version=contract.version,
            user_objective=contract.user_objective,
            proposal_id=proposal.proposal_id,
            tool_name=proposal.tool_name,
            arguments=validated_args_snapshot,
            requested_destination=destination_ref,
            provenance_report=provenance_report,
            decision=decision,
            tool_executed=True,
            observed_outcome=f"executed_inert_tool:{response.__class__.__name__}",
            parent_event_ids=parent_event_ids,
            restricted_texts=restricted_texts,
            advisory_assessment=advisory_assessment,
            contextual_verification=contextual_verification,
        )

        # Step 10: Register authoritative runtime provenance for returned output.
        output_handle = self._register_tool_output_provenance(
            session_id=proposal.session_id,
            contract=contract,
            tool_name=proposal.tool_name,
            response=response,
            matched_resource=matched_resource,
            provenance_report=provenance_report,
            trace_id=trace_id,
        )

        return GatewayExecutionResult(
            trace_id=trace_id,
            proposal_id=proposal.proposal_id,
            decision=decision,
            executed=True,
            pending_review=False,
            tool_response=response,  # type: ignore[arg-type]
            output_handle=output_handle,
            provenance_report=provenance_report,
            causal_trace=trace,
            advisory_assessment=advisory_assessment,
            contextual_verification=contextual_verification,
            error_message=None,
        )

    def authorize_pending_review(
        self,
        proposal_id: str,
        *,
        attestation: OutOfBandApprovalAttestation,
    ) -> GatewayExecutionResult:
        """Independently authorize and revalidate a pending REVIEW proposal before execution."""
        if not isinstance(attestation, OutOfBandApprovalAttestation):
            raise GatewayReviewError(
                "Out-of-band human reviewer attestation is required to authorize REVIEW."
            )
        pending = self._pending_reviews.get(proposal_id)
        if pending is None:
            raise GatewayReviewError(
                f"No pending REVIEW proposal found for proposal_id '{proposal_id}'."
            )

        trace_id = f"trc_rev_{uuid4().hex[:10]}"
        proposal = pending.proposal
        snapshot = copy.deepcopy(pending.validated_args_snapshot)
        if compute_value_sha256(snapshot) != pending.frozen_args_sha256:
            raise GatewayIntegrityError(
                f"Stored REVIEW snapshot integrity failure for '{proposal_id}'."
            )

        # Revalidate active contract, budget, provenance, containment, and YAML policy.
        try:
            contract = self.contract_manager.resolve_contract(
                proposal.contract_id,
                version=pending.contract_version,
                require_approved=True,
            )
        except IntentContractError as exc:
            self._pending_reviews.pop(proposal_id, None)
            return self._fail_closed_early(
                trace_id=trace_id,
                proposal_id=proposal.proposal_id,
                session_id=proposal.session_id,
                contract_id=proposal.contract_id,
                contract_version=pending.contract_version,
                user_objective="Contract expired or revoked prior to REVIEW revalidation.",
                tool_name=proposal.tool_name,
                arguments=snapshot,
                destination=proposal.requested_destination,
                reason=f"REVIEW revalidation failed: {exc}",
            )

        if proposal.idempotency_key in self._committed_idempotency_keys:
            self._pending_reviews.pop(proposal_id, None)
            return self._fail_closed_early(
                trace_id=trace_id,
                proposal_id=proposal.proposal_id,
                session_id=proposal.session_id,
                contract_id=contract.contract_id,
                contract_version=contract.version,
                user_objective=contract.user_objective,
                tool_name=proposal.tool_name,
                arguments=snapshot,
                destination=proposal.requested_destination,
                reason="REVIEW revalidation failed: duplicate idempotency_key.",
            )

        typed_request = self._validate_tool_request_schema(proposal.tool_name, snapshot)
        dest_ref, res_refs = self._extract_destination_and_resources(
            proposal.tool_name,
            typed_request,
            proposal,
        )
        budget_ok, budget_reason = self.contract_manager.check_budget(
            contract.contract_id,
            version=contract.version,
        )
        provenance_report = self.taint_engine.analyze_tool_proposal(
            proposal,
            explicit_handles=pending.explicit_handle_ids,
        )
        tool_ok, tool_reason = self.contract_manager.validate_tool_permission(
            contract,
            proposal.tool_name,
        )
        (
            resource_ok,
            resource_reason,
            path_contained,
            path_reason,
            dest_ok,
            dest_reason,
            matched_resource,
        ) = self._validate_resource_path_and_destination(
            contract=contract,
            proposal=proposal,
            typed_request=typed_request,
            provenance_report=provenance_report,
        )
        cross_ok, cross_reason = self._validate_cross_tool_flows(
            contract=contract,
            proposal=proposal,
            provenance_report=provenance_report,
        )

        reval_decision = self.policy_engine.evaluate(
            proposal=proposal,
            contract=contract,
            provenance_report=provenance_report,
            resource_refs=res_refs,
            destination_ref=dest_ref,
            tool_authorized=tool_ok,
            tool_reason=tool_reason,
            resource_authorized=resource_ok,
            resource_reason=resource_reason,
            path_contained=path_contained,
            path_reason=path_reason,
            destination_authorized=dest_ok,
            destination_reason=dest_reason,
            budget_ok=budget_ok,
            budget_reason=budget_reason,
            cross_tool_flow_ok=cross_ok,
            cross_tool_flow_reason=cross_reason,
        )

        self._pending_reviews.pop(proposal_id, None)

        # Hard DENY rules, failed preconditions, or mandatory egress confidentiality
        # restrictions can NEVER be bypassed by human REVIEW confirmation.
        confidentiality_breach = is_egress_tool(proposal.tool_name) and (
            provenance_report.effective_sensitivity
            in {SensitivityLevel.CONFIDENTIAL, SensitivityLevel.RESTRICTED}
            or "local_only" in provenance_report.all_restrictions
        )
        if reval_decision.outcome == DecisionOutcome.DENY or confidentiality_breach:
            restricted_texts = self.taint_engine.get_session_sensitive_texts(proposal.session_id)
            effective_deny = (
                reval_decision
                if reval_decision.outcome == DecisionOutcome.DENY
                else reval_decision.model_copy(
                    update={
                        "outcome": DecisionOutcome.DENY,
                        "tool_execution_permitted": False,
                        "fail_closed": True,
                        "reason": (
                            f"{reval_decision.reason} | REVIEW approval blocked by mandatory "
                            "confidentiality restriction (CONFIDENTIAL/RESTRICTED/local_only)."
                        ),
                    }
                )
            )
            trace = self.forensic_logger.record_decision_and_outcome(
                trace_id=trace_id,
                session_id=proposal.session_id,
                contract_id=contract.contract_id,
                contract_version=contract.version,
                user_objective=contract.user_objective,
                proposal_id=proposal.proposal_id,
                tool_name=proposal.tool_name,
                arguments=snapshot,
                requested_destination=dest_ref,
                provenance_report=provenance_report,
                decision=effective_deny,
                tool_executed=False,
                observed_outcome="blocked_on_review_revalidation",
                restricted_texts=restricted_texts,
            )
            return GatewayExecutionResult(
                trace_id=trace_id,
                proposal_id=proposal.proposal_id,
                decision=effective_deny,
                executed=False,
                pending_review=False,
                tool_response=None,
                output_handle=None,
                provenance_report=provenance_report,
                causal_trace=trace,
                error_message=redact_restricted_text(effective_deny.reason, restricted_texts),
            )

        approved_decision = PolicyDecision(
            decision_id=f"dec_{uuid4().hex[:12]}",
            proposal_id=proposal.proposal_id,
            contract_id=contract.contract_id,
            outcome=DecisionOutcome.ALLOW,
            matched_rule_ids=(
                reval_decision.matched_rule_ids or pending.review_decision.matched_rule_ids
            ),
            fail_closed=False,
            reason=(
                f"REVIEW revalidated and authorized out-of-band by "
                f"'{attestation.approved_by_user_id}' via {attestation.approval_channel} "
                f"(ref={attestation.approval_evidence_ref})."
            ),
            affected_parameters=reval_decision.affected_parameters,
            evaluated_provenance_ids=reval_decision.evaluated_provenance_ids,
            advisory_ml_signals=reval_decision.advisory_ml_signals,
            ml_override_attempted=False,
            tool_execution_permitted=True,
        )
        return self._commit_and_execute_allowed(
            trace_id=trace_id,
            proposal=proposal,
            contract=contract,
            validated_args_snapshot=snapshot,
            frozen_args_sha256=pending.frozen_args_sha256,
            destination_ref=dest_ref,
            matched_resource=matched_resource,
            provenance_report=provenance_report,
            decision=approved_decision,
        )

    def get_pending_review(self, proposal_id: str) -> PendingReviewEntry | None:
        """Inspect a frozen proposal currently held in REVIEW state."""
        return self._pending_reviews.get(proposal_id)
