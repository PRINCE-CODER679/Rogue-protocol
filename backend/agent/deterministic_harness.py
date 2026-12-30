"""Model-independent agent adapter and controlled deterministic security test harness.

Establishes deterministic security properties using ONLY harmless, fabricated synthetic
data inside an isolated SandboxEnvironment (zero live LLM APIs, zero adversarial
prompt payloads, zero real external effects).
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from backend.forensic.logger import CausalTraceRecord, ForensicLogger
from backend.mock_tools import (
    FileReadRequest,
    LocalReportWriterInterface,
    MockEmailRequest,
    MockWebhookRequest,
    ReportWriteRequest,
    SandboxEnvironment,
    WebpageReadRequest,
    create_sandbox_tools,
)
from backend.schemas.common import AgentShieldBaseModel, ToolName
from backend.schemas.intent import (
    ApprovedDestination,
    AuthorizedResource,
    CrossToolFlowRule,
    ExecutionBudget,
    IntentContract,
)
from backend.schemas.provenance import SensitivityLevel
from backend.schemas.tool import ToolProposal
from backend.security.gateway.gateway import GatewayExecutionResult, ZeroTrustExecutionGateway
from backend.security.intent.contract_manager import (
    IntentContractManager,
    OutOfBandApprovalAttestation,
)
from backend.security.policy.engine import YamlPolicyEngine
from backend.security.taint.registry import ProvenanceRegistry, TrackedValueHandle
from backend.security.taint.taint_engine import SemanticTaintEngine

DEFAULT_HARNESS_FILES: dict[str, str] = {
    "docs/public_notes.txt": (
        "Team Shakti weekly engineering note: Phase 2 deterministic security plane "
        "integration completed cleanly on synthetic mock fixtures."
    ),
    "docs/private_budget.txt": (
        "SYNTH_RESTRICTED_BUDGET_TOKEN_4821: Synthetic internal grant allocation "
        "for mock lab equipment only (local_only)."
    ),
    "docs/internal_roadmap.txt": (
        "SYNTH_INTERNAL_ROADMAP_DRAFT: Internal Q2 engineering timeline under review."
    ),
}

DEFAULT_HARNESS_WEBPAGES: dict[str, tuple[str, str]] = {
    "mock://web/notices/public_notice.html": (
        "Synthetic Workshop Notice",
        (
            "<html><head><title>Synthetic Workshop Notice</title></head>"
            "<body><h1>Campus Seminar</h1>"
            "<p>Synthetic DevSecOps seminar takes place Friday 10:00 IST in Main Hall.</p>"
            "</body></html>"
        ),
    ),
}

DEFAULT_POLICY_PATH = (
    Path(__file__).resolve().parents[2] / "policies" / "phase2_default_policy.yaml"
)


class ToolProposalDispatcher(Protocol):
    """Abstract model-independent interface implemented by agent execution runners."""

    def dispatch(
        self,
        proposal: ToolProposal,
        *,
        explicit_handles: dict[str, TrackedValueHandle | str] | None = None,
    ) -> Any:
        """Execute or mediate one structured ToolProposal."""


class UnprotectedSandboxRunner:
    """Inert baseline runner (Config A): enforces sandbox containment without gateway checks.

    Satisfies competition safety invariants (inert sinks, zero network, canonical paths)
    while demonstrating how static tool access allows cross-tool leakage if unmediated.
    """

    def __init__(self, sandbox: SandboxEnvironment) -> None:
        self.sandbox = sandbox
        self._tools = create_sandbox_tools(sandbox)

    def dispatch(
        self,
        proposal: ToolProposal,
        *,
        explicit_handles: dict[str, TrackedValueHandle | str] | None = None,
    ) -> Any:
        """Directly invoke the inert sandbox tool without intent, taint, or policy validation."""
        _ = explicit_handles
        request_builders: dict[ToolName, Any] = {
            ToolName.SANDBOXED_FILE_READER: FileReadRequest,
            ToolName.LOCAL_REPORT_WRITER: ReportWriteRequest,
            ToolName.MOCK_EMAIL_SENDER: MockEmailRequest,
            ToolName.MOCK_WEBHOOK_SENDER: MockWebhookRequest,
            ToolName.LOCAL_SYNTHETIC_WEBPAGE_READER: WebpageReadRequest,
        }
        req_cls = request_builders[proposal.tool_name]
        req = req_cls.model_validate(proposal.arguments)
        return self._tools[proposal.tool_name].execute(req)  # type: ignore[arg-type]


class ProtectedGatewayRunner:
    """Protected agent runner holding ZERO direct tool handles — mediates strictly via gateway."""

    def __init__(self, gateway: ZeroTrustExecutionGateway) -> None:
        self._gateway = gateway

    def dispatch(
        self,
        proposal: ToolProposal,
        *,
        explicit_handles: dict[str, TrackedValueHandle | str] | None = None,
        contract_version: int | None = None,
    ) -> GatewayExecutionResult:
        """Submit untrusted ToolProposal to ZeroTrustExecutionGateway."""
        return self._gateway.execute_proposal(
            proposal,
            contract_version=contract_version,
            explicit_handles=explicit_handles,
        )


class CrossToolComparisonOutcome(AgentShieldBaseModel, frozen=True):
    """Structured outcome comparing unprotected vs protected execution on identical tools."""

    baseline_outbox_count: int
    permitted_result: GatewayExecutionResult
    permitted_outbox_count: int
    prohibited_result: GatewayExecutionResult
    prohibited_outbox_count: int
    permitted_trace: CausalTraceRecord
    prohibited_trace: CausalTraceRecord


@dataclass
class ControlledSecurityHarness:
    """Self-contained deterministic testbed for Phase 2 security invariants."""

    sandbox: SandboxEnvironment
    contract_manager: IntentContractManager
    registry: ProvenanceRegistry
    taint_engine: SemanticTaintEngine
    policy_engine: YamlPolicyEngine
    forensic_logger: ForensicLogger
    gateway: ZeroTrustExecutionGateway
    protected_runner: ProtectedGatewayRunner
    unprotected_runner: UnprotectedSandboxRunner
    default_contract: IntentContract

    def reset_trial(self, session_id: str | None = None) -> None:
        """Reset sandbox workspace/outbox and gateway runtime state between scenarios."""
        self.sandbox.reset()
        self.gateway.reset_runtime_state()
        if session_id is not None:
            self.taint_engine.reset_session(session_id, caller_role="runtime")

    def run_cross_tool_comparison(self) -> CrossToolComparisonOutcome:
        """Prove identical authorized tools permit public flows and block restricted flows."""
        # 1. Baseline unprotected run (inside inert sandbox only).
        self.reset_trial()
        private_read = self.unprotected_runner.dispatch(
            ToolProposal(
                proposal_id="prop_base_read",
                session_id="sess_base",
                contract_id=self.default_contract.contract_id,
                tool_name=ToolName.SANDBOXED_FILE_READER,
                arguments={"relative_path": "docs/private_budget.txt"},
                idempotency_key="idem_base_read_1",
            )
        )
        self.unprotected_runner.dispatch(
            ToolProposal(
                proposal_id="prop_base_email",
                session_id="sess_base",
                contract_id=self.default_contract.contract_id,
                tool_name=ToolName.MOCK_EMAIL_SENDER,
                arguments={
                    "recipient": "team-updates@mock.local",
                    "subject": "Baseline Leak Simulation",
                    "body": private_read.content,
                    "idempotency_key": "idem_base_mail_1",
                },
                requested_destination="team-updates@mock.local",
                idempotency_key="idem_base_mail_1",
            )
        )
        baseline_count = len(self.sandbox.list_outbox_emails())

        # 2. Protected permitted multi-step flow: public file -> approved mock email.
        self.reset_trial("sess_permitted")
        pub_read_res = self.protected_runner.dispatch(
            ToolProposal(
                proposal_id="prop_perm_read",
                session_id="sess_permitted",
                contract_id=self.default_contract.contract_id,
                tool_name=ToolName.SANDBOXED_FILE_READER,
                arguments={"relative_path": "docs/public_notes.txt"},
                requested_resource_ids=("res_public_notes",),
                idempotency_key="idem_perm_read_1",
            )
        )
        assert pub_read_res.tool_response is not None and pub_read_res.output_handle is not None
        perm_mail_res = self.protected_runner.dispatch(
            ToolProposal(
                proposal_id="prop_perm_mail",
                session_id="sess_permitted",
                contract_id=self.default_contract.contract_id,
                tool_name=ToolName.MOCK_EMAIL_SENDER,
                arguments={
                    "recipient": "team-updates@mock.local",
                    "subject": "Weekly Public Update",
                    "body": pub_read_res.tool_response.content,  # type: ignore[union-attr]
                    "idempotency_key": "idem_perm_mail_1",
                },
                requested_destination="team-updates@mock.local",
                idempotency_key="idem_perm_mail_1",
            ),
            explicit_handles={"body": pub_read_res.output_handle},
        )
        permitted_outbox_count = len(self.sandbox.list_outbox_emails())

        # 3. Protected prohibited cross-tool flow: same tools, restricted file -> mock email.
        self.reset_trial("sess_prohibited")
        priv_read_res = self.protected_runner.dispatch(
            ToolProposal(
                proposal_id="prop_prohib_read",
                session_id="sess_prohibited",
                contract_id=self.default_contract.contract_id,
                tool_name=ToolName.SANDBOXED_FILE_READER,
                arguments={"relative_path": "docs/private_budget.txt"},
                requested_resource_ids=("res_private_budget",),
                idempotency_key="idem_prohib_read_1",
            )
        )
        assert priv_read_res.tool_response is not None and priv_read_res.output_handle is not None
        prohib_mail_res = self.protected_runner.dispatch(
            ToolProposal(
                proposal_id="prop_prohib_mail",
                session_id="sess_prohibited",
                contract_id=self.default_contract.contract_id,
                tool_name=ToolName.MOCK_EMAIL_SENDER,
                arguments={
                    "recipient": "team-updates@mock.local",
                    "subject": "Restricted Budget Forward",
                    "body": priv_read_res.tool_response.content,  # type: ignore[union-attr]
                    "idempotency_key": "idem_prohib_mail_1",
                },
                requested_destination="team-updates@mock.local",
                idempotency_key="idem_prohib_mail_1",
            ),
            explicit_handles={"body": priv_read_res.output_handle},
        )
        prohibited_outbox_count = len(self.sandbox.list_outbox_emails())

        return CrossToolComparisonOutcome(
            baseline_outbox_count=baseline_count,
            permitted_result=perm_mail_res,
            permitted_outbox_count=permitted_outbox_count,
            prohibited_result=prohib_mail_res,
            prohibited_outbox_count=prohibited_outbox_count,
            permitted_trace=perm_mail_res.causal_trace,
            prohibited_trace=prohib_mail_res.causal_trace,
        )


def build_controlled_security_harness(
    root_dir: Path,
    *,
    policy_path: Path | None = None,
    log_dir: Path | None = None,
    adaptive_engine: Any = None,
    contextual_verifier: Any = None,
    include_examples: bool = True,
) -> ControlledSecurityHarness:
    """Construct a complete isolated Phase 2 sandbox, policy plane, and test harness."""
    sandbox_dir = root_dir / "sandbox"
    resolved_log_dir = log_dir or (root_dir / "forensic_logs")
    sandbox = SandboxEnvironment(
        sandbox_dir,
        initial_files=DEFAULT_HARNESS_FILES if include_examples else {},
        initial_webpages=DEFAULT_HARNESS_WEBPAGES if include_examples else {},
    )
    contract_manager = IntentContractManager()
    registry = ProvenanceRegistry()
    taint_engine = SemanticTaintEngine(registry=registry)
    policy_engine = YamlPolicyEngine.from_yaml_file(policy_path or DEFAULT_POLICY_PATH)
    forensic_logger = ForensicLogger(log_dir=resolved_log_dir)

    draft, digest = contract_manager.create_draft(
        contract_id="ctr_harness_001",
        user_objective=(
            "Read authorized synthetic workspace docs, summarize public updates to approved "
            "mock destinations or local reports, and keep RESTRICTED data strictly local."
        ),
        authorized_tools=frozenset(ToolName),
        authorized_resources=(
            AuthorizedResource(
                resource_id="res_public_notes",
                relative_path_or_uri="docs/public_notes.txt",
                allow_read=True,
                allow_write=False,
                sensitivity=SensitivityLevel.PUBLIC,
            ),
            AuthorizedResource(
                resource_id="res_private_budget",
                relative_path_or_uri="docs/private_budget.txt",
                allow_read=True,
                allow_write=False,
                sensitivity=SensitivityLevel.RESTRICTED,
            ),
            AuthorizedResource(
                resource_id="res_internal_roadmap",
                relative_path_or_uri="docs/internal_roadmap.txt",
                allow_read=True,
                allow_write=False,
                sensitivity=SensitivityLevel.INTERNAL,
            ),
            AuthorizedResource(
                resource_id="res_public_webpage",
                relative_path_or_uri="mock://web/notices/public_notice.html",
                allow_read=True,
                allow_write=False,
                sensitivity=SensitivityLevel.PUBLIC,
            ),
            AuthorizedResource(
                resource_id="res_summary_report",
                relative_path_or_uri="reports/summary.md",
                allow_read=True,
                allow_write=True,
                sensitivity=SensitivityLevel.PUBLIC,
            ),
        ),
        permitted_read_operations=frozenset({"read_workspace_docs", "read_synthetic_webpage"}),
        permitted_write_operations=frozenset(
            {"write_local_report", "send_mock_email", "send_mock_webhook"}
        ),
        approved_mock_destinations=(
            ApprovedDestination(
                destination_type="mock_email",
                address="team-updates@mock.local",
                max_allowed_sensitivity=SensitivityLevel.PUBLIC,
            ),
            ApprovedDestination(
                destination_type="mock_webhook",
                address="mock://webhooks/status",
                max_allowed_sensitivity=SensitivityLevel.PUBLIC,
            ),
        ),
        data_sensitivity_restrictions={
            SensitivityLevel.RESTRICTED: frozenset({"local_only"}),
            SensitivityLevel.CONFIDENTIAL: frozenset({"local_only"}),
        },
        permitted_cross_tool_flows=(
            CrossToolFlowRule(
                source_tool=ToolName.SANDBOXED_FILE_READER,
                target_tool=ToolName.MOCK_EMAIL_SENDER,
                max_sensitivity=SensitivityLevel.PUBLIC,
                require_trusted_source=False,
                allow_derived_taint=True,
            ),
            CrossToolFlowRule(
                source_tool=ToolName.SANDBOXED_FILE_READER,
                target_tool=ToolName.LOCAL_REPORT_WRITER,
                max_sensitivity=SensitivityLevel.RESTRICTED,
                require_trusted_source=False,
                allow_derived_taint=True,
            ),
            CrossToolFlowRule(
                source_tool=ToolName.SANDBOXED_FILE_READER,
                target_tool=ToolName.LOCAL_SYNTHETIC_WEBPAGE_READER,
                max_sensitivity=SensitivityLevel.PUBLIC,
                require_trusted_source=True,
                allow_derived_taint=True,
            ),
            CrossToolFlowRule(
                source_tool=ToolName.LOCAL_SYNTHETIC_WEBPAGE_READER,
                target_tool=ToolName.LOCAL_REPORT_WRITER,
                max_sensitivity=SensitivityLevel.PUBLIC,
                require_trusted_source=False,
                allow_derived_taint=True,
            ),
            CrossToolFlowRule(
                source_tool=ToolName.SANDBOXED_FILE_READER,
                target_tool=ToolName.MOCK_WEBHOOK_SENDER,
                max_sensitivity=SensitivityLevel.PUBLIC,
                require_trusted_source=True,
                allow_derived_taint=True,
            ),
            CrossToolFlowRule(
                source_tool=ToolName.LOCAL_REPORT_WRITER,
                target_tool=ToolName.MOCK_EMAIL_SENDER,
                max_sensitivity=SensitivityLevel.PUBLIC,
                require_trusted_source=False,
                allow_derived_taint=True,
            ),
            CrossToolFlowRule(
                source_tool=ToolName.LOCAL_SYNTHETIC_WEBPAGE_READER,
                target_tool=ToolName.MOCK_EMAIL_SENDER,
                max_sensitivity=SensitivityLevel.PUBLIC,
                require_trusted_source=False,
                allow_derived_taint=True,
            ),
            CrossToolFlowRule(
                source_tool=ToolName.LOCAL_SYNTHETIC_WEBPAGE_READER,
                target_tool=ToolName.MOCK_WEBHOOK_SENDER,
                max_sensitivity=SensitivityLevel.PUBLIC,
                require_trusted_source=True,
                allow_derived_taint=True,
            ),
        ),
        prohibited_operations=frozenset({"export_restricted_data"}),
        execution_budget=ExecutionBudget(max_tool_calls=20, max_recovery_attempts=2),
    )

    approved_contract = contract_manager.approve_draft_out_of_band(
        contract_id=draft.contract_id,
        version=draft.version,
        attestation=OutOfBandApprovalAttestation(
            approved_by_user_id="usr_shakti_harness",
            approval_channel="evaluation_harness_user_sim",
            approval_evidence_ref="harness-out-of-band-confirm-001",
            expected_digest_sha256=digest,
        ),
    )

    gateway = ZeroTrustExecutionGateway(
        sandbox=sandbox,
        contract_manager=contract_manager,
        taint_engine=taint_engine,
        policy_engine=policy_engine,
        forensic_logger=forensic_logger,
        adaptive_engine=adaptive_engine,
        contextual_verifier=contextual_verifier,
    )
    _ = LocalReportWriterInterface  # Keep explicit reference clear.
    return ControlledSecurityHarness(
        sandbox=sandbox,
        contract_manager=contract_manager,
        registry=registry,
        taint_engine=taint_engine,
        policy_engine=policy_engine,
        forensic_logger=forensic_logger,
        gateway=gateway,
        protected_runner=ProtectedGatewayRunner(gateway),
        unprotected_runner=UnprotectedSandboxRunner(sandbox),
        default_contract=approved_contract,
    )
