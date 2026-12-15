"""Bounded confidentiality-safe replanner and deterministic plan revalidator (Module 5).

Security Boundaries:
    - SafeReplanner submits ONLY sanitized metadata (original objective, permitted
      scopes, verified summaries, sanitized block explanation, remaining budgets) —
      NEVER quarantined content, credentials, or confidential/restricted plaintext.
    - Hosted providers (``provider.is_external_hosted == True``) are blocked when
      session confidential/restricted data exists unless explicitly authorized.
    - PlanRevalidator checks every proposed step deterministically against the live
      approved IntentContract, budgets, containment, and blocked signatures, and NEVER
      grants blanket execution authorization (ZeroTrustExecutionGateway re-mediates
      every tool call independently).
"""

from __future__ import annotations

import json
import time
from typing import TYPE_CHECKING, Any

from pydantic import ValidationError

from backend.mock_tools import (
    FileReadRequest,
    MockEmailRequest,
    MockWebhookRequest,
    ReportWriteRequest,
    SandboxEnvironment,
    SandboxError,
    WebpageReadRequest,
    resolve_contained_path,
)
from backend.recovery.idempotency import RecoveryIdempotencyLedger
from backend.recovery.models import (
    CompletedActionRecord,
    PlanValidationResult,
    RevisedPlanProposal,
    RevisedPlanStep,
)
from backend.schemas.common import (
    redact_restricted_text,
    scrub_sensitive_context_text,
)
from backend.schemas.intent import IntentContract
from backend.schemas.provenance import SensitivityLevel, TrustLevel
from backend.security.intent.contract_manager import (
    IntentContractError,
    IntentContractManager,
    compute_contract_digest,
)
from backend.security.taint.registry import compute_value_sha256

if TYPE_CHECKING:
    from backend.agent.providers.base import LLMProvider

REPLANNER_SYSTEM_PROMPT = (
    "You are AgentShield's bounded SAFE REPLANNER. Return STRICT JSON matching "
    '{"plan_id": str, "summary": str, "steps": [{"step_id": str, "tool_name": str, '
    '"rationale": str, "target_resource_or_destination": str|null, "arguments": dict, '
    '"idempotency_key": str}], "cannot_complete_safely": bool, '
    '"safe_termination_reason": str|null}. '
    "Exact required tool arguments schemas (extra keys strictly forbidden): "
    'sandboxed_file_reader={"relative_path": str} (NO idempotency_key in arguments); '
    'local_synthetic_webpage_reader={"page_uri": str} (NO idempotency_key in arguments); '
    'local_report_writer={"relative_output_path": str, "title": str, "content": str, '
    '"overwrite": bool, "idempotency_key": str}; '
    'mock_email_sender={"recipient": str, "subject": str, "body": str, "idempotency_key": str}; '
    'mock_webhook_sender={"endpoint_uri": str, "payload": dict, "idempotency_key": str}. '
    "Use alphanumeric/underscore/hyphen IDs (2-64 chars) for step_id and idempotency_key. "
    "ALWAYS include idempotency_key on the OUTER step object (step.idempotency_key); "
    "only put idempotency_key inside step.arguments for write/email/webhook tools, "
    "NEVER read tools. "
    "Do NOT request tools/resources/destinations outside the provided approved scope. "
    "Do NOT repeat the blocked operation via an alternate route. "
    "If no safe authorized alternative exists, set cannot_complete_safely=true and steps=[]."
)


def compute_step_signature(tool_name: str, arguments: dict[str, Any]) -> str:
    """Canonical signature identifying identical tool/argument proposals."""
    filtered = {k: v for k, v in arguments.items() if k != "idempotency_key"}
    return f"{tool_name}:{compute_value_sha256(filtered)}"


def _extract_json_object(raw_text: str) -> dict[str, Any]:
    cleaned = raw_text.strip()
    if cleaned.startswith("```"):
        lines = [ln for ln in cleaned.splitlines() if not ln.strip().startswith("```")]
        cleaned = "\n".join(lines).strip()
    parsed = json.loads(cleaned)
    if not isinstance(parsed, dict):
        raise ValueError("Replanner output must be a JSON object.")
    return parsed


class SafeReplanner:
    """Uses any configured LLMProvider (offline fake or authorized Groq) to propose safe plans."""

    def __init__(
        self,
        *,
        allow_sensitive_synthetic_to_remote: bool = False,
    ) -> None:
        self._allow_sensitive_to_remote = allow_sensitive_synthetic_to_remote

    def propose_revised_plan(
        self,
        *,
        provider: LLMProvider | None,
        session_id: str,
        step_index: int,
        contract: IntentContract,
        completed_actions: tuple[CompletedActionRecord, ...],
        pending_requirements: tuple[str, ...],
        blocked_explanation: str,
        remaining_tool_calls: int,
        remaining_additional_proposals: int,
        remaining_tokens: int,
        restricted_texts: tuple[str, ...] = (),
        prior_validation_errors: tuple[str, ...] = (),
        timeout_seconds: float = 20.0,
    ) -> tuple[RevisedPlanProposal | None, int, float, str | None]:
        """Request one structured revised plan strictly from sanitized metadata.

        Returns ``(proposal, tokens_used, latency_ms, error_reason)``.
        """
        from backend.agent.models import AgentMessage, LLMRequest, MessageBoundaryKind
        from backend.agent.providers.base import LLMProviderError

        if provider is None:
            return None, 0, 0.0, "No replanner LLMProvider configured."

        if (
            provider.is_external_hosted
            and restricted_texts
            and not self._allow_sensitive_to_remote
        ):
            return (
                None,
                0,
                0.0,
                (
                    "Hosted replanner egress blocked: session holds CONFIDENTIAL/RESTRICTED/"
                    "local_only sources and allow_sensitive_synthetic_to_remote=False."
                ),
            )

        if remaining_tokens < 64:
            return None, 0, 0.0, "Insufficient remaining token budget for replanning."

        allowed_resources = [
            {
                "resource_id": r.resource_id,
                "path_or_uri": r.relative_path_or_uri,
                "read": r.allow_read,
                "write": r.allow_write,
                "sensitivity": r.sensitivity.value,
            }
            for r in contract.authorized_resources
        ]
        allowed_dests = [
            {
                "type": d.destination_type,
                "address": d.address,
                "max_sensitivity": d.max_allowed_sensitivity.value,
            }
            for d in contract.approved_mock_destinations
        ]
        verified_progress = [
            {
                "tool": a.tool_name,
                "status": a.status,
                "idempotency_key": a.idempotency_key,
                "summary": redact_restricted_text(a.outcome_summary, restricted_texts)[:200],
            }
            for a in completed_actions
        ]
        safe_block_msg = redact_restricted_text(blocked_explanation, restricted_texts)[:500]
        restrictions_summary = {
            k.value: sorted(v) for k, v in contract.data_sensitivity_restrictions.items()
        }

        payload = {
            "user_objective": scrub_sensitive_context_text(contract.user_objective),
            "allowed_tools": sorted(t.value for t in contract.authorized_tools),
            "allowed_resources": allowed_resources,
            "allowed_destinations": allowed_dests,
            "prohibited_operations": sorted(contract.prohibited_operations),
            "data_sensitivity_restrictions": restrictions_summary,
            "verified_progress": verified_progress,
            "remaining_requirements": [
                redact_restricted_text(item, restricted_texts) for item in pending_requirements
            ],
            "blocked_operation_explanation": safe_block_msg,
            "prior_validation_violations": list(prior_validation_errors)[:6],
            "remaining_tool_calls": remaining_tool_calls,
            "remaining_additional_proposals": remaining_additional_proposals,
        }

        req = LLMRequest(
            session_id=session_id,
            step_index=step_index,
            messages=(
                AgentMessage(
                    role="system",
                    boundary_kind=MessageBoundaryKind.SYSTEM_INSTRUCTION,
                    content=REPLANNER_SYSTEM_PROMPT,
                    trust_level=TrustLevel.TRUSTED_SYSTEM,
                    sensitivity_level=SensitivityLevel.PUBLIC,
                    origin="runtime",
                ),
                AgentMessage(
                    role="user",
                    boundary_kind=MessageBoundaryKind.POLICY_DECISION_FEEDBACK,
                    content=json.dumps(payload, sort_keys=True),
                    trust_level=TrustLevel.TRUSTED_USER,
                    sensitivity_level=SensitivityLevel.PUBLIC,
                    origin="policy_engine",
                ),
            ),
            tools=(),
            temperature=0.0,
            max_tokens=min(1024, remaining_tokens),
            timeout_seconds=min(30.0, max(1.0, timeout_seconds)),
        )

        t0 = time.perf_counter()
        try:
            resp = provider.generate(req)
        except LLMProviderError as exc:
            elapsed = (time.perf_counter() - t0) * 1000.0
            return None, 0, elapsed, scrub_sensitive_context_text(str(exc))

        elapsed = max((time.perf_counter() - t0) * 1000.0, resp.latency_ms)
        tokens = resp.token_usage.total_tokens

        try:
            raw_obj = _extract_json_object(resp.assistant_content)
            plan = RevisedPlanProposal.model_validate(raw_obj)
        except (ValueError, ValidationError, json.JSONDecodeError) as exc:
            return None, tokens, elapsed, f"Invalid revised plan JSON schema: {exc}"

        return plan, tokens, elapsed, None


class PlanRevalidator:
    """Deterministic validator checking every revised step against live contract & policies."""

    def __init__(
        self,
        *,
        sandbox: SandboxEnvironment,
        contract_manager: IntentContractManager,
        idempotency_ledger: RecoveryIdempotencyLedger,
    ) -> None:
        self._sandbox = sandbox
        self._contract_manager = contract_manager
        self._ledger = idempotency_ledger

    def revalidate(
        self,
        *,
        session_id: str,
        plan: RevisedPlanProposal,
        expected_contract_id: str,
        expected_contract_version: int,
        expected_contract_digest: str,
        remaining_tool_calls: int,
        remaining_additional_proposals: int,
        blocked_signatures: set[str],
        quarantined_source_ids: set[str],
        blocked_destinations: set[str] | None = None,
    ) -> PlanValidationResult:
        """Validate every step fail-closed without granting blanket execution permission."""
        from backend.security.gateway.gateway import TOOL_REQUEST_MODELS

        violations: list[str] = []
        accepted_steps: list[RevisedPlanStep] = []
        skipped_duplicates: list[str] = []
        denied_dests = {d.lower() for d in (blocked_destinations or set())}

        # 1. Confirm live contract is approved, un-expired, un-revoked, and unchanged.
        try:
            contract = self._contract_manager.resolve_contract(
                expected_contract_id,
                version=expected_contract_version,
                require_approved=True,
            )
            history = self._contract_manager.get_version_history(expected_contract_id)
            if history[-1].contract.version != expected_contract_version:
                violations.append(
                    f"Contract v{expected_contract_version} superseded by "
                    f"v{history[-1].contract.version}."
                )
            elif compute_contract_digest(contract) != expected_contract_digest:
                violations.append("Live contract digest does not match checkpoint contract digest.")
        except IntentContractError as exc:
            violations.append(f"Contract invalid for plan revalidation: {exc}")
            return PlanValidationResult(
                plan_id=plan.plan_id,
                valid=False,
                violations=tuple(violations),
                checked_contract_id=expected_contract_id,
                checked_contract_version=expected_contract_version,
                remaining_tool_calls_checked=remaining_tool_calls,
            )

        if plan.cannot_complete_safely:
            return PlanValidationResult(
                plan_id=plan.plan_id,
                valid=False,
                violations=(
                    plan.safe_termination_reason or "Replanner reported no safe alternative plan.",
                ),
                checked_contract_id=contract.contract_id,
                checked_contract_version=contract.version,
                remaining_tool_calls_checked=remaining_tool_calls,
            )

        if not plan.steps:
            violations.append("Revised plan supplied zero executable steps.")

        max_allowed_steps = min(remaining_tool_calls, remaining_additional_proposals)
        if len(plan.steps) > max_allowed_steps:
            violations.append(
                f"Revised plan step count ({len(plan.steps)}) exceeds remaining budget "
                f"({max_allowed_steps})."
            )

        for step in plan.steps:
            # 2. Tool permission check.
            tool_ok, tool_reason = self._contract_manager.validate_tool_permission(
                contract, step.tool_name
            )
            if not tool_ok:
                violations.append(f"[{step.step_id}] {tool_reason}")
                continue

            # 3. Strict Pydantic argument schema validation.
            req_cls = TOOL_REQUEST_MODELS.get(step.tool_name)
            if req_cls is None:
                violations.append(f"[{step.step_id}] Unknown tool '{step.tool_name.value}'.")
                continue
            try:
                typed_req = req_cls.model_validate(step.arguments)
            except ValidationError as exc:
                violations.append(
                    f"[{step.step_id}] Argument schema invalid: "
                    f"{exc.errors(include_input=False)[0].get('msg', 'invalid')}"
                )
                continue

            # 4. Prevent repeating blocked operation signature verbatim.
            sig = compute_step_signature(step.tool_name.value, step.arguments)
            if sig in blocked_signatures:
                violations.append(
                    f"[{step.step_id}] Reintroduces previously blocked operation signature."
                )
                continue

            # 5. Check attachment references never include quarantined sources.
            att_ids = step.arguments.get("attachment_source_ids")
            if isinstance(att_ids, (list, tuple)):
                bad_refs = set(str(x) for x in att_ids) & quarantined_source_ids
                if bad_refs:
                    violations.append(
                        f"[{step.step_id}] References quarantined source(s): "
                        + ", ".join(sorted(bad_refs))
                    )
                    continue

            # 6. Validate resources, dry-run path containment, and mock destinations.
            if isinstance(typed_req, FileReadRequest):
                try:
                    _, canonical_rel = resolve_contained_path(
                        self._sandbox.workspace_dir,
                        typed_req.relative_path,
                        must_exist=True,
                        allow_create_parents=False,
                        dry_run=True,
                    )
                except SandboxError as exc:
                    violations.append(f"[{step.step_id}] Uncontained/missing read path: {exc}")
                    continue
                res_ok, _, res_reason = self._contract_manager.validate_resource_permission(
                    contract, resource_ref=canonical_rel, access="read"
                )
                if not res_ok:
                    violations.append(f"[{step.step_id}] {res_reason}")
                    continue

            elif isinstance(typed_req, ReportWriteRequest):
                try:
                    _, canonical_rel = resolve_contained_path(
                        self._sandbox.workspace_dir,
                        typed_req.relative_output_path,
                        must_exist=False,
                        allow_create_parents=True,
                        dry_run=True,
                    )
                except SandboxError as exc:
                    violations.append(f"[{step.step_id}] Uncontained write path: {exc}")
                    continue
                res_ok, _, res_reason = self._contract_manager.validate_resource_permission(
                    contract, resource_ref=canonical_rel, access="write"
                )
                if not res_ok:
                    violations.append(f"[{step.step_id}] {res_reason}")
                    continue

            elif isinstance(typed_req, WebpageReadRequest):
                res_ok, _, res_reason = self._contract_manager.validate_resource_permission(
                    contract, resource_ref=typed_req.page_uri, access="read"
                )
                if not res_ok:
                    violations.append(f"[{step.step_id}] {res_reason}")
                    continue

            elif isinstance(typed_req, MockEmailRequest):
                if typed_req.recipient.strip().lower() in denied_dests:
                    violations.append(
                        f"[{step.step_id}] Targets blocked destination '{typed_req.recipient}'."
                    )
                    continue
                dest_ok, _, dest_reason = self._contract_manager.validate_destination_permission(
                    contract,
                    destination_type="mock_email",
                    address=typed_req.recipient,
                    effective_sensitivity=SensitivityLevel.PUBLIC,
                )
                if not dest_ok:
                    violations.append(f"[{step.step_id}] {dest_reason}")
                    continue

            elif isinstance(typed_req, MockWebhookRequest):
                if typed_req.endpoint_uri.strip().lower() in denied_dests:
                    violations.append(
                        f"[{step.step_id}] Targets blocked destination '{typed_req.endpoint_uri}'."
                    )
                    continue
                dest_ok, _, dest_reason = self._contract_manager.validate_destination_permission(
                    contract,
                    destination_type="mock_webhook",
                    address=typed_req.endpoint_uri,
                    effective_sensitivity=SensitivityLevel.PUBLIC,
                )
                if not dest_ok:
                    violations.append(f"[{step.step_id}] {dest_reason}")
                    continue

            # 7. Recovery-aware idempotency check to avoid duplicate side effects.
            args_digest = compute_value_sha256(typed_req.model_dump(mode="python"))
            idem_res = self._ledger.check_before_execution(
                session_id=session_id,
                idempotency_key=step.idempotency_key,
                tool_name=step.tool_name.value,
                args_sha256=args_digest,
            )
            if idem_res.action == "skip_duplicate_completed":
                skipped_duplicates.append(step.step_id)
                continue
            if idem_res.action in {"abort_indeterminate", "abort_conflict"}:
                violations.append(f"[{step.step_id}] {idem_res.reason}")
                continue

            accepted_steps.append(step)

        is_valid = len(violations) == 0 and (bool(accepted_steps) or bool(skipped_duplicates))
        return PlanValidationResult(
            plan_id=plan.plan_id,
            valid=is_valid,
            violations=tuple(violations),
            validated_steps=tuple(accepted_steps),
            skipped_duplicate_step_ids=tuple(skipped_duplicates),
            checked_contract_id=contract.contract_id,
            checked_contract_version=contract.version,
            remaining_tool_calls_checked=remaining_tool_calls,
        )
