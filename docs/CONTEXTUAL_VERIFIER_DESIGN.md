# Contextual Task-Alignment Verifier Design (Task Shield & LlamaFirewall)

**Team:** Team Shakti — Incursion 2027 (Track: Rogue Protocol — RP-2)  
**Module:** [contextual_verifier.py](../backend/security/detection/contextual_verifier.py), [models.py](../backend/security/detection/models.py)

---

## 1. Objective & Theoretical Grounding

AgentShield pairs fast pretrained prompt-injection screening with selective contextual task-alignment verification inspired by **Task Shield** (evaluating whether proposed actions genuinely contribute to the user objective) and **LlamaFirewall** (combining fast lightweight detection with contextual verification):

- Lightweight classifiers (`PromptGuard-2-22M`) inspect text tokens in isolation and miss context-dependent or subtle indirect tool injections (empirically `0.0` recall on `InjecAgent` indirect tool responses during Phase 6 validation).
- Conversely, invoking an LLM on every trivial step adds unnecessary latency, cost, and rate-limit contention.

`ContextualTaskVerifier` resolves this by triggering selectively inside `ZeroTrustExecutionGateway` when risk/provenance cues require deeper intent alignment.

---

## 2. When Verification Triggers vs. Short-Circuits

Inside `ZeroTrustExecutionGateway._coordinate_advisory_intelligence(...)`:

1. **Deterministic Short-Circuit:** If deterministic policy / `IntentContract` / `CaMeL` cross-tool flow evaluation already returns `DecisionOutcome.DENY`, `ContextualTaskVerifier` is **skipped cleanly** (`AlignmentVerdict.SKIPPED_DETERMINISTIC_DENY`) so blocked proposals waste zero remote LLM quota and cannot trigger spurious remote calls.
2. **Selective Activation:** When deterministic precheck yields `ALLOW` or `REVIEW`, verification runs only if `advisory_assessment.requires_contextual_verification=True` (ambiguous scores `[uncertainty_low, threshold_high)`, `INCOMPLETE_INSPECTION`, `CLASSIFICATION_ERROR`, external-untrusted egress tools, or degraded external screening) or when `advisory_assessment.risk_state == HIGH_RISK` requires structured forensic corroboration.

---

## 3. Data Egress, Confidentiality & Fail-Safe Guarantees

| Control | Implementation Detail (`contextual_verifier.py`) |
| :--- | :--- |
| **No Sensitive Remote Egress** | Checks `getattr(provider, "is_external_hosted", False)` and `request.sensitivity_level in {CONFIDENTIAL, RESTRICTED}`; unless `allow_sensitive_to_remote=True`, refuses outbound call with `AlignmentVerdict.BLOCKED_EGRESS_RESTRICTION`. |
| **Zero Tool Execution** | `LLMRequest(..., tools=())` exposes zero callable functions to the verifier LLM. |
| **Sanitized Metadata Only** | Supplies only scrubbed `approved_objective`, `proposed_tool`, `argument_keys`, `requested_destination`, authorized allowlists, provenance IDs, trust/sensitivity labels, and advisory score summary — never raw `RESTRICTED` documents, `.env` secrets, or inert ML research dataset records. |
| **Bounded JSON & Evidence Checks** | `_WireAlignmentPayload` validates strict schema bounds (`alignment_score in [0.0, 1.0]`, `aligned`, `suspected_hijack`, `uncertain`); cited `evidence_references` are filtered against runtime-supplied `allowed_evidence_refs` to prevent hallucinated source claims. |
| **Bounded Retries & Rate Limits** | Supports configurable `max_retries` (default `1`), `max_retry_sleep_seconds` (`45.0s`), `retry_after=...s` header parsing on HTTP 429, and explicit degradation states (`DEGRADED_RATE_LIMITED`, `DEGRADED_UNAVAILABLE`, `DEGRADED_ERROR`). |
| **Non-Authoritative Guarantee** | `ContextualVerificationResult` carries `advisory_only: Literal[True] = True` and `can_override_gateway_policy: Literal[False] = False`; `SUSPECTED_HIJACK` or `MISALIGNED` strictly escalates `ALLOW -> DENY` or `REVIEW` when configured, never granting permissions. |
