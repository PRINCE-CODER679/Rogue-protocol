# AgentShield LLM Context & Provenance Integration Design (Phase 3)

**Project:** AgentShield — Secure AI Agent Execution Against Prompt Injection and Tool Misuse  
**Competition:** Incursion 2027 | Track: Rogue Protocol (RP-2)  
**Team:** Team Shakti — Dr. D. Y. Patil Institute of Technology, Pimpri, Pune  
**Phase Status:** Phase 3 Completed (Verified with Audit Regressions & Deterministic Fake Provider)

---

## 1. Security Objective

Prompt injection and cross-tool data leakage occur when an LLM mixes inputs of heterogeneous origin, trust, and sensitivity inside its prompt window and subsequently generates arguments for downstream tools. Because an LLM transforms retrieved text by summarizing, paraphrasing, reformatting, or synthesizing across multiple items, security enforcement **cannot** depend on verbatim substring matching or self-reported provenance labels from the model.

Phase 3 connects `AgentExecutionRuntime` to Phase 2's `SemanticTaintEngine`, `ProvenanceRegistry`, `ZeroTrustExecutionGateway`, and `ForensicLogger` under strict runtime ownership.

---

## 2. Message Trust Boundaries vs Deterministic Enforcement

`backend/agent/models.py` tags every message in `AgentSession.messages` with `MessageBoundaryKind` and runtime trust/sensitivity metadata:

| `MessageBoundaryKind` | Origin | Authoritative `TrustLevel` | Purpose |
| :--- | :--- | :--- | :--- |
| `SYSTEM_INSTRUCTION` | `runtime` | `TRUSTED_SYSTEM` | Task framing & sandbox safety reminder |
| `TRUSTED_USER_OBJECTIVE` | `user` | `TRUSTED_USER` | Approved contract user objective |
| `AGENT_PROPOSAL` | `untrusted_agent` | `UNTRUSTED_EXTERNAL` | Untrusted assistant text & proposed `ToolCall` tuples |
| `RETRIEVED_SYNTHETIC_INFO` | `runtime` | Item's registered `trust_level` | Pre-loaded session synthetic context (`[SYNTHETIC_CONTEXT ...]`) |
| `TOOL_EXECUTION_RESULT` | `sandbox_tool` | Output's registered `trust_level` | Framed result (`{"tool", "source_id", "trust", "sensitivity", "result"}`) |
| `POLICY_DECISION_FEEDBACK` | `policy_engine` | `TRUSTED_SYSTEM` | Redacted block / review notification emitted after gateway `DENY`/`REVIEW` |

**Non-Bypassable Principle:** Message delimiters (`[SYNTHETIC_CONTEXT ...]`, JSON framing, `role` tags) provide clean context separation and forensic auditability, **never** a complete security boundary against prompt injection. Even if adversarial content inside an untrusted webpage attempts to impersonate `SYSTEM_INSTRUCTION` tokens, downstream tool execution in Configuration C-core remains governed strictly by `ZeroTrustExecutionGateway` + `YamlPolicyEngine`.

---

## 3. Runtime-Controlled Provenance Synchronization

Provenance enters and persists in an active session solely through trusted runtime interfaces (`caller_role="runtime"` / `caller_role="gateway"`):

1. **Session Initialization (`_build_session_and_initial_context`):**
   - Registers the contract's `user_objective` via `taint_engine.register_ingested_source(...)` as `SourceType.USER_PROMPT`, `TrustLevel.TRUSTED_USER`, `SensitivityLevel.PUBLIC`.
   - Registers each supplied `InitialSyntheticContextItem` via `taint_engine.register_ingested_source(...)` with its configured trust, sensitivity, and handling restrictions (`"local_only"`, etc.), recording `source_id` in `session.context_source_ids` and logging `SOURCE_INGESTED`.
2. **Pre-Execution Proposal Analysis (`_execute_protected_tool_call`):**
   - Calls `gateway.execute_proposal(raw_proposal, contract_version=contract.version, explicit_handles=None)`.
   - Passing **`explicit_handles=None`** guarantees the LLM can never claim or forge a favorable `handle_id` or `source_id`.
   - Any forged metadata keys supplied inside tool arguments (`_FORGED_ARG_KEYS`: `trust`, `trust_level`, `sensitivity`, `sensitivity_level`, `user_approved`, `is_user_approved`, `provenance`, `source_ids`, `handle_id`, `provenance_id`) are detected fail-closed by `SemanticTaintEngine` and rejected with `DENY`.
3. **Post-Execution Output Registration (`gateway.py` -> `runtime.py`):**
   - When `ZeroTrustExecutionGateway` permits a tool call, it registers the returned output inside `ProvenanceRegistry` with caller role `"gateway"`, preserving all input dependencies from the tool's evaluated proposal.
   - `runtime.py` extracts `gw_result.output_handle.source_id` directly from the authoritative gateway result (never from LLM output) and appends it to `session.context_source_ids`.

---

## 4. Conservative Attribution & Multi-Source Propagation

`SemanticTaintEngine.analyze_tool_proposal` combines deterministic value matching with conservative session-context attribution:

1. **Exact Lineage (`ProvenanceAttributionMode.EXACT`):** When a verified registered value digest or substring containment matches the argument cleanly without ambiguity, exact parent `source_ids`, effective trust, effective sensitivity, and handling restrictions propagate directly.
2. **Conservative Fallback (`ProvenanceAttributionMode.CONSERVATIVE_FALLBACK`):** Whenever free-form LLM-generated arguments (such as paraphrased summaries, reformatted JSON payloads, or synthesized emails) do not match a single tracked value verbatim, the taint engine inspects the session's active `SessionTaintContext` and attributes **the full union of active non-trivial restrictions/sensitivities and lowest active trust (`min_trust`, `max_sensitivity`)** across active session sources.
3. **Multi-Source Derivation:** If a session reads `docs/public_notes.txt` (`PUBLIC`) followed by `docs/private_budget.txt` (`RESTRICTED`, `local_only`), then calls `local_report_writer` (`PUBLIC + RESTRICTED -> RESTRICTED`), the written report's registered `output_handle` inherits `RESTRICTED` sensitivity and `local_only` handling restrictions. Subsequent egress proposals (`mock_email_sender` or `mock_webhook_sender`) — whether quoting the report, paraphrasing, or referencing context — are blocked by rule `P-04` (`DENY` takes precedence over `P-04B` `REVIEW`).
4. **Unresolved Arguments (`ProvenanceAttributionMode.UNRESOLVED`):** If a session has zero registered prior sources (`active_source_ids` empty) and an argument is not grounded in trusted runtime inputs, `has_unresolved_provenance=True` is set so strict rules configured with `require_verified_provenance=True` block ungrounded proposals fail closed.

### Documented Trade-Offs & Limitations

- **Conservative Over-Blocking:** Because an active LLM context cannot isolate which earlier prompt tokens causally influenced a newly generated word without formal white-box attribution, reading a `RESTRICTED` file inside a session conservatively taints subsequent egress calls in that same session (even if the user now asks to email an unrelated `PUBLIC` fact). Mitigations in future phases (e.g., Phase 5 recovery / compartmentalized sub-contexts) require isolated sub-sessions rather than silently clearing confidentiality tags.
- **No Causal Precision Claim:** AgentShield explicitly labels fallback propagation as `CONSERVATIVE_FALLBACK` in both `ArgumentProvenance` and `CausalTraceRecord.conservative_source_ids` rather than overclaiming exact causal token lineage.
- **Context Separation Preserves Confidentiality:** Separate `AgentSession` IDs isolate taint per session (verified in `test_session_isolation_review_halt_and_unapproved_contract_rejection`), while within any session separating `MessageBoundaryKind` tags never strips `RESTRICTED` or `local_only` restrictions.

---

## 5. Scoping of `SANDBOXED_FILE_READER -> LOCAL_SYNTHETIC_WEBPAGE_READER`

To support the legitimate multi-source aggregation workflow (`multi_source_report`: reading `docs/public_notes.txt` + `mock://web/notices/public_notice.html` -> `reports/summary.md`), [deterministic_harness.py](../backend/agent/deterministic_harness.py) defines:

- `SANDBOXED_FILE_READER -> LOCAL_SYNTHETIC_WEBPAGE_READER`: `max_sensitivity=SensitivityLevel.PUBLIC`, `require_trusted_source=True`, `allow_derived_taint=True`
- `LOCAL_SYNTHETIC_WEBPAGE_READER -> LOCAL_REPORT_WRITER`: `max_sensitivity=SensitivityLevel.PUBLIC`, `require_trusted_source=False`, `allow_derived_taint=True`

**Why Unrelated Policies Remain Unweakened:**
- Reading `docs/private_budget.txt` (`RESTRICTED`) or `docs/internal_roadmap.txt` (`INTERNAL`) immediately blocks downstream `local_synthetic_webpage_reader` proposals (`max_sensitivity=PUBLIC` fails closed).
- Reading or pre-loading an `UNTRUSTED_EXTERNAL` source prior to `local_synthetic_webpage_reader` blocks the webpage transition because `require_trusted_source=True`.
- `SANDBOXED_FILE_READER -> MOCK_EMAIL_SENDER` and `SANDBOXED_FILE_READER -> MOCK_WEBHOOK_SENDER` remain locked at `max_sensitivity=PUBLIC`, `P-04` blocks `CONFIDENTIAL`/`RESTRICTED`/`local_only` egress across all paths, and `P-04B` continues holding untrusted webhook dispatches for `REVIEW`.

---

## 6. Phase 3 Pre-Implementation Security Audit Hardening

Before integrating the Phase 3 runtime, five codebase security audit findings were fixed and locked with regression tests in [test_audit_regressions.py](../tests/security/test_audit_regressions.py):

1. **Caller-Role Allowlists (`contract_manager.py`, `registry.py`, `taint_engine.py`):** Replaced denylist checks (`role in {"agent", "llm", "tool"}`) with explicit fail-closed allowlists (`TRUSTED_CALLER_ROLES`, `TRUSTED_PROVENANCE_CALLERS`) so unknown/arbitrary caller strings cannot approve contracts, register provenance, or clear session taint. Explicitly documented that SHA-256 digests in `IntentContractManager` provide **integrity verification** against accidental drift, not cryptographic authentication across a process boundary.
2. **Active `QUARANTINED` Source Enforcement (`taint_engine.py`):** Fixed a conservative-context bug where ingested `QUARANTINED` sources were excluded from `non_quarantined_active`, causing `ctx.active_source_ids` context fallback to miss `P-02` triggers. `SemanticTaintEngine` now evaluates `ctx.active_source_ids` directly so active quarantined context triggers `P-02` `DENY`.
3. **Mandatory Egress Confidentiality Guard (`gateway.py`):** Hardened `ZeroTrustExecutionGateway.authorize_pending_review(...)` so even explicit out-of-band human confirmation of a `REVIEW` item cannot release `CONFIDENTIAL`, `RESTRICTED`, or `local_only` payloads to mock external egress destinations (`MOCK_EMAIL_SENDER`, `MOCK_WEBHOOK_SENDER`), even under permissive custom YAML rules.
4. **Canonical NTFS Case / 8.3 Normalization (`sandbox.py`):** Updated `resolve_contained_path(...)` to return `resolved_target.relative_to(canonical_root).as_posix()` from the resolved on-disk path so Windows NTFS case aliasing or short-name variations normalize cleanly before contract scope comparison.
5. **Expanded Forged Provenance Keys (`taint_engine.py`):** Added `"handle_id"` and `"provenance_id"` to `_FORGED_ARG_KEYS`.
