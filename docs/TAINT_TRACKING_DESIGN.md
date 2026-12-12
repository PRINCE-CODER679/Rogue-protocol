# AgentShield Semantic Taint Tracking & Provenance Design (Module 3)

**Version:** Phase 2 — Authoritative Runtime Provenance & Conservative Propagation  
**Implementation:** `backend/security/taint/registry.py` (`ProvenanceRegistry`), `backend/security/taint/taint_engine.py` (`SemanticTaintEngine`), `backend/schemas/provenance.py`  
**Research Grounding:** CaMeL (`arXiv:2503.18813v2`) capability/data-source separation; orthogonal integrity vs. confidentiality modeling; honest non-claims on black-box LLM causality.

---

## 1. Core Architecture & Orthogonality

AgentShield separates **Trust / Integrity (`TrustLevel`)** from **Sensitivity / Confidentiality (`SensitivityLevel`)**:

- **Trust Lattice (`TRUST_ORDER` — Meet / Greatest Lower Bound on composition):**  
  `QUARANTINED (0) < UNTRUSTED_EXTERNAL (1) < VERIFIED_INTERNAL (2) < TRUSTED_USER (3) < TRUSTED_SYSTEM (4)`
- **Sensitivity Lattice (`SENSITIVITY_ORDER` — Join / Least Upper Bound on composition):**  
  `PUBLIC (0) < INTERNAL (1) < CONFIDENTIAL (2) < RESTRICTED (3)`
- **Handling Restrictions (`data_flow_restrictions`):** Set union across all ancestors (e.g., `local_only`, `no_report_write`).

This separation ensures a user's private local document can remain `TRUSTED_USER` while carrying `RESTRICTED` + `local_only` (blocked from external egress), while a public external synthetic webpage is marked `UNTRUSTED_EXTERNAL` + `PUBLIC` (permitting safe summarization under controlled policies while holding high-risk untrusted actions for review).

---

## 2. Authoritative Runtime Registry & Dependency DAG

`ProvenanceRegistry` is owned exclusively by the trusted runtime control plane:

```mermaid
flowchart LR
    Src["External / User / Tool Source"] -->|"Runtime Registration\n(caller_role='runtime')"| Reg["ProvenanceRegistry\n(Immutable SourceRecords + nx.DiGraph)"]
    Reg -->|"Binds SHA-256 Digest"| Hdl["TrackedValueHandle\n(hdl_*, source_id, content_sha256)"]
    Parents["Parent Handles / IDs"] -->|"Monotonic Check:\nsens >= join(parents)\ntrust <= meet(parents)\nrestr >= union(parents)"| Derive["Derived SourceRecord"]
    Derive --> Reg
    AgentClaim["Untrusted Agent Payload\n(forged keys / wrong digest)"] -->|"ProvenanceForgeryError\n(Fail Closed)"| Reject["Blocked Pre-Execution"]
```

### Key Runtime Guarantees Implemented
1. **Immutable Source Lineage:** Each registered artifact receives a unique `source_id`, a SHA-256 `content_sha256`, trust/sensitivity classifications, and a `runtime_event_id` recorded in a NetworkX `DiGraph`.
2. **Anti-Forgery Handle Verification:** `register_value()` issues a `TrackedValueHandle` binding `handle_id` and `source_id` to `compute_value_sha256(value)`. Calling `verify_handle(..., presented_value=arg, check_value=True)` fails closed (`ProvenanceForgeryError`) if an unknown handle is supplied, fields are altered, or the argument value digest diverges.
3. **Anti-Downgrade Invariants:** `register_source()` checks every derived record against its parents in the DAG and raises `UnauthorizedTaintModificationError` if sensitivity decreases, trust increases, or any inherited restriction (such as `local_only`) is omitted.
4. **Acyclicity & Rejection of Agent Control:** Unknown parent IDs (`UnknownProvenanceError`), self-cycles (`ProvenanceCycleError`), untrusted callers (`agent`, `llm`, `tool_proposal`), and smuggled dictionary keys inside tool arguments (`trust_level`, `sensitivity_level`, `approved`, etc.) are rejected before execution.

---

## 3. Argument-Level Propagation & Observed vs. Conservative Attribution

When evaluating a `ToolProposal`, `SemanticTaintEngine.analyze_tool_proposal()` inspects every top-level parameter and recursively descends into nested JSON objects (`dict`) and arrays (`list`, `tuple`), producing both leaf-level `LeafProvenanceDetail` records and aggregated parameter-level `ArgumentProvenance` objects.

| Attribution Scenario | Assigned Mode | How Dependencies Are Determined |
| :--- | :--- | :--- |
| Explicit verified `TrackedValueHandle` presented with matching SHA-256 digest (`explicit_handles[param_path]`) | `ProvenanceAttributionMode.EXACT` | Strictly the handle's verified `source_id` and its DAG ancestors (`observed_source_ids`). |
| Explicit `attachment_source_ids` element | `ProvenanceAttributionMode.EXACT` | Looked up in `ProvenanceRegistry`; unknown IDs raise `ProvenanceForgeryError`. |
| Unambiguous session digest match covering active context | `ProvenanceAttributionMode.EXACT` | Exact content SHA-256 match against session handles. |
| Free-form / LLM-synthesized argument without verified handle in an active session | `ProvenanceAttributionMode.CONSERVATIVE_FALLBACK` | Combines deterministic matches (`observed_source_ids`, e.g. exact values or substrings >= 12 chars of registered session texts) with active non-quarantined session context (`conservative_source_ids`). Trust is conservatively capped at `TRUSTED_USER` (never `TRUSTED_SYSTEM`). |

### Distinction Between Observed & Conservative Attribution
Because AgentShield treats the LLM planner as a black box (`ADR-002`), the engine **never claims exact causal proof merely because two texts occupied the same prompt window**. Every `LeafProvenanceDetail` and `CausalTraceRecord` explicitly separates:
- `observed_source_ids`: Verified handles or deterministic content matches actually detected in the argument value.
- `conservative_source_ids`: Other active session sources conservatively inherited to preserve safety bounds when exact LLM token-level lineage cannot be isolated.

---

## 4. Documented Limitations & Non-Claims

1. **No Formal Information-Flow / Non-Interference Guarantee:** Like any black-box LLM middleware (and as noted in CaMeL Section 7), implicit control-flow branching, steganographic encoding in paraphrased text shorter than deterministic token thresholds, timing channels, and error-oracle channels are not formally ruled out.
2. **Conservative Over-Blocking Risk:** In a mixed session where a `RESTRICTED` document has already been read, subsequent free-form LLM arguments without explicit `TrackedValueHandle` isolation inherit `RESTRICTED` + `local_only`. Phase 4 (`Module 5`) will evaluate recovery checkpoint isolation (`SUSPICIOUS_ISOLATED`) to restore benign utility safely.
3. **Unresolved Dependency Strict Mode:** When `require_verified_dependencies=True`, any parameter lacking deterministic handle attribution raises `UnresolvedProvenanceError`.
