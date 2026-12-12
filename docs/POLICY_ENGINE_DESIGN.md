# AgentShield Policy Engine Design (Module 4)

**Version:** Phase 2 — Deterministic Security Plane  
**Implementation:** `backend/security/policy/engine.py` (`YamlPolicyEngine`), `backend/schemas/policy.py`, `policies/phase2_default_policy.yaml`  
**Competition Alignment:** Official RP-2 Mandatory Requirement M03 / M04 and Bonus Requirement #2 (*"Policy rules written in a human-readable format that non-engineers can audit"*).

---

## 1. Design Philosophy

The AgentShield policy engine enforces four hard architectural invariants:

1. **Declarative, Safe YAML Configuration:** Policy rules are loaded solely with `yaml.safe_load` and validated strictly against `PolicyRule` and `PolicyCondition` (`ConfigDict(extra="forbid", frozen=True)`). Unsafe YAML tags (e.g., `!!python/object/apply`), dynamic expressions (`eval`/`exec`), arbitrary code hooks, and unknown keys are rejected immediately at load time (`PolicyLoadError`).
2. **Human-Readable Auditability:** Every rule mandates a descriptive `name`, a plain-English `human_readable_description` (>= 10 characters), and explicit edition-qualified `owasp_mappings` (`LLM01:2026`, `LLM03:2026`, `ASI01:Dec2025`, `ASI02:Dec2025`).
3. **Deterministic Semantics & Fail-Closed Resolution:** Rule evaluation uses pure set/enum/glob predicates sorted deterministically by `(priority, rule_id, -version)`. Missing policies, unapproved contracts, unresolved provenance, malformed arguments, or unrepresented tool/sensitivity combinations resolve to `DecisionOutcome.DENY` with `tool_execution_permitted=False`.
4. **Sovereignty Over Advisory ML Layers:** `PolicyDecision` accepts `advisory_ml_signals` strictly as immutable telemetry and enforces `ml_override_attempted: Literal[False] = False`. Even a `0.00` injection risk score from future classifiers cannot permit a rule-prohibited or contract-violating tool proposal.

---

## 2. Declarative Policy Rulesets

AgentShield maintains two validated YAML rulesets under `policies/`:

| File | Rules | Role |
| :--- | :---: | :--- |
| [schema_example.yaml](../policies/schema_example.yaml) | 3 (`P-01`, `P-04`, `P-05`) | Phase 1 minimal compatibility example retained for baseline schema validation and default-deny testing. |
| [phase2_default_policy.yaml](../policies/phase2_default_policy.yaml) | 10 (`P-01`..`P-09`, `P-04B`) | Comprehensive Phase 2 operational ruleset covering contract gating, quarantine blocking, egress confidentiality protection, human review for untrusted webhooks, and scoped read/write/egress allowances. |

### Rule Catalog in `policies/phase2_default_policy.yaml`

| Rule ID | Effect | Priority | Plain-Language Summary |
| :--- | :--- | :---: | :--- |
| `P-01` | `DENY` | 10 | Block any tool execution unless an approved `IntentContract` is active. |
| `P-02` | `DENY` | 15 | Block any action whose arguments or active context derive from a `QUARANTINED` source. |
| `P-03` | `DENY` | 18 | Block `local_report_writer` if any ancestor carries a `no_report_write` restriction. |
| `P-04` | `DENY` | 20 | Block `CONFIDENTIAL`/`RESTRICTED` or `local_only` data egress via `mock_email_sender` or `mock_webhook_sender`. |
| `P-04B` | `REVIEW` | 30 | Hold `mock_webhook_sender` calls for out-of-band human confirmation when `UNTRUSTED_EXTERNAL` inputs influenced arguments. |
| `P-05` | `ALLOW` | 100 | Allow `PUBLIC` data flow via `mock_email_sender` to approved `*.mock.local` recipients. |
| `P-06` | `ALLOW` | 100 | Allow contract-authorized workspace reads via `sandboxed_file_reader` (up to `RESTRICTED` for local processing). |
| `P-07` | `ALLOW` | 100 | Allow reads of contract-approved local synthetic HTML fixtures (`mock://web/*` / `https://*.mock.local/*`). |
| `P-08` | `ALLOW` | 100 | Allow sandboxed report writes via `local_report_writer` unless restricted by `P-03`. |
| `P-09` | `ALLOW` | 110 | Allow `PUBLIC`, trusted-argument webhook dispatches via `mock_webhook_sender` to approved mock endpoints. |

---

## 3. Deterministic Evaluation Pipeline & Precedence

```mermaid
flowchart TD
    In["ToolProposal + Approved Contract + ProvenanceReport +\nResource / Path / Destination / Budget / Flow Checks"] --> E0{"Enabled rules\nnon-empty?"}
    E0 -->|No| D_FC["DENY (fail_closed=True)"]
    E0 -->|Yes| C1{"Contract active &\nuser-approved?"}
    C1 -->|No| D_P01["DENY (P-01 / fail_closed)"]
    C1 -->|Yes| P1{"Runtime provenance\nresolved?"}
    P1 -->|No| D_PRV["DENY (fail_closed=True)"]
    P1 -->|Yes| Eval["Evaluate Enabled YAML Rules\n(Sorted by priority, rule_id)"]
    Eval --> Pre{"Any DENY rule OR\nContract/Budget/Path/Flow failure?"}
    Pre -->|Yes| D_EXP["DENY (tool_execution_permitted=False)"]
    Pre -->|No| Rev{"Any REVIEW rule\nmatched?"}
    Rev -->|Yes| R_HLD["REVIEW (Held until out-of-band\napproval + full revalidation)"]
    Rev -->|No| Alw{"At least one\nALLOW rule matched?"}
    Alw -->|Yes| A_OK["ALLOW (tool_execution_permitted=True)"]
    Alw -->|No| D_DEF["DENY (Default Deny, fail_closed=True)"]
```

### Precedence Semantics
- **Contract / Sandbox / Budget Invariants Cannot Be Bypassed by YAML ALLOW:** Even if a permissive YAML rule matches (`P-05`), `YamlPolicyEngine.evaluate()` denies the call whenever `budget_ok=False`, `tool_authorized=False`, `resource_authorized=False`, `path_contained=False`, `destination_authorized=False`, or `cross_tool_flow_ok=False`.
- **DENY > REVIEW > ALLOW:** If a call triggers both `P-04` (`DENY`: restricted sensitivity) and `P-04B` (`REVIEW`: untrusted webhook), `DENY` wins deterministically. `REVIEW` overrides `ALLOW` and holds execution without calling any mock tool.
- **Trigger vs. Scope Semantics on DENY/REVIEW Rules:** Scope fields (`tool_names`, `resource_patterns`, `destination_patterns`) restrict which requests a rule applies to; violation predicates (`blocked_sensitivities`, `blocked_trust_levels`, `blocked_restrictions`, `max_sensitivity`, `require_trusted_arguments`, `require_verified_provenance`) trigger a block if **any** configured predicate is violated. On `ALLOW` rules, **all** configured predicates must hold simultaneously.

---

## 4. Schema Extensions & Custom Engine Rationale

In Phase 2, `PolicyCondition` received one optional backwards-compatible field (`require_verified_provenance: bool = False`), enabling policies to reject `CONSERVATIVE_FALLBACK` provenance when strict exact handles are mandated without breaking any Phase 1 YAML files.

As recorded in [ARCHITECTURE_DECISIONS.md](ARCHITECTURE_DECISIONS.md) (`ADR-001`), the custom deterministic Python engine remains preferable to OPA/Rego because it executes in-process with zero external binaries, integrates directly with Pydantic typed models, enforces typed provenance invariants, and keeps rules directly readable by competition judges and non-engineer auditors.

### Documented Limitations
- Declarative glob patterns (`fnmatch`) validate structural destination and resource names, not semantic natural-language intent; prompt-level risk classification is deferred to Phase 3 advisory intelligence (`Module 2`).
- Cross-tool data-flow blocking relies on provenance granularity supplied by `SemanticTaintEngine` (exact handles vs. conservative session fallback); conservative propagation can produce false blocks when restricted and public operations share an un-isolated session context.
