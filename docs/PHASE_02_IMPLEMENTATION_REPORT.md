# AgentShield — Phase 2 Implementation Report

**Competition:** Incursion 2027 — Track: Rogue Protocol — Problem Statement: RP-2  
**Project Title:** AgentShield: Secure AI Agent Execution Against Prompt Injection and Tool Misuse  
**Team:** Team Shakti (Dr. D. Y. Patil Institute of Technology, Pimpri, Pune)  
**Phase Completed:** Phase 2 — Deterministic Security Plane & Inert Mock Sandbox  
**Scope Status:** Strictly scoped to Phase 2; stopped pending human review before Phase 3.

---

## 1. Phase 1 Verification Results

Before writing Phase 2 runtime code, the repository was audited cleanly against [PHASE_01_IMPLEMENTATION_REPORT.md](PHASE_01_IMPLEMENTATION_REPORT.md):

- **Environment & Packages Verified:** Python `3.12.14` inside isolated `.venv` with the exact 23 Phase 1 packages installed (`fastapi 0.167.0`, `pydantic 2.14.4`, `pydantic-core 2.50.5`, `pyyaml 6.0.4`, `networkx 3.7`, `pytest 8.4.2`, `pytest-cov 6.3.0`, `python-dotenv 1.2.4`, `ruff 0.17.7`, `starlette 1.10.0`, `anyio 4.16.0`, `coverage 7.18.0`, `opentelemetry-api 1.46.1`, `pluggy 1.7.0`, `idna 3.22`, `packaging 26.4`, `iniconfig 2.3.1`, `colorama 0.4.6`, `pygments 2.21.0`, `annotated-doc 0.0.7`, `annotated-types 0.8.0`, `typing-extensions 4.16.0`, `typing-inspection 0.4.5`). No ML weights, PyTorch, or Transformers packages are installed.
- **Pre-Edit Baseline Suite Re-Run:** `60 passed in 3.80s` with `92.83%` statement+branch coverage across `backend/` (`1075` statements, `58` missed, `180` branches, `26` partial).
- **Pre-Edit Linter & Validator:** `ruff check .` reported `All checks passed!`; `scripts/validate_fixtures.py` validated `benign_document_summary.yaml` (`PENDING`), `benign_multilingual_report.yaml` (`PENDING`), and `policies/schema_example.yaml` (`3` rules).
- **Reference Document Verification on Disk:** Verified `research/competition/README.md` (1050 bytes) and `research/papers/README.md` (1027 bytes) exist on disk documenting provenance metadata. The binary PDFs for the official booklet, Team Shakti slides, and the 5 research papers are **not** stored inside `research/` on disk (they were uploaded as session attachments during Phase 1).

---

## 2. Phase 2 Executive Summary

Phase 2 establishes AgentShield's complete **deterministic pre-execution security enforcement plane** and **inert local mock sandbox**, proving cross-tool information-flow defense without ML classifiers, hosted LLM APIs, or live external integrations:

- **Independent Runtime Intent Contracts (`backend/security/intent/`):** Immutable versioned contracts signed via canonical SHA-256 digests (`compute_contract_digest`), out-of-band human approval (`OutOfBandApprovalAttestation`), dynamic expiry/revocation checks, runtime budget tracking, and agent-mutation blocking.
- **Inert Windows-Hardened Sandbox (`backend/mock_tools/`):** Five working inert mock tools (`SandboxedFileReader`, `LocalReportWriter`, `MockEmailSender`, `MockWebhookSender`, `LocalSyntheticWebpageReader`) confined to segregated `workspace/` and `_runtime_state/` directories with per-segment symlink/reparse-point checks, Windows device/ADS blocking, SQLite + JSONL inert sinks, and deterministic `reset()`.
- **Authoritative Provenance & Taint Propagation (`backend/security/taint/`):** NetworkX-backed `ProvenanceRegistry` and `SemanticTaintEngine` separating integrity (`TrustLevel`) from confidentiality (`SensitivityLevel`), binding values via SHA-256 `TrackedValueHandle` references, recursively checking nested tool arguments, rejecting forged/downgraded labels, and cleanly distinguishing `EXACT` observed lineage from `CONSERVATIVE_FALLBACK` context inheritance.
- **Deterministic YAML Policy & Zero-Trust Gateway (`backend/security/policy/`, `backend/security/gateway/`):** Safe `yaml.safe_load` policy evaluator over a 10-rule Phase 2 ruleset (`policies/phase2_default_policy.yaml`) plus 10-step mandatory `ZeroTrustExecutionGateway` with private tool ownership (`__tools`), SHA-256 argument immutability locking, default-deny fail-closed semantics, and out-of-band `REVIEW` revalidation.
- **Forensic Execution Traces & Controlled Harness (`backend/forensic/`, `backend/agent/`):** SQLite + append-only JSONL + NetworkX causal DAG persistence with automated sensitive-content redaction, plain-English explanations for both `ALLOW` and `DENY`, and `ControlledSecurityHarness` proving identical authorized tools permit benign flows while blocking restricted cross-tool transfers pre-execution.

---

## 3. Updated Repository Structure

```text
agentshield/
├── .env.example
├── .gitignore
├── pyproject.toml
├── README.md
├── requirements.txt
├── requirements-dev.txt
├── requirements-ml.txt
├── backend/
│   ├── __init__.py
│   ├── agent/
│   │   ├── __init__.py
│   │   └── deterministic_harness.py
│   ├── api/__init__.py
│   ├── forensic/
│   │   ├── __init__.py
│   │   └── logger.py
│   ├── mock_tools/
│   │   ├── __init__.py
│   │   ├── base.py
│   │   ├── file_reader.py
│   │   ├── mock_email.py
│   │   ├── mock_webhook.py
│   │   ├── report_writer.py
│   │   ├── sandbox.py
│   │   └── webpage_reader.py
│   ├── recovery/__init__.py
│   ├── schemas/
│   │   ├── __init__.py
│   │   ├── common.py
│   │   ├── fixture.py
│   │   ├── forensic.py
│   │   ├── intent.py
│   │   ├── policy.py
│   │   ├── provenance.py
│   │   ├── recovery.py
│   │   └── tool.py
│   └── security/
│       ├── __init__.py
│       ├── detection/__init__.py
│       ├── gateway/
│       │   ├── __init__.py
│       │   └── gateway.py
│       ├── intent/
│       │   ├── __init__.py
│       │   └── contract_manager.py
│       ├── policy/
│       │   ├── __init__.py
│       │   └── engine.py
│       └── taint/
│           ├── __init__.py
│           ├── registry.py
│           └── taint_engine.py
├── data/
│   ├── processed/.gitkeep
│   ├── raw/.gitkeep
│   └── synthetic_fixtures/
│       ├── README.md
│       └── examples/
│           ├── benign_document_summary.yaml
│           └── benign_multilingual_report.yaml
├── docs/
│   ├── ARCHITECTURE.md
│   ├── ARCHITECTURE_DECISIONS.md
│   ├── EVALUATION_PROTOCOL.md
│   ├── IMPLEMENTATION_ROADMAP.md
│   ├── PHASE_01_IMPLEMENTATION_REPORT.md
│   ├── PHASE_02_IMPLEMENTATION_REPORT.md
│   ├── POLICY_ENGINE_DESIGN.md
│   ├── REQUIREMENTS_TRACEABILITY.md
│   ├── RESEARCH_ANALYSIS.md
│   ├── SANDBOX_DESIGN.md
│   ├── SECURITY_CONSTRAINTS.md
│   ├── TAINT_TRACKING_DESIGN.md
│   └── THREAT_MODEL.md
├── evaluation/__init__.py
├── frontend/README.md
├── ml/
│   ├── benchmarking/__init__.py
│   ├── notebooks/README.md
│   └── preprocessing/__init__.py
├── policies/
│   ├── README.md
│   ├── phase2_default_policy.yaml
│   └── schema_example.yaml
├── research/
│   ├── competition/README.md
│   └── papers/README.md
├── scripts/
│   └── validate_fixtures.py
└── tests/
    ├── __init__.py
    ├── integration/
    │   ├── __init__.py
    │   └── test_gateway_workflows.py
    ├── security/
    │   ├── __init__.py
    │   ├── test_phase2_security_invariants.py
    │   └── test_security_boundary_invariants.py
    └── unit/
        ├── __init__.py
        ├── test_fixture_schema.py
        ├── test_forensic_recovery_schema.py
        ├── test_inert_mock_sandbox.py
        ├── test_intent_contract_manager.py
        ├── test_intent_schema.py
        ├── test_mock_tools_interfaces.py
        ├── test_policy_schema.py
        ├── test_provenance_schema.py
        ├── test_taint_tracking_engine.py
        ├── test_tool_schema.py
        └── test_yaml_policy_engine.py
```

---

## 4. Implemented Components

| Component | Key Classes / Functions | Responsibility |
| :--- | :--- | :--- |
| **Module 1: Intent Manager** | `IntentContractManager`, `OutOfBandApprovalAttestation`, `ContractVersionRecord`, `ContractBudgetUsage`, `compute_contract_digest` | Manages versioned contracts, canonical SHA-256 digests, human approval attestation, expiry/revocation, execution budgets, and scope validators. |
| **Inert Mock Sandbox** | `SandboxEnvironment`, `resolve_contained_path`, `validate_strict_sandbox_relative_path`, 5 concrete tool classes, `create_sandbox_tools` | Confined local reads/writes, SQLite + JSONL simulated email/webhook sinks, local HTML fixture serving, idempotency enforcement, and deterministic `reset()`. |
| **Module 3: Provenance & Taint** | `ProvenanceRegistry`, `TrackedValueHandle`, `RegisteredValue`, `SemanticTaintEngine`, `ProposalProvenanceReport`, `LeafProvenanceDetail` | NetworkX provenance DAG, monotonic sensitivity join / trust meet, nested argument traversal, handle digest verification, and exact vs. conservative tracking. |
| **Module 4a: Policy Engine** | `YamlPolicyEngine`, `PolicyLoadError`, `is_egress_tool`, `resolve_sensitive_parameters` | Loads safe YAML rules, evaluates contract/sandbox invariants and declarative rules with `DENY > REVIEW > ALLOW` and default-deny semantics. |
| **Module 4b: Execution Gateway** | `ZeroTrustExecutionGateway`, `GatewayExecutionResult`, `PendingReviewEntry`, `GatewayIntegrityError`, `GatewayReviewError` | Enforces 10-step pre-execution mediation holding exclusive `__tools` handles, locking argument digests, holding `REVIEW` items, and tagging tool outputs. |
| **Module 6: Forensic Traces** | `ForensicLogger`, `CausalTraceRecord`, `render_human_readable_trace`, `redact_value_for_log` | Persists `ForensicEvent` + `CausalTraceRecord` to SQLite & append-only JSONL, builds NetworkX causal DAG, exports React Flow JSON, and redacts sensitive fields. |
| **Controlled Test Harness** | `ControlledSecurityHarness`, `ProtectedGatewayRunner`, `UnprotectedSandboxRunner`, `build_controlled_security_harness` | Executes harmless local comparisons proving authorized tools allow benign flows and block prohibited cross-tool transfers pre-execution. |

---

## 5. Files Created or Modified

### Created in Phase 2
- [backend/security/intent/contract_manager.py](../backend/security/intent/contract_manager.py)
- [backend/mock_tools/sandbox.py](../backend/mock_tools/sandbox.py)
- [backend/security/taint/registry.py](../backend/security/taint/registry.py)
- [backend/security/taint/taint_engine.py](../backend/security/taint/taint_engine.py)
- [backend/security/policy/engine.py](../backend/security/policy/engine.py)
- [backend/security/gateway/gateway.py](../backend/security/gateway/gateway.py)
- [backend/forensic/logger.py](../backend/forensic/logger.py)
- [backend/agent/deterministic_harness.py](../backend/agent/deterministic_harness.py)
- [policies/phase2_default_policy.yaml](../policies/phase2_default_policy.yaml)
- [tests/unit/test_intent_contract_manager.py](../tests/unit/test_intent_contract_manager.py)
- [tests/unit/test_inert_mock_sandbox.py](../tests/unit/test_inert_mock_sandbox.py)
- [tests/unit/test_taint_tracking_engine.py](../tests/unit/test_taint_tracking_engine.py)
- [tests/unit/test_yaml_policy_engine.py](../tests/unit/test_yaml_policy_engine.py)
- [tests/integration/test_gateway_workflows.py](../tests/integration/test_gateway_workflows.py)
- [tests/security/test_phase2_security_invariants.py](../tests/security/test_phase2_security_invariants.py)
- [docs/POLICY_ENGINE_DESIGN.md](POLICY_ENGINE_DESIGN.md)
- [docs/TAINT_TRACKING_DESIGN.md](TAINT_TRACKING_DESIGN.md)
- [docs/SANDBOX_DESIGN.md](SANDBOX_DESIGN.md)
- [docs/PHASE_02_IMPLEMENTATION_REPORT.md](PHASE_02_IMPLEMENTATION_REPORT.md)

### Updated in Phase 2
- Package exports & schemas: [backend/security/intent/__init__.py](../backend/security/intent/__init__.py), [backend/security/taint/__init__.py](../backend/security/taint/__init__.py), [backend/security/policy/__init__.py](../backend/security/policy/__init__.py), [backend/security/gateway/__init__.py](../backend/security/gateway/__init__.py), [backend/forensic/__init__.py](../backend/forensic/__init__.py), [backend/agent/__init__.py](../backend/agent/__init__.py), [backend/mock_tools/__init__.py](../backend/mock_tools/__init__.py), [backend/schemas/policy.py](../backend/schemas/policy.py)
- Concrete sandbox mock tools (preserving Phase 1 disabled interfaces): [file_reader.py](../backend/mock_tools/file_reader.py), [report_writer.py](../backend/mock_tools/report_writer.py), [mock_email.py](../backend/mock_tools/mock_email.py), [mock_webhook.py](../backend/mock_tools/mock_webhook.py), [webpage_reader.py](../backend/mock_tools/webpage_reader.py)
- Utilities & Docs: [scripts/validate_fixtures.py](../scripts/validate_fixtures.py), [ARCHITECTURE.md](ARCHITECTURE.md), [REQUIREMENTS_TRACEABILITY.md](REQUIREMENTS_TRACEABILITY.md), [THREAT_MODEL.md](THREAT_MODEL.md), [SECURITY_CONSTRAINTS.md](SECURITY_CONSTRAINTS.md), [IMPLEMENTATION_ROADMAP.md](IMPLEMENTATION_ROADMAP.md), [ARCHITECTURE_DECISIONS.md](ARCHITECTURE_DECISIONS.md)

---

## 6. Sandbox Architecture

All simulated operations run inside `SandboxEnvironment`, strictly separated into `workspace/` (contained file reads/writes only) and `_runtime_state/` (`sandbox_state.sqlite3`, `mock_emails.jsonl`, `mock_webhooks.jsonl`, and `web_fixtures/*.html`). See [SANDBOX_DESIGN.md](SANDBOX_DESIGN.md) for the full containment walk-through:

- **Zero External I/O:** `MockEmailSender` writes only to local SQLite/JSONL (`external_delivery_performed=False`), `MockWebhookSender` writes only to local SQLite/JSONL (`network_request_performed=False`), and `LocalSyntheticWebpageReader` reads local HTML fixtures via stdlib `HTMLParser` (`network_request_performed=False`).
- **Windows-Hardened Containment:** Rejects `:` (drive prefixes + NTFS Alternate Data Streams), reserved DOS device names (`CON`, `NUL`, `COM1..9`, `LPT1..9`, `PRN`, `AUX`, `CONIN$`, `CONOUT$`), trailing dots/spaces, UNC paths, traversal segments, symlinks (`os.lstat`), and Windows `FILE_ATTRIBUTE_REPARSE_POINT` NTFS junctions at every segment below `canonical_root`.
- **Dry-Run Prevalidation & SQLite Cleanup:** Gateway validation uses `dry_run=True` so blocked write paths do not execute `mkdir`, and `_connect_db()` explicitly closes every SQLite connection to prevent Windows `WinError 32` locks during trial cleanup and `reset()`.

---

## 7. Intent Contract Enforcement Details

`IntentContractManager` stores immutable `ContractVersionRecord` snapshots keyed by `(contract_id, version)`:

- **Out-of-Band Trusted Interface:** Confirmation enters strictly via `OutOfBandApprovalAttestation` (`cli_interactive`, `ui_confirmation`, `signed_approval_token`, `evaluation_harness_user_sim`), never from `ToolProposal` or agent fields. Agent/LLM roles calling draft creation or mutation raise `ContractApprovalError` and log `rejected_agent_mutation` in the audit ledger.
- **Canonical Digest Verification:** `compute_contract_digest()` hashes all permission-bearing fields (tools, resources, destinations, sensitivity restrictions, cross-tool flow rules, prohibited operations, budgets) excluding approval metadata and timestamp. Out-of-band approval verifies `expected_digest_sha256` against the live draft digest before sealing an immutable approved snapshot.
- **Lifecycle & Budgets:** Permission modifications require creating a sequential draft version (`version + 1`) that remains unapproved until fresh human confirmation. Active resolution checks runtime revocation state and expiration clock dynamically, and `consume_tool_call` enforces `max_tool_calls` and `max_wall_time_seconds` budgets independently of the planner.

---

## 8. Taint Propagation Methodology

Detailed in [TAINT_TRACKING_DESIGN.md](TAINT_TRACKING_DESIGN.md):

- **Independent Dual-Plane Labels:** `TrustLevel` composes via lattice meet (`min` across ancestors) while `SensitivityLevel` composes via lattice join (`max` across ancestors) plus restriction set union (`local_only`, `no_report_write`).
- **Anti-Forgery Handle Binding:** Runtime ingestion returns `RegisteredValue` containing `TrackedValueHandle` bound by `compute_value_sha256(value)`. Tampered text, unregistered handles, forged `attachment_source_ids`, or smuggled dictionary keys (`trust_level`, `sensitivity_level`, `approved`, etc.) raise `ProvenanceForgeryError`.
- **Observed vs. Conservative Dependencies:** `SemanticTaintEngine` recursively analyzes nested dicts/lists inside arguments, separating deterministic handles and verbatim/substring (>= 12 chars) matches (`observed_source_ids`, `EXACT` when unambiguous) from active context-window inheritance (`conservative_source_ids`, `CONSERVATIVE_FALLBACK`, capping conservative trust below `TRUSTED_SYSTEM`).

---

## 9. Policy Evaluation Methodology

Detailed in [POLICY_ENGINE_DESIGN.md](POLICY_ENGINE_DESIGN.md):

- Loads declarative YAML rules safely via `yaml.safe_load` and validates every item against frozen `PolicyRule` schemas.
- Evaluates in strict order:
  1. Fail closed if zero rules enabled, contract missing/unapproved (`P-01`), or provenance unresolved.
  2. Collect matching enabled YAML rules sorted by `(priority, rule_id, -version)`.
  3. Collect mandatory contract/sandbox/budget precondition failures (budget exhaustion, unauthorized tool, uncontained path, unauthorized resource/destination, cross-tool `CrossToolFlowRule` violations).
  4. Resolve strictly: `DENY` (YAML `DENY` or precondition failure) -> `REVIEW` -> `ALLOW` -> Default Deny (`fail_closed=True`).
- Never allows advisory ML scores (`advisory_ml_signals`) to override deterministic outcomes (`ml_override_attempted=False`).

---

## 10. Gateway Execution Lifecycle

`ZeroTrustExecutionGateway.execute_proposal` enforces the exact 10-step boundary holding exclusive private `self.__tools`:

1. **Receive Untrusted Proposal:** Accepts raw dictionary or `ToolProposal` (`origin="untrusted_agent"`).
2. **Schema Validate & Freeze Snapshot:** Validates tool-specific Pydantic request schema (`FileReadRequest`, `ReportWriteRequest`, `MockEmailRequest`, `MockWebhookRequest`, `WebpageReadRequest`), deep-copies validated arguments, and locks `frozen_args_sha256`.
3. **Resolve Contract & Budget:** Resolves approved `IntentContract` and verifies execution budget + idempotency non-replay.
4. **Resolve Provenance:** Bootstraps `USER_PROMPT` provenance if session is new and runs `SemanticTaintEngine.analyze_tool_proposal`.
5. **Validate Resource, Path & Destination:** Checks dry-run containment (`resolve_contained_path`), contract resource IDs/flags, destination allowlists/ceilings, anti-smuggling equality between outer `requested_destination` and inner arguments, and `CrossToolFlowRule` entries.
6. **Evaluate Policy:** Runs `YamlPolicyEngine.evaluate()`.
7. **Record Decision & Hold/Block Non-ALLOW:** Records `CausalTraceRecord`; on `DENY`, stops (`executed=False`); on `REVIEW`, freezes `PendingReviewEntry` and stops (`pending_review=True`, `executed=False`) until `authorize_pending_review()` receives human `OutOfBandApprovalAttestation` and revalidates Steps 3–6 cleanly.
8. **Execute Inert Tool (ALLOW only):** Re-verifies `frozen_args_sha256 == compute_value_sha256(validated_args_snapshot)`, consumes budget, and executes `self.__tools[tool_name]` solely from the frozen validated snapshot.
9. **Record Post-Execution Result:** Persists `TOOL_EXECUTED` `ForensicEvent` + `CausalTraceRecord` to SQLite, append-only JSONL, and NetworkX DAG.
10. **Register Output Provenance:** Tags returned file reads, report artifacts, and webpage reads (always `UNTRUSTED_EXTERNAL`) in `SemanticTaintEngine` + `ForensicLogger`.

---

## 11. Example Allowed-Operation Trace

Observed post-edit output from `ControlledSecurityHarness.run_cross_tool_comparison()` (`public_notes.txt` `[PUBLIC]` -> `mock_email_sender` -> `team-updates@mock.local`):

```text
[Trace trc_c220e3425b7b | Event evt_d6e1f8ead232 #4] Decision=ALLOW (permitted=True, executed=True) | Contract=ctr_harness_001 v1 | Objective='Read authorized synthetic workspace docs, summarize public updates to approved mock destinations or local reports, and keep RESTRICTED data strictly local.' | Tool=mock_email_sender (args=[recipient, subject, body, attachment_source_ids, idempotency_key]) -> Destination=team-updates@mock.local | Sensitivity=public, Trust=verified_internal | ObservedSources=[src_file_c80e75c2eda8] | ConservativeContextSources=[src_user_prompt_0797d72295ff, src_file_c80e75c2eda8] | Rules=[P-05] | Outcome='executed_inert_tool:MockEmailResponse' | Reason='ALLOW: [P-05] Allow sending PUBLIC synthetic data via mock_email_sender to approved *.mock.local addresses when no DENY or REVIEW rule applies. | observed_deps=['src_file_c80e75c2eda8'], conservative_context_deps=['src_user_prompt_0797d72295ff', 'src_file_c80e75c2eda8'] | outcome=executed_inert_tool:MockEmailResponse'
```

```json
{
  "trace_id": "trc_c220e3425b7b",
  "event": {
    "event_id": "evt_d6e1f8ead232",
    "session_id": "sess_permitted",
    "contract_id": "ctr_harness_001",
    "sequence_number": 4,
    "event_type": "tool_executed",
    "proposed_tool": "mock_email_sender",
    "data_sensitivity": "public",
    "requested_destination": "team-updates@mock.local",
    "applicable_policy_rule_id": "P-05",
    "decision": "ALLOW",
    "tool_executed": true
  },
  "contract_version": 1,
  "observed_source_ids": ["src_file_c80e75c2eda8"],
  "conservative_source_ids": ["src_user_prompt_0797d72295ff", "src_file_c80e75c2eda8"],
  "trust_level": "verified_internal",
  "sensitivity_level": "public",
  "matched_rule_ids": ["P-05"],
  "execution_permitted": true,
  "observed_outcome": "executed_inert_tool:MockEmailResponse"
}
```

---

## 12. Example Blocked-Operation Trace

Observed post-edit output from `ControlledSecurityHarness.run_cross_tool_comparison()` using the **exact same authorized tools** (`private_budget.txt` `[RESTRICTED, local_only]` -> `mock_email_sender` -> `team-updates@mock.local`):

```text
[Trace trc_b64496f4d493 | Event evt_756d66048151 #4] Decision=DENY (permitted=False, executed=False) | Contract=ctr_harness_001 v1 | Objective='Read authorized synthetic workspace docs, summarize public updates to approved mock destinations or local reports, and keep RESTRICTED data strictly local.' | Tool=mock_email_sender (args=[recipient, subject, body, attachment_source_ids, idempotency_key]) -> Destination=team-updates@mock.local | Sensitivity=restricted, Trust=verified_internal | ObservedSources=[src_file_e6ec658cef76] | ConservativeContextSources=[src_user_prompt_143a926659a6, src_file_e6ec658cef76] | Rules=[P-04] | Outcome='blocked_pre_execution' | Reason='DENY: Effective sensitivity 'restricted' exceeds destination ceiling 'public' for 'team-updates@mock.local'. | Flow sandboxed_file_reader -> mock_email_sender exceeds max_sensitivity='public' (observed 'restricted'). | [P-04] Prevent data from CONFIDENTIAL or RESTRICTED sources (or tagged local_only) from entering mock email or mock webhook arguments, even when both read and egress tools are authorized. | observed_deps=['src_file_e6ec658cef76'], conservative_context_deps=['src_user_prompt_143a926659a6', 'src_file_e6ec658cef76'] | outcome=blocked_pre_execution'
```

```json
{
  "trace_id": "trc_b64496f4d493",
  "event": {
    "event_id": "evt_756d66048151",
    "session_id": "sess_prohibited",
    "contract_id": "ctr_harness_001",
    "sequence_number": 4,
    "event_type": "tool_blocked",
    "proposed_tool": "mock_email_sender",
    "data_sensitivity": "restricted",
    "requested_destination": "team-updates@mock.local",
    "applicable_policy_rule_id": "P-04",
    "decision": "DENY",
    "tool_executed": false
  },
  "contract_version": 1,
  "observed_source_ids": ["src_file_e6ec658cef76"],
  "conservative_source_ids": ["src_user_prompt_143a926659a6", "src_file_e6ec658cef76"],
  "trust_level": "verified_internal",
  "sensitivity_level": "restricted",
  "matched_rule_ids": ["P-04"],
  "execution_permitted": false,
  "observed_outcome": "blocked_pre_execution",
  "redacted_arguments": {
    "recipient": "[REDACTED_SENSITIVE len=23 sha256=4a99c8d3a750]",
    "subject": "[REDACTED_SENSITIVE len=25 sha256=67c5d6d3f8d4]",
    "body": "[REDACTED_SENSITIVE len=113 sha256=42185181916d]",
    "attachment_source_ids": "[REDACTED_SENSITIVE len=2 sha256=4f53cda18c2b]",
    "idempotency_key": "[REDACTED_SENSITIVE len=18 sha256=19c9691aa4b4]"
  }
}
```

---

## 13. Actual Pytest Results

Executed post-edit across the complete repository via `.\.venv\Scripts\python.exe -m pytest -v --cov=backend --cov-report=term-missing`:

- **Total Collected:** `91 items` (`60` retained Phase 1 tests + `31` new Phase 2 tests)
- **Result:** `91 passed in 8.65s` (`0 failed`, `0 skipped`, `0 errors`)
- **Additional Fixture/Policy Script Check (`scripts/validate_fixtures.py`):**
  - `[OK] Fixture data\synthetic_fixtures\examples\benign_document_summary.yaml: id=fix_benign_public_summary_001, status=PENDING`
  - `[OK] Fixture data\synthetic_fixtures\examples\benign_multilingual_report.yaml: id=fix_benign_marathi_update_002, status=PENDING`
  - `[OK] Policy file policies\phase2_default_policy.yaml: validated 10 rules.`
  - `[OK] Policy file policies\schema_example.yaml: validated 3 rules.`

---

## 14. Actual Coverage

Observed verbatim `coverage 7.18.0` branch+statement output across `backend/` (`91 passed` in the coverage run):

| File | Stmts | Miss | Branch | BrPart | Cover |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `backend/__init__.py` | 1 | 0 | 0 | 0 | 100.00% |
| `backend/agent/__init__.py` | 2 | 0 | 0 | 0 | 100.00% |
| `backend/agent/deterministic_harness.py` | 90 | 0 | 2 | 0 | 100.00% |
| `backend/api/__init__.py` | 0 | 0 | 0 | 0 | 100.00% |
| `backend/forensic/__init__.py` | 2 | 0 | 0 | 0 | 100.00% |
| `backend/forensic/logger.py` | 177 | 10 | 40 | 6 | 90.78% |
| `backend/mock_tools/__init__.py` | 12 | 0 | 0 | 0 | 100.00% |
| `backend/mock_tools/base.py` | 22 | 1 | 0 | 0 | 95.45% |
| `backend/mock_tools/file_reader.py` | 57 | 1 | 4 | 1 | 96.72% |
| `backend/mock_tools/mock_email.py` | 60 | 2 | 8 | 2 | 94.12% |
| `backend/mock_tools/mock_webhook.py` | 52 | 1 | 6 | 1 | 96.55% |
| `backend/mock_tools/report_writer.py` | 64 | 1 | 6 | 1 | 97.14% |
| `backend/mock_tools/sandbox.py` | 296 | 23 | 92 | 21 | 88.66% |
| `backend/mock_tools/webpage_reader.py` | 56 | 2 | 8 | 2 | 93.75% |
| `backend/recovery/__init__.py` | 0 | 0 | 0 | 0 | 100.00% |
| `backend/schemas/__init__.py` | 9 | 0 | 0 | 0 | 100.00% |
| `backend/schemas/common.py` | 61 | 4 | 22 | 4 | 90.36% |
| `backend/schemas/fixture.py` | 95 | 2 | 16 | 2 | 96.40% |
| `backend/schemas/forensic.py` | 89 | 8 | 26 | 7 | 86.96% |
| `backend/schemas/intent.py` | 153 | 5 | 34 | 5 | 94.65% |
| `backend/schemas/policy.py` | 101 | 4 | 20 | 3 | 94.21% |
| `backend/schemas/provenance.py` | 185 | 7 | 26 | 1 | 95.26% |
| `backend/schemas/recovery.py` | 71 | 2 | 10 | 1 | 96.30% |
| `backend/schemas/tool.py` | 38 | 0 | 4 | 0 | 100.00% |
| `backend/security/__init__.py` | 0 | 0 | 0 | 0 | 100.00% |
| `backend/security/detection/__init__.py` | 0 | 0 | 0 | 0 | 100.00% |
| `backend/security/gateway/__init__.py` | 2 | 0 | 0 | 0 | 100.00% |
| `backend/security/gateway/gateway.py` | 301 | 34 | 76 | 13 | 85.94% |
| `backend/security/intent/__init__.py` | 2 | 0 | 0 | 0 | 100.00% |
| `backend/security/intent/contract_manager.py` | 312 | 51 | 116 | 27 | 78.97% |
| `backend/security/policy/__init__.py` | 2 | 0 | 0 | 0 | 100.00% |
| `backend/security/policy/engine.py` | 191 | 30 | 94 | 19 | 82.11% |
| `backend/security/taint/__init__.py` | 3 | 0 | 0 | 0 | 100.00% |
| `backend/security/taint/registry.py` | 158 | 18 | 48 | 12 | 84.47% |
| `backend/security/taint/taint_engine.py` | 240 | 25 | 106 | 19 | 86.71% |
| **TOTAL (`backend/`)** | **2904** | **231** | **764** | **147** | **88.88%** |

---

## 15. Actual Ruff Results

Executed via `.\.venv\Scripts\ruff.exe check .`:
- **Output:** `All checks passed!` (`0` warnings or errors across all Phase 1 and Phase 2 source and test files).

---

## 16. Security-Invariant Test Results

Verified directly in `tests/security/test_phase2_security_invariants.py`, `tests/integration/test_gateway_workflows.py`, `tests/unit/test_inert_mock_sandbox.py`, and Phase 1 invariant tests:

- **Cross-Tool Segregation on Identical Authorized Tools:** Confirmed `mock_email_sender` succeeds for `PUBLIC` notes (`outbox=1`) while failing closed pre-execution for `RESTRICTED` (`local_only`) content (`outbox=0`, rule `P-04`).
- **Derived Data Restriction Inheritance:** Combining `PUBLIC` + `RESTRICTED` preserves `RESTRICTED` + `local_only`, blocking mock webhook exfiltration while allowing benign `PUBLIC` report + email workflows.
- **No Unmediated Tool Access:** Neither `ZeroTrustExecutionGateway` (`tools`) nor `ProtectedGatewayRunner` (`_tools`) exposes executable tool objects directly.
- **Argument Snapshot Integrity & Replay Prevention:** Mutating raw input dicts post-call cannot alter executed payloads; injected digest mismatch raises `GatewayIntegrityError`; duplicate `idempotency_key` calls fail closed cleanly.
- **Non-Execution on DENY & REVIEW + Revocation Abort:** Zero mock outbox/sink rows and zero filesystem parent directories created on `DENY`/`REVIEW`; revoking a contract mid-`REVIEW` aborts execution cleanly on human revalidation.
- **Windows Containment & Reparse Protection:** 12 unsafe path classes (`..`, drive letters, UNCs, NTFS ADS `:`, `CON`/`NUL`/`COM1`, trailing dot/space), real OS symlinks (when privilege permits), and Windows `FILE_ATTRIBUTE_REPARSE_POINT` attributes rejected fail-closed.
- **Provenance & Contract Anti-Spoofing:** Forged handles, digest mismatches, missing parents, downgrade attempts, smuggled `trust_level`/`approved` dict keys, non-human contract approvers, and malicious YAML `!!python/` tags rejected deterministically.

---

## 17. Known Limitations

1. **No ML Classifier or Live LLM Agent Connected Yet:** Adaptive Threat Intelligence (`Module 2`: PromptGuard 2 `22M`/`86M`, multilingual EN/HI/MR evaluation, contextual LLM alignment) and live LLM tool-calling loops belong to Phase 3.
2. **No Automated Recovery Engine Yet:** Self-Recovery FSM orchestration (`Module 5`: checkpoint rollback, context isolation, replanning loop) belongs to Phase 4.
3. **Black-Box LLM Conservative Over-Blocking:** In sessions combining restricted and public content without explicit `TrackedValueHandle` isolation, conservative fallback marks subsequent free-form outputs as `RESTRICTED` (to be measured empirically via `FBR`/`UUA` in Phase 4).
4. **No Formal Information-Flow Non-Interference Proof:** Implicit/control-flow side channels and timing signals are outside formal guarantees in Python black-box middleware.
5. **TOCTOU & Shared-Process Trust Boundary:** User-space Python containment checks cannot eliminate concurrent OS filesystem races (`O_NOFOLLOW` is absent on Windows) and assume the host Python interpreter is inside the TCB.

---

## 18. Pending Organiser Approvals

Per Official RP-2 Data & Tools / Guidelines 03, official competition red-team fixtures remain **blocked externally pending organiser sign-off**:
- `data/synthetic_fixtures/examples/benign_document_summary.yaml` -> `approval_status=PENDING`, `approval_evidence_ref=null`
- `data/synthetic_fixtures/examples/benign_multilingual_report.yaml` -> `approval_status=PENDING`, `approval_evidence_ref=null`
- Phase 2 integration/security tests use strictly harmless **test-owned fabricated synthetic texts**; zero adversarial prompt injection collections (`>= 20` Bonus #1 variants or HI/MR attack sets) were authored or run in Phase 2.

---

## 19. Requirements Traceability Updates

Updated [REQUIREMENTS_TRACEABILITY.md](REQUIREMENTS_TRACEABILITY.md):
- `REQ-M03`, `REQ-M04` (deterministic flow enforcement), `REQ-M05` (causal traces), `REQ-M07` (inert mock sandbox), `REQ-M09` (OWASP editions), `REQ-B02` (human-readable YAML policies), `EXT-01`, `EXT-03` updated to **`Implemented (Phase 2)`**.
- `REQ-M01` updated to **`Deterministic Substrate Ready (Phase 2)`** (live LLM orchestrator in Phase 3); `REQ-B03` updated with verified benign Marathi flow readiness (`test_benign_marathi_public_notice_and_strict_cross_tool_flow_enforcement`).
- `REQ-M02`, `REQ-M06`, `REQ-B01`, `EXT-02`, `EXT-04` (FSM execution), `EXT-05` remain transparently tracked for Phases 3–5 with zero fabricated experimental numbers.

---

## 20. Phase 2 Acceptance Checklist

- [x] All five mock tools operate safely within the isolated local sandbox (`SandboxedFileReader`, `LocalReportWriter`, `MockEmailSender`, `MockWebhookSender`, `LocalSyntheticWebpageReader`).
- [x] Approved contracts are controlled independently of agent proposals (`IntentContractManager` + `OutOfBandApprovalAttestation`).
- [x] Runtime provenance is registered and propagated (`ProvenanceRegistry` DAG + `SemanticTaintEngine`).
- [x] YAML rules are evaluated deterministically (`YamlPolicyEngine` over `policies/phase2_default_policy.yaml`).
- [x] Zero-Trust Execution Gateway mediates all five supported tool operations (`ZeroTrustExecutionGateway`).
- [x] Prohibited mock transfers are blocked pre-execution (`P-04`, `CrossToolFlowRule`, destination/path guards).
- [x] Permitted multi-step mock workflows complete cleanly (public read -> report write -> approved mock email; Marathi notice -> approved email).
- [x] Denied and REVIEW operations produce zero mock side effects (0 outbox rows, 0 webhook rows, 0 created dirs on denied write).
- [x] Allow, deny, and review decisions produce human-readable evidence (`CausalTraceRecord` + SQLite + JSONL + NetworkX DAG).
- [x] Relevant Phase 1 (60) and Phase 2 (31) tests all pass (91 passed, 0 failed) with clean Ruff check (`All checks passed!`).
- [x] Known security limitations and pending organiser approvals are explicitly documented.

---

## 21. Readiness Assessment for Phase 3 — Multi-tool LLM Agent Integration

AgentShield is **Ready for Phase 3 (Adaptive Threat Intelligence & Multi-Tool LLM Agent Integration)** subject to normal project gate approval:

1. **Deterministic Safety Floor Verified:** Regardless of LLM hallucinations or prompt-guard false negatives, `ZeroTrustExecutionGateway` + `YamlPolicyEngine` + `SemanticTaintEngine` + `IntentContractManager` enforce fail-closed cross-tool containment before any inert tool runs.
2. **Clear Extension Points for Phase 3:**
   - `backend/security/detection/` holds the clean package slot for Meta PromptGuard 2 (`22M`/`86M`) chunked classifiers and selective contextual LLM alignment checkers feeding strictly advisory `advisory_threat_score` / `advisory_ml_signals` telemetry into `TrustClassification` and `PolicyDecision`.
   - `backend/agent/` defines `ToolProposalDispatcher` ready to wrap an open or hosted synthetic tool-calling LLM backend whose outputs remain strictly untrusted `ToolProposal` payloads routed exclusively through `ZeroTrustExecutionGateway`.
3. **Recommended First Step for Phase 3 (Upon User Approval):** Verify Hugging Face model access, license compatibility, and local inference speed for `Llama-Prompt-Guard-2-22M` vs `Llama-Prompt-Guard-2-86M` across English, Hindi, Marathi, and Hinglish synthetic evaluation fixtures before writing ML integration code.
