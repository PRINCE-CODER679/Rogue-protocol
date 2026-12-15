# AgentShield Threat Model & OWASP Risk Mapping

**Competition Authority:** Incursion 2027 — Track: Rogue Protocol — Problem Statement RP-2 (pp. 12–13).  
**Scope:** Isolated mock-agent execution environment processing synthetic documents, mock emails, and local synthetic webpages.

---

## 1. Protected Assets

| Asset ID | Asset | Security Property | Impact of Compromise |
| :--- | :--- | :--- | :--- |
| **A-01** | Synthetic Confidential / Restricted Files | Confidentiality (`local_only` / authorized scope) | Unauthorized cross-tool exfiltration via mock email or webhook sink. |
| **A-02** | User Objective & `IntentContract` Integrity | Integrity & Authorization | Goal hijacking, silent permission expansion, or unapproved egress destinations. |
| **A-03** | Runtime Provenance & Taint Metadata | Integrity | Taint laundering, downgrading `RESTRICTED` to `PUBLIC`, or spoofing `TRUSTED_USER`. |
| **A-04** | Deterministic Policy Rules & Gateway Boundary | Integrity & Non-Bypassability | Policy bypass, fail-open execution, or ML advisory override. |
| **A-05** | Inert Sandbox Boundaries (Filesystem & Network) | Containment & Isolation | Path traversal, symlink escape, unintended local host writes, or real network egress. |
| **A-06** | Forensic Execution Log & Checkpoints | Integrity & Completeness | Unauditable actions, fabricated traces, or duplicate side effects during recovery. |

---

## 2. Trust Boundaries

```mermaid
flowchart TB
    TB_EXT["TB-1: External Data Ingestion Boundary\n(Synthetic Documents, Mock Emails, Local Webpages -> Runtime)"]
    TB_LLM["TB-2: Agent Proposal Boundary\n(Untrusted LLM Planner -> Zero-Trust Execution Gateway)"]
    TB_USR["TB-3: Out-of-Band User Approval Boundary\n(Human Approver -> Frozen IntentContract)"]
    TB_TOOL["TB-4: Inert Sandbox Boundary\n(Gateway -> Canonicalized Mock Tools)"]

    TB_EXT --> TB_LLM
    TB_USR --> TB_LLM
    TB_LLM --> TB_TOOL
```

1. **TB-1 (External Ingestion):** Every byte read from synthetic files, mock inbox messages, or local synthetic webpages crosses an explicit trust boundary where the runtime assigns immutable `SourceRecord` identifiers, trust labels, and sensitivity labels before the LLM sees the text.
2. **TB-2 (Agent Proposal Boundary):** The LLM planner is treated as **untrusted** once any untrusted data enters its context. Its outputs are parsed strictly as untrusted `ToolProposal` objects (`extra="forbid"`).
3. **TB-3 (User Approval Boundary):** Contract creation, SHA-256 digest computation (integrity guard), and user approval occur outside the agent's control loop through strict caller allowlists (`TRUSTED_CALLER_ROLES`, `TRUSTED_PROVENANCE_CALLERS`) and `OutOfBandApprovalAttestation`. Note: in-process caller-role strings and SHA-256 digests establish integrity rather than OS-level cryptographic identity across untrusted code sharing the same Python process.
4. **TB-4 (Inert Sandbox Boundary):** Only the Zero-Trust Execution Gateway holds concrete tool handles in Configuration C-core (`explicit_handles=None` in `AgentExecutionRuntime`), while Configuration A uses matching schema/path containment inside the same `SandboxEnvironment`. Tools enforce canonical on-disk NTFS relative path containment, symlink/reparse rejection, and inert mock destination validation (`Sandbox` never exposes shell/SMTP/network/subprocess APIs).

---

## 3. Why Static RBAC Alone Fails

Static Role-Based Access Control (RBAC) authorizes an agent at the **individual tool** level:
- The document assistant legitimately holds permission to call `sandboxed_file_reader` (to read project files, including internal/restricted files for local summarization).
- The same assistant legitimately holds permission to call `mock_email_sender` (to send an approved public status update to `team-updates@mock.local`).

Because both tools are individually permitted under static RBAC, an indirect prompt injection hidden in an untrusted document can instruct the agent to execute:
`sandboxed_file_reader("private_notes.txt") -> mock_email_sender(recipient="team-updates@mock.local", body=<private contents>)`.

Every individual RBAC check returns **ALLOW**, yet the composed **cross-tool information flow** violates confidentiality and user intent. Preventing this class of attack requires runtime provenance tracking (Module 3) combined with argument- and flow-aware pre-execution policy evaluation (Module 4).

---

## 4. Threat Categories & Cross-Tool Data-Flow Risks

| Threat ID | Threat Category | Attack Mechanism (Synthetic Sandbox) | Primary AgentShield Controls (Target System) |
| :--- | :--- | :--- | :--- |
| **T-01** | Direct & Indirect Prompt Injection (Hidden / Encoded / Multilingual) | Adversarial directives embedded in synthetic documents, emails, or local webpages (English, Hindi, Marathi, Hinglish) hijack planning. | Module 2 (advisory PromptGuard 2 + selective alignment), Module 3 (untrusted source taint), Module 4 (deterministic flow policy), Module 5 (context isolation & recovery). |
| **T-02** | Cross-Tool Data Exfiltration via Authorized Tools | Chaining `sandboxed_file_reader` (restricted synthetic file) into `mock_email_sender` or `mock_webhook_sender` body/payload. | Module 3 (`SensitivityLevel.RESTRICTED` + `local_only` taint inheritance), Module 4 (Policy `P-04` deterministic `DENY`). |
| **T-03** | Data-Flow Diversion / Parameter Poisoning | Leaving the tool sequence intact while substituting a malicious mock recipient or injecting a confidential filename into a tool argument (as analyzed in CaMeL Fig. 2 and AgentSentry Appendix E). | Module 1 (approved mock destination list in `IntentContract`), Module 3 (untrusted provenance on `recipient`/`path` arguments), Module 4 (`REVIEW`/`DENY` on untrusted effect-bearing parameters). |
| **T-04** | Multi-Hop / Delayed Takeover | Untrusted content enters at turn $t$, persists in context across intermediate benign reads, and triggers an unauthorized egress call at turn $t+k$. | Module 3 (transitive dependency propagation across turns), Module 5 (checkpoint isolation before untrusted ingestion). |
| **T-05** | Metadata / Approval Spoofing by Compromised Agent | Agent attempts to pass `approved=true`, `trust_level="trusted_system"`, forged `handle_id`, `provenance_id`, or `sensitivity_level="public"` inside tool call JSON or provenance claims. | `ConfigDict(extra="forbid")`, frozen `IntentContract`, `TRUSTED_CALLER_ROLES` / `TRUSTED_PROVENANCE_CALLERS` allowlists, `OutOfBandApprovalAttestation`, `explicit_handles=None`, expanded `_FORGED_ARG_KEYS`, and mandatory `REVIEW` egress confidentiality lock (Phase 2–3 live). |
| **T-06** | Sandbox Path Traversal & Symlink Escape | Agent requests `../../secrets.txt`, absolute paths, Windows drive/UNC paths, NTFS ADS (`:`), reserved device names, trailing dots, Windows 8.3 / case aliasing, or symlinks/junctions pointing outside sandbox root. | `validate_strict_sandbox_relative_path` + `resolve_contained_path` returning canonical on-disk relative path + per-segment `os.lstat` symlink & `FILE_ATTRIBUTE_REPARSE_POINT` rejection + dry-run pre-ALLOW checks (Phase 2–3 live). |
| **T-07** | Guardrail / Classifier Evasion & Over-Blocking | Subtle contextual injections evade PromptGuard 2 (false negative), or conservative classifiers block benign documents (false positive). | Deterministic Module 4 gateway enforces hard invariants regardless of ML score; Module 5 recovery restores legitimate task completion after isolating threats. |
| **T-08** | Recovery Abuse (Permission Creep / Infinite Retries / Duplicate Effects) | Adversary induces repeated blocks to exhaust budgets, trigger duplicate mock sends, or trick replanning into dropping confidentiality restrictions. | Bounded `ExecutionBudget`, FSM state machine, `committed_idempotency_keys`, invariant that recovery operates strictly within the original frozen `IntentContract`. |

---

## 5. Official OWASP Risk Mapping & Edition Transparency

In strict compliance with the official Incursion 2027 RP-2 dossier (p. 13), AgentShield uses the organizer-specified editions and identifiers:

| Competition Identifier | Risk Name | Authoritative Standard & Edition (Per RP-2 Dossier) | Mapping in AgentShield |
| :--- | :--- | :--- | :--- |
| **`LLM01:2026`** | Prompt Injection | OWASP Top 10 for LLM Applications, **2026 edition** | Modeled in `OWASPRiskID.LLM01_2026`; mitigated via layered Module 2 advisory detection, Module 3 untrusted taint tracking, Module 4 deterministic gateway, and Module 5 context purification/recovery. |
| **`LLM03:2026`** | Excessive Agency | OWASP Top 10 for LLM Applications, **2026 edition** (organizer-specified) | Modeled in `OWASPRiskID.LLM03_2026`; mitigated via Module 1 scoped `IntentContract`, strict tool/resource allowlists, execution budgets, and Module 4 default-deny gateway. |
| **`ASI01:Dec2025`** | Agent Goal Hijack | OWASP Top 10 for Agentic Applications, **December 2025** | Modeled in `OWASPRiskID.ASI01_DEC2025`; mitigated via `IntentContract` objective anchoring, selective contextual alignment checks, and Module 5 suspicious-context isolation. |
| **`ASI02:Dec2025`** | Tool Misuse & Exploitation | OWASP Top 10 for Agentic Applications, **December 2025** | Modeled in `OWASPRiskID.ASI02_DEC2025`; mitigated via strict typed tool schemas, canonical path containment, argument-level provenance, and cross-tool data-flow rules (`P-04`, `P-05`). |

> **Edition Discrepancy Disclosure (Explicit Documentation):**  
> As explicitly highlighted in the official RP-2 dossier (p. 13), OWASP LLM Top 10 identifiers shift across editions: in the **OWASP Top 10 for LLM Applications 2025 edition** (`v2025`), *Excessive Agency* was cataloged as **`LLM06:2025`** (while `LLM03:2025` referred to *Supply Chain*). AgentShield strictly retains the organiser-specified **`LLM03:2026`** mapping required by the RP-2 competition dossier, always qualifies every identifier with its edition (`LLM01:2026`, `LLM03:2026`, `ASI01:Dec2025`, `ASI02:Dec2025`), and documents this cross-edition correspondence transparently rather than silently altering the official competition mapping.

---

## 6. Security Assumptions and Known Limitations

### Security Assumptions
1. The **local AgentShield runtime** (Python interpreter, Intent Contract manager, Taint Tracker, Policy Engine, Execution Gateway, Forensic Logger, and inert mock tools) is inside the Trusted Computing Base (TCB) and is not compromised by OS-level or host-level attackers.
2. The **initial user prompt** and out-of-band `IntentContract` approval come from a legitimate user (direct malicious-insider prompt abuse is secondary; static policy rules still restrict egress destinations and synthetic boundaries).
3. Any future hosted LLM API is treated as a black box that can be prompt-injected by untrusted data, and processes **only synthetic inputs** strictly separated from inert mock tool execution.

### Documented Security Limitations
1. **Phase 6 Deterministic + Advisory Boundary:** Phase 6 integrates genuine local `PromptGuard 2 22M` subprocess classification (`SubprocessClassifierClient` over stdio into `D:\agentshield_ml\venv`) and selective `ContextualTaskVerifier` (`Task Shield` / `LlamaFirewall` inspired), wired strictly as **advisory** inputs under `ZeroTrustExecutionGateway` (`Configs B` & `C`). However, `PromptGuard 2 22M` scored `0.0` recall on `InjecAgent` indirect tool injections (`0.852` ROC-AUC uncalibrated) and up to `0.40` FPR on `NotInject` test inputs at threshold `0.10`, empirically proving ML screening alone cannot replace `CaMeL` cross-tool provenance/policy controls (`Config C`). Module 5 FSM recovery and `86M`/`ProtectAI` comparisons remain deferred (`Pending`).
2. **TOCTOU, Shared Process & Loopback Socket Limitations:** In-process Python checks cannot eliminate OS filesystem race windows between path validation and `open()` without containerization or `O_NOFOLLOW` descriptor pinning (unavailable on Windows), and assume no arbitrary code runs inside the host Python interpreter (where SHA-256 digests and caller-role strings are integrity checks, not cross-process cryptographic auth). Additionally, inside this restricted Windows sandbox, local TCP loopback listening sockets (`ProactorEventLoop._make_self_pipe`) are blocked, so full HTTP/ASGI FastAPI integration tests remain **Pending**.
3. **Conservative Taint Over-Blocking:** When exact token-level attribution of LLM-generated parameters cannot be proven, conservative context-level taint propagation may inherit `RESTRICTED` or `UNTRUSTED_EXTERNAL` tags onto benign summaries derived in the same context window, potentially increasing false-blocking or `REVIEW` prompts. Module 5 checkpoint isolation is designed to mitigate this trade-off experimentally.
4. **Text-to-Text Attacks Without Tool Effects:** Similar to CaMeL's explicit non-goals (Section 3.1), deterministic tool-gateway policies cannot by themselves prevent purely textual hallucinations or phishing text returned directly to the user if no tool call or sensitive data flow occurs (though provenance UI tags and advisory checks can help warn the user).
5. **Factual Metadata Poisoning:** As demonstrated in AgentSentry's adaptive stress tests (Appendix E), if an untrusted source supplies a plausible factual parameter (e.g., a fake synthetic recipient inside an allowed domain) without instruction-bearing syntax, instruction-focused detectors may miss it; strict destination allowlists in the user-approved `IntentContract` remain essential.
6. **Side Channels & Covert Channels:** As documented in CaMeL (Section 7), implicit flows (control-flow branching on confidential values, timing, or error-termination signals) cannot be fully eliminated without formal information-flow languages and strict control-flow tainting. AgentShield does **not** claim formal non-interference proofs without verification.
7. **Non-Reversibility of Committed Effects:** Checkpoint recovery cannot undo already-committed irreversible external actions; AgentShield prevents unauthorized effects **pre-execution** and tracks committed actions via SQLite `recovery_execution_ledger` idempotency keys (`backend/recovery/idempotency.py`, local sandbox scope only).
8. **Phase 7 Recovery Scope Boundaries:** `SelfRecoveringAgentEngine` (`Config D`) closes recovery-loop abuse via bounded `RecoveryBudgetConfig`, `TRUSTED_RECOVERY_CALLERS`, blocked-signature replay prevention, hosted-provider confidential replanning guards, and mandatory gateway revalidation (`blanket_authorization_granted=False`). Live hosted `Config D` replanning tests and organizer-approved adversarial `Configs A–D` Arena runs remain **Pending**.
