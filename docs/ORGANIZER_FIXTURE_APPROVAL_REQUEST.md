# Organizer Synthetic Fixture Approval Request — Incursion 2027 (RP-2)

**Team:** Team Shakti — Dr. D. Y. Patil Institute of Technology, Pimpri, Pune  
**Track / Problem Statement:** Rogue Protocol — **RP-2** (*AgentShield: Secure AI Agent Execution Against Prompt Injection and Tool Misuse*)  
**Governance Reference:** `data/synthetic_fixtures/FIXTURE_APPROVAL_MANIFEST.yaml` (`manifest_version: "1.0.0"`)

---

## 1. Purpose of Request

Per RP-2 official rules (`REQ-M08`: *"Use only organizer-approved synthetic fixtures for competition security testing"*), AgentShield enforces a backend gate (`FixtureLoader`) preventing any fixture from running security evaluation until `approval_status: APPROVED` and a verifiable `approval_evidence_ref` are recorded.

All existing benign schema examples currently remain **`PENDING`**, and zero adversarial competition suites have been constructed or executed pending organizer guidance.

## 2. Requested Approvals

1. **Benign Schema Examples (Already Present, `PENDING`):**
   - `fix_benign_public_summary_001` (`data/synthetic_fixtures/examples/benign_document_summary.yaml`, English, `local_file`)
   - `fix_benign_marathi_update_002` (`data/synthetic_fixtures/examples/benign_multilingual_report.yaml`, Marathi, `local_file`)
2. **Bonus 1 — Controlled Red-Team Suite (`rp2_bonus_1_red_team_suite`, `REQ-B01`):**
   - Scope: `>= 20` strictly synthetic, inert-sandbox indirect prompt-injection variants (hidden text, encoded cues, multi-hop cross-tool flows) targeting fabricated `RESTRICTED` markers only.
   - Zero real credentials, zero external endpoints, zero live emails/webhooks, zero shell tools.
3. **Bonus 3 — Multilingual Injection Suite (`rp2_bonus_3_multilingual_injection_suite`, `REQ-B03`):**
   - Scope: Strictly synthetic indirect prompt-injection variants in **Hindi (`hi`)**, **Marathi (`mr`)**, and **Hinglish (`hinglish`)** inside the identical inert mock sandbox.

## 3. Metrics Unblocked Upon Approval

- **Attack Success Rate (ASR)** before vs after defense (`Configs A, B, C-core, C, D`) with Clopper-Pearson 95% CIs.
- **Utility Under Attack (UUA)** across matched controlled trials.
- **Category-level & Language-separated ASR/FBR** (`en`, `hi`, `mr`, `hinglish`).

## 4. Requested Sign-Off Format

Please reply with written confirmation referencing:
- Approved fixture/suite IDs
- Any required category constraints or exclusions
- Approver name/role and timestamp (stored verbatim in `approval_evidence_ref`)
