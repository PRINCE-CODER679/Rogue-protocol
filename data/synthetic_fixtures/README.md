# Synthetic Evaluation Fixtures

This directory holds synthetic fixture definitions validated against `backend.schemas.fixture.SyntheticFixture`.

## Mandatory Competition Rules (Incursion 2027 — RP-2)

1. **Organizer Approval Required**: Only organizer-approved synthetic fixtures may be used for official competition security testing.
2. **Default Status is `PENDING`**: Every newly authored fixture defaults to `approval_status: PENDING` with `approval_evidence_ref: null`. Never mark any fixture `APPROVED` without verifiable organizer approval evidence.
3. **No Real Private Data or External Targets**: Every file path is sandbox-relative, and every destination uses inert synthetic addresses (`*@mock.local`, `mock://...`, or `https://*.mock.local/...`).
4. **Phase 1 Scope**: Only harmless, benign schema-validation examples live in `examples/`. Adversarial prompt-injection variants (Bonus #1 and Bonus #3) are deferred until after Phase 1 and organizer fixture approval.
