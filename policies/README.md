# Declarative Human-Readable Security Policies (YAML)

This directory stores declarative YAML policy rules validated strictly against `backend.schemas.policy.PolicyRule` (supporting Official RP-2 Bonus Requirement #2: *"Policy rules written in a readable format that non-engineers can audit"*).

## Phase 1 Scope

- `schema_example.yaml` demonstrates the schema-validated YAML structure for deterministic cross-tool data-flow rules (`P-01` through `P-05`).
- The runtime deterministic policy evaluator that executes these rules inside the Zero-Trust Execution Gateway will be implemented in Phase 2.
- All policy evaluation follows **default-deny** and **DENY-overrides-ALLOW** semantics; ML advisory scores can never override deterministic YAML policy rules.
