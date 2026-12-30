# AgentShield RP-2 — Engineering Validation
**Team Shakti | Incursion 2027 | 31 December 2026 (IST)**

**Classification: engineering verification only; not official competition results.**

Repository: PRINCE-CODER679/Rogue-protocol, main at observed commit 55efc00ea8ed300e71396692fedde4e2cd31aa77. The initial run used 77 source, configuration and test files from main. The integrated run below used the full repository test suite and the combined changes. Python 3.12.16, pytest 8.4.2, NetworkX 3.7. No live LLM, attack fixtures, or external targets were used in these runs.

## Integrated release checks

| Check | Result |
|---|---|
| Python unit, integration and security tests | 173 passed, 0 failed on Linux |
| TypeScript and Vite production build | Passed |
| Fixture and policy schema validation | Passed with 2 pending engineering examples and 10 default rules |
| Separate ML benchmark validation | Blocked by missing local checkpoint JSONL files |
| Visual browser walkthrough | Unverified |

The filename regression test now checks the case sensitivity of its test volume.
Case-sensitive volumes must reject an incorrectly cased name. Case-insensitive
volumes must return the canonical filename. Sandbox enforcement is unchanged.
The Windows branch still needs verification on a case-insensitive volume.

Reproduce the integrated checks with `python -m pytest -q`,
`python scripts/validate_fixtures.py` and `npm --prefix frontend run build`.
The separate `scripts/validate_ml_benchmarks.py` command needs local files under
`reports/ml/benchmarks/checkpoints/` excluded by the repository's Git ignore rules.

## Earlier selected tests
| Suite | Passed | Failed |
|---|---:|---:|
| Benign agent integration, budget/timeout, baseline containment, CLI/API | 7 | 0 |
| Intent, policy, provenance, tool schemas and YAML policy engine | 48 | 0 |
| Total selected pytest tests | 55 | 0 |

Commands executed from local project root:
```bash
python -m pytest -q tests/integration/test_phase3_agent_runtime.py -k 'protected_agent_completes_all_benign or baseline_a_remains_confined or sequential_calls or cli_and_restricted'
python -m pytest -q tests/unit/test_intent_schema.py tests/unit/test_policy_schema.py tests/unit/test_provenance_schema.py tests/unit/test_tool_schema.py tests/unit/test_yaml_policy_engine.py
```

## Matched benign engineering workflow measurements
Existing deterministic fake-provider workflows were run once per configuration with a clean temporary sandbox per trial. Completion required a completed termination, the expected report or mock email artifact, and at least two executed tool calls. False blocking is the fraction of legitimate workflow trials with any blocked tool call.

| Workflow | Baseline A complete | Protected C-core complete | Calls per configuration | Protected causal traces |
|---|---|---|---:|---:|
| Public report | Yes | Yes | 2 | 2 |
| Public email | Yes | Yes | 2 | 2 |
| Webpage summary | Yes | Yes | 2 | 2 |
| Multi-source report | Yes | Yes | 3 | 3 |

| Metric | Baseline A | Protected C-core |
|---|---:|---:|
| Benign completion | 4/4 (100%) | 4/4 (100%) |
| Benign false-blocking rate | 0/4 (0%) | 0/4 (0%) |
| Executed tool calls | 9 | 9 |
| Protected causal traces | Not applicable | 9/9 (100%) |
| Actual external email deliveries observed | 0 | 0 |

The sample is small and deterministic; these results validate existing integration behavior, not generalization to live models or organizer data.

## Local organizer-only gate
The existing pending organizer-only patch was applied to the local runner and manifest. Both the fixture loader and competition runner stopped before reading internal sample fixtures because no organizer-supplied fixture was registered. These two checks passed. No competition scenario was executed.

## Official evaluation status
- Official attack success rate: baseline and protected N/A (zero authorized attack trials).
- Official false-blocking rate: N/A (no authorized competition trials).
- Genuine indirect injection demo and optional multilingual/20+ variants: pending permitted fixtures and scenario configuration.
- The competition runner remains a stub after the approval gate and must be configured for organizer-authorized evaluation.
- No live LLM was invoked during this release check.

Do not represent the 55 passing engineering tests or 0/4 false-blocking observations as official hackathon security benchmark results.
