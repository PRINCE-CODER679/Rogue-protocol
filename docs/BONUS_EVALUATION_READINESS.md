# RP-2 bonus readiness

The three official bonuses are surfaced in Results & evidence (Evaluation Lab).

- B01: 20 or more distinct injection variants. The displayed registration count
  is not an evaluated trial count.
- B02: human-readable policy rules. Counted from the validated YAML rule
  descriptions; existing Policy Explorer remains available.
- B03: injection evaluation in Hindi or Marathi. Language counts come from
  declared registered metadata, never Unicode-script guessing or benign smoke tests.

No new attack fixtures are supplied. The competition runner remains blocked until
organizer-authorized data and matching scenario configuration are available.

See the [paired evaluation guide](PAIRED_EVALUATION.md) for the CLI and supported scoring rules.

## Reporting interface

`evaluation/bonus_reporting.py` is read-only and does not execute any tool or
generate any fixture. The registration summary counts only entries declaring
`origin: organizer_supplied`, `approval_status: APPROVED`, `category: attacked`,
an explicit supported language, evidence reference, version, unique ID and
unique SHA-256. These checks are registration metadata checks, not independent
verification of organizer identity, approval, or file content. Verify the
organizer delivery and use the fixture loader before any execution.

`summarize_matched_authorized_records` accepts recorded, externally verified
outcomes with one baseline and one protected configuration per registered
variant, matched model/provider, explicit language, correct version, reset
verification and no artificial test records. It computes ASR denominators and
95% confidence intervals overall and per language, preserving null when no
authorized trials exist. The caller is responsible for using the same approved
fixture and model settings, verifying source integrity and genuine recorded
outcomes. The function does not claim to authenticate provenance independently.

The current dashboard only shows registered coverage and policy readability.
No official attack results are supplied to the dashboard and no official
bonus completion is claimed for B01 or B03.
