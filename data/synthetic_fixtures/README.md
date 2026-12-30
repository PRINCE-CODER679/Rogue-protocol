# Synthetic Evaluation Fixtures

Official RP-2 security evaluation uses only fixtures supplied by the organizers.
The organizer-only directory is `data/synthetic_fixtures/organizer/`.
No organizer-supplied fixture is registered yet. Do not use team-created or
AI-generated alternatives, including the proposed 24-case bundle.

The existing `examples/` entries are harmless internal schema-validation
samples only. Their manifest origin is `engineering_only`; the official loader
never opens them. They must not count toward competition metrics or bonuses.

When the organizers supply files, preserve their original content, verify the
source and authorization manually, and record the fixture ID, version, language,
source type, organizer evidence reference, `origin: organizer_supplied`,
`approval_status: APPROVED`, and SHA-256 of the registered YAML file. The loader
rejects missing/mismatching evidence or digest and paths outside the organizer
directory. Metadata checks do not independently authenticate the organizers;
the team must verify the source before registration.

Until then, official demo, ASR/FBR and multilingual results remain pending,
not zero. All execution must remain in the inert sandbox with no external
targets or real private data. The official competition runner still needs
configuration for the supplied scenarios.
