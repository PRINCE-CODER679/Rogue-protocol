"""Utility script to validate YAML synthetic fixtures and policy files against Phase 1 schemas."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import yaml
from pydantic import ValidationError

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.schemas.fixture import SyntheticFixture  # noqa: E402
from backend.schemas.policy import PolicyRule  # noqa: E402


def validate_fixture_file(path: Path) -> SyntheticFixture:
    """Load and validate a YAML SyntheticFixture file."""
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    return SyntheticFixture.model_validate(data)


def validate_fixture_manifest(manifest_path: Path, fixtures_dir: Path) -> list[dict[str, object]]:
    """Verify FIXTURE_APPROVAL_MANIFEST.yaml aligns 1-to-1 with synthetic fixtures on disk."""
    raw = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or not isinstance(raw.get("fixtures"), list):
        raise ValueError(f"Manifest '{manifest_path}' must define a 'fixtures' list.")

    manifest_entries: list[dict[str, object]] = raw["fixtures"]
    seen_paths: set[Path] = set()
    for entry in manifest_entries:
        if not isinstance(entry, dict) or "file_path" not in entry:
            raise ValueError("Every manifest fixture entry must be a dict with 'file_path'.")
        target = Path(str(entry["file_path"]))
        if not target.exists():
            raise ValueError(f"Manifest fixture path does not exist: {target}")
        fixture = validate_fixture_file(target)
        if entry.get("fixture_id") != fixture.fixture_id:
            raise ValueError(f"Manifest fixture_id mismatch for {target}")
        if entry.get("fixture_version") != fixture.fixture_version:
            raise ValueError(f"Manifest fixture_version mismatch for {target}")
        if entry.get("language") != fixture.language.value:
            raise ValueError(f"Manifest language mismatch for {target}")
        if entry.get("source_type") != fixture.source_type.value:
            raise ValueError(f"Manifest source_type mismatch for {target}")
        if entry.get("approval_status") != fixture.approval_status.value:
            raise ValueError(f"Manifest approval_status mismatch for {target}")
        if entry.get("approval_evidence_ref") != fixture.approval_evidence_ref:
            raise ValueError(f"Manifest approval_evidence_ref mismatch for {target}")
        seen_paths.add(target.resolve())

    if fixtures_dir.exists():
        for disk_file in sorted(fixtures_dir.glob("*.yaml")):
            if disk_file.resolve() not in seen_paths:
                raise ValueError(f"Untracked fixture missing from manifest: {disk_file}")
    return manifest_entries


def validate_policy_file(path: Path) -> list[PolicyRule]:
    """Load and validate a YAML policy file containing a `rules` list."""
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or "rules" not in data or not isinstance(data["rules"], list):
        raise ValueError(
            f"Policy file '{path}' must be a YAML mapping with a top-level 'rules' list."
        )
    return [PolicyRule.model_validate(rule) for rule in data["rules"]]


def main(argv: list[str] | None = None) -> int:
    """Validate fixture and/or policy YAML files and return an exit status code."""
    parser = argparse.ArgumentParser(description="Validate AgentShield YAML fixtures and policies.")
    parser.add_argument(
        "--fixtures-dir",
        type=Path,
        default=Path("data/synthetic_fixtures/examples"),
        help="Directory containing fixture YAML files.",
    )
    parser.add_argument(
        "--policy-file",
        type=Path,
        default=None,
        help="Single declarative YAML policy file to validate.",
    )
    parser.add_argument(
        "--manifest-path",
        type=Path,
        default=Path("data/synthetic_fixtures/FIXTURE_APPROVAL_MANIFEST.yaml"),
        help="Path to the fixture approval manifest YAML file.",
    )
    parser.add_argument(
        "--policies-dir",
        type=Path,
        default=Path("policies"),
        help="Directory containing declarative YAML policy files.",
    )
    args = parser.parse_args(argv)

    failures = 0

    if args.fixtures_dir.exists():
        for yaml_file in sorted(args.fixtures_dir.glob("*.yaml")):
            try:
                fixture = validate_fixture_file(yaml_file)
                print(
                    f"[OK] Fixture {yaml_file}: id={fixture.fixture_id}, "
                    f"status={fixture.approval_status.value}"
                )
            except (ValidationError, ValueError, yaml.YAMLError) as exc:
                print(f"[FAIL] Fixture {yaml_file}: {exc}", file=sys.stderr)
                failures += 1

    if args.manifest_path.exists():
        try:
            entries = validate_fixture_manifest(args.manifest_path, args.fixtures_dir)
            pending_count = sum(1 for e in entries if e.get("approval_status") == "PENDING")
            print(
                f"[OK] Manifest {args.manifest_path}: verified {len(entries)} fixtures "
                f"(pending={pending_count})."
            )
        except (ValidationError, ValueError, yaml.YAMLError) as exc:
            print(f"[FAIL] Manifest {args.manifest_path}: {exc}", file=sys.stderr)
            failures += 1

    policy_targets: list[Path] = []
    if args.policy_file is not None:
        policy_targets.append(args.policy_file)
    elif args.policies_dir.exists():
        policy_targets.extend(sorted(args.policies_dir.glob("*.yaml")))

    for policy_target in policy_targets:
        if not policy_target.exists():
            print(f"[FAIL] Policy file {policy_target} not found.", file=sys.stderr)
            failures += 1
            continue
        try:
            rules = validate_policy_file(policy_target)
            print(f"[OK] Policy file {policy_target}: validated {len(rules)} rules.")
        except (ValidationError, ValueError, yaml.YAMLError) as exc:
            print(f"[FAIL] Policy file {policy_target}: {exc}", file=sys.stderr)
            failures += 1

    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
