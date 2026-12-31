#!/usr/bin/env python3
"""SBOM completeness gate v1: fail closed when an SBOM silently saw nothing.

Motivation: a scanner can exit 0 while a cataloger failed to parse a
lockfile, producing an SBOM with zero packages for that ecosystem. A
downstream vulnerability gate then passes because there is nothing to
match (see anchore/syft#5787). This checker sits between SBOM generation
and the vulnerability gate.

Architecture: Python extracts a normalised summary (counts, unknowns,
lockfiles, declared expectations, baseline, exceptions) and the Rego
policy in policy/ is the canonical decision layer over that summary.
Because CI may not have Conftest installed, this script also evaluates
the same rules itself; the two are kept in lockstep by the test fixtures.
If they ever disagree, that is a bug — file it, do not pick the greener one.

v1 scope (honest limits): Syft native JSON and CycloneDX JSON inputs;
Cargo and npm lockfiles. SPDX and other ecosystems are parked, not claimed.

Checks (all fail-closed):
  1. Scanner `unknowns` (Syft native) must be empty, unless covered by an
     exception that matches the unknown string EXACTLY and carries an
     owner, a reason and an unexpired expiry date.
  2. Every Cargo/npm lockfile in the repo must have >= 1 component of
     that ecosystem in the SBOM.
  3. Every ecosystem declared with --expect must appear in the SBOM,
     even if no lockfile is present (e.g. image scans).
  4. Total and per-ecosystem counts must not drop more than
     --max-drop-percent versus a committed baseline, if one is given.
  5. Empty or unparseable SBOM fails. Never "no SBOM, no problem".

Stdlib only. Exit codes: 0 = pass, 1 = gate failure, 2 = usage error.
"""

from __future__ import annotations

import argparse
import datetime
import json
import sys
from collections import Counter
from pathlib import Path

# v1 lockfiles: Cargo + npm only.
LOCKFILES: dict[str, str] = {
    "Cargo.lock": "cargo",
    "package-lock.json": "npm",
    "yarn.lock": "npm",
    "pnpm-lock.yaml": "npm",
}

# Lockfiles under these dirs are not shipped dependencies: vendored/build
# output, and test fixtures (a scanner repo's own fixture lockfiles must not
# trip its own gate). Point --repo at a fixture dir directly to check it.
SKIP_DIRS = {".git", "node_modules", "vendor", "target", ".venv", "venv",
             "__pycache__", ".tox", "dist", "build",
             "fixtures", "testdata", "test-data"}

# Syft artifact `type` -> normalised ecosystem (v1 claims cargo/npm;
# other types are counted under their own name so totals stay honest).
SYFT_TYPE_MAP = {
    "rust-crate": "cargo",
    "npm": "npm",
    "python": "pypi",
    "go-module": "golang",
    "gem": "gem",
    "php-composer": "composer",
    "dotnet": "nuget",
    "java-archive": "maven",
    "apk": "apk", "deb": "deb", "rpm": "rpm",
}


def ecosystem_from_purl(purl: str | None) -> str | None:
    """pkg:cargo/time@0.1.45 -> 'cargo'. Returns None if not a purl."""
    if not purl or not purl.startswith("pkg:"):
        return None
    ptype = purl[4:].split("/", 1)[0].strip().lower()
    return ptype or None


def parse_syft(doc: dict) -> tuple[Counter, list[str]]:
    counts: Counter = Counter()
    for artifact in doc.get("artifacts") or []:
        eco = ecosystem_from_purl(artifact.get("purl"))
        if eco is None:
            eco = SYFT_TYPE_MAP.get(str(artifact.get("type", "")).lower(),
                                    "unknown")
        counts[eco] += 1
    return counts, [str(u) for u in (doc.get("unknowns") or [])]


def parse_cyclonedx(doc: dict) -> tuple[Counter, list[str]]:
    counts: Counter = Counter()
    for comp in doc.get("components") or []:
        eco = ecosystem_from_purl(comp.get("purl"))
        if eco is None:
            for prop in comp.get("properties") or []:
                if prop.get("name") in ("syft:package:type",
                                        "aquasecurity:trivy:Type"):
                    eco = SYFT_TYPE_MAP.get(str(prop.get("value", "")).lower())
                    break
        counts[eco or "unknown"] += 1
    # CycloneDX has no unknowns field; lockfile/expected checks cover it.
    return counts, []


def parse_sbom(path: Path) -> tuple[str, Counter, list[str]]:
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise ValueError(f"SBOM file not found: {path}") from None
    except json.JSONDecodeError as exc:
        raise ValueError(f"SBOM is not valid JSON ({exc}); failing closed") from None
    if not isinstance(doc, dict):
        raise ValueError("SBOM root is not a JSON object; failing closed")
    if doc.get("bomFormat") == "CycloneDX" or "components" in doc:
        counts, unknowns = parse_cyclonedx(doc)
        return "cyclonedx", counts, unknowns
    if "artifacts" in doc or "unknowns" in doc:
        counts, unknowns = parse_syft(doc)
        return "syft", counts, unknowns
    raise ValueError("Unrecognised SBOM format (v1 supports Syft native "
                     "and CycloneDX JSON; SPDX is parked); failing closed")


def find_lockfiles(repo: Path) -> list[dict]:
    found = []
    for path in sorted(repo.rglob("*")):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.relative_to(repo).parts):
            continue
        eco = LOCKFILES.get(path.name)
        if eco:
            found.append({"path": str(path.relative_to(repo)),
                          "ecosystem": eco})
    return found


def validate_exceptions(exceptions: list[dict],
                        today: datetime.date) -> tuple[set[str], list[str]]:
    """Return (exactly-excepted unknown strings, failure messages).

    An exception is valid only with an exact `unknown` string, a non-empty
    `owner` and `reason`, and an `expires` date (YYYY-MM-DD) that has not
    passed. Anything else is a failure, not a silent ignore — a stale or
    sloppy exception file must not become a permanent hole in the gate.
    """
    excepted: set[str] = set()
    failures: list[str] = []
    for i, exc in enumerate(exceptions):
        label = f"exceptions[{i}]"
        unknown = exc.get("unknown")
        if not unknown or not isinstance(unknown, str):
            failures.append(f"{label}: missing exact 'unknown' string")
            continue
        if not str(exc.get("owner", "")).strip():
            failures.append(f"{label}: missing 'owner'")
            continue
        if not str(exc.get("reason", "")).strip():
            failures.append(f"{label}: missing 'reason'")
            continue
        try:
            expires = datetime.date.fromisoformat(str(exc.get("expires", "")))
        except ValueError:
            failures.append(f"{label}: 'expires' must be a YYYY-MM-DD date")
            continue
        if expires < today:
            failures.append(
                f"{label}: expired on {expires.isoformat()} "
                f"(owner: {exc['owner']}); renew it deliberately or fix "
                f"the underlying cataloger failure")
            continue
        excepted.add(unknown)
    return excepted, failures


def check(sbom_path: Path, repo: Path | None, baseline: dict | None,
          max_drop_percent: float, allow_empty: bool,
          exceptions: list[dict], expected: list[str],
          today: datetime.date | None = None) -> dict:
    today = today or datetime.date.today()
    failures: list[str] = []
    fmt, counts, unknowns = "unparseable", Counter(), []
    try:
        fmt, counts, unknowns = parse_sbom(sbom_path)
    except ValueError as exc:
        failures.append(str(exc))
    total = sum(counts.values())

    # 1. Unknowns, minus exact-match unexpired exceptions.
    excepted, exception_failures = validate_exceptions(exceptions, today)
    failures.extend(exception_failures)
    for unknown in unknowns:
        if unknown not in excepted:
            failures.append(
                f"scanner reported an unknown (cataloger failure?): {unknown}")

    # 2. Lockfile ecosystems must appear.
    lockfiles = find_lockfiles(repo) if repo else []
    for lock in lockfiles:
        if counts.get(lock["ecosystem"], 0) == 0:
            failures.append(
                f"{lock['path']} exists but the SBOM has 0 "
                f"{lock['ecosystem']} components — the cataloger may have "
                f"failed open")

    # 3. Declared expected ecosystems must appear.
    for eco in expected:
        if counts.get(eco, 0) == 0:
            failures.append(
                f"declared expected ecosystem '{eco}' has 0 components "
                f"in the SBOM")

    # 4. Empty SBOM.
    if total == 0 and not allow_empty and not failures:
        failures.append("SBOM contains 0 components (pass --allow-empty "
                        "only if this repo genuinely has no dependencies)")

    # 5. Baseline drops, total and per-ecosystem.
    if baseline:
        base_total = int(baseline.get("total_components", 0))
        if base_total > 0:
            drop = (base_total - total) / base_total * 100
            if drop > max_drop_percent:
                failures.append(
                    f"total component count dropped {drop:.1f}% vs baseline "
                    f"({base_total} -> {total}), limit is "
                    f"{max_drop_percent:.1f}%")
        for eco, base_count in (baseline.get("ecosystems") or {}).items():
            base_count = int(base_count)
            if base_count <= 0:
                continue
            now = counts.get(eco, 0)
            drop = (base_count - now) / base_count * 100
            if drop > max_drop_percent:
                failures.append(
                    f"ecosystem '{eco}' dropped {drop:.1f}% vs baseline "
                    f"({base_count} -> {now}), limit is "
                    f"{max_drop_percent:.1f}%")

    return {
        "passed": not failures,
        "generated_on": today.isoformat(),
        "format": fmt,
        "total_components": total,
        "ecosystems": dict(sorted(counts.items())),
        "unknowns": unknowns,
        "lockfiles": lockfiles,
        "expected_ecosystems": sorted(set(expected)),
        "baseline": baseline,
        "max_drop_percent": max_drop_percent,
        "exceptions": exceptions,
        "failures": failures,
    }


def _load_json(path: Path, what: str) -> dict | list:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"FAIL: cannot read {what} {path}: {exc}", file=sys.stderr)
        raise SystemExit(1) from None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Fail closed when an SBOM silently covers nothing.")
    parser.add_argument("--sbom", required=True, type=Path,
                        help="Syft native or CycloneDX JSON SBOM")
    parser.add_argument("--repo", type=Path, default=Path("."),
                        help="repo root to scan for Cargo/npm lockfiles")
    parser.add_argument("--no-repo", action="store_true",
                        help="skip the lockfile cross-check")
    parser.add_argument("--expect", action="append", default=[],
                        metavar="ECOSYSTEM",
                        help="declared expected ecosystem, e.g. cargo "
                             "(repeatable, comma-separated allowed)")
    parser.add_argument("--baseline", type=Path,
                        help="baseline JSON from a previous --write-baseline")
    parser.add_argument("--write-baseline", type=Path,
                        help="write current counts as the baseline "
                             "(refused if the gate fails)")
    parser.add_argument("--max-drop-percent", type=float, default=20.0,
                        help="max allowed drop vs baseline, total and "
                             "per-ecosystem (default: 20)")
    parser.add_argument("--exceptions", type=Path,
                        help="JSON list of exact-match unknown exceptions "
                             "with owner, reason and expires")
    parser.add_argument("--allow-empty", action="store_true",
                        help="allow a 0-component SBOM")
    parser.add_argument("--summary-out", type=Path,
                        help="write the JSON summary here (for OPA/Conftest)")
    args = parser.parse_args(argv)

    baseline = _load_json(args.baseline, "baseline") if args.baseline else None
    exceptions = _load_json(args.exceptions, "exceptions") if args.exceptions else []
    if not isinstance(exceptions, list):
        print("FAIL: exceptions file must contain a JSON list", file=sys.stderr)
        return 1
    expected = [e.strip().lower() for group in args.expect
                for e in group.split(",") if e.strip()]

    summary = check(args.sbom, None if args.no_repo else args.repo,
                    baseline, args.max_drop_percent, args.allow_empty,
                    exceptions, expected)

    if args.summary_out:
        args.summary_out.write_text(json.dumps(summary, indent=2) + "\n",
                                    encoding="utf-8")
    print(f"SBOM format: {summary['format']} | components: "
          f"{summary['total_components']} | ecosystems: "
          f"{summary['ecosystems'] or '{}'} | lockfiles: "
          f"{len(summary['lockfiles'])}")

    if args.write_baseline:
        if summary["passed"]:
            doc = {"total_components": summary["total_components"],
                   "ecosystems": summary["ecosystems"]}
            args.write_baseline.write_text(json.dumps(doc, indent=2) + "\n",
                                           encoding="utf-8")
            print(f"Baseline written to {args.write_baseline}")
        else:
            print("Refusing to write a baseline from a failing SBOM.",
                  file=sys.stderr)

    if summary["passed"]:
        print("PASS: SBOM plausibly covers this repo.")
        return 0
    for failure in summary["failures"]:
        print(f"FAIL: {failure}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
