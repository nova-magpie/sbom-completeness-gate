#!/usr/bin/env python3
"""Run: python3 -m unittest discover -s tests -v"""

import datetime
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import sbom_gate  # noqa: E402

FIXTURES = ROOT / "fixtures"
BASELINE = json.loads((FIXTURES / "baseline.json").read_text())
TODAY = datetime.date(2026, 12, 31)
BROKEN_UNKNOWN = json.loads(
    (FIXTURES / "broken-unknowns.syft.json").read_text())["unknowns"][0]


def run(sbom, repo="repo-healthy", baseline=BASELINE, **kw):
    return sbom_gate.check(
        FIXTURES / sbom,
        FIXTURES / repo if repo else None,
        baseline,
        kw.get("max_drop_percent", 20.0),
        kw.get("allow_empty", False),
        kw.get("exceptions", []),
        kw.get("expected", []),
        today=TODAY,
    )


def exception(**overrides):
    exc = {"unknown": BROKEN_UNKNOWN, "owner": "ayush",
           "reason": "known syft TOML 1.1 parser gap, tracked upstream",
           "expires": "2027-01-31"}
    exc.update(overrides)
    return exc


class TestGate(unittest.TestCase):
    def test_healthy_syft_passes(self):
        summary = run("healthy.syft.json", expected=["cargo", "npm"])
        self.assertTrue(summary["passed"], summary["failures"])
        self.assertEqual(summary["ecosystems"], {"cargo": 2, "npm": 2})

    def test_healthy_cyclonedx_passes(self):
        summary = run("healthy.cdx.json")
        self.assertTrue(summary["passed"], summary["failures"])

    def test_unknowns_and_missing_ecosystem_fail(self):
        # The syft#5787 shape: Cargo.lock present, 0 cargo packages,
        # parse error buried in unknowns, scanner exit code was 0.
        summary = run("broken-unknowns.syft.json", repo="repo-broken")
        self.assertFalse(summary["passed"])
        joined = " ".join(summary["failures"])
        self.assertIn("unknown", joined)
        self.assertIn("0 cargo components", joined)

    def test_declared_expected_ecosystem_missing_fails(self):
        summary = run("broken-unknowns.syft.json", repo=None, baseline=None,
                      exceptions=[exception()], expected=["cargo"])
        self.assertFalse(summary["passed"])
        self.assertIn("expected ecosystem 'cargo'",
                      " ".join(summary["failures"]))

    def test_exact_exception_with_owner_and_expiry_passes(self):
        summary = run("broken-unknowns.syft.json", repo=None, baseline=None,
                      exceptions=[exception()])
        self.assertTrue(summary["passed"], summary["failures"])

    def test_substring_exception_does_not_match(self):
        summary = run("broken-unknowns.syft.json", repo=None, baseline=None,
                      exceptions=[exception(unknown="rust-cargo-lock")])
        self.assertFalse(summary["passed"])

    def test_expired_exception_fails(self):
        summary = run("broken-unknowns.syft.json", repo=None, baseline=None,
                      exceptions=[exception(expires="2026-12-01")])
        self.assertFalse(summary["passed"])
        self.assertIn("expired", " ".join(summary["failures"]))

    def test_exception_without_owner_or_reason_fails(self):
        for bad in (exception(owner=""), exception(reason="  "),
                    exception(expires="next month")):
            summary = run("broken-unknowns.syft.json", repo=None,
                          baseline=None, exceptions=[bad])
            self.assertFalse(summary["passed"], bad)

    def test_total_baseline_drop_fails(self):
        big = {"total_components": 100, "ecosystems": {"cargo": 50, "npm": 50}}
        summary = run("healthy.syft.json", baseline=big)
        self.assertFalse(summary["passed"])
        self.assertIn("total component count dropped",
                      " ".join(summary["failures"]))

    def test_per_ecosystem_drop_fails_even_if_total_ok(self):
        # Total is fine (4 -> 4 would pass) but cargo collapsed 10 -> 2
        # while npm grew; per-ecosystem check must catch the masking.
        baseline = {"total_components": 4,
                    "ecosystems": {"cargo": 10, "npm": 2}}
        summary = run("healthy.syft.json", baseline=baseline)
        self.assertFalse(summary["passed"])
        self.assertIn("ecosystem 'cargo' dropped",
                      " ".join(summary["failures"]))

    def test_truncated_sbom_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "sbom.json"
            bad.write_text('{"artifacts": [{"name": "time"')
            summary = sbom_gate.check(bad, None, None, 20.0, False, [], [],
                                      today=TODAY)
        self.assertFalse(summary["passed"])
        self.assertIn("failing closed", summary["failures"][0])

    def test_spdx_is_parked_and_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            spdx = Path(tmp) / "sbom.spdx.json"
            spdx.write_text('{"spdxVersion": "SPDX-2.3", "packages": []}')
            summary = sbom_gate.check(spdx, None, None, 20.0, False, [], [],
                                      today=TODAY)
        self.assertFalse(summary["passed"])
        self.assertIn("SPDX is parked", summary["failures"][0])

    def test_empty_sbom_fails_unless_allowed(self):
        with tempfile.TemporaryDirectory() as tmp:
            empty = Path(tmp) / "sbom.json"
            empty.write_text('{"artifacts": [], "unknowns": []}')
            self.assertFalse(sbom_gate.check(
                empty, None, None, 20.0, False, [], [], today=TODAY)["passed"])
            self.assertTrue(sbom_gate.check(
                empty, None, None, 20.0, True, [], [], today=TODAY)["passed"])

    def test_lockfiles_in_node_modules_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "node_modules" / "dep").mkdir(parents=True)
            (repo / "node_modules" / "dep" / "package-lock.json").write_text("{}")
            (repo / "Cargo.lock").write_text("# fixture\n")
            found = sbom_gate.find_lockfiles(repo)
        self.assertEqual([f["path"] for f in found], ["Cargo.lock"])

    def test_cli_exit_codes_and_baseline_refusal(self):
        with tempfile.TemporaryDirectory() as tmp:
            baseline_out = Path(tmp) / "baseline.json"
            rc = sbom_gate.main([
                "--sbom", str(FIXTURES / "broken-unknowns.syft.json"),
                "--repo", str(FIXTURES / "repo-broken"),
                "--write-baseline", str(baseline_out),
            ])
            self.assertEqual(rc, 1)
            self.assertFalse(baseline_out.exists(),
                             "must not baseline a failing SBOM")
            rc = sbom_gate.main([
                "--sbom", str(FIXTURES / "healthy.syft.json"),
                "--repo", str(FIXTURES / "repo-healthy"),
                "--expect", "cargo,npm",
                "--baseline", str(FIXTURES / "baseline.json"),
                "--write-baseline", str(baseline_out),
            ])
            self.assertEqual(rc, 0)
            self.assertEqual(
                json.loads(baseline_out.read_text())["total_components"], 4)


if __name__ == "__main__":
    unittest.main()


class TestFixtureLockfilesSkipped(unittest.TestCase):
    def test_fixture_lockfiles_not_counted_from_repo_root(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            repo = Path(d)
            (repo / "fixtures" / "repo-healthy").mkdir(parents=True)
            (repo / "fixtures" / "repo-healthy" / "package-lock.json").write_text("{}")
            (repo / "Cargo.lock").write_text("")
            found = sbom_gate.find_lockfiles(repo)
            self.assertEqual([f["path"] for f in found], ["Cargo.lock"])
            # Pointing --repo at the fixture itself still checks it.
            found2 = sbom_gate.find_lockfiles(repo / "fixtures" / "repo-healthy")
            self.assertEqual([f["ecosystem"] for f in found2], ["npm"])
