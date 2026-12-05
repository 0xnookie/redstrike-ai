#!/usr/bin/env python3
"""Tests for the `redstrike ci` subcommand (CI diff-scoped continuous mode) in cli/redstrike_cli/__main__.py.

The subcommand is a thin SCOPING/orchestration wrapper over scripts/ci_scope.py (which composes
surface_diff routing + coverage.plan + scan_diff + SARIF/JUnit exports). These tests exercise the CLI wiring
end-to-end against the REAL repo (so scripts/ci_scope.py + its siblings load), driving `main([...])` the same
way the other CLI tests do:
  • the `ci` subparser + dispatch entry are registered and parse;
  • a new in-scope finding vs a baseline makes the gate exit 1; an unchanged set exits 0;
  • --min-severity raises the gate bar;
  • scope-only (no baseline) exits 0 and records runtime/ci_scope.json + runtime/diff_scope_signals.json;
  • --dry-run writes NO files and exits 0 (a CI preview);
  • the argv stays backward-compatible (the existing init + run --dry-run smoke is untouched: a sanity
    parse of `run --dry-run` still yields command=run with dry_run=True).

Stdlib only, runnable as `python test_ci_cli.py` (the CI convention). No engine, no network, no git.
"""
import io
import json
import pathlib
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

HERE = pathlib.Path(__file__).resolve()
CLI = HERE.parents[1]
REPO = HERE.parents[2]
sys.path.insert(0, str(CLI))

from redstrike_cli.__main__ import main, build_parser, _DISPATCH  # noqa: E402


def _finding(fid="RS-2026-001", asset="https://app.acme.com/api/orders?q=1", cwe="CWE-79", sev="high"):
    return {"id": fid, "title": f"Reflected XSS {fid}", "asset": asset, "category": {"cwe": cwe, "owasp": "A03"},
            "severity": sev, "confidence": "confirmed", "status": "verified",
            "impact": "script runs in a victim session",
            "evidence": [{"type": "request_response", "ref": "poc/xss.http"}],
            "reproduction": ["GET /api/orders?q=<payload>"],
            "review": {"verdict": "accepted", "reviewer": "xss-reflected-verify"}}


def _mk_engagement(tmp: pathlib.Path, findings) -> pathlib.Path:
    eng = tmp / "eng-ci"
    (eng / "report").mkdir(parents=True)
    (eng / "report" / "findings_consolidated.json").write_text(
        json.dumps({"findings": findings}), encoding="utf-8")
    return eng


def _run(argv):
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = main(argv)
    return rc, buf.getvalue()


class ParserWiring(unittest.TestCase):
    def test_ci_dispatch_registered(self):
        self.assertIn("ci", _DISPATCH)

    def test_ci_subparser_parses(self):
        args = build_parser().parse_args(
            ["ci", "eng-x", "--base", "v1", "--head", "v2", "--changed-file", "a.js",
             "--baseline-findings", "b.json", "--min-severity", "high", "--dry-run"])
        self.assertEqual(args.command, "ci")
        self.assertEqual(args.engagement, "eng-x")
        self.assertEqual((args.base, args.head), ("v1", "v2"))
        self.assertEqual(args.changed_file, ["a.js"])
        self.assertEqual(args.min_severity, "high")
        self.assertTrue(args.dry_run)

    def test_run_argv_backward_compatible(self):
        # the existing CI smoke (`run <eng> --dry-run`) must still parse unchanged
        args = build_parser().parse_args(["run", "some-eng", "--dry-run"])
        self.assertEqual(args.command, "run")
        self.assertTrue(args.dry_run)


class GateExitCode(unittest.TestCase):
    def test_new_finding_fails_gate(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = pathlib.Path(d).resolve()
            eng = _mk_engagement(tmp, [_finding()])
            baseline = tmp / "baseline.json"
            baseline.write_text(json.dumps({"findings": []}), encoding="utf-8")
            rc, out = _run(["--repo", str(REPO), "--no-banner", "--no-color", "ci", str(eng),
                            "--changed-file", "src/routes/orders.js",
                            "--baseline-findings", str(baseline)])
            self.assertEqual(rc, 1, out)                       # a new in-scope finding -> gate FAIL
            self.assertTrue((eng / "runtime" / "ci_scope.json").is_file(), out)
            self.assertTrue((eng / "runtime" / "diff_scope_signals.json").is_file())
            self.assertTrue((eng / "report" / "exports" / "findings.sarif").is_file())
            self.assertTrue((eng / "report" / "exports" / "junit.xml").is_file())

    def test_unchanged_passes_gate(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = pathlib.Path(d).resolve()
            eng = _mk_engagement(tmp, [_finding()])
            baseline = tmp / "baseline.json"
            baseline.write_text(json.dumps({"findings": [_finding()]}), encoding="utf-8")
            rc, out = _run(["--repo", str(REPO), "--no-banner", "--no-color", "ci", str(eng),
                            "--changed-file", "src/routes/orders.js",
                            "--baseline-findings", str(baseline)])
            self.assertEqual(rc, 0, out)

    def test_min_severity_raises_the_bar(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = pathlib.Path(d).resolve()
            eng = _mk_engagement(tmp, [_finding(sev="low")])
            baseline = tmp / "baseline.json"
            baseline.write_text(json.dumps({"findings": []}), encoding="utf-8")
            # a new LOW finding does NOT fail a High gate ...
            rc_high, _ = _run(["--repo", str(REPO), "--no-banner", "--no-color", "ci", str(eng),
                               "--changed-file", "a.js", "--baseline-findings", str(baseline),
                               "--min-severity", "high"])
            self.assertEqual(rc_high, 0)
            # ... but ANY new finding fails the default gate
            rc_any, _ = _run(["--repo", str(REPO), "--no-banner", "--no-color", "ci", str(eng),
                              "--changed-file", "a.js", "--baseline-findings", str(baseline)])
            self.assertEqual(rc_any, 1)


class ScopeOnlyAndDryRun(unittest.TestCase):
    def test_scope_only_records_artifacts_exit_zero(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = pathlib.Path(d).resolve()
            eng = _mk_engagement(tmp, [])
            rc, out = _run(["--repo", str(REPO), "--no-banner", "--no-color", "ci", str(eng),
                            "--changed-file", "src/routes/orders.js"])
            self.assertEqual(rc, 0, out)                       # no baseline -> scope-only, never fails
            scope = json.loads((eng / "runtime" / "ci_scope.json").read_text(encoding="utf-8"))
            self.assertEqual(scope["mode"], "source-git-diff")
            self.assertIn("source:available", scope["diff_scope_signals"])
            self.assertIs(scope["explicit_operator_scope"], True)
            # every out-of-scope class is recorded WITH a reason (never silently dropped)
            self.assertTrue(all(c["reason"] for c in scope["out_of_scope_classes"]))

    def test_dry_run_writes_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = pathlib.Path(d).resolve()
            eng = _mk_engagement(tmp, [])
            rc, out = _run(["--repo", str(REPO), "--no-banner", "--no-color", "ci", str(eng),
                            "--changed-file", "src/routes/orders.js", "--dry-run"])
            self.assertEqual(rc, 0, out)
            self.assertFalse((eng / "runtime" / "ci_scope.json").exists(),
                             "a dry-run must write NO files")

    def test_unknown_engagement_errors(self):
        rc, out = _run(["--repo", str(REPO), "--no-banner", "--no-color", "ci",
                        "no-such-engagement-xyz", "--changed-file", "a.js"])
        self.assertEqual(rc, 1)


if __name__ == "__main__":
    unittest.main()
