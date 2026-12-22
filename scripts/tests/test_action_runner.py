#!/usr/bin/env python3
"""Tests for the reusable CI action runner + action metadata (stdlib only, offline)."""
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
import unittest.mock as mock

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
REPO = HERE.parents[2]
sys.path.insert(0, str(SCRIPTS))

import action_runner as ar  # noqa: E402


def finding(fid="RS-2026-001", sev="high", asset="https://app.acme.com/api/orders?q=1"):
    return {"id": fid, "title": f"Reflected XSS {fid}", "asset": asset,
            "category": {"cwe": "CWE-79", "owasp": "A03"}, "severity": sev,
            "confidence": "confirmed", "status": "verified", "impact": "script runs",
            "evidence": [{"type": "request_response", "ref": "poc/xss.http"}],
            "reproduction": ["GET /api/orders?q=<payload>"],
            "review": {"verdict": "accepted", "reviewer": "xss-reflected-verify"}}


def mk_eng(tmp: pathlib.Path, current, baseline):
    eng = tmp / "eng"
    (eng / "report").mkdir(parents=True, exist_ok=True)
    (eng / "report" / "findings_consolidated.json").write_text(
        json.dumps({"findings": current}), encoding="utf-8")
    base = tmp / "baseline.json"
    base.write_text(json.dumps({"findings": baseline}), encoding="utf-8")
    return eng, base


class TestActionRunner(unittest.TestCase):
    def test_policy_decision_pure(self):
        self.assertEqual(ar.decide(0, 0, gate_failed=False), ("pass", 0))
        self.assertEqual(ar.decide(1, 0, gate_failed=True), ("fail", 1))
        self.assertEqual(ar.decide(1, 1, gate_failed=True), ("pass", 0))
        self.assertEqual(ar.decide(2, 1, gate_failed=True), ("fail", 1))
        self.assertEqual(ar.selftest(), 0)

    def test_new_high_finding_fails_and_exports_artifacts(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = pathlib.Path(d).resolve()
            eng, base = mk_eng(tmp, [finding()], [])
            res = ar.run_action(REPO, str(eng), changed_files=["src/routes/orders.js"],
                                baseline_findings=str(base), min_severity="high", max_new=0)
            self.assertEqual((res["status"], res["exit_code"]), ("fail", 1), res)
            self.assertFalse(res["ok"])
            self.assertEqual(res["new_findings"], 1)
            self.assertEqual(res["failing_findings"][0]["id"], "RS-2026-001")
            self.assertIn("orders.js", " ".join(res["command"]))
            for key in ("sarif_file", "junit_file", "issues_file", "ci_scope_file", "signals_file"):
                self.assertTrue(res[key] and pathlib.Path(res[key]).is_file(), key)
            saved = json.loads((eng / "runtime" / "ci_action.json").read_text(encoding="utf-8"))
            self.assertEqual(saved["schema"], ar.SCHEMA)
            self.assertEqual(saved["exit_code"], 1)
            self.assertEqual(saved["gate_status"], "fail")
            sarif = json.loads(pathlib.Path(res["sarif_file"]).read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertTrue((eng / "report" / "exports" / "junit.xml").is_file())

    def test_unchanged_findings_pass_even_with_zero_budget(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = pathlib.Path(d).resolve()
            eng, base = mk_eng(tmp, [finding()], [finding()])
            res = ar.run_action(REPO, str(eng), changed_files=["src/routes/orders.js"],
                                baseline_findings=str(base), min_severity="high", max_new=0)
            self.assertEqual((res["status"], res["exit_code"]), ("pass", 0), res)
            self.assertEqual(res["new_findings"], 0)
            self.assertEqual(res["gate_status"], "pass")

    def test_min_severity_threshold_and_new_finding_budget(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = pathlib.Path(d).resolve()
            eng, base = mk_eng(tmp, [finding(sev="low")], [])
            # low finding does not fail a high threshold
            res = ar.run_action(REPO, str(eng), changed_files=["a.js"], baseline_findings=str(base),
                                min_severity="high", max_new=0)
            self.assertEqual((res["status"], res["exit_code"]), ("pass", 0), res)
            self.assertEqual(res["new_findings"], 0)
            # the same low finding fails the 'any' threshold
            res_any = ar.run_action(REPO, str(eng), changed_files=["a.js"],
                                    baseline_findings=str(base), min_severity="any", max_new=0)
            self.assertEqual((res_any["status"], res_any["exit_code"]), ("fail", 1), res_any)
        with tempfile.TemporaryDirectory() as d:
            tmp = pathlib.Path(d).resolve()
            eng, base = mk_eng(tmp, [finding()], [])
            res = ar.run_action(REPO, str(eng), changed_files=["a.js"], baseline_findings=str(base),
                                min_severity="high", max_new=1)
            self.assertEqual((res["status"], res["exit_code"]), ("pass", 0), res)
            self.assertEqual(res["new_findings"], 1)
            self.assertEqual(res["gate_status"], "fail")  # raw gate failed; budget waived it
            self.assertIn("within allowed budget", res["reason"])

    def test_scope_only_run_passes_without_baseline(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = pathlib.Path(d).resolve()
            eng, _ = mk_eng(tmp, [], [])
            res = ar.run_action(REPO, str(eng), changed_files=["src/routes/orders.js"])
            self.assertEqual((res["status"], res["exit_code"]), ("pass", 0), res)
            self.assertIsNone(res["gate_status"])
            self.assertIsNone(res["sarif_file"])
            self.assertTrue(pathlib.Path(res["ci_scope_file"]).is_file())

    def test_budget_exceeded_exit_three_and_result_recorded(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = pathlib.Path(d).resolve()
            eng, _ = mk_eng(tmp, [], [])
            with mock.patch.object(ar.subprocess, "run",
                                   side_effect=subprocess.TimeoutExpired(["ci_scope.py"], 0.01)):
                res = ar.run_action(REPO, str(eng), changed_files=["a.js"], budget_seconds=0.01)
            self.assertEqual((res["status"], res["exit_code"]), ("budget-exceeded", 3), res)
            self.assertIn("budget exceeded", res["reason"])
            saved = json.loads((eng / "runtime" / "ci_action.json").read_text(encoding="utf-8"))
            self.assertEqual(saved["exit_code"], 3)

    def test_usage_and_input_errors_are_exit_two(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = pathlib.Path(d).resolve()
            eng, base = mk_eng(tmp, [], [])
            no_change = ar.run_action(REPO, str(eng))
            self.assertEqual((no_change["status"], no_change["exit_code"]), ("error", 2))
            missing = ar.run_action(REPO, str(tmp / "nope"), changed_files=["a.js"])
            self.assertEqual((missing["status"], missing["exit_code"]), ("error", 2))
            bad_sev = ar.run_action(REPO, str(eng), changed_files=["a.js"], min_severity="severe")
            self.assertEqual(bad_sev["exit_code"], 2)
            bad_budget = ar.run_action(REPO, str(eng), changed_files=["a.js"], budget_seconds=0)
            self.assertEqual(bad_budget["exit_code"], 2)
            bad_max = ar.run_action(REPO, str(eng), changed_files=["a.js"], max_new=-1)
            self.assertEqual(bad_max["exit_code"], 2)
            bad_base = ar.run_action(REPO, str(eng), changed_files=["a.js"],
                                     baseline_findings=str(tmp / "missing.json"))
            self.assertEqual((bad_base["status"], bad_base["exit_code"]), ("error", 2))

    def test_changed_files_list_and_github_outputs(self):
        self.assertEqual(ar._parse_changed_files(["a.js"], "b.js,c.js\n a.js "), ["a.js", "b.js", "c.js"])
        with tempfile.TemporaryDirectory() as d:
            tmp = pathlib.Path(d).resolve()
            eng, base = mk_eng(tmp, [finding()], [])
            gh_out, gh_sum = tmp / "gh_out", tmp / "gh_sum"
            env = dict(os.environ, GITHUB_OUTPUT=str(gh_out), GITHUB_STEP_SUMMARY=str(gh_sum),
                       PYTHONPATH=str(REPO / "cli"))
            # an engagement id that resolves nowhere is a usage error (exit 2)
            proc = subprocess.run(
                [sys.executable, str(SCRIPTS / "action_runner.py"), "--repo", str(REPO),
                 "--engagement", "does-not-exist", "--changed-files", "src/routes/orders.js",
                 "--baseline-findings", str(base), "--min-severity", "high"],
                cwd=str(tmp), capture_output=True, text=True, env=env, timeout=120, check=False,
            )
            self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
            proc = subprocess.run(
                [sys.executable, str(SCRIPTS / "action_runner.py"), "--repo", str(REPO),
                 "--engagement", str(eng), "--changed-files", "src/routes/orders.js",
                 "--baseline-findings", str(base), "--min-severity", "high"],
                cwd=str(tmp), capture_output=True, text=True, env=env, timeout=120, check=False,
            )
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            out = gh_out.read_text(encoding="utf-8")
            for needle in ("exit_code=1", "status=fail", "new_findings=1", "failing_findings=1",
                           "allowed_new=0", "sarif_file=", "junit_file=", "ci_scope_file=", "result_file="):
                self.assertIn(needle, out)
            summary = gh_sum.read_text(encoding="utf-8")
            self.assertIn("Redstrike diff-scoped scan: **FAIL**", summary)
            self.assertIn("RS-2026-001", summary)
            # --no-github-output suppresses both writes
            gh_out.unlink(); gh_sum.unlink()
            proc2 = subprocess.run(
                [sys.executable, str(SCRIPTS / "action_runner.py"), "--repo", str(REPO),
                 "--engagement", str(eng), "--changed-files", "a.js", "--baseline-findings", str(base),
                 "--no-github-output", "--json"],
                cwd=str(tmp), capture_output=True, text=True, env=env, timeout=120, check=False,
            )
            self.assertEqual(proc2.returncode, 1, proc2.stdout + proc2.stderr)
            self.assertFalse(gh_out.exists())
            self.assertFalse(gh_sum.exists())
            doc = json.loads(proc2.stdout)
            self.assertEqual(doc["status"], "fail")


class TestActionMetadata(unittest.TestCase):
    def test_action_yml_exists_composite_and_wires_runner(self):
        p = REPO / ".github" / "actions" / "redstrike-scan" / "action.yml"
        text = p.read_text(encoding="utf-8")
        self.assertIn("using: composite", text)
        self.assertIn("scripts/action_runner.py", text)
        for inp in ("engagement:", "base:", "changed-files:", "baseline-findings:", "min-severity:",
                    "max-new:", "budget-seconds:", "upload-sarif:", "redstrike-path:"):
            self.assertIn(inp, text, inp)
        for out in ("exit-code:", "status:", "reason:", "sarif-file:", "junit-file:", "ci-scope-file:",
                    "result-file:"):
            self.assertIn(out, text, out)
        self.assertIn("github/codeql-action/upload-sarif@v3", text)
        self.assertIn("upload-sarif == 'true'", text)
        self.assertIn("exit \"$RS_RC\"", text)

    def test_example_workflow_and_release_workflow_wired(self):
        example = REPO / "examples" / "github-actions" / "redstrike-scan.yml"
        self.assertTrue(example.is_file())
        ex = example.read_text(encoding="utf-8")
        self.assertIn("redstrike-scan", ex)
        self.assertIn("upload-sarif: 'true'", ex)
        self.assertIn("security-events: write", ex)

        rel = (REPO / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        for needle in ('tags:', '"v*.*.*"', "scripts/release.py check --tag", "python -m build",
                       "redstrike-skills-", "scripts/release.py sbom", "sbom.cdx.json",
                       "scripts/release.py notes", "scripts/release.py checksums",
                       "scripts/release.py verify-checksums", "gh release create",
                       "gh release upload", "docker/build-push-action@v6", "PUBLISH_DOCKER"):
            self.assertIn(needle, rel, needle)

    def test_validate_workflow_runs_console_tests_and_new_selftests(self):
        v = (REPO / ".github" / "workflows" / "validate.yml").read_text(encoding="utf-8")
        self.assertIn('node-version: "22"', v)
        self.assertIn("npm test", v)
        self.assertIn("python scripts/release.py selftest", v)
        self.assertIn("python scripts/action_runner.py --selftest", v)
        pkg = json.loads((REPO / "console" / "package.json").read_text(encoding="utf-8"))
        self.assertIn("node --experimental-strip-types --test tests/*.test.ts", pkg["scripts"]["test"])


if __name__ == "__main__":
    unittest.main()
