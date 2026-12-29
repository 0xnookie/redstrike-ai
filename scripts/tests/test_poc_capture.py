#!/usr/bin/env python3
"""poc_capture.py tests -- the deliverable-PoC audit + packager for confirmed findings."""
import io
import json
import pathlib
import sys
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
sys.path.insert(0, str(SCRIPTS))

import poc_capture as pc  # noqa: E402


def _eng_with(findings):
    tmp = tempfile.TemporaryDirectory()
    eng = pathlib.Path(tmp.name)
    (eng / "report").mkdir(parents=True)
    (eng / "report" / "findings_consolidated.json").write_text(
        json.dumps({"findings": findings}), encoding="utf-8")
    return tmp, eng


class TestClassification(unittest.TestCase):
    def test_browser_cwes(self):
        for cwe in ("CWE-79", "CWE-80", "CWE-1021", "CWE-352", "CWE-601", "CWE-942"):
            self.assertEqual(pc.classify_render_mode({"category": {"cwe": cwe}}), "browser", cwe)

    def test_terminal_cwes(self):
        for cwe in ("CWE-89", "CWE-918", "CWE-611", "CWE-78", "CWE-22", "CWE-502"):
            self.assertEqual(pc.classify_render_mode({"category": {"cwe": cwe}}), "terminal", cwe)

    def test_title_fallback(self):
        self.assertEqual(pc.classify_render_mode({"title": "Reflected XSS in search"}), "browser")
        self.assertEqual(pc.classify_render_mode({"title": "Clickjacking on the transfer page"}), "browser")
        self.assertEqual(pc.classify_render_mode({"title": "Open Redirect in return_to"}), "browser")
        self.assertEqual(pc.classify_render_mode({"title": "Missing HSTS header"}), "terminal")

    def test_empty_defaults_terminal(self):
        self.assertEqual(pc.classify_render_mode({}), "terminal")
        self.assertEqual(pc.classify_render_mode(None), "terminal")


class TestConfirmedSelection(unittest.TestCase):
    def test_statuses(self):
        self.assertTrue(pc.is_confirmed({"status": "verified"}))
        self.assertTrue(pc.is_confirmed({"status": "confirmed"}))
        self.assertTrue(pc.is_confirmed({"status": "accepted"}))
        self.assertTrue(pc.is_confirmed({"status": "x", "review": {"verdict": "accepted"}}))
        self.assertFalse(pc.is_confirmed({"status": "rejected"}))
        self.assertFalse(pc.is_confirmed({"status": "needs-evidence"}))


class TestDeliverableStatus(unittest.TestCase):
    def test_browser_missing_partial_ready(self):
        base = {"id": "X", "status": "verified", "category": {"cwe": "CWE-79"}}
        missing = dict(base, evidence=[{"type": "request_response", "ref": "a"}])
        self.assertEqual(pc.deliverable_status(missing)["status"], "missing")
        self.assertEqual(set(pc.deliverable_status(missing)["missing"]), {"screenshot", "video"})
        partial = dict(base, evidence=[{"type": "screenshot", "ref": "s.png"}])
        self.assertEqual(pc.deliverable_status(partial)["status"], "partial")
        dom = dict(base, evidence=[{"type": "dom_capture", "ref": "d.html"}])
        self.assertEqual(pc.deliverable_status(dom)["status"], "partial")
        ready = dict(base, evidence=[{"type": "screenshot", "ref": "s.png"},
                                     {"type": "video", "ref": "v.mp4"}])
        self.assertEqual(pc.deliverable_status(ready)["status"], "ready")
        self.assertEqual(pc.deliverable_status(ready)["missing"], [])

    def test_terminal_ready_and_missing(self):
        base = {"id": "Y", "status": "verified", "category": {"cwe": "CWE-89"}}
        self.assertEqual(pc.deliverable_status(
            dict(base, evidence=[{"type": "request_response", "ref": "r"}]))["status"], "ready")
        self.assertEqual(pc.deliverable_status(
            dict(base, evidence=[{"type": "terminal_cast", "ref": "c.cast"}]))["status"], "ready")
        self.assertEqual(pc.deliverable_status(dict(base, evidence=[]))["status"], "missing")


class TestCapturePlan(unittest.TestCase):
    def test_plan_for_browser_with_url(self):
        plan = pc.capture_plan_for({"id": "RS-1", "category": {"cwe": "CWE-79"},
                                    "asset": "https://app.example.test/s?q=x"})
        self.assertIsNotNone(plan)
        self.assertTrue(plan["record_video"])
        self.assertEqual(plan["video_format"], "mp4")
        self.assertTrue(any(a["op"] == "screenshot" for a in plan["actions"]))
        self.assertEqual(plan["start_url"], "https://app.example.test/s?q=x")

    def test_none_for_non_url_or_terminal(self):
        self.assertIsNone(pc.capture_plan_for({"id": "a", "category": {"cwe": "CWE-79"}, "asset": "nope"}))
        self.assertIsNone(pc.capture_plan_for({"id": "b", "category": {"cwe": "CWE-89"},
                                               "asset": "https://x.test/"}))


class TestAuditAndPackage(unittest.TestCase):
    def _findings(self):
        return [
            {"id": "RS-1", "status": "verified", "category": {"cwe": "CWE-79"},
             "asset": "https://app.test/s?q=x", "evidence": [{"type": "request_response", "ref": "a"}]},
            {"id": "RS-2", "status": "verified", "category": {"cwe": "CWE-79"},
             "asset": "https://app.test/p", "evidence": [{"type": "screenshot", "ref": "s.png"},
                                                         {"type": "video", "ref": "v.mp4"}]},
            {"id": "RS-3", "status": "verified", "category": {"cwe": "CWE-89"},
             "evidence": [{"type": "request_response", "ref": "r"}]},
            {"id": "RS-4", "status": "rejected", "category": {"cwe": "CWE-79"}, "asset": "https://app.test/z"},
            {"id": "RS-5", "status": "verified", "composite": True, "category": {"cwe": "CWE-79"}},
        ]

    def test_audit_totals_and_needs_capture(self):
        tmp, eng = _eng_with(self._findings())
        try:
            a = pc.audit(eng)
            t = a["totals"]
            self.assertEqual(t["confirmed"], 3)            # rejected + composite excluded
            self.assertEqual((t["browser"], t["terminal"]), (2, 1))
            self.assertEqual(t["ready"], 2)                # RS-2 (browser ready) + RS-3 (terminal ready)
            self.assertEqual(t["needs_capture"], 1)        # RS-1 browser, missing screenshot+video
            self.assertEqual(a["needs_capture"], ["RS-1"])
        finally:
            tmp.cleanup()

    def test_write_plans_only_for_missing_browser(self):
        tmp, eng = _eng_with(self._findings())
        try:
            plans = pc.write_plans(eng)
            self.assertEqual(len(plans), 1)                # RS-1 only (RS-2 ready; RS-3 terminal)
            self.assertTrue(pathlib.Path(plans[0]).is_file())
            self.assertIn("RS-1", plans[0])
        finally:
            tmp.cleanup()

    def test_delivery_manifest_lists_all_deliverable_proof(self):
        tmp, eng = _eng_with(self._findings())
        try:
            man = pc.delivery_manifest(eng)
            ids = {f["id"] for f in man["findings"]}
            self.assertEqual(ids, {"RS-1", "RS-2", "RS-3"})   # confirmed + has a ref'd artifact
            rs2 = next(f for f in man["findings"] if f["id"] == "RS-2")
            self.assertEqual({x["type"] for x in rs2["artifacts"]}, {"screenshot", "video"})
        finally:
            tmp.cleanup()

    def test_cli_default_and_strict_exit(self):
        tmp, eng = _eng_with(self._findings())
        try:
            out = io.StringIO()
            with redirect_stdout(out):
                rc = pc.main(["--engagement", str(eng)])
            self.assertEqual(rc, 0)                         # advisory by default
            self.assertIn("Deliverable-PoC audit", out.getvalue())
            self.assertTrue((eng / "poc-capture" / "poc_audit.json").is_file())
            err = io.StringIO()
            with redirect_stdout(io.StringIO()), redirect_stderr(err):
                rc2 = pc.main(["--engagement", str(eng), "--strict"])
            self.assertEqual(rc2, 2)                        # RS-1 unfilmed -> gate fails
            self.assertIn("RS-1", err.getvalue())
        finally:
            tmp.cleanup()

    def test_cli_package_and_plans_write_files(self):
        tmp, eng = _eng_with(self._findings())
        try:
            with redirect_stdout(io.StringIO()):
                rc = pc.main(["--engagement", str(eng), "--plans", "--package", "--json"])
            self.assertEqual(rc, 0)
            self.assertTrue((eng / "poc-capture" / "delivery_manifest.json").is_file())
            self.assertTrue((eng / "poc-capture" / "plans" / "RS-1.json").is_file())
        finally:
            tmp.cleanup()


class TestSelftest(unittest.TestCase):
    def test_selftest_passes(self):
        out = io.StringIO()
        with redirect_stdout(out):
            rc = pc._selftest()
        self.assertEqual(rc, 0)
        self.assertIn("OK", out.getvalue())


if __name__ == "__main__":
    unittest.main()
