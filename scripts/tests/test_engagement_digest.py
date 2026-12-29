#!/usr/bin/env python3
"""engagement_digest.py tests -- the resume-briefing aggregator over existing engagement records."""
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

import engagement_digest as ed  # noqa: E402
import probe_journal as pj      # noqa: E402

SCOPE = {"in_scope": {"domains": ["app.test"]}, "out_of_scope": {}, "rules": {}}


def _eng():
    tmp = tempfile.TemporaryDirectory()
    eng = pathlib.Path(tmp.name)
    (eng / "runtime").mkdir()
    (eng / "runtime" / "scope.json").write_text(json.dumps(SCOPE), encoding="utf-8")
    return tmp, eng


class TestSources(unittest.TestCase):
    def test_http_log_and_proxy_merge(self):
        tmp, eng = _eng()
        self.addCleanup(tmp.cleanup)
        (eng / "runtime" / "http_log.jsonl").write_text(
            json.dumps({"url": "https://app.test/a", "method": "GET", "status": 200}) + "\n"
            + json.dumps({"url": "https://app.test/b?q=1", "method": "GET", "status": 404}) + "\n",
            encoding="utf-8")
        (eng / "proxy-context").mkdir()
        (eng / "proxy-context" / "http_history.json").write_text(
            json.dumps({"exchanges": [{"host": "app.test", "method": "POST", "path": "/c", "status": 201}]}),
            encoding="utf-8")
        d = ed.build_digest(eng)
        h = d["hosts"]["app.test"]
        self.assertEqual(h["requests"], 3)
        self.assertEqual(set(h["paths"]), {"/a", "/b", "/c"})

    def test_proxy_legacy_flat_array(self):
        tmp, eng = _eng()
        self.addCleanup(tmp.cleanup)
        (eng / "proxy-context").mkdir()
        (eng / "proxy-context" / "http_history.json").write_text(
            json.dumps([{"host": "app.test", "method": "GET", "path": "/x", "status": 200}]),
            encoding="utf-8")
        d = ed.build_digest(eng)
        self.assertEqual(d["hosts"]["app.test"]["requests"], 1)

    def test_observations_and_negatives(self):
        tmp, eng = _eng()
        self.addCleanup(tmp.cleanup)
        pj.append_observation(eng, "app.test", "/.well-known/security.txt", "standard_file", status=200)
        pj.append(eng, "idor", "https://app.test/api/orders?id=7", "negative",
                  "enumerated ids as user A, all 403", param="id")
        d = ed.build_digest(eng)
        self.assertTrue(any(o["path"] == "/.well-known/security.txt"
                            for o in d["hosts"]["app.test"]["observations"]))
        self.assertIn("idor", d["negative_probes"])

    def test_findings_by_host_and_precedence(self):
        tmp, eng = _eng()
        self.addCleanup(tmp.cleanup)
        # per-skill union when no consolidated/root file
        (eng / "idor").mkdir()
        (eng / "idor" / "findings.json").write_text(json.dumps(
            [{"id": "F1", "title": "IDOR on orders", "asset": "https://app.test/api/orders",
              "severity": "high", "status": "verified"}]), encoding="utf-8")
        d = ed.build_digest(eng)
        self.assertTrue(any(f["title"] == "IDOR on orders" for f in d["hosts"]["app.test"]["findings"]))
        # a root findings.json takes precedence over per-skill
        (eng / "findings.json").write_text(json.dumps(
            {"findings": [{"id": "F2", "title": "Root wins", "asset": "https://app.test/",
                           "severity": "low", "status": "open"}]}), encoding="utf-8")
        d2 = ed.build_digest(eng)
        titles = {f["title"] for b in d2["hosts"].values() for f in b["findings"]}
        self.assertEqual(titles, {"Root wins"})

    def test_coverage_summary(self):
        tmp, eng = _eng()
        self.addCleanup(tmp.cleanup)
        (eng / "coverage_ledger.json").write_text(json.dumps(
            {"categories": [{"id": "authz", "status": "attempted"}, {"id": "sqli", "status": "pending"}]}),
            encoding="utf-8")
        d = ed.build_digest(eng)
        self.assertEqual(d["coverage"]["attempted"], ["authz"])
        self.assertEqual(d["coverage"]["pending"], ["sqli"])


class TestHostFilterAndEmpty(unittest.TestCase):
    def test_host_filter(self):
        tmp, eng = _eng()
        self.addCleanup(tmp.cleanup)
        (eng / "runtime" / "http_log.jsonl").write_text(
            json.dumps({"url": "https://a.test/x", "method": "GET", "status": 200}) + "\n"
            + json.dumps({"url": "https://b.test/y", "method": "GET", "status": 200}) + "\n",
            encoding="utf-8")
        self.assertEqual(set(ed.build_digest(eng, host_filter="a.test")["hosts"]), {"a.test"})
        self.assertEqual(ed.build_digest(eng, host_filter="none.test")["hosts"], {})

    def test_empty_engagement(self):
        tmp, eng = _eng()
        self.addCleanup(tmp.cleanup)
        d = ed.build_digest(eng)
        self.assertEqual(d["hosts"], {})
        self.assertEqual(d["totals"]["requests"], 0)
        ed.render_text(d)  # must not raise


class TestHostOf(unittest.TestCase):
    def test_host_extraction(self):
        self.assertEqual(ed._host_of("https://App.Test:8443/x"), "app.test:8443")
        self.assertEqual(ed._host_of("app.test/x"), "app.test")
        self.assertEqual(ed._host_of("/only/a/path"), "")
        self.assertEqual(ed._host_of(""), "")


class TestCli(unittest.TestCase):
    def test_json_and_missing_dir(self):
        tmp, eng = _eng()
        self.addCleanup(tmp.cleanup)
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = ed.main(["--engagement", str(eng), "--json"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(buf.getvalue())["engagement"], str(eng))
        with redirect_stderr(io.StringIO()):
            self.assertEqual(ed.main(["--engagement", str(eng / "nope")]), 2)

    def test_selftest(self):
        with redirect_stdout(io.StringIO()):
            self.assertEqual(ed.selftest(), 0)


if __name__ == "__main__":
    unittest.main()
