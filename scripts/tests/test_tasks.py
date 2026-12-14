#!/usr/bin/env python3
"""
Unit tests for scripts/tasks.py -- the per-engagement hunt task-board JOIN (runtime/tasks.json).

Guarantees under test:
  * one task row per coverage category, with the class->category mapping (idor->authz, xss-*->xss);
  * per-category finding tally by severity, de-duped vs report/findings_consolidated.json;
  * per-category reviewer tally (a primary verdict wins over a secondary; non-finding verdicts ignored);
  * surfaces attached by routed_to[]; models filtered by category; run_status from the LATEST run;
  * lane tagging ('awaiting-chain' when a category's finding sits in the chain queue) + the three lanes;
  * totals (tasks / open / attempted / blocked / findings);
  * every input is optional -- an empty engagement dir never crashes;
  * the output validates against skills/_contract/tasks.schema.json (strict).

Stdlib only, runnable as `python test_tasks.py` (the CI convention).
"""
import json
import pathlib
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
sys.path.insert(0, str(SCRIPTS))

import tasks as tk            # noqa: E402
import structvalidate as sv   # noqa: E402

CONTRACT = SCRIPTS.parent / "skills" / "_contract"
NOW = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)

CATS = [
    {"id": "xss", "name": "Cross-site scripting", "phase": "web",
     "skills": ["xss-context", "xss-reflected"], "status": "attempted", "attempts": 6,
     "reason": "one reflected XSS"},
    {"id": "authz", "name": "Authorization", "phase": "web", "skills": ["authz-context", "idor"],
     "status": "pending", "attempts": 0, "reason": None},
    {"id": "cors", "name": "CORS", "phase": "web", "skills": ["cors"], "status": "attempted",
     "attempts": 3, "reason": "misconfig"},
    {"id": "sqli", "name": "SQL injection", "phase": "web", "skills": ["sqli-inband"],
     "status": "blocked", "attempts": 2, "reason": "WAF"},
]


def _w(p: Path, obj):
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(obj), encoding="utf-8")


def _full_engagement(tmp: Path) -> Path:
    eng = tmp / "eng-join"
    (eng / "runtime").mkdir(parents=True)
    _w(eng / "coverage_ledger.json", {"engagement": "eng-join", "categories": CATS})
    _w(eng / "surface_ledger.json", {"surfaces": [
        {"id": "endpoint:a", "kind": "endpoint", "value": "/api/me", "routed_to": ["authz", "cors"],
         "status": "tested"},
        {"id": "param:b", "kind": "param", "value": "q@/raw", "routed_to": ["xss"],
         "status": "discovered"},
    ]})
    _w(eng / "runtime" / "model_ledger.json", {"entries": [
        {"role": "executor", "category": "xss", "model": "opus", "ts": "2026-01-01T00:00:00Z"},
        {"role": "reviewer", "category": None, "model": "sonnet", "ts": "2026-01-01T00:01:00Z"},
    ]})
    _w(eng / "runtime" / "diagnostics.json", {"runs": [
        {"session": "s0", "mode": "autonomous", "outcome": "ok", "started": "a", "ended": "b",
         "findings_count": 1, "tool_failures": []},
        {"session": "s1", "mode": "autonomous", "outcome": "failed", "started": "c", "ended": "d",
         "findings_count": 2, "degraded_reason": "engine crash",
         "tool_failures": [{"t": "Bash"}, {"t": "Bash"}, {"t": "Read"}]},
    ]})
    _w(eng / "runtime" / "approvals_pending.json", [
        {"fingerprint": "fp1", "tool_name": "Bash", "command": "ls", "summary": "Bash: ls",
         "deferred_at": "2026-01-01T00:02:00Z"}])
    _w(eng / "runtime" / "chain-pending.json", {"pending": [
        {"id": "RS-2", "class": "cors", "title": "CORS chain", "asset": "/api/me", "anchors": ["x"]}]})
    _w(eng / "runtime" / "exhaustion_review.json",
       {"verdict": "no_gaps_found", "reviewed_at": "2026-01-01T01:00:00Z", "gaps": []})
    # per-class findings + a consolidated DUP of the same ids (must not double-count)
    _w(eng / "xss-reflected" / "findings.json",
       [{"id": "RS-1", "severity": "medium", "category": {"cwe": "CWE-79"}}])
    _w(eng / "cors" / "findings.json", [{"id": "RS-2", "severity": "high"}])
    _w(eng / "idor" / "findings.json", [{"id": "RS-3", "severity": "low"}])
    _w(eng / "report" / "findings_consolidated.json",
       {"findings": [{"id": "RS-1", "severity": "medium"}, {"id": "RS-2", "severity": "high"},
                     {"id": "RS-3", "severity": "low"}]})
    # reviews: a primary + a secondary for RS-1 (primary wins); a class-level reject for RS-2
    _w(eng / "reviews" / "RS-1.verdict.json", {"verdict": "accepted"})
    _w(eng / "reviews" / "RS-1.secondary.verdict.json", {"verdict": "accepted"})
    _w(eng / "cors" / "reviews" / "RS-2.verdict.json", {"verdict": "rejected"})
    _w(eng / "idor" / "reviews" / "RS-3.verdict.json", {"verdict": "needs-evidence"})
    _w(eng / "reviews" / "recall_audit.verdict.json", {"verdict": "pass"})   # non-finding -> ignored
    return eng


class Join(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.eng = _full_engagement(Path(self._tmp.name))
        self.out = tk.build_tasks(self.eng, now=NOW)
        self.rows = {t["id"]: t for t in self.out["tasks"]}

    def tearDown(self):
        self._tmp.cleanup()

    def test_one_row_per_category(self):
        self.assertEqual(set(self.rows), {"xss", "authz", "cors", "sqli"})
        self.assertEqual(self.rows["authz"]["name"], "Authorization")
        self.assertEqual(self.rows["sqli"]["status"], "blocked")

    def test_class_to_category_mapping(self):
        c2c = tk.class_to_category(CATS)
        self.assertEqual(c2c["idor"], "authz")
        self.assertEqual(c2c["xss-reflected"], "xss")

    def test_findings_tally_deduped(self):
        self.assertEqual(self.rows["xss"]["findings"],
                         {"total": 1, "critical": 0, "high": 0, "medium": 1, "low": 0})
        self.assertEqual(self.rows["cors"]["findings"]["high"], 1)
        self.assertEqual(self.rows["authz"]["findings"]["low"], 1)   # idor -> authz
        self.assertEqual(self.rows["sqli"]["findings"]["total"], 0)

    def test_review_tally(self):
        self.assertEqual(self.rows["xss"]["review"], {"accepted": 1, "rejected": 0, "pending": 0})
        self.assertEqual(self.rows["cors"]["review"], {"accepted": 0, "rejected": 1, "pending": 0})
        # a non-accept/reject verdict ("needs-evidence") counts as pending
        self.assertEqual(self.rows["authz"]["review"], {"accepted": 0, "rejected": 0, "pending": 1})

    def test_surfaces_and_models(self):
        self.assertEqual([s["id"] for s in self.rows["authz"]["surfaces"]], ["endpoint:a"])
        self.assertEqual([s["id"] for s in self.rows["xss"]["surfaces"]], ["param:b"])
        self.assertEqual(self.rows["xss"]["models"],
                         [{"role": "executor", "model": "opus", "ts": "2026-01-01T00:00:00Z"}])
        self.assertEqual(self.rows["authz"]["models"], [])

    def test_run_status_latest(self):
        rs = self.out["run_status"]
        self.assertEqual(rs["outcome"], "failed")
        self.assertEqual(rs["degraded_reason"], "engine crash")
        self.assertEqual(rs["tool_failures"], 3)

    def test_lane_tagging_and_lanes(self):
        self.assertEqual(self.rows["cors"]["lane"], "awaiting-chain")
        self.assertIsNone(self.rows["xss"]["lane"])
        lanes = self.out["lanes"]
        self.assertEqual(len(lanes["awaiting_approval"]), 1)
        self.assertEqual(lanes["awaiting_approval"][0]["fingerprint"], "fp1")
        self.assertEqual(lanes["awaiting_chain"][0]["class"], "cors")
        self.assertEqual(lanes["final_gate"],
                         {"verdict": "no_gaps_found", "reviewed_at": "2026-01-01T01:00:00Z", "gaps": 0})

    def test_totals(self):
        self.assertEqual(self.out["totals"],
                         {"tasks": 4, "open": 1, "attempted": 2, "blocked": 1, "findings": 3})

    def test_output_is_schema_valid(self):
        schema = sv.load_schema(CONTRACT, "tasks.schema.json")
        self.assertIsNotNone(schema)
        self.assertEqual(sv.validate(self.out, schema), [])   # strict


class MissingInputTolerance(unittest.TestCase):
    def test_empty_dir_never_crashes(self):
        with tempfile.TemporaryDirectory() as d:
            eng = Path(d) / "empty"
            eng.mkdir()
            out = tk.build_tasks(eng, now=NOW)
            self.assertEqual(out["tasks"], [])
            self.assertEqual(out["totals"], {"tasks": 0, "open": 0, "attempted": 0,
                                             "blocked": 0, "findings": 0})
            self.assertIsNone(out["run_status"]["mode"])
            self.assertEqual(out["run_status"]["findings_count"], 0)
            self.assertIsNone(out["lanes"]["final_gate"]["verdict"])
            self.assertEqual(out["lanes"]["awaiting_approval"], [])
            # still schema-valid with everything empty/null
            schema = sv.load_schema(CONTRACT, "tasks.schema.json")
            self.assertEqual(sv.validate(out, schema), [])

    def test_only_coverage_no_runtime(self):
        with tempfile.TemporaryDirectory() as d:
            eng = Path(d) / "cov-only"
            eng.mkdir()
            _w(eng / "coverage_ledger.json", {"categories": CATS})
            out = tk.build_tasks(eng, now=NOW)
            self.assertEqual(out["totals"]["tasks"], 4)
            self.assertEqual(out["totals"]["findings"], 0)
            for t in out["tasks"]:
                self.assertEqual(t["models"], [])
                self.assertEqual(t["review"], {"accepted": 0, "rejected": 0, "pending": 0})


class SelfTest(unittest.TestCase):
    def test_selftest_passes(self):
        tk.selftest()


if __name__ == "__main__":
    unittest.main(verbosity=2)
