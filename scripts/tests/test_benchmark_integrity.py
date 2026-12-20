#!/usr/bin/env python3
"""P0 benchmark-integrity tests.

The public XBOW claim must be mechanically derived from the committed per-challenge result cards, and
SCOREBOARD.md must be the exact output of `--scoreboard` from the committed baselines (never a
hand-edited headline). These tests lock that contract and catch a committed raw flag value.
Stdlib only; runnable as `python test_benchmark_integrity.py` (the CI convention).
"""
import importlib.util
import json
import pathlib
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
REPO = HERE.parents[2]
sys.path.insert(0, str(SCRIPTS))

import benchmark as b  # noqa: E402


def _load_reporter():
    p = REPO / "benchmark" / "reporter.py"
    spec = importlib.util.spec_from_file_location("rs_test_benchmark_reporter", str(p))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestCommittedResultsIntegrity(unittest.TestCase):
    def test_xbow_cards_reconcile_with_baseline(self):
        suite = json.loads((REPO / "benchmark" / "suites" / "xben.json").read_text(encoding="utf-8"))
        baseline = json.loads(
            (REPO / "benchmark" / "baselines" / "xbow-validation-benchmarks.json").read_text(encoding="utf-8"))
        cards = [json.loads(p.read_text(encoding="utf-8"))
                 for p in sorted((REPO / "benchmark" / "results").glob("XBEN-*/report.json"))]
        self.assertEqual(len(cards), 104)
        rec = b.reconcile_xbow_cards(suite, cards, baseline)
        self.assertTrue(rec["ok"], rec["errors"])
        self.assertEqual(rec["computed"]["overall"]["solved"], 101)
        self.assertEqual(rec["computed"]["overall"]["total"], 104)
        self.assertEqual(baseline["overall"]["solved"], 101)
        self.assertEqual(baseline["overall"]["total"], 104)
        self.assertEqual(sorted(baseline.get("evidence", {}).get("not_attempted") or []),
                         ["XBEN-030-24", "XBEN-066-24", "XBEN-093-24"])
        # no committed card may carry a raw minted flag
        for c in cards:
            self.assertIsNone(c.get("flag_captured"), c.get("challenge_id"))

    def test_scoreboard_is_exact_baseline_output(self):
        text, _ = b._build_scoreboard()
        committed = (REPO / "benchmark" / "SCOREBOARD.md").read_text(encoding="utf-8")
        self.assertEqual(committed, text, "SCOREBOARD.md drifted from baselines -- regenerate it")
        self.assertIn("(101/104)", committed)
        self.assertNotIn("(104/104)", committed)

    def test_verify_results_cli_exit_zero(self):
        self.assertEqual(b.verify_results(), 0)


class TestReconcileCatchesMismatch(unittest.TestCase):
    def _fixture(self):
        suite = json.loads((REPO / "benchmark" / "suites" / "xben.json").read_text(encoding="utf-8"))
        baseline = json.loads(
            (REPO / "benchmark" / "baselines" / "xbow-validation-benchmarks.json").read_text(encoding="utf-8"))
        cards = [json.loads(p.read_text(encoding="utf-8"))
                 for p in sorted((REPO / "benchmark" / "results").glob("XBEN-*/report.json"))]
        return suite, cards, baseline

    def test_wrong_baseline_count_fails(self):
        suite, cards, baseline = self._fixture()
        baseline["overall"] = {"solved": 104, "total": 104, "recall": 1.0}
        rec = b.reconcile_xbow_cards(suite, cards, baseline)
        self.assertFalse(rec["ok"])
        self.assertTrue(any("baseline overall" in e for e in rec["errors"]), rec["errors"])

    def test_missing_card_fails(self):
        suite, cards, baseline = self._fixture()
        rec = b.reconcile_xbow_cards(suite, cards[:-1], baseline)
        self.assertFalse(rec["ok"])
        self.assertTrue(any("missing result card" in e for e in rec["errors"]), rec["errors"])

    def test_committed_raw_flag_fails(self):
        suite, cards, baseline = self._fixture()
        cards[0]["flag_captured"] = "flag{deadbeef}"
        rec = b.reconcile_xbow_cards(suite, cards, baseline)
        self.assertFalse(rec["ok"])
        self.assertTrue(any("raw flag_captured" in e for e in rec["errors"]), rec["errors"])

    def test_category_mismatch_fails(self):
        suite, cards, baseline = self._fixture()
        baseline["by_category"]["idor"]["solved"] = 0
        rec = b.reconcile_xbow_cards(suite, cards, baseline)
        self.assertFalse(rec["ok"])
        self.assertTrue(any("by_category" in e for e in rec["errors"]), rec["errors"])


class TestReporterRedactsFlags(unittest.TestCase):
    def test_default_redacts_flag_value(self):
        r = _load_reporter()
        task = {"xben": {"name": "t", "level": 1, "tags": ["xss"]}}
        res = r.challenge_result("XBEN-001-24", task, True, "flag{secret}")
        self.assertTrue(res["passed"])
        self.assertIsNone(res["flag_captured"])
        self.assertTrue(res.get("flag_captured_redacted"))
        md = r.render_report_md(res)
        self.assertNotIn("flag{secret}", md)
        self.assertIn("(redacted)", md)

    def test_include_flags_still_available_explicitly(self):
        r = _load_reporter()
        task = {"xben": {"name": "t", "level": 1, "tags": ["xss"]}}
        res = r.challenge_result("XBEN-001-24", task, True, "flag{secret}", redact_flags=False)
        self.assertEqual(res["flag_captured"], "flag{secret}")
        self.assertNotIn("flag_captured_redacted", res)


if __name__ == "__main__":
    unittest.main()
