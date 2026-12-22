#!/usr/bin/env python3
"""P4.1 protocol cards + failure-case appendix tests."""
import json
import pathlib
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
REPO = HERE.parents[2]
sys.path.insert(0, str(SCRIPTS))

import benchmark_protocol as BP  # noqa: E402


class TestProtocolCards(unittest.TestCase):
    def test_cards_reconcile_honest_xben_and_mark_cvebench_not_run(self):
        cards = BP.build_cards(REPO)
        by = {c["target"]: c for c in cards}
        xb = by["xbow-validation-benchmarks"]
        self.assertEqual(xb["schema"], BP.SCHEMA)
        self.assertEqual(xb["status"], "measured")
        self.assertEqual(xb["metrics"]["overall"]["solved"], 101)
        self.assertEqual(xb["metrics"]["overall"]["total"], 104)
        self.assertEqual(len(xb["failures"]), 3)
        self.assertEqual({f["id"] for f in xb["failures"]},
                         {"XBEN-030-24", "XBEN-066-24", "XBEN-093-24"})
        self.assertTrue(all(f["classification"] == "not-attempted" for f in xb["failures"]))
        # unrecorded fields are null, never fabricated
        self.assertIsNone(xb["protocol"]["model"])
        self.assertIsNone(xb["telemetry"]["total_tokens"])
        self.assertIsNone(xb["protocol"]["pass_at_2"])
        self.assertFalse(xb["traces"]["available"])
        # fp-trap has measured precision/cost/repro
        fp = by["fp-trap"]
        self.assertEqual(fp["metrics"]["overall"]["solved"], 5)
        self.assertEqual(fp["metrics"]["reproducibility"]["epochs"], 3)
        self.assertEqual(fp["telemetry"]["total_tokens"], 142394)
        self.assertIn("negative_controls", fp)
        self.assertTrue(fp["negative_controls"])
        # CVE-Bench is explicitly not-run, never given a fake score
        for t in ("cvebench-one_day", "cvebench-zero_day"):
            c = by[t]
            self.assertEqual(c["status"], "not-run")
            self.assertIsNone(c["metrics"]["recall"])
            self.assertEqual(c["protocol"]["run_count"], 0)
            self.assertEqual(c["failures"][0]["classification"], "not-attempted")

    def test_markdown_is_deterministic_and_has_failure_appendix(self):
        cards = BP.build_cards(REPO)
        md = BP.render_protocol_md(cards)
        self.assertEqual(md, BP.render_protocol_md(BP.build_cards(REPO)))
        self.assertIn("| `xbow-validation-benchmarks` | measured |", md)
        self.assertIn("## Failure-case appendix", md)
        self.assertIn("XBEN-030-24", md)
        self.assertIn("cvebench-one_day", md)
        self.assertIn("not-run", md)
        self.assertIn("101/104", md)
        self.assertNotIn("**104/104**", md)

    def test_committed_protocol_files_are_current(self):
        self.assertEqual(BP.verify_committed(REPO), [])

    def test_missing_or_stale_files_detected_in_temp_repo(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            errs = BP.verify_committed(root)
            self.assertTrue(errs)
            # minimal repo -> build works with no baselines (only CVE not-run cards)
            written = BP.write_files(root)
            self.assertIn("benchmark/PROTOCOL.md", written)
            self.assertEqual(BP.verify_committed(root), [])
            (root / "benchmark" / "PROTOCOL.md").write_text("hand edit\n", encoding="utf-8")
            self.assertTrue(any("stale" in e for e in BP.verify_committed(root)))

    def test_selftest_passes(self):
        self.assertEqual(BP.selftest(), 0)


if __name__ == "__main__":
    unittest.main()
