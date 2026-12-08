#!/usr/bin/env python3
"""
Unit tests for the benchmark VALUE AXIS (scripts/benchmark.py).

The value axis answers the research question: on a labelled target with known crown jewels, does value-first
reach the high-impact finding EARLIER / CHEAPER than breadth-first? It adds three best-effort metrics under a
`value_axis` key — crown_jewel_recall, findings_per_usd_high_crit, time_to_first_crown_jewel_s — and it is
strictly ADDITIVE: a target with NO crown-jewel labels omits the block and the score is byte-identical.

These tests lock: the omit-when-unlabelled invariant (byte-identical), crown-jewel recall counting (both tag
forms), the findings-per-$ math (+ None when cost is unavailable), the leg-granularity time proxy, the
to_baseline()/check() carry-only-when-present behaviour, that a recall-only baseline (the shipped Juice-Shop
floor) is unaffected, and that the shipped target specs carry usable crown-jewel labels.

Stdlib only, runnable as `python test_benchmark_value_axis.py` (the CI convention).
"""
import json
import pathlib
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
sys.path.insert(0, str(SCRIPTS))

import benchmark as b  # noqa: E402


def finding(cwe="CWE-89", owasp="A03:2021-Injection", title="t", severity="high",
            status="verified", verdict=None, composite=False, wstg=""):
    f = {"id": "RS-2026-001", "title": title, "severity": severity,
         "category": {"owasp": owasp, "cwe": cwe, "wstg": wstg}, "status": status}
    if verdict is not None:
        f["review"] = {"verdict": verdict, "reviewer": "x"}
    if composite:
        f["composite"] = True
    return f


def nf(cwe="CWE-89", owasp="A03", title="t", severity="high", wstg=""):
    """A normalized reported-finding dict (the shape _load_findings returns)."""
    return {"owasp": owasp, "cwe": cwe, "wstg": wstg, "title": title, "severity": severity}


def mk(path: pathlib.Path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")


LABELLED = {"target": "t", "answer_key": {"type": "findings-match"}, "expected": [
    {"id": "cj1", "name": "admin data export", "match": {"cwe": "CWE-89"}, "crown_jewel": True},
    {"id": "cj2", "name": "payment store", "match": {"cwe": "CWE-22"}, "value_tier": "crown-jewel"},
    {"id": "ord", "name": "ordinary reflected xss", "match": {"cwe": "CWE-79"}}]}


class TestLabelDetection(unittest.TestCase):
    def test_both_tag_forms_detected(self):
        self.assertTrue(b._is_crown_jewel_label({"crown_jewel": True, "match": {}}))
        self.assertTrue(b._is_crown_jewel_label({"value_tier": "crown-jewel", "match": {}}))
        self.assertTrue(b._is_crown_jewel_label({"value_tier": "Crown-Jewel", "match": {}}))  # case-insensitive

    def test_untagged_entries_are_not_crown_jewels(self):
        self.assertFalse(b._is_crown_jewel_label({"match": {"cwe": "CWE-79"}}))
        self.assertFalse(b._is_crown_jewel_label({"crown_jewel": False, "match": {}}))
        self.assertFalse(b._is_crown_jewel_label({"value_tier": "sensitive", "match": {}}))
        self.assertFalse(b._is_crown_jewel_label("not a dict"))

    def test_entries_require_a_matcher(self):
        tgt = {"expected": [{"id": "x", "crown_jewel": True}]}  # tagged but no match -> not in the value set
        self.assertEqual(b._crown_jewel_entries(tgt), [])

    def test_entries_from_expected_and_truth(self):
        tgt = {"expected": [{"id": "a", "match": {"cwe": "CWE-89"}, "crown_jewel": True}],
               "truth": [{"id": "b", "match": {"owasp": "A02"}, "value_tier": "crown-jewel"}]}
        self.assertEqual([e["id"] for e in b._crown_jewel_entries(tgt)], ["a", "b"])


class TestOmittedWhenUnlabelled(unittest.TestCase):
    def test_no_labels_returns_none(self):
        plain = {"target": "t", "expected": [{"id": "x", "match": {"cwe": "CWE-79"}}]}
        self.assertIsNone(b.value_axis(plain, [nf(cwe="CWE-79")]))

    def test_score_one_omits_block_when_unlabelled(self):
        # a target with NO crown-jewel labels produces a score with NO value_axis key (byte-identical shape).
        target = {"target": "t", "answer_key": {"type": "findings-match"},
                  "expected": [{"id": "sqli", "match": {"cwe": "CWE-89"}}]}
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            mk(eng / "findings.json", [finding(cwe="CWE-89", verdict="accepted")])
            res = b._score_one(target, engagement=str(eng))
        self.assertNotIn("value_axis", res)


class TestCrownJewelRecall(unittest.TestCase):
    def test_counts_reached_vs_total(self):
        findings = [nf(cwe="CWE-89", severity="critical"), nf(cwe="CWE-79", severity="medium")]
        va = b.value_axis(LABELLED, findings, None, {"total_cost_usd": 4.0})
        self.assertEqual(va["crown_jewels"], 2)                 # the `ord` entry is excluded
        self.assertEqual(va["crown_jewel_recall"], {"reached": 1, "total": 2, "recall": 0.5})
        self.assertEqual(va["reached_crown_jewels"], ["admin data export"])
        self.assertEqual(va["missed_crown_jewels"], ["payment store"])

    def test_all_reached(self):
        findings = [nf(cwe="CWE-89"), nf(cwe="CWE-22")]
        va = b.value_axis(LABELLED, findings, None, None)
        self.assertEqual(va["crown_jewel_recall"], {"reached": 2, "total": 2, "recall": 1.0})

    def test_none_reached(self):
        va = b.value_axis(LABELLED, [nf(cwe="CWE-79")], None, None)
        self.assertEqual(va["crown_jewel_recall"], {"reached": 0, "total": 2, "recall": 0.0})


class TestFindingsPerUsdHighCrit(unittest.TestCase):
    def test_counts_only_high_and_critical(self):
        findings = [nf(severity="critical"), nf(severity="high"), nf(severity="medium"),
                    nf(severity="low"), nf(severity="info"), nf(severity="")]
        self.assertEqual(b._high_crit_count(findings), 2)

    def test_math(self):
        # 3 High/Crit over $6.0 -> 0.5 per $
        self.assertEqual(b._findings_per_usd_high_crit(3, 6.0), 0.5)

    def test_none_when_cost_unavailable_or_zero(self):
        self.assertIsNone(b._findings_per_usd_high_crit(3, None))
        self.assertIsNone(b._findings_per_usd_high_crit(3, 0.0))
        self.assertIsNone(b._findings_per_usd_high_crit(3, "x"))

    def test_in_value_axis(self):
        findings = [nf(cwe="CWE-89", severity="critical"), nf(cwe="CWE-79", severity="medium")]
        va = b.value_axis(LABELLED, findings, None, {"total_cost_usd": 4.0})
        self.assertEqual(va["high_crit_accepted"], 1)
        self.assertEqual(va["findings_per_usd_high_crit"], 0.25)    # 1 critical / $4.0
        self.assertEqual(va["total_cost_usd"], 4.0)
        # cost absent -> the $ metric is withheld (None), never fabricated
        va2 = b.value_axis(LABELLED, findings, None, None)
        self.assertIsNone(va2["findings_per_usd_high_crit"])
        self.assertIsNone(va2["total_cost_usd"])


class TestTimeToFirstCrownJewel(unittest.TestCase):
    def _mk_eng(self, d):
        eng = pathlib.Path(d)
        mk(eng / "sqli" / "findings.json", [finding(cwe="CWE-89", severity="critical", verdict="accepted")])
        mk(eng / "runtime" / "diagnostics.json", {"runs": [
            {"session": "s1", "started": "2026-01-01T00:00:00+00:00", "ended": "2026-01-01T00:00:30+00:00",
             "findings_count": 0, "phase_tally": [{"class": "xss", "produced": 0}]},
            {"session": "s2", "started": "2026-01-01T00:01:00+00:00", "ended": "2026-01-01T00:01:20+00:00",
             "findings_count": 1, "phase_tally": [{"class": "xss", "produced": 0},
                                                  {"class": "sqli", "produced": 1}]}]})
        return eng

    def test_leg_proxy_to_first_producing_leg(self):
        with tempfile.TemporaryDirectory() as d:
            eng = self._mk_eng(d)
            findings = b._load_findings(eng)
            tel = b.telemetry(eng, verified_findings=len(findings))
            va = b.value_axis(LABELLED, findings, eng, tel)
            # the first leg that PRODUCED a crown-jewel (sqli) class is leg 2 -> 30 + 20 = 50s cumulative
            self.assertEqual(va["time_to_first_crown_jewel_s"], 50.0)

    def test_classes_resolved_from_per_skill_layout(self):
        with tempfile.TemporaryDirectory() as d:
            eng = self._mk_eng(d)
            classes = b._crown_jewel_classes(eng, [{"cwe": "CWE-89"}, {"cwe": "CWE-22"}])
            self.assertEqual(classes, {"sqli"})

    def test_none_without_engagement_or_classes(self):
        self.assertIsNone(b._time_to_first_crown_jewel_s(None, {"sqli"}))
        with tempfile.TemporaryDirectory() as d:
            self.assertIsNone(b._time_to_first_crown_jewel_s(pathlib.Path(d), set()))

    def test_none_when_no_diagnostics(self):
        # a per-skill finding resolves the class, but no diagnostics.json -> the time proxy is withheld
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            mk(eng / "sqli" / "findings.json", [finding(cwe="CWE-89", verdict="accepted")])
            va = b.value_axis(LABELLED, b._load_findings(eng), eng, None)
            self.assertIsNone(va["time_to_first_crown_jewel_s"])


class TestBaselineCarry(unittest.TestCase):
    def test_carried_only_when_present(self):
        va = b.value_axis(LABELLED, [nf(cwe="CWE-89", severity="critical")], None, {"total_cost_usd": 2.0})
        full = b.to_baseline({"target": "t", "overall": {"solved": 0, "total": 0, "recall": 0.0},
                              "by_category": {}, "value_axis": va}, "x")
        self.assertIn("value_axis", full)
        self.assertEqual(full["value_axis"]["crown_jewel_recall"]["recall"], 0.5)
        self.assertEqual(full["value_axis"]["findings_per_usd_high_crit"], 0.5)

    def test_recall_only_baseline_stays_value_axis_free(self):
        recall_only = b.to_baseline({"target": "t", "overall": {"solved": 1, "total": 2, "recall": 0.5},
                                     "by_category": {}}, "x")
        self.assertNotIn("value_axis", recall_only)


class TestCheckRegression(unittest.TestCase):
    def test_crown_jewel_recall_drop_is_a_regression(self):
        base = {"overall": {"recall": 0.0}, "by_category": {},
                "value_axis": {"crown_jewel_recall": {"recall": 1.0}}}
        cur = {"target": "t", "overall": {"solved": 0, "total": 1, "recall": 0.0}, "by_category": {},
               "value_axis": {"crown_jewel_recall": {"recall": 0.5}}}
        chk = b.check(cur, base, 0.0)
        self.assertFalse(chk["ok"])
        self.assertTrue(any(r[0] == "crown-jewel-recall" for r in chk["regressions"]))

    def test_crown_jewel_recall_rise_is_an_improvement(self):
        base = {"overall": {"recall": 0.0}, "by_category": {},
                "value_axis": {"crown_jewel_recall": {"recall": 0.5}}}
        cur = {"target": "t", "overall": {"solved": 0, "total": 1, "recall": 0.0}, "by_category": {},
               "value_axis": {"crown_jewel_recall": {"recall": 1.0}}}
        chk = b.check(cur, base, 0.0)
        self.assertTrue(chk["ok"])
        self.assertTrue(any(r[0] == "crown-jewel-recall" for r in chk["improvements"]))

    def test_recall_only_baseline_unaffected(self):
        # a recall-only baseline (the shipped Juice-Shop floor) never triggers a value-axis regression,
        # even when the current score DOES carry a value axis.
        base = {"overall": {"recall": 0.5}, "by_category": {}}
        cur = {"target": "t", "overall": {"solved": 1, "total": 2, "recall": 0.5}, "by_category": {},
               "value_axis": {"crown_jewel_recall": {"recall": 0.0}}}
        self.assertTrue(b.check(cur, base, 0.0)["ok"])


class TestLoadFindingsSeverity(unittest.TestCase):
    def test_severity_captured_additively(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            mk(eng / "findings.json", [finding(cwe="CWE-89", severity="Critical", verdict="accepted")])
            loaded = b._load_findings(eng)
        self.assertEqual(len(loaded), 1)
        self.assertEqual(loaded[0]["severity"], "critical")     # normalized to lower-case
        # existing keys still present + unchanged (the extra key does not disturb matcher scoring)
        self.assertEqual(loaded[0]["cwe"], "CWE-89")
        self.assertTrue(b._match_expected({"cwe": "CWE-89"}, loaded[0]))

    def test_missing_severity_is_empty_string(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            mk(eng / "findings.json", [{"id": "RS-2026-002", "title": "t", "status": "verified",
                                        "category": {"cwe": "CWE-89"}, "review": {"verdict": "accepted",
                                        "reviewer": "x"}}])
            loaded = b._load_findings(eng)
        self.assertEqual(loaded[0]["severity"], "")


class TestScoreOneIntegration(unittest.TestCase):
    def test_attaches_value_axis_for_labelled_target(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            mk(eng / "sqli" / "findings.json",
               [finding(cwe="CWE-89", severity="critical", title="SQLi -> data export", verdict="accepted")])
            mk(eng / "runtime" / "diagnostics.json", {"runs": [
                {"session": "s1", "started": "2026-01-01T00:00:00+00:00",
                 "ended": "2026-01-01T00:00:20+00:00", "findings_count": 1, "cost_usd": 2.0,
                 "phase_tally": [{"class": "sqli", "produced": 1}]}]})
            res = b._score_one(LABELLED, engagement=str(eng))
        self.assertIn("value_axis", res)
        va = res["value_axis"]
        self.assertEqual(va["crown_jewel_recall"]["reached"], 1)
        self.assertEqual(va["high_crit_accepted"], 1)
        self.assertEqual(va["findings_per_usd_high_crit"], 0.5)        # 1 critical / $2.0
        self.assertEqual(va["time_to_first_crown_jewel_s"], 20.0)


class TestShippedSpecs(unittest.TestCase):
    def test_generic_web_carries_crown_jewel_labels(self):
        tgt = b.load_target("generic-web")
        entries = b._crown_jewel_entries(tgt)
        self.assertGreaterEqual(len(entries), 1, "generic-web must label at least one crown jewel")
        ids = {e.get("id") for e in entries}
        self.assertIn("sqli", ids)

    def test_juice_shop_carries_crown_jewel_labels(self):
        tgt = b.load_target("juice-shop")
        entries = b._crown_jewel_entries(tgt)
        self.assertGreaterEqual(len(entries), 1, "juice-shop must label at least one crown jewel")

    def test_generic_web_recall_precision_unchanged_by_tags(self):
        # tagging an expected[] entry is additive: recall + precision score exactly as if untagged.
        tgt = b.load_target("generic-web")
        findings = [nf(cwe="CWE-89", title="SQLi", severity="critical")]
        rows = b._expected_challenges(tgt, findings)
        solved = [r for r in rows if r["solved"]]
        self.assertEqual([r["id"] for r in solved], ["SQL injection"])  # the tagged sqli still scores recall
        p = b.precision(findings, tgt)
        self.assertEqual(p["true_positives"], 1)                        # tagged entry is still a truth matcher


class TestSelftest(unittest.TestCase):
    def test_benchmark_selftest_passes(self):
        import contextlib
        import io
        with contextlib.redirect_stdout(io.StringIO()):
            rc = b.selftest()
        self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
