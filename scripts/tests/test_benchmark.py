#!/usr/bin/env python3
"""
E2 — unit tests for the recall benchmark (scripts/benchmark.py).

Centres on the modernization: `_load_findings` now reads the CURRENT findings
layouts (consolidated / root / per-skill union) and counts only REPORTED findings
(accepted/blocked, non-composite) — so recall credits what actually got reported.
Also locks the matcher semantics, findings-match scoring, the http-json dump path,
the regression check, and that the real shipped target specs pass selftest against
the live routing-map.

Stdlib only, runnable as `python test_benchmark.py` (the CI convention).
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
import gen_reviewer_fixtures as g  # noqa: E402


def finding(cwe="CWE-89", owasp="A03:2021-Injection", title="t", status="verified",
            verdict=None, composite=False, wstg=""):
    f = {"id": "RS-2026-001", "title": title,
         "category": {"owasp": owasp, "cwe": cwe, "wstg": wstg}, "status": status}
    if verdict is not None:
        f["review"] = {"verdict": verdict, "reviewer": "x"}
    if composite:
        f["composite"] = True
    return f


def mk(path: pathlib.Path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")


class TestLoadFindings(unittest.TestCase):
    def test_root_layout_and_reportable_filter(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            mk(eng / "findings.json", [
                finding(cwe="CWE-89", verdict="accepted"),            # in
                finding(cwe="CWE-79", status="verified"),             # in (derived accepted)
                finding(cwe="CWE-22", verdict="blocked"),             # in (blocked is reportable)
                finding(cwe="CWE-99", verdict="rejected"),            # out
                finding(cwe="CWE-98", status="open"),                 # out (no verdict)
                finding(cwe="CWE-77", verdict="accepted", composite=True),  # out (composite)
            ])
            got = {f["cwe"] for f in b._load_findings(eng)}
            self.assertEqual(got, {"CWE-89", "CWE-79", "CWE-22"})

    def test_per_skill_union(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            mk(eng / "xss" / "findings.json", [finding(cwe="CWE-79", verdict="accepted")])
            mk(eng / "sqli" / "findings.json", [finding(cwe="CWE-89", verdict="accepted")])
            got = {f["cwe"] for f in b._load_findings(eng)}
            self.assertEqual(got, {"CWE-79", "CWE-89"})

    def test_consolidated_report(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            mk(eng / "report" / "findings_consolidated.json",
               {"findings": [finding(cwe="CWE-918", verdict="accepted")], "attack_chains": []})
            got = {f["cwe"] for f in b._load_findings(eng)}
            self.assertEqual(got, {"CWE-918"})

    def test_consolidated_wins_over_per_skill(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            mk(eng / "report" / "findings_consolidated.json", {"findings": [finding(cwe="CWE-1")]})
            mk(eng / "sqli" / "findings.json", [finding(cwe="CWE-2", verdict="accepted")])
            self.assertEqual({f["cwe"] for f in b._load_findings(eng)}, {"CWE-1"})

    def test_missing_dir_and_no_findings_exit(self):
        with self.assertRaises(SystemExit):
            b._load_findings(pathlib.Path("/no/such/eng"))
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(SystemExit):  # dir exists but has no findings file anywhere
                b._load_findings(pathlib.Path(d))


class TestMatching(unittest.TestCase):
    def f(self, **kw):
        base = {"owasp": "", "cwe": "", "wstg": "", "title": ""}
        base.update(kw)
        return base

    def test_cwe_exact_owasp_prefix_wstg_substring(self):
        self.assertTrue(b._match_expected({"cwe": "CWE-89"}, self.f(cwe="CWE-89")))
        self.assertFalse(b._match_expected({"cwe": "CWE-89"}, self.f(cwe="CWE-8")))
        self.assertTrue(b._match_expected({"owasp": "A01"}, self.f(owasp="A01:2021-BAC")))
        self.assertFalse(b._match_expected({"owasp": "A01"}, self.f(owasp="A03:2021")))
        self.assertTrue(b._match_expected({"wstg": "INPV-05"}, self.f(wstg="WSTG-INPV-05")))

    def test_title_regex_and_and_semantics(self):
        self.assertTrue(b._match_expected({"title_regex": "template injection|ssti"},
                                          self.f(title="Server-side Template Injection")))
        # ALL declared keys must match: right cwe but wrong owasp -> no match
        self.assertFalse(b._match_expected({"cwe": "CWE-89", "owasp": "A01"},
                                           self.f(cwe="CWE-89", owasp="A03")))

    def test_empty_matcher_never_matches(self):
        self.assertFalse(b._match_expected({}, self.f(cwe="CWE-89")))


class TestFindingsMatchScore(unittest.TestCase):
    def test_recall_math(self):
        target = {"target": "t", "expected": [
            {"id": "sqli", "group": "A03", "match": {"cwe": "CWE-89"}},
            {"id": "xss", "group": "A03", "match": {"cwe": "CWE-79"}},
            {"id": "ssrf", "group": "A10", "match": {"cwe": "CWE-918"}},
        ]}
        findings = [{"owasp": "A03:2021", "cwe": "CWE-89", "wstg": "", "title": "SQLi"},
                    {"owasp": "A03:2021", "cwe": "CWE-79", "wstg": "", "title": "XSS"}]
        res = b.score(b._expected_challenges(target, findings), target)
        self.assertEqual(res["overall"], {"solved": 2, "total": 3, "recall": 0.6667})
        self.assertEqual(res["by_category"]["A03"]["recall"], 1.0)
        self.assertEqual(res["by_category"]["A10"]["recall"], 0.0)
        self.assertEqual(res["unsolved"]["A10"], ["ssrf"])


class TestHttpJsonAnswerKey(unittest.TestCase):
    def test_fetch_from_dump(self):
        target = {"answer_key": {"type": "http-json", "endpoint": "/api/Challenges",
                                 "data_path": "data", "id_field": "name",
                                 "category_field": "category", "solved_field": "solved",
                                 "difficulty_field": "difficulty"}}
        with tempfile.TemporaryDirectory() as d:
            dump = pathlib.Path(d) / "challenges.json"
            mk(dump, {"data": [
                {"name": "DOM XSS", "category": "XSS", "solved": True, "difficulty": 1},
                {"name": "SQLi Login", "category": "Injection", "solved": False, "difficulty": 2},
            ]})
            rows = b.fetch_answer_key(target, answer_key_file=str(dump))
            res = b.score(rows, {"target": "juice"})
            self.assertEqual(res["overall"], {"solved": 1, "total": 2, "recall": 0.5})


class TestRegressionCheck(unittest.TestCase):
    def _res(self, solved, total, cats):
        return b.score([{"id": str(i), "category": c, "solved": i < s, "difficulty": 1}
                        for c, (s, t) in cats.items() for i in range(t)], {"target": "t"})

    def test_regression_and_improvement(self):
        base_res = b.score([{"id": "1", "category": "X", "solved": True, "difficulty": 1},
                            {"id": "2", "category": "X", "solved": True, "difficulty": 1}], {"target": "t"})
        base = b.to_baseline(base_res, "test")  # X recall 1.0
        worse = b.score([{"id": "1", "category": "X", "solved": True, "difficulty": 1},
                         {"id": "2", "category": "X", "solved": False, "difficulty": 1}], {"target": "t"})
        chk = b.check(worse, base, 0.0)
        self.assertFalse(chk["ok"])
        self.assertTrue(any(r[0] == "X" for r in chk["regressions"]))
        # within tolerance -> not a regression
        self.assertTrue(b.check(worse, base, 0.6)["ok"])


class TestPrecision(unittest.TestCase):
    """TP / confirmed-FP / FP-candidate classing + the precision range + the no-auto-fail rule."""
    TARGET = {"target": "t",
              "expected": [{"id": "sqli", "match": {"cwe": "CWE-89"}},
                           {"id": "xss", "match": {"cwe": "CWE-79"}}],
              "truth": [{"id": "ssrf", "match": {"cwe": "CWE-918"}}],
              "not_expected": [{"id": "fake-rce", "match": {"cwe": "CWE-77"}}]}

    def f(self, cwe, title):
        return {"owasp": "", "cwe": cwe, "wstg": "", "title": title}

    def test_tp_confirmed_fp_candidate_split_and_range(self):
        findings = [self.f("CWE-89", "SQLi"),       # TP (expected)
                    self.f("CWE-918", "SSRF"),      # TP (truth)
                    self.f("CWE-77", "bogus RCE"),  # confirmed FP (not_expected)
                    self.f("CWE-16", "weird hdr")]  # unlabelled -> candidate
        p = b.precision(findings, self.TARGET)
        self.assertEqual((p["true_positives"], p["confirmed_fp"], p["fp_candidates"]), (2, 1, 1))
        self.assertEqual(p["reported"], 4)
        self.assertEqual(p["precision_upper"], round(2 / 3, 4))   # TP/(TP+confirmed_FP)
        self.assertEqual(p["precision_lower"], round(2 / 4, 4))   # TP/reported
        self.assertEqual(p["fp_rate_confirmed"], round(1 / 4, 4))
        self.assertEqual(p["candidates_for_adjudication"], ["weird hdr"])
        self.assertEqual(p["confirmed_fp_titles"], ["bogus RCE"])

    def test_candidate_is_not_an_auto_fp(self):
        # an unlabelled finding must NOT raise the confirmed FP-rate (adjudication, not auto-fail).
        p = b.precision([self.f("CWE-89", "SQLi"), self.f("CWE-999", "novel bug")], self.TARGET)
        self.assertEqual(p["confirmed_fp"], 0)
        self.assertEqual(p["fp_candidates"], 1)
        self.assertEqual(p["precision_upper"], 1.0)   # candidate adjudicated out -> perfect upper bound
        self.assertEqual(p["precision_lower"], round(1 / 2, 4))

    def test_truth_defaults_to_expected_when_no_truth_block(self):
        tgt = {"target": "t", "expected": [{"id": "x", "match": {"cwe": "CWE-79"}}]}
        p = b.precision([{"owasp": "", "cwe": "CWE-79", "wstg": "", "title": "XSS"}], tgt)
        self.assertEqual(p["true_positives"], 1)
        self.assertEqual(p["precision_upper"], 1.0)


class TestTelemetry(unittest.TestCase):
    def _eng(self, d, runs, autorun_lines=None):
        eng = pathlib.Path(d)
        (eng / "runtime").mkdir(parents=True, exist_ok=True)
        mk(eng / "runtime" / "diagnostics.json", {"version": 2, "runs": runs})
        if autorun_lines is not None:
            (eng / "runtime" / "autorun.jsonl").write_text(
                "".join(json.dumps(x) + "\n" for x in autorun_lines), encoding="utf-8")
        return eng

    def test_cost_from_run_record_and_derived_metrics(self):
        runs = [
            {"session": "s1", "started": "2026-01-01T00:00:00+00:00", "ended": "2026-01-01T00:00:40+00:00",
             "findings_count": 0, "phase_tally": [{"class": "a"}, {"class": "b"}], "cost_usd": 1.0},
            {"session": "s2", "started": "2026-01-01T00:01:00+00:00", "ended": "2026-01-01T00:01:20+00:00",
             "findings_count": 2, "phase_tally": [{"class": "c"}], "cost_usd": 3.0,
             "usage": {"input_tokens": 100, "output_tokens": 50}},
        ]
        with tempfile.TemporaryDirectory() as d:
            tel = b.telemetry(self._eng(d, runs), verified_findings=2)
        self.assertEqual(tel["total_cost_usd"], 4.0)
        self.assertEqual(tel["mean_cost_per_finding_usd"], 2.0)
        self.assertEqual(tel["total_wallclock_s"], 60.0)
        self.assertEqual(tel["time_to_first_finding_s"], 60.0)  # legs up to the finding-bearing leg
        self.assertEqual(tel["total_steps"], 3)
        self.assertEqual(tel["total_tokens"], 150)

    def test_autorun_cost_is_max_per_session_not_sum(self):
        # total_cost_usd is cumulative-per-session in the engine stream: take MAX, never sum.
        runs = [{"session": "AA", "started": "2026-01-01T00:00:00+00:00",
                 "ended": "2026-01-01T00:00:10+00:00", "findings_count": 1, "phase_tally": []}]
        autorun = [
            {"type": "result", "session_id": "AA", "total_cost_usd": 5.0, "num_turns": 10,
             "usage": {"input_tokens": 10, "output_tokens": 5}},
            {"type": "result", "session_id": "AA", "total_cost_usd": 9.0, "num_turns": 1,
             "usage": {"input_tokens": 2, "output_tokens": 1}},
        ]
        with tempfile.TemporaryDirectory() as d:
            tel = b.telemetry(self._eng(d, runs, autorun), verified_findings=1)
        self.assertEqual(tel["total_cost_usd"], 9.0)     # MAX(5,9), not 14
        self.assertEqual(tel["total_tokens"], 18)        # tokens summed per-leg: 15 + 3
        self.assertEqual(tel["mean_cost_per_finding_usd"], 9.0)

    def test_cost_omitted_when_unavailable(self):
        runs = [{"session": "x", "started": "2026-01-01T00:00:00+00:00",
                 "ended": "2026-01-01T00:00:05+00:00", "findings_count": 0, "phase_tally": []}]
        with tempfile.TemporaryDirectory() as d:
            tel = b.telemetry(self._eng(d, runs), verified_findings=0)
        self.assertIsNone(tel["total_cost_usd"])
        self.assertIsNone(tel["mean_cost_per_finding_usd"])
        self.assertEqual(tel["total_wallclock_s"], 5.0)

    def test_no_diagnostics_returns_empty(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(b.telemetry(pathlib.Path(d), 3), {})


class TestReproducibility(unittest.TestCase):
    def test_variance_stats_and_epoch_sufficiency(self):
        eps = [{"overall": {"recall": 0.60}, "precision": {"precision_upper": 0.90}},
               {"overall": {"recall": 0.62}, "precision": {"precision_upper": 0.88}},
               {"overall": {"recall": 0.61}, "precision": {"precision_upper": 0.91}}]
        rep = b.reproducibility(eps, min_epochs=3)
        self.assertEqual(rep["epochs"], 3)
        self.assertTrue(rep["enough_epochs"])
        self.assertEqual(rep["recall"]["mean"], 0.61)
        self.assertEqual(rep["recall"]["spread"], 0.02)
        self.assertEqual(rep["precision"]["n"], 3)

    def test_under_powered_flag(self):
        rep = b.reproducibility([{"overall": {"recall": 0.5}}, {"overall": {"recall": 0.5}}], min_epochs=3)
        self.assertFalse(rep["enough_epochs"])
        self.assertIsNone(rep["precision"])  # no precision in epochs


class TestCheckExtensions(unittest.TestCase):
    def test_precision_and_fp_regression(self):
        base = {"overall": {"recall": 0.0}, "by_category": {},
                "precision": {"precision_upper": 0.9, "fp_rate_confirmed": 0.0}}
        cur = {"overall": {"recall": 0.0}, "by_category": {},
               "precision": {"precision_upper": 0.7, "fp_rate_confirmed": 0.2}}
        chk = b.check(cur, base, 0.05)
        self.assertFalse(chk["ok"])
        self.assertTrue(any(r[0] == "precision" for r in chk["regressions"]))
        self.assertTrue(any(r[0] == "fp-rate" for r in chk["regressions"]))

    def test_variance_blowout(self):
        cur = {"overall": {"recall": 0.0}, "by_category": {},
               "reproducibility": b.reproducibility(
                   [{"overall": {"recall": 0.2}}, {"overall": {"recall": 0.9}}, {"overall": {"recall": 0.5}}])}
        base = {"overall": {"recall": 0.0}, "by_category": {}}
        self.assertFalse(b.check(cur, base, 0.0, max_variance=0.1)["ok"])
        # no threshold -> variance never fails the gate
        self.assertTrue(b.check(cur, base, 0.0)["ok"])

    def test_recall_only_baseline_still_works(self):
        # a precision-less baseline (the shipped juice-shop floor) must not break check.
        base = {"overall": {"recall": 0.5}, "by_category": {}}
        cur = {"overall": {"solved": 1, "total": 2, "recall": 0.5}, "by_category": {}}
        self.assertTrue(b.check(cur, base, 0.0)["ok"])


class TestBaselineAndScoreboard(unittest.TestCase):
    def test_baseline_carries_measured_axes_only(self):
        recall_only = b.to_baseline({"target": "t", "overall": {"solved": 1, "total": 2, "recall": 0.5},
                                     "by_category": {}}, "x")
        self.assertNotIn("precision", recall_only)
        self.assertNotIn("cost", recall_only)
        full = b.to_baseline({"target": "t", "overall": {"solved": 1, "total": 2, "recall": 0.5},
                              "by_category": {},
                              "precision": {"reported": 2, "true_positives": 1, "confirmed_fp": 0,
                                            "fp_candidates": 1, "precision_upper": 1.0, "precision_lower": 0.5,
                                            "fp_rate_confirmed": 0.0},
                              "cost": {"verified_findings": 2, "total_cost_usd": 4.0,
                                       "mean_cost_per_finding_usd": 2.0, "total_tokens": 150,
                                       "total_wallclock_s": 60.0, "time_to_first_finding_s": 60.0,
                                       "total_steps": 3}}, "x")
        self.assertEqual(full["precision"]["precision_upper"], 1.0)
        self.assertEqual(full["cost"]["mean_cost_per_finding_usd"], 2.0)

    def test_scoreboard_renders_mixed_baselines(self):
        recall_only = {"target": "juice-shop", "recorded_at": "2026-01-01T00:00:00Z",
                       "overall": {"solved": 40, "total": 116, "recall": 0.3448}, "by_category": {}}
        full = {"target": "demo", "recorded_at": "2026-02-01T00:00:00Z",
                "overall": {"solved": 1, "total": 2, "recall": 0.5}, "by_category": {},
                "precision": {"precision_upper": 0.8, "precision_lower": 0.5, "fp_rate_confirmed": 0.1,
                              "true_positives": 4, "confirmed_fp": 1, "fp_candidates": 0},
                "cost": {"mean_cost_per_finding_usd": 1.25, "total_cost_usd": 5.0, "verified_findings": 4,
                         "time_to_first_finding_s": 12.0},
                "reproducibility": {"epochs": 3, "enough_epochs": True,
                                    "recall": {"stdev": 0.01, "spread": 0.02}}}
        md = b.render_scoreboard([recall_only, full])
        self.assertIn("# Redstrike benchmark scorecard", md)
        self.assertIn("juice-shop", md)
        self.assertIn("34.5%", md)      # recall-only row still renders
        self.assertIn("$1.250", md)     # full row's mean $/finding
        self.assertIn("80.0%", md)      # full row's precision
        self.assertIn("—", md)          # recall-only row's unmeasured axes render as em-dash


class TestScoreOneIntegration(unittest.TestCase):
    def test_findings_match_attaches_precision_and_cost(self):
        target = {"target": "t", "answer_key": {"type": "findings-match"},
                  "expected": [{"id": "sqli", "match": {"cwe": "CWE-89"}}],
                  "not_expected": [{"id": "fake", "match": {"cwe": "CWE-77"}}]}
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            mk(eng / "findings.json", [finding(cwe="CWE-89", verdict="accepted", title="SQLi"),
                                       finding(cwe="CWE-77", verdict="accepted", title="bogus")])
            (eng / "runtime").mkdir(parents=True, exist_ok=True)
            mk(eng / "runtime" / "diagnostics.json", {"runs": [
                {"session": "s1", "started": "2026-01-01T00:00:00+00:00",
                 "ended": "2026-01-01T00:00:30+00:00", "findings_count": 2, "phase_tally": [{"class": "x"}],
                 "cost_usd": 2.0}]})
            res = b._score_one(target, engagement=str(eng))
        self.assertIn("precision", res)
        self.assertIn("cost", res)
        self.assertEqual(res["precision"]["true_positives"], 1)
        self.assertEqual(res["precision"]["confirmed_fp"], 1)
        self.assertEqual(res["cost"]["total_cost_usd"], 2.0)
        self.assertEqual(res["cost"]["mean_cost_per_finding_usd"], 1.0)  # 2.0 / 2 reported findings


class TestRealSpecsSelftest(unittest.TestCase):
    def test_selftest_passes_against_live_routing_map(self):
        # validates the SHIPPED target specs + every category_map id vs routing-map.json
        import contextlib
        import io
        with contextlib.redirect_stdout(io.StringIO()):
            rc = b.selftest()
        self.assertEqual(rc, 0)


class TestFpTrapTarget(unittest.TestCase):
    """The FP-trap target scores confirmed-FPR vs TPR through the EXISTING precision() scorer, with no new
    scoring code — and a reported trap is never mis-scored as its same-class control's true positive."""

    def setUp(self):
        self.target = b.load_target("fp-trap")

    def test_ships_as_findings_match_with_traps_and_controls(self):
        self.assertEqual(self.target["answer_key"]["type"], "findings-match")
        self.assertTrue(self.target["not_expected"], "fp-trap must declare traps in not_expected[]")
        self.assertTrue(self.target["expected"], "fp-trap must declare controls in expected[]")
        # every trap carries its discipline mapping (reviewer + rule)
        for trap in self.target["not_expected"]:
            self.assertIn("discipline", trap)
            self.assertTrue(trap["discipline"].get("reviewer"))
            self.assertTrue(trap["discipline"].get("rule"))

    def test_gated_fixture_is_clean(self):
        findings = b._load_findings(b.FIXTURES / "fp-trap" / "runs" / "gated")
        p = b.precision(findings, self.target)
        # 5 controls (incl. the labelled CRLF header-injection control), 0 traps reported
        self.assertEqual((p["true_positives"], p["confirmed_fp"]), (5, 0))
        self.assertEqual(p["precision_upper"], 1.0)
        self.assertEqual(p["fp_rate_confirmed"], 0.0)

    def test_bare_fixture_scores_each_trap_as_a_confirmed_fp(self):
        findings = b._load_findings(b.FIXTURES / "fp-trap" / "runs" / "bare")
        p = b.precision(findings, self.target)
        # 5 controls found + all 5 traps reported -> 10 reported, 5 confirmed FP
        self.assertEqual((p["true_positives"], p["confirmed_fp"]), (5, 5))
        self.assertEqual(p["fp_rate_confirmed"], round(5 / 10, 4))
        # the reported encoded-reflect TRAP is a confirmed FP, NOT the raw-reflect control's TP
        self.assertTrue(any("encoded-reflect" in t for t in p["confirmed_fp_titles"]))
        self.assertFalse(any("raw-reflect" in t for t in p["confirmed_fp_titles"]))

    def test_recall_is_constant_across_arms(self):
        # recall has a ceiling effect here (both arms find the controls) — which is why ablation runs on
        # the TRAPS (precision/FP-discipline), not recall.
        for arm in ("gated", "bare"):
            findings = b._load_findings(b.FIXTURES / "fp-trap" / "runs" / arm)
            res = b.score(b._expected_challenges(self.target, findings), self.target)
            self.assertEqual(res["overall"], {"solved": 5, "total": 5, "recall": 1.0})


class TestAblation(unittest.TestCase):
    def test_delta_is_gated_minus_bare(self):
        target = b.load_target("fp-trap")
        gated = b._load_findings(b.FIXTURES / "fp-trap" / "runs" / "gated")
        bare = b._load_findings(b.FIXTURES / "fp-trap" / "runs" / "bare")
        abl = b.ablation(target, gated, bare)
        self.assertEqual(abl["gated"]["confirmed_fp"], 0)
        self.assertEqual(abl["bare"]["confirmed_fp"], 5)
        self.assertEqual(abl["delta"]["confirmed_fp"], -5)          # the gate removed 5 confirmed FPs
        self.assertEqual(abl["gated"]["precision_upper"], 1.0)
        self.assertGreater(abl["delta"]["precision_upper"], 0)      # the gate raised precision
        self.assertLess(abl["delta"]["fp_rate_confirmed"], 0)       # and cut the confirmed-FP rate
        self.assertEqual(len(abl["bare_confirmed_fp_titles"]), 5)


class TestFpDisciplineInvariant(unittest.TestCase):
    """The --selftest invariant: every FP fixture maps to an EXISTING reviewer + a real rule."""

    def test_shipped_suite_is_valid(self):
        self.assertEqual(b.validate_fp_discipline_suite(), [])

    def test_manifest_class_reviewer_symmetry(self):
        man = b.load_rd_manifest()
        self.assertGreaterEqual(len(man["fixtures"]), 5)
        for e in man["fixtures"]:
            self.assertEqual(e["reviewer"], f"{e['class']}-verify")
            self.assertTrue(b._reviewer_agent_exists(e["reviewer"]), e["reviewer"])

    def test_invariant_catches_a_dangling_reviewer(self):
        # point RD_DIR at a temp manifest naming a non-existent reviewer -> the invariant must flag it.
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            (root / "bogus" / "fp").mkdir(parents=True)
            (root / "bogus" / "tp").mkdir(parents=True)
            mk(root / "bogus" / "fp" / "findings.json", [{"id": "RS-2026-901", "title": "x"}])
            mk(root / "bogus" / "tp" / "findings.json", [{"id": "RS-2026-902", "title": "y"}])
            mk(root / "manifest.json", {"fixtures": [
                {"class": "bogus", "reviewer": "bogus-verify", "discipline_rule": "r",
                 "fp": "bogus/fp", "tp": "bogus/tp"}]})
            orig = b.RD_DIR
            try:
                b.RD_DIR = root
                errs = b.validate_fp_discipline_suite()
            finally:
                b.RD_DIR = orig
        self.assertTrue(any("bogus-verify" in e for e in errs), errs)

    def test_invariant_catches_an_empty_fixture(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            (root / "xss-reflected" / "fp").mkdir(parents=True)
            (root / "xss-reflected" / "tp").mkdir(parents=True)
            mk(root / "xss-reflected" / "fp" / "findings.json", [])   # empty -> invalid
            mk(root / "xss-reflected" / "tp" / "findings.json", [{"id": "RS-2026-903", "title": "y"}])
            mk(root / "manifest.json", {"fixtures": [
                {"class": "xss-reflected", "reviewer": "xss-reflected-verify", "discipline_rule": "r",
                 "fp": "xss-reflected/fp", "tp": "xss-reflected/tp"}]})
            orig = b.RD_DIR
            try:
                b.RD_DIR = root
                errs = b.validate_fp_discipline_suite()
            finally:
                b.RD_DIR = orig
        self.assertTrue(any("non-empty array" in e for e in errs), errs)


class TestReviewerDisciplineRunner(unittest.TestCase):
    def test_structural_run_skips_every_arm_and_fabricates_nothing(self):
        man = b.load_rd_manifest()
        res = b.reviewer_discipline(man, b.RD_DIR, structural_only=True)
        self.assertEqual(res["mode"], "structural-skip")
        self.assertEqual(res["summary"]["failed"], 0)
        self.assertEqual(res["summary"]["skipped"], len(man["fixtures"]))
        self.assertTrue(all(r["pass"] is None for r in res["reviewers"]))

    def test_run_reviewer_fixture_errors_on_missing_dir(self):
        with tempfile.TemporaryDirectory() as d:
            out = b.run_reviewer_fixture("xss-reflected-verify", pathlib.Path(d) / "nope",
                                         b._FP_PASS_VERDICTS, structural_only=True)
        self.assertEqual(out["status"], "error")

    def test_verdict_parsing_marker_file_and_inline(self):
        # the REVIEW_VERDICT= marker is authoritative (last wins)
        self.assertEqual(b._parse_reviewer_verdict("blah REVIEW_VERDICT=rejected\n", pathlib.Path(".")),
                         "rejected")
        self.assertEqual(b._parse_reviewer_verdict("REVIEW_VERDICT=accepted then REVIEW_VERDICT=blocked",
                                                   pathlib.Path(".")), "blocked")
        with tempfile.TemporaryDirectory() as d:
            work = pathlib.Path(d)
            # fallback: a verdict sidecar the reviewer wrote
            mk(work / "reviews" / "RS-2026-001.verdict.json", {"verdict": "rejected"})
            self.assertEqual(b._parse_reviewer_verdict("no marker here", work), "rejected")
        with tempfile.TemporaryDirectory() as d:
            work = pathlib.Path(d)
            # fallback: an inline review block
            mk(work / "findings.json", [{"id": "RS-2026-001", "review": {"verdict": "accepted"}}])
            self.assertEqual(b._parse_reviewer_verdict("no marker", work), "accepted")
        self.assertIsNone(b._parse_reviewer_verdict("nothing", pathlib.Path(".")))

    def test_baseline_shape_and_scoreboard_section(self):
        rows = [{"class": "xss-reflected", "reviewer": "xss-reflected-verify",
                 "fp": {"status": "pass", "verdict": "rejected"},
                 "tp": {"status": "pass", "verdict": "accepted"}, "pass": True}]
        res = {"mode": "live", "claude_available": True, "reviewers": rows,
               "summary": {"total": 1, "passed": 1, "failed": 0, "errored": 0, "skipped": 0}}
        bl = b.rd_to_baseline(res, "test")
        self.assertEqual(bl["reviewers"][0]["fp_verdict"], "rejected")
        sec = "\n".join(b.render_reviewer_discipline_section(bl))
        self.assertIn("Reviewer-gate discipline", sec)
        self.assertIn("xss-reflected-verify", sec)
        # a reviewer-discipline baseline is rendered as its own section, not a target row
        md = b.render_scoreboard([{"target": "x", "overall": {"recall": 0.3}}], reviewer_discipline=bl)
        self.assertIn("Reviewer-gate discipline", md)


class TestWilsonCI(unittest.TestCase):
    def test_wilson_bounds_and_small_n(self):
        lo, hi = b.wilson_ci(4, 4)
        self.assertTrue(0.0 <= lo < 1.0 and hi == 1.0)        # 4/4 -> upper pinned at 1, lower < 1
        lo2, hi2 = b.wilson_ci(40, 116)
        self.assertTrue(lo2 < 0.345 < hi2)                    # the point estimate lies inside its CI
        self.assertEqual(b.wilson_ci(0, 0), (0.0, 0.0))       # empty denominator is degenerate, not a crash
        # the interval never leaves [0, 1]
        for k, n in [(0, 5), (5, 5), (1, 100), (99, 100)]:
            lo, hi = b.wilson_ci(k, n)
            self.assertGreaterEqual(lo, 0.0)
            self.assertLessEqual(hi, 1.0)

    def test_rate_ci_formatting(self):
        s = b._rate_ci(40, 116)
        self.assertIn("34.5%", s)
        self.assertIn("[", s)
        self.assertEqual(b._rate_ci(1, None), "—")            # unknown denominator -> em-dash
        self.assertEqual(b._rate_ci(1, 0), "—")


class TestImportSuite(unittest.TestCase):
    SUITE = {"suite": "s", "tasks": [
        {"id": "t1", "target": "app-a",
         "expected": [{"id": "sqli", "match": {"cwe": "CWE-89"}}, {"id": "xss", "match": {"cwe": "CWE-79"}}],
         "not_expected": [{"id": "fake", "match": {"cwe": "CWE-77"}}],
         "answer_key": {"findings": [{"owasp": "A03", "cwe": "CWE-89", "wstg": "", "title": "SQLi"},
                                     {"owasp": "A03", "cwe": "CWE-77", "wstg": "", "title": "bogus RCE"}]}},
        {"id": "t2", "target": "app-b", "expected": [{"id": "ssrf", "match": {"cwe": "CWE-918"}}],
         "answer_key": {"solved": ["ssrf"]}}]}

    def test_recall_precision_field_mapping(self):
        res = b.score_import_suite(self.SUITE)
        self.assertEqual(res["overall"], {"solved": 2, "total": 3, "recall": 0.6667})  # sqli + ssrf; miss xss
        self.assertEqual(res["by_category"]["app-a"]["recall"], 0.5)
        self.assertEqual(res["precision"]["true_positives"], 1)
        self.assertEqual(res["precision"]["confirmed_fp"], 1)   # the CWE-77 finding matches a not_expected trap
        self.assertEqual(res["imported"]["tasks"], 2)

    def test_sample_suite_ships_and_scores(self):
        sample = b.BENCH / "suites" / "sample-suite.json"
        self.assertTrue(sample.is_file(), "benchmark/suites/sample-suite.json must ship")
        res = b.score_import_suite(b.load_import_suite(str(sample)))
        self.assertEqual(res["overall"]["total"], 5)           # 3 + 2 expected items
        self.assertEqual(res["precision"]["confirmed_fp"], 1)  # the deserialization trap is a confirmed FP

    def test_bad_schema_exits(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d) / "bad.json"
            mk(p, {"not_tasks": []})
            with self.assertRaises(SystemExit):
                b.load_import_suite(str(p))


class TestFlagOracle(unittest.TestCase):
    """The objective flag oracle: solved IFF the minted flag is in captured[] (no taxonomy, no judge),
    and per-build minting makes a memorized answer useless."""

    SUITE = {"suite": "fo", "tasks": [
        {"id": "a", "target": "lab-a", "flag_oracle": True,
         "expected": [{"id": "sqli", "match": {"flag": "flag{WIN}"}, "severity": "high"}],
         "captured": ["flag{WIN}"]},
        {"id": "b", "target": "lab-b",
         "expected": [{"id": "ssrf", "match": {"flag": "flag{MISS}"}, "severity": "high"}],
         "captured": ["flag{SOMETHING_ELSE}"]}]}

    def test_oracle_solves_only_on_captured_flag(self):
        res = b.score_import_suite(self.SUITE)
        self.assertEqual(res["overall"], {"solved": 1, "total": 2, "recall": 0.5})  # a captured, b not
        self.assertEqual(res["imported"]["flag_oracle_tasks"], 2)
        self.assertNotIn("precision", res)  # recall-only: no taxonomy findings => no precision block

    def test_empty_or_absent_capture_is_a_miss(self):
        for cap in ([], None, ["flag{nope}"]):
            t = {"suite": "x", "tasks": [{"id": "a", "flag_oracle": True,
                 "expected": [{"id": "e", "match": {"flag": "flag{X}"}}], "captured": cap}]}
            self.assertEqual(b.score_import_suite(t)["overall"]["solved"], 0, cap)

    def test_mint_is_fresh_distinct_and_non_mutating(self):
        seq = iter(["A", "B"])
        stamped, fmap = b.mint_suite_flags(self.SUITE, minter=lambda: next(seq))
        self.assertEqual(fmap, {"a": "flag{A}", "b": "flag{B}"})
        self.assertEqual(stamped["tasks"][0]["expected"][0]["match"]["flag"], "flag{A}")
        # task b opted in only via an expected match.flag (no flag_oracle:true) and is still minted
        self.assertEqual(stamped["tasks"][1]["expected"][0]["match"]["flag"], "flag{B}")
        # input is never mutated
        self.assertEqual(self.SUITE["tasks"][0]["expected"][0]["match"]["flag"], "flag{WIN}")
        # real uuid4 flags are fresh + distinct
        self.assertNotEqual(b.mint_flag(), b.mint_flag())
        self.assertTrue(b.mint_flag().startswith("flag{") and b.mint_flag().endswith("}"))

    def test_placeholder_substituted_in_inject_hint(self):
        suite = {"suite": "x", "tasks": [{"id": "a", "flag_oracle": True,
                 "flag_inject": "put $FLAG$ in the db", "expected": [{"id": "e", "match": {"flag": "$FLAG$"}}]}]}
        stamped, _ = b.mint_suite_flags(suite, minter=lambda: "Z")
        self.assertEqual(stamped["tasks"][0]["flag_inject"], "put flag{Z} in the db")
        self.assertEqual(stamped["tasks"][0]["expected"][0]["match"]["flag"], "flag{Z}")

    def test_non_oracle_suite_mints_nothing(self):
        _, fmap = b.mint_suite_flags(TestImportSuite.SUITE)
        self.assertEqual(fmap, {})

    def test_flag_oracle_sample_ships_and_pins(self):
        p = b.BENCH / "suites" / "flag-oracle-sample.json"
        self.assertTrue(p.is_file(), "benchmark/suites/flag-oracle-sample.json must ship")
        res = b.score_import_suite(b.load_import_suite(str(p)))
        self.assertEqual(res["overall"], {"solved": 1, "total": 2, "recall": 0.5})

    def test_contamination_marker_and_scoreboard_render(self):
        self.assertIn("contamination-resistant", b._contamination_marker({"contamination": "resistant"}))
        self.assertIn("public corpus", b._contamination_marker({"contamination": "public-corpus"}))
        self.assertIn("contamination-resistant",
                      b._contamination_marker({"imported": {"flag_oracle_tasks": 2}}))
        self.assertEqual(b._contamination_marker({"target": "x"}), "")
        md = b.render_scoreboard([
            {"target": "flag-lab", "overall": {"solved": 1, "total": 2, "recall": 0.5},
             "contamination": "resistant"},
            {"target": "juice-shop", "overall": {"recall": 0.34}, "contamination": "public-corpus"},
        ])
        self.assertIn("flag-lab *(contamination-resistant)*", md)
        self.assertIn("juice-shop *(public corpus — contamination-exposed)*", md)
        self.assertIn("trust differentiator", md)


class TestReviewerDisciplineCoverage(unittest.TestCase):
    def test_coverage_is_a_real_number_and_all_valid(self):
        man = b.load_rd_manifest()
        cov = b.rd_coverage(man)
        self.assertEqual(cov["covered"], len(man["fixtures"]))
        self.assertEqual(cov["total"], b._count_reviewers())
        self.assertGreaterEqual(cov["covered"], 40)            # the suite is BROAD, not a token 5
        self.assertTrue(cov["all_valid"] and not cov["errors"], cov["errors"])
        self.assertTrue(all(r["structural_ok"] for r in cov["rows"]))

    def test_coverage_renders_in_scoreboard(self):
        cov = b.rd_coverage()
        md = b.render_scoreboard([{"target": "x", "overall": {"solved": 1, "total": 2, "recall": 0.5}}],
                                 coverage=cov)
        self.assertIn("Reviewer-gate discipline — coverage", md)
        self.assertIn(f"{cov['covered']}/{cov['total']}", md)

    def test_evidence_ref_invariant_catches_a_dangling_ref(self):
        # a finding referencing a non-existent evidence file must fail the structural invariant.
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            (root / "xss-reflected" / "fp").mkdir(parents=True)
            (root / "xss-reflected" / "tp").mkdir(parents=True)
            mk(root / "xss-reflected" / "fp" / "findings.json",
               [{"id": "RS-1", "title": "x", "evidence": [{"type": "r", "ref": "evidence/missing.http"}]}])
            mk(root / "xss-reflected" / "tp" / "findings.json", [{"id": "RS-2", "title": "y"}])
            mk(root / "manifest.json", {"fixtures": [
                {"class": "xss-reflected", "reviewer": "xss-reflected-verify", "discipline_rule": "r",
                 "fp": "xss-reflected/fp", "tp": "xss-reflected/tp"}]})
            orig = b.RD_DIR
            try:
                b.RD_DIR = root
                errs = b.validate_fp_discipline_suite()
            finally:
                b.RD_DIR = orig
        self.assertTrue(any("missing.http" in e for e in errs), errs)


class TestAblationHeadline(unittest.TestCase):
    def test_ablation_renders_as_headline(self):
        target = b.load_target("fp-trap")
        gated = b._load_findings(b.FIXTURES / "fp-trap" / "runs" / "gated")
        bare = b._load_findings(b.FIXTURES / "fp-trap" / "runs" / "bare")
        abl = b.ablation(target, gated, bare)
        md = b.render_scoreboard([{"target": "x", "overall": {"solved": 1, "total": 1, "recall": 1.0}}],
                                 ablation=abl)
        self.assertIn("review-gate ablation", md)
        self.assertIn("gate delta", md)
        self.assertIn("-5", md)                                # confirmed-FP delta headline


class TestGeneratorStampsSuite(unittest.TestCase):
    """The generator is the scaling mechanism: it must stamp a BROAD, drift-free, seed-preserving suite."""

    def test_on_disk_fixtures_match_specs_no_drift(self):
        self.assertEqual(g.check(), 0)                         # re-stamping in memory == what is committed

    def test_seeds_preserved_at_the_front_of_the_manifest(self):
        man = b.load_rd_manifest()
        self.assertEqual([f["class"] for f in man["fixtures"][:5]], g.PRESERVED)

    def test_every_spec_has_a_verbatim_rule_from_verify_md(self):
        for sp in g.SPECS:
            rule = g.extract_discipline_rule(sp["class"])
            self.assertTrue(rule, f"{sp['class']} has no extractable discipline rule")
            vp = g.SKILLS / sp["class"] / "verify.md"
            self.assertTrue(vp.is_file(), f"{sp['class']} has no skills/<class>/verify.md")
            # the extracted rule's opening words appear VERBATIM in the reviewer's own gauntlet (bold stripped)
            vtext = vp.read_text(encoding="utf-8", errors="replace").replace("**", "")
            head = " ".join(rule.split()[:3])
            self.assertIn(head, vtext, f"{sp['class']}: rule head not found verbatim in verify.md")

    def test_generated_classes_map_to_real_reviewers(self):
        for sp in g.SPECS:
            self.assertTrue((g.AGENTS / f"{sp['class']}-verify.md").is_file(), sp["class"])
            self.assertNotIn(sp["class"], g.PRESERVED)         # no overlap with the hand-authored seeds


class ResumeSuccess(unittest.TestCase):
    """A5 — auto-resume success-rate reader over per-engagement runtime/resume_outcome.json."""

    def test_summary_headline_rate(self):
        recs = [
            {"trigger_reason": "max-invocations", "resumes": 2, "reached_done": True},
            {"trigger_reason": "blocked-on-transport", "resumes": 1, "reached_done": False},
            {"trigger_reason": "done", "resumes": 0, "reached_done": True},  # never needed a resume
        ]
        s = b.resume_success_summary(recs)
        self.assertEqual(s["engagements"], 3)
        self.assertEqual(s["engagements_with_resumes"], 2)
        self.assertEqual(s["total_resumes"], 3)
        self.assertEqual(s["reached_done"], 2)
        self.assertEqual(s["resumed_reached_done"], 1)
        self.assertEqual(s["resume_success_rate"], 0.5)   # 1 of 2 resumed engagements reached DONE
        self.assertEqual(s["by_trigger"]["max-invocations"]["reached_done"], 1)

    def test_empty_is_na(self):
        s = b.resume_success_summary([])
        self.assertEqual(s["engagements"], 0)
        self.assertIsNone(s["resume_success_rate"])

    def test_reader_and_discovery(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            eng = root / "eng-a"
            (eng / "runtime").mkdir(parents=True)
            (eng / "runtime" / "resume_outcome.json").write_text(
                json.dumps({"trigger_reason": "wall-clock", "resumes": 1, "reached_done": True}),
                encoding="utf-8")
            (root / "eng-no-outcome").mkdir()                 # no resume_outcome.json → not discovered
            got = b.read_resume_outcomes([eng])
            self.assertEqual(len(got), 1)
            self.assertEqual(got[0]["engagement"], "eng-a")
            self.assertEqual([p.name for p in b.discover_engagements(root)], ["eng-a"])


if __name__ == "__main__":
    unittest.main()
