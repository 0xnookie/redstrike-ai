#!/usr/bin/env python3
"""
Unit tests for the VALUE-as-impact-CONTEXT annotation in scripts/render_report.py (V9c).

Guarantee: when an engagement carries target_model.json, the findings report is annotated with READ-ONLY
crown-jewel value context -- an "Affected asset value" note on each finding whose affected asset matches a
crown jewel + an executive "Crown-jewel coverage" block. The HARD invariant is that value is reporting
CONTEXT ONLY: it NEVER changes a finding's CVSS score, VRT category, severity rating, or the risk ordering's
numeric basis. Absent target_model ⇒ a BYTE-IDENTICAL rendered report.

Stdlib only, runnable as `python test_render_report_value.py` (the CI convention).
"""
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
sys.path.insert(0, str(SCRIPTS))

import render_report as rr  # noqa: E402

SAMPLE = (
    "# Penetration Test Report — Acme Corp\n"
    "**Engagement:** acme-2026 · **Dates:** 2026-01-01–2026-01-10 · "
    "**Tester:** <FIRM> · **Classification:** CONFIDENTIAL\n\n"
    "## Executive Summary\n"
    "During the engagement **2** issues were confirmed.\n\n"
    "| Severity | Count |\n|---|---|\n| High | 1 |\n| Medium | 1 |\n\n"
    "## Findings\n"
    "### [High] Reflected XSS in search (RS-2026-001)\n"
    "- **CVSS:** `AV:N` (7.4) · **CWE:** CWE-79\n"
    "- **Affected:** `https://app.acme.com/account`\n"
    "- **Reproduction:**\n"
    "  1. GET `/account?q=x`\n"
    "- **Remediation:** Encode output.\n\n"
    "### [Medium] CSRF on profile (RS-2026-002)\n"
    "- **CWE:** CWE-352\n"
    "- **Affected:** `https://app.acme.com/profile`\n"
)

NOW = "2026-01-01T00:00:00Z"
BRAND = rr.BrandConfig(firm_name="<FIRM>")

TM = {
    "engagement": "acme-2026", "generated_at": "2026-12-08T00:00:00Z",
    "crown_jewels": [
        {"id": "cj1", "name": "Customer account store",
         "surface_refs": ["https://app.acme.com/account"],
         "value": {"tier": "crown-jewel", "score": 88}},
        {"id": "cj2", "name": "Billing export", "asset_ref": "https://app.acme.com/billing",
         "value": {"tier": "sensitive", "score": 52}},
    ],
}


def _sevs(model):
    return [(s.finding_id, s.severity) for s in rr.finding_sections(model)]


class NoOpWhenAbsent(unittest.TestCase):
    """Absent / empty target_model ⇒ a NO-OP ⇒ a byte-identical rendered report."""

    def test_annotate_none_is_noop(self):
        m = rr.parse_markdown_report(SAMPLE)
        self.assertEqual(rr.annotate_value_context(m, None), 0)
        self.assertEqual(rr.annotate_value_context(m, {}), 0)
        self.assertEqual(rr.annotate_value_context(m, {"crown_jewels": []}), 0)

    def test_byte_identical_html_without_target_model(self):
        base = rr.render_html(rr.parse_markdown_report(SAMPLE), BRAND, now=NOW)
        m = rr.parse_markdown_report(SAMPLE)
        rr.annotate_value_context(m, None)
        self.assertEqual(rr.render_html(m, BRAND, now=NOW), base)

    def test_byte_identical_docx_without_target_model(self):
        base = rr.render_docx_bytes(rr.parse_markdown_report(SAMPLE), BRAND, now=NOW)
        m = rr.parse_markdown_report(SAMPLE)
        rr.annotate_value_context(m, {"crown_jewels": []})
        self.assertEqual(rr.render_docx_bytes(m, BRAND, now=NOW), base)


class ContextDoesNotChangeSeverity(unittest.TestCase):
    """The HARD invariant: value context NEVER changes a finding's severity/CVSS/VRT or the counts."""

    def test_severities_and_counts_identical_with_and_without(self):
        base = rr.parse_markdown_report(SAMPLE)
        val = rr.parse_markdown_report(SAMPLE)
        n = rr.annotate_value_context(val, TM)
        self.assertGreaterEqual(n, 1)
        self.assertEqual(_sevs(val), _sevs(base))  # same finding severities, same order
        self.assertEqual(rr.severity_counts(rr.counted_finding_sections(val)),
                         rr.severity_counts(rr.counted_finding_sections(base)))

    def test_cvss_scores_unchanged(self):
        val = rr.parse_markdown_report(SAMPLE)
        rr.annotate_value_context(val, TM)
        xss = next(s for s in rr.finding_sections(val) if s.finding_id == "RS-2026-001")
        self.assertEqual(rr._finding_cvss(xss), "7.4")  # the writeup's CVSS is untouched


class ContextIsRendered(unittest.TestCase):
    def setUp(self):
        self.model = rr.parse_markdown_report(SAMPLE)
        self.n = rr.annotate_value_context(self.model, TM)
        self.html = rr.render_html(self.model, BRAND, now=NOW)

    def test_affected_asset_value_note_on_matched_finding(self):
        self.assertEqual(self.n, 2)  # both findings match a crown jewel (account + billing/profile host)
        self.assertIn("Affected asset value", self.html)
        self.assertIn("crown-jewel", self.html)
        self.assertIn("score 88", self.html)

    def test_executive_crown_jewel_coverage_block(self):
        self.assertIn("Crown-jewel coverage", self.html)
        self.assertIn("reached by an accepted finding", self.html)

    def test_lower_tier_crown_jewel_is_not_promoted(self):
        # a standard/low-tier "crown jewel" is filtered out (tier gate via value_rank constants).
        m = rr.parse_markdown_report(SAMPLE)
        n = rr.annotate_value_context(m, {"crown_jewels": [
            {"id": "x", "name": "n", "surface_refs": ["https://app.acme.com/account"],
             "value": {"tier": "standard"}}]})
        self.assertEqual(n, 0)

    def test_unmatched_crown_jewel_adds_coverage_but_no_finding_note(self):
        m = rr.parse_markdown_report(SAMPLE)
        n = rr.annotate_value_context(m, {"crown_jewels": [
            {"id": "y", "name": "Unrelated store", "surface_refs": ["https://other.example.org/x"],
             "value": {"tier": "crown-jewel", "score": 70}}]})
        self.assertEqual(n, 0)  # no finding matched
        html = rr.render_html(m, BRAND, now=NOW)
        self.assertIn("Crown-jewel coverage", html)
        self.assertIn("not reached by an accepted finding", html)


class LoadTargetModel(unittest.TestCase):
    def test_reads_root_and_subdir(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            self.assertIsNone(rr.load_target_model(eng))
            (eng / "target_model.json").write_text(json.dumps(TM), encoding="utf-8")
            self.assertEqual(rr.load_target_model(eng)["engagement"], "acme-2026")

    def test_subdir_target_model(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            (eng / "strategist").mkdir()
            (eng / "strategist" / "target_model.json").write_text(json.dumps(TM), encoding="utf-8")
            self.assertIsNotNone(rr.load_target_model(eng))


class CliEngagementAnnotates(unittest.TestCase):
    """End-to-end: the CLI annotates the report when target_model.json is present, and is byte-identical
    (for the rendered HTML) when it is absent."""

    def _render(self, eng, formats="html"):
        r = subprocess.run([sys.executable, str(SCRIPTS / "render_report.py"),
                            "--engagement", str(eng), "--format", formats, "--json"],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return eng / "report" / "package" / "report.html"

    def test_cli_annotates_with_target_model(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            (eng / "report").mkdir()
            (eng / "report" / "report.md").write_text(SAMPLE, encoding="utf-8")
            html_no = self._render(eng).read_text(encoding="utf-8")
            self.assertNotIn("Crown-jewel coverage", html_no)  # no value model -> unchanged
            (eng / "target_model.json").write_text(json.dumps(TM), encoding="utf-8")
            html_yes = self._render(eng).read_text(encoding="utf-8")
            self.assertIn("Crown-jewel coverage", html_yes)
            self.assertIn("Affected asset value", html_yes)


class SelfTest(unittest.TestCase):
    def test_module_selftest(self):
        rr.selftest()


if __name__ == "__main__":
    unittest.main()
