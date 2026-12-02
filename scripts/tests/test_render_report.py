#!/usr/bin/env python3
"""
Unit tests for scripts/render_report.py -- the markdown -> branded PDF/DOCX/HTML packaging layer.

Focus (the deterministic parts): markdown -> structured ReportModel, section numbering + ToC build, the
branded HTML render, the stdlib DOCX render (valid zip + well-formed WordprocessingML), and the
graceful-degradation path when the OPTIONAL `reportlab` library is absent (so CI, which has no reportlab,
stays green). Stdlib only, runnable as `python test_render_report.py` (the CI convention).
"""
import io
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
import xml.dom.minidom as minidom
import zipfile

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
sys.path.insert(0, str(SCRIPTS))

import render_report as rr  # noqa: E402


SAMPLE = (
    "# Penetration Test Report — Acme Corp\n"
    "**Engagement:** acme-2026 · **Dates:** 2026-01-01–2026-01-10 · "
    "**Tester:** <FIRM> · **Classification:** CONFIDENTIAL\n\n"
    "## Executive Summary\n"
    "During the engagement **2** issues were confirmed. See `report.md`.\n\n"
    "| Severity | Count |\n|---|---|\n| High | 1 |\n| Medium | 1 |\n\n"
    "## Findings\n"
    "### [High] Reflected XSS in search (RS-2026-001)\n"
    "- **CVSS:** `AV:N` (7.4) | **CWE:** CWE-79\n"
    "- **Reproduction:**\n"
    "  1. GET `/search?q=<script>alert(1)</script>`\n"
    "  2. Observe the alert.\n"
    "- **Evidence:** `poc/xss.http`\n"
    "- See [OWASP](https://owasp.org/x).\n\n"
    "### [Medium] CSRF on profile (RS-2026-002)\n"
    "- **CWE:** CWE-352\n\n"
    "## Coverage & Limitations\n"
    "> Absence of a finding on an untested surface is NOT proof it is secure.\n\n"
    "| Surface | Status | Reason |\n|---|---|---|\n| api.acme.com | blocked | WAF |\n\n"
    "## Appendix: Disproved candidates\n"
    "| Candidate | Why raised | Disproof | Closure |\n|---|---|---|---|\n"
    "| SSTI @ /x | `{{7*7}}` echoed | literal, no eval | false-positive |\n"
)


class ParseModel(unittest.TestCase):
    def setUp(self):
        self.model = rr.parse_markdown_report(SAMPLE)

    def test_title_and_meta(self):
        self.assertEqual(self.model.title, "Penetration Test Report — Acme Corp")
        self.assertEqual(self.model.meta["Engagement"], "acme-2026")
        self.assertEqual(self.model.meta["Classification"], "CONFIDENTIAL")
        self.assertEqual(self.model.meta["Tester"], "<FIRM>")

    def test_sections_in_document_order(self):
        titles = [s.title for s in self.model.sections]
        # order preserved (markdown is the source of truth -- not re-sorted)
        self.assertEqual(titles[0], "Executive Summary")
        self.assertIn("Coverage & Limitations", titles)
        self.assertIn("Disproved candidates", titles[-1])

    def test_finding_heading_detection(self):
        findings = [s for s in self.model.sections if s.finding_id]
        self.assertEqual([f.finding_id for f in findings], ["RS-2026-001", "RS-2026-002"])
        xss = findings[0]
        self.assertEqual(xss.severity, "high")
        self.assertEqual(xss.title, "Reflected XSS in search")  # severity + id stripped from the title

    def test_blocks_parsed(self):
        exec_sec = next(s for s in self.model.sections if s.title == "Executive Summary")
        kinds = [b.kind for b in exec_sec.blocks]
        self.assertIn("para", kinds)
        self.assertIn("table", kinds)
        cov = next(s for s in self.model.sections if s.title == "Coverage & Limitations")
        self.assertTrue(any(b.kind == "blockquote" for b in cov.blocks))
        self.assertTrue(any(b.kind == "table" for b in cov.blocks))
        xss = next(s for s in self.model.sections if s.finding_id == "RS-2026-001")
        self.assertTrue(any(b.kind == "ordered" for b in xss.blocks))   # the reproduction steps
        self.assertTrue(any(b.kind == "bullet" for b in xss.blocks))

    def test_table_cells_preserved(self):
        cov = next(s for s in self.model.sections if s.title == "Coverage & Limitations")
        table = next(b for b in cov.blocks if b.kind == "table")
        self.assertEqual(table.rows[0], ["Surface", "Status", "Reason"])
        self.assertEqual(table.rows[1], ["api.acme.com", "blocked", "WAF"])

    def test_no_h1_still_parses(self):
        m = rr.parse_markdown_report("## Only A Section\nbody text\n")
        self.assertEqual(len(m.sections), 1)
        self.assertEqual(m.sections[0].title, "Only A Section")


class Numbering(unittest.TestCase):
    def test_hierarchical_numbers(self):
        model = rr.parse_markdown_report(SAMPLE)
        nums = {s.title or s.finding_id: s.number for s in model.sections}
        self.assertEqual(nums["Executive Summary"], "1")
        self.assertEqual(nums["Findings"], "2")
        # the H3 findings nest under section 2 (Findings)
        f = [s for s in model.sections if s.finding_id]
        self.assertEqual(f[0].number, "2.1")
        self.assertEqual(f[1].number, "2.2")
        self.assertEqual(nums["Coverage & Limitations"], "3")


class Toc(unittest.TestCase):
    def test_toc_depth_2_lists_h2_only(self):
        model = rr.parse_markdown_report(SAMPLE)
        toc = rr.build_toc(model, max_depth=2)
        self.assertEqual([e.number for e in toc], ["1", "2", "3", "4"])
        self.assertTrue(all(e.level == 2 for e in toc))

    def test_toc_depth_3_includes_findings(self):
        model = rr.parse_markdown_report(SAMPLE)
        toc = rr.build_toc(model, max_depth=3)
        nums = [e.number for e in toc]
        self.assertIn("2.1", nums)
        self.assertIn("2.2", nums)


class InlineMarkdown(unittest.TestCase):
    def test_bold_code_link_and_escaping(self):
        out = rr.inline_to_html("a **bold** and `code` and [t](http://x) <tag>")
        self.assertIn("<strong>bold</strong>", out)
        self.assertIn("<code>code</code>", out)
        self.assertIn('<a href="http://x">t</a>', out)
        self.assertIn("&lt;tag&gt;", out)  # stray text is HTML-escaped


class RenderHtml(unittest.TestCase):
    def setUp(self):
        self.model = rr.parse_markdown_report(SAMPLE)
        self.doc = rr.render_html(self.model, rr.BrandConfig(firm_name="<FIRM>"), now="2026-01-01T00:00:00Z")

    def test_structure_and_branding(self):
        self.assertIn("<!doctype html>", self.doc)
        self.assertIn("<title>Penetration Test Report", self.doc)
        self.assertIn("Table of Contents", self.doc)
        self.assertIn("sev-badge", self.doc)       # finding severity badge
        self.assertIn("RS-2026-001", self.doc)
        self.assertIn("&lt;FIRM&gt;", self.doc)     # placeholder firm name, escaped

    def test_payload_escaped_not_injected(self):
        # a payload in the reproduction steps must be escaped, never a live tag
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", self.doc)
        self.assertNotIn("<script>alert(1)</script>", self.doc)

    def test_no_unresolved_format_placeholders(self):
        import re
        # the CSS/shell are .format() templates; a leftover {field} would be a bug
        self.assertEqual(re.findall(r"\{[a-z_]+\}", self.doc), [])


class RenderDocx(unittest.TestCase):
    def setUp(self):
        self.model = rr.parse_markdown_report(SAMPLE)
        self.data = rr.render_docx_bytes(self.model, rr.BrandConfig(), now="2026-01-01T00:00:00Z")

    def test_valid_zip_with_required_parts(self):
        zf = zipfile.ZipFile(io.BytesIO(self.data))
        self.assertIsNone(zf.testzip())
        names = set(zf.namelist())
        for req in ("[Content_Types].xml", "_rels/.rels", "word/document.xml",
                    "word/styles.xml", "word/footer1.xml", "word/_rels/document.xml.rels"):
            self.assertIn(req, names)

    def test_all_parts_well_formed_xml(self):
        zf = zipfile.ZipFile(io.BytesIO(self.data))
        for n in zf.namelist():
            minidom.parseString(zf.read(n))  # raises on malformed XML

    def test_content_carried_through(self):
        doc_xml = zipfile.ZipFile(io.BytesIO(self.data)).read("word/document.xml").decode("utf-8")
        self.assertIn("Reflected XSS in search", doc_xml)
        self.assertIn("Table of Contents", doc_xml)
        self.assertIn("footerReference", doc_xml)       # pagination footer wired in
        # the markdown payload is XML-escaped in the docx too
        self.assertIn("&lt;script&gt;", doc_xml)


class GracefulDegradation(unittest.TestCase):
    """The optional-dependency contract: PDF must degrade, never raise, when reportlab is absent."""

    def test_pdf_degrades_to_html_when_reportlab_missing(self):
        model = rr.parse_markdown_report(SAMPLE)
        real = rr.reportlab_available
        try:
            rr.reportlab_available = lambda: False      # force the missing-lib branch deterministically
            with tempfile.TemporaryDirectory() as d:
                res = rr.render_pdf(model, pathlib.Path(d) / "report.pdf", rr.BrandConfig())
                self.assertFalse(res.rendered)
                self.assertTrue(res.degraded)
                self.assertIn("reportlab", res.message)
                self.assertIn("install", res.message.lower())
                self.assertTrue(res.fallback.endswith(".html"))
                self.assertTrue(pathlib.Path(res.fallback).is_file())
                # the fallback is the real print-ready HTML deliverable
                self.assertIn("Table of Contents",
                              pathlib.Path(res.fallback).read_text(encoding="utf-8"))
        finally:
            rr.reportlab_available = real

    def test_render_document_pdf_does_not_raise_without_reportlab(self):
        model = rr.parse_markdown_report(SAMPLE)
        real = rr.reportlab_available
        try:
            rr.reportlab_available = lambda: False
            with tempfile.TemporaryDirectory() as d:
                results = rr.render_document(model, d, ["html", "docx", "pdf"], rr.BrandConfig())
                by = {r.backend: r for r in results}
                self.assertTrue(by["html"].rendered)
                self.assertTrue(by["docx"].rendered)
                self.assertTrue(by["pdf"].degraded)     # degraded, not an exception
        finally:
            rr.reportlab_available = real


class BrandConfigLoad(unittest.TestCase):
    def test_from_dict_ignores_unknown_keeps_defaults(self):
        b = rr.BrandConfig.from_dict({"firm_name": "ACME SEC", "bogus": 1})
        self.assertEqual(b.firm_name, "ACME SEC")
        self.assertEqual(b.confidentiality, "CONFIDENTIAL")  # default kept


class Fonts(unittest.TestCase):
    """Inter is the report typeface across all three outputs, with a graceful fallback everywhere."""

    def test_bundled_inter_files_present(self):
        d = rr._FONT_DIR
        for fn in ("Inter-Regular.ttf", "Inter-Italic.ttf", "Inter-SemiBold.ttf", "Inter-Bold.ttf",
                   "Inter-Regular.woff2", "Inter-Italic.woff2", "Inter-SemiBold.woff2",
                   "Inter-Bold.woff2", "OFL.txt"):
            self.assertTrue((d / fn).is_file(), fn)

    def test_html_uses_inter_and_embeds_font_when_bundled(self):
        doc = rr.render_html(rr.parse_markdown_report(SAMPLE), rr.BrandConfig())
        self.assertIn('font-family: "Inter"', doc)
        if rr.inter_available_for_html():
            self.assertIn("@font-face", doc)
            self.assertIn("data:font/woff2;base64,", doc)

    def test_letter_html_uses_inter(self):
        doc = rr.render_letter_html(rr.parse_markdown_report(LETTER_SAMPLE), rr.BrandConfig(),
                                    spec=rr.DOC_SPECS["attestation"])
        self.assertIn('font-family: "Inter"', doc)

    def test_docx_styles_name_inter(self):
        data = rr.render_docx_bytes(rr.parse_markdown_report(SAMPLE), rr.BrandConfig())
        styles = zipfile.ZipFile(io.BytesIO(data)).read("word/styles.xml").decode("utf-8")
        self.assertIn('w:ascii="Inter"', styles)
        self.assertIn('w:hAnsi="Inter"', styles)

    def test_reportlab_registration_never_raises(self):
        # returns a dict when reportlab (+ TTF support) is importable, None otherwise -- never raises.
        res = rr._register_inter_reportlab()
        self.assertTrue(res is None or isinstance(res, dict))

    def test_font_face_css_is_well_formed_or_empty(self):
        css = rr._inter_font_face_css()
        if css:
            self.assertEqual(css.count("@font-face"), css.count("src:url(data:font/woff2"))


class FindingCard(unittest.TestCase):
    """Findings render as clean severity-tinted cards (chip + title + id over a bordered body)."""

    def setUp(self):
        self.doc = rr.render_html(rr.parse_markdown_report(SAMPLE), rr.BrandConfig(),
                                  now="2026-01-01T00:00:00Z")

    def test_finding_is_a_card(self):
        self.assertIn('class="lvl3 finding', self.doc)
        self.assertIn('class="finding-head"', self.doc)
        self.assertIn('class="finding-body"', self.doc)

    def test_severity_colours_ride_on_css_vars(self):
        self.assertIn("--sev:", self.doc)
        self.assertIn("--sev-tint:", self.doc)
        # the chip itself no longer hard-codes a background colour -- it inherits the card's vars
        self.assertIn('class="sev-badge"', self.doc)

    def test_palette_maps_cover_every_severity(self):
        for sev in rr.SEVERITIES:
            self.assertIn(sev, rr.SEVERITY_COLOR)
            self.assertIn(sev, rr.SEVERITY_TINT)


# --- Document suite (report / roe / attestation / retest) -----------------------------------------

LETTER_SAMPLE = (
    "# Letter of Attestation\n\n"
    "2026-01-15\n\n"
    "To whom it may concern,\n\n"
    "<FIRM> conducted an independent penetration test of Example Corp's web application between "
    "2026-01-01 and 2026-01-10. The assessment identified **1 High** finding, detailed in the "
    "accompanying report (ex-2026).\n\n"
    "This letter attests that the testing was performed as described; it is not a certification.\n\n"
    "Jane Tester, Lead, <FIRM>\n"
)

ROE_SAMPLE = (
    "# Rules of Engagement — Example Corp\n"
    "**Engagement:** ex-2026 · **Tester:** <FIRM>\n\n"
    "## 1. Overview & Objective\n"
    "A web penetration test of app.example.com.\n\n"
    "## 2. Authorization\n"
    "This testing is authorized by the client.\n\n"
    "## 3. Scope\n"
    "**In scope:** app.example.com\n"
)

RETEST_SAMPLE = (
    "# Retest — Example Corp (ex-2026)\n\n"
    "| Finding | Status |\n|---|---|\n| RS-2026-001 | Fixed |\n"
)


class DocSpecRegistry(unittest.TestCase):
    def test_registry_shape(self):
        self.assertEqual(set(rr.DOC_SPECS), {"report", "roe", "attestation", "retest"})
        self.assertEqual(rr.DOC_TYPE_ORDER, ("report", "roe", "attestation", "retest"))

    def test_layouts_and_stems(self):
        self.assertEqual(rr.DOC_SPECS["report"].layout, "report")
        self.assertEqual(rr.DOC_SPECS["roe"].layout, "report")
        self.assertEqual(rr.DOC_SPECS["retest"].layout, "report")
        self.assertEqual(rr.DOC_SPECS["attestation"].layout, "letter")
        self.assertEqual(rr.DOC_SPECS["roe"].stem, "RoE")
        self.assertEqual(rr.DOC_SPECS["attestation"].stem, "attestation")

    def test_expand_doc_types(self):
        self.assertEqual(rr._expand_doc_types("all"), ["report", "roe", "attestation", "retest"])
        self.assertEqual(rr._expand_doc_types("suite"), ["report", "roe", "attestation", "retest"])
        self.assertEqual(rr._expand_doc_types("roe, attestation"), ["roe", "attestation"])
        self.assertEqual(rr._expand_doc_types("roe,roe,report"), ["roe", "report"])  # de-duped, ordered
        self.assertEqual(rr._expand_doc_types(""), ["report"])
        with self.assertRaises(ValueError):
            rr._expand_doc_types("bogus")

    def test_resolve_input_per_doc_type(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            (eng / "engagement-docs").mkdir()
            (eng / "engagement-docs" / "RoE.md").write_text(ROE_SAMPLE, encoding="utf-8")
            (eng / "engagement-docs" / "attestation.md").write_text(LETTER_SAMPLE, encoding="utf-8")
            self.assertEqual(rr.resolve_input(eng, rr.DOC_SPECS["roe"]).name, "RoE.md")
            self.assertEqual(rr.resolve_input(eng, rr.DOC_SPECS["attestation"]).name, "attestation.md")
            self.assertIsNone(rr.resolve_input(eng, rr.DOC_SPECS["report"]))  # no report.md present


class LetterLayout(unittest.TestCase):
    def setUp(self):
        self.model = rr.parse_markdown_report(LETTER_SAMPLE)
        self.spec = rr.DOC_SPECS["attestation"]
        self.doc = rr.render_letter_html(self.model, rr.BrandConfig(firm_name="<FIRM>"),
                                         now="2026-01-15T09:00:00Z", spec=self.spec)

    def test_model_is_all_preamble(self):
        self.assertEqual(self.model.title, "Letter of Attestation")
        self.assertEqual(self.model.sections, [])            # a letter has no ## headings
        self.assertTrue(any(b.kind == "para" for b in self.model.preamble))

    def test_letter_structure(self):
        self.assertIn("<!doctype html>", self.doc)
        self.assertIn("letterhead", self.doc)
        self.assertIn('class="signature"', self.doc)          # signature block
        self.assertIn("ADDRESSEE", self.doc)                  # addressee placeholder
        self.assertIn("2026-01-15", self.doc)                 # render date (date-only)
        self.assertNotIn("Table of Contents", self.doc)       # no ToC in a letter
        self.assertNotIn('class="cover"', self.doc)           # no cover page in a letter

    def test_content_escaped(self):
        self.assertIn("&lt;FIRM&gt;", self.doc)               # placeholder firm, escaped
        self.assertNotIn("<FIRM>", self.doc.replace("&lt;FIRM&gt;", ""))  # never a live tag

    def test_no_unresolved_format_placeholders(self):
        import re
        self.assertEqual(re.findall(r"\{[a-z_]+\}", self.doc), [])

    def test_date_only_helper(self):
        self.assertEqual(rr._date_only("2026-01-15T09:00:00Z"), "2026-01-15")
        self.assertEqual(rr._date_only("not-a-date"), "not-a-date")


class LetterDocx(unittest.TestCase):
    def setUp(self):
        self.model = rr.parse_markdown_report(LETTER_SAMPLE)
        self.data = rr.render_letter_docx_bytes(self.model, rr.BrandConfig(), now="2026-01-15T00:00:00Z")

    def test_valid_zip_with_required_parts(self):
        zf = zipfile.ZipFile(io.BytesIO(self.data))
        self.assertIsNone(zf.testzip())
        for req in ("[Content_Types].xml", "_rels/.rels", "word/document.xml",
                    "word/styles.xml", "word/footer1.xml", "word/_rels/document.xml.rels"):
            self.assertIn(req, set(zf.namelist()))

    def test_all_parts_well_formed_xml(self):
        zf = zipfile.ZipFile(io.BytesIO(self.data))
        for n in zf.namelist():
            minidom.parseString(zf.read(n))

    def test_content_and_signature_carried(self):
        dx = zipfile.ZipFile(io.BytesIO(self.data)).read("word/document.xml").decode("utf-8")
        self.assertIn("Letter of Attestation", dx)
        self.assertIn("TESTER NAME", dx)              # signatory block
        self.assertIn("footerReference", dx)          # pagination footer
        self.assertIn("&lt;FIRM&gt;", dx)             # payload XML-escaped


class LetterGracefulDegradation(unittest.TestCase):
    def test_letter_pdf_degrades_to_letter_html(self):
        model = rr.parse_markdown_report(LETTER_SAMPLE)
        spec = rr.DOC_SPECS["attestation"]
        real = rr.reportlab_available
        try:
            rr.reportlab_available = lambda: False
            with tempfile.TemporaryDirectory() as d:
                res = rr.render_pdf(model, pathlib.Path(d) / "attestation.pdf", rr.BrandConfig(), spec=spec)
                self.assertFalse(res.rendered)
                self.assertTrue(res.degraded)
                self.assertTrue(res.fallback.endswith(".html"))
                fb = pathlib.Path(res.fallback).read_text(encoding="utf-8")
                # the fallback is the LETTER html (signature block, no ToC), not the report layout
                self.assertIn('class="signature"', fb)
                self.assertNotIn("Table of Contents", fb)
        finally:
            rr.reportlab_available = real


class RoeRetestLayout(unittest.TestCase):
    def test_roe_uses_report_layout_structured_doc(self):
        model = rr.parse_markdown_report(ROE_SAMPLE)
        doc = rr.render_doc_html(model, rr.BrandConfig(), spec=rr.DOC_SPECS["roe"])
        self.assertIn("Table of Contents", doc)          # structured doc: cover + ToC
        self.assertIn('class="cover"', doc)
        self.assertIn("Authorization", doc)

    def test_retest_docx_valid(self):
        model = rr.parse_markdown_report(RETEST_SAMPLE)
        data = rr.render_doc_docx_bytes(model, rr.BrandConfig(), spec=rr.DOC_SPECS["retest"])
        zf = zipfile.ZipFile(io.BytesIO(data))
        self.assertIsNone(zf.testzip())
        self.assertIn("RS-2026-001", zf.read("word/document.xml").decode("utf-8"))


class CliSuite(unittest.TestCase):
    def test_render_full_suite_from_engagement(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            (eng / "report").mkdir()
            (eng / "engagement-docs").mkdir()
            (eng / "report" / "report.md").write_text(SAMPLE, encoding="utf-8")
            (eng / "engagement-docs" / "RoE.md").write_text(ROE_SAMPLE, encoding="utf-8")
            (eng / "engagement-docs" / "attestation.md").write_text(LETTER_SAMPLE, encoding="utf-8")
            (eng / "engagement-docs" / "retest.md").write_text(RETEST_SAMPLE, encoding="utf-8")
            r = subprocess.run([sys.executable, str(SCRIPTS / "render_report.py"),
                                "--engagement", str(eng), "--doc-type", "all",
                                "--format", "pdf,docx", "--json"],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            pkg = eng / "report" / "package"
            for stem in ("report", "RoE", "attestation", "retest"):
                self.assertTrue((pkg / f"{stem}.docx").is_file(), stem)
                self.assertTrue((pkg / f"{stem}.html").is_file(), stem)  # the PDF fallback (no reportlab)
            payload = json.loads(r.stdout)
            self.assertEqual(payload["missing"], [])
            types = {doc["doc_type"]: doc for doc in payload["documents"]}
            self.assertEqual(set(types), {"report", "roe", "attestation", "retest"})
            self.assertEqual(types["attestation"]["stem"], "attestation")

    def test_single_doc_type_json_shape_backward_compatible(self):
        # a single doc-type keeps the original {out_dir,title,sections,results} JSON shape
        with tempfile.TemporaryDirectory() as d:
            src = pathlib.Path(d) / "RoE.md"
            src.write_text(ROE_SAMPLE, encoding="utf-8")
            out = pathlib.Path(d) / "pkg"
            r = subprocess.run([sys.executable, str(SCRIPTS / "render_report.py"),
                                "--input", str(src), "--doc-type", "roe",
                                "--out-dir", str(out), "--format", "html,docx", "--json"],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertTrue((out / "RoE.html").is_file())
            self.assertTrue((out / "RoE.docx").is_file())
            payload = json.loads(r.stdout)
            self.assertEqual(payload["doc_type"], "roe")
            self.assertIn("sections", payload)

    def test_missing_doc_type_single_errors(self):
        with tempfile.TemporaryDirectory() as d:
            r = subprocess.run([sys.executable, str(SCRIPTS / "render_report.py"),
                                "--engagement", d, "--doc-type", "attestation"],
                               capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0)


class Cli(unittest.TestCase):
    def test_selftest(self):
        rr.selftest()

    def test_cli_input_renders_html_docx(self):
        with tempfile.TemporaryDirectory() as d:
            dp = pathlib.Path(d)
            src = dp / "report_input.md"
            src.write_text(SAMPLE, encoding="utf-8")
            out = dp / "pkg"
            r = subprocess.run([sys.executable, str(SCRIPTS / "render_report.py"),
                                "--input", str(src), "--out-dir", str(out),
                                "--format", "html,docx", "--json"],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertTrue((out / "report.html").is_file())
            self.assertTrue((out / "report.docx").is_file())
            payload = json.loads(r.stdout)
            self.assertEqual(payload["sections"], 6)

    def test_cli_engagement_layout_and_pdf_degrade(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            (eng / "report").mkdir()
            (eng / "report" / "report.md").write_text(SAMPLE, encoding="utf-8")
            r = subprocess.run([sys.executable, str(SCRIPTS / "render_report.py"),
                                "--engagement", str(eng), "--format", "pdf", "--json"],
                               capture_output=True, text=True)
            # a PDF-only run with no reportlab still exits 0 (graceful degradation wrote the HTML fallback)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertTrue((eng / "report" / "package" / "report.html").is_file())

    def test_cli_missing_report_errors(self):
        with tempfile.TemporaryDirectory() as d:
            r = subprocess.run([sys.executable, str(SCRIPTS / "render_report.py"),
                                "--engagement", d], capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0)


if __name__ == "__main__":
    unittest.main()
