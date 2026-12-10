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

    def test_bundled_source_code_pro_files_present(self):
        # The clean code/terminal monospace (replacing the clunky Courier) is bundled under its own dir.
        d = rr._MONO_FONT_DIR
        for fn in ("SourceCodePro-Regular.ttf", "SourceCodePro-Medium.ttf",
                   "SourceCodePro-Regular.woff2", "SourceCodePro-Medium.woff2", "OFL.txt"):
            self.assertTrue((d / fn).is_file(), fn)

    def test_mono_stack_leads_with_source_code_pro(self):
        self.assertTrue(rr._MONO_STACK.startswith('"Source Code Pro"'))
        self.assertEqual(rr._DOCX_MONO_FONT, "Source Code Pro")

    def test_html_uses_source_code_pro_for_code_and_embeds_when_bundled(self):
        doc = rr.render_html(rr.parse_markdown_report(CODE_SAMPLE), rr.BrandConfig())
        # the inline-pill + dark-terminal mono CSS leads with Source Code Pro (not Courier)
        self.assertIn('"Source Code Pro"', doc)
        if rr.mono_available_for_html():
            self.assertIn("@font-face", doc)
            self.assertIn("font-family:'Source Code Pro'", doc)
            self.assertIn("data:font/woff2;base64,", doc)

    def test_scp_reportlab_registration_never_raises(self):
        # returns a dict when reportlab (+ TTF support) is importable, None otherwise -- never raises.
        res = rr._register_scp_reportlab()
        self.assertTrue(res is None or (isinstance(res, dict) and res.get("mono") == "SourceCodePro"))

    def test_mono_font_face_css_is_well_formed_or_empty(self):
        css = rr._mono_font_face_css()
        if css:
            self.assertEqual(css.count("@font-face"), css.count("src:url(data:font/woff2"))
            self.assertIn("Source Code Pro", css)

    def test_docx_names_source_code_pro_for_mono(self):
        # inline code + dark code blocks name the clean mono; the CodeBlock style names it too.
        data = rr.render_docx_bytes(rr.parse_markdown_report(CODE_SAMPLE), rr.BrandConfig())
        zf = zipfile.ZipFile(io.BytesIO(data))
        doc_xml = zf.read("word/document.xml").decode("utf-8")
        styles_xml = zf.read("word/styles.xml").decode("utf-8")
        self.assertIn('w:ascii="Source Code Pro"', doc_xml)
        self.assertIn('w:ascii="Source Code Pro"', styles_xml)

    def test_html_uses_report_sans_and_embeds_font_when_bundled(self):
        doc = rr.render_html(rr.parse_markdown_report(SAMPLE), rr.BrandConfig())
        self.assertIn('font-family: "Report Sans"', doc)
        if rr.sans_available_for_html():
            self.assertIn("@font-face", doc)
            self.assertIn("data:font/woff2;base64,", doc)

    def test_letter_html_uses_report_sans(self):
        doc = rr.render_letter_html(rr.parse_markdown_report(LETTER_SAMPLE), rr.BrandConfig(),
                                    spec=rr.DOC_SPECS["attestation"])
        self.assertIn('font-family: "Report Sans"', doc)

    def test_docx_styles_name_report_sans(self):
        data = rr.render_docx_bytes(rr.parse_markdown_report(SAMPLE), rr.BrandConfig())
        styles = zipfile.ZipFile(io.BytesIO(data)).read("word/styles.xml").decode("utf-8")
        self.assertIn('w:ascii="Report Sans"', styles)
        self.assertIn('w:hAnsi="Report Sans"', styles)

    def test_reportlab_registration_never_raises(self):
        # returns a dict when reportlab (+ TTF support) is importable, None otherwise -- never raises.
        res = rr._register_inter_reportlab()
        self.assertTrue(res is None or isinstance(res, dict))

    def test_wordmark_renders_in_inter_across_backends(self):
        # The brand WORDMARK (the "Redstrike AI" logo text) is Inter specifically, while the body + headings
        # stay Report Sans. HTML embeds Inter (@font-face) and names the Inter stack on the wordmark elements;
        # DOCX names Inter on the wordmark runs. CI-safe: exercises only the stdlib HTML/DOCX backends.
        self.assertTrue(rr._WORDMARK_STACK.startswith('"Inter"'))
        self.assertEqual(rr._DOCX_WORDMARK_FONT, "Inter")
        brand = rr.BrandConfig(firm_name="Redstrike AI")
        html = rr.render_html(rr.parse_markdown_report(SAMPLE), brand)
        self.assertIn("font-family: " + rr._WORDMARK_STACK, html)   # the cover-brand + running-wordmark CSS
        self.assertIn('font-family: "Report Sans"', html)           # body/headings unchanged
        if rr._inter_font_face_css():                               # Inter embedded when its WOFF2 is bundled
            self.assertIn("font-family:'Inter'", html)
            self.assertIn("data:font/woff2;base64,", html)
        lhtml = rr.render_letter_html(rr.parse_markdown_report(LETTER_SAMPLE), brand,
                                      spec=rr.DOC_SPECS["attestation"])
        self.assertIn("font-family: " + rr._WORDMARK_STACK, lhtml)  # letterhead wordmark/logo
        self.assertIn('font-family: "Report Sans"', lhtml)
        doc_xml = zipfile.ZipFile(io.BytesIO(
            rr.render_docx_bytes(rr.parse_markdown_report(SAMPLE), brand))).read(
            "word/document.xml").decode("utf-8")
        self.assertIn('w:ascii="Inter"', doc_xml)                   # wordmark runs name Inter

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


# --- Finding detail re-flow: tag pills + key/value details table + prose subsections ----------------

META_FINDING = (
    "# R\n\n"
    "## Detailed Findings\n"
    "### [Critical] Unauth MCP server (RS-2026-901)\n"
    "- **CVSS:** CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H (9.8) · **CWE:** CWE-306 · "
    "**OWASP:** ASI02 (Tool Misuse); API2:2023 Broken Authentication · **WSTG:** WSTG-ATHN-01 · "
    "**ATT&CK:** T1190\n"
    "- **Affected:** `http://localhost/mcp`\n"
    "- **Status:** Open\n"
    "- **Summary:** The built-in MCP server ships with no authenticator.\n"
    "- **Reproduction:**\n"
    "  1. `POST /mcp` returns 200 with a session id.\n"
    "- **Remediation:** Authenticate `/mcp` or remove it.\n"
)

PLAIN_FINDING = (
    "# R\n\n## Findings\n"
    "### [Low] A plainly written finding (RS-2026-002)\n"
    "This finding is free prose with no bold-label metadata bullets at all.\n"
)


class FindingDetailReflow(unittest.TestCase):
    def setUp(self):
        self.model = rr.parse_markdown_report(META_FINDING)
        self.sec = next(s for s in self.model.sections if s.finding_id == "RS-2026-901")
        self.det = rr.extract_finding_detail(self.sec)

    def test_metadata_is_structured_with_pills_and_rows(self):
        self.assertTrue(self.det.structured)
        # pills re-flow the category metadata that is present (CWE id only; OWASP split on ';')
        self.assertIn("CWE-306", self.det.pills)
        self.assertIn("WSTG-ATHN-01", self.det.pills)
        self.assertTrue(any(p.startswith("ASI02") for p in self.det.pills))
        self.assertTrue(any(p.startswith("API2:2023") for p in self.det.pills))
        # details table rows re-flow the existing fields (never invented)
        labels = [r[0] for r in self.det.rows]
        self.assertIn("Severity", labels)
        self.assertIn("CVSS vector", labels)
        self.assertIn("Affected", labels)
        self.assertIn("Status", labels)
        self.assertIn("ATT&CK", labels)
        # the CVSS row is the bare vector (the trailing score is stripped, backticks removed), monospace
        cvss_row = next(r for r in self.det.rows if r[0] == "CVSS vector")
        self.assertEqual(cvss_row[1], "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        self.assertEqual(cvss_row[2], "mono")
        self.assertEqual(self.det.cvss_score, "9.8")

    def test_prose_fields_become_lead_and_subsections(self):
        # Summary is the lead paragraph (shown before the table, no heading)
        self.assertTrue(any(b.kind == "para" for b in self.det.lead))
        headings = [h for h, _ in self.det.subsections]
        self.assertIn("Reproduction", headings)
        self.assertIn("Remediation", headings)
        self.assertNotIn("Summary", headings)   # Summary is the lead, not a subsection

    def test_html_renders_pills_table_and_subsections(self):
        doc = rr.render_html(self.model, rr.BrandConfig())
        self.assertIn('class="tag-row"', doc)
        self.assertIn('class="tag-pill">CWE-306', doc)
        self.assertIn('class="meta-table detail-table"', doc)
        self.assertIn("CVSS vector", doc)
        self.assertIn('<span class="mono">http://localhost/mcp</span>', doc)
        self.assertIn('class="finding-sub">Reproduction', doc)
        self.assertIn("sev-pill", doc)          # severity renders as a pill inside the table

    def test_docx_renders_pills_and_detail_table(self):
        data = rr.render_docx_bytes(self.model, rr.BrandConfig())
        dx = zipfile.ZipFile(io.BytesIO(data)).read("word/document.xml").decode("utf-8")
        minidom.parseString(dx)                 # well-formed
        self.assertIn("EEF1F5", dx)             # tag-pill shading
        self.assertIn("CVSS vector", dx)
        self.assertIn("http://localhost/mcp", dx)

    def test_unstructured_finding_falls_back(self):
        model = rr.parse_markdown_report(PLAIN_FINDING)
        sec = next(s for s in model.sections if s.finding_id == "RS-2026-002")
        det = rr.extract_finding_detail(sec)
        self.assertFalse(det.structured)
        doc = rr.render_html(model, rr.BrandConfig())   # must not crash; prose is carried through
        self.assertIn("free prose with no bold-label", doc)


CODE_SAMPLE = (
    "# R\n\n## Evidence\n"
    "Prose before the block.\n\n"
    "```Step 1\n"
    "Request a code.\n"
    "$ POST /api/v1/auth/otp/request\n"
    "200 OK\n"
    "```\n\n"
    "A bare block with `inline code` nearby:\n\n"
    "```\n"
    "$ whoami\n"
    "root\n"
    "```\n"
)


class DarkCodeBlock(unittest.TestCase):
    def setUp(self):
        self.model = rr.parse_markdown_report(CODE_SAMPLE)
        self.doc = rr.render_html(self.model, rr.BrandConfig())

    def test_block_code_is_a_dark_panel(self):
        self.assertIn('class="codeblock"', self.doc)
        self.assertIn('class="code-body"', self.doc)
        self.assertIn("#0d1014", self.doc)      # near-black command-window background in the CSS

    def test_labelled_block_gets_a_header_bar(self):
        self.assertIn('class="code-head">Step 1</div>', self.doc)

    def test_leading_shell_dollar_is_green_prompt(self):
        self.assertIn('<span class="cmd-prompt">$</span>', self.doc)
        self.assertIn("#7ee787", self.doc)      # green prompt colour in the CSS

    def test_inline_code_stays_a_light_pill_not_dark(self):
        # single-backtick inline code is still a plain <code> element (the light pill), never a dark panel
        self.assertIn("<code>inline code</code>", self.doc)

    def test_docx_block_code_is_dark_shaded(self):
        data = rr.render_docx_bytes(self.model, rr.BrandConfig())
        dx = zipfile.ZipFile(io.BytesIO(data)).read("word/document.xml").decode("utf-8")
        minidom.parseString(dx)
        self.assertIn("0D1014", dx)             # dark code-line shading
        self.assertIn("7EE787", dx)             # green shell prompt run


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


class FenceBreakout(unittest.TestCase):
    """A captured body containing a ``` line must NOT break out of its evidence panel and spill into
    live Markdown (which would corrupt the client PDF's headings/tables/ToC)."""

    def test_fenced_block_lengthens_fence_past_inner_backticks(self):
        # content with a 3-backtick run → the wrapper opens with >= 4 backticks
        body = "line1\n```\nnested fence line\n```\nline2"
        out = rr.fenced_block(body, info="Captured response")
        first = out.splitlines()[0]
        self.assertTrue(first.startswith("````"), first)          # >=4 backticks
        self.assertIn("Captured response", first)                 # info string on the fence line
        self.assertIn("nested fence line", out)                   # inner content preserved

    def test_fenced_block_plain_content_uses_three(self):
        out = rr.fenced_block("just text\nno backticks", info="log")
        self.assertEqual(out.splitlines()[0], "```log")

    def test_parser_keeps_inner_backticks_inside_longer_fence(self):
        # a 4-backtick fence must swallow an inner ``` line instead of closing on it
        md = ("## Evidence\n\n"
              "````text\n"
              "HTTP/1.1 200 OK\n"
              "```\n"                       # an inner triple-backtick line in the captured body
              "still inside the panel\n"
              "````\n\n"
              "## Next Section\nbody\n")
        model = rr.parse_markdown_report(md)
        ev = next(s for s in model.sections if s.title == "Evidence")
        code = next(b for b in ev.blocks if b.kind == "code")
        joined = "\n".join(code.lines)
        self.assertIn("```", joined)                              # inner fence stayed as content
        self.assertIn("still inside the panel", joined)
        # and the following section is still parsed as its own section (no spill / corruption)
        self.assertTrue(any(s.title == "Next Section" for s in model.sections))

    def test_parser_three_backtick_fence_still_closes_normally(self):
        md = "## S\n\n```python\nprint(1)\n```\n\nafter\n"
        model = rr.parse_markdown_report(md)
        s = next(sec for sec in model.sections if sec.title == "S")
        code = next(b for b in s.blocks if b.kind == "code")
        self.assertEqual(code.lang, "python")
        self.assertEqual([ln.strip() for ln in code.lines], ["print(1)"])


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
                # native PDF when reportlab is installed; the print-ready HTML fallback when it is absent
                self.assertTrue((pkg / f"{stem}.pdf").is_file() or (pkg / f"{stem}.html").is_file(), stem)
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
            # a PDF-only run exits 0: a native PDF with reportlab, else the print-ready HTML fallback
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            pkg = eng / "report" / "package"
            self.assertTrue((pkg / "report.pdf").is_file() or (pkg / "report.html").is_file())

    def test_cli_missing_report_errors(self):
        with tempfile.TemporaryDirectory() as d:
            r = subprocess.run([sys.executable, str(SCRIPTS / "render_report.py"),
                                "--engagement", d], capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0)


BUNDLED_LOGO = str(rr._REPO_ROOT / "assets" / "redstrike-app-logo.png")


class InlineCodePill(unittest.TestCase):
    """Inline `code` in prose renders as a light-grey pill (PDF backColor / HTML bg / DOCX shading)."""

    def test_html_inline_code_is_a_grey_pill(self):
        doc = rr.render_html(rr.parse_markdown_report(SAMPLE), rr.BrandConfig())
        self.assertIn("<code>", doc)
        self.assertIn("#edf0f2", doc)            # the inline-code pill fill in the CSS

    def test_docx_inline_code_is_shaded(self):
        data = rr.render_docx_bytes(rr.parse_markdown_report(META_FINDING), rr.BrandConfig())
        dx = zipfile.ZipFile(io.BytesIO(data)).read("word/document.xml").decode("utf-8")
        minidom.parseString(dx)
        self.assertIn('w:fill="EDF0F2"', dx)     # inline-code run shading


class LogoBranding(unittest.TestCase):
    """The logo mark is CONFIG-driven (brand-neutral): embedded only when brand.logo_image resolves,
    else every path degrades to the text wordmark."""

    def test_logo_image_is_a_brand_field(self):
        self.assertEqual(rr.BrandConfig().logo_image, "")          # neutral default: no hard-coded logo
        self.assertEqual(rr.BrandConfig.from_dict({"logo_image": "x.png"}).logo_image, "x.png")

    def test_resolve_logo_image(self):
        self.assertIsNone(rr._resolve_logo_image(""))
        self.assertIsNone(rr._resolve_logo_image("does/not/exist.png"))
        p = rr._resolve_logo_image("assets/redstrike-app-logo.png")  # repo-relative -> repo root
        self.assertIsNotNone(p)
        self.assertTrue(pathlib.Path(p).is_file())

    def test_data_uri_empty_without_logo(self):
        self.assertEqual(rr._logo_data_uri(rr.BrandConfig()), "")

    def test_html_embeds_logo_when_configured(self):
        doc = rr.render_html(rr.parse_markdown_report(SAMPLE), rr.BrandConfig(logo_image=BUNDLED_LOGO))
        self.assertIn("data:image/png;base64,", doc)
        self.assertIn('class="cover-mark"><img', doc)

    def test_html_falls_back_to_text_mark_without_logo(self):
        doc = rr.render_html(rr.parse_markdown_report(SAMPLE), rr.BrandConfig())
        self.assertIn('<span class="cover-mark"></span>', doc)     # empty tile, no <img>
        self.assertNotIn("data:image/png;base64,", doc)

    def test_docx_embeds_logo_media_part(self):
        data = rr.render_docx_bytes(rr.parse_markdown_report(SAMPLE), rr.BrandConfig(logo_image=BUNDLED_LOGO))
        zf = zipfile.ZipFile(io.BytesIO(data))
        self.assertIsNone(zf.testzip())
        self.assertIn("word/media/logo.png", set(zf.namelist()))
        dx = zf.read("word/document.xml").decode("utf-8")
        minidom.parseString(dx)                                    # well-formed even with the drawing
        self.assertIn('r:embed="rId3"', dx)
        self.assertIn("media/logo.png", zf.read("word/_rels/document.xml.rels").decode("utf-8"))

    def test_docx_without_logo_has_no_media(self):
        data = rr.render_docx_bytes(rr.parse_markdown_report(SAMPLE), rr.BrandConfig())
        self.assertNotIn("word/media/logo.png", set(zipfile.ZipFile(io.BytesIO(data)).namelist()))


# --- Native reportlab PDF path (the DELIVERABLE). These are SKIPPED when reportlab is absent (so CI, which
# has no reportlab, stays green) and exercise the restyled ToC (two-pass page numbers + leaders + sub-entries),
# the clean multi-page split of a long terminal (the former LayoutError regression), and the attestation
# letter's report-matched layout. PyMuPDF (fitz) is used for the ToC content assertions when available. ------

LONG_TERMINAL = (
    "# Terminal Overrun\n\n"
    "## Evidence\n"
    "A terminal taller than one page must split cleanly (never raise / clip).\n\n"
    "```bash\n"
    + "\n".join(f"$ step {i}: run-the-command --flag value-{i} && echo 'line {i} output here'"
               for i in range(1, 140))
    + "\n```\n"
)


@unittest.skipUnless(rr.reportlab_available(), "reportlab not installed (native PDF path not exercised)")
class ReportlabPdfPath(unittest.TestCase):
    def _render(self, md, spec=None, firm="Redstrike AI"):
        model = rr.parse_markdown_report(md)
        d = tempfile.mkdtemp()
        out = pathlib.Path(d) / "doc.pdf"
        res = rr.render_pdf(model, out, rr.BrandConfig(firm_name=firm), spec=spec)
        return res, out

    def test_report_pdf_renders_natively(self):
        res, out = self._render(SAMPLE)
        self.assertTrue(res.rendered, res.message)
        self.assertFalse(res.degraded)
        self.assertTrue(out.is_file())
        self.assertGreater(out.stat().st_size, 2000)
        self.assertEqual(out.read_bytes()[:5], b"%PDF-")

    def test_long_terminal_splits_without_crashing(self):
        # REGRESSION: a >1-page dark terminal used to raise LayoutError (single-row table too tall to split).
        # It must now render by splitting cleanly across pages.
        res, out = self._render(LONG_TERMINAL)
        self.assertTrue(res.rendered, res.message)
        self.assertTrue(out.is_file())

    def test_attestation_letter_pdf_renders_natively(self):
        res, out = self._render(LETTER_SAMPLE, spec=rr.DOC_SPECS["attestation"])
        self.assertTrue(res.rendered, res.message)
        self.assertEqual(out.read_bytes()[:5], b"%PDF-")

    def test_attestation_opens_with_branded_cover_and_inter_wordmark(self):
        # The attestation now opens with the SAME dark branded cover as the findings report: page 1 is the
        # cover (document title + wordmark, NOT the letter body), page 2 begins the letterhead/letter. The
        # cover-strip wordmark is drawn in Inter while the title stays Report Sans.
        try:
            import fitz  # PyMuPDF
        except Exception:
            self.skipTest("PyMuPDF (fitz) not available for cover inspection")
        _res, out = self._render(LETTER_SAMPLE, spec=rr.DOC_SPECS["attestation"])
        doc = fitz.open(str(out))
        try:
            self.assertGreaterEqual(doc.page_count, 2, "attestation should have a cover + letter page(s)")
            cover = [(s["font"], s["text"].strip()) for b in doc[0].get_text("dict")["blocks"]
                     for l in b.get("lines", []) for s in l["spans"] if s["text"].strip()]
            cover_text = " ".join(t for _f, t in cover)
            self.assertIn("Letter of Attestation", cover_text)        # cover carries the title
            self.assertNotIn("To whom it may concern", cover_text)    # the letter body is NOT on the cover
            wm_fonts = {f for f, t in cover if t in ("Redstrike", "AI")}
            self.assertTrue(wm_fonts and all("Inter" in f for f in wm_fonts),
                            "cover wordmark should be Inter, got %r" % (wm_fonts,))
            title_fonts = {f for f, t in cover if "Attestation" in t}
            self.assertTrue(any("ReportSans" in f for f in title_fonts),
                            "cover title should be Report Sans, got %r" % (title_fonts,))
            later = " ".join(doc[i].get_text() for i in range(1, doc.page_count))
            self.assertIn("To whom it may concern", later)            # letter body preserved on page 2+
            self.assertIn("Jane Tester", later)                       # signatory preserved
        finally:
            doc.close()

    def test_toc_has_leaders_subentries_and_page_numbers(self):
        try:
            import fitz  # PyMuPDF
        except Exception:
            self.skipTest("PyMuPDF (fitz) not available for ToC content inspection")
        import re
        _res, out = self._render(SAMPLE)
        doc = fitz.open(str(out))
        try:
            toc_txt = next((doc[i].get_text() for i in range(doc.page_count)
                            if "Table of Contents" in doc[i].get_text()), None)
        finally:
            doc.close()
        self.assertIsNotNone(toc_txt, "no Table of Contents page found")
        # dotted leaders are present (several entries)
        self.assertGreaterEqual(toc_txt.count(" . "), 3)
        # the H3 finding sub-entry (2.1) is listed -> ToC reaches the N.M depth, not just top-level
        self.assertIn("Reflected XSS", toc_txt)
        # a dotted leader is followed by a right-aligned 2-digit page number
        self.assertTrue(re.search(r"\.\s*\d{2}", toc_txt), "no leader+page-number found in the ToC")


if __name__ == "__main__":
    unittest.main()
