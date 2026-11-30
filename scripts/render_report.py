#!/usr/bin/env python3
"""
render_report.py -- brand + paginate the markdown engagement report into a client-ready PDF / DOCX / HTML.

WHY THIS EXISTS:
  Reporting is markdown-only today (`reporting` + `engagement-docs` emit `report.md`). Clients and
  compliance reviewers want a branded, paginated, signable document -- a cover page, a letterhead, a table
  of contents, risk-ordered finding writeups, and the Coverage/Limitations + disproved-candidates appendix.
  This is a PACKAGING layer over the existing markdown: the markdown stays the SOURCE OF TRUTH, and this
  module re-flows it into a professional deliverable. It NEVER re-derives findings, coverage, or severity --
  those sections already exist in the markdown (the reporting/engagement-docs skills build them from the
  ledgers). We parse, number, brand, and paginate.

PIPELINE:
  report.md  --parse-->  ReportModel (title + meta + risk-ordered sections/blocks)
             --number->  section numbers + table-of-contents
             --render->  HTML (always; print-ready) · DOCX (always; stdlib WordprocessingML) · PDF (optional)

DEPENDENCY POLICY (stdlib-first; CI stays green without heavy libs):
  * HTML  -- pure stdlib. A branded, paginated, print-to-PDF-ready document. The always-available deliverable.
  * DOCX  -- pure stdlib. A minimal, valid WordprocessingML .docx (zipfile + XML) a client opens in Word.
  * PDF   -- OPTIONAL `reportlab`. Imported LAZILY, only inside the PDF backend, so this module imports and
             unit-tests with reportlab ABSENT. When it is not installed and PDF is requested, we DEGRADE
             GRACEFULLY: emit a clear "install reportlab for native PDF" message and fall back to the
             print-ready HTML (which any browser prints to a paginated PDF). CI never installs reportlab, so
             the PDF path is exercised only through its graceful-degradation branch there.

Branding is a configurable PLACEHOLDER -- no real brand/firm/logo is hard-coded. `BrandConfig` defaults are
generic placeholders the operator overrides via `--brand brand.json` or CLI flags.

DOCUMENT SUITE (doc types): besides the findings `report`, the same packaging renders the full professional
engagement-docs suite -- `roe` (Rules of Engagement), `attestation` (a formal LETTER: letterhead + date +
addressee placeholder + signature block), and `retest` (remediation-verification template). Each carries a
layout profile in `DOC_SPECS`: `report`/`roe`/`retest` use the structured REPORT layout (cover + ToC +
numbered sections); `attestation` uses the LETTER layout. Select with `--doc-type report|roe|attestation|
retest`, a comma list, or `all` for the whole suite. The markdown (reporting's `report.md`, engagement-docs'
`RoE.md` / `attestation.md` / `retest.md`) stays the SOURCE OF TRUTH -- this is a packaging layer only.

THE DELIVERABLE is the rendered professional document FILE(S) (`report/package/<doc>.{pdf,docx,html}`), never
a markdown dump and never a "Claude artifact" / inline HTML page served in a chat.

Pure logic (parse / number / build_toc / render_html / render_docx / render_letter_*) so it unit-tests with
no network and no optional libs; a thin CLI wires it to an engagement.  `python scripts/render_report.py
--selftest`.
"""
from __future__ import annotations

import argparse
import html as _html
import json
import re
import sys
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from io import BytesIO
from pathlib import Path
from xml.sax.saxutils import escape as _xml_escape

# atomic_write: the one shared write helper (same resolution dance as export_formats.py / dedup.py).
try:
    from atomicio import atomic_write
except ImportError:  # pragma: no cover - only hit under path-based loading without scripts/ on sys.path
    import importlib.util as _ilu
    _aspec = _ilu.spec_from_file_location("atomicio", str(Path(__file__).resolve().parent / "atomicio.py"))
    _amod = _ilu.module_from_spec(_aspec)
    _aspec.loader.exec_module(_amod)
    atomic_write = _amod.atomic_write


SEVERITIES = ("critical", "high", "medium", "low", "info")
# severity -> a brand-neutral accent colour for the finding badge (placeholder palette, swap per brand).
SEVERITY_COLOR = {
    "critical": "#8b1a1a",
    "high": "#b4452e",
    "medium": "#c08a1e",
    "low": "#2f6f4f",
    "info": "#355a8b",
}


# --------------------------------------------------------------------------------------------------
# Document-suite registry -- one layout profile per professional document type. The markdown stays the
# SOURCE OF TRUTH; a spec only selects packaging (layout, output stem, where to find the source markdown).
# --------------------------------------------------------------------------------------------------
@dataclass(frozen=True)
class DocSpec:
    key: str                 # report | roe | attestation | retest
    title: str               # default title when the source markdown carries no H1
    stem: str                # output file stem -> report.pdf / RoE.pdf / attestation.pdf / retest.pdf
    layout: str = "report"   # "report" = cover + ToC + numbered sections ; "letter" = letterhead + signature
    inputs: tuple = ()       # candidate markdown paths under an engagement dir (first existing wins)


# `report` is the terminal findings deliverable (from `reporting`); `roe` / `attestation` / `retest` are the
# engagement-docs professional documents (RoE at engagement start; attestation + retest at the end).
DOC_SPECS = {
    "report": DocSpec(
        key="report", title="Penetration Test Report", stem="report", layout="report",
        inputs=("report/report.md", "engagement-docs/report.md", "reporting/report.md", "report.md")),
    "roe": DocSpec(
        key="roe", title="Rules of Engagement", stem="RoE", layout="report",
        inputs=("engagement-docs/RoE.md", "engagement-docs/roe.md", "docs/RoE.md", "RoE.md", "roe.md")),
    "attestation": DocSpec(
        key="attestation", title="Letter of Attestation", stem="attestation", layout="letter",
        inputs=("engagement-docs/attestation.md", "docs/attestation.md", "attestation.md")),
    "retest": DocSpec(
        key="retest", title="Retest Report", stem="retest", layout="report",
        inputs=("engagement-docs/retest.md", "docs/retest.md", "retest.md")),
}
DOC_TYPE_ORDER = ("report", "roe", "attestation", "retest")


# --------------------------------------------------------------------------------------------------
# Document model  (markdown -> structured) -- the deterministic core.
# --------------------------------------------------------------------------------------------------
@dataclass
class Block:
    """One rendered block inside a section."""
    kind: str                       # para | bullet | ordered | table | code | blockquote
    lines: list = field(default_factory=list)   # para/bullet/ordered/blockquote: text lines; code: raw lines
    rows: list = field(default_factory=list)     # table: list[list[str]] (first row = header)
    lang: str = ""                               # code: fence info string


@dataclass
class Section:
    level: int                      # 2 => "## ", 3 => "### ", ...
    title: str
    anchor: str
    blocks: list = field(default_factory=list)
    number: str = ""                # computed, e.g. "2.1"
    severity: str = ""              # set when the heading is a finding "[High] ... (RS-...)"
    finding_id: str = ""


@dataclass
class ReportModel:
    title: str = "Penetration Test Report"
    meta: dict = field(default_factory=dict)      # Engagement / Dates / Tester / Classification ...
    preamble: list = field(default_factory=list)  # blocks between the title and the first ## heading
    sections: list = field(default_factory=list)  # Section[]


@dataclass
class TocEntry:
    number: str
    title: str
    anchor: str
    level: int


@dataclass
class BrandConfig:
    """Configurable letterhead / cover branding. ALL defaults are generic placeholders -- no real brand."""
    firm_name: str = "<SECURITY FIRM>"
    firm_tagline: str = "Offensive Security Assessment"
    logo_text: str = "[ LOGO ]"
    letterhead: str = "<LETTERHEAD -- configure firm name, address, contact>"
    primary_color: str = "#1f2a44"
    accent_color: str = "#b4452e"
    confidentiality: str = "CONFIDENTIAL"
    footer_note: str = "Confidential -- for the named recipient only. Do not distribute."
    cover_note: str = ("This document packages the engagement's markdown source. The markdown remains the "
                       "source of truth; this is a branded, paginated rendering for delivery.")
    # Letter / attestation layout (a formal letter looks different from a findings report): an addressee
    # block and a signature block. Generic placeholders -- override via --brand; the date is the render date.
    letter_addressee: str = "<ADDRESSEE -- recipient name / organization>"
    letter_signatory: str = "<TESTER NAME>, <TITLE>, <FIRM>"
    toc_max_depth: int = 2          # ToC lists H2 (2); raise to 3 to include each finding writeup
    section_page_breaks: bool = True  # start each top-level (H2) section on a fresh printed page

    @classmethod
    def from_dict(cls, d: dict) -> "BrandConfig":
        """Build from a (partial) dict; unknown keys are ignored, missing keys keep the placeholder."""
        known = {f for f in cls.__dataclass_fields__}  # noqa: E1101
        return cls(**{k: v for k, v in (d or {}).items() if k in known})

    @classmethod
    def from_file(cls, path) -> "BrandConfig":
        return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))


@dataclass
class RenderResult:
    """The outcome of one backend render -- so a caller/test can see a graceful degradation, not an exception."""
    backend: str                    # html | docx | pdf
    path: str = ""                  # the file actually written (the native output, or the fallback)
    rendered: bool = False          # True when the requested native format was produced
    degraded: bool = False          # True when we fell back (e.g. PDF -> HTML because reportlab is absent)
    message: str = ""
    fallback: str = ""              # path of the fallback artifact, when degraded


# --------------------------------------------------------------------------------------------------
# Inline markdown  (**bold**, `code`, [text](url)) -- non-nested, deterministic.
# --------------------------------------------------------------------------------------------------
_INLINE_RE = re.compile(
    r"(?P<code>`[^`]+`)"
    r"|(?P<bold>\*\*.+?\*\*)"
    r"|(?P<link>\[[^\]]+\]\([^)]+\))"
)
_LINK_RE = re.compile(r"^\[([^\]]+)\]\(([^)]+)\)$")


def parse_inline(text: str) -> list:
    """Tokenize one line of inline markdown into [(kind, text, href)] where kind in
    {text, code, bold, link}. Non-nested (code wins, then bold, then links) -- enough for report prose."""
    tokens = []
    pos = 0
    for m in _INLINE_RE.finditer(text):
        if m.start() > pos:
            tokens.append(("text", text[pos:m.start()], ""))
        if m.lastgroup == "code":
            tokens.append(("code", m.group()[1:-1], ""))
        elif m.lastgroup == "bold":
            tokens.append(("bold", m.group()[2:-2], ""))
        else:  # link
            lm = _LINK_RE.match(m.group())
            if lm:
                tokens.append(("link", lm.group(1), lm.group(2)))
            else:  # pragma: no cover - the regex guarantees a match here
                tokens.append(("text", m.group(), ""))
        pos = m.end()
    if pos < len(text):
        tokens.append(("text", text[pos:], ""))
    return tokens


def inline_to_html(text: str) -> str:
    out = []
    for kind, payload, href in parse_inline(text):
        if kind == "text":
            out.append(_html.escape(payload))
        elif kind == "code":
            out.append(f"<code>{_html.escape(payload)}</code>")
        elif kind == "bold":
            out.append(f"<strong>{_html.escape(payload)}</strong>")
        else:  # link
            out.append(f'<a href="{_html.escape(href, quote=True)}">{_html.escape(payload)}</a>')
    return "".join(out)


# --------------------------------------------------------------------------------------------------
# Markdown report -> ReportModel
# --------------------------------------------------------------------------------------------------
_HEADING_RE = re.compile(r"^(#{1,6})\s+(.*\S)\s*$")
_META_PAIR_RE = re.compile(r"\*\*([^*]+?):\*\*\s*(.+?)\s*$")
_FINDING_TITLE_RE = re.compile(
    r"^\[(critical|high|medium|low|info)\]\s*(.+?)\s*(?:\((RS-\d{4}-\d{3,})\))?\s*$", re.IGNORECASE)
_TABLE_SEP_RE = re.compile(r"^\s*\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)*\|?\s*$")


def _slugify(text: str, used: set) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", text.strip().lower()).strip("-") or "section"
    anchor = base
    i = 2
    while anchor in used:
        anchor = f"{base}-{i}"
        i += 1
    used.add(anchor)
    return anchor


def _split_table_row(line: str) -> list:
    s = line.strip()
    if s.startswith("|"):
        s = s[1:]
    if s.endswith("|"):
        s = s[:-1]
    return [c.strip() for c in s.split("|")]


def _parse_blocks(lines: list) -> list:
    """Parse a run of body lines (one section's content) into Block[]."""
    blocks = []
    i, n = 0, len(lines)
    while i < n:
        line = lines[i]
        stripped = line.strip()
        if not stripped:
            i += 1
            continue
        # fenced code
        if stripped.startswith("```"):
            lang = stripped[3:].strip()
            body = []
            i += 1
            while i < n and not lines[i].strip().startswith("```"):
                body.append(lines[i])
                i += 1
            i += 1  # consume closing fence (or EOF)
            blocks.append(Block(kind="code", lines=body, lang=lang))
            continue
        # table: a `| ... |` row immediately followed by a `|---|` separator
        if "|" in line and i + 1 < n and _TABLE_SEP_RE.match(lines[i + 1]):
            header = _split_table_row(line)
            rows = [header]
            i += 2  # header + separator
            while i < n and "|" in lines[i] and lines[i].strip():
                rows.append(_split_table_row(lines[i]))
                i += 1
            blocks.append(Block(kind="table", rows=rows))
            continue
        # blockquote
        if stripped.startswith(">"):
            body = []
            while i < n and lines[i].strip().startswith(">"):
                body.append(re.sub(r"^\s*>\s?", "", lines[i]))
                i += 1
            blocks.append(Block(kind="blockquote", lines=body))
            continue
        # ordered list
        if re.match(r"^\s*\d+\.\s+", line):
            body = []
            while i < n and re.match(r"^\s*\d+\.\s+", lines[i]):
                body.append(re.sub(r"^\s*\d+\.\s+", "", lines[i]).rstrip())
                i += 1
            blocks.append(Block(kind="ordered", lines=body))
            continue
        # bullet list
        if re.match(r"^\s*[-*+]\s+", line):
            body = []
            while i < n and re.match(r"^\s*[-*+]\s+", lines[i]):
                body.append(re.sub(r"^\s*[-*+]\s+", "", lines[i]).rstrip())
                i += 1
            blocks.append(Block(kind="bullet", lines=body))
            continue
        # paragraph: consecutive plain lines until a blank line or a special construct
        body = []
        while i < n:
            cur = lines[i]
            cs = cur.strip()
            if (not cs or cs.startswith("```") or cs.startswith(">")
                    or re.match(r"^\s*[-*+]\s+", cur) or re.match(r"^\s*\d+\.\s+", cur)
                    or _HEADING_RE.match(cur)
                    or ("|" in cur and i + 1 < n and _TABLE_SEP_RE.match(lines[i + 1]))):
                break
            body.append(cs)
            i += 1
        blocks.append(Block(kind="para", lines=body))
    return blocks


def parse_markdown_report(md: str) -> ReportModel:
    """Parse a reporting / engagement-docs `report.md` into a structured ReportModel.

    The markdown is the source of truth: we carry its sections, prose, lists, tables and code through
    verbatim (only re-flowed), detecting the title + metadata line for the cover and tagging finding
    headings ("[High] ... (RS-YYYY-NNN)") for badge styling. No content is re-derived or re-ordered."""
    lines = md.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    model = ReportModel()
    used_anchors: set = set()

    # locate the document title (first `# `) and the body start.
    idx = 0
    n = len(lines)
    while idx < n:
        m = _HEADING_RE.match(lines[idx])
        if m and len(m.group(1)) == 1:
            model.title = m.group(2).strip()
            idx += 1
            break
        idx += 1
    else:
        idx = 0  # no H1 -> treat the whole doc as body

    # preamble: lines up to the first `## ` heading. Parse a metadata line out of it.
    pre_lines = []
    while idx < n:
        m = _HEADING_RE.match(lines[idx])
        if m and len(m.group(1)) >= 2:
            break
        pre_lines.append(lines[idx])
        idx += 1
    # metadata: the first preamble line carrying `**Key:** value` pairs (split on the middot or pipe).
    body_pre = []
    for ln in pre_lines:
        if "**" in ln and _META_PAIR_RE.search(ln):
            for chunk in re.split(r"\s*[·|]\s*", ln.strip()):
                mm = _META_PAIR_RE.search(chunk)
                if mm:
                    model.meta[mm.group(1).strip()] = mm.group(2).strip()
        else:
            body_pre.append(ln)
    model.preamble = _parse_blocks(body_pre)

    # sections: each `##`+ heading opens a section; its body runs until the next heading.
    cur = None
    buf = []
    while idx < n:
        m = _HEADING_RE.match(lines[idx])
        if m and len(m.group(1)) >= 2:
            if cur is not None:
                cur.blocks = _parse_blocks(buf)
                model.sections.append(cur)
            title = m.group(2).strip()
            sec = Section(level=len(m.group(1)), title=title, anchor=_slugify(title, used_anchors))
            fm = _FINDING_TITLE_RE.match(title)
            if fm:
                sec.severity = fm.group(1).lower()
                sec.title = fm.group(2).strip()
                sec.finding_id = (fm.group(3) or "").strip()
            cur = sec
            buf = []
        else:
            buf.append(lines[idx])
        idx += 1
    if cur is not None:
        cur.blocks = _parse_blocks(buf)
        model.sections.append(cur)

    number_sections(model)
    return model


def number_sections(model: ReportModel) -> None:
    """Assign hierarchical numbers (1, 1.1, 1.1.1 ...) to sections, in document order. H2 is the top tier."""
    counters: dict = {}
    for sec in model.sections:
        depth = sec.level  # 2,3,4...
        counters[depth] = counters.get(depth, 0) + 1
        for deeper in [d for d in counters if d > depth]:
            counters[deeper] = 0
        parts = [str(counters[d]) for d in range(2, depth + 1) if counters.get(d)]
        sec.number = ".".join(parts)


def build_toc(model: ReportModel, max_depth: int = 2) -> list:
    """Build the table of contents from the numbered sections, down to `max_depth` (2 => H2 only)."""
    return [TocEntry(number=s.number, title=s.title, anchor=s.anchor, level=s.level)
            for s in model.sections if s.level <= max_depth]


# --------------------------------------------------------------------------------------------------
# HTML renderer  (pure stdlib -- always available; the print-to-PDF deliverable + the PDF fallback)
# --------------------------------------------------------------------------------------------------
def _html_block(block: Block) -> str:
    if block.kind == "para":
        return "<p>" + "<br>".join(inline_to_html(l) for l in block.lines) + "</p>"
    if block.kind == "bullet":
        return "<ul>" + "".join(f"<li>{inline_to_html(l)}</li>" for l in block.lines) + "</ul>"
    if block.kind == "ordered":
        return "<ol>" + "".join(f"<li>{inline_to_html(l)}</li>" for l in block.lines) + "</ol>"
    if block.kind == "blockquote":
        return "<blockquote>" + "<br>".join(inline_to_html(l) for l in block.lines) + "</blockquote>"
    if block.kind == "code":
        return "<pre><code>" + _html.escape("\n".join(block.lines)) + "</code></pre>"
    if block.kind == "table" and block.rows:
        head = block.rows[0]
        body = block.rows[1:]
        th = "".join(f"<th>{inline_to_html(c)}</th>" for c in head)
        trs = []
        for row in body:
            tds = "".join(f"<td>{inline_to_html(c)}</td>" for c in row)
            trs.append(f"<tr>{tds}</tr>")
        return f"<table><thead><tr>{th}</tr></thead><tbody>{''.join(trs)}</tbody></table>"
    return ""


def render_html(model: ReportModel, brand: BrandConfig | None = None, now: str | None = None) -> str:
    """A self-contained, branded, paginated HTML document (cover + letterhead + ToC + body).
    Print-ready: @page margins, running page numbers (print engines) and page breaks per section."""
    brand = brand or BrandConfig()
    now = now or _utc_now()
    toc = build_toc(model, brand.toc_max_depth)

    meta_rows = "".join(
        f"<tr><th>{_html.escape(k)}</th><td>{inline_to_html(v)}</td></tr>" for k, v in model.meta.items())
    toc_items = "".join(
        f'<li class="toc-l{e.level}"><a href="#{e.anchor}">'
        f'<span class="toc-num">{_html.escape(e.number)}</span>'
        f'<span class="toc-title">{_html.escape(e.title)}</span>'
        f'<span class="toc-dots"></span></a></li>'
        for e in toc)

    body_parts = []
    for blk in model.preamble:
        body_parts.append(_html_block(blk))
    for sec in model.sections:
        tag = f"h{min(sec.level, 6)}"
        brk = " section-break" if (brand.section_page_breaks and sec.level == 2) else ""
        badge = ""
        if sec.severity:
            color = SEVERITY_COLOR.get(sec.severity, brand.primary_color)
            fid = f' <span class="finding-id">{_html.escape(sec.finding_id)}</span>' if sec.finding_id else ""
            badge = (f'<span class="sev-badge" style="background:{color}">'
                     f'{_html.escape(sec.severity.upper())}</span>')
            heading = f'{badge}<span class="finding-title">{_html.escape(sec.title)}</span>{fid}'
        else:
            num = f'<span class="sec-num">{_html.escape(sec.number)}</span> ' if sec.number else ""
            heading = f'{num}{_html.escape(sec.title)}'
        inner = "".join(_html_block(b) for b in sec.blocks)
        body_parts.append(
            f'<section class="lvl{sec.level}{brk}" id="{sec.anchor}">'
            f'<{tag}>{heading}</{tag}>{inner}</section>')

    css = _HTML_CSS.format(primary=brand.primary_color, accent=brand.accent_color)
    return _HTML_SHELL.format(
        css=css,
        title=_html.escape(model.title),
        firm=_html.escape(brand.firm_name),
        tagline=_html.escape(brand.firm_tagline),
        logo=_html.escape(brand.logo_text),
        letterhead=_html.escape(brand.letterhead),
        classification=_html.escape(brand.confidentiality),
        cover_note=_html.escape(brand.cover_note),
        footer_note=_html.escape(brand.footer_note),
        generated=_html.escape(now),
        meta_rows=meta_rows,
        toc_items=toc_items,
        body="".join(body_parts),
    )


_HTML_CSS = """
:root {{ --primary: {primary}; --accent: {accent}; --ink: #1a1a1a; --muted: #5a5a5a;
         --line: #d7d7d7; --bg: #ffffff; --soft: #f5f6f8; }}
* {{ box-sizing: border-box; }}
html, body {{ margin: 0; padding: 0; background: var(--bg); color: var(--ink);
    font-family: "Segoe UI", Helvetica, Arial, sans-serif; font-size: 11pt; line-height: 1.5; }}
.page {{ max-width: 820px; margin: 0 auto; padding: 24px 32px 80px; }}
a {{ color: var(--primary); }}
h1, h2, h3, h4 {{ color: var(--primary); line-height: 1.25; }}
h2 {{ border-bottom: 2px solid var(--primary); padding-bottom: 4px; margin-top: 1.6em; }}
h3 {{ margin-top: 1.3em; }}
.sec-num {{ color: var(--muted); font-weight: 600; margin-right: 6px; }}
code {{ font-family: "Consolas", "Courier New", monospace; background: var(--soft);
    padding: 1px 4px; border-radius: 3px; font-size: 0.92em; }}
pre {{ background: var(--soft); border: 1px solid var(--line); border-radius: 4px;
    padding: 10px 12px; overflow-x: auto; }}
pre code {{ background: none; padding: 0; }}
table {{ border-collapse: collapse; width: 100%; margin: 10px 0; font-size: 0.95em; }}
th, td {{ border: 1px solid var(--line); padding: 6px 9px; text-align: left; vertical-align: top; }}
thead th {{ background: var(--primary); color: #fff; }}
blockquote {{ margin: 10px 0; padding: 8px 14px; border-left: 4px solid var(--accent);
    background: var(--soft); color: var(--muted); }}
.sev-badge {{ display: inline-block; color: #fff; font-weight: 700; font-size: 0.72em;
    letter-spacing: .04em; padding: 2px 8px; border-radius: 3px; margin-right: 8px;
    vertical-align: middle; }}
.finding-id {{ color: var(--muted); font-weight: 600; font-size: 0.8em; }}
/* cover */
.cover {{ min-height: 86vh; display: flex; flex-direction: column; }}
.cover .letterhead {{ display: flex; justify-content: space-between; align-items: center;
    border-bottom: 3px solid var(--primary); padding-bottom: 14px; }}
.cover .logo {{ border: 1px dashed var(--muted); color: var(--muted); padding: 14px 20px;
    font-weight: 700; letter-spacing: .08em; border-radius: 4px; }}
.cover .firm {{ text-align: right; }}
.cover .firm .name {{ font-size: 1.3em; font-weight: 800; color: var(--primary); }}
.cover .firm .tag {{ color: var(--muted); font-size: 0.9em; }}
.cover .title-wrap {{ margin: auto 0; }}
.cover h1 {{ font-size: 2.3em; margin: 0 0 6px; }}
.cover .classification {{ display: inline-block; background: var(--accent); color: #fff;
    font-weight: 700; letter-spacing: .1em; padding: 4px 12px; border-radius: 3px; }}
.cover .meta {{ margin-top: 22px; border: 1px solid var(--line); border-radius: 6px; max-width: 460px; }}
.cover .meta th {{ background: var(--soft); color: var(--primary); width: 38%; }}
.cover .cover-note {{ color: var(--muted); font-size: 0.86em; margin-top: 18px; max-width: 560px; }}
.cover .letterhead-line {{ color: var(--muted); font-size: 0.82em; margin-top: 6px; }}
/* toc */
.toc h2 {{ border-bottom: 2px solid var(--primary); }}
.toc ul {{ list-style: none; padding: 0; margin: 0; }}
.toc li a {{ display: flex; align-items: baseline; text-decoration: none; color: var(--ink);
    padding: 3px 0; }}
.toc .toc-num {{ color: var(--muted); font-weight: 600; min-width: 2.6em; }}
.toc .toc-l3 a {{ padding-left: 1.6em; font-size: 0.95em; }}
.toc .toc-dots {{ flex: 1; border-bottom: 1px dotted var(--line); margin: 0 6px; transform: translateY(-3px); }}
.toc li a::after {{ content: target-counter(attr(href url), page); color: var(--muted); }}
.page-footer {{ position: fixed; bottom: 6mm; left: 0; right: 0; text-align: center;
    color: var(--muted); font-size: 0.72em; }}
@media print {{
    .page {{ max-width: none; margin: 0; padding: 0; }}
    .section-break {{ break-before: page; page-break-before: always; }}
    .cover, .toc {{ break-after: page; page-break-after: always; }}
    a {{ color: var(--ink); text-decoration: none; }}
}}
@page {{ size: A4; margin: 20mm 16mm 18mm; }}
@page {{ @bottom-center {{ content: "Page " counter(page) " of " counter(pages); }} }}
"""

_HTML_SHELL = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>{css}</style>
</head>
<body>
<div class="page">
  <div class="page-footer">{firm} &middot; {classification} &middot; {footer_note}</div>
  <!-- COVER -->
  <div class="cover">
    <div class="letterhead">
      <div class="logo">{logo}</div>
      <div class="firm">
        <div class="name">{firm}</div>
        <div class="tag">{tagline}</div>
      </div>
    </div>
    <div class="letterhead-line">{letterhead}</div>
    <div class="title-wrap">
      <div class="classification">{classification}</div>
      <h1>{title}</h1>
      <table class="meta"><tbody>{meta_rows}</tbody></table>
      <p class="cover-note">{cover_note}</p>
      <p class="cover-note">Generated: {generated}</p>
    </div>
  </div>
  <!-- TABLE OF CONTENTS -->
  <div class="toc">
    <h2>Table of Contents</h2>
    <ul>{toc_items}</ul>
  </div>
  <!-- BODY -->
  {body}
</div>
</body>
</html>
"""


# --------------------------------------------------------------------------------------------------
# LETTER renderer  (pure stdlib -- the attestation/letter layout: letterhead + date + addressee + body +
# signature block; NO cover page, NO table of contents, NO section numbering. A formal letter looks
# different from a findings report.)
# --------------------------------------------------------------------------------------------------
_DATE_ONLY_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})")


def _date_only(now: str) -> str:
    """'2026-01-01T00:00:00Z' -> '2026-01-01' (a calendar date for a letter); pass through anything else."""
    m = _DATE_ONLY_RE.match(now or "")
    return m.group(1) if m else (now or "")


def _letter_body_html(model: ReportModel) -> str:
    """The letter body: the preamble blocks plus any sections rendered flat (plain heading + blocks), no
    numbering and no finding badges -- a letter is prose, not a risk-ordered findings list."""
    parts = [_html_block(b) for b in model.preamble]
    for sec in model.sections:
        tag = f"h{min(max(sec.level, 2), 6)}"
        parts.append(f'<{tag} class="letter-h">{_html.escape(sec.title)}</{tag}>')
        parts.extend(_html_block(b) for b in sec.blocks)
    return "".join(parts)


def render_letter_html(model: ReportModel, brand: BrandConfig | None = None, now: str | None = None,
                       spec: "DocSpec | None" = None) -> str:
    """A self-contained, branded letter document (letterhead + date + addressee + body + signature block).
    Print-ready; no cover/ToC/section numbering. All content is escaped (XSS-safe), like the report path."""
    brand = brand or BrandConfig()
    now = now or _utc_now()
    spec = spec or DOC_SPECS["attestation"]
    css = _LETTER_CSS.format(primary=brand.primary_color, accent=brand.accent_color)
    return _LETTER_SHELL.format(
        css=css,
        title=_html.escape(model.title or spec.title),
        firm=_html.escape(brand.firm_name),
        tagline=_html.escape(brand.firm_tagline),
        logo=_html.escape(brand.logo_text),
        letterhead=_html.escape(brand.letterhead),
        classification=_html.escape(brand.confidentiality),
        footer_note=_html.escape(brand.footer_note),
        date=_html.escape(_date_only(now)),
        addressee=_html.escape(brand.letter_addressee),
        signatory=_html.escape(brand.letter_signatory),
        body=_letter_body_html(model),
    )


_LETTER_CSS = """
:root {{ --primary: {primary}; --accent: {accent}; --ink: #1a1a1a; --muted: #5a5a5a;
         --line: #d7d7d7; --bg: #ffffff; --soft: #f5f6f8; }}
* {{ box-sizing: border-box; }}
html, body {{ margin: 0; padding: 0; background: var(--bg); color: var(--ink);
    font-family: "Segoe UI", Helvetica, Arial, sans-serif; font-size: 11pt; line-height: 1.6; }}
.page {{ max-width: 760px; margin: 0 auto; padding: 28px 40px 90px; }}
a {{ color: var(--primary); }}
p {{ margin: 10px 0; }}
code {{ font-family: "Consolas", "Courier New", monospace; background: var(--soft);
    padding: 1px 4px; border-radius: 3px; font-size: 0.92em; }}
table {{ border-collapse: collapse; width: 100%; margin: 10px 0; font-size: 0.95em; }}
th, td {{ border: 1px solid var(--line); padding: 6px 9px; text-align: left; vertical-align: top; }}
thead th {{ background: var(--primary); color: #fff; }}
blockquote {{ margin: 10px 0; padding: 8px 14px; border-left: 4px solid var(--accent);
    background: var(--soft); color: var(--muted); }}
.letterhead {{ display: flex; justify-content: space-between; align-items: flex-start;
    border-bottom: 3px solid var(--primary); padding-bottom: 12px; }}
.letterhead .logo {{ border: 1px dashed var(--muted); color: var(--muted); padding: 10px 16px;
    font-weight: 700; letter-spacing: .08em; border-radius: 4px; }}
.letterhead .firm {{ text-align: right; }}
.letterhead .firm .name {{ font-size: 1.2em; font-weight: 800; color: var(--primary); }}
.letterhead .firm .tag {{ color: var(--muted); font-size: 0.9em; }}
.letterhead-line {{ color: var(--muted); font-size: 0.82em; margin-top: 6px; }}
.letter-date {{ text-align: right; color: var(--muted); margin-top: 18px; }}
.addressee {{ margin: 14px 0 6px; white-space: pre-line; }}
.classification {{ display: inline-block; background: var(--accent); color: #fff; font-weight: 700;
    letter-spacing: .08em; padding: 2px 10px; border-radius: 3px; font-size: 0.76em; margin-top: 8px; }}
.letter-title {{ color: var(--primary); font-size: 1.5em; margin: 14px 0 6px; }}
.letter-h {{ color: var(--primary); }}
.letter-body {{ margin-top: 6px; }}
.signature {{ margin-top: 46px; }}
.signature .sig-line {{ width: 280px; border-bottom: 1px solid var(--ink); height: 30px; }}
.signature .sig-name {{ margin-top: 4px; font-weight: 600; }}
.page-footer {{ position: fixed; bottom: 6mm; left: 0; right: 0; text-align: center;
    color: var(--muted); font-size: 0.72em; }}
@media print {{
    .page {{ max-width: none; margin: 0; padding: 0; }}
    a {{ color: var(--ink); text-decoration: none; }}
}}
@page {{ size: A4; margin: 20mm 18mm 20mm; }}
@page {{ @bottom-center {{ content: "Page " counter(page) " of " counter(pages); }} }}
"""

_LETTER_SHELL = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>{css}</style>
</head>
<body>
<div class="page">
  <div class="page-footer">{firm} &middot; {classification} &middot; {footer_note}</div>
  <div class="letterhead">
    <div class="logo">{logo}</div>
    <div class="firm">
      <div class="name">{firm}</div>
      <div class="tag">{tagline}</div>
    </div>
  </div>
  <div class="letterhead-line">{letterhead}</div>
  <div class="letter-date">{date}</div>
  <div class="addressee">{addressee}</div>
  <div><span class="classification">{classification}</span></div>
  <h1 class="letter-title">{title}</h1>
  <div class="letter-body">{body}</div>
  <div class="signature">
    <div class="sig-line"></div>
    <div class="sig-name">{signatory}</div>
  </div>
</div>
</body>
</html>
"""


# --------------------------------------------------------------------------------------------------
# DOCX renderer  (pure stdlib -- a minimal, valid WordprocessingML .docx via zipfile)
# --------------------------------------------------------------------------------------------------
_W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
_R = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"


def _wt(text: str) -> str:
    """A <w:r><w:t> run with space preserved (text XML-escaped)."""
    return f'<w:r><w:t xml:space="preserve">{_xml_escape(text)}</w:t></w:r>'


def _run(text: str, bold: bool = False, mono: bool = False, color: str | None = None) -> str:
    rpr = []
    if bold:
        rpr.append("<w:b/>")
    if mono:
        rpr.append('<w:rFonts w:ascii="Consolas" w:hAnsi="Consolas"/>')
    if color:
        rpr.append(f'<w:color w:val="{color.lstrip("#")}"/>')
    rpr_xml = f"<w:rPr>{''.join(rpr)}</w:rPr>" if rpr else ""
    return f'<w:r>{rpr_xml}<w:t xml:space="preserve">{_xml_escape(text)}</w:t></w:r>'


def _inline_runs_docx(text: str) -> str:
    """Render inline markdown of one line to WordprocessingML runs (bold / code / link-as-text)."""
    out = []
    for kind, payload, href in parse_inline(text):
        if kind == "bold":
            out.append(_run(payload, bold=True))
        elif kind == "code":
            out.append(_run(payload, mono=True))
        elif kind == "link":
            out.append(_run(f"{payload} ({href})"))
        else:
            out.append(_run(payload))
    return "".join(out) or _wt("")


def _para(runs_xml: str, style: str | None = None, jc: str | None = None,
          page_break_before: bool = False) -> str:
    ppr = []
    if style:
        ppr.append(f'<w:pStyle w:val="{style}"/>')
    if page_break_before:
        ppr.append("<w:pageBreakBefore/>")
    if jc:
        ppr.append(f'<w:jc w:val="{jc}"/>')
    ppr_xml = f"<w:pPr>{''.join(ppr)}</w:pPr>" if ppr else ""
    return f"<w:p>{ppr_xml}{runs_xml}</w:p>"


def _text_para(text: str, style: str | None = None, jc: str | None = None,
               page_break_before: bool = False) -> str:
    return _para(_run(text), style=style, jc=jc, page_break_before=page_break_before)


def _docx_table(rows: list) -> str:
    if not rows:
        return ""
    cols = max(len(r) for r in rows)
    grid = "".join('<w:gridCol w:w="2400"/>' for _ in range(cols))
    borders = ("<w:tblBorders>"
               + "".join(f'<w:{e} w:val="single" w:sz="4" w:space="0" w:color="BFBFBF"/>'
                         for e in ("top", "left", "bottom", "right", "insideH", "insideV"))
               + "</w:tblBorders>")
    tbl_pr = f'<w:tblPr><w:tblW w:w="0" w:type="auto"/>{borders}</w:tblPr>'
    out = [f"<w:tbl>{tbl_pr}<w:tblGrid>{grid}</w:tblGrid>"]
    for ri, row in enumerate(rows):
        cells = list(row) + [""] * (cols - len(row))
        tcs = []
        for cell in cells:
            shade = '<w:shd w:val="clear" w:color="auto" w:fill="1F2A44"/>' if ri == 0 else ""
            runs = (_run(cell, bold=True, color="FFFFFF") if ri == 0 else _inline_runs_docx(cell))
            tcs.append(f"<w:tc><w:tcPr><w:tcW w:w=\"0\" w:type=\"auto\"/>{shade}</w:tcPr>"
                       f"<w:p>{runs}</w:p></w:tc>")
        out.append(f"<w:tr>{''.join(tcs)}</w:tr>")
    out.append("</w:tbl>")
    # a trailing empty paragraph keeps Word happy after a table
    out.append("<w:p/>")
    return "".join(out)


def _block_to_docx(block: Block) -> str:
    if block.kind == "para":
        return "".join(_para(_inline_runs_docx(l)) for l in block.lines)
    if block.kind in ("bullet", "ordered"):
        style = "ListBullet" if block.kind == "bullet" else "ListNumber"
        return "".join(_para(_inline_runs_docx(l), style=style) for l in block.lines)
    if block.kind == "blockquote":
        return "".join(_para(_inline_runs_docx(l), style="Quote") for l in block.lines)
    if block.kind == "code":
        return "".join(_para(_run(l, mono=True), style="CodeBlock") for l in (block.lines or [""]))
    if block.kind == "table":
        return _docx_table(block.rows)
    return ""


def build_docx_document_xml(model: ReportModel, brand: BrandConfig, now: str) -> str:
    toc = build_toc(model, brand.toc_max_depth)
    parts = []
    # --- cover ---
    parts.append(_text_para(brand.logo_text, jc="center"))
    parts.append(_text_para(brand.firm_name, style="Title", jc="center"))
    parts.append(_text_para(brand.firm_tagline, jc="center"))
    parts.append(_text_para(brand.letterhead, jc="center"))
    parts.append(_para(_run(brand.confidentiality, bold=True, color=brand.accent_color), jc="center"))
    parts.append(_text_para(model.title, style="Title", jc="center"))
    meta_rows = [["Field", "Value"]] + [[k, v] for k, v in model.meta.items()]
    if len(meta_rows) > 1:
        parts.append(_docx_table(meta_rows))
    parts.append(_text_para(brand.cover_note))
    parts.append(_text_para(f"Generated: {now}"))
    # --- table of contents (static; section-numbered) ---
    parts.append(_text_para("Table of Contents", style="Heading1", page_break_before=True))
    for e in toc:
        indent = "    " * (e.level - 2)
        parts.append(_text_para(f"{indent}{e.number}  {e.title}"))
    # --- body ---
    for blk in model.preamble:
        parts.append(_block_to_docx(blk))
    for sec in model.sections:
        style = f"Heading{min(sec.level - 1, 3)}" if sec.level >= 2 else "Heading1"
        pbb = brand.section_page_breaks and sec.level == 2
        if sec.severity:
            runs = (_run(f"[{sec.severity.upper()}] ", bold=True, color=SEVERITY_COLOR.get(sec.severity))
                    + _run(sec.title, bold=True)
                    + (_run(f"  {sec.finding_id}") if sec.finding_id else ""))
            parts.append(_para(runs, style=style, page_break_before=pbb))
        else:
            label = f"{sec.number}  {sec.title}" if sec.number else sec.title
            parts.append(_text_para(label, style=style, page_break_before=pbb))
        for blk in sec.blocks:
            parts.append(_block_to_docx(blk))
    return _docx_document(parts)


# --- section properties: footer reference (page numbers) + A4 page -- shared by every doc type ---
_DOCX_SECTPR = (
    '<w:sectPr>'
    '<w:footerReference w:type="default" r:id="rId2"/>'
    '<w:pgSz w:w="11906" w:h="16838"/>'
    '<w:pgMar w:top="1134" w:right="1134" w:bottom="1134" w:left="1134" '
    'w:header="708" w:footer="708" w:gutter="0"/>'
    '</w:sectPr>')


def _docx_document(parts: list) -> str:
    """Wrap a list of body paragraph/table XML fragments into a complete, well-formed document.xml."""
    body = "".join(parts) + _DOCX_SECTPR
    return (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<w:document xmlns:w="{_W}" xmlns:r="{_R}"><w:body>{body}</w:body></w:document>')


def build_letter_docx_document_xml(model: ReportModel, brand: BrandConfig, now: str,
                                   spec: "DocSpec | None" = None) -> str:
    """The attestation/letter layout as WordprocessingML: letterhead + date + addressee + body (preamble +
    any flat sections) + a signature block. No cover, no ToC, no section numbering."""
    spec = spec or DOC_SPECS["attestation"]
    parts = []
    # --- letterhead ---
    parts.append(_para(_run(brand.firm_name, bold=True, color=brand.primary_color)))
    parts.append(_text_para(brand.firm_tagline))
    parts.append(_text_para(brand.logo_text))
    parts.append(_text_para(brand.letterhead))
    # --- date (right) + addressee + classification + title ---
    parts.append(_text_para(_date_only(now), jc="right"))
    parts.append(_text_para(brand.letter_addressee))
    parts.append(_para(_run(brand.confidentiality, bold=True, color=brand.accent_color)))
    parts.append(_text_para(model.title or spec.title, style="Title"))
    # --- body (preamble + flat sections) ---
    for blk in model.preamble:
        parts.append(_block_to_docx(blk))
    for sec in model.sections:
        parts.append(_text_para(sec.title, style="Heading2"))
        for blk in sec.blocks:
            parts.append(_block_to_docx(blk))
    # --- signature block ---
    parts.append(_text_para(""))
    parts.append(_text_para("_______________________________"))
    parts.append(_text_para(brand.letter_signatory))
    return _docx_document(parts)


_DOCX_STYLES = f'''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:styles xmlns:w="{_W}">
  <w:docDefaults><w:rPrDefault><w:rPr>
    <w:rFonts w:ascii="Calibri" w:hAnsi="Calibri"/><w:sz w:val="22"/>
  </w:rPr></w:rPrDefault></w:docDefaults>
  <w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/></w:style>
  <w:style w:type="paragraph" w:styleId="Title"><w:name w:val="Title"/><w:basedOn w:val="Normal"/>
    <w:pPr><w:spacing w:before="240" w:after="120"/></w:pPr>
    <w:rPr><w:b/><w:color w:val="1F2A44"/><w:sz w:val="52"/></w:rPr></w:style>
  <w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/><w:basedOn w:val="Normal"/>
    <w:pPr><w:keepNext/><w:spacing w:before="240" w:after="80"/><w:outlineLvl w:val="0"/></w:pPr>
    <w:rPr><w:b/><w:color w:val="1F2A44"/><w:sz w:val="32"/></w:rPr></w:style>
  <w:style w:type="paragraph" w:styleId="Heading2"><w:name w:val="heading 2"/><w:basedOn w:val="Normal"/>
    <w:pPr><w:keepNext/><w:spacing w:before="200" w:after="60"/><w:outlineLvl w:val="1"/></w:pPr>
    <w:rPr><w:b/><w:color w:val="1F2A44"/><w:sz w:val="26"/></w:rPr></w:style>
  <w:style w:type="paragraph" w:styleId="Heading3"><w:name w:val="heading 3"/><w:basedOn w:val="Normal"/>
    <w:pPr><w:keepNext/><w:spacing w:before="160" w:after="40"/><w:outlineLvl w:val="2"/></w:pPr>
    <w:rPr><w:b/><w:color w:val="355A8B"/><w:sz w:val="24"/></w:rPr></w:style>
  <w:style w:type="paragraph" w:styleId="Quote"><w:name w:val="Quote"/><w:basedOn w:val="Normal"/>
    <w:pPr><w:ind w:left="454"/></w:pPr><w:rPr><w:i/><w:color w:val="5A5A5A"/></w:rPr></w:style>
  <w:style w:type="paragraph" w:styleId="CodeBlock"><w:name w:val="Code Block"/><w:basedOn w:val="Normal"/>
    <w:pPr><w:shd w:val="clear" w:color="auto" w:fill="F5F6F8"/></w:pPr>
    <w:rPr><w:rFonts w:ascii="Consolas" w:hAnsi="Consolas"/><w:sz w:val="20"/></w:rPr></w:style>
  <w:style w:type="paragraph" w:styleId="ListBullet"><w:name w:val="List Bullet"/><w:basedOn w:val="Normal"/>
    <w:pPr><w:ind w:left="454" w:hanging="227"/></w:pPr></w:style>
  <w:style w:type="paragraph" w:styleId="ListNumber"><w:name w:val="List Number"/><w:basedOn w:val="Normal"/>
    <w:pPr><w:ind w:left="454" w:hanging="227"/></w:pPr></w:style>
</w:styles>'''

_DOCX_FOOTER = f'''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:ftr xmlns:w="{_W}">
  <w:p><w:pPr><w:jc w:val="center"/></w:pPr>
    <w:r><w:rPr><w:color w:val="5A5A5A"/><w:sz w:val="16"/></w:rPr><w:t xml:space="preserve">Page </w:t></w:r>
    <w:r><w:rPr><w:sz w:val="16"/></w:rPr><w:fldChar w:fldCharType="begin"/></w:r>
    <w:r><w:rPr><w:sz w:val="16"/></w:rPr><w:instrText xml:space="preserve"> PAGE </w:instrText></w:r>
    <w:r><w:rPr><w:sz w:val="16"/></w:rPr><w:fldChar w:fldCharType="end"/></w:r>
  </w:p>
</w:ftr>'''

_DOCX_CONTENT_TYPES = '''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
  <Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>
  <Override PartName="/word/footer1.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.footer+xml"/>
</Types>'''

_DOCX_ROOT_RELS = '''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>'''

_DOCX_DOC_RELS = '''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/footer" Target="footer1.xml"/>
</Relationships>'''


def _docx_package(document_xml: str) -> bytes:
    """Zip the fixed WordprocessingML parts around one document.xml body (shared by every doc type)."""
    buf = BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", _DOCX_CONTENT_TYPES)
        z.writestr("_rels/.rels", _DOCX_ROOT_RELS)
        z.writestr("word/document.xml", document_xml)
        z.writestr("word/_rels/document.xml.rels", _DOCX_DOC_RELS)
        z.writestr("word/styles.xml", _DOCX_STYLES)
        z.writestr("word/footer1.xml", _DOCX_FOOTER)
    return buf.getvalue()


def render_docx_bytes(model: ReportModel, brand: BrandConfig | None = None, now: str | None = None) -> bytes:
    """Build a minimal, valid WordprocessingML .docx (zip of XML parts) entirely with the stdlib."""
    brand = brand or BrandConfig()
    now = now or _utc_now()
    return _docx_package(build_docx_document_xml(model, brand, now))


def render_letter_docx_bytes(model: ReportModel, brand: BrandConfig | None = None, now: str | None = None,
                             spec: "DocSpec | None" = None) -> bytes:
    """Build the attestation/letter .docx (pure stdlib) -- same package, the letter document body."""
    brand = brand or BrandConfig()
    now = now or _utc_now()
    return _docx_package(build_letter_docx_document_xml(model, brand, now, spec))


# --------------------------------------------------------------------------------------------------
# PDF renderer  (OPTIONAL reportlab -- imported lazily; degrades to the HTML deliverable when absent)
# --------------------------------------------------------------------------------------------------
def reportlab_available() -> bool:
    """True when reportlab can be imported. Isolated so a test can monkeypatch it to force the
    graceful-degradation branch regardless of the local environment."""
    import importlib.util
    return importlib.util.find_spec("reportlab") is not None


def render_doc_html(model: ReportModel, brand: BrandConfig | None = None, now: str | None = None,
                    spec: "DocSpec | None" = None) -> str:
    """Dispatch HTML rendering by the doc-type's layout (report layout vs letter layout)."""
    spec = spec or DOC_SPECS["report"]
    if spec.layout == "letter":
        return render_letter_html(model, brand, now=now, spec=spec)
    return render_html(model, brand, now=now)


def render_doc_docx_bytes(model: ReportModel, brand: BrandConfig | None = None, now: str | None = None,
                          spec: "DocSpec | None" = None) -> bytes:
    """Dispatch DOCX rendering by the doc-type's layout (report layout vs letter layout)."""
    spec = spec or DOC_SPECS["report"]
    if spec.layout == "letter":
        return render_letter_docx_bytes(model, brand, now=now, spec=spec)
    return render_docx_bytes(model, brand, now=now)


def render_pdf(model: ReportModel, out_path, brand: BrandConfig | None = None,
               now: str | None = None, spec: "DocSpec | None" = None) -> RenderResult:
    """Render a native PDF with reportlab when it is installed; otherwise DEGRADE GRACEFULLY -- write the
    print-ready HTML next to it and return a result that explains how to get a native PDF. Never raises
    merely because the optional library is absent (so CI, which has no reportlab, stays green). The doc
    layout (report vs letter) is honoured in both the native path and the HTML fallback."""
    brand = brand or BrandConfig()
    now = now or _utc_now()
    spec = spec or DOC_SPECS["report"]
    out_path = Path(out_path)
    if not reportlab_available():
        fallback = out_path.with_suffix(".html")
        atomic_write(fallback, render_doc_html(model, brand, now=now, spec=spec))
        msg = ("reportlab is not installed -- native PDF skipped. Install it for a native PDF: "
               "`pip install reportlab`. Wrote a print-ready HTML instead "
               f"(open it and Print -> Save as PDF): {fallback}")
        return RenderResult(backend="pdf", path=str(fallback), rendered=False, degraded=True,
                            message=msg, fallback=str(fallback))
    if spec.layout == "letter":  # pragma: no cover - only when reportlab present
        _render_letter_pdf_reportlab(model, out_path, brand, now, spec)
    else:  # pragma: no cover - only when reportlab present
        _render_pdf_reportlab(model, out_path, brand, now)
    return RenderResult(backend="pdf", path=str(out_path), rendered=True,
                        message=f"wrote native PDF: {out_path}")


def _render_pdf_reportlab(model: ReportModel, out_path, brand: BrandConfig, now: str) -> None:  # pragma: no cover
    """Native PDF via reportlab Platypus (only reached when reportlab is importable -- not in CI)."""
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.lib import colors
    from reportlab.platypus import (SimpleDocTemplate, Paragraph, Spacer, PageBreak, Table,
                                    TableStyle, Preformatted)

    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    primary = colors.HexColor(brand.primary_color)
    accent = colors.HexColor(brand.accent_color)
    ss = getSampleStyleSheet()
    body = ParagraphStyle("Body", parent=ss["BodyText"], fontSize=9.5, leading=13)
    h1 = ParagraphStyle("H1", parent=ss["Heading1"], textColor=primary)
    h2 = ParagraphStyle("H2", parent=ss["Heading2"], textColor=primary)
    h3 = ParagraphStyle("H3", parent=ss["Heading3"], textColor=primary)
    titlest = ParagraphStyle("TitleBig", parent=ss["Title"], textColor=primary, fontSize=26, leading=30)
    code = ParagraphStyle("Code", parent=ss["Code"], fontSize=8, leading=10,
                          backColor=colors.HexColor("#f5f6f8"))

    def esc(t):
        return (t.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))

    def inline(t):
        out = []
        for kind, payload, href in parse_inline(t):
            if kind == "bold":
                out.append(f"<b>{esc(payload)}</b>")
            elif kind == "code":
                out.append(f'<font face="Courier">{esc(payload)}</font>')
            elif kind == "link":
                out.append(f'<link href="{esc(href)}">{esc(payload)}</link>')
            else:
                out.append(esc(payload))
        return "".join(out)

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(colors.HexColor("#5a5a5a"))
        canvas.drawCentredString(A4[0] / 2.0, 10 * mm,
                                 f"{brand.firm_name}  ·  {brand.confidentiality}  ·  Page {doc.page}")
        canvas.restoreState()

    flow = []
    flow.append(Paragraph(esc(brand.logo_text), body))
    flow.append(Paragraph(esc(brand.firm_name), titlest))
    flow.append(Paragraph(esc(brand.firm_tagline), body))
    flow.append(Paragraph(esc(brand.letterhead), body))
    flow.append(Spacer(1, 10 * mm))
    flow.append(Paragraph(f'<b><font color="{brand.accent_color}">{esc(brand.confidentiality)}</font></b>', body))
    flow.append(Paragraph(esc(model.title), titlest))
    if model.meta:
        data = [[Paragraph(f"<b>{esc(k)}</b>", body), Paragraph(inline(v), body)] for k, v in model.meta.items()]
        t = Table(data, colWidths=[55 * mm, 110 * mm])
        t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#d7d7d7")),
                               ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        flow.append(Spacer(1, 6 * mm))
        flow.append(t)
    flow.append(Paragraph(esc(brand.cover_note), body))
    flow.append(PageBreak())
    # toc
    flow.append(Paragraph("Table of Contents", h1))
    for e in build_toc(model, brand.toc_max_depth):
        flow.append(Paragraph(f"{esc(e.number)}&nbsp;&nbsp;{esc(e.title)}", body))
    flow.append(PageBreak())

    def render_block(blk):
        if blk.kind == "para":
            for l in blk.lines:
                flow.append(Paragraph(inline(l), body))
        elif blk.kind in ("bullet", "ordered"):
            for i, l in enumerate(blk.lines, 1):
                bullet = "&bull;" if blk.kind == "bullet" else f"{i}."
                flow.append(Paragraph(f"{bullet}&nbsp;{inline(l)}", body))
        elif blk.kind == "blockquote":
            for l in blk.lines:
                flow.append(Paragraph(f"<i>{inline(l)}</i>", body))
        elif blk.kind == "code":
            flow.append(Preformatted("\n".join(blk.lines), code))
        elif blk.kind == "table" and blk.rows:
            data = [[Paragraph(inline(c), body) for c in row] for row in blk.rows]
            t = Table(data, repeatRows=1)
            t.setStyle(TableStyle([
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#d7d7d7")),
                ("BACKGROUND", (0, 0), (-1, 0), primary),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("VALIGN", (0, 0), (-1, -1), "TOP")]))
            flow.append(t)

    heads = {2: h2, 3: h3}
    for blk in model.preamble:
        render_block(blk)
    for sec in model.sections:
        if brand.section_page_breaks and sec.level == 2:
            flow.append(PageBreak())
        style = heads.get(sec.level, h3)
        if sec.severity:
            label = (f'<b><font color="{SEVERITY_COLOR.get(sec.severity, brand.primary_color)}">'
                     f'[{esc(sec.severity.upper())}]</font></b> {esc(sec.title)}'
                     + (f'  <font size="8" color="#5a5a5a">{esc(sec.finding_id)}</font>'
                        if sec.finding_id else ""))
            flow.append(Paragraph(label, style))
        else:
            flow.append(Paragraph(f"{esc(sec.number)}&nbsp;&nbsp;{esc(sec.title)}", style))
        for blk in sec.blocks:
            render_block(blk)

    doc = SimpleDocTemplate(str(out_path), pagesize=A4,
                            leftMargin=16 * mm, rightMargin=16 * mm,
                            topMargin=18 * mm, bottomMargin=18 * mm,
                            title=model.title, author=brand.firm_name)
    doc.build(flow, onFirstPage=footer, onLaterPages=footer)


def _render_letter_pdf_reportlab(model, out_path, brand, now, spec=None):  # pragma: no cover
    """Native letter/attestation PDF via reportlab (only reached when reportlab is importable -- not in CI):
    letterhead + date + addressee + body + signature block. No cover/ToC/section numbering."""
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_RIGHT
    from reportlab.platypus import (SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, Preformatted)

    spec = spec or DOC_SPECS["attestation"]
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    primary = colors.HexColor(brand.primary_color)
    ss = getSampleStyleSheet()
    body = ParagraphStyle("LBody", parent=ss["BodyText"], fontSize=10, leading=15)
    right = ParagraphStyle("LRight", parent=body, alignment=TA_RIGHT, textColor=colors.HexColor("#5a5a5a"))
    titlest = ParagraphStyle("LTitle", parent=ss["Title"], textColor=primary, fontSize=20, leading=24)
    firmst = ParagraphStyle("LFirm", parent=ss["Title"], textColor=primary, fontSize=16, leading=19)

    def esc(t):
        return (t or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    def inline(t):
        out = []
        for kind, payload, href in parse_inline(t):
            if kind == "bold":
                out.append(f"<b>{esc(payload)}</b>")
            elif kind == "code":
                out.append(f'<font face="Courier">{esc(payload)}</font>')
            elif kind == "link":
                out.append(f'<link href="{esc(href)}">{esc(payload)}</link>')
            else:
                out.append(esc(payload))
        return "".join(out)

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(colors.HexColor("#5a5a5a"))
        canvas.drawCentredString(A4[0] / 2.0, 10 * mm,
                                 f"{brand.firm_name}  ·  {brand.confidentiality}  ·  Page {doc.page}")
        canvas.restoreState()

    flow = []
    flow.append(Paragraph(esc(brand.firm_name), firmst))
    flow.append(Paragraph(esc(brand.firm_tagline), body))
    flow.append(Paragraph(esc(brand.letterhead), body))
    flow.append(Spacer(1, 6 * mm))
    flow.append(Paragraph(esc(_date_only(now)), right))
    flow.append(Paragraph(esc(brand.letter_addressee), body))
    flow.append(Spacer(1, 4 * mm))
    flow.append(Paragraph(esc(model.title or spec.title), titlest))

    def render_block(blk):
        if blk.kind == "para":
            for l in blk.lines:
                flow.append(Paragraph(inline(l), body))
        elif blk.kind in ("bullet", "ordered"):
            for i, l in enumerate(blk.lines, 1):
                bullet = "&bull;" if blk.kind == "bullet" else f"{i}."
                flow.append(Paragraph(f"{bullet}&nbsp;{inline(l)}", body))
        elif blk.kind == "blockquote":
            for l in blk.lines:
                flow.append(Paragraph(f"<i>{inline(l)}</i>", body))
        elif blk.kind == "code":
            flow.append(Preformatted("\n".join(blk.lines), ss["Code"]))
        elif blk.kind == "table" and blk.rows:
            data = [[Paragraph(inline(c), body) for c in row] for row in blk.rows]
            t = Table(data, repeatRows=1)
            t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#d7d7d7")),
                                   ("BACKGROUND", (0, 0), (-1, 0), primary),
                                   ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                                   ("VALIGN", (0, 0), (-1, -1), "TOP")]))
            flow.append(t)

    for blk in model.preamble:
        render_block(blk)
    for sec in model.sections:
        flow.append(Paragraph(f"<b>{esc(sec.title)}</b>", body))
        for blk in sec.blocks:
            render_block(blk)
    # signature block
    flow.append(Spacer(1, 16 * mm))
    flow.append(Paragraph("_______________________________", body))
    flow.append(Paragraph(esc(brand.letter_signatory), body))

    doc = SimpleDocTemplate(str(out_path), pagesize=A4,
                            leftMargin=18 * mm, rightMargin=18 * mm,
                            topMargin=18 * mm, bottomMargin=20 * mm,
                            title=model.title or spec.title, author=brand.firm_name)
    doc.build(flow, onFirstPage=footer, onLaterPages=footer)


# --------------------------------------------------------------------------------------------------
# Orchestration + CLI
# --------------------------------------------------------------------------------------------------
def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# report doc-type input candidates (kept as a module constant for back-compat; mirrors DOC_SPECS["report"]).
_INPUT_CANDIDATES = DOC_SPECS["report"].inputs


def resolve_input(engagement, spec: "DocSpec | None" = None) -> Path | None:
    """First existing markdown source for a doc-type under an engagement dir (report/ then the skill dirs).
    Default spec = the findings `report` (back-compat)."""
    base = Path(engagement)
    spec = spec or DOC_SPECS["report"]
    for rel in spec.inputs:
        p = base / rel
        if p.is_file():
            return p
    return None


def render_document(model: ReportModel, out_dir, formats, brand: BrandConfig | None = None,
                    stem: str = "report", now: str | None = None, spec: "DocSpec | None" = None) -> list:
    """Render `model` to each requested format for one doc-type. Returns a list[RenderResult]. HTML + DOCX
    are always produced natively (stdlib); PDF degrades to HTML when reportlab is absent. The layout (report
    vs letter) follows `spec` (default = the findings `report`)."""
    brand = brand or BrandConfig()
    now = now or _utc_now()
    spec = spec or DOC_SPECS["report"]
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    results = []
    for fmt in formats:
        if fmt == "html":
            p = out_dir / f"{stem}.html"
            atomic_write(p, render_doc_html(model, brand, now=now, spec=spec))
            results.append(RenderResult(backend="html", path=str(p), rendered=True,
                                        message=f"wrote HTML: {p}"))
        elif fmt == "docx":
            p = out_dir / f"{stem}.docx"
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(render_doc_docx_bytes(model, brand, now=now, spec=spec))
            results.append(RenderResult(backend="docx", path=str(p), rendered=True,
                                        message=f"wrote DOCX: {p}"))
        elif fmt == "pdf":
            results.append(render_pdf(model, out_dir / f"{stem}.pdf", brand, now=now, spec=spec))
    return results


def _parse_formats(raw: str) -> list:
    out = []
    for f in re.split(r"[,\s]+", (raw or "").strip().lower()):
        if f and f not in out:
            if f not in ("pdf", "docx", "html"):
                raise ValueError(f"unknown format {f!r} (choose from pdf, docx, html)")
            out.append(f)
    return out or ["html", "docx"]


def _expand_doc_types(raw: str) -> list:
    """Expand the --doc-type value into an ordered, de-duped list of doc-type keys. `all`/`suite` -> the
    whole professional suite (report, roe, attestation, retest)."""
    raw = (raw or "report").strip().lower()
    if raw in ("all", "suite"):
        return list(DOC_TYPE_ORDER)
    out = []
    for t in re.split(r"[,\s]+", raw):
        if not t:
            continue
        if t not in DOC_SPECS:
            raise ValueError(f"unknown doc-type {t!r} "
                             f"(choose from {', '.join(DOC_TYPE_ORDER)}, a comma list, or 'all')")
        if t not in out:
            out.append(t)
    return out or ["report"]


def selftest() -> None:
    sample = (
        "# Penetration Test Report — Acme\n"
        "**Engagement:** acme-2026 · **Dates:** 2026-01-01–2026-01-10 · "
        "**Tester:** <FIRM> · **Classification:** CONFIDENTIAL\n\n"
        "## Executive Summary\n"
        "During the engagement **1** issue was confirmed. See `report.md` for detail.\n\n"
        "| Severity | Count |\n|---|---|\n| High | 1 |\n| Info | 0 |\n\n"
        "## Findings\n"
        "### [High] Reflected XSS in search (RS-2026-001)\n"
        "- **CVSS:** AV:N (7.4) | **CWE:** CWE-79\n"
        "- **Affected:** `https://app.acme.com/search`\n"
        "- **Reproduction:**\n"
        "  1. GET `/search?q=<payload>`\n"
        "  2. Observe the alert.\n"
        "- **Evidence:** `poc/xss.http`\n\n"
        "## Coverage & Limitations\n"
        "> Absence of a finding on an untested surface is NOT proof it is secure.\n\n"
        "| Surface | Status | Reason |\n|---|---|---|\n| api.acme.com | blocked | WAF |\n\n"
        "## Appendix: Disproved candidates\n"
        "| Candidate | Why raised | Disproof | Closure |\n|---|---|---|---|\n"
        "| SSTI @ /x | `{{7*7}}` echoed | literal, no eval | false-positive |\n"
    )
    model = parse_markdown_report(sample)
    assert model.title == "Penetration Test Report — Acme", model.title
    assert model.meta.get("Engagement") == "acme-2026", model.meta
    assert model.meta.get("Classification") == "CONFIDENTIAL"
    titles = [s.title for s in model.sections]
    assert "Executive Summary" in titles and "Coverage & Limitations" in titles
    # finding heading detection
    finding = next(s for s in model.sections if s.finding_id)
    assert finding.severity == "high" and finding.finding_id == "RS-2026-001"
    assert finding.title == "Reflected XSS in search"
    # tables + nested blocks parsed
    cov = next(s for s in model.sections if s.title == "Coverage & Limitations")
    assert any(b.kind == "table" for b in cov.blocks)
    assert any(b.kind == "blockquote" for b in cov.blocks)
    # section numbering + ToC
    number_sections(model)
    assert model.sections[0].number == "1"
    toc = build_toc(model, 2)
    assert [e.number for e in toc] == ["1", "2", "3", "4"], [e.number for e in toc]
    # HTML render is non-empty, branded, escapes content
    html_doc = render_html(model, BrandConfig(firm_name="<FIRM>"))
    assert "<title>" in html_doc and "Table of Contents" in html_doc
    assert "sev-badge" in html_doc and "RS-2026-001" in html_doc
    assert "&lt;payload&gt;" in html_doc  # payload escaped, not an injected tag
    # DOCX render is a valid zip with the required parts + well-formed document.xml
    import xml.dom.minidom as _md
    data = render_docx_bytes(model, BrandConfig())
    zf = zipfile.ZipFile(BytesIO(data))
    names = set(zf.namelist())
    for req in ("[Content_Types].xml", "_rels/.rels", "word/document.xml",
                "word/styles.xml", "word/footer1.xml", "word/_rels/document.xml.rels"):
        assert req in names, (req, names)
    _md.parseString(zf.read("word/document.xml"))  # raises if malformed
    # graceful degradation: force the "no reportlab" branch and confirm it does not raise + falls back.
    import tempfile
    _real = reportlab_available
    try:
        globals()["reportlab_available"] = lambda: False
        with tempfile.TemporaryDirectory() as d:
            res = render_pdf(model, Path(d) / "report.pdf", BrandConfig())
            assert res.degraded and not res.rendered
            assert "reportlab" in res.message and "install" in res.message.lower()
            assert Path(res.fallback).is_file() and res.fallback.endswith(".html")
    finally:
        globals()["reportlab_available"] = _real

    # --- document suite: doc-type expansion + the LETTER (attestation) layout ---
    assert _expand_doc_types("all") == ["report", "roe", "attestation", "retest"]
    assert _expand_doc_types("roe, attestation") == ["roe", "attestation"]
    assert DOC_SPECS["roe"].layout == "report" and DOC_SPECS["retest"].layout == "report"
    assert DOC_SPECS["attestation"].layout == "letter"
    letter_md = (
        "# Letter of Attestation\n\n"
        "2026-01-15\n\n"
        "To whom it may concern,\n\n"
        "<FIRM> conducted an independent penetration test of Example Corp's web application between "
        "2026-01-01 and 2026-01-10. The assessment identified **1 High** finding.\n\n"
        "This letter attests that the testing was performed as described; it is not a certification.\n\n"
        "Jane Tester, Lead, <FIRM>\n"
    )
    lmodel = parse_markdown_report(letter_md)
    assert lmodel.title == "Letter of Attestation", lmodel.title
    assert lmodel.sections == []  # a letter is all preamble (no ## headings)
    lspec = DOC_SPECS["attestation"]
    lhtml = render_letter_html(lmodel, BrandConfig(firm_name="<FIRM>"), spec=lspec)
    assert "letterhead" in lhtml and 'class="signature"' in lhtml
    assert "Table of Contents" not in lhtml          # a letter has no ToC
    assert "&lt;FIRM&gt;" in lhtml                    # placeholder firm name, escaped
    assert "ADDRESSEE" in lhtml                       # addressee placeholder rendered
    ldocx = render_letter_docx_bytes(lmodel, BrandConfig())
    lzf = zipfile.ZipFile(BytesIO(ldocx))
    for req in ("word/document.xml", "word/footer1.xml"):
        assert req in set(lzf.namelist())
    _md.parseString(lzf.read("word/document.xml"))   # raises if malformed
    # letter PDF also degrades gracefully when reportlab is absent (writes the letter HTML fallback)
    try:
        globals()["reportlab_available"] = lambda: False
        with tempfile.TemporaryDirectory() as d:
            lres = render_pdf(lmodel, Path(d) / "attestation.pdf", BrandConfig(), spec=lspec)
            assert lres.degraded and not lres.rendered
            fb = Path(lres.fallback).read_text(encoding="utf-8")
            assert 'class="signature"' in fb and "Table of Contents" not in fb
    finally:
        globals()["reportlab_available"] = _real

    print("render_report selftest: OK")


def main() -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:  # noqa: BLE001
        pass
    ap = argparse.ArgumentParser(
        description="Brand + paginate the markdown engagement documents (report, RoE, attestation, retest) "
                    "into client-ready PDF / DOCX / HTML.")
    ap.add_argument("--input", help="path to a single markdown document "
                                     "(report.md / RoE.md / attestation.md / retest.md)")
    ap.add_argument("--engagement", help="engagement dir (auto-finds each doc-type's markdown)")
    ap.add_argument("--out-dir", help="output dir (default: <engagement>/report/package or <input dir>/package)")
    ap.add_argument("--doc-type", dest="doc_type", default="report",
                    help="which document(s) to render: report, roe, attestation, retest; a comma list; or "
                         "'all' for the full professional suite (default: report).")
    ap.add_argument("--format", default="html,docx",
                    help="comma list of pdf,docx,html (default: html,docx). PDF needs reportlab; "
                         "without it, PDF degrades to a print-ready HTML.")
    ap.add_argument("--brand", help="path to a brand JSON (firm_name, letterhead, colors, "
                                    "letter_addressee, letter_signatory, ...)")
    ap.add_argument("--stem", default=None, help="override the output file stem "
                                                 "(single doc only; default: the doc-type's stem)")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--json", action="store_true", dest="as_json")
    args = ap.parse_args()

    if args.selftest:
        selftest()
        return 0

    try:
        formats = _parse_formats(args.format)
    except ValueError as e:
        ap.error(str(e))
    try:
        doc_types = _expand_doc_types(args.doc_type)
    except ValueError as e:
        ap.error(str(e))

    try:
        brand = BrandConfig.from_file(args.brand) if args.brand else BrandConfig()
    except (OSError, json.JSONDecodeError) as e:
        print(f"[!] bad --brand file: {e}")
        return 2

    # Resolve the (DocSpec, source markdown) jobs to render.
    jobs = []        # list[(DocSpec, Path)]
    missing = []     # doc-types whose source markdown was not found (engagement mode only)
    if args.input:
        spec = DOC_SPECS[doc_types[0]]  # an explicit --input renders one doc-type (first requested)
        src = Path(args.input)
        if not src.is_file():
            print(json.dumps({"error": f"not found: {src}"}) if args.as_json else f"[!] not found: {src}")
            return 2
        jobs.append((spec, src))
    elif args.engagement:
        for t in doc_types:
            spec = DOC_SPECS[t]
            src = resolve_input(args.engagement, spec)
            if src is None:
                missing.append(t)
            else:
                jobs.append((spec, src))
        if not jobs:
            looked = "; ".join(f"{t}: {', '.join(DOC_SPECS[t].inputs)}" for t in doc_types)
            print(json.dumps({"error": f"no markdown found under {args.engagement}",
                              "doc_types": doc_types, "missing": missing})
                  if args.as_json else
                  f"[!] no markdown found under {args.engagement} for doc-type(s) "
                  f"{', '.join(doc_types)} (looked for {looked})")
            return 2
    else:
        ap.error("choose --input <doc.md> or --engagement <dir> (or --selftest)")

    if args.out_dir:
        out_dir = Path(args.out_dir)
    elif args.engagement:
        out_dir = Path(args.engagement) / "report" / "package"
    else:
        out_dir = jobs[0][1].parent / "package"

    documents = []
    for spec, src in jobs:
        model = parse_markdown_report(src.read_text(encoding="utf-8"))
        stem = args.stem if (args.stem and len(jobs) == 1) else spec.stem
        results = render_document(model, out_dir, formats, brand=brand, stem=stem, spec=spec)
        documents.append({"doc_type": spec.key, "title": model.title, "sections": len(model.sections),
                          "stem": stem, "source": str(src), "results": [vars(r) for r in results]})

    if args.as_json:
        if len(documents) == 1:
            d = documents[0]
            print(json.dumps({"out_dir": str(out_dir), "doc_type": d["doc_type"], "title": d["title"],
                              "sections": d["sections"], "stem": d["stem"], "source": d["source"],
                              "results": d["results"], "missing": missing}, indent=2))
        else:
            print(json.dumps({"out_dir": str(out_dir), "documents": documents, "missing": missing}, indent=2))
    else:
        print(f"# Render documents -> {out_dir}")
        for d in documents:
            print(f"## {d['doc_type']} -- {d['title']}  ({d['sections']} sections)")
            for r in d["results"]:
                tag = "OK " if r["rendered"] else ("DEGRADED" if r["degraded"] else "--")
                print(f"  [{tag}] {r['backend']}: {r['message']}")
        if missing:
            print(f"# (skipped, no source markdown: {', '.join(missing)})")
    # a graceful PDF degradation is not a failure (the HTML fallback was written) -> exit 0.
    return 0


if __name__ == "__main__":
    sys.exit(main())
