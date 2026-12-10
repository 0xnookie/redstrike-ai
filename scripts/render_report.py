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
import base64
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

# Shared tier constants live in value_rank.py — import, never redefine. Reporting consumes target_model.json
# crown-jewel VALUE as read-only CONTEXT (see annotate_value_context): it NEVER changes a finding's
# CVSS/VRT/severity or the risk ordering.
try:
    from value_rank import CROWN_JEWEL as VALUE_CROWN_JEWEL, SENSITIVE as VALUE_SENSITIVE
except ImportError:  # pragma: no cover - only hit under path-based loading without scripts/ on sys.path
    import importlib.util as _ilu3
    _vspec = _ilu3.spec_from_file_location("value_rank", str(Path(__file__).resolve().parent / "value_rank.py"))
    _vmod = _ilu3.module_from_spec(_vspec)
    _vspec.loader.exec_module(_vmod)
    VALUE_CROWN_JEWEL, VALUE_SENSITIVE = _vmod.CROWN_JEWEL, _vmod.SENSITIVE


SEVERITIES = ("critical", "high", "medium", "low", "info")
# severity -> the solid severity colour (dot / stacked-bar segment / strong label). Brand-neutral
# placeholder palette. Kept AA-legible so a chip label stays readable on its own pale tint.
SEVERITY_COLOR = {
    "critical": "#be1e1e",
    "high": "#ff4c00",
    "medium": "#ff9e02",
    "low": "#3b7fff",
    "info": "#8e94a1",
}
# A pale tint of each severity -- the severity chip / pill fill. Strong chip text stays readable on it.
SEVERITY_TINT = {
    "critical": "#fde9e9",
    "high": "#ffede5",
    "medium": "#fff5e6",
    "low": "#ebf2ff",
    "info": "#eef1f5",
}
# severity -> the chip LABEL + CVSS-score text colour, measured 1:1 from the reference's severity pills
# (a deep, saturated tone of each severity that stays AA-legible on its own pale tint; the CVSS score in a
# pill uses this SAME colour as the label, separated by a thin tint divider).
SEVERITY_CHIP_TEXT = {
    "critical": "#8e1717",
    "high": "#992e00",
    "medium": "#995f01",
    "low": "#234fa0",
    "info": "#3e4656",
}
# severity -> the thin vertical divider inside a pill, between the label and the CVSS score: a deeper shade
# of the severity tint (measured from the reference, e.g. critical #FBD4D4 on the #FDE9E9 fill).
SEVERITY_PILL_DIVIDER = {
    "critical": "#fbd4d4",
    "high": "#fbdccf",
    "medium": "#fbe8c6",
    "low": "#d4e0f5",
    "info": "#dfe3e9",
}

# --------------------------------------------------------------------------------------------------
# Core document palette (brand-neutral; independent of the configurable brand accent). These match the
# clean "assessment report" house style: near-black headings, soft-ink body, muted secondary text, a
# pale table-header fill with thin cool-grey borders, and a dark dramatic cover.
# --------------------------------------------------------------------------------------------------
INK = "#2f3440"            # body text
STRONG = "#111111"         # headings / strong emphasis
MUTED = "#8e94a1"          # secondary / captions / metadata
# Running-header text: matched to the reference's header — the body sans at 6.8pt in near-black STRONG
# (firm name + document title), with the classification token alone in accent red.
HEADER_FS = 6.8
HAIRLINE = "#dee1e5"       # dashed sub-rules, faint separators
TABLE_BORDER = "#ced1d8"   # table gridlines
TABLE_HEADER_FILL = "#f4f7fa"  # table header band
SOFT = "#f6f7f9"           # code / inset background
INLINE_CODE_BG = "#edf0f2"  # inline `code` pill fill -- a light cool grey behind mono spans in prose
INLINE_CODE_FG = "#2f3440"  # inline `code` text colour (dark ink, legible on the pale pill)
COVER_BG = "#0b0d10"       # near-black full-bleed cover panel
COVER_GLOW = "#be1e1e"     # the deep-red glow rising from the cover's bottom-centre


# --------------------------------------------------------------------------------------------------
# Fonts -- bundled Report Sans (body + headings) + Source Code Pro (code), both SIL Open Font License.
# Report Sans is a compact OFL humanist grotesque (narrower than Inter, with a slightly wider capital I) that
# matches the house reference's body/heading face; Source Code Pro is the CODE / terminal-evidence monospace.
# Both ship across ALL THREE outputs, and every path DEGRADES GRACEFULLY so there is no hard dependency:
#   * HTML  -- @font-face with the bundled WOFF2 base64-inlined, so the print-ready HTML renders Report Sans +
#              Source Code Pro OFFLINE / self-contained. If the files are absent, no @font-face is emitted
#              and the CSS stacks fall back (Report Sans -> Inter -> platform UI sans / platform monospace).
#   * PDF   -- reportlab registers the bundled Report Sans + Source Code Pro TTFs; if the TTFs (or reportlab)
#              are absent it falls back to Helvetica / Courier. reportlab stays OPTIONAL-lazy -- never
#              imported at module load.
#   * DOCX  -- the stylesheet NAMES "Report Sans" / "Source Code Pro"; the reader supplies the glyphs.
# Inter stays bundled as a near-match graceful fallback. The monospace is a CLEAN Source Code Pro (not the
# clunky Courier typewriter) for code + evidence blocks, with Courier/Consolas only as the last-ditch fallback.
# --------------------------------------------------------------------------------------------------
_FONT_DIR = Path(__file__).resolve().parent / "assets" / "fonts" / "inter"
_MONO_FONT_DIR = Path(__file__).resolve().parent / "assets" / "fonts" / "sourcecodepro"
# The report's body + heading typeface: a bundled SIL OFL humanist grotesque (static instances of an OFL
# variable grotesque, renamed to a neutral family -- no reserved font name). It is NARROWER than Inter with a
# slightly wider capital I, matching the compact grotesque the house reference uses; Inter stays bundled as a
# graceful system fallback. The OFL.txt in the family dir carries the upstream copyright, as the license
# requires (mirroring the Inter / Source Code Pro OFL files already in the repo).
_SANS_FONT_DIR = Path(__file__).resolve().parent / "assets" / "fonts" / "reportsans"
_SANS_FAMILY = "Report Sans"

# logical face -> (ttf filename, woff2 filename, CSS weight, CSS style). Inter static instances.
_INTER_FACES = (
    ("regular",  "Inter-Regular.ttf",  "Inter-Regular.woff2",  "400", "normal"),
    ("italic",   "Inter-Italic.ttf",   "Inter-Italic.woff2",   "400", "italic"),
    ("semibold", "Inter-SemiBold.ttf", "Inter-SemiBold.woff2", "600", "normal"),
    ("bold",     "Inter-Bold.ttf",     "Inter-Bold.woff2",     "700", "normal"),
)

# logical face -> (ttf filename, woff2 filename, CSS weight, CSS style). Report Sans static instances (the
# bundled OFL grotesque). Regular body + Medium (pills / labels) + SemiBold (headings) + Bold (strong). No
# italic instance -> italic maps to Regular (reportlab renders it upright; HTML/Word may synthesize a slant).
_SANS_FACES = (
    ("regular",  "ReportSans-Regular.ttf",  "ReportSans-Regular.woff2",  "400", "normal"),
    ("medium",   "ReportSans-Medium.ttf",   "ReportSans-Medium.woff2",   "500", "normal"),
    ("semibold", "ReportSans-SemiBold.ttf", "ReportSans-SemiBold.woff2", "600", "normal"),
    ("bold",     "ReportSans-Bold.ttf",     "ReportSans-Bold.woff2",     "700", "normal"),
)

# logical face -> (ttf filename, woff2 filename, CSS weight, CSS style). Source Code Pro static instances
# (the clean code/terminal monospace). Regular for body code, Medium for a slightly heavier label.
_SCP_FACES = (
    ("regular", "SourceCodePro-Regular.ttf", "SourceCodePro-Regular.woff2", "400", "normal"),
    ("medium",  "SourceCodePro-Medium.ttf",  "SourceCodePro-Medium.woff2",  "500", "normal"),
)
# ExtraLight (weight 200) instance -- the thin terminal body in the dark "command window" panels. Rendered
# as its OWN CSS/DOCX family so the terminal forces the thin weight regardless of the element's font-weight,
# falling back cleanly to the regular Source Code Pro stack when it is not bundled.
_SCP_LIGHT_FACE = ("extralight", "SourceCodePro-ExtraLight.ttf", "SourceCodePro-ExtraLight.woff2",
                   "200", "normal")
_SCP_LIGHT_FAMILY = "Source Code Pro ExtraLight"

# CSS stacks: Report Sans first for body, Source Code Pro first for code, each over the platform fallbacks
# (Inter kept as the first platform fallback so a reader without the bundle still gets a close grotesque).
_SANS_STACK = ('"Report Sans", "Inter", system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", '
               'Helvetica, Arial, sans-serif')
_MONO_STACK = ('"Source Code Pro", "SFMono-Regular", "SF Mono", Menlo, Consolas, '
               '"DejaVu Sans Mono", "Liberation Mono", "Courier New", monospace')
# The dark-terminal body stack: the ExtraLight family first, then the regular mono stack as graceful fallback.
_MONO_LIGHT_STACK = '"%s", %s' % (_SCP_LIGHT_FAMILY, _MONO_STACK)
# DOCX names a single mono font (the reader supplies the glyphs). Source Code Pro when the reader has it;
# Word's font substitution supplies a monospace otherwise. The dark terminal body names the ExtraLight
# instance so a reader with the family installed renders the thin weight.
_DOCX_MONO_FONT = "Source Code Pro"
_DOCX_MONO_LIGHT_FONT = _SCP_LIGHT_FAMILY
# DOCX names the bundled grotesque as the document font (the reader supplies the glyphs, as for any .docx).
_DOCX_SANS_FONT = _SANS_FAMILY
# The brand WORDMARK / logo text ("Redstrike AI") is rendered in Inter specifically -- distinct from the
# Report Sans document face -- so the mark matches across every backend. HTML embeds Inter via @font-face;
# the PDF registers the bundled Inter bold face; DOCX names "Inter" on the wordmark runs (reader-supplied).
_WORDMARK_STACK = ('"Inter", system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", '
                   'Helvetica, Arial, sans-serif')
_DOCX_WORDMARK_FONT = "Inter"


def _font_file(name: str):
    """Resolve a bundled font file: the committed assets dir first, then a few common system font
    locations, so the renderer 'just works' off the bundle but can still pick up a system Inter."""
    p = _FONT_DIR / name
    if p.is_file():
        return p
    for base in (Path.home() / ".fonts", Path("/usr/share/fonts/truetype/inter"),
                 Path("/usr/share/fonts"), Path("/usr/local/share/fonts"),
                 Path("/Library/Fonts"), Path.home() / "Library" / "Fonts",
                 Path("C:/Windows/Fonts")):
        try:
            cand = base / name
            if cand.is_file():
                return cand
        except (OSError, ValueError):  # pragma: no cover - defensive against odd path errors
            continue
    return None


def _mono_font_file(name: str):
    """Resolve a bundled Source Code Pro file: the committed assets dir first, then a few common system
    font locations, so the renderer 'just works' off the bundle but can still pick up a system copy."""
    p = _MONO_FONT_DIR / name
    if p.is_file():
        return p
    for base in (Path.home() / ".fonts", Path("/usr/share/fonts/truetype/source-code-pro"),
                 Path("/usr/share/fonts"), Path("/usr/local/share/fonts"),
                 Path("/Library/Fonts"), Path.home() / "Library" / "Fonts",
                 Path("C:/Windows/Fonts")):
        try:
            cand = base / name
            if cand.is_file():
                return cand
        except (OSError, ValueError):  # pragma: no cover - defensive against odd path errors
            continue
    return None


def _sans_font_file(name: str):
    """Resolve a bundled Report Sans file: the committed assets dir first, then a few common system font
    locations, so the renderer 'just works' off the bundle but can still pick up a system copy."""
    p = _SANS_FONT_DIR / name
    if p.is_file():
        return p
    for base in (Path.home() / ".fonts", Path("/usr/share/fonts/truetype/reportsans"),
                 Path("/usr/share/fonts"), Path("/usr/local/share/fonts"),
                 Path("/Library/Fonts"), Path.home() / "Library" / "Fonts",
                 Path("C:/Windows/Fonts")):
        try:
            cand = base / name
            if cand.is_file():
                return cand
        except (OSError, ValueError):  # pragma: no cover - defensive against odd path errors
            continue
    return None


def _inter_font_face_css() -> str:
    """@font-face rules with the bundled WOFF2 base64-inlined (offline + self-contained). Returns '' when
    no bundled WOFF2 is found, so the CSS font stack cleanly falls back to the platform UI sans. Never
    raises on a missing/unreadable file (wrapped per-face)."""
    rules = []
    for _face, _ttf, woff2, weight, style in _INTER_FACES:
        f = _font_file(woff2)
        if not f:
            continue
        try:
            b64 = base64.b64encode(f.read_bytes()).decode("ascii")
        except OSError:  # pragma: no cover - defensive
            continue
        rules.append(
            "@font-face{font-family:'Inter';font-style:%s;font-weight:%s;font-display:swap;"
            "src:url(data:font/woff2;base64,%s) format('woff2');}" % (style, weight, b64))
    return ("\n".join(rules) + "\n") if rules else ""


def _mono_font_face_css() -> str:
    """@font-face rules for the bundled Source Code Pro (the code / terminal-evidence monospace), WOFF2
    base64-inlined so the print-ready HTML renders the clean mono OFFLINE / self-contained. Returns ''
    when no bundled WOFF2 is found, so the mono CSS stack cleanly falls back to the platform monospace.
    Never raises on a missing/unreadable file (wrapped per-face)."""
    rules = []
    for _face, _ttf, woff2, weight, style in _SCP_FACES:
        f = _mono_font_file(woff2)
        if not f:
            continue
        try:
            b64 = base64.b64encode(f.read_bytes()).decode("ascii")
        except OSError:  # pragma: no cover - defensive
            continue
        rules.append(
            "@font-face{font-family:'Source Code Pro';font-style:%s;font-weight:%s;font-display:swap;"
            "src:url(data:font/woff2;base64,%s) format('woff2');}" % (style, weight, b64))
    # The ExtraLight terminal body as its OWN family: prefer the bundled WOFF2, fall back to the TTF, so the
    # print-ready HTML renders the thin dark-terminal mono self-contained / offline.
    _face, _ttf, _woff2, _weight, _style = _SCP_LIGHT_FACE
    lf = _mono_font_file(_woff2) or _mono_font_file(_ttf)
    if lf:
        _is_woff2 = lf.suffix.lower() == ".woff2"
        _mime, _fmt = ("font/woff2", "woff2") if _is_woff2 else ("font/ttf", "truetype")
        try:
            b64 = base64.b64encode(lf.read_bytes()).decode("ascii")
            rules.append(
                "@font-face{font-family:'%s';font-style:%s;font-weight:%s;font-display:swap;"
                "src:url(data:%s;base64,%s) format('%s');}"
                % (_SCP_LIGHT_FAMILY, _style, _weight, _mime, b64, _fmt))
        except OSError:  # pragma: no cover - defensive
            pass
    return ("\n".join(rules) + "\n") if rules else ""


def _sans_font_face_css() -> str:
    """@font-face rules for the bundled Report Sans (body + heading grotesque), WOFF2 base64-inlined so the
    print-ready HTML renders the real face OFFLINE / self-contained. Returns '' when no bundled WOFF2 is
    found, so the CSS font stack cleanly falls back to Inter / the platform UI sans. Never raises."""
    rules = []
    for _face, _ttf, woff2, weight, style in _SANS_FACES:
        f = _sans_font_file(woff2)
        if not f:
            continue
        try:
            b64 = base64.b64encode(f.read_bytes()).decode("ascii")
        except OSError:  # pragma: no cover - defensive
            continue
        rules.append(
            "@font-face{font-family:'Report Sans';font-style:%s;font-weight:%s;font-display:swap;"
            "src:url(data:font/woff2;base64,%s) format('woff2');}" % (style, weight, b64))
    return ("\n".join(rules) + "\n") if rules else ""


def sans_available_for_html() -> bool:
    """True when at least the Report Sans regular WOFF2 is bundled (so the HTML embeds the real grotesque)."""
    return _sans_font_file("ReportSans-Regular.woff2") is not None


def inter_available_for_html() -> bool:
    """True when at least the Inter regular WOFF2 is bundled (so the HTML will embed real Inter)."""
    return _font_file("Inter-Regular.woff2") is not None


def mono_available_for_html() -> bool:
    """True when at least the Source Code Pro regular WOFF2 is bundled (HTML embeds the real clean mono)."""
    return _mono_font_file("SourceCodePro-Regular.woff2") is not None


def _register_inter_reportlab():
    """Register the bundled Inter family with reportlab and return the font names to use
    (body / semibold / bold / italic), or None to signal the Helvetica fallback. NEVER raises -- the PDF
    backend must degrade, not fail, when the TTFs (or reportlab) are missing."""
    try:  # pragma: no cover - exercised only when reportlab is installed (not in CI)
        from reportlab.pdfbase import pdfmetrics
        from reportlab.pdfbase.ttfonts import TTFont
        from reportlab.pdfbase.pdfmetrics import registerFontFamily
    except Exception:
        return None
    try:  # pragma: no cover - reportlab-only
        faces = (("Inter", "Inter-Regular.ttf"), ("Inter-Italic", "Inter-Italic.ttf"),
                 ("Inter-SemiBold", "Inter-SemiBold.ttf"), ("Inter-Bold", "Inter-Bold.ttf"))
        resolved = set()
        for name, fn in faces:
            f = _font_file(fn)
            if f:
                pdfmetrics.registerFont(TTFont(name, str(f)))
                resolved.add(name)
        if "Inter" not in resolved:
            return None
        bold = "Inter-Bold" if "Inter-Bold" in resolved else "Inter"
        italic = "Inter-Italic" if "Inter-Italic" in resolved else "Inter"
        semibold = ("Inter-SemiBold" if "Inter-SemiBold" in resolved else bold)
        registerFontFamily("Inter", normal="Inter", bold=bold, italic=italic, boldItalic=bold)
        return {"body": "Inter", "bold": bold, "italic": italic, "semibold": semibold}
    except Exception:
        return None


def _register_sans_reportlab():
    """Register the bundled Report Sans grotesque with reportlab and return the font names to use
    (body / semibold / bold / medium / italic), or None to signal the Helvetica fallback. There is no italic
    instance, so italic maps to the regular face. NEVER raises -- the PDF backend must degrade, not fail,
    when the TTFs (or reportlab) are missing."""
    try:  # pragma: no cover - exercised only when reportlab is installed (not in CI)
        from reportlab.pdfbase import pdfmetrics
        from reportlab.pdfbase.ttfonts import TTFont
        from reportlab.pdfbase.pdfmetrics import registerFontFamily
    except Exception:
        return None
    try:  # pragma: no cover - reportlab-only
        faces = (("ReportSans", "ReportSans-Regular.ttf"),
                 ("ReportSans-Medium", "ReportSans-Medium.ttf"),
                 ("ReportSans-SemiBold", "ReportSans-SemiBold.ttf"),
                 ("ReportSans-Bold", "ReportSans-Bold.ttf"))
        resolved = set()
        for name, fn in faces:
            f = _sans_font_file(fn)
            if f:
                pdfmetrics.registerFont(TTFont(name, str(f)))
                resolved.add(name)
        if "ReportSans" not in resolved:
            return None
        bold = "ReportSans-Bold" if "ReportSans-Bold" in resolved else "ReportSans"
        semibold = ("ReportSans-SemiBold" if "ReportSans-SemiBold" in resolved else bold)
        medium = ("ReportSans-Medium" if "ReportSans-Medium" in resolved else semibold)
        registerFontFamily("ReportSans", normal="ReportSans", bold=bold, italic="ReportSans",
                           boldItalic=bold)
        return {"body": "ReportSans", "bold": bold, "italic": "ReportSans",
                "semibold": semibold, "medium": medium}
    except Exception:
        return None


def _register_scp_reportlab():
    """Register the bundled Source Code Pro mono family with reportlab and return the font names to use
    (regular / medium), or None to signal the Courier fallback -- so EVERY code rendering (inline pills,
    the dark terminal panels, the CVSS-vector / mono table cells) gets the clean mono when it is bundled.
    NEVER raises -- the PDF backend must degrade (to Courier), not fail, when the TTFs (or reportlab) are
    missing."""
    try:  # pragma: no cover - exercised only when reportlab is installed (not in CI)
        from reportlab.pdfbase import pdfmetrics
        from reportlab.pdfbase.ttfonts import TTFont
        from reportlab.pdfbase.pdfmetrics import registerFontFamily
    except Exception:
        return None
    try:  # pragma: no cover - reportlab-only
        faces = (("SourceCodePro", "SourceCodePro-Regular.ttf"),
                 ("SourceCodePro-Medium", "SourceCodePro-Medium.ttf"),
                 ("SourceCodePro-ExtraLight", "SourceCodePro-ExtraLight.ttf"))
        resolved = set()
        for name, fn in faces:
            f = _mono_font_file(fn)
            if f:
                pdfmetrics.registerFont(TTFont(name, str(f)))
                resolved.add(name)
        if "SourceCodePro" not in resolved:
            return None
        medium = "SourceCodePro-Medium" if "SourceCodePro-Medium" in resolved else "SourceCodePro"
        # The thin ExtraLight instance for the dark terminal body; degrades to the regular face when absent.
        light = "SourceCodePro-ExtraLight" if "SourceCodePro-ExtraLight" in resolved else "SourceCodePro"
        registerFontFamily("SourceCodePro", normal="SourceCodePro", bold=medium,
                           italic="SourceCodePro", boldItalic=medium)
        return {"mono": "SourceCodePro", "mono_medium": medium, "mono_light": light}
    except Exception:
        return None


# --------------------------------------------------------------------------------------------------
# Logo image -- the configurable brand MARK. Brand-NEUTRAL: the renderer embeds a logo ONLY when the
# brand config names one (BrandConfig.logo_image); nothing is hard-coded. The mark is rendered as a small
# rounded-square tile (PDF canvas / HTML <img> / DOCX inline image) beside the `logo_text` wordmark, and
# every path degrades to the text wordmark when no image resolves. A relative path is resolved against the
# current working dir and the repository root, so an engagement brand.json can point at `assets/<logo>.png`.
# --------------------------------------------------------------------------------------------------
_REPO_ROOT = Path(__file__).resolve().parent.parent   # scripts/ -> repo root


def _resolve_logo_image(path_str):
    """Resolve a brand logo image path to an existing file, or None. Only a path the brand config supplies
    is used (brand-neutral); relative paths are tried against the CWD then the repo root. Never raises --
    returns None when nothing resolves, so the caller falls back to the text wordmark."""
    if not path_str:
        return None
    try:
        p = Path(path_str)
    except (TypeError, ValueError):  # pragma: no cover - defensive
        return None
    cands = [p] if p.is_absolute() else [Path.cwd() / p, _REPO_ROOT / p]
    for c in cands:
        try:
            if c.is_file():
                return c
        except OSError:  # pragma: no cover - defensive
            continue
    return None


def _logo_image_bytes(brand: "BrandConfig"):
    """(raw_bytes, ext) for the brand's raster logo mark, or (None, None). Only png/jpg/gif are embeddable
    (a vector SVG is skipped -> text wordmark). Never raises."""
    f = _resolve_logo_image(getattr(brand, "logo_image", "") or "")
    if not f:
        return None, None
    ext = f.suffix.lower().lstrip(".")
    if ext == "jpeg":
        ext = "jpg"
    if ext not in ("png", "jpg", "gif"):
        return None, None
    try:
        return f.read_bytes(), ext
    except OSError:  # pragma: no cover - defensive
        return None, None


def _logo_data_uri(brand: "BrandConfig") -> str:
    """base64 `data:` URI for the brand logo image (offline / self-contained HTML), or '' when none."""
    raw, ext = _logo_image_bytes(brand)
    if not raw:
        return ""
    mime = {"png": "image/png", "jpg": "image/jpeg", "gif": "image/gif"}.get(ext, "image/png")
    return f"data:{mime};base64,{base64.b64encode(raw).decode('ascii')}"


# --------------------------------------------------------------------------------------------------
# Brand WORDMARK -- the firm name rendered BOLD with its trailing whitespace-delimited token in the brand
# accent (e.g. "Redstrike AI" -> dark "Redstrike " + red "AI"). Generic + brand-config-driven: it colours
# whatever the LAST token is, so it tracks `brand.firm_name` rather than hard-coding any name. A single-token
# name renders fully dark (no trailing accent).
# --------------------------------------------------------------------------------------------------
def _split_wordmark(firm_name: str):
    """(head, last) for the firm wordmark: `head` keeps its trailing space, `last` is the accent token.
    For a single-token (or empty) name, returns (name, '') so the whole wordmark stays the dark head."""
    name = (firm_name or "").strip()
    parts = name.split()
    if len(parts) < 2:
        return name, ""
    return " ".join(parts[:-1]) + " ", parts[-1]


def _wordmark_html(firm_name: str, accent: str) -> str:
    """The firm wordmark as HTML: dark head + accent trailing token (the enclosing element supplies bold)."""
    head, last = _split_wordmark(firm_name)
    out = _html.escape(head)
    if last:
        out += f'<span style="color:{_html.escape(accent, quote=True)}">{_html.escape(last)}</span>'
    return out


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
    logo_image: str = ""        # optional path to a square logo mark (PNG/JPG); overrides logo_text
    letterhead: str = "<LETTERHEAD -- configure firm name, address, contact>"
    primary_color: str = "#111111"
    accent_color: str = "#ed2626"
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

# A CommonMark fence opener: a run of >=3 backticks + an optional info string. The parser tracks the
# run LENGTH so an opening ```` (4) is closed only by >=4 backticks — a captured response/PoC body
# containing a ``` line can't close the panel early and spill into live Markdown.
_FENCE_OPEN_RE = re.compile(r"^(`{3,})(.*)$")


def _fence_closes(line: str, fence_len: int) -> bool:
    """A CommonMark closing fence for an opener of `fence_len` backticks: a line that is a run of
    >= fence_len backticks and nothing else (surrounding whitespace ignored)."""
    s = line.strip()
    return bool(s) and set(s) == {"`"} and len(s) >= fence_len


def fenced_block(content: str, info: str = "") -> str:
    """Wrap `content` in a BREAKOUT-SAFE Markdown code fence. The fence is a run of backticks one
    longer than the longest backtick run anywhere in the content (min 3), so an embedded ``` (or any
    backtick run — a captured request/response, tool output, PoC) can never close the block early and
    turn the rest of the document into live Markdown (corrupted headings/tables/ToC in the client PDF).
    Pairs with the variable-length fence parser above. Producer-side helper for any assembler that
    embeds captured evidence into a report."""
    content = "" if content is None else str(content)
    longest = max((len(m.group(0)) for m in re.finditer(r"`+", content)), default=0)
    fence = "`" * max(3, longest + 1)
    info = (info or "").strip()
    head = f"{fence}{info}" if info else fence
    body = content if (content == "" or content.endswith("\n")) else content + "\n"
    return f"{head}\n{body}{fence}\n"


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
        # fenced code — CommonMark variable-length fence: an opening run of N>=3 backticks is closed
        # ONLY by a line of >=N backticks, so a captured body containing a ``` line stays INSIDE the
        # panel instead of closing it early and spilling into live Markdown (see fenced_block()).
        m_fence = _FENCE_OPEN_RE.match(stripped)
        if m_fence:
            fence_len = len(m_fence.group(1))
            lang = m_fence.group(2).strip()
            body = []
            i += 1
            while i < n and not _fence_closes(lines[i], fence_len):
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
# Findings analysis -- PRESENTATION-ONLY. We never re-derive a severity or re-judge a finding: we only
# COUNT the finding sections the markdown already tagged (`[Severity] ... (RS-...)`) and lift the CVSS
# score the writeup already prints, so the overview stat-card + findings index re-flow existing facts.
# --------------------------------------------------------------------------------------------------
_CVSS_SCORE_RE = re.compile(r"\((\d{1,2}(?:\.\d)?)\)")


def finding_sections(model: ReportModel) -> list:
    """The sections the markdown already marked as findings (a severity was detected on the heading)."""
    return [s for s in model.sections if s.severity]


# A COMPOSITE / kill-chain finding composes already-counted findings; by the redstrike reporting
# convention it is EXCLUDED from the severity distribution + the numbered vulnerabilities index (it
# still gets its full writeup under Attack Chains). We detect it deterministically -- NOT by re-judging
# severity -- via the finding living under an "Attack Chains" / kill-chain H2 heading, the same signal
# the Executive Summary's own counts use.
_CHAIN_HEADING_RE = re.compile(r"\b(?:attack|kill)[\s-]*chain", re.IGNORECASE)


def _is_chain_heading(title: str) -> bool:
    return bool(_CHAIN_HEADING_RE.search(title or ""))


def counted_finding_sections(model: ReportModel) -> list:
    """Finding sections that COUNT toward the severity distribution + the numbered index: all findings
    EXCEPT composite/kill-chain ones (those under an 'Attack Chains'/kill-chain heading). Deterministic,
    presentation-only -- it never re-derives a severity, it only mirrors where the report filed each
    finding, so the stat card + index agree with the Executive Summary."""
    counted = []
    parent_is_chain = False
    for sec in model.sections:
        if sec.level <= 2:
            parent_is_chain = _is_chain_heading(sec.title)
        if sec.severity and not parent_is_chain:
            counted.append(sec)
    return counted


def severity_counts(findings: list) -> dict:
    """Count the given finding sections by severity (presentation-only -- no re-derivation)."""
    counts = {s: 0 for s in SEVERITIES}
    for sec in findings:
        if sec.severity in counts:
            counts[sec.severity] += 1
    return counts


def _finding_cvss(sec: "Section") -> str:
    """Lift the CVSS score the writeup already prints (first `(N.N)` after a 'CVSS' mention), or ''."""
    for blk in sec.blocks:
        for line in (blk.lines or []):
            if "CVSS" in line or "cvss" in line:
                m = _CVSS_SCORE_RE.search(line)
                if m:
                    return m.group(1)
        # a table cell might carry it too
        for row in (blk.rows or []):
            for cell in row:
                if "CVSS" in cell:
                    m = _CVSS_SCORE_RE.search(cell)
                    if m:
                        return m.group(1)
    return ""


# --------------------------------------------------------------------------------------------------
# Finding DETAIL re-flow -- PRESENTATION-ONLY. A finding's own metadata bullets (**CVSS:** / **CWE:** /
# **OWASP:** / **WSTG:** / **Affected:** / **Status:** / **ATT&CK:** ...) are re-flowed into (1) a row of
# tag pills and (2) a key/value DETAILS TABLE, and its prose bullets (**Summary:** / **Impact:** /
# **Reproduction:** / **Remediation:** ...) into labelled subsections. We NEVER invent a field: a row/pill
# appears only when the source carries it. A finding with no bold-label metadata yields structured=False,
# so the caller FALLS BACK to the plain block rendering for that finding (no crash, no fabrication).
# --------------------------------------------------------------------------------------------------
_KEY_LINE_RE = re.compile(r"^\*\*([^*]+?):\*\*\s*(.*)$")
_META_SPLIT_RE = re.compile(r"\s+[·|]\s+")          # middot / pipe metadata-pair separators
_CVSS_TAIL_RE = re.compile(r"\s*\((\d{1,2}(?:\.\d)?)\)\s*$")  # trailing "(9.8)" score on a CVSS vector


@dataclass
class FindingDetail:
    """A finding's metadata re-flowed for presentation: pill labels, details-table rows, a lead block set
    (the Summary, shown before the table with no heading), prose subsections, and non-labelled leftovers."""
    structured: bool = False
    pills: list = field(default_factory=list)        # list[str] tag-pill labels
    rows: list = field(default_factory=list)         # list[(label, value, kind)]  kind: text|mono|severity
    cvss_score: str = ""
    lead: list = field(default_factory=list)         # Block[] rendered before the table (no heading)
    subsections: list = field(default_factory=list)  # list[(heading, Block[])]
    trailing: list = field(default_factory=list)     # Block[] non-labelled leftovers


def _norm_key(k: str) -> str:
    return re.sub(r"\s+", " ", (k or "").strip().lower())


def _finding_meta_role(nkey: str):
    """Map a normalized metadata key to (role, default_label), or None when it is prose (-> a subsection)."""
    if nkey.startswith("cvss"):
        return ("cvss", "CVSS vector")
    if nkey.startswith("potential"):
        return ("potential", "Potential severity")
    if nkey == "cwe":
        return ("cwe", "CWE")
    if nkey == "owasp":
        return ("owasp", "OWASP")
    if nkey == "wstg":
        return ("wstg", "WSTG")
    if nkey in ("att&ck", "attack", "mitre att&ck", "mitre", "att&ck technique"):
        return ("attack", "ATT&CK")
    if nkey == "affected":
        return ("affected", "Affected")
    if nkey in ("endpoint", "endpoints"):
        return ("endpoint", "Endpoint")
    if nkey == "status":
        return ("status", "Status")
    if nkey in ("detected", "date", "detected/date"):
        return ("detected", "Detected")
    if nkey in ("attack type", "attack-type", "attack class"):
        return ("attacktype", "Attack type")
    if nkey == "likelihood":
        return ("likelihood", "Likelihood")
    if nkey == "confidence":
        return ("confidence", "Confidence")
    if nkey.startswith("iso"):
        return ("iso", None)       # label = the key itself (e.g. "ISO 27001:2022")
    if nkey.startswith("soc"):
        return ("soc", None)
    if nkey == "severity":
        return ("severity", "Severity")
    return None


def _reconstruct_finding_items(sec: "Section") -> list:
    """Walk a finding's blocks into logical labelled items [{'key','value','blocks','bullet'}]. A
    `**Key:** value` bullet opens an item; a following paragraph continues its value (or, once blocks are
    attached, appends to its blocks); a following ordered/table/code/quote block attaches to it. A
    non-labelled bullet / standalone paragraph becomes a key=None item (carried through verbatim)."""
    items = []
    cur = None
    for blk in sec.blocks:
        if blk.kind == "bullet":
            for line in blk.lines:
                m = _KEY_LINE_RE.match(line.strip())
                if m:
                    cur = {"key": m.group(1).strip(), "value": m.group(2).strip(), "blocks": [],
                           "bullet": False}
                else:
                    cur = {"key": None, "value": line.strip(), "blocks": [], "bullet": True}
                items.append(cur)
        elif blk.kind == "para":
            text = " ".join(x.strip() for x in blk.lines).strip()
            if cur is not None and cur["key"] is not None:
                if cur["blocks"]:
                    cur["blocks"].append(Block(kind="para", lines=[text]))
                else:
                    cur["value"] = (cur["value"] + " " + text).strip()
            else:
                cur = {"key": None, "value": text, "blocks": [], "bullet": False}
                items.append(cur)
        else:
            if cur is not None:
                cur["blocks"].append(blk)
            else:
                cur = {"key": None, "value": "", "blocks": [blk], "bullet": False}
                items.append(cur)
    return items


def extract_finding_detail(sec: "Section") -> "FindingDetail":
    """Re-flow a finding's own fields into a FindingDetail (pills + details table + subsections). Presentation
    only -- it mirrors what the markdown already carries and never re-derives a value. `structured` is False
    when the finding has no bold-label metadata, telling the caller to fall back to plain block rendering."""
    det = FindingDetail()
    roles = {}        # role -> (label, value)
    extra_rows = []   # (label, value) for recognized-as-metadata lines carrying an unknown sub-key
    lead_blocks = []
    trailing_bullets = []
    trailing_blocks = []

    for it in _reconstruct_finding_items(sec):
        key, val, blks = it["key"], (it["value"] or "").strip(), (it["blocks"] or [])
        if key is None:
            if it.get("bullet") and val:
                trailing_bullets.append(val)
            else:
                if val:
                    trailing_blocks.append(Block(kind="para", lines=[val]))
                trailing_blocks.extend(blks)
            continue
        nkey = _norm_key(key)
        if _finding_meta_role(nkey) is not None:
            # metadata line -> split into middot/pipe-separated **Key:** value pairs
            last = None
            for chunk in _META_SPLIT_RE.split(f"**{key}:** {val}"):
                pm = _KEY_LINE_RE.match(chunk.strip())
                if not pm:
                    if last is not None:
                        lab, cv = roles[last]
                        roles[last] = (lab, (cv + " · " + chunk.strip()).strip())
                    continue
                ck, cv = pm.group(1).strip(), pm.group(2).strip()
                crole = _finding_meta_role(_norm_key(ck))
                if crole is None:
                    extra_rows.append((ck, cv))   # faithful: keep an unknown field as its own row
                    last = None
                    continue
                rk, rlabel = crole
                roles[rk] = (rlabel if rlabel is not None else ck, cv)
                last = rk
            trailing_blocks.extend(blks)
        elif nkey in ("summary", "description", "overview"):
            if val:
                lead_blocks.append(Block(kind="para", lines=[val]))
            lead_blocks.extend(blks)
        else:
            body = ([Block(kind="para", lines=[val])] if val else []) + list(blks)
            det.subsections.append((key.strip(), body))

    meta_signals = {"cvss", "cwe", "owasp", "wstg", "affected", "endpoint", "status", "attacktype"}
    det.structured = any(r in roles for r in meta_signals)
    if not det.structured:
        return det

    det.cvss_score = _finding_cvss(sec)

    def _push(label):
        label = (label or "").strip()
        if label:
            det.pills.append(label)

    if "attacktype" in roles:
        _push(roles["attacktype"][1])
    if "cwe" in roles:
        m = re.search(r"CWE[-\s]?\d+", roles["cwe"][1], re.I)
        _push(m.group(0).replace(" ", "-").upper() if m else roles["cwe"][1])
    if "owasp" in roles:
        for part in re.split(r"\s*;\s*", roles["owasp"][1]):
            _push(part)
    if "wstg" in roles:
        for part in re.split(r"\s*;\s*", roles["wstg"][1]):
            _push(part)
    if "likelihood" in roles:
        _push("Likelihood: " + roles["likelihood"][1])
    if "confidence" in roles:
        _push("Confidence: " + roles["confidence"][1])

    if "attacktype" in roles:
        det.rows.append((roles["attacktype"][0], roles["attacktype"][1], "text"))
    det.rows.append(("Severity", "", "severity"))
    if "cvss" in roles:
        vector = _CVSS_TAIL_RE.sub("", roles["cvss"][1]).replace("`", "").strip()
        det.rows.append((roles["cvss"][0], vector, "mono"))
    for role in ("status", "detected"):
        if role in roles:
            det.rows.append((roles[role][0], roles[role][1], "text"))
    if "affected" in roles:
        det.rows.append((roles["affected"][0], roles["affected"][1], "mono"))
    elif "endpoint" in roles:
        det.rows.append((roles["endpoint"][0], roles["endpoint"][1], "mono"))
    if "potential" in roles:
        det.rows.append((roles["potential"][0], roles["potential"][1], "text"))
    for role in ("iso", "soc", "attack"):
        if role in roles:
            det.rows.append((roles[role][0], roles[role][1], "text"))
    det.rows.extend((lab, cv, "text") for lab, cv in extra_rows)

    det.lead = lead_blocks
    if trailing_bullets:
        det.trailing.append(Block(kind="bullet", lines=trailing_bullets))
    det.trailing.extend(trailing_blocks)
    return det


def _code_prompt_split(line: str):
    """Split a code line into (indent, has_prompt, rest). A leading shell `$` becomes a green prompt; the
    rest of the line stays light. Tabs are expanded so indentation survives in HTML/PDF/DOCX."""
    expanded = (line or "").replace("\t", "    ")
    stripped = expanded.lstrip(" ")
    indent = expanded[:len(expanded) - len(stripped)]
    if stripped == "$" or stripped.startswith("$ "):
        return indent, True, stripped[1:]
    return indent, False, expanded[len(indent):] if indent else expanded


_MONTHS = ("January", "February", "March", "April", "May", "June", "July", "August", "September",
           "October", "November", "December")


def _long_date(now: str) -> str:
    """'2026-11-13T...' -> 'November 13, 2026' (the cover's human date); pass through on any surprise."""
    m = re.match(r"^(\d{4})-(\d{2})-(\d{2})", now or "")
    if not m:
        return now or ""
    y, mo, d = int(m.group(1)), int(m.group(2)), int(m.group(3))
    if 1 <= mo <= 12:
        return f"{_MONTHS[mo - 1]} {d}, {y}"
    return now or ""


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
        return _code_block_html(block)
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


def _code_block_html(block: Block) -> str:
    """A fenced/block code panel rendered as a DARK 'command window' (near-black #0d1014, light mono text).
    An optional top header bar carries the fence's info-string label; a leading shell `$` turns green.
    INLINE single-backtick code is untouched -- it stays the light rounded pill from the `code` CSS rule."""
    head = (f'<div class="code-head">{_html.escape(block.lang)}</div>' if block.lang else "")
    body = "\n".join(_code_line_html(l) for l in (block.lines or [""]))
    return f'<div class="codeblock">{head}<pre class="code-body"><code>{body}</code></pre></div>'


def _code_line_html(line: str) -> str:
    indent, prompt, rest = _code_prompt_split(line)
    if prompt:
        return (_html.escape(indent) + '<span class="cmd-prompt">$</span>' + _html.escape(rest))
    return _html.escape(indent + rest)


def _tag_pills_html(pills: list) -> str:
    if not pills:
        return ""
    chips = "".join(f'<span class="tag-pill">{_html.escape(p)}</span>' for p in pills)
    return f'<div class="tag-row">{chips}</div>'


def _detail_table_html(sec: "Section", det: "FindingDetail") -> str:
    rows = []
    for label, value, kind in det.rows:
        if kind == "severity":
            cell = _sev_pill_html(sec.severity, det.cvss_score)
        elif kind == "mono":
            cell = f'<span class="mono">{_html.escape(value.replace("`", ""))}</span>'
        else:
            cell = inline_to_html(value)
        rows.append(f'<tr><th>{_html.escape(label)}</th><td>{cell}</td></tr>')
    return ('<table class="meta-table detail-table"><tbody>' + "".join(rows) + '</tbody></table>')


def _finding_body_html(sec: "Section") -> str:
    """The finding card body: a row of tag pills, an optional lead paragraph, the key/value details table,
    then the prose subsections as dashed-rule subheadings -- or the plain blocks when not structured."""
    det = extract_finding_detail(sec)
    if not det.structured:
        return "".join(_html_block(b) for b in sec.blocks)
    parts = [_tag_pills_html(det.pills)]
    parts.extend(_html_block(b) for b in det.lead)
    parts.append(_detail_table_html(sec, det))
    for heading, blocks in det.subsections:
        parts.append(f'<h4 class="finding-sub">{_html.escape(heading)}</h4>')
        parts.extend(_html_block(b) for b in blocks)
    parts.extend(_html_block(b) for b in det.trailing)
    return "".join(parts)


def _sev_pill_html(severity: str, cvss: str = "") -> str:
    """A severity PILL: a pale-tinted stadium chip with a coloured label and, when present, the CVSS score in
    the SAME colour after a thin tint divider -- measured 1:1 from the reference's findings-table / severity
    rows. Colours ride on inline custom props."""
    tint = SEVERITY_TINT.get(severity, "#eef1f5")
    txt = SEVERITY_CHIP_TEXT.get(severity, MUTED)
    divider = SEVERITY_PILL_DIVIDER.get(severity, "#dfe3e9")
    label = _html.escape(severity.capitalize())
    score = (f'<span class="pill-score">{_html.escape(cvss)}</span>' if cvss else "")
    return (f'<span class="sev-pill" style="--pill-bg:{tint};--pill-fg:{txt};--pill-div:{divider}">'
            f'<span class="pill-label">{label}</span>{score}</span>')


def _stat_card_html(findings: list) -> str:
    """The findings-overview stat card: a big total + a horizontal STACKED severity bar + a legend.
    Counts are a presentation-only tally of the findings already in the model (never re-derived)."""
    counts = severity_counts(findings)
    total = sum(counts.values())
    present = [(s, counts[s]) for s in SEVERITIES if counts[s] > 0]
    segs = "".join(
        f'<span class="seg" style="flex:{c};background:{SEVERITY_COLOR[s]}" '
        f'title="{c} {s}"></span>' for s, c in present)
    legend = "".join(
        f'<span class="leg"><span class="dot" style="background:{SEVERITY_COLOR[s]}"></span>'
        f'<strong>{c}</strong>&nbsp;{s.capitalize()}</span>' for s, c in present)
    return (
        '<div class="statcard">'
        f'<div class="stat-top"><span class="stat-total">{total}</span>'
        '<span class="stat-total-label">Total validated findings</span></div>'
        '<div class="stat-sub">Severity breakdown</div>'
        f'<div class="stat-bar">{segs}</div>'
        f'<div class="stat-legend">{legend}</div>'
        '</div>')


def _findings_index_html(findings: list) -> str:
    """A clean findings index: # | Finding | Severity (CVSS) pill. Values re-flow the model as-is."""
    rows = []
    for i, sec in enumerate(findings, 1):
        pill = _sev_pill_html(sec.severity, _finding_cvss(sec))
        fid = (f'<span class="idx-id">{_html.escape(sec.finding_id)}</span>' if sec.finding_id else "")
        link = f'<a href="#{sec.anchor}">{_html.escape(sec.title)}</a>'
        rows.append(f'<tr><td class="idx-n">{i}</td><td class="idx-f">{link}{fid}</td>'
                    f'<td class="idx-s">{pill}</td></tr>')
    return ('<table class="findings-index"><thead><tr><th>#</th><th>Finding</th>'
            '<th>Severity (CVSS)</th></tr></thead><tbody>' + "".join(rows) + '</tbody></table>')


def render_html(model: ReportModel, brand: BrandConfig | None = None, now: str | None = None) -> str:
    """A self-contained, branded, paginated HTML document: a dark dramatic cover, a Document-control
    page, a ToC, a findings overview (stat card + index) and risk-ordered finding cards. Print-ready
    (@page margins + running header/footer markers for print engines; page breaks per section)."""
    brand = brand or BrandConfig()
    now = now or _utc_now()
    toc = build_toc(model, brand.toc_max_depth)
    findings = finding_sections(model)        # all findings -> each gets its detailed writeup card
    counted = counted_finding_sections(model)  # excludes composite/kill-chain -> tally + numbered index

    # Document-control page -- the engagement metadata, moved OFF the cover onto a clean light table.
    if model.meta:
        meta_rows = "".join(
            f'<tr><th>{_html.escape(k)}</th><td>{inline_to_html(v)}</td></tr>'
            for k, v in model.meta.items())
        doc_control = (
            '<section class="docctl section-break">'
            '<h2 class="rule-h2">Document control</h2>'
            '<p class="lead">Engagement metadata for this report</p>'
            f'<table class="meta-table"><tbody>{meta_rows}</tbody></table>'
            '</section>')
    else:
        doc_control = ""

    toc_items = "".join(
        f'<li class="toc-l{e.level}"><a href="#{e.anchor}">'
        f'<span class="toc-num">{_html.escape(e.number)}</span>'
        f'<span class="toc-title">{_html.escape(e.title)}</span>'
        f'<span class="toc-dots"></span></a></li>'
        for e in toc)

    body_parts = []
    overview_emitted = not counted  # inject the overview once, when there are counted (non-composite) findings
    for blk in model.preamble:
        body_parts.append(_html_block(blk))
    for sec in model.sections:
        tag = f"h{min(sec.level, 6)}"
        brk = " section-break" if (brand.section_page_breaks and sec.level == 2) else ""
        if sec.severity:
            if not overview_emitted:  # first finding -> precede the risk-ordered cards with the overview
                body_parts.append('<section class="overview">'
                                  '<h3 class="rule-h3">Findings overview</h3>'
                                  + _stat_card_html(counted)
                                  + '<h3 class="rule-h3">Vulnerabilities</h3>'
                                  + _findings_index_html(counted) + '</section>')
                overview_emitted = True
            # a finding "card": a red-accent rounded header band (number + title + id + severity pill)
            # over a bordered body. Severity colours ride on CSS custom props (--sev / --sev-tint).
            color = SEVERITY_COLOR.get(sec.severity, brand.accent_color)
            tint = SEVERITY_TINT.get(sec.severity, "#eef1f5")
            fid = (f'<span class="finding-id">{_html.escape(sec.finding_id)}</span>'
                   if sec.finding_id else "")
            pill = _sev_pill_html(sec.severity, _finding_cvss(sec))
            badge = f'<span class="sev-badge">{pill}</span>'
            num = f'{_html.escape(sec.number)} ' if sec.number else ""
            heading = f'<span class="finding-title">{num}{_html.escape(sec.title)}</span>{fid}{badge}'
            body_parts.append(
                f'<section class="lvl{sec.level} finding{brk}" id="{sec.anchor}" '
                f'style="--sev:{color};--sev-tint:{tint}">'
                f'<div class="finding-head"><{tag}>{heading}</{tag}></div>'
                f'<div class="finding-body">{_finding_body_html(sec)}</div></section>')
        else:
            inner = "".join(_html_block(b) for b in sec.blocks)
            num = f'<span class="sec-num">{_html.escape(sec.number)}.</span> ' if sec.number else ""
            heading = f'{num}{_html.escape(sec.title)}'
            hcls = "rule-h2" if sec.level == 2 else ("rule-h3" if sec.level == 3 else "")
            body_parts.append(
                f'<section class="lvl{sec.level}{brk}" id="{sec.anchor}">'
                f'<{tag} class="{hcls}">{heading}</{tag}>{inner}</section>')

    css = (_inter_font_face_css() + _sans_font_face_css() + _mono_font_face_css()
           + _HTML_CSS.format(accent=brand.accent_color, mono=_MONO_STACK, mono_light=_MONO_LIGHT_STACK,
                              wordmark=_WORDMARK_STACK))
    short_conf = "Confidential"
    data_uri = _logo_data_uri(brand)
    if data_uri:
        cover_mark = f'<span class="cover-mark"><img src="{data_uri}" alt=""></span>'
        foot_mark = f'<span class="foot-mark"><img src="{data_uri}" alt=""></span>'
    else:
        cover_mark = '<span class="cover-mark"></span>'
        foot_mark = '<span class="foot-mark"></span>'
    return _HTML_SHELL.format(
        css=css,
        title=_html.escape(model.title),
        firm=_html.escape(brand.firm_name),
        firm_wordmark=_wordmark_html(brand.firm_name, brand.accent_color),
        subtitle=_html.escape(brand.firm_tagline),
        logo=_html.escape(brand.logo_text),
        cover_mark=cover_mark,
        foot_mark=foot_mark,
        classification=_html.escape(brand.confidentiality),
        short_conf=_html.escape(short_conf),
        date=_html.escape(_long_date(now)),
        doc_control=doc_control,
        toc_items=toc_items,
        body="".join(body_parts),
    )


_HTML_CSS = """
:root {{ --accent: {accent}; --ink: #2f3440; --strong: #111111; --muted: #8e94a1;
         --line: #ced1d8; --hair: #dee1e5; --bg: #ffffff; --soft: #f6f7f9; --head-fill: #f4f7fa; }}
* {{ box-sizing: border-box; }}
html, body {{ margin: 0; padding: 0; background: var(--bg); color: var(--ink);
    font-family: "Report Sans", "Inter", system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Helvetica, Arial, sans-serif;
    font-size: 10pt; line-height: 1.5; -webkit-font-smoothing: antialiased;
    text-rendering: optimizeLegibility; font-feature-settings: "kern" 1, "liga" 1, "calt" 1; }}
.content {{ max-width: 210mm; margin: 0 auto; padding: 26px 40px 64px; }}
a {{ color: var(--accent); text-decoration: none; }}
a:hover {{ text-decoration: underline; }}
p {{ margin: 0 0 12px; }}
.lead {{ color: var(--muted); margin: 6px 0 14px; }}
h1, h2, h3, h4 {{ color: var(--strong); line-height: 1.25; font-weight: 600; letter-spacing: -0.01em; }}
h2 {{ font-size: 1.62em; margin: 0.2em 0 0.7em; }}
h3 {{ font-size: 1.12em; margin: 1.3em 0 0.5em; }}
h4 {{ font-size: 0.96em; margin: 1.1em 0 0.4em; color: var(--strong); }}
.rule-h2 {{ padding-bottom: 10px; border-bottom: 2px solid var(--accent); }}
.rule-h3 {{ padding-bottom: 7px; border-bottom: 1px dashed var(--hair); }}
.sec-num {{ color: var(--strong); font-weight: 600; }}
strong {{ font-weight: 600; color: var(--strong); }}
code {{ font-family: {mono};
    background: #edf0f2; border: 1px solid #e4e7eb; color: #2f3440; padding: 1px 5px; border-radius: 5px; font-size: 0.85em; }}
pre {{ background: var(--soft); border: 1px solid var(--hair); border-radius: 7px;
    padding: 12px 14px; overflow-x: auto; line-height: 1.5; }}
pre code {{ background: none; border: 0; padding: 0; font-size: 0.84em; }}
ul, ol {{ margin: 8px 0; padding-left: 1.4em; }}
li {{ margin: 3px 0; }}
table {{ border-collapse: separate; border-spacing: 0; width: 100%; margin: 14px 0; font-size: 0.9em;
    border: 1px solid var(--line); border-radius: 9px; overflow: hidden; }}
th, td {{ border-bottom: 1px solid var(--line); border-right: 1px solid var(--line);
    padding: 10px 13px; text-align: left; vertical-align: top; color: var(--ink); }}
th:last-child, td:last-child {{ border-right: 0; }}
tbody tr:last-child td {{ border-bottom: 0; }}
thead th {{ background: var(--head-fill); color: var(--strong); font-weight: 600; }}
.meta-table th {{ background: var(--head-fill); color: var(--strong); font-weight: 600; width: 34%; }}
blockquote {{ margin: 12px 0; padding: 10px 16px; border-left: 3px solid var(--accent);
    background: var(--soft); color: var(--muted); border-radius: 0 6px 6px 0; }}
blockquote p {{ margin: 0; }}
/* severity pill (tinted stadium chip + coloured label + CVSS score in the same colour, tint divider) */
.sev-pill {{ display: inline-flex; align-items: center; gap: 7px; background: var(--pill-bg);
    border-radius: 999px; padding: 1.5px 7px; font-size: 0.72em; font-weight: 500; white-space: nowrap; }}
.sev-pill .pill-label {{ color: var(--pill-fg); }}
.sev-pill .pill-score {{ color: var(--pill-fg); font-weight: 500; position: relative; padding-left: 8px; }}
.sev-pill .pill-score::before {{ content: ""; position: absolute; left: 0; top: 50%;
    transform: translateY(-50%); width: 1px; height: 0.82em; background: var(--pill-div); }}
.finding-id {{ color: var(--muted); font-weight: 600; font-size: 0.74em; letter-spacing: .02em; }}
/* findings overview */
.statcard {{ border: 1px solid #e3e6ea; border-radius: 12px; padding: 24px 26px; margin: 8px 0 6px; }}
.stat-top {{ display: flex; align-items: baseline; gap: 12px; }}
.stat-total {{ font-size: 2.9em; font-weight: 700; color: var(--strong); line-height: 1; letter-spacing: -.02em; }}
.stat-total-label {{ color: var(--muted); font-size: 1em; }}
.stat-sub {{ color: var(--muted); font-size: 0.84em; margin: 18px 0 8px; }}
.stat-bar {{ display: flex; height: 12px; border-radius: 6px; overflow: hidden; gap: 2px; }}
.stat-bar .seg {{ display: block; }}
.stat-legend {{ display: flex; gap: 22px; margin-top: 14px; font-size: 0.86em; color: var(--ink); flex-wrap: wrap; }}
.leg {{ display: inline-flex; align-items: center; gap: 7px; }}
.leg .dot {{ width: 9px; height: 9px; border-radius: 50%; display: inline-block; }}
.findings-index .idx-n {{ color: var(--muted); text-align: center; width: 42px; }}
.findings-index .idx-f a {{ color: var(--strong); font-weight: 400; }}
.findings-index .idx-id {{ color: var(--muted); font-size: 0.78em; margin-left: 8px; }}
/* finding card (red-accent header band + bordered body) */
.finding {{ margin: 22px 0; border: 1px solid var(--accent); border-radius: 10px; overflow: hidden; background: #fff; }}
.finding .finding-head {{ background: #fdecec; padding: 12px 16px; }}
.finding .finding-head h3 {{ margin: 0; padding: 0; border: 0; font-size: 1.05em;
    display: flex; align-items: center; flex-wrap: wrap; gap: 8px; }}
.finding .finding-title {{ color: var(--accent); font-weight: 600; }}
.finding .finding-head .sev-badge {{ margin-left: auto; }}
.finding .finding-body {{ padding: 4px 16px 12px; }}
.finding .finding-body h4 {{ color: var(--strong); font-size: 0.9em; }}
/* finding detail: tag pills (light bordered chips) + key/value details table + prose subsections */
.tag-row {{ margin: 12px 0 4px; }}
.tag-pill {{ display: inline-block; border: 1px solid var(--line); color: var(--ink); background: #fff;
    border-radius: 999px; padding: 3px 11px; font-size: 0.76em; line-height: 1.5; margin: 0 6px 7px 0;
    white-space: nowrap; }}
.detail-table {{ margin: 12px 0 14px; }}
.detail-table th {{ width: 26%; white-space: nowrap; font-weight: 600; }}
.detail-table td .mono, span.mono {{ font-family: {mono}; font-size: 0.9em; color: var(--ink); }}
.finding .finding-sub {{ color: var(--strong); font-weight: 600; font-size: 0.96em; margin: 18px 0 8px;
    padding-bottom: 6px; border-bottom: 1px dashed var(--hair); }}
/* dark "command window" code block -- fenced/block code only; INLINE `code` stays a light pill.
   Flush outer margin (matches the reference's terminals); internal padding stays on .code-body/.code-head. */
.codeblock {{ margin: 6px 0; border-radius: 9px; overflow: hidden; background: #0d1014; }}
.codeblock .code-head {{ background: #23282f; color: #7d8590; padding: 9px 20px; font-size: 0.72em;
    font-family: {mono}; letter-spacing: .03em; }}
.codeblock pre.code-body {{ margin: 0; border: 0; border-radius: 0; background: #0d1014; color: #e6edf3;
    font-family: {mono_light}; font-weight: 200; padding: 16px 20px; font-size: 0.8em; line-height: 1.6;
    overflow-x: auto; }}
.codeblock pre.code-body code {{ background: none; border: 0; padding: 0; color: #e6edf3;
    font-family: {mono_light}; font-weight: 200; font-size: 1em; }}
.codeblock .cmd-prompt {{ color: #7ee787; font-weight: 600; }}
/* toc */
.toc ul {{ list-style: none; padding: 0; margin: 10px 0 0; }}
.toc li a {{ display: flex; align-items: baseline; text-decoration: none; color: var(--strong); padding: 6px 0; }}
.toc .toc-num {{ color: var(--strong); font-weight: 400; min-width: 2.6em; }}
.toc .toc-title {{ color: var(--strong); }}
.toc .toc-l3 a {{ padding-left: 1.8em; font-size: 0.96em; color: var(--ink); }}
.toc .toc-l3 .toc-num, .toc .toc-l3 .toc-title {{ color: var(--ink); font-weight: 400; }}
.toc .toc-dots {{ flex: 1; border-bottom: 1px dotted var(--line); margin: 0 8px; transform: translateY(-3px); }}
.toc li a::after {{ content: target-counter(attr(href url), page); color: var(--muted); }}
/* dark dramatic cover */
.cover {{ position: relative; width: 210mm; min-height: 297mm; margin: 0 auto; background: #0b0d10;
    color: #fff; display: flex; flex-direction: column; overflow: hidden; }}
.cover-top {{ background: #fff; padding: 20px 0; text-align: center; }}
.cover-brand {{ display: inline-flex; align-items: center; gap: 11px; font-weight: 700;
    font-family: {wordmark};
    font-size: 1.35em; color: #111; letter-spacing: -.01em; }}
.cover-mark {{ width: 28px; height: 28px; border-radius: 7px; background: var(--accent); display: inline-flex;
    overflow: hidden; align-items: center; justify-content: center;
    box-shadow: 0 1px 4px rgba(0,0,0,.25); }}
.cover-mark img {{ width: 100%; height: 100%; object-fit: cover; display: block; }}
.cover-foot .foot-brand {{ display: inline-flex; align-items: center; gap: 8px; }}
.cover-foot .foot-mark {{ width: 15px; height: 15px; border-radius: 4px; background: var(--accent);
    overflow: hidden; display: inline-flex; }}
.cover-foot .foot-mark img {{ width: 100%; height: 100%; object-fit: cover; display: block; }}
.cover-main {{ position: relative; flex: 1; padding: 70px 56px 56px; }}
.cover-grid {{ position: absolute; inset: 0;
    background-image: linear-gradient(rgba(255,255,255,.045) 1px, transparent 1px),
        linear-gradient(90deg, rgba(255,255,255,.045) 1px, transparent 1px);
    background-size: 30px 30px; }}
.cover-glow {{ position: absolute; left: 50%; bottom: -18%; transform: translateX(-50%);
    width: 150%; height: 70%;
    background: radial-gradient(ellipse at center, rgba(190,30,30,.55) 0%, rgba(190,30,30,.12) 42%, rgba(11,13,16,0) 68%); }}
.cover-inner {{ position: relative; }}
.cover-title {{ font-size: 3em; font-weight: 700; line-height: 1.08; margin: 0 0 16px; color: #fff; letter-spacing: -.022em; }}
.cover-sub {{ color: rgba(255,255,255,.86); font-size: 1.08em; margin: 0 0 22px; }}
.cover-rule {{ border-top: 1px solid rgba(255,255,255,.22); max-width: 520px; margin: 0 0 18px; }}
.cover-by {{ color: #fff; font-size: 1em; }}
.cover-date {{ color: rgba(255,255,255,.8); font-size: 1em; margin-top: 2px; }}
.cover-badge {{ position: absolute; left: 50%; bottom: 80px; transform: translateX(-50%);
    border: 1px dashed var(--accent); color: var(--accent); font-weight: 600; letter-spacing: .22em;
    font-size: 0.72em; padding: 11px 26px; border-radius: 4px; text-transform: uppercase; white-space: nowrap; }}
.cover-foot {{ background: #fff; color: #6b7280; display: flex; justify-content: space-between;
    padding: 14px 56px; border-top: 1px solid #e5e7eb; font-size: 0.78em; }}
/* running header / footer (print engines) */
.run {{ position: absolute; left: -9999px; font-size: 8pt; color: var(--muted); }}
.rh-conf {{ color: var(--accent); }}
.rf-wordmark {{ font-weight: 700; font-family: {wordmark}; color: var(--strong); }}
@media print {{
    .content {{ max-width: none; margin: 0; padding: 0; }}
    .section-break {{ break-before: page; page-break-before: always; }}
    .cover {{ break-after: page; page-break-after: always; width: auto; min-height: 0; height: 100%; }}
    .finding {{ break-inside: avoid; }}
    .statcard {{ break-inside: avoid; }}
    a {{ color: var(--strong); }}
    .toc li a {{ color: var(--strong); }}
    .run {{ position: running(_rh); }}
    .rh-l {{ position: running(_rhl); }}
    .rh-r {{ position: running(_rhr); }}
    .rf-l {{ position: running(_rfl); }}
}}
@page {{ size: A4; margin: 24mm 10.6mm 20mm;
    @top-left {{ content: element(_rhl); }}
    @top-right {{ content: element(_rhr); }}
    @bottom-left {{ content: element(_rfl); }}
    @bottom-right {{ content: counter(page); font-family: "Report Sans"; font-size: 8pt; color: #8e94a1; }} }}
@page :first {{ margin: 0;
    @top-left {{ content: none; }} @top-right {{ content: none; }}
    @bottom-left {{ content: none; }} @bottom-right {{ content: none; }} }}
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
<div class="run rh-l">{firm}</div>
<div class="run rh-r">{title} <span class="rh-conf">&#124; {short_conf}</span></div>
<div class="run rf-l rf-wordmark">{firm_wordmark}</div>
<!-- DARK COVER -->
<section class="cover">
  <div class="cover-top"><span class="cover-brand">{cover_mark}{firm_wordmark}</span></div>
  <div class="cover-main">
    <div class="cover-grid"></div>
    <div class="cover-glow"></div>
    <div class="cover-inner">
      <h1 class="cover-title">{title}</h1>
      <div class="cover-sub">{subtitle}</div>
      <div class="cover-rule"></div>
      <div class="cover-by">Created by {firm}</div>
      <div class="cover-date">{date}</div>
    </div>
    <div class="cover-badge">{classification}</div>
  </div>
  <div class="cover-foot"><span class="foot-brand">{foot_mark}&#169; {firm}</span><span>{short_conf}</span></div>
</section>
<div class="content">
  {doc_control}
  <!-- TABLE OF CONTENTS -->
  <section class="toc section-break">
    <h2 class="rule-h2">Table of Contents</h2>
    <ul>{toc_items}</ul>
  </section>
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
    css = (_inter_font_face_css() + _sans_font_face_css() + _mono_font_face_css()
           + _LETTER_CSS.format(primary=brand.primary_color, accent=brand.accent_color,
                                wordmark=_WORDMARK_STACK))
    data_uri = _logo_data_uri(brand)
    if data_uri:
        logo_html = (f'<div class="logo"><span class="mark"><img src="{data_uri}" alt=""></span>'
                     f'{_html.escape(brand.logo_text)}</div>')
    else:
        logo_html = f'<div class="logo text-only">{_html.escape(brand.logo_text)}</div>'
    return _LETTER_SHELL.format(
        css=css,
        title=_html.escape(model.title or spec.title),
        firm=_html.escape(brand.firm_name),
        tagline=_html.escape(brand.firm_tagline),
        logo=logo_html,
        letterhead=_html.escape(brand.letterhead),
        classification=_html.escape(brand.confidentiality),
        footer_note=_html.escape(brand.footer_note),
        date=_html.escape(_date_only(now)),
        addressee=_html.escape(brand.letter_addressee),
        signatory=_html.escape(brand.letter_signatory),
        body=_letter_body_html(model),
    )


_LETTER_CSS = """
:root {{ --primary: {primary}; --accent: {accent}; --ink: #2f3440; --muted: #8e94a1;
         --line: #ced1d8; --bg: #ffffff; --soft: #f6f7f9; }}
* {{ box-sizing: border-box; }}
html, body {{ margin: 0; padding: 0; background: var(--bg); color: var(--ink);
    font-family: "Report Sans", "Inter", system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Helvetica, Arial, sans-serif;
    font-size: 10.5pt; line-height: 1.5; -webkit-font-smoothing: antialiased;
    text-rendering: optimizeLegibility; font-feature-settings: "kern" 1, "liga" 1; }}
.page {{ max-width: 760px; margin: 0 auto; padding: 32px 44px 96px; }}
a {{ color: var(--accent); text-decoration: none; }}
p {{ margin: 0 0 12px; }}
strong {{ font-weight: 600; }}
code {{ font-family: "Source Code Pro", "SFMono-Regular", "SF Mono", Menlo, Consolas, "DejaVu Sans Mono", "Liberation Mono", "Courier New", monospace;
    background: #edf0f2; border: 1px solid #e4e7eb; color: #2f3440; padding: 1px 5px; border-radius: 5px; font-size: 0.86em; }}
table {{ border-collapse: collapse; width: 100%; margin: 12px 0; font-size: 0.92em; }}
th, td {{ border: 1px solid var(--line); padding: 8px 11px; text-align: left; vertical-align: top; }}
thead th {{ background: var(--soft); color: var(--primary); font-weight: 600; }}
blockquote {{ margin: 12px 0; padding: 10px 16px; border-left: 3px solid var(--accent);
    background: var(--soft); color: var(--muted); border-radius: 0 6px 6px 0; }}
.letterhead {{ display: flex; justify-content: space-between; align-items: center;
    border-bottom: 2px solid var(--accent); padding-bottom: 14px; }}
.letterhead .logo {{ display: inline-flex; align-items: center; gap: 10px; font-weight: 700;
    font-family: {wordmark};
    color: var(--primary); letter-spacing: -.01em; font-size: 1.05em; }}
.letterhead .logo .mark {{ width: 30px; height: 30px; border-radius: 7px; overflow: hidden;
    background: var(--accent); display: inline-flex; align-items: center; justify-content: center; }}
.letterhead .logo .mark img {{ width: 100%; height: 100%; object-fit: cover; display: block; }}
.letterhead .logo.text-only {{ border: 1px dashed var(--muted); color: var(--muted);
    padding: 9px 15px; letter-spacing: .12em; border-radius: 6px; font-size: .88em; }}
.letterhead .firm {{ text-align: right; }}
.letterhead .firm .name {{ font-size: 1.2em; font-weight: 700; font-family: {wordmark};
    color: var(--primary); letter-spacing: -.01em; }}
.letterhead .firm .tag {{ color: var(--muted); font-size: 0.86em; margin-top: 2px; }}
.letterhead-line {{ color: var(--muted); font-size: 0.8em; margin-top: 8px; }}
.letter-date {{ text-align: right; color: var(--muted); margin-top: 22px; }}
.addressee {{ margin: 16px 0 6px; white-space: pre-line; }}
.classification {{ display: inline-block; border: 1.5px dashed var(--accent); color: var(--accent); font-weight: 700;
    letter-spacing: .14em; padding: 5px 13px; border-radius: 5px; font-size: 0.72em; margin-top: 10px; text-transform: uppercase; }}
.letter-title {{ color: var(--primary); font-size: 1.6em; font-weight: 700; letter-spacing: -.02em; margin: 18px 0 8px; }}
.letter-h {{ color: var(--primary); font-weight: 600; margin-top: 1.3em; }}
.letter-body {{ margin-top: 8px; }}
.signature {{ margin-top: 52px; }}
.signature .sig-line {{ width: 280px; border-bottom: 1px solid var(--ink); height: 30px; }}
.signature .sig-name {{ margin-top: 6px; font-weight: 600; }}
.page-footer {{ position: fixed; bottom: 6mm; left: 0; right: 0; text-align: center;
    color: var(--muted); font-size: 0.68em; letter-spacing: .02em; }}
@media print {{
    .page {{ max-width: none; margin: 0; padding: 0; }}
    a {{ color: var(--ink); }}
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
    {logo}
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
_DOCX_LOGO_RID = "rId3"      # relationship id for the (optional) inline brand-logo image


def _docx_image_run(rel_id: str, size_pt: float) -> str:
    """An inline brand-logo image run (a square, rounded-corner picture) sized `size_pt` points, referencing
    the image relationship `rel_id`. Namespaces are declared on the drawing (wp/a/pic); r: is on the root."""
    emu = int(round(size_pt * 12700))
    return (
        '<w:r><w:drawing>'
        '<wp:inline distT="0" distB="0" distL="0" distR="0" '
        'xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing">'
        f'<wp:extent cx="{emu}" cy="{emu}"/>'
        '<wp:effectExtent l="0" t="0" r="0" b="0"/>'
        '<wp:docPr id="1" name="Logo"/>'
        '<a:graphic xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
        '<a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture">'
        '<pic:pic xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture">'
        '<pic:nvPicPr><pic:cNvPr id="1" name="logo"/><pic:cNvPicPr/></pic:nvPicPr>'
        f'<pic:blipFill><a:blip r:embed="{rel_id}"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill>'
        f'<pic:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="{emu}" cy="{emu}"/></a:xfrm>'
        '<a:prstGeom prst="roundRect"><a:avLst><a:gd name="adj" fmla="val 16000"/></a:avLst></a:prstGeom>'
        '</pic:spPr></pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing></w:r>')


def _wt(text: str) -> str:
    """A <w:r><w:t> run with space preserved (text XML-escaped)."""
    return f'<w:r><w:t xml:space="preserve">{_xml_escape(text)}</w:t></w:r>'


def _run(text: str, bold: bool = False, mono: bool = False, color: str | None = None,
         shade: str | None = None, font: str | None = None) -> str:
    rpr = []
    if bold:
        rpr.append("<w:b/>")
    if mono:
        rpr.append(f'<w:rFonts w:ascii="{_DOCX_MONO_FONT}" w:hAnsi="{_DOCX_MONO_FONT}" '
                   f'w:cs="{_DOCX_MONO_FONT}"/>')
    elif font:  # a specific run font (e.g. the Inter brand wordmark), reader-supplied like the body font
        rpr.append(f'<w:rFonts w:ascii="{font}" w:hAnsi="{font}" w:cs="{font}"/>')
    if color:
        rpr.append(f'<w:color w:val="{color.lstrip("#")}"/>')
    if shade:  # inline highlight (e.g. the light-grey inline-code pill)
        rpr.append(f'<w:shd w:val="clear" w:color="auto" w:fill="{shade.lstrip("#").upper()}"/>')
    rpr_xml = f"<w:rPr>{''.join(rpr)}</w:rPr>" if rpr else ""
    return f'<w:r>{rpr_xml}<w:t xml:space="preserve">{_xml_escape(text)}</w:t></w:r>'


def _wordmark_runs_docx(firm_name: str, accent: str, head_color: str | None = None) -> str:
    """The firm wordmark as DOCX runs: BOLD dark head + BOLD accent trailing token (e.g. 'Redstrike ' + red
    'AI'). `head_color` colours the head explicitly; omit it to inherit the paragraph style's colour."""
    head, last = _split_wordmark(firm_name)
    runs = _run(head, bold=True, color=head_color, font=_DOCX_WORDMARK_FONT)
    if last:
        runs += _run(last, bold=True, color=accent, font=_DOCX_WORDMARK_FONT)
    return runs


def _inline_runs_docx(text: str) -> str:
    """Render inline markdown of one line to WordprocessingML runs (bold / code / link-as-text)."""
    out = []
    for kind, payload, href in parse_inline(text):
        if kind == "bold":
            out.append(_run(payload, bold=True))
        elif kind == "code":
            out.append(_run(payload, mono=True, color=INLINE_CODE_FG, shade=INLINE_CODE_BG))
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
    # thin cool-grey grid (not a heavy rule) + a touch of inner cell padding.
    borders = ("<w:tblBorders>"
               + "".join(f'<w:{e} w:val="single" w:sz="4" w:space="0" w:color="CED1D8"/>'
                         for e in ("top", "left", "bottom", "right", "insideH", "insideV"))
               + "</w:tblBorders>")
    cell_mar = ('<w:tblCellMar><w:top w:w="60" w:type="dxa"/><w:left w:w="108" w:type="dxa"/>'
                '<w:bottom w:w="60" w:type="dxa"/><w:right w:w="108" w:type="dxa"/></w:tblCellMar>')
    tbl_pr = f'<w:tblPr><w:tblW w:w="0" w:type="auto"/>{borders}{cell_mar}</w:tblPr>'
    out = [f"<w:tbl>{tbl_pr}<w:tblGrid>{grid}</w:tblGrid>"]
    # compact cell paragraph (no inter-row spacing inflation from the Normal style)
    cell_ppr = '<w:pPr><w:spacing w:before="20" w:after="20" w:line="252" w:lineRule="auto"/></w:pPr>'
    for ri, row in enumerate(rows):
        cells = list(row) + [""] * (cols - len(row))
        tr_pr = "<w:trPr><w:tblHeader/></w:trPr>" if ri == 0 else ""
        tcs = []
        for cell in cells:
            if ri == 0:
                shade = '<w:shd w:val="clear" w:color="auto" w:fill="F4F7FA"/>'  # light header band
                runs = _run(cell, bold=True, color="111111")                     # near-black text, bold
            else:
                shade = ('<w:shd w:val="clear" w:color="auto" w:fill="FAFBFC"/>'  # subtle zebra
                         if ri % 2 == 0 else "")
                runs = _inline_runs_docx(cell)
            tcs.append(f'<w:tc><w:tcPr><w:tcW w:w="0" w:type="auto"/>{shade}</w:tcPr>'
                       f"<w:p>{cell_ppr}{runs}</w:p></w:tc>")
        out.append(f"<w:tr>{tr_pr}{''.join(tcs)}</w:tr>")
    out.append("</w:tbl>")
    # a trailing empty paragraph keeps Word happy after a table
    out.append("<w:p/>")
    return "".join(out)


def _block_to_docx(block: Block) -> str:
    if block.kind == "para":
        # Join soft-wrapped source lines into one paragraph so Word's paragraph space-after separates
        # real paragraphs (not every wrapped line), matching the PDF/HTML rhythm.
        return _para(_inline_runs_docx(" ".join(block.lines)))
    if block.kind in ("bullet", "ordered"):
        style = "ListBullet" if block.kind == "bullet" else "ListNumber"
        return "".join(_para(_inline_runs_docx(l), style=style) for l in block.lines)
    if block.kind == "blockquote":
        return _para(_inline_runs_docx(" ".join(block.lines)), style="Quote")
    if block.kind == "code":
        return _docx_dark_code(block)
    if block.kind == "table":
        return _docx_table(block.rows)
    return ""


def _codedark_run(text: str, color: str) -> str:
    """A thin ExtraLight mono run on the dark code panel (color is a 6-hex, no '#'). Names the ExtraLight
    instance so a reader with the Source Code Pro family installed renders the thin terminal weight; the
    reader's font substitution supplies a monospace otherwise."""
    if not text:
        return ""
    return (f'<w:r><w:rPr><w:rFonts w:ascii="{_DOCX_MONO_LIGHT_FONT}" w:hAnsi="{_DOCX_MONO_LIGHT_FONT}" '
            f'w:cs="{_DOCX_MONO_LIGHT_FONT}"/>'
            f'<w:color w:val="{color}"/><w:sz w:val="18"/></w:rPr>'
            f'<w:t xml:space="preserve">{_xml_escape(text)}</w:t></w:r>')


def _docx_dark_code(block: Block) -> str:
    """Approximate the dark 'command window': a near-black shaded paragraph per line with light mono runs
    (#E6EDF3), an optional dim-grey label bar (#23282F / #7D8590), and a green leading shell `$` (#7EE787).
    Inline code is untouched elsewhere -- only fenced/block code is darkened."""
    out = []
    if block.lang:
        hp = ('<w:pPr><w:shd w:val="clear" w:color="auto" w:fill="23282F"/>'
              '<w:spacing w:before="40" w:after="0" w:line="240" w:lineRule="auto"/></w:pPr>')
        out.append(f"<w:p>{hp}{_codedark_run(block.lang, '7D8590')}</w:p>")
    body_ppr = ('<w:pPr><w:shd w:val="clear" w:color="auto" w:fill="0D1014"/>'
                '<w:spacing w:before="0" w:after="0" w:line="252" w:lineRule="auto"/></w:pPr>')
    for line in (block.lines or [""]):
        indent, prompt, rest = _code_prompt_split(line)
        if prompt:
            runs = _codedark_run(indent, "E6EDF3") + _codedark_run("$", "7EE787") + _codedark_run(rest, "E6EDF3")
        else:
            runs = _codedark_run(indent + rest, "E6EDF3") or _codedark_run(" ", "0D1014")
        out.append(f"<w:p>{body_ppr}{runs}</w:p>")
    out.append("<w:p/>")
    return "".join(out)


def _docx_tag_pills(pills: list) -> str:
    """A finding's tag pills as a paragraph of light shaded runs (approximating the bordered chips)."""
    runs = []
    for p in pills:
        runs.append('<w:r><w:rPr><w:shd w:val="clear" w:color="auto" w:fill="EEF1F5"/>'
                    '<w:color w:val="2F3440"/><w:sz w:val="16"/></w:rPr>'
                    f'<w:t xml:space="preserve">  {_xml_escape(p)}  </w:t></w:r>')
        runs.append(_run("  "))
    return _para("".join(runs))


def _docx_detail_table(sec: "Section", det: "FindingDetail") -> str:
    """The finding details as a 2-column key/value table (shaded key column, mono / severity value cells)."""
    borders = ("<w:tblBorders>"
               + "".join(f'<w:{e} w:val="single" w:sz="4" w:space="0" w:color="CED1D8"/>'
                         for e in ("top", "left", "bottom", "right", "insideH", "insideV"))
               + "</w:tblBorders>")
    cell_mar = ('<w:tblCellMar><w:top w:w="60" w:type="dxa"/><w:left w:w="108" w:type="dxa"/>'
                '<w:bottom w:w="60" w:type="dxa"/><w:right w:w="108" w:type="dxa"/></w:tblCellMar>')
    tbl_pr = f'<w:tblPr><w:tblW w:w="0" w:type="auto"/>{borders}{cell_mar}</w:tblPr>'
    grid = '<w:gridCol w:w="2600"/><w:gridCol w:w="6600"/>'
    cell_ppr = '<w:pPr><w:spacing w:before="20" w:after="20" w:line="252" w:lineRule="auto"/></w:pPr>'
    out = [f"<w:tbl>{tbl_pr}<w:tblGrid>{grid}</w:tblGrid>"]
    for label, value, kind in det.rows:
        key_shade = '<w:shd w:val="clear" w:color="auto" w:fill="F4F7FA"/>'
        key_runs = _run(label, bold=True, color="111111")
        if kind == "severity":
            score = ("   " + det.cvss_score) if det.cvss_score else ""
            fg = (SEVERITY_CHIP_TEXT.get(sec.severity) or "#8e94a1").lstrip("#")
            val_runs = _run(sec.severity.capitalize() + score, bold=True, color="#" + fg)
        elif kind == "mono":
            val_runs = _run(value.replace("`", ""), mono=True)
        else:
            val_runs = _inline_runs_docx(value)
        out.append(
            f'<w:tr><w:tc><w:tcPr><w:tcW w:w="2600" w:type="dxa"/>{key_shade}</w:tcPr>'
            f'<w:p>{cell_ppr}{key_runs}</w:p></w:tc>'
            f'<w:tc><w:tcPr><w:tcW w:w="6600" w:type="dxa"/></w:tcPr>'
            f'<w:p>{cell_ppr}{val_runs}</w:p></w:tc></w:tr>')
    out.append("</w:tbl><w:p/>")
    return "".join(out)


def _docx_finding_body(sec: "Section") -> str:
    """A finding's DOCX body: tag pills + the details table + prose subsections (Heading3), or the plain
    blocks when the finding has no structured metadata (graceful fallback)."""
    det = extract_finding_detail(sec)
    if not det.structured:
        return "".join(_block_to_docx(b) for b in sec.blocks)
    out = []
    if det.pills:
        out.append(_docx_tag_pills(det.pills))
    for b in det.lead:
        out.append(_block_to_docx(b))
    out.append(_docx_detail_table(sec, det))
    for heading, blocks in det.subsections:
        out.append(_text_para(heading, style="Heading3"))
        for b in blocks:
            out.append(_block_to_docx(b))
    for b in det.trailing:
        out.append(_block_to_docx(b))
    return "".join(out)


def build_docx_document_xml(model: ReportModel, brand: BrandConfig, now: str,
                            logo_rid: str | None = None) -> str:
    toc = build_toc(model, brand.toc_max_depth)
    parts = []
    # --- cover ---
    if logo_rid:
        parts.append(_para(_docx_image_run(logo_rid, 46), jc="center"))
    else:
        parts.append(_text_para(brand.logo_text, jc="center"))
    parts.append(_para(_wordmark_runs_docx(brand.firm_name, brand.accent_color),
                       style="Title", jc="center"))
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
            parts.append(_docx_finding_heading(sec, style, pbb))
            parts.append(_docx_finding_body(sec))
        else:
            label = f"{sec.number}  {sec.title}" if sec.number else sec.title
            parts.append(_text_para(label, style=style, page_break_before=pbb))
            for blk in sec.blocks:
                parts.append(_block_to_docx(blk))
    return _docx_document(parts)


def _docx_finding_heading(sec: "Section", style: str, pbb: bool) -> str:
    """A finding heading as a clean 'card header': a pale-red shaded band with a red accent border, the
    section number + title in the red accent, the finding id, and a coloured severity label."""
    accent = "ED2626"          # red accent (matches the house-style finding card)
    tint = "FDECEC"            # pale red band
    sev_hex = (SEVERITY_CHIP_TEXT.get(sec.severity) or "#8e94a1").lstrip("#").upper()
    num = f"{sec.number}   " if sec.number else ""
    runs = (_run(f"{num}{sec.title}", bold=True, color=accent)
            + (_run(f"    {sec.finding_id}", color="8E94A1") if sec.finding_id else "")
            + _run("     ")
            + _run(sec.severity.capitalize(), bold=True, color="#" + sev_hex))
    # pPr children MUST follow the schema order: pStyle, pageBreakBefore, pBdr, shd, spacing, ind.
    ppr = (
        '<w:pPr>'
        f'<w:pStyle w:val="{style}"/>'
        + ("<w:pageBreakBefore/>" if pbb else "")
        + '<w:pBdr>'  # CT_PBdr order: top, left, bottom, right
          f'<w:top w:val="single" w:sz="6" w:space="6" w:color="{accent}"/>'
          f'<w:left w:val="single" w:sz="6" w:space="8" w:color="{accent}"/>'
          f'<w:bottom w:val="single" w:sz="6" w:space="6" w:color="{accent}"/>'
          f'<w:right w:val="single" w:sz="6" w:space="6" w:color="{accent}"/>'
          '</w:pBdr>'
        + f'<w:shd w:val="clear" w:color="auto" w:fill="{tint}"/>'
        + '<w:spacing w:before="220" w:after="100"/>'
        + '<w:ind w:left="130" w:right="130"/>'
        + '</w:pPr>')
    return f"<w:p>{ppr}{runs}</w:p>"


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
                                   spec: "DocSpec | None" = None, logo_rid: str | None = None) -> str:
    """The attestation/letter layout as WordprocessingML: letterhead + date + addressee + body (preamble +
    any flat sections) + a signature block. No cover, no ToC, no section numbering."""
    spec = spec or DOC_SPECS["attestation"]
    parts = []
    # --- letterhead ---
    if logo_rid:
        parts.append(_para(_docx_image_run(logo_rid, 34)))
    parts.append(_para(_wordmark_runs_docx(brand.firm_name, brand.accent_color,
                                           head_color=brand.primary_color)))
    parts.append(_text_para(brand.firm_tagline))
    if not logo_rid:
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


# The DOCX names the bundled grotesque (Report Sans) as the document font (the reader supplies the glyphs).
# A clean monospace (Source Code Pro) is named for code + evidence. Heading colours track the brand primary.
_DOCX_STYLES = f'''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:styles xmlns:w="{_W}">
  <w:docDefaults><w:rPrDefault><w:rPr>
    <w:rFonts w:ascii="{_DOCX_SANS_FONT}" w:hAnsi="{_DOCX_SANS_FONT}" w:cs="{_DOCX_SANS_FONT}"/><w:color w:val="2F3440"/><w:sz w:val="19"/>
  </w:rPr></w:rPrDefault></w:docDefaults>
  <w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/>
    <w:pPr><w:spacing w:after="240" w:line="360" w:lineRule="auto"/></w:pPr></w:style>
  <w:style w:type="paragraph" w:styleId="Title"><w:name w:val="Title"/><w:basedOn w:val="Normal"/>
    <w:pPr><w:spacing w:before="240" w:after="120"/></w:pPr>
    <w:rPr><w:b/><w:color w:val="111111"/><w:spacing w:val="-6"/><w:sz w:val="52"/></w:rPr></w:style>
  <w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/><w:basedOn w:val="Normal"/>
    <w:pPr><w:keepNext/><w:pBdr><w:bottom w:val="single" w:sz="14" w:space="4" w:color="ED2626"/></w:pBdr><w:spacing w:before="260" w:after="80"/><w:outlineLvl w:val="0"/></w:pPr>
    <w:rPr><w:b/><w:color w:val="111111"/><w:sz w:val="32"/></w:rPr></w:style>
  <w:style w:type="paragraph" w:styleId="Heading2"><w:name w:val="heading 2"/><w:basedOn w:val="Normal"/>
    <w:pPr><w:keepNext/><w:pBdr><w:bottom w:val="single" w:sz="12" w:space="4" w:color="ED2626"/></w:pBdr><w:spacing w:before="220" w:after="60"/><w:outlineLvl w:val="1"/></w:pPr>
    <w:rPr><w:b/><w:color w:val="111111"/><w:sz w:val="27"/></w:rPr></w:style>
  <w:style w:type="paragraph" w:styleId="Heading3"><w:name w:val="heading 3"/><w:basedOn w:val="Normal"/>
    <w:pPr><w:keepNext/><w:pBdr><w:bottom w:val="dashed" w:sz="4" w:space="2" w:color="DEE1E5"/></w:pBdr><w:spacing w:before="180" w:after="40"/><w:outlineLvl w:val="2"/></w:pPr>
    <w:rPr><w:b/><w:color w:val="111111"/><w:sz w:val="23"/></w:rPr></w:style>
  <w:style w:type="paragraph" w:styleId="Quote"><w:name w:val="Quote"/><w:basedOn w:val="Normal"/>
    <w:pPr><w:pBdr><w:left w:val="single" w:sz="18" w:space="8" w:color="ED2626"/></w:pBdr><w:ind w:left="454"/></w:pPr>
    <w:rPr><w:i/><w:color w:val="8E94A1"/></w:rPr></w:style>
  <w:style w:type="paragraph" w:styleId="CodeBlock"><w:name w:val="Code Block"/><w:basedOn w:val="Normal"/>
    <w:pPr><w:shd w:val="clear" w:color="auto" w:fill="F6F7F9"/><w:spacing w:after="0" w:line="252" w:lineRule="auto"/></w:pPr>
    <w:rPr><w:rFonts w:ascii="{_DOCX_MONO_FONT}" w:hAnsi="{_DOCX_MONO_FONT}" w:cs="{_DOCX_MONO_FONT}"/><w:sz w:val="19"/></w:rPr></w:style>
  <w:style w:type="paragraph" w:styleId="ListBullet"><w:name w:val="List Bullet"/><w:basedOn w:val="Normal"/>
    <w:pPr><w:spacing w:after="40"/><w:ind w:left="454" w:hanging="227"/></w:pPr></w:style>
  <w:style w:type="paragraph" w:styleId="ListNumber"><w:name w:val="List Number"/><w:basedOn w:val="Normal"/>
    <w:pPr><w:spacing w:after="40"/><w:ind w:left="454" w:hanging="227"/></w:pPr></w:style>
</w:styles>'''

_DOCX_FOOTER = f'''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:ftr xmlns:w="{_W}">
  <w:p><w:pPr><w:jc w:val="center"/></w:pPr>
    <w:r><w:rPr><w:color w:val="8E94A1"/><w:sz w:val="16"/></w:rPr><w:t xml:space="preserve">Page </w:t></w:r>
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


def _docx_package(document_xml: str, logo=None) -> bytes:
    """Zip the fixed WordprocessingML parts around one document.xml body (shared by every doc type). When
    `logo` is a (bytes, ext) tuple, the raster logo is added as word/media/logo.<ext> with its content-type
    default + image relationship, so an inline image run referencing _DOCX_LOGO_RID resolves."""
    cts, doc_rels = _DOCX_CONTENT_TYPES, _DOCX_DOC_RELS
    if logo:
        raw, ext = logo
        mime = "image/jpeg" if ext in ("jpg", "jpeg") else f"image/{ext}"
        cts = cts.replace(
            '<Default Extension="xml" ContentType="application/xml"/>',
            '<Default Extension="xml" ContentType="application/xml"/>\n'
            f'  <Default Extension="{ext}" ContentType="{mime}"/>')
        doc_rels = doc_rels.replace(
            '</Relationships>',
            f'  <Relationship Id="{_DOCX_LOGO_RID}" '
            'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" '
            f'Target="media/logo.{ext}"/>\n</Relationships>')
    buf = BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", cts)
        z.writestr("_rels/.rels", _DOCX_ROOT_RELS)
        z.writestr("word/document.xml", document_xml)
        z.writestr("word/_rels/document.xml.rels", doc_rels)
        z.writestr("word/styles.xml", _DOCX_STYLES)
        z.writestr("word/footer1.xml", _DOCX_FOOTER)
        if logo:
            z.writestr(f"word/media/logo.{logo[1]}", logo[0])
    return buf.getvalue()


def render_docx_bytes(model: ReportModel, brand: BrandConfig | None = None, now: str | None = None) -> bytes:
    """Build a minimal, valid WordprocessingML .docx (zip of XML parts) entirely with the stdlib."""
    brand = brand or BrandConfig()
    now = now or _utc_now()
    raw, ext = _logo_image_bytes(brand)
    logo = (raw, ext) if raw else None
    rid = _DOCX_LOGO_RID if logo else None
    return _docx_package(build_docx_document_xml(model, brand, now, logo_rid=rid), logo=logo)


def render_letter_docx_bytes(model: ReportModel, brand: BrandConfig | None = None, now: str | None = None,
                             spec: "DocSpec | None" = None) -> bytes:
    """Build the attestation/letter .docx (pure stdlib) -- same package, the letter document body."""
    brand = brand or BrandConfig()
    now = now or _utc_now()
    raw, ext = _logo_image_bytes(brand)
    logo = (raw, ext) if raw else None
    rid = _DOCX_LOGO_RID if logo else None
    return _docx_package(build_letter_docx_document_xml(model, brand, now, spec, logo_rid=rid), logo=logo)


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


def _paint_cover_canvas(canvas, *, brand, title, subtitle, now, W, H, cover_bg, accent, strong,
                        logo_reader, body_font, head_font, wordmark_font):  # pragma: no cover - reportlab-only
    """Paint the dark branded cover page onto `canvas`. Shared by the findings-report backend
    (`_render_pdf_reportlab`) and the letter/attestation backend (`_render_letter_pdf_reportlab`) so EVERY
    delivered document opens with the identical cover: a dark panel + a concentrated red glow pooled at the
    bottom-centre, a white top strip with the logo tile + firm wordmark, the document `title` + `subtitle`
    (firm tagline) + a thin rule + 'Created by <firm>' + the long date, a dashed CONFIDENTIAL badge, and a
    white footer strip. The title/subtitle/badge/footer text use the report typeface (`head_font` /
    `body_font`); ONLY the firm WORDMARK uses `wordmark_font` (Inter bold)."""
    from reportlab.lib import colors
    from reportlab.pdfbase.pdfmetrics import stringWidth

    def _wrap(text, font, size, maxw):
        lines, cur = [], ""
        for wd in (text or "").split():
            trial = (cur + " " + wd).strip()
            if stringWidth(trial, font, size) <= maxw or not cur:
                cur = trial
            else:
                lines.append(cur)
                cur = wd
        if cur:
            lines.append(cur)
        return lines or [""]

    def _trunc(text, font, size, maxw):
        text = text or ""
        if stringWidth(text, font, size) <= maxw:
            return text
        ell = "…"
        while text and stringWidth(text + ell, font, size) > maxw:
            text = text[:-1]
        return (text.rstrip() + ell) if text else ell

    def _logo_tile(x, y, size):
        radius = size * 0.22
        if logo_reader is not None:
            canvas.saveState()
            path = canvas.beginPath()
            path.roundRect(x, y, size, size, radius)
            canvas.clipPath(path, stroke=0, fill=0)
            try:
                canvas.drawImage(logo_reader, x, y, size, size, mask="auto", preserveAspectRatio=True)
            except Exception:  # pragma: no cover - defensive against a bad image
                canvas.setFillColor(accent)
                canvas.roundRect(x, y, size, size, radius, stroke=0, fill=1)
            canvas.restoreState()
        else:
            canvas.setFillColor(accent)
            canvas.roundRect(x, y, size, size, radius, stroke=0, fill=1)

    canvas.saveState()
    # dark panel + a CONCENTRATED red glow pooled at the bottom-centre (tight radius + early dark cut-off
    # so it does not bleed up the side edges -- matches the restrained reference cover).
    canvas.radialGradient(W / 2.0, H * 0.10, W * 0.66,
                          [colors.HexColor("#9c1a1a"), colors.HexColor("#330f10"), cover_bg],
                          positions=[0.0, 0.33, 0.68], extend=True)
    # faint grid texture
    canvas.setStrokeColor(colors.Color(1, 1, 1, alpha=0.05))
    canvas.setLineWidth(0.4)
    step = 30
    x = 0
    while x <= W:
        canvas.line(x, 0, x, H)
        x += step
    y = 0
    while y <= H:
        canvas.line(0, y, W, y)
        y += step
    # white top strip with the centred brand (logo mark + firm wordmark)
    strip_h = 74
    canvas.setFillColor(colors.white)
    canvas.rect(0, H - strip_h, W, strip_h, stroke=0, fill=1)
    bx_sz, gap = 26, 12
    # the wordmark: dark head + accent trailing token (e.g. "Redstrike " dark + "AI" red), in Inter bold.
    wm_head, wm_last = _split_wordmark(brand.firm_name)
    canvas.setFont(wordmark_font, 16)
    tw = stringWidth(wm_head + wm_last, wordmark_font, 16)
    sx = (W - (bx_sz + gap + tw)) / 2.0
    cy = H - strip_h / 2.0
    _logo_tile(sx, cy - bx_sz / 2.0, bx_sz)
    wx = sx + bx_sz + gap
    canvas.setFont(wordmark_font, 16)
    canvas.setFillColor(strong)
    canvas.drawString(wx, cy - 5.7, wm_head)
    if wm_last:
        canvas.setFillColor(accent)
        canvas.drawString(wx + stringWidth(wm_head, wordmark_font, 16), cy - 5.7, wm_last)
    # white footer strip: copyright left, classification right
    foot_h = 46
    canvas.setFillColor(colors.white)
    canvas.rect(0, 0, W, foot_h, stroke=0, fill=1)
    canvas.setStrokeColor(colors.HexColor("#e5e7eb"))
    canvas.setLineWidth(0.6)
    canvas.line(0, foot_h, W, foot_h)
    canvas.setFont(body_font, 8)
    canvas.setFillColor(colors.HexColor("#6b7280"))
    canvas.drawString(56, foot_h / 2.0 - 3, f"© {brand.firm_name}")
    canvas.drawRightString(W - 56, foot_h / 2.0 - 3, "Confidential")
    # title (white, left-aligned, wrapped)
    tx = 56
    tsize = 30
    canvas.setFillColor(colors.white)
    canvas.setFont(head_font, tsize)
    ty = H * 0.70
    for ln in _wrap(title, head_font, tsize, W - 2 * tx):
        canvas.drawString(tx, ty, ln)
        ty -= tsize * 1.14
    # subtitle
    ty -= 8
    canvas.setFont(body_font, 12.5)
    canvas.setFillColor(colors.Color(1, 1, 1, alpha=0.86))
    canvas.drawString(tx, ty, _trunc(subtitle, body_font, 12.5, W - 2 * tx))
    # thin light rule
    ty -= 22
    canvas.setStrokeColor(colors.Color(1, 1, 1, alpha=0.22))
    canvas.setLineWidth(0.8)
    canvas.line(tx, ty, tx + 360, ty)
    # created-by + date
    ty -= 24
    canvas.setFont(body_font, 11)
    canvas.setFillColor(colors.white)
    canvas.drawString(tx, ty, f"Created by {brand.firm_name}")
    ty -= 17
    canvas.setFillColor(colors.Color(1, 1, 1, alpha=0.8))
    canvas.drawString(tx, ty, _long_date(now))
    # dashed CONFIDENTIAL badge, lower-centre, letter-spaced (a brightened accent reads over the dark glow).
    def _bright(c):
        return c + (1.0 - c) * 0.52
    badge_col = colors.Color(_bright(accent.red), _bright(accent.green), _bright(accent.blue))
    badge = brand.confidentiality.upper()
    bsize, track = 8.5, 2.2
    canvas.setFont(head_font, bsize)
    bw = stringWidth(badge, head_font, bsize) + track * max(len(badge) - 1, 0)
    pad_x, box_h = 24, 28
    by = 186
    bx = (W - (bw + 2 * pad_x)) / 2.0
    canvas.setStrokeColor(badge_col)
    canvas.setLineWidth(1.1)
    canvas.setDash(3, 3)
    canvas.roundRect(bx, by, bw + 2 * pad_x, box_h, 4, stroke=1, fill=0)
    canvas.setDash()
    to = canvas.beginText(bx + pad_x, by + (box_h - bsize) / 2.0 + 1)
    to.setFont(head_font, bsize)
    to.setFillColor(badge_col)
    to.setCharSpace(track)
    to.textOut(badge)
    canvas.drawText(to)
    canvas.restoreState()


def _render_pdf_reportlab(model: ReportModel, out_path, brand: BrandConfig, now: str) -> None:  # pragma: no cover
    """Native PDF via reportlab (only reached when reportlab is importable -- not in CI). Renders the
    clean "assessment report" house style: a dark dramatic cover, a Document-control page, a ToC, a
    findings overview (stat card + index) and risk-ordered finding cards, with a running header/footer.
    Uses the bundled Report Sans grotesque when available, degrading to Helvetica otherwise."""
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.lib import colors
    from reportlab.platypus import (BaseDocTemplate, PageTemplate, Frame, NextPageTemplate,
                                    Paragraph, Spacer, PageBreak, Table,
                                    TableStyle, Preformatted, XPreformatted, Flowable, KeepTogether)
    from reportlab.platypus.flowables import HRFlowable
    from reportlab.platypus.tableofcontents import TableOfContents
    from reportlab.pdfbase.pdfmetrics import stringWidth

    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    fonts = _register_sans_reportlab()
    if fonts:
        BODY_F, BOLD_F, HEAD_F, _ITAL_F = fonts["body"], fonts["bold"], fonts["semibold"], fonts["italic"]
        MED_F = fonts.get("medium", HEAD_F)
    else:  # graceful fallback -- no bundled Report Sans / reportlab TTF support
        BODY_F, BOLD_F, HEAD_F, _ITAL_F = "Helvetica", "Helvetica-Bold", "Helvetica-Bold", "Helvetica-Oblique"
        MED_F = "Helvetica-Bold"
    # The brand WORDMARK ("Redstrike AI") is drawn in Inter bold specifically -- distinct from the Report
    # Sans document face -- so the logo mark reads consistently across backends. Degrades to the bold
    # document face when the bundled Inter TTFs (or reportlab TTF support) are absent.
    _inter_fonts = _register_inter_reportlab()
    WORDMARK_F = _inter_fonts["bold"] if _inter_fonts else BOLD_F
    # Clean monospace (Source Code Pro) for EVERY code rendering -- inline pills, the dark terminal panels,
    # and the CVSS-vector / mono table cells -- degrading to Courier only when the bundle/reportlab is absent.
    _mono_fonts = _register_scp_reportlab()
    MONO_F = _mono_fonts["mono"] if _mono_fonts else "Courier"
    # The thin ExtraLight instance -- used ONLY for the dark terminal body -- falling back to the regular
    # mono (MONO_F) then Courier, exactly like MONO_F.
    MONO_LIGHT_F = _mono_fonts.get("mono_light", MONO_F) if _mono_fonts else "Courier"

    # Brand logo mark (optional, from the config): embed it as a rounded-square tile; else fall back to a
    # solid accent tile. Resolved once here; drawn on the cover's white strip and the running footer.
    logo_reader = None
    _logo_path = _resolve_logo_image(getattr(brand, "logo_image", "") or "")
    if _logo_path:
        try:
            from reportlab.lib.utils import ImageReader
            logo_reader = ImageReader(str(_logo_path))
        except Exception:
            logo_reader = None

    accent = colors.HexColor(brand.accent_color)
    ink = colors.HexColor(INK)
    strong = colors.HexColor(STRONG)
    muted = colors.HexColor(MUTED)
    line = colors.HexColor(TABLE_BORDER)
    hair = colors.HexColor(HAIRLINE)
    head_fill = colors.HexColor(TABLE_HEADER_FILL)
    soft = colors.HexColor(SOFT)
    cover_bg = colors.HexColor(COVER_BG)
    W, H = A4
    # Side margins: the body content band must land at x=30 -> ~565 (matching the reference's 30->566 band on
    # the 595pt A4 page). reportlab's SimpleDocTemplate Frame adds a default 6pt inner padding on each side, so
    # the page margin is set to 24 and the content edges land at 24+6 = 30 (left) and W-24-6 = 565 (right).
    # The running header/footer and every full-width table/terminal key off CX / CR / CONTENT_W, so they all
    # align to the same 30 -> 565 band.
    LM = RM = 24
    _FPAD = 6                       # reportlab Frame default inner padding (per side)
    CX = LM + _FPAD                 # left edge of the body content band (~30)
    CR = W - RM - _FPAD             # right edge of the body content band (~565)
    CONTENT_W = CR - CX             # ~535, so full-width tables/terminals span flush 30 -> 565

    # Body = 9pt / 13.5 leading (1.5x) with a 12pt paragraph space-after, matching the sample's rhythm:
    # intra-paragraph lines sit 13.5pt apart, consecutive paragraphs 13.5 + 12 = 25.5pt apart, so each
    # prose paragraph reads as its own visually-separated block (not an undifferentiated wall of text).
    body = ParagraphStyle("Body", fontName=BODY_F, fontSize=9, leading=13.5, textColor=ink,
                          spaceBefore=0, spaceAfter=12)
    bodym = ParagraphStyle("BodyMuted", parent=body, textColor=muted)
    lead = ParagraphStyle("Lead", parent=body, textColor=muted, spaceBefore=2, spaceAfter=10)
    # Table-cell body: the same 9pt/13.5 face but NO paragraph space-after (cell padding handles spacing,
    # so the 12pt prose gap never inflates table rows).
    cell = ParagraphStyle("Cell", parent=body, spaceAfter=0)
    # List items: tighter than inter-paragraph (single-line items sit ~18pt apart = 13.5 + 4.5), so lists
    # stay grouped and distinct from prose paragraphs without collapsing into a wall.
    listitem = ParagraphStyle("ListItem", parent=body, spaceAfter=4.5)
    kvkey = ParagraphStyle("KvKey", parent=body, fontName=HEAD_F, textColor=strong, spaceAfter=0)
    thcell = ParagraphStyle("ThCell", parent=body, fontName=HEAD_F, textColor=strong, spaceAfter=0)
    h2 = ParagraphStyle("H2", fontName=HEAD_F, fontSize=15, leading=19, textColor=strong,
                        spaceBefore=2, spaceAfter=2)
    h3 = ParagraphStyle("H3", fontName=HEAD_F, fontSize=10.5, leading=14, textColor=strong,
                        spaceBefore=13, spaceAfter=2)
    code = ParagraphStyle("Code", fontName=MONO_F, fontSize=8, leading=11.5, textColor=ink,
                          backColor=soft, borderColor=hair, borderWidth=0.5, borderPadding=6,
                          spaceBefore=3, spaceAfter=6)
    # Severity pill text: the medium grotesque at 7.5pt (matching the reference's NSMed 7.5 pills).
    pill_st = ParagraphStyle("Pill", fontName=MED_F, fontSize=7.5, leading=9.5)
    tag_st = ParagraphStyle("Tag", fontName=BODY_F, fontSize=8, leading=10, textColor=ink)
    mono_body = ParagraphStyle("MonoBody", fontName=MONO_F, fontSize=8.3, leading=12, textColor=ink)
    code_dark = ParagraphStyle("CodeDark", fontName=MONO_LIGHT_F, fontSize=8, leading=12,
                               textColor=colors.HexColor("#e6edf3"))
    code_head = ParagraphStyle("CodeHead", fontName=MONO_F, fontSize=7.5, leading=10,
                               textColor=colors.HexColor("#7d8590"))
    # Two-level ToC styles (match the reference's ToC): a top-level "N  Title" (medium grotesque, number at
    # the content-left edge, hanging indent so wrapped lines align under the title) and an indented sub-level
    # "N.M  Subtitle" (regular weight). The STYLE textColor is the muted dots-leader + page-number colour; the
    # number + title itself is re-coloured darker inline via a <font> span, so the dotted leader reads lighter
    # than the entry text (as in the reference). dotsMinLevel=0 draws a dotted leader on BOTH levels.
    TOC_LEADER = colors.HexColor("#6b7280")   # dotted leader + page-number colour (muted slate)
    toc_lvl0 = ParagraphStyle("TOCLvl0", fontName=MED_F, fontSize=10.5, leading=13, textColor=TOC_LEADER,
                              leftIndent=24, firstLineIndent=-24, spaceBefore=2, spaceAfter=0)
    toc_lvl1 = ParagraphStyle("TOCLvl1", fontName=BODY_F, fontSize=10, leading=13, textColor=TOC_LEADER,
                              leftIndent=56, firstLineIndent=-32, spaceBefore=0, spaceAfter=0)
    find_st = ParagraphStyle("FindHead", fontName=HEAD_F, fontSize=10.5, leading=14, textColor=accent)

    def esc(t):
        return (t or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    def inline(t):
        out = []
        for kind, payload, href in parse_inline(t):
            if kind == "bold":
                out.append(f"<b>{esc(payload)}</b>")
            elif kind == "code":
                # inline code -> a light-grey rounded PILL: a mono span on a backColor highlight, padded
                # with a thin space each side so the fill reads as a pill, not a tight box. (reportlab's
                # `backColor` paints the inline highlight; block/fenced code stays the dark terminal.)
                out.append(f'<font face="{MONO_F}" size="8.3" color="{INLINE_CODE_FG}" '
                           f'backColor="{INLINE_CODE_BG}"> {esc(payload)} </font>')
            elif kind == "link":
                out.append(f'<link href="{esc(href)}" color="{brand.accent_color}">{esc(payload)}</link>')
            else:
                out.append(esc(payload))
        return "".join(out)

    def _wrap(text, font, size, maxw):
        lines, cur = [], ""
        for wd in (text or "").split():
            trial = (cur + " " + wd).strip()
            if stringWidth(trial, font, size) <= maxw or not cur:
                cur = trial
            else:
                lines.append(cur)
                cur = wd
        if cur:
            lines.append(cur)
        return lines or [""]

    def _trunc(text, font, size, maxw):
        if stringWidth(text, font, size) <= maxw:
            return text
        ell = "…"
        while text and stringWidth(text + ell, font, size) > maxw:
            text = text[:-1]
        return (text.rstrip() + ell) if text else ell

    def _disp_title(number, title):
        """The heading title for display, with a redundant leading number stripped when the markdown
        heading already carries its own (e.g. '1. Engagement overview' under computed number '1' -> just
        'Engagement overview'), so the renderer's own number is never duplicated. Headings that do NOT
        carry a number (the findings report's titles) pass through untouched."""
        t = (title or "").strip()
        if number:
            m = re.match(r"^(\d+(?:\.\d+)*)[.)]?\s+(.*)$", t)
            if m and m.group(1) == number:
                return m.group(2).strip() or t
        return t

    def toc_text(level, number, title):
        """The inline markup for one ToC entry: `N  Title` with the number + title re-coloured darker
        (level 0 strong, level 1 ink) via a <font> span so the dotted leader + page number stay the lighter
        leader colour. The title is truncated to keep each entry to a single line (its full form is in the
        body), reserving room on the right for the dotted leader + the page number."""
        tstyle = toc_lvl0 if level == 0 else toc_lvl1
        col = STRONG if level == 0 else INK
        first_x = tstyle.leftIndent + tstyle.firstLineIndent   # x of the number on the first line
        gap = " "                                          # em-space between number and title
        prefix = f"{number}{gap}"
        avail = CONTENT_W - first_x - stringWidth(prefix, tstyle.fontName, tstyle.fontSize) - 46
        t = _trunc(_disp_title(number, title), tstyle.fontName, tstyle.fontSize, max(avail, 90))
        return f'<font color="{col}">{esc(prefix)}{esc(t)}</font>'

    def draw_logo_tile(canvas, x, y, size):
        """Draw the brand mark as a rounded-square tile at bottom-left (x, y), size x size. Uses the
        configured logo image clipped to the rounded square; falls back to a solid accent tile."""
        radius = size * 0.22
        if logo_reader is not None:
            canvas.saveState()
            path = canvas.beginPath()
            path.roundRect(x, y, size, size, radius)
            canvas.clipPath(path, stroke=0, fill=0)
            try:
                canvas.drawImage(logo_reader, x, y, size, size, mask="auto", preserveAspectRatio=True)
            except Exception:  # pragma: no cover - defensive against a bad image
                canvas.setFillColor(accent)
                canvas.roundRect(x, y, size, size, radius, stroke=0, fill=1)
            canvas.restoreState()
        else:
            canvas.setFillColor(accent)
            canvas.roundRect(x, y, size, size, radius, stroke=0, fill=1)

    # ------------------------------------------------------------------ cover (page 1, canvas-painted)
    def draw_cover(canvas, doc):
        # Delegate to the shared cover painter so the findings report + the letter/attestation deliverables
        # open with the identical cover. Only the WORDMARK uses Inter (WORDMARK_F); title/body stay Report Sans.
        _paint_cover_canvas(canvas, brand=brand, title=model.title, subtitle=brand.firm_tagline, now=now,
                            W=W, H=H, cover_bg=cover_bg, accent=accent, strong=strong,
                            logo_reader=logo_reader, body_font=BODY_F, head_font=HEAD_F,
                            wordmark_font=WORDMARK_F)

    # ------------------------------------------------------------- running header + footer (page 2..n)
    def decorate(canvas, doc):
        canvas.saveState()
        hy = H - 14 * mm
        canvas.setFont(BODY_F, HEADER_FS)
        canvas.setFillColor(strong)
        canvas.drawString(CX, hy, _trunc(brand.firm_name, BODY_F, HEADER_FS, CONTENT_W * 0.42))
        conf = "Confidential"
        cw = stringWidth(conf, BODY_F, HEADER_FS)
        sep = "   |   "
        title_r = _trunc(model.title, BODY_F, HEADER_FS, CONTENT_W * 0.5) + sep
        canvas.setFillColor(accent)
        canvas.drawRightString(CR, hy, conf)
        canvas.setFillColor(strong)
        canvas.drawRightString(CR - cw, hy, title_r)
        canvas.setStrokeColor(hair)
        canvas.setLineWidth(0.5)
        canvas.line(CX, H - 15.6 * mm, CR, H - 15.6 * mm)
        # footer: brand logo mark + Inter wordmark (dark head + accent trailing token), page number (right)
        fy = 12 * mm
        draw_logo_tile(canvas, CX, fy - 3.8, 13)
        fm_head, fm_last = _split_wordmark(brand.firm_name)
        canvas.setFont(WORDMARK_F, 9)
        canvas.setFillColor(strong)
        canvas.drawString(CX + 18, fy - 1.5, fm_head)
        if fm_last:
            canvas.setFillColor(accent)
            canvas.drawString(CX + 18 + stringWidth(fm_head, WORDMARK_F, 9), fy - 1.5, fm_last)
        canvas.setFillColor(muted)
        canvas.setFont(BODY_F, 8)
        canvas.drawRightString(CR, fy - 1.5, f"{max(doc.page - 1, 1):02d}")
        canvas.restoreState()

    # ----------------------------------------------------------------------------- table + pill helpers
    def _rounded(data, styles, col_widths=None, repeat=0):
        t = Table(data, repeatRows=repeat, colWidths=col_widths, hAlign="LEFT")
        t.setStyle(TableStyle([("ROUNDEDCORNERS", [8, 8, 8, 8])] + styles))
        return t

    def md_table(rows):
        data = [[Paragraph(inline(c), thcell if ri == 0 else cell) for c in row]
                for ri, row in enumerate(rows)]
        styles = [
            ("BACKGROUND", (0, 0), (-1, 0), head_fill),
            ("INNERGRID", (0, 0), (-1, -1), 0.5, line),
            ("BOX", (0, 0), (-1, -1), 0.5, line),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 8), ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
            ("LEFTPADDING", (0, 0), (-1, -1), 11), ("RIGHTPADDING", (0, 0), (-1, -1), 11),
        ]
        return _rounded(data, styles, repeat=1)

    def kv_table(pairs):
        data = [[Paragraph(esc(k), kvkey), Paragraph(inline(v), cell)] for k, v in pairs]
        styles = [
            ("INNERGRID", (0, 0), (-1, -1), 0.5, line),
            ("BOX", (0, 0), (-1, -1), 0.5, line),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 9), ("BOTTOMPADDING", (0, 0), (-1, -1), 9),
            ("LEFTPADDING", (0, 0), (-1, -1), 12), ("RIGHTPADDING", (0, 0), (-1, -1), 12),
        ]
        return _rounded(data, styles, col_widths=[CONTENT_W * 0.30, CONTENT_W * 0.70])

    def pill(severity, cvss=""):
        # Severity pill measured 1:1 from the reference: a stadium-rounded tint fill (~13.5pt tall), the
        # label in the severity colour, and -- when a CVSS score is present -- the score in the SAME colour
        # after a thin tint divider. Medium grotesque, 7.5pt, ~7pt side padding, ~2pt vertical padding.
        fg = SEVERITY_CHIP_TEXT.get(severity, MUTED)
        tint = SEVERITY_TINT.get(severity, "#eef1f5")
        divider = SEVERITY_PILL_DIVIDER.get(severity, "#dfe3e9")
        label = severity.capitalize()
        txt = f'<font color="{fg}">{esc(label)}</font>'
        plain = label
        if cvss:
            txt += (f'&nbsp;&nbsp;<font color="{divider}">|</font>&nbsp;&nbsp;'
                    f'<font color="{fg}">{esc(cvss)}</font>')
            plain += "   |   " + cvss
        wtext = stringWidth(plain, MED_F, 7.5) + 16  # ~7pt side padding + a little slack for the nbsp gaps
        t = Table([[Paragraph(txt, pill_st)]], colWidths=[wtext], hAlign="LEFT")
        t.setStyle(TableStyle([
            ("ROUNDEDCORNERS", [7, 7, 7, 7]),
            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(tint)),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("TOPPADDING", (0, 0), (-1, -1), 2), ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
            ("LEFTPADDING", (0, 0), (-1, -1), 7), ("RIGHTPADDING", (0, 0), (-1, -1), 7)]))
        return t

    def _tag_chip(label):
        w = stringWidth(label, BODY_F, 8) + 18
        t = Table([[Paragraph(f'<font color="{INK}">{esc(label)}</font>', tag_st)]],
                  colWidths=[w], hAlign="LEFT")
        t.setStyle(TableStyle([
            ("ROUNDEDCORNERS", [8, 8, 8, 8]),
            ("BOX", (0, 0), (-1, -1), 0.5, line),
            ("BACKGROUND", (0, 0), (-1, -1), colors.white),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("TOPPADDING", (0, 0), (-1, -1), 2), ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
            ("LEFTPADDING", (0, 0), (-1, -1), 9), ("RIGHTPADDING", (0, 0), (-1, -1), 9)]))
        return t, w

    def tag_pills(labels):
        """A row (wrapping to several rows) of light bordered tag chips, stacked as a 1-column table."""
        gap = 6
        rows, cur, curw = [], [], 0.0
        for lab in labels:
            chip, w = _tag_chip(lab)
            if cur and curw + gap + w > CONTENT_W:
                rows.append(cur)
                cur, curw = [], 0.0
            cur.append((chip, w))
            curw += (gap if curw else 0) + w
        if cur:
            rows.append(cur)
        row_tables = []
        for row in rows:
            data = [[c for c, _ in row]]
            rt = Table(data, colWidths=[w for _, w in row], hAlign="LEFT")
            rt.setStyle(TableStyle([
                ("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), gap),
                ("TOPPADDING", (0, 0), (-1, -1), 2), ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE")]))
            row_tables.append([rt])
        outer = Table(row_tables, colWidths=[CONTENT_W], hAlign="LEFT")
        outer.setStyle(TableStyle([
            ("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 0),
            ("TOPPADDING", (0, 0), (-1, -1), 0), ("BOTTOMPADDING", (0, 0), (-1, -1), 0)]))
        return outer

    def detail_table(sec, det):
        data = []
        for label, value, kind in det.rows:
            if kind == "severity":
                vcell = pill(sec.severity, det.cvss_score)
            elif kind == "mono":
                vcell = Paragraph(esc(value.replace("`", "")), mono_body)
            else:
                vcell = Paragraph(inline(value), cell)
            data.append([Paragraph(esc(label), kvkey), vcell])
        styles = [
            ("INNERGRID", (0, 0), (-1, -1), 0.5, line),
            ("BOX", (0, 0), (-1, -1), 0.5, line),
            ("BACKGROUND", (0, 0), (0, -1), head_fill),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 8), ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
            ("LEFTPADDING", (0, 0), (-1, -1), 12), ("RIGHTPADDING", (0, 0), (-1, -1), 12),
        ]
        return _rounded(data, styles, col_widths=[CONTENT_W * 0.26, CONTENT_W * 0.74])

    def dark_code(blk):
        """A fenced/block code panel as a DARK rounded 'command window' (near-black #0d1014, light mono
        text), an optional header bar carrying the fence label, and a green leading shell `$`.

        The body is laid out as ONE TABLE ROW PER LINE (all rows sharing the dark fill) rather than a single
        tall cell, so a terminal that overruns a page SPLITS cleanly between lines (dark fill preserved on
        both pages) instead of raising a LayoutError / clipping. KeepTogether still keeps a terminal that
        fits on ONE page intact; it degrades to a clean multi-page split only when the content genuinely
        exceeds a page."""
        def markup(line):
            indent, prompt, rest = _code_prompt_split(line)
            if prompt:
                body = f'{indent}<font color="#7ee787">$</font>{esc(rest)}'
            else:
                body = esc(indent + rest)
            return body or "&nbsp;"                   # keep blank lines a full line tall
        lines = blk.lines if blk.lines else [""]
        cells = [[XPreformatted(markup(l), code_dark)] for l in lines]
        dark = colors.HexColor("#0d1014")
        # Comfortable internal inset so the mono text never hugs the panel edges, matching the sample's
        # airy terminals, plus vertical breathing room above/below the body (and the header bar).
        st = [
            ("ROUNDEDCORNERS", [9, 9, 9, 9]), ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 20), ("RIGHTPADDING", (0, 0), (-1, -1), 20),
            ("TOPPADDING", (0, 0), (-1, -1), 1.5), ("BOTTOMPADDING", (0, 0), (-1, -1), 1.5),
            ("BACKGROUND", (0, 0), (-1, -1), dark)]
        if blk.lang:
            cells.insert(0, [Paragraph(esc(blk.lang), code_head)])
            st += [("BACKGROUND", (0, 0), (0, 0), colors.HexColor("#23282f")),
                   ("TOPPADDING", (0, 0), (0, 0), 9), ("BOTTOMPADDING", (0, 0), (0, 0), 9),
                   ("TOPPADDING", (0, 1), (0, 1), 15), ("BOTTOMPADDING", (0, -1), (0, -1), 16)]
        else:
            st += [("TOPPADDING", (0, 0), (0, 0), 15), ("BOTTOMPADDING", (0, -1), (0, -1), 16)]
        t = Table(cells, colWidths=[CONTENT_W], hAlign="LEFT")
        t.setStyle(TableStyle(st))
        # KeepTogether keeps a one-page terminal intact; when the panel is taller than a full page it
        # degrades to a clean split between lines (the multi-row table splits at a line boundary).
        return KeepTogether([t])

    class _StackedBar(Flowable):
        def __init__(self, segments, width, height=12, gap=2):
            super().__init__()
            self.segments, self.width, self.height, self.gap = segments, width, height, gap

        def wrap(self, aw, ah):
            self.width = min(self.width, aw)
            return (self.width, self.height)

        def draw(self):
            total = sum(c for _, c in self.segments) or 1
            n = len(self.segments)
            avail = self.width - self.gap * max(n - 1, 0)
            x = 0
            for col, cnt in self.segments:
                seg = max(avail * (cnt / total), 1.5)
                self.canv.setFillColor(colors.HexColor(col))
                self.canv.rect(x, 0, seg, self.height, stroke=0, fill=1)
                x += seg + self.gap

    def stat_card(findings):
        counts = severity_counts(findings)
        total = sum(counts.values())
        present = [(SEVERITY_COLOR[s], counts[s]) for s in SEVERITIES if counts[s] > 0]
        inner_w = CONTENT_W - 2 * 20
        top = f'<font name="{HEAD_F}" size="30" color="{STRONG}">{total}</font>' \
              f'&nbsp;&nbsp;<font size="11" color="{MUTED}">Total validated findings</font>'
        legend = "&nbsp;&nbsp;&nbsp;&nbsp;".join(
            f'<font color="{SEVERITY_COLOR[s]}">●</font>&nbsp;<b>{counts[s]}</b>&nbsp;{s.capitalize()}'
            for s in SEVERITIES if counts[s] > 0)
        inner = [
            Paragraph(top, ParagraphStyle("StatTop", fontName=HEAD_F, fontSize=30, leading=32)),
            Spacer(1, 12),
            Paragraph("Severity breakdown", ParagraphStyle("StatSub", fontName=BODY_F, fontSize=8.5,
                                                           textColor=muted)),
            Spacer(1, 5),
            _StackedBar(present, inner_w, 12),
            Spacer(1, 11),
            Paragraph(legend, ParagraphStyle("Leg", fontName=BODY_F, fontSize=9, textColor=ink)),
        ]
        card = Table([[inner]], colWidths=[CONTENT_W])
        card.setStyle(TableStyle([
            ("ROUNDEDCORNERS", [12, 12, 12, 12]),
            ("BOX", (0, 0), (-1, -1), 0.75, colors.HexColor("#e3e6ea")),
            ("TOPPADDING", (0, 0), (-1, -1), 20), ("BOTTOMPADDING", (0, 0), (-1, -1), 20),
            ("LEFTPADDING", (0, 0), (-1, -1), 20), ("RIGHTPADDING", (0, 0), (-1, -1), 20)]))
        return card

    def findings_index(findings):
        head = [Paragraph("#", thcell), Paragraph("Finding", thcell), Paragraph("Severity (CVSS)", thcell)]
        data = [head]
        num_st = ParagraphStyle("IdxNum", parent=body, textColor=muted, alignment=1, spaceAfter=0)
        for i, sec in enumerate(findings, 1):
            fid = (f'&nbsp;&nbsp;<font size="7.5" color="{MUTED}">{esc(sec.finding_id)}</font>'
                   if sec.finding_id else "")
            data.append([Paragraph(str(i), num_st),
                         Paragraph(f'<font color="{STRONG}">{esc(sec.title)}</font>{fid}', cell),
                         pill(sec.severity, _finding_cvss(sec))])
        styles = [
            ("BACKGROUND", (0, 0), (-1, 0), head_fill),
            ("INNERGRID", (0, 0), (-1, -1), 0.5, line),
            ("BOX", (0, 0), (-1, -1), 0.5, line),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("TOPPADDING", (0, 0), (-1, -1), 9), ("BOTTOMPADDING", (0, 0), (-1, -1), 9),
            ("LEFTPADDING", (0, 0), (-1, -1), 11), ("RIGHTPADDING", (0, 0), (-1, -1), 11),
        ]
        return _rounded(data, styles, col_widths=[0.09 * CONTENT_W, 0.63 * CONTENT_W, 0.28 * CONTENT_W],
                        repeat=1)

    def finding_card_heading(sec):
        num = f"{esc(sec.number)}  " if sec.number else ""
        fid = (f'&nbsp;&nbsp;&nbsp;<font size="8.5" color="{MUTED}">{esc(sec.finding_id)}</font>'
               if sec.finding_id else "")
        p = Paragraph(f'<b>{num}{esc(sec.title)}</b>{fid}', find_st)
        t = Table([[p]], colWidths=[CONTENT_W], hAlign="LEFT")
        t.setStyle(TableStyle([
            ("ROUNDEDCORNERS", [10, 10, 10, 10]),
            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#fdecec")),
            ("BOX", (0, 0), (-1, -1), 1, accent),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("TOPPADDING", (0, 0), (-1, -1), 11), ("BOTTOMPADDING", (0, 0), (-1, -1), 11),
            ("LEFTPADDING", (0, 0), (-1, -1), 14), ("RIGHTPADDING", (0, 0), (-1, -1), 14)]))
        return t

    class _TocMark(Flowable):
        """A zero-height marker that registers a ToC entry (level, text) at the page it lands on, via the
        doc template's afterFlowable hook. Used for finding-card headings (which render as a KeepTogether
        block, not a bare Paragraph); afterFlowable reliably fires for it even inside the KeepTogether."""
        def __init__(self, level, text):
            Flowable.__init__(self)
            self.width = self.height = 0
            self._toc_level = level
            self._toc_text = text

        def wrap(self, *_a):
            return (0, 0)

        def draw(self):
            pass

    # The two-pass table of contents: reportlab resolves real page numbers over multiBuild() passes, driven
    # by the afterFlowable() TOCEntry notifications emitted by the tagged headings / finding markers below.
    toc = TableOfContents()
    toc.levelStyles = [toc_lvl0, toc_lvl1]
    toc.dotsMinLevel = 0                                   # dotted leader on BOTH levels
    toc.formatter = lambda p: f"{max(int(p) - 1, 1):02d}"  # physical page -> printed footer number (2-digit)

    flow = []

    def render_block(blk):
        if blk.kind == "para":
            # Join a paragraph's soft-wrapped source lines into ONE flowable so reportlab flows it as a
            # single paragraph (lines 13.5pt apart) with one 12pt space-after -- giving a clear gap between
            # real paragraphs instead of a uniform wall where every wrapped line looks like its own block.
            flow.append(Paragraph(inline(" ".join(blk.lines)), body))
        elif blk.kind in ("bullet", "ordered"):
            for i, l in enumerate(blk.lines, 1):
                bullet = "&bull;" if blk.kind == "bullet" else f"{i}."
                flow.append(Paragraph(f"{bullet}&nbsp;{inline(l)}", listitem))
        elif blk.kind == "blockquote":
            flow.append(Paragraph(f"<i>{inline(' '.join(blk.lines))}</i>", bodym))
        elif blk.kind == "code":
            # a little air before each terminal so consecutive PoC windows (e.g. "Reproduction · commands"
            # then "Captured request/response · <file>") are visibly separated, not flush against each other
            flow.append(Spacer(1, 6))
            flow.append(dark_code(blk))
        elif blk.kind == "table" and blk.rows:
            flow.append(md_table(blk.rows))

    def render_finding_detail(sec):
        """A finding's body: tag pills + the key/value details table + prose subsections (H3), or the plain
        blocks when the finding has no structured metadata (graceful fallback)."""
        det = extract_finding_detail(sec)
        if not det.structured:
            for blk in sec.blocks:
                render_block(blk)
            return
        if det.pills:
            flow.append(tag_pills(det.pills))
            flow.append(Spacer(1, 4))
        for blk in det.lead:
            render_block(blk)
        flow.append(Spacer(1, 2))
        flow.append(detail_table(sec, det))
        flow.append(Spacer(1, 4))
        for heading, blocks in det.subsections:
            h3_heading(heading)
            for blk in blocks:
                render_block(blk)
        for blk in det.trailing:
            render_block(blk)

    def h2_heading(text, toc=None):
        p = Paragraph(esc(text), h2)
        if toc is not None:
            p._toc_level, p._toc_text = toc           # afterFlowable registers this heading in the ToC
        flow.append(p)
        flow.append(HRFlowable(width="100%", thickness=1.4, color=accent, spaceBefore=4, spaceAfter=9))

    def h3_heading(text, toc=None):
        p = Paragraph(esc(text), h3)
        if toc is not None:
            p._toc_level, p._toc_text = toc
        flow.append(p)
        flow.append(HRFlowable(width="100%", thickness=0.6, color=hair, dash=(2, 2),
                               spaceBefore=1, spaceAfter=7))

    # page 1 stays the canvas-painted cover: keep the flow's first page visually empty. Page 2+ switch to
    # the 'Later' template (running header + footer) via NextPageTemplate before the first break.
    flow.append(Spacer(1, 2))
    flow.append(NextPageTemplate("Later"))
    flow.append(PageBreak())

    # --- Document control (engagement metadata, off the cover) ---
    if model.meta:
        h2_heading("Document control")
        flow.append(Paragraph("Engagement metadata for this report", lead))
        flow.append(kv_table(list(model.meta.items())))
        flow.append(PageBreak())

    # --- table of contents (red-ruled heading + the two-pass TableOfContents: leaders + real page numbers) ---
    h2_heading("Table of Contents")
    flow.append(Spacer(1, 4))
    flow.append(toc)
    flow.append(PageBreak())

    # --- body ---
    findings = finding_sections(model)          # all findings -> each gets its detailed writeup card
    counted = counted_finding_sections(model)   # excludes composite/kill-chain -> tally + numbered index
    overview_emitted = not counted
    placed_content = False  # body starts on the fresh post-ToC page; don't double-break into a blank page
    for blk in model.preamble:
        render_block(blk)
        placed_content = True
    for sec in model.sections:
        if brand.section_page_breaks and sec.level == 2 and placed_content:
            flow.append(PageBreak())
        placed_content = True
        if sec.severity:
            if not overview_emitted:  # precede the risk-ordered cards with the findings overview
                flow.append(Paragraph("Findings overview", h3))
                flow.append(HRFlowable(width="100%", thickness=0.6, color=hair, dash=(2, 2),
                                       spaceBefore=1, spaceAfter=8))
                flow.append(stat_card(counted))
                flow.append(Spacer(1, 10))
                flow.append(Paragraph("Vulnerabilities", h3))
                flow.append(HRFlowable(width="100%", thickness=0.6, color=hair, dash=(2, 2),
                                       spaceBefore=1, spaceAfter=8))
                flow.append(findings_index(counted))
                flow.append(Spacer(1, 6))
                overview_emitted = True
            _det = extract_finding_detail(sec)
            flow.append(Spacer(1, 10))
            # structured findings carry the severity in the details table, so the card header stays clean;
            # an unstructured finding keeps the severity pill under the heading.
            header = []
            if 2 <= sec.level <= 3:   # register the finding in the ToC (as its N.M sub-entry)
                header.append(_TocMark(sec.level - 2, toc_text(sec.level - 2, sec.number, sec.title)))
            header += [finding_card_heading(sec), Spacer(1, 5)]
            if not _det.structured:
                header += [pill(sec.severity, _finding_cvss(sec)), Spacer(1, 4)]
            flow.append(KeepTogether(header))
            render_finding_detail(sec)
        elif sec.level == 2:
            _dt = _disp_title(sec.number, sec.title)
            h2_heading(f"{sec.number}. {_dt}" if sec.number else _dt,
                       toc=(0, toc_text(0, sec.number, sec.title)) if sec.number else None)
            for blk in sec.blocks:
                render_block(blk)
        else:
            _dt = _disp_title(sec.number, sec.title)
            _toc = (1, toc_text(1, sec.number, sec.title)) if (sec.level == 3 and sec.number) else None
            h3_heading(f"{sec.number} {_dt}" if sec.number else _dt, toc=_toc)
            for blk in sec.blocks:
                render_block(blk)

    # A BaseDocTemplate subclass (not SimpleDocTemplate) so the ToC resolves page numbers over a two-pass
    # multiBuild(): afterFlowable() fires the TOCEntry notifications, and the cover/running-header canvas
    # callbacks ride on the 'Cover' / 'Later' page templates (so multiBuild's repeated passes never
    # duplicate or drop them, unlike passing onFirstPage/onLaterPages through build()).
    class _ReportDoc(BaseDocTemplate):
        def __init__(self, *a, on_cover=None, on_later=None, **kw):
            super().__init__(*a, **kw)
            frame = Frame(self.leftMargin, self.bottomMargin, self.width, self.height, id="normal")
            self.addPageTemplates([
                PageTemplate(id="Cover", frames=[frame], onPage=on_cover, pagesize=self.pagesize),
                PageTemplate(id="Later", frames=[frame], onPage=on_later, pagesize=self.pagesize)])

        def afterFlowable(self, flowable):
            lvl = getattr(flowable, "_toc_level", None)
            txt = getattr(flowable, "_toc_text", None)
            if lvl is not None and txt:
                self.notify("TOCEntry", (lvl, txt, self.page))

    doc = _ReportDoc(str(out_path), pagesize=A4,
                     leftMargin=LM, rightMargin=RM,
                     topMargin=24 * mm, bottomMargin=20 * mm,
                     title=model.title, author=brand.firm_name,
                     on_cover=draw_cover, on_later=decorate)
    doc.multiBuild(flow)


def _render_letter_pdf_reportlab(model, out_path, brand, now, spec=None):  # pragma: no cover
    """Native letter/attestation PDF via reportlab (only reached when reportlab is importable -- not in CI):
    a dark branded cover (page 1, the SAME cover as the findings report) followed by the letterhead + date +
    addressee + body + signature block. It shares the REPORT's visual system so the engagement deliverables
    read as one family: the same cover, the same Report Sans faces, the same ~30pt content band / margins,
    the same muted palette + red accent rules, the Inter wordmark with the accent trailing token (e.g.
    'Redstrike AI'), red-ruled section headings, and the same running header (continuation pages) +
    logo/page-number footer. Degrades to Helvetica/Courier when the bundled fonts / reportlab are absent."""
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_RIGHT
    from reportlab.platypus import (BaseDocTemplate, PageTemplate, Frame, NextPageTemplate,
                                    Paragraph, Spacer, PageBreak, Table, TableStyle, Preformatted)
    from reportlab.platypus.flowables import HRFlowable
    from reportlab.pdfbase.pdfmetrics import stringWidth

    spec = spec or DOC_SPECS["attestation"]
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    fonts = _register_sans_reportlab()
    if fonts:
        BODY_F, BOLD_F, HEAD_F = fonts["body"], fonts["bold"], fonts["semibold"]
    else:
        BODY_F, BOLD_F, HEAD_F = "Helvetica", "Helvetica-Bold", "Helvetica-Bold"
    # The brand WORDMARK ("Redstrike AI") is drawn in Inter bold (cover strip, letterhead, running footer) --
    # distinct from the Report Sans document face -- degrading to the bold document face when Inter is absent.
    _inter_fonts = _register_inter_reportlab()
    WORDMARK_F = _inter_fonts["bold"] if _inter_fonts else BOLD_F
    # Clean monospace (Source Code Pro) for inline code; degrades to Courier when the bundle/reportlab is absent.
    _mono_fonts = _register_scp_reportlab()
    MONO_F = _mono_fonts["mono"] if _mono_fonts else "Courier"

    # Shared report palette (same constants the findings report keys off -> one document family).
    accent = colors.HexColor(brand.accent_color)
    ink = colors.HexColor(INK)
    strong = colors.HexColor(STRONG)
    muted = colors.HexColor(MUTED)
    hair = colors.HexColor(HAIRLINE)
    line = colors.HexColor(TABLE_BORDER)
    cover_bg = colors.HexColor(COVER_BG)
    W, H = A4
    # Same content band as the report (30 -> 565): margin 24 + the Frame's 6pt inner padding.
    LM = RM = 24
    _FPAD = 6
    CX = LM + _FPAD
    CR = W - RM - _FPAD
    CONTENT_W = CR - CX

    # Brand logo mark (optional) for the running footer tile; resolved once, degrades to a solid accent tile.
    logo_reader = None
    _logo_path = _resolve_logo_image(getattr(brand, "logo_image", "") or "")
    if _logo_path:
        try:
            from reportlab.lib.utils import ImageReader
            logo_reader = ImageReader(str(_logo_path))
        except Exception:
            logo_reader = None

    # Share the report's body rhythm across the RoE / attestation / retest letters: 9pt / 13.5 leading
    # (1.5x) with a 12pt paragraph space-after, so every delivered document reads as one consistent style.
    body = ParagraphStyle("LBody", fontName=BODY_F, fontSize=9, leading=13.5, textColor=ink,
                          spaceBefore=0, spaceAfter=12)
    right = ParagraphStyle("LRight", parent=body, alignment=TA_RIGHT, textColor=muted)
    # Table-cell body (no paragraph space-after) + list items (tighter than inter-paragraph), mirroring
    # the main report so tables don't inflate and lists stay grouped.
    lcell = ParagraphStyle("LCell", parent=body, spaceAfter=0)
    litem = ParagraphStyle("LItem", parent=body, spaceAfter=4.5)
    titlest = ParagraphStyle("LTitle", fontName=HEAD_F, fontSize=20, leading=24, textColor=strong,
                             spaceBefore=8, spaceAfter=6)
    firmst = ParagraphStyle("LFirm", fontName=WORDMARK_F, fontSize=16, leading=20, textColor=strong)
    headst = ParagraphStyle("LHead", fontName=HEAD_F, fontSize=13, leading=17, textColor=strong,
                            spaceBefore=12, spaceAfter=2)

    def esc(t):
        return (t or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    def _trunc(text, font, size, maxw):
        if stringWidth(text or "", font, size) <= maxw:
            return text or ""
        ell = "…"
        text = text or ""
        while text and stringWidth(text + ell, font, size) > maxw:
            text = text[:-1]
        return (text.rstrip() + ell) if text else ell

    def inline(t):
        out = []
        for kind, payload, href in parse_inline(t):
            if kind == "bold":
                out.append(f"<b>{esc(payload)}</b>")
            elif kind == "code":
                out.append(f'<font face="{MONO_F}" size="8.3" color="{INLINE_CODE_FG}" '
                           f'backColor="{INLINE_CODE_BG}"> {esc(payload)} </font>')
            elif kind == "link":
                out.append(f'<link href="{esc(href)}" color="{brand.accent_color}">{esc(payload)}</link>')
            else:
                out.append(esc(payload))
        return "".join(out)

    def draw_logo_tile(canvas, x, y, size):
        radius = size * 0.22
        if logo_reader is not None:
            canvas.saveState()
            path = canvas.beginPath()
            path.roundRect(x, y, size, size, radius)
            canvas.clipPath(path, stroke=0, fill=0)
            try:
                canvas.drawImage(logo_reader, x, y, size, size, mask="auto", preserveAspectRatio=True)
            except Exception:  # pragma: no cover - defensive against a bad image
                canvas.setFillColor(accent)
                canvas.roundRect(x, y, size, size, radius, stroke=0, fill=1)
            canvas.restoreState()
        else:
            canvas.setFillColor(accent)
            canvas.roundRect(x, y, size, size, radius, stroke=0, fill=1)

    # The dark branded cover (page 1) -- identical to the findings report's cover, via the shared painter.
    # The attestation's own title ("Letter of Attestation") is the cover title; the firm tagline the subtitle.
    def draw_cover(canvas, doc):
        _paint_cover_canvas(canvas, brand=brand, title=model.title or spec.title,
                            subtitle=brand.firm_tagline, now=now, W=W, H=H, cover_bg=cover_bg,
                            accent=accent, strong=strong, logo_reader=logo_reader,
                            body_font=BODY_F, head_font=HEAD_F, wordmark_font=WORDMARK_F)

    # The same running header (continuation pages) + logo/page-number footer as the report. Page 1 is the
    # cover (painted by draw_cover), so decorate runs only on the letter pages (2..n) via the 'Later' template.
    def decorate(canvas, doc):
        canvas.saveState()
        if doc.page > 1:
            hy = H - 14 * mm
            canvas.setFont(BODY_F, HEADER_FS)
            canvas.setFillColor(strong)
            canvas.drawString(CX, hy, _trunc(brand.firm_name, BODY_F, HEADER_FS, CONTENT_W * 0.42))
            conf = "Confidential"
            cw = stringWidth(conf, BODY_F, HEADER_FS)
            sep = "   |   "
            title_r = _trunc(model.title or spec.title, BODY_F, HEADER_FS, CONTENT_W * 0.5) + sep
            canvas.setFillColor(accent)
            canvas.drawRightString(CR, hy, conf)
            canvas.setFillColor(strong)
            canvas.drawRightString(CR - cw, hy, title_r)
            canvas.setStrokeColor(hair)
            canvas.setLineWidth(0.5)
            canvas.line(CX, H - 15.6 * mm, CR, H - 15.6 * mm)
        fy = 12 * mm
        draw_logo_tile(canvas, CX, fy - 3.8, 13)
        fm_head, fm_last = _split_wordmark(brand.firm_name)
        canvas.setFont(WORDMARK_F, 9)
        canvas.setFillColor(strong)
        canvas.drawString(CX + 18, fy - 1.5, fm_head)
        if fm_last:
            canvas.setFillColor(accent)
            canvas.drawString(CX + 18 + stringWidth(fm_head, WORDMARK_F, 9), fy - 1.5, fm_last)
        canvas.setFillColor(muted)
        canvas.setFont(BODY_F, 8)
        canvas.drawRightString(CR, fy - 1.5, f"{max(doc.page - 1, 1):02d}")   # page 1 is the cover -> '01'
        canvas.restoreState()

    flow = []
    # Page 1 stays the canvas-painted cover: keep the flow's first page visually empty, then switch to the
    # 'Later' template (letterhead + running header/footer) via NextPageTemplate before the first break.
    flow.append(Spacer(1, 2))
    flow.append(NextPageTemplate("Later"))
    flow.append(PageBreak())
    # Letterhead: logo mark (if configured) + the Inter wordmark (dark head + accent trailing token).
    if _logo_path:
        try:
            from reportlab.platypus import Image as _RLImage
            _img = _RLImage(str(_logo_path), width=12 * mm, height=12 * mm)
            _img.hAlign = "LEFT"
            flow.append(_img)
            flow.append(Spacer(1, 3 * mm))
        except Exception:  # pragma: no cover - defensive against a bad image
            pass
    wm_head, wm_last = _split_wordmark(brand.firm_name)
    wm = (f"<b>{esc(wm_head)}"
          + (f'<font color="{brand.accent_color}">{esc(wm_last)}</font>' if wm_last else "")
          + "</b>")
    flow.append(Paragraph(wm, firmst))
    flow.append(Paragraph(f'<font color="{MUTED}">{esc(brand.firm_tagline)}</font>', body))
    flow.append(HRFlowable(width="100%", thickness=1.4, color=accent, spaceBefore=4, spaceAfter=6))
    flow.append(Paragraph(f'<font color="{MUTED}">{esc(brand.letterhead)}</font>', body))
    flow.append(Spacer(1, 8 * mm))
    flow.append(Paragraph(esc(_date_only(now)), right))
    flow.append(Paragraph(esc(brand.letter_addressee), body))
    flow.append(Spacer(1, 4 * mm))
    flow.append(Paragraph(esc(model.title or spec.title), titlest))

    def section_heading(text):
        """A letter section heading in the report's style: strong grotesque + a thin red accent rule."""
        flow.append(Paragraph(esc(text), headst))
        flow.append(HRFlowable(width="100%", thickness=1.0, color=accent, spaceBefore=3, spaceAfter=7))

    def render_block(blk):
        if blk.kind == "para":
            # Join soft-wrapped source lines into one paragraph flowable (see the report renderer) so the
            # 12pt space-after separates real paragraphs instead of every wrapped line.
            flow.append(Paragraph(inline(" ".join(blk.lines)), body))
        elif blk.kind in ("bullet", "ordered"):
            for i, l in enumerate(blk.lines, 1):
                bullet = "&bull;" if blk.kind == "bullet" else f"{i}."
                flow.append(Paragraph(f"{bullet}&nbsp;{inline(l)}", litem))
        elif blk.kind == "blockquote":
            flow.append(Paragraph(f'<i><font color="#5b6673">{inline(" ".join(blk.lines))}</font></i>', body))
        elif blk.kind == "code":
            flow.append(Preformatted("\n".join(blk.lines),
                                     ParagraphStyle("LCode", fontName=MONO_F, fontSize=8.5, leading=11,
                                                    textColor=ink)))
        elif blk.kind == "table" and blk.rows:
            data = []
            for ri, row in enumerate(blk.rows):
                st = (ParagraphStyle("LTh", parent=body, fontName=HEAD_F, textColor=strong, spaceAfter=0)
                      if ri == 0 else lcell)
                data.append([Paragraph(inline(c), st) for c in row])
            t = Table(data, repeatRows=1, hAlign="LEFT")
            t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.5, line),
                                   ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor(TABLE_HEADER_FILL)),
                                   ("LINEBELOW", (0, 0), (-1, 0), 1.0, line),
                                   ("VALIGN", (0, 0), (-1, -1), "TOP"),
                                   ("TOPPADDING", (0, 0), (-1, -1), 6), ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                                   ("LEFTPADDING", (0, 0), (-1, -1), 8), ("RIGHTPADDING", (0, 0), (-1, -1), 8)]))
            flow.append(t)

    for blk in model.preamble:
        render_block(blk)
    for sec in model.sections:
        section_heading(sec.title)
        for blk in sec.blocks:
            render_block(blk)
    # signature block
    flow.append(Spacer(1, 18 * mm))
    flow.append(HRFlowable(width=76 * mm, thickness=0.75, color=ink, spaceAfter=4, hAlign="LEFT"))
    flow.append(Paragraph(f"<b>{esc(brand.letter_signatory)}</b>", body))

    # A BaseDocTemplate (not SimpleDocTemplate) so page 1 is the dark cover and pages 2+ the letter, mirroring
    # the findings report: the 'Cover' template paints the cover, 'Later' carries the running header + footer.
    class _LetterDoc(BaseDocTemplate):
        def __init__(self, *a, on_cover=None, on_later=None, **kw):
            super().__init__(*a, **kw)
            frame = Frame(self.leftMargin, self.bottomMargin, self.width, self.height, id="normal")
            self.addPageTemplates([
                PageTemplate(id="Cover", frames=[frame], onPage=on_cover, pagesize=self.pagesize),
                PageTemplate(id="Later", frames=[frame], onPage=on_later, pagesize=self.pagesize)])

    doc = _LetterDoc(str(out_path), pagesize=A4,
                     leftMargin=LM, rightMargin=RM,
                     topMargin=24 * mm, bottomMargin=20 * mm,
                     title=model.title or spec.title, author=brand.firm_name,
                     on_cover=draw_cover, on_later=decorate)
    doc.build(flow)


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


# --------------------------------------------------------------------------------------------------
# VALUE as impact CONTEXT (V9c) -- when an engagement carries target_model.json, the findings report is
# annotated with READ-ONLY crown-jewel value context: an "Affected asset value" note on each finding whose
# affected asset matches a crown jewel, plus an executive "Crown-jewel coverage" context block. HARD
# INVARIANT: value is reporting CONTEXT ONLY -- it NEVER changes a finding's CVSS score, VRT category,
# severity rating, or the risk ordering's numeric basis (it only appends prose blocks). Absent target_model
# ⇒ annotate_value_context is a NO-OP ⇒ a byte-identical report. Tier constants are imported from
# value_rank (VALUE_CROWN_JEWEL / VALUE_SENSITIVE), never redefined.
# --------------------------------------------------------------------------------------------------
_VALUE_CONTEXT_TIERS = (VALUE_CROWN_JEWEL, VALUE_SENSITIVE)


def load_target_model(eng):
    """Best-effort read of target_model.json (root OR a subdir) under an engagement dir, or None when absent
    / unreadable. The value model is a CONTEXT-only reporting input — a missing model yields a byte-identical
    report (annotate_value_context then no-ops)."""
    eng = Path(eng)
    for p in [eng / "target_model.json"] + sorted(eng.glob("*/target_model.json")):
        if p.is_file():
            try:
                return json.loads(p.read_text(encoding="utf-8"))
            except Exception:  # noqa: BLE001
                return None
    return None


def _crown_jewel_entries(target_model) -> list:
    """[(name, tier, score, refs)] for each crown jewel whose value.tier ∈ {crown-jewel, sensitive}. refs =
    the lower-cased {asset_ref} ∪ surface_refs (the asset's stable references, matched against a finding's
    affected asset). CONTEXT only — never a severity/ordering input."""
    out = []
    for cj in ((target_model or {}).get("crown_jewels") or []):
        if not isinstance(cj, dict):
            continue
        val = cj.get("value") if isinstance(cj.get("value"), dict) else {}
        tier = str(val.get("tier") or "").strip().lower()
        if tier not in _VALUE_CONTEXT_TIERS:
            continue
        refs = set()
        if str(cj.get("asset_ref") or "").strip():
            refs.add(str(cj.get("asset_ref")).strip().lower())
        for r in (cj.get("surface_refs") or []):
            if str(r).strip():
                refs.add(str(r).strip().lower())
        name = str(cj.get("name") or cj.get("id") or "asset").strip() or "asset"
        score = val.get("score")
        out.append((name, tier, score if isinstance(score, int) else None, refs))
    return out


def _value_host_of(s) -> str:
    """A tolerant host key (scheme/userinfo/port/path stripped, lower-cased) for value-context matching."""
    s = str(s or "").strip().lower()
    s = re.sub(r"^[a-z][a-z0-9+.\-]*://", "", s)
    return s.split("/", 1)[0].split("@")[-1].split(":", 1)[0]


def _finding_affected_strings(sec: "Section") -> set:
    """Candidate affected-asset strings for a finding, from its Affected / Endpoint metadata rows (backticks
    stripped, lower-cased). Presentation-only — reuses extract_finding_detail, never re-derives a value."""
    out = set()
    try:
        det = extract_finding_detail(sec)
    except Exception:  # noqa: BLE001 - a reflow hiccup must never break rendering
        return out
    for label, value, _kind in (det.rows or []):
        if label in ("Affected", "Endpoint") and str(value).strip():
            out.add(str(value).replace("`", "").strip().lower())
    return out


def _matches_crown_jewel(refs: set, affected_strings: set) -> bool:
    """A crown jewel matches a finding when any of its refs equals / is contained in (or contains) a finding
    affected string, or their hosts match. CONTEXT-only — a loose match only adds a note, never a severity."""
    for ref in refs:
        if not ref:
            continue
        rhost = _value_host_of(ref)
        for a in affected_strings:
            if ref == a:
                return True
            if len(ref) >= 4 and (ref in a or a in ref):
                return True
            if rhost and rhost == _value_host_of(a):
                return True
    return False


def _inject_crown_jewel_coverage(model: ReportModel, jewels: list, reached: dict) -> None:
    """Append the executive 'Crown-jewel coverage' CONTEXT block to the Executive Summary (else the first
    section, else the preamble). It states which crown jewels exist and which an accepted finding reached —
    CONTEXT, not a severity input; it changes no finding and no count."""
    total = len(jewels)
    hit = sum(1 for idx in range(total) if reached.get(idx))
    lines = []
    for idx, (name, tier, score, _refs) in enumerate(jewels):
        state = "reached by an accepted finding" if reached.get(idx) else "not reached by an accepted finding"
        score_txt = f", score {score}" if isinstance(score, int) else ""
        lines.append(f"**{name}** — {tier}{score_txt}: {state}")
    blocks = [
        Block(kind="para", lines=[
            f"**Crown-jewel coverage (value context):** {total} crown-jewel/sensitive asset(s) identified; "
            f"{hit} reached by an accepted finding. Value is reporting CONTEXT only — it does NOT change any "
            "finding's severity, CVSS score, VRT category, or the risk ordering."]),
        Block(kind="bullet", lines=lines),
    ]
    target = None
    for sec in model.sections:
        if "executive summary" in (sec.title or "").strip().lower():
            target = sec
            break
    if target is None and model.sections:
        target = model.sections[0]
    if target is not None:
        target.blocks.extend(blocks)
    else:
        model.preamble.extend(blocks)


def annotate_value_context(model: ReportModel, target_model) -> int:
    """Annotate a ReportModel with READ-ONLY value CONTEXT from target_model.json and return the number of
    per-finding annotations added. A NO-OP (returns 0, mutates nothing) when target_model is falsy or carries
    no crown-jewel/sensitive asset — so the rendered report is BYTE-IDENTICAL to one rendered without it.

    HARD INVARIANT — value is reporting CONTEXT ONLY. This NEVER changes a finding's CVSS score, VRT category,
    severity rating, or the risk ordering's numeric basis: it only APPENDS prose (an 'Affected asset value'
    note subsection on a matched finding + an executive 'Crown-jewel coverage' block). The finding severities
    and counts are identical with and without it (asserted in the tests)."""
    jewels = _crown_jewel_entries(target_model)
    if not jewels:
        return 0
    reached = {}
    annotated = 0
    for sec in finding_sections(model):
        affected = _finding_affected_strings(sec)
        if not affected:
            continue
        best = None  # (rank, name, tier, score)
        for idx, (name, tier, score, refs) in enumerate(jewels):
            if _matches_crown_jewel(refs, affected):
                reached[idx] = True
                rank = 2 if tier == VALUE_CROWN_JEWEL else 1
                if best is None or rank > best[0]:
                    best = (rank, name, tier, score)
        if best is not None:
            _rank, name, tier, score = best
            score_txt = f" (score {score})" if isinstance(score, int) else ""
            line = (f"**Affected asset value:** {tier}{score_txt} — {name} "
                    "(value context only; does not change the severity/CVSS above)")
            # a labelled bullet re-flows into its own 'Affected asset value' subsection; it touches no
            # severity/CVSS the writeup already carries.
            sec.blocks.insert(0, Block(kind="bullet", lines=[line]))
            annotated += 1
    _inject_crown_jewel_coverage(model, jewels, reached)
    return annotated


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
    # Report Sans is the report typeface; findings render as clean severity-tinted cards.
    assert 'font-family: "Report Sans"' in html_doc
    assert "finding-head" in html_doc and 'class="lvl3 finding' in html_doc
    if sans_available_for_html():  # bundled Report Sans -> embedded offline via @font-face
        assert "@font-face" in html_doc and "data:font/woff2;base64," in html_doc
    import re as _re
    assert _re.findall(r"\{[a-z_]+\}", html_doc) == []  # no leftover .format() placeholders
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

    # --- value as impact CONTEXT (V9c): CONTEXT ONLY — never changes severity/CVSS/VRT or the ordering ---
    base_model = parse_markdown_report(sample)
    base_html = render_html(base_model, BrandConfig(firm_name="<FIRM>"), now="2026-01-01T00:00:00Z")
    base_sevs = [(s.finding_id, s.severity) for s in finding_sections(base_model)]
    # absent / empty target_model ⇒ a NO-OP ⇒ BYTE-IDENTICAL rendered report.
    noop_model = parse_markdown_report(sample)
    assert annotate_value_context(noop_model, None) == 0
    assert annotate_value_context(noop_model, {"crown_jewels": []}) == 0
    assert render_html(noop_model, BrandConfig(firm_name="<FIRM>"), now="2026-01-01T00:00:00Z") == base_html, \
        "absent target_model must render a byte-identical report"
    # a crown jewel matching the finding's affected asset (https://app.acme.com/search) ⇒ value CONTEXT added,
    # but the severities/counts are UNCHANGED (value never changes CVSS/VRT/severity or the ordering).
    tm = {"crown_jewels": [{"id": "cj1", "name": "Customer search store",
                            "surface_refs": ["https://app.acme.com/search"],
                            "value": {"tier": "crown-jewel", "score": 88}}]}
    val_model = parse_markdown_report(sample)
    n = annotate_value_context(val_model, tm)
    assert n == 1, n
    assert [(s.finding_id, s.severity) for s in finding_sections(val_model)] == base_sevs, \
        "value context must NOT change any finding's severity"
    assert severity_counts(counted_finding_sections(val_model)) == \
        severity_counts(counted_finding_sections(base_model)), "value context must NOT change the counts"
    val_html = render_html(val_model, BrandConfig(firm_name="<FIRM>"), now="2026-01-01T00:00:00Z")
    assert "Affected asset value" in val_html and "crown-jewel" in val_html and "score 88" in val_html
    assert "Crown-jewel coverage" in val_html and "reached by an accepted finding" in val_html
    # a lower-tier (standard/low) crown jewel is NOT value-context-promoted (tier gate via value_rank consts).
    assert annotate_value_context(parse_markdown_report(sample),
                                  {"crown_jewels": [{"id": "x", "name": "n", "surface_refs": ["/search"],
                                                     "value": {"tier": "standard"}}]}) == 0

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

    # Value CONTEXT (V9c): when the engagement carries a target_model.json, annotate the FINDINGS report with
    # read-only crown-jewel value context. CONTEXT ONLY — it never changes a finding's CVSS/VRT/severity or
    # the risk ordering; absent target_model ⇒ no annotation ⇒ byte-identical report.
    _target_model = load_target_model(args.engagement) if args.engagement else None

    documents = []
    for spec, src in jobs:
        model = parse_markdown_report(src.read_text(encoding="utf-8"))
        if spec.key == "report" and _target_model:
            annotate_value_context(model, _target_model)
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
