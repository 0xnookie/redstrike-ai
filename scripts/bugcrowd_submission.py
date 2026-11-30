#!/usr/bin/env python3
"""bugcrowd_submission.py -- the bug-bounty submission generator (roadmap L-D).

For a PROGRAM-flagged engagement (scope.yaml `program.platform` = bugcrowd | hackerone) this reads the
reporting skill's `report/findings_consolidated.json` and, for each ACCEPTED, in-scope, non-duplicate
finding, emits a form-structured, paste-ready submission at `<eng>/submissions/<finding-id>.md` carrying
the platform's form fields (Summary/Title - Target - Technical severity - Vulnerability details:
description, steps to reproduce, PoC/evidence refs, impact, remediation).

Why this exists (the incident it prevents): on a live engagement the operator had to ASK for a Bugcrowd
submission, and the hand-written one shipped a FABRICATED VRT category (a category that does not exist in
the taxonomy). This generator STAMPS the VRT from the pinned taxonomy and VALIDATES it BEFORE writing:

  * if a finding already carries a `vrt{}` block (finding.schema.json), THAT block is validated;
  * otherwise the VRT is resolved from the finding's CWE/category;
  * the resolved/authored VRT is checked with the vrt core's path-existence (anti-FABRICATION) and
    elevation (anti-INFLATION) guards. If it FAILS, the submission is REFUSED and a clear error naming the
    finding is emitted -- so a fabricated/invalid VRT is STRUCTURALLY IMPOSSIBLE to emit.

Platform-aware headline:
  * bugcrowd  -> the VRT path + priority IS the technical-severity headline (a finding that can't carry a
                 valid VRT is refused -- bugcrowd needs the VRT bucket);
  * hackerone -> CWE + CVSS is the headline; a VRT is OPTIONAL supplementary context (an unresolvable VRT
                 is simply omitted, but an AUTHORED-and-invalid vrt{} block is still refused, loudly).

Secrets are redacted and evidence is referenced BY PATH (vault ref + sha256 fingerprint), never inlined
raw. Idempotent: a re-run overwrites each submission cleanly (atomic write). STDLIB ONLY.

The VRT core (scripts/vrt.py) is built in parallel; this module imports it defensively so it (and its
tests) never hard-crash before integration -- see `_require_vrt`.

CLI:
    python scripts/bugcrowd_submission.py --engagement engagements/<dir>
    python scripts/bugcrowd_submission.py --selftest

Exit codes: 0 = ran clean (incl. a no-op non-program engagement); 3 = at least one finding was REFUSED
(invalid/fabricated VRT -- the valid ones are still written; a loud attention signal); 2 = usage / the
vrt core has not landed yet / inputs missing.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

HERE = Path(__file__).resolve()
SCRIPTS = HERE.parent
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

# --- shared helpers (reuse, don't duplicate) --------------------------------------------------------
# atomic_write: the one shared atomic file-write helper (same resolution as dedup.py / export_formats.py).
try:
    from atomicio import atomic_write
except ImportError:  # pragma: no cover - only under path-based loading without scripts/ on sys.path
    import importlib.util as _ilu
    _aspec = _ilu.spec_from_file_location("atomicio", str(SCRIPTS / "atomicio.py"))
    _amod = _ilu.module_from_spec(_aspec)
    _aspec.loader.exec_module(_amod)
    atomic_write = _amod.atomic_write

# --- the vrt core (scripts/vrt.py) -- built IN PARALLEL; import defensively --------------------------
# Interface this module codes against (resolve on finding.cwe/category, then validate):
#   vrt.resolve_finding_vrt(cwe=None, category=None) -> {"path","id","priority","baseline"} | None
#   vrt.path_exists(path_or_id) -> bool
#   vrt.elevation_errors(path, priority, basis, rationale) -> list[str]   ([] == ok)
try:  # pragma: no cover - trivial import guard
    import vrt as vrt_core  # type: ignore
except ImportError:  # pragma: no cover
    vrt_core = None

_VRT_NOT_LANDED = (
    "scripts/vrt.py (the VRT core) is not importable yet -- this generator validates every submission's "
    "VRT against the pinned taxonomy before writing. Run after the vrt core lands (it exposes "
    "resolve_finding_vrt / path_exists / elevation_errors)."
)


def _require_vrt():
    """Return the vrt core or raise a clear, actionable error if it hasn't landed yet."""
    if vrt_core is None:
        raise RuntimeError(_VRT_NOT_LANDED)
    return vrt_core


PROGRAM_PLATFORMS = ("bugcrowd", "hackerone")


# ====================================================================================================
# scope.yaml (stdlib-only reader -- no hard PyYAML dependency)
# ====================================================================================================
def _strip_inline_comment(s: str) -> str:
    """Drop a trailing YAML `#` comment without breaking a quoted value that contains '#'."""
    q = None
    for i, ch in enumerate(s):
        if q:
            if ch == q:
                q = None
        elif ch in ("'", '"'):
            q = ch
        elif ch == "#" and (i == 0 or s[i - 1] in " \t"):
            return s[:i]
    return s


def _minimal_scope_read(text: str) -> dict:
    """Dependency-free scope.yaml parse: top-level `key: value` scalars + one level of nested maps/lists
    under them -- enough for engagement / program{} / in_scope{} / out_of_scope{}. Mirrors the console's
    fallback reader so the two agree on the simple template shape."""
    doc: dict = {}
    section = None
    list_key = None
    for raw in text.splitlines():
        line = _strip_inline_comment(raw).rstrip()
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip())
        s = line.strip()
        if s.startswith("- "):
            if section is not None and list_key is not None:
                section.setdefault(list_key, []).append(s[2:].strip().strip("\"'"))
            continue
        if ":" not in s:
            continue
        key, _, val = s.partition(":")
        key, val = key.strip(), val.strip().strip("\"'")
        if indent == 0:
            list_key = None
            if val in ("", ">", "|"):
                section = {}
                doc[key] = section
            else:
                section = None
                doc[key] = val
        elif section is not None:
            if val in ("", ">", "|"):
                list_key = key
                section.setdefault(key, [])
            elif val == "[]":
                list_key = None
                section[key] = []
            elif val == "{}":
                list_key = None
                section[key] = {}
            else:
                list_key = None
                section[key] = val
    return doc


def load_scope(scope_path) -> dict:
    """Parse a scope.yaml into a dict (PyYAML if present, else the stdlib fallback). {} if missing."""
    p = Path(scope_path)
    if not p.is_file():
        return {}
    text = p.read_text(encoding="utf-8")
    try:  # PyYAML when available -- richer, but never required
        import yaml  # type: ignore
        doc = yaml.safe_load(text) or {}
        return doc if isinstance(doc, dict) else {}
    except Exception:
        return _minimal_scope_read(text)


def program_of(scope: dict) -> dict:
    """The scope.yaml `program` block (platform/name/url/taxonomy), or {} for an ordinary pentest."""
    prog = (scope or {}).get("program")
    return prog if isinstance(prog, dict) else {}


def platform_of(program: dict) -> str:
    """Normalized platform string ('' when none/absent -> not a program engagement)."""
    plat = str((program or {}).get("platform", "none") or "none").strip().lower()
    return plat if plat in PROGRAM_PLATFORMS else ""


# ====================================================================================================
# in-scope matching (defensive -- findings_consolidated is already scope-filtered upstream)
# ====================================================================================================
def _host_of(asset: str) -> str:
    """Host of a URL/asset string, lowercased, port stripped. A bare host passes through."""
    s = str(asset or "").strip()
    if not s:
        return ""
    if "://" not in s:
        s = "//" + s  # let urlsplit treat a bare host:port/path as netloc
    netloc = urlsplit(s).netloc or urlsplit("//" + str(asset)).netloc
    host = netloc.split("@")[-1].split(":")[0].strip().lower()
    return host.rstrip(".")


def _domain_match(host: str, pattern: str) -> bool:
    """host vs an in/out-of-scope domain pattern: exact, suffix, or a leading `*.` wildcard."""
    host = host.lower().rstrip(".")
    pat = str(pattern or "").strip().lower().rstrip(".")
    if not host or not pat:
        return False
    if pat.startswith("*."):
        base = pat[2:]
        return host == base or host.endswith("." + base)
    return host == pat or host.endswith("." + pat)


def _scope_hosts(block: dict) -> list:
    """Domain patterns from a scope block: its `domains`, plus the hosts of any `urls`."""
    out = list((block or {}).get("domains") or [])
    for u in (block or {}).get("urls") or []:
        h = _host_of(u)
        if h:
            out.append(h)
    return out


def asset_in_scope(asset: str, scope: dict) -> bool:
    """Defensive in-scope check: out_of_scope wins; an in_scope match (domain/url, wildcard-aware) passes.
    When scope carries NO in_scope entries we can't decide -> include (don't over-drop; the upstream
    reporting/verify gate already dropped out-of-scope findings)."""
    host = _host_of(asset)
    if not host:
        return True
    out_block = (scope or {}).get("out_of_scope") or {}
    for pat in _scope_hosts(out_block):
        if _domain_match(host, pat):
            return False
    in_block = (scope or {}).get("in_scope") or {}
    in_hosts = _scope_hosts(in_block)
    if not in_hosts:
        return True
    return any(_domain_match(host, pat) for pat in in_hosts)


# ====================================================================================================
# reportable filter (accepted/blocked, non-duplicate, non-composite) -- mirrors reporting + export
# ====================================================================================================
_REPORTABLE_VERDICTS = {"accepted", "blocked"}


def extract_findings(data) -> list:
    """The findings list from either consolidated shape: a bare array or a {findings:[...]} report object."""
    if isinstance(data, list):
        items = data
    elif isinstance(data, dict):
        items = data.get("findings") or []
    else:
        items = []
    return [f for f in items if isinstance(f, dict)]


def _accepted_nondup(finding: dict) -> bool:
    """accepted/blocked (or already `verified`) AND not a merged duplicate — the acceptance gate shared by
    both the ordinary-finding and the composite-chain reportable filters."""
    if str(finding.get("status", "")).lower() == "duplicate":
        return False
    verdict = str(((finding.get("review") or {}).get("verdict")) or "").lower()
    if verdict:
        return verdict in _REPORTABLE_VERDICTS
    return str(finding.get("status", "")).lower() == "verified"


def is_reportable(finding: dict) -> bool:
    """accepted/blocked (or already `verified`), NOT a merged duplicate, NOT a non-additive composite
    kill-chain (same rule the reporting + export_formats filters use). Composites are handled SEPARATELY
    by is_reportable_chain so they get a submission draft without entering the severity counts."""
    if finding.get("composite"):
        return False
    return _accepted_nondup(finding)


def is_reportable_chain(finding: dict) -> bool:
    """A composite/kill-chain finding that IS submittable: composite:true + accepted/blocked + non-duplicate.
    Every leg was already independently reviewer-accepted (attack-chain-discovery-verify), so a chain draft
    makes no new unverified claim. Kept OUT of severity counts (it is non-additive), but IN submissions —
    closing the 'a verified chain had no submission' leak."""
    return bool(finding.get("composite")) and _accepted_nondup(finding)


# ====================================================================================================
# READ-ONLY de-dup oracle: consult operator-provided disclosed-report precedent
# ----------------------------------------------------------------------------------------------------
# Today de-dup runs only against INTERNAL finding status. A bug may already be publicly DISCLOSED on the
# program (a duplicate that internal status can't see). program_intel.py writes a local read-only
# precedent artifact (precedent.json, or program_scope.json's disclosed_reports) from the program's
# public disclosed reports; this consults it as an ADVISORY oracle and flags a would-be submission that
# looks like a known-disclosed duplicate. It is purely read-only: the FETCH happens outside the engine
# (operator-run program_intel), and nothing here ever submits. A flag is advisory — the operator decides.
# ====================================================================================================
import json as _json  # module-local alias so the oracle readers don't depend on _load_findings's import

# CWE -> canonical vuln-class (the precedent oracle's coarse class key; mirrors the de-dup intent).
_CWE_CLASS = {
    "CWE-79": "xss", "CWE-89": "sqli", "CWE-78": "rce", "CWE-94": "rce", "CWE-77": "rce",
    "CWE-639": "idor", "CWE-566": "idor", "CWE-918": "ssrf", "CWE-352": "csrf", "CWE-611": "xxe",
    "CWE-22": "path_traversal", "CWE-98": "lfi", "CWE-1336": "ssti", "CWE-287": "auth_bypass",
    "CWE-863": "authz", "CWE-284": "authz", "CWE-200": "info_disclosure", "CWE-601": "open_redirect",
    "CWE-502": "deserialization", "CWE-1321": "prototype_pollution", "CWE-384": "session",
}
# keyword patterns -> canonical class (applied to a reviewer-class name, a title, or a disclosed weakness).
_CLASS_PATTERNS = (
    ("xss", ("xss", "cross-site scripting", "cross site scripting")),
    ("sqli", ("sql injection", "sqli")),
    ("rce", ("rce", "remote code execution", "command injection", "code execution")),
    ("idor", ("idor", "insecure direct object", "bola", "broken object level", "object level authorization")),
    ("ssrf", ("ssrf", "server-side request forgery", "server side request forgery")),
    ("csrf", ("csrf", "cross-site request forgery", "cross site request forgery")),
    ("xxe", ("xxe", "xml external entity")),
    ("path_traversal", ("path traversal", "directory traversal")),
    ("lfi", ("lfi", "local file inclusion", "file inclusion")),
    ("ssti", ("ssti", "template injection")),
    ("open_redirect", ("open redirect",)),
    ("deserialization", ("deserialization", "deserialisation")),
    ("prototype_pollution", ("prototype pollution",)),
    ("auth_bypass", ("auth bypass", "authentication bypass", "2fa bypass", "mfa bypass")),
    ("authz", ("privilege escalation", "bfla", "function level authorization", "broken access control")),
    ("info_disclosure", ("information disclosure", "sensitive data exposure", "info leak",
                         "data exposure")),
    ("subdomain_takeover", ("subdomain takeover",)),
    ("cors", ("cors misconfig", "cross-origin resource sharing")),
    ("open_redirect", ("open redirection",)),
)
_STOP_TOKENS = frozenset((
    "the", "and", "for", "via", "with", "from", "that", "this", "when", "into", "using", "stored",
    "reflected", "blind", "vulnerability", "vuln", "issue", "bug", "report", "allows", "attacker",
    "user", "users", "page", "http", "https", "www", "com", "org", "net",
))


def _canon_class(*texts) -> set:
    """Map free text (a reviewer class, a title, a disclosed weakness) to a set of canonical classes."""
    blob = " ".join(str(t or "").lower() for t in texts)
    hits = set()
    for cls, needles in _CLASS_PATTERNS:
        if any(n in blob for n in needles):
            hits.add(cls)
    return hits


def _finding_classes(finding: dict) -> set:
    cwe = str((finding.get("category") or {}).get("cwe") or "").upper()
    classes = set()
    if cwe in _CWE_CLASS:
        classes.add(_CWE_CLASS[cwe])
    reviewer = str(((finding.get("review") or {}).get("reviewer")) or "")
    if reviewer.endswith("-verify"):
        reviewer = reviewer[: -len("-verify")]
    classes |= _canon_class(reviewer, finding.get("title"), (finding.get("category") or {}).get("owasp"))
    return classes


def _report_classes(report: dict) -> set:
    return _canon_class(report.get("weakness"), report.get("title"))


_TOKEN_RE = re.compile(r"[a-z0-9]{3,}")


def _title_tokens(s) -> set:
    return {w for w in _TOKEN_RE.findall(str(s or "").lower()) if w not in _STOP_TOKENS}


def load_precedent(engagement_dir=None, *, precedent_path=None, program_scope_path=None) -> list:
    """Load the read-only disclosed-report precedent list from a local artifact. Search order:
    an explicit precedent_path, then <eng>/precedent.json, then <eng>/program_scope.json's
    `disclosed_reports`. Returns [] when none is present (the feature is simply inert then).
    READ-ONLY: this only reads a local file written by the operator-run program_intel feeder."""
    eng = Path(engagement_dir) if engagement_dir else None
    candidates = []
    if precedent_path:
        candidates.append(("precedent", Path(precedent_path)))
    if eng:
        candidates.append(("precedent", eng / "precedent.json"))
        candidates.append(("program_scope", eng / "program_scope.json"))
    if program_scope_path:
        candidates.append(("program_scope", Path(program_scope_path)))
    for kind, p in candidates:
        if not p or not p.is_file():
            continue
        try:
            data = _json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        rows = data.get("disclosed_reports") if isinstance(data, dict) else None
        if isinstance(rows, list):
            return [r for r in rows if isinstance(r, dict)]
    return []


def precedent_matches(finding: dict, disclosed_reports: list) -> list:
    """Return the disclosed reports that look like a precedent/duplicate of `finding`. CONSERVATIVE +
    advisory: requires a shared canonical vuln-class AND (a shared host OR a shared significant title
    term), so an unrelated report is not flagged. Never asserts a duplicate — it's a 'check this' signal.
    """
    fcls = _finding_classes(finding)
    if not fcls:
        return []
    ftok = _title_tokens(finding.get("title"))
    fhost = _host_of(finding.get("asset", ""))
    out = []
    for r in disclosed_reports or []:
        rcls = _report_classes(r)
        shared_cls = fcls & rcls
        if not shared_cls:
            continue
        rtok = _title_tokens(r.get("title"))
        shared_terms = ftok & rtok
        host_hit = bool(fhost) and (fhost in str(r.get("url", "")).lower()
                                    or fhost in str(r.get("title", "")).lower())
        if shared_terms or host_hit:
            out.append({
                "title": str(r.get("title", "") or ""),
                "url": str(r.get("url", "") or ""),
                "weakness": str(r.get("weakness", "") or ""),
                "state": str(r.get("state", "") or ""),
                "class": sorted(shared_cls),
                "shared_terms": sorted(shared_terms),
            })
    return out


# ====================================================================================================
# secret redaction (defense-in-depth; the primary guarantee is evidence-by-path)
# ====================================================================================================
# `Bearer <token>` / an Authorization value -> mask the credential, keep the label.
_BEARER_RE = re.compile(r"(?i)\b(bearer|authorization\s*[:=]?)\s+([A-Za-z0-9._~+/\-]{8,}=*)")
# key = value / key: value for the common credential labels -> mask the value only.
_KV_SECRET_RE = re.compile(
    r"(?i)\b(api[_-]?key|apikey|x-api-key|access[_-]?token|refresh[_-]?token|client[_-]?secret|"
    r"session[_-]?token|auth[_-]?token|token|secret|password|passwd|pwd)"
    r"(\s*[:=]\s*)([\"']?)([^\s\"']{4,})"
)


def redact(text: str) -> str:
    """Mask obvious inline secrets in free text. Conservative: only masks credential-labelled values and
    Bearer tokens, so ordinary prose/payloads survive. Evidence is still referenced by path, never raw."""
    if not text:
        return text or ""
    s = _BEARER_RE.sub(lambda m: f"{m.group(1)} <redacted>", str(text))
    s = _KV_SECRET_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{m.group(3)}<redacted>", s)
    return s


# ====================================================================================================
# VRT stamping + validation (the anti-fabrication / anti-inflation core)
# ====================================================================================================
def _p_str(priority) -> str:
    """Normalize a priority to 'P1'..'P5', or '' for None/'varies'/unknown."""
    if priority is None:
        return ""
    if isinstance(priority, bool):
        return ""
    if isinstance(priority, int):
        return f"P{priority}" if 1 <= priority <= 5 else ""
    s = str(priority).strip()
    if not s or s.lower() == "varies":
        return ""
    m = re.match(r"^[Pp]?([1-5])$", s)
    return f"P{m.group(1)}" if m else ""


def _category_hint(finding: dict):
    """Best-effort vuln-class hint for the VRT resolver's `category` arg: the reviewer class
    (e.g. 'idor-verify' -> 'idor'), else an OWASP/WSTG id. The CWE is the primary key; this is the
    fallback the resolver may use when the CWE doesn't map. (INTEGRATOR: confirm the resolver keys
    `category` on this class-name form; the CWE path is the load-bearing one.)"""
    rev = str(((finding.get("review") or {}).get("reviewer")) or "").strip().lower()
    if rev.endswith("-verify"):
        rev = rev[: -len("-verify")]
    if rev:
        return rev
    cat = finding.get("category") or {}
    return (cat.get("owasp") or cat.get("wstg") or None)


class _Refused(Exception):
    """A VRT that cannot be emitted (fabricated path / inflated priority / unresolvable on bugcrowd)."""


def _elevation_advisory(vrt, path, severity, basis):
    """ADVISORY under-call check via the vrt core: when the DEMONSTRATED `severity` ranks MORE severe than
    the path's taxonomy baseline, return the advisory dict prompting an argued elevation (never auto-
    applied). Returns None otherwise. Defensive: the parallel-built vrt core (and the test fakes) may not
    implement elevation_candidate, and it is only meaningful for a BASELINE priority (an already-argued
    elevation/reduction is the operator's explicit call, not an under-call to flag)."""
    fn = getattr(vrt, "elevation_candidate", None)
    if not callable(fn) or str(basis or "baseline") != "baseline" or not path or not severity:
        return None
    try:
        return fn(path, demonstrated_severity=severity)
    except Exception:
        return None


def resolve_submission_vrt(finding: dict, platform: str, vrt=None, strict_bucket: bool = True):
    """Return a normalized vrt_info dict to stamp, or None when no VRT is carried (allowed on hackerone,
    and on a composite chain when strict_bucket is False -- a chain must never be LOST to a hard refusal).

    Raises `_Refused(reason)` when a VRT is present/required but invalid -- the caller turns that into a
    named, written-nothing refusal so a fabricated/inflated VRT is structurally impossible to emit. An
    AUTHORED-and-invalid vrt{} block is ALWAYS refused (fabrication/inflation integrity), regardless of
    strict_bucket; only an UNRESOLVABLE bucket on bugcrowd relaxes to None when strict_bucket is False.

    `vrt_info` also carries an advisory `elevation` (None unless the demonstrated severity out-ranks the
    baseline) -- an ADVISORY only; it never changes the stamped priority.

    vrt_info = {path, id, priority(Pn|''), baseline(int|None), basis, rationale, source, elevation}
    """
    vrt = vrt or _require_vrt()
    severity = str(finding.get("severity") or "").strip().lower() or None

    # (1) An AUTHORED vrt{} block on the finding -> validate THAT (any platform; invalid -> refuse loudly).
    block = finding.get("vrt")
    if isinstance(block, dict) and (block.get("path") or block.get("id")):
        ref = str(block.get("path") or block.get("id"))
        if not vrt.path_exists(ref):
            raise _Refused(
                f"authored vrt {ref!r} does NOT resolve in the pinned taxonomy (fabricated VRT category)")
        errs = vrt.elevation_errors(
            block.get("path") or block.get("id"),
            block.get("priority"),
            block.get("priority_basis", "baseline"),
            block.get("priority_rationale", ""),
        )
        if errs:
            raise _Refused("authored vrt failed validation -- " + "; ".join(errs))
        basis = block.get("priority_basis", "baseline")
        return {
            "path": block.get("path") or ref,
            "id": block.get("id"),
            "priority": _p_str(block.get("priority")),
            "baseline": None,
            "basis": basis,
            "rationale": str(block.get("priority_rationale") or ""),
            "source": "authored",
            "elevation": _elevation_advisory(vrt, block.get("path") or ref, severity, basis),
        }

    # (2) No authored block -> RESOLVE from the finding's CWE/category.
    cwe = str((finding.get("category") or {}).get("cwe") or "").strip() or None
    hint = _category_hint(finding)
    resolved = vrt.resolve_finding_vrt(cwe=cwe, category=hint)
    if not isinstance(resolved, dict) or not (resolved.get("path") or resolved.get("id")):
        if platform == "bugcrowd" and strict_bucket:
            raise _Refused(
                f"no VRT resolves from cwe={cwe!r} / category={hint!r} -- bugcrowd requires a VRT "
                f"technical-severity bucket; add a finding.vrt{{}} block or a mappable category.cwe")
        return None  # hackerone (or a lenient chain): VRT is optional -> omit it, headline is CWE/CVSS

    ref = str(resolved.get("path") or resolved.get("id"))
    if not vrt.path_exists(ref):
        if platform == "bugcrowd" and strict_bucket:
            raise _Refused(f"resolved VRT {ref!r} failed the taxonomy existence check")
        return None
    errs = vrt.elevation_errors(ref, resolved.get("priority"), "baseline", "")
    if errs:
        if platform == "bugcrowd" and strict_bucket:
            raise _Refused("resolved VRT failed validation -- " + "; ".join(errs))
        return None
    base = resolved.get("baseline")
    return {
        "path": resolved.get("path") or ref,
        "id": resolved.get("id"),
        "priority": _p_str(resolved.get("priority")) or _p_str(base),
        "baseline": base if isinstance(base, int) else None,
        "source": "resolved",
        "basis": "baseline",
        "rationale": "",
        "elevation": _elevation_advisory(vrt, resolved.get("path") or ref, severity, "baseline"),
    }


# ====================================================================================================
# rendering
# ====================================================================================================
def _fenced_steps(steps) -> str:
    lines = []
    for i, step in enumerate(steps or [], 1):
        lines.append(f"{i}. {redact(str(step)).strip()}")
    return "\n".join(lines) if lines else "_No reproduction steps recorded on the finding._"


def _evidence_block(evidence) -> str:
    """Reference each evidence artifact BY PATH (+ sha256 fingerprint); never inline a raw vault artifact.
    A white-box `code_citation` keeps its file:line and a redacted snippet (the citation IS the proof)."""
    rows = []
    for ev in evidence or []:
        if not isinstance(ev, dict):
            continue
        etype = str(ev.get("type") or "artifact")
        if etype == "code_citation":
            loc = f"{ev.get('file', '?')}:{ev.get('line', '?')}"
            commit = f" @ {ev.get('commit')}" if ev.get("commit") else ""
            snip = redact(str(ev.get("snippet") or "")).rstrip()
            rows.append(f"- `code_citation` {loc}{commit}\n\n  ```\n  "
                        + "\n  ".join(snip.splitlines()) + "\n  ```")
        else:
            ref = str(ev.get("ref") or "(no ref)")
            sha = ev.get("sha256")
            fp = f" (sha256 `{str(sha)[:12]}...`)" if sha else ""
            rows.append(f"- `{etype}` -> `{ref}`{fp}")
    return "\n".join(rows) if rows else "_No evidence artifacts referenced._"


def _severity_headline(finding: dict, platform: str, vrt_info) -> str:
    """The platform's technical-severity headline line."""
    sev = str(finding.get("severity", "info")).lower()
    cvss = str(finding.get("cvss_vector") or "").strip()
    cwe = str((finding.get("category") or {}).get("cwe") or "").strip()
    if platform == "bugcrowd":
        if not vrt_info:
            # only reachable for a composite chain whose VRT couldn't be resolved (strict_bucket=False):
            # still submit (never LOSE the chain), but tell the operator to pick the bucket by hand.
            line = "**VRT:** _select the highest-impact leg's taxonomy bucket (not auto-resolvable for a chain)_"
            extra = f"  \nDemonstrated severity: **{sev}**"
            if cvss:
                extra += f" - CVSS `{cvss}`"
            return line + extra
        # VRT path + priority IS the headline.
        prio = vrt_info.get("priority") or "per taxonomy baseline"
        line = f"**VRT:** `{vrt_info['path']}` - **{prio}**"
        if vrt_info.get("basis") and vrt_info["basis"] != "baseline":
            line += f" ({vrt_info['basis']}: {redact(vrt_info.get('rationale', '')).strip()})"
        extra = f"  \nDemonstrated severity: **{sev}**"
        if cvss:
            extra += f" - CVSS `{cvss}`"
        return line + extra
    # hackerone: CWE + CVSS is the headline; VRT (if resolved) is supplementary.
    head = f"**Weakness:** {cwe or 'n/a'} - **Severity:** {sev}"
    if cvss:
        head += f"  \n**CVSS:** `{cvss}`"
    if vrt_info and vrt_info.get("path"):
        prio = vrt_info.get("priority") or "baseline"
        head += f"  \n_VRT (supplementary):_ `{vrt_info['path']}` - {prio}"
    return head


def render_submission(finding: dict, program: dict, platform: str, vrt_info, precedent=None,
                      is_chain: bool = False) -> str:
    """Render one form-structured, paste-ready submission markdown for the given platform.

    `precedent` is an optional list of disclosed-report matches (the read-only de-dup oracle); when
    non-empty, a loud ADVISORY callout is prepended so the operator verifies non-duplicate before
    sending. It never blocks or submits — the human decides.

    `is_chain` marks a composite kill-chain submission (every leg already independently reviewer-accepted):
    a chain callout is prepended, and the draft is submitted as a chained-impact report. `vrt_info` may
    carry an advisory `elevation` (a likely under-call); when present a callout prompts the operator to
    author an argued elevation through the UNCHANGED elevation gate — it NEVER changes the stamped VRT."""
    fid = str(finding.get("id") or "RS-UNKNOWN")
    title = redact(str(finding.get("title") or "(untitled finding)")).strip()
    asset = str(finding.get("asset") or "").strip()
    handle = str((program or {}).get("name") or "").strip()
    url = str((program or {}).get("url") or "").strip()
    platform_label = {"bugcrowd": "Bugcrowd", "hackerone": "HackerOne"}.get(platform, platform)

    prog_line = f"{platform_label}"
    if handle:
        prog_line += f" - program `{handle}`"
    if url:
        prog_line += f" - {url}"

    out = []
    out.append(f"# {title}")
    out.append("")
    out.append(f"> Paste-ready {platform_label} submission for `{fid}`. Generated from "
               f"`report/findings_consolidated.json`; a human reviews + sends it.")
    out.append("")
    if is_chain:
        out.append("> **Composite kill-chain.** Every leg below was INDEPENDENTLY verified by its own "
                   "`*-verify` reviewer (via attack-chain-discovery); this draft re-states them as one "
                   "chained-impact report. It makes NO new unverified claim, and it is EXCLUDED from the "
                   "report's severity counts (non-additive) — it is submitted for the combined impact only.")
        out.append("")
    elev = (vrt_info or {}).get("elevation") if isinstance(vrt_info, dict) else None
    if elev:
        out.append(f"> **Possible UNDER-call — consider an argued elevation.** The demonstrated severity "
                   f"ranks **{elev.get('demonstrated')}** but the stamped VRT baseline is "
                   f"**{elev.get('baseline')}**. If the impact supports it, author `priority_basis: "
                   f"argued-elevation` + a `priority_rationale` at `{elev.get('suggested')}` "
                   f"(validated by the elevation gate; NEVER auto-applied). Baseline is stamped as-is.")
        out.append("")
    if precedent:
        out.append(f"> **POSSIBLE DUPLICATE ({len(precedent)}) — verify before sending.** This finding "
                   "matches already-disclosed report(s) on the program:")
        for m in precedent:
            ref = f"[{m.get('title') or 'disclosed report'}]({m['url']})" if m.get("url") \
                else (m.get("title") or "disclosed report")
            cls = ", ".join(m.get("class") or [])
            out.append(f">   - {ref}" + (f"  _(class: {cls})_" if cls else ""))
        out.append("> Confirm it is genuinely NEW / non-duplicate per the program's dedup policy before "
                   "you submit.")
        out.append("")
    out.append("## Submission form")
    out.append("")
    out.append(f"- **Program:** {prog_line}")
    out.append(f"- **Title / Summary:** {title}")
    out.append(f"- **Target / Asset:** `{asset}`" if asset else "- **Target / Asset:** _(not recorded)_")
    out.append(f"- **Technical severity:** {_severity_headline(finding, platform, vrt_info)}")
    out.append("")
    out.append("## Vulnerability details")
    out.append("")
    out.append("### Description")
    impact = redact(str(finding.get("impact") or "")).strip()
    out.append(impact if impact else "_No impact/description text on the finding._")
    out.append("")
    out.append("### Steps to reproduce")
    out.append(_fenced_steps(finding.get("reproduction")))
    out.append("")
    out.append("### Proof / evidence")
    out.append("_Evidence is referenced from the sealed engagement vault; secrets appear only as "
               "redacted fingerprints._")
    out.append("")
    out.append(_evidence_block(finding.get("evidence")))
    out.append("")
    out.append("### Impact")
    out.append(impact if impact else "_See description._")
    out.append("")
    out.append("### Remediation")
    rem = redact(str(finding.get("remediation") or "")).strip()
    out.append(rem if rem else "_No remediation recorded._")
    out.append("")
    refs = [str(r) for r in (finding.get("references") or []) if str(r).strip()]
    if refs:
        out.append("### References")
        out.extend(f"- {r}" for r in refs)
        out.append("")
    if str(finding.get("status", "")).lower() == "verified" and \
            str(((finding.get("review") or {}).get("verdict")) or "").lower() == "blocked":
        pot = str(finding.get("potential_severity") or "").strip()
        out.append("> **Confirmed - demonstration limited:** full impact was blocked by target/"
                   "environment state." + (f" Potential severity: **{pot}**." if pot else ""))
        out.append("")
    out.append("---")
    out.append(f"_Finding `{fid}` - submission draft. Confirm scope + non-duplicate + severity before "
               f"sending._")
    return "\n".join(out).rstrip() + "\n"


# ====================================================================================================
# orchestration
# ====================================================================================================
def _load_findings(findings_path) -> list:
    import json
    p = Path(findings_path)
    if not p.is_file():
        return []
    return extract_findings(json.loads(p.read_text(encoding="utf-8")))


def generate(engagement_dir=None, *, findings_path=None, scope_path=None, out_dir=None, vrt=None,
             precedent_path=None, skip_precedent_dupes=False) -> dict:
    """Emit the submissions/ set for a program-flagged engagement.

    Returns a result dict:
        {platform, program, written:[{id,path,vrt,precedent,composite}], refused:[{id,reason}],
         skipped_scope:[id], precedent_flagged:[{id,matches}], skipped_precedent:[id], precedent_count:int,
         skipped_total:int, chains:[id], elevation_candidates:[{id,advisory}], is_program:bool}
    No-op (is_program False, nothing written) for a non-program engagement.

    COMPOSITE KILL-CHAINS: a composite finding whose every leg was independently reviewer-accepted
    (attack-chain-discovery-verify) ALSO gets a submission draft (closing the 'a verified chain had no
    submission' leak) — marked as a chain, kept OUT of the severity counts, and allowed to omit the VRT
    bucket rather than be LOST to a hard refusal (strict_bucket=False).

    ELEVATION CANDIDATES: a finding whose demonstrated severity out-ranks its resolved VRT baseline is
    surfaced as an advisory (prompting an argued elevation through the UNCHANGED elevation gate) — it never
    changes the stamped VRT.

    READ-ONLY de-dup: a local precedent artifact (precedent.json / program_scope.json disclosed_reports,
    written by the operator-run program_intel feeder) is consulted as an advisory oracle. A matched
    finding is ANNOTATED with a 'possible duplicate' callout; with `skip_precedent_dupes` it is skipped
    instead. Nothing here ever submits or writes to a platform.
    """
    eng = Path(engagement_dir) if engagement_dir else None
    scope_p = Path(scope_path) if scope_path else (eng / "scope.yaml" if eng else None)
    findings_p = Path(findings_path) if findings_path else (
        eng / "report" / "findings_consolidated.json" if eng else None)
    submissions_dir = Path(out_dir) if out_dir else (eng / "submissions" if eng else None)

    scope = load_scope(scope_p) if scope_p else {}
    program = program_of(scope)
    platform = platform_of(program)
    result = {"platform": platform, "program": program, "written": [], "refused": [],
              "skipped_scope": [], "precedent_flagged": [], "skipped_precedent": [],
              "precedent_count": 0, "skipped_total": 0, "chains": [], "elevation_candidates": [],
              "is_program": bool(platform)}
    if not platform:
        return result  # ordinary pentest -> no-op, byte-identical to before

    vrt = vrt or _require_vrt()
    precedent = load_precedent(eng, precedent_path=precedent_path)
    result["precedent_count"] = len(precedent)
    findings = _load_findings(findings_p) if findings_p else []
    reportable = [f for f in findings if is_reportable(f)]
    chains = [f for f in findings if is_reportable_chain(f)]
    result["skipped_total"] = len(findings) - len(reportable) - len(chains)

    # Ordinary findings first, then composite kill-chains (tagged + VRT-lenient so a chain is never LOST).
    for finding in reportable + chains:
        fid = str(finding.get("id") or "RS-UNKNOWN")
        is_chain = bool(finding.get("composite"))
        if not asset_in_scope(finding.get("asset", ""), scope):
            result["skipped_scope"].append(fid)
            continue
        try:
            vrt_info = resolve_submission_vrt(finding, platform, vrt=vrt, strict_bucket=not is_chain)
        except _Refused as r:
            result["refused"].append({"id": fid, "reason": str(r)})
            continue
        if isinstance(vrt_info, dict) and vrt_info.get("elevation"):
            result["elevation_candidates"].append({"id": fid, "advisory": vrt_info["elevation"]})
        matches = precedent_matches(finding, precedent) if precedent else []
        if matches:
            result["precedent_flagged"].append({"id": fid, "matches": matches})
            if skip_precedent_dupes:
                result["skipped_precedent"].append(fid)
                continue
        md = render_submission(finding, program, platform, vrt_info, precedent=matches, is_chain=is_chain)
        target = submissions_dir / f"{fid}.md"
        atomic_write(target, md)
        if is_chain:
            result["chains"].append(fid)
        result["written"].append({"id": fid, "path": str(target),
                                  "vrt": (vrt_info or {}).get("path"),
                                  "precedent": bool(matches), "composite": is_chain})
    return result


def _print_report(result: dict, quiet: bool = False) -> None:
    if not result["is_program"]:
        if not quiet:
            print("bugcrowd_submission: not a program engagement (scope.yaml program.platform is "
                  "none/absent) -- no submissions emitted.")
        return
    plat = result["platform"]
    for w in result["written"]:
        if not quiet:
            print(f"  WROTE  {w['id']} -> {w['path']}"
                  + (f"  [VRT {w['vrt']}]" if w.get("vrt") else "")
                  + ("  [CHAIN]" if w.get("composite") else "")
                  + ("  [POSSIBLE DUP]" if w.get("precedent") else ""))
    for s in result["skipped_scope"]:
        if not quiet:
            print(f"  SKIP   {s} -- asset out of program scope")
    for s in result.get("skipped_precedent", []):
        if not quiet:
            print(f"  SKIP   {s} -- matches a disclosed-report precedent (--skip-precedent-dupes)")
    for f in result.get("precedent_flagged", []):
        titles = "; ".join(m.get("title", "") for m in f.get("matches", []))[:120]
        print(f"  DUP?   {f['id']} -- possible duplicate of disclosed report(s): {titles}", file=sys.stderr)
    for ec in result.get("elevation_candidates", []):
        adv = ec.get("advisory") or {}
        print(f"  ELEV?  {ec['id']} -- possible under-call: demonstrated {adv.get('demonstrated')} vs "
              f"baseline {adv.get('baseline')} (consider an argued elevation to {adv.get('suggested')})",
              file=sys.stderr)
    for r in result["refused"]:
        print(f"  REFUSED {r['id']} -- {r['reason']}", file=sys.stderr)
    if not quiet:
        extra = ""
        if result.get("precedent_count"):
            extra = (f", {len(result.get('precedent_flagged', []))} possible-dup vs "
                     f"{result['precedent_count']} precedent(s)")
        if result.get("chains"):
            extra += f", {len(result['chains'])} chain(s)"
        if result.get("elevation_candidates"):
            extra += f", {len(result['elevation_candidates'])} elevation-candidate(s)"
        print(f"bugcrowd_submission[{plat}]: {len(result['written'])} written, "
              f"{len(result['refused'])} refused, {len(result['skipped_scope'])} out-of-scope{extra}.")


# ====================================================================================================
# selftest (deterministic, no cross-dependency -- uses an in-process fake vrt core)
# ====================================================================================================
class _FakeVrt:
    """A minimal stand-in for scripts/vrt.py used by --selftest (the unit tests monkeypatch their own)."""
    _REAL = {
        "server_side_injection > content_spoofing > text_injection",
        "cross_site_scripting > stored",
        "stored",
        "text_injection",
    }
    _BY_CWE = {
        "CWE-79": {"path": "cross_site_scripting > stored", "id": "stored", "priority": "P2", "baseline": 2},
    }

    def resolve_finding_vrt(self, cwe=None, category=None):
        return self._BY_CWE.get(str(cwe or "").upper())

    def path_exists(self, ref):
        return str(ref).strip().lower() in {p.lower() for p in self._REAL}

    _BASELINE = {"cross_site_scripting > stored": 2, "stored": 2,
                 "server_side_injection > content_spoofing > text_injection": 5, "text_injection": 5}
    _SEV2P = {"critical": 1, "high": 2, "medium": 3, "low": 4, "info": 5}

    def elevation_errors(self, path, priority, basis, rationale):
        base = {"server_side_injection > content_spoofing > text_injection": 5}.get(
            str(path).strip().lower())
        pr = _p_str(priority)
        claimed = int(pr[1:]) if pr else None
        if claimed is not None and base is not None and claimed < base:
            if basis != "argued-elevation":
                return [f"priority {pr} stronger than baseline P{base} without argued-elevation"]
            if not str(rationale or "").strip():
                return ["argued-elevation requires a priority_rationale"]
        return []

    def elevation_candidate(self, path, demonstrated_severity=None, demonstrated_priority=None):
        base = self._BASELINE.get(str(path).strip().lower())
        dem = None
        if demonstrated_priority is not None:
            pr = _p_str(demonstrated_priority)
            dem = int(pr[1:]) if pr else None
        if dem is None and demonstrated_severity is not None:
            dem = self._SEV2P.get(str(demonstrated_severity).strip().lower())
        if dem is None or not isinstance(base, int) or dem >= base:
            return None
        return {"baseline": f"P{base}", "demonstrated": f"P{dem}", "suggested": f"P{dem}",
                "ceiling": None, "over_ceiling": False,
                "needs": "priority_basis=argued-elevation + priority_rationale", "note": "under-call"}


def selftest() -> int:
    import json
    import tempfile
    fake = _FakeVrt()
    fails = []

    def check(name, cond):
        if not cond:
            fails.append(name)

    # redaction
    check("redact-bearer", "<redacted>" in redact("Authorization: Bearer abcdefgh12345678"))
    check("redact-kv", redact("api_key=SECRETVALUE1234").endswith("<redacted>"))
    check("redact-prose", "token in the url" in redact("token in the url").lower())

    # scope matching
    sc = {"in_scope": {"domains": ["*.example.com"]}, "out_of_scope": {"domains": ["admin.example.com"]}}
    check("scope-in", asset_in_scope("https://app.example.com/x", sc))
    check("scope-out", not asset_in_scope("https://admin.example.com/x", sc))
    check("scope-nomatch", not asset_in_scope("https://evil.test/x", sc))

    base_find = {"id": "RS-2026-001", "title": "Stored XSS", "asset": "https://app.example.com/p",
                 "category": {"cwe": "CWE-79"}, "severity": "high", "status": "verified",
                 "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                 "impact": "runs in victim session", "remediation": "encode output",
                 "evidence": [{"type": "request_response", "ref": "poc/x.http", "sha256": "a" * 64}],
                 "reproduction": ["GET /p", "observe alert"],
                 "review": {"verdict": "accepted", "reviewer": "xss-stored-verify"}}

    with tempfile.TemporaryDirectory() as td:
        eng = Path(td) / "eng"
        (eng / "report").mkdir(parents=True)
        (eng / "scope.yaml").write_text(
            "engagement: t\nprogram:\n  platform: bugcrowd\n  name: acme\n  taxonomy: vrt\n"
            "in_scope:\n  domains:\n    - '*.example.com'\n", encoding="utf-8")
        bad = dict(base_find, id="RS-2026-002",
                   vrt={"path": "Totally Made Up > Nope", "priority": "P1"})
        (eng / "report" / "findings_consolidated.json").write_text(
            json.dumps([base_find, bad]), encoding="utf-8")
        res = generate(eng, vrt=fake)
        check("program-detected", res["platform"] == "bugcrowd")
        check("one-written", [w["id"] for w in res["written"]] == ["RS-2026-001"])
        check("one-refused", [r["id"] for r in res["refused"]] == ["RS-2026-002"])
        check("file-exists", (eng / "submissions" / "RS-2026-001.md").is_file())
        check("no-bad-file", not (eng / "submissions" / "RS-2026-002.md").is_file())
        md = (eng / "submissions" / "RS-2026-001.md").read_text(encoding="utf-8")
        check("bugcrowd-vrt-headline", "VRT:" in md and "cross_site_scripting > stored" in md)
        check("no-spurious-elevation", res["elevation_candidates"] == [])  # high == baseline P2

    # composite kill-chain + elevation advisory + VRT-lenient chain
    with tempfile.TemporaryDirectory() as td:
        eng = Path(td) / "eng"
        (eng / "report").mkdir(parents=True)
        (eng / "scope.yaml").write_text(
            "engagement: t\nprogram:\n  platform: bugcrowd\n  name: acme\n  taxonomy: vrt\n"
            "in_scope:\n  domains:\n    - '*.example.com'\n", encoding="utf-8")
        # a CRITICAL (P1) finding on a CWE-79 (baseline P2) class -> an under-call elevation advisory.
        undercalled = dict(base_find, id="RS-2026-010", severity="critical")
        # a composite chain whose category resolves -> written as a chain, OUT of counts.
        chain = {"id": "RS-2026-011", "title": "IDOR + XSS account takeover chain",
                 "asset": "https://app.example.com/acct", "category": {"cwe": "CWE-79"},
                 "severity": "critical", "status": "verified", "composite": True,
                 "impact": "full account takeover", "remediation": "fix both legs",
                 "evidence": [{"type": "request_response", "ref": "poc/chain.http", "sha256": "b" * 64}],
                 "reproduction": ["leg 1: IDOR", "leg 2: stored XSS fires"],
                 "review": {"verdict": "accepted", "reviewer": "attack-chain-discovery-verify"}}
        # a composite chain whose VRT does NOT resolve -> still written (strict_bucket=False), not refused.
        chain_novrt = {"id": "RS-2026-012", "title": "Multi-step logic chain",
                       "asset": "https://app.example.com/flow", "category": {"cwe": "CWE-0000"},
                       "severity": "high", "status": "verified", "composite": True,
                       "impact": "privilege drift", "remediation": "add invariant",
                       "evidence": [{"type": "request_response", "ref": "poc/flow.http", "sha256": "c" * 64}],
                       "reproduction": ["step 1", "step 2"],
                       "review": {"verdict": "accepted", "reviewer": "attack-chain-discovery-verify"}}
        (eng / "report" / "findings_consolidated.json").write_text(
            json.dumps([undercalled, chain, chain_novrt]), encoding="utf-8")
        res = generate(eng, vrt=fake)
        check("elevation-flagged", "RS-2026-010" in [e["id"] for e in res["elevation_candidates"]])
        emd = (eng / "submissions" / "RS-2026-010.md").read_text(encoding="utf-8")
        check("elevation-callout", "UNDER-call" in emd and "argued-elevation" in emd)
        check("chains-written", sorted(res["chains"]) == ["RS-2026-011", "RS-2026-012"])
        check("chain-not-refused", res["refused"] == [])
        cmd = (eng / "submissions" / "RS-2026-011.md").read_text(encoding="utf-8")
        check("chain-callout", "Composite kill-chain" in cmd and "EXCLUDED from the report's severity" in cmd)
        nmd = (eng / "submissions" / "RS-2026-012.md").read_text(encoding="utf-8")
        check("chain-novrt-written", "select the highest-impact leg" in nmd)
        check("chain-ids-in-written", {"RS-2026-011", "RS-2026-012"} <=
              {w["id"] for w in res["written"] if w.get("composite")})

    # non-program -> no-op
    with tempfile.TemporaryDirectory() as td:
        eng = Path(td) / "eng"
        (eng / "report").mkdir(parents=True)
        (eng / "scope.yaml").write_text("engagement: t\nprogram:\n  platform: none\n", encoding="utf-8")
        (eng / "report" / "findings_consolidated.json").write_text(json.dumps([base_find]), "utf-8")
        res = generate(eng, vrt=fake)
        check("nonprogram-noop", not res["is_program"] and res["written"] == [])
        check("nonprogram-nodir", not (eng / "submissions").exists())

    if fails:
        print("SELFTEST FAILURES: " + ", ".join(fails), file=sys.stderr)
        return 1
    print("bugcrowd_submission selftest: OK")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Emit paste-ready bug-bounty submissions (VRT-validated).")
    ap.add_argument("--engagement", help="engagement dir (reads report/findings_consolidated.json + scope.yaml)")
    ap.add_argument("--findings", help="override path to findings_consolidated.json")
    ap.add_argument("--scope", help="override path to scope.yaml")
    ap.add_argument("--out-dir", help="override the submissions/ output dir")
    ap.add_argument("--precedent", help="override path to the read-only disclosed-report precedent "
                                        "(default: <eng>/precedent.json, then program_scope.json)")
    ap.add_argument("--skip-precedent-dupes", action="store_true",
                    help="do NOT write a submission for a finding that matches a disclosed-report "
                         "precedent (default: write it with a 'possible duplicate' callout)")
    ap.add_argument("--quiet", action="store_true", help="only print refusals (to stderr)")
    ap.add_argument("--selftest", action="store_true", help="run the deterministic in-process self-test")
    args = ap.parse_args(argv)

    if args.selftest:
        return selftest()
    if not (args.engagement or args.findings or args.scope):
        ap.error("choose --engagement <dir> (or --findings/--scope for an explicit run, or --selftest)")

    try:
        result = generate(args.engagement, findings_path=args.findings, scope_path=args.scope,
                          out_dir=args.out_dir, precedent_path=args.precedent,
                          skip_precedent_dupes=args.skip_precedent_dupes)
    except RuntimeError as e:  # vrt core not landed yet
        print(f"bugcrowd_submission: {e}", file=sys.stderr)
        return 2
    _print_report(result, quiet=args.quiet)
    return 3 if result["refused"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
