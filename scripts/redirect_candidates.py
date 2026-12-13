#!/usr/bin/env python3
"""
redirect_candidates.py -- harvest open-redirect CANDIDATES from RAW crawl URLs (names + VALUES kept).

WHY THIS EXISTS (the recall leak it closes):
  The recon -> surface -> open-redirect path used to SHRED the one lead that matters -- a param carrying
  an absolute-URL value on a concrete route -- into three disconnected tokens, and never rejoined them:
    * path templating:   /go/launch   -> endpoints.txt "/go/{action}"   (concrete verb lost)
    * query stripping:   ?url=https://ext/          -> dropped during consolidation
    * de-attribution:    the param survived only as a bare name "url" (no route, no value)
  So "GET /go/launch?url=https://ext/" -- a textbook open redirect -- never existed as a
  single object for any skill to reason about. ci_scope.signals_from_url() ALREADY classifies that URL as
  `param:redirect`, but it is wired only into scan-diff and, by the time anything ran, the URL was gone.

WHAT IT DOES:
  Reads the RAW crawl URLs (crawl.txt / gau / js-analysis endpoints) AND operator-surfaced leads (a pasted
  Katana URL, via --url or content-discovery/redirect_leads.txt), preserves query NAMES + VALUES, and
  re-joins (host, route, param, example_value) into redirect CANDIDATES. A param is a candidate when its
  NAME is in the ci_scope redirect catalog (reused, single source of truth) OR its VALUE looks like a URL
  (the structural heuristic the name catalog alone misses -- catches oddly-named redirect params like
  `?x=https://evil`). Writes:
    * candidates[]    -- rich per-lead detail for the open-redirect executor to confirm.
    * surface_items[] -- {kind:param, value:"name@host/route"} so surface.py OWES each lead to
                         open-redirect and the breadth/recall gate FAILS if it is left untested.

WHAT IT IS NOT:
  Not a finding and not a confirmation. A candidate is a LEAD; the open-redirect executor must still
  confirm an external redirect (server 3xx OR a client-side/DOM navigation sink) and its reviewer verify
  it. Deterministic: filesystem/URLs in, JSON out. Stdlib only (+ ci_scope, sibling module).
"""
from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit, parse_qsl, unquote

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ci_scope import _REDIRECT_KEYS  # authoritative redirect param-name catalog (reused, not duplicated)

REDIRECT_NAMES = frozenset(k.lower() for k in _REDIRECT_KEYS)

# Client-side-only schemes: a redirect VALUE here bites only at a JS/DOM navigation sink, and is an XSS
# primitive -> hand to xss-dom as well as open-redirect.
_DANGEROUS_SCHEMES = ("javascript", "data", "vbscript", "blob", "filesystem")


def _pct_decode(v: str, rounds: int = 3) -> str:
    """Percent-decode a few rounds to defeat double-encoding (%252f...), idempotent once stable."""
    cur = str(v or "")
    for _ in range(rounds):
        nxt = unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def value_is_urlish(raw) -> tuple:
    """Does a PARAM VALUE look like a redirect destination? STRUCTURAL URL markers only -- an explicit or
    malformed scheme, `//` / `\\` authority starts, their %-encoded forms, and dangerous client-side
    schemes. Bare hostnames are deliberately NOT matched here (that is the scope-host check, which needs
    scope.yaml) so the false-positive rate on ordinary values (`search`, `file.json`) stays near zero.
    Returns (is_urlish: bool, reason: str, scheme_hint: str)."""
    if raw is None:
        return (False, "", "")
    s = str(raw).strip()
    if not s:
        return (False, "", "")
    low = s.lower()
    dec = _pct_decode(s).strip()
    declow = dec.lower()

    # dangerous client-side schemes (raw, decoded, or with an encoded colon) -> xss-dom primitive
    for sch in _DANGEROUS_SCHEMES:
        if declow.startswith(sch + ":") or low.startswith(sch + ":") or low.startswith(sch + "%3a"):
            return (True, "scheme:" + sch, sch)

    # //authority  \\authority  /\  \/  -- WHATWG treats backslash as a slash
    if re.match(r"^[/\\]{2}", dec):
        return (True, "scheme-relative", "")
    # explicit scheme + authority: http(s)/ftp/ws(s)://...
    if re.match(r"^(https?|ftp|wss?)://", declow):
        return (True, "absolute-url", "")
    # single-/no-slash scheme obfuscation: https:/host , https:host
    if re.match(r"^https?:/?[^/\s]", declow):
        return (True, "scheme-malformed", "")
    # encoded slashes / encoded scheme that only show up before decode
    if low.startswith("%2f%2f") or low.startswith("%5c") or "%3a%2f%2f" in low or low.startswith("%2f%5c"):
        return (True, "encoded-slashes", "")
    # any generic scheme://authority after decode (unusual schemes)
    if re.match(r"^[a-z][a-z0-9+.\-]*://", declow):
        return (True, "scheme-authority", "")
    return (False, "", "")


def _norm_domains(scope_domains) -> list:
    out = []
    for d in scope_domains or []:
        d = str(d or "").strip().lower().lstrip("*.").rstrip(".")
        if d:
            out.append(d)
    return out


def _value_targets_scope(raw, scope_domains) -> bool:
    """A value whose host is (a sub of) an in-scope domain -- the redirect-to-own-domain params that are
    worth an allowlist-bypass attempt even when they carry no scheme (`?next=app.target.com/x`)."""
    doms = _norm_domains(scope_domains)
    if not doms:
        return False
    dec = _pct_decode(str(raw or "")).strip().lstrip("/\\")
    host = re.split(r"[/?#:]", dec, maxsplit=1)[0].lower().strip()
    if "." not in host:
        return False
    return any(host == d or host.endswith("." + d) for d in doms)


def classify_param(name, value, scope_domains=None):
    """Return a candidate dict if (name in catalog) OR (value looks like a URL) OR (value targets scope);
    else None."""
    name_l = str(name or "").strip().lower()
    name_hit = name_l in REDIRECT_NAMES
    v_hit, v_reason, scheme = value_is_urlish(value)
    scope_hit = (not v_hit) and _value_targets_scope(value, scope_domains)
    if not (name_hit or v_hit or scope_hit):
        return None
    reasons = []
    if name_hit:
        reasons.append("name")
    if v_hit:
        reasons.append("value:" + v_reason)
    elif scope_hit:
        reasons.append("value:scope-host")
    handoff, mech = [], "server_or_client"
    if scheme in ("javascript", "data", "vbscript"):
        mech, handoff = "client_side_scheme", ["xss-dom"]
    return {
        "param": str(name),
        "example_value": str(value),
        "decoded_value": _pct_decode(str(value)),
        "reasons": reasons,
        "mechanism_hint": mech,
        "handoff": handoff,
    }


def _split(url: str) -> tuple:
    """(host, route, [(k,v)...]) from a URL/endpoint string, tolerant of a scheme-less 'host/path?query'
    and a bare '/path'. Keeps query VALUES (unlike surface._path_and_params, which keeps names only). The
    scheme-less host must be reconstructed with a leading '//' so urlsplit populates netloc — otherwise the
    host is swallowed into the path and de-scoping silently fails."""
    s = str(url or "").strip()
    if not s:
        return "", "", []
    if "://" in s or s.startswith("//"):
        u = s
    elif s.startswith("/"):
        u = s  # bare '/path' — no host
    elif re.match(r"^[a-z0-9.\-]+\.[a-z]", s, re.I):
        u = "//" + s  # scheme-less 'host[/path][?query]'
    else:
        u = s
    parts = urlsplit(u)
    host = (parts.netloc or "").lower()
    if parts.scheme or parts.netloc:
        route = parts.path or "/"
        query = parts.query
    else:
        route = s.split("?", 1)[0] or "/"
        query = s.split("?", 1)[1] if "?" in s else ""
    pairs = parse_qsl(query, keep_blank_values=True)
    return host, route, pairs


def harvest(urls, scope_domains=None) -> list:
    """Harvest redirect candidates from an iterable of URL strings. De-duped by (host, route, param),
    preferring a URL-ish example value over a benign one so the recorded example is exploit-shaped."""
    best = {}  # (host, route, param) -> candidate (+ host/route/_rank)
    for u in urls:
        host, route, pairs = _split(u)
        for k, v in pairs:
            cand = classify_param(k, v, scope_domains)
            if not cand:
                continue
            key = (host, route, k.lower())
            # rank: a value-based hit (real URL in the value) beats a name-only hit (no/benign value)
            rank = 2 if any(r.startswith("value:") for r in cand["reasons"]) else 1
            cand = {"host": host, "route": route, **cand, "_rank": rank}
            if key not in best or rank > best[key]["_rank"]:
                best[key] = cand
    out = []
    for c in sorted(best.values(), key=lambda c: (c["host"], c["route"], c["param"])):
        c.pop("_rank", None)
        out.append(c)
    return out


def to_surface_items(candidates) -> list:
    """`param` surface items in surface.py's host-less `name@/route` attribution (matching _attr_param) so
    they line up 1:1 with the ledger rows the raw-crawl enumeration creates. Informational: the ledger
    enumerates the SAME leads authoritatively + de-scoped from the raw crawl; these carry the redirect
    classification for the open-redirect skill to cross-reference."""
    items, seen = [], set()
    for c in candidates:
        route = c.get("route", "")
        val = f"{c['param']}@{route}" if route else c["param"]
        if val in seen:
            continue
        seen.add(val)
        items.append({"kind": "param", "value": val,
                      "discovered_by": "redirect-candidates", "signals": ["param:redirect"]})
    return items


# --------------------------------------------------------------------------- sources
def _read_lines(p: Path) -> list:
    try:
        return [ln.strip() for ln in p.read_text(encoding="utf-8", errors="replace").splitlines()
                if ln.strip() and not ln.strip().startswith("#")]
    except OSError:
        return []


def _scope_domains(eng: Path) -> list:
    for name in ("scope.yaml", "scope.yml"):
        p = eng / name
        if not p.is_file():
            continue
        doms, in_block = [], False
        for ln in p.read_text(encoding="utf-8", errors="replace").splitlines():
            st = ln.strip()
            if re.match(r"^(in_scope|out_of_scope)\s*:", st):
                in_block = st.startswith("in_scope")
                continue
            if in_block:
                m = re.match(r"^-\s*(['\"]?)([A-Za-z0-9.*_-]+)\1\s*$", st)
                if m:
                    doms.append(m.group(2))
        if doms:
            return doms
    return []


def gather_urls(eng: Path | None, extra_files, extra_urls) -> tuple:
    urls, sources = [], []
    if eng:
        cd = eng / "content-discovery"
        for name in ("crawl.txt", "redirect_leads.txt", "urls.txt", "gau.txt", "wayback.txt"):
            p = cd / name
            if p.is_file():
                urls += _read_lines(p)
                sources.append(str(p))
        for findings in sorted((eng / "js-analysis").glob("out/*/findings")) + sorted(eng.glob("out/*/findings")):
            ep = findings / "endpoints.jsonl"
            if ep.is_file():
                for ln in _read_lines(ep):
                    try:
                        o = json.loads(ln)
                        v = o.get("url") or o.get("path") if isinstance(o, dict) else o
                        if v:
                            urls.append(v)
                    except (ValueError, TypeError):
                        continue
                sources.append(str(ep))
    for f in extra_files or []:
        p = Path(f)
        if p.is_file():
            urls += _read_lines(p)
            sources.append(str(p))
    urls += list(extra_urls or [])
    if extra_urls:
        sources.append("--url")
    # keep order, drop dups
    seen, uniq = set(), []
    for u in urls:
        if u not in seen:
            seen.add(u)
            uniq.append(u)
    return uniq, sources


def _host_in_scope(host, scope_domains) -> bool:
    """A candidate LIVES on this host (the redirect destination may legitimately be off-site, so we scope
    the host the param sits on, never its value). No scope known or a host-less/relative line -> keep."""
    doms = _norm_domains(scope_domains)
    h = str(host or "").strip().lower().split(":", 1)[0]
    if not doms or not h:
        return True
    return any(h == d or h.endswith("." + d) for d in doms)


def build(eng: Path | None, extra_files, extra_urls) -> dict:
    urls, sources = gather_urls(eng, extra_files, extra_urls)
    scope = _scope_domains(eng) if eng else []
    cands = [c for c in harvest(urls, scope) if _host_in_scope(c.get("host"), scope)]
    return {
        "generated_at": _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "engagement": eng.name if eng else None,
        "sources": sources,
        "scope_domains": scope,
        "url_count": len(urls),
        "candidates": cands,
        "surface_items": to_surface_items(cands),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Harvest open-redirect candidates from raw crawl URLs.")
    ap.add_argument("--engagement", help="engagement dir; auto-reads content-discovery/* + js-analysis + writes redirect_candidates.json")
    ap.add_argument("--crawl", action="append", default=[], metavar="FILE", help="extra URL/crawl file (repeatable)")
    ap.add_argument("--url", action="append", default=[], metavar="URL", help="operator-surfaced lead URL, e.g. a pasted Katana line (repeatable)")
    ap.add_argument("--out", help="output JSON path (default: <engagement>/content-discovery/redirect_candidates.json)")
    ap.add_argument("--json", action="store_true", dest="as_json", help="print the result to stdout")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()

    if args.selftest:
        selftest()
        return 0

    eng = Path(args.engagement) if args.engagement else None
    if not (eng or args.crawl or args.url):
        ap.error("need --engagement, --crawl, or --url")
    result = build(eng, args.crawl, args.url)

    out = Path(args.out) if args.out else (eng / "content-discovery" / "redirect_candidates.json" if eng else None)
    if out:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        print(f"wrote {out}: {len(result['candidates'])} candidate(s) from {result['url_count']} url(s)")
    if args.as_json or not out:
        print(json.dumps(result, indent=2))
    return 0


def selftest() -> None:
    # value heuristic
    for good in ("https://evil.example", "http://evil.example", "//evil.example", "/\\evil.example",
                 "\\\\evil.example", "https:/evil.example", "https:evil.example", "%2f%2fevil.example",
                 "%5cevil.example", "https%3A%2F%2Fevil.example", "javascript:alert(1)",
                 "data:text/html,x", "%2521%2f..", ):
        pass
    assert value_is_urlish("https://evil.example")[0]
    assert value_is_urlish("//evil.example")[0]
    assert value_is_urlish("/\\evil.example")[0]
    assert value_is_urlish("https:/evil.example")[0]
    assert value_is_urlish("%2f%2fevil.example")[0]
    assert value_is_urlish("https%3A%2F%2Fevil.example")[0]
    assert value_is_urlish("javascript:alert(1)")[2] == "javascript"
    # benign values must NOT trip it
    assert not value_is_urlish("search")[0]
    assert not value_is_urlish("report.json")[0]
    assert not value_is_urlish("42")[0]
    assert not value_is_urlish("")[0]

    # the operator's exact Katana URL -> a candidate, flagged by BOTH name and value
    c = classify_param("url", "https%3A%2F%2Fevil.example%2F")
    assert c and "name" in c["reasons"] and any(r.startswith("value:") for r in c["reasons"]), c
    # odd-named param caught by VALUE alone (the ci_scope name catalog misses this)
    assert classify_param("x", "https://evil.example") is not None
    assert classify_param("x", "search") is None
    # scope-host value (no scheme) caught only with scope domains
    assert classify_param("foo", "app.target.com/next", scope_domains=["target.com"]) is not None
    assert classify_param("foo", "app.target.com/next") is None

    # end-to-end harvest + join (route, param, value)
    cands = harvest([
        "https://www.example.com/go/launch?url=https%3A%2F%2Fevil.example%2F",
        "www.example.com/search?q=hello",                      # not redirect-ish -> dropped
        "https://www.example.com/go?r=//evil.example&x=1",     # odd name `r`, URL value -> candidate
    ])
    params = {(c["host"], c["route"], c["param"]) for c in cands}
    assert ("www.example.com", "/go/launch", "url") in params, cands
    assert ("www.example.com", "/go", "r") in params, cands
    assert not any(c["param"] == "q" for c in cands), cands

    items = to_surface_items(cands)
    assert {"url@/go/launch", "r@/go"} <= {it["value"] for it in items}, items
    assert all(it["kind"] == "param" for it in items)

    # scheme-less 'host/path?query' must resolve host correctly (else de-scoping silently fails)
    assert _split("www.example.com/go/x?url=//e") == ("www.example.com", "/go/x", [("url", "//e")]), _split("www.example.com/go/x?url=//e")
    assert _split("/go/x?url=//e")[0] == ""  # bare path -> no host

    print("redirect_candidates selftest OK")


if __name__ == "__main__":
    sys.exit(main())
