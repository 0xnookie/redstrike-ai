#!/usr/bin/env python3
"""
route_siblings.py -- extrapolate SIBLING routes/params from a discovered one, in the SAME naming convention.

WHY THIS EXISTS (the recall leak it closes):
  An app that exposes `/cmd/openInternalBrowser?url=` almost certainly exposes its SIBLINGS -- the same
  developer, the same convention: `closeInternalBrowser`, `executeInternalBrowser`, `openExternalBrowser`,
  `openUser`, ... None are linked, so a crawl never reaches them, yet each is a deterministic
  naming-convention transform of a route we ALREADY found. A flat wordlist never guesses them (it has no
  idea of THIS app's verbs/nouns/casing); only an extrapolation seeded from the discovered surface does.

WHAT IT DOES (the intelligent extrapolator):
  For each discovered route/param it (1) splits path segments and DETECTS casing -- camelCase, PascalCase,
  snake_case, kebab-case, lower, UPPER -- tokenizing accordingly; (2) identifies a leading VERB + OBJECT
  against the vocab bank; (3) generates siblings by verb-swap (open->close/execute/update/...),
  object-noun-swap (seeded with nouns discovered ON THIS target + a common-noun bank), and antonym/pair
  substitution (internal<->external, open<->close, enable<->disable, ...); (4) RE-APPLIES the original
  segment's detected casing to every generated token (snake in -> snake out; camel in -> camel out); and
  (5) keeps the same base path AND re-homes the sibling under other discovered first-segments (`/api/`,
  `/admin/`, `/internal/`). Discovered routes/params are never re-emitted. De-duped + bounded. The vocab
  bank lives in skills/content-discovery/refs/route_vocab.txt. Writes:
    * route_sibling_candidates.json -- {candidates:[{value,kind,source,rationale}], surface_items, count}
    * route_sibling_candidates.txt  -- one candidate per line (`#`-comments allowed).

WHAT IT IS NOT:
  Not a finding and not a confirmation. Every sibling is a LEAD -- it asserts NOTHING about whether the
  route exists; the fuzzer / exposed-surface executor must still probe it. Deterministic + bounded:
  filesystem in, JSON out. Stdlib only, `python -I` safe.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import json
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit, parse_qsl

# vocab-bank data file, resolved relative to this script (scripts/ -> repo root -> skills/...)
_DEFAULT_VOCAB = Path(__file__).resolve().parent.parent / "skills" / "content-discovery" / "refs" / "route_vocab.txt"

# Embedded fallback so the extrapolator still works (and self-tests) if the data file is unreadable.
_FALLBACK_VOCAB = {
    "verbs": ["open", "close", "get", "list", "create", "read", "update", "delete", "execute", "run",
              "invoke", "redirect", "forward", "enable", "disable", "reset", "import", "export",
              "download", "upload", "grant", "revoke", "add", "remove", "start", "stop", "lock",
              "unlock", "login", "logout", "register", "verify", "validate", "refresh", "generate",
              "fetch", "send", "approve", "reject"],
    "antonym_pairs": [("open", "close"), ("internal", "external"), ("enable", "disable"),
                      ("add", "remove"), ("start", "stop"), ("lock", "unlock"), ("import", "export"),
                      ("grant", "revoke"), ("show", "hide"), ("allow", "deny")],
    "nouns": ["user", "account", "admin", "session", "token", "config", "command", "browser", "file",
              "order", "invoice", "payment", "profile", "setting", "role", "permission", "key", "secret",
              "job", "task", "report", "log", "device", "node", "service", "endpoint"],
}

_MAX_PER_SEGMENT = 60   # cap siblings per mutated segment
_MAX_CONTEXT_NOUNS = 25  # cap target-seeded nouns folded into object-swap
_MAX_FIRST_SEGMENTS = 6  # cap other first-segments a sibling is re-homed under
MAX_CANDIDATES = 2000    # global cap per run so a probe sweep stays WAF-safe

_CAMEL_SPLIT = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|[0-9]+")


# --------------------------------------------------------------------------- vocab bank
def load_vocab(path=None) -> dict:
    """Parse the sectioned route_vocab.txt into {verbs:set, antonyms:dict(both-directions), nouns:list}.
    Falls back to the embedded bank if the file is missing/unreadable so the module stays self-contained."""
    verbs, nouns, pairs = [], [], []
    text = None
    p = Path(path) if path else _DEFAULT_VOCAB
    try:
        text = p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        text = None
    if text is not None:
        section = None
        for raw in text.splitlines():
            line = raw.strip()
            if not line:
                continue
            if line.startswith("#"):
                head = line.lstrip("#").strip().lower()
                if head in ("verbs", "antonym_pairs", "nouns"):
                    section = head
                continue
            if section == "verbs":
                verbs += [t.lower() for t in line.split()]
            elif section == "nouns":
                nouns += [t.lower() for t in line.split()]
            elif section == "antonym_pairs":
                for tok in line.split():
                    if ":" in tok:
                        a, b = tok.split(":", 1)
                        a, b = a.strip().lower(), b.strip().lower()
                        if a and b:
                            pairs.append((a, b))
    if not verbs or not nouns or not pairs:  # unreadable / empty -> embedded fallback
        verbs = verbs or list(_FALLBACK_VOCAB["verbs"])
        nouns = nouns or list(_FALLBACK_VOCAB["nouns"])
        pairs = pairs or list(_FALLBACK_VOCAB["antonym_pairs"])
    antonyms = {}
    for a, b in pairs:
        antonyms.setdefault(a, b)
        antonyms.setdefault(b, a)
    return {"verbs": set(verbs), "verbs_sorted": sorted(set(verbs)),
            "antonyms": antonyms, "nouns": sorted(set(nouns))}


# --------------------------------------------------------------------------- casing engine
def detect_case(seg: str) -> str:
    """One of: snake, snake_upper, kebab, kebab_upper, camel, pascal, upper, lower."""
    if "_" in seg:
        return "snake_upper" if seg.isupper() else "snake"
    if "-" in seg:
        return "kebab_upper" if seg.isupper() else "kebab"
    if len(seg) > 1 and seg.isupper() and seg.isalpha():
        return "upper"
    has_upper = any(c.isupper() for c in seg)
    has_lower = any(c.islower() for c in seg)
    if has_upper and has_lower:
        return "camel" if seg[0].islower() else "pascal"
    return "lower"


def tokenize(seg: str, style: str) -> list:
    """Lowercase token list for a segment under its detected casing."""
    if style in ("snake", "snake_upper"):
        toks = seg.split("_")
    elif style in ("kebab", "kebab_upper"):
        toks = seg.split("-")
    elif style in ("camel", "pascal"):
        toks = _CAMEL_SPLIT.findall(seg)
    else:  # upper / lower -> a single (possibly concatenated) word
        toks = [seg]
    return [t.lower() for t in toks if t]


def recase(tokens, style: str) -> str:
    """Re-apply `style` to lowercase `tokens` -> a segment string."""
    toks = [t for t in tokens if t]
    if not toks:
        return ""
    if style == "snake":
        return "_".join(toks)
    if style == "snake_upper":
        return "_".join(t.upper() for t in toks)
    if style == "kebab":
        return "-".join(toks)
    if style == "kebab_upper":
        return "-".join(t.upper() for t in toks)
    if style == "camel":
        return toks[0] + "".join(t.capitalize() for t in toks[1:])
    if style == "pascal":
        return "".join(t.capitalize() for t in toks)
    if style == "upper":
        return "".join(t.upper() for t in toks)
    return "".join(toks)  # lower / flat


def split_role(tokens, verbs) -> tuple:
    """(verb, object_tokens). Verb-led if the first token is a bank verb, or a flat single token starts
    with one (`openbrowser` -> open + browser); else verb=None and the whole is the object."""
    if tokens and tokens[0] in verbs:
        return tokens[0], tokens[1:]
    if len(tokens) == 1:
        t = tokens[0]
        for v in sorted(verbs, key=len, reverse=True):
            if t.startswith(v) and len(t) > len(v):
                return v, [t[len(v):]]
    return None, list(tokens)


# --------------------------------------------------------------------------- sibling generation
def _ordered_nouns(context_nouns, vocab) -> list:
    out, seen = [], set()
    for n in list(context_nouns or []) + vocab["nouns"]:
        n = str(n or "").lower()
        if n and n not in seen:
            seen.add(n)
            out.append(n)
    return out[:_MAX_CONTEXT_NOUNS]


def segment_siblings(seg: str, vocab, context_nouns=None) -> list:
    """(sibling_segment, rationale) list for one segment, bounded by _MAX_PER_SEGMENT."""
    style = detect_case(seg)
    tokens = tokenize(seg, style)
    if not tokens:
        return []
    verb, obj = split_role(tokens, vocab["verbs"])
    out, seen = [], set()

    def emit(new_tokens, why):
        s = recase(new_tokens, style)
        if s and s != seg and s not in seen:
            seen.add(s)
            out.append((s, why))

    # 1) verb-swap (keep object, replace a leading verb with every other bank verb)
    if verb is not None:
        for v2 in vocab["verbs_sorted"]:
            if v2 != verb:
                emit([v2] + obj, f"verb-swap {verb}->{v2}")
    # 2) antonym / pair substitution on any matching token
    for i, t in enumerate(tokens):
        ant = vocab["antonyms"].get(t)
        if ant:
            nt = list(tokens)
            nt[i] = ant
            emit(nt, f"antonym {t}->{ant}")
    # 3) object-noun-swap (seeded with target nouns + the common-noun bank)
    cand_nouns = _ordered_nouns(context_nouns, vocab)
    if verb is not None:
        for n in cand_nouns:                    # verb + a single object noun (openUser / openCommand)
            emit([verb, n], f"object-swap -> {n}")
        for i in range(len(obj)):               # replace one object noun in place
            for n in cand_nouns:
                if obj[i] != n:
                    nobj = list(obj)
                    nobj[i] = n
                    emit([verb] + nobj, f"noun-swap {obj[i]}->{n}")
    else:
        for i in range(len(obj)):
            for n in cand_nouns:
                if obj[i] != n:
                    nobj = list(obj)
                    nobj[i] = n
                    emit(nobj, f"noun-swap {obj[i]}->{n}")
    return out[:_MAX_PER_SEGMENT]


def route_siblings(path: str, vocab, first_segments=None, context_nouns=None) -> list:
    """(sibling_path, rationale) for a discovered route: mutate its LAST segment, keep the prefix, and
    re-home the sibling under other discovered first-segments."""
    segs = [s for s in str(path or "").split("/") if s]
    if not segs:
        return []
    prefix, last = segs[:-1], segs[-1]
    others = [f for f in (first_segments or []) if not prefix or f != prefix[0]][:_MAX_FIRST_SEGMENTS]
    out = []
    for sib, why in segment_siblings(last, vocab, context_nouns):
        out.append(("/" + "/".join(prefix + [sib]), why))
        if prefix:  # swap the first path segment for another discovered one
            for f in others:
                out.append(("/" + "/".join([f] + prefix[1:] + [sib]), f"{why}; prefix {prefix[0]}->{f}"))
    return out


def param_siblings(name: str, vocab, context_nouns=None) -> list:
    """(sibling_param_name, rationale) for a discovered param name (same verb/noun/casing logic)."""
    return segment_siblings(str(name or "").strip(), vocab, context_nouns)


# --------------------------------------------------------------------------- core build
def harvest(routes, params, vocab, max_candidates=MAX_CANDIDATES) -> list:
    """Build de-duped, capped sibling candidates from discovered routes + params. Knowns are never
    re-emitted."""
    known_routes = {("/" + "/".join(s for s in str(r).split("/") if s)) or "/" for r in routes}
    known_params = {str(p).strip() for p in params if str(p).strip()}

    first_segments, context_nouns = set(), []
    noun_seen = set()
    for r in routes:
        segs = [s for s in str(r).split("/") if s]
        if segs:
            first_segments.add(segs[0])
        for seg in segs:
            style = detect_case(seg)
            _verb, obj = split_role(tokenize(seg, style), vocab["verbs"])
            for n in obj:
                if n and n not in vocab["verbs"] and n not in noun_seen:
                    noun_seen.add(n)
                    context_nouns.append(n)
    for p in known_params:
        style = detect_case(p)
        _verb, obj = split_role(tokenize(p, style), vocab["verbs"])
        for n in obj:
            if n and n not in vocab["verbs"] and n not in noun_seen:
                noun_seen.add(n)
                context_nouns.append(n)
    context_nouns = sorted(context_nouns)
    first_sorted = sorted(first_segments)

    best, order = {}, []

    def add(value, kind, why):
        v = value.strip()
        if not v:
            return
        if kind == "endpoint" and v in known_routes:
            return
        if kind == "param" and v in known_params:
            return
        if v not in best:
            best[v] = (kind, "content-discovery", why)
            order.append(v)

    for r in sorted(known_routes):
        for sib, why in route_siblings(r, vocab, first_sorted, context_nouns):
            add(sib, "endpoint", why)
    for p in sorted(known_params):
        for sib, why in param_siblings(p, vocab, context_nouns):
            add(sib, "param", why)

    out = []
    for v in order[:max_candidates]:
        kind, source, why = best[v]
        out.append({"value": v, "kind": kind, "source": source, "rationale": why})
    return out


def to_surface_items(candidates) -> list:
    items, seen = [], set()
    for c in candidates:
        key = (c.get("kind", "endpoint"), c.get("value"))
        if not c.get("value") or key in seen:
            continue
        seen.add(key)
        items.append({"kind": c.get("kind", "endpoint"), "value": c["value"]})
    return items


# --------------------------------------------------------------------------- sources
def _read_lines(p: Path) -> list:
    try:
        return [ln.strip() for ln in p.read_text(encoding="utf-8", errors="replace").splitlines()
                if ln.strip() and not ln.strip().startswith("#")]
    except OSError:
        return []


def _norm_domains(scope_domains) -> list:
    out = []
    for d in scope_domains or []:
        d = str(d or "").strip().lower().lstrip("*.").rstrip(".")
        if d:
            out.append(d)
    return out


def _host_in_scope(host, scope_domains) -> bool:
    doms = _norm_domains(scope_domains)
    h = str(host or "").strip().lower().split(":", 1)[0]
    if not doms or not h:
        return True
    return any(h == d or h.endswith("." + d) for d in doms)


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


def _host_path_params(u) -> tuple:
    """(host, path, [param names]) from a URL/endpoint string."""
    s = str(u or "").strip()
    if not s:
        return "", "", []
    if "://" in s or s.startswith("//"):
        url = s
    elif s.startswith("/"):
        url = s
    elif re.match(r"^[a-z0-9.\-]+\.[a-z]", s, re.I):
        url = "//" + s
    else:
        url = s
    parts = urlsplit(url)
    host = (parts.netloc or "").lower()
    if parts.scheme or parts.netloc:
        path = parts.path or "/"
        query = parts.query
    else:
        path = s.split("?", 1)[0].split("#", 1)[0] or "/"
        query = s.split("?", 1)[1] if "?" in s else ""
    if not path.startswith("/"):
        path = "/" + path
    pnames = [k for k, _v in parse_qsl(query, keep_blank_values=True)]
    return host, path, pnames


def gather_routes_and_params(eng, extra_files, extra_urls, scope) -> tuple:
    """Collect in-scope discovered route paths + param names (content-discovery + js-analysis + leads)."""
    raw, sources = [], []
    params = set()
    if eng:
        cd = eng / "content-discovery"
        for name in ("endpoints.txt", "crawl.txt", "urls.txt", "historical.txt", "gau.txt",
                     "wayback.txt", "redirect_leads.txt"):
            p = cd / name
            if p.is_file():
                raw += _read_lines(p)
                sources.append(str(p))
        for pf in sorted(cd.glob("params*.txt")):
            for ln in _read_lines(pf):
                params.add(ln.split("@", 1)[0].strip())  # tolerate `name@/route` attribution
            sources.append(str(pf))
        cj = cd / "content.json"
        if cj.is_file():
            try:
                data = json.loads(cj.read_text(encoding="utf-8", errors="replace"))
                for r in (data.get("routes") or []) if isinstance(data, dict) else []:
                    if isinstance(r, dict):
                        if r.get("path"):
                            raw.append(str(r["path"]))
                        for pn in r.get("params") or []:
                            params.add(str(pn).strip())
                sources.append(str(cj))
            except (ValueError, OSError):
                pass
        for base in (eng / "js-analysis", eng):
            for findings in sorted(base.glob("out/*/findings")):
                epf = findings / "endpoints.jsonl"
                if epf.is_file():
                    for ln in _read_lines(epf):
                        try:
                            o = json.loads(ln)
                            v = (o.get("url") or o.get("path")) if isinstance(o, dict) else o
                            if v:
                                raw.append(v)
                        except (ValueError, TypeError):
                            continue
                    sources.append(str(epf))
                ppf = findings / "params.jsonl"
                if ppf.is_file():
                    for ln in _read_lines(ppf):
                        try:
                            o = json.loads(ln)
                            v = (o.get("name") or o.get("param")) if isinstance(o, dict) else o
                            if v:
                                params.add(str(v).strip())
                        except (ValueError, TypeError):
                            continue
                    sources.append(str(ppf))
    for f in extra_files or []:
        p = Path(f)
        if p.is_file():
            raw += _read_lines(p)
            sources.append(str(p))
    raw += list(extra_urls or [])
    if extra_urls:
        sources.append("--url")

    routes, seen = [], set()
    for u in raw:
        host, path, pnames = _host_path_params(u)
        if not _host_in_scope(host, scope):
            continue
        if path and path not in seen:
            seen.add(path)
            routes.append(path)
        for pn in pnames:
            if pn:
                params.add(pn)
    return routes, sorted(params), sources


def build(eng, extra_files=None, extra_urls=None, vocab_path=None, max_candidates=MAX_CANDIDATES) -> dict:
    eng = Path(eng) if eng else None
    scope = _scope_domains(eng) if eng else []
    vocab = load_vocab(vocab_path)
    routes, params, sources = gather_routes_and_params(eng, extra_files, extra_urls, scope)
    cands = harvest(routes, params, vocab, max_candidates=max_candidates)
    return {
        "generated_at": _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "engagement": eng.name if eng else None,
        "sources": sources,
        "scope_domains": scope,
        "route_count": len(routes),
        "param_count": len(params),
        "candidates": cands,
        "surface_items": to_surface_items(cands),
        "count": len(cands),
    }


def _write_txt(path: Path, candidates) -> None:
    lines = ["# route/param sibling candidates -- one per line; LEADS for the fuzzer, not confirmations.",
             "# generated by scripts/route_siblings.py"]
    lines += [c["value"] for c in candidates]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser(description="Extrapolate sibling routes/params in the same naming convention.")
    ap.add_argument("--engagement", help="engagement dir; reads content-discovery/* + js-analysis + writes route_sibling_candidates.{json,txt}")
    ap.add_argument("--crawl", action="append", default=[], metavar="FILE", help="extra endpoint/crawl file (repeatable)")
    ap.add_argument("--url", action="append", default=[], metavar="URL", help="operator-surfaced route (repeatable)")
    ap.add_argument("--vocab", help=f"vocab bank file (default: {_DEFAULT_VOCAB})")
    ap.add_argument("--out", help="output JSON path (default: <engagement>/content-discovery/route_sibling_candidates.json)")
    ap.add_argument("--max", type=int, default=MAX_CANDIDATES, help=f"max candidates (default {MAX_CANDIDATES})")
    ap.add_argument("--json", action="store_true", dest="as_json", help="print the result to stdout")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()

    if args.selftest:
        selftest()
        return 0

    eng = Path(args.engagement) if args.engagement else None
    if not (eng or args.crawl or args.url):
        ap.error("need --engagement, --crawl, or --url")
    result = build(eng, args.crawl, args.url, vocab_path=args.vocab, max_candidates=args.max)

    out = Path(args.out) if args.out else (eng / "content-discovery" / "route_sibling_candidates.json" if eng else None)
    if out:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        _write_txt(out.with_name("route_sibling_candidates.txt"), result["candidates"])
        print(f"wrote {out}: {result['count']} candidate(s) from {result['route_count']} route(s) "
              f"+ {result['param_count']} param(s)")
    if args.as_json or not out:
        print(json.dumps(result, indent=2))
    return 0


def selftest() -> None:
    vocab = load_vocab()
    assert vocab["verbs"] and vocab["nouns"] and vocab["antonyms"], "vocab bank failed to load"
    assert "open" in vocab["verbs"] and vocab["antonyms"].get("internal") == "external"

    # casing detection
    assert detect_case("openInternalBrowser") == "camel"
    assert detect_case("OpenBrowser") == "pascal"
    assert detect_case("open_internal_browser") == "snake"
    assert detect_case("open-internal-browser") == "kebab"
    assert detect_case("OPEN_USER") == "snake_upper"
    assert detect_case("BROWSER") == "upper"
    assert detect_case("browser") == "lower"

    # tokenization is casing-aware and lands the same tokens regardless of convention
    assert tokenize("openInternalBrowser", "camel") == ["open", "internal", "browser"]
    assert tokenize("open_internal_browser", "snake") == ["open", "internal", "browser"]

    # recase re-applies the ORIGINAL convention
    assert recase(["close", "internal", "browser"], "camel") == "closeInternalBrowser"
    assert recase(["close", "internal", "browser"], "snake") == "close_internal_browser"
    assert recase(["close", "internal", "browser"], "kebab") == "close-internal-browser"
    assert recase(["open", "user"], "pascal") == "OpenUser"

    # verb/object split
    assert split_role(["open", "internal", "browser"], vocab["verbs"]) == ("open", ["internal", "browser"])
    assert split_role(["openbrowser"], vocab["verbs"]) == ("open", ["browser"])  # flat split

    # THE headline example: /cmd/openInternalBrowser -> verb-swap close + antonym external
    sibs = {s for s, _ in segment_siblings("openInternalBrowser", vocab)}
    assert "closeInternalBrowser" in sibs, sibs
    assert "openExternalBrowser" in sibs, sibs
    assert "executeInternalBrowser" in sibs, sibs
    # snake target -> snake output (casing is preserved end to end)
    ssibs = {s for s, _ in segment_siblings("open_internal_browser", vocab)}
    assert "close_internal_browser" in ssibs and "open_external_browser" in ssibs, ssibs

    # route-level: base path preserved + re-homed under other discovered first-segments
    rsibs = dict((v, w) for v, w in route_siblings("/cmd/openInternalBrowser", vocab,
                                                   first_segments=["cmd", "api", "admin"]))
    assert "/cmd/closeInternalBrowser" in rsibs, list(rsibs)[:5]
    assert "/cmd/openExternalBrowser" in rsibs, list(rsibs)[:5]
    assert "/api/closeInternalBrowser" in rsibs, "re-home under other first-segment missing"

    # param siblings use the same engine + emit kind=param downstream
    psibs = {s for s, _ in param_siblings("redirectUrl", vocab)}
    assert any(s.startswith("forward") or s.startswith("fetch") for s in psibs), psibs

    # end-to-end harvest de-scopes, never re-emits knowns, tags kinds, honors the cap
    cands = harvest(
        routes=["/cmd/openInternalBrowser", "/api/getUser"],
        params=["redirectUrl"],
        vocab=vocab,
    )
    vals = {c["value"] for c in cands}
    assert "/cmd/closeInternalBrowser" in vals and "/cmd/openExternalBrowser" in vals, "sibling route missing"
    assert "/cmd/openInternalBrowser" not in vals, "a discovered route must not be re-emitted"
    assert "/api/getUser" not in vals, "a discovered route must not be re-emitted"
    assert any(c["kind"] == "param" for c in cands), "param siblings missing"
    assert any(c["kind"] == "endpoint" for c in cands)
    capped = harvest(["/cmd/openInternalBrowser"], [], vocab, max_candidates=4)
    assert len(capped) == 4, len(capped)

    items = to_surface_items(cands)
    assert all(it["kind"] in ("endpoint", "param") and it["value"] for it in items)

    print("route_siblings selftest OK")


if __name__ == "__main__":
    sys.exit(main())
