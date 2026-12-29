#!/usr/bin/env python3
"""spa_filter.py -- drop SPA / wildcard-routing false positives from content-discovery output.

The failure it fixes (a real engagement time-sink): a content-discovery scan against a single-page-app /
CDN-fronted host returns HTTP 200 with the SAME response size for EVERY path -- /.env, /.git/HEAD,
/admin, /graphql all serve the identical SPA shell (e.g. `200  1320` x40). Each one looks like a hit, so
the autonomous loop opens 40 leads and burns investigation time on a wall. A directory brute-forcer with
no wildcard calibration can't tell them apart; redstrike imports the raw results, so redstrike is where
the calibration belongs.

What it does (deterministic, offline): group the discovered paths by response SIGNATURE -- (status,
length[, title]) -- and when >= `threshold` DISTINCT paths share one signature, that signature is a
wildcard/SPA catch-all: those paths are marked `wildcard` (noise) instead of individual hits. Everything
with a unique-ish signature is `keep` (a real lead). `--tolerance` buckets near-equal lengths (an SPA
shell whose size wobbles by a CSRF token / timestamp) so they still cluster.

It READS a scanner's own output -- ffuf JSON (`-o`), httpx JSONL (`-json`), feroxbuster JSONL, a generic
JSONL / TSV of url+status+length -- and emits the kept vs wildcard split. It never sends a request.

Stdlib only. `python scripts/spa_filter.py --selftest` runs the no-network self-test.
"""
from __future__ import annotations

import argparse
import json
import sys
from urllib.parse import urlsplit

DEFAULT_THRESHOLD = 8        # >= this many distinct paths sharing one signature => wildcard/SPA catch-all
_TITLE_CAP = 80


class _Rec:
    __slots__ = ("url", "path", "status", "length", "title")

    def __init__(self, url, status, length, title=""):
        self.url = url
        self.path = _path_of(url)
        self.status = status
        self.length = length
        self.title = (title or "")[:_TITLE_CAP]

    def as_dict(self):
        return {"url": self.url, "status": self.status, "length": self.length,
                **({"title": self.title} if self.title else {})}


def _path_of(url: str) -> str:
    try:
        p = urlsplit(url).path or "/"
    except Exception:
        p = url
    return p.rstrip("/") or "/"


def _to_int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


# --------------------------------------------------------------------------- scanner parsing
def _rec_from_obj(o: dict):
    """Build a _Rec from one ffuf/httpx/feroxbuster/generic JSON object, or None if it isn't a response."""
    if not isinstance(o, dict):
        return None
    # feroxbuster emits {"type":"response"|"statistics"|...}; only responses carry a path hit
    if o.get("type") and o.get("type") not in ("response", "result", "hit"):
        return None
    url = o.get("url") or o.get("input") or o.get("location") or ""
    if not url:
        return None
    status = _to_int(o.get("status") if o.get("status") is not None else
                     (o.get("status-code") if o.get("status-code") is not None else
                      (o.get("status_code") if o.get("status_code") is not None else o.get("code"))))
    length = _to_int(o.get("length") if o.get("length") is not None else
                     (o.get("content_length") if o.get("content_length") is not None else
                      (o.get("content-length") if o.get("content-length") is not None else
                       o.get("content_length_bytes"))))
    return _Rec(url, status, length, str(o.get("title") or ""))


def parse_records(text: str) -> list:
    """Parse scanner output into [_Rec]. Accepts ffuf JSON ({results:[...]}), a JSON array, JSONL
    (httpx/feroxbuster/generic), or a TSV `url<TAB>status<TAB>length[<TAB>title]`. Unparseable lines are
    skipped. PURE."""
    s = (text or "").lstrip("\ufeff \t\r\n")
    if not s:
        return []
    recs = []
    if s[0] in "{[":
        try:
            data = json.loads(s)
        except json.JSONDecodeError:
            data = None
        if isinstance(data, dict) and isinstance(data.get("results"), list):   # ffuf
            for r in data["results"]:
                rec = _rec_from_obj(r)
                if rec:
                    recs.append(rec)
            return recs
        if isinstance(data, list):                                            # JSON array
            for r in data:
                rec = _rec_from_obj(r)
                if rec:
                    recs.append(rec)
            return recs
        if isinstance(data, dict):                                            # a single object
            rec = _rec_from_obj(data)
            return [rec] if rec else []
    # JSONL or TSV
    for line in s.split("\n"):
        line = line.strip()
        if not line:
            continue
        if line[0] == "{":
            try:
                rec = _rec_from_obj(json.loads(line))
            except json.JSONDecodeError:
                rec = None
            if rec:
                recs.append(rec)
            continue
        cols = line.split("\t")
        if len(cols) >= 3:
            recs.append(_Rec(cols[0], _to_int(cols[1]), _to_int(cols[2]),
                             cols[3] if len(cols) > 3 else ""))
    return recs


# --------------------------------------------------------------------------- classification (pure)
def _bucket(length, tolerance: int):
    if length is None:
        return None
    if tolerance and tolerance > 0:
        step = tolerance
        return int(round(length / step) * step)
    return length


def _signature(rec: _Rec, tolerance: int) -> tuple:
    return (rec.status, _bucket(rec.length, tolerance), rec.title)


def classify(records, *, threshold: int = DEFAULT_THRESHOLD, tolerance: int = 0) -> dict:
    """Split records into keep / wildcard by response signature. A signature shared by >= `threshold`
    DISTINCT paths is a wildcard/SPA catch-all; its paths go to `wildcard`. A record with no length is
    never grouped (kept — we can't prove it's a duplicate). Deterministic. PURE.

    Returns {keep:[...], wildcard:[...], groups:[{signature, count, sample_paths}], threshold, tolerance}."""
    by_sig: dict = {}
    nolen = []
    for r in records:
        if r.length is None:
            nolen.append(r)
            continue
        by_sig.setdefault(_signature(r, tolerance), []).append(r)
    keep, wildcard, groups = list(nolen), [], []
    for sig, recs in by_sig.items():
        distinct_paths = {r.path for r in recs}
        if len(distinct_paths) >= threshold:
            wildcard.extend(recs)
            groups.append({
                "status": sig[0], "length": sig[1], "title": sig[2],
                "count": len(distinct_paths),
                "sample_paths": sorted(distinct_paths)[:8],
            })
        else:
            keep.extend(recs)

    def _key(r):
        return (r.path, r.status if r.status is not None else -1)
    return {
        "keep": [r.as_dict() for r in sorted(keep, key=_key)],
        "wildcard": [r.as_dict() for r in sorted(wildcard, key=_key)],
        "groups": sorted(groups, key=lambda g: (-g["count"], str(g["status"]))),
        "threshold": threshold,
        "tolerance": tolerance,
        "total": len(records),
    }


# --------------------------------------------------------------------------- CLI
def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="spa_filter.py",
        description="Drop SPA/wildcard-routing false positives from content-discovery output: paths that "
                    "share one (status,length[,title]) signature across many routes are the catch-all shell.")
    ap.add_argument("scanfile", nargs="?", help="scanner output (ffuf JSON / httpx JSONL / feroxbuster "
                    "JSONL / generic JSONL / TSV url<TAB>status<TAB>length); '-' or omitted reads stdin")
    ap.add_argument("--threshold", type=int, default=DEFAULT_THRESHOLD,
                    help=f"distinct paths sharing a signature to call it wildcard noise (default {DEFAULT_THRESHOLD})")
    ap.add_argument("--tolerance", type=int, default=0,
                    help="bucket near-equal lengths within +/- this many bytes (default 0 = exact)")
    ap.add_argument("--json", action="store_true", dest="as_json", help="JSON output")
    ap.add_argument("--selftest", action="store_true", help="run the no-network self-test (CI)")
    args = ap.parse_args(argv)
    if args.selftest:
        return selftest()
    if args.scanfile in (None, "-"):
        text = sys.stdin.read()
    else:
        try:
            with open(args.scanfile, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError as e:
            print(f"[!] cannot read {args.scanfile}: {e}", file=sys.stderr)
            return 2
    res = classify(parse_records(text), threshold=args.threshold, tolerance=args.tolerance)
    if args.as_json:
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0
    print(f"parsed {res['total']} record(s); kept {len(res['keep'])}, "
          f"wildcard/SPA noise {len(res['wildcard'])} (threshold {res['threshold']}, tol {res['tolerance']})")
    for g in res["groups"]:
        print(f"  wildcard signature status={g['status']} length={g['length']} x{g['count']} paths "
              f"-> {', '.join(g['sample_paths'][:5])}{' ...' if g['count'] > 5 else ''}")
    for r in res["keep"]:
        print(f"  keep {r['status']} {r.get('length')} {r['url']}")
    return 0


# --------------------------------------------------------------------------- selftest (no network)
def selftest() -> int:
    # ffuf: 10 distinct paths all 200/1320 (the SPA shell) + 2 real hits of other sizes.
    shell = [{"url": f"https://x.example.com/{p}", "status": 200, "length": 1320}
             for p in (".env", ".git/HEAD", "admin", "graphql", "api", "login",
                       "config", "backup", "robots.txt", "dashboard")]
    real = [{"url": "https://x.example.com/assets/app.js", "status": 200, "length": 90210},
            {"url": "https://x.example.com/health", "status": 200, "length": 15}]
    data = json.dumps({"results": shell + real})
    recs = parse_records(data)
    assert len(recs) == 12, len(recs)
    res = classify(recs, threshold=8)
    assert len(res["wildcard"]) == 10 and len(res["keep"]) == 2, (len(res["wildcard"]), len(res["keep"]))
    assert res["groups"] and res["groups"][0]["count"] == 10 and res["groups"][0]["length"] == 1320
    keep_urls = {r["url"] for r in res["keep"]}
    assert "https://x.example.com/health" in keep_urls and "https://x.example.com/assets/app.js" in keep_urls
    # below threshold: 10 shell paths but threshold 20 -> nothing dropped
    assert len(classify(recs, threshold=20)["wildcard"]) == 0
    # title adds precision: same status+length but different titles are NOT merged into one wildcard group
    diff_titles = [{"url": f"https://x/{i}", "status": 200, "length": 500, "title": f"page {i}"}
                   for i in range(10)]
    assert len(classify(parse_records(json.dumps({"results": diff_titles})), threshold=8)["wildcard"]) == 0
    # tolerance clusters near-equal lengths (SPA shell wobbling by a few bytes)
    wobble = [{"url": f"https://x/{i}", "status": 200, "length": 1320 + (i % 5)} for i in range(10)]
    r_exact = classify(parse_records(json.dumps({"results": wobble})), threshold=8, tolerance=0)
    assert len(r_exact["wildcard"]) == 0, "exact sizes don't cluster the wobble"
    r_tol = classify(parse_records(json.dumps({"results": wobble})), threshold=8, tolerance=10)
    assert len(r_tol["wildcard"]) == 10, "tolerance clusters the near-equal SPA sizes"
    # httpx JSONL parsing (content_length + status-code)
    jsonl = "\n".join(json.dumps({"url": f"https://x/{p}", "status-code": 200, "content_length": 1320})
                      for p in ("a", "b", "c", "d", "e", "f", "g", "h", "i"))
    assert len(classify(parse_records(jsonl), threshold=8)["wildcard"]) == 9
    # feroxbuster non-response lines are skipped
    ferox = (json.dumps({"type": "statistics", "requests": 5}) + "\n"
             + json.dumps({"type": "response", "url": "https://x/only", "status": 200, "content_length": 7}))
    rf = parse_records(ferox)
    assert len(rf) == 1 and rf[0].url == "https://x/only"
    # TSV
    tsv = "\n".join(f"https://x/{p}\t200\t1320" for p in "abcdefghij")
    assert len(classify(parse_records(tsv), threshold=8)["wildcard"]) == 10
    # no-length records are always kept (can't prove duplication)
    nolen = parse_records("\n".join(json.dumps({"url": f"https://x/{i}", "status": 200}) for i in range(10)))
    rn = classify(nolen, threshold=8)
    assert len(rn["wildcard"]) == 0 and len(rn["keep"]) == 10

    print("spa_filter.py selftest: OK (ffuf/httpx/feroxbuster/TSV parse, signature grouping, threshold, "
          "title precision, length tolerance, no-length kept)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
