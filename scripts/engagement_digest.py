#!/usr/bin/env python3
"""engagement_digest.py -- the RESUME BRIEFING: "what has already been done on this engagement?"

The problem it solves: when a session starts fresh or the context compacts, the agent loses its memory of
the SPECIFIC requests it already sent, so it re-discovers `/.well-known/security.txt`, re-tests CORS,
re-walks the same endpoints -- burning cycles on confirmed negatives. Redstrike already DURABLY records
this (the negative-probe journal + recon observations in `probe_journal`, the rs_http log, the proxy Site
Map, the surface/coverage ledgers, findings) -- but nothing AGGREGATES those into one compact "already
done" summary to read on resume. This is that aggregator.

It is READ-ONLY and PURE over the engagement dir -- it OWNS no new log and WRITES nothing. It reads only
records other tools already produce, so it can never drift from or duplicate them (unlike a second
parallel probe log). Every source is optional; a missing file is simply absent from the digest.

Sources (all best-effort):
  * reconvergence/probe_journal.jsonl  -- negative probes (by class) + recon observations (by host)
  * runtime/http_log.jsonl             -- rs_http request log (url/method/status)
  * proxy-context/http_history.json    -- the interception-proxy Site Map (host/path/method/status)
  * report/findings_consolidated.json | findings.json | */findings.json -- confirmed findings (by host)
  * coverage_ledger.json               -- which vuln CLASSES have run

Read it at session start / after a compaction:
  `python scripts/engagement_digest.py --engagement <dir>`         (human briefing)
  `python scripts/engagement_digest.py --engagement <dir> --json`  (machine)
  `python scripts/engagement_digest.py --engagement <dir> --host app.example.com`   (one host)

It is ADVISORY, exactly like the journal it reads: it tells you what was already touched so you can
DEPRIORITIZE re-doing it; it never proves coverage and never gates anything. Stdlib only; `--selftest`
runs the no-network self-test.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from urllib.parse import urlsplit

HERE = Path(__file__).resolve()
sys.path.insert(0, str(HERE.parent))  # scripts/

import surface as _sf          # noqa: E402 — _read_json / _iter_jsonl / _path_and_params (canonical)
import probe_journal as _pj     # noqa: E402 — _iter_valid (negatives) + _iter_observations

_CAP = 40   # per-host endpoint list cap in the text view (full set stays in --json counts)


# --------------------------------------------------------------------------- helpers
def _host_of(s: str) -> str:
    """Best-effort host from a URL or an `asset` string. '' when none can be determined (e.g. a bare
    path). Host is lower-cased; the port is kept (it is part of the authority)."""
    if not s:
        return ""
    s = str(s).strip()
    parts = urlsplit(s if "://" in s else "//" + s if not s.startswith("/") else s)
    if parts.netloc:
        return parts.netloc.lower()
    return ""


def load_http_touches(eng: Path) -> list:
    """Every HTTP exchange already recorded: rs_http's runtime/http_log.jsonl (url/method/status) UNION
    the proxy Site Map proxy-context/http_history.json (host/path/method/status). Returns a list of
    {host, method, path, status}. Best-effort, deduped on (host, method, path, status)."""
    seen, out = set(), []

    def add(host, method, path, status):
        host = (host or "").lower()
        method = (method or "GET").upper()
        path = path or ""
        key = (host, method, path, status)
        if key not in seen:
            seen.add(key)
            out.append({"host": host, "method": method, "path": path, "status": status})

    # rs_http log — rows carry a full url
    for o in _sf._iter_jsonl(eng / "runtime" / "http_log.jsonl"):
        if not isinstance(o, dict):
            continue
        url = o.get("url")
        if not url:
            continue
        path, _ = _sf._path_and_params(url)
        add(_host_of(url), o.get("method"), path, o.get("status"))

    # proxy Site Map — object wrapping exchanges[] OR a legacy flat array
    hist = _sf._read_json(eng / "proxy-context" / "http_history.json")
    exchanges = hist.get("exchanges") if isinstance(hist, dict) else (hist if isinstance(hist, list) else [])
    for ex in exchanges or []:
        if not isinstance(ex, dict):
            continue
        path = str(ex.get("path") or "")
        path = _sf._path_and_params(path)[0] or path.split("?", 1)[0]
        add(str(ex.get("host") or "").lower(), ex.get("method"), path, ex.get("status"))
    return out


def load_findings(eng: Path) -> list:
    """Confirmed findings, with the canonical precedence: report/findings_consolidated.json, else a root
    findings.json, else the UNION of per-skill */findings.json. Returns a list of finding dicts (tolerant:
    accepts a bare list or an object wrapping findings[])."""
    def _as_list(obj):
        if isinstance(obj, list):
            return [f for f in obj if isinstance(f, dict)]
        if isinstance(obj, dict) and isinstance(obj.get("findings"), list):
            return [f for f in obj["findings"] if isinstance(f, dict)]
        return []

    cons = eng / "report" / "findings_consolidated.json"
    if cons.is_file():
        return _as_list(_sf._read_json(cons))
    root = eng / "findings.json"
    if root.is_file():
        return _as_list(_sf._read_json(root))
    out = []
    for p in sorted(eng.glob("*/findings.json")):
        out.extend(_as_list(_sf._read_json(p)))
    return out


def load_coverage(eng: Path) -> dict:
    """{category_id -> {status, findings_count}} from coverage_ledger.json, or {} when absent."""
    led = _sf._read_json(eng / "coverage_ledger.json")
    cats = led.get("categories") if isinstance(led, dict) else None
    out = {}
    for c in cats or []:
        if isinstance(c, dict) and c.get("id"):
            out[str(c["id"])] = {"status": c.get("status", "pending"),
                                 "findings_count": c.get("findings_count", 0)}
    return out


# --------------------------------------------------------------------------- build
def build_digest(eng, host_filter: str | None = None) -> dict:
    """Assemble the resume briefing. PURE/read-only. Returns a structure grouped primarily by host, plus
    the (host-less, route/class-keyed) negative-probe section and the engagement-wide coverage summary."""
    eng = Path(eng)
    hf = host_filter.lower() if host_filter else None

    touches = load_http_touches(eng)
    findings = load_findings(eng)
    observations = list(_pj._iter_observations(eng))
    negatives = list(_pj._iter_valid(eng))
    coverage = load_coverage(eng)

    hosts: dict = {}

    def bucket(h):
        return hosts.setdefault(h, {"requests": 0, "paths": set(), "observations": [], "findings": []})

    for t in touches:
        if not t["host"] or (hf and t["host"] != hf):
            continue
        b = bucket(t["host"])
        b["requests"] += 1
        if t["path"]:
            b["paths"].add(t["path"])
    for o in observations:
        if hf and o["host"] != hf:
            continue
        bucket(o["host"])["observations"].append(
            {"method": o["method"], "path": o["path"], "status": o["status"],
             "observation": o["observation"], "note": o["note"]})
    for f in findings:
        h = _host_of(f.get("asset", ""))
        if not h or (hf and h != hf):
            continue
        sev = f.get("severity", "?")
        bucket(h)["findings"].append({"severity": sev, "title": f.get("title", ""),
                                      "status": f.get("status", "")})

    host_blocks = {}
    for h, b in sorted(hosts.items()):
        host_blocks[h] = {
            "requests": b["requests"],
            "distinct_paths": len(b["paths"]),
            "paths": sorted(b["paths"]),
            "observations": b["observations"],
            "findings": b["findings"],
        }

    neg_by_class: dict = {}
    for r in negatives:
        head = r["class"] + (f"/{r['subsurface']}" if r["subsurface"] else "")
        neg_by_class.setdefault(head, []).append(
            {"route": r["route"], "param": r["param"], "verdict": r["verdict"], "reason": r["reason"]})

    cov_attempted = sorted(k for k, v in coverage.items() if v["status"] not in ("pending", "skipped"))
    cov_pending = sorted(k for k, v in coverage.items() if v["status"] == "pending")

    return {
        "engagement": str(eng),
        "host_filter": hf,
        "hosts": host_blocks,
        "negative_probes": neg_by_class,
        "coverage": {"attempted": cov_attempted, "pending": cov_pending, "detail": coverage},
        "totals": {"hosts": len(host_blocks), "requests": sum(b["requests"] for b in host_blocks.values()),
                   "observations": sum(len(b["observations"]) for b in host_blocks.values()),
                   "findings": sum(len(b["findings"]) for b in host_blocks.values()),
                   "negative_classes": len(neg_by_class)},
    }


# --------------------------------------------------------------------------- render
def render_text(d: dict) -> str:
    out = []
    t = d["totals"]
    out.append(f"# Engagement resume digest — {d['engagement']}")
    out.append(f"  {t['hosts']} host(s), {t['requests']} recorded request(s), "
               f"{t['observations']} recon observation(s), {t['findings']} finding(s), "
               f"{t['negative_classes']} class(es) with negative probes")
    if not d["hosts"] and not d["negative_probes"] and not d["coverage"]["detail"]:
        out.append("  (no durable records yet — nothing probed through a recording tool)")
    for h, b in d["hosts"].items():
        out.append(f"\n=== {h}  ({b['requests']} requests, {b['distinct_paths']} paths, "
                   f"{len(b['findings'])} findings) ===")
        if b["observations"]:
            out.append("  observations:")
            for o in b["observations"]:
                st = f"{o['status']} " if o["status"] is not None else ""
                note = f" — {o['note']}" if o["note"] else ""
                out.append(f"    - {o['method']} {o['path']} -> {st}{o['observation']}{note}")
        if b["findings"]:
            out.append("  findings:")
            for f in b["findings"]:
                out.append(f"    - [{f['severity']}] {f['title']}"
                           + (f" ({f['status']})" if f["status"] else ""))
        if b["paths"]:
            shown = b["paths"][:_CAP]
            out.append(f"  endpoints touched ({len(b['paths'])}):")
            out.append("    " + ", ".join(shown) + (f"  … +{len(b['paths']) - _CAP} more"
                                                     if len(b["paths"]) > _CAP else ""))
    if d["negative_probes"]:
        out.append("\n=== negative probes (deprioritize re-probing) ===")
        for head, routes in sorted(d["negative_probes"].items()):
            out.append(f"  {head}:")
            for rt in routes:
                out.append(f"    - {rt['verdict']} @ {rt['route']}"
                           + (f" [{rt['param']}]" if rt["param"] else "") + f" — {rt['reason']}")
    cov = d["coverage"]
    if cov["detail"]:
        out.append("\n=== vuln-class coverage ===")
        out.append(f"  attempted: {', '.join(cov['attempted']) or '(none)'}")
        out.append(f"  pending:   {', '.join(cov['pending']) or '(none)'}")
    return "\n".join(out)


# --------------------------------------------------------------------------- CLI
def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="engagement_digest.py",
        description="Resume briefing — aggregate what an engagement has already probed/observed/found from "
                    "the existing durable records. Read-only; writes nothing.")
    ap.add_argument("--engagement", help="engagement dir")
    ap.add_argument("--host", default=None, help="restrict the digest to one host")
    ap.add_argument("--json", action="store_true", dest="as_json")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args(argv)
    if args.selftest:
        return selftest()
    if not args.engagement:
        ap.error("need --engagement (or --selftest)")
    eng = Path(args.engagement)
    if not eng.exists():
        print(f"[!] no such engagement dir: {eng}", file=sys.stderr)
        return 2
    d = build_digest(eng, host_filter=args.host)
    if args.as_json:
        print(json.dumps(d, indent=2, sort_keys=True))
    else:
        print(render_text(d))
    return 0


# --------------------------------------------------------------------------- selftest (no network)
def selftest() -> int:
    import tempfile
    with tempfile.TemporaryDirectory() as dd:
        eng = Path(dd)
        (eng / "runtime").mkdir()
        (eng / "proxy-context").mkdir()
        (eng / "reconvergence").mkdir()
        (eng / "runtime" / "scope.json").write_text(
            json.dumps({"in_scope": {"domains": ["app.test"]}, "out_of_scope": {}, "rules": {}}),
            encoding="utf-8")

        # rs_http log + proxy Site Map
        (eng / "runtime" / "http_log.jsonl").write_text(
            json.dumps({"url": "https://app.test/login", "method": "GET", "status": 200}) + "\n"
            + json.dumps({"url": "https://app.test/api/orders?id=7", "method": "GET", "status": 403}) + "\n",
            encoding="utf-8")
        (eng / "proxy-context" / "http_history.json").write_text(
            json.dumps({"exchanges": [{"host": "app.test", "method": "POST", "path": "/api/pay",
                                       "status": 200}]}), encoding="utf-8")
        # probe journal: a negative + an observation (via the real API)
        _pj.append(eng, "idor", "https://app.test/api/orders?id=7", "negative",
                   "enumerated ids 1..50 as user A, all 403", param="id")
        _pj.append_observation(eng, "app.test", "/.well-known/security.txt", "standard_file",
                               status=200, note="Contact: security@app.test")
        # a finding + coverage ledger
        (eng / "findings.json").write_text(json.dumps([
            {"id": "F1", "title": "IDOR on orders", "asset": "https://app.test/api/orders",
             "severity": "high", "status": "verified"}]), encoding="utf-8")
        (eng / "coverage_ledger.json").write_text(json.dumps(
            {"categories": [{"id": "authz", "status": "attempted", "findings_count": 1},
                            {"id": "sqli", "status": "pending"}]}), encoding="utf-8")

        d = build_digest(eng)
        assert "app.test" in d["hosts"], d["hosts"].keys()
        host = d["hosts"]["app.test"]
        assert host["requests"] == 3, host["requests"]                 # 2 rs_http + 1 proxy
        assert "/login" in host["paths"] and "/api/pay" in host["paths"], host["paths"]
        assert any(o["path"] == "/.well-known/security.txt" for o in host["observations"])
        assert any(f["title"] == "IDOR on orders" for f in host["findings"])
        assert "idor" in d["negative_probes"], d["negative_probes"].keys()
        assert d["coverage"]["attempted"] == ["authz"] and d["coverage"]["pending"] == ["sqli"]
        assert d["totals"]["findings"] == 1 and d["totals"]["observations"] == 1

        # host filter narrows to the one host (and excludes nothing real here)
        d1 = build_digest(eng, host_filter="app.test")
        assert set(d1["hosts"]) == {"app.test"}
        d0 = build_digest(eng, host_filter="other.test")
        assert d0["hosts"] == {}, d0["hosts"]

        # text render names the host, the observation and the finding
        txt = render_text(d)
        assert "app.test" in txt and "security.txt" in txt and "IDOR on orders" in txt

        # an empty engagement yields an empty (but valid) digest, no crash
        with tempfile.TemporaryDirectory() as e2:
            empty = build_digest(Path(e2))
            assert empty["hosts"] == {} and empty["totals"]["requests"] == 0
            render_text(empty)   # must not raise

    print("engagement_digest.py selftest: OK (http log + proxy merge, observations, findings by host, "
          "negatives, coverage, host filter, empty-engagement)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
