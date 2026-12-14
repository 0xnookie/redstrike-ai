#!/usr/bin/env python3
"""
traffic.py -- fold an engagement's REAL HTTP log into the console's http_history exchange shape.

WHY THIS EXISTS:
  Every request the engine sends through the governed HTTP spine is appended (redacted) to
  `runtime/http_log.jsonl` -- one JSON object per line. That log is the ground truth of what the
  engagement actually put on the wire, but the console's Traffic / HTTP-history view reads the
  CANONICAL `exchanges[]` shape (skills/_contract/http_history.schema.json) that the proxy-context
  export and scripts/proxy_import.py produce. This producer folds the log INTO that shape so the
  console can render real traffic with no live proxy connected, and with no re-crawl.

  It is a read-only, deterministic PROJECTION: it never sends a request, never un-redacts anything
  (the log and the evidence files are already redacted at their write choke points -- rs_http.py's
  `redact_url` / `redact_headers` and `render_exchange`), and it adds no finding. Redacted values are
  carried through verbatim.

OPTIONAL BODY BACK-FILL:
  The log carries no bodies (only sizes). When the engagement sealed raw request/response evidence
  (`evidence/<finding>/request_response-*.http`, the text `render_exchange` writes: a request block,
  a line `<<< RESPONSE >>>`, then a response block), those files ARE matched on (method, host, path)
  and used to back-fill `req.body`, `res.headers` and `res.body`. When any exchange is back-filled the
  top-level `source` becomes `http_log+evidence` (otherwise `http_log`).

CLI:
  python scripts/traffic.py --engagement <dir> [--out <path>]   # default out: runtime/traffic.json
  python scripts/traffic.py --selftest                          # offline self-check, no fs writes
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit, parse_qsl

# atomic_write (sibling): resolve the robust way proxy_import.py / surface.py do, so this runs both as
# `python scripts/traffic.py` and when imported with scripts/ on sys.path (the console / the tests).
try:
    from atomicio import atomic_write
except ImportError:  # pragma: no cover - only under path-based loading without scripts/ on sys.path
    import importlib.util as _ilu
    _aspec = _ilu.spec_from_file_location("atomicio", str(Path(__file__).resolve().parent / "atomicio.py"))
    _amod = _ilu.module_from_spec(_aspec)
    _aspec.loader.exec_module(_amod)
    atomic_write = _amod.atomic_write

_RESPONSE_SEP = "<<< RESPONSE >>>"


# ------------------------------- small helpers ------------------------------- #
def _utc_now_str(now: datetime | None = None) -> str:
    return (now or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _path_of(url: str) -> str:
    """The path(+query) half of a URL, scheme+host stripped. Defaults to '/' for a bare host."""
    sp = urlsplit(str(url or "").strip())
    path = sp.path or "/"
    if sp.query:
        path = f"{path}?{sp.query}"
    return path


def _param_names(url: str) -> list:
    """Query-param NAMES from a URL (order-preserving, de-duped). NAMES only -- never values, so this
    is safe on the redacted log and never surfaces a secret."""
    sp = urlsplit(str(url or "").strip())
    names, seen = [], set()
    for k, _v in parse_qsl(sp.query or "", keep_blank_values=True):
        if k and k not in seen:
            seen.add(k)
            names.append(k)
    return names


def _headers_to_pairs(headers) -> list:
    """Normalize a request_headers value (a {name: value} object in the log, tolerant of a
    [[k,v],...] list) to a list of [name, value] string pairs. Values arrive redacted; kept verbatim."""
    if isinstance(headers, dict):
        return [[str(k), str(v)] for k, v in headers.items()]
    if isinstance(headers, list):
        out = []
        for row in headers:
            if isinstance(row, (list, tuple)) and len(row) >= 2:
                out.append([str(row[0]), str(row[1])])
        return out
    return []


def _compose_note(entry: dict) -> str:
    """A short human note from the log's rung / write_gate / probe / proxied / error fields, e.g.
    'rung=waf-safe · gate=probe · proxied'. Empty string when none apply."""
    bits = []
    rung = entry.get("rung")
    if rung:
        bits.append(f"rung={rung}")
    gate = entry.get("write_gate")
    if gate:
        bits.append(f"gate={gate}")
    if entry.get("probe"):
        bits.append("probe")
    if entry.get("proxied"):
        bits.append("proxied")
    err = entry.get("error")
    if err:
        bits.append(f"error={err}")
    return " · ".join(bits)


def exchange_from_log(entry: dict) -> dict:
    """Project ONE http_log.jsonl record to the canonical http_history `exchanges[]` shape.

    `status` is omitted when the record has none (a transport error) and `finding` is never set, so the
    exchange validates cleanly against http_history.schema.json (which types status integer|string and
    finding string -- neither admits null). Both are naturally absent for a log-derived exchange."""
    ts = str(entry.get("ts") or "")
    method = str(entry.get("method") or "GET").upper()
    url = str(entry.get("url") or "")
    host = str(entry.get("host") or urlsplit(url).netloc or "")
    sid = hashlib.sha1(f"{ts}|{method}|{url}".encode("utf-8", "replace")).hexdigest()[:12]

    elapsed = entry.get("elapsed_ms")
    ms = round(elapsed) if isinstance(elapsed, (int, float)) and not isinstance(elapsed, bool) else None
    resp_bytes = entry.get("resp_bytes")
    length = resp_bytes if isinstance(resp_bytes, int) and not isinstance(resp_bytes, bool) else None

    ex: dict = {
        "id": f"log-{sid}",
        "host": host,
        "method": method,
        "path": _path_of(url),
        "mime": "",                                   # the log carries no response content-type
        "length": length,
        "ms": ms,
        "ts": ts,
        "params": _param_names(url),
        "req": {"headers": _headers_to_pairs(entry.get("request_headers")), "body": ""},
        "res": {"headers": [], "body": ""},
        "note": _compose_note(entry),
    }
    status = entry.get("status")
    if isinstance(status, int) and not isinstance(status, bool):
        ex["status"] = status
    elif isinstance(status, str) and status.strip():
        ex["status"] = status
    return ex


# ------------------------------- evidence back-fill ------------------------------- #
def parse_evidence_http(text: str):
    """Parse a sealed raw-exchange evidence file (`render_exchange` output) into the parts used to
    back-fill an exchange. Returns {method, host, path, req_body, res_headers, res_body} or None.

    Layout: a request block (request line, headers, blank, optional body), the line `<<< RESPONSE >>>`,
    then a response block (status line, headers, blank, body)."""
    if not text or _RESPONSE_SEP not in text:
        return None
    req_part, res_part = text.split(_RESPONSE_SEP, 1)

    req_lines = req_part.replace("\r\n", "\n").split("\n")
    i = 0
    while i < len(req_lines) and not req_lines[i].strip():
        i += 1
    if i >= len(req_lines):
        return None
    start = req_lines[i].split()
    if len(start) < 2:
        return None
    method = start[0].upper()
    target = start[1]
    host = ""
    j = i + 1
    while j < len(req_lines) and req_lines[j].strip():
        k, sep, v = req_lines[j].partition(":")
        if sep and k.strip().lower() == "host":
            host = v.strip()
        j += 1
    # body: everything after the blank line that ends the request headers, trimmed of framing newlines.
    req_body = "\n".join(req_lines[j + 1:]).strip("\n") if j + 1 < len(req_lines) else ""

    res_lines = res_part.replace("\r\n", "\n").split("\n")
    r = 0
    while r < len(res_lines) and not res_lines[r].strip():
        r += 1
    r += 1  # skip the "HTTP/1.1 <status>" line
    res_headers = []
    while r < len(res_lines) and res_lines[r].strip():
        hk, sep, hv = res_lines[r].partition(":")
        if sep and hk.strip():
            res_headers.append([hk.strip(), hv.strip()])
        r += 1
    res_body = "\n".join(res_lines[r + 1:]) if r + 1 <= len(res_lines) else ""

    return {"method": method, "host": host, "path": target,
            "req_body": req_body, "res_headers": res_headers, "res_body": res_body}


def load_evidence_index(eng_dir: Path) -> dict:
    """Index sealed raw-exchange evidence by (method, host, path) so a log exchange can be back-filled.
    Deterministic (files visited in sorted order; first match for a key wins). Never raises."""
    index: dict = {}
    ev_root = Path(eng_dir) / "evidence"
    if not ev_root.is_dir():
        return index
    for p in sorted(ev_root.glob("*/request_response-*.http")):
        try:
            parsed = parse_evidence_http(p.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            continue
        if not parsed:
            continue
        key = (parsed["method"], parsed["host"], parsed["path"])
        index.setdefault(key, parsed)
    return index


def _backfill(ex: dict, index: dict) -> bool:
    """Back-fill req.body / res.headers / res.body on `ex` from the evidence index. Returns True when a
    match was applied. Redacted evidence content is carried through verbatim."""
    hit = index.get((ex["method"], ex["host"], ex["path"]))
    if not hit:
        return False
    if hit.get("req_body"):
        ex["req"]["body"] = hit["req_body"]
    ex["res"]["headers"] = hit.get("res_headers") or []
    ex["res"]["body"] = hit.get("res_body") or ""
    return True


# ------------------------------- log read + build ------------------------------- #
def read_http_log(eng_dir: Path) -> list:
    """Parsed http_log.jsonl records for an engagement (one object per line). Missing / empty / malformed
    => []; malformed lines are skipped. Never raises."""
    log_path = Path(eng_dir) / "runtime" / "http_log.jsonl"
    out = []
    try:
        text = log_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return out
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if isinstance(obj, dict):
            out.append(obj)
    return out


def build_traffic(eng_dir, *, engagement_id: str | None = None, now: datetime | None = None) -> dict:
    """The full runtime/traffic.json object: the log folded to canonical exchanges, evidence-back-filled
    where a sealed raw exchange matches. Deterministic given the same inputs + `now`."""
    eng_dir = Path(eng_dir)
    records = read_http_log(eng_dir)
    index = load_evidence_index(eng_dir)
    exchanges = []
    backfilled_any = False
    for rec in records:
        ex = exchange_from_log(rec)
        if _backfill(ex, index):
            backfilled_any = True
        exchanges.append(ex)
    return {
        "engagement": engagement_id or eng_dir.name,
        "generated_at": _utc_now_str(now),
        "source": "http_log+evidence" if backfilled_any else "http_log",
        "exchanges": exchanges,
    }


def write_traffic(eng_dir, out_path=None, *, now: datetime | None = None) -> dict:
    """Build and atomically write runtime/traffic.json (deterministic byte output). Returns the object."""
    eng_dir = Path(eng_dir)
    out = build_traffic(eng_dir, engagement_id=eng_dir.name, now=now)
    dest = Path(out_path) if out_path else (eng_dir / "runtime" / "traffic.json")
    atomic_write(dest, json.dumps(out, indent=2) + "\n")
    return out


# ------------------------------- selftest + CLI ------------------------------- #
def _load_history_schema():
    """Load http_history.schema.json for the self-check (so traffic output is validated against the
    SAME contract the console serves it through)."""
    import importlib.util
    here = Path(__file__).resolve().parent
    spec = importlib.util.spec_from_file_location("rs_structvalidate_traffic", here / "structvalidate.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    schema = mod.load_schema(here.parent / "skills" / "_contract", "http_history.schema.json")
    return mod, schema


def selftest() -> None:
    now = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
    sv, schema = _load_history_schema()
    assert schema is not None, "http_history.schema.json must load"

    # A record exactly as rs_http.log_request writes it (request_headers is a {name: value} object, a
    # value pre-redacted at the write choke point -- carried through verbatim).
    rec = {
        "ts": "2026-01-02T03:04:05+00:00", "method": "GET",
        "url": "https://app.test/search?q=hi&token=[REDACTED:bearer]",
        "host": "app.test", "status": 200, "elapsed_ms": 42.7,
        "req_bytes": 0, "resp_bytes": 128, "rung": "waf-safe", "proxied": True,
        "write_gate": "probe", "probe": True, "probe_basis": "baseline",
        "request_headers": {"User-Agent": "redstrike-rs_http/1", "Authorization": "[REDACTED:token]"},
        "error": None,
    }
    ex = exchange_from_log(rec)
    assert ex["id"].startswith("log-") and len(ex["id"]) == 16, ex["id"]
    assert ex["host"] == "app.test" and ex["method"] == "GET", ex
    assert ex["path"] == "/search?q=hi&token=[REDACTED:bearer]", ex["path"]
    assert ex["status"] == 200 and ex["length"] == 128 and ex["ms"] == 43, ex
    assert ex["params"] == ["q", "token"], ex["params"]
    assert ["Authorization", "[REDACTED:token]"] in ex["req"]["headers"], ex["req"]["headers"]
    assert "rung=waf-safe" in ex["note"] and "gate=probe" in ex["note"] and "probe" in ex["note"], ex["note"]
    # redaction preserved verbatim (never un-redacted), and no secret invented.
    assert "[REDACTED:bearer]" in json.dumps(ex) and "[REDACTED:token]" in json.dumps(ex)
    # schema-clean exchange (status present as int; no null status / finding).
    assert sv.validate(ex, {"$defs": schema["$defs"], "$ref": "#/$defs/exchange"}) == [], \
        sv.validate(ex, {"$defs": schema["$defs"], "$ref": "#/$defs/exchange"})

    # transport error (no status) -> status omitted, error folded into the note, still schema-clean.
    err_ex = exchange_from_log({"ts": "t", "method": "POST", "url": "https://app.test/x",
                                "host": "app.test", "status": None, "elapsed_ms": None,
                                "error": "timeout", "request_headers": {}})
    assert "status" not in err_ex and "finding" not in err_ex, err_ex
    assert err_ex["note"] == "error=timeout", err_ex["note"]
    assert sv.validate(err_ex, {"$defs": schema["$defs"], "$ref": "#/$defs/exchange"}) == []

    # evidence back-fill: a sealed raw exchange matched on (method, host, path).
    ev_text = (
        "GET /search?q=hi&token=[REDACTED:bearer] HTTP/1.1\n"
        "Host: app.test\n"
        "User-Agent: redstrike-rs_http/1\n"
        "\n"
        "\n"
        f"{_RESPONSE_SEP}\n"
        "HTTP/1.1 200\n"
        "Content-Type: text/html\n"
        "\n"
        "<html>ok [REDACTED:bearer]</html>"
    )
    parsed = parse_evidence_http(ev_text)
    assert parsed["method"] == "GET" and parsed["host"] == "app.test", parsed
    assert parsed["path"] == "/search?q=hi&token=[REDACTED:bearer]", parsed["path"]
    assert ["Content-Type", "text/html"] in parsed["res_headers"], parsed["res_headers"]
    index = {(parsed["method"], parsed["host"], parsed["path"]): parsed}
    be = exchange_from_log(rec)
    assert _backfill(be, index) is True
    assert be["res"]["body"].startswith("<html>ok"), be["res"]["body"]
    assert ["Content-Type", "text/html"] in be["res"]["headers"]
    assert "[REDACTED:bearer]" in be["res"]["body"], "redaction must survive back-fill verbatim"

    # whole-object build: valid against the http_history schema, byte-deterministic given `now`.
    out = {
        "engagement": "eng", "generated_at": _utc_now_str(now), "source": "http_log",
        "exchanges": [ex, err_ex],
    }
    assert sv.validate(out, schema, lenient=True) == [], sv.validate(out, schema, lenient=True)

    print("traffic selftest: OK")


def main(argv=None) -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
    except Exception:
        pass
    ap = argparse.ArgumentParser(
        description="Fold an engagement's runtime/http_log.jsonl into the console http_history "
                    "exchange shape (runtime/traffic.json), evidence-back-filled where available.")
    ap.add_argument("--engagement", metavar="DIR", help="engagement directory to fold")
    ap.add_argument("--out", metavar="PATH", help="output path (default: <engagement>/runtime/traffic.json)")
    ap.add_argument("--selftest", action="store_true", help="run the offline self-check and exit")
    args = ap.parse_args(argv)

    if args.selftest:
        selftest()
        return 0
    if not args.engagement:
        ap.error("need --engagement <dir> (or --selftest)")
    eng = Path(args.engagement)
    if not eng.is_dir():
        print(f"[!] engagement directory not found: {eng}")
        return 2
    out = write_traffic(eng, args.out)
    dest = args.out or str(eng / "runtime" / "traffic.json")
    print(f"# traffic -- {len(out['exchanges'])} exchange(s) folded from http_log "
          f"(source={out['source']}) -> {dest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
