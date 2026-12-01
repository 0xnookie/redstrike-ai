#!/usr/bin/env python3
"""
proxy_import.py -- import a STATIC proxy capture into proxy-context/http_history.json. Stdlib only.

WHY THIS EXISTS:
  The `proxy-context` recon feeder populates `http_history.json` ONLY by driving a LIVE,
  MCP/CLI-connected interception proxy. But an operator frequently already HOLDS the capture as a
  static artifact -- a Burp "Save items" XML, a DevTools "Save all as HAR", or a single pasted
  "Copy as cURL". There was no way to ingest those, so the authed / SPA loci they carry (which a
  crawler can't reach) never became a TRACKED surface. This module autodetects the input format,
  normalizes each exchange to the EXISTING `http_history.json` `exchanges[]` shape, runs it through
  the SAME redaction choke point the live export uses (`redact_text`), and atomically merges it into
  the engagement's history -- idempotently (a re-import adds no duplicates), marked `source: import`.

  It adds SURFACE only -- never a finding. Imported requests still flow through the normal gated
  executor + reviewer pipeline; `surface.load_recon_surfaces` folds the captured loci into the
  coverage ledger so the hunt must account for them.

FORMATS (autodetected):
  * Burp items-XML   -- `<items>` of `<item>`s; the request/response are often base64 raw HTTP.
  * HAR              -- `{ "log": { "entries": [ { request, response }, ... ] } }`.
  * Copy as cURL     -- a single pasted shell `curl` invocation (reuses the curl tokenizer).

SAFETY:
  Redaction is NON-OPTIONAL -- every exchange is redacted before it is written, at the same
  `redact_text` choke point as the proxy-context path. XML is parsed with no DOCTYPE/entity
  expansion (DOCTYPE is rejected) so a crafted capture can't XML-bomb the importer.

`python scripts/proxy_import.py <capture-file> --engagement <dir>` imports a capture.
`python scripts/proxy_import.py <capture-file> --dry-run` prints the normalized+redacted exchanges.
`python scripts/proxy_import.py --selftest` runs the self-test (no network, no filesystem writes).
"""
from __future__ import annotations

import argparse
import base64
import json
import re
import sys
import hashlib
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit, parse_qsl

# atomic_write (sibling): resolve the same robust way scan_diff.py / surface.py do, so this runs both
# as `python scripts/proxy_import.py` and when imported with scripts/ on sys.path (e.g. the CLI loader).
try:
    from atomicio import atomic_write
except ImportError:  # pragma: no cover - only hit under path-based loading without scripts/ on sys.path
    import importlib.util as _ilu
    _aspec = _ilu.spec_from_file_location("atomicio", str(Path(__file__).resolve().parent / "atomicio.py"))
    _amod = _ilu.module_from_spec(_aspec)
    _aspec.loader.exec_module(_amod)
    atomic_write = _amod.atomic_write


def _load_from_cli(module_attr: str, rel_path: str):
    """Load an attribute from the CLI package (`cli/redstrike_cli/<mod>.py`), preferring a normal
    package import and falling back to a standalone path-load. Both target modules are pure stdlib
    with no intra-package imports, so the path-load works even when `redstrike_cli` is not importable
    (a standalone `python scripts/proxy_import.py` run, or the unit tests)."""
    mod_name, attr = module_attr.rsplit(".", 1)
    try:  # fast path: the CLI package is importable (the `redstrike proxy import` driver)
        mod = __import__(f"redstrike_cli.{mod_name}", fromlist=[attr])
        return getattr(mod, attr)
    except Exception:
        pass
    import importlib.util as _ilu
    p = Path(__file__).resolve().parents[1] / "cli" / "redstrike_cli" / rel_path
    spec = _ilu.spec_from_file_location(f"_rs_proxyimport_{mod_name}", str(p))
    mod = _ilu.module_from_spec(spec)
    # Register BEFORE exec: dataclass field resolution (3.10 `_is_type`) looks the module up in
    # sys.modules by `__module__`, and a module loaded purely by path would otherwise be absent.
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return getattr(mod, attr)


# redact_text -- THE non-optional redaction choke point (same redaction the live proxy-context export
# applies). parse_curl -- the browser 'Copy as cURL' tokenizer (bash + cmd forms).
redact_text = _load_from_cli("audit.redact_text", "audit.py")
parse_curl = _load_from_cli("curlparse.parse_curl", "curlparse.py")


# ------------------------------- small helpers ------------------------------- #
def _utc_now_str(now: datetime | None = None) -> str:
    return (now or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _to_int(s):
    try:
        return int(str(s).strip())
    except (TypeError, ValueError):
        return None


def _header_lookup(headers, name: str):
    """Case-insensitive first-match over a [[name, value], ...] header list."""
    low = (name or "").lower()
    for row in headers or []:
        if len(row) >= 2 and str(row[0]).lower() == low:
            return row[1]
    return None


def _split_url(url: str):
    """(host, path+query, query) from a URL; tolerant of a bare path."""
    parts = urlsplit(str(url or "").strip())
    host = parts.netloc
    path = parts.path or ("/" if (parts.scheme or parts.netloc) else (str(url or "").split("?", 1)[0] or "/"))
    if parts.query:
        path = f"{path}?{parts.query}"
    return host, path, parts.query


def _params_from(query: str, body: str, content_type: str):
    """Observed param NAMES: query params + (form-encoded) body params. De-duped, order-preserving.
    NAMES only -- never values, so this is safe to run before redaction and never leaks a secret."""
    names, seen = [], set()

    def _add(k):
        if k and k not in seen:
            seen.add(k)
            names.append(k)

    for k, _v in parse_qsl(query or "", keep_blank_values=True):
        _add(k)
    ct = (content_type or "").lower()
    if body and "application/x-www-form-urlencoded" in ct:
        for k, _v in parse_qsl(body, keep_blank_values=True):
            _add(k)
    return names


def _mk_exchange(method, url, req_headers, req_body, *, content_type=None, status=None, mime="",
                 res_headers=None, res_body="", length=None, ms=None, ts="", note="") -> dict:
    """Build ONE raw (un-redacted) exchange in the canonical http_history.json `exchanges[]` shape.
    Param names are extracted from the RAW message here; redaction is a separate later pass
    (`redact_exchange`) so the names survive. `source: import` marks the provenance per-exchange."""
    req_headers = [[str(k), str(v)] for k, v in (req_headers or [])]
    host, path, query = _split_url(url)
    ct = content_type if content_type is not None else _header_lookup(req_headers, "content-type")
    ex: dict = {
        "method": (str(method or "GET")).upper(),
        "host": host,
        "path": path or "/",
        "params": _params_from(query, req_body or "", ct or ""),
        "source": "import",
        "req": {"headers": req_headers, "body": req_body or ""},
    }
    if status not in (None, ""):
        ex["status"] = status
    if mime:
        ex["mime"] = mime
    if length is not None:
        ex["length"] = length
    if ms is not None:
        ex["ms"] = ms
    if ts:
        ex["ts"] = ts
    if note:
        ex["note"] = note
    if res_headers is not None or res_body:
        ex["res"] = {"headers": [[str(k), str(v)] for k, v in (res_headers or [])], "body": res_body or ""}
    return ex


def redact_exchange(ex: dict) -> dict:
    """Redact credential material from an exchange IN PLACE (same choke point as the live export):
    the path's query values, every header value, and both bodies. Header NAMES and param NAMES are
    kept (they are routing/structure, not secrets). Idempotent (redact_text is idempotent)."""
    if ex.get("path"):
        ex["path"] = redact_text(ex["path"])
    for half in ("req", "res"):
        msg = ex.get(half)
        if not isinstance(msg, dict):
            continue
        hdrs = msg.get("headers")
        if isinstance(hdrs, list):
            msg["headers"] = [[row[0], redact_text(str(row[1]))] if len(row) >= 2 else row for row in hdrs]
        if msg.get("body"):
            msg["body"] = redact_text(str(msg["body"]))
    return ex


# ------------------------------- cURL ------------------------------- #
def parse_single_curl(text: str):
    """A single 'Copy as cURL' paste -> one exchange (request-only; a cURL carries no response).
    Reuses the CLI curl tokenizer, then restores the Cookie / Authorization headers it split out
    (they belong in the replay-faithful capture -- redaction handles the secret values)."""
    pc = parse_curl(text)
    if not pc.url:
        return None
    headers = [[k, v] for k, v in pc.headers.items()]
    if pc.cookie:
        headers.append(["Cookie", pc.cookie])
    if pc.token:
        headers.append(["Authorization", "Bearer " + pc.token])
    return _mk_exchange(pc.method, pc.url, headers, pc.data)


# ------------------------------- HAR ------------------------------- #
def _har_headers(rows):
    out = []
    for h in rows or []:
        if isinstance(h, dict) and h.get("name"):
            out.append([h.get("name"), h.get("value", "")])
    return out


def _har_body(post: dict):
    """Request body from a HAR postData: the raw `text`, else reconstructed from `params`."""
    if not isinstance(post, dict):
        return ""
    if post.get("text"):
        return post["text"]
    parts = []
    for p in post.get("params") or []:
        if isinstance(p, dict) and p.get("name"):
            parts.append(f"{p['name']}={p.get('value', '')}")
    return "&".join(parts)


def parse_har(text) -> list:
    data = text if isinstance(text, dict) else json.loads(text)
    entries = (((data or {}).get("log")) or {}).get("entries") or []
    out = []
    for e in entries:
        if not isinstance(e, dict):
            continue
        req = e.get("request") or {}
        res = e.get("response") or {}
        url = req.get("url") or ""
        if not url:
            continue
        post = req.get("postData") or {}
        req_body = _har_body(post)
        content = res.get("content") or {}
        res_body = content.get("text") or ""
        if res_body and str(content.get("encoding") or "").lower() == "base64":
            try:
                res_body = base64.b64decode(res_body).decode("utf-8", "replace")
            except Exception:
                pass
        status = res.get("status")
        if not isinstance(status, int) or status <= 0:
            status = None
        mime = str(content.get("mimeType") or "").split(";", 1)[0].strip()
        length = content.get("size")
        if not isinstance(length, int) or length < 0:
            length = res.get("bodySize") if isinstance(res.get("bodySize"), int) and res.get("bodySize") >= 0 else None
        ms = e.get("time")
        ms = ms if isinstance(ms, (int, float)) else None
        out.append(_mk_exchange(
            req.get("method") or "GET", url, _har_headers(req.get("headers")), req_body,
            content_type=post.get("mimeType"), status=status, mime=mime,
            res_headers=_har_headers(res.get("headers")), res_body=res_body,
            length=length, ms=ms, ts=str(e.get("startedDateTime") or "")))
    return out


# ------------------------------- Burp items-XML ------------------------------- #
def _xt(elem) -> str:
    return (elem.text or "").strip() if elem is not None else ""


def _decode_msg(elem) -> str:
    """The raw HTTP message from a Burp <request>/<response> element (base64-decoded when flagged)."""
    if elem is None:
        return ""
    raw = elem.text or ""
    if (elem.get("base64") or "").lower() == "true":
        try:
            return base64.b64decode(raw).decode("utf-8", "replace")
        except Exception:
            return ""
    return raw


def _split_head_body(raw: str):
    raw = raw or ""
    for sep in ("\r\n\r\n", "\n\n"):
        idx = raw.find(sep)
        if idx != -1:
            return raw[:idx], raw[idx + len(sep):]
    return raw, ""


def _parse_headers_block(head: str):
    lines = (head or "").replace("\r\n", "\n").split("\n")
    start = lines[0].strip() if lines else ""
    headers = []
    for line in lines[1:]:
        if not line.strip():
            continue
        k, sep, v = line.partition(":")
        if sep and k.strip():
            headers.append([k.strip(), v.strip()])
    return start, headers


def _parse_http_request(raw: str):
    if not raw:
        return "", [], ""
    head, body = _split_head_body(raw)
    start, headers = _parse_headers_block(head)
    method = start.split(" ", 1)[0] if start else ""
    return method, headers, body


def _parse_http_response(raw: str):
    if not raw:
        return None, [], ""
    head, body = _split_head_body(raw)
    start, headers = _parse_headers_block(head)
    status = None
    parts = start.split(" ")
    if len(parts) >= 2 and parts[1].isdigit():
        status = int(parts[1])
    return status, headers, body


def parse_burp_xml(text: str) -> list:
    if re.search(r"<!DOCTYPE", text or "", re.IGNORECASE):
        raise ValueError("DOCTYPE/entity declarations are not allowed in an imported capture XML")
    try:
        root = ET.fromstring(text)
    except ET.ParseError as e:
        raise ValueError(f"malformed Burp XML: {e}")
    out = []
    for item in root.iter("item"):
        url = _xt(item.find("url"))
        path = _xt(item.find("path"))
        host = _xt(item.find("host"))
        proto = _xt(item.find("protocol")) or "https"
        # <path> carries the query; prefer the full <url>, but rebuild from host+path when the <url>
        # lacks a query that <path> has (so query params are never lost).
        if not url:
            url = f"{proto}://{host}{path}" if host else path
        elif host and "?" not in url and "?" in (path or ""):
            url = f"{proto}://{host}{path}"
        req_raw = _decode_msg(item.find("request"))
        res_raw = _decode_msg(item.find("response"))
        rmethod, rheaders, rbody = _parse_http_request(req_raw)
        rstatus, resheaders, resbody = _parse_http_response(res_raw)
        method = _xt(item.find("method")) or rmethod or "GET"
        status = _to_int(_xt(item.find("status"))) or rstatus
        length = _to_int(_xt(item.find("responselength")))
        out.append(_mk_exchange(
            method, url, rheaders, rbody,
            status=status, mime=_xt(item.find("mimetype")),
            res_headers=resheaders if res_raw else None, res_body=resbody, length=length))
    return out


# ------------------------------- autodetect + normalize ------------------------------- #
def detect_format(text: str) -> str:
    """Autodetect: Burp items-XML vs HAR vs a single pasted cURL. Raises ValueError on unrecognized."""
    s = (text or "").lstrip("﻿ \t\r\n")
    if not s:
        raise ValueError("empty input -- no capture to import")
    if s[0] == "<":
        return "burp"
    if s[0] in "{[":
        try:
            data = json.loads(text)
        except Exception as e:
            raise ValueError(f"input looks like JSON but did not parse ({e})")
        if isinstance(data, dict) and isinstance(data.get("log"), dict):
            return "har"
        raise ValueError("JSON input is not a HAR capture (missing log.entries)")
    if s[:64].lower().lstrip().startswith("curl") or "://" in s:
        return "curl"
    raise ValueError("unrecognized capture format (expected a Burp items-XML, a HAR, or a 'Copy as cURL' string)")


def normalize(text: str, fmt: str | None = None) -> list:
    """Autodetect (or use `fmt`) and normalize a capture to a list of raw (un-redacted) exchanges."""
    fmt = fmt or detect_format(text)
    if fmt == "burp":
        return parse_burp_xml(text)
    if fmt == "har":
        return parse_har(text)
    if fmt == "curl":
        ex = parse_single_curl(text)
        return [ex] if ex else []
    raise ValueError(f"unknown capture format: {fmt}")


# ------------------------------- merge / idempotency ------------------------------- #
def _exchange_key(ex: dict):
    """The identity that makes two captured exchanges 'the same' for idempotent merge: the method,
    host, full path (incl. query) and request body. Keyed on the REDACTED form (both sides are
    redacted before merge), so a byte-identical re-import collapses to the same key."""
    req = ex.get("req") or {}
    return (
        str(ex.get("method", "")).upper(),
        str(ex.get("host", "")).lower(),
        str(ex.get("path", "")),
        str((req or {}).get("body", "")),
    )


def _assign_id(ex: dict) -> None:
    """A stable, content-derived id (`imp-<hash>`) so the SAME exchange gets the SAME id across
    re-imports (keeps the merge idempotent and the Site Map rows stable). Existing ids are kept."""
    if ex.get("id"):
        return
    h = hashlib.sha1("\x00".join(_exchange_key(ex)).encode("utf-8", "replace")).hexdigest()[:10]
    ex["id"] = f"imp-{h}"


def merge_exchanges(existing: list, incoming: list):
    """Append each incoming exchange not already present (by `_exchange_key`). Returns (merged, added)."""
    out = [e for e in (existing or []) if isinstance(e, dict)]
    seen = {_exchange_key(e) for e in out}
    added = 0
    for ex in incoming or []:
        k = _exchange_key(ex)
        if k in seen:
            continue
        seen.add(k)
        out.append(ex)
        added += 1
    return out, added


def _read_history(path: Path):
    """(meta, exchanges) from an existing http_history.json: the canonical object form or a legacy
    flat array. Missing / unreadable / malformed => ({}, [])."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}, []
    if isinstance(data, list):
        return {}, [e for e in data if isinstance(e, dict)]
    if isinstance(data, dict):
        exs = data.get("exchanges")
        exs = [e for e in exs if isinstance(e, dict)] if isinstance(exs, list) else []
        meta = {k: v for k, v in data.items() if k != "exchanges"}
        return meta, exs
    return {}, []


def build_history(existing_meta: dict, merged_exchanges: list, *, engagement_id: str,
                  eng_name: str, now: datetime | None = None) -> dict:
    """The full http_history.json object to write (merged, redacted exchanges + import provenance)."""
    out = {
        "engagement": engagement_id or existing_meta.get("engagement") or eng_name,
        "generated_at": _utc_now_str(now),
        # Top-level source marks import-origin; a merge into a live-proxy export keeps the proxy's
        # label at the top while each imported exchange stays individually marked source: import.
        "source": existing_meta.get("source") or "import",
        "exchanges": merged_exchanges,
    }
    for k, v in (existing_meta or {}).items():
        out.setdefault(k, v)
    return out


def import_capture(src_file, eng_dir, *, engagement_id: str | None = None,
                   now: datetime | None = None, write: bool = True) -> dict:
    """Import a static capture file into <eng_dir>/proxy-context/http_history.json (redacted, merged,
    idempotent). Returns a summary dict. `write=False` does everything but the atomic write (dry run)."""
    eng_dir = Path(eng_dir)
    text = Path(src_file).read_text(encoding="utf-8", errors="replace")
    fmt = detect_format(text)
    incoming = [redact_exchange(ex) for ex in normalize(text, fmt) if ex]
    for ex in incoming:
        _assign_id(ex)

    hist_path = eng_dir / "proxy-context" / "http_history.json"
    meta, existing = _read_history(hist_path)
    merged, added = merge_exchanges(existing, incoming)
    history = build_history(meta, merged, engagement_id=engagement_id or "",
                            eng_name=eng_dir.name, now=now)
    if write:
        atomic_write(hist_path, json.dumps(history, indent=2) + "\n")
    return {
        "format": fmt,
        "parsed": len(incoming),
        "added": added,
        "total": len(merged),
        "path": str(hist_path),
        "history": history,
    }


# ------------------------------- selftest + CLI ------------------------------- #
_SAMPLE_CURL = (
    "curl 'https://app.example.com/api/login?next=/home' "
    "-H 'content-type: application/x-www-form-urlencoded' "
    "-H 'authorization: Bearer abcdef0123456789SECRETTOKEN' "
    "-b 'sid=deadbeef' --data 'user=bob&password=hunter2secret'"
)
_SAMPLE_HAR = json.dumps({"log": {"entries": [{
    "startedDateTime": "2026-01-01T00:00:00Z", "time": 42,
    "request": {"method": "POST", "url": "https://app.example.com/graphql?op=me",
                "headers": [{"name": "Content-Type", "value": "application/json"},
                            {"name": "Authorization", "value": "Bearer harBearerTOKEN999888"}],
                "postData": {"mimeType": "application/json", "text": "{\"query\":\"{me}\"}"}},
    "response": {"status": 200, "content": {"mimeType": "application/json", "size": 12,
                 "text": "{\"ok\":true}"}, "headers": []}}]}})


def _sample_burp() -> str:
    req = base64.b64encode(
        b"POST /account/update?id=7 HTTP/1.1\r\nHost: app.example.com\r\n"
        b"Content-Type: application/x-www-form-urlencoded\r\n"
        b"Authorization: Bearer burpBearerSECRET123456\r\n"
        b"\r\nname=alice&api_key=LIVEKEY1234567890"
    ).decode()
    res = base64.b64encode(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html>ok</html>").decode()
    return (
        "<?xml version=\"1.0\"?>\n<items burpVersion=\"x\">\n<item>"
        "<url><![CDATA[https://app.example.com/account/update?id=7]]></url>"
        "<host ip=\"1.2.3.4\">app.example.com</host><port>443</port><protocol>https</protocol>"
        "<method><![CDATA[POST]]></method><path><![CDATA[/account/update?id=7]]></path>"
        f"<status>200</status><responselength>22</responselength><mimetype>HTML</mimetype>"
        f"<request base64=\"true\">{req}</request><response base64=\"true\">{res}</response>"
        "</item>\n</items>\n"
    )


def selftest() -> None:
    # cURL -> one exchange; bearer + password redacted; params from query + form body.
    cex = normalize(_SAMPLE_CURL)
    assert len(cex) == 1, cex
    cex = [redact_exchange(e) for e in cex]
    e = cex[0]
    assert e["method"] == "POST" and e["host"] == "app.example.com", e
    assert e["path"].startswith("/api/login"), e
    assert "next" in e["params"] and "user" in e["params"] and "password" in e["params"], e["params"]
    blob = json.dumps(e)
    assert "abcdef0123456789SECRETTOKEN" not in blob and "hunter2secret" not in blob, "secret leaked"
    assert "[REDACTED" in blob, "nothing was redacted"

    # HAR -> status/mime/api params; bearer redacted.
    hex_ = [redact_exchange(x) for x in normalize(_SAMPLE_HAR)]
    assert len(hex_) == 1 and hex_[0]["status"] == 200, hex_
    assert hex_[0]["mime"] == "application/json", hex_[0]
    assert "harBearerTOKEN999888" not in json.dumps(hex_[0]), "HAR bearer leaked"

    # Burp -> request parsed from raw base64; cookie + api_key redacted; response captured.
    bex = [redact_exchange(x) for x in normalize(_sample_burp())]
    assert len(bex) == 1 and bex[0]["method"] == "POST", bex
    assert bex[0]["host"] == "app.example.com" and bex[0]["path"].startswith("/account/update"), bex[0]
    bblob = json.dumps(bex[0])
    assert "burpBearerSECRET123456" not in bblob and "LIVEKEY1234567890" not in bblob, "Burp secret leaked"
    assert "[REDACTED" in bblob, "Burp redaction did not fire"
    assert bex[0].get("res"), "Burp response missing"
    assert "id" in bex[0]["params"] and "name" in bex[0]["params"] and "api_key" in bex[0]["params"], bex[0]

    # idempotent merge: re-merging the same incoming adds nothing.
    for ex in bex:
        _assign_id(ex)
    merged, added1 = merge_exchanges([], bex)
    _, added2 = merge_exchanges(merged, bex)
    assert added1 == 1 and added2 == 0, (added1, added2)

    # detection errors are explicit.
    for bad in ("", "not a capture at all"):
        try:
            detect_format(bad)
            raise AssertionError("expected ValueError")
        except ValueError:
            pass

    print("proxy_import selftest: OK")


def main(argv=None) -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
    except Exception:
        pass
    ap = argparse.ArgumentParser(
        description="Import a static proxy capture (Burp items-XML / HAR / Copy-as-cURL) into "
                    "proxy-context/http_history.json (redacted, idempotent, coverage-tracked surface).")
    ap.add_argument("file", nargs="?", help="the capture file (Burp XML / HAR / 'Copy as cURL' text)")
    ap.add_argument("--engagement", metavar="DIR", help="engagement directory to merge the capture into")
    ap.add_argument("--dry-run", action="store_true",
                    help="print the normalized + redacted exchanges as JSON; write nothing")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args(argv)

    if args.selftest:
        selftest()
        return 0
    if not args.file:
        ap.error("need a capture <file> (or --selftest)")
    src = Path(args.file)
    if not src.is_file():
        print(f"[!] capture file not found: {src}")
        return 2
    try:
        if args.dry_run or not args.engagement:
            text = src.read_text(encoding="utf-8", errors="replace")
            fmt = detect_format(text)
            exchanges = [redact_exchange(e) for e in normalize(text, fmt) if e]
            for e in exchanges:
                _assign_id(e)
            print(json.dumps({"format": fmt, "count": len(exchanges), "exchanges": exchanges}, indent=2))
            if not args.engagement:
                print("# dry run: pass --engagement <dir> to merge into proxy-context/http_history.json",
                      file=sys.stderr)
            return 0
        res = import_capture(str(src), args.engagement, engagement_id=Path(args.engagement).name)
    except ValueError as e:
        print(f"[!] could not import capture: {e}")
        return 2
    print(f"# proxy import -- {res['format'].upper()}: +{res['added']} new of {res['parsed']} parsed "
          f"({res['total']} total) -> {res['path']} (secrets redacted · source=import)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
