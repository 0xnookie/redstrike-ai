"""session_sources.py -- extra operator-acquired import sources for `redstrike session import`.

The existing importer takes a browser "Copy as cURL" paste (curlparse). Operators just as often have
the session in a different shape: a Burp/Caido "save items" XML export, or a Mozilla (Netscape) cookie
-jar file exported by a browser cookie extension / `curl -c`. This module parses those two formats into
the SAME account-fields dict that `curlparse.ParsedCurl.account_fields()` produces, so they flow through
the identical `accounts.build_account(...)` + materialize path (one credential store, not a parallel one).

Both are OFFLINE parses of material the operator already captured by hand — nothing is sent, no login is
driven, no bot-defense is touched. The field shape (keys among: cookie, token, headers, base_url) and the
browser-noise header drop are shared with curlparse so the stored session is identical regardless of source.

Stdlib only.
"""
from __future__ import annotations

import base64
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import urlsplit

from .curlparse import _NOISE_HEADERS

_BEARER_RE = re.compile(r"(?i)\s*bearer\s+(.+)$")


class SourceError(ValueError):
    """A session-source file that cannot be parsed into any session material."""


# --------------------------------------------------------------------------- shared field assembly
def _fields_from_headers(headers: dict, cookie: str, *, base_url: str = "") -> dict:
    """Turn a raw {name: value} header map + a Cookie string into the account_fields() shape, applying
    the SAME rules as curlparse: Cookie -> cookie; `Authorization: Bearer x` -> token; other auth/custom
    headers kept; browser-noise headers dropped. PURE."""
    out: dict = {}
    kept: dict = {}
    for name, value in (headers or {}).items():
        low = name.strip().lower()
        if not low or low == "cookie":
            continue
        if low == "authorization":
            m = _BEARER_RE.match(value or "")
            if m:
                out["token"] = m.group(1).strip()
                continue
            # non-bearer (Basic/Digest/custom) auth -> keep as a header
        if low in _NOISE_HEADERS:
            continue
        kept[name.strip()] = (value or "").strip()
    if cookie:
        out["cookie"] = cookie
    if kept:
        out["headers"] = kept
    if base_url:
        out["base_url"] = base_url
    return out


def _cookie_string(pairs) -> str:
    return "; ".join(f"{n}={v}" for n, v in pairs if n)


# --------------------------------------------------------------------------- Burp/Caido items XML
def _parse_raw_http_headers(raw: str) -> dict:
    """ORIGINAL-case {name: value} header map from a raw HTTP request's header block (stops at the blank
    line that ends the headers). Original case is preserved so a stored session matches the cURL path's
    casing; callers compare names case-insensitively. A repeated header keeps the last value. PURE."""
    headers = {}
    for line in raw.replace("\r\n", "\n").split("\n")[1:]:   # skip the request line
        if line == "":
            break
        if ":" in line:
            name, _, val = line.partition(":")
            headers[name.strip()] = val.strip()
    return headers


def _request_host(headers_low: dict) -> str:
    return (headers_low.get("host", "") or "").split(":", 1)[0].strip().lower()


def parse_burp_items(xml_text: str) -> list:
    """Parse a Burp/Caido 'save items' XML export into [{host, headers:{lower->val}, cookie_pairs}] for
    each item whose request carried a Cookie or Authorization. The headers are lifted from the base64
    <request> block; nothing is sent. Malformed items are skipped; a non-XML input raises SourceError."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as e:
        raise SourceError(f"not a parseable Burp/Caido XML export: {e}") from e
    out = []
    for item in root.iter("item"):
        req_el = item.find("request")
        if req_el is None or not (req_el.text or "").strip():
            continue
        txt = req_el.text.strip()
        try:
            if (req_el.get("base64") or "").lower() in ("true", "1", "yes"):
                raw = base64.b64decode(txt).decode("utf-8", "replace")
            else:
                raw = txt
        except Exception:
            continue
        headers = _parse_raw_http_headers(raw)
        low = {k.lower(): v for k, v in headers.items()}
        cookie_pairs = _parse_cookie_header(low.get("cookie", ""))
        has_auth = any(k in low for k in ("authorization", "x-api-key", "api-key",
                                          "x-auth-token", "x-session-token"))
        if not cookie_pairs and not has_auth:
            continue
        host_el = item.find("host")
        host = ((host_el.text or "").strip().lower() if host_el is not None else "") or _request_host(low)
        out.append({"host": host, "headers": headers, "cookie_pairs": cookie_pairs})
    return out


def _parse_cookie_header(value: str) -> list:
    pairs = []
    for part in str(value or "").split(";"):
        part = part.strip()
        if part and "=" in part:
            n, _, v = part.partition("=")
            if n.strip():
                pairs.append((n.strip(), v.strip()))
    return pairs


def fields_from_burp(xml_text: str, *, host: str | None = None) -> tuple:
    """(account_fields, hosts) from a Burp/Caido export. With `host`, only that host's items are used;
    otherwise every auth-bearing item is merged (last value wins) and all seen hosts are returned. The
    merged headers + Cookie become the stored session."""
    items = parse_burp_items(xml_text)
    if host:
        items = [it for it in items if it["host"] == host.lower()]
    if not items:
        raise SourceError("no Cookie/Authorization-bearing items found in the Burp/Caido export"
                          + (f" for host {host}" if host else ""))
    merged_headers: dict = {}
    cookie_pairs: dict = {}
    hosts = set()
    for it in items:
        for k, v in it["headers"].items():
            if k.lower() != "cookie":
                merged_headers[k] = v
        for n, v in it["cookie_pairs"]:
            cookie_pairs[n] = v            # last value wins
        if it["host"]:
            hosts.add(it["host"])
    hostlist = sorted(hosts or ([host.lower()] if host else []))
    base_url = f"https://{hostlist[0]}" if hostlist else ""
    fields = _fields_from_headers(merged_headers, _cookie_string(cookie_pairs.items()), base_url=base_url)
    if not (fields.get("cookie") or fields.get("token") or fields.get("headers")):
        raise SourceError("the Burp/Caido export carried no usable session material after parsing")
    return fields, hostlist


# --------------------------------------------------------------------------- Mozilla cookie jar
def parse_cookie_jar(text: str) -> list:
    """Parse Netscape/Mozilla cookie-jar text into [(name, value, domain, expires_or_None)]. Tolerant: it
    does NOT require the `# Netscape HTTP Cookie File` magic header (some exporters omit it) and accepts the
    `#HttpOnly_` domain prefix. Each data row is 7 tab-separated columns:
    domain, flag, path, secure, expiry, name, value. PURE."""
    out = []
    for line in str(text or "").replace("\r\n", "\n").split("\n"):
        s = line.strip()
        if not s or (s.startswith("#") and not s.startswith("#HttpOnly_")):
            continue
        row = line.split("\t")
        if len(row) < 7:
            continue
        domain, _flag, _path, _secure, expiry, name, value = row[:7]
        domain = domain.strip()
        if domain.startswith("#HttpOnly_"):
            domain = domain[len("#HttpOnly_"):]
        try:
            exp = int(expiry)
            exp = exp or None            # 0 == session cookie (no expiry)
        except (TypeError, ValueError):
            exp = None
        if name.strip():
            out.append((name.strip(), value.strip(), domain.lstrip("."), exp))
    return out


def fields_from_jar(text: str) -> tuple:
    """(account_fields, hosts, earliest_expiry_epoch_or_None) from a Mozilla cookie-jar export. The
    cookies become the stored session's Cookie string; hosts are the cookie domains."""
    cookies = parse_cookie_jar(text)
    if not cookies:
        raise SourceError("no cookies parsed from the jar file (expected Netscape/Mozilla tab-separated "
                          "rows: domain, flag, path, secure, expiry, name, value)")
    hosts, earliest = set(), None
    for _n, _v, domain, exp in cookies:
        if domain:
            hosts.add(domain)
        if exp is not None and (earliest is None or exp < earliest):
            earliest = exp
    hostlist = sorted(hosts)
    base_url = f"https://{hostlist[0]}" if hostlist else ""
    fields = _fields_from_headers({}, _cookie_string((n, v) for n, v, _d, _e in cookies), base_url=base_url)
    return fields, hostlist, earliest
