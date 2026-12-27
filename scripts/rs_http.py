#!/usr/bin/env python3
"""rs_http.py -- the ONE reusable, engagement-aware HTTP primitive for bespoke probes.

Why this exists (a real failure it prevents): a live engagement re-rolled the same
urllib+proxy+login boilerplate in ~6 separate ad-hoc scripts (login -> set proxy ->
request -> parse), each re-implementing an HTTP client, and every one of them IGNORED
the scope's `rate_limit_rps` cap. tooling.md bars hand-rolling a tool's core job and
mandates that a genuinely-needed bespoke primitive be written ONCE, parameterized, in
scripts/. This is that primitive: the legitimate exceptions (business-logic abuse,
authed multi-step probes, a race single-packet) point their HTTP at THIS, instead of a
seventh copy of the same login/proxy/request boilerplate.

It is engagement-aware, so a bespoke probe inherits the engagement's guardrails for free:
  * SCOPE   -- refuses (hard-stop, non-zero exit / ScopeError) any URL whose host is
               explicitly out_of_scope, or is not matched by in_scope. Matching mirrors
               the framework's scope gate exactly (``*.`` wildcard domains, CIDRs,
               hosts embedded in in_scope.urls; explicit excludes win).
  * RATE    -- a real client-side throttle: it sleeps to keep the GLOBAL request rate
               <= the scope's `rules.rate_limit_rps` (conservative default when unset).
               The budget is enforced ACROSS ALL CONCURRENT PROCESSES, not per-process:
               the read-modify-write of the shared sliding window (runtime/rs_http_rate.json)
               happens under an OS file lock, and each call RESERVES its send-slot in that
               window BEFORE it sleeps — so K parallel agents sum to <= the cap instead of
               K x the cap (the exact aggregate-rate blind spot that gets a shared egress IP
               WAF-banned estate-wide). nuclei at -rl 18 against a 5-rps engagement, or three
               autonomous agents each pacing to the cap, is exactly what this stops.
  * EGRESS  -- a mechanical WAF-egress CIRCUIT BREAKER (D3): it baselines a benign known-good
               path per host (the first recon 200) and, when a previously-200 path FLIPS to
               403/429 across >= N distinct hosts within a window, AUTO-HALTS all active sends
               estate-wide (raises EgressBannedError) and surfaces "egress likely banned --
               rotate/back off". DETECTION ONLY -- it never disguises/rotates the client (that is
               the separate RoE-gated waf-bypass skill); it just STOPS, fail-safe, so one careless
               probe can't get the shared egress IP banned estate-wide and burn the whole budget
               blind. RS_EGRESS_BREAKER=0 disables it; it auto-clears after a cool-off.
  * CLASSIFY-- names what a response ACTUALLY is at the wire (proxy.md §8): `live` /
               `proxy-error` (the proxy answered for an upstream it couldn't reach -- NOT
               live) / `waf-blocked` / `waf-challenge` / `auth-gated` / `forbidden` /
               `redirect` / `server-error` / `transport-error`. Body/header aware (the
               breaker above is status-only), so a proxy's own "Burp Suite" 200 page or a
               WAF challenge 200 is never counted as a live target or baselined as a clean
               200. Exposed on `Response.klass` + logged as `class`. A repeatedly waf-blocked
               /proxy-error host trips a per-host COOLDOWN (WafCooldownError) so it isn't
               re-probed each round; same RS_EGRESS_BREAKER kill-switch, auto-clears.
  * PROXY   -- routes through RS_PROXY / HTTPS_PROXY / HTTP_PROXY (or --proxy) so every
               request lands in the operator's Burp/Caido history; TLS tolerant by
               default (the interception proxy's CA).
  * COOKIES -- a persistent Mozilla cookie jar file (--cookies) for the authed-probe use
               case: log in once, reuse the session across probes.
  * LOG     -- appends every request/response (method, url, status, timing, sizes, rung)
               as JSONL to <engagement>/runtime/http_log.jsonl, with Authorization /
               Cookie / token values REDACTED to a marker (secrets never hit disk).

Usable BOTH ways:
  CLI        python scripts/rs_http.py --engagement engagements/acme-2026-10 \
                 GET https://app.acme.com/me -H 'Authorization: Bearer T' --cookies jar.txt
  import     from rs_http import request
             r = request("GET", "https://app.acme.com/me", engagement=eng,
                         headers={"Authorization": "Bearer T"})
             print(r.status, len(r.body))

Stdlib only (urllib / ssl / http.cookiejar / json / time / argparse), to match scripts/*.py.
`python scripts/rs_http.py --selftest` exercises the pure logic (no network).
"""
from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import http.client
import http.cookiejar
import ipaddress
import json
import os
import re
import socket
import ssl
import sys
import time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit
from urllib.request import (HTTPCookieProcessor, HTTPHandler, HTTPRedirectHandler, HTTPSHandler,
                            ProxyHandler, Request, build_opener)

# ‹redacted› (U+2039/U+203A guillemets) — the marker secrets become in the log. Distinctive so a
# grep for a leaked token never collides with it, and so "is it redacted?" is unambiguous.
REDACTED = "‹redacted›"

DEFAULT_RPS = 5.0            # conservative pace when scope carries no rate_limit_rps (matches rate_gate)
RATE_WINDOW_SEC = 1.0        # the sliding window the rps budget is measured over
LOG_NAME = "http_log.jsonl"
RATE_STATE_NAME = "rs_http_rate.json"
RATE_LOCK_NAME = "rs_http_rate.lock"   # OS file lock serialising the shared-window read-modify-write
RATE_LOCK_TIMEOUT_SEC = 20.0           # how long to contend for the lock before degrading (best-effort)
RATE_LOCK_STALE_SEC = 20.0             # steal a lock older than this (a crashed holder must not wedge us)
RATE_MAX_KEEP = 256                    # cap the persisted window so the state file can't grow unbounded
DEFAULT_UA = "redstrike-rs_http/1"   # generic client name — never the operator's identity

# --- traffic identity (authorized-research marker) --------------------------------------------
# Bug-bounty / pentest programs (HackerOne, Bugcrowd, Intigriti, YesWeHack) REQUIRE testers to
# IDENTIFY their traffic so a program's WAF/SOC attributes authorized research instead of blocking
# (or reporting) it. This is the ONE sanctioned exception to the privacy rule — we never leak the
# OPERATOR's identity, but this marker is operator-CHOSEN and intentionally identifying. Resolved
# per request: the env first (the CLI exports it at launch from scope.yaml's `traffic_identity:`, so
# the autonomous worker tree AND bespoke probes inherit the same marker), then the engagement scope
# as a durable fallback. A malformed value is dropped (never sent) rather than raised.
RS_UA_ENV = "RS_USER_AGENT"            # operator-chosen User-Agent (or UA token) for in-scope traffic
RS_ID_HEADER_ENV = "RS_ID_HEADER"      # operator-chosen "Name: Value" research-identifier header
# RFC 7230 header-name token (no control / space / separators beyond the token specials).
_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")

# --------------------------------------------------------------------------- WAF-egress circuit breaker (D3)
# A real catastrophic incident: ONE careless attack-signature probe got the shared egress IP banned
# ESTATE-WIDE — every host's recon-200 landing flipped to 403/429, the whole engagement degraded to empty,
# 0 submitted. rs_http has the aggregate rate cap but NO mechanical detector of that ban, so the autonomous
# loop kept spending budget blind into the wall (the WAF-egress-discipline memory: "sudden estate-wide 403 =
# halt, rotate/wait"). This is that cheap insurance: a lightweight, DETECTION-ONLY circuit breaker that
# BASELINES a benign known-good path per host (the first recon 200) and, when a previously-200 path FLIPS to
# 403/429 across >= N distinct hosts within a window, AUTO-HALTS all active sends estate-wide and surfaces
# "egress likely banned — rotate/back off". It NEVER disguises/rotates the client (that is the separate,
# RoE-gated waf-bypass skill) — it only STOPS, fail-safe, so the operator does the documented recovery. It
# auto-clears after a cool-off so a resumed run (post-backoff) is not permanently wedged. An RS_* env kill
# switch disables it; a 2-host default threshold avoids a false trip on a single protected path.
EGRESS_BREAKER_ENV = "RS_EGRESS_BREAKER"              # 0/off/false/no/disabled turns the breaker OFF
EGRESS_HOSTS_ENV = "RS_EGRESS_BREAKER_HOSTS"          # distinct flipped hosts that trip it (default 2)
EGRESS_WINDOW_ENV = "RS_EGRESS_BREAKER_WINDOW"        # seconds a flip stays counted toward the threshold
EGRESS_COOLOFF_ENV = "RS_EGRESS_BREAKER_COOLOFF"      # seconds the halt stays active, then auto-clears
EGRESS_STATE_NAME = "egress_breaker.json"
EGRESS_LOCK_NAME = "egress_breaker.lock"
DEFAULT_EGRESS_HOSTS = 2               # >= this many distinct hosts with a 200->403/429 flip ⇒ trip
DEFAULT_EGRESS_WINDOW = 300.0          # 5 min — flips older than this no longer count toward the threshold
DEFAULT_EGRESS_COOLOFF = 900.0         # 15 min — the halt auto-clears after this, matching the loop cool-off
EGRESS_FLIP_STATUSES = frozenset({403, 429})   # a recon-200 path flipping to one of these is the ban signal
EGRESS_MAX_FLIPS = 256                 # bound the persisted flip log
EGRESS_OBSERVE_METHODS = frozenset({"GET", "HEAD"})  # only a clean read is a trustworthy baseline/flip signal

# --------------------------------------------------------------------------- response classification (proxy.md §8)
# The egress breaker above is STATUS-ONLY, so a proxy's own error page or a WAF challenge that returns HTTP
# 200 would be recorded as a healthy "known-good" baseline — the exact field failure where a host that read
# back "200 + content" was actually unreachable (the proxy answered for it) or WAF-walled. `classify_response`
# is the body/header-aware complement: it names what a response ACTUALLY is so discovery, the breaker, and the
# operator never count a proxy-error / WAF / auth page as a live target. PURE (one Response in, a label out).
CLASS_LIVE = "live"                     # a genuine target response
CLASS_PROXY_ERROR = "proxy-error"       # the proxy answered FOR an upstream it could not reach — NOT live
CLASS_WAF_BLOCKED = "waf-blocked"       # a WAF hard-denied (deny status + vendor/body signature, or a 429)
CLASS_WAF_CHALLENGE = "waf-challenge"   # a WAF interstitial (JS/Captcha challenge) — frequently HTTP 200
CLASS_AUTH_GATED = "auth-gated"         # HTTP 401 — authentication required
CLASS_FORBIDDEN = "forbidden"           # 403/406 with NO WAF signature — a plain access-control deny
CLASS_REDIRECT = "redirect"             # a 3xx that was not followed
CLASS_SERVER_ERROR = "server-error"     # a 5xx from the TARGET (a proxy 5xx classifies proxy-error first)
CLASS_TRANSPORT_ERROR = "transport-error"  # no response reached us (DNS/connect/TLS/timeout)
# Every label a healthy, genuinely-reachable target read can take (everything else means "not a live target").
CLASS_REACHABLE = frozenset({CLASS_LIVE, CLASS_AUTH_GATED, CLASS_FORBIDDEN, CLASS_REDIRECT, CLASS_SERVER_ERROR})

# Signatures are anchored to landing/block-page WORDING (not a bare vendor mention) to keep false positives
# low — a page that merely names Burp/Cloudflare is not itself a proxy-error / block.
_PROXY_ERROR_BODY = re.compile(
    r"burp suite|<title>\s*burp|caido|mitmproxy|proxy error|err_proxy_connection_failed|"
    r"the proxy server is refusing connections|zap error|502 proxy", re.I)
_WAF_CHALLENGE_BODY = re.compile(
    r"just a moment|cf-browser-verification|cf[_-]?chl|checking your browser|challenge-platform|"
    r"please (?:enable|turn on) (?:cookies|javascript) (?:and reload|to continue)|ddos protection by|"
    r"/cdn-cgi/challenge-platform", re.I)
_WAF_BLOCK_BODY = re.compile(
    r"access denied|request (?:blocked|rejected|unsuccessful|denied)|attention required|"
    r"the requested url was rejected|blocked by (?:the )?(?:web application firewall|waf)|"
    r"this request (?:has been|was) blocked|mod_security|your (?:request|access) (?:has been|was) blocked|"
    r"web application firewall|incident id:", re.I)
# A WAF vendor is often betrayed by a response HEADER even when the body is generic. (name, value-regex) —
# a value-regex of None means "presence of the header alone is the signal".
_WAF_HEADER_HINTS = (
    ("server", re.compile(r"cloudflare|awselb|akamaighost|big-?ip|barracuda|sucuri|fastly|imperva|mod_security", re.I)),
    ("cf-ray", None),                 # Cloudflare
    ("cf-mitigated", None),           # Cloudflare challenge/block
    ("x-sucuri-id", None),            # Sucuri
    ("x-iinfo", None),                # Imperva / Incapsula
    ("x-cdn", re.compile(r"incapsula|imperva", re.I)),
    ("x-amzn-waf-action", None),      # AWS WAF
    ("x-datadome", None),             # DataDome
)
_WAF_DENY_STATUSES = frozenset({403, 406, 429, 503})
_CLASS_SNIFF_BYTES = 65536            # only sniff the head of a body for a signature (bounded work)

# Per-host WAF/proxy-error profile + cooldown (DeepSeek #3): a host that keeps answering waf-blocked /
# waf-challenge / proxy-error is not re-probed until the cooldown elapses, instead of being hammered each
# round. Shares egress_breaker.json + the RS_EGRESS_BREAKER kill-switch; a per-host threshold avoids cooling
# a host on a single protected path.
HOST_WAF_THRESHOLD_ENV = "RS_HOST_WAF_THRESHOLD"     # WAF/proxy-error hits within the window ⇒ host cooldown
DEFAULT_HOST_WAF_THRESHOLD = 2


def _waf_signature(low_headers: dict, body_head: str) -> str:
    """Return a short WAF-vendor tag if a response HEADER or BODY betrays a WAF, else "". PURE.
    `low_headers` is a lower-cased {name: value} map; `body_head` is the lower-cased body head."""
    for name, rx in _WAF_HEADER_HINTS:
        v = low_headers.get(name)
        if v is None:
            continue
        if rx is None:
            return name
        m = rx.search(v)
        if m:
            return f"{name}:{m.group(0)}"
    m = _WAF_BLOCK_BODY.search(body_head)
    return m.group(0) if m else ""


def classify_response(resp, *, proxy_in_use: bool = False) -> tuple:
    """PURE: name what a Response ACTUALLY is → (label, reason). Body/header/status aware, bounded work, no
    I/O. Precedence (first match wins): transport-error > proxy-error > waf-challenge > waf-blocked >
    auth-gated > redirect > server-error > forbidden > live.

    `proxy_in_use` gates proxy-error: only behind a proxy can a 'proxy's own page' reply mean the UPSTREAM
    was unreachable (direct, a target page that happens to be titled 'proxy error' is the target's content).
    A normal 2xx whose body merely contains block-page words stays `live` — the WAF-block label needs a deny
    STATUS too, so a benign page describing an error is never misread (low false-positive by construction)."""
    status = getattr(resp, "status", None)
    err = getattr(resp, "error", None)
    if err is not None or status is None:
        return CLASS_TRANSPORT_ERROR, (f"no response ({err})" if err else "no response / no status")
    try:
        code = int(status)
    except (TypeError, ValueError):
        return CLASS_LIVE, f"HTTP {status}"
    low_headers = {str(k).lower(): str(v) for k, v in (getattr(resp, "headers", {}) or {}).items()}
    body = getattr(resp, "body", b"") or b""
    if isinstance(body, (bytes, bytearray)):
        head = bytes(body[:_CLASS_SNIFF_BYTES]).decode("utf-8", "replace").lower()
    else:
        head = str(body)[:_CLASS_SNIFF_BYTES].lower()

    # 1. the proxy answered FOR an upstream it could not reach (only meaningful behind a proxy, proxy.md §8)
    if proxy_in_use and _PROXY_ERROR_BODY.search(head):
        return CLASS_PROXY_ERROR, "response body is the proxy's own landing/error page — host unreachable, not live"

    waf = _waf_signature(low_headers, head)

    # 2. a WAF interstitial / challenge (frequently HTTP 200 — must NOT read as a live target)
    if _WAF_CHALLENGE_BODY.search(head):
        return CLASS_WAF_CHALLENGE, f"WAF interstitial/challenge page ({waf or 'challenge markers in body'})"

    # 3. a WAF hard block — a 429 is a throttle regardless; other deny statuses need a vendor/body signature
    if code == 429:
        return CLASS_WAF_BLOCKED, f"HTTP 429 — rate-limited / throttled{(' (' + waf + ')') if waf else ''}"
    if code in _WAF_DENY_STATUSES and waf:
        return CLASS_WAF_BLOCKED, f"HTTP {code} WAF block ({waf})"

    # 4. authentication gate
    if code == 401:
        return CLASS_AUTH_GATED, "HTTP 401 — authentication required"

    # 5. an unfollowed redirect
    if code in (301, 302, 303, 307, 308):
        return CLASS_REDIRECT, f"HTTP {code} redirect -> {low_headers.get('location', '?')}"

    # 6. a target server error (a proxy 5xx already classified proxy-error at step 1)
    if 500 <= code <= 599:
        return CLASS_SERVER_ERROR, f"HTTP {code} — target server error"

    # 7. a plain access-control deny (deny status, no WAF fingerprint)
    if code in (403, 406):
        return CLASS_FORBIDDEN, f"HTTP {code} — access-control deny (no WAF signature)"

    return CLASS_LIVE, f"HTTP {code}"


def record_host_class(state: dict, host: str, klass: str, now: float,
                      *, window: float = DEFAULT_EGRESS_WINDOW) -> dict:
    """PURE: fold one WAF/proxy-error classification for `host` into the per-host profile in the egress
    state, pruning hits older than `window`. Returns the new state. (The cooldown verdict is computed from
    the hit list by `host_cooldown_active`, so nothing stateful needs persisting beyond the timestamps.)"""
    st = dict(state or {})
    hc = dict(st.get("host_class") or {})
    h = (host or "").lower()
    rec = dict(hc.get(h) or {})
    hits = [t for t in (rec.get("hits") or []) if isinstance(t, (int, float)) and t >= now - window]
    hits.append(now)
    rec["hits"] = hits[-EGRESS_MAX_FLIPS:]
    rec["last_class"] = klass
    rec["last_ts"] = now
    hc[h] = rec
    st["host_class"] = hc
    return st


def host_cooldown_active(state: dict, host: str, now: float, *,
                         window: float = DEFAULT_EGRESS_WINDOW,
                         threshold: int = DEFAULT_HOST_WAF_THRESHOLD,
                         cooloff: float = DEFAULT_EGRESS_COOLOFF) -> tuple:
    """PURE: (active, reason) for a single host. Active iff >= `threshold` WAF/proxy-error hits fall within
    `window` AND the most recent hit is within `cooloff`. Mirrors the breaker's compute-from-state style so
    the cooldown auto-clears after the cool-off (a resumed, post-backoff run is never permanently wedged)."""
    rec = ((state or {}).get("host_class") or {}).get((host or "").lower())
    if not rec:
        return False, ""
    hits = [t for t in (rec.get("hits") or []) if isinstance(t, (int, float)) and t >= now - window]
    if len(hits) < max(1, int(threshold)):
        return False, ""
    last = rec.get("last_ts")
    if cooloff and cooloff > 0 and isinstance(last, (int, float)) and (now - last) >= cooloff:
        return False, ""
    return True, (f"host {str(host).lower()} in WAF cooldown — {len(hits)} {rec.get('last_class', 'waf')} "
                  f"response(s) within {int(window)}s; not re-probing until the cool-off elapses "
                  f"(rotate/back off — waf-egress-discipline — do NOT disguise the client)")

# Request/response header names whose VALUE is a secret -> redacted in the log (lower-cased compare).
_SECRET_HEADERS = frozenset({
    "authorization", "proxy-authorization", "authentication",
    "cookie", "set-cookie", "x-api-key", "api-key", "x-auth-token",
    "x-amz-security-token", "x-csrf-token", "x-xsrf-token", "x-session-token",
})
# Query / form param NAMES whose value is a secret -> value redacted in the logged URL.
_SECRET_PARAM = re.compile(
    r"(?i)(?:^|_|-)?(token|passwd|password|pwd|secret|api[_-]?key|access[_-]?key|"
    r"auth|session|sig|signature|assertion|code|otp)")

_IGNORABLE_TLDS = (".localhost", ".test", ".example", ".invalid")

# --------------------------------------------------------------------------- write-gate (RoE §2)
# A mutating request needs a covering approval grant, OR a declared probe that cannot persist state.
# This is the mechanical twin of roe-gate.md §2 + write-vs-probe.md: rs_http is the single HTTP
# chokepoint, so it is the place to ENFORCE write-discipline, not just scope + rate. Two real field
# incidents motivate it: (1) a non-reversible production comment created under a "reversible self-write"
# grant that did NOT actually cover the endpoint; (2) a genuinely-benign no-artifact probe blocked
# because nothing distinguished probe from write.
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "TRACE"})      # reads — NEVER gated
MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})   # the gated verbs
# A declared probe cannot persist state (write-vs-probe.md); these are its allowed bases. Both the
# task's `reversed-via-delete_path` spelling and the contract's `reversible-self-write` are accepted.
PROBE_BASES = frozenset({"safe-method", "validation-failing-body",
                         "reversed-via-delete_path", "reversible-self-write"})
APPROVALS_NAME = "approvals.json"                 # the RoE grant ledger lives here (shares the file
                                                  # with the launcher's {approved, resume_queue})
WRITE_GATE_ENV = "RS_WRITE_GATE"                  # set to 0/off/false/no to DISABLE the write-gate
_HTTP_METHOD_WORDS = ("get", "head", "post", "put", "patch", "delete", "options", "trace", "connect")


class ScopeError(RuntimeError):
    """Raised when a request target is out-of-scope / not in scope — the hard stop."""


class WriteGateError(RuntimeError):
    """Raised when a MUTATING request has no covering approval grant (and is not a declared probe) —
    the write-discipline hard stop, the same altitude as ScopeError (RoE §2 / write-vs-probe.md)."""


class EgressBannedError(RuntimeError):
    """Raised when the WAF-egress circuit breaker is tripped (a recon-200 path flipped to 403/429 across
    >= N hosts) — the fail-safe estate-wide HALT, the same altitude as ScopeError. DETECTION ONLY: the
    recovery is to rotate/back off (waf-egress-discipline), never to disguise the client here."""


class WafCooldownError(RuntimeError):
    """Raised when a single host is in a WAF/proxy-error COOLDOWN (it recently answered waf-blocked /
    waf-challenge / proxy-error >= threshold times) — a per-host fail-safe so the engagement stops
    re-probing a walled host each round. DETECTION ONLY, same recovery as EgressBannedError; the cooldown
    auto-clears after the cool-off, or `--reset-egress-breaker` clears it."""


# --------------------------------------------------------------------------- scope matching
# Vendored, self-contained copies of the framework scope gate's host matching so scripts/ stays
# stdlib-only and import-free (the cli package is not importable from a bare scripts/ run). This
# mirrors how cli/.../scope_gate.py itself duplicates scope.parse_iso to stay self-contained; the
# semantics are intentionally identical to scope_gate.classify so a bespoke probe and the live gate
# agree on what is in scope.
def normalize_host(h: str) -> str:
    h = (h or "").strip().lower().rstrip(".")
    if h.startswith("[") and "]" in h:          # [ipv6]
        return h[1:h.index("]")]
    if h.count(":") == 1:                        # host:port (not ipv6)
        h = h.split(":", 1)[0]
    return h


def domain_matches(host: str, pattern: str) -> bool:
    host, pattern = normalize_host(host), normalize_host(pattern)
    if pattern.startswith("*."):
        base = pattern[2:]
        return host == base or host.endswith("." + base)
    return host == pattern


def _as_ip(token: str):
    try:
        return ipaddress.ip_address(token)
    except ValueError:
        return None


def ip_in_cidrs(ip, cidrs) -> bool:
    for c in cidrs or []:
        try:
            if ip in ipaddress.ip_network(c, strict=False):
                return True
        except ValueError:
            continue
    return False


def is_ignorable(token: str) -> bool:
    """localhost / private / loopback / link-local / reserved — not an in-scope external target."""
    ip = _as_ip(token)
    if ip is not None:
        return bool(ip.is_private or ip.is_loopback or ip.is_link_local
                    or ip.is_reserved or ip.is_multicast)
    host = normalize_host(token)
    if host in ("localhost", ""):
        return True
    return host.endswith(_IGNORABLE_TLDS)


def host_of_url(url: str):
    try:
        return normalize_host(urlsplit(url).hostname or "")
    except Exception:
        return None


def _domain_spec(host: str, pattern: str):
    """Specificity of a scope `pattern` matching `host`, or None if it does not match.
    An exact host match outranks a ``*.`` wildcard; among wildcards a longer base is more
    specific. Returns a comparable tuple — higher == more specific."""
    host, pattern = normalize_host(host), normalize_host(pattern)
    if pattern.startswith("*."):
        base = pattern[2:]
        if host == base or host.endswith("." + base):
            return (1, len(base))
        return None
    return (2, len(pattern)) if host == pattern else None


def _best_domain_spec(host: str, patterns):
    best = None
    for p in patterns or []:
        s = _domain_spec(host, p)
        if s is not None and (best is None or s > best):
            best = s
    return best


def _best_cidr_prefix(ip, cidrs):
    """Longest (most specific) matching CIDR prefix length covering `ip`, or None."""
    best = None
    for c in cidrs or []:
        try:
            net = ipaddress.ip_network(c, strict=False)
        except ValueError:
            continue
        if ip in net and (best is None or net.prefixlen > best):
            best = net.prefixlen
    return best


def classify(token: str, scope: dict) -> str:
    """'out', 'in', or 'unknown'. MOST-SPECIFIC-MATCH-WINS, ties -> 'out' (fail-safe): an exact
    exclude beats a wildcard include AND an exact include beats a broad wildcard exclude. Mirrors
    scope_gate.classify. A blanket 'excludes win' silently put every explicitly in-scope host out
    of scope whenever the brief also carried a covering `*.` wildcard exclude."""
    ins = scope.get("in_scope", {}) or {}
    out = scope.get("out_of_scope", {}) or {}
    ip = _as_ip(token)
    host = normalize_host(token)
    if ip is not None:
        out_p = _best_cidr_prefix(ip, out.get("cidrs", []) or [])
        in_p = _best_cidr_prefix(ip, ins.get("cidrs", []) or [])
        if out_p is not None and (in_p is None or out_p >= in_p):
            return "out"
        return "in" if in_p is not None else "unknown"
    out_spec = _best_domain_spec(host, out.get("domains", []) or [])
    in_spec = _best_domain_spec(host, ins.get("domains", []) or [])
    if in_spec is None:
        for u in ins.get("urls", []) or []:        # hosts embedded in in_scope.urls count too
            uh = host_of_url(u)
            s = _domain_spec(host, uh) if uh else None
            if s is not None and (in_spec is None or s > in_spec):
                in_spec = s
    if out_spec is not None and (in_spec is None or out_spec >= in_spec):
        return "out"
    return "in" if in_spec is not None else "unknown"


def scope_verdict(url: str, scope: dict) -> tuple[bool, str]:
    """(allowed, reason). An out-of-scope / unknown-and-not-ignorable host is refused."""
    host = host_of_url(url)
    if not host:
        return False, f"could not parse a host from URL {url!r}"
    k = classify(host, scope)
    if k == "out":
        return False, f"{host} is explicitly OUT of scope"
    if k == "in":
        return True, f"{host} is in scope"
    if is_ignorable(host):
        return True, f"{host} is a local/ignorable host"
    return False, (f"{host} is not in the engagement scope — add it to scope.yaml in_scope "
                   f"or correct the target")




# --------------------------------------------------------------------------- DNS pin + redirect recheck
def _resolve_host_ips(host: str, port: int | None = None, resolver=None) -> list[str]:
    """Resolve host to a sorted unique IP list (resolver injectable for offline tests). An IP
    literal returns itself. Raises on resolver failure (caller decides fail-closed)."""
    try:
        ipaddress.ip_address(host)
        return [host]
    except ValueError:
        pass
    if resolver is not None:
        raw = resolver(host, port)
        if isinstance(raw, str):
            raw = [raw]
        return sorted({str(x) for x in (raw or [])})
    p = port or 443
    infos = socket.getaddrinfo(host, p, type=socket.SOCK_STREAM)
    return sorted({str(i[4][0]) for i in infos if i and len(i) > 4 and i[4]})


def dns_pin_verdict(url: str, scope: dict, *, resolver=None) -> tuple[bool, str, list[str]]:
    """(ok, reason, pinned_ips). Validate the URL against the host scope, then resolve its host and
    check every answer: explicit out_of_scope CIDRs are refused; loopback / link-local / unspecified /
    multicast / reserved answers are refused unless the host itself is an ignorable local name (or
    the address is explicitly in in_scope.cidrs). This blocks DNS-rebinding of an in-scope hostname
    onto metadata/internal addresses. Fail-closed on resolution failure."""
    allowed, reason = scope_verdict(url, scope)
    if not allowed:
        return False, reason, []
    host = host_of_url(url) or ""
    try:
        ipaddress.ip_address(host)
        return True, f"{host} is a literal in scope", [host]
    except ValueError:
        pass
    if is_ignorable(host):
        return True, f"{host} is a local/ignorable host", []
    try:
        port = urlsplit(url).port or (443 if urlsplit(url).scheme == "https" else 80)
    except ValueError:
        port = None
    try:
        ips = _resolve_host_ips(host, port, resolver=resolver)
    except Exception as e:  # noqa: BLE001 -- fail closed on resolver error
        return False, f"DNS resolution for {host} failed ({type(e).__name__}); refusing to dial unpinned", []
    if not ips:
        return False, f"DNS resolution for {host} returned no addresses; refusing to dial unpinned", []
    ins = scope.get("in_scope", {}) or {}
    out = scope.get("out_of_scope", {}) or {}

    def _nets(patterns):
        nets = []
        for pat in patterns or []:
            try:
                nets.append(ipaddress.ip_network(str(pat), strict=False))
            except ValueError:
                continue
        return nets

    in_nets, out_nets = _nets(ins.get("cidrs")), _nets(out.get("cidrs"))
    for ip_s in ips:
        try:
            ip = ipaddress.ip_address(ip_s)
        except ValueError:
            return False, f"DNS answer for {host} is not a valid address: {ip_s!r}", []
        if any(ip in n for n in out_nets):
            return False, f"{host} resolves to OUT-of-scope address {ip_s}", []
        if any(ip in n for n in in_nets):
            continue
        if ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast or ip.is_reserved:
            return False, (f"{host} resolves to forbidden local/special address {ip_s} (DNS rebinding / "
                           f"metadata class) and no in-scope CIDR covers it"), []
    return True, f"{host} resolved and validated ({', '.join(ips)}); dial pinned", ips


def dns_scope_verdict(url: str, scope: dict, *, resolver=None) -> tuple[bool, str]:
    ok, reason, _ips = dns_pin_verdict(url, scope, resolver=resolver)
    return ok, reason


def _looks_like_ip(h: str) -> bool:
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host, port=None, *, pinned_ip=None, **kw):
        self._pinned_ip = pinned_ip
        super().__init__(host, port, **kw)

    def connect(self):
        if not self._pinned_ip or self._tunnel_host:
            return super().connect()
        self.sock = socket.create_connection((self._pinned_ip, self.port), self.timeout, self.source_address)
        if self._tunnel_host:
            self._tunnel()


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host, port=None, *, pinned_ip=None, **kw):
        self._pinned_ip = pinned_ip
        super().__init__(host, port, **kw)

    def connect(self):
        if not self._pinned_ip or self._tunnel_host:
            return super().connect()
        self.sock = socket.create_connection((self._pinned_ip, self.port), self.timeout, self.source_address)
        self.sock = self._context.wrap_socket(self.sock, server_hostname=self.host)


class _PinnedHTTPHandler(HTTPHandler):
    """HTTP handler that dials a pre-resolved, scope-validated IP (when direct; proxied requests fall
    back to the proxy's own connection)."""

    def __init__(self, pinned: dict):
        super().__init__()
        self._pinned = pinned

    def http_open(self, req):
        ip = self._pinned.get(req.host)
        if not ip:
            return super().http_open(req)
        return self.do_open(lambda host, **kw: _PinnedHTTPConnection(host, pinned_ip=ip, **kw), req)


class _PinnedHTTPSHandler(HTTPSHandler):
    def __init__(self, pinned: dict, **kw):
        super().__init__(**kw)
        self._pinned = pinned

    def https_open(self, req):
        ip = self._pinned.get(req.host)
        if not ip:
            return super().https_open(req)
        return self.do_open(lambda host, **kw: _PinnedHTTPSConnection(host, pinned_ip=ip, **kw), req,
                            context=self._context, check_hostname=self._check_hostname)


class _ScopeRedirectHandler(HTTPRedirectHandler):
    """Re-validate every redirect target against scope + DNS before following it (blocks an in-scope
    URL redirecting to an out-of-scope host / metadata IP). Updates the shared pin map on success."""

    def __init__(self, scope, resolver=None, pinned=None):
        self.scope = scope
        self.resolver = resolver
        self.pinned = pinned if pinned is not None else {}

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urljoin(getattr(req, "full_url", "") or "", newurl)
        ok, reason, ips = dns_pin_verdict(target, self.scope, resolver=self.resolver)
        if not ok:
            raise ScopeError(f"refusing redirect ({code}) to {target}: {reason}")
        host = host_of_url(target) or ""
        if ips and not _looks_like_ip(host):
            self.pinned[host] = ips[0]
        return super().redirect_request(req, fp, code, msg, headers, target)


# --------------------------------------------------------------------------- scope loading
def resolve_rps(scope: dict, max_rps: float | None = None) -> float:
    """rate_limit_rps from the scope (conservative DEFAULT_RPS when unset), optionally clamped below by
    --max-rps (a bug-bounty profile can pace under the scope number without editing scope)."""
    rps = DEFAULT_RPS
    v = (scope.get("rules", {}) or {}).get("rate_limit_rps")
    if v is not None:
        try:
            rps = float(v)
        except (TypeError, ValueError):
            pass
    if max_rps is not None and max_rps > 0:
        rps = min(rps, max_rps)
    return rps


def load_scope(engagement) -> dict:
    """Load the engagement's authoritative scope record. Prefers the signed scope.yaml (the instruction's
    source of truth) and falls back to the launcher-derived runtime/scope.json (pure JSON) — either yields
    the same in_scope/out_of_scope/rules shape the matcher needs."""
    eng = Path(engagement)
    y = eng / "scope.yaml"
    if y.is_file():
        try:
            return _load_yaml(y.read_text(encoding="utf-8"))
        except Exception:
            pass   # fall through to the derived JSON
    j = eng / "runtime" / "scope.json"
    if j.is_file():
        return json.loads(j.read_text(encoding="utf-8"))
    raise ScopeError(f"no scope.yaml or runtime/scope.json under {eng} — cannot scope-check requests")


def _load_yaml(text: str) -> dict:
    """PyYAML when present, else a tiny stdlib reader for the 2-level maps / sequences / scalars that
    scope.yaml uses (mirrors cli/.../yamlio so scripts/ needs no YAML dependency)."""
    try:
        import yaml  # type: ignore
        return yaml.safe_load(text) or {}
    except ImportError:
        return _mini_yaml(text)


def _strip_comment(s: str) -> str:
    out, q = [], None
    for ch in s:
        if q:
            out.append(ch)
            if ch == q:
                q = None
        elif ch in ('"', "'"):
            q = ch
            out.append(ch)
        elif ch == "#":
            break
        else:
            out.append(ch)
    return "".join(out).rstrip()


def _yscalar(v: str):
    v = v.strip()
    if v in ("", "~") or v.lower() == "null":
        return None
    if v == "[]":
        return []
    if v == "{}":
        return {}
    if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
        return v[1:-1]
    low = v.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if re.match(r"^-?\d+$", v):
        return int(v)
    if re.match(r"^-?\d+\.\d+$", v):
        return float(v)
    return v


def _mini_yaml(text: str) -> dict:
    lines = text.split("\n")
    n = len(lines)

    def indent(i):
        return len(lines[i]) - len(lines[i].lstrip(" "))

    def skip(i):
        while i < n and (lines[i].strip() == "" or lines[i].strip().startswith("#")):
            i += 1
        return i

    def parse_map(i, base):
        res: dict = {}
        while True:
            i = skip(i)
            if i >= n or indent(i) < base:
                break
            if indent(i) > base:
                i += 1
                continue
            line = _strip_comment(lines[i].strip())
            if line.startswith("- ") or line == "-":
                break
            if ":" not in line:
                i += 1
                continue
            key, _, rest = line.partition(":")
            key, rest = key.strip(), rest.strip()
            i += 1
            if rest in (">", "|"):                       # block scalar — collect, not needed for matching
                body, blk = [], rest
                while i < n and (lines[i].strip() == "" or indent(i) > base):
                    body.append(lines[i].strip())
                    i += 1
                res[key] = (" " if blk == ">" else "\n").join(b for b in body if b != "").strip()
            elif rest == "":
                j = skip(i)
                if j < n and indent(j) > base:
                    nxt = _strip_comment(lines[j].strip())
                    if nxt.startswith("- ") or nxt == "-":
                        res[key], i = parse_seq(j, indent(j))
                    else:
                        res[key], i = parse_map(j, indent(j))
                else:
                    res[key] = None
            else:
                res[key] = _yscalar(rest)
        return res, i

    def parse_seq(i, base):
        items: list = []
        while True:
            i = skip(i)
            if i >= n or indent(i) < base:
                break
            line = _strip_comment(lines[i].strip())
            if not (line.startswith("- ") or line == "-"):
                break
            val = line[1:].strip()
            i += 1
            items.append(_yscalar(val) if val else None)
        return items, i

    data, _ = parse_map(skip(0), 0)
    return data


# --------------------------------------------------------------------------- write-gate
def write_gate_enabled() -> bool:
    """The write-gate is ON by default; RS_WRITE_GATE=0/off/false/no/disabled turns it OFF (the
    operator kill-switch for a misfire — the gate is the component MOST able to over-block)."""
    v = os.environ.get(WRITE_GATE_ENV)
    if v is None:
        return True
    return v.strip().lower() not in ("0", "off", "false", "no", "disable", "disabled")


def load_grants(engagement) -> list:
    """The RoE approval-grant ledger (`grants[]`) from <engagement>/runtime/approvals.json (roe-gate.md
    §2 / approvals.schema.json). The SAME file may also carry the launcher's autonomous-deferral store
    ({approved, resume_queue}); we read ONLY `grants`. Missing / unreadable / wrong-shape ⇒ []
    (best-effort load; the caller decides whether a missing ledger means refuse or no-context)."""
    try:
        p = Path(engagement) / "runtime" / APPROVALS_NAME
        if p.is_file():
            d = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(d, dict) and isinstance(d.get("grants"), list):
                return d["grants"]
    except Exception:
        pass
    return []


def _req_path(url: str) -> str:
    """The request path, normalised for matching: no query/fragment, no trailing slash ('' for root)."""
    try:
        return (urlsplit(url).path or "").rstrip("/")
    except Exception:
        return ""


def _grant_text(grant: dict) -> str:
    """The free-text fields of a grant that can NAME the authorized target/action, lower-cased. The
    schema's `scope_granted` is operator prose ('POST a test comment to app.acme.com/api/comments'),
    so matching scans it (+ note / justification / delete_path) for the host, endpoint and method."""
    return " ".join(str(grant.get(k, "") or "")
                    for k in ("scope_granted", "note", "justification", "delete_path")).lower()


def _grant_names_method(text: str, method: str) -> bool:
    """A grant that NAMES one or more HTTP methods covers only those; a grant that names none is
    method-unrestricted (covers any mutating verb for the endpoint it authorizes)."""
    method = method.lower()
    named = [m for m in _HTTP_METHOD_WORDS if re.search(r"\b" + m + r"\b", text)]
    return (method in named) if named else True


_PATH_TOKEN = re.compile(r"/[0-9a-z._~%\-/{}]*", re.I)   # a path-like token inside grant prose


def _path_covered(text: str, path: str) -> bool:
    """Does the grant text authorize this request PATH? A root/empty path is host-level (host match
    suffices). Otherwise the endpoint must appear verbatim in the grant, OR the grant must name a
    PARENT path of it (so a grant for `/api/comments` also covers `/api/comments/123`). Crucially it
    will NOT treat a sibling (`/api/profile`) as covering `/api/comments` — that is incident #1."""
    req = (path or "").lower()
    if not req:
        return True
    if req in text:                            # the endpoint appears verbatim in the grant
        return True
    for t in _PATH_TOKEN.findall(text):        # a grant-named parent path covers a sub-resource
        p = t.rstrip("/.,);:'\"").lower()
        if p and p != "/" and req.startswith(p + "/"):
            return True
    return False


def _grant_covers(grant: dict, method: str, host: str, path: str) -> bool:
    """True iff this grant authorizes a mutating `method` to `host``path`. The host MUST be named, and
    the SPECIFIC endpoint path must be covered (verbatim or via a named parent path) — this is exactly
    what stops a grant from being stretched to an endpoint it never mentioned (incident #1)."""
    text = _grant_text(grant)
    host = (host or "").lower()
    if host and host not in text:
        return False
    if not _path_covered(text, path):
        return False
    return _grant_names_method(text, method)


def _grant_write_safety_ok(grant: dict) -> tuple[bool, str]:
    """D5(a) HARD pre-write safety check: (ok, reason) for whether a covering grant may actually carry a
    mutating write. Encodes "probe for a delete route FIRST; if none, STOP for explicit operator confirm;
    PREFER a read-only readback to prove a write" (redstrike-nonreversible-write-approval / write-vs-probe.md)
    as a mechanical gate — the example incident left an un-deletable test comment because a production-write
    grant with no recorded revert route passed unchecked.

    Rules (a grant has a RECORDED REVERT ROUTE iff it carries `delete_path` or `cleanup_method`):
      * `reversible-self-write` → INVALID without a `delete_path` (roe-gate.md §2) — the existing rule.
      * `reversible: true`       → requires `delete_path` OR `cleanup_method`                 — existing rule.
      * any OTHER mutating write (production-write / destructive / unspecified) → it must EITHER record a
        revert route (the preferred discipline: probe + record the delete route before the write) OR be
        EXPLICITLY acknowledged irreversible (`irreversible_ack: true` — the operator confirmed the
        non-reversible test residue is accepted). With neither it is REFUSED, with the remedy."""
    wc = str(grant.get("write_class", "") or "").lower()
    has_revert = bool(grant.get("delete_path") or grant.get("cleanup_method"))
    if wc == "reversible-self-write":
        if not grant.get("delete_path"):
            return (False, "the covering approval claims a reversible-self-write basis but records no "
                    "delete_path — INVALID (roe-gate.md §2); probe + record the delete route BEFORE the write")
        return True, ""
    if grant.get("reversible") is True:
        if not has_revert:
            return (False, "the covering approval claims reversible:true but records no delete_path/"
                    "cleanup_method — probe + record the revert route BEFORE the write (roe-gate.md §2)")
        return True, ""
    # a NON-reversible mutating write (production-write / destructive / unspecified basis):
    if has_revert:
        return True, ""   # a revert route was probed + recorded — the preferred, confirmable discipline
    if grant.get("irreversible_ack") is True:
        return True, ""   # the operator explicitly confirmed a non-reversible write + accepted the residue
    return (False, "this mutating write records NO delete_path/cleanup_method and is not acknowledged "
            "irreversible — probe for a delete route FIRST; if none exists, PREFER a read-only readback to "
            "prove the write, or record `irreversible_ack: true` (explicit operator confirmation that the "
            "non-reversible test residue is accepted). See write-vs-probe.md")


def _grant_reversibility_ok(grant: dict) -> bool:
    """Backward-compatible bool wrapper over `_grant_write_safety_ok` (kept so any external caller keeps
    working). True iff the grant may carry the write under the D5(a) write-safety rules."""
    return _grant_write_safety_ok(grant)[0]


def write_gate_verdict(method: str, url: str, grants, *, probe: bool = False,
                       probe_basis: str | None = None, context_present: bool = True):
    """Decide the write-gate for one request. Returns (allowed: bool, basis_or_reason: str, kind: str)
    where kind ∈ {read, disabled, no-context, probe, approved, refuse}.

    Contract (write-vs-probe.md + roe-gate.md §2):
      * a SAFE method (GET/HEAD/OPTIONS/TRACE) is a read — NEVER gated;
      * RS_WRITE_GATE off ⇒ allow (operator kill-switch);
      * no engagement/approvals context (no runtime dir) ⇒ allow — never break the read-heavy call
        sites / unit tests that carry no grant ledger;
      * a declared `probe=True` with a valid `probe_basis` ⇒ allow + LOG (a probe cannot persist
        state, so it bypasses the approval requirement but is recorded for audit);
      * otherwise a mutating method needs a grant that COVERS the target (host+endpoint+method) AND is
        reversibility-valid (a reversible basis without a delete_path is refused); no covering/valid
        grant ⇒ REFUSE (hard stop)."""
    method = method.upper()
    if method in SAFE_METHODS:
        return True, "read (safe method — never gated)", "read"
    if not write_gate_enabled():
        return True, f"write-gate disabled via {WRITE_GATE_ENV}", "disabled"
    if not context_present:
        return True, "no engagement/approvals context — write-gate not applied", "no-context"
    if probe:
        pb = (probe_basis or "").strip().lower()
        if pb not in PROBE_BASES:
            return (False,
                    f"probe=True requires a valid probe_basis ({'/'.join(sorted(PROBE_BASES))}) "
                    f"— got {probe_basis!r}; a probe MUST declare why it cannot persist state", "refuse")
        return True, f"probe:{pb}", "probe"
    host = host_of_url(url)
    path = _req_path(url)
    covering = [g for g in (grants or []) if _grant_covers(g, method, host, path)]
    if not covering:
        return (False,
                f"no covering approval in runtime/{APPROVALS_NAME} for mutating {method} "
                f"{host}{path or '/'} — record a grant (roe-gate.md §2) or declare a probe", "refuse")
    # D5(a) write-safety: a covering grant must ALSO pass the hard pre-write check (a recorded revert route,
    # or an explicit irreversible acknowledgement) — probe for a delete route first; prefer a read-only
    # readback to prove the write. Surface the SPECIFIC safety reason from a covering grant.
    safety = [_grant_write_safety_ok(g) for g in covering]
    if not any(ok for ok, _ in safety):
        reason = next((why for ok, why in safety if not ok and why), "write-safety check failed")
        return (False, f"the covering approval for {method} {host}{path or '/'} fails write-safety: {reason}",
                "refuse")
    return True, "covered by a recorded, write-safe approval grant", "approved"


# --------------------------------------------------------------------------- rate throttle
def _prune_reservations(reservations, now: float, window: float) -> list:
    """Drop send-slots that can no longer constrain a future one (older than one window before `now`),
    keep every future reservation, and bound the list so the persisted state can't grow without limit."""
    horizon = now - window
    kept = sorted(t for t in reservations if t >= horizon)
    return kept[-RATE_MAX_KEEP:] if len(kept) > RATE_MAX_KEEP else kept


def _throttle_sleep(timestamps, rps: float, now: float,
                    window: float = RATE_WINDOW_SEC) -> tuple[float, list]:
    """Pure sliding-window SLOT RESERVER: given the shared send-slots `timestamps` (recent + already-
    reserved future slots, pooled across ALL concurrent processes via the file-locked state file) and
    the rps cap, return (sleep_seconds, updated_timestamps).

    The new request's SEND time is reserved no sooner than `window` after the `rps`-th most recent
    already-reserved send — so at most `rps` sends ever land in any `window` (an initial burst of up to
    `rps` is allowed, then one slot frees per window). `updated_timestamps` INCLUDES the new reservation;
    the caller persists it UNDER THE LOCK *before* it sleeps, so a concurrent process sees this slot and
    reserves AFTER it. That is what makes the budget global (SUM of all processes <= rps) rather than
    per-process. Pure (no clock/lock/network) so the reservation maths is unit-tested directly."""
    res = sorted(float(t) for t in timestamps)
    if rps is None or rps <= 0:                         # unlimited — record the slot, never sleep
        res.append(now)
        return 0.0, _prune_reservations(res, now, window)
    burst = int(rps)                                    # whole requests allowed to fire inside one window
    if burst >= 1:
        earliest = res[-burst] + window if len(res) >= burst else now
    else:                                               # rps < 1 — even-space at window/rps
        earliest = (res[-1] + window / rps) if res else now
    send_at = max(now, earliest)
    res.append(send_at)
    return max(0.0, send_at - now), _prune_reservations(res, now, window)


class _RateLock:
    """A tiny portable (POSIX + Windows), stdlib advisory file lock over the shared rate-state file.

    The lock is held ONLY for the quick read-modify-write of `rs_http_rate.json` (never across the
    throttle sleep), so contention windows are microseconds. Acquisition is BEST-EFFORT: it contends
    for up to `timeout`, steals a lock older than `stale` (a crashed holder must never wedge a
    legitimate request), and if it still can't get it, proceeds UNLOCKED and degraded rather than
    blocking the request — the same best-effort posture `_save_rate_state` takes. `O_CREAT|O_EXCL`
    file creation is the cross-platform mutex; no fcntl/msvcrt, so it is identical on every OS."""

    def __init__(self, eng: Path, *, timeout: float = RATE_LOCK_TIMEOUT_SEC,
                 stale: float = RATE_LOCK_STALE_SEC, name: str = RATE_LOCK_NAME):
        self.path = Path(eng) / "runtime" / name
        self.timeout = timeout
        self.stale = stale
        self.held = False

    def acquire(self) -> bool:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
        except OSError:
            return False
        deadline = time.time() + self.timeout
        while True:
            try:
                fd = os.open(str(self.path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                os.close(fd)
                self.held = True
                return True
            except (FileExistsError, PermissionError):  # Windows: EACCES on a pending-delete .lock
                try:                                    # steal a stale lock (crashed holder)
                    if time.time() - os.path.getmtime(self.path) > self.stale:
                        os.unlink(self.path)
                        continue
                except OSError:
                    pass
                if time.time() >= deadline:
                    return False                        # degrade to unlocked, never wedge the request
                time.sleep(0.01)
            except OSError:
                return False

    def release(self) -> None:
        if not self.held:
            return
        self.held = False
        try:
            os.unlink(self.path)
        except OSError:
            pass

    def __enter__(self):
        self.acquire()
        return self

    def __exit__(self, *exc):
        self.release()
        return False


def _load_rate_state(eng: Path) -> dict:
    try:
        p = Path(eng) / "runtime" / RATE_STATE_NAME
        if p.is_file():
            d = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(d, dict):
                return d
    except Exception:
        pass
    return {"ts": []}


def _save_rate_state(eng: Path, state: dict) -> None:
    try:
        p = Path(eng) / "runtime" / RATE_STATE_NAME
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(state), encoding="utf-8")
    except Exception:
        pass   # pacing is best-effort; a state-write miss must never wedge a legitimate request


# --------------------------------------------------------------------------- WAF-egress circuit breaker (D3)
# PURE decision logic (no clock/lock/network) so the baseline/flip/trip maths is unit-tested directly; the
# thin I/O wrappers (`egress_check` / `egress_observe`) read/write the shared state file under the breaker
# lock. The state file is engagement-wide, so a trip by ANY concurrent process halts EVERY process — the
# estate-wide halt the incident needs.
def egress_breaker_enabled() -> bool:
    """The breaker is ON by default; RS_EGRESS_BREAKER=0/off/false/no/disabled turns it OFF (the operator
    kill-switch — a detector that over-trips must be disableable without touching code)."""
    v = os.environ.get(EGRESS_BREAKER_ENV)
    if v is None:
        return True
    return v.strip().lower() not in ("0", "off", "false", "no", "disable", "disabled")


def _egress_cfg() -> tuple:
    """(hosts_threshold, window_sec, cooloff_sec) resolved from the RS_* env (defaults otherwise). A bad
    value falls back to the default rather than raising."""
    def _num(name, default, cast):
        try:
            v = os.environ.get(name)
            return cast(v) if v not in (None, "") else default
        except (TypeError, ValueError):
            return default
    return (_num(EGRESS_HOSTS_ENV, DEFAULT_EGRESS_HOSTS, int),
            _num(EGRESS_WINDOW_ENV, DEFAULT_EGRESS_WINDOW, float),
            _num(EGRESS_COOLOFF_ENV, DEFAULT_EGRESS_COOLOFF, float))


def _egress_key(host: str, path: str) -> str:
    return f"{(host or '').lower()}|{(path or '').rstrip('/') or '/'}"


def record_observation(state: dict, host: str, path: str, status, now: float,
                       *, window: float = DEFAULT_EGRESS_WINDOW,
                       threshold: int = DEFAULT_EGRESS_HOSTS) -> tuple:
    """PURE: fold one read observation into the breaker state, returning (new_state, newly_tripped).

    * A 200 records/refreshes the (host,path) BASELINE (a benign known-good path per host).
    * A 403/429 on a (host,path) that HAS a 200 baseline is a FLIP — appended to the flip log.
    * When >= `threshold` DISTINCT hosts have a flip within `window`, the breaker TRIPS (tripped_at + reason)
      — idempotent: it never un-trips here, and re-tripping an already-tripped breaker returns newly=False.
    Flips older than `window` are pruned; the log is bounded. Deterministic (clock injected as `now`)."""
    st = dict(state or {})
    baseline = dict(st.get("baseline") or {})
    flips = [f for f in (st.get("flips") or []) if isinstance(f, dict)]
    key = _egress_key(host, path)
    try:
        code = int(status) if status is not None else None
    except (TypeError, ValueError):
        code = None
    if code == 200:
        baseline[key] = {"status": 200, "ts": now}
    elif code in EGRESS_FLIP_STATUSES and key in baseline and baseline[key].get("status") == 200:
        flips.append({"host": (host or "").lower(), "path": (path or "").rstrip("/") or "/",
                      "to": code, "ts": now})
    # prune + bound the flip log
    horizon = now - window
    flips = [f for f in flips if float(f.get("ts", 0)) >= horizon]
    if len(flips) > EGRESS_MAX_FLIPS:
        flips = flips[-EGRESS_MAX_FLIPS:]
    st["baseline"] = baseline
    st["flips"] = flips
    distinct = len({f.get("host") for f in flips})
    newly = False
    if not st.get("tripped") and distinct >= max(1, int(threshold)):
        st["tripped"] = True
        st["tripped_at"] = now
        hosts = sorted({str(f.get("host")) for f in flips})
        st["reason"] = (f"egress likely banned — a recon-200 path flipped to 403/429 across "
                        f"{distinct} host(s) ({', '.join(hosts[:6])}{'...' if len(hosts) > 6 else ''}) "
                        f"within {int(window)}s; HALTING active sends estate-wide — rotate/back off "
                        f"(waf-egress-discipline), do NOT disguise the client")
        newly = True
    return st, newly


def breaker_active(state: dict, now: float, *, cooloff: float = DEFAULT_EGRESS_COOLOFF) -> tuple:
    """PURE: (active, reason). Active iff the breaker is tripped AND the cool-off has not elapsed
    (cooloff <= 0 ⇒ stays active until manually reset). After the cool-off the halt auto-clears so a
    resumed run (post-backoff) is not permanently wedged."""
    if not (state or {}).get("tripped"):
        return False, ""
    ta = (state or {}).get("tripped_at")
    if cooloff and cooloff > 0 and isinstance(ta, (int, float)) and (now - ta) >= cooloff:
        return False, ""
    return True, str((state or {}).get("reason") or "egress circuit breaker tripped")


def _load_egress_state(eng: Path) -> dict:
    try:
        p = Path(eng) / "runtime" / EGRESS_STATE_NAME
        if p.is_file():
            d = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(d, dict):
                return d
    except Exception:
        pass
    return {"baseline": {}, "flips": [], "tripped": False}


def _save_egress_state(eng: Path, state: dict) -> None:
    try:
        p = Path(eng) / "runtime" / EGRESS_STATE_NAME
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(state), encoding="utf-8")
    except Exception:
        pass   # detection is best-effort; a state-write miss must never wedge a legitimate request


def egress_check(eng, *, clock=None) -> None:
    """Raise EgressBannedError when the breaker is tripped+active (the fail-safe estate-wide HALT). Lockless
    read (cheap, per-request). No-op when disabled, no runtime dir, or the cool-off has elapsed."""
    if not egress_breaker_enabled():
        return
    eng = Path(eng)
    if not (eng / "runtime").is_dir():
        return
    now = (clock or time.time)()
    _hosts, _win, cooloff = _egress_cfg()
    active, reason = breaker_active(_load_egress_state(eng), now, cooloff=cooloff)
    if active:
        raise EgressBannedError(reason)


def egress_observe(eng, host: str, path: str, status, *, clock=None, emit=None) -> bool:
    """Fold one read observation into the shared breaker state under the breaker lock (so concurrent
    processes agree on the trip). Returns True iff THIS observation newly tripped the breaker (so the caller
    surfaces it loudly). No-op when disabled / no runtime dir / not a trip-relevant status. Best-effort —
    never raises, never fails the request."""
    if not egress_breaker_enabled():
        return False
    eng = Path(eng)
    if not (eng / "runtime").is_dir():
        return False
    try:
        code = int(status) if status is not None else None
    except (TypeError, ValueError):
        return False
    if code != 200 and code not in EGRESS_FLIP_STATUSES:
        return False   # only a 200 (baseline) or a 403/429 (possible flip) moves the breaker
    now = (clock or time.time)()
    threshold, window, _cooloff = _egress_cfg()
    lock = _RateLock(eng, name=EGRESS_LOCK_NAME)
    lock.acquire()
    try:
        st = _load_egress_state(eng)
        st, newly = record_observation(st, host, path, code, now, window=window, threshold=threshold)
        _save_egress_state(eng, st)
    finally:
        lock.release()
    if newly:
        msg = st.get("reason") or "egress circuit breaker tripped"
        (emit or (lambda line: print(line, file=sys.stderr)))(f"[rs_http] EGRESS CIRCUIT BREAKER TRIPPED: {msg}")
        try:  # ride the engagement error log too (same surface diagnostics uses)
            lg = eng / "runtime" / "error.log"
            lg.parent.mkdir(parents=True, exist_ok=True)
            with lg.open("a", encoding="utf-8") as fh:
                fh.write(f"[{_now_iso()}] egress circuit breaker TRIPPED :: {msg}\n")
        except Exception:
            pass
    return newly


def reset_egress_breaker(eng) -> None:
    """Clear a tripped breaker AND every per-host WAF cooldown (operator recovery after rotating / waiting
    out the ban). Best-effort."""
    eng = Path(eng)
    lock = _RateLock(eng, name=EGRESS_LOCK_NAME)
    lock.acquire()
    try:
        st = _load_egress_state(eng)
        st["tripped"] = False
        st["tripped_at"] = None
        st["reason"] = ""
        st["host_class"] = {}
        _save_egress_state(eng, st)
    finally:
        lock.release()


def host_class_observe(eng, host: str, klass: str, *, clock=None) -> None:
    """Record one WAF/proxy-error classification for `host` into the shared egress state under its lock (so
    concurrent processes agree on the per-host cooldown). No-op when the breaker is disabled or there is no
    runtime dir. Best-effort — never raises, never fails the request."""
    if not egress_breaker_enabled():
        return
    eng = Path(eng)
    if not (eng / "runtime").is_dir():
        return
    now = (clock or time.time)()
    _threshold, window, _cooloff = _egress_cfg()
    lock = _RateLock(eng, name=EGRESS_LOCK_NAME)
    lock.acquire()
    try:
        st = _load_egress_state(eng)
        st = record_host_class(st, host, klass, now, window=window)
        _save_egress_state(eng, st)
    finally:
        lock.release()


def _host_waf_threshold() -> int:
    try:
        v = os.environ.get(HOST_WAF_THRESHOLD_ENV)
        return int(v) if v not in (None, "") else DEFAULT_HOST_WAF_THRESHOLD
    except (TypeError, ValueError):
        return DEFAULT_HOST_WAF_THRESHOLD


def host_cooldown_guard(eng, host: str, *, clock=None) -> None:
    """Raise WafCooldownError when `host` is in an active WAF/proxy-error cooldown — the per-host fail-safe
    HALT (don't re-probe a walled host each round). Lockless read (cheap, per-request). No-op when the
    breaker is disabled / no runtime dir / the cool-off has elapsed."""
    if not egress_breaker_enabled():
        return
    eng = Path(eng)
    if not (eng / "runtime").is_dir():
        return
    now = (clock or time.time)()
    _threshold, window, cooloff = _egress_cfg()
    active, reason = host_cooldown_active(_load_egress_state(eng), host, now,
                                          window=window, threshold=_host_waf_threshold(), cooloff=cooloff)
    if active:
        raise WafCooldownError(reason)


def _now_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat()


# --------------------------------------------------------------------------- redaction + logging
def redact_headers(headers: dict) -> dict:
    return {k: (REDACTED if str(k).lower() in _SECRET_HEADERS else v) for k, v in (headers or {}).items()}


def redact_url(url: str) -> str:
    """Redact secret-looking query-param VALUES in a URL (keys kept, so the log still shows the shape).

    The redacted query is rebuilt by hand (not urlencode) so the ‹redacted› marker stays human-readable
    in the log instead of being percent-encoded."""
    try:
        parts = urlsplit(url)
    except Exception:
        return url
    if not parts.query:
        return url
    red = "&".join(
        f"{k}={REDACTED if _SECRET_PARAM.search(k) else v}"
        for k, v in parse_qsl(parts.query, keep_blank_values=True))
    return urlunsplit((parts.scheme, parts.netloc, parts.path, red, parts.fragment))


def _iso(epoch: float) -> str:
    return _dt.datetime.fromtimestamp(epoch, _dt.timezone.utc).isoformat()


def log_request(eng, entry: dict) -> None:
    """Append one request/response record as JSONL to <engagement>/runtime/http_log.jsonl.

    ``ensure_ascii=False`` so the ‹redacted› marker is written literally. Best-effort: a logging failure
    never fails the request."""
    try:
        p = Path(eng) / "runtime" / LOG_NAME
        p.parent.mkdir(parents=True, exist_ok=True)
        with p.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except Exception:
        pass


# --------------------------------------------------------------------------- response + opener
# The ONE correct evidence type for a self-captured HTTP exchange (finding.schema evidence enum). A
# captured request/response pair IS a `request_response`, NEVER a `tool_output`: mis-typing it as
# tool_output makes the DECISIVE artifact read as circular and trips the independent-evidence gate
# (verify-base.md check #2 / evidence_score.INDEPENDENT_EVIDENCE_TYPES), under-scoring a genuinely
# independent capture. A reviewer flagged exactly this mis-type, so rs_http emits the right type by
# construction and bespoke probes stop hand-writing the response as a tool_output dump.
HTTP_EVIDENCE_TYPE = "request_response"


class Response:
    """A minimal, dependency-free HTTP response. `status` is None on a transport error (`error` set).

    It also carries the REQUEST context (method / headers / body) so `http_text()` can render the full
    request/response exchange and `capture_evidence()` can seal it into the vault as a `request_response`
    artifact."""

    __slots__ = ("status", "headers", "body", "url", "elapsed_ms", "error",
                 "method", "request_headers", "request_body", "klass", "klass_reason")

    def __init__(self, status, headers, body, url, elapsed_ms, error=None,
                 method=None, request_headers=None, request_body=None,
                 klass=None, klass_reason=None):
        self.status = status
        self.headers = headers or {}
        self.body = body or b""
        self.url = url
        self.elapsed_ms = elapsed_ms
        self.error = error
        self.method = method
        self.request_headers = request_headers or {}
        self.request_body = request_body
        # wire-level classification (proxy.md §8) — `live` / `proxy-error` / `waf-blocked` / ... set by
        # request(); None when not classified (a hand-built Response, a unit fixture).
        self.klass = klass
        self.klass_reason = klass_reason

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace") if isinstance(self.body, (bytes, bytearray)) else str(self.body)

    def http_text(self) -> str:
        """The raw HTTP request/response exchange, REDACTED (secrets never reach disk) — the text body of a
        `request_response` evidence artifact."""
        return render_exchange(self.method or "GET", self.url, self.request_headers, self.request_body, self)

    def capture_evidence(self, *, engagement, finding_id, filename=None) -> dict:
        """Seal this request/response pair into the engagement evidence vault and return the embeddable
        evidence object — always typed `request_response` (see HTTP_EVIDENCE_TYPE), never `tool_output`."""
        return capture_evidence(self, engagement=engagement, finding_id=finding_id, filename=filename)

    def __repr__(self):
        return f"<Response {self.status} {self.url} {len(self.body)}B {self.elapsed_ms}ms>"


def render_exchange(method, url, request_headers, request_body, response) -> str:
    """Serialize a request/response pair as a raw HTTP exchange — the TEXT of a `request_response`
    evidence artifact. Request + response headers are REDACTED (same policy as the JSONL log) and secret
    query-string values in the request line are redacted via `redact_url`, so secrets never hit disk."""
    red = urlsplit(redact_url(url))
    target = urlunsplit(("", "", red.path or "/", red.query, "")) or "/"
    lines = [f"{str(method or 'GET').upper()} {target} HTTP/1.1"]
    host = urlsplit(url).netloc or host_of_url(url) or ""
    if host and not any(str(k).lower() == "host" for k in (request_headers or {})):
        lines.append(f"Host: {host}")
    for k, v in redact_headers(request_headers or {}).items():
        lines.append(f"{k}: {v}")
    lines.append("")
    if request_body:
        body = (request_body.decode("utf-8", "replace")
                if isinstance(request_body, (bytes, bytearray)) else str(request_body))
        lines.append(body)
    lines.append("")
    status = response.status if getattr(response, "status", None) is not None else "(transport error)"
    lines.append("<<< RESPONSE >>>")
    lines.append(f"HTTP/1.1 {status}")
    for k, v in redact_headers(getattr(response, "headers", {}) or {}).items():
        lines.append(f"{k}: {v}")
    lines.append("")
    lines.append(response.text if hasattr(response, "text") else "")
    return "\n".join(lines)


def _evidence_slug(s: str, maxlen: int = 48) -> str:
    s = re.sub(r"[^A-Za-z0-9._-]+", "-", str(s or "").strip()).strip("-.")
    return (s or "x")[:maxlen]


def _load_evidence_capture():
    """Load scripts/evidence_capture.py — the sanctioned receipt-stamping capture helper, co-located in
    scripts/ — by path, so routing through it needs nothing on sys.path. Returns the module, or None if it
    cannot be loaded (then capture_evidence falls back to a direct, receipt-less write — the degenerate
    case; evidence_capture.py is always present in a real tree)."""
    import sys as _sys
    cached = _sys.modules.get("rs_evidence_capture")
    if cached is not None:
        return cached
    try:
        import importlib.util
        p = Path(__file__).resolve().parent / "evidence_capture.py"
        if not p.is_file():
            return None
        spec = importlib.util.spec_from_file_location("rs_evidence_capture", p)
        mod = importlib.util.module_from_spec(spec)
        _sys.modules["rs_evidence_capture"] = mod
        spec.loader.exec_module(mod)
        return mod
    except Exception:
        return None


def capture_evidence(response, *, engagement, finding_id, filename=None) -> dict:
    """Capture a Response's request/response pair into the engagement evidence vault and return the
    embeddable evidence object — ALWAYS typed `request_response` (HTTP_EVIDENCE_TYPE), never `tool_output`.

    Routed THROUGH scripts/evidence_capture.py (the sanctioned custody path), so — because a
    request_response is a DYNAMIC artifact — the capture also mints an execution RECEIPT (receipt_id +
    outcome + request fingerprint) into <engagement>/runtime/audit.jsonl, and the returned evidence object
    CARRIES that `receipt_id`. A finding proven through the mandated rs_http spine therefore AUTOMATICALLY
    carries a resolvable success receipt and satisfies the execution-provenance completion gate, with no
    per-skill prose change. The receipt `outcome` is derived from the REAL exchange: `success` when the
    request completed with a response (the wire send really happened), `fail` on a transport error (no
    response — nothing was proven).

    Writes <engagement>/evidence/<finding-id>/request_response-<sha8>.http (the vault layout mirrors
    scripts/evidence_capture.py) with the redacted exchange text, and returns
    {type:'request_response', ref, sha256, receipt_id}. Stdlib only."""
    text = response.http_text()
    # the wire execution really happened (rs_http SENT it): a completed exchange is a success; a transport
    # error (no status / an `error` set) did not complete and must not read as a success wire send.
    completed = getattr(response, "error", None) is None and getattr(response, "status", None) is not None
    outcome = "success" if completed else "fail"
    ec = _load_evidence_capture()
    if ec is not None:
        return ec.capture(
            str(engagement), finding_id, HTTP_EVIDENCE_TYPE,
            content=text, filename=filename,
            outcome=outcome,
            req_method=(getattr(response, "method", None) or "GET"),
            req_host=host_of_url(getattr(response, "url", "") or ""),
            req_path=_req_path(getattr(response, "url", "") or ""),
            actor="rs_http",
        )
    # Fallback (evidence_capture.py unavailable — should never happen; it is co-located in scripts/):
    # write the artifact directly into the same vault layout, WITHOUT a receipt.
    data = text.encode("utf-8")
    digest = hashlib.sha256(data).hexdigest()
    eng = Path(engagement)
    vault = eng / "evidence" / _evidence_slug(finding_id)
    vault.mkdir(parents=True, exist_ok=True)
    base = _evidence_slug(filename.rsplit(".", 1)[0]) if filename else f"{HTTP_EVIDENCE_TYPE}-{digest[:8]}"
    path = vault / f"{base}.http"
    n = 2
    while path.exists():
        path = vault / f"{base}-{n}.http"
        n += 1
    path.write_text(text, encoding="utf-8")
    try:
        ref = path.resolve().relative_to(eng.resolve()).as_posix()
    except Exception:
        ref = path.as_posix()
    return {"type": HTTP_EVIDENCE_TYPE, "ref": ref, "sha256": digest}


def env_proxy() -> str | None:
    """The proxy to route through, from the environment (so requests land in the operator's history)."""
    for k in ("RS_PROXY", "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"):
        v = os.environ.get(k)
        if v:
            return v
    return None


def _clean_header_value(v) -> str | None:
    """A header value with no CR/LF (response/header-injection guard) and no other control bytes.
    Returns the trimmed value, or None when it is empty or unsafe."""
    if v is None:
        return None
    s = str(v).strip()
    if not s:
        return None
    if any(ord(c) < 0x20 or ord(c) == 0x7f for c in s):   # CR, LF, NUL, any control byte
        return None
    return s


def parse_id_header(raw) -> tuple[str, str] | None:
    """Parse an operator ``Name: Value`` research-identifier header into ``(name, value)``, or None
    when it is absent / malformed. Guards against header injection (CR/LF) and a non-token name — a
    malformed marker is DROPPED (never sent) rather than raising, so a stray value can't wedge a
    request. The first colon separates name from value, so the value may itself contain a colon."""
    if not raw:
        return None
    name, sep, value = str(raw).partition(":")
    if not sep:
        return None
    name = name.strip()
    value = _clean_header_value(value)
    if not name or value is None or not _HEADER_NAME_RE.match(name):
        return None
    return name, value


def _scope_identity(scope) -> dict:
    ti = scope.get("traffic_identity") if isinstance(scope, dict) else None
    return ti if isinstance(ti, dict) else {}


def configured_ua(scope=None) -> str:
    """The User-Agent to stamp on engagement traffic: ``$RS_USER_AGENT``, else the engagement scope's
    ``traffic_identity.user_agent``, else the generic ``DEFAULT_UA``. Blank/whitespace reads as unset."""
    env_ua = (os.environ.get(RS_UA_ENV) or "").strip()
    if env_ua:
        return env_ua
    scope_ua = str(_scope_identity(scope).get("user_agent") or "").strip()
    return scope_ua or DEFAULT_UA


def configured_id_header(scope=None) -> tuple[str, str] | None:
    """The operator research-identifier header ``(name, value)`` to stamp on engagement traffic:
    ``$RS_ID_HEADER``, else the engagement scope's ``traffic_identity.header``. None when unset or
    malformed (a bad value is dropped, not sent)."""
    hdr = parse_id_header(os.environ.get(RS_ID_HEADER_ENV))
    if hdr:
        return hdr
    return parse_id_header(_scope_identity(scope).get("header"))


def _build_opener(proxy=None, insecure=True, jar=None, scope=None, resolver=None, pinned=None):
    handlers = [ProxyHandler({"http": proxy, "https": proxy} if proxy else {})]
    ctx = ssl.create_default_context()
    if insecure:                                   # tolerate the interception proxy's CA (-k equivalent)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    pins = pinned if pinned is not None else {}
    if scope is not None:
        # DNS-pinned dialing + redirect re-checks (every redirect target must be in scope and
        # resolve only to allowed addresses before it is followed).
        handlers.append(_PinnedHTTPHandler(pins))
        handlers.append(_PinnedHTTPSHandler(pins, context=ctx))
        handlers.append(_ScopeRedirectHandler(scope, resolver=resolver, pinned=pins))
    else:
        handlers.append(HTTPSHandler(context=ctx))
    if jar is not None:
        handlers.append(HTTPCookieProcessor(jar))
    return build_opener(*handlers)


# --------------------------------------------------------------------------- the primitive
def request(method: str, url: str, *, engagement, headers=None, data=None, cookies=None,
            proxy=None, insecure=True, timeout: float = 30.0, rung: str = "direct",
            max_rps: float | None = None, scope: dict | None = None,
            opener=None, log: bool = True, clock=None, sleeper=None,
            probe: bool = False, probe_basis: str | None = None, grants=None,
            resolver=None) -> Response:
    """Make ONE engagement-aware HTTP request. Enforces scope (raises ScopeError) + write-discipline
    (raises WriteGateError), throttles to the scope rps, routes through the proxy, persists the cookie
    jar, and appends a redacted JSONL log line.

    A MUTATING method (POST/PUT/PATCH/DELETE) is refused unless a covering approval grant exists in
    runtime/approvals.json OR the caller declares `probe=True` with a `probe_basis` (safe-method /
    validation-failing-body / reversed-via-delete_path) — a probe cannot persist state, so it bypasses
    the approval requirement but is LOGGED. Reads (GET/HEAD/OPTIONS) are never gated. See
    write_gate_verdict / write-vs-probe.md. RS_WRITE_GATE=0 disables the gate.

    Importable: `from rs_http import request`. `scope`/`opener`/`clock`/`sleeper`/`grants` are injection
    points (unit tests stub the opener + clock so nothing touches the network)."""
    clock = clock or time.time
    sleeper = sleeper or time.sleep
    eng = Path(engagement)
    scope = scope if scope is not None else load_scope(eng)
    method = method.upper()

    # 1. SCOPE -- hard stop before anything touches the wire (host-level; DNS pin is checked below
    # after the write-discipline gate, before any rate reservation/sleep).
    allowed, reason = scope_verdict(url, scope)
    if not allowed:
        raise ScopeError(f"refusing {method} {url}: {reason}")
    host = host_of_url(url)
    pinned = {}

    # 1.25 WAF-EGRESS CIRCUIT BREAKER (D3) — if a recon-200 path has flipped to 403/429 across >= N hosts,
    # the shared egress IP is likely banned estate-wide: HALT all active sends (fail-safe) before we spend
    # rate budget or touch the wire. DETECTION ONLY — the recovery is rotate/back off, never disguise here.
    egress_check(eng, clock=clock)

    # 1.3 PER-HOST WAF COOLDOWN — if THIS host just answered waf-blocked / waf-challenge / proxy-error
    # >= threshold times within the window, do NOT re-probe it until the cool-off elapses (stop hammering a
    # walled host each round). Per-host fail-safe; same RS_EGRESS_BREAKER kill-switch; auto-clears.
    host_cooldown_guard(eng, host, clock=clock)

    # 1.5 WRITE-DISCIPLINE — a mutating method needs a covering approval grant (or a declared probe).
    # Reads are never gated. Fail-OPEN only in a clearly-safe way: with NO engagement/approvals context
    # present (no runtime dir — a bare call / unit test), mutating methods are NOT gated, so the
    # read-heavy existing call sites are untouched. RS_WRITE_GATE=0 disables it. This runs BEFORE the
    # rate step (which creates runtime/) so the no-context detection is not self-defeated.
    context_present = (eng / "runtime").is_dir()
    gate_grants = grants if grants is not None else (load_grants(eng) if context_present else [])
    w_allowed, w_basis, w_kind = write_gate_verdict(
        method, url, gate_grants, probe=probe, probe_basis=probe_basis,
        context_present=context_present)
    if not w_allowed:
        raise WriteGateError(f"refusing {method} {url}: {w_basis}")

    # 1.75 DNS PIN -- when the opener is built here (a real request), resolve the host once,
    # validate every answer against scope (reject out-of-scope CIDRs / link-local / loopback / metadata
    # classes), and pin the dial to the validated IP. An injected opener (tests / custom transport) keeps
    # the host-only scope check; redirects are still re-validated by _ScopeRedirectHandler.
    if opener is None:
        ok, reason, ips = dns_pin_verdict(url, scope, resolver=resolver)
        if not ok:
            raise ScopeError(f"refusing {method} {url}: {reason}")
        if ips and not _looks_like_ip(host):
            pinned[host] = ips[0]

    # 2. RATE — reserve a send-slot in the GLOBAL shared window, then sleep until it. The read-modify-
    # write runs under a cross-process file lock and the reservation is persisted BEFORE the sleep, so
    # K concurrent processes serialise onto distinct slots and the SUM of their rates stays <= the cap
    # (not K x the cap). `--max-rps` already clamped `rps` below the scope number as an extra lower bound.
    rps = resolve_rps(scope, max_rps)
    now = clock()
    lock = _RateLock(eng)
    lock.acquire()                                       # best-effort: proceeds unlocked if it can't get it
    try:
        st = _load_rate_state(eng)
        sleep_s, ts = _throttle_sleep(list(st.get("ts", [])), rps, now)
        st["ts"] = ts
        _save_rate_state(eng, st)
    finally:
        lock.release()
    if sleep_s > 0:
        sleeper(sleep_s)

    # 3. build the request
    body_bytes = data.encode("utf-8") if isinstance(data, str) else data
    hdrs = dict(headers or {})
    if not any(k.lower() == "user-agent" for k in hdrs):
        hdrs["User-Agent"] = configured_ua(scope)
    # Authorized-research identifier header (bug-bounty / pentest ToS) — stamped only when the caller
    # didn't set a header of that name, so an explicit per-request override always wins.
    id_hdr = configured_id_header(scope)
    if id_hdr and not any(k.lower() == id_hdr[0].lower() for k in hdrs):
        hdrs[id_hdr[0]] = id_hdr[1]
    req = Request(url, data=body_bytes, method=method)
    for k, v in hdrs.items():
        req.add_header(k, v)

    # 4. opener (+ persistent cookie jar for the authed-probe case), unless one was injected
    jar = None
    if opener is None:
        if cookies:
            jar = http.cookiejar.MozillaCookieJar(str(cookies))
            if Path(cookies).is_file():
                try:
                    jar.load(ignore_discard=True, ignore_expires=True)
                except Exception:
                    pass
        opener = _build_opener(proxy=proxy or env_proxy(), insecure=insecure, jar=jar,
                               scope=scope, resolver=resolver, pinned=pinned)

    # 5. send + time it
    start = clock()
    status, resp_headers, body, err = None, {}, b"", None
    try:
        r = opener.open(req, timeout=timeout)
        status = getattr(r, "status", None) or r.getcode()
        resp_headers = dict(r.headers.items()) if getattr(r, "headers", None) else {}
        body = r.read()
    except HTTPError as e:                          # a 4xx/5xx is a normal probe result, not an exception
        status = e.code
        resp_headers = dict(e.headers.items()) if getattr(e, "headers", None) else {}
        try:
            body = e.read()
        except Exception:
            body = b""
    except URLError as e:
        err = str(getattr(e, "reason", e))
    except Exception as e:                          # noqa: BLE001 — never let a probe crash the caller
        err = f"{type(e).__name__}: {e}"
    elapsed_ms = round((clock() - start) * 1000, 1)

    if jar is not None and cookies:
        try:
            jar.save(ignore_discard=True, ignore_expires=True)
        except Exception:
            pass

    resp = Response(status, resp_headers, body, url, elapsed_ms, error=err,
                    method=method, request_headers=hdrs, request_body=body_bytes)

    # 5.4 CLASSIFY the response at the wire (proxy.md §8) — name what it ACTUALLY is so a proxy-error page /
    # WAF block / challenge / auth gate is never counted as a live target. Body-aware (the breaker below is
    # status-only). Best-effort: a classifier bug must never fail the request.
    proxy_in_use = bool(proxy or env_proxy())
    try:
        resp.klass, resp.klass_reason = classify_response(resp, proxy_in_use=proxy_in_use)
    except Exception:
        resp.klass, resp.klass_reason = None, None

    # 5.5 WAF-EGRESS BREAKER observation (D3) — feed the estate-wide breaker, but ONLY a genuinely-reachable
    # read: a GET/HEAD `live`/auth/forbidden/redirect 200 baselines a known-good path; a waf-blocked 403/429
    # is the real FLIP. A proxy-error / waf-challenge body that returns HTTP 200 must NOT refresh the baseline
    # — that is the "200 titled 'Burp Suite' counted as live" corruption (proxy.md §8). Only trustworthy
    # reads move the breaker; best-effort.
    if (method in EGRESS_OBSERVE_METHODS and err is None
            and resp.klass not in (CLASS_PROXY_ERROR, CLASS_WAF_CHALLENGE)):
        try:
            egress_observe(eng, host, _req_path(url), status, clock=clock)
        except Exception:
            pass

    # 5.6 PER-HOST WAF PROFILE — record a waf-blocked / waf-challenge / proxy-error classification so a
    # repeatedly-walled host trips its per-host cooldown (checked at step 1.3 on the next send). Best-effort.
    if resp.klass in (CLASS_WAF_BLOCKED, CLASS_WAF_CHALLENGE, CLASS_PROXY_ERROR):
        try:
            host_class_observe(eng, host, resp.klass, clock=clock)
        except Exception:
            pass

    # 6. LOG — redacted (secrets never reach disk)
    if log:
        log_request(eng, {
            "ts": _iso(now),
            "method": method,
            "url": redact_url(url),
            "host": host,
            "status": status,
            "class": resp.klass,           # live / proxy-error / waf-blocked / waf-challenge / auth-gated / ...
            "elapsed_ms": elapsed_ms,
            "req_bytes": len(body_bytes or b""),
            "resp_bytes": len(body or b""),
            "rung": rung,
            "proxied": proxy_in_use,
            "write_gate": w_kind,          # read / probe / approved / disabled / no-context
            "probe": bool(probe),
            "probe_basis": (probe_basis if probe else None),
            "request_headers": redact_headers(hdrs),
            "error": err,
        })

    return resp


# --------------------------------------------------------------------------- selftest (CI, no network)
def selftest() -> int:
    scope = {"in_scope": {"domains": ["*.example.com", "api.example.com"], "cidrs": ["203.0.113.0/24"],
                          "urls": ["https://portal.acme.io/login"]},
             "out_of_scope": {"domains": ["admin.example.com"], "cidrs": ["203.0.113.200/29"]},
             "rules": {"rate_limit_rps": 5}}
    # scope matching
    assert classify("app.example.com", scope) == "in"
    assert classify("admin.example.com", scope) == "out"      # explicit exclude wins over *.example.com
    assert classify("evil.com", scope) == "unknown"
    assert classify("203.0.113.10", scope) == "in"
    assert classify("203.0.113.201", scope) == "out"
    assert classify("portal.acme.io", scope) == "in"          # host from in_scope.urls
    assert scope_verdict("https://admin.example.com/x", scope)[0] is False
    assert scope_verdict("https://app.example.com/x", scope)[0] is True
    # REGRESSION: an explicitly listed exact in-scope host must survive a covering `*.` wildcard
    # exclude (the old "excludes always win" put every listed host out of scope).
    wild = {"in_scope": {"domains": ["www.example.com", "api.example.com"], "cidrs": [], "urls": []},
            "out_of_scope": {"domains": ["*.example.com", "admin.example.com"], "cidrs": []}}
    assert classify("www.example.com", wild) == "in"        # exact include beats *.example.com exclude
    assert classify("api.example.com", wild) == "in"
    assert classify("admin.example.com", wild) == "out"     # exact exclude still wins
    assert classify("tracker.example.com", wild) == "out"   # unlisted sub caught by *.example.com
    # rps resolution + throttle
    assert resolve_rps(scope) == 5.0
    assert resolve_rps({"rules": {}}) == DEFAULT_RPS
    sleep, ts = _throttle_sleep([0.1, 0.3, 0.5, 0.7, 0.9], 5, 1.0)
    assert sleep > 0 and len(ts) >= 1, "a full window must force a positive sleep"
    sleep0, _ = _throttle_sleep([0.9], 5, 1.0)
    assert sleep0 == 0.0, "an under-budget window must not sleep"
    # GLOBAL cap: chaining reservations (as concurrent processes would, each reserving under the lock
    # then persisting its slot BEFORE sleeping) keeps the SUM <= rps — at most `rps` sends per window.
    rps, win, state, sends = 2, RATE_WINDOW_SEC, [], []
    for now in (0.0, 0.0, 0.0, 0.0, 0.0, 0.0):          # 6 "processes" all arriving at once, rps=2
        sl, state = _throttle_sleep(list(state), rps, now, win)
        sends.append(now + sl)                          # the reserved send time
    sends.sort()
    assert all(sends[i + rps] - sends[i] >= win - 1e-9 for i in range(len(sends) - rps)), \
        "any rps+1 consecutive reserved sends must span >= one window (global cap holds)"
    assert sends[0] == sends[1] == 0.0 and sends[-1] >= 2 * win - 1e-9, \
        "an initial burst of rps is allowed, then the batch is spaced by the window"
    # redaction
    rh = redact_headers({"Authorization": "Bearer abc", "Accept": "application/json"})
    assert rh["Authorization"] == REDACTED and rh["Accept"] == "application/json"
    assert "SECR3T" not in redact_url("https://app.example.com/cb?token=SECR3T&page=2")
    assert "page=2" in redact_url("https://app.example.com/cb?token=SECR3T&page=2")
    # write-gate (pure verdict logic — no network)
    url = "https://app.example.com/api/comments"
    assert write_gate_verdict("GET", url, [])[0] is True, "a read is never gated"
    assert write_gate_verdict("HEAD", url, [])[0] is True
    assert write_gate_verdict("POST", url, [])[0] is False, "a mutating request with no grant is refused"
    # D5(a) write-safety: a covering production-write grant with NO revert route and NO irreversible_ack is
    # REFUSED (probe for a delete route first / prefer a readback / confirm the irreversibility).
    bare = {"scope_granted": "POST a benign marker to app.example.com/api/comments",
            "write_class": "production-write"}
    ok0, reason0, _ = write_gate_verdict("POST", url, [bare])
    assert ok0 is False and "write-safety" in reason0, "a non-reversible write with no revert route/ack is refused"
    assert _grant_write_safety_ok(bare)[0] is False
    # a covering production-write grant WITH a recorded revert route (the preferred discipline) allows it
    cover = dict(bare, cleanup_method="operator deletes the test comment via the admin UI")
    assert write_gate_verdict("POST", url, [cover])[0] is True, "a recorded revert route allows the write"
    # OR with an explicit irreversible acknowledgement (operator confirmed the residue is accepted)
    acked = dict(bare, irreversible_ack=True)
    assert write_gate_verdict("POST", url, [acked])[0] is True, "an explicit irreversible_ack allows the write"
    # a grant that names a DIFFERENT endpoint must NOT be stretched to this one (incident #1)
    other = dict(bare, scope_granted="POST to app.example.com/api/profile")
    assert write_gate_verdict("POST", url, [other])[0] is False, "a grant can't be stretched to an uncovered endpoint"
    # a grant for the collection endpoint DOES cover a sub-resource under it (dynamic id)
    assert write_gate_verdict("POST", "https://app.example.com/api/comments/42", [cover])[0] is True, \
        "a parent-endpoint grant covers its sub-resource"
    assert write_gate_verdict("POST", "https://app.example.com/api/profiles/42", [cover])[0] is False, \
        "but not a different endpoint tree"
    # a reversible-self-write grant WITHOUT a delete_path is invalid → refused
    norev = {"scope_granted": "POST to app.example.com/api/comments", "write_class": "reversible-self-write"}
    assert write_gate_verdict("POST", url, [norev])[0] is False, "reversible-self-write with no delete_path is refused"
    rev = dict(norev, delete_path="DELETE /api/comments/{id}")
    assert write_gate_verdict("POST", url, [rev])[0] is True, "reversible-self-write WITH delete_path is allowed"
    # a declared probe + valid basis bypasses the approval requirement (and is logged)
    ok, basis, kind = write_gate_verdict("POST", url, [], probe=True, probe_basis="validation-failing-body")
    assert ok is True and kind == "probe" and "validation-failing-body" in basis
    assert write_gate_verdict("POST", url, [], probe=True, probe_basis="bogus")[0] is False, "an invalid probe_basis is refused"
    assert write_gate_verdict("POST", url, [], context_present=False)[0] is True, "no-context reads/writes are not gated"
    import os as _os
    _prev = _os.environ.get(WRITE_GATE_ENV)
    _os.environ[WRITE_GATE_ENV] = "0"
    try:
        assert write_gate_verdict("POST", url, [])[0] is True, "RS_WRITE_GATE=0 disables the gate"
    finally:
        if _prev is None:
            _os.environ.pop(WRITE_GATE_ENV, None)
        else:
            _os.environ[WRITE_GATE_ENV] = _prev
    # captured-exchange evidence is typed request_response (NEVER tool_output), and secrets are redacted in
    # the rendered exchange text (so a bespoke probe's captured response seals as an INDEPENDENT artifact).
    assert HTTP_EVIDENCE_TYPE == "request_response"
    resp = Response(200, {"Set-Cookie": "sess=C00KIESECRET"}, b"hello world",
                    "https://app.example.com/me?token=T0PSECRET&p=1", 12.0,
                    method="GET", request_headers={"Authorization": "Bearer AAABBBCCC"}, request_body=None)
    txt = resp.http_text()
    for secret in ("T0PSECRET", "C00KIESECRET", "AAABBBCCC"):
        assert secret not in txt, f"{secret} must be redacted in the captured exchange"
    assert REDACTED in txt and "p=1" in txt and "GET /me" in txt and "<<< RESPONSE >>>" in txt
    import tempfile as _tf
    with _tf.TemporaryDirectory() as _td:
        ev = resp.capture_evidence(engagement=_td, finding_id="RS-2026-001")
        assert ev["type"] == "request_response" and ev["ref"].startswith("evidence/") \
            and len(ev["sha256"]) == 64, ev
        saved = (Path(_td) / ev["ref"]).read_text(encoding="utf-8")
        assert "T0PSECRET" not in saved and REDACTED in saved, "secrets must not reach disk"
        # the sanctioned capture is routed through evidence_capture.py, so it auto-stamps a RESOLVABLE
        # success RECEIPT (receipt_id + outcome:success) — the finding then satisfies the provenance gate.
        assert ev.get("receipt_id", "").startswith("rcpt-"), f"capture must carry a receipt_id: {ev}"
        audit = (Path(_td) / "runtime" / "audit.jsonl").read_text(encoding="utf-8").strip().splitlines()
        rcpt = json.loads(audit[-1])
        assert rcpt["action"] == "receipt" and rcpt["receipt_id"] == ev["receipt_id"] \
            and rcpt["outcome"] == "success", rcpt
        assert "GET app.example.com/me" in rcpt["request_fingerprint"], rcpt
        # a transport-errored exchange (no response) stamps a FAIL receipt — nothing was proven on the wire.
        errresp = Response(None, {}, b"", "https://app.example.com/x", 0.0, error="timed out",
                           method="GET", request_headers={}, request_body=None)
        everr = errresp.capture_evidence(engagement=_td, finding_id="RS-2026-002")
        audit2 = (Path(_td) / "runtime" / "audit.jsonl").read_text(encoding="utf-8").strip().splitlines()
        assert json.loads(audit2[-1])["outcome"] == "fail", "a transport error is not a success wire send"
    # WAF-egress circuit breaker (D3) — pure baseline/flip/trip logic, no network.
    st = {"baseline": {}, "flips": [], "tripped": False}
    # a 200 baselines a benign known-good path; a 403 on a NON-baselined path is NOT a flip.
    st, newly = record_observation(st, "a.example.com", "/robots.txt", 200, 100.0, threshold=2)
    assert not newly and st["baseline"].get("a.example.com|/robots.txt", {}).get("status") == 200
    st, newly = record_observation(st, "b.example.com", "/x", 403, 100.0, threshold=2)  # no baseline → no flip
    assert not newly and not st["flips"], st
    # host a's recon-200 path flips to 403 → one flip, below the 2-host threshold → NOT tripped yet.
    st, newly = record_observation(st, "a.example.com", "/robots.txt", 403, 101.0, threshold=2)
    assert not newly and not st["tripped"] and len(st["flips"]) == 1, st
    # a SECOND host's recon-200 path flips (baseline it, then flip) → 2 distinct hosts → TRIP.
    st, _ = record_observation(st, "b.example.com", "/", 200, 101.0, threshold=2)
    st, newly = record_observation(st, "b.example.com", "/", 429, 102.0, threshold=2)
    assert newly and st["tripped"] and "egress likely banned" in st["reason"], st
    # breaker_active honours the cool-off: active right after the trip, auto-clears once the cool-off elapses.
    assert breaker_active(st, 102.0, cooloff=900.0)[0] is True
    assert breaker_active(st, 102.0 + 901.0, cooloff=900.0)[0] is False
    assert breaker_active({"tripped": False}, 0.0)[0] is False
    # a single host flipping twice is still ONE distinct host → threshold 2 is NOT a false trip.
    st2 = {"baseline": {}, "flips": [], "tripped": False}
    st2, _ = record_observation(st2, "only.example.com", "/p", 200, 0.0, threshold=2)
    st2, n1 = record_observation(st2, "only.example.com", "/p", 403, 1.0, threshold=2)
    st2, n2 = record_observation(st2, "only.example.com", "/p", 403, 2.0, threshold=2)
    assert not n1 and not n2 and not st2["tripped"], "one host must not trip a 2-host threshold"
    # flips age out of the window so a slow drip never accumulates a false trip.
    st3 = {"baseline": {}, "flips": [], "tripped": False}
    st3, _ = record_observation(st3, "h1", "/a", 200, 0.0, window=300.0, threshold=2)
    st3, _ = record_observation(st3, "h1", "/a", 403, 1.0, window=300.0, threshold=2)
    st3, _ = record_observation(st3, "h2", "/b", 200, 400.0, window=300.0, threshold=2)
    st3, newly = record_observation(st3, "h2", "/b", 403, 401.0, window=300.0, threshold=2)
    assert not newly and not st3["tripped"], "a flip older than the window must not count toward the threshold"
    # env kill-switch
    import os as _os2
    _prev2 = _os2.environ.get(EGRESS_BREAKER_ENV)
    _os2.environ[EGRESS_BREAKER_ENV] = "0"
    try:
        assert egress_breaker_enabled() is False
    finally:
        if _prev2 is None:
            _os2.environ.pop(EGRESS_BREAKER_ENV, None)
        else:
            _os2.environ[EGRESS_BREAKER_ENV] = _prev2
    assert egress_breaker_enabled() is True
    # egress_check raises EgressBannedError when the shared state is tripped+active, clears after cool-off.
    with _tf.TemporaryDirectory() as _td2:
        _eng2 = Path(_td2)
        (_eng2 / "runtime").mkdir()
        egress_check(_eng2)  # no state → no raise
        _save_egress_state(_eng2, {"tripped": True, "tripped_at": 1000.0,
                                   "reason": "egress likely banned — test"})
        raised = False
        try:
            egress_check(_eng2, clock=lambda: 1001.0)
        except EgressBannedError:
            raised = True
        assert raised, "a tripped+active breaker must HALT the next send"
        # after the cool-off, the halt auto-clears
        egress_check(_eng2, clock=lambda: 1000.0 + DEFAULT_EGRESS_COOLOFF + 1.0)
        reset_egress_breaker(_eng2)
        assert _load_egress_state(_eng2).get("tripped") is False

    # response classification (proxy.md §8) — pure, body/header/status aware
    def _R(status=200, headers=None, body=b"", error=None):
        return Response(status, headers or {}, body, "https://app.example.com/x", 1.0, error=error)
    assert classify_response(_R(error="timed out", status=None))[0] == CLASS_TRANSPORT_ERROR
    # a proxy-error page (HTTP 200!) is only proxy-error behind a proxy — else it is the target's content
    burp = _R(200, {"Content-Type": "text/html"}, b"<html><title>Burp Suite</title>Cannot connect</html>")
    assert classify_response(burp, proxy_in_use=True)[0] == CLASS_PROXY_ERROR, "a proxy landing page is NOT live"
    assert classify_response(burp, proxy_in_use=False)[0] == CLASS_LIVE, "direct, that body is target content"
    # a WAF challenge is frequently 200 and must not read as live
    chal = _R(200, {"cf-ray": "abc"}, b"<html>Just a moment... checking your browser</html>")
    assert classify_response(chal)[0] == CLASS_WAF_CHALLENGE
    # a WAF hard block: deny status + a vendor/body signature; a 429 is a block regardless of body
    assert classify_response(_R(403, {"server": "cloudflare"}, b"Access denied"))[0] == CLASS_WAF_BLOCKED
    assert classify_response(_R(429, {}, b"slow down"))[0] == CLASS_WAF_BLOCKED
    # a bare 403 with no WAF fingerprint is a plain access-control deny, NOT a WAF block (low false-positive)
    assert classify_response(_R(403, {}, b"Forbidden"))[0] == CLASS_FORBIDDEN
    assert classify_response(_R(401, {}, b""))[0] == CLASS_AUTH_GATED
    assert classify_response(_R(302, {"Location": "/login"}, b""))[0] == CLASS_REDIRECT
    assert classify_response(_R(503, {}, b"maintenance"))[0] == CLASS_SERVER_ERROR  # 503, no WAF sig
    assert classify_response(_R(200, {}, b"<html>welcome</html>"))[0] == CLASS_LIVE
    # a normal 200 whose body merely mentions block-page words stays live (the WAF label needs a deny status)
    assert classify_response(_R(200, {}, b"this article explains access denied errors"))[0] == CLASS_LIVE

    # per-host WAF cooldown (pure fold + verdict): >= threshold hits in-window ⇒ active; auto-clears after cool-off
    hs = {}
    hs = record_host_class(hs, "waf.example.com", CLASS_WAF_BLOCKED, 0.0, window=300.0)
    assert host_cooldown_active(hs, "waf.example.com", 1.0, window=300.0, threshold=2, cooloff=900.0)[0] is False
    hs = record_host_class(hs, "waf.example.com", CLASS_WAF_BLOCKED, 2.0, window=300.0)
    assert host_cooldown_active(hs, "waf.example.com", 3.0, window=300.0, threshold=2, cooloff=900.0)[0] is True
    # the cool-off auto-clears the host cooldown (a resumed, post-backoff run is not wedged)
    assert host_cooldown_active(hs, "waf.example.com", 2.0 + 901.0, window=300.0, threshold=2, cooloff=900.0)[0] is False
    # an unrelated host is unaffected; host_cooldown_guard raises only when active
    assert host_cooldown_active(hs, "other.example.com", 3.0, threshold=2)[0] is False
    with _tf.TemporaryDirectory() as _td3:
        _eng3 = Path(_td3)
        (_eng3 / "runtime").mkdir()
        host_cooldown_guard(_eng3, "waf.example.com", clock=lambda: 10.0)   # no state → no raise
        host_class_observe(_eng3, "waf.example.com", CLASS_WAF_BLOCKED, clock=lambda: 10.0)
        host_class_observe(_eng3, "waf.example.com", CLASS_WAF_BLOCKED, clock=lambda: 11.0)
        raised3 = False
        try:
            host_cooldown_guard(_eng3, "waf.example.com", clock=lambda: 12.0)
        except WafCooldownError:
            raised3 = True
        assert raised3, "two WAF hits on a host within the window must cool it down"
        reset_egress_breaker(_eng3)
        host_cooldown_guard(_eng3, "waf.example.com", clock=lambda: 13.0)   # reset cleared it → no raise

    print("rs_http.py selftest: OK (scope matching, global rps slot-reservation, redaction, write-gate, "
          "request_response evidence capture + execution receipt, WAF-egress circuit breaker, "
          "response classification + per-host WAF cooldown)")
    return 0


# --------------------------------------------------------------------------- CLI
def _parse_headers(items) -> dict:
    out = {}
    for it in items or []:
        if ":" not in it:
            raise SystemExit(f"[!] bad header (want 'Name: value'): {it!r}")
        k, _, v = it.partition(":")
        out[k.strip()] = v.strip()
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="rs_http.py",
        description="Engagement-aware HTTP primitive: scope-checked, rate-throttled, proxied, "
                    "cookie-persisting, with a redacted JSONL log. Use this instead of re-rolling "
                    "urllib+proxy+login boilerplate in a bespoke probe.",
        epilog="examples:\n"
               "  rs_http.py --engagement engagements/acme-2026-10 GET https://app.acme.com/me \\\n"
               "      -H 'Authorization: Bearer T' --cookies acme.jar\n"
               "  RS_PROXY=http://127.0.0.1:8080 rs_http.py --engagement <dir> POST \\\n"
               "      https://api.acme.com/login --data 'u=a&p=b' --cookies acme.jar\n"
               "  rs_http.py --selftest",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--engagement", help="engagement dir (reads scope.yaml / runtime/scope.json)")
    ap.add_argument("method", nargs="?", help="HTTP method (GET/POST/PUT/PATCH/DELETE/HEAD/OPTIONS)")
    ap.add_argument("url", nargs="?", help="absolute target URL (must be in the engagement scope)")
    ap.add_argument("-H", "--header", action="append", default=[], metavar="'Name: value'",
                    help="request header (repeatable)")
    ap.add_argument("-d", "--data", help="request body (string); implies a body-bearing method")
    ap.add_argument("--data-file", help="read the request body from this file")
    ap.add_argument("--cookies", help="persistent cookie-jar file (Mozilla format) — load + save")
    ap.add_argument("--proxy", help="proxy URL (else RS_PROXY / HTTPS_PROXY / HTTP_PROXY)")
    ap.add_argument("-k", "--insecure", action="store_true",
                    help="tolerate an untrusted TLS cert (default ON; the proxy CA) — kept for clarity")
    ap.add_argument("--verify", action="store_true", help="REQUIRE a valid TLS cert (turn tolerance off)")
    ap.add_argument("--timeout", type=float, default=30.0, help="per-request timeout seconds (default 30)")
    ap.add_argument("--rung", default="direct", help="anti-automation ladder rung this request used "
                    "(recorded in the log; default 'direct')")
    ap.add_argument("--max-rps", type=float, help="clamp the throttle below the scope's rate_limit_rps")
    ap.add_argument("--probe", action="store_true",
                    help="declare this mutating request a PROBE that cannot persist state (write-vs-probe.md) "
                         "— bypasses the approval requirement but is logged; requires --probe-basis")
    ap.add_argument("--probe-basis", choices=sorted(PROBE_BASES),
                    help="why the probe cannot persist state (required with --probe)")
    ap.add_argument("-i", "--include", action="store_true", help="print response headers before the body")
    ap.add_argument("--reset-egress-breaker", action="store_true",
                    help="clear a tripped WAF-egress circuit breaker (after rotating / waiting out the ban) "
                         "and exit")
    ap.add_argument("--egress-status", action="store_true",
                    help="print the WAF-egress circuit breaker state (tripped? / flips) and exit")
    ap.add_argument("--selftest", action="store_true", help="run the no-network self-test (CI)")
    args = ap.parse_args(argv)

    if args.selftest:
        return selftest()
    if args.reset_egress_breaker or args.egress_status:
        if not args.engagement:
            ap.error("--reset-egress-breaker / --egress-status need --engagement")
        eng = Path(args.engagement)
        if not eng.is_dir():
            ap.error(f"engagement dir not found: {eng}")
        if args.reset_egress_breaker:
            reset_egress_breaker(eng)
            print(f"egress circuit breaker reset -> {eng / 'runtime' / EGRESS_STATE_NAME}", file=sys.stderr)
            return 0
        st = _load_egress_state(eng)
        _now = time.time()
        _thr, _win, _cool = _egress_cfg()
        active, reason = breaker_active(st, _now, cooloff=_cool)
        host_cooldowns = []
        for h in sorted((st.get("host_class") or {})):
            hactive, hreason = host_cooldown_active(st, h, _now, window=_win,
                                                    threshold=_host_waf_threshold(), cooloff=_cool)
            rec = (st.get("host_class") or {}).get(h) or {}
            host_cooldowns.append({"host": h, "active": hactive, "last_class": rec.get("last_class"),
                                   "hits": len(rec.get("hits") or []), "reason": hreason})
        print(json.dumps({"tripped": bool(st.get("tripped")), "active": active, "reason": reason,
                          "flips": st.get("flips", []), "baselined_paths": len(st.get("baseline") or {}),
                          "host_cooldowns": host_cooldowns},
                         indent=2))
        return 0
    if not args.engagement or not args.method or not args.url:
        ap.error("need --engagement METHOD URL (or --selftest)")
    eng = Path(args.engagement)
    if not eng.is_dir():
        ap.error(f"engagement dir not found: {eng}")

    data = args.data
    if args.data_file:
        data = Path(args.data_file).read_bytes()

    if args.probe and not args.probe_basis:
        ap.error("--probe requires --probe-basis (safe-method / validation-failing-body / reversed-via-delete_path)")

    try:
        r = request(args.method, args.url, engagement=eng,
                    headers=_parse_headers(args.header), data=data, cookies=args.cookies,
                    proxy=args.proxy, insecure=(not args.verify), timeout=args.timeout,
                    rung=args.rung, max_rps=args.max_rps,
                    probe=args.probe, probe_basis=args.probe_basis)
    except ScopeError as e:
        print(f"[!] {e}", file=sys.stderr)
        return 2
    except EgressBannedError as e:
        # Fail-safe HALT: the shared egress IP is likely banned estate-wide. Framed as engagement policy
        # (NOT a per-request failure) so the agent STOPS + rotates/waits (the documented recovery) rather
        # than retrying blind. `--reset-egress-breaker` clears it after the operator rotates/backs off.
        print(f"[!] {e}", file=sys.stderr)
        print("[i] WAF-egress circuit breaker (DETECTION only): rotate egress / wait out the ban, then "
              "`rs_http.py --engagement <dir> --reset-egress-breaker`. Do NOT disguise/rotate the client "
              "here (that is the separate RoE-gated waf-bypass skill).", file=sys.stderr)
        return 3
    except WafCooldownError as e:
        # Per-host fail-safe: this host just answered waf-blocked/challenge/proxy-error repeatedly. Framed as
        # engagement policy so the agent moves on / backs off rather than hammering it; auto-clears after the
        # cool-off, or `--reset-egress-breaker` clears it.
        print(f"[!] {e}", file=sys.stderr)
        print("[i] per-host WAF cooldown (DETECTION only): move to another host or wait out the cool-off; "
              "`--reset-egress-breaker` clears it. Do NOT disguise the client (that is the separate RoE-gated "
              "waf-bypass skill).", file=sys.stderr)
        return 3
    except WriteGateError as e:
        # Same altitude as a scope refusal: framed as engagement/RoE policy so the agent re-plans
        # (record a covering grant, or declare a probe) instead of trying to bypass it.
        print(f"[!] {e}", file=sys.stderr)
        print("[i] write-discipline (NOT a target defense): record a covering approval grant in "
              "runtime/approvals.json (roe-gate.md §2), or re-run with --probe --probe-basis if it "
              "genuinely cannot persist state.", file=sys.stderr)
        return 2

    summary = (f"{r.status if r.status is not None else 'ERR'} {args.method} {args.url}  "
               f"{r.elapsed_ms}ms  {len(r.body)}B  [rung={args.rung}]"
               f"{(' [class=' + r.klass + ']') if r.klass else ''}")
    print(summary, file=sys.stderr)
    if r.error:
        print(f"[!] transport error: {r.error}", file=sys.stderr)
    # A proxy-error reply is the proxy answering for an upstream it could not reach — the host is NOT live
    # (proxy.md §8). Surface it loudly and FAIL-CLOSED (non-zero) so a caller never records it as 200+content.
    if r.klass == CLASS_PROXY_ERROR:
        print(f"[!] NOT LIVE: {r.klass_reason}. Cross-check this host DIRECT (no proxy); if direct also "
              f"fails the host is internal/blocked — record it as such, do not treat the 200 as content.",
              file=sys.stderr)
    elif r.klass in (CLASS_WAF_BLOCKED, CLASS_WAF_CHALLENGE):
        print(f"[i] {r.klass}: {r.klass_reason}", file=sys.stderr)
    if args.include:
        for k, v in r.headers.items():
            print(f"{k}: {v}", file=sys.stderr)
    sys.stdout.buffer.write(r.body if isinstance(r.body, (bytes, bytearray)) else str(r.body).encode())
    if r.klass == CLASS_PROXY_ERROR:
        return 4
    return 0 if (r.status is not None and not r.error) else 1


if __name__ == "__main__":
    raise SystemExit(main())
