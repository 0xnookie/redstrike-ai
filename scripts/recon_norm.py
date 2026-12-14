#!/usr/bin/env python3
"""
recon_norm.py -- the ONE canonical recon-normalization module (host / URL-path / param keys).

WHY THIS EXISTS (the drift that WAS the bug):
  Four gate-spine modules each rolled their OWN host-normalizer, and they DIVERGED — so the SAME host
  keyed three different ways depending on which module touched it, and a host produced by one gate
  silently failed to match the same host read by another:
    - surface.py::_host_only          kept the port ALWAYS (``h`` != ``h:80``).
    - surface_diff.py::_norm_host      stripped the DEFAULT port, kept non-default, kept scheme+path.
    - recall_audit.py::_recon_host_norm stripped ALL ports (``h:8443`` collapsed to ``h``).
    - diagnostics.py::_live_hosts       counted raw entries, no normalization at all.
  That inconsistency is a recall leak: a de-scope / reconciliation / completeness comparison across
  modules could drop or double-count a host purely because of whose normalizer ran. This module is the
  single source of truth those four now route through, so the rule is defined ONCE and cannot rot.

CANONICAL RULES (pure, deterministic, stdlib-only, ``python -I`` safe — no import side effects):

  host_key(v)  -- SERVICE-level host identity. Lower-cased; accepts a bare host, ``host:port``,
                  ``host/path`` or a full URL (scheme + userinfo + path/query/fragment are stripped);
                  strips the DEFAULT port — ``:80`` when the scheme is http OR unknown (an unschemed
                  string is treated as plain), ``:443`` when the scheme is https — but KEEPS a
                  non-default port, so ``h``, ``h:80`` and ``http://user@h/x?q`` all key to ``h`` while
                  ``h:8443`` stays a distinct service. A trailing dot (FQDN root) is stripped. Returns
                  "" when there is no host (a bare ``/path``). This is the "strip default, keep
                  non-default" rule — the most correct of the four divergent ones.

  host_name(v) -- NAME-level host key: host_key with EVERY port removed. Enumerated subdomain NAMES
                  carry no port, so reconciling a name against a live host / a recon-depth declaration
                  must be port-INSENSITIVE (host_key keeps a non-default port — two services; host_name
                  collapses them to the one name). Used by the recall-audit recon-depth + subdomain
                  reconciliation, which key by name.

  node_key(v)  -- URL/ENDPOINT identity for the recon-surface DIFF: keeps scheme + path (an endpoint
                  with a path is a distinct node from its root) but shares host_key's strip-default-port
                  intent + a trailing-slash normalization, so ``https://h/x`` and ``https://h:443/x/``
                  are the one node. NOT a host key — it deliberately preserves the path.

  url_path(v)  -- the canonical PATH of a URL/endpoint/bare path: scheme+host+query stripped, duplicate
                  slashes collapsed, trailing-slash kept as-is (matching surface._path_and_params).
                  ``/_next/image?url=x`` and ``https://h/_next/image`` both yield ``/_next/image``.

  param_key(v) -- the canonical query/body PARAM NAME: trimmed, case PRESERVED (param names are
                  case-sensitive), matching surface._attr_param's handling.

`python -I scripts/recon_norm.py --selftest`.
"""
from __future__ import annotations

import re
from urllib.parse import urlsplit

__all__ = ["host_key", "host_name", "node_key", "url_path", "param_key"]

# Default port per scheme. A scheme we do not know (including the empty scheme of an unschemed string)
# is treated as PLAIN http, so its default port is 80 — thus ``h:443`` with no scheme KEEPS :443.
_DEFAULT_PORT = {"http": "80", "https": "443", "ws": "80", "wss": "443"}
_SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.\-]*://", re.IGNORECASE)
_MULTISLASH_RE = re.compile(r"/{2,}")


def _netloc_scheme(v):
    """(scheme, netloc) for a bare host / ``host:port`` / ``host/path`` / full URL / protocol-relative
    ``//host`` string; ("", "") when the string has no host (a bare ``/path``). Pure."""
    s = str(v or "").strip()
    if not s:
        return "", ""
    if _SCHEME_RE.match(s) or s.startswith("//"):
        parts = urlsplit(s)
    elif s.startswith("/"):
        return "", ""  # a bare path carries no host
    else:
        parts = urlsplit("//" + s)  # bare host[:port][/path] — give urlsplit a netloc to find
    return (parts.scheme or "").lower(), (parts.netloc or "")


def _split_host_port(netloc):
    """(host, port) from a netloc with userinfo already removable. Handles an IPv6 literal (``[::1]`` /
    ``[::1]:8443``). port is "" when none. Host lower-cased, trailing dot stripped. Pure."""
    netloc = netloc.rsplit("@", 1)[-1]  # drop userinfo
    host, port = netloc, ""
    if netloc.startswith("["):  # IPv6 literal: [addr] or [addr]:port
        end = netloc.find("]")
        if end != -1:
            host = netloc[: end + 1]
            rest = netloc[end + 1 :]
            if rest.startswith(":"):
                port = rest[1:]
    elif ":" in netloc:
        host, port = netloc.rsplit(":", 1)
        if not port.isdigit():  # not actually a port -> treat the whole thing as host
            host, port = netloc, ""
    host = host.lower().rstrip(".")
    return host, port


def host_key(v) -> str:
    """Canonical SERVICE-level host key: lower-cased host, scheme/userinfo/path/query/fragment stripped,
    the DEFAULT port removed (:80 for http/unknown-scheme, :443 for https) but a NON-DEFAULT port KEPT,
    trailing dot stripped. "" when there is no host. See the module docstring for the full rule."""
    scheme, netloc = _netloc_scheme(v)
    if not netloc:
        return ""
    host, port = _split_host_port(netloc)
    if not host:
        return ""
    if port and port == _DEFAULT_PORT.get(scheme, "80"):
        port = ""  # a default port carries no identity
    return f"{host}:{port}" if port else host


def host_name(v) -> str:
    """Port-INSENSITIVE host NAME key: host_key with EVERY port removed. Reconciles an enumerated
    subdomain name (no port) against a live host / recon-depth declaration regardless of a port in the
    string. "" when there is no host."""
    hk = host_key(v)
    if not hk:
        return ""
    if hk.startswith("["):  # IPv6 literal [addr] or [addr]:port
        return re.sub(r"\]:\d+$", "]", hk)
    return re.sub(r":\d+$", "", hk)


def node_key(v) -> str:
    """URL/ENDPOINT node key for the recon-surface diff: keeps scheme + path (a pathed endpoint is a
    distinct node from its root), strips a trailing slash + the default port so ``https://h/x`` and
    ``https://h:443/x/`` are the one node. NOT host_key — it preserves the path on purpose."""
    s = str(v or "").strip().lower()
    if not s:
        return ""
    s = s.rstrip("/")
    s = s.replace(":80/", "/").replace(":443/", "/")
    if s.endswith(":80"):
        s = s[:-3]
    elif s.endswith(":443"):
        s = s[:-4]
    return s


def url_path(v) -> str:
    """Canonical PATH of a URL / endpoint / bare path: scheme+host+query stripped, duplicate slashes
    collapsed, trailing slash preserved. "" when empty. ``/_next/image?url=x`` and
    ``https://h/_next/image`` both yield ``/_next/image``."""
    s = str(v or "").strip()
    if not s:
        return ""
    parts = urlsplit(s)
    path = parts.path if (parts.scheme or parts.netloc) else (s.split("?", 1)[0] or s)
    return _MULTISLASH_RE.sub("/", path)


def param_key(v) -> str:
    """Canonical query/body PARAM NAME: trimmed, case PRESERVED (param names are case-sensitive)."""
    return str(v or "").strip()


def selftest() -> None:
    # --- host_key: strip default, KEEP non-default; scheme/userinfo/path/query gone; bare path -> "" ---
    assert host_key("h") == "h"
    assert host_key("H") == "h"
    assert host_key("h:80") == "h"                       # :80 default for unknown scheme
    assert host_key("h:443") == "h:443"                  # :443 is NOT default for an unschemed string
    assert host_key("http://h:80/x?q=1") == "h"
    assert host_key("https://h:443/x") == "h"            # :443 default under https
    assert host_key("http://h:443/x") == "h:443"         # :443 non-default under http
    assert host_key("h:8443") == "h:8443"                # non-default port is a distinct service
    assert host_key("https://user:pw@h/x") == "h"        # userinfo stripped
    assert host_key("//h/x") == "h"                       # protocol-relative
    assert host_key("h.") == "h"                          # trailing FQDN dot
    assert host_key("/just/a/path") == ""                 # bare path has no host
    assert host_key("") == "" and host_key(None) == ""
    assert host_key("[::1]:8080") == "[::1]:8080" and host_key("http://[::1]:80/") == "[::1]"

    # --- host_name: EVERY port removed (name-level reconciliation) ---
    assert host_name("h:8443") == "h"
    assert host_name("b.acme.com:443") == "b.acme.com"
    assert host_name("https://app.example.com:443/app") == "app.example.com"
    assert host_name("app.acme.com") == "app.acme.com"
    assert host_name("[::1]:8080") == "[::1]"
    assert host_name("/path") == "" and host_name("") == ""

    # --- node_key: keeps scheme+path, strips trailing slash + default port ---
    assert node_key("https://app.acme.com/") == "https://app.acme.com"
    assert node_key("https://app.acme.com") == "https://app.acme.com"
    assert node_key("https://app.acme.com:443/x") == "https://app.acme.com/x"
    assert node_key("http://h:80") == "http://h"
    assert node_key("h") == "h" and node_key("") == ""

    # --- url_path: path only, // collapsed, trailing slash kept ---
    assert url_path("/_next/image?url=x&w=64") == "/_next/image"
    assert url_path("https://h/a?x=1") == "/a"
    assert url_path("/_next/image") == "/_next/image"
    assert url_path("/a//b/") == "/a/b/"                  # collapse interior //, keep trailing /
    assert url_path("") == ""

    # --- param_key: trim, case preserved ---
    assert param_key("  Id ") == "Id" and param_key("q") == "q" and param_key("") == ""

    print("recon_norm selftest: OK")


if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser(description="canonical recon normalizer")
    ap.add_argument("--selftest", action="store_true", help="run the built-in self-test")
    args = ap.parse_args()
    if args.selftest:
        selftest()
    else:
        ap.print_help()
