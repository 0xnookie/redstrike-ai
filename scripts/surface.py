#!/usr/bin/env python3
"""
surface.py -- the surface-coverage ledger (recall fix #5, the capstone).

Category coverage (coverage.py) proves which vuln CLASSES ran. It cannot see how much of the real
attack SURFACE each class was tested against: recon can discover 20 injectable params and the SQLi
executor test 2, and the category ledger still reads "sqli: attempted, 0 findings" — a clean-looking
result hiding 18 untested params. That surface gap is the single biggest recall leak, and it is
invisible to every category-level gate.

This ledger makes "tested vs merely discovered" a first-class, visible, GATED state per surface element
(endpoint / param / identity / form / api-operation / sink / header / upload / auth-flow). A surface
discovered but never tested (and not skipped with a reason) is a recall gap:

The SAME mechanism serves the white-box / source-code audit: when source access is granted, the
`code-audit` executor can finish having only looked at the leads `source-audit` happened to route, silently
missing entry points / sinks / files no lead covered. So the ledger also models a SOURCE surface —
`entry-point` (routes/handlers/CLI/jobs/queue-consumers/webhooks from app_model.json), `source-lead`
(each source_context.json candidate / structural fact / chain candidate), and `high-risk-file` (a file
hosting any of that surface) — all routed to the `code-audit` consumer. `load_source_surfaces(eng)` reads
those two artifacts; `validate(..., routed_to="code-audit")` scopes the gate to one consumer's slice so a
white-box executor can prove IT closed the whole source surface without being blocked by a sibling's
still-pending black-box recon surface in the same shared ledger.
  - the recall-audit altitude reports it as an `untested-surface` miss (concrete, not inferred);
  - once a report exists, verify_completion.py HARD-FAILS on it (like a pending category).

This upgrades the escalation ladder (#3) and the recall audit (#4) from inference over category signals
to FACT over enumerated surface: "this exact param was discovered and never fed to an executor."

Pure logic for the decision paths (route / validate / plan_from_items) so they unit-test with no
network; a best-effort `load_recon_surfaces(eng)` reads the usual feeder artifacts. Stdlib only.
`python scripts/surface.py --selftest`.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit, parse_qsl

# atomic_write: one shared helper for ledger writes. scripts/ is on sys.path for a direct run and for
# the validate.py / verify_completion spec-loads; fall back to a path-load when it is not (e.g. the
# _contract tests load this module by path directly).
try:
    from atomicio import atomic_write
except ImportError:  # pragma: no cover - only hit under path-based loading without scripts/ on sys.path
    import importlib.util as _ilu
    _aspec = _ilu.spec_from_file_location("atomicio", str(Path(__file__).resolve().parent / "atomicio.py"))
    _amod = _ilu.module_from_spec(_aspec)
    _aspec.loader.exec_module(_amod)
    atomic_write = _amod.atomic_write

# recon_norm: the ONE canonical recon normalizer. Host / URL-path / param keys route through it so the
# four gate-spine normalizers can no longer DIVERGE (see scripts/recon_norm.py). Same path-fallback as
# atomicio for the validate.py / _contract path-loads that do not put scripts/ on sys.path.
try:
    import recon_norm
except ImportError:  # pragma: no cover - path-based loading without scripts/ on sys.path
    import importlib.util as _ilu
    _rnspec = _ilu.spec_from_file_location("recon_norm", str(Path(__file__).resolve().parent / "recon_norm.py"))
    recon_norm = _ilu.module_from_spec(_rnspec)
    _rnspec.loader.exec_module(recon_norm)


# --- concurrent-writer safety -------------------------------------------------------------------- #
# The hunt fans out as CONCURRENT subagents that mark / re-plan this ledger simultaneously. `atomic_write`
# stops a reader seeing a torn file, but two writers that each read-then-write still clobber each other
# (last-write-wins). A per-file advisory lock serializes the read-modify-write so every concurrent
# mark / merge survives. (Mirror of coverage.py's lock; duplicated to keep these CLI scripts standalone.)
class _FileLock:
    """Best-effort cross-process advisory lock via an exclusive lock file (stdlib only; no fcntl/msvcrt,
    so Windows + Linux/WSL behave identically). Spins up to ``timeout``; a lock older than ``stale`` is
    treated as abandoned and broken. If it still can't acquire by the deadline it proceeds anyway
    (degraded last-write-wins) rather than deadlock the hunt — ``atomic_write`` keeps the file un-torn."""

    def __init__(self, target, *, timeout: float = 30.0, poll: float = 0.05, stale: float = 120.0):
        self._path = str(target) + ".lock"
        self._timeout, self._poll, self._stale = timeout, poll, stale
        self._held = False

    def __enter__(self):
        deadline = time.monotonic() + self._timeout
        while True:
            try:
                fd = os.open(self._path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            except (FileExistsError, PermissionError):  # Windows: EACCES on a pending-delete .lock
                try:
                    if time.time() - os.path.getmtime(self._path) > self._stale:
                        os.unlink(self._path)   # break an abandoned lock
                        continue
                except OSError:
                    pass
                if time.monotonic() >= deadline:
                    return self                 # proceed un-locked rather than block the whole hunt
                time.sleep(self._poll)
                continue
            try:
                os.write(fd, str(os.getpid()).encode("ascii", "replace"))
            finally:
                os.close(fd)
            self._held = True
            return self

    def __exit__(self, *exc):
        if self._held:
            try:
                os.unlink(self._path)
            except OSError:
                pass
            self._held = False
        return False


LEDGER_NAME = "surface_ledger.json"
TARGET_MODEL_NAME = "target_model.json"  # the post-recon VALUE model that lights up the asset_value tag
_OPEN_STATUS = "discovered"            # enumerated but never tested == a gap at close
_NEED_REASON = {"skipped", "n/a"}
_MARK_STATUSES = {"discovered", "tested", "skipped", "n/a"}

# Coarse kind -> the category ids whose executors SHOULD consume a surface of that kind. Not the fine
# signal routing (routing-map.json does that per-signal); this answers "did SOME relevant executor test
# this element at all". Keep ids aligned with routing-map category ids.
#
# EVERY param/form/header-family consuming class must appear as a target here, or a discovered
# param/form/header is never "owed" to it and the per-element BREADTH gate (untested_by_category ->
# coverage.attempted_substance_gap) is BLIND to that class's gap — the leak that left ~10 param/header
# consumers (parameter-pollution / prototype-pollution / crlf-injection / email-injection / ldap-injection /
# cache-poisoning) with ZERO breadth enforcement. scripts/validate.py (the KIND_ROUTES drift guard) lints
# this table against the routing map's PARAM_FORM_HEADER_SIGNALS so it can't rot as new consumers are added.
# NOTE: endpoint:*-triggered classes (websocket / grpc) are deliberately NOT routed through the coarse
# `endpoint` kind — that kind carries EVERY live HTTP URL, so routing them there would owe every ordinary
# endpoint to ws/grpc and generate false breadth gaps (an un-closable re-drive). They enforce depth per
# their own category gate, not per-element breadth over the generic endpoint surface.
KIND_ROUTES = {
    "endpoint":      ["exposed-surface"],
    "param":         ["xss", "sqli", "nosql-injection", "injection", "ssrf", "authz", "open-redirect",
                      "file", "parameter-pollution", "prototype-pollution", "crlf-injection",
                      "ldap-injection"],
    "identity":      ["authz", "api"],
    "form":          ["xss", "sqli", "csrf", "auth", "email-injection", "ldap-injection"],
    "api-operation": ["api", "authz"],
    "sink":          ["injection", "ssti", "command-injection", "deserialization", "xss"],
    "header":        ["host-header", "security-headers", "crlf-injection", "cache-poisoning"],
    "upload":        ["file", "upload-rce"],
    "auth-flow":     ["auth", "jwt", "oauth"],
    # white-box / source-code audit surface — a single executor (code-audit) is the consumer that PROVES
    # each of these by reading the real code path, so they route to it alone (not the black-box classes).
    "entry-point":   ["code-audit"],   # route/handler/CLI/job/queue-consumer/webhook from app_model.json
    "source-lead":   ["code-audit"],   # a source_context.json candidate / structural fact / chain candidate
    "high-risk-file": ["code-audit"],  # a file hosting attack surface (sink / entry point / authz-sensitive)
    # two FIRST-CLASS enumerated white-box surfaces grep/taint cannot see (no pattern asserts "no lock" or
    # "no authz annotation") — enumerated from the app model, each PROVEN by the code-audit executor:
    "state-op":      ["code-audit"],   # a state-changing op + the invariant it must hold (single-use / limit /
                                       #   quota / stock / price / ownership / idempotency) — TOCTOU/double-spend pass
    "authz-route":   ["code-audit"],   # a route/handler x its required privilege (one authorization-matrix cell)
    # three more FIRST-CLASS enumerated white-box surfaces for the compositional bug families (§3d/§3f/§3e),
    # each a bounded app-model work-list grep/taint cannot assert, all PROVEN by the code-audit executor:
    "multiplex-seam": ["code-audit"],  # a batch/multiplex/middleware seam + its validate-key vs execute-key —
                                       #   the validation/execution-desync pass (§3d: "validated on A, executed on B")
    "dispatch-site":  ["code-audit"],  # a computed hook/callback/method/route dispatch whose target NAME is
                                       #   data-derived — the dynamic-dispatch pass (§3f: the attacker selects the path)
    "cache-rw":       ["code-audit"],  # an app-internal object/request cache setter<->privileged-reader pair
                                       #   crossing a trust boundary — the object/request-cache-poisoning pass (§3e)
}

# The CLOSED set of surface kinds — identical to surface_ledger.schema.json $defs/surface/kind/enum.
# A discovered element whose kind is NOT one of these is a malformed coordination record (e.g. an inbox
# `content` surface): it is REJECTED at ingest, never added to the ledger as `n/a`, where an invalid kind
# would masquerade as an accounted-for element and a gate would read it as clean.
VALID_KINDS = frozenset(KIND_ROUTES)

# The routing-map signals whose underlying surface is a request PARAMETER, a FORM / user-input flow, or an
# HTTP HEADER / header-reflection — i.e. the surface this per-element breadth ledger enumerates and marks.
# Any routing-map category that TRIGGERS on one of these CONSUMES such a surface, so it MUST be a
# KIND_ROUTES target (above) — otherwise a discovered param/form/header can never be "owed" to it and the
# breadth gate is blind to its gap. scripts/validate.py lints KIND_ROUTES' target set against this signal
# set (intersected with each category's triggers), mirroring the VALID_KINDS schema-enum drift guard, so a
# newly-added param/form/header consumer can't silently escape breadth enforcement.
PARAM_FORM_HEADER_SIGNALS = frozenset({
    # param family (query/body/path/header params + their refinements)
    "param:any", "param:injectable", "param:url-fetching", "param:file-path",
    "param:redirect", "param:json", "param:search",
    # header / response-header-reflection family
    "sink:header-reflect",
    # form / user-input-flow family (a form submits user input; registration/reset/email-send are forms)
    "flow:state-change", "flow:login-form", "flow:registration",
    "flow:email-send", "flow:password-reset",
})


def route_surface(kind: str) -> list:
    """Category ids a surface of this kind should be tested by (deterministic)."""
    return list(KIND_ROUTES.get(kind, []))


def partition_items(items):
    """Split normalized discovered items into (valid, rejected). A valid item has a non-empty value and a
    kind in the closed surface-kind enum; everything else is rejected WITH a reason, so a malformed
    coordination record is quarantined instead of silently entering the ledger. Pure (no I/O)."""
    valid, rejected = [], []
    for it in items or []:
        kind = (it or {}).get("kind")
        value = str((it or {}).get("value", "")).strip()
        if not kind or not value:
            rejected.append({**(it or {}), "_reject_reason": "missing kind or value"})
        elif kind not in VALID_KINDS:
            rejected.append({**it, "_reject_reason": f"kind {kind!r} is not a surface-ledger kind "
                                                     f"({', '.join(sorted(VALID_KINDS))})"})
        else:
            valid.append(it)
    return valid, rejected


def _sid(kind: str, value: str) -> str:
    return f"{kind}:" + hashlib.sha1(f"{kind}|{value}".encode()).hexdigest()[:10]


def plan_from_items(engagement: str, items, warn: bool = True) -> dict:
    """Build a fresh ledger from normalized discovered items [{kind,value,discovered_by?}, ...].
    Every VALID element starts `discovered` (routes computed) or `n/a` when it routes to no category.
    An out-of-enum kind is REJECTED (not added as n/a) and, when `warn`, announced loudly on stderr."""
    valid, rejected = partition_items(items)
    if rejected and warn:
        for r in rejected:
            print(f"[surface] REJECTED invalid surface record: kind={r.get('kind')!r} "
                  f"value={str(r.get('value',''))[:60]!r} — {r['_reject_reason']}", file=sys.stderr)
    seen, surfaces = set(), []
    for it in valid:
        kind = it.get("kind")
        value = str(it.get("value", "")).strip()
        sid = _sid(kind, value)
        if sid in seen:
            continue
        seen.add(sid)
        routes = route_surface(kind)
        surfaces.append({
            "id": sid, "kind": kind, "value": value,
            "discovered_by": it.get("discovered_by", "recon"),
            "routed_to": routes,
            "status": "discovered" if routes else "n/a",
            "reason": "" if routes else "routes to no in-scope category",
        })
    return {"engagement": engagement,
            "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "surfaces": surfaces}


def merge_plan(existing: dict, items) -> dict:
    """Idempotent re-plan (universal emission): keep every element already in the ledger AND its
    progress (`status`/`consumed_by`/`reason`), and append only genuinely NEW discovered elements.

    This is what lets recon emit the ledger universally and re-run `--plan` safely as late feeders
    (authz-context identities, js-analysis) and the re-convergence loop add surface, without clobbering
    a `tested`/`skipped` mark. A fresh `plan_from_items` would reset every element to `discovered`."""
    fresh = plan_from_items(existing.get("engagement", ""), items)
    have = {s["id"] for s in existing.get("surfaces", [])}
    added = 0
    for s in fresh["surfaces"]:
        if s["id"] not in have:
            existing.setdefault("surfaces", []).append(s)
            have.add(s["id"])
            added += 1
    existing["generated_at"] = fresh["generated_at"]
    existing["_last_merge_added"] = added
    return existing


def _routed_subset(surfaces, routed_to):
    """The surfaces routed to a given consumer (e.g. 'code-audit'), or all when routed_to is None.
    Lets a single executor gate its OWN slice of a shared ledger without being blocked by a sibling's
    still-pending surface. Pure (no I/O)."""
    if routed_to is None:
        return surfaces
    return [s for s in surfaces if routed_to in (s.get("routed_to") or [])]


def validate(led: dict, strict: bool = False, routed_to: str | None = None):
    """Return (ok, lines, msgs). ok=False => a surface gap (discovered-but-untested, or skipped w/o reason).

    `routed_to` scopes the check to one consumer category (e.g. 'code-audit' for the white-box audit):
    only elements that route to it are gated, so a white-box executor can prove it closed the whole
    SOURCE surface (entry-points / source-leads / high-risk-files) independently of a sibling's untested
    black-box recon surface living in the same shared ledger."""
    errors, lines = [], []
    surfaces = led.get("surfaces", [])
    if not isinstance(surfaces, list):
        return False, [], ["surfaces is not a list"]
    surfaces = _routed_subset(surfaces, routed_to)
    scope = f" routed to {routed_to}" if routed_to else ""
    from collections import Counter
    tally = Counter(s.get("status") for s in surfaces)
    for s in surfaces:
        st = s.get("status")
        if st == _OPEN_STATUS and s.get("routed_to"):
            errors.append(f"surface {s.get('kind')}:{s.get('value')!r} discovered but NEVER tested "
                          f"(routes to {', '.join(s.get('routed_to', []))}) — untested surface")
        if st in _NEED_REASON and not (s.get("reason") or "").strip():
            errors.append(f"surface {s.get('kind')}:{s.get('value')!r} is '{st}' without a reason")
    lines.append((f"surfaces{scope}: " + ", ".join(f"{k}={tally[k]}" for k in sorted(tally))) if tally
                 else f"surfaces{scope}: (none enumerated)")
    # empty-but-present ledger isn't automatically a pass under --strict (feeders enumerated nothing?)
    if strict and not surfaces:
        errors.append(f"surface ledger has no elements{scope} — the inventory enumerated nothing "
                      "(did the feeders / the white-box surface-inventory step run?)")
    return (not errors), lines, errors


def surface_gaps(led: dict, routed_to: str | None = None) -> list:
    """Ranked recall gaps for the recall-audit altitude: each discovered-but-untested routed surface.
    `routed_to` scopes it to one consumer (e.g. 'code-audit')."""
    gaps = []
    for s in _routed_subset(led.get("surfaces", []), routed_to):
        if s.get("status") == _OPEN_STATUS and s.get("routed_to"):
            gaps.append({"category": (s.get("routed_to") or [None])[0], "type": "untested-surface",
                         "severity": "high",
                         "detail": f"{s.get('kind')} {s.get('value')!r} discovered by "
                                   f"{s.get('discovered_by','recon')} but fed to no executor",
                         "suggested_action": "route it to " + ", ".join(s.get("routed_to", [])) + " and test it"})
    return gaps


def coverage_stats(led: dict, routed_to: str | None = None) -> dict:
    """Honest coverage figures over the ledger (optionally one consumer's slice). `closed` = an element
    that was tested / skipped-with-reason / n-a; `open_gaps` = discovered-but-still-routed (the recall
    gaps). `pct` is closed/tracked as a whole percent — the honest coverage figure a white-box audit
    reports, and what makes PARTIAL coverage explicit (pct < 100 with open_gaps named) rather than a
    partial pass dressed up as complete. Pure (no I/O)."""
    from collections import Counter
    surfaces = _routed_subset(led.get("surfaces", []), routed_to)
    tally = Counter(s.get("status") for s in surfaces)
    total = len(surfaces)
    closed = tally.get("tested", 0) + tally.get("skipped", 0) + tally.get("n/a", 0)
    open_gaps = sum(1 for s in surfaces if s.get("status") == _OPEN_STATUS and s.get("routed_to"))
    return {"routed_to": routed_to, "total": total, "by_status": dict(tally),
            "closed": closed, "open_gaps": open_gaps,
            "pct": (round(100 * closed / total) if total else 100)}


def _category_open(s: dict, cat: str) -> bool:
    """Is `cat` still a breadth gap on surface element `s`? Per (element x CLASS), not per element:
    the element routes to `cat`, it is NOT element-level closed-with-reason (skipped / n/a), and `cat`
    has not yet CONSUMED it (`cat` absent from ``consumed_by``).

    This is the R2 fix. Breadth used to close on an element's FIRST consumer: the moment xss marked an
    injectable param `tested`, ``status != discovered`` dropped it for EVERY routed class, so sqli / ssrf /
    nosql / authz read it 'covered' though none had touched it. Driving the gap off per-class ``consumed_by``
    (already recorded on every ``--by <class>`` mark) keeps each routed class owed until IT tests the
    element. A `discovered` element (no consumer yet) is owed to every routed class exactly as before; a
    `tested` element is owed only to the routed classes still absent from ``consumed_by``. Pure (no I/O)."""
    if cat not in (s.get("routed_to") or []):
        return False
    if s.get("status") in _NEED_REASON:   # skipped / n-a: element-level closed-with-reason, not a gap
        return False
    return cat not in (s.get("consumed_by") or [])


def untested_by_category(led: dict, routed_to: str | None = None) -> dict:
    """{category_id: [untested element values]} for every routed surface element still owed to that category
    PER (element x CLASS), grouped by the class — the per-ELEMENT BREADTH view.

    The depth-substance bar (coverage.py) counts technique VARIANTS, not BREADTH: an executor can clear 2
    variants on ONE param and mark a whole class done while 18 other routed params go untested. This surfaces
    exactly those untested elements per class, so coverage.py can require a per-element surface mark (each
    routed param/endpoint individually) before a class reads 'covered'. An element routed to several
    categories is a gap under EACH class that has not yet consumed it (see ``_category_open``), so the first
    consumer no longer closes it for its siblings. Pure (no I/O)."""
    out: dict = {}
    for s in _routed_subset(led.get("surfaces", []), routed_to):
        for cat in (s.get("routed_to") or []):
            if cat and _category_open(s, cat):
                out.setdefault(cat, []).append(s.get("value"))
    return out


# ------------------------------- best-effort recon readers ------------------------------- #
def _read_json(p: Path):
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return None


def _iter_jsonl(p: Path):
    """Yield each parseable JSON object from a .jsonl file (malformed lines skipped)."""
    try:
        text = p.read_text(encoding="utf-8", errors="replace")
    except Exception:
        return
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            yield json.loads(line)
        except Exception:
            continue


def _path_and_params(url) -> tuple:
    """(path, [query-param names]) from a URL/endpoint, tolerant of a bare path. The path drops any
    scheme+host and query string so it is a stable attribution key: '/_next/image?url=x&w=64' and
    'https://h/_next/image?url=y' both yield ('/_next/image', ['url', ...]). Path + param-name
    normalization routes through recon_norm (the ONE canonical rule), not a local copy."""
    s = str(url or "").strip()
    if not s:
        return "", []
    path = recon_norm.url_path(s)
    names, seen = [], set()
    for k, _v in parse_qsl(urlsplit(s).query, keep_blank_values=True):
        k = recon_norm.param_key(k)
        if k and k not in seen:
            seen.add(k)
            names.append(k)
    return path, names


def _attr_param(name, endpoint) -> str:
    """A param value carrying its endpoint attribution — 'url@/_next/image' — so the SAME param name
    on two different endpoints is TWO distinct surface elements (not collapsed into one tested-once row).
    Falls back to the bare name when no endpoint is known."""
    nm = recon_norm.param_key(name)
    if not endpoint:
        return nm
    path = recon_norm.url_path(endpoint)
    return f"{nm}@{path}" if path else nm


def _host_only(s) -> str:
    """CANONICAL service-level host key (recon_norm.host_key): lower-cased host, scheme/userinfo/path
    stripped, DEFAULT port stripped but a NON-default port KEPT; '' when no host (a bare '/path'). Used
    to de-scope the RAW crawl union against the known in-scope host set. Thin alias — the rule lives in
    recon_norm so this gate-spine normalizer can no longer drift from the other three (H-F)."""
    return recon_norm.host_key(s)


def _sub_name(x) -> str:
    """A subdomain name from a bare string or a {host|name|subdomain|hostname|value} dict; '' when none.
    The cross-feeder subdomain reconciliation (G2) tolerates both shapes OSINT / host-discovery emit."""
    if isinstance(x, dict):
        for k in ("host", "name", "subdomain", "hostname", "value"):
            v = x.get(k)
            if v and str(v).strip():
                return str(v).strip()
        return ""
    return str(x or "").strip()


# A content-kind discovery (sitemap/robots/API schema) is NOT a testable surface element, so it never
# enters the ledger; instead it ROUTES BACK to content-discovery for URL/object-ref extraction (fix #5).
# A `subdomain` discovery that is NOT yet live and NOT out-of-scope is the same shape: it is not a testable
# element yet, so it ROUTES BACK to host-discovery for a resolve/probe follow-up (the cross-feeder leak fix,
# G2) instead of vanishing. A subdomain that resolves live becomes an `endpoint` surface in load_recon_surfaces.
FOLLOWUP_ROUTES = {"content": "content-discovery", "subdomain": "host-discovery"}


def followup_route(kind: str):
    """The recon FEEDER a non-testable 'follow-up' kind (e.g. `content`) routes to, or None."""
    return FOLLOWUP_ROUTES.get(kind)


def content_reroutes(items) -> list:
    """Directives for content-kind discoveries (sitemaps/robots/API schemas): route each BACK to
    content-discovery to extract the URLs + object references it contains, instead of dropping it as an
    out-of-enum surface (where a sitemap of 200 endpoints would silently vanish). Pure (no I/O)."""
    out = []
    for it in items or []:
        kind = (it or {}).get("kind")
        value = str((it or {}).get("value", "")).strip()
        route = followup_route(kind)
        if route and value:
            out.append({"kind": kind, "value": value,
                        "discovered_by": (it or {}).get("discovered_by", "recon"),
                        "route_to": route,
                        "action": "extract URLs + object references"})
    return out


def subdomain_reroutes(subdomains, live_hosts=None, out_of_scope=None) -> list:
    """Follow-up directives for enumerated subdomains that are NOT yet live and NOT out-of-scope (G2): route
    each BACK to host-discovery for a resolve/probe pass instead of letting it vanish from the ledger. Mirrors
    `content_reroutes` + the FOLLOWUP_ROUTES pattern. A subdomain already live (in live_hosts) is real surface
    (folded as an endpoint in load_recon_surfaces); one in out_of_scope is ownership-accounted. Pure (no I/O).

    subdomains: names (str or {host|name|...} dict). live_hosts / out_of_scope: host names (URLs tolerated)."""
    live = {_host_only(_sub_name(h)) or _sub_name(h).lower() for h in (live_hosts or ()) if _sub_name(h)}
    oos = {_host_only(_sub_name(h)) or _sub_name(h).lower() for h in (out_of_scope or ()) if _sub_name(h)}
    out, seen = [], set()
    for s in (subdomains or ()):
        name = _sub_name(s)
        if not name:
            continue
        h = _host_only(name) or name.lower()
        if not h or h in seen or h in live or h in oos:
            continue
        seen.add(h)
        out.append({"kind": "subdomain", "value": name,
                    "discovered_by": (s.get("discovered_by") if isinstance(s, dict) else None) or "recon",
                    "route_to": followup_route("subdomain"),
                    "action": "resolve + HTTP-probe (host-discovery follow-up)"})
    return out


def load_subdomain_reroutes(eng: Path) -> list:
    """Engagement-level follow-up directives (G2): read osint.json + host_discovery.json and route every
    enumerated subdomain that is NOT live and NOT out_of_scope back to host-discovery for a resolve/probe pass
    (so it never vanishes). Best-effort; [] when no subdomain is non-live. Mirrors `content_reroutes` as a
    standalone the orchestrator/console consumes (the testable ledger never carries a `subdomain` kind)."""
    oj = _read_json(eng / "osint" / "osint.json") or _read_json(eng / "osint.json") or {}
    hd = _read_json(eng / "host-discovery" / "host_discovery.json") \
        or _read_json(eng / "host_discovery.json") or {}
    enumerated = list(oj.get("subdomains") or []) + list(hd.get("subdomains") or [])
    live = [h.get("url") or h.get("host") if isinstance(h, dict) else h for h in (hd.get("live_hosts") or [])]
    return subdomain_reroutes(enumerated, live_hosts=live, out_of_scope=list(hd.get("out_of_scope") or []))


def load_recon_surfaces(eng: Path) -> list:
    """Enumerate surface items from the usual feeder artifacts (best-effort; missing = skipped).

    Reads the REAL on-disk layouts the feeders actually write — notably js-analysis'
    `out/<site>/findings/*.jsonl` tree (NOT a flat `js-analysis/*.jsonl`, which never existed), and
    content-discovery's `endpoints.txt` as well as `params*.txt` — plus loaders for the surface kinds
    that were declared but never populated (sink/header/form/upload/auth-flow). Params carry their
    endpoint attribution (`name@/path`) so the same name on two endpoints is two distinct elements."""
    items = []
    inscope_hosts: set = set()  # authoritative in-scope hosts, to de-scope the RAW crawl union below

    def add(kind, value, by):
        if value is None:
            return
        v = str(value).strip()
        if v:
            items.append({"kind": kind, "value": v, "discovered_by": by})

    # --- host-discovery: live hosts (endpoint) + api endpoints (api-operation) ---
    hd = _read_json(eng / "host-discovery" / "host_discovery.json") or {}
    for h in hd.get("live_hosts", []) or []:
        if isinstance(h, dict) and h.get("url"):
            add("endpoint", h["url"], "host-discovery")
            inscope_hosts.add(_host_only(h["url"]))
        elif isinstance(h, str):
            add("endpoint", h, "host-discovery")
            inscope_hosts.add(_host_only(h))
    for ep in hd.get("api_endpoints", []) or []:
        add("api-operation", ep.get("path") if isinstance(ep, dict) else ep, "host-discovery")

    # --- OSINT + host-discovery SUBDOMAINS (cross-feeder reconciliation, G2) ---
    # load_recon_surfaces reads host_discovery live_hosts (a LIVE subdomain is already surface, folded above),
    # and now ALSO reads osint.json subdomains + host_discovery subdomains / out_of_scope — the cross-feeder
    # leak. Per the G2 contract a subdomain that is NOT live and NOT out_of_scope is NOT a testable ledger
    # element yet (it may not even resolve to HTTP): instead of VANISHING it ROUTES BACK to host-discovery as a
    # follow-up (`load_subdomain_reroutes(eng)` / `subdomain_reroutes`, mirroring the content follow-up pattern —
    # a `subdomain` kind is deliberately NOT in VALID_KINDS, exactly like `content`), and the HARD reconciliation
    # gate (recall_audit.subdomain_reconciliation_gaps / verify_completion._subdomain_reconciliation_errors)
    # proves every enumerated subdomain lands in exactly one bucket (live / out_of_scope / non-live-with-reason).
    # The follow-up directives are surfaced by load_subdomain_reroutes(eng), NOT folded into the testable ledger
    # here (which keeps host-tier sizing honest: a non-live subdomain is not counted as tested surface).

    # --- authz-context / api-context: test identities ---
    az = _read_json(eng / "authz-context" / "authz_context.json") or {}
    for ident in az.get("identities", []) or []:
        if isinstance(ident, dict):
            add("identity", ident.get("label") or ident.get("role") or ident.get("email"), "authz-context")
        else:
            add("identity", ident, "authz-context")

    # --- content-discovery: endpoints.txt (NEW) + params*.txt + the consolidated content.json ---
    cd = eng / "content-discovery"
    if cd.is_dir():
        epf = cd / "endpoints.txt"
        if epf.is_file():
            for line in epf.read_text(encoding="utf-8", errors="replace").splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                path, qparams = _path_and_params(line)
                add("endpoint", path or line, "content-discovery")
                h = _host_only(line)
                if h:
                    inscope_hosts.add(h)
                for pn in qparams:
                    add("param", _attr_param(pn, path or line), "content-discovery")
        for pf in cd.glob("params*.txt"):
            for line in pf.read_text(encoding="utf-8", errors="replace").splitlines():
                line = line.strip()
                if line and not line.startswith("#"):
                    add("param", line, "content-discovery")
        cj = _read_json(cd / "content.json") or {}
        for r in cj.get("routes", []) or []:
            if not isinstance(r, dict):
                continue
            rpath = r.get("path")
            path, qparams = _path_and_params(rpath or "")
            add("endpoint", path or rpath, "content-discovery")
            if str(r.get("type", "")).lower() == "form":
                add("form", path or rpath, "content-discovery")
            for pn in list(r.get("params") or []) + qparams:
                add("param", _attr_param(pn, path or rpath), "content-discovery")
        for cls, sinks in (cj.get("notable_sinks") or {}).items():
            for s in sinks or []:
                add("sink", f"{s} [{cls}]", "content-discovery")

        # --- RAW crawl union (crawl.txt / historical URLs / operator-surfaced leads): the LOSSLESS source,
        # and the authoritative ledger enumeration. The hand-consolidated endpoints.txt / params.txt above
        # can silently DROP a param — path-templating collapsed '/go/launch?url=...' to
        # '/go/{action}' and dropped the query, so the redirect param `url` never reached the ledger attributed
        # to its route. The recall guarantee is only as strong as its least-lossy source, so enumerate
        # endpoint + every ATTRIBUTED query param straight from the raw crawl (not the consolidated files),
        # de-scoped against the known in-scope hosts: a hosted line must match, a bare '/path' is in-scope by
        # construction. `redirect_leads.txt` is the first-class drop file for a URL recon's own crawl never
        # reached (e.g. an operator-pasted Katana line) — it enters here as surface too. Only param-bearing
        # lines are read, so the set is bounded; dedup collapses the overlap with the consolidated files,
        # leaving exactly the params consolidation dropped. Protects EVERY param-consuming class, not just
        # open-redirect. (The value-aware classification + `param:redirect` signal live in
        # redirect_candidates.py, which packages the SAME leads as the open-redirect skill's rich input.) ---
        for crawl_name in ("crawl.txt", "redirect_leads.txt", "urls.txt", "historical.txt", "gau.txt", "wayback.txt"):
            cf = cd / crawl_name
            if not cf.is_file():
                continue
            for line in cf.read_text(encoding="utf-8", errors="replace").splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                h = _host_only(line)
                if h and inscope_hosts and h not in inscope_hosts:
                    continue  # out-of-scope crawl line (e.g. gau pulled a foreign host)
                path, qparams = _path_and_params(line)
                if not qparams:
                    continue  # bare endpoints are covered by endpoints.txt; rescue DROPPED params only
                ep = path or line
                add("endpoint", ep, "content-discovery:crawl")
                for pn in qparams:
                    add("param", _attr_param(pn, ep), "content-discovery:crawl")

    # --- js-analysis: the REAL out/<site>/findings/*.jsonl tree (endpoints/params/gadgets) ---
    for base in (eng / "js-analysis", eng):
        for findings_dir in sorted(base.glob("out/*/findings")):
            if not findings_dir.is_dir():
                continue
            for o in _iter_jsonl(findings_dir / "endpoints.jsonl"):
                v = (o.get("url") or o.get("path")) if isinstance(o, dict) else o
                if not v:
                    continue
                path, qparams = _path_and_params(v)
                add("endpoint", path or v, "js-analysis")
                for pn in qparams:
                    add("param", _attr_param(pn, path or v), "js-analysis")
            for o in _iter_jsonl(findings_dir / "params.jsonl"):
                if isinstance(o, dict):
                    name = o.get("name") or o.get("param")
                    carrier = (o.get("kind") or "").lower()
                    endpoint = o.get("endpoint") or o.get("url") or o.get("path")
                else:
                    name, carrier, endpoint = o, "", None
                if not name:
                    continue
                if carrier == "header":
                    add("header", name, "js-analysis")
                else:
                    add("param", _attr_param(name, endpoint), "js-analysis")
            for o in _iter_jsonl(findings_dir / "gadgets.jsonl"):
                if isinstance(o, dict):
                    sink = o.get("sink") or o.get("snippet")
                    loc, ln = o.get("source_file"), o.get("line")
                    if sink and loc:
                        add("sink", f"{sink} @ {loc}:{ln}" if ln is not None else f"{sink} @ {loc}", "js-analysis")
                    else:
                        add("sink", sink, "js-analysis")
                elif o:
                    add("sink", o, "js-analysis")

    # --- auth-context: auth flows (auth-flow) ---
    ac = _read_json(eng / "auth-context" / "auth_context.json") or {}
    for fl in ac.get("flows", []) or []:
        if isinstance(fl, dict):
            k, fid = fl.get("kind"), fl.get("id")
            add("auth-flow", f"{k}:{fid}" if (k and fid and k != fid) else (fid or k), "auth-context")
        else:
            add("auth-flow", fl, "auth-context")

    # --- file-context: upload endpoints (upload) ---
    fc = _read_json(eng / "file-context" / "file_context.json") or {}
    for t in fc.get("targets", []) or []:
        if isinstance(t, dict) and (t.get("kind") or "") == "upload":
            add("upload", t.get("endpoint"), "file-context")

    # --- proxy-context: captured traffic (imported static capture or live proxy export) ---
    # http_history.json carries REAL request/response exchanges — authed / SPA / server-action loci a
    # crawler can't reach. Fold each captured locus in as surface so it is TRACKED (coverage-accounted),
    # not merely replayable: the endpoint, its params (query + form), and an api-operation for JSON /
    # GraphQL / write calls. Discovered-only (adds surface, never marks anything tested).
    ph = _read_json(eng / "proxy-context" / "http_history.json")
    exchanges = ph.get("exchanges") if isinstance(ph, dict) else (ph if isinstance(ph, list) else None)
    for ex in exchanges or []:
        if not isinstance(ex, dict):
            continue
        raw_path = str(ex.get("path") or "")
        host = str(ex.get("host") or "")
        # Prefix the host so _path_and_params splits path+query uniformly (urlsplit sees a netloc).
        locus = f"//{host}{raw_path}" if (host and raw_path.startswith("/")) else raw_path
        path, qparams = _path_and_params(locus)
        endpoint = path or raw_path
        if not endpoint:
            continue
        add("endpoint", endpoint, "proxy-context")
        pnames = list(qparams)
        for pn in ex.get("params") or []:
            pn = str(pn).strip()
            if pn and pn not in pnames:
                pnames.append(pn)
        for pn in pnames:
            add("param", _attr_param(pn, endpoint), "proxy-context")
        mime = str(ex.get("mime") or "").lower()
        method = str(ex.get("method") or "").upper()
        if "json" in mime or "graphql" in mime or method in ("POST", "PUT", "PATCH", "DELETE"):
            add("api-operation", f"{method} {endpoint}".strip(), "proxy-context")

    # --- scan-import: deterministic offline-scanner ingest (recon-import/scan_surface.json) ---
    # nmap/httpx/ffuf/nuclei sweeps folded in by scan_import.py. These are discovered endpoints/hosts a
    # large offline run surfaced that the crawler may never reach — tracked here as surface so the coverage
    # /recall gate must account for them (SURFACE only; the scanner's unverified match LEADS live in
    # recon-import/scan_leads.jsonl and are re-confirmed by the normal gated executor + reviewer, never
    # folded as a finding). Endpoint-value strings are already redacted by the importer.
    si = _read_json(eng / "recon-import" / "scan_surface.json") or {}
    for ep in si.get("endpoints", []) or []:
        val = ep.get("url") if isinstance(ep, dict) else ep
        if not val:
            continue
        path, qparams = _path_and_params(str(val))
        endpoint = path or str(val)
        add("endpoint", endpoint, "scan-import")
        for pn in qparams:
            add("param", _attr_param(pn, endpoint), "scan-import")
    for h in si.get("hosts", []) or []:
        add("endpoint", h.get("url") if isinstance(h, dict) else h, "scan-import")

    # --- candidate feeders (optional, G3): backup_candidates.json + route_sibling_candidates.json ---
    # Two optional generators (another feeder) propose candidate surface each OWED to a downstream class:
    # backups -> exposed-surface; route siblings -> content-discovery / fuzzing. Each file is shaped
    # {candidates:[{value,kind,source,rationale}], surface_items:[{kind,value}]}; we fold its `surface_items`
    # into the ledger so every candidate is TRACKED (coverage-accounted) and routed by its kind. The generators
    # are optional, so a missing file is tolerated gracefully (mirrors the source_context candidate loader).
    for cand_name, by in (("backup_candidates.json", "backup-candidates"),
                          ("route_sibling_candidates.json", "route-siblings")):
        cdoc = _read_json(eng / "content-discovery" / cand_name) or {}
        for si_item in (cdoc.get("surface_items") or []):
            if isinstance(si_item, dict):
                add(si_item.get("kind"), si_item.get("value"), by)

    return items


def _loc(file, line) -> str:
    """A stable 'file:line' (or bare 'file') anchor for a source element. Deterministic so --plan ids
    are stable across re-runs (merge_plan stays idempotent)."""
    f = str(file or "").strip()
    if not f:
        return ""
    return f"{f}:{line}" if line not in (None, "") else f


def load_source_surfaces(eng: Path) -> list:
    """Enumerate the WHITE-BOX / source surface for a code-audit engagement (best-effort; missing = skipped).

    This is the source-access counterpart of load_recon_surfaces: it reads the two white-box artifacts
      * <eng>/code-audit/app_model.json   — the app model (entry points + privileged ops + state_ops +
        authz_routes)
      * <eng>/source-audit/source_context.json — the routed candidate map (sinks/leads + structural facts
        + chain candidates)
    and enumerates EVERY entry point, EVERY source-audit lead, EVERY high-risk file (a file that hosts any of
    that surface), EVERY state-changing operation + the invariant it must hold (`state-op`), and EVERY route x
    required-privilege cell (`authz-route`) — the last two being FIRST-CLASS enumerated surfaces grep cannot
    assert ("no lock" / "no authz annotation") — so none can be silently skipped. Values carry the element's
    stable id / location so
    the SAME element is one row across re-plans. All route to the `code-audit` consumer. The high-risk-file
    set is derived FROM the leads/entry points (not from the whole tree), so a huge repo (29k files) yields
    a bounded, risk-prioritized file inventory — never one row per repo file."""
    items = []
    hr_files = set()  # distinct files that host attack surface -> high-risk-file elements

    def add(kind, value, by):
        v = str(value or "").strip()
        if v:
            items.append({"kind": kind, "value": v, "discovered_by": by})

    def note_file(f):
        f = str(f or "").strip()
        if f:
            hr_files.add(f)

    # --- app_model.json: entry points (routes/handlers/CLI/jobs/queue-consumers/webhooks) + privileged ops ---
    am = _read_json(eng / "code-audit" / "app_model.json") or {}
    # Whether the app model actually PROVIDES each typed surface. When it is thin/absent for a type, the
    # structural-fact loop below derives that typed surface from source_context.structural[] instead, so a
    # white-box run whose app_model was never written still gets entry-point / authz-route / state-op
    # coverage (not just generic source-leads) — "(+ source_context.structural[] when app_model is thin)".
    have_entry = bool(am.get("entry_points"))
    have_state = bool(am.get("state_ops"))
    have_authz = bool(am.get("authz_routes"))
    for ep in am.get("entry_points", []) or []:
        if not isinstance(ep, dict):
            add("entry-point", ep, "code-audit:app-model")
            continue
        label = (ep.get("symbol") or f"{ep.get('method','')} {ep.get('route','')}".strip()
                 or ep.get("route") or ep.get("kind") or "entry")
        loc = _loc(ep.get("file"), ep.get("line"))
        add("entry-point", f"{label} @ {loc}" if loc else str(label), "code-audit:app-model")
        note_file(ep.get("file"))
    for po in am.get("privileged_ops", []) or []:
        if not isinstance(po, dict):
            continue
        loc = _loc(po.get("file"), po.get("line"))
        op = po.get("op") or "privileged-op"
        add("source-lead", f"priv-op {op} @ {loc}" if loc else f"priv-op {op}", "code-audit:app-model")
        note_file(po.get("file"))
    # --- state-changing operations + the invariant each must hold (business-logic / concurrency pass) ---
    # A FIRST-CLASS enumerated surface: grep cannot assert "this check-then-act has no lock". The executor
    # enumerates each state-changing op and its invariant (single-use / redemption-or-usage limit / quota /
    # stock / price-integrity / ownership / idempotency / monotonic counter) into app_model.state_ops, so EACH
    # is a ledger row to prove against TOCTOU / double-spend / a client-trusted value not re-derived server-side.
    for so in am.get("state_ops", []) or []:
        if not isinstance(so, dict):
            add("state-op", so, "code-audit:app-model")
            continue
        loc = _loc(so.get("file"), so.get("line"))
        op = so.get("op") or so.get("operation") or "state-op"
        inv = so.get("invariant") or so.get("invariants") or "?"
        add("state-op", f"{op} [inv: {inv}] @ {loc}" if loc else f"{op} [inv: {inv}]", "code-audit:app-model")
        note_file(so.get("file"))
    # --- authorization matrix: every route/handler x its required privilege (one cell each) ---
    # A FIRST-CLASS enumerated surface: grep cannot assert "this route has NO authz annotation". The executor
    # enumerates the route x required-privilege matrix (incl. framework/default-based ACL) into
    # app_model.authz_routes, so EACH state-changing / sensitive cell is a ledger row to prove carries an
    # effective guard — including a route that bypasses a central authz backstop (service / queue / raw SQL).
    for ar in am.get("authz_routes", []) or []:
        if not isinstance(ar, dict):
            add("authz-route", ar, "code-audit:app-model")
            continue
        loc = _loc(ar.get("file"), ar.get("line"))
        route = ar.get("route") or ar.get("path") or ar.get("handler") or "route"
        method = (ar.get("method") or "").strip()
        label = (f"{method} {route}").strip()
        priv = (ar.get("required_privilege") or ar.get("privilege") or ar.get("required_role")
                or ar.get("role") or "?")
        add("authz-route", f"{label} [priv: {priv}] @ {loc}" if loc else f"{label} [priv: {priv}]",
            "code-audit:app-model")
        note_file(ar.get("file"))
    # --- validation/execution-desync seams (§3d): a batch/multiplex/middleware seam where a request is
    # VALIDATED against one target but EXECUTED against another. A FIRST-CLASS enumerated surface: grep cannot
    # assert "the validate-key and execute-key can drift on an error/continue branch". The executor enumerates
    # each seam + its two keys into app_model.multiplex_seams, so EACH is a ledger row to prove the keys cannot
    # diverge (or owns the divergence + routes the downstream reach as a chained leg).
    for ms in am.get("multiplex_seams", []) or []:
        if not isinstance(ms, dict):
            add("multiplex-seam", ms, "code-audit:app-model")
            continue
        loc = _loc(ms.get("file"), ms.get("line"))
        seam = ms.get("seam") or ms.get("op") or "multiplex-seam"
        vk = ms.get("validate_key") or ms.get("validate") or "?"
        ek = ms.get("execute_key") or ms.get("execute") or "?"
        add("multiplex-seam", f"{seam} [validate:{vk} vs execute:{ek}] @ {loc}" if loc
            else f"{seam} [validate:{vk} vs execute:{ek}]", "code-audit:app-model")
        note_file(ms.get("file"))
    # --- dynamic-dispatch sites (§3f): a hook/callback/method/route whose target NAME is ASSEMBLED from
    # attacker-influenceable state. A FIRST-CLASS enumerated surface: the sink is SELECTED by data, so
    # taint-to-sink is blind. The executor enumerates each computed-name dispatch + the source of its name into
    # app_model.dispatch_sites, so EACH is a ledger row to prove the dispatchable set is allow-listed (or owns
    # the steering to an unintended privileged target).
    for ds in am.get("dispatch_sites", []) or []:
        if not isinstance(ds, dict):
            add("dispatch-site", ds, "code-audit:app-model")
            continue
        loc = _loc(ds.get("file"), ds.get("line"))
        disp = ds.get("dispatch") or ds.get("site") or ds.get("op") or "dispatch"
        src = ds.get("name_source") or ds.get("source") or "?"
        add("dispatch-site", f"{disp} [name<-{src}] @ {loc}" if loc
            else f"{disp} [name<-{src}]", "code-audit:app-model")
        note_file(ds.get("file"))
    # --- internal object/request-cache setter<->reader pairs (§3e): an app-internal cache whose
    # attacker-reachable SETTER a privileged READER trusts without re-fetch/re-auth. A FIRST-CLASS enumerated
    # surface distinct from the HTTP/edge shared cache (cache-poisoning). The executor enumerates each
    # trust-boundary-crossing cache op into app_model.cache_ops, so EACH is a ledger row to prove the reader
    # re-validates (or owns the poison: a writable entry + a trusting privileged reader).
    for co in am.get("cache_ops", []) or []:
        if not isinstance(co, dict):
            add("cache-rw", co, "code-audit:app-model")
            continue
        loc = _loc(co.get("file"), co.get("line"))
        cache = co.get("cache") or co.get("op") or "cache"
        key = co.get("key") or "?"
        scope = co.get("scope") or "?"
        add("cache-rw", f"{cache} [key:{key} scope:{scope}] @ {loc}" if loc
            else f"{cache} [key:{key} scope:{scope}]", "code-audit:app-model")
        note_file(co.get("file"))
    # files code-audit itself flags high-risk during modeling (crypto / deserializer / auth middleware)
    # that no source-audit lead points at — declared in app_model so a re-plan folds them in.
    for hrf in am.get("high_risk_files", []) or []:
        note_file(hrf.get("file") or hrf.get("path") if isinstance(hrf, dict) else hrf)

    # --- source_context.json: candidates (sa-*) + structural facts (sf-*) + chain candidates (scc-*) ---
    sc = _read_json(eng / "source-audit" / "source_context.json") or {}
    for c in sc.get("candidates", []) or []:
        if not isinstance(c, dict):
            continue
        loc = _loc(c.get("file"), c.get("line"))
        cat = c.get("category") or c.get("route") or "sink"
        cid = c.get("id") or "sa"
        add("source-lead", f"{cid} {cat} @ {loc}" if loc else f"{cid} {cat}", "source-audit:candidate")
        note_file(c.get("file"))
    # security-relevant structural facts are leads too (an authz absence / route is closed, not skipped).
    _SEC_STRUCT = {"route", "state-change-route", "auth-guard", "unauth-route", "id-from-param",
                   "missing-ownership-check", "mass-assignment", "writable-path", "web-exec-path"}

    def _structural_kind(k):
        """Pick the surface kind for a structural fact. When the app model is THIN for a type, a matching
        fact becomes that TYPED surface (so the code-audit slice carries entry-point/authz-route/state-op
        coverage without an app_model); otherwise it is a generic source-lead (unchanged behavior)."""
        if not have_state and k == "state-change-route":
            return "state-op"
        if not have_entry and k in ("route", "unauth-route", "web-exec-path"):
            return "entry-point"
        if not have_authz and k in ("auth-guard", "missing-ownership-check"):
            return "authz-route"
        return "source-lead"

    for sfact in sc.get("structural", []) or []:
        if not isinstance(sfact, dict):
            continue
        k = sfact.get("kind")
        loc = _loc(sfact.get("file"), sfact.get("line"))
        sid = sfact.get("id") or "sf"
        skind = _structural_kind(k)
        add(skind, f"{sid} {k} @ {loc}" if loc else f"{sid} {k}", "source-audit:structural")
        if skind != "source-lead" or k in _SEC_STRUCT:
            note_file(sfact.get("file"))
    for cc in sc.get("chain_candidates", []) or []:
        if not isinstance(cc, dict):
            continue
        ccid = cc.get("id") or "scc"
        title = cc.get("title") or cc.get("pattern") or "chain"
        add("source-lead", f"{ccid} {title}", "source-audit:chain")

    for f in sorted(hr_files):
        add("high-risk-file", f, "code-audit:model")

    return items


# ------------------------------- API-SPEC EXPLOSION (recall: honest denominator) ------------------------- #
# The biggest silent recall leak after a thin crawl: an in-scope OpenAPI/Swagger or GraphQL schema documents
# the WHOLE API (often 10-100x the crawlable surface — every operation x method x parameter, with role/scope),
# but recon only ever enumerated the handful of endpoints a crawler happened to reach. The spec'd-but-uncrawled
# operations never enter the ledger, so BOLA/BFLA/injection/authz gates test a fraction of the real surface and
# the rest reads "covered". content-discovery EMITS the spec artifact (it discovers /openapi.json, /swagger.json,
# a GraphQL introspection dump, or an SDL file); surface.py LOADS it here and EXPLODES every documented
# operation + parameter into first-class `api-operation` / `param` surface elements so the full spec'd surface
# is gated, not just the crawled slice.
#
# Parsing is deterministic + stdlib-first: JSON specs always parse; a YAML spec is parsed with PyYAML when it is
# importable (opportunistic, like the rest of the repo) and otherwise with a conservative block-style YAML
# SUBSET parser below (enough for a normal OpenAPI document). A YAML spec too complex for the subset parser,
# with no PyYAML present, is skipped WITH a stderr note (emit the JSON form of the spec) — never silently.
_SPEC_HTTP_METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")
# where content-discovery drops discovered spec artifacts, plus the conventional well-known names.
_SPEC_GLOBS = ("content-discovery/api_specs/*", "content-discovery/api-specs/*", "api_specs/*", "api-specs/*")
_SPEC_WELL_KNOWN = (
    "content-discovery/openapi.json", "content-discovery/swagger.json", "content-discovery/openapi.yaml",
    "content-discovery/openapi.yml", "content-discovery/swagger.yaml", "content-discovery/schema.graphql",
    "content-discovery/graphql_introspection.json", "content-discovery/introspection.json",
)
_SPEC_EXTS = (".json", ".yaml", ".yml", ".graphql", ".graphqls", ".gql")


def _yaml_min_load(text: str):
    """Parse a conservative block-style YAML SUBSET (stdlib only) — the guaranteed fallback when PyYAML is
    absent. Handles the shapes an OpenAPI/Swagger document uses: nested mappings by indentation, `- ` block
    sequences, `key:` with an inline scalar, and inline-empty `{}` / `[]`. Scalars are typed (int / float /
    bool / null / quoted-or-bare string). It is NOT a full YAML parser (no anchors, flow maps, multi-line
    scalars); on anything it cannot represent it returns None so the caller can fall back / skip loudly rather
    than mis-parse. Pure."""
    lines = []
    for raw in text.splitlines():
        if raw.strip() == "" or raw.lstrip().startswith("#"):
            continue
        if "\t" in raw[: len(raw) - len(raw.lstrip())]:
            return None  # tabs in indentation — ambiguous, bail to a real parser
        lines.append(raw.rstrip())
    if not lines:
        return None
    pos = [0]

    def _scalar(tok: str):
        t = tok.strip()
        if t == "" or t in ("~", "null", "Null", "NULL"):
            return None
        if (t[0] == t[-1]) and t[0] in ("'", '"') and len(t) >= 2:
            return t[1:-1]
        low = t.lower()
        if low in ("true", "false"):
            return low == "true"
        try:
            return int(t)
        except ValueError:
            pass
        try:
            return float(t)
        except ValueError:
            return t

    def _indent(s: str) -> int:
        return len(s) - len(s.lstrip(" "))

    def _parse_block(min_indent: int):
        i = pos[0]
        if i >= len(lines):
            return None
        cur = _indent(lines[i])
        if cur < min_indent:
            return None
        if lines[i].lstrip().startswith("- "):
            seq = []
            while pos[0] < len(lines):
                ln = lines[pos[0]]
                ind = _indent(ln)
                # stop the sequence at a shallower line, or a same-indent line that is NOT a `- ` item
                if ind < cur or (ind == cur and not ln.lstrip().startswith("- ")):
                    break
                if ind != cur:        # a deeper line that isn't a child of a `- ` item — bail to a real parser
                    return None
                rest = ln.lstrip()[2:]
                pos[0] += 1
                if rest.strip() == "":
                    seq.append(_parse_block(cur + 1))
                elif ":" in rest and rest.strip()[:1] not in ("'", '"'):
                    # an inline first mapping key on the `- ` line ("- name: id") followed by sibling keys
                    # indented under it: synthesize the first key at the siblings' indent (cur + 2, the YAML
                    # `- ` convention) so they parse as ONE mapping block.
                    synth_indent = cur + 2
                    lines.insert(pos[0], " " * synth_indent + rest)
                    seq.append(_parse_block(synth_indent))
                else:
                    seq.append(_scalar(rest))
            return seq
        mp = {}
        while pos[0] < len(lines):
            ln = lines[pos[0]]
            ind = _indent(ln)
            if ind < cur or ln.lstrip().startswith("- "):
                break
            if ind > cur:  # unexpected deeper indent without a key — bail
                return None
            body = ln.strip()
            if ":" not in body:
                return None
            # split key:value on the first colon not inside quotes
            key, _sep, val = body.partition(":")
            key = key.strip()
            if (len(key) >= 2) and key[0] == key[-1] and key[0] in ("'", '"'):
                key = key[1:-1]
            val = val.strip()
            pos[0] += 1
            if val == "" :
                nxt_i = pos[0]
                if nxt_i < len(lines) and _indent(lines[nxt_i]) > cur:
                    mp[key] = _parse_block(cur + 1)
                elif nxt_i < len(lines) and _indent(lines[nxt_i]) == cur and lines[nxt_i].lstrip().startswith("- "):
                    mp[key] = _parse_block(cur)  # a sequence at the SAME indent as its key
                else:
                    mp[key] = None
            elif val in ("{}", "[]"):
                mp[key] = {} if val == "{}" else []
            else:
                mp[key] = _scalar(val)
        return mp

    try:
        out = _parse_block(0)
    except Exception:  # noqa: BLE001 - a malformed doc must never crash the ledger plan
        return None
    return out if isinstance(out, (dict, list)) else None


def _load_spec_text(path: Path):
    """(text, data) for a spec file. `data` is the parsed JSON/YAML object (or None for a GraphQL SDL / an
    unparseable YAML). JSON is parsed natively; YAML is parsed with PyYAML when importable else the minimal
    subset parser. Best-effort — an unreadable file yields ("", None)."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except Exception:  # noqa: BLE001
        return "", None
    stripped = text.lstrip()
    data = None
    if stripped[:1] in ("{", "["):
        try:
            data = json.loads(text)
        except Exception:  # noqa: BLE001
            data = None
    if data is None and path.suffix.lower() in (".yaml", ".yml"):
        try:
            import yaml  # type: ignore  # opportunistic; absent -> the stdlib subset parser below
            data = yaml.safe_load(text)
        except Exception:  # noqa: BLE001
            data = _yaml_min_load(text)
    elif data is None and path.suffix.lower() == ".json":
        # a .json that failed native parse — leave data None (handled/announced by the caller)
        pass
    return text, data


def _resolve_ref(root, ref):
    """Resolve a local JSON-Schema/OpenAPI $ref ('#/a/b/c') against the spec root; None on a miss/external ref."""
    if not isinstance(ref, str) or not ref.startswith("#/"):
        return None
    node = root
    for part in ref[2:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        if isinstance(node, dict) and part in node:
            node = node[part]
        else:
            return None
    return node


def _op_scopes(op, root) -> list:
    """OAuth2/role scopes an operation requires, from its `security` requirement objects (the values are
    scope lists) — OpenAPI v2 + v3 share this shape. [] when the operation declares no security. Pure."""
    out, seen = [], set()
    for req in (op.get("security") or []):
        if not isinstance(req, dict):
            continue
        for _scheme, scopes in req.items():
            for sc in (scopes or []):
                s = str(sc).strip()
                if s and s not in seen:
                    seen.add(s)
                    out.append(s)
    return out


def _schema_prop_names(schema, root, _depth=0) -> list:
    """Top-level property names of a (possibly $ref'd) request-body schema — each becomes a body `param`
    surface element. Follows one local $ref and `allOf` members; bounded recursion. Pure."""
    if _depth > 6 or not isinstance(schema, dict):
        return []
    if "$ref" in schema:
        return _schema_prop_names(_resolve_ref(root, schema["$ref"]) or {}, root, _depth + 1)
    names, seen = [], set()
    for sub in (schema.get("allOf") or []):
        for n in _schema_prop_names(sub, root, _depth + 1):
            if n not in seen:
                seen.add(n)
                names.append(n)
    for n in (schema.get("properties") or {}):
        if n not in seen:
            seen.add(n)
            names.append(n)
    return names


def _openapi_base_paths(spec) -> list:
    """The server base-path prefix(es): Swagger v2 `basePath`, or the path component of each OpenAPI v3
    `servers[].url`. [''] (no prefix) when none declared, so an operation path is used as-is."""
    bps = []
    bp = spec.get("basePath")
    if isinstance(bp, str) and bp.strip():
        bps.append(bp.rstrip("/"))
    for srv in (spec.get("servers") or []):
        url = srv.get("url") if isinstance(srv, dict) else None
        if isinstance(url, str) and url.strip():
            try:
                path = urlsplit(url).path if "://" in url else url
            except Exception:  # noqa: BLE001
                path = url
            path = (path or "").rstrip("/")
            if path and path not in bps:
                bps.append(path)
    return bps or [""]


def explode_openapi(spec: dict) -> list:
    """Explode an OpenAPI/Swagger (v2 or v3) document into surface items: one `api-operation` per
    path x method, and one `param` per documented parameter (query/path/header/cookie/body) attributed to its
    operation, carrying any OAuth2 scope. Deterministic; tolerant of partial specs; follows local $refs for
    parameters + request-body schemas. Pure (no I/O)."""
    items = []
    if not isinstance(spec, dict):
        return items
    root = spec
    paths = spec.get("paths")
    if not isinstance(paths, dict):
        return items
    base_prefixes = _openapi_base_paths(spec)

    def _param_items(plist, op_label, scope_s):
        for p in (plist or []):
            if isinstance(p, dict) and "$ref" in p:
                p = _resolve_ref(root, p["$ref"]) or {}
            if not isinstance(p, dict):
                continue
            name = str(p.get("name") or "").strip()
            where = str(p.get("in") or "").strip()
            if where == "body":
                # v2 body parameter: explode the schema's top-level properties as body params
                for pn in _schema_prop_names(p.get("schema") or {}, root):
                    items.append({"kind": "param",
                                  "value": f"{pn} in:body @ {op_label}{scope_s}",
                                  "discovered_by": "content-discovery:api-spec"})
                continue
            if not name:
                continue
            loc = f" in:{where}" if where else ""
            items.append({"kind": "param", "value": f"{name}{loc} @ {op_label}{scope_s}",
                          "discovered_by": "content-discovery:api-spec"})

    for raw_path, ops in paths.items():
        if not isinstance(ops, dict):
            continue
        shared_params = ops.get("parameters") if isinstance(ops.get("parameters"), list) else []
        for method, op in ops.items():
            if method.lower() not in _SPEC_HTTP_METHODS:
                continue
            op = op if isinstance(op, dict) else {}
            for prefix in base_prefixes:
                full = f"{prefix}{raw_path}" if prefix else str(raw_path)
                scopes = _op_scopes(op, root)
                scope_s = f" [scope: {', '.join(scopes)}]" if scopes else ""
                op_label = f"{method.upper()} {full}"
                items.append({"kind": "api-operation", "value": f"{op_label}{scope_s}",
                              "discovered_by": "content-discovery:api-spec"})
                _param_items(list(shared_params) + list(op.get("parameters") or []), op_label, scope_s)
                # v3 requestBody schema props -> body params
                rb = op.get("requestBody")
                if isinstance(rb, dict):
                    if "$ref" in rb:
                        rb = _resolve_ref(root, rb["$ref"]) or {}
                    for _mt, media in (rb.get("content") or {}).items():
                        if isinstance(media, dict):
                            for pn in _schema_prop_names(media.get("schema") or {}, root):
                                items.append({"kind": "param",
                                              "value": f"{pn} in:body @ {op_label}{scope_s}",
                                              "discovered_by": "content-discovery:api-spec"})
    return items


# GraphQL SDL field parsing: a field is `name(arg: T, ...): ReturnType` or `name: ReturnType` inside a
# `type Query|Mutation|Subscription { ... }` block. The root operation TYPE NAMES can be remapped by a
# `schema { query: X mutation: Y }` block, so we honor that before scanning the type blocks.
_GQL_BLOCK_RE = re.compile(r"\btype\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:implements[^{]*)?\{", re.IGNORECASE)
_GQL_SCHEMA_RE = re.compile(r"\bschema\s*\{([^}]*)\}", re.IGNORECASE | re.DOTALL)
_GQL_FIELD_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\s*(\(([^)]*)\))?\s*:", re.DOTALL)
_GQL_ARG_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\s*:", re.DOTALL)


def _gql_root_type_names(text: str) -> dict:
    """Map 'query'/'mutation'/'subscription' -> the SDL type name backing each (default Query/Mutation/
    Subscription), honoring an explicit `schema { ... }` remap."""
    roots = {"query": "Query", "mutation": "Mutation", "subscription": "Subscription"}
    m = _GQL_SCHEMA_RE.search(text or "")
    if m:
        for op, tn in re.findall(r"(query|mutation|subscription)\s*:\s*([A-Za-z_][A-Za-z0-9_]*)",
                                 m.group(1), re.IGNORECASE):
            roots[op.lower()] = tn
    return roots


def _gql_extract_block(text: str, type_name: str) -> str:
    """The brace-balanced body of `type <type_name> { ... }`, or '' when absent. Handles nested braces."""
    for m in _GQL_BLOCK_RE.finditer(text or ""):
        if m.group(1) != type_name:
            continue
        i = m.end()  # just past the opening brace
        depth = 1
        while i < len(text) and depth:
            ch = text[i]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
            i += 1
        return text[m.end(): i - 1]
    return ""


def explode_graphql_sdl(text: str) -> list:
    """Explode a GraphQL SDL schema into surface items: one `api-operation` per root field
    (Query/Mutation/Subscription), one `param` per field argument attributed to that operation. Deterministic,
    regex-based (stdlib only); tolerant of comments/descriptions. Pure (no I/O)."""
    items = []
    if not text or not str(text).strip():
        return items
    roots = _gql_root_type_names(text)
    for op_kind, type_name in roots.items():
        body = _gql_extract_block(text, type_name)
        if not body:
            continue
        # strip triple-quoted descriptions so they don't trip the field regex
        body = re.sub(r'"""(?:.|\n)*?"""', " ", body)
        for fm in _GQL_FIELD_RE.finditer(body):
            fname = fm.group(1)
            if fname in ("query", "mutation", "subscription") and op_kind == fname:
                continue
            args_raw = fm.group(3) or ""
            op_label = f"{op_kind} {fname}"
            items.append({"kind": "api-operation",
                          "value": f"graphql {op_label}",
                          "discovered_by": "content-discovery:api-spec"})
            for am in _GQL_ARG_RE.finditer(args_raw):
                items.append({"kind": "param",
                              "value": f"{am.group(1)} in:arg @ graphql {op_label}",
                              "discovered_by": "content-discovery:api-spec"})
    return items


def explode_graphql_introspection(doc: dict) -> list:
    """Explode a GraphQL INTROSPECTION result (the `__type`/`__schema` JSON a `{__schema{...}}` query returns)
    into the same surface items as the SDL path. Handles the raw `__schema` object or a `{data:{__schema}}`
    envelope. Pure (no I/O)."""
    items = []
    if not isinstance(doc, dict):
        return items
    schema = doc.get("__schema")
    if schema is None and isinstance(doc.get("data"), dict):
        schema = doc["data"].get("__schema")
    if not isinstance(schema, dict):
        return items
    types = {t.get("name"): t for t in (schema.get("types") or []) if isinstance(t, dict) and t.get("name")}
    roots = {}
    for op_kind, key in (("query", "queryType"), ("mutation", "mutationType"),
                         ("subscription", "subscriptionType")):
        rt = schema.get(key)
        if isinstance(rt, dict) and rt.get("name"):
            roots[op_kind] = rt["name"]
    for op_kind, type_name in roots.items():
        t = types.get(type_name) or {}
        for fld in (t.get("fields") or []):
            if not isinstance(fld, dict) or not fld.get("name"):
                continue
            op_label = f"{op_kind} {fld['name']}"
            items.append({"kind": "api-operation", "value": f"graphql {op_label}",
                          "discovered_by": "content-discovery:api-spec"})
            for arg in (fld.get("args") or []):
                if isinstance(arg, dict) and arg.get("name"):
                    items.append({"kind": "param",
                                  "value": f"{arg['name']} in:arg @ graphql {op_label}",
                                  "discovered_by": "content-discovery:api-spec"})
    return items


def _detect_spec_kind(path: Path, data, text: str) -> str:
    """Classify a discovered spec artifact: 'openapi' | 'graphql-introspection' | 'graphql-sdl' | '' (none).
    Prefers structural signals over the file extension so a mis-named file is still exploded correctly."""
    if isinstance(data, dict):
        if data.get("openapi") or data.get("swagger") or isinstance(data.get("paths"), dict):
            return "openapi"
        if data.get("__schema") or (isinstance(data.get("data"), dict) and data["data"].get("__schema")):
            return "graphql-introspection"
    if path.suffix.lower() in (".graphql", ".graphqls", ".gql"):
        return "graphql-sdl"
    if text and re.search(r"\btype\s+(Query|Mutation|Subscription)\b", text):
        return "graphql-sdl"
    return ""


def _discover_spec_files(eng: Path) -> list:
    """Spec artifacts content-discovery emitted, as sorted unique Paths: everything under the api_specs/
    dir(s) with a spec extension, plus the conventional well-known names. Best-effort (missing = none)."""
    out, seen = [], set()

    def _add(p: Path):
        try:
            rp = p.resolve()
        except Exception:  # noqa: BLE001
            rp = p
        if p.is_file() and p.suffix.lower() in _SPEC_EXTS and str(rp) not in seen:
            seen.add(str(rp))
            out.append(p)

    for g in _SPEC_GLOBS:
        for p in sorted(eng.glob(g)):
            _add(p)
    for rel in _SPEC_WELL_KNOWN:
        _add(eng / rel)
    return out


def load_spec_surfaces(eng: Path, warn: bool = True) -> list:
    """Enumerate surface items by EXPLODING every in-scope API spec content-discovery discovered (best-effort;
    missing = []). Reads OpenAPI/Swagger (v2/v3; JSON always, YAML via PyYAML-or-the-stdlib-subset-parser) and
    GraphQL (SDL + introspection), exploding each documented operation x method x parameter (+ scope) into
    first-class `api-operation` / `param` surface elements — so the FULL spec'd surface (often 10-100x the
    crawlable surface) is gated, not just the crawled URLs. A YAML spec that neither PyYAML nor the subset
    parser can read is skipped WITH a stderr note (never silently)."""
    items = []
    for path in _discover_spec_files(eng):
        text, data = _load_spec_text(path)
        kind = _detect_spec_kind(path, data, text)
        if kind == "openapi":
            items += explode_openapi(data)
        elif kind == "graphql-introspection":
            items += explode_graphql_introspection(data)
        elif kind == "graphql-sdl":
            items += explode_graphql_sdl(text)
        elif data is None and path.suffix.lower() in (".yaml", ".yml", ".json") and warn:
            print(f"[surface] SKIPPED unparseable API spec {path} — could not parse as JSON/YAML "
                  f"(install PyYAML or emit the JSON form of the spec so its surface is exploded, not dropped)",
                  file=sys.stderr)
    return items


# ------------------------------- element-level precondition staleness (invalidation axes) ------------------ #
# A surface element is marked `tested` UNDER a set of preconditions — which identity, which tech fingerprint,
# which entry point, which auth state — recorded in its optional `tested_under`. When one of those
# preconditions changes mid-engagement (a SECOND identity is captured so the session goes multi-identity, or
# a component version drifts per surface_diff tech-drift), a negative recorded under the OLD precondition is
# STALE: it was a true negative for identity A, but says nothing about identity B. `restale` re-opens EXACTLY
# those elements (tested -> discovered) so they are re-tested under the new precondition — the recorded
# single-identity-param gap (a param tested as one identity that a second identity would invalidate).
#
# RECALL-POSITIVE INVARIANT: restale ONLY ever moves `tested` -> `discovered` (it adds work). It never marks
# an element covered, never skips a class, never lowers the recall floor. It is ADDITIVE TO reconverge's
# whole-CLASS re-open — never a replacement — so an element with NO recorded precondition for an axis is
# deliberately LEFT to that broader class re-open. `tested_under` is an invalidation key ONLY; it is NEVER a
# reason to SUPPRESS a reconverge class re-open ("confirmed negative" never skips a class).
_UNDER_AXES = ("identity", "tech_fingerprint", "entry_point", "auth_state")
# CLI short aliases for the `--under identity=A,tech=nextjs@14.1,entry=/api,auth=cookie` keys.
_UNDER_ALIASES = {
    "identity": "identity",
    "tech": "tech_fingerprint", "tech_fingerprint": "tech_fingerprint",
    "entry": "entry_point", "entry_point": "entry_point",
    "auth": "auth_state", "auth_state": "auth_state",
}


def parse_under(spec: str) -> dict:
    """Parse a `--under identity=A,tech=nextjs@14.1,entry=/api,auth=cookie` k=v CSV into a `tested_under`
    dict keyed by canonical axis name (identity / tech_fingerprint / entry_point / auth_state). Unknown keys
    and empty values are dropped; a blank spec -> {}. Pure (no I/O)."""
    out: dict = {}
    for tok in str(spec or "").split(","):
        tok = tok.strip()
        if not tok or "=" not in tok:
            continue
        k, _sep, v = tok.partition("=")
        axis = _UNDER_ALIASES.get(k.strip().lower())
        v = v.strip()
        if axis and v:
            out[axis] = v
    return out


def resolve_axis(axis: str) -> str:
    """Canonicalize an axis name/alias (tech -> tech_fingerprint, entry -> entry_point, auth -> auth_state);
    an already-canonical or unknown name is returned unchanged. Pure."""
    a = str(axis or "").strip().lower()
    return _UNDER_ALIASES.get(a, a)


def restale(led: dict, axis: str, new_value: str):
    """Re-open (tested -> discovered) EXACTLY the elements whose recorded `tested_under[axis]` no longer
    matches `new_value`. Pure: mutates `led` in place and returns (led, changed_ids).

    An element is restaled iff ALL hold:
      * status == 'tested'                    — restale ONLY ever ADDS work; it never touches a
                                                discovered/skipped/n-a element, so it can NEVER mark
                                                anything covered or lower the recall floor;
      * it RECORDED this axis in tested_under — we actually KNOW the precondition it was tested under;
      * that recorded value != new_value      — the precondition changed, so the negative is now stale.
    An element with NO recorded precondition for this axis is deliberately LEFT ALONE: it is covered by
    reconverge's whole-CLASS re-open (restale is additive to that, never a replacement, and `tested_under`
    is never a reason to SKIP a class re-open). The flip sets reason='stale: <axis> <old>->(new)'.
    `axis` is canonicalized (tech/entry/auth aliases accepted)."""
    axis = resolve_axis(axis)
    changed = []
    for s in led.get("surfaces", []) or []:
        if s.get("status") != "tested":
            continue
        tu = s.get("tested_under") or {}
        if axis not in tu:
            continue
        old = tu.get(axis)
        if old == new_value:
            continue
        s["status"] = _OPEN_STATUS  # 'discovered' — back in the untested queue (recall-positive: adds work)
        s["reason"] = f"stale: {axis} {old}→{new_value}"
        changed.append(s.get("id"))
    return led, changed


def mark(eng: Path, sid: str, status: str, by: str, reason: str, under: dict | None = None):
    p = eng / LEDGER_NAME
    # Lock the read-modify-write so concurrent --mark calls (one per wave subagent) can't clobber each
    # other: the load happens INSIDE the lock, after any prior writer has committed.
    with _FileLock(p):
        led = _read_json(p)
        if not led:
            sys.exit(f"[!] no {LEDGER_NAME} in {eng} (run --plan first)")
        hit = None
        for s in led["surfaces"]:
            if s["id"] == sid or s.get("value") == sid:
                hit = s
                break
        if not hit:
            sys.exit(f"[!] surface not found: {sid}")
        hit["status"] = status
        if by:
            hit.setdefault("consumed_by", [])
            if by not in hit["consumed_by"]:
                hit["consumed_by"].append(by)
        if reason:
            hit["reason"] = reason
        if under:
            # record (merge per-axis) the preconditions this element was tested UNDER, so a later --restale
            # on a changed axis can re-open exactly the negatives that precondition invalidated.
            merged = {**(hit.get("tested_under") or {}), **under}
            hit["tested_under"] = {k: v for k, v in merged.items() if k in _UNDER_AXES and v}
        led["generated_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
        atomic_write(p, json.dumps(led, indent=2))
    print(f"marked {sid} -> {status}")
    return 0


def restale_cli(eng: Path, spec: str, as_json: bool = False) -> int:
    """CLI for `--restale AXIS=NEW`: lock-safe re-open of the elements tested under a now-stale precondition.
    `AXIS` accepts the canonical names or the short aliases (tech/entry/auth). Recall-positive: only ever
    moves tested -> discovered."""
    if "=" not in spec:
        sys.exit(f"[!] --restale must be AXIS=NEW, got {spec!r} "
                 f"(axes: {', '.join(_UNDER_AXES)}; aliases: tech/entry/auth)")
    k, _sep, v = spec.partition("=")
    axis = resolve_axis(k)
    new_value = v.strip()
    box = {"changed": []}

    def _mut(led):
        _led, changed = restale(led, axis, new_value)
        box["changed"] = changed
        return _led

    out = update_ledger(eng, _mut)
    changed = box["changed"]
    if out is None:
        if as_json:
            print(json.dumps({"engagement": str(eng), "axis": axis, "new_value": new_value,
                              "restaled": 0, "messages": [f"no {LEDGER_NAME}"]}))
        else:
            print(f"no {LEDGER_NAME} in {eng} — nothing to restale")
        return 0
    if as_json:
        print(json.dumps({"engagement": str(eng), "axis": axis, "new_value": new_value,
                          "restaled": len(changed), "changed_ids": changed}, indent=2))
    else:
        print(f"restaled {len(changed)} element(s) on {axis}->{new_value} "
              f"(tested -> discovered; re-test under the new precondition)")
        for cid in changed:
            print(f"  - re-opened {cid}")
    return 0


def update_ledger(eng: Path, mutate):
    """Merge-safe read-modify-write of surface_ledger.json — the concurrent WAVE-MERGE path.

    Acquires the per-file lock, reads the CURRENT on-disk ledger (so a parallel writer's just-committed
    mark is seen, never clobbered), applies ``mutate(led)`` (edit the dict in place or return a
    replacement), refreshes ``generated_at``, then ``atomic_write``s. Returns the written ledger, or None
    when no ledger exists / it is unreadable. Public + ADDITIVE: the existing writers (``mark`` and the
    ``--plan`` merge) keep their signatures and are already lock-safe; the engine-core wave-merge folds a
    wave's newly-discovered surface in race-free with ``update_ledger(eng, lambda led: merge_plan(led, items))``."""
    p = Path(eng) / LEDGER_NAME
    with _FileLock(p):
        led = _read_json(p)
        if not led:
            return None
        out = mutate(led)
        if out is None:
            out = led
        out.pop("_last_merge_added", None)   # merge_plan's transient counter never persists to disk
        out["generated_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
        atomic_write(p, json.dumps(out, indent=2))
        return out


# ------------------------------- per-element VALUE tag (asset_value) ------------------------------- #
# ADDITIVE, ORDER + DEPTH-BUDGET ONLY. When the engagement has a post-recon VALUE model
# (<eng>/target_model.json), `--plan` stamps each surface element's OPTIONAL `asset_value` object
# ({tier,score,signals,confidence,rationale[,data_classes]}) so the strategist + host-ranking can hunt a
# high-value element's class SOONER / DEEPER. It is derived two ways: (1) copy the value object of a
# target_model crown-jewel / sensitive-flow whose surface_ref the element matches; else (2) derive it from
# the element string's NEUTRAL-LEXICON cues via value_rank.score(). IRON INVARIANT: this NEVER changes an
# element's status / routed_to / consumed_by, never marks anything tested/skipped, writes no ledger
# (coverage.py is the sole ledger owner), and can never lower the recall floor — a bad/empty value model
# only wastes ordering budget. Absent target_model => NO asset_value is written and the ledger is
# byte-identical to the legacy (value-less) one.
_ASSET_VALUE_KEYS = ("tier", "score", "data_classes", "signals", "confidence", "rationale")
_TIER_BAND_SCORE = {"crown-jewel": 70, "sensitive": 45, "standard": 20, "low": 0}
_VALUE_TOOLS = None


def _value_tools():
    """Best-effort lazy import of value_rank (the scorer) + target_model (its neutral lexicon), for the
    asset_value tag only. Returns (value_rank_or_None, target_model_or_None); cached. Import-only (no I/O).
    When value_rank can't be imported, asset_value stamping degrades to copy-only / skip — it NEVER crashes
    --plan (the legacy, value-less ledger is produced instead)."""
    global _VALUE_TOOLS
    if _VALUE_TOOLS is not None:
        return _VALUE_TOOLS
    here = Path(__file__).resolve().parent

    def _imp(name):
        try:
            return __import__(name)
        except Exception:  # noqa: BLE001 - fall through to a path-load
            try:
                import importlib.util as _ilu
                p = here / f"{name}.py"
                if not p.is_file():
                    return None
                spec = _ilu.spec_from_file_location(f"rs_{name}", str(p))
                mod = _ilu.module_from_spec(spec)
                spec.loader.exec_module(mod)
                return mod
            except Exception:  # noqa: BLE001
                return None

    _VALUE_TOOLS = (_imp("value_rank"), _imp("target_model"))
    return _VALUE_TOOLS


def _norm_ref(s) -> str:
    return str(s or "").strip().lower()


def _band_score(tier) -> int:
    """A representative 0-100 score for an ordinal value tier (the band floor), so a tier-only match (a
    sensitive-flow's value_tier) still gives host-ranking a number to weigh. Pure."""
    return _TIER_BAND_SCORE.get(_norm_ref(tier), 0)


def _vscore(vobj) -> int:
    """The comparable score of a value object: its explicit `score`, else the band floor of its `tier`."""
    if not isinstance(vobj, dict):
        return 0
    s = vobj.get("score")
    if isinstance(s, (int, float)):
        return int(s)
    return _band_score(vobj.get("tier"))


def _shape_value(vobj) -> dict | None:
    """Filter a value object down to the schema-allowed asset_value keys. None when nothing usable."""
    if not isinstance(vobj, dict):
        return None
    out = {k: vobj[k] for k in _ASSET_VALUE_KEYS if k in vobj and vobj[k] not in (None, "", [])}
    return out or None


def _match_keys(value) -> list:
    """Normalized strings an element value (or a target_model surface_ref) can be matched by: the raw
    string, its path-after-@ (an attributed param `name@/path`), and its URL/endpoint path. De-duped,
    lower-cased. Pure (no I/O). Used for BOTH the ledger element and the ref, so the index intersects."""
    out, seen = [], set()

    def _push(x):
        x = _norm_ref(x)
        if x and x not in seen:
            seen.add(x)
            out.append(x)

    v = str(value or "").strip()
    _push(v)
    if "@" in v:
        _push(v.rsplit("@", 1)[-1])
    path, _ = _path_and_params(v)
    if path:
        _push(path)
    return out


def _flow_value(sf: dict) -> dict | None:
    """Synthesize an asset_value from a sensitive_flow (which carries only an ordinal value_tier): tier +
    the band-floor score (so host-ranking has a number) + a flow-kind signal. None for a flow with no tier."""
    tier = sf.get("value_tier")
    if not tier:
        return None
    vobj = {"tier": tier, "score": _band_score(tier), "confidence": "medium",
            "rationale": f"matched sensitive flow {sf.get('id','')}: {str(sf.get('name',''))[:120]}".strip()}
    kind = sf.get("kind")
    if kind:
        vobj["signals"] = [f"flow:{kind}"]
    return vobj


def build_value_index(target_model) -> dict:
    """{normalized surface_ref/asset_ref/path -> asset_value object} from a target_model's crown_jewels
    (their full value object) and sensitive_flows (synthesized from value_tier). On a ref collision the
    HIGHER-scored value wins (a crown jewel's real score beats a flow's banded one). Pure (no I/O)."""
    idx: dict = {}

    def _put(ref, vobj):
        if not vobj:
            return
        for k in _match_keys(ref):
            prev = idx.get(k)
            if prev is None or _vscore(vobj) > _vscore(prev):
                idx[k] = vobj

    tm = target_model if isinstance(target_model, dict) else {}
    for cj in (tm.get("crown_jewels") or []):
        if not isinstance(cj, dict):
            continue
        vobj = _shape_value(cj.get("value"))
        if not vobj:
            continue
        for ref in list(cj.get("surface_refs") or []) + [cj.get("asset_ref"), cj.get("name")]:
            _put(ref, vobj)
    for sf in (tm.get("sensitive_flows") or []):
        if not isinstance(sf, dict):
            continue
        vobj = _flow_value(sf)
        if not vobj:
            continue
        for ref in list(sf.get("surface_refs") or []) + [sf.get("name")]:
            _put(ref, vobj)
    return idx


def _derive_value(value, vr, tm) -> dict | None:
    """Derive an asset_value for an element the target_model named no ref for, from its NEUTRAL-LEXICON cues
    (data classes + trust boundary) scored by value_rank.score(). None when value_rank is unavailable."""
    if vr is None:
        return None
    classes = tm._classes_in(value) if tm is not None else []
    boundary = tm._boundary_in(value) if tm is not None else None
    rec = {"id": str(value or ""), "data_classes": classes, "trust_boundary": boundary}
    s = vr.score(rec)
    vobj = {"tier": s["tier"], "score": s["score"], "confidence": "low", "rationale": s["rationale"]}
    dcl = sorted({c for c in classes})
    if dcl:
        vobj["data_classes"] = dcl
    sig = [f"data:{c}" for c in dcl]
    if boundary:
        sig.append(f"boundary:{boundary}")
    if sig:
        vobj["signals"] = sig[:8]
    return vobj


def stamp_asset_values(led: dict, target_model, *, vr=None, tm=None) -> int:
    """Stamp every surface element's OPTIONAL `asset_value` (ADDITIVE, ORDER + DEPTH only). For each element:
    (1) if its value matches a target_model crown-jewel / sensitive-flow surface_ref, copy that value object
    (highest-scored wins); else (2) derive it from the element string's neutral-lexicon cues via
    value_rank.score(). NEVER touches status / routed_to / consumed_by, never a skip, idempotent (recomputed
    each run). Mutates `led` in place; returns the count of elements stamped. Pure (no I/O)."""
    if vr is None or tm is None:
        _vr, _tm = _value_tools()
        vr = vr if vr is not None else _vr
        tm = tm if tm is not None else _tm
    idx = build_value_index(target_model)
    stamped = 0
    for s in (led.get("surfaces") or []):
        if not isinstance(s, dict):
            continue
        vobj = None
        for k in _match_keys(s.get("value")):
            cand = idx.get(k)
            if cand is not None and (vobj is None or _vscore(cand) > _vscore(vobj)):
                vobj = cand
        if vobj is None:
            vobj = _derive_value(s.get("value"), vr, tm)
        if vobj:
            # purely additive: set ONLY the asset_value tag, nothing else on the element changes.
            s["asset_value"] = dict(vobj)
            stamped += 1
    return stamped


def stamp_from_engagement(eng, led: dict) -> int:
    """Best-effort: if <eng>/target_model.json exists, stamp the ledger's asset_value tags (ADDITIVE).
    Absent target_model => stamps NOTHING (the ledger stays byte-identical to the legacy value-less one).
    Never raises — a value-model problem must never take --plan down."""
    try:
        tm_path = Path(eng) / TARGET_MODEL_NAME
        if not tm_path.is_file():
            return 0
        model = _read_json(tm_path)
        if not isinstance(model, dict):
            return 0
        return stamp_asset_values(led, model)
    except Exception:  # noqa: BLE001
        return 0


def selftest() -> None:
    # routing
    assert "sqli" in route_surface("param") and route_surface("param")
    assert route_surface("identity") == ["authz", "api"]
    assert route_surface("unknown-kind") == []

    # partition: an out-of-enum kind (e.g. the inbox `content` surface) is REJECTED, not folded as n/a.
    good, bad = partition_items([
        {"kind": "param", "value": "q"},
        {"kind": "content", "value": "/sitemap.xml"},        # not a surface-ledger kind -> rejected
        {"kind": "param", "value": ""},                      # empty value -> rejected
    ])
    assert [g["value"] for g in good] == ["q"], good
    assert {b.get("kind") for b in bad} == {"content", "param"}, bad
    assert all(b.get("_reject_reason") for b in bad)

    # plan: routed element -> discovered; de-dupe; an invalid kind is dropped (not added as n/a)
    led = plan_from_items("demo", [
        {"kind": "param", "value": "q", "discovered_by": "content-discovery"},
        {"kind": "param", "value": "q"},                     # dup -> dropped
        {"kind": "identity", "value": "userA"},
        {"kind": "misc", "value": "unroutable"},             # invalid kind -> REJECTED
    ], warn=False)
    ids = {s["id"] for s in led["surfaces"]}
    assert len(ids) == 2, led
    byval = {s["value"]: s for s in led["surfaces"]}
    assert byval["q"]["status"] == "discovered" and byval["q"]["routed_to"]
    assert "unroutable" not in byval, "an invalid kind must not enter the ledger"

    # the VALID_KINDS constant must track the schema enum (drift guard)
    try:
        import json as _json
        _sp = Path(__file__).resolve().parent.parent / "skills" / "_contract" / "surface_ledger.schema.json"
        _enum = set(_json.loads(_sp.read_text(encoding="utf-8"))["$defs"]["surface"]["properties"]["kind"]["enum"])
        assert set(VALID_KINDS) == _enum, (set(VALID_KINDS) ^ _enum)
    except FileNotFoundError:  # pragma: no cover - schema always present in-repo
        pass

    # validate: a discovered routed surface is a gap
    ok, _l, msgs = validate(led)
    assert not ok and any("untested surface" in m for m in msgs)

    # mark every discovered element tested -> clean (n/a is fine)
    for s in led["surfaces"]:
        if s["status"] == "discovered":
            s["status"] = "tested"
    ok, _l, _m = validate(led)
    assert ok, _m

    # skipped without reason -> gap; with reason -> clean
    byval["q"]["status"] = "skipped"; byval["q"]["reason"] = ""
    assert not validate(led)[0]
    byval["q"]["reason"] = "login form param, auth class owns it"
    assert validate(led)[0]

    # surface_gaps mirrors validate's untested finding for the recall audit
    led2 = plan_from_items("demo", [{"kind": "param", "value": "id"}])
    g = surface_gaps(led2)
    assert g and g[0]["type"] == "untested-surface" and g[0]["severity"] == "high"

    # param->endpoint attribution: the SAME name on two endpoints is two DISTINCT surface elements.
    _p1, _n1 = _path_and_params("/_next/image?url=x&w=64")
    assert _p1 == "/_next/image" and _n1 == ["url", "w"], (_p1, _n1)
    assert _attr_param("url", "/_next/image") == "url@/_next/image"
    assert _attr_param("url", "https://h/a?x=1") == "url@/a"
    led_attr = plan_from_items("demo", [{"kind": "param", "value": "url@/_next/image"},
                                        {"kind": "param", "value": "url@/other"}])
    assert len({s["id"] for s in led_attr["surfaces"]}) == 2, "attributed params must not collapse"

    # content-kind discoveries route BACK to content-discovery (fix #5), never into the ledger.
    assert followup_route("content") == "content-discovery" and followup_route("param") is None
    rr = content_reroutes([{"kind": "content", "value": "/sitemap.xml", "discovered_by": "hunt"},
                           {"kind": "param", "value": "q"}])
    assert len(rr) == 1 and rr[0]["route_to"] == "content-discovery" and rr[0]["value"] == "/sitemap.xml"
    assert "content" not in VALID_KINDS, "content stays out of the testable surface-kind enum"

    # subdomain follow-up reroutes (G2): a non-live, non-oos subdomain routes BACK to host-discovery; a live
    # or out-of-scope one does not (it's accounted for elsewhere). `subdomain` stays out of the testable enum.
    assert followup_route("subdomain") == "host-discovery"
    assert "subdomain" not in VALID_KINDS, "subdomain stays out of the testable surface-kind enum"
    sr = subdomain_reroutes(["a.acme.com", "b.acme.com", "legacy.acme.com", {"host": "oldapp.acme.com"}],
                            live_hosts=["https://a.acme.com"], out_of_scope=["b.acme.com"])
    sr_vals = {d["value"] for d in sr}
    assert sr_vals == {"legacy.acme.com", "oldapp.acme.com"}, sr_vals
    assert all(d["route_to"] == "host-discovery" and d["kind"] == "subdomain" for d in sr)

    # empty ledger: lenient normally, a gap under --strict
    assert validate({"surfaces": []})[0] is True
    assert validate({"surfaces": []}, strict=True)[0] is False

    # merge_plan (idempotent universal emission): preserves progress, adds only new elements.
    base = plan_from_items("demo", [{"kind": "param", "value": "q"}, {"kind": "param", "value": "id"}])
    base["surfaces"][0]["status"] = "tested"            # q was tested
    base["surfaces"][0].setdefault("consumed_by", []).append("sqli")
    merged = merge_plan(base, [{"kind": "param", "value": "q"},           # already present -> untouched
                               {"kind": "param", "value": "id"},          # already present -> untouched
                               {"kind": "identity", "value": "userB"}])   # NEW -> appended as discovered
    assert merged["_last_merge_added"] == 1, merged.get("_last_merge_added")
    bv = {s["value"]: s for s in merged["surfaces"]}
    assert bv["q"]["status"] == "tested" and "sqli" in bv["q"]["consumed_by"], "progress must survive re-plan"
    assert bv["userB"]["status"] == "discovered" and bv["userB"]["routed_to"]
    assert len(merged["surfaces"]) == 3
    # re-merging the SAME items adds nothing (idempotent).
    again = merge_plan(merged, [{"kind": "param", "value": "q"}])
    assert again["_last_merge_added"] == 0

    # --- white-box / source surface (code-audit) ---
    # the three source kinds route to the code-audit consumer (and are in the schema enum via the drift guard)
    assert route_surface("entry-point") == ["code-audit"]
    assert route_surface("source-lead") == ["code-audit"]
    assert route_surface("high-risk-file") == ["code-audit"]
    assert {"entry-point", "source-lead", "high-risk-file"}.issubset(VALID_KINDS)
    # the two first-class enumerated white-box surfaces grep can't see (state-op / authz-route) route to
    # the same code-audit consumer and are in the kind enum (drift-guarded against the schema above).
    assert route_surface("state-op") == ["code-audit"]
    assert route_surface("authz-route") == ["code-audit"]
    assert {"state-op", "authz-route"}.issubset(VALID_KINDS)
    _invp = plan_from_items("demo", [{"kind": "state-op", "value": "redeem [inv: single-use] @ c.py:9"},
                                     {"kind": "authz-route", "value": "POST /admin/import [priv: admin] @ a.py:4"}])
    assert all(s["routed_to"] == ["code-audit"] for s in _invp["surfaces"]) and len(_invp["surfaces"]) == 2
    assert not validate(_invp, routed_to="code-audit")[0]  # fresh -> an untested code-audit gap until closed
    # the three compositional-family enumerated surfaces (§3d/§3f/§3e) route to code-audit and are in the enum
    assert route_surface("multiplex-seam") == ["code-audit"]
    assert route_surface("dispatch-site") == ["code-audit"]
    assert route_surface("cache-rw") == ["code-audit"]
    assert {"multiplex-seam", "dispatch-site", "cache-rw"}.issubset(VALID_KINDS)
    _famp = plan_from_items("demo", [{"kind": "multiplex-seam", "value": "/batch [validate:ep vs execute:ep2] @ b.py:7"},
                                     {"kind": "dispatch-site", "value": "do_action [name<-post_status] @ h.py:3"},
                                     {"kind": "cache-rw", "value": "WP_Post [key:id scope:request] @ c.py:5"}])
    assert all(s["routed_to"] == ["code-audit"] for s in _famp["surfaces"]) and len(_famp["surfaces"]) == 3

    # a mixed ledger: an untested black-box param AND an untested source-lead. Scoping validate to
    # code-audit gates ONLY its slice (the param gap is a sibling's problem, not code-audit's).
    mixed = plan_from_items("demo", [{"kind": "param", "value": "q"},
                                     {"kind": "entry-point", "value": "handler @ app.py:10"},
                                     {"kind": "source-lead", "value": "sa-001 sqli @ db.py:20"}])
    ca_only = _routed_subset(mixed["surfaces"], "code-audit")
    assert {s["kind"] for s in ca_only} == {"entry-point", "source-lead"}, ca_only
    # whole-ledger validate fails (param untested); code-audit-scoped validate fails on ITS own gaps only
    assert not validate(mixed)[0]
    ok_ca, _l, msgs_ca = validate(mixed, routed_to="code-audit")
    assert not ok_ca and all("param:" not in m for m in msgs_ca), msgs_ca
    # close the code-audit slice -> its scoped validate passes even while the param stays discovered
    for s in mixed["surfaces"]:
        if "code-audit" in (s.get("routed_to") or []):
            s["status"] = "tested"
    assert validate(mixed, routed_to="code-audit")[0]
    assert not validate(mixed)[0]  # the untested param still fails the whole-ledger gate

    # coverage_stats: honest figures + partial-coverage visibility (pct<100 while a gap is open)
    cov = coverage_stats(mixed, routed_to="code-audit")
    assert cov["total"] == 2 and cov["closed"] == 2 and cov["open_gaps"] == 0 and cov["pct"] == 100, cov
    part = plan_from_items("demo", [{"kind": "source-lead", "value": "sa-001 x @ a.py:1"},
                                    {"kind": "source-lead", "value": "sa-002 y @ b.py:2"}])
    part["surfaces"][0]["status"] = "tested"
    cp = coverage_stats(part, routed_to="code-audit")
    assert cp["pct"] == 50 and cp["open_gaps"] == 1, cp

    # --- per-ELEMENT x per-CLASS breadth view (R2: breadth closes per class, not on the first consumer) ---
    _bl = plan_from_items("demo", [{"kind": "param", "value": "id@/a"},
                                   {"kind": "param", "value": "q@/a"},
                                   {"kind": "api-operation", "value": "GET /v1/pets"}])
    for s in _bl["surfaces"]:
        if s["value"] == "id@/a":
            s["status"] = "tested"            # id@/a was tested BY sqli only (consumed_by records who)
            s.setdefault("consumed_by", []).append("sqli")
    ubc = untested_by_category(_bl)
    assert "q@/a" in ubc.get("sqli", []) and "id@/a" not in ubc.get("sqli", []), ubc  # sqli consumed id@/a
    # R2: id@/a is STILL owed to its other routed classes (xss, ssrf, ...) — the first consumer (sqli) no
    # longer closes it for the whole family. This is exactly the leak the per-class view fixes.
    assert "id@/a" in ubc.get("xss", []) and "id@/a" in ubc.get("ssrf", []), ubc
    assert "GET /v1/pets" in ubc.get("api", []), ubc
    # close every element for every routed class (consumed_by covers all routes) -> no breadth gaps.
    for s in _bl["surfaces"]:
        s["status"] = "tested"
        s["consumed_by"] = list(s.get("routed_to") or [])
    assert untested_by_category(_bl) == {}, "every element consumed by every routed class -> no breadth gaps"

    # --- API-SPEC EXPLOSION: OpenAPI (v3 + v2) + GraphQL (SDL + introspection) ---
    _get_op = {"security": [{"oauth": ["read:pets"]}],
               "parameters": [{"name": "fields", "in": "query"}]}
    _post_op = {"requestBody": {"content": {"application/json":
                {"schema": {"properties": {"name": {}, "tag": {}}}}}}}
    oas3 = {"openapi": "3.0.0", "servers": [{"url": "https://api.x/v1"}],
            "paths": {"/pets/{id}": {"parameters": [{"name": "id", "in": "path"}],
                                     "get": _get_op, "post": _post_op}}}
    ex = explode_openapi(oas3)
    vals = {i["value"] for i in ex}
    assert "GET /v1/pets/{id} [scope: read:pets]" in vals, vals
    assert "POST /v1/pets/{id}" in vals, vals
    assert "id in:path @ GET /v1/pets/{id} [scope: read:pets]" in vals, vals
    assert "fields in:query @ GET /v1/pets/{id} [scope: read:pets]" in vals, vals
    assert "name in:body @ POST /v1/pets/{id}" in vals, vals
    assert all(i["kind"] in ("api-operation", "param") for i in ex)
    # v2 swagger basePath + body param schema + $ref parameter
    swg2 = {"swagger": "2.0", "basePath": "/api",
            "parameters": {"Page": {"name": "page", "in": "query"}},
            "paths": {"/users": {"get": {"parameters": [{"$ref": "#/parameters/Page"}]},
                                 "post": {"parameters": [{"name": "body", "in": "body",
                                          "schema": {"properties": {"email": {}, "role": {}}}}]}}}}
    v2 = {i["value"] for i in explode_openapi(swg2)}
    assert "GET /api/users" in v2 and "page in:query @ GET /api/users" in v2, v2
    assert "email in:body @ POST /api/users" in v2 and "role in:body @ POST /api/users" in v2, v2
    # GraphQL SDL
    sdl = "type Query { user(id: ID!, active: Boolean): User me: User }\ntype Mutation { pay(amount: Int): Txn }"
    g = {i["value"] for i in explode_graphql_sdl(sdl)}
    assert "graphql query user" in g and "id in:arg @ graphql query user" in g, g
    assert "active in:arg @ graphql query user" in g and "graphql query me" in g, g
    assert "graphql mutation pay" in g and "amount in:arg @ graphql mutation pay" in g, g
    # GraphQL introspection (envelope form)
    intro = {"data": {"__schema": {"queryType": {"name": "Query"},
             "types": [{"name": "Query", "fields": [
                 {"name": "order", "args": [{"name": "orderId"}]}]}]}}}
    gi = {i["value"] for i in explode_graphql_introspection(intro)}
    assert "graphql query order" in gi and "orderId in:arg @ graphql query order" in gi, gi
    # kind detection + the minimal YAML subset parser (stdlib path)
    assert _detect_spec_kind(Path("x.graphql"), None, "type Query { a: B }") == "graphql-sdl"
    assert _detect_spec_kind(Path("x.json"), {"swagger": "2.0", "paths": {}}, "") == "openapi"
    ymin = _yaml_min_load("openapi: \"3.0.0\"\npaths:\n  /ping:\n    get:\n      summary: ok\n")
    assert isinstance(ymin, dict) and "/ping" in (ymin.get("paths") or {}), ymin
    assert "GET /ping" in {i["value"] for i in explode_openapi(ymin)}

    # --- element-level precondition staleness (invalidation axes) ---
    # parse_under: short aliases -> canonical axis names; unknown/empty dropped.
    assert parse_under("identity=A,tech=nextjs@14.1,entry=/api,auth=cookie") == {
        "identity": "A", "tech_fingerprint": "nextjs@14.1", "entry_point": "/api", "auth_state": "cookie"}
    assert parse_under("") == {} and parse_under("bogus=x,identity=") == {}
    # restale(identity, A -> A+B): flips ONLY the single-identity-tested element; matching/other left alone.
    _rl = plan_from_items("demo", [{"kind": "param", "value": "id@/a"},
                                   {"kind": "param", "value": "id@/b"},
                                   {"kind": "param", "value": "id@/c"},
                                   {"kind": "param", "value": "id@/d"}])
    byv = {s["value"]: s for s in _rl["surfaces"]}
    byv["id@/a"].update(status="tested", tested_under={"identity": "A"})          # single-identity -> stale
    byv["id@/b"].update(status="tested", tested_under={"identity": "A+B"})        # already both -> keep
    byv["id@/c"].update(status="tested", tested_under={"tech_fingerprint": "x"})  # no identity axis -> keep
    byv["id@/d"].update(status="tested")                                          # no tested_under -> keep
    _led2, changed = restale(_rl, "identity", "A+B")
    assert changed == [byv["id@/a"]["id"]], changed
    assert byv["id@/a"]["status"] == "discovered" and "stale: identity A" in byv["id@/a"]["reason"]
    assert byv["id@/b"]["status"] == "tested" and byv["id@/c"]["status"] == "tested"
    assert byv["id@/d"]["status"] == "tested"
    # recall-positive: restale NEVER produces a `tested`/covered element — it only yields tested->discovered.
    _cov = plan_from_items("demo", [{"kind": "param", "value": "q"}])
    _cov["surfaces"][0].update(status="discovered")  # an untested element is untouched by restale
    _l3, ch3 = restale(_cov, "identity", "Z")
    assert ch3 == [] and _cov["surfaces"][0]["status"] == "discovered"  # discovered stays discovered
    # alias axis resolves (tech -> tech_fingerprint) + a drift re-opens the tech-recorded negative.
    _tl = plan_from_items("demo", [{"kind": "endpoint", "value": "/x"}])
    _tl["surfaces"][0].update(status="tested", tested_under={"tech_fingerprint": "nextjs@14.1"})
    _l4, ch4 = restale(_tl, "tech", "nextjs@14.2")
    assert ch4 == [_tl["surfaces"][0]["id"]] and _tl["surfaces"][0]["status"] == "discovered"

    # --- per-element VALUE tag (asset_value) — ADDITIVE, ORDER+DEPTH only ---
    # pure index/match helpers never need value_rank.
    assert _match_keys("amount@/checkout/pay") == ["amount@/checkout/pay", "/checkout/pay"]
    assert _match_keys("https://h/api/pay?x=1")[-1] == "/api/pay"
    _tm_model = {"crown_jewels": [{"id": "cj-001", "name": "API /api/payment/charge",
                                   "surface_refs": ["ae-001", "/api/payment/charge"],
                                   "value": {"tier": "crown-jewel", "score": 90, "confidence": "medium",
                                             "rationale": "pci+payment", "status": "junk-extra-key"}}],
                 "sensitive_flows": [{"id": "sf-001", "name": "Export report", "kind": "data-export",
                                      "surface_refs": ["/export"], "value_tier": "sensitive"}]}
    _vidx = build_value_index(_tm_model)
    assert "/api/payment/charge" in _vidx and _vidx["/api/payment/charge"]["score"] == 90
    assert "status" not in _vidx["/api/payment/charge"], "value object must be shaped to the schema keys"
    assert _vidx["/export"]["tier"] == "sensitive" and _vidx["/export"]["score"] == _band_score("sensitive")
    # stamp a ledger: one element matches a crown jewel, one a flow, one derives, one neutral.
    _led = plan_from_items("demo", [{"kind": "endpoint", "value": "https://h/api/payment/charge"},
                                    {"kind": "endpoint", "value": "/export"},
                                    {"kind": "param", "value": "ssn@/api/profile"},
                                    {"kind": "endpoint", "value": "/about"}])
    _before = [dict(s) for s in _led["surfaces"]]
    n = stamp_asset_values(_led, _tm_model)
    byv2 = {s["value"]: s for s in _led["surfaces"]}
    # purely additive: status/routed_to/consumed_by untouched on every element.
    for b, a in zip(_before, _led["surfaces"]):
        assert a["status"] == b["status"] and a["routed_to"] == b["routed_to"]
        assert a.get("consumed_by") == b.get("consumed_by")
    vr, _tmmod = _value_tools()
    if vr is not None:
        assert n == 4, n
        assert byv2["https://h/api/payment/charge"]["asset_value"]["score"] == 90   # copied crown-jewel value
        assert byv2["/export"]["asset_value"]["tier"] == "sensitive"                # copied flow value
        av_ssn = byv2["ssn@/api/profile"]["asset_value"]                            # derived via lexicon
        assert av_ssn["tier"] in ("crown-jewel", "sensitive") and av_ssn["confidence"] == "low"
        assert "gov-id" in (av_ssn.get("data_classes") or [])
        # idempotent: a second stamp yields identical asset_values.
        snap = {s["value"]: dict(s["asset_value"]) for s in _led["surfaces"]}
        stamp_asset_values(_led, _tm_model)
        assert {s["value"]: s["asset_value"] for s in _led["surfaces"]} == snap
    # ABSENT target_model.json => NOTHING stamped (ledger byte-identical to the legacy value-less one).
    # The trigger is the FILE existing; stamp_from_engagement is the gate the --plan path uses.
    import tempfile as _tf
    with _tf.TemporaryDirectory() as _td:
        _eng = Path(_td)
        _led0 = plan_from_items("demo", [{"kind": "endpoint", "value": "https://h/api/payment/charge"}])
        _snap0 = json.dumps(_led0, sort_keys=True)
        assert stamp_from_engagement(_eng, _led0) == 0          # no target_model.json present
        assert "asset_value" not in _led0["surfaces"][0]
        assert json.dumps(_led0, sort_keys=True) == _snap0, "absent target_model must leave the ledger untouched"
        # once the file exists, the SAME element gets a derived/matched value (the tag lights up).
        (_eng / TARGET_MODEL_NAME).write_text(json.dumps(_tm_model), encoding="utf-8")
        if vr is not None:
            assert stamp_from_engagement(_eng, _led0) == 1 and "asset_value" in _led0["surfaces"][0]

    print("surface selftest: OK")


def main() -> int:
    ap = argparse.ArgumentParser(description="Redstrike surface-coverage ledger.")
    ap.add_argument("--plan", action="store_true")
    ap.add_argument("--validate", action="store_true")
    ap.add_argument("--mark")
    ap.add_argument("--status", choices=sorted(_MARK_STATUSES))
    ap.add_argument("--by", default="")
    ap.add_argument("--reason", default="")
    ap.add_argument("--under", default="",
                    help="--mark: record the PRECONDITIONS this element was tested UNDER as a k=v CSV "
                         "(identity=A,tech=nextjs@14.1,entry=/api,auth=cookie) -> tested_under. A later "
                         "--restale on a changed axis re-opens exactly the elements tested under the old value.")
    ap.add_argument("--restale", dest="restale_spec", default=None, metavar="AXIS=NEW",
                    help="re-open (tested->discovered) every element whose recorded tested_under[AXIS] != NEW "
                         "(axes: identity/tech_fingerprint/entry_point/auth_state; aliases tech/entry/auth) — "
                         "e.g. identity=A+B after a 2nd identity is captured, or tech_fingerprint=nextjs@14.2 "
                         "after a version drift. Recall-positive (only ever adds work). Needs --engagement.")
    ap.add_argument("--engagement")
    ap.add_argument("--strict", action="store_true")
    ap.add_argument("--routed-to", dest="routed_to", default=None,
                    help="--validate: gate only elements routed to this consumer (e.g. code-audit)")
    ap.add_argument("--fresh", action="store_true",
                    help="--plan: rebuild from scratch instead of the default idempotent merge")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--json", action="store_true", dest="as_json")
    args = ap.parse_args()

    if args.selftest:
        selftest()
        return 0

    if args.plan:
        if not args.engagement:
            ap.error("--plan needs --engagement")
        eng = Path(args.engagement)
        # recon (black-box) surface + white-box source surface (entry points / source-audit leads /
        # high-risk files) + the EXPLODED API-spec surface (every documented OpenAPI/GraphQL operation x
        # method x param). All best-effort: a pure black-box engagement has no source artifacts, a pure
        # white-box one has no recon feeders, and a spec-less target has no spec surface, so each is simply
        # empty when its inputs are absent.
        items = load_recon_surfaces(eng) + load_source_surfaces(eng) + load_spec_surfaces(eng)
        p = eng / LEDGER_NAME
        # Lock the whole read-merge-write: the merge re-reads the on-disk ledger, so a concurrent wave
        # subagent's --mark (or another --plan) must not land between this read and its write.
        with _FileLock(p):
            if p.is_file() and not args.fresh:
                # Idempotent re-plan: emit universally + safely re-run as late feeders add surface,
                # preserving any tested/skipped progress. --fresh forces a clean rebuild.
                led = merge_plan(json.loads(p.read_text(encoding="utf-8")), items)
                added = led.pop("_last_merge_added", 0)
                tagged = stamp_from_engagement(eng, led)   # ADDITIVE asset_value tag (0 when no target_model)
                atomic_write(p, json.dumps(led, indent=2))
                print(f"merged {eng / LEDGER_NAME}: +{added} new element(s), "
                      f"{len(led['surfaces'])} total (progress preserved)"
                      + (f"; asset_value tagged {tagged}" if tagged else ""))
            else:
                led = plan_from_items(eng.name, items)
                tagged = stamp_from_engagement(eng, led)   # ADDITIVE asset_value tag (0 when no target_model)
                atomic_write(p, json.dumps(led, indent=2))
                print(f"wrote {eng / LEDGER_NAME}: {len(led['surfaces'])} surface element(s)"
                      + (f"; asset_value tagged {tagged}" if tagged else ""))
        return 0

    if args.mark:
        if not (args.engagement and args.status):
            ap.error("--mark needs --engagement and --status")
        return mark(Path(args.engagement), args.mark, args.status, args.by, args.reason,
                    under=parse_under(args.under))

    if args.restale_spec is not None:
        if not args.engagement:
            ap.error("--restale needs --engagement")
        return restale_cli(Path(args.engagement), args.restale_spec, as_json=args.as_json)

    if args.validate:
        if not args.engagement:
            ap.error("--validate needs --engagement")
        p = Path(args.engagement) / LEDGER_NAME
        if not p.is_file():
            if args.as_json:
                print(json.dumps({"pass": (not args.strict), "messages": [f"no {LEDGER_NAME}"]}))
            else:
                print(f"no {LEDGER_NAME} — surface coverage not tracked"
                      + (" (FAIL under --strict)" if args.strict else " (warning)"))
            return 2 if args.strict else 0
        led = json.loads(p.read_text(encoding="utf-8"))
        ok, lines, msgs = validate(led, args.strict, routed_to=args.routed_to)
        cov = coverage_stats(led, routed_to=args.routed_to)
        if args.as_json:
            print(json.dumps({"pass": ok, "summary": lines, "messages": msgs, "coverage": cov}, indent=2))
        else:
            print(f"# Surface validation -- {args.engagement}"
                  + (f" (routed to {args.routed_to})" if args.routed_to else ""))
            for l in lines:
                print(f"  {l}")
            print(f"  coverage: {cov['pct']}% closed ({cov['closed']}/{cov['total']}), "
                  f"{cov['open_gaps']} untested gap(s)")
            for m in msgs:
                print(f"  - {m}")
            print(f"\n{'PASS' if ok else 'FAIL'}: surface ledger "
                  + ("fully tested/accounted." if ok else "has untested surface (see above)."))
        return 0 if ok else 2

    ap.error("choose one of --plan / --validate / --mark / --selftest")


if __name__ == "__main__":
    sys.exit(main())
