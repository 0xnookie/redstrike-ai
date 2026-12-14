#!/usr/bin/env python3
"""
surface_diff.py -- recon SURFACE diff across runs (the re-run / retest / mid-engagement state-change flow). Stdlib only.

WHAT THIS IS (and what it is NOT):
  Redstrike already has two diff artifacts; this is the third axis, distinct from both:
    - scan_diff.py diffs the FINDINGS between two engagements (new/fixed/unchanged bugs).
    - surface.py is the COVERAGE ledger (which discovered surface each class was *tested* against, one run).
  This diffs the recon SURFACE ITSELF across two runs of recon on the SAME target: what the attack surface
  LOOKS LIKE now vs. a prior snapshot. The surface is not static — between a baseline recon and a re-run (a
  retest, a resumed engagement, or a mid-engagement re-check) a target can grow a new subdomain, flip a host
  from 403 to 200 (an auth gate dropped / mitigation removed / a route newly exposed), change its tech stack
  (a component upgraded/downgraded → re-run cve-intelligence), or newly expose a secret. None of that is a
  FINDING yet — it is new/changed surface that must be ROUTED BACK to the executors, and, when something that
  used to be reachable is now blocked, a signal to INVESTIGATE (see `mid-engagement-ir.md`), never a silent
  retraction.

WHY IT MATTERS (recall + mid-engagement IR):
  A single-pass pipeline assumes recon is a one-shot photograph. On any RE-RUN that assumption is wrong, and
  the delta is exactly the surface most worth testing: a 401/403 → 200 flip is an auth-gate regression; a new
  subdomain is unrouted attack surface; a tech change is a fresh CVE surface; a newly-exposed secret is a live
  lead. This producer makes that delta a first-class, mechanical artifact and emits it as re-convergence inbox
  observations so the reopened classes actually test the new/changed surface (feeds `reconverge.py`, whose
  --apply then folds it into `coverage_ledger.json` + `surface_ledger.json`).

IDENTITY:
  - subdomains / secrets are compared as SETS of normalized keys.
  - nodes (hosts / endpoints) are keyed by their normalized host-or-URL key; per-node we diff the HTTP status
    (the auth-gate signal) and the tech set (the stack-drift signal).

CLASSIFICATION of a per-node status change:
  - 401/403 -> 2xx : auth-gate-opened   (the security-relevant regression — route to exposed-surface/forbidden-bypass)
  - 2xx -> 401/403 : auth-gate-closed   (a mitigation deployed — mid-engagement-ir: report BOTH states, investigate)
  - down/5xx -> up : came-up            ;  up -> down/5xx/unreachable : went-down  ;  anything else : changed

Pure logic (diff_surface) so it unit-tests with no network; thin best-effort loaders read the real recon
artifacts (host_discovery.json + optional secrets). Emits a JSON report (schema:
skills/_contract/surface_diff.schema.json) + an optional re-convergence inbox feed. `python scripts/surface_diff.py --selftest`.
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

SCHEMA_VERSION = 1

# atomic_write: resolve the sibling helper the same robust way the other producers do, so this runs both as
# `python scripts/surface_diff.py` and when imported with scripts/ on sys.path (validate.py / the tests).
try:
    from atomicio import atomic_write
except ImportError:  # pragma: no cover
    import importlib.util as _ilu
    _aspec = _ilu.spec_from_file_location("atomicio", str(Path(__file__).resolve().parent / "atomicio.py"))
    _amod = _ilu.module_from_spec(_aspec)
    _aspec.loader.exec_module(_amod)
    atomic_write = _amod.atomic_write

# recon_norm: the ONE canonical recon normalizer — the node/host key logic lives there, not here (H-F).
try:
    import recon_norm
except ImportError:  # pragma: no cover
    import importlib.util as _ilu
    _rnspec = _ilu.spec_from_file_location("recon_norm", str(Path(__file__).resolve().parent / "recon_norm.py"))
    recon_norm = _ilu.module_from_spec(_rnspec)
    _rnspec.loader.exec_module(recon_norm)


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# --------------------------------- status helpers --------------------------------- #
_AUTH_GATE = {401, 403}


def _status_int(v):
    """Coerce an HTTP status to an int, or None when it is absent / non-numeric / 'unreachable'."""
    if v is None:
        return None
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v
    s = str(v).strip()
    if not s:
        return None
    # take a leading integer (tolerates '200 OK', '403 Forbidden')
    num = ""
    for ch in s:
        if ch.isdigit():
            num += ch
        else:
            break
    return int(num) if num else None


def _classify_status(frm, to) -> str:
    """Classify a per-node HTTP-status change into the security-relevant buckets."""
    fi, ti = _status_int(frm), _status_int(to)
    f_gate = fi in _AUTH_GATE
    t_gate = ti in _AUTH_GATE
    f_ok = fi is not None and 200 <= fi < 400
    t_ok = ti is not None and 200 <= ti < 400
    f_down = fi is None or fi >= 500
    t_down = ti is None or ti >= 500
    if f_gate and t_ok:
        return "auth-gate-opened"
    if f_ok and t_gate:
        return "auth-gate-closed"
    if f_down and t_ok:
        return "came-up"
    if (f_ok or f_gate) and t_down:
        return "went-down"
    return "changed"


# --------------------------------- snapshot normalization --------------------------------- #
def _norm_host(v) -> str:
    """A stable key for a host/endpoint node: lower-cased, scheme/trailing-slash/default-port normalized
    so the SAME node across two runs keys once (http://H:80/ and https://H read alike), while an endpoint
    with a PATH stays distinct from its root. Thin alias to recon_norm.node_key — the rule lives in the
    ONE canonical normalizer so this gate-spine key can no longer drift from the other three (H-F)."""
    return recon_norm.node_key(v)


def normalize_snapshot(snap) -> dict:
    """Normalize a raw snapshot dict into {subdomains:set, nodes:{key:{status,tech,title}}, secrets:set}.
    Pure. Accepts the shape build_snapshot emits and tolerates missing keys."""
    snap = snap or {}
    subs = set()
    for s in snap.get("subdomains", []) or []:
        s = str(s or "").strip().lower()
        if s:
            subs.add(s)
    nodes = {}
    raw_nodes = snap.get("nodes")
    if isinstance(raw_nodes, dict):
        iterable = ((k, v) for k, v in raw_nodes.items())
    else:
        iterable = ((n.get("key") or n.get("host") or n.get("url"), n) for n in (raw_nodes or [])
                    if isinstance(n, dict))
    for key, n in iterable:
        key = _norm_host(key)
        if not key or not isinstance(n, dict):
            continue
        tech = sorted({str(t).strip().lower() for t in (n.get("tech") or []) if str(t).strip()})
        nodes[key] = {"status": n.get("status"), "tech": tech, "title": str(n.get("title") or "")}
    secrets = set()
    for s in snap.get("secrets", []) or []:
        s = str(s or "").strip()
        if s:
            secrets.add(s)
    return {"subdomains": subs, "nodes": nodes, "secrets": secrets}


# --------------------------------- the pure diff --------------------------------- #
def diff_surface(baseline, current) -> dict:
    """Classify the recon-surface delta between two snapshots. Pure: takes two raw snapshot dicts, returns the
    diff report body (no I/O). Deterministic ordering so the artifact is stable."""
    b = normalize_snapshot(baseline)
    c = normalize_snapshot(current)

    new_subdomains = sorted(c["subdomains"] - b["subdomains"])
    removed_subdomains = sorted(b["subdomains"] - c["subdomains"])

    b_nodes, c_nodes = b["nodes"], c["nodes"]
    b_keys, c_keys = set(b_nodes), set(c_nodes)

    new_nodes = [{"key": k, "status": c_nodes[k]["status"], "tech": c_nodes[k]["tech"],
                  "title": c_nodes[k]["title"]} for k in sorted(c_keys - b_keys)]
    removed_nodes = [{"key": k, "status": b_nodes[k]["status"], "tech": b_nodes[k]["tech"],
                      "title": b_nodes[k]["title"]} for k in sorted(b_keys - c_keys)]

    status_flips, tech_drift = [], []
    for k in sorted(c_keys & b_keys):
        bs, cs = b_nodes[k]["status"], c_nodes[k]["status"]
        if _status_int(bs) != _status_int(cs):
            status_flips.append({"key": k, "from": bs, "to": cs, "classification": _classify_status(bs, cs)})
        bt, ct = set(b_nodes[k]["tech"]), set(c_nodes[k]["tech"])
        if bt != ct:
            tech_drift.append({"key": k, "added": sorted(ct - bt), "removed": sorted(bt - ct)})

    new_secrets = sorted(c["secrets"] - b["secrets"])
    removed_secrets = sorted(b["secrets"] - c["secrets"])

    opened = sum(1 for f in status_flips if f["classification"] == "auth-gate-opened")
    closed = sum(1 for f in status_flips if f["classification"] == "auth-gate-closed")

    summary = {
        "new_subdomains": len(new_subdomains),
        "removed_subdomains": len(removed_subdomains),
        "new_nodes": len(new_nodes),
        "removed_nodes": len(removed_nodes),
        "status_flips": len(status_flips),
        "auth_gate_opened": opened,
        "auth_gate_closed": closed,
        "tech_drift": len(tech_drift),
        "new_secrets": len(new_secrets),
        "removed_secrets": len(removed_secrets),
        # headline: how much NEW attack surface appeared vs. disappeared since the baseline.
        "net_surface_delta": (len(new_subdomains) + len(new_nodes)) - (len(removed_subdomains) + len(removed_nodes)),
    }
    # A surface that USED to be reachable and is now blocked (auth-gate-closed / went-down) or a vanished
    # node/secret is the mid-engagement-ir signal: investigate + report BOTH states, never silently retract.
    summary["investigate"] = closed + len(removed_nodes) + len(removed_secrets) + \
        sum(1 for f in status_flips if f["classification"] == "went-down")

    return {
        "summary": summary,
        "new_subdomains": new_subdomains,
        "removed_subdomains": removed_subdomains,
        "new_nodes": new_nodes,
        "removed_nodes": removed_nodes,
        "status_flips": status_flips,
        "tech_drift": tech_drift,
        "new_secrets": new_secrets,
        "removed_secrets": removed_secrets,
    }


def build_report(baseline, current, *, baseline_source="", current_source="", generated=None) -> dict:
    """The full surface-diff artifact (validates against surface_diff.schema.json)."""
    b = normalize_snapshot(baseline)
    c = normalize_snapshot(current)
    body = diff_surface(baseline, current)
    return {
        "version": SCHEMA_VERSION,
        "generated": generated or _utc_now(),
        "baseline": {"source": str(baseline_source), "subdomains": len(b["subdomains"]),
                     "nodes": len(b["nodes"]), "secrets": len(b["secrets"])},
        "current": {"source": str(current_source), "subdomains": len(c["subdomains"]),
                    "nodes": len(c["nodes"]), "secrets": len(c["secrets"])},
        **body,
    }


# --------------------------------- re-convergence feed --------------------------------- #
def to_observations(report) -> list:
    """Turn the surface delta into re-convergence inbox observation records (feeds reconverge.py).

    Emits only VOCAB-SAFE records — new/newly-reachable surface as `endpoint` elements (a valid surface-ledger
    kind), which reconverge/surface route to exposed-surface/forbidden-bypass and re-test. A new subdomain, a
    new node, and an `auth-gate-opened` flip are the three that mean "new reachable attack surface". Nodes that
    went DOWN or auth-gates that CLOSED are NOT emitted as surface to test — they are the mid-engagement-ir
    `investigate` set (report both states), surfaced in the diff, decided by the operator. Pure (no I/O)."""
    obs = []

    def rec(value):
        return {"source": "surface-diff", "signals": [],
                "surface": [{"kind": "endpoint", "value": value, "discovered_by": "surface-diff"}]}

    for s in report.get("new_subdomains", []) or []:
        obs.append(rec(s))
    for n in report.get("new_nodes", []) or []:
        obs.append(rec(n.get("key", "")))
    for f in report.get("status_flips", []) or []:
        if f.get("classification") == "auth-gate-opened":
            obs.append(rec(f.get("key", "")))
    # drop any empty-value record defensively
    return [o for o in obs if o["surface"][0]["value"]]


# --------------------------------- element-level restale directives (mid-engagement IR) --------------------- #
def to_restale_directives(report) -> list:
    """Element-level precondition RESTALE directives from the surface delta — the per-ELEMENT companion to
    the class-level re-convergence feed (`to_observations`). A per-node tech-stack DRIFT means the tech
    fingerprint an element was tested under may now be stale, so emit one `tech_fingerprint` restale per
    drifted host whose new_value is a deterministic signature of that host's drift. Applying it (via
    surface.restale / surface.py --restale / apply_restale_directives) re-opens EXACTLY the elements whose
    recorded tested_under.tech_fingerprint no longer matches — recall-positive (only ever tested->discovered).

    A status flip / new node / new subdomain is NEW surface (handled by to_observations), not a staleness
    signal, so it is NOT emitted here. Pure (no I/O)."""
    out, seen = [], set()
    for t in report.get("tech_drift", []) or []:
        key = str(t.get("key") or "").strip()
        if not key:
            continue
        added = sorted(str(x) for x in (t.get("added") or []))
        removed = sorted(str(x) for x in (t.get("removed") or []))
        if not (added or removed):
            continue
        # a stable signature of the host's drifted stack — differs from the pre-drift fingerprint an
        # executor recorded, so the negatives tested under that fingerprint re-open.
        new_fp = f"{key}:+{','.join(added)}-{','.join(removed)}"
        if new_fp in seen:
            continue
        seen.add(new_fp)
        out.append({"axis": "tech_fingerprint", "new_value": new_fp, "host": key,
                    "added": added, "removed": removed,
                    "detail": f"tech drift on {key}: +[{', '.join(added)}] -[{', '.join(removed)}]"})
    return out


def _load_surface_mod():
    """Import scripts/surface.py (for restale / update_ledger), the same robust way the other producers do."""
    try:
        import surface as _sf  # scripts/ on sys.path
        return _sf
    except ImportError:  # pragma: no cover - path fallback
        import importlib.util as _ilu
        _sp = _ilu.spec_from_file_location("surface", str(Path(__file__).resolve().parent / "surface.py"))
        _sf = _ilu.module_from_spec(_sp)
        _sp.loader.exec_module(_sf)
        return _sf


def apply_restale_directives(eng, directives) -> dict:
    """Apply element-level restale directives (from `to_restale_directives`) to <eng>/surface_ledger.json,
    lock-safe via surface.update_ledger. The mid-engagement-IR trigger: a recon re-run that finds a host's
    stack drifted re-opens the negatives tested under the OLD stack so they are re-tested. Recall-positive —
    each directive only ever moves tested -> discovered; it NEVER marks anything covered. Returns
    {total_restaled, changed_ids, per_directive}. Best-effort: no ledger / surface unavailable -> a no-op."""
    eng = Path(eng)
    try:
        sf = _load_surface_mod()
    except Exception:  # noqa: BLE001
        return {"total_restaled": 0, "changed_ids": [], "per_directive": []}
    all_changed, per = [], []
    for d in directives or []:
        axis, new_value = d.get("axis"), d.get("new_value")
        if not axis or new_value is None:
            continue
        box = {"changed": []}

        def _mut(led, _box=box, _axis=axis, _nv=new_value):
            _led, changed = sf.restale(led, _axis, _nv)
            _box["changed"] = changed
            return _led

        out = sf.update_ledger(eng, _mut)
        if out is None:  # no surface ledger in this engagement -> nothing to re-open
            continue
        all_changed += box["changed"]
        per.append({"axis": axis, "new_value": new_value, "restaled": len(box["changed"]),
                    "changed_ids": box["changed"]})
    return {"total_restaled": len(all_changed), "changed_ids": all_changed, "per_directive": per}


# --------------------------------- human render --------------------------------- #
def render_markdown(report) -> str:
    s = report["summary"]
    lines = [
        "# Recon surface changes since the baseline",
        "",
        f"_Baseline: {report['baseline'].get('source') or 'n/a'} "
        f"({report['baseline']['subdomains']} subs / {report['baseline']['nodes']} nodes) · "
        f"Current: {report['current'].get('source') or 'n/a'} "
        f"({report['current']['subdomains']} subs / {report['current']['nodes']} nodes)_",
        "",
        "| Change | Count |",
        "|---|---|",
        f"| New subdomains | {s['new_subdomains']} |",
        f"| New hosts/endpoints | {s['new_nodes']} |",
        f"| Auth-gate OPENED (401/403→2xx) | {s['auth_gate_opened']} |",
        f"| Auth-gate CLOSED (2xx→401/403) | {s['auth_gate_closed']} |",
        f"| Tech-stack drift | {s['tech_drift']} |",
        f"| Newly exposed secrets | {s['new_secrets']} |",
        f"| **Net surface delta** | **{s['net_surface_delta']:+d}** |",
        f"| **Investigate (regressed/vanished)** | **{s['investigate']}** |",
        "",
    ]
    if report["status_flips"]:
        lines += ["## Status flips", "", "| Host/endpoint | From | To | Classification |", "|---|---|---|---|"]
        for f in report["status_flips"]:
            lines.append(f"| {f['key']} | {f.get('from')} | {f.get('to')} | {f['classification']} |")
        lines.append("")
    if report["new_subdomains"]:
        lines += ["## New subdomains", ""] + [f"- {x}" for x in report["new_subdomains"]] + [""]
    if report["tech_drift"]:
        lines += ["## Tech drift (re-run cve-intelligence on the new components)", ""]
        for t in report["tech_drift"]:
            lines.append(f"- {t['key']}: +[{', '.join(t['added'])}] -[{', '.join(t['removed'])}]")
        lines.append("")
    if report["new_secrets"]:
        lines += ["## Newly exposed secrets (route to the secrets executor)", ""] + \
                 [f"- {x}" for x in report["new_secrets"]] + [""]
    return "\n".join(lines) + "\n"


# --------------------------------- best-effort engagement loaders --------------------------------- #
def _read_json(p: Path):
    try:
        return json.loads(Path(p).read_text(encoding="utf-8"))
    except Exception:
        return None


def build_snapshot(host_discovery=None, secrets=None) -> dict:
    """Assemble a normalized recon snapshot from a host_discovery.json object (+ optional secret keys).
    Reads `live_hosts` or `hosts` (the two shapes host_discovery.schema.json allows) and `subdomains`. Pure."""
    hd = host_discovery or {}
    nodes = {}
    for h in (hd.get("live_hosts") or []) + (hd.get("hosts") or []):
        if isinstance(h, dict):
            key = h.get("url") or h.get("host")
            if not key:
                continue
            nodes[_norm_host(key)] = {"status": h.get("status"),
                                      "tech": sorted({str(t).strip().lower() for t in (h.get("tech") or [])
                                                      if str(t).strip()}),
                                      "title": str(h.get("title") or "")}
        elif isinstance(h, str):
            nodes.setdefault(_norm_host(h), {"status": None, "tech": [], "title": ""})
    subs = set()
    for s in hd.get("subdomains", []) or []:
        if str(s).strip():
            subs.add(str(s).strip().lower())
    subs |= set(nodes)  # a probed host is also attack surface to track for appearance/disappearance
    sec = set()
    for s in secrets or []:
        if str(s).strip():
            sec.add(str(s).strip())
    return {"subdomains": sorted(subs), "nodes": nodes, "secrets": sorted(sec)}


def _collect_secret_keys(eng: Path) -> list:
    """Best-effort: stable keys for exposed secrets from <eng>/secrets/findings.json (title@asset, lower).
    Keyed by content (not finding id, which is per-run) so the SAME secret across two runs keys to one."""
    data = _read_json(eng / "secrets" / "findings.json")
    items = data.get("findings") if isinstance(data, dict) else (data if isinstance(data, list) else [])
    keys = []
    for f in items or []:
        if not isinstance(f, dict):
            continue
        fp = f.get("secret_fingerprint") or f.get("fingerprint")
        if fp:
            keys.append(str(fp))
            continue
        title = str(f.get("title") or "").strip().lower()
        asset = str(f.get("asset") or "").strip().lower()
        if title or asset:
            keys.append(f"{title}@{asset}")
    return keys


def load_snapshot_from_dir(eng: Path) -> dict:
    """Build a snapshot from an engagement dir's recon artifacts (best-effort; missing = empty)."""
    eng = Path(eng)
    hd = _read_json(eng / "host-discovery" / "host_discovery.json") or {}
    return build_snapshot(hd, _collect_secret_keys(eng))


# --------------------------------- selftest --------------------------------- #
def selftest() -> None:
    base = {
        "subdomains": ["app.acme.com", "admin.acme.com"],
        "nodes": {
            "https://app.acme.com": {"status": 200, "tech": ["nginx", "nextjs"], "title": "App"},
            "https://admin.acme.com": {"status": 403, "tech": ["nginx"], "title": ""},
            "https://old.acme.com": {"status": 200, "tech": ["apache"], "title": "Old"},
        },
        "secrets": ["aws-key@app.acme.com"],
    }
    curr = {
        "subdomains": ["app.acme.com", "admin.acme.com", "beta.acme.com"],   # beta is new
        "nodes": {
            "https://app.acme.com/": {"status": 200, "tech": ["nginx", "nextjs", "redis"], "title": "App"},  # tech drift + trailing slash == same node
            "https://admin.acme.com": {"status": 200, "tech": ["nginx"], "title": "Admin"},                  # 403 -> 200 auth-gate opened
            "https://beta.acme.com": {"status": 200, "tech": ["nextjs"], "title": "Beta"},                   # new node
            # old.acme.com vanished
        },
        "secrets": ["aws-key@app.acme.com", "stripe-key@beta.acme.com"],      # one new secret
    }
    d = diff_surface(base, curr)
    s = d["summary"]
    assert s["new_subdomains"] == 1 and d["new_subdomains"] == ["beta.acme.com"], d["new_subdomains"]
    assert s["new_nodes"] == 1 and d["new_nodes"][0]["key"] == "https://beta.acme.com", d["new_nodes"]
    assert s["removed_nodes"] == 1 and d["removed_nodes"][0]["key"] == "https://old.acme.com"
    assert s["auth_gate_opened"] == 1, d["status_flips"]
    flip = [f for f in d["status_flips"] if f["key"] == "https://admin.acme.com"][0]
    assert flip["classification"] == "auth-gate-opened" and _status_int(flip["from"]) == 403
    # trailing-slash normalization: app.acme.com is ONE node, caught as tech drift (not new/removed)
    assert s["new_nodes"] == 1 and s["removed_nodes"] == 1, s
    assert any(t["key"] == "https://app.acme.com" and t["added"] == ["redis"] for t in d["tech_drift"]), d["tech_drift"]
    assert s["new_secrets"] == 1 and d["new_secrets"] == ["stripe-key@beta.acme.com"]
    assert s["net_surface_delta"] == 1, s   # (1 new sub + 1 new node) - (0 removed sub + 1 removed node)
    assert s["investigate"] >= 1  # old.acme.com vanished

    # auth-gate CLOSED (mitigation deployed mid-engagement) is classified + counted as investigate, NOT emitted
    d2 = diff_surface({"nodes": {"h": {"status": 200}}}, {"nodes": {"h": {"status": 403}}})
    assert d2["summary"]["auth_gate_closed"] == 1 and d2["status_flips"][0]["classification"] == "auth-gate-closed"
    assert d2["summary"]["investigate"] >= 1

    # re-convergence feed: new/newly-reachable surface -> endpoint observations; closed gates excluded
    obs = to_observations(d)
    vals = {o["surface"][0]["value"] for o in obs}
    assert "beta.acme.com" in vals and "https://beta.acme.com" in vals
    assert "https://admin.acme.com" in vals, "the opened auth-gate is routed back to test"
    assert all(o["surface"][0]["kind"] == "endpoint" for o in obs)
    assert to_observations(d2) == [], "an auth-gate-closed flip is never emitted as surface to test"

    # element-level restale directives: a tech drift -> a tech_fingerprint restale on that host; a non-drift
    # delta (new node / status flip) emits NO restale directive (that is NEW surface, not a staleness signal).
    rds = to_restale_directives(d)
    assert any(r["axis"] == "tech_fingerprint" and r["host"] == "https://app.acme.com" for r in rds), rds
    assert all(r["new_value"] != "https://app.acme.com" for r in rds)  # new_value differs from a bare host key
    assert to_restale_directives(diff_surface({"nodes": {"h": {"status": 200}}},
                                              {"nodes": {"h": {"status": 403}}})) == []

    # build_snapshot from a host_discovery.json shape + empty-diff stability
    snap = build_snapshot({"live_hosts": [{"host": "x.acme.com", "url": "https://x.acme.com",
                                           "status": 200, "tech": ["Nginx"]}],
                           "subdomains": ["x.acme.com", "y.acme.com"]})
    assert "x.acme.com" in snap["subdomains"] and "y.acme.com" in snap["subdomains"]
    assert normalize_snapshot(snap)["nodes"]["https://x.acme.com"]["tech"] == ["nginx"]
    empty = diff_surface(snap, snap)
    assert empty["summary"]["net_surface_delta"] == 0 and not empty["status_flips"]

    # report shape + markdown render
    rep = build_report(base, curr, baseline_source="b", current_source="c", generated="2026-01-01T00:00:00Z")
    assert rep["version"] == SCHEMA_VERSION and rep["summary"]["new_subdomains"] == 1
    assert "Recon surface changes" in render_markdown(rep)

    print("surface_diff selftest: OK")


def _resolve_snapshot(path_arg, eng_arg, label):
    if path_arg:
        raw = _read_json(Path(path_arg))
        if raw is None:
            print(f"[!] unreadable {label} snapshot: {path_arg}")
            return None
        # accept either a normalized snapshot OR a raw host_discovery.json
        if "nodes" in raw or "subdomains" in raw:
            return raw
        return build_snapshot(raw)
    if eng_arg:
        return load_snapshot_from_dir(Path(eng_arg))
    return None


def main() -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:  # noqa: BLE001
        pass
    ap = argparse.ArgumentParser(
        description="Diff the recon SURFACE across two runs (re-run / retest / mid-engagement re-check).")
    ap.add_argument("--baseline", help="prior surface snapshot JSON (a normalized snapshot or a host_discovery.json)")
    ap.add_argument("--baseline-engagement", help="build the baseline snapshot from this engagement dir")
    ap.add_argument("--current", help="current surface snapshot JSON (normalized snapshot or host_discovery.json)")
    ap.add_argument("--engagement", help="build the current snapshot from this engagement dir")
    ap.add_argument("--out", help="write the JSON diff report here (default: stdout)")
    ap.add_argument("--md", help="also write a Markdown summary here")
    ap.add_argument("--emit-inbox", help="write re-convergence inbox observation records (jsonl) for the new/"
                                         "newly-reachable surface, to fold back with reconverge.py")
    ap.add_argument("--apply-restale", action="store_true",
                    help="with --engagement: fold any tech-stack DRIFT into element-level restale directives "
                         "and re-open the <engagement>/surface_ledger.json elements tested under the now-stale "
                         "tech fingerprint (recall-positive; tested->discovered only).")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()

    if args.selftest:
        selftest()
        return 0

    baseline = _resolve_snapshot(args.baseline, args.baseline_engagement, "baseline")
    current = _resolve_snapshot(args.current, args.engagement, "current")
    if baseline is None or current is None:
        ap.error("need a baseline (--baseline <json> or --baseline-engagement <dir>) AND a current "
                 "(--current <json> or --engagement <dir>)")

    report = build_report(baseline, current,
                          baseline_source=str(args.baseline or args.baseline_engagement or ""),
                          current_source=str(args.current or args.engagement or ""))

    if args.out:
        atomic_write(Path(args.out), json.dumps(report, indent=2) + "\n")
    if args.md:
        atomic_write(Path(args.md), render_markdown(report))
    if args.emit_inbox:
        obs = to_observations(report)
        atomic_write(Path(args.emit_inbox), "".join(json.dumps(o) + "\n" for o in obs))
    restale_res = None
    if args.apply_restale:
        if not args.engagement:
            ap.error("--apply-restale needs --engagement (the surface_ledger.json to re-open)")
        restale_res = apply_restale_directives(Path(args.engagement), to_restale_directives(report))

    if not args.out:
        print(json.dumps(report, indent=2))
    else:
        s = report["summary"]
        print(f"# Surface diff -- +{s['new_subdomains']} subs, +{s['new_nodes']} nodes, "
              f"auth-gate opened {s['auth_gate_opened']} / closed {s['auth_gate_closed']}, "
              f"tech-drift {s['tech_drift']}, +{s['new_secrets']} secrets "
              f"(net {s['net_surface_delta']:+d}, investigate {s['investigate']})")
        print(f"  JSON -> {args.out}" + (f" · MD -> {args.md}" if args.md else "")
              + (f" · inbox -> {args.emit_inbox}" if args.emit_inbox else ""))
    if restale_res is not None:
        print(f"  restale -> re-opened {restale_res['total_restaled']} element(s) tested under a now-stale "
              f"tech fingerprint (tested->discovered)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
