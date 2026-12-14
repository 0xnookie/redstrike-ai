#!/usr/bin/env python3
"""
recon_converge.py -- the INTRA-RECON cross-pollination (feeder -> feeder seeding) fixpoint (T2.2).

WHY THIS EXISTS (a DIFFERENT axis from reconverge.py):
  reconverge.py (+ runloop._reconverge_to_fixpoint) is the FINDING -> recon loop: a new finding RE-OPENS
  the vuln CLASSES its newly-revealed signal/surface routes to. That is breadth discovered *during the hunt*.

  THIS module is the recon-feeder -> recon-feeder loop: a feeder's output that was DISCOVERED but never
  PROPAGATED to the next feeder, so recon ran ONCE instead of iterating to a fixpoint. The classic leaks:
    * js-analysis finds endpoints/params in the bundles that content-discovery never crawled / param-mined;
    * host-discovery finds a live host that content-discovery never mapped (no recon_depth rung for it);
    * content-discovery finds a script asset that js-analysis never analyzed (its JS was never re-crawled);
    * OSINT enumerates a subdomain that host-discovery never ingested / probed.
  Each is a seed the NEXT feeder never consumed; feeding it in would still ADD surface -> recon has not
  converged.

THE SELF-COMPUTING RULE (critical — avoid the producer-seam trap):
  Un-convergence is DERIVED from data that ALREADY EXISTS — the feeder artifacts (read through
  surface.load_recon_surfaces, which attributes every surface element to its discovering feeder) plus the
  recon_depth / host-discovery / osint ledgers. NO new artifact is demanded: a feeder that never ran simply
  contributes nothing to compare, so it can never trip the gate (a missing artifact is silence, not a fail).
  A check only fires when the DOWNSTREAM feeder demonstrably ran and produced surface yet is missing a
  specific upstream seed — a demonstrable unpropagated element, never an inferred one.

TERMINATION / FIXPOINT:
  `converged` is True when `unpropagated` is empty. Feeding the seeds back (re-run the downstream feeder,
  seeded) and re-planning makes the downstream feeder's artifacts reflect them, so the NEXT build() finds
  no delta — the monotone fixpoint, exactly like reconverge's apply -> re-run -> converge.

Pure decision core (`compute_unpropagated`) so it unit-tests with injected sets and no I/O; a best-effort
`build(eng)` reads the engagement. Stdlib only, `python -I` safe (the `surface` import is lazy + path-loaded
so it works even when scripts/ is off sys.path). `python -I scripts/recon_converge.py --selftest`.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


# ------------------------------- soft imports (no hard dep on parallel work) ------------------------------- #
def _recon_norm_mod():
    """Soft-import scripts/recon_norm.py (host-normalization helpers, authored by a sibling agent) by PATH so
    nothing on sys.path shadows it. None when it is not present yet — the caller then falls back to a tiny
    local host key, so this module never hard-depends on the parallel work. Cached on the function object."""
    cache = getattr(_recon_norm_mod, "_cache", False)
    if cache is not False:
        return cache
    mod = None
    try:
        import importlib.util
        p = Path(__file__).resolve().parent / "recon_norm.py"
        if p.is_file():
            spec = importlib.util.spec_from_file_location("rs_recon_norm", p)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
    except Exception:  # noqa: BLE001 — a half-written sibling must never crash the fixpoint
        mod = None
    _recon_norm_mod._cache = mod
    return mod


def _host_key(s) -> str:
    """Normalize a host for cross-feeder comparison. Prefer the shared normalizer (recon_norm.host_key) when
    present; otherwise a TINY local lower+strip that drops scheme / path / query / port so a URL live-host
    ('https://app.acme.com:443/x') and a bare OSINT subdomain ('app.acme.com') compare equal. Deterministic."""
    rn = _recon_norm_mod()
    if rn is not None and hasattr(rn, "host_key"):
        try:
            return str(rn.host_key(s))
        except Exception:  # noqa: BLE001 — fall back rather than depend on the sibling's exact behaviour
            pass
    t = str(s or "").strip().lower()
    if "://" in t:
        t = t.split("://", 1)[1]
    t = t.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if t.startswith("*."):
        t = t[2:]
    if ":" in t:
        t = t.split(":", 1)[0]
    return t


def _load_surface_mod():
    """Import scripts/surface.py for its PUBLIC load_recon_surfaces. Try the plain import (scripts/ on
    sys.path), else path-load by absolute path — so `python -I` (which keeps scripts/ off sys.path) still
    works. We only ever READ via load_recon_surfaces; surface.py is never edited here."""
    try:
        import surface as _sf  # type: ignore
        return _sf
    except Exception:  # noqa: BLE001 — path fallback (covers -I / off-path loads)
        try:
            import importlib.util
            p = Path(__file__).resolve().parent / "surface.py"
            if not p.is_file():
                return None
            spec = importlib.util.spec_from_file_location("rs_surface_for_converge", p)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod
        except Exception:  # noqa: BLE001
            return None


# ------------------------------- tiny best-effort readers (field extraction only) -------------------------- #
def _read_json(p: Path):
    try:
        return json.loads(Path(p).read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return None


def _hname(x) -> str:
    """A host/subdomain name from a bare string or a {host|hostname|name|subdomain|url|address|value} dict;
    '' when none. Field extraction, NOT normalization (host_key does that)."""
    if isinstance(x, dict):
        for k in ("host", "hostname", "name", "subdomain", "url", "address", "value"):
            v = x.get(k)
            if v and str(v).strip():
                return str(v).strip()
        return ""
    return str(x or "").strip()


def _looks_like_script(path) -> bool:
    """A content-discovery endpoint that is a client script asset (its JS is what js-analysis would mine)."""
    p = str(path or "").lower().split("?", 1)[0].split("#", 1)[0]
    return p.endswith((".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx"))


def _load_items(eng: Path) -> list:
    """(kind, value, discovered_by) tuples from surface.load_recon_surfaces (the per-feeder-attributed
    enumeration). Best-effort — [] when surface.py can't be imported or recon produced nothing."""
    sf = _load_surface_mod()
    if sf is None or not hasattr(sf, "load_recon_surfaces"):
        return []
    try:
        items = sf.load_recon_surfaces(Path(eng))
    except Exception:  # noqa: BLE001 — a recon read must never crash the fixpoint
        return []
    out = []
    for it in items or []:
        if isinstance(it, dict):
            out.append((str(it.get("kind", "")), str(it.get("value", "")), str(it.get("discovered_by", ""))))
    return out


def _live_hosts(eng: Path) -> list:
    """Live-host names from host_discovery.json (root OR a subdir), excluding entries flagged live:false."""
    eng = Path(eng)
    out, seen = [], set()
    cands = [eng / "host-discovery" / "host_discovery.json", eng / "host_discovery.json"] \
        + sorted(eng.glob("*/host_discovery.json"))
    for p in cands:
        d = _read_json(p)
        if not isinstance(d, dict):
            continue
        arr = d.get("live_hosts")
        if not isinstance(arr, list):
            arr = d.get("hosts")
        for h in (arr or []):
            if isinstance(h, dict) and h.get("live") is False:
                continue
            name = _hname(h)
            if name and name not in seen:
                seen.add(name)
                out.append(name)
    return out


def _mapped_hosts(eng: Path):
    """Hosts content-discovery declared a recon_depth rung for (recon_depth.json `hosts[].host|name`).
    None when NO recon_depth.json exists at all — a wholly-absent declaration is the recon-DEPTH gate's job,
    not a cross-pollination seed, so check 3 stays silent (never fires on a missing artifact)."""
    eng = Path(eng)
    for p in [eng / "content-discovery" / "recon_depth.json", eng / "recon_depth.json"] \
            + sorted(eng.glob("*/recon_depth.json")):
        if p.is_file():
            d = _read_json(p)
            if not isinstance(d, dict):
                return None
            out = []
            for h in (d.get("hosts") or []):
                if isinstance(h, dict):
                    name = h.get("host") or h.get("name")
                    if name and str(name).strip():
                        out.append(str(name).strip())
            return out
    return None


def _osint_subdomains(eng: Path) -> list:
    """Subdomains OSINT enumerated (osint.json `subdomains`). [] when OSINT recorded none."""
    eng = Path(eng)
    oj = _read_json(eng / "osint" / "osint.json") or _read_json(eng / "osint.json") or {}
    if not isinstance(oj, dict):
        return []
    out = []
    for x in (oj.get("subdomains") or []):
        n = _hname(x)
        if n:
            out.append(n)
    return out


def _hd_known_hosts(eng: Path):
    """Every host host-discovery already knows (live_hosts + hosts + subdomains + out_of_scope). None when NO
    host_discovery.json exists — host-discovery never ran, so check 5 stays silent (no missing-artifact fire)."""
    eng = Path(eng)
    hd = _read_json(eng / "host-discovery" / "host_discovery.json") or _read_json(eng / "host_discovery.json")
    if not isinstance(hd, dict):
        return None
    out = []
    for key in ("live_hosts", "hosts", "subdomains", "out_of_scope"):
        for x in (hd.get(key) or []):
            n = _hname(x)
            if n:
                out.append(n)
    return out


def _js_findings_tree(eng: Path) -> bool:
    """True when js-analysis produced its out/<site>/findings tree (proof it ran on SOME bundle)."""
    eng = Path(eng)
    for base in (eng / "js-analysis", eng):
        try:
            for d in base.glob("out/*/findings"):
                if d.is_dir():
                    return True
        except Exception:  # noqa: BLE001
            pass
    return False


# ------------------------------- the pure decision core ------------------------------- #
def compute_unpropagated(js_endpoints, js_params, cd_endpoints, cd_params,
                         live_hosts, mapped_hosts, osint_subs, hd_known,
                         *, cd_script_endpoints=(), js_ran=True, host_key=None) -> list:
    """Pure: from the already-extracted per-feeder sets, return the unpropagated cross-feeder seeds.

    Each returned dict is {"from", "to", "item", "why"}. Every check is GUARDED so it fires ONLY on a
    demonstrable seed (the downstream feeder ran and produced surface, yet is missing THIS upstream element),
    never on a missing artifact:

      * js-analysis -> content-discovery (endpoints/params): only when content-discovery mapped >=1 endpoint
        (`cd_endpoints` non-empty — it demonstrably ran); then any js endpoint/param absent from the
        content-discovery surface is a seed content-discovery never mined.
      * host-discovery -> content-discovery (live host): only when content-discovery mapped >=1 host
        (`mapped_hosts` non-empty — a recon_depth declaration exists with hosts); then a live host absent from
        that declared set is a host content-discovery mapped others but not.
      * content-discovery -> js-analysis (script re-crawl): only when js-analysis never ran (`js_ran` False)
        while content-discovery discovered script assets — the discovered JS was never analyzed.
      * OSINT -> host-discovery (subdomain probe): only when host-discovery ran (`hd_known` is not None); then
        an OSINT subdomain absent from everything host-discovery knows was never ingested/probed.
    """
    hk = host_key or _host_key
    js_endpoints = set(js_endpoints or ())
    js_params = set(js_params or ())
    cd_endpoints = set(cd_endpoints or ())
    cd_params = set(cd_params or ())
    cd_script_endpoints = set(cd_script_endpoints or ())
    unprop = []

    # 1 + 2: js-analysis endpoints/params not reflected in the content-discovery surface.
    if cd_endpoints:
        for ep in sorted(js_endpoints - cd_endpoints):
            unprop.append({"from": "js-analysis", "to": "content-discovery", "item": ep,
                           "why": "js-analysis discovered this endpoint but content-discovery never crawled / "
                                  "mapped it — re-run content-discovery seeded with it to mine its params + "
                                  "child routes"})
        for pr in sorted(js_params - cd_params):
            unprop.append({"from": "js-analysis", "to": "content-discovery", "item": pr,
                           "why": "js-analysis found this parameter but content-discovery never param-mined "
                                  "it — content-discovery ran without this seed"})

    # 3: host-discovery live host with no content-discovery recon_depth rung (it mapped others, not this one).
    if mapped_hosts:
        mapped_keys = {hk(h) for h in mapped_hosts}
        for h in sorted(set(live_hosts or ()), key=hk):
            if hk(h) and hk(h) not in mapped_keys:
                unprop.append({"from": "host-discovery", "to": "content-discovery", "item": h,
                               "why": "host-discovery found this live host but content-discovery has no "
                                      "recon_depth rung for it — it mapped other hosts, never this one"})

    # 4: content-discovery script asset that js-analysis never analyzed (its JS was never re-crawled).
    if (not js_ran) and cd_script_endpoints:
        for ep in sorted(cd_script_endpoints):
            unprop.append({"from": "content-discovery", "to": "js-analysis", "item": ep,
                           "why": "content-discovery discovered this script asset but js-analysis never ran on "
                                  "it — analyze its JS for endpoints / params / sinks"})

    # 5: OSINT subdomain host-discovery never ingested / probed.
    if hd_known is not None:
        known_keys = {hk(h) for h in hd_known}
        for s in sorted(set(osint_subs or ()), key=hk):
            if hk(s) and hk(s) not in known_keys:
                unprop.append({"from": "osint", "to": "host-discovery", "item": s,
                               "why": "OSINT enumerated this subdomain but host-discovery never ingested / "
                                      "probed it — re-run host-discovery seeded with it"})

    # stable de-dupe on (from, to, item)
    seen, out = set(), []
    for u in unprop:
        key = (u["from"], u["to"], u["item"])
        if key not in seen:
            seen.add(key)
            out.append(u)
    return out


def build(eng) -> dict:
    """Derive, from the existing engagement data, whether more recon rounds would still add surface.

    Returns {"converged": bool, "unpropagated": [{"from","to","item","why"}, ...], "rounds_suggested": int}.
    `converged` is True iff `unpropagated` is empty. `rounds_suggested` is the number of distinct feeder ->
    feeder hand-offs still pending (0 when converged). Pure w.r.t. its output for a fixed engagement tree
    (deterministic); all I/O is best-effort so a partial / absent engagement yields `converged: True`."""
    eng = Path(eng)
    items = _load_items(eng)

    js_endpoints = {v for (k, v, by) in items if by == "js-analysis" and k == "endpoint" and v}
    js_params = {v for (k, v, by) in items if by == "js-analysis" and k == "param" and v}
    js_any = any(by == "js-analysis" for (_k, _v, by) in items)
    cd_endpoints = {v for (k, v, by) in items if by.startswith("content-discovery") and k == "endpoint" and v}
    cd_params = {v for (k, v, by) in items if by.startswith("content-discovery") and k == "param" and v}
    cd_script_endpoints = {v for v in cd_endpoints if _looks_like_script(v)}

    live_hosts = _live_hosts(eng)
    mapped_hosts = _mapped_hosts(eng)
    osint_subs = _osint_subdomains(eng)
    hd_known = _hd_known_hosts(eng)
    js_ran = _js_findings_tree(eng) or js_any

    unprop = compute_unpropagated(
        js_endpoints, js_params, cd_endpoints, cd_params,
        live_hosts, mapped_hosts, osint_subs, hd_known,
        cd_script_endpoints=cd_script_endpoints, js_ran=js_ran, host_key=_host_key)

    edges = {(u["from"], u["to"]) for u in unprop}
    return {"converged": not unprop, "unpropagated": unprop, "rounds_suggested": len(edges)}


# ------------------------------- selftest ------------------------------- #
def selftest() -> None:
    hk = _host_key

    # 1) a js endpoint/param absent from the content-discovery surface -> unpropagated js -> content-discovery.
    u = compute_unpropagated({"/api/secret"}, {"token@/api/secret"}, {"/public"}, set(),
                             [], None, [], None)
    assert len(u) == 2, u
    assert {x["item"] for x in u} == {"/api/secret", "token@/api/secret"}
    assert all(x["from"] == "js-analysis" and x["to"] == "content-discovery" for x in u), u

    # 2) fully propagated (the js endpoint + param ARE in the content-discovery surface) -> converged ([]).
    u2 = compute_unpropagated({"/api/secret"}, {"token@/api/secret"},
                              {"/public", "/api/secret"}, {"token@/api/secret"}, [], None, [], None)
    assert u2 == [], u2

    # 3) content-discovery never ran (cd_endpoints empty) while js found endpoints -> NO js gap (guard). The
    #    absence is the recon-depth/source gate's job, not a cross-pollination seed.
    assert compute_unpropagated({"/api/secret"}, {"id@/x"}, set(), set(), [], None, [], None) == []

    # 4) host-discovery live host with no recon_depth rung -> host -> content-discovery; recon_depth absent
    #    (mapped_hosts None) -> silent (never fires on a missing artifact).
    uh = compute_unpropagated(set(), set(), set(), set(),
                              ["https://app.acme.com/", "legacy.acme.com"], ["app.acme.com"], [], None)
    assert len(uh) == 1 and uh[0]["from"] == "host-discovery" and hk(uh[0]["item"]) == "legacy.acme.com", uh
    assert compute_unpropagated(set(), set(), set(), set(),
                                ["legacy.acme.com"], None, [], None) == []  # recon_depth absent -> silent

    # 5) OSINT subdomain host-discovery never ingested -> osint -> host-discovery; hd absent -> silent.
    uo = compute_unpropagated(set(), set(), set(), set(), [], None,
                              ["new.acme.com", "app.acme.com"], ["app.acme.com"])
    assert len(uo) == 1 and uo[0]["from"] == "osint" and hk(uo[0]["item"]) == "new.acme.com", uo
    assert compute_unpropagated(set(), set(), set(), set(), [], None, ["new.acme.com"], None) == []

    # 6) content-discovery script js-analysis never analyzed (js_ran False) -> cd -> js; js ran -> silent.
    uc = compute_unpropagated(set(), set(), {"/static/app.js"}, set(), [], None, [], None,
                              cd_script_endpoints={"/static/app.js"}, js_ran=False)
    assert len(uc) == 1 and uc[0]["from"] == "content-discovery" and uc[0]["to"] == "js-analysis", uc
    assert compute_unpropagated(set(), set(), {"/static/app.js"}, set(), [], None, [], None,
                                cd_script_endpoints={"/static/app.js"}, js_ran=True) == []

    # 7) nothing enumerated at all -> converged (the clean / empty case: no false fire).
    assert compute_unpropagated(set(), set(), set(), set(), [], None, [], None) == []

    # 8) build() round-trip on a real on-disk engagement (exercises the surface.py import + extraction).
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        eng = Path(d)
        fnd = eng / "js-analysis" / "out" / "site" / "findings"
        fnd.mkdir(parents=True)
        (fnd / "endpoints.jsonl").write_text(json.dumps({"url": "/api/secret"}) + "\n", encoding="utf-8")
        (fnd / "params.jsonl").write_text(
            json.dumps({"name": "token", "endpoint": "/api/secret"}) + "\n", encoding="utf-8")
        cd = eng / "content-discovery"
        cd.mkdir(parents=True)
        (cd / "endpoints.txt").write_text("/public\n", encoding="utf-8")   # cd demonstrably ran
        res = build(eng)
        assert res["converged"] is False, res
        items = {u["item"] for u in res["unpropagated"]}
        assert "/api/secret" in items and "token@/api/secret" in items, res
        assert res["rounds_suggested"] == 1, res  # one pending edge: js-analysis -> content-discovery

        # now PROPAGATE: content-discovery reflects the js endpoint + param -> next build() converges.
        (cd / "endpoints.txt").write_text("/public\n/api/secret?token=x\n", encoding="utf-8")
        res2 = build(eng)
        assert res2["converged"] is True and res2["unpropagated"] == [], res2
        assert res2["rounds_suggested"] == 0, res2

    # 9) build() on an empty engagement -> converged (no feeders, no false fire).
    with tempfile.TemporaryDirectory() as d:
        assert build(Path(d)) == {"converged": True, "unpropagated": [], "rounds_suggested": 0}

    print("recon_converge selftest: OK")


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Redstrike intra-recon cross-pollination (feeder->feeder seeding) fixpoint.")
    ap.add_argument("--engagement", help="engagement dir to analyze")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--json", action="store_true", dest="as_json")
    args = ap.parse_args()

    if args.selftest:
        selftest()
        return 0
    if not args.engagement:
        ap.error("pass --engagement <dir>, or --selftest")
    res = build(Path(args.engagement))
    if args.as_json:
        print(json.dumps(res, indent=2))
    else:
        print(f"# Intra-recon convergence -- {args.engagement}")
        print(f"  converged: {res['converged']}  rounds_suggested: {res['rounds_suggested']}")
        for u in res["unpropagated"]:
            print(f"  - {u['from']} -> {u['to']}: {u['item']}")
            print(f"      {u['why']}")
        if res["converged"]:
            print("  (recon has reached a cross-feeder fixpoint; another round would add no surface)")
    return 0 if res["converged"] else 2


if __name__ == "__main__":
    sys.exit(main())
