#!/usr/bin/env python3
"""surface_observed — reconcile OBSERVED wire traffic against the surface ledger.

The re-convergence inbox (`reconvergence.md`) is the one VOLUNTARY coordination seam in the framework:
surface discovered mid-hunt is routed back only if an executor EMITS an observation. Every other
discipline is mechanical at a chokepoint (scope gate, write gate, rate gate, the surface/coverage
gates). So when a new endpoint is merely NARRATED — "found Account/ChangeEMail (ATO vector)" in the
run log — and never emitted, it slips: the surface gate covers recon-time surface only, and the
re-convergence gate is inbox-conditional ("no inbox => no gate").

This closes that gap the same way the write-gate closed the approvals gap — mechanically, keyed on
EVIDENCE not the model's memory. To discover an endpoint at all, a request had to cross the chokepoint
that logs it: every bespoke request funnels through rs_http -> `runtime/http_log.jsonl`, and proxied
traffic is exported to `proxy-context/http_history.json`. This reconciler extracts every distinct,
in-scope, EXISTS-status endpoint actually touched, diffs it against `surface_ledger.json`, and either:

  --validate : prints the untracked delta and exits 2 (a hard close-gate miss), else exits 0;
  --apply    : folds the untracked delta into `reconvergence/inbox.jsonl` as `endpoint` observations,
               so the existing re-convergence fixpoint (reconverge.py --apply) routes it and re-opens
               the classes it maps to. Idempotent — never re-emits an endpoint already in the inbox
               or the ledger.

ENDPOINTS ONLY (paths): the clean signal. Params observed on the wire are fuzzing-noisy (an injection
probe adds synthetic params), so param enumeration stays the recon feeders' job, not the wire's. Path
and host normalization reuse surface.py's helpers verbatim, so a reconciled endpoint matches an
existing ledger row exactly (no false "untracked" for surface already recorded). Stdlib only, runnable
as `python surface_observed.py --validate --engagement <dir>` (the CI convention).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve()
sys.path.insert(0, str(HERE.parent))  # scripts/ — so the sibling imports work when loaded by PATH too

import surface as _sf   # noqa: E402  — _path_and_params / _read_json / _iter_jsonl (canonical normalization)
import rs_http as _rs    # noqa: E402  — load_scope / scope_verdict (the authoritative scope matcher)

SOURCE = "observed-reconciler"
_SHOW_CAP = 20   # cap the untracked list in a gate message so a big crawl can't flood the output


def _exists_status(s) -> bool:
    """True when a status means the endpoint EXISTS and is routable: any 2xx/3xx, or 401/403/405
    (auth-gated / method-not-allowed still prove the route). 404 / 400 / 429 / 5xx / missing are NOT
    'discovered surface' (a 404 is a wordlist miss; a 5xx may be a malformed probe) — excluded so the
    gate stays precise and a fuzz miss never reads as a new endpoint."""
    try:
        s = int(s)
    except (TypeError, ValueError):
        return False
    return (200 <= s < 400) or s in (401, 403, 405)


def _norm_endpoint(value) -> str:
    """The stable endpoint key: surface.py's path normalization (drops scheme+host+query). Both the
    observed URLs and the ledger rows go through this, so the diff compares like with like."""
    path, _ = _sf._path_and_params(value)
    return path or str(value or "").strip()


def _observed_from_http_log(eng: Path) -> list:
    """Endpoints from runtime/http_log.jsonl — the authoritative bespoke-request record. Every entry is
    IN SCOPE by construction (rs_http raises ScopeError before a logged send) and the URL's path is
    intact even though query secrets are redacted, so path reconciliation is unaffected."""
    urls = []
    for o in _sf._iter_jsonl(eng / "runtime" / "http_log.jsonl"):
        if not isinstance(o, dict):
            continue
        url = o.get("url")
        if url and _exists_status(o.get("status")):
            urls.append(str(url))
    return urls


def _observed_from_proxy(eng: Path, scope) -> list:
    """Endpoints from proxy-context/http_history.json (canonical object-with-exchanges[] or the legacy
    flat array). The proxy is a separate transport, so each is re-checked against scope before use."""
    data = _sf._read_json(eng / "proxy-context" / "http_history.json")
    if isinstance(data, dict):
        exchanges = data.get("exchanges") or []
    elif isinstance(data, list):
        exchanges = data
    else:
        return []
    urls = []
    for ex in exchanges:
        if not isinstance(ex, dict) or not _exists_status(ex.get("status")):
            continue
        host = str(ex.get("host") or "").strip()
        path = str(ex.get("path") or "").strip()
        if not path:
            continue
        url = f"https://{host}{path}" if host else path
        if scope is not None:
            try:
                ok, _ = _rs.scope_verdict(url, scope)
            except Exception:
                ok = False
            if not ok:
                continue
        urls.append(url)
    return urls


def observed_endpoint_keys(eng: Path) -> dict:
    """{normalized endpoint key -> a sample raw URL} for every in-scope, exists-status endpoint TOUCHED
    on the wire (http_log always; proxy history only when scope loads to re-verify it)."""
    eng = Path(eng)
    try:
        scope = _rs.load_scope(eng)
    except Exception:
        scope = None
    urls = _observed_from_http_log(eng)           # in-scope by construction
    if scope is not None:
        urls += _observed_from_proxy(eng, scope)   # re-verified against scope
    keys: dict = {}
    for u in urls:
        k = _norm_endpoint(u)
        if k:
            keys.setdefault(k, u)
    return keys


def ledger_endpoint_keys(eng: Path) -> set:
    """The normalized endpoint keys already tracked in surface_ledger.json (any status)."""
    led = _sf._read_json(Path(eng) / "surface_ledger.json") or {}
    out = set()
    for s in led.get("surfaces", []) or []:
        if isinstance(s, dict) and s.get("kind") == "endpoint":
            k = _norm_endpoint(s.get("value"))
            if k:
                out.add(k)
    return out


def _inbox_endpoint_keys(eng: Path) -> set:
    """Endpoint keys already staged in reconvergence/inbox.jsonl, so --apply never double-emits."""
    out = set()
    for rec in _sf._iter_jsonl(Path(eng) / "reconvergence" / "inbox.jsonl"):
        if not isinstance(rec, dict):
            continue
        for s in rec.get("surface", []) or []:
            if isinstance(s, dict) and s.get("kind") == "endpoint":
                k = _norm_endpoint(s.get("value"))
                if k:
                    out.add(k)
    return out


def untracked_endpoints(eng: Path) -> list:
    """Sorted endpoint keys OBSERVED on the wire but absent from the surface ledger — surface discovered
    mid-hunt that was never routed. The core of the gap this module closes."""
    obs = observed_endpoint_keys(eng)
    led = ledger_endpoint_keys(eng)
    return sorted(k for k in obs if k not in led)


def apply(eng: Path) -> int:
    """Fold the untracked-observed endpoints into the re-convergence inbox as `endpoint` observations
    (dedup vs the inbox + ledger). reconverge.py --apply then routes them and re-opens the classes.
    Returns the count newly emitted. The record is machine-generated and vocab-safe; reconverge's ingest
    still validates + quarantines on READ, so a raw append can never corrupt the ledgers."""
    eng = Path(eng)
    missing = untracked_endpoints(eng)
    already = _inbox_endpoint_keys(eng)
    to_emit = [m for m in missing if m not in already]
    if not to_emit:
        return 0
    record = {
        "source": SOURCE,
        "signals": [],
        "surface": [{"kind": "endpoint", "value": v, "discovered_by": SOURCE} for v in to_emit],
    }
    inbox = eng / "reconvergence" / "inbox.jsonl"
    inbox.parent.mkdir(parents=True, exist_ok=True)
    with open(inbox, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(record) + "\n")
    return len(to_emit)


def observed_surface_hard_errors(eng) -> list:
    """The HARD gate payload (imported by verify_completion). Returns error line(s) when endpoints were
    touched on the wire but never tracked — else []. Degrades to [] when the wire evidence is absent (no
    http_log => nothing to reconcile) or the ledger is missing (that case is the surface gate's own)."""
    eng = Path(eng)
    if not (eng / "runtime" / "http_log.jsonl").is_file():
        return []
    if not (eng / "surface_ledger.json").is_file():
        return []
    try:
        missing = untracked_endpoints(eng)
    except Exception:
        return []
    if not missing:
        return []
    shown = ", ".join(missing[:_SHOW_CAP])
    more = "" if len(missing) <= _SHOW_CAP else f" (+{len(missing) - _SHOW_CAP} more)"
    return ["observed-surface gate (close → an endpoint TOUCHED on the wire must be tracked + tested): "
            f"{len(missing)} endpoint(s) appear in runtime/http_log.jsonl / proxy history but are NOT in "
            "surface_ledger.json — discovered mid-hunt and never routed. Fold them in with "
            "`scripts/surface_observed.py --apply --engagement <dir>` then `scripts/reconverge.py --apply`, "
            f"and re-hunt the re-opened classes. Untracked: {shown}{more}"]


def _selftest() -> int:
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        eng = Path(d)
        (eng / "runtime").mkdir()
        (eng / "scope.yaml").write_text(
            "engagement: t\nin_scope:\n  domains:\n    - app.test\nrules:\n  rate_limit_rps: 5\n",
            encoding="utf-8")
        (eng / "surface_ledger.json").write_text(json.dumps(
            {"engagement": "t", "surfaces": [{"id": "s1", "kind": "endpoint", "value": "/known"}]}),
            encoding="utf-8")
        (eng / "runtime" / "http_log.jsonl").write_text("\n".join(json.dumps(r) for r in [
            {"url": "https://app.test/known", "host": "app.test", "status": 200},     # already tracked
            {"url": "https://app.test/Account/ChangeEMail", "host": "app.test", "status": 200},  # NEW
            {"url": "https://app.test/missing", "host": "app.test", "status": 404},    # 404 -> not surface
        ]) + "\n", encoding="utf-8")
        miss = untracked_endpoints(eng)
        assert miss == ["/Account/ChangeEMail"], miss
        assert observed_surface_hard_errors(eng), "a hard error is raised while untracked"
        assert apply(eng) == 1, "one endpoint folded into the inbox"
        assert apply(eng) == 0, "idempotent — not re-emitted"
        recs = [json.loads(l) for l in (eng / "reconvergence" / "inbox.jsonl").read_text().splitlines()]
        assert recs[0]["surface"][0]["value"] == "/Account/ChangeEMail", recs
    print("OK surface_observed selftest")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="reconcile observed wire traffic against the surface ledger")
    ap.add_argument("--engagement", help="engagement dir")
    ap.add_argument("--validate", action="store_true", help="exit 2 if untracked-observed endpoints exist")
    ap.add_argument("--apply", action="store_true", help="fold untracked-observed endpoints into the re-convergence inbox")
    ap.add_argument("--json", action="store_true", dest="as_json")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()

    if args.selftest:
        return _selftest()
    if not args.engagement or not (args.validate or args.apply):
        ap.error("choose --validate or --apply with --engagement, or --selftest")
    eng = Path(args.engagement)

    if args.apply:
        n = apply(eng)
        if args.as_json:
            print(json.dumps({"emitted": n}))
        else:
            print(f"folded {n} untracked-observed endpoint(s) into reconvergence/inbox.jsonl"
                  if n else "no untracked-observed endpoints to fold")
        return 0

    missing = untracked_endpoints(eng)
    if args.as_json:
        print(json.dumps({"untracked": missing}))
    else:
        for m in missing:
            print(f"untracked-observed: {m}")
        print(f"{len(missing)} untracked-observed endpoint(s)" if missing
              else "observed surface reconciled — no untracked endpoints")
    return 2 if missing else 0


if __name__ == "__main__":
    sys.exit(main())
