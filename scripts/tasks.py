#!/usr/bin/env python3
"""
tasks.py -- aggregate an engagement's hunt task state into runtime/tasks.json for the console Tasks view.

WHY THIS EXISTS:
  An engagement's state is spread across many deterministic ledgers -- the coverage ledger (what ran),
  the surface ledger (what was discovered), the model ledger (who ran it), the diagnostics run record,
  and the live operator/chain/exhaustion queues. The console's Tasks (hunt task board) view wants ONE
  per-category row that joins them: the category's run status + depth, its finding tally by severity,
  the models that worked it, its review outcomes, the surfaces routed to it, and whether it is parked
  waiting on an approval or a chain. This producer is that read-only JOIN.

  It is a pure PROJECTION: it reads only existing artifacts (ALL optional -- a missing input yields an
  empty/null field, never a crash), adds no finding, sends no request, and never un-redacts anything.

CLI:
  python scripts/tasks.py --engagement <dir> [--out <path>]   # default out: runtime/tasks.json
  python scripts/tasks.py --selftest                          # offline self-check, no fs writes
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

# atomic_write (sibling): resolve the robust way proxy_import.py / surface.py do, so this runs both as
# `python scripts/tasks.py` and when imported with scripts/ on sys.path (the console / the tests).
try:
    from atomicio import atomic_write
except ImportError:  # pragma: no cover - only under path-based loading without scripts/ on sys.path
    import importlib.util as _ilu
    _aspec = _ilu.spec_from_file_location("atomicio", str(Path(__file__).resolve().parent / "atomicio.py"))
    _amod = _ilu.module_from_spec(_aspec)
    _aspec.loader.exec_module(_amod)
    atomic_write = _amod.atomic_write

SCHEMA_VERSION = 1
_OPEN_STATUS = "pending"
_VERDICT_SUFFIX = ".verdict.json"


# ------------------------------- small helpers ------------------------------- #
def _utc_now_str(now: datetime | None = None) -> str:
    return (now or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _read_json(path: Path):
    """Parse a JSON artifact; missing / unreadable / malformed => None. Never raises."""
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _as_int(v, default: int = 0) -> int:
    return v if isinstance(v, int) and not isinstance(v, bool) else default


def _str_or_none(v):
    return v if isinstance(v, str) and v != "" else None


def _sev_bucket(sev):
    """Map a finding severity to one of the four tallied buckets, or None for info/unknown."""
    s = str(sev or "").strip().lower()
    if s in ("critical", "crit"):
        return "critical"
    if s == "high":
        return "high"
    if s in ("medium", "med", "moderate"):
        return "medium"
    if s == "low":
        return "low"
    return None


def class_to_category(categories) -> dict:
    """Map an executor/class name (a findings.json parent dir, or a chain-pending `class`) -> the
    coverage category id that owns it. Each category id maps to itself; each of its `skills[]` maps to
    it (so `idor` -> `authz`, `xss-reflected` -> `xss`)."""
    m: dict = {}
    for c in categories or []:
        cid = c.get("id") if isinstance(c, dict) else None
        if not cid:
            continue
        m.setdefault(cid, cid)
        for sk in c.get("skills") or []:
            if sk:
                m.setdefault(str(sk), cid)
    return m


# ------------------------------- finding collection ------------------------------- #
def _findings_list(data):
    """The finding objects from a findings.json payload (a bare list, or a {findings:[...]} envelope)."""
    if isinstance(data, list):
        return [f for f in data if isinstance(f, dict)]
    if isinstance(data, dict) and isinstance(data.get("findings"), list):
        return [f for f in data["findings"] if isinstance(f, dict)]
    return []


def collect_findings(eng: Path, cls_to_cat: dict) -> dict:
    """{finding_id -> {category, severity}} from per-class `<class>/findings.json` (the parent dir is
    the class -> coverage category), supplemented by report/findings_consolidated.json (de-duped by id;
    per-class attribution wins). Deterministic (sorted file order; first attribution for an id wins)."""
    out: dict = {}
    for p in sorted(eng.glob("*/findings.json")):
        cls = p.parent.name
        cat = cls_to_cat.get(cls, cls)
        for f in _findings_list(_read_json(p)):
            fid = f.get("id")
            if fid:
                out.setdefault(str(fid), {"category": cat, "severity": str(f.get("severity") or "")})
    cons = eng / "report" / "findings_consolidated.json"
    for f in _findings_list(_read_json(cons)):
        fid = f.get("id")
        if fid and str(fid) not in out:
            # consolidated findings carry no class field -> cannot be attributed to a coverage
            # category; recorded (de-duped) but with category None so they are not mis-bucketed.
            out[str(fid)] = {"category": None, "severity": str(f.get("severity") or "")}
    return out


def collect_verdicts(eng: Path) -> dict:
    """{finding_id -> verdict} from reviews/<id>.verdict.json and <class>/reviews/<id>.verdict.json.
    A `.secondary` verdict is folded onto the base finding id; a primary verdict wins over a secondary
    one for the same finding. Non-finding verdicts (e.g. recall_audit) are kept keyed by their stem."""
    out: dict = {}        # fid -> (verdict, is_secondary)
    seen_paths = set()
    for p in sorted(list(eng.glob("reviews/*" + _VERDICT_SUFFIX))
                    + list(eng.glob("*/reviews/*" + _VERDICT_SUFFIX))):
        rp = p.resolve()
        if rp in seen_paths:
            continue
        seen_paths.add(rp)
        raw = p.name[: -len(_VERDICT_SUFFIX)]
        is_sec = raw.endswith(".secondary")
        fid = raw[: -len(".secondary")] if is_sec else raw
        data = _read_json(p) or {}
        verdict = data.get("verdict")
        if not verdict:
            continue
        prev = out.get(fid)
        if prev is None or (prev[1] and not is_sec):   # prefer a primary verdict over a secondary one
            out[fid] = (str(verdict).lower(), is_sec)
    return {fid: v for fid, (v, _s) in out.items()}


# ------------------------------- the join ------------------------------- #
def _latest_run(diag) -> dict:
    runs = diag.get("runs") if isinstance(diag, dict) else None
    if isinstance(runs, list):
        for r in reversed(runs):
            if isinstance(r, dict):
                return r
    return {}


def _run_status(diag) -> dict:
    r = _latest_run(diag)
    tf = r.get("tool_failures")
    return {
        "mode": _str_or_none(r.get("mode")),
        "outcome": _str_or_none(r.get("outcome")),
        "started": _str_or_none(r.get("started")),
        "ended": _str_or_none(r.get("ended")),
        "findings_count": _as_int(r.get("findings_count"), 0),
        "degraded_reason": _str_or_none(r.get("degraded_reason")),
        "tool_failures": len(tf) if isinstance(tf, list) else _as_int(tf, 0),
    }


def _category_findings(cat_id, findings_by_id) -> dict:
    tally = {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0}
    for info in findings_by_id.values():
        if info.get("category") != cat_id:
            continue
        tally["total"] += 1
        b = _sev_bucket(info.get("severity"))
        if b:
            tally[b] += 1
    return tally


def _category_models(cat_id, entries) -> list:
    out = []
    for e in entries or []:
        if isinstance(e, dict) and e.get("category") == cat_id:
            out.append({"role": _str_or_none(e.get("role")) or "",
                        "model": _str_or_none(e.get("model")) or "",
                        "ts": _str_or_none(e.get("ts")) or ""})
    return out


def _category_review(cat_id, verdicts, findings_by_id) -> dict:
    tally = {"accepted": 0, "rejected": 0, "pending": 0}
    for fid, verdict in verdicts.items():
        if findings_by_id.get(fid, {}).get("category") != cat_id:
            continue
        if verdict == "accepted":
            tally["accepted"] += 1
        elif verdict == "rejected":
            tally["rejected"] += 1
        else:
            tally["pending"] += 1
    return tally


def _category_surfaces(cat_id, surfaces) -> list:
    out = []
    for s in surfaces or []:
        if not isinstance(s, dict):
            continue
        if cat_id in (s.get("routed_to") or []):
            out.append({"id": _str_or_none(s.get("id")) or "",
                        "kind": _str_or_none(s.get("kind")) or "",
                        "value": _str_or_none(s.get("value")) or "",
                        "status": _str_or_none(s.get("status")) or ""})
    return out


def build_tasks(eng_dir, *, engagement_id: str | None = None, now: datetime | None = None) -> dict:
    """Join an engagement's ledgers + queues into the runtime/tasks.json shape. Every input is optional
    and tolerated; the result is deterministic given the same inputs + `now`."""
    eng = Path(eng_dir)

    coverage = _read_json(eng / "coverage_ledger.json") or {}
    categories = coverage.get("categories") if isinstance(coverage, dict) else []
    categories = [c for c in (categories or []) if isinstance(c, dict)]
    cls_to_cat = class_to_category(categories)

    surface = _read_json(eng / "surface_ledger.json") or {}
    surfaces = surface.get("surfaces") if isinstance(surface, dict) else []

    model_ledger = _read_json(eng / "runtime" / "model_ledger.json") or {}
    entries = model_ledger.get("entries") if isinstance(model_ledger, dict) else []

    diag = _read_json(eng / "runtime" / "diagnostics.json") or {}

    approvals = _read_json(eng / "runtime" / "approvals_pending.json")
    approvals = approvals if isinstance(approvals, list) else []

    chain = _read_json(eng / "runtime" / "chain-pending.json") or {}
    chain_pending = chain.get("pending") if isinstance(chain, dict) else []
    chain_pending = [c for c in (chain_pending or []) if isinstance(c, dict)]

    exhaustion = _read_json(eng / "runtime" / "exhaustion_review.json") or {}

    findings_by_id = collect_findings(eng, cls_to_cat)
    verdicts = collect_verdicts(eng)

    # which coverage categories have a finding parked in the chain queue (lane tagging)
    awaiting_chain_cats = set()
    for c in chain_pending:
        cat = cls_to_cat.get(c.get("class")) or findings_by_id.get(str(c.get("id")), {}).get("category")
        if cat:
            awaiting_chain_cats.add(cat)

    tasks = []
    for c in categories:
        cid = c.get("id")
        if not cid:
            continue
        status = c.get("status") if c.get("status") else _OPEN_STATUS
        tasks.append({
            "id": cid,
            "name": _str_or_none(c.get("name")) or cid,
            "phase": _str_or_none(c.get("phase")) or "",
            "status": status,
            "attempts": _as_int(c.get("attempts"), 0),
            "reason": _str_or_none(c.get("reason")),
            "findings": _category_findings(cid, findings_by_id),
            "models": _category_models(cid, entries),
            "review": _category_review(cid, verdicts, findings_by_id),
            "surfaces": _category_surfaces(cid, surfaces),
            "lane": "awaiting-chain" if cid in awaiting_chain_cats else None,
        })

    lanes = {
        "awaiting_approval": [
            {"fingerprint": _str_or_none(a.get("fingerprint")) or "",
             "tool_name": _str_or_none(a.get("tool_name")) or "",
             "summary": _str_or_none(a.get("summary")) or "",
             "deferred_at": _str_or_none(a.get("deferred_at")) or ""}
            for a in approvals if isinstance(a, dict)
        ],
        "awaiting_chain": [
            {"id": _str_or_none(c.get("id")) or "",
             "class": _str_or_none(c.get("class")) or "",
             "title": _str_or_none(c.get("title")) or "",
             "asset": _str_or_none(c.get("asset")) or ""}
            for c in chain_pending
        ],
        "final_gate": {
            "verdict": _str_or_none(exhaustion.get("verdict")),
            "reviewed_at": _str_or_none(exhaustion.get("reviewed_at")),
            "gaps": len(exhaustion.get("gaps")) if isinstance(exhaustion.get("gaps"), list) else 0,
        },
    }

    totals = {
        "tasks": len(tasks),
        "open": sum(1 for t in tasks if t["status"] == _OPEN_STATUS),
        "attempted": sum(1 for t in tasks if t["status"] == "attempted"),
        "blocked": sum(1 for t in tasks if t["status"] == "blocked"),
        "findings": sum(t["findings"]["total"] for t in tasks),
    }

    return {
        "version": SCHEMA_VERSION,
        "engagement": engagement_id or eng.name,
        "generated_at": _utc_now_str(now),
        "run_status": _run_status(diag),
        "tasks": tasks,
        "lanes": lanes,
        "totals": totals,
    }


def write_tasks(eng_dir, out_path=None, *, now: datetime | None = None) -> dict:
    """Build and atomically write runtime/tasks.json (deterministic byte output). Returns the object."""
    eng = Path(eng_dir)
    out = build_tasks(eng, engagement_id=eng.name, now=now)
    dest = Path(out_path) if out_path else (eng / "runtime" / "tasks.json")
    atomic_write(dest, json.dumps(out, indent=2) + "\n")
    return out


# ------------------------------- selftest + CLI ------------------------------- #
def _write(p: Path, obj):
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(obj), encoding="utf-8")


def selftest() -> None:
    import importlib.util
    import tempfile
    now = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)

    # class->category mapping
    cats = [
        {"id": "xss", "name": "Cross-site scripting", "phase": "web",
         "skills": ["xss-context", "xss-reflected"], "status": "attempted", "attempts": 6,
         "reason": "one reflected XSS"},
        {"id": "authz", "name": "Authorization", "phase": "web",
         "skills": ["authz-context", "idor"], "status": "pending", "attempts": 0, "reason": None},
        {"id": "cors", "name": "CORS", "phase": "web", "skills": ["cors"],
         "status": "attempted", "attempts": 3},
    ]
    c2c = class_to_category(cats)
    assert c2c["xss-reflected"] == "xss" and c2c["idor"] == "authz" and c2c["cors"] == "cors", c2c

    with tempfile.TemporaryDirectory() as d:
        eng = Path(d) / "eng-x"
        (eng / "runtime").mkdir(parents=True)
        _write(eng / "coverage_ledger.json", {"engagement": "eng-x", "categories": cats})
        _write(eng / "surface_ledger.json", {"surfaces": [
            {"id": "endpoint:a", "kind": "endpoint", "value": "/api/me",
             "routed_to": ["authz", "cors"], "status": "tested"},
            {"id": "param:b", "kind": "param", "value": "q@/raw", "routed_to": ["xss"],
             "status": "discovered"},
        ]})
        _write(eng / "runtime" / "model_ledger.json", {"entries": [
            {"role": "executor", "category": "xss", "model": "opus", "ts": "2026-01-01T00:00:00Z"},
            {"role": "reviewer", "category": None, "model": "sonnet", "ts": "2026-01-01T00:01:00Z"},
        ]})
        _write(eng / "runtime" / "diagnostics.json", {"runs": [
            {"session": "s0", "mode": "autonomous", "outcome": "ok", "started": "a", "ended": "b",
             "findings_count": 1, "tool_failures": []},
            {"session": "s1", "mode": "autonomous", "outcome": "failed", "started": "c", "ended": "d",
             "findings_count": 2, "degraded_reason": "engine crash",
             "tool_failures": [{"tool": "Bash"}, {"tool": "Bash"}]},
        ]})
        _write(eng / "runtime" / "approvals_pending.json", [
            {"fingerprint": "fp1", "tool_name": "Bash", "command": "ls", "summary": "Bash: ls",
             "deferred_at": "2026-01-01T00:02:00Z"}])
        _write(eng / "runtime" / "chain-pending.json", {"pending": [
            {"id": "RS-1", "class": "cors", "title": "CORS chain", "asset": "/api/me",
             "anchors": ["x"]}]})
        _write(eng / "runtime" / "exhaustion_review.json",
               {"verdict": "no_gaps_found", "reviewed_at": "2026-01-01T01:00:00Z", "gaps": []})
        # per-class findings + a consolidated dup (must not double-count)
        _write(eng / "xss-reflected" / "findings.json",
               [{"id": "RS-1", "severity": "medium", "category": {"cwe": "CWE-79"}}])
        _write(eng / "cors" / "findings.json",
               [{"id": "RS-2", "severity": "high"}])
        _write(eng / "report" / "findings_consolidated.json",
               {"findings": [{"id": "RS-1", "severity": "medium"}, {"id": "RS-2", "severity": "high"}]})
        # reviews: a primary + a secondary for the same finding (primary wins, no double count)
        _write(eng / "reviews" / "RS-1.verdict.json", {"verdict": "accepted"})
        _write(eng / "reviews" / "RS-1.secondary.verdict.json", {"verdict": "accepted"})
        _write(eng / "cors" / "reviews" / "RS-2.verdict.json", {"verdict": "rejected"})
        _write(eng / "reviews" / "recall_audit.verdict.json", {"verdict": "pass"})  # non-finding -> ignored

        out = build_tasks(eng, now=now)

        # run_status from the LATEST run
        assert out["run_status"]["outcome"] == "failed", out["run_status"]
        assert out["run_status"]["tool_failures"] == 2, out["run_status"]
        assert out["run_status"]["degraded_reason"] == "engine crash"

        rows = {t["id"]: t for t in out["tasks"]}
        assert set(rows) == {"xss", "authz", "cors"}, rows.keys()
        # findings tally (deduped vs consolidated): xss=1 medium, cors=1 high, authz=0
        assert rows["xss"]["findings"] == {"total": 1, "critical": 0, "high": 0, "medium": 1, "low": 0}
        assert rows["cors"]["findings"]["high"] == 1 and rows["cors"]["findings"]["total"] == 1
        assert rows["authz"]["findings"]["total"] == 0
        # review tally (primary wins; counted once)
        assert rows["xss"]["review"] == {"accepted": 1, "rejected": 0, "pending": 0}, rows["xss"]["review"]
        assert rows["cors"]["review"] == {"accepted": 0, "rejected": 1, "pending": 0}
        # surfaces routed_to
        assert [s["id"] for s in rows["authz"]["surfaces"]] == ["endpoint:a"]
        assert [s["id"] for s in rows["xss"]["surfaces"]] == ["param:b"]
        # models filtered by category
        assert rows["xss"]["models"] == [{"role": "executor", "model": "opus", "ts": "2026-01-01T00:00:00Z"}]
        assert rows["authz"]["models"] == []
        # lane tagging: cors has a pending chain
        assert rows["cors"]["lane"] == "awaiting-chain" and rows["xss"]["lane"] is None
        # lanes
        assert len(out["lanes"]["awaiting_approval"]) == 1 and out["lanes"]["awaiting_approval"][0]["fingerprint"] == "fp1"
        assert out["lanes"]["awaiting_chain"][0]["class"] == "cors"
        assert out["lanes"]["final_gate"] == {"verdict": "no_gaps_found",
                                              "reviewed_at": "2026-01-01T01:00:00Z", "gaps": 0}
        # totals
        assert out["totals"] == {"tasks": 3, "open": 1, "attempted": 2, "blocked": 0, "findings": 2}, out["totals"]

    # missing-input tolerance: an empty engagement dir never crashes, emits empty/null fields.
    with tempfile.TemporaryDirectory() as d:
        eng = Path(d) / "eng-empty"
        eng.mkdir()
        out = build_tasks(eng, now=now)
        assert out["tasks"] == [] and out["totals"]["tasks"] == 0, out
        assert out["run_status"]["mode"] is None and out["run_status"]["findings_count"] == 0
        assert out["lanes"]["final_gate"]["verdict"] is None
        assert out["lanes"]["awaiting_approval"] == [] and out["lanes"]["awaiting_chain"] == []

    # output validates against the authored schema (strict)
    here = Path(__file__).resolve().parent
    spec = importlib.util.spec_from_file_location("rs_structvalidate_tasks", here / "structvalidate.py")
    sv = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sv)
    schema = sv.load_schema(here.parent / "skills" / "_contract", "tasks.schema.json")
    assert schema is not None, "tasks.schema.json must load"
    viol = sv.validate(out, schema)
    assert viol == [], viol

    print("tasks selftest: OK")


def main(argv=None) -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
    except Exception:
        pass
    ap = argparse.ArgumentParser(
        description="Join an engagement's coverage / surface / model ledgers + run diagnostics + the "
                    "operator/chain/exhaustion queues into a per-category hunt task board "
                    "(runtime/tasks.json).")
    ap.add_argument("--engagement", metavar="DIR", help="engagement directory to aggregate")
    ap.add_argument("--out", metavar="PATH", help="output path (default: <engagement>/runtime/tasks.json)")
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
    out = write_tasks(eng, args.out)
    dest = args.out or str(eng / "runtime" / "tasks.json")
    t = out["totals"]
    print(f"# tasks -- {t['tasks']} categor(ies): {t['open']} open · {t['attempted']} attempted · "
          f"{t['blocked']} blocked · {t['findings']} finding(s) -> {dest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
