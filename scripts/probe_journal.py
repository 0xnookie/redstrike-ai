#!/usr/bin/env python3
"""probe_journal — the ADVISORY negative-probe journal (durable "I tried X, it was negative").

An executor sometimes tests a route/param for a class, concludes it is NEGATIVE, but the process dies
before it runs `coverage.py --mark` — so that analytic conclusion is LOST and re-computed from scratch on
resume. This journal lets an executor durably record "probed <route> for <class> → negative (reason)" so a
resumed run can DEPRIORITIZE re-probing those routes instead of paying for the same dead-end twice.

THE ONE HARD CONSTRAINT — the journal is ADVISORY ONLY. It may only LOWER re-probe PRIORITY. It must NEVER
hard-skip a route/class, NEVER satisfy or feed a close-gate, NEVER mark coverage. A recorded negative is a
HINT, never proof of coverage. That is why:

  * the ONLY durable writes are two files — the journal (`reconvergence/probe_journal.jsonl`) and a staged
    hint file (`runtime/probe_journal_active.json`). This module writes NO ledger (coverage.py / surface.py
    stay the sole ledger owners), NO re-convergence inbox (that is the observed-surface reconciler's seam).
  * the `verdict` enum is a FIREWALL: {negative, inconclusive} only. `clear` / `covered` / any
    coverage-state word is REJECTED at write time, so a journal row can never carry a "covered" claim.
  * the CLI has `--append` / `--show` / `--consume` and deliberately NO `--validate` / `--apply` (those are
    the observed-surface reconciler's gate-feeding verbs — not replicated here).

Writer posture mirrors reconverge.py: build ONE record, VALIDATE at write time, refuse-and-explain on a
dirty record (writing nothing), and have every reader RE-VALIDATE on read so a raw/hand-appended line can
never corrupt a consumer. `consume()` additionally DROPS entries that are stale (recorded under a different
scope fingerprint → the route returns to FULL priority) or whose class is no longer outstanding per the
coverage ledger (fail-OPEN: keep the entry if the ledger can't be read). Stdlib only, runnable as
`python scripts/probe_journal.py --append --engagement <dir> --class idor --route /api/orders --verdict
negative --reason "enumerated ids 1..50 as user A, all 403"` (mirrors the surface_observed CLI convention).

SECOND RECORD KIND — recon OBSERVATIONS ("I looked at X, here is what's there"). A probe negative answers
"is CLASS C absent on ROUTE R?"; a recon observation answers "what did GET <host><path> return?" — the
durable home for "`/.well-known/security.txt` → 200, standard file", "`/robots.txt` → 404", "CORS: 3 origins
tested, all negative". Without it, a resumed/compacted run re-discovers the same well-known endpoints every
session. Observations live in the SAME journal file discriminated by `kind == "observation"`, are
HOST-scoped (not class/route-keyed), and carry NO `verdict` — so the negative-probe reader (`_normalize_row`,
which requires a verdict) skips them and the firewall above is completely untouched. An observation is
EQUALLY advisory: it records what is present so resume doesn't re-fetch it; it NEVER satisfies a close-gate,
marks coverage, or proves a vuln class absent. CLI: `--observe --engagement <dir> --host h --path
/.well-known/security.txt --status 200 --observation standard_file --note "Contact: ..."`, and the
before-probe lookup `--check-observed --engagement <dir> --host h --path /.well-known/security.txt`.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve()
sys.path.insert(0, str(HERE.parent))  # scripts/ — so the sibling imports work when loaded by PATH too

import surface as _sf   # noqa: E402  — _path_and_params / _attr_param / _read_json / _iter_jsonl (canonical)

# The journal + the staged hint file are the ONLY two files this module ever writes.
JOURNAL_REL = ("reconvergence", "probe_journal.jsonl")
ACTIVE_REL = ("runtime", "probe_journal_active.json")
ROUTING_MAP = HERE.parent.parent / "skills" / "_contract" / "routing-map.json"

# FIREWALL: the only verdicts the journal records. A recorded negative/inconclusive is a HINT, never a
# coverage state — so `clear` / `covered` / `done` / anything else is refused at write time.
_VALID_VERDICTS = ("inconclusive", "negative")
_MIN_REASON = 12   # chars — a reason "of real length" so the journal can't degenerate to "n/a"

_COVERAGE_MOD = None   # cached path-loaded scripts/coverage.py (see _coverage_mod)


# ------------------------------- paths / primitives ------------------------------- #
def _journal_path(eng: Path) -> Path:
    return Path(eng) / JOURNAL_REL[0] / JOURNAL_REL[1]


def _active_path(eng: Path) -> Path:
    return Path(eng) / ACTIVE_REL[0] / ACTIVE_REL[1]


def _now_iso() -> str:
    """An ISO-8601 UTC timestamp with a trailing Z (e.g. 2026-12-18T12:00:00Z)."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _scope_fp(eng: Path) -> str:
    """Short sha1 (first 8 hex) over the SORTED, newline-joined in-scope domains + urls from
    runtime/scope.json — the scope FINGERPRINT the writer stamps on each record. A resumed run under a
    changed scope computes a DIFFERENT fingerprint, so consume() drops the now-stale negatives and the
    route returns to full priority. Best-effort: a missing/unreadable scope yields a stable fingerprint
    over the empty set, so append + consume agree whether or not scope.json is present."""
    data = _sf._read_json(Path(eng) / "runtime" / "scope.json")
    ins = data.get("in_scope") if isinstance(data, dict) else None
    ins = ins if isinstance(ins, dict) else {}
    items = []
    for key in ("domains", "urls"):
        for v in ins.get(key) or []:
            s = str(v).strip()
            if s:
                items.append(s)
    joined = "\n".join(sorted(set(items)))
    return hashlib.sha1(joined.encode("utf-8")).hexdigest()[:8]


def _http_refs(eng: Path, route_norm: str) -> int:
    """SECONDARY/informational corroboration: the count of runtime/http_log.jsonl rows whose normalized
    path equals this route. Cheap and best-effort — 0 when there is no log / no match. Never required."""
    if not route_norm:
        return 0
    n = 0
    for o in _sf._iter_jsonl(Path(eng) / "runtime" / "http_log.jsonl"):
        if not isinstance(o, dict):
            continue
        url = o.get("url")
        if not url:
            continue
        path, _ = _sf._path_and_params(url)
        if path and path == route_norm:
            n += 1
    return n


def _valid_classes():
    """(class-name set, ok). The set is every routing-map CATEGORY id UNION every AGENT id (so both a
    family id like `sqli` and an executor/leg id like `idor` validate). ok=False when the map can't be
    read — the caller then fails OPEN (accepts any class) rather than reject a real negative on our own
    inability to read the map."""
    data = _sf._read_json(ROUTING_MAP)
    if not isinstance(data, dict) or not isinstance(data.get("categories"), list):
        return set(), False
    names = set()
    for c in data["categories"]:
        if not isinstance(c, dict):
            continue
        cid = str(c.get("id") or "").strip()
        if cid:
            names.add(cid)
        for a in c.get("agents") or []:
            a = str(a).strip()
            if a:
                names.add(a)
    return names, True


def _class_category_index() -> dict:
    """{class-or-agent name -> owning category id} from the routing map (so a journal `class` of `idor`
    resolves to the `authz` coverage category). {} when the map is unreadable. Pure (one file read)."""
    data = _sf._read_json(ROUTING_MAP)
    idx: dict = {}
    if not isinstance(data, dict):
        return idx
    for c in data.get("categories") or []:
        if not isinstance(c, dict):
            continue
        cid = str(c.get("id") or "").strip()
        if not cid:
            continue
        idx.setdefault(cid, cid)
        for a in c.get("agents") or []:
            a = str(a).strip()
            if a:
                idx.setdefault(a, cid)
    return idx


def _coverage_mod():
    """Path-load scripts/coverage.py under a UNIQUE module name (never the ambiguous top-level `coverage`,
    which the PyPI coverage package could shadow in sys.modules). Cached. Returns None on any failure."""
    global _COVERAGE_MOD
    if _COVERAGE_MOD is not None:
        return _COVERAGE_MOD
    try:
        import importlib.util as _ilu
        p = HERE.parent / "coverage.py"
        spec = _ilu.spec_from_file_location("rs_coverage_probe_journal", str(p))
        mod = _ilu.module_from_spec(spec)
        spec.loader.exec_module(mod)
        _COVERAGE_MOD = mod
        return mod
    except Exception:  # noqa: BLE001
        return None


def _outstanding_categories(eng: Path):
    """The set of coverage category ids STILL OUTSTANDING (re-drivable) per coverage_ledger.json, via
    coverage.redrivable_ids — a class not in this set is covered / terminal, so its negatives are moot
    and consume() drops them. Returns None (⇒ caller fails OPEN, keeping every entry) when the ledger is
    absent/unreadable or coverage.py can't be loaded. NEVER writes anything (redrivable_ids is pure)."""
    led_path = Path(eng) / "coverage_ledger.json"
    if not led_path.is_file():
        return None
    try:
        led = json.loads(led_path.read_text(encoding="utf-8"))
        cov = _coverage_mod()
        if cov is None:
            return None
        return set(cov.redrivable_ids(led, cov._safe_map()))
    except Exception:  # noqa: BLE001
        return None


# ------------------------------- record build + re-validate ------------------------------- #
def _build_record(eng: Path, cls, route, verdict, reason, *, subsurface, param, source):
    """Build + VALIDATE one journal record. Returns (record, []) on success or (None, [reasons]) on a
    dirty input — the caller then writes NOTHING. `route` is normalized via surface._path_and_params[0];
    `param` carries its route attribution (`name@/path`) via surface._attr_param when given."""
    msgs = []
    cls = str(cls or "").strip()
    verdict = str(verdict or "").strip().lower()
    reason = str(reason or "").strip()
    route_norm = _sf._path_and_params(route)[0] or str(route or "").strip()

    if verdict not in _VALID_VERDICTS:
        msgs.append(f"verdict {verdict!r} is not one of {sorted(_VALID_VERDICTS)} — the journal records "
                    "negatives/inconclusive only; it carries NO coverage-state value (clear/covered/done)")
    if not route_norm:
        msgs.append("route is empty — a journal entry must name the route it probed")
    if len(reason) < _MIN_REASON:
        msgs.append(f"reason too short ({len(reason)}/{_MIN_REASON} chars) — record what was tried, so a "
                    "bare 'n/a' can't degenerate the journal")
    if not cls:
        msgs.append("class is empty")
    else:
        valid, ok = _valid_classes()
        if ok and cls not in valid:
            msgs.append(f"class {cls!r} is not a routing-map category/agent id")
    if msgs:
        return None, msgs

    sub = str(subsurface).strip() if subsurface not in (None, "") else None
    param_val = _sf._attr_param(param, route_norm) if param not in (None, "") else None
    src = str(source).strip() if source not in (None, "") else None
    return {
        "ts": _now_iso(),
        "class": cls,
        "subsurface": sub,
        "route": route_norm,
        "param": param_val or None,
        "verdict": verdict,
        "reason": reason,
        "source": src or None,
        "scope_fp": _scope_fp(eng),
        "http_refs": _http_refs(eng, route_norm),
    }, []


def _normalize_row(o):
    """RE-VALIDATE one raw journal row on READ (so a hand-appended/corrupt line can never reach a
    consumer). Returns the normalized record (class/subsurface/route/param/verdict/reason/scope_fp) or
    None when the row is not a dict, carries an unknown verdict, lacks a class/route, or the reason is
    too short — applying the SAME firewall the writer applied."""
    if not isinstance(o, dict):
        return None
    cls = str(o.get("class") or "").strip()
    route = str(o.get("route") or "").strip()
    verdict = str(o.get("verdict") or "").strip().lower()
    reason = str(o.get("reason") or "").strip()
    if not cls or not route or verdict not in _VALID_VERDICTS or len(reason) < _MIN_REASON:
        return None
    sub = o.get("subsurface")
    sub = str(sub).strip() if sub not in (None, "") else None
    param = o.get("param")
    param = str(param).strip() if param not in (None, "") else None
    return {"class": cls, "subsurface": sub, "route": route, "param": param,
            "verdict": verdict, "reason": reason, "scope_fp": str(o.get("scope_fp") or "")}


def _iter_valid(eng: Path):
    """Yield each re-validated journal record (malformed/dirty lines skipped)."""
    for o in _sf._iter_jsonl(_journal_path(eng)):
        rec = _normalize_row(o)
        if rec is not None:
            yield rec


def _key(rec: dict) -> tuple:
    """The idempotency key: (class, subsurface, route, param)."""
    return (rec["class"], rec["subsurface"], rec["route"], rec["param"])


def _group(records) -> list:
    """Group re-validated records by (class, subsurface) into the staged shape (insertion order kept)."""
    order, buckets = [], {}
    for r in records:
        k = (r["class"], r["subsurface"])
        if k not in buckets:
            buckets[k] = []
            order.append(k)
        buckets[k].append({"route": r["route"], "param": r["param"],
                           "verdict": r["verdict"], "reason": r["reason"]})
    return [{"class": k[0], "subsurface": k[1], "routes": buckets[k]} for k in order]


def _write_active(eng: Path, grouped: list) -> None:
    p = _active_path(eng)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(grouped, indent=2), encoding="utf-8")


# ------------------------------- public API ------------------------------- #
def append(eng, cls, route, verdict, reason, *, subsurface=None, param=None, source=None):
    """Append one negative/inconclusive probe record. Returns (rc, messages):
      rc 0 — appended, OR an idempotent no-op (an entry with the same (class, subsurface, route, param)
             already exists; dedup on read);
      rc 2 — REFUSED (dirty: bad verdict, empty route, short reason, or an unknown class when the routing
             map is readable). NOTHING is written and the message explains why.
    Creates reconvergence/ as needed. Writes ONLY the journal file."""
    eng = Path(eng)
    rec, why = _build_record(eng, cls, route, verdict, reason,
                             subsurface=subsurface, param=param, source=source)
    if rec is None:
        return 2, ["refused (nothing written): " + "; ".join(why)]
    key = _key(rec)
    if key in {_key(r) for r in _iter_valid(eng)}:
        return 0, [f"idempotent no-op: {key} already journaled"]
    p = _journal_path(eng)
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec) + "\n")
    head = rec["class"] + (f"/{rec['subsurface']}" if rec["subsurface"] else "")
    return 0, [f"journaled {rec['verdict']} probe: {head} @ {rec['route']}"
               + (f" ({rec['param']})" if rec["param"] else "")]


def consume(eng) -> list:
    """Stage the ACTIVE negatives for a resumed run. Best-effort (returns [] on any failure). Reads the
    journal (validate-on-read), DROPS entries recorded under a stale scope fingerprint (route → full
    priority) and entries whose class is no longer outstanding per coverage_ledger.json (fail-OPEN: keep
    if the ledger is unreadable), groups the survivors by (class, subsurface), and OVERWRITES
    runtime/probe_journal_active.json with that list (an empty list `[]` when nothing survives). Returns
    the same list. ADVISORY ONLY — this merely lowers re-probe priority; it never skips, gates or marks."""
    eng = Path(eng)
    try:
        if not eng.exists():
            return []
        records = list(_iter_valid(eng))
        current_fp = _scope_fp(eng)
        records = [r for r in records if r["scope_fp"] == current_fp]   # drop stale-scope negatives
        outstanding = _outstanding_categories(eng)                      # None ⇒ fail-open (keep all)
        if outstanding is not None:
            idx = _class_category_index()
            records = [r for r in records if idx.get(r["class"], r["class"]) in outstanding]
        grouped = _group(records)
        _write_active(eng, grouped)
        return grouped
    except Exception:  # noqa: BLE001 - best-effort: never raise into a resuming run
        try:
            _write_active(eng, [])
        except Exception:  # noqa: BLE001
            pass
        return []


def report(eng, as_json: bool = False) -> int:
    """`--show`: print the journal + counts (how many entries are stale / covered-and-dropped / active).
    ALWAYS returns 0 — there is nothing here that can 'fail'."""
    eng = Path(eng)
    try:
        records = list(_iter_valid(eng))
        current_fp = _scope_fp(eng)
        fresh = [r for r in records if r["scope_fp"] == current_fp]
        stale = len(records) - len(fresh)
        active = fresh
        outstanding = _outstanding_categories(eng)
        if outstanding is not None:
            idx = _class_category_index()
            active = [r for r in fresh if idx.get(r["class"], r["class"]) in outstanding]
        covered_dropped = len(fresh) - len(active)
        grouped = _group(active)
        # observations (recon "I looked at X") — the second journal kind, host-grouped, scope-fresh
        obs = [o for o in _iter_observations(eng) if o["scope_fp"] == current_fp]
        obs_by_host: dict = {}
        for o in obs:
            obs_by_host.setdefault(o["host"], []).append(o)
        if as_json:
            print(json.dumps({"engagement": str(eng), "entries": len(records), "stale": stale,
                              "covered_dropped": covered_dropped, "active": grouped,
                              "observations": {h: [{"method": o["method"], "path": o["path"],
                                                    "status": o["status"], "observation": o["observation"],
                                                    "note": o["note"]} for o in v]
                                               for h, v in obs_by_host.items()}}, indent=2))
        else:
            print(f"# Negative-probe journal — {eng}")
            print(f"  entries: {len(records)}  (stale: {stale}, covered-dropped: {covered_dropped}, "
                  f"active: {sum(len(g['routes']) for g in grouped)})")
            for g in grouped:
                head = g["class"] + (f"/{g['subsurface']}" if g["subsurface"] else "")
                print(f"  {head}:")
                for rt in g["routes"]:
                    print(f"    - {rt['verdict']} @ {rt['route']}"
                          + (f" [{rt['param']}]" if rt["param"] else "") + f" — {rt['reason']}")
            if obs_by_host:
                print(f"  observations: {len(obs)} across {len(obs_by_host)} host(s)")
                for h, v in obs_by_host.items():
                    print(f"  {h}:")
                    for o in v:
                        st = f"{o['status']} " if o["status"] is not None else ""
                        note = f" — {o['note']}" if o["note"] else ""
                        print(f"    - {o['method']} {o['path']} -> {st}{o['observation']}{note}")
    except Exception:  # noqa: BLE001 - --show must never fail
        if as_json:
            print(json.dumps({"engagement": str(eng), "entries": 0, "error": "unreadable"}))
        else:
            print(f"# Negative-probe journal — {eng} (nothing readable)")
    return 0


def _line_count(eng: Path) -> int:
    """Raw non-empty line count of the journal file (0 when absent) — used to assert 'nothing written'."""
    p = _journal_path(eng)
    if not p.is_file():
        return 0
    return sum(1 for ln in p.read_text(encoding="utf-8").splitlines() if ln.strip())


# ------------------------------- observation records (recon "I looked at X") ------------------------------- #
# The SECOND journal kind, discriminated by kind=="observation". Host-scoped, carries NO verdict, so it is
# invisible to the negative-probe path (_normalize_row / _iter_valid / consume) and the firewall above is
# untouched. ALSO advisory — it records what is present so a resumed run does not re-discover it; it NEVER
# gates, marks coverage, or proves a class absent.
_OBS_KIND = "observation"
_MIN_OBS_LABEL = 3   # chars — the short observation tag ("standard_file", "404", "waf_blocked", "present")


def _build_observation(eng: Path, host, path, observation, *, method, status, note, source):
    """Build + VALIDATE one observation record. Returns (record, []) or (None, [reasons]); on a dirty
    input the caller writes NOTHING. host is lower-cased; path is normalized via surface._path_and_params."""
    msgs = []
    host = str(host or "").strip().lower()
    path_norm = _sf._path_and_params(path)[0] or str(path or "").strip()
    observation = str(observation or "").strip()
    method = (str(method).strip().upper() or "GET") if method not in (None, "") else "GET"
    note = str(note).strip() if note not in (None, "") else None
    src = str(source).strip() if source not in (None, "") else None
    st = None
    if status not in (None, ""):
        try:
            st = int(status)
        except (TypeError, ValueError):
            msgs.append(f"status {status!r} is not an integer")
    if not host:
        msgs.append("host is empty — an observation is host-scoped and must name the host it looked at")
    if not path_norm:
        msgs.append("path is empty — name the path/endpoint observed (use '/' for a host-level note)")
    if len(observation) < _MIN_OBS_LABEL:
        msgs.append(f"observation label too short ({len(observation)}/{_MIN_OBS_LABEL}) — use a short tag "
                    "like 'standard_file', '404', 'waf_blocked', 'present'")
    if msgs:
        return None, msgs
    return {
        "ts": _now_iso(),
        "kind": _OBS_KIND,
        "host": host,
        "method": method,
        "path": path_norm,
        "status": st,
        "observation": observation,
        "note": note,
        "source": src or None,
        "scope_fp": _scope_fp(eng),
    }, []


def _normalize_obs(o):
    """RE-VALIDATE one raw observation row on READ. Returns the normalized record or None when the row is
    not an observation (missing/other `kind`) or is missing host/path/label — the firewall for the second
    kind, applied symmetrically on read."""
    if not isinstance(o, dict) or o.get("kind") != _OBS_KIND:
        return None
    host = str(o.get("host") or "").strip().lower()
    path = str(o.get("path") or "").strip()
    observation = str(o.get("observation") or "").strip()
    if not host or not path or len(observation) < _MIN_OBS_LABEL:
        return None
    method = (str(o.get("method") or "GET").strip().upper()) or "GET"
    status = o.get("status")
    status = status if isinstance(status, int) else None
    note = o.get("note")
    note = str(note).strip() if note not in (None, "") else None
    return {"host": host, "method": method, "path": path, "status": status,
            "observation": observation, "note": note, "scope_fp": str(o.get("scope_fp") or "")}


def _iter_observations(eng: Path):
    """Yield each re-validated observation record (probe rows and malformed lines skipped)."""
    for o in _sf._iter_jsonl(_journal_path(eng)):
        rec = _normalize_obs(o)
        if rec is not None:
            yield rec


def _obs_key(rec: dict) -> tuple:
    """The observation idempotency key: (host, method, path)."""
    return (rec["host"], rec["method"], rec["path"])


def append_observation(eng, host, path, observation, *, method="GET", status=None, note=None, source=None):
    """Append one recon observation. Returns (rc, messages): rc 0 — appended OR an idempotent no-op (a
    (host, method, path) observation already exists); rc 2 — REFUSED (dirty: empty host/path, short label,
    non-int status), nothing written. Writes ONLY the journal file."""
    eng = Path(eng)
    rec, why = _build_observation(eng, host, path, observation,
                                  method=method, status=status, note=note, source=source)
    if rec is None:
        return 2, ["refused (nothing written): " + "; ".join(why)]
    key = _obs_key(rec)
    if key in {_obs_key(r) for r in _iter_observations(eng)}:
        return 0, [f"idempotent no-op: observation {key} already journaled"]
    p = _journal_path(eng)
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec) + "\n")
    st = f"{rec['status']} " if rec["status"] is not None else ""
    return 0, [f"observed {rec['method']} {rec['host']}{rec['path']} -> {st}{rec['observation']}"]


def was_observed(eng, host, path, method="GET"):
    """The before-probe lookup — 'did I already look at this endpoint?'. Returns the prior observation
    record for (host, method, path) under the CURRENT scope fingerprint, or None. Best-effort."""
    eng = Path(eng)
    host = str(host or "").strip().lower()
    path_norm = _sf._path_and_params(path)[0] or str(path or "").strip()
    method = (str(method).strip().upper() or "GET")
    try:
        current_fp = _scope_fp(eng)
    except Exception:  # noqa: BLE001
        current_fp = None
    hit = None
    for r in _iter_observations(eng):
        if r["host"] == host and r["path"] == path_norm and r["method"] == method:
            if current_fp is None or r["scope_fp"] == current_fp:
                hit = r   # last matching line wins
    return hit


# ------------------------------- selftest + CLI ------------------------------- #
def _selftest() -> int:
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        eng = Path(d)
        (eng / "runtime").mkdir()
        (eng / "runtime" / "scope.json").write_text(
            json.dumps({"in_scope": {"domains": ["app.test"]}, "out_of_scope": {}, "rules": {}}),
            encoding="utf-8")

        # append a normalized negative (URL + query → path key; param carries its route attribution)
        rc, _ = append(eng, "idor", "https://app.test/api/orders?id=7", "negative",
                       "enumerated ids 1..50 as user A, every response 403", param="id", source="idor")
        assert rc == 0, rc
        row = json.loads(_journal_path(eng).read_text(encoding="utf-8").splitlines()[0])
        assert row["route"] == "/api/orders" and row["param"] == "id@/api/orders", row
        assert row["verdict"] == "negative" and row["scope_fp"] and row["ts"].endswith("Z"), row

        # FIREWALL: a `clear` verdict is refused outright and NOTHING is written
        before = _line_count(eng)
        rc_bad, _ = append(eng, "idor", "/api/orders", "clear", "this must be refused outright")
        assert rc_bad == 2 and _line_count(eng) == before, rc_bad

        # idempotent: the same (class, subsurface, route, param) key is a no-op (no new line)
        rc_dup, _ = append(eng, "idor", "https://app.test/api/orders?id=9", "negative",
                           "a different reason but the same route+param key", param="id")
        assert rc_dup == 0 and _line_count(eng) == before, _line_count(eng)

        # a second in-scope negative for another class/leg
        append(eng, "sqli", "/api/search", "negative", "sqlmap level5 risk3 clean on q", subsurface="sqli-blind")

        # a STALE entry (foreign scope_fp) must be dropped by consume (route → full priority)
        with open(_journal_path(eng), "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"ts": _now_iso(), "class": "sqli", "subsurface": None,
                                 "route": "/api/stale", "param": None, "verdict": "negative",
                                 "reason": "recorded under a different scope fingerprint",
                                 "source": "sqli", "scope_fp": "deadbeef", "http_refs": 0}) + "\n")

        staged = consume(eng)
        on_disk = json.loads(_active_path(eng).read_text(encoding="utf-8"))
        assert on_disk == staged, (on_disk, staged)
        routes = {rt["route"] for g in staged for rt in g["routes"]}
        assert "/api/stale" not in routes, "stale-scope negative must be dropped"
        assert {"/api/orders", "/api/search"} <= routes, routes
        keys = {(g["class"], g["subsurface"]) for g in staged}
        assert ("idor", None) in keys and ("sqli", "sqli-blind") in keys, keys

        # FIREWALL: only the journal + the staged file were ever written — no ledger / inbox
        assert not (eng / "coverage_ledger.json").exists()
        assert not (eng / "surface_ledger.json").exists()
        assert not (eng / "reconvergence" / "inbox.jsonl").exists()

        # --- observations (the second journal kind) ---
        probe_lines = _line_count(eng)
        rc_o, _ = append_observation(eng, "App.Test", "/.well-known/security.txt", "standard_file",
                                     status=200, note="Contact: security@app.test", source="content-discovery")
        assert rc_o == 0, rc_o
        orow = json.loads(_journal_path(eng).read_text(encoding="utf-8").splitlines()[-1])
        assert orow["kind"] == "observation" and orow["host"] == "app.test", orow
        assert orow["path"] == "/.well-known/security.txt" and orow["status"] == 200, orow

        # the before-probe lookup finds it (host lower-cased, GET default); a miss returns None
        hit = was_observed(eng, "app.test", "/.well-known/security.txt")
        assert hit is not None and hit["observation"] == "standard_file", hit
        assert was_observed(eng, "app.test", "/robots.txt") is None

        # observation is idempotent on (host, method, path) — a second write is a no-op
        before_o = _line_count(eng)
        rc_dup_o, _ = append_observation(eng, "app.test", "/.well-known/security.txt", "changed-label")
        assert rc_dup_o == 0 and _line_count(eng) == before_o, _line_count(eng)

        # a dirty observation (short label) is refused, nothing written
        rc_bad_o, _ = append_observation(eng, "app.test", "/x", "ab")
        assert rc_bad_o == 2 and _line_count(eng) == before_o, rc_bad_o

        # FIREWALL ISOLATION: observations are invisible to the negative-probe path —
        # consume() routes are unchanged and no observation leaks into the staged negatives
        staged2 = consume(eng)
        routes2 = {rt["route"] for g in staged2 for rt in g["routes"]}
        assert "/.well-known/security.txt" not in routes2, "an observation must not leak into probe routes"
        assert {"/api/orders", "/api/search"} <= routes2, routes2
        assert len(list(_iter_valid(eng))) == probe_lines, "observations must not count as probe records"

        # report --json carries observations grouped by host
        import io
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with redirect_stdout(buf):
            report(eng, as_json=True)
        rep = json.loads(buf.getvalue())
        assert "app.test" in rep["observations"], rep
        assert rep["observations"]["app.test"][0]["path"] == "/.well-known/security.txt"
    print("OK probe_journal selftest")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(
        description="advisory negative-probe journal — durably record negative probes so a resumed run "
                    "DEPRIORITIZES re-probing them (never skips/gates/marks coverage)")
    ap.add_argument("--engagement", help="engagement dir")
    ap.add_argument("--append", action="store_true", help="append a negative/inconclusive probe record")
    ap.add_argument("--show", action="store_true", help="print the journal + counts (always exit 0)")
    ap.add_argument("--consume", action="store_true",
                    help="stage runtime/probe_journal_active.json from the active negatives (always exit 0)")
    ap.add_argument("--class", dest="cls", help="--append: routing-map category/agent id (e.g. idor, sqli)")
    ap.add_argument("--route", help="--append: the route probed (URL or path; normalized to a path key)")
    ap.add_argument("--verdict", help="--append: negative | inconclusive (NO coverage state)")
    ap.add_argument("--reason", help="--append: what was tried (>= 12 chars)")
    ap.add_argument("--subsurface", default=None, help="--append: optional family-leg id (e.g. sqli-blind)")
    ap.add_argument("--param", default=None, help="--append: optional param name (attributed to the route)")
    ap.add_argument("--source", default=None, help="--append/--observe: optional emitter slug")
    ap.add_argument("--observe", action="store_true",
                    help="append a recon observation (host-scoped 'I looked at X, here's what's there')")
    ap.add_argument("--check-observed", action="store_true", dest="check_observed",
                    help="before-probe lookup: print a prior observation for --host/--path (rc 0 hit, 1 miss)")
    ap.add_argument("--host", default=None, help="--observe/--check-observed: the host observed")
    ap.add_argument("--path", default=None, help="--observe/--check-observed: the path/endpoint observed")
    ap.add_argument("--method", default=None, help="--observe/--check-observed: HTTP method (default GET)")
    ap.add_argument("--status", default=None, help="--observe: optional HTTP status (integer)")
    ap.add_argument("--observation", default=None,
                    help="--observe: short tag (standard_file, 404, waf_blocked, present, ...)")
    ap.add_argument("--note", default=None, help="--observe: optional free-text detail")
    ap.add_argument("--json", action="store_true", dest="as_json")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()

    if args.selftest:
        return _selftest()
    if not args.engagement:
        ap.error("need --engagement (or --selftest)")
    eng = Path(args.engagement)

    if args.append:
        if not (args.cls and args.route and args.verdict and args.reason):
            ap.error("--append needs --class, --route, --verdict and --reason")
        rc, msgs = append(eng, args.cls, args.route, args.verdict, args.reason,
                          subsurface=args.subsurface, param=args.param, source=args.source)
        for m in msgs:
            print(m)
        return rc

    if args.consume:
        grouped = consume(eng)
        if args.as_json:
            print(json.dumps(grouped, indent=2))
        else:
            n = sum(len(g["routes"]) for g in grouped)
            print(f"staged {_active_path(eng)}: {n} active negative(s) across {len(grouped)} class-leg(s)")
        return 0

    if args.observe:
        if not (args.host and args.path and args.observation):
            ap.error("--observe needs --host, --path and --observation")
        rc, msgs = append_observation(eng, args.host, args.path, args.observation,
                                      method=args.method or "GET", status=args.status,
                                      note=args.note, source=args.source)
        for m in msgs:
            print(m)
        return rc

    if args.check_observed:
        if not (args.host and args.path):
            ap.error("--check-observed needs --host and --path")
        hit = was_observed(eng, args.host, args.path, args.method or "GET")
        if hit is None:
            print(f"not observed: {(args.method or 'GET').upper()} {str(args.host).lower()}{args.path}")
            return 1
        st = f"{hit['status']} " if hit["status"] is not None else ""
        print(f"already observed: {hit['method']} {hit['host']}{hit['path']} -> {st}{hit['observation']}"
              + (f" — {hit['note']}" if hit["note"] else ""))
        return 0

    if args.show:
        return report(eng, as_json=args.as_json)

    ap.error("choose one of --append / --observe / --check-observed / --show / --consume / --selftest")


if __name__ == "__main__":
    sys.exit(main())
