#!/usr/bin/env python3
"""scan_checkpoint — the ADVISORY scan-job RESUME index (durable "I already completed enumeration item X").

A long request-level enumeration — a content-discovery wordlist brute-force, an IDOR/BOLA id-sweep, a
parameter fuzz — issues thousands of requests. When the process dies, the turn/budget cap fires, or the
rate-cap / WAF-egress breaker HALTs mid-sweep, the items already completed are LOST and the resumed sweep
re-issues every one of them: wasted budget, wasted time, and needless target traffic. This index lets a
sweep durably record "completed <item> for <job>" so a resumed run asks `remaining(...)` and continues from
where it stopped instead of restarting.

It is the request/ITEM-grain complement to `scripts/probe_journal.py` (which resumes at ROUTE/CLASS grain by
recording *negative* analytic conclusions). This one records *mechanical completion* of a sweep item.

THE HARD CONSTRAINTS — this index is ADVISORY and SKIP-SAFE ONLY:

  * SAFE-METHODS ONLY. Only a safe (side-effect-free) method — GET / HEAD / OPTIONS — may be checkpointed.
    A state-changing method (POST/PUT/PATCH/DELETE or anything else) is REJECTED at write time, so it is
    never recorded and a resumed sweep ALWAYS re-issues it. Skipping a non-safe probe on resume could hide a
    state change or a non-deterministic result — so we never do. (Mirrors reproduce.py's refusal to
    auto-repeat non-idempotent probes, inverted for skip-safety.)
  * NOT A LEDGER. It NEVER marks coverage, NEVER feeds a close-gate, NEVER satisfies recall. A recorded
    completion means only "this request was already issued" — never "this route/class is covered"
    (coverage.py / surface.py stay the sole ledger owners; a positive hit still flows to them separately).
  * SCOPE-FINGERPRINTED. Each record is stamped with the scope fingerprint; a resumed run under a changed
    scope computes a different fingerprint, so `remaining()` returns those items to the to-do set.
  * FAIL-OPEN. A missing / unreadable / corrupt checkpoint yields an EMPTY done-set — the sweep re-runs
    everything. Recall never depends on this file existing or being readable.

The ONLY file this module writes is `runtime/scan_checkpoint.jsonl` (one completion per line). Writer posture
mirrors probe_journal: build ONE record, VALIDATE at write time, refuse-and-explain on a dirty record
(writing nothing), and re-validate every row on read so a hand-appended line can never corrupt a consumer.

Stdlib only, runnable (mirrors the surface_observed / probe_journal CLI convention):
  python scripts/scan_checkpoint.py --record --engagement <dir> --job content-discovery:common.txt \
      --item /admin/backup.zip --method GET --result 404
  python scripts/scan_checkpoint.py --remaining --engagement <dir> --job content-discovery:common.txt \
      --items-file wordlist.txt         # prints the not-yet-done items (one per line) — pipe into the sweep
  python scripts/scan_checkpoint.py --show --engagement <dir> [--job J]
  python scripts/scan_checkpoint.py --selftest
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve()
sys.path.insert(0, str(HERE.parent))  # scripts/ — so the sibling import works when loaded by PATH too

import surface as _sf  # noqa: E402  — _read_json / _iter_jsonl (canonical primitives, shared with probe_journal)

# The ONE file this module ever writes.
CHECKPOINT_REL = ("runtime", "scan_checkpoint.jsonl")

# FIREWALL: only a SAFE (side-effect-free) method may be checkpointed, so a skip-on-resume can never hide a
# state change. PUT/DELETE are idempotent but NOT safe — they are rejected like POST/PATCH.
_SAFE_METHODS = ("GET", "HEAD", "OPTIONS")
_MAX_RESULT = 64  # chars — the optional result tag is a short informational marker, never a payload/body


# ------------------------------- paths / primitives ------------------------------- #
def _checkpoint_path(eng) -> Path:
    return Path(eng) / CHECKPOINT_REL[0] / CHECKPOINT_REL[1]


def _now_iso() -> str:
    """An ISO-8601 UTC timestamp with a trailing Z (e.g. 2026-12-27T12:00:00Z)."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _scope_fp(eng) -> str:
    """Short sha1 (first 8 hex) over the SORTED, newline-joined in-scope domains + urls from
    runtime/scope.json — the scope FINGERPRINT the writer stamps on each record (identical to
    probe_journal's). A resumed run under a changed scope computes a DIFFERENT fingerprint, so the stale
    completions drop and those items return to the to-do set. Best-effort: a missing/unreadable scope yields
    a stable fingerprint over the empty set, so write + read agree whether or not scope.json is present."""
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


# ------------------------------- record build + re-validate ------------------------------- #
def _build_record(eng, job, item, method, result):
    """Build + VALIDATE one checkpoint record. Returns (record, []) on success or (None, [reasons]) on a
    dirty input — the caller then writes NOTHING."""
    msgs = []
    job = str(job or "").strip()
    item = str(item or "").strip()
    method = str(method or "GET").strip().upper()
    if not job:
        msgs.append("job is empty — a checkpoint needs a job namespace (e.g. 'content-discovery:common.txt')")
    if not item:
        msgs.append("item is empty — a checkpoint needs the enumeration item key (a path / id / param value)")
    if method not in _SAFE_METHODS:
        msgs.append(f"method {method!r} is not a SAFE method {list(_SAFE_METHODS)} — only a side-effect-free "
                    "request may be checkpointed; a state-changing probe must always be re-issued on resume")
    result_s = None
    if result is not None:
        result_s = str(result).strip()[:_MAX_RESULT] or None
    if msgs:
        return None, msgs
    rec = {"job": job, "item": item, "method": method, "scope_fp": _scope_fp(eng), "done_at": _now_iso()}
    if result_s:
        rec["result"] = result_s
    return rec, []


def _valid_row(obj):
    """Re-validate ONE raw row on read. Returns the row (dict) or None — so a hand-appended / corrupt line
    can never reach a consumer. Mirrors probe_journal's read-time re-validation."""
    if not isinstance(obj, dict):
        return None
    job = str(obj.get("job") or "").strip()
    item = str(obj.get("item") or "").strip()
    method = str(obj.get("method") or "").strip().upper()
    if not job or not item or method not in _SAFE_METHODS:
        return None
    return obj


# ------------------------------- write ------------------------------- #
def record_done(eng, job, item, *, method="GET", result=None):
    """Durably record that a sweep ITEM was completed. Returns (ok, [reasons]); on a dirty record writes
    NOTHING and returns (False, reasons). Append-only, one JSON line per completion."""
    rec, msgs = _build_record(eng, job, item, method, result)
    if rec is None:
        return False, msgs
    p = _checkpoint_path(eng)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, ensure_ascii=False, sort_keys=True) + "\n")
    return True, []


# ------------------------------- read ------------------------------- #
def done_keys(eng, job) -> set:
    """The set of completed item keys for `job` under the CURRENT scope fingerprint. Validate-on-read; drops
    dirty lines and stale-scope rows. FAIL-OPEN: a missing/unreadable file yields an empty set (re-run all)."""
    job = str(job or "").strip()
    if not job:
        return set()
    cur_fp = _scope_fp(eng)
    out = set()
    for obj in _sf._iter_jsonl(_checkpoint_path(eng)):
        row = _valid_row(obj)
        if row is None or row.get("job") != job:
            continue
        if str(row.get("scope_fp") or "") != cur_fp:  # stale scope → item returns to the to-do set
            continue
        out.add(str(row.get("item")).strip())
    return out


def remaining(eng, job, items) -> list:
    """The resume entry point: given the FULL ordered item list, return the subset NOT yet completed for
    `job` (input order preserved, duplicates collapsed). A completed item is skipped; everything else — and
    everything if the checkpoint is missing/unreadable (fail-open) — is returned to be (re-)issued."""
    done = done_keys(eng, job)
    out, seen = [], set()
    for it in items:
        k = str(it).strip()
        if not k or k in seen or k in done:
            seen.add(k)
            continue
        seen.add(k)
        out.append(k)
    return out


def stats(eng, job=None) -> dict:
    """{job: completed-count} under the current scope (all jobs, or just `job`). For --show; read-only."""
    cur_fp = _scope_fp(eng)
    counts: dict = {}
    want = str(job or "").strip() or None
    for obj in _sf._iter_jsonl(_checkpoint_path(eng)):
        row = _valid_row(obj)
        if row is None or str(row.get("scope_fp") or "") != cur_fp:
            continue
        j = str(row.get("job"))
        if want and j != want:
            continue
        counts[j] = counts.get(j, 0) + 1
    return counts


# ------------------------------- selftest ------------------------------- #
def selftest() -> int:
    import tempfile

    with tempfile.TemporaryDirectory() as d:
        eng = Path(d)
        (eng / "runtime").mkdir(parents=True, exist_ok=True)
        (eng / "runtime" / "scope.json").write_text(
            json.dumps({"in_scope": {"domains": ["acme.test"], "urls": []}}), encoding="utf-8")

        wordlist = ["/a", "/b", "/c", "/d"]
        # nothing recorded yet → everything remains (and fail-open before the file even exists)
        assert remaining(eng, "cd:w", wordlist) == wordlist
        assert done_keys(eng, "cd:w") == set()

        # record two completions → they drop out of remaining, order preserved
        assert record_done(eng, "cd:w", "/a", method="GET", result="404")[0] is True
        assert record_done(eng, "cd:w", "/c", method="HEAD")[0] is True
        assert remaining(eng, "cd:w", wordlist) == ["/b", "/d"]
        assert done_keys(eng, "cd:w") == {"/a", "/c"}

        # job namespaces are isolated
        assert remaining(eng, "idor:orders", wordlist) == wordlist

        # FIREWALL: a state-changing method is refused — nothing written, so it is always re-issued
        ok, msgs = record_done(eng, "cd:w", "/x", method="POST")
        assert ok is False and msgs, "POST must be refused"
        ok, _ = record_done(eng, "cd:w", "/y", method="DELETE")  # idempotent but NOT safe
        assert ok is False, "DELETE must be refused"
        assert "/x" in remaining(eng, "cd:w", ["/x", "/y"]) and "/y" in remaining(eng, "cd:w", ["/x", "/y"])

        # empty job / item refused
        assert record_done(eng, "", "/z")[0] is False
        assert record_done(eng, "cd:w", "")[0] is False

        # input de-duplication in remaining
        assert remaining(eng, "cd:w", ["/b", "/b", "/d", "/a"]) == ["/b", "/d"]  # /a done, /b collapsed

        # SCOPE staleness: change scope → the prior completions are stale → items return to the to-do set
        (eng / "runtime" / "scope.json").write_text(
            json.dumps({"in_scope": {"domains": ["other.test"], "urls": []}}), encoding="utf-8")
        assert remaining(eng, "cd:w", wordlist) == wordlist, "changed scope must invalidate the checkpoint"
        assert done_keys(eng, "cd:w") == set()

        # restore scope → completions are valid again (fingerprint is deterministic over the scope set)
        (eng / "runtime" / "scope.json").write_text(
            json.dumps({"in_scope": {"domains": ["acme.test"], "urls": []}}), encoding="utf-8")
        assert remaining(eng, "cd:w", wordlist) == ["/b", "/d"]
        assert stats(eng, "cd:w") == {"cd:w": 2}

        # FAIL-OPEN on a corrupt line: a garbage row never corrupts the consumer, valid rows still read
        with _checkpoint_path(eng).open("a", encoding="utf-8") as fh:
            fh.write("not json at all\n")
            fh.write(json.dumps({"job": "cd:w"}) + "\n")  # missing item/method → dropped on read
        assert remaining(eng, "cd:w", wordlist) == ["/b", "/d"], "corrupt lines must be ignored (fail-open)"

    print("scan_checkpoint.py selftest: OK (item-grain resume: remaining() skips completed safe-method items; "
          "SAFE-methods-only firewall; scope-fp staleness; fail-open on missing/corrupt; never a ledger)")
    return 0


# ------------------------------- CLI ------------------------------- #
def _read_items(path):
    """Items from a file (one per line) or stdin ('-'); blanks and #comments dropped."""
    text = sys.stdin.read() if path in ("-", None) else Path(path).read_text(encoding="utf-8")
    out = []
    for line in text.splitlines():
        s = line.strip()
        if s and not s.startswith("#"):
            out.append(s)
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description="Advisory scan-job RESUME index (skip already-completed "
                                             "safe-method enumeration items on resume).")
    ap.add_argument("--engagement", help="engagement dir (holds runtime/scan_checkpoint.jsonl)")
    ap.add_argument("--job", help="the sweep job namespace (e.g. 'content-discovery:common.txt')")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--record", action="store_true", help="record one completed item")
    mode.add_argument("--remaining", action="store_true", help="print the not-yet-done items (one per line)")
    mode.add_argument("--show", action="store_true", help="print completion counts per job")
    mode.add_argument("--selftest", action="store_true")
    ap.add_argument("--item", help="the completed item key (with --record)")
    ap.add_argument("--method", default="GET", help="safe method GET|HEAD|OPTIONS (with --record)")
    ap.add_argument("--result", help="optional short result tag, e.g. a status code (with --record)")
    ap.add_argument("--items-file", help="item list, one per line ('-' for stdin) (with --remaining)")
    args = ap.parse_args()

    if args.selftest:
        return selftest()
    if not args.engagement:
        ap.error("need --engagement <dir> (except with --selftest)")

    if args.record:
        if not args.job or not args.item:
            ap.error("--record needs --job and --item")
        ok, msgs = record_done(args.engagement, args.job, args.item, method=args.method, result=args.result)
        if ok:
            print(f"[+] checkpointed {args.method} {args.item!r} for job {args.job!r}")
            return 0
        for m in msgs:
            print(f"[!] refused: {m}", file=sys.stderr)
        return 1

    if args.remaining:
        if not args.job:
            ap.error("--remaining needs --job")
        items = _read_items(args.items_file)
        for it in remaining(args.engagement, args.job, items):
            print(it)
        return 0

    if args.show:
        counts = stats(args.engagement, args.job)
        if not counts:
            print("# no checkpoints (nothing completed yet, or scope changed)")
            return 0
        print(f"# scan checkpoints ({sum(counts.values())} completed items across {len(counts)} job(s))")
        for j, n in sorted(counts.items()):
            print(f"  {n:>6}  {j}")
        return 0

    ap.error("need one of --record / --remaining / --show / --selftest")


if __name__ == "__main__":
    sys.exit(main())
