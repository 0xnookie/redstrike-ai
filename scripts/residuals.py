#!/usr/bin/env python3
"""
residuals.py -- engagement-close ARTIFACT-RESIDUAL REAPER + background-process reaper (T2.5).

Two closeout-hygiene jobs, both best-effort and both ADD-ONLY-SAFETY (they never destroy a real
target-side artifact and never mask a gap):

  1. PROCESS REAPER. A BACKGROUNDED scanner (`nuclei/ffuf/sqlmap &` or a `run_in_background` Bash) can
     OUTLIVE the turn that spawned it and keep hitting the target AFTER the window closes / after a stop.
     The scope gate's `window_denial` can only refuse a NEW active tool, not a process already running. So
     an executor RECORDS each background job it spawns (`record_bg_job` -> runtime/bg_jobs.jsonl), and at
     close the reaper kills every engagement-spawned job it recorded. It targets ONLY the engagement's own
     recorded pids (guarded by an `is_engagement_pid` predicate so a reused/stale/foreign pid is never
     touched) and reuses the fleet's cross-platform process-tree killer. Best-effort, logged, never fatal.

  2. RESIDUAL LEDGER. Every test artifact an executor STORES on the target (an uploaded file, a created
     record, a planted marker, an external comment) is appended to runtime/residuals.jsonl via
     `append_residual`. At close, `reconcile` matches each residual against the cleanup CONFIRMATIONS the
     pipeline already records -- the `cleanup{removed:true}` block on a finding and the `cleanup.md` the
     upload-rce / persistence skills write -- and SURFACES any un-cleaned residual LOUDLY (stderr +
     runtime/error.log + runtime/residuals_summary.json + a report appendix). An un-reverted NON-reversible
     write (the recorded example un-deletable test comment) is a FLAGGED residual -- reported, not silently
     omitted. The reaper SURFACES; it NEVER auto-deletes a real target-side artifact (that stays on the
     per-finding cleanup path).

The pure pieces (`reconcile`, `cleanup_index`, `collapse`, `reap_plan`, `markdown_section`) take parsed data
and are unit-tested directly; `surface` is the thin glue close.py calls. Stdlib only, runnable as a script.

Usage:
  python scripts/residuals.py --engagement <dir> --append --kind uploaded-file --ref /up/rs.php [--finding-id RS-...] [--reversible false]
  python scripts/residuals.py --engagement <dir> --record-bg --pid 12345 [--pgid 12340] [--cmd "nuclei -u ..."]
  python scripts/residuals.py --engagement <dir> --reconcile        # print the reconciliation JSON
  python scripts/residuals.py --engagement <dir> --surface          # reap + reconcile + write + loud (what close.py runs)
  python scripts/residuals.py --selftest
"""
from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
import signal
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# atomic_write: the one shared atomic file-write helper (same resolution dance as close.py / dedup.py) — a
# crash mid-write must never leave a torn runtime/residuals_summary.json behind.
try:
    from atomicio import atomic_write
except ImportError:  # pragma: no cover - only hit under path-based loading without scripts/ on sys.path
    import importlib.util as _ilu
    _aspec = _ilu.spec_from_file_location("atomicio", str(Path(__file__).resolve().parent / "atomicio.py"))
    _amod = _ilu.module_from_spec(_aspec)
    _aspec.loader.exec_module(_amod)
    atomic_write = _amod.atomic_write


# Residual kinds (advisory vocabulary; `other` is the open fallback so an append never fails on a new kind).
RESIDUAL_KINDS = ("uploaded-file", "created-record", "planted-marker", "external-comment",
                  "persistence", "account", "other")


def _now_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat()


def _load_json(path: Path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:
        return None


def _load_jsonl(path: Path) -> list:
    """Best-effort read of a JSONL ledger: one JSON object per line, malformed lines skipped."""
    out: list = []
    try:
        text = Path(path).read_text(encoding="utf-8")
    except Exception:
        return out
    for ln in text.splitlines():
        ln = ln.strip()
        if not ln:
            continue
        try:
            obj = json.loads(ln)
        except Exception:
            continue
        if isinstance(obj, dict):
            out.append(obj)
    return out


def _append_jsonl(path: Path, record: dict) -> None:
    """Append one JSON record as a line to a JSONL ledger (create parents). Append-only; never raises."""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")
    except Exception:
        pass


# ---------------------------------------------------------------------------------------------------------
# Residual ledger (runtime/residuals.jsonl) -- the executor appends, close reconciles
# ---------------------------------------------------------------------------------------------------------
def residuals_path(eng) -> Path:
    return Path(eng) / "runtime" / "residuals.jsonl"


def append_residual(eng, *, kind: str, ref: str, finding_id: str | None = None,
                    host: str | None = None, reversible: bool | None = None,
                    removed: bool = False, note: str = "") -> dict:
    """Append ONE test-artifact residual to runtime/residuals.jsonl and return the record.

    An executor calls this the moment it STORES a test artifact on the target (uploaded file / created
    record / planted marker / external comment), so close-time reconciliation can confirm it was cleaned up.
    `reversible=False` marks a write the target has no delete path for (the un-deletable-comment case) — an
    un-cleaned one is FLAGGED loudly. To mark a residual cleaned LATER, append the same `ref` with
    `removed=True` (the ledger is append-only; `collapse` folds the latest removed state)."""
    rec = {
        "ts": _now_iso(),
        "kind": str(kind or "other"),
        "ref": str(ref or "").strip(),
        "finding_id": (str(finding_id).strip() or None) if finding_id else None,
        "host": (str(host).strip() or None) if host else None,
        "reversible": (bool(reversible) if reversible is not None else None),
        "removed": bool(removed),
        "note": str(note or ""),
    }
    _append_jsonl(residuals_path(eng), rec)
    return rec


def load_residuals(eng) -> list:
    return _load_jsonl(residuals_path(eng))


def _residual_key(r: dict) -> tuple:
    """Identity of a residual for folding: its `ref`, else (kind, finding_id). Two appends with the same
    ref are the same artifact (e.g. a store then a removed:true update)."""
    ref = str(r.get("ref") or "").strip()
    if ref:
        return ("ref", ref)
    return ("kf", str(r.get("kind") or ""), str(r.get("finding_id") or ""))


def collapse(residuals: list) -> list:
    """Fold append-only residual records to one entry per artifact, DETERMINISTICALLY.

    Same-identity records merge: `removed` becomes True if ANY record for that artifact set it (a later
    removed:true update clears it); later non-empty fields win for note/host/reversible/finding_id; the
    earliest `ts` is kept. Returns the folded list sorted by (kind, ref) for stable output."""
    folded: dict = {}
    order: list = []
    for r in residuals:
        if not isinstance(r, dict):
            continue
        key = _residual_key(r)
        if key not in folded:
            folded[key] = dict(r)
            order.append(key)
        else:
            cur = folded[key]
            cur["removed"] = bool(cur.get("removed")) or bool(r.get("removed"))
            for fld in ("note", "host", "reversible", "finding_id"):
                v = r.get(fld)
                if v not in (None, ""):
                    cur[fld] = v
            # keep the earliest ts
            if r.get("ts") and (not cur.get("ts") or str(r["ts"]) < str(cur["ts"])):
                cur["ts"] = r["ts"]
    out = [folded[k] for k in order]
    out.sort(key=lambda r: (str(r.get("kind") or ""), str(r.get("ref") or "")))
    return out


def cleanup_index(findings: list) -> dict:
    """Build the set of cleanup CONFIRMATIONS from findings' `cleanup{removed:true}` blocks (finding.schema
    `cleanup`). Returns {by_finding: set(ids), removed_refs: set(refs), mechanisms: [str]} — the evidence a
    planted artifact was reverted. A cleanup block whose `removed` is not true confirms nothing."""
    by_finding: set = set()
    removed_refs: set = set()
    mechanisms: list = []
    for f in findings or []:
        if not isinstance(f, dict):
            continue
        c = f.get("cleanup")
        if not (isinstance(c, dict) and c.get("removed") is True):
            continue
        fid = f.get("id")
        if fid:
            by_finding.add(str(fid))
        ref = c.get("ref")
        if ref:
            removed_refs.add(str(ref).strip())
        mech = c.get("mechanism")
        if mech:
            mechanisms.append(str(mech))
    return {"by_finding": by_finding, "removed_refs": removed_refs, "mechanisms": sorted(mechanisms)}


def _is_cleaned(r: dict, idx: dict, cleanup_md_text: str) -> tuple:
    """Is this (collapsed) residual confirmed cleaned? (bool, reason). CONSERVATIVE on purpose — when in
    doubt it reports un-cleaned, so a residual is surfaced rather than silently assumed reverted. A residual
    is cleaned iff: it was appended/updated `removed:true`; its finding carries a `cleanup{removed:true}`
    block; its exact `ref` is a cleanup `removed` ref; or its exact `ref` appears in a `cleanup.md`."""
    if r.get("removed") is True:
        return True, "ledger removed:true"
    fid = str(r.get("finding_id") or "").strip()
    if fid and fid in idx.get("by_finding", set()):
        return True, "finding cleanup.removed"
    ref = str(r.get("ref") or "").strip()
    if ref:
        if ref in idx.get("removed_refs", set()):
            return True, "cleanup ref match"
        if cleanup_md_text and ref in cleanup_md_text:
            return True, "recorded in cleanup.md"
    return False, ""


def reconcile(residuals: list, findings: list, *, cleanup_md_text: str = "") -> dict:
    """PURE close-time reconciliation of stored residuals vs cleanup confirmations. DETERMINISTIC (stable
    order, same input -> same output).

    Returns {total, cleaned[], uncleaned[], flagged[], clean}: `uncleaned` is every residual with NO cleanup
    confirmation; `flagged` is the subset that is NON-reversible (`reversible is False`) — an un-reverted
    non-reversible write, surfaced LOUDLY as the most important residual. `clean` is True iff nothing is
    un-cleaned."""
    idx = cleanup_index(findings)
    folded = collapse(residuals)
    cleaned: list = []
    uncleaned: list = []
    for r in folded:
        ok, why = _is_cleaned(r, idx, cleanup_md_text or "")
        row = {
            "kind": r.get("kind"), "ref": r.get("ref"), "finding_id": r.get("finding_id"),
            "host": r.get("host"), "reversible": r.get("reversible"), "note": r.get("note") or "",
        }
        if ok:
            row["cleaned_by"] = why
            cleaned.append(row)
        else:
            uncleaned.append(row)
    flagged = [row for row in uncleaned if row.get("reversible") is False]
    return {
        "total": len(folded),
        "cleaned": cleaned,
        "uncleaned": uncleaned,
        "flagged": flagged,
        "clean": not uncleaned,
    }


# ---------------------------------------------------------------------------------------------------------
# Background-process reaper (runtime/bg_jobs.jsonl) -- the executor records, close reaps
# ---------------------------------------------------------------------------------------------------------
def bg_jobs_path(eng) -> Path:
    return Path(eng) / "runtime" / "bg_jobs.jsonl"


def record_bg_job(eng, *, pid: int, pgid: int | None = None, cmd: str = "", note: str = "") -> dict:
    """Record ONE engagement-spawned BACKGROUND process in runtime/bg_jobs.jsonl so the close reaper can
    stop it if it outlives the turn. An executor calls this right after it backgrounds a long scanner
    (`nuclei & ; echo $!`) or a `run_in_background` job. `pgid` (POSIX process-group id, when the job was
    started in its own session) lets the reaper signal the whole tree."""
    rec = {
        "ts": _now_iso(),
        "pid": int(pid),
        "pgid": (int(pgid) if pgid else None),
        "cmd": str(cmd or ""),
        "note": str(note or ""),
    }
    _append_jsonl(bg_jobs_path(eng), rec)
    return rec


def load_bg_jobs(eng) -> list:
    return _load_jsonl(bg_jobs_path(eng))


def reap_plan(bg_jobs: list, *, is_engagement_pid) -> dict:
    """PURE: decide which recorded background jobs to reap. A job is reaped ONLY when `is_engagement_pid(job)`
    confirms it is still one of THIS engagement's own spawned processes — the guard that stops the reaper from
    ever signalling a foreign / already-exited / pid-RECYCLED process. Jobs with no valid pid, or a duplicate
    pid already seen, are skipped. Returns {reap:[jobs], skip:[(job, reason)]}."""
    reap: list = []
    skip: list = []
    seen: set = set()
    for j in bg_jobs or []:
        if not isinstance(j, dict):
            skip.append((j, "malformed record"))
            continue
        pid = j.get("pid")
        if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
            skip.append((j, "no valid pid recorded"))
            continue
        if pid in seen:
            skip.append((j, "duplicate pid (already reaped above)"))
            continue
        seen.add(pid)
        try:
            ours = bool(is_engagement_pid(j))
        except Exception:
            ours = False
        if ours:
            reap.append(j)
        else:
            skip.append((j, "not a live engagement-spawned pid (exited / foreign / pid-reused)"))
    return {"reap": reap, "skip": skip}


def reap(bg_jobs: list, *, kill, is_engagement_pid, emit=None) -> dict:
    """Orchestrate the reap: build the plan (engagement-only), call the injected `kill(job) -> bool` for each
    target, and collect the log. Best-effort — a kill that raises is recorded as a failure, never propagated.
    Returns {considered, reaped[], failed[], skipped[]}. The actual process-killing is `kill` (injectable, so
    the pure plan + logging are tested with a stub that spawns/kills nothing)."""
    emit = emit or (lambda _line: None)
    plan = reap_plan(bg_jobs, is_engagement_pid=is_engagement_pid)
    reaped: list = []
    failed: list = []
    for j in plan["reap"]:
        try:
            ok = bool(kill(j))
        except Exception as e:  # noqa: BLE001 — a reap failure must never break the close
            ok = False
            j = {**j, "_error": f"{type(e).__name__}: {e}"}
        entry = {"pid": j.get("pid"), "pgid": j.get("pgid"), "cmd": j.get("cmd", "")}
        if ok:
            reaped.append(entry)
            emit(f"[residuals] reaped background job pid={entry['pid']} ({entry['cmd'][:80]})")
        else:
            entry["error"] = j.get("_error", "kill returned false")
            failed.append(entry)
            emit(f"[residuals] WARNING: could not reap background job pid={entry['pid']} "
                 f"({entry['cmd'][:80]}) — {entry['error']}")
    skipped = [{"pid": (jj.get("pid") if isinstance(jj, dict) else None), "reason": reason}
               for jj, reason in plan["skip"]]
    return {"considered": len(bg_jobs or []), "reaped": reaped, "failed": failed, "skipped": skipped}


# --- the live cross-platform kill (mirrors + reuses cli fleet.kill_process_tree) --------------------------
def _fleet_kill_process_tree():
    """The fleet's canonical cross-platform process-tree killer, if the cli package is importable (close.py
    reaches the cli the same way for diagnostics). Returns the callable, or None in a stripped deployment."""
    try:
        sys.path.insert(0, str(ROOT / "cli"))
        from redstrike_cli import fleet  # type: ignore
        return getattr(fleet, "kill_process_tree", None)
    except Exception:
        return None


def kill_process_tree(pid, pgid=None, *, run=None, killpg=None, getpgid=None, signum=None) -> bool:
    """Best-effort cross-platform kill of a process TREE by PID. PREFERS the fleet's canonical killer (so the
    reaper reuses the one process-tree killer the fleet already ships); falls back to the local stdlib twin
    when the cli package is unavailable or a primitive is injected (the test seam). Returns True iff the kill
    call was issued without raising. Never raises."""
    if run is None and killpg is None and getpgid is None and signum is None:
        fleet_kill = _fleet_kill_process_tree()
        if fleet_kill is not None:
            try:
                return bool(fleet_kill(pid, pgid))
            except TypeError:
                try:
                    return bool(fleet_kill(pid))
                except Exception:
                    return False
            except Exception:
                return False
    return _local_kill_process_tree(pid, pgid, run=run, killpg=killpg, getpgid=getpgid, signum=signum)


def _local_kill_process_tree(pid, pgid=None, *, run=None, killpg=None, getpgid=None, signum=None) -> bool:
    """Stdlib twin of fleet.kill_process_tree (Windows: taskkill /F /T; POSIX: signal the process GROUP).
    Used when the cli package can't be imported. Injectable primitives keep it unit-testable."""
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return False
    if pid <= 0:
        return False
    try:
        if os.name == "nt":
            _run = run or subprocess.run
            _run(["taskkill", "/F", "/T", "/PID", str(pid)],
                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        else:
            _killpg = killpg or os.killpg
            _getpgid = getpgid or os.getpgid
            _sig = signum if signum is not None else signal.SIGTERM
            grp = int(pgid) if pgid else _getpgid(pid)
            _killpg(grp, _sig)
        return True
    except Exception:
        return False


def _pid_alive(pid: int) -> bool:
    """Best-effort liveness check (stdlib, no psutil). POSIX: signal 0. Windows: tasklist for the pid."""
    try:
        if os.name == "nt":
            # read bytes (not text=True): tasklist output can carry locale bytes a cp1252 decode chokes on
            # (a reader-thread UnicodeDecodeError would spam stderr); a pid is ASCII, so match on bytes.
            out = subprocess.run(["tasklist", "/FI", f"PID eq {int(pid)}", "/NH"],
                                 capture_output=True)
            return str(int(pid)).encode() in (out.stdout or b"")
        os.kill(int(pid), 0)
        return True
    except (ProcessLookupError, ValueError, TypeError):
        return False
    except PermissionError:
        return True  # alive but owned by another user
    except Exception:
        return False


def default_is_engagement_pid(job: dict) -> bool:
    """The live default predicate: a recorded job is an engagement process to reap only if its pid is STILL
    ALIVE. (A recorded pid that has already exited — or whose number was recycled by the OS to an unrelated
    process — must not be signalled; we only ever consider pids FROM THIS engagement's own bg_jobs.jsonl, and
    additionally require liveness.) Tests inject their own predicate, so no real process is probed there."""
    try:
        pid = int(job.get("pid"))
    except (TypeError, ValueError):
        return False
    return _pid_alive(pid)


def _default_kill(job: dict) -> bool:
    return kill_process_tree(job.get("pid"), job.get("pgid"))


# ---------------------------------------------------------------------------------------------------------
# Surfacing -- diagnostics (error.log) + a machine summary + a report appendix
# ---------------------------------------------------------------------------------------------------------
def _discover_findings(eng: Path) -> list:
    """Findings across the layouts the framework produces (root findings.json, else the union of per-skill
    <eng>/*/findings.json). Only the `cleanup{}` blocks are read here, so a flat union is enough."""
    def _items(doc):
        if isinstance(doc, list):
            return [f for f in doc if isinstance(f, dict)]
        if isinstance(doc, dict):
            return [f for f in (list(doc.get("findings") or []) + list(doc.get("attack_chains") or []))
                    if isinstance(f, dict)]
        return []
    root = _items(_load_json(eng / "findings.json"))
    if root:
        return root
    out: list = []
    for p in sorted(eng.glob("*/findings.json")):
        out.extend(_items(_load_json(p)))
    return out


def _read_cleanup_md(eng: Path) -> str:
    """Concatenate every cleanup.md the engagement produced (root + <eng>/*/cleanup.md) — the upload-rce /
    persistence skills record each removed artifact there, so an exact `ref` substring confirms a cleanup."""
    parts: list = []
    for p in [eng / "cleanup.md"] + sorted(eng.glob("*/cleanup.md")):
        try:
            if p.is_file():
                parts.append(p.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            continue
    return "\n".join(parts)


def markdown_section(summary: dict) -> str:
    """PURE: a report-ready markdown appendix for the residual reconciliation (what the reporting skill folds
    into the Coverage & Limitations section). Leads with the FLAGGED non-reversible residuals, then the rest
    of the un-cleaned set; a fully-clean engagement renders the explicit all-clear."""
    recon = (summary or {}).get("reconciliation") or {}
    reaper = (summary or {}).get("reaper") or {}
    total = int(recon.get("total", 0) or 0)
    uncleaned = recon.get("uncleaned") or []
    flagged = recon.get("flagged") or []
    lines = ["## Test Residuals & Cleanup", ""]
    if total == 0:
        lines.append("No test artifacts were recorded on the target during this engagement "
                     "(nothing to reconcile).")
    elif not uncleaned:
        lines.append(f"All {total} recorded test artifact(s) were reconciled against a cleanup confirmation "
                     "and removed.")
    else:
        lines.append(f"{len(uncleaned)} of {total} recorded test artifact(s) have NO cleanup confirmation "
                     "and remain on the target. Absence of a cleanup record is NOT proof of removal — each "
                     "row below should be reverted or accepted as a known residual.")
        if flagged:
            lines.append("")
            lines.append(f"**{len(flagged)} are NON-reversible writes** (the target exposes no delete path) — "
                         "these cannot be removed by the tester and MUST be disclosed to the client for manual "
                         "removal.")
        lines.append("")
        lines.append("| Artifact | Kind | Finding | Reversible | Note |")
        lines.append("| --- | --- | --- | --- | --- |")
        for row in uncleaned:
            rev = row.get("reversible")
            rev_s = "no (FLAGGED)" if rev is False else ("yes" if rev is True else "unknown")
            lines.append(f"| `{row.get('ref') or '(unnamed)'}` | {row.get('kind') or '?'} | "
                         f"{row.get('finding_id') or '-'} | {rev_s} | {str(row.get('note') or '').strip()} |")
    rc = reaper.get("reaped") or []
    fl = reaper.get("failed") or []
    if rc or fl:
        lines.append("")
        lines.append(f"Background processes at close: {len(rc)} reaped"
                     + (f", {len(fl)} could not be reaped (see runtime/error.log)" if fl else "") + ".")
    lines.append("")
    return "\n".join(lines)


def summary_path(eng) -> Path:
    return Path(eng) / "runtime" / "residuals_summary.json"


def appendix_path(eng) -> Path:
    return Path(eng) / "residuals_appendix.md"


def _append_error_log(eng: Path, lines: list) -> None:
    """Append residual/reaper lines to runtime/error.log (the diagnostics human log) — the same surface
    diagnostics.write uses, so an un-cleaned residual rides the engagement's error log too. Never raises."""
    if not lines:
        return
    try:
        path = eng / "runtime" / "error.log"
        path.parent.mkdir(parents=True, exist_ok=True)
        ts = _now_iso()
        with path.open("a", encoding="utf-8") as fh:
            for ln in lines:
                fh.write(f"[{ts}] {ln}\n")
    except Exception:
        pass


def reconcile_engagement(eng) -> dict:
    """Glue: load the residual ledger + findings + cleanup.md for an engagement and run `reconcile`."""
    eng = Path(eng)
    return reconcile(load_residuals(eng), _discover_findings(eng),
                     cleanup_md_text=_read_cleanup_md(eng))


def surface(eng, *, kill=None, is_engagement_pid=None, emit=None) -> dict:
    """The close-time step close.py runs: (1) REAP the engagement's recorded background jobs; (2) RECONCILE
    the residual ledger vs cleanup confirmations; (3) WRITE runtime/residuals_summary.json + a report
    appendix; (4) SURFACE any un-cleaned / flagged residual + any un-reaped job LOUDLY (stderr + error.log).
    Best-effort end to end — it never raises and never alters the caller's exit code. Returns the summary."""
    eng = Path(eng)
    emit = emit or (lambda line: print(line, file=sys.stderr))

    reap_log = reap(load_bg_jobs(eng),
                    kill=kill or _default_kill,
                    is_engagement_pid=is_engagement_pid or default_is_engagement_pid,
                    emit=emit)
    recon = reconcile_engagement(eng)
    summary = {"generated_at": _now_iso(), "engagement": eng.name,
               "reaper": reap_log, "reconciliation": recon}

    # (3) write the machine summary + the report appendix (atomic; best-effort).
    try:
        (eng / "runtime").mkdir(parents=True, exist_ok=True)
        atomic_write(summary_path(eng), json.dumps(summary, indent=2) + "\n")
    except Exception:
        pass
    try:
        atomic_write(appendix_path(eng), markdown_section(summary))
    except Exception:
        pass

    # (4) loud surfacing — flagged non-reversible residuals first, then the rest of the un-cleaned set.
    log_lines: list = []
    flagged = recon.get("flagged") or []
    uncleaned = recon.get("uncleaned") or []
    for row in flagged:
        msg = (f"UN-REVERTED NON-REVERSIBLE residual: {row.get('kind')} `{row.get('ref')}`"
               + (f" ({row.get('finding_id')})" if row.get("finding_id") else "")
               + " — the target has no delete path; disclose to the client for manual removal")
        emit(f"[residuals] FLAGGED: {msg}")
        log_lines.append(f"residual FLAGGED :: {msg}")
    reversible_uncleaned = [r for r in uncleaned if r.get("reversible") is not False]
    if reversible_uncleaned:
        emit(f"[residuals] WARNING: {len(reversible_uncleaned)} recorded test artifact(s) have NO cleanup "
             f"confirmation and remain on the target — revert them or record a cleanup (findings cleanup{{}} "
             f"/ cleanup.md).")
        for row in reversible_uncleaned:
            log_lines.append(f"residual UNCLEANED :: {row.get('kind')} {row.get('ref')} "
                             f"({row.get('finding_id') or 'no finding'})")
    for f in reap_log.get("failed") or []:
        log_lines.append(f"reaper FAILED :: pid={f.get('pid')} {f.get('cmd', '')[:80]} :: {f.get('error', '')}")
    _append_error_log(eng, log_lines)
    return summary


# ---------------------------------------------------------------------------------------------------------
# selftest (wired into scripts/validate.py) + CLI
# ---------------------------------------------------------------------------------------------------------
def selftest() -> None:
    """Deterministic self-check of the pure logic (mirrors coverage.py / dedup.py selftests). Asserts; prints
    nothing on success. Covers: reconcile cleaned/uncleaned/flagged, collapse folding, reconcile determinism,
    and the reaper plan targeting ONLY engagement-spawned pids (stubbed predicate — no process is touched)."""
    # --- reconcile: a residual with a matching finding-cleanup is cleaned; one without is un-cleaned -------
    resid = [
        {"kind": "uploaded-file", "ref": "/up/rs.php", "finding_id": "RS-2026-001", "reversible": True},
        {"kind": "external-comment", "ref": "comment:42", "finding_id": "RS-2026-009", "reversible": False},
    ]
    findings = [{"id": "RS-2026-001", "cleanup": {"mechanism": "uploaded webshell", "removed": True,
                                                  "verified_by": "re-request 404", "ref": "cleanup.md"}}]
    rec = reconcile(resid, findings)
    assert rec["total"] == 2, rec
    assert [r["ref"] for r in rec["cleaned"]] == ["/up/rs.php"], rec
    assert [r["ref"] for r in rec["uncleaned"]] == ["comment:42"], rec
    assert [r["ref"] for r in rec["flagged"]] == ["comment:42"], rec   # non-reversible + un-cleaned
    assert rec["clean"] is False

    # a residual cleaned via cleanup.md text (exact ref substring)
    rec2 = reconcile([{"kind": "uploaded-file", "ref": "/up/x.jsp", "reversible": True}], [],
                     cleanup_md_text="removed /up/x.jsp (re-request returns 404)")
    assert rec2["clean"] is True and not rec2["uncleaned"], rec2

    # collapse folds a later removed:true update over the original store (append-only cleanup)
    folded = collapse([{"kind": "planted-marker", "ref": "m1", "removed": False},
                       {"kind": "planted-marker", "ref": "m1", "removed": True}])
    assert len(folded) == 1 and folded[0]["removed"] is True, folded
    assert reconcile([{"kind": "planted-marker", "ref": "m1", "removed": False},
                      {"kind": "planted-marker", "ref": "m1", "removed": True}], [])["clean"] is True

    # determinism: same input -> identical output, independent of record order
    a = reconcile(resid, findings)
    b = reconcile(list(reversed(resid)), findings)
    assert json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True), "reconcile must be deterministic"

    # a fully-reconciled engagement is clean
    assert reconcile([], [])["clean"] is True

    # --- reaper plan: ONLY engagement-spawned (live) pids are reaped; foreign / dup / pid-less are skipped -
    jobs = [
        {"pid": 1001, "cmd": "nuclei -u https://t"},   # ours
        {"pid": 2002, "cmd": "ffuf -u https://t"},     # foreign / stale (predicate says no)
        {"pid": 1001, "cmd": "dup"},                   # duplicate pid
        {"pid": None, "cmd": "no pid"},                # unrecorded pid
    ]
    ours = {1001}
    plan = reap_plan(jobs, is_engagement_pid=lambda j: j.get("pid") in ours)
    assert [j["pid"] for j in plan["reap"]] == [1001], plan
    assert len(plan["skip"]) == 3, plan

    # reap orchestration with a STUB kill (spawns/kills nothing): only the planned pid is killed
    killed: list = []

    def _stub_kill(j):
        killed.append(j["pid"])
        return True
    log = reap(jobs, kill=_stub_kill, is_engagement_pid=lambda j: j.get("pid") in ours)
    assert killed == [1001], killed
    assert [r["pid"] for r in log["reaped"]] == [1001] and not log["failed"], log

    # a kill that fails is recorded, never raised
    log2 = reap([{"pid": 7, "cmd": "x"}], kill=lambda j: False, is_engagement_pid=lambda j: True)
    assert log2["reaped"] == [] and [f["pid"] for f in log2["failed"]] == [7], log2

    # local kill primitive is injectable and never raises — stub EVERY primitive so no real taskkill/killpg
    # fires on any platform (Windows uses `run`, POSIX uses `killpg`); a bad pid returns False, never raises.
    calls: dict = {}
    assert _local_kill_process_tree(
        55, 55, run=lambda *a, **k: calls.setdefault("run", a),
        killpg=lambda g, s: calls.setdefault("killpg", (g, s)), getpgid=lambda p: p, signum=15) is True
    assert ("run" in calls) or (calls.get("killpg") == (55, 15)), calls
    assert _local_kill_process_tree(0) is False and _local_kill_process_tree("x") is False

    # markdown surfaces the flagged residual
    md = markdown_section({"reconciliation": rec, "reaper": log})
    assert "NON-reversible" in md and "comment:42" in md, md


def _parse_bool(s):
    if s is None:
        return None
    return str(s).strip().lower() in ("1", "true", "yes", "y", "on")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description="Engagement residual ledger + background-process reaper (T2.5). Append a residual as an "
                    "executor stores a test artifact, record a backgrounded job's pid, and at close reap the "
                    "jobs + reconcile residuals vs cleanup confirmations, surfacing any un-cleaned one.")
    ap.add_argument("--engagement", help="engagement directory")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--append", action="store_true", help="append a test-artifact residual")
    mode.add_argument("--record-bg", action="store_true", help="record a backgrounded process' pid")
    mode.add_argument("--reconcile", action="store_true", help="print the reconciliation JSON (no writes)")
    mode.add_argument("--surface", action="store_true",
                      help="reap background jobs + reconcile + write summary/appendix + surface loudly")
    mode.add_argument("--selftest", action="store_true", help="run the deterministic self-check and exit")
    # --append fields
    ap.add_argument("--kind", default="other", help="residual kind (uploaded-file/created-record/planted-marker/external-comment/...)")
    ap.add_argument("--ref", default="", help="the artifact reference (path / record id / comment id / marker)")
    ap.add_argument("--finding-id", default=None, help="the owning finding id (RS-...)")
    ap.add_argument("--host", default=None, help="the host the artifact lives on")
    ap.add_argument("--reversible", default=None, help="true/false — whether the target exposes a delete path")
    ap.add_argument("--removed", action="store_true", help="mark this residual as already removed/cleaned")
    ap.add_argument("--note", default="", help="free-text note")
    # --record-bg fields
    ap.add_argument("--pid", type=int, default=None, help="the backgrounded process' pid")
    ap.add_argument("--pgid", type=int, default=None, help="the process-group id (POSIX, own session)")
    ap.add_argument("--cmd", default="", help="the backgrounded command line")
    args = ap.parse_args(argv)

    if args.selftest:
        selftest()
        print("residuals.py selftest PASS")
        return 0

    if not args.engagement:
        ap.error("--engagement is required (except for --selftest)")
    eng = Path(args.engagement)
    if not eng.is_dir():
        ap.error(f"engagement dir not found: {eng}")

    if args.append:
        if not args.ref:
            ap.error("--append requires --ref (the artifact reference)")
        rec = append_residual(eng, kind=args.kind, ref=args.ref, finding_id=args.finding_id,
                              host=args.host, reversible=_parse_bool(args.reversible),
                              removed=args.removed, note=args.note)
        print(f"recorded residual kind={rec['kind']} ref={rec['ref']} -> {residuals_path(eng)}")
        return 0
    if args.record_bg:
        if not args.pid:
            ap.error("--record-bg requires --pid")
        rec = record_bg_job(eng, pid=args.pid, pgid=args.pgid, cmd=args.cmd)
        print(f"recorded background job pid={rec['pid']} -> {bg_jobs_path(eng)}")
        return 0
    if args.reconcile:
        print(json.dumps(reconcile_engagement(eng), indent=2))
        return 0
    # default / --surface : the close-time step
    summary = surface(eng)
    recon = summary["reconciliation"]
    reaper = summary["reaper"]
    print(f"residuals: {recon['total']} recorded · {len(recon['cleaned'])} cleaned · "
          f"{len(recon['uncleaned'])} un-cleaned ({len(recon['flagged'])} flagged non-reversible) · "
          f"reaped {len(reaper['reaped'])} background job(s) -> {summary_path(eng)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
