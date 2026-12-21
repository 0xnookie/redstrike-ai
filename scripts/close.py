#!/usr/bin/env python3
"""
close.py -- record THIS engagement's run outcome into runtime/diagnostics.json.

The only diagnostics writer is the launcher's post-run gate (cli/redstrike_cli/diagnostics.py, reached
from `redstrike run`). An engagement driven through the interactive Skill path never appends a run
record, so `runs[-1]` stays a stale CLI-init / blocked-on-approval entry — and the completion gate and
the console banner then read a FALSE "Assessment degraded" even over accepted findings (the
noxsframe-2026-11-17 engagement: a 5-finding report with a stale degraded-empty `runs[-1]`).

This closes that gap from the Skill path: it builds ONE honest run record for the engagement's current
state and appends it, so `runs[-1]` reflects this engagement. The empty/degraded/transport classification
is done by the engine's own `diagnostics.assemble()` (it reads rate_state.json -> transport health, and
the ledgers -> why an empty is degraded vs clean). `assemble` counts accepted findings from the engagement
ROOT findings.json only, so on the per-skill executor layout (findings under `<eng>/<skill>/findings.json`,
no root file) it would under-count to zero; this wrapper therefore computes the REPORTABLE-finding count
across every layout the framework produces (exactly as the completion gate does) and, when findings exist,
records `produced-findings` with that count — so the record agrees with the report and the gate's
report-has-findings consistency check passes. When the cli package can't be imported (a stripped
deployment), it falls back to a minimal record built the same layout-aware way — so the Skill path never
hard-depends on the launcher being installed.

Run it BEFORE scripts/verify_completion.py / reporting, every time (historical or fresh), so the gate
always reads a current record.

Stdlib only. Usage:
  python scripts/close.py --engagement engagements/<client>-<date>
"""
from __future__ import annotations

import argparse
import datetime as _dt
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# atomic_write: the one shared atomic file-write helper (same resolution as dedup.py / coverage.py).
# A crash mid-write must never leave a torn runtime/diagnostics.json behind for the gate/console.
try:
    from atomicio import atomic_write
except ImportError:  # pragma: no cover - only hit under path-based loading without scripts/ on sys.path
    import importlib.util as _ilu
    _aspec = _ilu.spec_from_file_location("atomicio", str(Path(__file__).resolve().parent / "atomicio.py"))
    _amod = _ilu.module_from_spec(_aspec)
    _aspec.loader.exec_module(_amod)
    atomic_write = _amod.atomic_write

# residuals: the close-time artifact-residual reaper + background-process reaper (T2.5). Same path-fallback
# dance as atomic_write so close.py stays runnable as a bare script. Loaded best-effort — a missing/broken
# residuals module never blocks the diagnostics close (the reaper is pure safety, never fatal).
try:
    import residuals as _residuals
except Exception:  # pragma: no cover - path-based loading without scripts/ on sys.path
    try:
        import importlib.util as _rlu
        _rspec = _rlu.spec_from_file_location("residuals", str(Path(__file__).resolve().parent / "residuals.py"))
        _rmod = _rlu.module_from_spec(_rspec)
        _rspec.loader.exec_module(_rmod)
        _residuals = _rmod
    except Exception:
        _residuals = None

# conversion_kit: the D1 Operator Conversion Kit (read-only aggregator of every candidate that is ONE operator
# action from CONFIRMED). Same best-effort path-fallback as residuals — a missing/broken module never blocks
# the close (the kit is pure forcing-function output, never fatal, never alters the record/exit code).
try:
    import conversion_kit as _conversion_kit
except Exception:  # pragma: no cover - path-based loading without scripts/ on sys.path
    try:
        import importlib.util as _clu
        _cspec = _clu.spec_from_file_location(
            "conversion_kit", str(Path(__file__).resolve().parent / "conversion_kit.py"))
        _cmod = _clu.module_from_spec(_cspec)
        _cspec.loader.exec_module(_cmod)
        _conversion_kit = _cmod
    except Exception:
        _conversion_kit = None


def _now_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat()


def _load_json(path: Path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:
        return None


# --- close-time COVERAGE-FLOOR gate (empty ≠ complete; drive every category off `pending`) ------------- #
# The diagnostics classifier reads `clean-tested` off a SINGLE attempted category (any positive evidence of
# testing), so a run with 1/50 attempted and 49 still-pending would record `clean-tested` and read 100% green
# — the exact silent-no-op this close exists to catch. At close every ROUTED category must be driven off
# `pending` (attempted, or explicitly WAIVED with a reason), and a `clean-tested` record is gated on the
# attempted-ratio floor: below it (a large share pending/unattempted) the record is DOWNGRADED to
# degraded-empty with a concrete reason, never silently clean. Mirrors verify_completion._coverage_floor_errors.
_COVERAGE_ATTEMPTED_FLOOR = 0.80  # share of ROUTED (pending+attempted+blocked) categories that must be attempted


def _coverage_floor_shortfall(eng: Path):
    """(ok, pending_ids, attempted_ratio) for the close-time coverage floor (dependency-free — reads the
    ledger directly). ok=True when there is nothing to assert (no routed category / absent ledger) OR the
    floor is met with zero pending. routed = attempted+pending+blocked (skipped/n-a are deliberate non-runs)."""
    led = _load_json(eng / "coverage_ledger.json")
    attempted = pending = blocked = 0
    pend = []
    cats = (led.get("categories") if isinstance(led, dict) else None) or []
    for c in cats:
        if not isinstance(c, dict):
            continue
        st = str(c.get("status", "")).lower()
        if st == "attempted":
            attempted += 1
        elif st == "pending":
            pending += 1
            pend.append(str(c.get("id") or c.get("name") or "?"))
        elif st == "blocked":
            blocked += 1
    routed = attempted + pending + blocked
    if routed == 0:
        return True, [], 1.0
    ratio = attempted / routed
    ok = (not pend) and ratio >= _COVERAGE_ATTEMPTED_FLOOR
    return ok, sorted(pend), ratio


def _coverage_floor_reason(pending_ids, ratio: float) -> str:
    """The degraded_reason stamped on a clean-tested record downgraded for a coverage-floor shortfall."""
    if pending_ids:
        shown = ", ".join(pending_ids[:12]) + ("..." if len(pending_ids) > 12 else "")
        return (f"coverage floor not met: {len(pending_ids)} routed categor"
                f"{'y is' if len(pending_ids) == 1 else 'ies are'} still pending/unattempted ({shown}); "
                f"attempted-ratio {ratio:.0%} < floor {_COVERAGE_ATTEMPTED_FLOOR:.0%} -- empty is not clean "
                "(drive each off pending, or WAIVE it with a reason, before concluding)")
    return (f"coverage floor not met: attempted-ratio {ratio:.0%} < floor {_COVERAGE_ATTEMPTED_FLOOR:.0%} -- a "
            "mostly-blocked/unattempted coverage map is a DEGRADED run, not a clean test")


def warn_incomplete_coverage(eng: Path) -> list:
    """Emit a LOUD stderr warning for every routed category still `pending` at close (the coverage-floor
    assertion's human surfacing — the orchestrator must DRIVE every category off pending before concluding).
    Returns the pending ids. No-op when the ledger is absent or nothing is pending."""
    _ok, pend, ratio = _coverage_floor_shortfall(eng)
    if pend:
        print(f"[close] WARNING: coverage INCOMPLETE -- {len(pend)} routed categor"
              f"{'y is' if len(pend) == 1 else 'ies are'} still pending + attempted:false "
              f"({', '.join(pend[:12])}{'...' if len(pend) > 12 else ''}); attempted-ratio {ratio:.0%} "
              f"(floor {_COVERAGE_ATTEMPTED_FLOOR:.0%}). Drive each off pending (run it) or WAIVE it with a "
              f"reason (scripts/coverage.py --mark <class> --status skipped --reason ...) before concluding -- "
              f"empty is not clean.", file=sys.stderr)
    return pend


# --- layout-aware reportable-finding count (mirrors verify_completion's discovery + reportable rule) ----
def _findings_from(doc):
    if isinstance(doc, list):
        return [f for f in doc if isinstance(f, dict)]
    if isinstance(doc, dict):
        return [f for f in (list(doc.get("findings") or []) + list(doc.get("attack_chains") or []))
                if isinstance(f, dict)]
    return []


def _discover_findings(eng: Path) -> list:
    """Findings across the layouts the framework produces, in the gate's priority order: root findings.json,
    else the union of per-skill `<eng>/*/findings.json`, else report/findings_consolidated.json."""
    root = _load_json(eng / "findings.json")
    if isinstance(root, (list, dict)) and _findings_from(root):
        return _findings_from(root)
    per = sorted(eng.glob("*/findings.json"))
    if per:
        out = []
        for p in per:
            out.extend(_findings_from(_load_json(p)))
        return out
    return _findings_from(_load_json(eng / "report" / "findings_consolidated.json"))


# --- orphan findings-file detection (QW-3) --------------------------------------------------------------- #
# The real incident (example-2026-11-25, bola-bfla): an executor wrote `bola-bfla/findings_authed_bfla.json`
# (a non-default name chosen to avoid clobbering the unauth pass). But close.py / verify_completion / dedup /
# reporting all discover findings by the EXACT name `findings.json` — so the non-canonical file was invisible
# and close.py recorded a FALSE `findings=0 / clean-tested`, contradicting the real accepted finding. We do
# NOT blanket-glob `findings*.json` into the discovery set (that risks double-counting a findings_partial /
# findings.bak); instead we WARN loudly so a stray is never silently missed — the canonical set stays
# unambiguous, the miss stays visible.

def orphan_findings_files(eng: Path) -> list:
    """Non-canonical `findings*.json` files beside the canonical ones (name != `findings.json`), at the
    engagement root or one level down (the per-skill layout). These are NOT scanned by the pipeline, so a
    finding living only in one is silently dropped. Returns the stray Paths, sorted."""
    out = []
    for p in sorted(eng.glob("findings*.json")) + sorted(eng.glob("*/findings*.json")):
        if p.is_file() and p.name != "findings.json":
            out.append(p)
    return out


def warn_orphan_findings(eng: Path) -> list:
    """Emit a LOUD stderr warning for every orphan findings file (QW-3). Returns the stray paths (so a caller
    can surface them too). No-op when there are none."""
    orphans = orphan_findings_files(eng)
    for p in orphans:
        try:
            rel = p.relative_to(eng)
        except ValueError:
            rel = p
        print(f"[close] WARNING: stray findings file '{rel}' is NOT scanned by the pipeline "
              f"(discovery keys on the exact name 'findings.json'). Its findings are INVISIBLE to "
              f"close.py / verify_completion / dedup / reporting — merge it into "
              f"'{p.parent.name}/findings.json' (append to the array, de-dupe by id) so it is counted.",
              file=sys.stderr)
    return orphans


def _effective_verdict(f: dict, eng: Path) -> str:
    """A finding's effective verdict — inline review.verdict, else reviews/<id>.verdict.json (root or
    per-skill), else derived from status (verified->accepted, rejected->rejected). Mirrors
    verify_completion._review_of so this count matches the gate's _reportable_findings_count."""
    verdict = (f.get("review") or {}).get("verdict")
    if not verdict:
        fid = f.get("id")
        if fid:
            for vp in [eng / "reviews" / f"{fid}.verdict.json"] + sorted(eng.glob(f"*/reviews/{fid}.verdict.json")):
                if vp.is_file():
                    verdict = (_load_json(vp) or {}).get("verdict")
                    if verdict:
                        break
    if not verdict:
        st = f.get("status")
        verdict = "accepted" if st == "verified" else "rejected" if st == "rejected" else ""
    return verdict


def reportable_count(eng: Path) -> int:
    """Count findings that reach the report (effective verdict accepted/blocked, non-composite) — the same
    quantity the gate's report-has-findings consistency check reads, across every findings layout."""
    n = 0
    for f in _discover_findings(eng):
        if f.get("composite") or f.get("_composite"):
            continue
        if _effective_verdict(f, eng) in ("accepted", "blocked"):
            n += 1
    return n


# --- Option A: independent-review reconciliation (close-time enforcement) ------------------------------- #
# The independent-review HARD gate (verify_completion._independent_review_check) clears a reportable finding
# only when the reviewer's AUTHORITATIVE verdict FILE (reviews/<id>.verdict.json, keyed by the finding id)
# exists — an inline review{} block alone is self-declarable, so an executor could forge acceptance in its
# own findings.json. close.py runs BEFORE verify_completion / reporting, with the findings AND the verdict
# files both in hand, so it ENFORCES the canonical id-keying at CLOSE time: a report-bound, inline-accepted
# finding with no matching verdict file FAILS the close with a clear remedy. This guarantees an honest
# pipeline emits the canonically-keyed verdict file the strict read-gate needs (so an honest run with a
# mis-keyed file is fixed here, not left to break silently at read time).

def _has_verdict_file(eng: Path, fid: str) -> bool:
    """True iff an id-keyed reviewer verdict file reviews/<id>.verdict.json exists (root vault or per-skill
    reviews/ dir) — the authoritative reviewer record Option A requires for an inline-accepted reportable
    finding. Mirrors verify_completion._collect_verdict_ids' discovery (root + <eng>/*/reviews)."""
    if not fid:
        return False
    for vp in [eng / "reviews" / f"{fid}.verdict.json"] + sorted(eng.glob(f"*/reviews/{fid}.verdict.json")):
        if vp.is_file():
            return True
    return False


def unreconciled_inline_accepts(eng: Path) -> list:
    """Reportable findings whose acceptance is declared ONLY in the inline review{} block (verdict
    accepted/blocked) with NO matching id-keyed reviews/<id>.verdict.json. An inline block is
    self-declarable, so Option A REQUIRES the independent reviewer's verdict FILE (the authoritative record).
    Returns the offending finding ids, sorted/unique. A duplicate (lifecycle status) or composite is not a
    reportable, independently-reviewed finding and is skipped; a finding whose verdict comes from the file
    alone (no inline block) already satisfies the rule, so it never appears here."""
    missing = []
    for f in _discover_findings(eng):
        if not isinstance(f, dict) or f.get("composite") or f.get("_composite"):
            continue
        if str(f.get("status")) == "duplicate":
            continue  # a de-duped finding does not reach the report
        review = f.get("review")
        if not isinstance(review, dict) or review.get("verdict") not in ("accepted", "blocked"):
            continue  # not an INLINE-accepted finding → the file-alone / rejected / clean-pass paths are fine
        fid = f.get("id")
        if fid and not _has_verdict_file(eng, str(fid)):
            missing.append(str(fid))
    return sorted(set(missing))


def _fallback_record(eng: Path, *, session: str, now: str) -> dict:
    """A minimal, HONEST run record built without the cli diagnostics package (the rare case it can't be
    imported). Outcome is derived from the layout-aware reportable-finding count; transport is left empty
    and an empty is explicitly explained, so it is never mistaken for a classified clean result. Shape
    mirrors diagnostics.Diagnostics.to_record() so every consumer (gate / console) reads it the same way."""
    n = reportable_count(eng)
    if n > 0:
        outcome, reason = "produced-findings", None
    else:
        outcome, reason = "degraded-empty", (
            "close.py fallback: the cli diagnostics package could not be imported, so the outcome was "
            "derived from the findings layout alone (ledgers/transport not classified) — empty is not asserted clean")
    return {
        "session": session, "mode": "interactive", "started": now, "ended": now,
        "engine_rc": 0, "gate_rc": None, "outcome": outcome, "degraded_reason": reason,
        "findings_count": n, "tool_failures": [], "exceptions": [],
        "transport_health": {"hosts": [], "overall": {"block_rate": 0.0, "worst_host": None,
                                                       "status": "healthy"}},
        "empty_recon": {"flag": False, "surface_discovered": 0, "signals": 0, "hosts_live": 0},
        "phase_tally": [],
        "gate_summary": {"coverage": "absent", "surface": "absent", "recall": "n/a", "findings": n},
    }


def _fallback_write(eng: Path, record: dict) -> Path:
    """Append `record` to runtime/diagnostics.json runs[] without the cli writer (import-less fallback);
    mirrors diagnostics.write()'s document shape."""
    runtime = eng / "runtime"
    runtime.mkdir(parents=True, exist_ok=True)
    diag_path = runtime / "diagnostics.json"
    doc = _load_json(diag_path)
    if not isinstance(doc, dict):
        doc = {}
    runs = doc.get("runs")
    if not isinstance(runs, list):
        runs = []
    runs.append(record)
    atomic_write(diag_path, json.dumps(
        {"engagement": doc.get("engagement") or eng.name, "generated_at": _now_iso(), "runs": runs},
        indent=2) + "\n")
    return diag_path


def reap_residuals(eng: Path) -> dict | None:
    """Run the close-time ARTIFACT-RESIDUAL REAPER (T2.5): reap the engagement's recorded BACKGROUND jobs (a
    scanner backgrounded with `&` / `run_in_background` that outlived the turn), then reconcile the residual
    ledger (runtime/residuals.jsonl) vs the cleanup confirmations and SURFACE any un-cleaned residual loudly
    (stderr + runtime/error.log + runtime/residuals_summary.json + a report appendix). Best-effort — a
    missing/broken residuals module or an empty ledger is a no-op, never fatal, never alters the close."""
    if _residuals is None:
        return None
    try:
        return _residuals.surface(eng)
    except Exception:
        return None


def emit_conversion_kit(eng: Path) -> dict | None:
    """Run the D1 Operator Conversion Kit (read-only): aggregate every candidate that is ONE operator action
    from CONFIRMED — the coverage ledger's blocked:needs-enablement classes, the per-skill findings' `blocked`
    verdicts + `open-proof-gap` rejections, a captured server-action session, the residual summary — and WRITE
    report/CONVERSION_KIT.{md,json} when there is at least one convertible candidate. Best-effort: a
    missing/broken module or no convertible candidate is a no-op, never fatal, never alters the close."""
    if _conversion_kit is None:
        return None
    try:
        return _conversion_kit.surface(eng)
    except Exception:
        return None


# --- close-time MEASUREMENT hook: score a benchmarked engagement into the committed time-series ---------- #
# A benchmarked engagement (one that scores against a labelled benchmark/targets/<t>.json) should, at close,
# turn its result into a DURABLE, DATED trend — not a one-shot number asserted once and forgotten. This hook
# path-loads scripts/benchmark.py and calls its score_series(): score this run's reported findings, append one
# dated row to the committed series (benchmark/score_series.jsonl), and print the recall delta vs the recorded
# baseline. Best-effort and OPT-IN: it runs only when a target is resolvable (explicit --benchmark-target, or a
# one-line runtime/benchmark_target marker file a benchmarked engagement drops); a real client engagement names
# no target, so this is a silent no-op there and never blocks or fails the close.

def _load_benchmark():
    """Path-load scripts/benchmark.py (not an installed package), mirroring the atomicio/residuals fallback."""
    import importlib.util as _ilu
    p = Path(__file__).resolve().parent / "benchmark.py"
    if not p.is_file():
        return None
    spec = _ilu.spec_from_file_location("rs_close_benchmark", str(p))
    mod = _ilu.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _load_model_ledger():
    """Path-load scripts/model_ledger.py (mirrors _load_benchmark). None on any failure."""
    import importlib.util as _ilu
    p = Path(__file__).resolve().parent / "model_ledger.py"
    if not p.is_file():
        return None
    spec = _ilu.spec_from_file_location("rs_close_model_ledger", str(p))
    mod = _ilu.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _load_provenance():
    """Path-load scripts/provenance.py (launcher-signed receipts). None on any failure."""
    import importlib.util as _ilu
    p = Path(__file__).resolve().parent / "provenance.py"
    if not p.is_file():
        return None
    try:
        spec = _ilu.spec_from_file_location("rs_close_provenance", str(p))
        mod = _ilu.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    except Exception:
        return None


def _load_workflow_pin():
    """Path-load scripts/workflow_pin.py (P2 engagement-start workflow SHA pin). None on any failure."""
    import importlib.util as _ilu
    p = Path(__file__).resolve().parent / "workflow_pin.py"
    if not p.is_file():
        return None
    try:
        spec = _ilu.spec_from_file_location("rs_close_workflow_pin", str(p))
        mod = _ilu.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    except Exception:
        return None


def _load_attest():
    """Path-load scripts/attest.py (the attestation instrument; mirrors _load_benchmark/_load_model_ledger).
    Returns the module, or None when it is absent (the instrument is not built yet) or fails to import --
    so the continuous-re-attestation close hook stays a clean no-op rather than ever breaking the close."""
    import importlib.util as _ilu
    p = Path(__file__).resolve().parent / "attest.py"
    if not p.is_file():
        return None
    try:
        spec = _ilu.spec_from_file_location("rs_close_attest", str(p))
        mod = _ilu.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    except Exception:
        return None


def record_review_models(eng: Path) -> list:
    """A3 (manual/benchmark close path): record the reviewer / exhaustion-adversary / secondary-review model
    FAMILIES used, inferred from each producing agent's `model:` frontmatter PIN — the SAME deterministic,
    provenance-tagged inference the autonomous teardown runs, so a close via `scripts/close.py` ALSO populates
    the cross-model axis (not just the executor legs). Best-effort; returns the written entries or []."""
    try:
        ml = _load_model_ledger()
        if ml is None:
            return []
        repo = Path(__file__).resolve().parent.parent
        return ml.record_review_models_from_pins(eng, repo)
    except Exception:
        return []


def resolve_benchmark_target(eng: Path, explicit: str = "") -> str:
    """The benchmark target this engagement scores against: the explicit --benchmark-target, else a one-line
    runtime/benchmark_target (or <eng>/benchmark_target) marker file, else "" (not benchmarked → skip). A
    comment (# ...) or blank marker reads as unset. Stdlib-only, fail-safe."""
    if explicit and explicit.strip():
        return explicit.strip()
    for cand in (eng / "runtime" / "benchmark_target", eng / "benchmark_target"):
        try:
            if cand.is_file():
                for ln in cand.read_text(encoding="utf-8").splitlines():
                    ln = ln.strip()
                    if ln and not ln.startswith("#"):
                        return ln
        except Exception:
            pass
    return ""


def score_time_series(eng: Path, target: str, *, tolerance: float = 0.0) -> dict | None:
    """Close-time MEASUREMENT hook: score this finished engagement against benchmark `target`, append a dated
    row to the committed score time-series, and print the recall delta vs baseline. Best-effort — a missing
    target / missing findings / absent harness never blocks or fails the close. Returns the result, or None
    when skipped."""
    if not target:
        return None
    try:
        bench = _load_benchmark()
    except Exception as e:
        print(f"[close] benchmark scoring skipped ({target}): harness unavailable ({type(e).__name__})",
              file=sys.stderr)
        return None
    if bench is None:
        return None
    try:
        out = bench.score_series(target, eng, tolerance=tolerance)
    except SystemExit as e:  # _score_one/_load_findings bail on an unusable input (unknown target / no findings)
        print(f"[close] benchmark scoring skipped ({target}): {e}", file=sys.stderr)
        return None
    except Exception as e:
        print(f"[close] benchmark scoring skipped ({target}): {type(e).__name__}: {e}", file=sys.stderr)
        return None
    row = out.get("row") or {}
    rec, delta, regressed = row.get("recall"), row.get("recall_delta"), row.get("regressed")
    msg = (f"[close] benchmark score [{target}]: recall="
           + (f"{rec:.1%}" if isinstance(rec, (int, float)) else "n/a"))
    if delta is not None:
        msg += f"  delta vs baseline {delta:+.3f}"
    if regressed:
        msg += "  REGRESSION"
    msg += f"  -> {out.get('series_path')}"
    print(msg)
    return out


# --- close-time CONTINUOUS RE-ATTESTATION hook (P4): refresh drifted model attestations + auto-demote --- #
# A model attestation (benchmark/model_profiles.json) is pinned to the redstrike_sha it was MEASURED at:
# providers.live_eligible grants "live" ONLY for a status=="pass" record whose redstrike_sha == the CURRENT
# sha (a stale-sha attestation is already treated as not-live). So when the framework moves on (a new
# commit), every attestation DRIFTS and its subject model silently falls back to gated. This hook, OPT-IN
# behind close.py's --reattest flag, closes that loop for a BENCHMARKED engagement: it path-loads
# scripts/attest.py, reads the attestations, and for each one whose redstrike_sha != the current sha it
# marks it re-attestation-due and -- when a re-score of THIS engagement is available for that model --
# re-attests via attest.attest(). A regression (a role bar now fails on the fresh score) calls
# attest.demote() so the model is explicitly flipped status->fail and providers.live_eligible auto-demotes
# it from live. Structured EXACTLY like score_time_series: best-effort and never fatal. A missing attest.py
# (the instrument not built), a missing/empty model_profiles.json, or no benchmark target is a clean no-op
# with an honest printed line -- never an exception that breaks the close. It runs ONLY under --reattest,
# so the default close path never reaches it and its behavior is byte-unchanged.

def reattest_on_drift(eng: Path, target: str, *, attest=None) -> dict | None:
    """Re-attest drifted model attestations at close and auto-demote regressions (P4). `attest` is the
    attestation module; default None path-loads scripts/attest.py (tests inject a fake to stay independent
    of P2's module). Returns a summary dict {current_sha, drifted[], reattested[], demoted[], stale[]} or
    None when the step is skipped (no target / no instrument / no attestations). Never raises."""
    if not target:
        print("[close] re-attestation skipped: no benchmark target (not a benchmarked run) -- no-op")
        return None
    if attest is None:
        attest = _load_attest()
    if attest is None:
        print("[close] re-attestation skipped: attest.py unavailable (attestation instrument not built) "
              "-- no-op")
        return None
    try:
        profiles = attest.load_profiles()
    except Exception as e:  # pragma: no cover - defensive; load_profiles is contracted fail-safe
        print(f"[close] re-attestation skipped: could not read model_profiles.json "
              f"({type(e).__name__}) -- no-op", file=sys.stderr)
        return None
    attestations = (profiles or {}).get("attestations") or [] if isinstance(profiles, dict) else []
    if not attestations:
        print("[close] re-attestation: no attestations recorded (benchmark/model_profiles.json "
              "absent/empty) -- no-op")
        return None
    try:
        cur = str(attest.current_sha())
    except Exception:
        cur = ""
    if not cur:
        print("[close] re-attestation skipped: could not resolve the current redstrike sha -- no-op",
              file=sys.stderr)
        return None
    summary = {"current_sha": cur, "drifted": [], "reattested": [], "demoted": [], "stale": []}
    for a in attestations:
        if not isinstance(a, dict):
            continue
        if str(a.get("redstrike_sha")) == cur:
            continue  # current-sha attestation -> not drifted, leave it alone
        model, provider, role = a.get("model"), a.get("provider"), a.get("role")
        key = {"model": model, "provider": provider, "role": role, "was_sha": a.get("redstrike_sha")}
        summary["drifted"].append(key)
        # A drifted attestation is ALREADY not live (providers requires sha==current). Try to REFRESH it by
        # re-scoring THIS engagement for that model; attest.attest raises / returns non-dict when no valid
        # re-score exists for this engagement+model, in which case it stays stale / re-attestation-due.
        try:
            record = attest.attest(model, provider, role, eng, target)
        except Exception:
            record = None
        if not isinstance(record, dict):
            summary["stale"].append(key)
            continue
        try:
            attest.write_attestation(record)  # upsert the fresh (current-sha) attestation
        except Exception:  # pragma: no cover - defensive; write_attestation is contracted atomic/fail-safe
            pass
        status = record.get("status")
        summary["reattested"].append({**key, "new_status": status})
        if status != "pass":
            # Regression: a role bar now fails on the fresh score -> demote so live_eligible drops it.
            reason = (f"close-time re-attestation regression at sha {cur}: a {role} bar failed on re-score "
                      f"of engagement {eng.name} against benchmark target '{target}'")
            try:
                if attest.demote(model, provider, role, reason):
                    summary["demoted"].append(key)
            except Exception:  # pragma: no cover - defensive; demote is contracted fail-safe
                pass
    nd, nr, ndm, ns = (len(summary["drifted"]), len(summary["reattested"]),
                       len(summary["demoted"]), len(summary["stale"]))
    if nd == 0:
        print(f"[close] re-attestation: all {len(attestations)} attestation(s) current at sha {cur} -- "
              "nothing drifted, no-op")
    else:
        print(f"[close] re-attestation: {nd} attestation(s) DRIFTED from current sha {cur} -- "
              f"{nr} re-attested, {ndm} DEMOTED (regression -> status fail, auto-dropped from live), "
              f"{ns} left re-attestation-due (no re-score of this engagement for that model).")
    return summary


def close(eng: Path, *, session: str = "") -> dict:
    """Record one honest run outcome for `eng` into runtime/diagnostics.json runs[], and return the record.
    Prefers the engine's diagnostics.assemble()/write() (its transport + empty-vs-clean classification), then
    overlays the layout-aware reportable-finding count so the record agrees with the report regardless of the
    findings layout. Falls back to an import-less record when the cli package is unavailable."""
    # Orphan-warn FIRST (QW-3): a stray non-canonical findings file would make the count below (and so this
    # run record's outcome) silently contradict reality — the exact bola-bfla false clean-tested. Loud, early.
    warn_orphan_findings(eng)
    # Coverage-floor: LOUDLY surface any routed category still pending at close (INCOMPLETE, not clean).
    warn_incomplete_coverage(eng)
    now = _now_iso()
    sys.path.insert(0, str(ROOT / "cli"))
    try:
        from redstrike_cli import diagnostics  # type: ignore
    except Exception:
        record = _fallback_record(eng, session=session, now=now)
        _fallback_write(eng, record)
        reap_residuals(eng)
        emit_conversion_kit(eng)
        return record
    record = diagnostics.assemble(
        eng, session=session, mode="interactive", started=now, ended=now,
        engine_rc=0, gate_rc=None, summary=None).to_record()
    # assemble counts only the ROOT findings.json; on the per-skill layout the real findings live under
    # <eng>/<skill>/findings.json, so re-count across layouts and record produced-findings when they exist.
    n = reportable_count(eng)
    if n > 0:
        record["outcome"] = "produced-findings"
        record["findings_count"] = n
        record["degraded_reason"] = None
    elif record.get("outcome") == "clean-tested":
        # COVERAGE-FLOOR gate on the clean-tested/complete outcome: a 'clean-tested' record must meet the
        # attempted-ratio floor AND have every routed category driven off pending — else it is DEGRADED, not
        # clean (empty ≠ complete). Downgrade + name the reason so the console/gate never read a false clean.
        ok, pend, ratio = _coverage_floor_shortfall(eng)
        if not ok:
            record["outcome"] = "degraded-empty"
            record["degraded_reason"] = _coverage_floor_reason(pend, ratio)
    diagnostics.write(eng, record)
    # Close-time residual reaper (T2.5): reap runaway background jobs + reconcile/surface un-cleaned
    # test artifacts. Runs after the diagnostics record is written; best-effort, never alters the record.
    reap_residuals(eng)
    # Close-time Operator Conversion Kit (D1): emit report/CONVERSION_KIT.{md,json} listing every candidate
    # that is ONE operator action from CONFIRMED. Read-only aggregation; runs after the residual reaper (so
    # the residual summary is fresh); best-effort, never alters the record.
    emit_conversion_kit(eng)
    return record


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description="Record an interactive engagement's run outcome into runtime/diagnostics.json "
                    "(so runs[-1] is not stale). Run before the completion gate / reporting.")
    ap.add_argument("--engagement", required=True, help="engagement directory")
    ap.add_argument("--session", default="", help="optional session id to stamp on the record")
    ap.add_argument("--benchmark-target", dest="benchmark_target", default="",
                    help="score this engagement against benchmark/targets/<t>.json at close and append a dated "
                         "row to the committed score time-series (default: a runtime/benchmark_target marker "
                         "file if present, else no scoring)")
    ap.add_argument("--benchmark-tolerance", dest="benchmark_tolerance", type=float, default=0.0,
                    help="allowed recall/precision drop vs baseline before the series row flags a regression")
    ap.add_argument("--reattest", action="store_true",
                    help="OPT-IN continuous re-attestation: at close, re-score any model attestation in "
                         "benchmark/model_profiles.json whose redstrike_sha has DRIFTED from the current sha "
                         "against this benchmarked engagement, and auto-demote a regression (a role bar now "
                         "fails). Default OFF -> default close behavior is unchanged. A no-op without "
                         "scripts/attest.py, a model_profiles.json, or a resolvable benchmark target.")
    args = ap.parse_args(argv)
    eng = Path(args.engagement)
    if not eng.is_dir():
        ap.error(f"engagement dir not found: {eng}")
    record = close(eng, session=args.session)
    print(f"recorded outcome={record['outcome']} findings={record['findings_count']} "
          f"-> {eng / 'runtime' / 'diagnostics.json'}")
    orphans = orphan_findings_files(eng)   # already warned (stderr) inside close(); echo a one-line nudge here
    if orphans:
        print(f"[close] {len(orphans)} stray findings file(s) NOT scanned — see the warning(s) above; "
              f"merge each into its '<skill>/findings.json'.")
    # Coverage-floor nudge (already warned on stderr inside close()): echo the INCOMPLETE count + the outcome
    # so the operator sees a half-driven hunt was recorded degraded, not silently clean.
    _ok, pend, _ratio = _coverage_floor_shortfall(eng)
    if pend:
        print(f"[close] coverage INCOMPLETE: {len(pend)} routed categor"
              f"{'y is' if len(pend) == 1 else 'ies are'} still pending — recorded outcome={record['outcome']} "
              f"(drive each off pending or WAIVE it with a reason before concluding).")
    # Residual-reaper nudge (T2.5; already surfaced on stderr + error.log inside close()): echo a one-line
    # summary so the operator sees any runaway background job reaped + any un-cleaned test artifact flagged.
    if _residuals is not None:
        _rsum = _load_json(eng / "runtime" / "residuals_summary.json")
        if isinstance(_rsum, dict):
            _rec = _rsum.get("reconciliation") or {}
            _rp = _rsum.get("reaper") or {}
            _unc, _flg = len(_rec.get("uncleaned") or []), len(_rec.get("flagged") or [])
            _rpd = len(_rp.get("reaped") or [])
            if _unc or _flg or _rpd:
                print(f"[close] residuals: {_unc} un-cleaned test artifact(s) ({_flg} FLAGGED non-reversible) "
                      f"· {_rpd} background job(s) reaped — see runtime/residuals_summary.json "
                      f"(surface the flagged ones in the report).")
    # Conversion-kit nudge (D1; already written inside close()): echo the convertible-candidate count so the
    # operator sees how many honest STOPS are one action from a confirmed (submittable) finding.
    if _conversion_kit is not None:
        _ck = _load_json(eng / "report" / "CONVERSION_KIT.json")
        if isinstance(_ck, dict) and _ck.get("count"):
            print(f"[close] conversion kit: {_ck['count']} candidate(s) are ONE operator action from "
                  f"CONFIRMED — see report/CONVERSION_KIT.md (prioritized operator task list).")
    # A3 — record the reviewer / exhaustion-adversary / secondary-review model families from the agent
    # frontmatter pins (the cross-model axis the executor-only ledger misses). Best-effort + idempotent.
    _rm = record_review_models(eng)
    if _rm:
        _roles = sorted({str(w.get("role")) for w in _rm if w.get("role")})
        print(f"[close] model ledger: recorded {len(_rm)} reviewer/adversary dispatch(es) "
              f"({', '.join(_roles)}) from agent `model:` pins (provenance: agent-frontmatter-pin).")

    # P0 provenance: sign a receipt for every reviewer verdict file (verdict + reviewer model + prompt
    # hash + evidence hash + engine invocation + timestamp) + the signed manifest. Idempotent, best-effort.
    try:
        _prov = _load_provenance()
        if _prov is not None:
            _pres = _prov.attest_engagement(eng, repo=ROOT)
            if isinstance(_pres, dict) and not _pres.get("error"):
                print(f"[close] provenance: attested {_pres.get('receipts', 0)} receipt(s), "
                      f"{_pres.get('verdicts_attested', 0)} verdict(s) -> {_pres.get('manifest')}")
    except Exception:
        pass

    # P2 workflow pin: verify the skills/agents/policy tree still matches the engagement-start SHA snapshot
    # and record runtime/workflow_pin_check.json. Best-effort; the completion gate enforces drift at close.
    try:
        _wp = _load_workflow_pin()
        if _wp is not None:
            _wres = _wp.record_verification(eng, ROOT)
            if not _wres.get("present"):
                print("[close] workflow pin: no runtime/workflow_pin.json (legacy engagement; not pinned)")
            elif _wres.get("ok"):
                print(f"[close] workflow pin: verified ({_wres.get('file_count', 0)} file(s) match baseline)")
            else:
                print(f"[close] workflow pin DRIFT: {_wres.get('reason')} -- review with "
                      f"`redstrike workflow verify <eng>`; re-pin explicitly if intentional")
    except Exception:
        pass

    # Close-time MEASUREMENT hook: for a BENCHMARKED engagement (a resolvable target), score this run into the
    # committed score time-series + print the recall delta vs baseline. Best-effort; a no-op for a real client
    # engagement (no target). Runs before the Option A gate so the measurement is recorded regardless of it.
    bench_target = resolve_benchmark_target(eng, getattr(args, "benchmark_target", "") or "")
    if bench_target:
        score_time_series(eng, bench_target, tolerance=getattr(args, "benchmark_tolerance", 0.0) or 0.0)

    # Close-time CONTINUOUS RE-ATTESTATION hook (P4): OPT-IN behind --reattest (default OFF). Refresh model
    # attestations whose redstrike_sha has drifted from the current sha by re-scoring this benchmarked
    # engagement, and auto-demote a regression so providers.live_eligible drops the model from live.
    # Best-effort (never fatal) and guarded by the flag, so the DEFAULT close path never reaches it and its
    # behavior is byte-unchanged. Runs beside the measurement hook (after scoring, before the Option A gate).
    if getattr(args, "reattest", False):
        reattest_on_drift(eng, bench_target)

    # Option A: FAIL the close when a report-bound inline-accepted finding lacks its authoritative, id-keyed
    # verdict file — the diagnostics record above is still written (honest), but the close does not SUCCEED
    # until the independent reviewer's reviews/<id>.verdict.json exists (an inline review{} block alone is
    # self-declarable and cannot clear the independent-review gate downstream).
    unreconciled = unreconciled_inline_accepts(eng)
    if unreconciled:
        print(f"[close] independent-review reconciliation FAILED: {len(unreconciled)} reportable "
              f"inline-accepted finding(s) have NO matching id-keyed reviews/<id>.verdict.json "
              f"({', '.join(unreconciled)}) — the reviewer must write reviews/<id>.verdict.json keyed to "
              f"the finding id (an inline review{{}} block alone is self-declarable and cannot clear the "
              f"independent-review gate).", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
