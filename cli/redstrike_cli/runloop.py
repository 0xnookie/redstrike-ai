"""Autonomous resume loop — drive an engagement to completion across resumed `claude -p` legs.

The autonomous path is NOT a single capped invocation: a full pentest (recon + ~40 vuln
categories, each with a context feeder + executor + an independent verify subagent + ledger
bookkeeping + re-convergence + chaining + report) cannot finish inside one `--max-turns`
window. This module runs the first invocation, then RESUMES the same session over and over —
building a fresh continue-prompt from the coverage ledger each time — until the engagement is
report-ready OR a hard ceiling trips. The whole loop runs in ONE process, so the console's
pid-liveness check and the `autorun.jsonl` boundary markers keep working unchanged.

COMPLETION CONTRACT (why a leg ends the loop)
    done                 gate.verify(repo, eng_dir) == 0 — complete + coverage-accounted + report-ready.
                         gate.verify now also carries the cross-model EXHAUSTION-ADVERSARY gate (a report
                         is report-ready only once the model-pinned adversary wrote a `no_gaps_found`
                         verdict to runtime/exhaustion_review.json). So an engagement whose adversary
                         returned `found_gaps` (or was never run) is NOT `done`: _gate_done stays False,
                         the continue-prompt tells the next leg to spawn the adversary and re-drive the
                         gaps it named, and the loop resumes. This stays BOUNDED — the adversary can
                         always return `no_gaps_found` (it may close a genuinely-unclosable gap with a
                         named blocker), and a gap that never closes makes no progress and is stopped by
                         the no-progress breaker / the invocation + budget + wall-clock ceilings with an
                         honest "partial" (annotate_record downgrades a non-done run), never spinning.
    budget-exhausted     the cumulative cost reached the TOTAL budget (remaining <= floor).
    max-invocations      the resume cap (default 10, env REDSTRIKE_MAX_INVOCATIONS) was hit.
    wall-clock           the wall-clock backstop (env REDSTRIKE_MAX_WALL_SECONDS) was hit.
    blocked-on-approval  only deferred pending-approval items remain and the leg made no other
                         progress — stop (the operator approves in the console, then relaunches
                         `--resume`); never spin waiting on a human.
    no-progress          two consecutive legs made no progress (identical remaining-pending
                         coverage set AND no new findings AND ~zero new tool calls) — a stuck run.

The budget is GLOBAL: each leg is passed `--max-budget-usd = remaining` (never more than what is
left of the total), and `--max-turns` stays PER-leg (the loop supplies more total turns by
resuming). Only the first invocation honors an operator `--resume`; every later leg resumes the
stable session minted once in `prepare_runtime` (we never re-`prepare`, which would mint a new id).

The pure pieces (`made_progress`, `pending_ids`, `continue_prompt`, `loop_degraded_reason`,
`annotate_record`) are unit-tested directly; `drive` is the glue that runs legs via the engine.
"""
from __future__ import annotations

import concurrent.futures
import copy
import datetime as _dt
import hashlib
import json
import os
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from . import costguard
from . import diagnostics
from . import gate as gatemod
from . import handoff as handoffmod
from . import llmpool
from . import reasoning_trace
from . import state_store
from . import scope as scopemod
from . import ui
from .engines import RunResult

# --- stop reasons ------------------------------------------------------------
DONE = "done"
BUDGET_EXHAUSTED = "budget-exhausted"
MAX_INVOCATIONS = "max-invocations"
WALL_CLOCK = "wall-clock"
BLOCKED_ON_APPROVAL = "blocked-on-approval"
NO_PROGRESS = "no-progress"
ENGINE_CRASH = "engine-crash"          # a leg's `claude -p` exited rc!=0 and could not be recovered
                                       # (retries + fresh-session fallback exhausted). DISTINCT from
                                       # no-progress: an ENGINE failure, never "the run is stuck".
BLOCKED_ON_TRANSPORT = "blocked-on-transport"   # the egress transport is BLOCKED estate-wide (403/429/
                                       # challenge) across consecutive legs — the 403/429 circuit breaker
                                       # tripped so the loop stops rather than resume BLIND and burn budget.
                                       # ADAPT-TIMING only: nothing is skipped/marked done, every category
                                       # stays re-drivable, so coverage is simply "partial" (fully
                                       # recoverable with --resume once the egress/WAF window cools).
SCOPE_MISCONFIG = "scope-misconfig"    # (D5b) a genuine scope/authorization CONFIG error — a path in a
                                       # host-only `domains` field makes the scope gate deny ALL active
                                       # requests (degraded-empty). This is NOT re-drivable: --resume re-hits
                                       # the SAME unfixable wall. Fail FAST with the exact fix (host-only
                                       # `domains` vs `urls` for paths) instead of spending ~3 legs (~$8) on it.

# --- structured loop STOP-REASON (KEYSTONE B) --------------------------------
# The terminal reason above is also the MACHINE-READABLE `loop_reason` persisted onto the diagnostics run
# record (annotate_record), so the fleet supervisor + the solo auto-resume wrapper + the console can BRANCH on
# WHY a run stopped instead of pattern-matching the prose `degraded_reason`. These groupings are the typed
# contract other code keys off:
#   * LOOP_REASONS            — every reason the loop can persist (the closed enum).
#   * CEILING_PARTIAL_REASONS — hit a per-run ceiling (invocations / wall-clock) with work left: budget may
#                               remain, so an auto-resume with --resume makes immediate forward progress.
#   * COOLOFF_REASONS         — paused on a transient external block (estate-wide 403/429): resumable, but
#                               only AFTER a timed cool-off so we don't resume blind into the same wall.
#   * APPROVAL_REASONS        — parked on an operator approval: resumable only once the pending queue drains.
#   * TERMINAL_STOP_REASONS   — a genuine stop (done / budget spent / stuck / crashed): NOT auto-resumable.
LOOP_REASONS = frozenset({
    DONE, BUDGET_EXHAUSTED, MAX_INVOCATIONS, WALL_CLOCK,
    BLOCKED_ON_APPROVAL, NO_PROGRESS, ENGINE_CRASH, BLOCKED_ON_TRANSPORT, SCOPE_MISCONFIG,
})
CEILING_PARTIAL_REASONS = frozenset({MAX_INVOCATIONS, WALL_CLOCK})
COOLOFF_REASONS = frozenset({BLOCKED_ON_TRANSPORT})
APPROVAL_REASONS = frozenset({BLOCKED_ON_APPROVAL})
# A scope/config misconfig is TERMINAL + NON-redrivable: --resume re-hits the same unfixable wall, so the
# operator must FIX scope.yaml. classify_resume returns STOP for it (it is in none of the resumable sets).
TERMINAL_STOP_REASONS = frozenset({DONE, BUDGET_EXHAUSTED, NO_PROGRESS, ENGINE_CRASH, SCOPE_MISCONFIG})

# auto-resume cool-off for a transport-blocked partial: exponential, anchored at ~15m, capped at 6h.
RESUME_COOLOFF_BASE_SECONDS = 15 * 60          # env REDSTRIKE_RESUME_COOLOFF_SECONDS
RESUME_COOLOFF_CAP_SECONDS = 6 * 3600          # env REDSTRIKE_RESUME_COOLOFF_CAP

# --- ceilings / thresholds ---------------------------------------------------
DEFAULT_MAX_INVOCATIONS = 10            # env REDSTRIKE_MAX_INVOCATIONS
DEFAULT_MAX_WALL_SECONDS = 24 * 3600    # env REDSTRIKE_MAX_WALL_SECONDS (generous backstop)
BUDGET_FLOOR = 0.25                     # stop once remaining global budget <= this
BUDGET_RESERVE_FRAC = 0.12              # when remaining budget falls into the final reserve band (<= the larger
                                       # of 2*BUDGET_FLOOR or this fraction of the total), the resume prompt
                                       # carries a BUDGET-WALL landing clause: STOP opening new deep hunts, flush
                                       # confirmed findings + write the report THIS leg so nothing found is
                                       # stranded at the ceiling (ORDER/PRIORITY only — the gates still decide
                                       # report-ready; never a skip or an asserted closure). See budget_pressure_clause.
NO_PROGRESS_TOOLCALLS = 1              # (legacy) tool-call threshold — NO LONGER a progress signal on its own
                                       # (see made_progress: progress is LEDGER advancement, not raw tool calls)
STALL_LIMIT = 3                        # consecutive LEDGER-no-advancement legs that trip the breaker. Raised
                                       # 2->3 with the ledger-advancement redefinition of made_progress: a busy
                                       # leg no longer counts as progress just for making tool calls, so a deep
                                       # single-class leg that spends one pass escalating without yet landing a
                                       # new finding must not be false-stalled — it gets 3 strikes, with the
                                       # hard ceilings (budget / max-invocations / wall-clock) as the backstop.
DEFAULT_CRASH_RETRIES = 2              # env REDSTRIKE_CRASH_RETRIES — bounded retries of a CRASHED
                                       # leg (rc!=0) with backoff BEFORE it counts as a failure
RETRY_BACKOFF_SECONDS = 2.0           # env REDSTRIKE_RETRY_BACKOFF_SECONDS — linear per-attempt base

# --- transport block-adaptation (DELIVER 1) ----------------------------------
# The rate gate records a per-host block tally into runtime/rate_state.json (statuses/challenges/WAF
# identity), which diagnostics.transport_rollup turns into an overall block_rate. Today that is consumed
# only POST-RUN, so an estate-wide 403/429 makes the resume loop drive leg after leg BLIND into a wall and
# burn the whole budget. These thresholds let the loop CONSUME that same recorded tally BETWEEN legs: pace
# the next leg (pre-leg backoff), shrink the concurrent shard count (fewer parallel probes against a WAF
# that is already throttling the shared egress IP), and — after enough consecutive blocked legs — trip an
# honest circuit breaker (BLOCKED_ON_TRANSPORT) instead of spending more. This is the in-leg rs_http /
# rate_gate throttle's between-leg complement over the SAME tally. It is ADAPT-TIMING ONLY — it never
# skips, gates, or marks a category covered; the deterministic recall floor is untouched.
TRANSPORT_HIGH_BLOCK_RATE = diagnostics.HIGH_BLOCK_RATE   # 0.5 — a leg counts as "blocked" at/above this
DEFAULT_TRANSPORT_STALL_LIMIT = 2      # consecutive blocked legs that trip BLOCKED_ON_TRANSPORT
                                       # (env REDSTRIKE_TRANSPORT_STALL_LIMIT)
TRANSPORT_BACKOFF_BASE = 30.0          # seconds — first pre-leg cool-off after a blocked leg
                                       # (env REDSTRIKE_TRANSPORT_BACKOFF_SECONDS)
TRANSPORT_BACKOFF_CAP = 300.0          # cap on a single pre-leg backoff (env REDSTRIKE_TRANSPORT_BACKOFF_CAP)
RECONVERGE_MAX_ROUNDS = 8              # safety bound on the in-loop re-convergence fixpoint (termination is
                                       # guaranteed by reconverge.py's monotonicity; this guards a bad emitter)

# --- yield-weighted budget + class-sharding (output-max findings-per-$ levers) -----------------------
# The concurrent pool (drive_pool) partitions the OUTSTANDING CLASS set across its shards so N shards no
# longer re-hunt the SAME class×surface N times (N× cost for ~1× recall) — EXCEPT classes a hunt_plan flags
# for a diversity_pass, which every shard runs (model diversity is kept exactly where it earns recall). The
# per-wave budget is then weighted TOWARD the classes that are producing findings-per-$ and AWAY from
# exhausted ones — but every class keeps a guaranteed escalation FLOOR (never zero), so this is ORDER/BUDGET
# only and never touches the deterministic recall floor. These are the knobs; the weighting math is pure
# (`class_yield` / `shard_yield_weights` / `weighted_shard_budgets`) so it is unit-tested directly.
YIELD_FLOOR_FRAC = 0.5          # fraction of each wave's budget pool split by the FLOOR rule (per-shard class
                                # share) — GUARANTEES every shard (hence every class it owns) a non-zero slice;
                                # the remaining (1-FLOOR_FRAC) is distributed by findings-per-$ yield.
PRODUCING_YIELD_FLOOR = 1.0    # base yield of a class that has ALREADY produced findings (the per-$ winner)
NEUTRAL_YIELD = 1.0            # yield of a fresh, never-run `pending` class (unknown — a fair standard slice)
EXHAUSTED_MIN_YIELD = 0.2      # hard floor on a throttled (attempted/blocked, 0-finding, deep-ladder) class so
                               # an exhausted class is DOWN-weighted but NEVER driven to a zero yield


# --- small env helpers -------------------------------------------------------
def _env_int(name: str, default: int) -> int:
    try:
        v = os.environ.get(name)
        return int(v) if v not in (None, "") else default
    except (TypeError, ValueError):
        return default


def _env_float(name: str, default: float) -> float:
    try:
        v = os.environ.get(name)
        return float(v) if v not in (None, "") else default
    except (TypeError, ValueError):
        return default


# --- AUTONOMY SUPERVISOR: shared resume decision (pure) ----------------------
# ONE place that decides, from the persisted structured loop_reason (KEYSTONE B), whether a stopped run is
# auto-resumable — so the FLEET supervisor and the SOLO `--auto-resume` wrapper can never diverge on when to
# re-drive. Pure (no I/O, no clock) so it is unit-tested directly. It is ORDER/TIMING only: it NEVER skips a
# class, lowers the recall floor, or pre-approves a gated exploit — it only decides whether to re-drive the
# SAME engagement with --resume (which re-runs the completion contract from the on-disk state).
RESUME_NOW = "resume-now"            # re-drive immediately (ceiling partial with work left, or approvals drained)
RESUME_COOLOFF = "resume-cooloff"    # re-drive AFTER a timed cool-off (transient transport block)
WAIT_APPROVAL = "wait-approval"      # parked on a pending approval that has NOT drained — hold, don't resume
STOP = "stop"                        # a genuine terminal stop (done / budget / stuck / crashed / cap reached)


def resume_cooloff_seconds(resumes: int, *, base: float | None = None, cap: float | None = None) -> float:
    """Cool-off before auto-resuming a TRANSPORT-blocked partial: exponential in the number of prior resumes
    (``base * 2**resumes``) capped at ``cap`` — anchored at ~15m so a throttling egress IP / WAF window has
    time to recover before we spend another leg. Pure (no clock)."""
    base = _env_float("REDSTRIKE_RESUME_COOLOFF_SECONDS", RESUME_COOLOFF_BASE_SECONDS) if base is None else base
    cap = _env_float("REDSTRIKE_RESUME_COOLOFF_CAP", RESUME_COOLOFF_CAP_SECONDS) if cap is None else cap
    return min(max(0.0, base) * (2 ** max(0, int(resumes))), max(0.0, cap))


def classify_resume(loop_reason, redrivable, pending_approvals, *, resumes, max_resumes) -> str:
    """Decide the auto-resume ACTION for a stopped run from its structured loop_reason + outstanding work.

    Returns one of RESUME_NOW / RESUME_COOLOFF / WAIT_APPROVAL / STOP:
      * resumes already at the bound ⇒ STOP (an un-clearable partial can't spin forever);
      * a CEILING partial (max-invocations / wall-clock) with re-drivable work left ⇒ RESUME_NOW (budget may
        remain — more legs make immediate progress);
      * a TRANSPORT block ⇒ RESUME_COOLOFF (resumable, but only after the cool-off so we don't resume blind);
      * BLOCKED_ON_APPROVAL ⇒ RESUME_NOW iff the pending queue has DRAINED (operator approved), else
        WAIT_APPROVAL (hold — never spin waiting on a human);
      * anything else (done / budget-exhausted / no-progress / engine-crash) ⇒ STOP. Pure."""
    try:
        redriv = int(redrivable or 0)
        pend = int(pending_approvals or 0)
    except (TypeError, ValueError):
        redriv, pend = 0, 0
    if int(resumes or 0) >= int(max_resumes or 0):
        return STOP
    if loop_reason in CEILING_PARTIAL_REASONS and redriv > 0:
        return RESUME_NOW
    if loop_reason in COOLOFF_REASONS:
        return RESUME_COOLOFF
    if loop_reason in APPROVAL_REASONS:
        return RESUME_NOW if pend == 0 else WAIT_APPROVAL
    return STOP


def solo_stop_guidance(loop_reason, engagement_id, *, max_budget_usd=None) -> str | None:
    """A one-line operator guidance for a stopped SOLO autonomous invocation: the structured ``loop_reason``
    token + the EXACT relaunch command. None for DONE (nothing to relaunch) and for an unknown/None reason.
    Printed on EVERY non-DONE solo stop so an operator always sees why it stopped + how to continue — even on a
    one-shot `--autonomous` run that did not auto-resume, or after the supervisor's resume budget is spent.
    The relaunch RESUMES the same session (re-runs the completion contract from the on-disk state — it never
    skips a class or lowers a floor); a BUDGET stop additionally needs a higher cap. Pure (no I/O)."""
    if not loop_reason or loop_reason == DONE:
        return None
    # (D5b) a scope/config misconfig is NON-redrivable: --resume re-runs the SAME unfixable blocker. Point the
    # operator at the config fix + a full relaunch (re-derives runtime/scope.json), never a bare resume.
    if loop_reason == SCOPE_MISCONFIG:
        return (f"solo stop [{SCOPE_MISCONFIG}] — this is NOT redrivable: fix the scope.yaml problem reported "
                f"above (host-only `domains` vs `urls` for paths), then relaunch: "
                f"redstrike run {engagement_id} --autonomous")
    cmd = f"redstrike run {engagement_id} --autonomous --resume"
    if loop_reason == BUDGET_EXHAUSTED:
        if isinstance(max_budget_usd, (int, float)) and max_budget_usd:
            cmd += f" --max-budget-usd <higher than {float(max_budget_usd):.2f}>"
        else:
            cmd += " --max-budget-usd <higher>"
    return f"solo stop [{loop_reason}] — relaunch: {cmd}"


def scope_config_stop(eng_dir: Path) -> str | None:
    """(D5b) Return the exact fix string when the engagement's scope is MISCONFIGURED in a way that makes the
    scope gate deny all active requests (a path/scheme in a host-only `domains` field) — else None. Reads the
    derived runtime/scope.json (the launcher re-derives it from scope.yaml every run); fail-safe (any read
    error ⇒ None, never a false stop). The loop uses this to FAIL FAST, non-redrivably, with the fix."""
    scope = _read_json(Path(eng_dir) / "runtime" / "scope.json")
    if not isinstance(scope, dict):
        return None
    try:
        problems = scopemod.scope_config_problems(scope)
    except Exception:
        return None
    if not problems:
        return None
    return ("scope.yaml is MISCONFIGURED — the scope gate will DENY every active request, so the run can only "
            "degrade to empty (this is a config error, NOT a surface gap, and is NOT fixable by --resume). "
            "Fix: " + "; ".join(problems))


def read_loop_outcome(eng_dir: Path) -> tuple[str | None, int]:
    """(loop_reason, redrivable) from the LATEST runtime/diagnostics.json run (the structured stop-reason
    KEYSTONE B persists). (None, 0) when there is no concluded run. Fail-safe; never raises."""
    diag = _read_json(Path(eng_dir) / "runtime" / "diagnostics.json")
    runs = diag.get("runs") if isinstance(diag, dict) else None
    run = runs[-1] if isinstance(runs, list) and runs and isinstance(runs[-1], dict) else None
    if not run:
        return None, 0
    try:
        redriv = int(run.get("redrivable") or 0)
    except (TypeError, ValueError):
        redriv = 0
    return run.get("loop_reason"), redriv


# --- A5: AUTO-RESUME SUCCESS-RATE instrument ---------------------------------
# The solo `--auto-resume` supervisor (auto_resume_loop) + the fleet `_reap` both track `resumes` but persist no
# success/failure tally, and no benchmark reader consumes one — so "did auto-resume actually drive partials to
# DONE?" was unmeasurable. Each autonomous INVOCATION appends one run record to runtime/diagnostics.json (the
# solo supervisor and the fleet both re-drive the SAME engagement with `--resume`, each a fresh autonomous
# invocation → one more run record), so the diagnostics `runs[]` IS the authoritative per-engagement resume
# history regardless of WHICH supervisor drove it. This derives a compact resume-outcome record from it and
# writes runtime/resume_outcome.json — MEASURED from the real run records, never asserted. Pure helper +
# best-effort writer, both unit-tested.
RESUME_OUTCOME_NAME = "resume_outcome.json"


def resume_outcome_from_runs(runs) -> dict | None:
    """The per-engagement auto-resume outcome derived from the diagnostics `runs[]` (AUTONOMOUS runs only, in
    order). None when there is no autonomous run (an interactive-only engagement has nothing to measure). Pure.

    Fields: trigger_reason (the FIRST autonomous run's loop_reason — what a first resume responded to),
    resumes (autonomous-run count - 1 — the re-drives the supervisor/fleet performed), final_reason (the LAST
    autonomous run's loop_reason), reached_done (final_reason == 'done'), total_runs."""
    if not isinstance(runs, list):
        return None
    auto = [r for r in runs if isinstance(r, dict) and str(r.get("mode") or "") == "autonomous"]
    if not auto:
        return None
    first, last = auto[0], auto[-1]
    final_reason = last.get("loop_reason")
    return {
        "trigger_reason": first.get("loop_reason"),
        "resumes": max(0, len(auto) - 1),
        "final_reason": final_reason,
        "reached_done": str(final_reason or "") == DONE,
        "total_runs": len(auto),
    }


def compute_resume_outcome(eng_dir: Path) -> dict | None:
    """resume_outcome_from_runs over the engagement's live runtime/diagnostics.json. None when unreadable / no
    autonomous run. Fail-safe; never raises."""
    diag = _read_json(Path(eng_dir) / "runtime" / "diagnostics.json")
    runs = diag.get("runs") if isinstance(diag, dict) else None
    try:
        return resume_outcome_from_runs(runs)
    except Exception:
        return None


def write_resume_outcome(eng_dir: Path, *, now=None) -> Path | None:
    """Write runtime/resume_outcome.json from the live diagnostics `runs[]` (A5). A no-op (returns None) when
    there is no autonomous run to measure. Overwrites each autonomous close so the LAST invocation holds the
    authoritative final tally. Best-effort — never raises / never affects the run it instruments."""
    try:
        rec = compute_resume_outcome(eng_dir)
        if rec is None:
            return None
        rec = dict(rec)
        rec["tool"] = "runloop.write_resume_outcome"
        rec["generated_at"] = (now or _dt.datetime.now(_dt.timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ") \
            if not isinstance(now, str) else now
        out = Path(eng_dir) / "runtime" / RESUME_OUTCOME_NAME
        out.parent.mkdir(parents=True, exist_ok=True)
        tmp = out.parent / (out.name + ".tmp")
        tmp.write_text(json.dumps(rec, indent=2) + "\n", encoding="utf-8")
        os.replace(tmp, out)
        return out
    except Exception:
        return None


def auto_resume_loop(run_once, read_outcome, read_pending, *, max_resumes: int,
                     sleep=None, emit=None) -> int:
    """The SOLO ``--auto-resume`` supervisor (the fleet's single-engagement analogue): run ONE autonomous
    invocation, then auto-DRAIN approvals + auto-RESUME resumable partials the SAME way the fleet does, with
    NO fleet — bounded by ``max_resumes``. Each resume is exactly an operator ``--resume`` relaunch (it
    re-runs the completion contract from the on-disk state), so this never skips a class, lowers the recall
    floor, or pre-approves a gated action — a WAIT_APPROVAL holds (never spins on a human).

    ``run_once(resume: bool) -> int`` runs one invocation and returns its rc; ``read_outcome() ->
    (loop_reason, redrivable)``; ``read_pending() -> int``. All injectable so the decision loop is unit-tested
    without a real engine. Returns the final rc."""
    sleep = sleep or time.sleep
    emit = emit or (lambda _l: None)
    rc = run_once(False)
    resumes = 0
    while resumes < max(0, int(max_resumes)):
        reason, redriv = read_outcome()
        try:
            pend = int(read_pending() or 0)
        except (TypeError, ValueError):
            pend = 0
        action = classify_resume(reason, redriv, pend, resumes=resumes, max_resumes=max_resumes)
        if action == STOP:
            break
        if action == WAIT_APPROVAL:
            emit(f"auto-resume: {pend} action(s) await operator approval and nothing else is re-drivable — "
                 f"holding (approve in the console, then relaunch --resume); never spinning on a human")
            break
        if action == RESUME_COOLOFF:
            delay = resume_cooloff_seconds(resumes)
            emit(f"auto-resume: transport blocked — cooling off {delay:.0f}s before resume "
                 f"{resumes + 1}/{max_resumes} (let the egress/WAF window recover)")
            try:
                sleep(delay)
            except Exception:
                pass
        else:  # RESUME_NOW
            emit(f"auto-resume: resumable partial ({reason}, {redriv} re-drivable) — resuming "
                 f"{resumes + 1}/{max_resumes}")
        resumes += 1
        rc = run_once(True)
    return rc


# --- ledger reads (fail-safe) ------------------------------------------------
def _read_json(path: Path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:
        return None


def read_ledger(eng_dir: Path) -> dict | None:
    return _read_json(Path(eng_dir) / "coverage_ledger.json")


# --- KEYSTONE A: auto-stamp the dispatched model into runtime/model_ledger.json ----------------------
# Cross-model diversity is ASSERTED by the `model:` frontmatter pin, but the model each agent ACTUALLY ran on
# was recorded only if the orchestrator PROSE remembered to call `scripts/model_ledger.py record` — so ~4/5
# engagements had NO model_ledger.json and diversity/cost went unmeasured. This wires the recording into the
# DISPATCH CODE PATH: every executor leg/shard the runloop dispatches stamps the model it ACTUALLY ran on,
# so every autonomous engagement gets a populated ledger WITHOUT relying on prose. Best-effort end to end
# (path-load + record_safe both swallow): a ledger write can NEVER break or stall the hunt it instruments.
# scripts/ is not on the cli package path, so model_ledger is path-loaded from the repo exactly as
# verify_completion path-loads it.
def _load_model_ledger(repo):
    try:
        import importlib.util
        p = Path(repo) / "scripts" / "model_ledger.py"
        if not p.is_file():
            return None
        spec = importlib.util.spec_from_file_location("rs_runloop_model_ledger", str(p))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    except Exception:
        return None


def _load_provenance(repo):
    """Path-load scripts/provenance.py (Ed25519 receipt signer). None on any failure (best-effort)."""
    try:
        import importlib.util
        p = Path(repo) / "scripts" / "provenance.py"
        if not p.is_file():
            return None
        spec = importlib.util.spec_from_file_location("rs_runloop_provenance", str(p))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    except Exception:
        return None


def _load_workflow_pin(repo):
    """Path-load scripts/workflow_pin.py (workflow SHA pin). None on any failure (best-effort)."""
    try:
        import importlib.util
        p = Path(repo) / "scripts" / "workflow_pin.py"
        if not p.is_file():
            return None
        spec = importlib.util.spec_from_file_location("rs_runloop_workflow_pin", str(p))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    except Exception:
        return None


def _load_close(repo):
    """Path-load scripts/close.py (its benchmark-scoring hooks resolve_benchmark_target / score_time_series are
    only reachable from close.py main() today — this lets the AUTONOMOUS teardown reuse them). scripts/ is not on
    the cli package path, so it's path-loaded exactly like model_ledger. None on any failure (best-effort)."""
    try:
        import importlib.util
        p = Path(repo) / "scripts" / "close.py"
        if not p.is_file():
            return None
        spec = importlib.util.spec_from_file_location("rs_runloop_close", str(p))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    except Exception:
        return None


# A4: the KNOWN executor convention — redstrike executors run on opus (the cyber-safeguard keeps authorized
# pentest executors on opus; see redstrike-executor-model-opus). On the no-flag/no-env default path the exact
# dispatched string is NOT observable, but the executor FAMILY is known by convention, so the executor axis is
# recorded as this convention pin (provenance-tagged `executor-convention-pin`, never claiming an observed
# dispatch) instead of leaving the whole executor axis empty on a vanilla `redstrike run`.
EXECUTOR_CONVENTION_MODEL = "opus"


def _resolve_leg_model(model) -> tuple[str | None, str | None]:
    """(effective_model, source) a leg records on. An explicit ``--model`` / shard model, else an
    ANTHROPIC_MODEL/REDSTRIKE_MODEL/CLAUDE_MODEL env string, is the REAL dispatched string → source
    `dispatch-explicit`. On the no-flag/no-env default (the engine inherits the session model with no
    deterministic string) the executor FAMILY is still known by convention → the convention pin
    (``EXECUTOR_CONVENTION_MODEL``) tagged `executor-convention-pin`, so a vanilla `redstrike run` still
    captures the executor axis WITHOUT fabricating an observed dispatch. Pure; honest provenance either way."""
    if str(model or "").strip():
        return str(model).strip(), "dispatch-explicit"
    for ev in ("ANTHROPIC_MODEL", "REDSTRIKE_MODEL", "CLAUDE_MODEL"):
        v = os.environ.get(ev)
        if str(v or "").strip():
            return str(v).strip(), "dispatch-explicit"
    return EXECUTOR_CONVENTION_MODEL, "executor-convention-pin"


def record_leg_model(repo, eng_dir, model, *, role="executor", category=None, agent_id=None,
                     engine=None, session_id=None, prompt=None):
    """Stamp ONE dispatched leg/shard's model into runtime/model_ledger.json (Keystone A) AND emit a
    launcher-signed provenance dispatch receipt. Resolves the effective model + its PROVENANCE
    (``_resolve_leg_model``) — an explicit dispatch string when set, else the known executor convention pin
    on the default path. The ledger entry is dispatcher-attested; the receipt binds role/model/engine/
    session + prompt/invocation hashes + timestamp. Returns the written entry or None. Best-effort —
    never raises / never affects the leg."""
    try:
        eff, source = _resolve_leg_model(model)
        if not eff:
            return None
        ml = _load_model_ledger(repo)
        entry = None
        if ml is not None:
            entry = ml.record_safe(eng_dir, role, eff, category=category, agent_id=agent_id,
                                   source=source, attest=True)
        try:
            prov = _load_provenance(repo)
            if prov is not None:
                ph = hashlib.sha256(str(prompt).encode("utf-8")).hexdigest() if prompt else None
                inv = hashlib.sha256(
                    json.dumps({"engine": engine, "model": eff, "session_id": session_id,
                                "prompt_sha256": ph}, sort_keys=True, separators=(",", ":")).encode("utf-8")
                ).hexdigest()
                prov.emit_dispatch_safe(
                    eng_dir, role=role, model=eff, source=source, agent_id=agent_id,
                    category=category, engine=engine, session_id=session_id,
                    prompt_sha256=ph, invocation_sha256=inv,
                )
        except Exception:
            pass
        return entry
    except Exception:
        return None


def pending_ids(ledger: dict | None) -> frozenset:
    """Category ids still `pending` (routed but never run) — the remaining-work set the
    no-progress breaker compares across legs."""
    if not isinstance(ledger, dict):
        return frozenset()
    out = set()
    for c in ledger.get("categories") or []:
        if isinstance(c, dict) and str(c.get("status", "")).lower() == "pending":
            cid = c.get("id") or c.get("name")
            if cid:
                out.add(str(cid))
    return frozenset(out)


def redrivable_ids(ledger: dict | None) -> frozenset:
    """Category ids that are NOT yet genuinely run — status `pending` OR `blocked`. This is the set
    that must empty before the engagement is DONE. `blocked` is included on purpose: an autonomous
    engine can over-cautiously mark non-destructive vulnerability DETECTION as "approval-gated" and
    `blocked` (observed), and the coverage gate then PASSES (blocked counts as accounted) even with
    no report — so `gate.verify == 0` alone would falsely call a recon-only run "done". Treating
    `blocked` as re-drivable makes the loop resume and actually run those categories; a category that
    is legitimately blocked (e.g. needs test accounts) simply makes no progress and is caught by the
    no-progress breaker, which stops with an honest "coverage partial" outcome rather than a false
    "clean"."""
    if not isinstance(ledger, dict):
        return frozenset()
    out = set()
    for c in ledger.get("categories") or []:
        if isinstance(c, dict) and str(c.get("status", "")).lower() in ("pending", "blocked"):
            cid = c.get("id") or c.get("name")
            if cid:
                out.add(str(cid))
    return frozenset(out)


def outstanding_categories(ledger: dict | None) -> list[dict]:
    """Categories the continue-prompt should name: still `pending`, still `blocked` (re-drive its
    non-destructive detection — see `redrivable_ids`), OR `attempted` with zero findings and an
    escalation ladder that is not obviously exhausted (so an empty-but-signalled surface gets
    another, deeper pass)."""
    if not isinstance(ledger, dict):
        return []
    out: list[dict] = []
    for c in ledger.get("categories") or []:
        if not isinstance(c, dict):
            continue
        st = str(c.get("status", "")).lower()
        if st in ("pending", "blocked"):
            out.append(c)
        elif st == "attempted" and int(c.get("findings_count", 0) or 0) == 0:
            # attempted-but-empty: worth another pass only while the ladder isn't clearly spent.
            if len(c.get("escalations") or []) < 4:
                out.append(c)
    return out


def _findings_total(eng_dir: Path) -> int:
    """A monotone finding signal for progress detection: the ledger's summed findings_count,
    floored by a root findings.json length when present (the ledger may lag the writes)."""
    total = 0
    ledger = read_ledger(eng_dir)
    if isinstance(ledger, dict):
        for c in ledger.get("categories") or []:
            if isinstance(c, dict):
                total += int(c.get("findings_count", 0) or 0)
    fj = _read_json(Path(eng_dir) / "findings.json")
    if isinstance(fj, list):
        total = max(total, len(fj))
    return total


def pending_approvals_count(eng_dir: Path) -> int:
    """How many deferred actions await operator approval (runtime/approvals_pending.json is a
    list; tolerate the console's {"pending": [...]} shape too)."""
    data = _read_json(Path(eng_dir) / "runtime" / "approvals_pending.json")
    if isinstance(data, list):
        return len(data)
    if isinstance(data, dict):
        return len(data.get("pending") or [])
    return 0


# --- transport block-adaptation reads (fail-safe; DELIVER 1) -----------------
def _transport_stall_limit() -> int:
    return max(1, _env_int("REDSTRIKE_TRANSPORT_STALL_LIMIT", DEFAULT_TRANSPORT_STALL_LIMIT))


def read_transport_rollup(eng_dir: Path) -> dict:
    """The overall + per-host block rollup from the rate gate's recorded tally (runtime/rate_state.json),
    via the diagnostics rollup — the SAME computation the post-run diagnostics pass uses. Reused in-loop so
    block-adaptation reads exactly what diagnostics will later report. Empty/absent/unreadable ⇒ a healthy
    rollup (block_rate 0)."""
    rate_state = _read_json(Path(eng_dir) / "runtime" / "rate_state.json") or {}
    try:
        return diagnostics.transport_rollup(rate_state)
    except Exception:
        return {"hosts": [], "overall": {"block_rate": 0.0, "worst_host": None, "status": "healthy"}}


def transport_block_rate(eng_dir: Path) -> float:
    """The overall share of requests blocked/challenged so far this engagement (a FLOOR — the rate gate's
    status parse is best-effort, so a low rate is never proof of a healthy transport, only a high one is
    proof of an unhealthy one)."""
    overall = (read_transport_rollup(eng_dir) or {}).get("overall") or {}
    try:
        return float(overall.get("block_rate", 0.0) or 0.0)
    except (TypeError, ValueError):
        return 0.0


def _transport_detail(eng_dir: Path) -> tuple[float, str | None, str | None]:
    """(block_rate, worst_host, waf) for the human stop reason, read from the rollup's worst host."""
    roll = read_transport_rollup(eng_dir)
    overall = (roll or {}).get("overall") or {}
    try:
        rate = float(overall.get("block_rate", 0.0) or 0.0)
    except (TypeError, ValueError):
        rate = 0.0
    worst = overall.get("worst_host")
    waf = None
    for h in (roll or {}).get("hosts") or []:
        if isinstance(h, dict) and h.get("host") == worst:
            waf = h.get("waf") or None
            break
    return rate, worst, waf


def transport_backoff_seconds(stalls: int, *, base: float | None = None,
                              cap: float | None = None) -> float:
    """Pre-leg cool-off after ``stalls`` consecutive blocked legs: exponential (``base * 2**(stalls-1)``)
    capped at ``cap`` — the same backoff SHAPE the rate gate's per-host breaker uses, lifted to the leg
    boundary so the WHOLE next leg pauses to let a throttling egress IP / WAF window cool before we spend
    more. Pure (no clock) so it is unit-tested directly. 0 when not blocked."""
    if stalls <= 0:
        return 0.0
    base = _env_float("REDSTRIKE_TRANSPORT_BACKOFF_SECONDS", TRANSPORT_BACKOFF_BASE) if base is None else base
    cap = _env_float("REDSTRIKE_TRANSPORT_BACKOFF_CAP", TRANSPORT_BACKOFF_CAP) if cap is None else cap
    return min(max(0.0, base) * (2 ** (stalls - 1)), max(0.0, cap))


def reduced_shards(models: list, transport_stalls: int) -> list:
    """Shrink a wave's concurrent SHARD set when the transport is blocked: halve the shard count per
    consecutive blocked leg (floored at 1), so N parallel `claude -p` legs don't pile onto a WAF that is
    already throttling the shared egress IP (the exact estate-wide-ban risk). ADAPT-TIMING ONLY — this
    changes CONCURRENCY, never coverage: every category is still driven, just with fewer parallel workers,
    and the per-shard budget slice simply grows. ``transport_stalls==0`` returns the full set unchanged, so
    the healthy path is byte-for-byte the legacy fan-out. Pure."""
    ms = list(models)
    if transport_stalls <= 0 or len(ms) <= 1:
        return ms
    keep = max(1, len(ms) >> transport_stalls)
    return ms[:keep]


def _apply_pre_leg_backoff(eng_dir: Path, transport_stalls: int, sleep, emit) -> float:
    """If the prior leg(s) hit a high block rate, pause before the next leg (pre-leg exponential backoff).
    Returns the delay applied (0 when not blocked). Best-effort — a sleep error never fails the leg."""
    delay = transport_backoff_seconds(transport_stalls)
    if delay <= 0:
        return 0.0
    rate, worst, _waf = _transport_detail(eng_dir)
    emit(ui.warn(f"transport BLOCKED (~{round(rate * 100)}% of requests to {worst or 'the target'} "
                 f"blocked/challenged) — pre-leg backoff {delay:.0f}s before resuming "
                 f"(consecutive blocked leg {transport_stalls}); reducing pressure on the egress IP"))
    try:
        sleep(delay)
    except Exception:
        pass
    return delay


# --- chain-pressure (the SubagentStop chain_pressure hook writes runtime/chain-pending.json) ----------
# A quality net, not a coverage gate: accepted findings in FEEDER classes (open-redirect/cors/info-
# disclosure/csrf/…) that carry no chain reference are LOW alone and only earn their rating once chained.
# The hook flags them; the loop keeps the engagement OUT of report-ready (blocks DONE) and tells the next
# leg to run attack-chain-discovery on exactly those feeders. BOUNDED: the hook drops a feeder once chaining
# has been ATTEMPTED (it became a chain step, or was recorded in probes.json), so one chainer pass drains it;
# if the engine never runs the chainer, the loop makes no progress and the no-progress breaker (+ the hard
# ceilings) stops it. Fail-safe reads: an unreadable/absent file is simply empty.

def read_chain_pending(eng_dir: Path) -> dict | None:
    return _read_json(Path(eng_dir) / "runtime" / "chain-pending.json")


def chain_pending_feeders(eng_dir: Path) -> list[dict]:
    """The flagged feeder entries from runtime/chain-pending.json (each {id, class, title, asset, anchors}),
    or [] when the file is absent/empty/unreadable."""
    doc = read_chain_pending(eng_dir)
    if not isinstance(doc, dict):
        return []
    out = [p for p in (doc.get("pending") or []) if isinstance(p, dict)]
    return out


def chain_pending_ids(eng_dir: Path) -> frozenset:
    """Finding ids of the still-pending feeders — the set that must empty before report-ready."""
    out = set()
    for p in chain_pending_feeders(eng_dir):
        fid = p.get("id") or p.get("class")
        if fid:
            out.add(str(fid))
    return frozenset(out)


# --- progress snapshot (pure) ------------------------------------------------
@dataclass(frozen=True)
class Snapshot:
    pending: frozenset = frozenset()
    findings: int = 0
    tool_calls: int = 0   # tool calls made DURING this leg — RECORDED for diagnostics, but NO LONGER a
                          # progress signal on its own (see made_progress: progress is LEDGER advancement).
    block_rate: float = 0.0   # overall transport block rate so far (0 when the transport is healthy/unknown)
    # --- on-disk LEDGER advancement signals (the real progress axis) ---
    surface_tested: int = 0       # surface_ledger.json elements marked `tested`
    covered: int = 0              # coverage categories in a TERMINAL (non-redrivable) state — a category that
                                  # moved off pending/blocked (incl. blocked->attempted, which `pending` misses)
    escalation_depth: int = 0     # total escalation-ladder steps on PRODUCING classes (findings_count>0) — a
                                  # deep single-class leg that deepens a producing ladder IS progress
    approvals: int = 0            # deferred actions queued for operator approval — recorded for the
                                  # BLOCKED_ON_APPROVAL park decision + diagnostics, NOT a progress signal
                                  # (see made_progress: a deferral is pending work, not advancement)


def _surface_tested_count(eng_dir: Path) -> int:
    led = _read_json(Path(eng_dir) / "surface_ledger.json")
    if not isinstance(led, dict):
        return 0
    return sum(1 for s in (led.get("surfaces") or [])
               if isinstance(s, dict) and str(s.get("status", "")).lower() == "tested")


def _coverage_advancement(ledger: dict | None) -> tuple[int, int]:
    """(covered, escalation_depth) from the coverage ledger: how many categories are in a TERMINAL
    (non-redrivable) state, and the total escalation-ladder depth on PRODUCING classes. Pure."""
    if not isinstance(ledger, dict):
        return 0, 0
    covered = esc = 0
    for c in ledger.get("categories") or []:
        if not isinstance(c, dict):
            continue
        st = str(c.get("status", "")).lower()
        if st not in ("pending", "blocked"):      # terminal/accounted — moved off the redrivable set
            covered += 1
        try:
            n = int(c.get("findings_count", 0) or 0)
        except (TypeError, ValueError):
            n = 0
        if n > 0 and isinstance(c.get("escalations"), list):
            esc += len(c["escalations"])
    return covered, esc


def _ledger_snapshot(eng_dir: Path) -> dict:
    """The on-disk LEDGER-advancement fields of a Snapshot (shared by the single-session `drive` and the
    concurrent `drive_pool` so both measure progress identically). Pure fail-safe reads."""
    ledger = read_ledger(eng_dir)
    covered, esc = _coverage_advancement(ledger)
    return {
        "pending": pending_ids(ledger),
        "findings": _findings_total(eng_dir),
        "surface_tested": _surface_tested_count(eng_dir),
        "covered": covered,
        "escalation_depth": esc,
        "approvals": pending_approvals_count(eng_dir),
    }


def snapshot(eng_dir: Path, res) -> Snapshot:
    s = getattr(res, "summary", None)
    try:
        tool_calls = int(getattr(s, "tool_calls", 0) or 0)
    except (TypeError, ValueError):
        tool_calls = 0
    led = _ledger_snapshot(eng_dir)
    return Snapshot(tool_calls=tool_calls, block_rate=transport_block_rate(eng_dir), **led)


def made_progress(prev: Snapshot | None, cur: Snapshot,
                  *, tool_threshold: int = NO_PROGRESS_TOOLCALLS) -> bool:
    """Did THIS leg advance the engagement? Progress is ADVANCEMENT IN THE ON-DISK LEDGERS, NOT raw tool
    calls — a busy-but-unproductive leg (tool calls made, zero finding/surface/coverage delta) is a STALL,
    not progress, so it can no longer burn the run to a hard ceiling. A leg progressed when it:
      * landed a new accepted finding (``findings`` up), OR
      * tested a new surface element (``surface_tested`` up), OR
      * moved a category to a terminal/covered state (``covered`` up) or changed the pending set, OR
      * deepened the escalation ladder on a PRODUCING class (``escalation_depth`` up).
    A NEWLY-DEFERRED APPROVAL IS NOT PROGRESS — it is PENDING work the run can't action unattended, and
    the signal to PARK for the operator (``_decide_stop`` → BLOCKED_ON_APPROVAL), not to keep resuming.
    Counting it as progress let an over-cautious engine that defers a (slightly different) command every
    leg masquerade as advancing forever, defeating the no-progress + approval breakers and burning the
    whole budget deferring actions it never ran. On the first leg (no baseline) only a CONCRETE OUTPUT the
    leg itself produced counts — a finding — NOT the cumulative-state counts (covered / surface_tested),
    which may be pre-existing from a resumed ledger and can't be attributed to this leg without a baseline;
    ``tool_calls`` never counts. ``tool_threshold`` is retained for signature back-compat but is unused."""
    if prev is None:
        return bool(cur.findings > 0)
    return bool(
        cur.findings > prev.findings
        or cur.surface_tested > prev.surface_tested
        or cur.covered > prev.covered
        or cur.escalation_depth > prev.escalation_depth
        or cur.pending != prev.pending
    )


# --- hunt-plan consumption (deterministic ordering) --------------------------
# The strategist emits <engagement>/hunt_plan.json (schema skills/_contract/hunt_plan.schema.json): a
# RANKED queue over the routed classes plus a per-class depth_budget. It is a ranking artifact, never a
# ledger — coverage.py stays the SOLE ledger owner. The continue-prompt CONSUMES it to order the resume
# work by `rank` and to tell each class how much depth (standard/deep + a diversity pass) it is worth, so
# the resume legs drive the same ranked, model-diverse wave order the orchestrator SKILL (§2b/§2.5) runs —
# instead of walking the ledger in arbitrary order. Absent/malformed plan ⇒ fall back to ledger order
# (ordering is an efficiency aid, never a gate: its absence can never block or shrink the hunt).

def read_hunt_plan(eng_dir: Path) -> dict | None:
    return _read_json(Path(eng_dir) / "hunt_plan.json")


def _plan_rank_map(plan: dict | None) -> dict:
    """{class_id -> (rank:int|None, depth_tier:str|None, diversity_pass:bool)} from hunt_plan.json's
    queue. Tolerant of a missing/malformed plan or entry (skips it)."""
    out: dict = {}
    if not isinstance(plan, dict):
        return out
    for e in plan.get("queue") or []:
        if not isinstance(e, dict):
            continue
        cid = e.get("class")
        if not cid:
            continue
        try:
            rank = int(e["rank"]) if e.get("rank") is not None else None
        except (TypeError, ValueError):
            rank = None
        db = e.get("depth_budget") if isinstance(e.get("depth_budget"), dict) else {}
        tier = db.get("tier")
        div = bool(db.get("diversity_pass"))
        out[str(cid)] = (rank, tier, div)
    return out


def _lookup_plan(cid: str, rank_map: dict):
    """Resolve a coverage category id to its plan (rank, depth_tier, diversity_pass). Exact match first;
    then a hyphen-family fallback (plan 'xss' covers 'xss-reflected'; 'ssrf' covers 'ssrf-cloud'), picking
    the lowest-ranked family match deterministically. (None, None, False) when the plan doesn't rank it."""
    if cid in rank_map:
        return rank_map[cid]
    best = None
    for cls, val in rank_map.items():
        if cid.startswith(cls + "-") or cls.startswith(cid + "-"):
            if best is None or (val[0] is not None and (best[0] is None or val[0] < best[0])):
                best = val
    return best if best is not None else (None, None, False)


def order_outstanding(outstanding: list, plan: dict | None) -> list:
    """Order the outstanding coverage categories into the hunt sequence the WAVE loop consumes: ascending
    hunt_plan `rank` (rank 1 first — the batching the orchestrator fans out wave by wave), with classes the
    plan does not rank kept in their original ledger order AFTER the ranked ones (stable). Each returned
    dict is the original category annotated with `_rank`, `_depth` (depth_budget.tier) and `_diversity`
    (depth_budget.diversity_pass) so the prompt can state each class's rank + depth budget."""
    rank_map = _plan_rank_map(plan)
    inf = float("inf")
    annotated = []
    for i, c in enumerate(outstanding):
        if not isinstance(c, dict):
            continue
        cid = str(c.get("id") or c.get("name") or "")
        rank, tier, div = _lookup_plan(cid, rank_map)
        item = dict(c)
        item["_rank"], item["_depth"], item["_diversity"] = rank, tier, div
        annotated.append((rank if rank is not None else inf, i, item))
    annotated.sort(key=lambda t: (t[0], t[1]))
    return [item for _, _, item in annotated]


def _depth_annotation(c: dict) -> str:
    """ ` [rank 3 · depth deep · diversity pass]` for a plan-ranked class, or '' when the plan is absent."""
    parts = []
    if c.get("_rank") is not None:
        parts.append(f"rank {c['_rank']}")
    if c.get("_depth"):
        parts.append(f"depth {c['_depth']}")
    if c.get("_diversity"):
        parts.append("diversity pass")
    return f" [{' · '.join(parts)}]" if parts else ""


# --- estate-plan consumption (ESTATE-ORDERING overlay, one altitude ABOVE hunt_plan) -----------------
# The estate-planner emits <engagement>/estate_plan.json (schema skills/_contract/estate_plan.schema.json):
# the cross-host attack graph + ranked objective-reachable paths + a `next_actions[]` queue of host×class
# moves that most advance the operator objectives across the WHOLE estate. It sits one altitude above the
# strategist — the strategist's hunt_plan.json orders ONE target's class loop; the estate plan orders work
# ACROSS hosts/AD/services and ties it to objectives. Until now NOTHING consumed next_actions[] — it was
# advisory JSON a human hand-acted on. This overlay CONSUMES it exactly like `order_outstanding` consumes
# hunt_plan: it lifts the estate-named host×class to the FRONT of the already-ordered outstanding wave and
# injects `_estate_focus_clause` into the continue-prompt. STRICTLY ORDER + OBJECTIVE + depth-floor-or-ABOVE:
# it NEVER drops/skips a class the plan omits (they keep normal priority + full coverage), NEVER lowers the
# recall floor (a depth_hint only ADDS effort above the escalation ladder), and NEVER authorizes an exploit
# (the per-class executor + its `*-verify` reviewer + the approval gate own that). Absent/empty plan ⇒ exact
# current behavior (no-op). coverage.py stays the SOLE ledger owner — the plan writes no ledger.

def read_estate_plan(eng_dir: Path) -> dict | None:
    return _read_json(Path(eng_dir) / "estate_plan.json")


def _estate_next_actions(plan: dict | None) -> list:
    """The estate_plan next_actions[] sorted by ascending `rank` (1 = hunt next), tolerant of a missing/
    malformed plan or entry (skipped). Each item is normalized to {rank, class, host, objective,
    advances_edge, depth_hint}; an entry with no `class` is dropped. Pure."""
    out: list = []
    if not isinstance(plan, dict):
        return out
    for e in plan.get("next_actions") or []:
        if not isinstance(e, dict):
            continue
        cid = e.get("class")
        if not cid:
            continue
        try:
            rank = int(e["rank"]) if e.get("rank") is not None else None
        except (TypeError, ValueError):
            rank = None
        out.append({"rank": rank, "class": str(cid), "host": e.get("host"),
                    "objective": e.get("objective"), "advances_edge": e.get("advances_edge"),
                    "depth_hint": e.get("depth_hint")})
    out.sort(key=lambda a: (a["rank"] if a["rank"] is not None else float("inf")))
    return out


def _estate_class_order(plan: dict | None) -> dict:
    """{class_id -> best (lowest) estate front-ordering key} over next_actions[]. A class named for several
    hosts keeps its best rank; an entry with no numeric rank is ordered after the ranked ones (stable by
    queue position). Pure."""
    order: dict = {}
    for i, a in enumerate(_estate_next_actions(plan)):
        cid = a["class"]
        key = a["rank"] if a["rank"] is not None else (10_000 + i)
        if cid not in order or key < order[cid]:
            order[cid] = key
    return order


def _lookup_estate_rank(cid: str, order: dict):
    """The estate front-ordering key for coverage category ``cid``: exact match first, then the SAME
    hyphen-family fallback `order_outstanding` uses (estate 'xss' covers 'xss-reflected'; 'ssrf' covers
    'ssrf-cloud'), choosing the lowest matching key. None when the estate plan does not name it. Pure."""
    if cid in order:
        return order[cid]
    best = None
    for cls, key in order.items():
        if cid.startswith(cls + "-") or cls.startswith(cid + "-"):
            if best is None or key < best:
                best = key
    return best


def order_outstanding_by_estate(outstanding: list, estate_plan: dict | None) -> list:
    """Lift the host×class the estate_plan's next_actions[] name to the FRONT of the already-ordered
    outstanding wave (ascending estate rank — rank 1 hunted next), keeping EVERY class the plan does not name
    in its prior order AFTER the estate-named ones (stable). A pure ORDER overlay one altitude ABOVE the
    hunt_plan ranking (which `order_outstanding` already applied): it NEVER drops a class, NEVER changes a
    status, and NEVER lowers a floor — a class the estate plan omits simply keeps normal priority and its full
    coverage obligation. Absent/empty estate_plan ⇒ the input list is returned unchanged. Each lifted item is
    annotated `_estate_rank`; items keep their existing `_rank`/`_depth`/`_diversity` from the hunt_plan
    ordering (nothing is removed)."""
    order = _estate_class_order(estate_plan)
    if not order:
        return list(outstanding)
    front, rest = [], []
    for i, c in enumerate(outstanding):
        if not isinstance(c, dict):
            rest.append((i, c))
            continue
        cid = str(c.get("id") or c.get("name") or "")
        er = _lookup_estate_rank(cid, order)
        item = dict(c)
        if er is not None:
            item["_estate_rank"] = er
            front.append((er, i, item))
        else:
            rest.append((i, item))
    front.sort(key=lambda t: (t[0], t[1]))               # estate rank, then original position (stable)
    return [it for _, _, it in front] + [it for _, it in rest]   # `rest` already in original (hunt_plan) order


def _estate_focus_clause(eng_dir: Path, *, max_list: int = 12) -> str:
    """Render the estate_plan's cross-host next_actions[] into an ESTATE-ORDERING + OBJECTIVE resume directive
    — a sibling of `host_focus_clause` / `_strategist_clause`. It names the host×class moves to hunt next (in
    ascending estate rank) and the objective each advances, so the wave pursues the top objective-reachable
    paths across the estate. ORDER + OBJECTIVE + depth-floor-or-ABOVE ONLY (restated in the directive so the
    engine can't read it as license): it NEVER skips a class the plan omits (they keep normal priority + full
    coverage), NEVER lowers the recall floor (a depth_hint only ADDS effort above the escalation ladder), and
    NEVER authorizes an exploit (the executor + its '*-verify' reviewer + the approval gate own that). '' when
    there is no estate_plan, so the healthy path is byte-for-byte unchanged."""
    actions = _estate_next_actions(read_estate_plan(eng_dir))
    if not actions:
        return ""
    bullets = []
    for a in actions[:max_list]:
        rank = a["rank"] if a["rank"] is not None else "?"
        host = f" on {a['host']}" if a.get("host") else ""
        obj = f" → advances objective '{a['objective']}'" if a.get("objective") else ""
        edge = f" (confirms candidate edge {a['advances_edge']})" if a.get("advances_edge") else ""
        hint = a.get("depth_hint")
        depth = f" [depth ≥ {hint}]" if hint else ""
        bullets.append(f"  - rank {rank}: {a['class']}{host}{obj}{edge}{depth}")
    more = len(actions) - min(len(actions), max_list)
    if more > 0:
        bullets.append(f"  - …and {more} more in estate_plan.json next_actions[]")
    return (
        " ESTATE PLAN (cross-host objective ORDER — one altitude above the per-target hunt_plan): an "
        "estate_plan.json ranks the host×class moves that most advance the operator objectives across the "
        "estate (typically confirming a `candidate` edge on a top-ranked path). Hunt these moves FIRST, in "
        "ascending rank (rank 1 next). This is ORDER + OBJECTIVE + depth-floor-or-ABOVE ONLY: every class the "
        "plan does NOT name stays routed at normal priority and still owes its FULL coverage (never a skip); a "
        "depth_hint only ADDS effort above the escalation-ladder floor (never below it); and it NEVER "
        "authorizes an exploit — the executor, its '*-verify' reviewer, and the approval gate remain the sole "
        "path for any gated action:\n"
        + "\n".join(bullets)
    )


# --- continue-prompt (pure) --------------------------------------------------
def _chain_pending_clause(eng_dir: Path, *, max_list: int = 12) -> str:
    """A resume-prompt directive naming the ACCEPTED feeder findings that still lack a chain (from
    runtime/chain-pending.json), so the next leg dispatches attack-chain-discovery on them BEFORE
    report-ready. Empty string when nothing is pending."""
    feeders = chain_pending_feeders(eng_dir)
    if not feeders:
        return ""
    bullets = []
    for f in feeders[:max_list]:
        fid = f.get("id") or "?"
        cls = f.get("class") or "?"
        anchors = f.get("anchors") or []
        anchor = f"; first anchor: {anchors[0]}" if anchors else ""
        bullets.append(f"  - {fid} ({cls}){anchor}")
    more = len(feeders) - min(len(feeders), max_list)
    if more > 0:
        bullets.append(f"  - …and {more} more in runtime/chain-pending.json")
    return (
        " CHAIN-PRESSURE: these ACCEPTED findings are in FEEDER classes and still lack a chain reference — "
        "they are LOW/informational alone and must be chained before the engagement is report-ready. Run "
        "`attack-chain-discovery` on EXACTLY these feeders (consult skills/attack-chain-discovery/refs/"
        "chain_anchors.md for each anchor; gate + run the ONE Tier-2 probe per missing leg under its "
        "*-verify reviewer); promote a chain only on an accepted leg, else record the dropped hypothesis in "
        "probes.json. Do not reach report-ready while runtime/chain-pending.json is non-empty:\n"
        + "\n".join(bullets)
    )


def _strategist_clause(eng_dir: Path) -> str:
    """A resume-prompt directive when the loop DETECTED a skipped/stale strategist re-rank (DELIVER 2): tell
    the next leg to (re-)invoke the strategist so the remaining queue is re-ranked for THIS leg's findings,
    instead of the loop silently assuming the prose was followed. ORDER only — explicitly never a skip/floor
    change. Empty string when the plan is current."""
    st = strategist_rerank_status(eng_dir)
    if st.get("present") and not st.get("stale"):
        return ""
    if not st.get("present"):
        return (" STRATEGIST: no hunt_plan.json yet — invoke the `strategist` skill to emit a ranked "
                "hunt_plan.json before the next wave (ORDER + depth-budget only; it can NEVER skip a class or "
                "lower the recall floor).")
    return (" STRATEGIST RE-RANK OWED: new findings landed since hunt_plan.json was last ranked "
            f"(iteration {st.get('iteration')}) — RE-INVOKE the `strategist` skill to re-rank the REMAINING "
            "queue (weighting chaining potential from the accepted findings) BEFORE the next wave. ORDER "
            "only — it never changes WHICH classes run or lowers any floor.")


# --- target-hypothesis loop (belief-updated thesis ORDER — ORDER + CONTEXT only) ---------------------
def read_target_hypotheses(eng_dir: Path) -> dict | None:
    """The strategist's target_hypotheses.json thesis ledger (engagement root, else runtime/). None when
    absent/malformed (every legacy engagement) — the hypothesis loop then does NOTHING (recall-safe)."""
    for rel in ("target_hypotheses.json", "runtime/target_hypotheses.json"):
        doc = _read_json(Path(eng_dir) / rel)
        if doc is not None:
            return doc
    return None


def _exhaustion_gap_classes(eng_dir: Path) -> set:
    """The coverage categories the cross-model exhaustion-adversary flagged as gaps
    (runtime/exhaustion_review.json gaps[].category). Used READ-ONLY to surface the matching open theses
    FIRST (belief feedback: a gap-flagged thesis is 'needs-work', re-confirm it next). Pure/tolerant —
    an absent/malformed review ⇒ empty set."""
    doc = _read_json(Path(eng_dir) / "runtime" / "exhaustion_review.json")
    out: set = set()
    if isinstance(doc, dict):
        for g in doc.get("gaps") or []:
            if isinstance(g, dict) and isinstance(g.get("category"), str) and g["category"].strip():
                out.add(g["category"].strip())
    return out


# Value bands worth testing soonest (crown-jewel first). Absent/unknown tier sorts last within a band.
_THESIS_TIER_RANK = {"crown-jewel": 0, "sensitive": 1, "standard": 2, "low": 3}


def open_theses(hyps_doc: dict | None, *, gap_classes=frozenset(), max_list: int = 12) -> list:
    """The top theses to TEST/CONFIRM next, from target_hypotheses.json — PURE ordering over the ledger.

    Surfaces only `open` theses (test them) and `supported` theses not yet driven to a finding (confirm /
    promote / chain). A `refuted` thesis is NEVER surfaced here — it only re-ranks its class DOWN in the
    strategist plan, it is not work to do. Ordering (belief-feedback aware):
      1. open theses whose anchor.class is an exhaustion/recall GAP (`gap_flagged`) — re-confirm first;
      2. remaining open theses by (value_tier band, descending prior);
      3. supported-but-unpromoted theses (drive them to a reviewer-accepted finding / chain).
    Each item is normalized to {id, claim, class, host, path, prior, belief, status, value_tier, test,
    gap_flagged}. Deterministic + tolerant (a malformed record is skipped). This REORDERS which thesis to
    probe next — it never adds/skips a class and never lowers a floor."""
    out: list = []
    for h in reasoning_trace.hypotheses_list(hyps_doc):
        status = str(h.get("status") or "").strip().lower()
        if status not in ("open", "supported"):
            continue
        if status == "supported" and h.get("resulted_in"):
            continue                                       # already promoted → not pending work
        anchor = h.get("anchor") if isinstance(h.get("anchor"), dict) else {}
        cls = str(anchor.get("class") or h.get("class") or "").strip()
        try:
            prior = float(h.get("prior")) if h.get("prior") is not None else 0.0
        except (TypeError, ValueError):
            prior = 0.0
        out.append({
            "id": h.get("id") or "?", "claim": str(h.get("claim") or "").strip(),
            "class": cls, "host": anchor.get("host"), "path": anchor.get("path"),
            "prior": prior, "belief": h.get("belief"), "status": status,
            "value_tier": h.get("value_tier"), "test": str(h.get("test") or "").strip(),
            "gap_flagged": bool(cls and cls in gap_classes and status == "open"),
        })
    out.sort(key=lambda t: (
        0 if t["gap_flagged"] else 1,
        0 if t["status"] == "open" else 1,
        _THESIS_TIER_RANK.get(str(t.get("value_tier") or "").strip(), 4),
        -t["prior"],
        str(t["id"]),
    ))
    return out[:max_list]


def _hypothesis_clause(eng_dir: Path, *, max_list: int = 12) -> str:
    """Render the strategist's open/high-prior target theses into a THESIS-ORDERING + CONTEXT resume
    directive — a sibling of `_estate_focus_clause` / `_strategist_clause`. It names the crown-jewel /
    attack theses to TEST or CONFIRM next (gap-flagged theses first, then by value band × prior) and the
    benign test each needs, so the wave probes the highest-belief, highest-value hypotheses first and
    feeds each outcome back to the strategist re-rank (which belief-updates the ledger). ORDER + CONTEXT
    ONLY (restated in the directive so the engine can't read it as license): a thesis is a LEAD, never a
    finding and never a control plane — confirming one still runs the owning class's executor + its
    '*-verify' reviewer + the approval gate; a refuted/low-belief thesis only re-ranks its class DOWN and
    NEVER skips it or lowers its recall floor (every class stays routed + owed the FULL escalation
    ladder). '' when there is no target_hypotheses.json (every legacy engagement), so the healthy path is
    byte-for-byte unchanged."""
    theses = open_theses(read_target_hypotheses(eng_dir),
                         gap_classes=_exhaustion_gap_classes(eng_dir), max_list=max_list)
    if not theses:
        return ""
    bullets = []
    for t in theses:
        where = f" [{t['class']}]" if t.get("class") else ""
        if t.get("host"):
            where += f" on {t['host']}"
        if t.get("path"):
            where += f" {t['path']}"
        flag = " (GAP-flagged — re-confirm)" if t.get("gap_flagged") else (
            " (supported — drive to a finding/chain)" if t["status"] == "supported" else "")
        tier = f" · value={t['value_tier']}" if t.get("value_tier") else ""
        prior = f" · prior={t['prior']:.2f}" if isinstance(t.get("prior"), (int, float)) else ""
        test = f" — test: {t['test']}" if t.get("test") else ""
        bullets.append(f"  - {t['id']}{where}{flag}{tier}{prior}: {t['claim']}{test}")
    return (
        " TARGET THESES (belief-ranked hunt ORDER — the strategist's target_hypotheses.json): the crown-"
        "jewel / attack theses with the highest belief × value to TEST or CONFIRM next (GAP-flagged theses "
        "first — those an exhaustion/recall gap re-opened). Probe these FIRST, run each one's benign test, "
        "and feed every outcome back to the `strategist` re-rank so it belief-updates the ledger (a "
        "supported thesis raises its class, a refuted one lowers it). This is ORDER + CONTEXT ONLY: a "
        "thesis is a LEAD, never a finding and never a control plane — confirming one still goes through "
        "the owning class's executor + its '*-verify' reviewer + the approval gate (the sole paths to a "
        "finding / a gated action), and a refuted or low-belief thesis only re-ranks its class DOWN, it "
        "NEVER skips a class or lowers the recall floor (every class stays routed and owed its FULL "
        "escalation ladder):\n"
        + "\n".join(bullets)
    )


# --- operator steering inbox (mid-run steering seam) -------------------------
# A bounded operator channel that reshapes the NEXT leg without a stop/relaunch. `redstrike steer` appends a
# timestamped {ts, kind, text, consumed:false} record to runtime/steering_inbox.jsonl. At the LEG BOUNDARY
# (run_plan_steps — between legs, never mid-turn, which would race the live --resume session) the loop
# CONSUMES the unconsumed records: it marks them consumed in the inbox (durable history — nothing deleted)
# and stages the just-consumed batch into runtime/steering_active.json; the PURE `_steering_clause` renders
# that staged batch into the continue-prompt as an explicit ORDER + CONTEXT directive (a sibling of
# `_strategist_clause` / `_chain_pending_clause`). SACRED — the same safety proof as the strategist reorder:
# steering flows ONLY through the strategist re-rank + the continue-prompt; a `focus`/`deprioritize` is hunt
# ORDER, a `note`/`scope-fact` is CONTEXT, an `enablement` is a declared capability — NONE of them can skip a
# class, lower the recall floor, or pre-approve a gated exploit (approvals stay the SOLE approval path). The
# clause TEXT restates that so the engine can't read a steer as license. Staging an EMPTY batch each leg with
# no new steer is what guarantees a previously-consumed directive is NOT re-emitted on later legs.
STEERING_INBOX_REL = "runtime/steering_inbox.jsonl"
STEERING_ACTIVE_REL = "runtime/steering_active.json"
STEERING_KINDS = ("focus", "deprioritize", "note", "enablement", "scope-fact")

# The operator↔engine CHAT transcript (append-only JSONL, one object per line). A conversational
# wrapper over steering: the console persists the operator's message here and the resume loop appends
# an ack per consumed steer at the LEG BOUNDARY (never mid-turn). The frontend merges run-stream events
# + pending approvals into the view client-side, so ONLY operator messages + these acks live here.
CHAT_LOG_REL = "runtime/chat.jsonl"

_STEERING_KIND_ROLE = {
    "focus": "ORDER — hunt this sooner/deeper",
    "deprioritize": "ORDER — sample / rank lower (NEVER a skip)",
    "note": "CONTEXT",
    "scope-fact": "CONTEXT",
    "enablement": "DECLARED CAPABILITY",
}


def append_steering(eng_dir: Path, kind: str, text: str, *, ts: str | None = None) -> dict:
    """Append one operator steering record ``{ts, kind, text, consumed:false}`` to the append-only inbox
    (runtime/steering_inbox.jsonl) and return it. The CLI `steer` handler calls this; kept here so the record
    shape is shared + unit-tested. ``kind`` is normalized to a known STEERING_KIND (an unknown one ⇒ 'note')."""
    k = str(kind or "note").strip().lower()
    if k not in STEERING_KINDS:
        k = "note"
    rec = {
        "ts": ts or _dt.datetime.now(_dt.timezone.utc).isoformat(),
        "kind": k,
        "text": str(text or "").strip(),
        "consumed": False,
    }
    inbox = Path(eng_dir) / STEERING_INBOX_REL
    inbox.parent.mkdir(parents=True, exist_ok=True)
    with open(inbox, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec) + "\n")
    return rec


def read_steering_inbox(eng_dir: Path) -> list[dict]:
    """Every steering record in the inbox (append-only JSONL), fail-safe: a missing file or a malformed line
    is skipped, never raised."""
    path = Path(eng_dir) / STEERING_INBOX_REL
    out: list[dict] = []
    try:
        raw = path.read_text(encoding="utf-8")
    except Exception:
        return out
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except Exception:
            continue
        if isinstance(rec, dict):
            out.append(rec)
    return out


def append_chat(eng_dir: Path, row: dict) -> None:
    """Append one row to the operator↔engine transcript (runtime/chat.jsonl, append-only JSONL — one JSON
    object per line). Best-effort: creates the file/parent if missing and NEVER raises into the resume loop
    (a transcript-write hiccup must not fail a leg). The row shape is the caller's responsibility — this only
    serializes + appends it."""
    try:
        path = Path(eng_dir) / CHAT_LOG_REL
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(row) + "\n")
    except Exception:
        pass


def consume_steering(eng_dir: Path) -> list[dict]:
    """At the leg boundary: mark every UNCONSUMED inbox record consumed and stage the just-consumed batch into
    runtime/steering_active.json (the directives in effect for the NEXT leg's prompt), returning that batch.

    The inbox is rewritten with ``consumed:true`` + ``consumed_at`` on the folded records (durable append-only
    history — nothing is deleted). steering_active.json is OVERWRITTEN with the batch each leg (an EMPTY list
    when there was nothing new), so a previously-consumed steer is NOT re-emitted on later legs — and it is
    written only when there is something fresh OR a stale active file to clear, so a healthy no-steer run
    leaves no artifact. Best-effort end to end: any failure degrades to ``[]`` (no steering this leg) and never
    raises / never fails the leg."""
    try:
        records = read_steering_inbox(eng_dir)
    except Exception:
        records = []
    fresh = [r for r in records if isinstance(r, dict) and not r.get("consumed")]
    stamp = _dt.datetime.now(_dt.timezone.utc).isoformat()
    active: list[dict] = []
    if fresh:
        for r in fresh:
            r["consumed"] = True
            r["consumed_at"] = stamp
            active.append({"ts": r.get("ts"), "kind": r.get("kind"), "text": r.get("text")})
        try:   # rewrite the inbox with the folded records marked consumed (history preserved)
            inbox = Path(eng_dir) / STEERING_INBOX_REL
            inbox.parent.mkdir(parents=True, exist_ok=True)
            with open(inbox, "w", encoding="utf-8") as fh:
                for r in records:
                    fh.write(json.dumps(r) + "\n")
        except Exception:
            pass
    act = Path(eng_dir) / STEERING_ACTIVE_REL
    if fresh or act.is_file():   # stage the batch, or CLEAR a stale one so it is not re-emitted
        try:
            act.parent.mkdir(parents=True, exist_ok=True)
            act.write_text(json.dumps({"staged_at": stamp, "records": active}, indent=2) + "\n",
                           encoding="utf-8")
        except Exception:
            pass
    # CHAT TRANSCRIPT ack: one `steer-consumed` row per just-consumed steer, so the console's chat view
    # shows the engine acknowledging it folded the operator's message into the NEXT leg. This runs ONLY
    # here (at the leg boundary, where consume_steering runs) — NEVER mid-turn. `active` is empty when no
    # steer was fresh, so a healthy no-steer run appends nothing. ts is ISO8601 Z (the chat.jsonl contract
    # format); leg is omitted (the invocation number is not in scope here). append_chat never raises.
    cz = stamp.replace("+00:00", "Z")
    for a in active:
        append_chat(eng_dir, {
            "ts": cz,
            "role": "system",
            "kind": "steer-consumed",
            "text": f"Folded into the next leg: {str(a.get('text') or '')}",
            "meta": {"steer_kind": str(a.get("kind") or "note")},
        })
    return active


def _steering_active_records(eng_dir: Path) -> list[dict]:
    """The steering batch staged for THIS leg (runtime/steering_active.json), pure fail-safe read."""
    doc = _read_json(Path(eng_dir) / STEERING_ACTIVE_REL)
    if isinstance(doc, dict):
        recs = doc.get("records")
        if isinstance(recs, list):
            return [r for r in recs if isinstance(r, dict)]
    return []


def _steering_clause(eng_dir: Path, *, max_list: int = 12) -> str:
    """Render the operator steering staged for this leg (runtime/steering_active.json) into an explicit
    ORDER + CONTEXT resume directive — a sibling of `_strategist_clause` / `_chain_pending_clause`. PURE: it
    only READS (the consume/mark happens at the leg boundary in run_plan_steps). '' when there is no active
    steering, so the healthy path is byte-for-byte unchanged. The directive RESTATES the invariant (never a
    class skip, never a lowered recall floor, never an exploit pre-approval) so the engine can't read a steer
    as license — it flows ONLY through the strategist re-rank + this prompt; approvals stay the sole gate."""
    records = _steering_active_records(eng_dir)
    if not records:
        return ""
    bullets = []
    for r in records[:max_list]:
        kind = str(r.get("kind") or "note").strip().lower()
        role = _STEERING_KIND_ROLE.get(kind, "CONTEXT")
        text = str(r.get("text") or "").strip()
        bullets.append(f"  - [{kind} · {role}] {text}")
    more = len(records) - min(len(records), max_list)
    if more > 0:
        bullets.append(f"  - …and {more} more in {STEERING_INBOX_REL}")
    return (
        " OPERATOR STEERING — the operator issued mid-run guidance since the last leg. A `focus` or "
        "`deprioritize` is hunt ORDER ONLY (hunt that surface sooner/deeper, or sample it later and rank it "
        "lower — a `deprioritize` is NEVER a skip); a `note` or `scope-fact` is CONTEXT to fold into your "
        "reasoning; an `enablement` is a declared capability now available. Feed this to the `strategist` as "
        "a READ-ONLY re-rank input (re-invoke it so the remaining queue reflects the steer) and into your "
        "hunt reasoning. These directives NEVER authorize skipping a class, lowering the recall floor, or "
        "running an un-approved / destructive exploit — every class stays routed and owed in full, and the "
        "approvals queue remains the SOLE path for any gated action:\n"
        + "\n".join(bullets)
    )


# The probe journal's per-leg staged hint: scripts/probe_journal.py --consume writes this at the leg
# boundary as a bare JSON LIST (not a {"records": […]} envelope) of {class, subsurface, routes:[…]} groups.
PROBE_JOURNAL_ACTIVE_REL = "runtime/probe_journal_active.json"


def _probe_journal_active_groups(eng_dir: Path) -> list:
    """The prior-probe hint groups staged for THIS leg (runtime/probe_journal_active.json): a list of
    {class, subsurface, routes:[{route,param,verdict,reason}]}. Pure fail-safe read ([] when absent)."""
    doc = _read_json(Path(eng_dir) / PROBE_JOURNAL_ACTIVE_REL)
    if isinstance(doc, list):
        return [g for g in doc if isinstance(g, dict)]
    return []


def _probe_journal_clause(eng_dir: Path, *, max_list: int = 12) -> str:
    """Render the prior-probe journal staged for this leg into a re-probe ORDER hint — a PURE sibling of
    `_steering_clause` (it only READS; the consume/stage happens at the leg boundary in run_plan_steps).
    The journal records routes/params a PRIOR leg concluded negative/inconclusive but that were lost before
    `coverage.py --mark` landed; on resume this only lets the re-test start with the UN-journaled routes
    first. ADVISORY ONLY — the directive RESTATES the invariant (a recorded negative is NOT proof of
    coverage, NEVER skips a route/param/leg/class, NEVER satisfies a gate; every route still owes
    `surface.py --mark`, every class still owes its depth-substantiated `coverage.py --mark`) so the engine
    can't read a hint as a clear. '' when nothing is staged, so the healthy path is byte-for-byte unchanged."""
    groups = _probe_journal_active_groups(eng_dir)
    if not groups:
        return ""
    bullets = []
    for g in groups:
        cid = str(g.get("class") or "?").strip()
        sub = g.get("subsurface")
        head = cid + (f"/{sub}" if sub else "")
        routes = [r for r in (g.get("routes") or []) if isinstance(r, dict)]
        shown = routes[:max_list]
        items = []
        for r in shown:
            route = str(r.get("route") or "").strip()
            param = r.get("param")
            items.append(route + (f" ({param})" if param else ""))
        more = len(routes) - len(shown)
        tail = f", …(+{more} more)" if more > 0 else ""
        verdicts = "/".join(sorted({str(r.get("verdict") or "negative").strip() for r in routes})) or "negative"
        bullets.append(f"  - {head}: {verdicts} last leg → " + ", ".join(items) + tail)
    return (
        " PRIOR-PROBE JOURNAL — re-probe ORDER hint only (negatives recorded on a prior leg that was LOST "
        "before coverage was marked). For each class below, re-test the routes/params with NO recorded "
        "negative FIRST, then re-confirm the journaled ones LAST and lightly. A recorded negative LOWERS "
        "re-probe priority only — it is NOT proof of coverage, it NEVER skips a route/param/leg/class, and "
        "it NEVER satisfies a gate: every routed route/param still owes its `surface.py --mark` and every "
        "class still owes its depth-substantiated `coverage.py --mark`. Treat a journaled route as exactly "
        "as re-drivable as any other:\n"
        + "\n".join(bullets)
    )


def host_focus_clause(eng_dir: Path, *, shard_idx: int | None = None, n_shards: int = 1) -> str:
    """PER-HOST SCHEDULING seam (DELIVER 3 — extension point). When coverage.py --host-plan has written
    host_plan.json (a ranked host list + per-host tier), return a prompt annotation that ORDERS the wave's
    host effort — hunt the rich/`deep` hosts first and deepest, SAMPLE the long-tail/blocked hosts — and, in
    the concurrent pool, SLICE the deep hosts across shards (``shard_idx``/``n_shards``) so N shards don't all
    pile onto host #1 against a throttling WAF.

    ORDER + DEPTH-BUDGET ONLY — it honors the ABSOLUTE INVARIANT exactly like the strategist's class ranking:
    every in-scope host still owes its FULL class coverage (the deterministic recall floor is untouched), so
    "sample the long tail" means *floor* coverage there, never skip a host. Empty string when no host_plan
    exists (the engine then treats all hosts uniformly — recall-safe)."""
    plan = _read_json(Path(eng_dir) / "host_plan.json")
    hosts = (plan or {}).get("hosts") if isinstance(plan, dict) else None
    if not isinstance(hosts, list) or not hosts:
        return ""
    deep = [h.get("host") for h in hosts if isinstance(h, dict) and h.get("tier") == "deep" and h.get("host")]
    sample = [h.get("host") for h in hosts
              if isinstance(h, dict) and h.get("tier") == "sample" and h.get("host")]
    if shard_idx is not None and n_shards > 1 and deep:
        deep = deep[shard_idx::n_shards]   # partition the deep hosts across shards (no two pile on one)
    if not deep and not sample:
        return ""
    parts = []
    if deep:
        parts.append("hunt these rich hosts DEEP first: " + ", ".join(deep[:12]))
    if sample:
        parts.append("and SAMPLE (floor coverage only — do NOT skip) the long-tail/blocked hosts: "
                     + ", ".join(sample[:12]))
    return (" HOST SCHEDULE (ORDER + depth only — every host still owes its FULL class coverage, never a "
            "skip): " + "; ".join(parts) + ".")


def budget_pressure_clause(remaining, max_budget_usd, reserve_usd=None) -> str:
    """BUDGET-WALL LANDING seam. When the remaining global budget has fallen into the final reserve band
    (<= the reserve: explicit `reserve_usd` when given, else the legacy max(2*BUDGET_FLOOR,
    BUDGET_RESERVE_FRAC * total)), return a resume-prompt annotation telling the leg to STOP opening new deep
    hunts / fresh classes and instead LAND the engagement this leg -- persist every confirmed-but-unwritten
    finding and bring it to report-ready (write the report) -- so a run that hits the budget ceiling still
    flushes its findings + report instead of stranding them one leg short.

    ORDER/PRIORITY only, exactly like host_focus_clause: it NEVER tells the model to skip a routed class or to
    assert closure the completeness gates have not granted -- the gates still decide report-ready. Empty string
    when budget is healthy, unknown, or non-positive (recall-safe: the normal continue-prompt is unchanged).
    Pure (no I/O)."""
    try:
        rem = float(remaining)
        total = float(max_budget_usd)
    except (TypeError, ValueError):
        return ""
    if total <= 0 or rem <= 0:
        return ""
    if reserve_usd is not None:
        try:
            reserve = max(0.0, float(reserve_usd))
        except (TypeError, ValueError):
            reserve = max(2 * BUDGET_FLOOR, BUDGET_RESERVE_FRAC * total)
    else:
        reserve = max(2 * BUDGET_FLOOR, BUDGET_RESERVE_FRAC * total)
    if rem > reserve:
        return ""
    return (f" BUDGET WALL (${rem:.2f} of ${total:.2f} left -- final reserve): do NOT start a new deep hunt or a "
            "fresh class this leg. LAND the engagement now: persist any confirmed-but-unwritten finding to its "
            "findings.json, run the close/bookkeeping steps, and bring the engagement to report-ready (write the "
            "report) so nothing already found is lost at the budget ceiling. ORDER/PRIORITY only: do NOT skip a "
            "routed class or assert closure the completeness gates have not granted.")


# --- CLASS-SHARD PARTITION + YIELD-WEIGHTED BUDGET (pure) ---------------------------------------------
# These are the output-max findings-per-$ levers for the concurrent pool (drive_pool). All pure (no I/O,
# no clock) so they are unit-tested directly and can never, by construction, drop a class from coverage.

def class_yield(cat: dict) -> float:
    """A class's findings-per-$ YIELD score from the coverage-ledger signals (the per-class telemetry that
    actually differs between shards — global mean_cost_per_finding is a single scalar and can't). Higher ⇒
    this class is worth more of the next wave's discretionary budget:

      * PRODUCING (findings_count > 0): ``PRODUCING_YIELD_FLOOR + findings / (1 + escalations)`` — findings
        per unit of ladder effort (effort is the per-class cost proxy, since $ isn't tracked per class);
      * FRESH (`pending`, never escalated, 0 findings): ``NEUTRAL_YIELD`` — unknown, a fair standard slice
        (never starve unexplored work);
      * EXHAUSTED (attempted/blocked/re-driven, 0 findings): ``max(EXHAUSTED_MIN_YIELD, NEUTRAL/(1+esc))`` —
        throttled deeper as the ladder spends, but NEVER zero.

    Note this is a WEIGHT, not a gate: it only tilts the discretionary budget share; the FLOOR rule in
    ``shard_yield_weights`` guarantees every class a non-zero slice regardless of its yield."""
    if not isinstance(cat, dict):
        return NEUTRAL_YIELD
    try:
        n = int(cat.get("findings_count", 0) or 0)
    except (TypeError, ValueError):
        n = 0
    esc = len(cat.get("escalations") or []) if isinstance(cat.get("escalations"), list) else 0
    st = str(cat.get("status", "")).lower()
    if n > 0:
        return PRODUCING_YIELD_FLOOR + n / (1 + esc)
    if st == "pending" and esc == 0:
        return NEUTRAL_YIELD
    return max(EXHAUSTED_MIN_YIELD, NEUTRAL_YIELD / (1 + esc))


def partition_outstanding(ordered: list, n_shards: int) -> tuple[list, bool]:
    """Partition the rank-ordered OUTSTANDING categories across ``n_shards`` concurrent shards so the pool
    works a DISJOINT class slice per shard instead of re-hunting the same classes N times.

    Returns ``(shards, partitioned)`` where ``shards`` has length ``max(1, n_shards)`` and ``shards[i]`` is
    ``(disjoint, diversity)``: the categories shard ``i`` owns EXCLUSIVELY this wave, plus the diversity-pass
    categories EVERY shard runs (full overlap kept exactly where a hunt_plan flagged ``diversity_pass`` —
    model diversity earns recall there). ``partitioned`` is True only when a real disjoint split happened.

    COVERAGE INVARIANT (the sacred one): the union over all shards of ``disjoint_i ∪ diversity`` equals the
    full ``ordered`` set — every outstanding class is owned by exactly one shard (or run by all, if a
    diversity class). The round-robin split (``rest[i::n]``) is what guarantees it. When there are FEWER
    partitionable (non-diversity) classes than shards, it degrades to FULL OVERLAP (every shard works the
    whole set) so no shard idles and scarce classes get model diversity for free — never a dropped class."""
    n = max(1, int(n_shards))
    cats = [c for c in (ordered or []) if isinstance(c, dict)]
    if n == 1:
        return [(list(cats), [])], False
    diversity = [c for c in cats if c.get("_diversity")]
    rest = [c for c in cats if not c.get("_diversity")]
    if len(rest) < n:                                  # scarcity → full overlap (diversity-by-scarcity)
        return [(list(cats), []) for _ in range(n)], False
    shards = [(rest[i::n], list(diversity)) for i in range(n)]
    return shards, True


def _shard_workset(shard: tuple) -> list:
    """The categories a shard actually works = its disjoint slice + the shared diversity classes."""
    disjoint, diversity = shard
    return list(disjoint) + list(diversity)


def shard_yield_weights(shards: list, *, floor_frac: float = YIELD_FLOOR_FRAC) -> list:
    """Per-shard budget WEIGHTS (summing to 1) blending a guaranteed FLOOR with findings-per-$ yield:

        w_i = floor_frac · (slots_i / Σslots)  +  (1 - floor_frac) · (yield_i / Σyield)

    The first term is the recall-floor guarantee — it splits ``floor_frac`` of the pool by each shard's share
    of the outstanding class-slots, so a shard that owns at least one class ALWAYS gets ``> 0`` (hence every
    class it owns is funded). The second tilts the remaining budget toward the shards whose classes are
    PRODUCING findings-per-$ (``class_yield``) and away from exhausted ones. An empty set ⇒ equal weights."""
    if not shards:
        return []
    worksets = [_shard_workset(s) for s in shards]
    slots = [len(w) for w in worksets]
    raw = [sum(class_yield(c) for c in w) for w in worksets]
    total_slots = sum(slots) or 1
    total_raw = sum(raw) or 1.0
    ff = min(1.0, max(0.0, floor_frac))
    return [ff * (slots[i] / total_slots) + (1 - ff) * (raw[i] / total_raw) for i in range(len(shards))]


def weighted_shard_budgets(remaining: float, shards: list, *, floor: float = BUDGET_FLOOR,
                           floor_frac: float = YIELD_FLOOR_FRAC) -> list:
    """The per-shard ``--max-budget-usd`` slice for a wave: the remaining global budget distributed by
    ``shard_yield_weights`` (yield-tilted, floor-guaranteed), each slice floored at ``floor`` so every shard
    has a usable budget. Σ(remaining·w_i) == remaining (weights sum to 1); the per-shard ``max(…, floor)``
    can overshoot the global cap by at most ``N·floor`` at the very tail — the SAME floor overshoot the
    even split already allows — after which the pre-wave ceiling check stops the run."""
    weights = shard_yield_weights(shards, floor_frac=floor_frac)
    return [max(float(remaining) * w, floor) for w in weights]


def class_focus_clause(shard: tuple, shard_idx: int, n_shards: int, *, partitioned: bool,
                       max_list: int = 25) -> str:
    """Per-shard CLASS-SHARD directive (sibling of ``host_focus_clause``): tell shard ``shard_idx`` it owns a
    DISJOINT slice of the outstanding classes this wave, so the pool doesn't re-hunt the same class N times.
    Empty when not partitioned (single shard / scarcity full-overlap ⇒ the shard works the whole continue-
    prompt list unchanged). ORDER/BUDGET of WORK only — coverage stays whole across the pool (stated in the
    directive so the engine can't read it as license to skip)."""
    if not partitioned or n_shards <= 1 or not shard:
        return ""
    disjoint, diversity = shard
    if not disjoint and not diversity:
        return ""
    dj = [str(c.get("id") or c.get("name") or "?") for c in disjoint][:max_list]
    dv = [str(c.get("id") or c.get("name") or "?") for c in diversity][:max_list]
    parts = [
        f" CLASS SHARD ({shard_idx + 1} of {n_shards}) — the OUTSTANDING classes are PARTITIONED across the "
        "concurrent shards so the pool does not re-hunt the same class on every shard; coverage is preserved "
        "because each class is owned by exactly ONE shard this wave (plus any diversity-pass class, run on "
        "all). THIS shard owns ONLY these classes — run these, and do NOT run the other outstanding classes "
        "here (sibling shards own those): " + (", ".join(dj) or "(none this wave)") + "."
    ]
    if dv:
        parts.append("Additionally run these DIVERSITY-PASS classes that EVERY shard runs on its own model "
                     "for recall (the full overlap is intentional here): " + ", ".join(dv) + ".")
    parts.append("This partitions the WORK across the pool, never the COVERAGE — the union across all shards "
                 "still drives every outstanding class, so do not treat an unassigned class as skipped.")
    return " ".join(parts)


def cost_per_finding(cumulative_cost: float, findings: int) -> float | None:
    """The run's own findings-per-$ efficiency (mean cost per finding) from the loop's LIVE spend — the same
    signal scripts/benchmark.py's telemetry reports post-run (``mean_cost_per_finding_usd``), but read from
    the authoritative in-loop total so it needs no artifact parse. None until there is both spend and a
    finding. Used to SURFACE the pool's efficiency per wave (the metric the yield weighting optimizes)."""
    try:
        c = float(cumulative_cost or 0.0)
    except (TypeError, ValueError):
        return None
    n = int(findings or 0)
    if n <= 0 or c <= 0.0:
        return None
    return c / n


def continue_prompt(engagement_id: str, eng_dir: Path, *, max_list: int = 25) -> str:
    """The resume prompt for leg 2+: name exactly what's left from the coverage ledger, ORDERED by the
    hunt_plan ranking (§2.5), and tell the engine to continue the orchestrator pipeline on those as ranked
    model-diverse waves, then re-converge / recall-audit / chain / report — without repeating completed
    work. Falls back to a generic continue when the ledger can't be read, and to ledger order when no
    hunt_plan exists."""
    ledger = read_ledger(eng_dir)
    if isinstance(ledger, dict) and str(ledger.get("coverage_profile") or "").strip().lower() == "ctf":
        # budget adaptive coverage profile: single-objective CTF run -- do NOT spend the resume budget on the
        # 48-category breadth pipeline; continue the ctf-solver mission toward the capture objective.
        return (
            f"Continue Redstrike engagement '{engagement_id}' as a single-objective CTF challenge within "
            f"scope (authorization + scope already recorded; do not re-ask). Invoke/continue the redstrike "
            f"ctf-solver mission and drive it to capture the challenge flag/objective: enumerate the target, "
            f"identify + exploit the intended vulnerability, persist proof/evidence, and report. This "
            f"engagement uses the 'ctf' coverage profile (breadth gate disabled) -- focus depth-first on the "
            f"objective instead of running every vuln class. Stay inside the scope gate/RoE; exploitation/"
            f"destructive commands still defer for operator approval and anything out of scope is a HARD STOP."
        )
    # ESTATE overlay (C1): lift the estate_plan's next_actions[] host×class to the FRONT of the already
    # hunt_plan-ordered wave (ORDER + objective only — never a skip, never a floor change). No-op when absent.
    outstanding = order_outstanding(outstanding_categories(ledger), read_hunt_plan(eng_dir))
    outstanding = order_outstanding_by_estate(outstanding, read_estate_plan(eng_dir))
    head = (
        f"Continue Redstrike engagement '{engagement_id}' from where the previous invocation "
        f"stopped (it hit its per-invocation turn cap, not the end of the work). Authorization "
        f"and scope are already recorded (RoE appended) — §0 is SATISFIED, do not re-ask. Do NOT "
        f"repeat completed work: consult coverage_ledger.json and skip every category already done "
        f"('attempted' with findings, 'skipped', or 'n/a')."
    )
    chain_clause = _chain_pending_clause(eng_dir)
    if not outstanding:
        return (
            head + " No specific categories were parseable as outstanding — finish any remaining "
            "coverage per coverage_ledger.json (run non-destructive detection for any category still "
            "'pending' or 'blocked' — detection and benign PoCs are NOT gated), then re-converge, run "
            "the recall-audit, compose attack chains over accepted findings, THEN spawn the model-pinned "
            "cross-model `exhaustion-adversary` subagent to DISPROVE 'engagement complete' (it writes "
            "runtime/exhaustion_review.json): on a `found_gaps` verdict, re-drive EXACTLY the "
            "categories/surfaces it names and re-run it; only a `no_gaps_found` verdict is report-ready — "
            "then write the report. "
            "Only a genuine exploitation / destructive / RCE command defers for operator approval; "
            "when one does, record it, skip that one step, and CONTINUE the rest — never halt the "
            "whole run at a gate."
            + chain_clause
            + _strategist_clause(eng_dir)
            + _hypothesis_clause(eng_dir)
            + _estate_focus_clause(eng_dir)
            + _steering_clause(eng_dir)
            + _probe_journal_clause(eng_dir)
        )
    shown = outstanding[:max_list]
    bullets = []
    for c in shown:
        cid = c.get("id") or c.get("name") or "?"
        st = str(c.get("status", "")).lower()
        if st == "pending":
            tag = "pending — run it now"
        elif st == "blocked" and str(c.get("blocked_kind", "")) == "needs-enablement":
            # An un-enabled class is NOT an over-cautious approval block: it genuinely CANNOT be faithfully
            # tested without an operator enablement (a 2nd identity / OOB infra / a driven browser). Surface
            # it honestly — do NOT tell the engine to "run detection now" (a shallow pass would masquerade as
            # a clear); it stays outstanding (so the run is an honest 'partial', never a false 'complete')
            # until the operator provides the enablement, then it is re-driven.
            need = ", ".join(c.get("needs_enablement") or []) or "an operator enablement"
            tag = (f"blocked: needs {need} (NOT provided) — surface preserved, queued for the operator; do "
                   f"NOT stamp it attempted/clean, run it only once the enablement lands")
        elif st == "blocked":
            tag = "blocked as approval-gated — run its NON-DESTRUCTIVE detection now (detection is not gated)"
        else:
            tag = "attempted, 0 findings — escalate deeper"
        bullets.append(f"- {cid}{_depth_annotation(c)} ({tag})")
    more = len(outstanding) - len(shown)
    if more > 0:
        bullets.append(f"- …and {more} more still outstanding in coverage_ledger.json")
    # PROMPT-CACHE STABILITY (output-max, cost-only): order the prompt STABLE-FIRST, VOLATILE-LAST so the
    # long directive block below is a byte-identical prefix wave to wave (engagement_id is constant for the
    # run) and the provider's ~1h prompt cache hits on it — only the OUTSTANDING WORK list (which changes
    # every wave) and the chain/strategist clauses trail at the end. Reordering only; the directive content
    # is unchanged, so this has ZERO recall effect.
    volatile = (
        "\n\nOUTSTANDING WORK (this wave — the vulnerability categories still OUTSTANDING, in HUNT-PLAN "
        "RANK ORDER, rank 1 first; each class's depth budget is noted):\n"
        + "\n".join(bullets)
    )
    return (
        head
        + " Invoke the redstrike orchestrator skill and run the orchestrator pipeline on exactly the "
        "vulnerability categories listed under OUTSTANDING WORK at the END of this message, in the listed "
        "rank order as CONCURRENT model-diverse WAVES (§2b). Make each class a "
        "DISTINCTLY-LABELLED, INDEPENDENTLY-REVIEWED unit in the run stream: per class, FIRST emit a "
        "TaskCreate whose subject LEADS with that class's executor skill slug as a literal token (e.g. "
        "'xss-reflected: …', 'sqli-inband: …', 'idor: …') so the console Task-flow view renders a distinct "
        "per-class node for it — do NOT fold multiple classes into one umbrella 'hunt everything' task. "
        "Per wave, spawn the executors as parallel subagents on a mix of models (higher-rank / deep classes "
        "on the stronger model, the rest on the cheaper one; run the diversity pass for any class so noted), "
        "each running its context feeder (if any) → executor → its independent '<skill>-verify' reviewer "
        "subagent (spawn the reviewer as its OWN Agent, subagent_type '<skill>-verify') and writing its own "
        "skill's findings.json. The '*-verify' gate is NON-SKIPPABLE — only reviewer-ACCEPTED findings "
        "advance, and do NOT collapse classes into anonymous 'general-purpose' family batches with no class "
        "name in the stream (that hides which classes ran and is where the per-class verify gate gets "
        "skipped). When the concurrent hunt pool is in use each shard is handed a CLASS SHARD directive — a "
        "disjoint slice of this list — so the shards do not re-hunt the same class; honor it (coverage stays "
        "whole across the pool). After each wave, reconcile the ledgers by CALLING the scripts (never "
        "hand-editing): scripts/coverage.py --mark, scripts/surface.py --mark, scripts/dedup.py. "
        "Vulnerability DETECTION and benign PoCs are NON-destructive and are NOT gated — run them now; a "
        "category previously left 'blocked' as approval-gated must have its non-destructive detection run. "
        "Only a genuine exploitation / destructive / RCE command defers at the scope gate: when one does, "
        "it is queued in runtime/approvals_pending.json for the operator — record it, skip that one step, "
        "and CONTINUE the rest; never halt the whole run at a gate. When no categories remain outstanding, "
        "re-converge, run the recall-audit, compose attack chains over accepted findings, THEN spawn the "
        "model-pinned cross-model `exhaustion-adversary` subagent to DISPROVE 'engagement complete' (it "
        "writes runtime/exhaustion_review.json): on a `found_gaps` verdict, re-drive EXACTLY the "
        "categories/surfaces it names and re-run it; only a `no_gaps_found` verdict reaches report-ready — "
        "then write the report."
        + chain_clause
        + _strategist_clause(eng_dir)
        + _hypothesis_clause(eng_dir)
        + _estate_focus_clause(eng_dir)
        + _steering_clause(eng_dir)
        + _probe_journal_clause(eng_dir)
        + volatile
    )


# --- diagnostics overlay (pure) ----------------------------------------------
def loop_degraded_reason(reason: str, *, invocations: int, cumulative_cost: float,
                         max_budget: float, pending_count: int, pending_approvals: int,
                         crash_cause: str | None = None, block_rate: float = 0.0,
                         worst_host: str | None = None, waf: str | None = None,
                         transport_stalls: int = 0) -> str | None:
    """A human, honest one-liner for why the WHOLE looped run ended (None when it completed)."""
    if reason == DONE:
        return None
    if reason == SCOPE_MISCONFIG:
        return (f"stopped BEFORE spending a leg: the engagement scope is MISCONFIGURED so the scope gate "
                f"would DENY every active request (degraded-empty). This is a config error, NOT a surface "
                f"gap, and is NOT re-drivable (--resume would re-hit the same wall) — fix scope.yaml "
                f"(host-only `domains` carry no path; put any URL-with-path in `in_scope.urls`), then relaunch")
    if reason == BLOCKED_ON_TRANSPORT:
        pct = round(float(block_rate or 0.0) * 100)
        waf_s = waf or "unidentified WAF/CDN"
        return (f"run PAUSED after {invocations} invocation(s): the egress transport is BLOCKED "
                f"(~{pct}% of requests to {worst_host or 'the target'} blocked/challenged by {waf_s}) "
                f"across {transport_stalls} consecutive leg(s) — the 403/429 circuit breaker tripped so the "
                f"loop stopped rather than resume BLIND and burn budget; {pending_count} category/ies still "
                f"outstanding (coverage PARTIAL, NOT clean — nothing was skipped). Rest/rotate the egress IP "
                f"or wait for the WAF window to cool, then relaunch with --resume")
    if reason == ENGINE_CRASH:
        cause = f" — {crash_cause}" if crash_cause else ""
        return (f"stopped after {invocations} invocation(s): the engine CRASHED and could not be "
                f"recovered (bounded retries + a fresh-session fallback were exhausted){cause}; "
                f"{pending_count} category/ies still outstanding. This is an ENGINE failure, NOT a "
                f"stuck run — see runtime/error.log + runtime/diagnostics.json legs[], fix the cause, "
                f"then relaunch with --resume")
    if reason == BUDGET_EXHAUSTED:
        return (f"stopped after {invocations} invocation(s): the global budget (${max_budget:.2f}) "
                f"was exhausted (${cumulative_cost:.2f} spent) with {pending_count} category/ies "
                f"still outstanding — coverage is partial, relaunch with a higher --max-budget-usd")
    if reason == MAX_INVOCATIONS:
        return (f"stopped after the max of {invocations} resume invocation(s) with {pending_count} "
                f"category/ies still outstanding — coverage is partial (raise REDSTRIKE_MAX_INVOCATIONS "
                f"to allow more legs)")
    if reason == WALL_CLOCK:
        return (f"stopped after {invocations} invocation(s): the wall-clock ceiling was hit with "
                f"{pending_count} category/ies still outstanding — coverage is partial")
    if reason == NO_PROGRESS:
        return (f"stopped after {invocations} invocation(s): two consecutive resumes made no "
                f"progress ({pending_count} category/ies still outstanding) — the run is stuck")
    if reason == BLOCKED_ON_APPROVAL:
        return (f"run paused after {invocations} invocation(s): {pending_approvals} action(s) await "
                f"operator approval and nothing else advanced — approve in the console, then "
                f"relaunch with --resume")
    return None


# --- audit-close artifacts (fix: the completeness gates ran dark) ------------
# When the autorun pipeline crashed and a hunter swarm wrote findings.json / report.md directly (the
# shopware-2026-11-19 failure), reporting never ran, so no report/findings_consolidated.json existed, the
# coverage ledger stayed silent-green at 0, the surface ledger's code-audit slice was never populated, and
# the hard completeness gates all early-returned []. These close-steps make the ledgers + report reflect
# reality at audit close so the gates can SEE the engagement — each is BEST-EFFORT and never alters the
# loop outcome.

def _scope_is_source(eng_dir: Path) -> bool:
    """True when this engagement was granted SOURCE access (white-box) — runtime/scope.json carries a
    `source_repo` block (scope.build_projection writes it from scope.yaml's `source:`)."""
    d = _read_json(Path(eng_dir) / "runtime" / "scope.json")
    return isinstance(d, dict) and isinstance(d.get("source_repo"), dict) and bool(d["source_repo"])


def _authoritative_findings(eng_dir: Path) -> list:
    """The engagement's single source of truth for findings: the top-level findings.json when present
    (the shared vault the swarm/executors write), else the per-skill `*/findings.json` union. Mirrors the
    completion gate's discovery so the materialized report matches what verify scans."""
    eng = Path(eng_dir)

    def _flat(doc):
        if isinstance(doc, list):
            return [f for f in doc if isinstance(f, dict)]
        if isinstance(doc, dict):
            return [f for f in (list(doc.get("findings") or []) + list(doc.get("attack_chains") or []))
                    if isinstance(f, dict)]
        return []

    root = _read_json(eng / "findings.json")
    if root is not None:
        return _flat(root)
    acc = []
    for p in sorted(eng.glob("*/findings.json")):
        acc.extend(_flat(_read_json(p)))
    return acc


def _materialize_report(eng_dir: Path, findings: list) -> bool:
    """Safety net (fix #2): write report/findings_consolidated.json from the authoritative findings when
    reporting was SKIPPED — so (a) the completeness gates arm (report-present), and (b) the authoritative
    set lands where verify scans. Conservative: NEVER clobbers an existing report, and no-ops when there
    are no findings. Returns True only when it wrote the file."""
    eng = Path(eng_dir)
    out = eng / "report" / "findings_consolidated.json"
    if out.is_file() or not findings:
        return False
    try:
        out.parent.mkdir(parents=True, exist_ok=True)
        plain = [f for f in findings if not (f.get("composite") or f.get("_composite"))]
        chains = [f for f in findings if (f.get("composite") or f.get("_composite"))]
        doc = {
            "generated": _dt.datetime.now(_dt.timezone.utc).isoformat(),
            "source": "runloop close (reporting was skipped — materialized from authoritative findings)",
            "findings": plain,
            "attack_chains": chains,
        }
        out.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
        return True
    except Exception:
        return False


def close_artifacts(repo: Path, eng_dir: Path, *, emit=None) -> None:
    """Reconcile the ledgers + report with reality at audit close so the completeness gates can SEE the
    engagement. Best-effort end to end — any failure degrades to a no-op and never breaks the flow:
      1. scope.source: run `surface.py --plan` so the code-audit surface slice is populated even if the LLM
         skipped the surface step (idempotent merge — preserves tested/skipped progress);
      2. `coverage.py --close`: reconcile coverage_ledger.json findings_count+status from the authoritative
         findings (a white-box run attributes them to code-audit) so it stops reading silent-green at 0;
      3. materialize report/findings_consolidated.json when reporting was skipped (so the gates arm and the
         authoritative set lands where verify scans)."""
    emit = emit or (lambda _line: None)
    eng, repo = Path(eng_dir), Path(repo)
    source = _scope_is_source(eng)

    if source:
        script = repo / "scripts" / "surface.py"
        if script.is_file():
            try:
                subprocess.run([sys.executable, str(script), "--plan", "--engagement", str(eng)],
                               cwd=str(repo), check=False, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, timeout=120)
            except Exception:
                pass

    cov = repo / "scripts" / "coverage.py"
    if cov.is_file():
        cmd = [sys.executable, str(cov), "--close", "--engagement", str(eng)]
        if source:
            cmd += ["--source-category", "code-audit"]
        try:
            subprocess.run(cmd, cwd=str(repo), check=False, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=60)
        except Exception:
            pass

    try:
        findings = _authoritative_findings(eng)
        if _materialize_report(eng, findings):
            emit(ui.info(f"reporting was skipped — materialized report/findings_consolidated.json from "
                         f"{len(findings)} authoritative finding(s) so the completeness gates arm at close"))
    except Exception:
        pass

    # 4. A3 — record the REVIEWER / exhaustion-adversary / secondary-review model families this engagement
    #    used, inferred from each producing agent's `model:` frontmatter PIN (the honest deterministic fallback:
    #    the SubagentStop event does not reliably carry the subagent model). Without this the model ledger holds
    #    only executor-leg records, so diversity_assessment() returns cross_model_available=False on essentially
    #    every autonomous run and reviewer_split stays dark. Every record is source-tagged 'agent-frontmatter-pin'
    #    so it never over-claims a runtime-proven dispatch. Idempotent + best-effort; never breaks close.
    try:
        ml = _load_model_ledger(repo)
        if ml is not None:
            wrote = ml.record_review_models_from_pins(eng, repo)
            if wrote:
                roles = sorted({w.get("role") for w in wrote})
                emit(ui.info(f"model ledger: recorded {len(wrote)} reviewer/adversary dispatch(es) "
                             f"({', '.join(r for r in roles if r)}) from the agent `model:` frontmatter pins "
                             f"(provenance: agent-frontmatter-pin) — cross-model diversity is now measurable"))
    except Exception:
        pass

    # 4b. PROVENANCE — sign a receipt for every reviewer verdict file (verdict hash + reviewer model +
    #     reviewer prompt hash + evidence hash + engine invocation + timestamp) and write the signed
    #     manifest over all receipts. Idempotent, best-effort; the completion gate verifies when present.
    try:
        prov = _load_provenance(repo)
        if prov is not None:
            pres = prov.attest_engagement(eng, repo=repo)
            if isinstance(pres, dict) and not pres.get("error"):
                emit(ui.info(f"provenance attested: {pres.get('receipts', 0)} signed receipt(s), "
                             f"{pres.get('verdicts_attested', 0)} verdict(s) bound to the dispatch trail"))
    except Exception:
        pass

    # 4c. WORKFLOW PIN -- verify the skills/agents/policy tree still matches the engagement-start SHA
    #     snapshot (records runtime/workflow_pin_check.json; drift is surfaced, the completion gate enforces).
    try:
        wp = _load_workflow_pin(repo)
        if wp is not None:
            wres = wp.record_verification(eng, repo)
            if not wres.get("present"):
                emit(ui.warn("workflow pin: no runtime/workflow_pin.json for this engagement (legacy)"))
            elif wres.get("ok"):
                emit(ui.info(f"workflow pin verified: {wres.get('file_count', 0)} file(s) match the "
                             f"engagement-start snapshot"))
            else:
                emit(ui.warn(f"workflow pin DRIFT: {wres.get('reason')} -- review with "
                             f"`redstrike workflow verify <eng>`; re-pin explicitly if intentional"))
    except Exception:
        pass

    # 5. A2 — close-time MEASUREMENT scoring. score_time_series/resolve_benchmark_target ran ONLY from
    #    scripts/close.py main() before, so an autonomous `redstrike run` against a lab appended NO
    #    benchmark/score_series.jsonl row. Fire it here (autonomous teardown) too: a no-op for a real client
    #    engagement (no runtime/benchmark_target marker), a scored + appended series row for a benchmarked one.
    #    Best-effort and wrapped — it can NEVER fail the run.
    try:
        closemod = _load_close(repo)
        if closemod is not None:
            target = closemod.resolve_benchmark_target(eng, "")
            if target:
                out = closemod.score_time_series(eng, target)
                if out:
                    row = out.get("row") or {}
                    rec = row.get("recall")
                    emit(ui.info(f"benchmark score [{target}]: recall="
                                 + (f"{rec:.1%}" if isinstance(rec, (int, float)) else "n/a")
                                 + f" -> {out.get('series_path')} (close-time measurement row appended)"))
    except Exception:
        pass


# --- deterministic plan pre-steps (#4: don't let the model route around building the ledgers) ----------
# The hunt_plan ORDERING (continue_prompt) and the completeness gates can only work off ledgers that
# actually exist, and "a step the workflow can route around isn't real" — the same lesson that moved the
# gates out of the prompt. So before each RESUME leg the loop runs the plan scripts ITSELF rather than
# trusting the model to: surface.py --plan is an IDEMPOTENT merge (it preserves tested/skipped progress and
# only folds in newly-discovered surface — safe + beneficial on every resume), while coverage.py --plan is
# run ONLY when the coverage ledger is still MISSING, because it REBUILDS the ledger (non-idempotent) and
# re-running it over an existing ledger would wipe the attempted/findings_count progress the resume loop
# depends on. Both are best-effort: a missing script / repo / timeout degrades to a no-op and never breaks
# the leg. coverage.py remains the SOLE ledger owner — this CALLS its writer, never edits the JSON.

def _run_script(repo: Path, rel: str, args: list, *, timeout: int = 120) -> bool:
    """Run scripts/<rel> under the current interpreter, best-effort. Returns True iff it was launched (the
    script exists and no exception escaped); the script's own rc is intentionally ignored."""
    script = Path(repo) / "scripts" / rel
    if not script.is_file():
        return False
    try:
        subprocess.run([sys.executable, str(script), *args], cwd=str(repo), check=False,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=timeout)
        return True
    except Exception:
        return False


def _run_script_rc(repo: Path, rel: str, args: list, *, timeout: int = 120) -> int | None:
    """Like ``_run_script`` but RETURNS the script's exit code (int), or None when it could not be launched
    (script absent / exception). Needed by the re-convergence fixpoint, which branches on rc (0 = converged,
    2 = a delta was applied → loop again)."""
    script = Path(repo) / "scripts" / rel
    if not script.is_file():
        return None
    try:
        p = subprocess.run([sys.executable, str(script), *args], cwd=str(repo), check=False,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=timeout)
        return int(p.returncode)
    except Exception:
        return None


# --- in-loop DETERMINISTIC REPLANNING (DELIVER 2) ----------------------------
# The orchestrator SKILL tells the model to re-converge, diff the surface, and re-rank the strategist on
# resume — but "a step the workflow can route around isn't real" (the same lesson that moved the gates out
# of the prompt). So the loop runs the deterministic parts ITSELF: it folds the mid-hunt discovery inbox
# back into the ledgers to a FIXPOINT (reconverge.py --apply), diffs the recon SURFACE across the resume
# boundary and routes the drift back (surface_diff.py), and DETECTS + flags a skipped strategist re-rank.
# All ORDER / REPLAN only — re-convergence only ever RE-OPENS classes (flips a terminal state back to
# `pending`); it can never skip one or lower the recall floor. coverage.py stays the SOLE ledger owner.

BASELINE_SNAPSHOT_REL = "runtime/surface_baseline.json"   # normalized recon snapshot from the previous leg


def _load_scripts_module(repo: Path, rel: str, mod_name: str):
    """Best-effort path-load of a scripts/<rel>.py module (cli isn't a package from a bare scripts run, so we
    load by path exactly as scripts/*.py load their siblings). Returns the module or None."""
    try:
        import importlib.util
        p = Path(repo) / "scripts" / rel
        if not p.is_file():
            return None
        spec = importlib.util.spec_from_file_location(mod_name, str(p))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    except Exception:
        return None


def _append_inbox_observations(eng: Path, observations) -> int:
    """Append re-convergence inbox observation records (machine-generated, vocab-safe — surface_diff only
    emits valid `endpoint` surface) to reconvergence/inbox.jsonl. reconverge's ingest validates + quarantines
    on READ, so a raw append can never corrupt the ledgers. Returns the count written. Best-effort."""
    try:
        inbox = Path(eng) / "reconvergence" / "inbox.jsonl"
        inbox.parent.mkdir(parents=True, exist_ok=True)
        n = 0
        with open(inbox, "a", encoding="utf-8") as fh:
            for o in observations or []:
                fh.write(json.dumps(o) + "\n")
                n += 1
        return n
    except Exception:
        return 0


def _surface_drift_step(repo: Path, eng: Path, *, emit=None) -> None:
    """Diff the recon SURFACE across the resume boundary and route the drift back into re-convergence, then
    refresh the baseline. The baseline is a NORMALIZED snapshot of the recon artifacts captured at the end of
    the PREVIOUS leg's pre-steps; on each resume we diff it vs the CURRENT recon surface (a new subdomain, a
    401/403→2xx auth-gate flip, a newly-exposed host) and append the new/newly-reachable surface as inbox
    observations, which the re-convergence fixpoint (next step) folds in and re-opens the routed classes.
    Entirely best-effort; never raises. ORDER/REPLAN only — it only ADDS surface to test, never removes any."""
    emit = emit or (lambda _l: None)
    repo, eng = Path(repo), Path(eng)
    sd = _load_scripts_module(repo, "surface_diff.py", "rs_runloop_surface_diff")
    if sd is None:
        return
    try:
        current = sd.load_snapshot_from_dir(eng)   # normalized {subdomains, nodes, secrets}
    except Exception:
        return
    baseline_path = eng / BASELINE_SNAPSHOT_REL
    if baseline_path.is_file():
        try:
            baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
            report = sd.build_report(baseline, current, baseline_source="prev-leg", current_source="this-leg")
            obs = sd.to_observations(report)
            if obs:
                n = _append_inbox_observations(eng, obs)
                s = report.get("summary", {})
                emit(ui.info(f"surface drift since last leg: +{s.get('new_subdomains', 0)} subs / "
                             f"+{s.get('new_nodes', 0)} nodes / auth-gate opened {s.get('auth_gate_opened', 0)} "
                             f"→ routed {n} observation(s) to re-convergence"))
        except Exception:
            pass
    try:
        baseline_path.parent.mkdir(parents=True, exist_ok=True)
        baseline_path.write_text(json.dumps(current, indent=2) + "\n", encoding="utf-8")
    except Exception:
        pass


def _reconverge_to_fixpoint(repo: Path, eng: Path, *, emit=None, max_rounds: int = RECONVERGE_MAX_ROUNDS) -> int:
    """Run reconverge.py --apply until it REACHES A FIXPOINT (rc 0 = converged / nothing to fold; rc 2 = a
    delta was applied → loop again). Each pass ingests the mid-hunt discovery inbox (incl. the surface-diff
    drift) and re-opens the classes the new signal/surface routes to; the seen-set grows monotonically so the
    delta empties after finitely many passes (``max_rounds`` only guards a misbehaving emitter). Returns the
    number of apply rounds that changed the ledgers. Best-effort — a missing script / failure is a no-op."""
    emit = emit or (lambda _l: None)
    applied = 0
    for _ in range(max(1, max_rounds)):
        rc = _run_script_rc(repo, "reconverge.py", ["--apply", "--engagement", str(eng)])
        if rc is None:          # script absent / failed to launch
            return applied
        if rc == 0:             # fixpoint: nothing (more) to fold in
            break
        applied += 1            # rc == 2: a delta was applied → re-check for the fixpoint
    else:
        emit(ui.warn("re-convergence did not reach a fixpoint within the round cap — "
                     "see reconvergence/inbox.jsonl"))
    if applied:
        emit(ui.info(f"re-convergence folded {_plural(applied, 'round')} of mid-hunt discovery into the "
                     f"ledgers (re-opened classes will be re-driven)"))
    return applied


def strategist_rerank_status(eng_dir: Path) -> dict:
    """DETECT (never gate) whether the strategist re-ranked since the last findings landed. The continue-
    prompt ASKS the model to re-invoke the strategist after each wave of findings; the loop can't force that,
    so it VERIFIES it deterministically by comparing hunt_plan.json's age to the newest findings file.
    Returns {present, stale, iteration, reason}.

    A stale/absent plan is FLAGGED (warn + runtime marker + a continue-prompt directive), NEVER blocked:
    ranking is an optimization ON TOP OF the recall-safe floor (the strategist's own ABSOLUTE INVARIANT), so
    a skipped re-rank can only mis-order / waste budget — it can never cause a silent miss. Pure read."""
    eng = Path(eng_dir)
    plan_path = eng / "hunt_plan.json"
    if not plan_path.is_file():
        return {"present": False, "stale": False, "iteration": None,
                "reason": "no hunt_plan.json — the engine runs in coverage-map order (recall-safe)"}
    try:
        plan_mtime = plan_path.stat().st_mtime
    except OSError:
        return {"present": True, "stale": False, "iteration": None, "reason": "hunt_plan.json unreadable"}
    plan = _read_json(plan_path) or {}
    iteration = plan.get("iteration")
    newest = 0.0
    for p in list(eng.glob("*/findings.json")) + [eng / "findings.json"]:
        try:
            if p.is_file():
                newest = max(newest, p.stat().st_mtime)
        except OSError:
            continue
    stale = newest > plan_mtime
    if stale:
        reason = (f"findings landed after hunt_plan.json was last ranked (iteration {iteration}) — the "
                  f"strategist re-rank the continue-prompt asked for has not run; the remaining queue may be "
                  f"mis-ordered (ORDER only — coverage/the recall floor are unaffected)")
    else:
        reason = f"hunt_plan.json is current (iteration {iteration})"
    return {"present": True, "stale": stale, "iteration": iteration, "reason": reason}


def flag_strategist_rerank(eng_dir: Path, *, emit=None) -> dict:
    """Persist + surface the strategist re-rank status (runtime/strategist_status.json + a warn line when
    stale/absent) so a skipped re-rank is VISIBLE in diagnostics/console instead of silent. Non-gating."""
    emit = emit or (lambda _l: None)
    status = strategist_rerank_status(eng_dir)
    try:
        marker = Path(eng_dir) / "runtime" / "strategist_status.json"
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text(json.dumps({**status, "checked_at": _dt.datetime.now(_dt.timezone.utc).isoformat()},
                                     indent=2) + "\n", encoding="utf-8")
    except Exception:
        pass
    if status.get("stale") or not status.get("present"):
        emit(ui.warn(f"strategist: {status.get('reason')}"))
    return status


def run_plan_steps(repo: Path, eng_dir: Path, *, emit=None) -> None:
    """Deterministic plan pre-steps the resume loop runs for itself (see the section note above). Entirely
    best-effort — never raises, never alters the loop outcome."""
    emit = emit or (lambda _l: None)
    eng, repo = Path(eng_dir), Path(repo)
    # 1. surface ledger — idempotent merge: safe on every resume, folds in surface discovered since.
    _run_script(repo, "surface.py", ["--plan", "--engagement", str(eng)])
    # 1b. HOST PLAN (DELIVER 3 turn-on): (re)build <eng>/host_plan.json from the recon artifacts each resume
    #     so the shipped host_focus_clause + drive_pool host-sharding actually FIRE — PR #142 added the
    #     reader/sharder but nothing wrote the plan, leaving an 18k-sub estate on one uniform budget. This is
    #     ORDER + DEPTH-BUDGET only: coverage.py --host-plan re-derives it idempotently from host-discovery +
    #     the (just-merged) surface ledger + the latest transport health, writes NO coverage ledger and never
    #     skips a host ('sample' is a floor-coverage tier). Runs AFTER step 1 so it reads the fresh surface.
    _run_script(repo, "coverage.py", ["--host-plan", "--engagement", str(eng)])
    # 2. coverage ledger — CREATE it only when absent; a rebuild over an existing ledger would clobber the
    #    attempted/findings_count progress the loop reads. (On resume it normally already exists.)
    if not (eng / "coverage_ledger.json").is_file():
        args = ["--plan", "--engagement", str(eng)]
        # EXPLICIT OPERATOR CI DIFF-SCOPE (C2): if ci_scope.py wrote runtime/diff_scope_signals.json, the
        # operator narrowed this run to the CHANGED surface — PREFER that restricted signal set and record the
        # scope provenance (explicit_operator_scope) so the recall/exhaustion gates know the out-of-scope
        # classes were operator-narrowed, never a silent cut. Else fall back to the recon signals.json. Absent
        # both → attempt-all (unchanged). (Defense-in-depth: launch._seed_coverage_ledger usually seeds first.)
        diff_sig = eng / "runtime" / "diff_scope_signals.json"
        sig = eng / "signals.json"
        if diff_sig.is_file():
            args += ["--signals", str(diff_sig),
                     "--scope-provenance", str(eng / "runtime" / "ci_scope.json")]
            emit(ui.info("diff-scope: planning the restricted CHANGED-surface class set from "
                         "runtime/diff_scope_signals.json (explicit operator scope — out-of-scope classes "
                         "recorded skipped-with-reason, never a silent recall cut)"))
        elif sig.is_file():
            args += ["--signals", str(sig)]
        _run_script(repo, "coverage.py", args)
    # 3. surface DRIFT across the resume boundary → re-convergence inbox (DELIVER 2). Diff this engagement's
    #    recon surface vs the baseline captured at the previous leg; route new/newly-reachable surface back.
    try:
        _surface_drift_step(repo, eng, emit=emit)
    except Exception:
        pass
    # 3b. WIRE RECONCILIATION: endpoints TOUCHED during the hunt (runtime/http_log.jsonl + proxy history)
    #     that were never recorded as surface — the mechanical backstop for the one VOLUNTARY seam (an
    #     executor that only NARRATED a new endpoint instead of emitting it). Fold the untracked delta into
    #     the re-convergence inbox so #4's fixpoint routes it + re-opens the classes. Idempotent (dedups vs
    #     inbox + ledger); best-effort — a missing script / log is a no-op.
    try:
        _run_script(repo, "surface_observed.py", ["--apply", "--engagement", str(eng)])
    except Exception:
        pass
    # 4. DETERMINISTIC RE-CONVERGENCE to a fixpoint (DELIVER 2): fold the mid-hunt discovery inbox (incl. #3's
    #    drift + #3b's wire reconciliation) into the ledgers, re-opening the classes the new signal/surface
    #    routes to, until convergence.
    try:
        _reconverge_to_fixpoint(repo, eng, emit=emit)
    except Exception:
        pass
    # 5. FLAG a skipped strategist re-rank (DELIVER 2): detect, record + warn — never gate.
    try:
        flag_strategist_rerank(eng, emit=emit)
    except Exception:
        pass
    # 6. OPERATOR STEERING (mid-run steering seam): fold the operator's steering inbox at the LEG BOUNDARY —
    #    mark the unconsumed records consumed and stage them for the continue-prompt's `_steering_clause`.
    #    ORDER + SURFACING only (a strategist re-rank input): it NEVER skips a class, lowers the recall floor,
    #    or pre-approves an exploit (approvals stay the sole gate). Best-effort; never gates/raises. Consuming
    #    here (never mid-turn) is what keeps it from racing the live --resume session.
    try:
        batch = consume_steering(eng)
        if batch:
            emit(ui.info(f"operator steering: folded {_plural(len(batch), 'directive')} into the next leg "
                         f"(ORDER + context for the strategist re-rank — never a skip / floor change / "
                         f"exploit approval)"))
    except Exception:
        pass
    # 6b. PRIOR-PROBE JOURNAL (advisory re-probe-order hint — the negative-work cache): stage the negatives
    #     an executor journaled on a PRIOR leg (routes it concluded negative/inconclusive but that were lost
    #     before `coverage.py --mark` landed) for the continue-prompt's `_probe_journal_clause`. ADVISORY
    #     ONLY — it lowers re-probe PRIORITY, never skips a route/class, never gates, never marks a ledger
    #     (it writes exactly runtime/probe_journal_active.json). Runs AFTER re-convergence (step 4) + the
    #     coverage pre-steps so `consume` sees the current outstanding set, and drops stale-scope / now-covered
    #     entries. Path-loaded so it degrades to a no-op when the module is absent; never raises.
    try:
        pj = _load_scripts_module(repo, "probe_journal.py", "rs_probe_journal")
        if pj is not None:
            groups = pj.consume(eng)
            if groups:
                emit(ui.info(f"prior-probe journal: staged {_plural(len(groups), 'group')} of recorded "
                             f"negatives as a re-probe ORDER hint for the next leg (never a skip / gate / "
                             f"coverage mark)"))
    except Exception:
        pass
    # 7. REASONING-PROVENANCE TRACE at the LEG BOUNDARY (V7): re-derive + persist runtime/reasoning_trace.json
    #    NOW (not only at close in __main__) so the belief store is LIVE across legs — the strategist's
    #    target_hypotheses.json beliefs overlay onto the intent nodes (prior/belief/status) and a thesis that
    #    cites a prior finding emits its derived_from edge, each refreshed as findings land. Strictly additive
    #    + overlay-only (writes no ledger, skips no class, lowers no floor) and best-effort — a write error is
    #    surfaced as one warning, never raised, never alters the loop outcome. Absent target_hypotheses.json ⇒
    #    the trace is byte-identical to the close-time one (no belief fields).
    try:
        tpath = reasoning_trace.write(eng, reasoning_trace.assemble(eng))
        emit(ui.info(f"reasoning trace refreshed at leg boundary: {tpath}"))
    except Exception as exc:  # noqa: BLE001 — surface, never abort the leg
        emit(ui.warn(f"reasoning trace: could not refresh runtime/reasoning_trace.json ({exc}) — "
                     f"the belief overlay will lag until the close-time emit"))


def annotate_record(record: dict, loop: "LoopResult") -> dict:
    """Overlay the loop's whole-run stop reason onto a diagnostics record so the OUTCOME is honest:
    a budget-truncated / max-invocation / stuck / blocked run is degraded (coverage partial), not
    'clean'. Leaves a cleanly completed, gate-clear run (reason==done, gate_rc==0) exactly as
    classify_outcome decided.

    Also BINDS the outcome to the post-run gate (fix #9): when the completion/coverage gate REFUSED the
    engagement (a non-zero `gate_rc` in the record — an open ledger / untested source surface /
    unreconciled candidate), a 'complete/clean' outcome must not be emitted. A would-be produced-findings
    / clean-tested outcome is downgraded to degraded-empty with the gate-refusal reason, so the console
    (which reads the latest run's outcome + degraded_reason) shows the refusal instead of a false green —
    a human/subagent swarm cannot narrate 'hardened' past an open gate."""
    # KEYSTONE B: persist the STRUCTURED, machine-readable loop stop-reason + the outstanding re-drivable
    # count onto the diagnostics run record, so the fleet supervisor + the solo --auto-resume wrapper + the
    # console BRANCH on a typed field instead of pattern-matching the prose `degraded_reason`. loop_reason is
    # one of runloop.LOOP_REASONS; redrivable is the count of categories still pending/blocked at stop.
    record["loop_reason"] = loop.reason if loop.reason in LOOP_REASONS else str(loop.reason)
    try:
        record["redrivable"] = int(getattr(loop, "pending_count", 0) or 0)
    except (TypeError, ValueError):
        record["redrivable"] = 0

    gate_rc = record.get("gate_rc")
    if isinstance(gate_rc, int) and gate_rc != 0 and record.get("outcome") in (
            diagnostics.PRODUCED, diagnostics.CLEAN):
        note = ("the completion/coverage gate REFUSED this engagement (open ledger / untested source "
                "surface / unreconciled candidate) — findings may exist but the audit is NOT report-ready; "
                "run `redstrike verify <eng>` for the gate ledger")
        prior = str(record.get("degraded_reason") or "").strip()
        record["outcome"] = diagnostics.DEGRADED
        record["degraded_reason"] = f"{prior} · {note}" if prior else note

    # Per-leg cause capture: surface EVERY leg attempt's own outcome (rc / subtype / cost / tool_calls
    # / first-exception) so a failing NON-final leg's cause survives — previously only the last leg's
    # RunSummary was kept. Attached whenever the loop captured any legs (new autonomous path only).
    if getattr(loop, "legs", None):
        record["legs"] = list(loop.legs)
    if getattr(loop, "cost_attribution", None):
        record["cost_attribution"] = dict(loop.cost_attribution)

    if loop.reason == DONE:
        return record
    if record.get("outcome") == diagnostics.PRODUCED:
        return record
    # An unrecoverable engine crash is a FAILED run (distinct from degraded-empty): the run did not
    # complete because the ENGINE died, not because the surface was empty or the breaker tripped. Carry
    # the captured crash cause and do NOT let the generic stop_detail downgrade it to degraded.
    if loop.reason == ENGINE_CRASH:
        record["outcome"] = diagnostics.FAILED
        if loop.stop_detail:
            record["degraded_reason"] = loop.stop_detail
        return record
    if loop.stop_detail:
        record["outcome"] = diagnostics.DEGRADED
        record["degraded_reason"] = loop.stop_detail
    return record


# --- loop result -------------------------------------------------------------
@dataclass
class LoopResult:
    result: RunResult                 # combined: last leg's summary, cumulative cost, first→last bounds
    invocations: int = 0
    cumulative_cost: float = 0.0
    reason: str = DONE
    stop_detail: str | None = None
    budgets: list = field(default_factory=list)   # the --max-budget-usd passed to each leg
    pending_count: int = 0
    legs: list = field(default_factory=list)      # per-attempt cause capture (diagnostics.leg_record)
    cost_attribution: dict = field(default_factory=dict)  # budget cost/token breakdown (by model/shard/role/kind)
    budget_policy: dict = field(default_factory=dict)     # budget applied budget policy (task cap / reserve)


def _cost_of(res) -> float:
    s = getattr(res, "summary", None)
    try:
        return float(getattr(s, "cost_usd", 0.0) or 0.0)
    except (TypeError, ValueError):
        return 0.0


def _gate_done(gate_verify, repo: Path, eng_dir: Path) -> bool:
    """Completion check — fail-safe: any throw means 'cannot confirm done', so the caps and the
    no-progress breaker remain the backstops rather than the loop crashing."""
    try:
        return gate_verify(repo, eng_dir) == 0
    except Exception:
        return False


def _plural(n: int, word: str) -> str:
    return f"{n} {word}" + ("" if n == 1 else "s")


# --- single-leg execution + crash recovery -----------------------------------
# WAVE-2 SEAM — the atomic engine-leg primitives shared by the single-session resumer (`drive`) and the
# multi-process worker pool (`drive_pool`). Wave 2 shipped 2a (the in-process multi-model hunter swarm: the
# orchestrator SKILL fans executors out as concurrent `Agent`/Task subagents per rank wave, §2b, with the
# resume legs ordered by hunt_plan rank — see `continue_prompt`) AND 2b (this module's `drive_pool`: an
# N-PROCESS scheduler that runs several `claude -p` legs at once — one SHARD per `--shard-models` entry,
# each on its own model + its own session — for a cheap model-diversity pass that raises recall). Both are
# built on these two primitives: `_execute_leg` is the ATOMIC unit of engine work (the per-shard call a pool
# fans out) and `_run_leg` wraps it with the rc-branching / bounded-retry / resume-fallback that every shard
# reuses for free. Keep them factored OUT of `drive`/`drive_pool` — do NOT inline them back: `drive` composes
# `_run_leg` across resumed legs of ONE session; `drive_pool` composes it across concurrent shards. The
# post-leg/post-wave completion contract is itself factored into `_decide_stop` so the two drivers can never
# diverge on when the engagement is DONE / blocked / stuck.

@dataclass
class _LegOutcome:
    """The result of running ONE logical leg (its first attempt plus any crash retries / fallback)."""
    res: object                                 # RunResult of the FINAL attempt (success or last crash)
    crashed: bool = False                       # True iff rc!=0 after retries + fallback were exhausted
    cost: float = 0.0                           # total cost across every attempt in this logical leg
    attempts: list = field(default_factory=list)  # one diagnostics.leg_record per attempt
    reseeded: bool = False                      # the fresh-session fallback was used
    cause: str | None = None                    # short human crash cause when `crashed`


def _execute_leg(engine, prep, repo: Path, eng_dir: Path, *, prompt: str, resume: bool,
                 extra_allow: list, max_turns: int, leg_budget: float, audit: Path,
                 model: str | None = None):
    """Build + run EXACTLY ONE engine leg; return its ``RunResult``. The atomic unit of engine work
    (see the WAVE-2 SEAM note above — this is what the worker pool calls per shard).

    ``model`` routes THIS leg to a specific engine model (a pool shard's own model). It is forwarded to
    ``build_invocation`` ONLY when set, so the single-session ``drive`` path (which never supplies one)
    calls ``build_invocation`` with the EXACT same arguments as before — no behavior change, and an engine
    double whose ``build_invocation`` has no ``model`` kwarg stays compatible."""
    kwargs = dict(mode="autonomous", allow=extra_allow, max_turns=max_turns,
                  max_budget=leg_budget, resume=resume)
    if model is not None:
        kwargs["model"] = model
    inv = engine.build_invocation(prep, repo, prompt, **kwargs)
    return engine.run(prep, eng_dir, inv, mode="autonomous", audit=audit)


def _reseed_session(prep, eng_dir: Path, *, note: str | None = None) -> str | None:
    """Mint a FRESH `claude` session id for the resume-failure fallback and record it as the new resume
    anchor. Returns the new id (None if it can't be set). The engagement STATE is already on disk
    (ledgers / findings), so a brand-new session seeded by the continue-prompt rebuilds context — this
    is how we recover from an un-resumable session (the common `--resume` crash cause). Best-effort:
    the in-memory `prep.session_id` is authoritative for THIS process; persisting session.json just
    lets a later operator `--resume` target the working session."""
    try:
        new_id = str(uuid.uuid4())
        prep.session_id = new_id
    except Exception:
        return None
    try:
        sf = Path(eng_dir) / "runtime" / "session.json"
        sf.parent.mkdir(parents=True, exist_ok=True)
        sf.write_text(json.dumps({
            "session_id": new_id,
            "created": _dt.datetime.now(_dt.timezone.utc).isoformat(),
            "note": (note or "reseeded by runloop after a resume-leg crash (un-resumable-session fallback)"),
        }, indent=2) + "\n", encoding="utf-8")
    except Exception:
        pass
    return new_id


def _run_leg(engine, prep, repo: Path, eng_dir: Path, *, prompt: str, resume: bool,
             extra_allow: list, max_turns: int, audit: Path, engagement_id: str,
             cost_so_far: float, max_budget_usd: float, crash_retries: int,
             sleep, backoff: float, model: str | None = None) -> _LegOutcome:
    """Run ONE logical leg, BRANCHING ON ``rc`` so an engine CRASH is handled on its own path and can
    no longer masquerade as a no-progress stall:

      1. run the leg once (`_execute_leg`);
      2. while it CRASHED (rc!=0), RETRY up to ``crash_retries`` times with linear backoff — each
         attempt's cost still counts toward the global budget, and a retry is skipped once the
         remaining budget can no longer afford one;
      3. if a RESUME leg is still crashing after its retries, try ONE fresh `--session-id` leg seeded
         by the continue-prompt + the on-disk ledgers (state is persisted) — the un-resumable-session
         recovery;
      4. capture EVERY attempt's cause into ``attempts`` so a failing NON-final attempt is never lost.

    Returns a ``_LegOutcome``; ``crashed`` is True only when the leg could not be made to run."""
    out = _LegOutcome(res=None)

    def _remaining() -> float:
        return max_budget_usd - cost_so_far - out.cost

    def _attempt(p: str, r: bool, kind: str, attempt_no: int):
        leg_budget = max(_remaining(), BUDGET_FLOOR)
        res = _execute_leg(engine, prep, repo, eng_dir, prompt=p, resume=r,
                           extra_allow=extra_allow, max_turns=max_turns,
                           leg_budget=leg_budget, audit=audit, model=model)
        cost = _cost_of(res)
        out.cost += cost
        out.res = res
        out.attempts.append(diagnostics.leg_record(
            attempt=attempt_no, kind=kind, rc=getattr(res, "rc", 0), cost=cost,
            summary=getattr(res, "summary", None)))
        return res

    def _crashed(res) -> bool:
        return getattr(res, "rc", 0) not in (0, None)

    def _session_collision(res) -> bool:
        s = getattr(res, "summary", None)
        return bool(s and "already in use" in getattr(s, "non_json_sample", ""))

    # attempt 1 — the leg as asked (resume or fresh initial)
    res = _attempt(prompt, resume, "resume" if resume else "initial", 1)

    # session-ID collision: the engine rejected a session ID another process already holds.
    # Reseed immediately and retry once instead of burning all retries on the same stale ID.
    if _crashed(res) and _session_collision(res) and _remaining() > BUDGET_FLOOR:
        if _reseed_session(prep, eng_dir, note="reseeded after session-ID collision") is not None:
            out.reseeded = True
            res = _attempt(prompt if not resume else continue_prompt(engagement_id, eng_dir),
                           False, "session-collision-recovery", len(out.attempts) + 1)

    # bounded retries with backoff, while it keeps crashing and the budget still affords one
    n = 0
    while _crashed(res) and n < crash_retries and _remaining() > BUDGET_FLOOR:
        n += 1
        # Always reseed before a retry: the previous attempt may have registered the session
        # ID in the engine's global registry before crashing (even without an explicit
        # "already in use" error — a 0-tool rc=1 crash means the session started and died).
        _reseed_session(prep, eng_dir, note=f"reseeded before retry {n}")
        try:
            sleep(backoff * n)
        except Exception:
            pass
        res = _attempt(prompt, False, "retry", len(out.attempts) + 1)

    # resume-failure fallback: a RESUME leg still crashing → ONE fresh --session-id leg seeded by the
    # continue-prompt (state is already persisted on disk). Only for resume legs; a fresh initial leg
    # that crashes has no session to fall back from.
    if _crashed(res) and resume and _remaining() > BUDGET_FLOOR:
        if _reseed_session(prep, eng_dir) is not None:
            out.reseeded = True
            res = _attempt(continue_prompt(engagement_id, eng_dir), False,
                           "resume-fallback", len(out.attempts) + 1)

    out.crashed = _crashed(res)
    if out.crashed:
        out.cause = diagnostics.leg_cause(out.attempts[-1] if out.attempts else None)
    return out


def _decide_stop(repo: Path, eng_dir: Path, *, gate_verify, prev: "Snapshot | None",
                 cur: "Snapshot", stalls: int, transport_stalls: int = 0) -> tuple[str | None, int, int]:
    """The SHARED post-leg / post-wave completion+stop decision, factored out so the single-session
    ``drive`` and the concurrent ``drive_pool`` evaluate the completion contract IDENTICALLY — one copy,
    no divergence. Given the freshly-written engagement state (read via ``eng_dir``) plus this leg/wave's
    ``cur`` snapshot and the previous ``prev``, return ``(reason, stalls, transport_stalls)``:

      * ``reason`` is a terminal stop reason (``DONE`` / ``BLOCKED_ON_TRANSPORT`` / ``BLOCKED_ON_APPROVAL``
        / ``NO_PROGRESS``) or ``None`` to keep looping;
      * ``stalls`` is the updated consecutive-no-progress count the caller carries forward;
      * ``transport_stalls`` is the updated consecutive-BLOCKED-leg count (drives the pre-leg backoff + shard
        reduction the caller applies BEFORE the next leg, and this breaker).

    It deliberately does NOT handle an engine crash (the caller branches on rc / crash BEFORE calling this)
    nor the hard ceilings (budget / max-invocations / wall-clock, checked before each new leg/wave). The
    order: DONE first (gate clear AND nothing re-drivable — a gate that merely PASSES while categories are
    still `blocked` is NOT finished — AND no accepted FEEDER finding is still unchained), then the 403/429
    TRANSPORT circuit breaker (consecutive legs whose overall block_rate is high mean we are resuming BLIND
    into an estate-wide block — stop rather than burn budget), then blocked-on-approval, then the two-strike
    no-progress breaker.

    The transport breaker is ADAPT-TIMING ONLY and honors the ABSOLUTE INVARIANT: it never skips, gates, or
    marks a category covered. On BLOCKED_ON_TRANSPORT every category stays exactly as re-drivable as before
    (pending/blocked), so coverage is simply "partial" — identical in kind to budget-exhausted — and a
    `--resume` once the egress/WAF cools picks the work straight back up. The chain-pending set is BOUNDED (a
    feeder drops once chaining is attempted), and an engine that never runs the chainer simply makes no
    progress and is caught by the breaker below."""
    if (_gate_done(gate_verify, repo, eng_dir)
            and not redrivable_ids(read_ledger(eng_dir))
            and not chain_pending_ids(eng_dir)):
        return DONE, stalls, transport_stalls
    # 403/429 circuit breaker: count consecutive legs whose overall block_rate is high; trip after the
    # limit so the loop stops instead of resuming blind. The pre-leg backoff between legs (applied by the
    # caller) gives the egress a chance to recover first — a transient spike clears the counter.
    blocked = cur.block_rate >= TRANSPORT_HIGH_BLOCK_RATE
    transport_stalls = transport_stalls + 1 if blocked else 0
    if transport_stalls >= _transport_stall_limit():
        return BLOCKED_ON_TRANSPORT, stalls, transport_stalls
    progressed = made_progress(prev, cur)
    if pending_approvals_count(eng_dir) and not progressed:
        return BLOCKED_ON_APPROVAL, stalls, transport_stalls
    stalls = stalls + 1 if not progressed else 0
    if stalls >= STALL_LIMIT:
        return NO_PROGRESS, stalls, transport_stalls
    return None, stalls, transport_stalls


def _scope_misconfig_result(eng_dir: Path, fix: str, *, emit) -> LoopResult:
    """Build the fail-FAST LoopResult for a non-redrivable scope/config misconfig (D5b): surface the exact
    fix loudly and return a SCOPE_MISCONFIG LoopResult WITHOUT spending a single leg. Shared by drive /
    drive_pool so both honour the same hard stop."""
    emit(ui.err(fix))
    now_iso = _dt.datetime.now(_dt.timezone.utc).isoformat()
    pending_count = len(redrivable_ids(read_ledger(eng_dir)))
    detail = loop_degraded_reason(
        SCOPE_MISCONFIG, invocations=0, cumulative_cost=0.0, max_budget=0.0,
        pending_count=pending_count, pending_approvals=0)
    combined = RunResult(rc=2, summary="", started=now_iso, ended=now_iso)
    return LoopResult(result=combined, invocations=0, cumulative_cost=0.0,
                      reason=SCOPE_MISCONFIG, stop_detail=detail, pending_count=pending_count)


def _make_model_pool(model_pool, eng_dir: Path):
    """Build/return a persistent ModelPool from ``model_pool`` (None | list[dict] | spec str |
    ModelPool). Entries are validated at the CLI; the state file lives in the engagement runtime."""
    if model_pool is None:
        return None
    if isinstance(model_pool, llmpool.ModelPool):
        return model_pool
    entries = llmpool.parse_pool_spec(model_pool) if isinstance(model_pool, str) else list(model_pool or [])
    if not entries:
        return None
    return llmpool.ModelPool(entries, state_path=Path(eng_dir) / "runtime" / "llm_pool_state.json")


def _pool_entry_model(entry, controller, emit) -> tuple[str | None, list]:
    """Apply a pool entry's provider env and return (model_arg, warnings) for the engine invocation.
    Native anthropic returns the model slug on argv (no env mutation); third-party applies its env plan
    and returns None when aliases are suppressed (the env ANTHROPIC_MODEL drives the model)."""
    if not entry:
        return None, []
    try:
        model_arg, warns = controller.apply(entry)
    except Exception as e:  # noqa: BLE001 -- a provider-env hiccup must not crash the loop before failover
        emit(ui.warn(f"model pool: provider env for {llmpool.entry_key(entry)} failed ({type(e).__name__}); "
                     f"passing the model slug directly"))
        return entry.get("model"), []
    return model_arg, list(warns or [])


def _pool_failure_text(outcome) -> str:
    """Best-effort failure text from a crashed leg outcome (leg cause + result subtype/stop/error) for
    failure classification/cooldown; secrets are never included."""
    try:
        cause = diagnostics.leg_cause(outcome.attempts[-1] if getattr(outcome, "attempts", None) else None)
    except Exception:
        cause = "engine crashed"
    parts = [str(getattr(outcome, "cause", "") or ""), cause]
    s = getattr(getattr(outcome, "res", None), "summary", None)
    for k in ("subtype", "stop_reason", "result_text"):
        v = getattr(s, k, "") if s is not None else ""
        if v:
            parts.append(str(v)[:200])
    return " | ".join(p for p in parts if p)[:400]


def _resolve_state_db(state_db) -> str | None:
    """Explicit --state-db value, else REDSTRIKE_STATE_DB env; None/falsy disables the shared store."""
    v = state_db if state_db is not None else os.environ.get(state_store.ENV_DB, "")
    v = str(v or "").strip()
    return v or None


def _build_context_policy(context_mode, token_threshold, reset_every, emit):
    try:
        return handoffmod.build_context_policy(context_mode, token_threshold, reset_every)
    except ValueError as e:
        emit(ui.warn(f"context policy: {e} -- using resume mode"))
        return handoffmod.ContextPolicy()


def _leg_tokens(outcome) -> int:
    """Total tokens_in + tokens_out across a logical leg's attempts (0 when not reported)."""
    total = 0
    for rec in getattr(outcome, "attempts", None) or []:
        if isinstance(rec, dict):
            total += int(rec.get("tokens_in") or 0) + int(rec.get("tokens_out") or 0)
    return total


def _build_and_write_handoff(eng_dir, engagement_id, *, leg_index, policy, decision, session_id,
                             budget, state_db, emit=None):
    """Optionally sync the shared SQLite store, build the compact handoff + write handoff.json/md
    (+ context_policy.json). Best-effort: a handoff failure never breaks a leg. Returns the doc|None."""
    prior = None
    if state_db:
        try:
            state_store.sync_engagement(eng_dir, db_path=state_db)
            prior = state_store.prior_knowledge(eng_dir, db_path=state_db)
        except Exception as e:  # noqa: BLE001
            if emit:
                emit(ui.warn(f"state store: sync skipped ({type(e).__name__})"))
    try:
        hdoc = handoffmod.build_handoff(
            eng_dir, engagement_id=engagement_id, leg_index=leg_index,
            context_mode=policy.mode, fresh=bool(decision.get("fresh")),
            fresh_reason=str(decision.get("reason") or ""), session_id=session_id,
            budget=budget, prior_knowledge=prior)
        handoffmod.write_handoff(eng_dir, hdoc, policy=policy)
        return hdoc
    except Exception:  # noqa: BLE001
        return None


def drive(engine, prep, repo: Path, eng_dir: Path, *, first_prompt: str, extra_allow: list,
          max_turns: int, max_budget_usd: float, first_resume: bool, audit: Path,
          engagement_id: str, gate_verify=None, emit=None, now=None, sleep=None,
          model: str | None = None, task_budget_usd: float | None = None,
          reserve_usd: float | None = None, model_pool=None,
          prefer_cheap: bool = False, context_mode: str | None = None,
          context_token_threshold: int | None = None, context_reset_every: int | None = None,
          state_db: str | None = None) -> LoopResult:
    """Run the autonomous engagement to completion across resumed legs. Builds + runs the first
    invocation (honoring an operator ``first_resume``), then resumes the stable session with a
    fresh continue-prompt each time until the completion contract or a ceiling trips. Returns a
    ``LoopResult`` whose ``result`` reflects the WHOLE run (last leg's summary, cumulative cost,
    first start → last end) for the single post-run gate + diagnostics pass.

    Each leg is run through ``_run_leg``, which BRANCHES ON ``rc``: a CRASHED leg (rc!=0) is retried
    with backoff and (for a resume leg) recovered via a fresh-session fallback; only an unrecoverable
    crash ends the loop, with an honest ``engine-crash`` reason — never a masquerading ``no-progress``.
    ``sleep`` is injectable for tests (defaults to ``time.sleep`` for the retry backoff)."""
    gate_verify = gate_verify or gatemod.verify
    emit = emit or (lambda line: print(line))
    monotonic = now or time.monotonic
    sleep = sleep or time.sleep

    max_invocations = max(1, _env_int("REDSTRIKE_MAX_INVOCATIONS", DEFAULT_MAX_INVOCATIONS))
    max_wall = _env_float("REDSTRIKE_MAX_WALL_SECONDS", DEFAULT_MAX_WALL_SECONDS)
    crash_retries = max(0, _env_int("REDSTRIKE_CRASH_RETRIES", DEFAULT_CRASH_RETRIES))
    backoff = max(0.0, _env_float("REDSTRIKE_RETRY_BACKOFF_SECONDS", RETRY_BACKOFF_SECONDS))
    deadline = monotonic() + max_wall
    policy = costguard.build_policy(
        max_budget_usd, task_budget_usd=task_budget_usd, reserve_usd=reserve_usd,
        floor=BUDGET_FLOOR, reserve_frac=BUDGET_RESERVE_FRAC)
    pool = _make_model_pool(model_pool, eng_dir)
    pool_ctl = llmpool.PoolEnvController() if pool is not None else None
    _pool_warned = False
    ctx_policy = _build_context_policy(context_mode, context_token_threshold,
                                       context_reset_every, emit)
    state_db_eff = _resolve_state_db(state_db)
    session_legs = 0
    session_tokens = 0

    cumulative_cost = 0.0
    invocations = 0
    stalls = 0
    transport_stalls = 0
    budgets: list[float] = []
    legs: list[dict] = []
    prev: Snapshot | None = None
    last_res = None
    started_first = ""
    reason = DONE
    crash_cause: str | None = None

    # --- NON-redrivable scope/config preflight (D5b): fail FAST before spending a single leg -------------
    # A genuine scope misconfig (a path in the host-only `domains` field) makes the scope gate DENY every
    # active request → degraded-empty → the loop re-drives the SAME unfixable blocker ~3x (~$8 wasted). Catch
    # it here, surface the EXACT fix, and return a terminal SCOPE_MISCONFIG LoopResult without entering the loop.
    _misconfig = scope_config_stop(eng_dir)
    if _misconfig:
        return _scope_misconfig_result(eng_dir, _misconfig, emit=emit)

    while True:
        # --- hard ceilings, checked before each NEW leg (the first leg always runs) ---
        if invocations > 0:
            remaining = max_budget_usd - cumulative_cost
            if remaining <= BUDGET_FLOOR:
                reason = BUDGET_EXHAUSTED
                break
            if invocations >= max_invocations:
                reason = MAX_INVOCATIONS
                break
            if monotonic() >= deadline:
                reason = WALL_CLOCK
                break

        # --- build + run one leg, branching on rc (crash recovery: retry + resume-fallback) ---
        remaining = max_budget_usd - cumulative_cost
        leg_budget = policy.leg_budget(remaining)
        selected_entry = None
        active_model = model
        if pool is not None:
            try:
                selected_entry = pool.select(prefer_cheap=prefer_cheap)
            except Exception:
                selected_entry = None
            if selected_entry is None:
                reason = ENGINE_CRASH
                crash_cause = ("model pool exhausted: every entry is in cooldown after failed attempts "
                               "(inspect/clear runtime/llm_pool_state.json to retry)")
                break
            active_model, pwarns = _pool_entry_model(selected_entry, pool_ctl, emit)
            if pwarns and not _pool_warned:
                _pool_warned = True
                for w in pwarns:
                    emit(ui.warn(f"model pool: {w}"))
        ctx_dec = handoffmod.plan_context(
            leg_index=invocations, session_legs=session_legs, session_tokens=session_tokens,
            first_resume=first_resume, policy=ctx_policy)
        if ctx_dec.get("fresh"):
            _reseed_session(prep, eng_dir,
                            note="fresh-context session seeded from runtime/handoff.json (context context policy)")
            session_legs = 0
            session_tokens = 0
            resume = False
        else:
            resume = bool(ctx_dec.get("resume"))
        hdoc = _build_and_write_handoff(
            eng_dir, engagement_id, leg_index=invocations + 1, policy=ctx_policy,
            decision=ctx_dec, session_id=getattr(prep, "session_id", None),
            budget={"spent_usd": round(cumulative_cost, 6),
                    "remaining_usd": round(max(0.0, max_budget_usd - cumulative_cost), 6),
                    "max_budget_usd": max_budget_usd, "reserve_usd": policy.reserve_usd,
                    "wrap_up": policy.wrap_up(remaining)},
            state_db=state_db_eff, emit=emit)
        if invocations == 0:
            prompt = first_prompt
            if policy.wrap_up(remaining):
                prompt = first_prompt + budget_pressure_clause(remaining, max_budget_usd,
                                                               reserve_usd=policy.reserve_usd)
        else:
            # TRANSPORT block-adaptation (DELIVER 1): if the prior leg(s) hit a high block rate, COOL OFF
            # before spending another leg — pre-leg exponential backoff gives the throttling egress IP / WAF
            # window a chance to recover before we resume (the breaker in _decide_stop stops us if it doesn't).
            if transport_stalls > 0:
                _apply_pre_leg_backoff(eng_dir, transport_stalls, sleep, emit)
            # deterministic plan pre-steps (#4 + DELIVER 2): ensure the ledgers the continue-prompt (hunt_plan
            # ordering) + the completeness gates read are present/current AND re-converged BEFORE we build the
            # resume prompt — don't rely on the model to have run them. Best-effort; never fails the leg.
            try:
                run_plan_steps(repo, eng_dir, emit=emit)
            except Exception:
                pass
            # host-scheduling seam (DELIVER 3): order/sample the hosts when a host_plan exists (empty clause
            # otherwise). ORDER + depth only — every host still owes its full class coverage.
            prompt = (continue_prompt(engagement_id, eng_dir) + host_focus_clause(eng_dir)
                      + budget_pressure_clause(max_budget_usd - cumulative_cost, max_budget_usd,
                                               reserve_usd=policy.reserve_usd))
        if ctx_dec.get("fresh") and isinstance(hdoc, dict):
            prompt = prompt + handoffmod.handoff_clause(hdoc)
        budgets.append(leg_budget)
        # KEYSTONE A: stamp the model this executor leg ACTUALLY dispatched into runtime/model_ledger.json
        # (best-effort; skips when the model can't be resolved). Every leg auto-populates the ledger so
        # cross-model diversity / routing-$ is a MEASURED fact, not an assertion that relied on prose.
        record_leg_model(repo, eng_dir, active_model, role="executor",
                         agent_id=f"leg-{invocations + 1}", engine=type(engine).__name__,
                         session_id=getattr(prep, "session_id", None), prompt=prompt)
        outcome = _run_leg(
            engine, prep, repo, eng_dir, prompt=prompt, resume=resume, extra_allow=extra_allow,
            max_turns=max_turns, audit=audit, engagement_id=engagement_id,
            cost_so_far=cumulative_cost, max_budget_usd=cumulative_cost + leg_budget,
            crash_retries=crash_retries, sleep=sleep, backoff=backoff, model=active_model,
        )
        invocations += 1
        res = outcome.res
        if not started_first:
            started_first = getattr(res, "started", "") or ""
        last_res = res
        cumulative_cost += outcome.cost
        dispatched_model = active_model or (
            (selected_entry or {}).get("model") if isinstance(selected_entry, dict) else None)
        if not dispatched_model:
            try:
                dispatched_model = _resolve_leg_model(None)[0]
            except Exception:
                dispatched_model = None
        for rec in outcome.attempts:
            rec.setdefault("role", "executor")
            rec["model"] = dispatched_model
        legs.extend(outcome.attempts)
        session_legs += 1
        session_tokens += _leg_tokens(outcome)

        # --- rc branch: an UNRECOVERABLE engine crash ends the loop honestly (never "no-progress") ---
        if outcome.crashed:
            if pool is not None and selected_entry is not None:
                fail_txt = _pool_failure_text(outcome)
                pstate = pool.note_failure(selected_entry, fail_txt)
                nxt = pool.select(prefer_cheap=prefer_cheap)
                if nxt is not None:
                    emit(ui.warn(
                        f"model pool failover: {llmpool.entry_key(selected_entry)} failed "
                        f"({pstate.get('last_failure_kind') or 'crash'}; cooldown "
                        f"{round(float(pstate.get('cooldown_until', 0)) - time.time(), 1)}s) -> "
                        f"next healthy {llmpool.entry_key(nxt)}"))
                    continue
                reason = ENGINE_CRASH
                crash_cause = (f"model pool exhausted after {llmpool.entry_key(selected_entry)} failed: "
                               f"{fail_txt}")
                break
            reason = ENGINE_CRASH
            crash_cause = outcome.cause
            break
        if pool is not None and selected_entry is not None:
            pool.note_success(selected_entry)

        # --- completion / stop decisions (the shared completion contract — see _decide_stop) ---
        # DONE only when the gate is clear AND no re-drivable work (pending OR blocked) remains. A gate
        # that PASSES while categories are still `blocked` (e.g. non-destructive detection an over-cautious
        # engine mislabeled "approval-gated") is NOT a finished engagement — keep resuming so the
        # continue-prompt drives those categories to actually run.
        cur = snapshot(eng_dir, res)
        stop, stalls, transport_stalls = _decide_stop(
            repo, eng_dir, gate_verify=gate_verify, prev=prev, cur=cur, stalls=stalls,
            transport_stalls=transport_stalls)
        if stop is not None:
            reason = stop
            break

        prev = cur
        outstanding_now = len(redrivable_ids(read_ledger(eng_dir)))
        emit(ui.info(f"invocation {invocations} complete · {_plural(outstanding_now, 'category')} "
                     f"still outstanding · {_plural(cur.findings, 'finding')} so far · "
                     f"${cumulative_cost:.4f} of ${max_budget_usd:.2f} used · resuming…"))

    # --- audit close: reconcile the ledgers + materialize the report so the completeness gates can SEE the
    #     engagement before the single post-run gate runs (fix: the gates ran dark when reporting was
    #     skipped and a hunter swarm wrote findings directly). Best-effort; never alters the loop outcome. ---
    try:
        close_artifacts(repo, eng_dir, emit=emit)
    except Exception:
        pass

    # --- combine the legs into one whole-run result for the single gate + diagnostics pass ---
    pending_count = len(redrivable_ids(read_ledger(eng_dir)))
    n_approvals = pending_approvals_count(eng_dir)
    _block_rate, _worst, _waf = _transport_detail(eng_dir)
    detail = loop_degraded_reason(
        reason, invocations=invocations, cumulative_cost=cumulative_cost,
        max_budget=max_budget_usd, pending_count=pending_count, pending_approvals=n_approvals,
        crash_cause=crash_cause, block_rate=_block_rate, worst_host=_worst, waf=_waf,
        transport_stalls=transport_stalls,
    )

    final_summary = getattr(last_res, "summary", None)
    if final_summary is not None and not isinstance(final_summary, str):
        try:
            final_summary.cost_usd = cumulative_cost   # the whole-run cost, not just the last leg
        except Exception:
            pass
    combined = RunResult(
        rc=getattr(last_res, "rc", 0),
        summary=(final_summary if final_summary is not None else ""),
        started=started_first or getattr(last_res, "started", "") or "",
        ended=getattr(last_res, "ended", "") or _dt.datetime.now(_dt.timezone.utc).isoformat(),
    )

    # --- final whole-run summary line ---
    emit(ui.rule("autonomous loop complete"))
    line = (f"{_plural(invocations, 'invocation')} · ${cumulative_cost:.4f} total · "
            f"{_plural(pending_count, 'category')} still outstanding · {reason}")
    emit((ui.ok if reason == DONE else ui.warn)(line))
    if detail:
        emit(ui.warn(detail))

    attribution = costguard.attribute_costs(legs, findings=_findings_total(eng_dir))
    costguard.write_cost_attribution(eng_dir, attribution, policy=policy, reason=reason,
                                     spent=cumulative_cost)
    if state_db_eff:
        try:
            state_store.sync_engagement(eng_dir, db_path=state_db_eff)
        except Exception:
            pass
    return LoopResult(
        result=combined,
        invocations=invocations,
        cumulative_cost=cumulative_cost,
        reason=reason,
        stop_detail=detail,
        budgets=budgets,
        pending_count=pending_count,
        legs=legs,
        cost_attribution=attribution,
        budget_policy=policy.to_dict(),
    )


# --- Wave-2 (2b) multi-process worker-pool scheduler --------------------------
# `drive` resumes ONE session leg-after-leg; `drive_pool` fans several `claude -p` legs out AT ONCE — one
# shard per `--shard-models` entry, each on its own model — and joins them into a WAVE, then runs the SAME
# completion contract (`_decide_stop`) on the joined on-disk state, wave after wave, until it (or a ceiling)
# trips. See the WAVE-2 SEAM note above the single-leg primitives it composes.

def shard_model_list(shard_models) -> list[str]:
    """Normalize a ``--shard-models`` spec (a list/tuple, or a comma string) into a clean list of model ids,
    trimming whitespace and dropping blanks. The CLI dispatches on the LENGTH: ``> 1`` entries ⇒ the
    concurrent pool (``drive_pool``), otherwise the single-session ``drive`` — so no / one shard-model is
    byte-for-byte the legacy path."""
    if isinstance(shard_models, (list, tuple)):
        parts = [str(x).strip() for x in shard_models]
    else:
        parts = [p.strip() for p in str(shard_models or "").split(",")]
    return [p for p in parts if p]


def _tool_calls_of(res) -> int:
    """Per-leg tool-call count from a RunResult's RunSummary (0 when absent/garbage) — summed across a
    wave's shards to feed the no-progress breaker the same signal ``snapshot`` gives the single path."""
    s = getattr(res, "summary", None)
    try:
        return int(getattr(s, "tool_calls", 0) or 0)
    except (TypeError, ValueError):
        return 0


@dataclass
class _ShardResult:
    """One shard's outcome within a wave: its index, the model it ran on, the ``_LegOutcome`` it produced
    (or None if the worker itself raised before producing one), and any worker-level exception captured so a
    crashing shard can never take down the pool."""
    idx: int
    model: str | None
    outcome: object = None            # _LegOutcome, or None when the worker raised before producing one
    error: BaseException | None = None
    session_id: str | None = None     # the session id the shard's FINAL attempt used — carried back so the
                                      # pool can REUSE it (per-shard --resume) next wave (or pick up a reseed)

    @property
    def crashed(self) -> bool:
        """A shard crashed when its worker raised, or its leg could not be made to run (rc!=0 after retries +
        fallback). A shard that produced a clean final attempt did NOT crash."""
        if self.error is not None or self.outcome is None:
            return True
        return bool(getattr(self.outcome, "crashed", False))

    @property
    def cost(self) -> float:
        return float(getattr(self.outcome, "cost", 0.0) or 0.0) if self.outcome is not None else 0.0


def drive_pool(engine, prep, repo: Path, eng_dir: Path, *, first_prompt: str, extra_allow: list,
               max_turns: int, max_budget_usd: float, first_resume: bool, audit: Path,
               engagement_id: str, shard_models, gate_verify=None, emit=None, now=None, sleep=None,
               executor_factory=None, task_budget_usd: float | None = None,
               reserve_usd: float | None = None, context_mode: str | None = None,
               context_token_threshold: int | None = None, context_reset_every: int | None = None,
               state_db: str | None = None) -> LoopResult:
    """Run the autonomous engagement to completion as CONCURRENT per-model SHARDS — the Wave-2 (2b)
    multi-process worker pool. Where ``drive`` resumes ONE session leg after leg, ``drive_pool`` fans several
    ``claude -p`` legs out at once (one per ``shard_models`` entry, each on its own model), joins them into a
    WAVE, then runs the SAME post-wave completion contract as ``drive`` (``_decide_stop``) on the joined
    on-disk state — wave after wave until that contract or a ceiling trips. Returns a ``LoopResult`` of the
    exact shape ``drive`` returns, for the one post-run gate + diagnostics pass.

    CONCURRENCY MODEL
      Each shard is an independent engine leg run on a thread (``concurrent.futures.ThreadPoolExecutor`` by
      default; injectable via ``executor_factory`` for tests). Threads are the right fit — NOT processes —
      because every leg BLOCKS on a ``claude -p`` SUBPROCESS: the GIL is released during that wait, so N
      threads give true process-level parallelism with none of ``ProcessPoolExecutor``'s pickling/spawn
      overhead. Each shard reuses ``_run_leg``, so it inherits the same rc-branching + bounded crash-retry +
      resume-fallback a single leg gets.

    CRASH ISOLATION
      Every shard runs inside a try/except in its worker, so a shard that raises or whose leg can't be made
      to run is recorded as a crashed shard while the OTHERS are unaffected. A WAVE is an ``engine-crash``
      only when EVERY shard crashed (genuinely no progress) — a single crashed shard whose work the others
      covered is NOT a whole-run failure (the module's honest-reason discipline).

    PER-SHARD SESSION (REUSED across waves — the prompt-cache win)
      Concurrent shards CANNOT share one ``--resume`` session or one ``prep.session_id`` (and
      ``_reseed_session`` MUTATES ``prep.session_id``), so each shard gets a SHALLOW-CLONED ``prep`` with its
      OWN session id. That id is minted ONCE per shard index and REUSED across waves: the shard's FIRST wave
      runs FRESH (``resume=False``) to seed the session; every later wave RESUMES it (``resume=True``) so the
      ~1h provider prompt cache + the in-session context are reused instead of re-sending the full context a
      fresh session would (a pure cost win, zero recall effect). The engagement STATE still lives on disk
      (coverage/surface ledgers + findings), so a crashed/un-resumable shard simply re-seeds (``_run_leg``'s
      resume-fallback) and the pool picks up the reseeded id next wave. Shard index ↔ model is stable (the
      transport reducer keeps the model PREFIX), so a reused session always resumes its own model.

    CLASS-SHARD PARTITION (output-max: no N× re-hunt)
      Each wave the OUTSTANDING classes are PARTITIONED across the active shards (``partition_outstanding``):
      shard ``i`` owns a DISJOINT round-robin slice so N shards no longer re-hunt the SAME class×surface N
      times — EXCEPT classes a hunt_plan flagged ``diversity_pass``, which EVERY shard runs (model diversity
      kept where it earns recall). COVERAGE stays whole: the union of the shards' slices (+ the diversity
      classes) is the full outstanding set, so this partitions WORK, never coverage. When classes are scarcer
      than shards it degrades to full overlap so no shard idles.

    YIELD-WEIGHTED BUDGET (output-max: more findings per $)
      The remaining global budget is split across the shards by ``weighted_shard_budgets`` — tilted TOWARD
      the shards whose classes are producing findings-per-$ (coverage ``findings_count`` / ladder effort) and
      AWAY from exhausted ones — with a guaranteed FLOOR share per shard so every class it owns keeps a
      non-zero escalation budget (NEVER zero). Σ(slices) == remaining (weights sum to 1); each slice is still
      floored at ``BUDGET_FLOOR`` so a shard always has a usable budget, overshooting the global cap by at
      most ``N * BUDGET_FLOOR`` at the tail — the SAME floor overshoot ``drive`` already allows — after which
      the pre-wave ceiling check stops the run. ``budgets`` records the even-split REFERENCE per wave.

    LEDGER CONCURRENCY
      Shards mutate the SHARED ledgers ONLY through the scripts (``coverage.py`` / ``surface.py`` /
      ``dedup.py``), each of which serializes its read-modify-write with a cross-process advisory file lock +
      atomic rename, so concurrent marks/closes/merges survive. The deterministic plan pre-steps
      (``run_plan_steps``) run ONCE per wave BEFORE fan-out, never concurrently per shard. Each shard streams
      to its OWN audit file so the per-process JSONL streams never interleave.

    DIAGNOSTICS
      Every shard's every attempt is aggregated into ``LoopResult.legs`` (each tagged with its shard index +
      model), so a crashed non-final shard's cause survives for the per-leg diagnostics overlay.

    ``sleep`` / ``now`` / ``executor_factory`` are injectable for tests."""
    gate_verify = gate_verify or gatemod.verify
    emit = emit or (lambda line: print(line))
    monotonic = now or time.monotonic
    sleep = sleep or time.sleep
    executor_factory = executor_factory or concurrent.futures.ThreadPoolExecutor
    policy = costguard.build_policy(
        max_budget_usd, task_budget_usd=task_budget_usd, reserve_usd=reserve_usd,
        floor=BUDGET_FLOOR, reserve_frac=BUDGET_RESERVE_FRAC)
    ctx_policy = _build_context_policy(context_mode, context_token_threshold,
                                       context_reset_every, emit)
    state_db_eff = _resolve_state_db(state_db)
    pool_session_waves = 0
    pool_session_tokens = 0

    models = shard_model_list(shard_models) or [None]
    n = len(models)

    max_invocations = max(1, _env_int("REDSTRIKE_MAX_INVOCATIONS", DEFAULT_MAX_INVOCATIONS))
    max_wall = _env_float("REDSTRIKE_MAX_WALL_SECONDS", DEFAULT_MAX_WALL_SECONDS)
    crash_retries = max(0, _env_int("REDSTRIKE_CRASH_RETRIES", DEFAULT_CRASH_RETRIES))
    backoff = max(0.0, _env_float("REDSTRIKE_RETRY_BACKOFF_SECONDS", RETRY_BACKOFF_SECONDS))
    deadline = monotonic() + max_wall

    cumulative_cost = 0.0
    waves = 0
    stalls = 0
    transport_stalls = 0
    budgets: list[float] = []     # the even-split REFERENCE slice per wave (the actual per-shard slices are
                                  # yield-weighted around it — see weighted_shard_budgets)
    legs: list[dict] = []
    prev: Snapshot | None = None
    last_res = None
    started_first = ""
    reason = DONE
    crash_cause: str | None = None
    # per-shard session REUSE (prompt-cache win): mint one session id per shard index, reuse it across waves.
    # `shard_sessions[idx]` = that shard's current session id; `shard_seeded` = indices seeded in a prior wave
    # (they RESUME; an un-seeded index runs fresh to seed). Mutated only in the MAIN thread after each join.
    shard_sessions: dict[int, str] = {}
    shard_seeded: set[int] = set()

    def _shard_audit(idx: int) -> Path:
        """A per-shard audit path so N concurrent `claude -p` streams never interleave into one JSONL."""
        try:
            a = Path(audit)
            return a.with_name(f"{a.stem}.shard-{idx}{a.suffix}")
        except Exception:
            return Path(audit)

    # --- NON-redrivable scope/config preflight (D5b): fail FAST before fanning out a single wave ----------
    # Same hard stop as `drive` — a scope misconfig denies every request estate-wide, so N shards would each
    # re-drive the unfixable blocker. Catch it before the pool spends anything.
    _misconfig = scope_config_stop(eng_dir)
    if _misconfig:
        return _scope_misconfig_result(eng_dir, _misconfig, emit=emit)

    while True:
        # --- hard ceilings, checked before each NEW wave (the first wave always runs) ---
        if waves > 0:
            remaining = max_budget_usd - cumulative_cost
            if remaining <= BUDGET_FLOOR:
                reason = BUDGET_EXHAUSTED
                break
            if waves >= max_invocations:
                reason = MAX_INVOCATIONS
                break
            if monotonic() >= deadline:
                reason = WALL_CLOCK
                break

        # --- context fresh-context decision + handoff for this wave ---
        ctx_dec = handoffmod.plan_context(
            leg_index=waves, session_legs=pool_session_waves, session_tokens=pool_session_tokens,
            first_resume=first_resume if waves == 0 else False, policy=ctx_policy)
        if ctx_dec.get("fresh"):
            # fresh wave: drop cached shard sessions so every shard starts a NEW session from the handoff
            shard_seeded.clear()
            shard_sessions.clear()
            pool_session_waves = 0
            pool_session_tokens = 0
        hdoc = _build_and_write_handoff(
            eng_dir, engagement_id, leg_index=waves + 1, policy=ctx_policy, decision=ctx_dec,
            session_id=getattr(prep, "session_id", None),
            budget={"spent_usd": round(cumulative_cost, 6),
                    "remaining_usd": round(max(0.0, max_budget_usd - cumulative_cost), 6),
                    "max_budget_usd": max_budget_usd, "reserve_usd": policy.reserve_usd,
                    "wrap_up": policy.wrap_up(max_budget_usd - cumulative_cost)},
            state_db=state_db_eff, emit=emit)

        # --- wave prompt: the launch prompt only for a FRESH first wave; otherwise the continue-prompt,
        #     with the deterministic plan pre-steps run ONCE here (before fan-out), never per shard. ---
        if waves > 0 or first_resume:
            # TRANSPORT block-adaptation (DELIVER 1): cool off before a wave whose predecessor was blocked.
            if transport_stalls > 0:
                _apply_pre_leg_backoff(eng_dir, transport_stalls, sleep, emit)
            try:
                run_plan_steps(repo, eng_dir, emit=emit)
            except Exception:
                pass
            wave_prompt = (continue_prompt(engagement_id, eng_dir)
                           + budget_pressure_clause(max_budget_usd - cumulative_cost, max_budget_usd,
                                                    reserve_usd=policy.reserve_usd))
        else:
            wave_prompt = first_prompt
            if policy.wrap_up(max_budget_usd - cumulative_cost):
                wave_prompt = first_prompt + budget_pressure_clause(
                    max_budget_usd - cumulative_cost, max_budget_usd, reserve_usd=policy.reserve_usd)
        if ctx_dec.get("fresh") and isinstance(hdoc, dict):
            wave_prompt = wave_prompt + handoffmod.handoff_clause(hdoc)

        # --- TRANSPORT block-adaptation (DELIVER 1): when the transport is blocked, REDUCE the concurrent
        #     shard count this wave so N parallel `claude -p` legs don't pile onto a WAF already throttling
        #     the shared egress IP. ADAPT-TIMING only — every category is still driven (fewer workers, bigger
        #     per-shard slice); transport_stalls==0 keeps the full fan-out, so the healthy path is unchanged. ---
        active_models = reduced_shards(models, transport_stalls)
        n_active = len(active_models)
        if n_active < n:
            emit(ui.warn(f"transport blocked — reducing the hunt pool {n}→{n_active} shard(s) this wave "
                         f"to ease pressure on the egress IP"))

        # --- CLASS-SHARD PARTITION: split the OUTSTANDING classes across the active shards (disjoint slice
        #     per shard, full-overlap only for diversity-pass classes) so N shards don't re-hunt the same
        #     class N times. COVERAGE stays whole across the pool (union == full outstanding). ---
        ordered_outstanding = order_outstanding(
            outstanding_categories(read_ledger(eng_dir)), read_hunt_plan(eng_dir))
        shard_parts, partitioned = partition_outstanding(ordered_outstanding, n_active)

        # --- YIELD-WEIGHTED BUDGET: split the REMAINING global budget across the active shards, tilted toward
        #     the shards whose classes are producing findings-per-$ (and away from exhausted ones) with a
        #     guaranteed per-shard FLOOR so every owned class keeps a non-zero escalation budget. `budgets`
        #     records the even-split REFERENCE; the actual per-shard slices are the weighted ones. ---
        remaining = max_budget_usd - cumulative_cost
        wave_remaining = policy.wave_budget(remaining, n_active)
        even_slice = max(wave_remaining / n_active, BUDGET_FLOOR)
        shard_slices = [policy.clamp_shard(x) for x in weighted_shard_budgets(wave_remaining, shard_parts)]
        budgets.append(even_slice)
        cpf = cost_per_finding(cumulative_cost, _findings_total(eng_dir))
        if cpf is not None:
            emit(ui.info(f"pool efficiency so far: ${cpf:.4f}/finding — weighting the next wave's budget "
                         f"toward the producing classes (every class keeps its escalation floor)"))

        # --- one worker per shard: its OWN cloned prep + REUSED per-shard session (fresh to seed on its first
        #     wave, --resume after), run fully isolated so one shard raising/crashing can never kill the
        #     others. The host-scheduling seam (DELIVER 3) SLICES the deep hosts across shards, and the
        #     CLASS-SHARD clause hands each shard its disjoint class slice. ---
        def _run_shard(idx: int, model, sid, seeded, _prompt=wave_prompt, _slices=shard_slices,
                       _parts=shard_parts, _partitioned=partitioned, _even=even_slice,
                       _n=n_active) -> _ShardResult:
            shard_prep = copy.copy(prep)
            if sid is None:
                try:
                    sid = str(uuid.uuid4())
                except Exception:
                    sid = None
            try:
                shard_prep.session_id = sid
            except Exception:
                pass
            resume = bool(seeded and sid is not None)   # resume only an already-seeded session
            shard = _parts[idx] if idx < len(_parts) else ([], [])
            _budget = _slices[idx] if idx < len(_slices) else _even
            shard_prompt = (_prompt
                            + class_focus_clause(shard, idx, _n, partitioned=_partitioned)
                            + host_focus_clause(eng_dir, shard_idx=idx, n_shards=_n))
            # KEYSTONE A: stamp THIS shard's explicit model (always known in the pool) into the model ledger
            # — the genuine per-shard dispatch is exactly the cross-model diversity the pool exists to buy.
            # record_safe is lock-safe, so concurrent shard records never clobber each other.
            record_leg_model(repo, eng_dir, model, role="executor", agent_id=f"shard-{idx}",
                             engine=type(engine).__name__,
                             session_id=getattr(shard_prep, "session_id", sid),
                             prompt=shard_prompt)
            try:
                outcome = _run_leg(
                    engine, shard_prep, repo, eng_dir, prompt=shard_prompt, resume=resume,
                    extra_allow=extra_allow, max_turns=max_turns, audit=_shard_audit(idx),
                    engagement_id=engagement_id, cost_so_far=0.0, max_budget_usd=_budget,
                    crash_retries=crash_retries, sleep=sleep, backoff=backoff, model=model,
                )
                return _ShardResult(idx=idx, model=model, outcome=outcome,
                                    session_id=getattr(shard_prep, "session_id", sid))
            except BaseException as e:   # crash isolation: a shard can NEVER take down the pool
                return _ShardResult(idx=idx, model=model, error=e,
                                    session_id=getattr(shard_prep, "session_id", sid))

        shard_results: list[_ShardResult] = []
        with executor_factory(max_workers=n_active) as ex:
            futs = [ex.submit(_run_shard, i, m, shard_sessions.get(i), i in shard_seeded)
                    for i, m in enumerate(active_models)]
            for fut in concurrent.futures.as_completed(futs):
                try:
                    shard_results.append(fut.result())
                except BaseException as e:   # belt-and-suspenders — _run_shard already traps its own
                    shard_results.append(_ShardResult(idx=-1, model=None, error=e))
        shard_results.sort(key=lambda s: s.idx)
        waves += 1

        # --- join: aggregate cost + every attempt (tagged by shard/model) + a representative final res ---
        wave_cost = 0.0
        wave_tokens = 0
        wave_tool_calls = 0
        wave_last_res = None       # last res from ANY shard (crashed or not)
        wave_last_ok_res = None    # last res from a NON-crashed shard — preferred for combined.rc
        for s in shard_results:
            wave_cost += s.cost
            oc = s.outcome
            if oc is None:
                continue
            wave_tokens += _leg_tokens(oc)
            for a in getattr(oc, "attempts", None) or []:
                rec = dict(a)
                rec["shard"], rec["model"] = s.idx, s.model
                rec.setdefault("role", "executor")
                legs.append(rec)
            res = getattr(oc, "res", None)
            if res is not None:
                wave_last_res = res
                if not s.crashed:
                    wave_last_ok_res = res
                if not started_first:
                    started_first = getattr(res, "started", "") or ""
                wave_tool_calls += _tool_calls_of(res)
        cumulative_cost += wave_cost
        pool_session_waves += 1
        pool_session_tokens += wave_tokens
        rep = wave_last_ok_res or wave_last_res
        if rep is not None:
            last_res = rep

        # --- per-shard session REUSE: carry each shard's final session id forward (picks up a reseed) and
        #     mark a cleanly-run shard SEEDED so it RESUMES that session next wave (the prompt-cache win).
        #     A crashed shard is NOT marked seeded, so it re-seeds fresh next wave. ---
        for s in shard_results:
            if s.idx is None or s.idx < 0:
                continue
            if getattr(s, "session_id", None):
                shard_sessions[s.idx] = s.session_id
            if not s.crashed:
                shard_seeded.add(s.idx)

        # --- rc branch: a wave is an ENGINE crash ONLY when EVERY shard crashed (honest-reason discipline:
        #     a single crashed shard whose work others covered is not a whole-run failure) ---
        if shard_results and all(s.crashed for s in shard_results):
            reason = ENGINE_CRASH
            with_cause = next((s for s in shard_results
                               if s.outcome is not None and getattr(s.outcome, "cause", None)), None)
            if with_cause is not None:
                crash_cause = with_cause.outcome.cause
            else:
                err = next((s.error for s in shard_results if s.error is not None), None)
                crash_cause = f"{type(err).__name__}: {err}" if err is not None else "all shards crashed"
            break

        # --- completion / stop decisions (the SAME shared contract as drive — see _decide_stop) ---
        cur = Snapshot(tool_calls=wave_tool_calls, block_rate=transport_block_rate(eng_dir),
                       **_ledger_snapshot(eng_dir))
        stop, stalls, transport_stalls = _decide_stop(
            repo, eng_dir, gate_verify=gate_verify, prev=prev, cur=cur, stalls=stalls,
            transport_stalls=transport_stalls)
        if stop is not None:
            reason = stop
            break

        prev = cur
        outstanding_now = len(redrivable_ids(read_ledger(eng_dir)))
        emit(ui.info(f"wave {waves} complete ({_plural(n, 'shard')}) · "
                     f"{_plural(outstanding_now, 'category')} still outstanding · "
                     f"{_plural(cur.findings, 'finding')} so far · ${cumulative_cost:.4f} of "
                     f"${max_budget_usd:.2f} used · resuming…"))

    # --- audit close: reconcile ledgers + materialize the report so the completeness gates can SEE the
    #     engagement before the single post-run gate runs. Best-effort; never alters the outcome. ---
    try:
        close_artifacts(repo, eng_dir, emit=emit)
    except Exception:
        pass

    # --- combine the waves into one whole-run result for the single gate + diagnostics pass ---
    pending_count = len(redrivable_ids(read_ledger(eng_dir)))
    n_approvals = pending_approvals_count(eng_dir)
    _block_rate, _worst, _waf = _transport_detail(eng_dir)
    detail = loop_degraded_reason(
        reason, invocations=waves, cumulative_cost=cumulative_cost, max_budget=max_budget_usd,
        pending_count=pending_count, pending_approvals=n_approvals, crash_cause=crash_cause,
        block_rate=_block_rate, worst_host=_worst, waf=_waf, transport_stalls=transport_stalls,
    )

    final_summary = getattr(last_res, "summary", None)
    if final_summary is not None and not isinstance(final_summary, str):
        try:
            final_summary.cost_usd = cumulative_cost   # the whole-run cost, not just the last shard
        except Exception:
            pass
    combined = RunResult(
        rc=getattr(last_res, "rc", 0),
        summary=(final_summary if final_summary is not None else ""),
        started=started_first or getattr(last_res, "started", "") or "",
        ended=getattr(last_res, "ended", "") or _dt.datetime.now(_dt.timezone.utc).isoformat(),
    )

    # --- final whole-run summary line ---
    emit(ui.rule("autonomous pool complete"))
    line = (f"{_plural(waves, 'wave')} × {_plural(n, 'shard')} · ${cumulative_cost:.4f} total · "
            f"{_plural(pending_count, 'category')} still outstanding · {reason}")
    emit((ui.ok if reason == DONE else ui.warn)(line))
    if detail:
        emit(ui.warn(detail))

    attribution = costguard.attribute_costs(legs, findings=_findings_total(eng_dir))
    costguard.write_cost_attribution(eng_dir, attribution, policy=policy, reason=reason,
                                     spent=cumulative_cost)
    if state_db_eff:
        try:
            state_store.sync_engagement(eng_dir, db_path=state_db_eff)
        except Exception:
            pass
    return LoopResult(
        result=combined,
        invocations=waves,
        cumulative_cost=cumulative_cost,
        reason=reason,
        stop_detail=detail,
        budgets=budgets,
        pending_count=pending_count,
        legs=legs,
        cost_attribution=attribution,
        budget_policy=policy.to_dict(),
    )
