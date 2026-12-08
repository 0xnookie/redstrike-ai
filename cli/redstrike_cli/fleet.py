"""Fleet scheduler — run K engagements CONCURRENTLY under one GLOBAL budget + egress governor.

Today one operator drives ONE engagement at a time. The single-engagement loop (`runloop.drive` /
`runloop.drive_pool`) is frontier-grade and is NOT re-touched here — the fleet treats it as a STABLE
worker it CALLS (each fleet slot spawns a `redstrike run <id> --autonomous` worker process, exactly the
machinery the control plane's `_RUNS` already uses). The fleet is the SUPERVISOR *above* that loop: it
lets one operator ENQUEUE many targets and runs them fire-and-forget to completion, auto-advancing to the
next queued target whenever a slot frees.

WHAT THIS ADDS (and nothing it must not)
  * a TARGET QUEUE with explicit per-target state (queued / running / blocked / done / stopped);
  * a GLOBAL budget partitioned across the fleet so K concurrent runs can never, in aggregate, exceed
    the operator's total $ cap — each worker's own ``--max-budget-usd`` is its slice (the same partition
    discipline ``drive_pool`` already uses across shards);
  * a GLOBAL rps / egress GOVERNOR so K concurrent runs cannot estate-wide-ban a shared WAF / IP: a global
    concurrency cap PLUS a per-run rps cap (``REDSTRIKE_MAX_RPS`` in each worker's env) whose sum across the
    fleet stays under a global ceiling — honoured by the SAME rate_gate every single run already runs;
  * AUTO-RESUME of a resumable run — three shapes, all fire-and-forget, all bounded by ``max_resumes``:
      - parked on a pending approval: once the operator approves (the pending queue drains), the fleet
        re-drives that engagement with ``--resume``;
      - a CEILING PARTIAL (the solo loop hit its invocations / wall-clock ceiling with re-drivable coverage
        still pending, per the structured ``loop_reason`` + ``redrivable`` the worker persists): re-driven
        immediately — the run wasn't done, it ran out of one budget dimension with work left;
      - a TRANSPORT BLOCK (egress blocked / WAF-banned): re-queued on a timed, exponential cool-off
        (~15m, capped at 6h) so a shared egress IP is given time to recover instead of being hammered;
  * NOTIFICATIONS: a parked / finding-producing fleet run pings the operator (via ``notifier``) so an
    unattended fleet is observable.

SACRED (unchanged): the single-engagement loop + its completion contract are untouched; approval-gating of
REAL / destructive exploitation stays HARD (the fleet NEVER pre-approves a gated action — it only schedules
workers, and every worker still defers destructive steps to the operator exactly as a solo run does); the
governor respects the rate / WAF-egress discipline; coverage is never gated or skipped.

The scheduler core is a pure, tick-driven state machine (``FleetScheduler``) with injectable spawn / liveness
/ readers, so the queue transitions, the budget partition and the governor cap are all unit-tested WITHOUT
real subprocesses. The CLI drives ``run()`` (a blocking tick loop); the control plane drives the same
scheduler from a background thread and reads ``snapshot()`` for ``/api/queue``.
"""
from __future__ import annotations

import datetime as _dt
import json
import os
import signal
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import runloop

# --- target states -----------------------------------------------------------
QUEUED = "queued"       # waiting for a free slot (auto-advances when one frees)
RUNNING = "running"     # a worker process is driving this engagement now
BLOCKED = "blocked"     # the worker exited with a pending operator approval — awaiting sign-off,
                        # then AUTO-RESUMED (re-queued with --resume) the moment the queue drains
DONE = "done"           # the worker finished (report-ready or an honest partial; the worker's own
                        # post-run gate + diagnostics recorded which)
FAILED = "failed"       # the worker could not be launched / spawn raised
STOPPED = "stopped"     # the operator stopped the fleet (or this target) — resumable with --resume

_TERMINAL = frozenset({DONE, FAILED, STOPPED})
_ACTIVE = frozenset({RUNNING})

# --- structured loop STOP-REASON — SINGLE-SOURCED from runloop (KEYSTONE B canonical home) --------------
# These were once duplicated string literals + frozensets here so the fleet could import WITHOUT the loop.
# That duplication is the exact silent-desync risk a rename would trip — and it is unnecessary: runloop
# imports cleanly (stdlib-only, no circular dep; runloop never imports fleet — fleet is pulled in only by
# __main__), so the fleet now ALIASES runloop's canonical constants + sets. ONE source of truth; a future
# rename in runloop propagates here automatically, and scripts/validate.py asserts the schema/runloop/fleet
# reason sets stay in agreement as a drift guard. The LR_* names are kept (tests + readers reference them).
LR_MAX_INVOCATIONS = runloop.MAX_INVOCATIONS
LR_WALL_CLOCK = runloop.WALL_CLOCK
LR_BLOCKED_ON_TRANSPORT = runloop.BLOCKED_ON_TRANSPORT
# a ceiling partial (hit an invocations/wall-clock ceiling with re-drivable work left) is auto-resumable NOW;
# a transport block is auto-resumable after a timed cool-off.
_CEILING_PARTIAL_REASONS = runloop.CEILING_PARTIAL_REASONS
_COOLOFF_REASONS = runloop.COOLOFF_REASONS
# auto-resume cool-off for a transport-blocked partial: exponential, anchored at ~15m, capped at 6h.
RESUME_COOLOFF_BASE_SECONDS = runloop.RESUME_COOLOFF_BASE_SECONDS
RESUME_COOLOFF_CAP_SECONDS = runloop.RESUME_COOLOFF_CAP_SECONDS


def resume_cooloff_seconds(resumes: int, *, base: float = RESUME_COOLOFF_BASE_SECONDS,
                           cap: float = RESUME_COOLOFF_CAP_SECONDS) -> float:
    """Cool-off before re-queuing a TRANSPORT-blocked partial: exponential in prior resumes, capped. Thin
    wrapper over the single-sourced constants above (the fleet's blocking tick loop wants fixed defaults, not
    the env-reading knobs runloop.resume_cooloff_seconds honours). Pure."""
    return min(max(0.0, base) * (2 ** max(0, int(resumes))), max(0.0, cap))

# --- defaults ----------------------------------------------------------------
DEFAULT_MAX_CONCURRENCY = 2       # how many engagements run AT ONCE (the first WAF-egress lever)
DEFAULT_GLOBAL_RPS = 0.0          # 0 ⇒ no fleet rps cap (each run still honours its own scope rps)
BUDGET_FLOOR = runloop.BUDGET_FLOOR   # single-sourced; a slice is never smaller than this
DEFAULT_MAX_RESUMES = 8          # bound auto-resumes per target so an un-clearable block can't spin
DEFAULT_POLL_SECONDS = 2.0       # tick cadence for the blocking run loop
DEFAULT_MAX_TURNS = 200          # per-worker per-invocation turn cap forwarded to `redstrike run`


# --- pure helpers (unit-tested directly) -------------------------------------
def partition_budget(global_budget: float, n: int, *, floor: float = BUDGET_FLOOR) -> float:
    """Each target's up-front slice of the GLOBAL budget: an even split, floored so every worker has a
    usable budget. The sum of slices is <= ``global_budget`` except for the same tail-floor overshoot
    (<= n*floor) ``drive_pool`` already allows — after which the global ceiling check stops the fleet."""
    try:
        n = max(1, int(n))
        g = max(0.0, float(global_budget))
    except (TypeError, ValueError):
        return floor
    return max(g / n, floor)


def governor_rps(global_rps: float, max_concurrency: int, *, floor: float = 0.1) -> float | None:
    """The per-run rps cap the GOVERNOR hands each worker (its ``REDSTRIKE_MAX_RPS``). Partitioning the
    global ceiling across the max concurrent runs guarantees the fleet's aggregate request rate stays at or
    below ``global_rps`` even at FULL concurrency — the estate-wide-ban guard. Returns None when no global
    ceiling is set (0/absent), so each run then paces only by its own scope ``rate_limit_rps`` (unchanged).

    Deliberately conservative: it divides by ``max_concurrency`` (the worst case), not the live active
    count, so a run started while fewer peers are active is never retroactively over its share when the
    others start — the cap, once handed to a worker's env, is fixed for that worker's life."""
    try:
        g = float(global_rps or 0.0)
    except (TypeError, ValueError):
        return None
    if g <= 0:
        return None
    k = max(1, int(max_concurrency or 1))
    return max(g / k, floor)


def slots_free(running_count: int, max_concurrency: int) -> int:
    return max(0, int(max_concurrency) - int(running_count))


def build_run_argv(engagement_id: str, *, budget: float, max_turns: int = DEFAULT_MAX_TURNS,
                   allow: list | None = None, shard_models: str | None = None,
                   resume: bool = False, base: list | None = None,
                   provider: str | None = None, profile: str | None = None,
                   allow_unproven: bool = False) -> list:
    """The ``redstrike run`` argv a fleet slot spawns for one engagement — the SAME subcommand a solo run
    uses, so ALL of its governance (scope gate, fail-closed launch gate, deferral of destructive steps,
    audit trail, post-run gate, diagnostics, per-run notifier) is enforced by the worker, not re-implemented
    here. ``base`` is the interpreter prefix (default ``python -m redstrike_cli``).

    ``provider``/``profile``/``allow_unproven`` forward the Shape-A provider selection + its UNPROVEN
    third-party opt-in to each worker. Without them a fleet launched while a non-native provider is the
    active engine would FAIL CLOSED: the worker's ``_apply_provider_env`` eligibility gate aborts an
    unproven selection that lacks ``--allow-unproven-model``. Native/default runs append nothing, so the
    default fleet argv is byte-identical to before."""
    argv = list(base or [sys.executable, "-m", "redstrike_cli"])
    argv += ["--no-banner", "--no-color", "run", str(engagement_id), "--autonomous",
             "--max-turns", str(int(max_turns)),
             "--max-budget-usd", f"{float(budget):.4f}"]
    for a in allow or []:
        argv += ["--allow", str(a)]
    if shard_models:
        argv += ["--shard-models", str(shard_models)]
    if provider:
        argv += ["--provider", str(provider)]
    if profile:
        argv += ["--profile", str(profile)]
    if allow_unproven:
        argv.append("--allow-unproven-model")
    if resume:
        argv.append("--resume")
    return argv


def worker_env(rps_cap: float | None, env: dict | None = None) -> dict:
    """The child env for a worker: inherit the operator's env + SET the governor's per-run rps cap as
    ``REDSTRIKE_MAX_RPS``, which the run's rate_gate reads (``_env_float('REDSTRIKE_MAX_RPS')``) and clamps
    every per-host rps budget below — so the fleet's aggregate rate is bounded across the shared egress IP.
    A None cap leaves the env untouched (each run paces by its own scope rps)."""
    e = dict(os.environ if env is None else env)
    if rps_cap is not None and rps_cap > 0:
        e["REDSTRIKE_MAX_RPS"] = f"{float(rps_cap):.4f}"
    return e


# --- default spawn / liveness (subprocess worker; the control-plane `_RUNS` model) ------------
def default_spawn(repo: Path, engagements_root: Path, run_opts: dict):
    """A spawn factory: returns ``spawn(target, *, budget, rps_cap, resume) -> Popen`` that launches a
    ``redstrike run <id> --autonomous`` worker in its OWN process group (so a fleet/target stop can signal
    the whole worker tree), with the governor rps cap in its env. Mirrors console_control's backgrounded
    launch. ``run_opts`` carries allow / shard_models / max_turns / base-argv /
    provider / profile / allow_unproven."""
    def _spawn(target: "FleetTarget", *, budget: float, rps_cap: float | None, resume: bool):
        argv = build_run_argv(
            target.id, budget=budget, max_turns=run_opts.get("max_turns", DEFAULT_MAX_TURNS),
            allow=run_opts.get("allow"), shard_models=run_opts.get("shard_models"),
            resume=resume, base=run_opts.get("base"),
            provider=run_opts.get("provider"), profile=run_opts.get("profile"),
            allow_unproven=bool(run_opts.get("allow_unproven")),
        )
        popen_kw: dict = (
            {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if os.name == "nt"
            else {"start_new_session": True}
        )
        return subprocess.Popen(
            argv, cwd=str(repo), env=worker_env(rps_cap),
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **popen_kw,
        )
    return _spawn


def default_is_alive(handle) -> bool:
    try:
        return handle is not None and handle.poll() is None
    except Exception:
        return False


def default_rc(handle):
    try:
        return handle.poll()
    except Exception:
        return None


def kill_process_tree(pid, pgid=None, *, run=None, killpg=None, getpgid=None, signum=None) -> bool:
    """Best-effort cross-platform kill of a process TREE by PID — the pid-targeting form of the fleet's
    worker-tree killer (which `stop()`/`_fleet_terminate` already apply to a Popen handle). Extended here to
    take a bare pid (and an optional POSIX process-group id) so the SAME killer can also reap an in-engagement
    BACKGROUND job the scope gate's window_denial can't stop once it is already running (scripts/residuals.py
    reuses this). Windows: `taskkill /F /T /PID` kills the process and the tree it spawned. POSIX: signal the
    whole process GROUP (the recorded `pgid`, else the pid's own group). Returns True iff the kill call was
    issued without raising; injectable run/killpg/getpgid/signum keep it unit-testable without a real process.
    Never raises."""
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


# --- state readers (fail-safe; default to the on-disk engagement) ------------
def _read_pending_approvals(eng_dir: Path) -> int:
    """How many deferred actions await operator approval (runtime/approvals_pending.json). Shared read with
    runloop.pending_approvals_count (duplicated stdlib-only so fleet stays importable without the loop)."""
    try:
        data = json.loads((Path(eng_dir) / "runtime" / "approvals_pending.json").read_text(encoding="utf-8"))
    except Exception:
        return 0
    if isinstance(data, list):
        return len(data)
    if isinstance(data, dict):
        return len(data.get("pending") or [])
    return 0


def _read_accepted_findings(eng_dir: Path) -> int:
    """A monotone accepted-findings signal for the finding-landed notification, read via the notifier's own
    findings discovery + accepted filter so it matches exactly what a notification would report."""
    try:
        from . import notifier as _nf
        return _nf.accepted_findings_count(_nf.load_findings(eng_dir))
    except Exception:
        return 0


def _read_loop_outcome(eng_dir: Path) -> tuple:
    """(loop_reason, redrivable) from the LATEST runtime/diagnostics.json run — the STRUCTURED stop-reason the
    worker's post-run gate persists (KEYSTONE B). The fleet AUTO-RESUMES on it. (None, 0) when there is no
    concluded run. Duplicated stdlib-only (mirrors runloop.read_loop_outcome) so the fleet needs no runloop
    import; fail-safe, never raises."""
    try:
        diag = json.loads((Path(eng_dir) / "runtime" / "diagnostics.json").read_text(encoding="utf-8"))
        runs = diag.get("runs") if isinstance(diag, dict) else None
        run = runs[-1] if isinstance(runs, list) and runs and isinstance(runs[-1], dict) else None
        if not run:
            return None, 0
        try:
            redriv = int(run.get("redrivable") or 0)
        except (TypeError, ValueError):
            redriv = 0
        return run.get("loop_reason"), redriv
    except Exception:
        return None, 0


# --- a fleet target ----------------------------------------------------------
@dataclass
class FleetTarget:
    id: str
    status: str = QUEUED
    budget: float = 0.0
    rps_cap: float | None = None
    pid: int | None = None
    rc: int | None = None
    resumes: int = 0
    reason: str = ""
    cooloff_until: float = 0.0   # a QUEUED (re-queued) target is not advanced until now >= this (transport
                                 # cool-off before auto-resuming a BLOCKED_ON_TRANSPORT partial); 0 = ready now
    # watch baselines (not serialized to the operator view directly)
    _handle: object = field(default=None, repr=False)
    _last_pending: int = 0
    _last_findings: int = 0

    def view(self) -> dict:
        return {
            "id": self.id, "status": self.status, "budget": round(self.budget, 4),
            "rps_cap": self.rps_cap, "pid": self.pid, "rc": self.rc,
            "resumes": self.resumes, "reason": self.reason,
            "cooloff_until": round(self.cooloff_until, 3) if self.cooloff_until else 0,
        }


# --- the scheduler -----------------------------------------------------------
class FleetScheduler:
    """A tick-driven supervisor over K ``redstrike run --autonomous`` workers.

    One ``tick()`` (1) reaps finished workers — a worker that exited with a pending approval becomes
    ``blocked`` (awaiting sign-off), otherwise ``done``; (2) AUTO-RESUMES a ``blocked`` target whose
    pending queue has since drained (operator approved) by re-queuing it with ``--resume``; (3) watches each
    running target for newly-landed findings / newly-pending approvals and fires the operator notifier; and
    (4) starts queued targets up to the concurrency cap, handing each its budget slice + governor rps cap.

    Everything that would touch the real world (spawning, liveness, rc, the pending/findings reads, the
    notifier) is injectable, so the transitions + partition + governor are unit-tested with fakes."""

    def __init__(self, ids, *, global_budget: float, max_concurrency: int = DEFAULT_MAX_CONCURRENCY,
                 global_rps: float = DEFAULT_GLOBAL_RPS, run_opts: dict | None = None,
                 engagements_root: Path | None = None, eng_dir_for=None,
                 spawn=None, is_alive=None, rc_of=None, pending_approvals=None,
                 accepted_findings=None, loop_outcome=None, notify=None, emit=None, now=None,
                 max_resumes: int = DEFAULT_MAX_RESUMES, state_path: Path | None = None):
        ids = [str(i) for i in (ids or []) if str(i).strip()]
        self.max_concurrency = max(1, int(max_concurrency))
        self.global_budget = max(0.0, float(global_budget))
        self.global_rps = max(0.0, float(global_rps or 0.0))
        self.run_opts = dict(run_opts or {})
        self.max_resumes = max(0, int(max_resumes))
        self._engagements_root = Path(engagements_root) if engagements_root else None
        self._eng_dir_for = eng_dir_for or (lambda i: (self._engagements_root / i)
                                            if self._engagements_root else Path(i))
        self._spawn = spawn
        self._is_alive = is_alive or default_is_alive
        self._rc_of = rc_of or default_rc
        self._pending = pending_approvals or (lambda i: _read_pending_approvals(self._eng_dir_for(i)))
        self._findings = accepted_findings or (lambda i: _read_accepted_findings(self._eng_dir_for(i)))
        self._outcome = loop_outcome or (lambda i: _read_loop_outcome(self._eng_dir_for(i)))
        self._notify = notify
        self._emit = emit or (lambda _line: None)
        self._now = now or time.time
        self._state_path = Path(state_path) if state_path else None
        self._lock = threading.RLock()
        self._stopping = False
        self._outbox: list = []   # per-tick notification queue, drained + fired outside the lock

        slice_budget = partition_budget(self.global_budget, len(ids) or 1)
        rps_cap = governor_rps(self.global_rps, self.max_concurrency)
        self.targets: list[FleetTarget] = [
            FleetTarget(id=i, budget=slice_budget, rps_cap=rps_cap) for i in ids
        ]
        self.started_at = _dt.datetime.now(_dt.timezone.utc).isoformat()

    # -- derived views -------------------------------------------------------
    def _by_status(self, status: str) -> list:
        return [t for t in self.targets if t.status == status]

    def _running_count(self) -> int:
        return sum(1 for t in self.targets if t.status in _ACTIVE)

    def done(self) -> bool:
        """The fleet is DONE when nothing is queued, running, or (blocked AND still auto-resumable). A
        blocked target that has exhausted its resumes is terminal, so it doesn't hold the fleet open."""
        for t in self.targets:
            if t.status in (QUEUED, RUNNING):
                return False
            if t.status == BLOCKED and t.resumes < self.max_resumes:
                return False
        return True

    def snapshot(self) -> dict:
        with self._lock:
            targets = [t.view() for t in self.targets]
        counts: dict = {}
        for t in targets:
            counts[t["status"]] = counts.get(t["status"], 0) + 1
        return {
            "started_at": self.started_at,
            "global_budget": round(self.global_budget, 4),
            "max_concurrency": self.max_concurrency,
            "global_rps": self.global_rps,
            "per_run_rps_cap": governor_rps(self.global_rps, self.max_concurrency),
            "done": self.done(),
            "counts": counts,
            "targets": targets,
        }

    # -- one scheduling step -------------------------------------------------
    def tick(self, now: float | None = None) -> dict:
        now = self._now() if now is None else now
        with self._lock:
            self._outbox: list = []   # notifications queued during this locked step
            if not self._stopping:
                self._reap(now)
                self._auto_resume()
                self._watch_running()
                self._advance(now)
            self._write_state()
            snap = self._snapshot_locked()
            outbox = self._outbox
            self._outbox = []
        # Fire notifications OUTSIDE the lock — a slow webhook POST must never block a /api/queue
        # snapshot read (which also takes the lock) on the HTTP server thread.
        for eng_id, event, detail in outbox:
            if self._notify is not None:
                try:
                    self._notify(eng_id, event, detail)
                except Exception:
                    pass
        return snap

    def _snapshot_locked(self) -> dict:
        targets = [t.view() for t in self.targets]
        counts: dict = {}
        for t in targets:
            counts[t["status"]] = counts.get(t["status"], 0) + 1
        return {
            "started_at": self.started_at,
            "global_budget": round(self.global_budget, 4),
            "max_concurrency": self.max_concurrency,
            "global_rps": self.global_rps,
            "per_run_rps_cap": governor_rps(self.global_rps, self.max_concurrency),
            "done": self.done(),
            "counts": counts,
            "targets": targets,
        }

    def _reap(self, now: float) -> None:
        for t in self._by_status(RUNNING):
            if self._is_alive(t._handle):
                continue
            t.rc = self._rc_of(t._handle)
            t._handle = None
            pend = self._safe(self._pending, t.id, 0)
            if pend > 0 and t.resumes < self.max_resumes:
                # The worker parked on an operator approval (the solo loop's BLOCKED_ON_APPROVAL stop).
                # Hold it BLOCKED and ping the operator; the next tick auto-resumes it once approved.
                t.status = BLOCKED
                t._last_pending = pend
                t.reason = (f"parked on {pend} pending approval(s) — approve to auto-resume "
                            f"(resume {t.resumes + 1}/{self.max_resumes})")
                self._emit(f"fleet · {t.id}: blocked on {pend} pending approval(s) — awaiting sign-off")
                self._fire(t.id, "pending-approval",
                           f"{pend} action(s) await approval on {t.id} — approve to auto-resume")
                continue
            # No pending approval (or the resume cap is already hit) — consult the STRUCTURED stop-reason the
            # worker's post-run gate persisted (KEYSTONE B). A RESUMABLE PARTIAL is auto-re-driven without
            # operator action: a ceiling partial (invocations/wall-clock) with re-drivable coverage left
            # resumes NOW; a transport block resumes after a timed cool-off (so a WAF-banned egress IP is not
            # hammered). Bounded by max_resumes so an un-clearable block can't spin. Everything else is an
            # honest DONE — the worker's own diagnostics record whether it was report-ready or a true partial.
            reason, redrivable = self._read_outcome(t.id)
            if pend == 0 and t.resumes < self.max_resumes and reason in _CEILING_PARTIAL_REASONS and redrivable > 0:
                t.status = QUEUED
                t.resumes += 1
                t.cooloff_until = 0.0
                t.reason = (f"ceiling partial ({reason}) with {redrivable} re-drivable categor(ies) left — "
                            f"auto-resuming now ({t.resumes}/{self.max_resumes})")
                self._emit(f"fleet · {t.id}: {reason} with {redrivable} re-drivable left — auto-resuming")
                self._fire(t.id, "auto-resume",
                           f"{t.id} hit {reason} with {redrivable} re-drivable categor(ies) — auto-resuming "
                           f"({t.resumes}/{self.max_resumes})")
                continue
            if pend == 0 and t.resumes < self.max_resumes and reason in _COOLOFF_REASONS:
                cool = resume_cooloff_seconds(t.resumes)
                t.status = QUEUED
                t.resumes += 1
                t.cooloff_until = now + cool
                t.reason = (f"transport blocked ({reason}) — cooling off {int(cool)}s then auto-resuming "
                            f"({t.resumes}/{self.max_resumes})")
                self._emit(f"fleet · {t.id}: transport blocked — cooling off {int(cool)}s before auto-resume")
                self._fire(t.id, "auto-resume",
                           f"{t.id} transport-blocked — cooling off {int(cool)}s then auto-resuming "
                           f"({t.resumes}/{self.max_resumes})")
                continue
            t.status = DONE
            if pend > 0:
                t.reason = (f"finished with {pend} pending approval(s) still open "
                            f"(resume cap {self.max_resumes} reached)")
            elif reason in _CEILING_PARTIAL_REASONS or reason in _COOLOFF_REASONS:
                t.reason = (f"partial ({reason}) but resume cap ({self.max_resumes}) reached — "
                            f"left for the operator")
            else:
                t.reason = "worker finished (see its diagnostics for the honest outcome)"
            self._emit(f"fleet · {t.id}: done (rc={t.rc})")

    def _auto_resume(self) -> None:
        for t in self._by_status(BLOCKED):
            if t.resumes >= self.max_resumes:
                t.status = DONE
                t.reason = f"blocked and resume cap ({self.max_resumes}) reached — left for the operator"
                continue
            pend = self._safe(self._pending, t.id, 0)
            if pend == 0:
                # The operator approved (the pending queue drained) → re-drive with --resume, fire-and-forget.
                t.status = QUEUED
                t.resumes += 1
                t.reason = f"approved — queued for auto-resume ({t.resumes}/{self.max_resumes})"
                self._emit(f"fleet · {t.id}: approvals cleared — auto-resuming")

    def _watch_running(self) -> None:
        for t in self._by_status(RUNNING):
            found = self._safe(self._findings, t.id, t._last_findings)
            if found > t._last_findings:
                delta = found - t._last_findings
                t._last_findings = found
                self._fire(t.id, "finding-landed",
                           f"{delta} new accepted finding(s) on {t.id} ({found} total)")
            pend = self._safe(self._pending, t.id, t._last_pending)
            if pend > t._last_pending:
                t._last_pending = pend
                self._fire(t.id, "pending-approval",
                           f"{pend} action(s) now await approval on {t.id}")

    def _advance(self, now: float) -> None:
        for t in self.targets:
            if t.status != QUEUED:
                continue
            if t.cooloff_until and now < t.cooloff_until:
                # Re-queued after a transport block but still cooling off — skip (don't consume a slot) and
                # let a ready target take it; this target becomes eligible once the cool-off elapses.
                continue
            if slots_free(self._running_count(), self.max_concurrency) <= 0:
                break
            resume = t.resumes > 0
            try:
                handle = self._spawn(t, budget=t.budget, rps_cap=t.rps_cap, resume=resume)
            except Exception as e:  # a spawn failure fails THAT target, never the fleet
                t.status = FAILED
                t.reason = f"could not launch worker: {type(e).__name__}: {e}"
                self._emit(f"fleet · {t.id}: FAILED to launch — {e}")
                continue
            t._handle = handle
            t.pid = getattr(handle, "pid", None)
            t.status = RUNNING
            t.cooloff_until = 0.0
            t._last_pending = self._safe(self._pending, t.id, 0)
            t._last_findings = self._safe(self._findings, t.id, 0)
            t.reason = ("running" if not resume else f"running (resume {t.resumes})")
            self._emit(f"fleet · {t.id}: launched (pid={t.pid}, budget=${t.budget:.2f}, "
                       f"rps_cap={t.rps_cap})")

    # -- lifecycle -----------------------------------------------------------
    def run(self, *, sleep=None, poll_seconds: float = DEFAULT_POLL_SECONDS,
            max_seconds: float | None = None) -> dict:
        """Blocking tick loop for the CLI: tick, sleep, repeat until the fleet is done (or a wall-clock
        backstop trips, or stop() is called). Returns the final snapshot."""
        sleep = sleep or time.sleep
        deadline = (self._now() + max_seconds) if max_seconds else None
        while True:
            self.tick()
            if self._stopping or self.done():
                break
            if deadline is not None and self._now() >= deadline:
                self._emit("fleet · wall-clock backstop reached — stopping the supervisor "
                           "(queued/blocked targets resume with the next fleet launch)")
                break
            try:
                sleep(poll_seconds)
            except Exception:
                break
        return self.snapshot()

    def stop(self, terminate=None) -> dict:
        """Stop the whole fleet: terminate every running worker and halt the supervisor. Running targets
        become ``stopped`` (resumable with --resume). ``terminate(handle)`` is injectable (the control plane
        passes its cross-platform process-tree killer)."""
        with self._lock:
            self._stopping = True
            for t in self._by_status(RUNNING):
                if terminate is not None and t._handle is not None:
                    try:
                        terminate(t._handle)
                    except Exception:
                        pass
                t.status = STOPPED
                t.reason = "stopped by operator"
                t._handle = None
            for t in self._by_status(QUEUED):
                t.status = STOPPED
                t.reason = "fleet stopped before this target started"
            for t in self._by_status(BLOCKED):
                t.status = STOPPED
                t.reason = "fleet stopped while blocked on approval"
            return self._snapshot_locked()

    # -- helpers -------------------------------------------------------------
    def _safe(self, fn, arg, default):
        try:
            v = fn(arg)
            return int(v) if v is not None else default
        except Exception:
            return default

    def _read_outcome(self, eng_id: str) -> tuple:
        """(loop_reason, redrivable) for a target via the injectable reader — fail-safe, never raises."""
        try:
            reason, redriv = self._outcome(eng_id)
        except Exception:
            return None, 0
        try:
            redriv = int(redriv or 0)
        except (TypeError, ValueError):
            redriv = 0
        return reason, redriv

    def _fire(self, eng_id: str, event: str, detail: str) -> None:
        # Queue the notification; tick() fires the outbox AFTER releasing the lock so a slow webhook
        # never blocks a concurrent snapshot read. A notification can NEVER break or alter the fleet.
        if self._notify is None:
            return
        try:
            self._outbox.append((eng_id, event, detail))
        except AttributeError:
            # _fire called outside a tick (defensive) — send inline rather than drop it.
            try:
                self._notify(eng_id, event, detail)
            except Exception:
                pass

    def _write_state(self) -> None:
        if self._state_path is None:
            return
        try:
            self._state_path.parent.mkdir(parents=True, exist_ok=True)
            self._state_path.write_text(json.dumps(self._snapshot_locked(), indent=2) + "\n",
                                        encoding="utf-8")
        except Exception:
            pass


# --- standing RoE-bounded pre-authorization (Deliverable 2) ------------------
# The fleet's answer to "the loop stalls at every benign confirmation": the operator PRE-AUTHORIZES a set of
# BENIGN, RoE-bounded exploit classes up front, and this writes well-formed STANDING grants into the
# engagement's runtime/approvals.json `grants[]` — the SAME ledger the scope gate already reads. escalation.py
# owns the benign/destructive boundary + the grant shape (it HARD-refuses destructive classes); this module
# only resolves the in-scope hosts + merges the grants onto disk. Idempotent: a grant already present (same
# class + hosts + prefixes) is not duplicated. Destructive / irreversible exploitation is NEVER pre-authorized
# — escalation.preauth_grant returns None for it, so it stays operator-gated.

def _host_of_url(u: str) -> str:
    try:
        from urllib.parse import urlsplit
        s = str(u).strip()
        h = urlsplit(s if "://" in s else "//" + s).hostname
        return (h or "").strip().lower()
    except Exception:
        return ""


def scope_in_scope_hosts(eng_dir) -> list:
    """In-scope hostnames for an engagement, to bind standing pre-auth grants. Prefers the derived
    runtime/scope.json; falls back to scope.yaml. Returns lowercased host names (domains + URL authorities),
    de-duped, order-preserving. CIDRs are skipped (a standing HTTP write-grant is host-named)."""
    eng = Path(eng_dir)
    proj = None
    sj = eng / "runtime" / "scope.json"
    if sj.is_file():
        try:
            proj = json.loads(sj.read_text(encoding="utf-8"))
        except Exception:
            proj = None
    if proj is None:
        try:
            from . import scope as _scopemod
            from . import yamlio as _yamlio
            proj = _scopemod.build_projection(_yamlio.load(eng / "scope.yaml"))
        except Exception:
            proj = None
    ins = ((proj or {}).get("in_scope") or {}) if isinstance(proj, dict) else {}
    hosts: list = []
    for d in ins.get("domains") or []:
        h = str(d).strip().lower().lstrip("*.")
        if h:
            hosts.append(h)
    for u in ins.get("urls") or []:
        h = _host_of_url(u)
        if h:
            hosts.append(h)
    seen, out = set(), []
    for h in hosts:
        if h and h not in seen:
            seen.add(h)
            out.append(h)
    return out


def _find_repo_from(eng_dir) -> Path | None:
    """Walk up from an engagement dir to the redstrike-ai repo (carries scripts/escalation.py)."""
    p = Path(eng_dir).resolve()
    for cand in [p, *p.parents]:
        if (cand / "scripts" / "escalation.py").is_file():
            return cand
    return None


def load_escalation(repo):
    """Path-load scripts/escalation.py (the benign/destructive pre-auth boundary + grant builder). It is not
    part of the installed CLI package, so load it by path exactly as __main__ loads program_intel.py."""
    import importlib.util
    p = Path(repo) / "scripts" / "escalation.py"
    if not p.is_file():
        return None
    spec = importlib.util.spec_from_file_location("rs_fleet_escalation", p)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def write_preauth_grants(eng_dir, classes, *, granted_by: str, path_prefixes=(),
                         hosts=None, esc=None, repo=None) -> dict:
    """Merge standing pre-auth grants for the given BENIGN ``classes`` into <eng>/runtime/approvals.json.

    Returns ``{written, refusals, hosts, grants}``: ``written`` is the count of NEW grants added, ``refusals``
    the ``[(class, reason)]`` for every class that was HARD-refused (destructive / unknown) — surfaced, never
    silently dropped. Idempotent (a byte-identical standing grant is not re-added). Never relaxes the gate —
    it only records grants the gate already honours; destructive classes yield NO grant. ``esc`` is the loaded
    escalation module (the caller may pass it; otherwise it is resolved from ``repo`` or by walking up from
    ``eng_dir``)."""
    eng = Path(eng_dir)
    if esc is None:
        esc = load_escalation(repo or _find_repo_from(eng))
    if esc is None:
        return {"written": 0, "refusals": [(c, "escalation.py not found — cannot pre-authorize") for c in classes],
                "hosts": [], "grants": []}
    hosts = list(hosts) if hosts is not None else scope_in_scope_hosts(eng)
    grants, refusals = esc.preauth_grants(classes, hosts, granted_by=granted_by,
                                          path_prefixes=path_prefixes)
    appr_path = eng / "runtime" / "approvals.json"
    try:
        current = json.loads(appr_path.read_text(encoding="utf-8")) if appr_path.is_file() else {}
    except Exception:
        current = {}
    if not isinstance(current, dict):
        current = {}
    existing = current.get("grants") if isinstance(current.get("grants"), list) else []
    existing_keys = {str(g.get("scope_granted", "")) for g in existing if isinstance(g, dict)}
    written = 0
    for g in grants:
        if str(g.get("scope_granted", "")) in existing_keys:
            continue
        existing.append(g)
        existing_keys.add(str(g.get("scope_granted", "")))
        written += 1
    current["grants"] = existing
    try:
        appr_path.parent.mkdir(parents=True, exist_ok=True)
        appr_path.write_text(json.dumps(current, indent=2) + "\n", encoding="utf-8")
    except Exception:
        pass
    return {"written": written, "refusals": refusals, "hosts": hosts, "grants": grants}


def make_notifier(eng_dir_for, *, emit=None):
    """Build the scheduler's ``notify(id, event, detail)`` callback that fires the operator notifier for a
    PENDING-APPROVAL or a FINDING-landed event — reusing notifier's one redaction choke point. Off by
    default (no webhook configured ⇒ a no-op), so this is safe to always wire."""
    def _notify(eng_id: str, event: str, detail: str) -> None:
        try:
            from . import notifier as _nf
            _nf.notify_event(eng_dir_for(eng_id), event, detail=detail, emit=emit)
        except Exception:
            pass
    return _notify
