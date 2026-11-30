"""Tests for the FLEET scheduler (cli/redstrike_cli/fleet.py) — the N-engagement supervisor.

Covers the deliverables' testable invariants with INJECTED spawn / liveness / readers (no real
subprocesses):
  * TARGET QUEUE enqueue + auto-advance: start up to the concurrency cap, advance a queued target when a
    running slot frees;
  * GLOBAL budget partition: each target's slice sums to <= the global cap;
  * the GLOBAL egress GOVERNOR cap: per-run rps = global_rps / max_concurrency, so the fleet's aggregate at
    full concurrency stays <= the global ceiling; the worker env carries it as REDSTRIKE_MAX_RPS;
  * AUTO-RESUME: a worker that parks on a pending approval goes BLOCKED, fires a pending-approval
    notification, and auto-resumes (--resume) once the pending queue drains;
  * the FINDING-landed notification fires on a findings increase;
  * DESTRUCTIVE classes stay HARD-gated: a pre-auth is never issued for them, benign ones are.
"""
import json
import os
import pathlib
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve()
sys.path.insert(0, str(HERE.parents[1]))  # cli/
REPO = HERE.parents[2]

from redstrike_cli import fleet  # noqa: E402


class _FakeHandle:
    def __init__(self, pid):
        self.pid = pid
        self.alive = True
        self._rc = 0

    def poll(self):
        return None if self.alive else self._rc


class _World:
    """A deterministic stand-in for the real world: spawn records the launch and returns a handle whose
    liveness WE control; the pending/findings readers return WE-set counts."""

    def __init__(self):
        self.pending: dict = {}
        self.findings: dict = {}
        self.spawns: list = []     # (id, budget, rps_cap, resume)
        self.handles: dict = {}
        self.notes: list = []      # (id, event, detail)
        self.terminated: list = []

    def spawn(self, target, *, budget, rps_cap, resume):
        self.spawns.append((target.id, budget, rps_cap, resume))
        h = _FakeHandle(pid=9000 + len(self.spawns))
        self.handles[target.id] = h
        return h

    def is_alive(self, h):
        return h is not None and h.poll() is None

    def pend(self, i):
        return self.pending.get(i, 0)

    def find(self, i):
        return self.findings.get(i, 0)

    def notify(self, i, ev, detail):
        self.notes.append((i, ev, detail))

    def terminate(self, h):
        self.terminated.append(h.pid)

    def finish(self, eid):
        self.handles[eid].alive = False


def _sched(world, ids, **kw):
    kw.setdefault("global_budget", 30.0)
    kw.setdefault("max_concurrency", 2)
    return fleet.FleetScheduler(
        ids, run_opts={}, spawn=world.spawn, is_alive=world.is_alive,
        pending_approvals=world.pend, accepted_findings=world.find, notify=world.notify, **kw)


class TestPureHelpers(unittest.TestCase):
    def test_partition_budget_even_split_sums_under_cap(self):
        self.assertAlmostEqual(fleet.partition_budget(30, 3), 10.0)
        # the sum of slices never exceeds the global cap (modulo the documented BUDGET_FLOOR tail)
        self.assertLessEqual(fleet.partition_budget(30, 3) * 3, 30.0 + 1e-9)
        # floored so a tiny budget still gives each worker a usable slice
        self.assertEqual(fleet.partition_budget(0, 5), fleet.BUDGET_FLOOR)

    def test_governor_caps_aggregate_rps(self):
        # per-run cap * max_concurrency <= global ceiling (the estate-wide-ban guard)
        cap = fleet.governor_rps(6, 3)
        self.assertEqual(cap, 2.0)
        self.assertLessEqual(cap * 3, 6.0 + 1e-9)
        # no global ceiling → None (each run paces by its own scope rps)
        self.assertIsNone(fleet.governor_rps(0, 4))
        self.assertIsNone(fleet.governor_rps(None, 4))

    def test_worker_env_sets_max_rps(self):
        env = fleet.worker_env(2.5, {"PATH": "x"})
        self.assertEqual(env["REDSTRIKE_MAX_RPS"], "2.5000")
        # None cap leaves the env untouched
        self.assertNotIn("REDSTRIKE_MAX_RPS", fleet.worker_env(None, {"PATH": "x"}))

    def test_build_run_argv_shape(self):
        argv = fleet.build_run_argv("eng-x", budget=12.5, allow=["Bash"], shard_models="a,b",
                                    resume=True, base=["RS"])
        self.assertEqual(argv[0], "RS")
        self.assertIn("--autonomous", argv)
        self.assertIn("--resume", argv)
        self.assertIn("eng-x", argv)
        self.assertIn("a,b", argv)
        i = argv.index("--max-budget-usd")
        self.assertEqual(float(argv[i + 1]), 12.5)


class TestQueueAndGovernor(unittest.TestCase):
    def test_enqueue_runs_to_concurrency_then_advances(self):
        w = _World()
        s = _sched(w, ["a", "b", "c"], global_budget=30, max_concurrency=2, global_rps=6)
        snap = s.tick()
        # two slots filled, one queued
        statuses = {t["id"]: t["status"] for t in snap["targets"]}
        self.assertEqual(sum(1 for v in statuses.values() if v == fleet.RUNNING), 2)
        self.assertEqual(statuses["c"], fleet.QUEUED)
        # each running target got its global-budget slice (30/3) and the governor rps cap (6/2)
        for t in snap["targets"]:
            self.assertAlmostEqual(t["budget"], 10.0)
            self.assertEqual(t["rps_cap"], 3.0)
        # auto-advance: when a slot frees, the queued target starts
        first_running = next(i for i, v in statuses.items() if v == fleet.RUNNING)
        w.finish(first_running)
        snap2 = s.tick()
        statuses2 = {t["id"]: t["status"] for t in snap2["targets"]}
        self.assertEqual(statuses2[first_running], fleet.DONE)
        self.assertEqual(statuses2["c"], fleet.RUNNING)  # c auto-advanced into the freed slot

    def test_governor_cap_never_exceeds_global_across_fleet(self):
        w = _World()
        s = _sched(w, ["a", "b", "c", "d"], max_concurrency=3, global_rps=9)
        s.tick()
        caps = [t.rps_cap for t in s.targets]
        self.assertTrue(all(c == 3.0 for c in caps))
        # at MOST max_concurrency run at once, each capped at 3 → aggregate <= 9
        self.assertLessEqual(max(caps) * s.max_concurrency, 9.0 + 1e-9)
        # and the spawned worker was actually handed that cap
        self.assertTrue(all(sp[2] == 3.0 for sp in w.spawns))

    def test_done_when_all_terminal(self):
        w = _World()
        s = _sched(w, ["a"], max_concurrency=1)
        s.tick()
        self.assertFalse(s.done())
        w.finish("a")
        s.tick()
        self.assertTrue(s.done())


class TestAutoResumeAndNotify(unittest.TestCase):
    def test_blocked_on_approval_then_auto_resume(self):
        w = _World()
        s = _sched(w, ["a"], global_budget=10, max_concurrency=1, max_resumes=3)
        s.tick()  # a running
        self.assertEqual(s.targets[0].status, fleet.RUNNING)
        # the worker exits with a pending approval → BLOCKED + a pending-approval ping
        w.pending["a"] = 2
        w.finish("a")
        s.tick()
        self.assertEqual(s.targets[0].status, fleet.BLOCKED)
        self.assertTrue(any(ev == "pending-approval" for _, ev, _ in w.notes))
        # operator approves → the pending queue drains → the fleet AUTO-RESUMES with --resume
        w.pending["a"] = 0
        s.tick()
        self.assertEqual(s.targets[0].status, fleet.RUNNING)
        self.assertTrue(any(sp[0] == "a" and sp[3] is True for sp in w.spawns),
                        "expected a --resume spawn after approval")

    def test_resume_cap_bounds_unclearable_block(self):
        w = _World()
        # max_resumes=0 → a worker that exits blocked is NOT held open forever; it terminates as DONE.
        s = _sched(w, ["a"], max_concurrency=1, max_resumes=0)
        s.tick()
        w.pending["a"] = 1
        w.finish("a")
        s.tick()
        self.assertEqual(s.targets[0].status, fleet.DONE)
        self.assertTrue(s.done())

    def test_finding_landed_notification(self):
        w = _World()
        s = _sched(w, ["a"], max_concurrency=1)
        s.tick()  # a running, baseline findings 0
        w.findings["a"] = 3
        s.tick()  # watch sees the increase
        self.assertTrue(any(i == "a" and ev == "finding-landed" for i, ev, _ in w.notes))

    def test_stop_terminates_and_marks_stopped(self):
        w = _World()
        s = _sched(w, ["a", "b", "c"], max_concurrency=2)
        s.tick()  # a,b running; c queued
        snap = s.stop(terminate=w.terminate)
        statuses = {t["id"]: t["status"] for t in snap["targets"]}
        self.assertTrue(all(v == fleet.STOPPED for v in statuses.values()))
        self.assertEqual(len(w.terminated), 2)  # the two running workers were signalled


class TestPreauthBoundary(unittest.TestCase):
    """The HARD line (Deliverable 2): destructive / irreversible classes are NEVER pre-authorized."""

    def _eng(self, tmp):
        eng = pathlib.Path(tmp) / "engagements" / "eng-x"
        (eng / "runtime").mkdir(parents=True)
        (eng / "runtime" / "scope.json").write_text(json.dumps({
            "in_scope": {"domains": ["app.example.com"], "urls": ["https://app.example.com"]}
        }), encoding="utf-8")
        return eng

    def test_benign_written_destructive_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng = self._eng(tmp)
            out = fleet.write_preauth_grants(
                eng, ["csrf", "upload-rce", "command-injection"],
                granted_by="op", path_prefixes=["/api"], repo=REPO)
            # exactly the benign class produced a grant; the destructive ones were refused
            self.assertEqual(out["written"], 1)
            refused = {c for c, _ in out["refusals"]}
            self.assertIn("upload-rce", refused)
            self.assertIn("command-injection", refused)
            # the grant is on disk and the destructive classes left NO grant
            saved = json.loads((eng / "runtime" / "approvals.json").read_text(encoding="utf-8"))
            self.assertEqual(len(saved["grants"]), 1)
            self.assertIn("csrf", saved["grants"][0]["scope_granted"])

    def test_preauth_is_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng = self._eng(tmp)
            fleet.write_preauth_grants(eng, ["csrf"], granted_by="op", path_prefixes=["/api"], repo=REPO)
            out2 = fleet.write_preauth_grants(eng, ["csrf"], granted_by="op", path_prefixes=["/api"], repo=REPO)
            self.assertEqual(out2["written"], 0)  # already present → not duplicated
            saved = json.loads((eng / "runtime" / "approvals.json").read_text(encoding="utf-8"))
            self.assertEqual(len(saved["grants"]), 1)

    def test_scope_hosts_from_runtime_scope(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng = self._eng(tmp)
            self.assertEqual(fleet.scope_in_scope_hosts(eng), ["app.example.com"])


if __name__ == "__main__":
    unittest.main()
