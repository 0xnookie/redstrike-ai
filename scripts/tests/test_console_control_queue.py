#!/usr/bin/env python3
"""Tests for the control plane's FLEET QUEUE + approve auto-resume (scripts/console_control.py).

These drive the module functions directly (no socket), with the worker spawn stubbed so no real
`redstrike run` process launches:
  * POST /api/queue (start_fleet): enqueues K engagements, partitions the global budget, applies the
    governor rps cap, and runs them concurrently on the supervisor thread;
  * a SECOND start while one is running is refused (one fleet at a time);
  * POST /api/queue/stop (stop_fleet) terminates the workers and marks the queue stopped;
  * DESTRUCTIVE pre-auth stays HARD-gated — a queue pre_auth for a destructive class writes NO grant and
    is reported as a refusal;
  * approve with resume:true AUTO-RESUMES (launches a --resume run) — the gap this closes.
"""
import json
import pathlib
import sys
import tempfile
import threading
import time
import unittest
from http import HTTPStatus

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
sys.path.insert(0, str(SCRIPTS))

import console_control as cc  # noqa: E402


class _FakeProc:
    def __init__(self, pid):
        self.pid = pid
        self._alive = True

    def poll(self):
        return None if self._alive else 0


def _mk_engagement(root: pathlib.Path, name: str):
    eng = root / name
    (eng / "runtime").mkdir(parents=True)
    (eng / "scope.yaml").write_text("engagement: " + name + "\n", encoding="utf-8")
    (eng / "runtime" / "scope.json").write_text(json.dumps({
        "in_scope": {"domains": ["app.example.com"], "urls": []}
    }), encoding="utf-8")
    return eng


class _FakeSpawnFactory:
    """Replaces cc._make_fleet_spawn: records spawns and returns alive fake procs (no real subprocess)."""
    def __init__(self):
        self.spawns = []

    def __call__(self, run_opts):
        def _spawn(target, *, budget, rps_cap, resume):
            self.spawns.append((target.id, budget, rps_cap, resume))
            return _FakeProc(pid=4000 + len(self.spawns))
        return _spawn


class _FleetTestBase(unittest.TestCase):
    def setUp(self):
        self._orig_make = cc._make_fleet_spawn
        self._orig_term = cc._terminate
        self.factory = _FakeSpawnFactory()
        cc._make_fleet_spawn = self.factory          # no real worker processes
        cc._terminate = lambda proc: None            # don't signal real pids
        cc._FLEET["sched"] = None
        cc._FLEET["thread"] = None
        cc._RUNS.clear()
        cc._ENDED.clear()
        self._tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self._tmp.name)

    def tearDown(self):
        try:
            cc.stop_fleet()
            th = cc._FLEET.get("thread")
            if th:
                th.join(timeout=3)
        except Exception:
            pass
        cc._make_fleet_spawn = self._orig_make
        cc._terminate = self._orig_term
        cc._FLEET["sched"] = None
        cc._FLEET["thread"] = None
        cc._RUNS.clear()
        cc._ENDED.clear()
        self._tmp.cleanup()

    def _wait_running(self, timeout=3.0):
        end = time.time() + timeout
        while time.time() < end:
            snap = cc.fleet_snapshot()
            if any(t["status"] == cc.fleetmod.RUNNING for t in snap["targets"]):
                return snap
            time.sleep(0.02)
        return cc.fleet_snapshot()


class TestFleetQueue(_FleetTestBase):
    def test_enqueue_partitions_budget_and_caps_rps(self):
        _mk_engagement(self.root, "a")
        _mk_engagement(self.root, "b")
        _mk_engagement(self.root, "c")
        resp = cc.start_fleet(self.root, {
            "ids": ["a", "b", "c"], "max_budget": 30, "max_concurrency": 2, "global_rps": 6,
            "poll_seconds": 0.02,
        })
        self.assertTrue(resp["ok"])
        self.assertEqual(resp["per_run_rps_cap"], 3.0)         # governor: 6 / 2
        for t in resp["targets"]:
            self.assertAlmostEqual(t["budget"], 10.0)          # global 30 / 3 engagements
            self.assertEqual(t["rps_cap"], 3.0)
        snap = self._wait_running()
        running = [t for t in snap["targets"] if t["status"] == cc.fleetmod.RUNNING]
        self.assertEqual(len(running), 2)                      # concurrency cap honored
        self.assertTrue(all(sp[2] == 3.0 for sp in self.factory.spawns))  # cap handed to each worker env

    def test_second_fleet_refused_while_running(self):
        _mk_engagement(self.root, "a")
        cc.start_fleet(self.root, {"ids": ["a"], "max_concurrency": 1, "poll_seconds": 0.02})
        self._wait_running()
        resp2 = cc.start_fleet(self.root, {"ids": ["a"], "poll_seconds": 0.02})
        self.assertFalse(resp2["ok"])
        self.assertTrue(resp2.get("running"))

    def test_stop_marks_stopped(self):
        _mk_engagement(self.root, "a")
        _mk_engagement(self.root, "b")
        cc.start_fleet(self.root, {"ids": ["a", "b"], "max_concurrency": 2, "poll_seconds": 0.02})
        self._wait_running()
        snap = cc.stop_fleet()
        self.assertTrue(all(t["status"] == cc.fleetmod.STOPPED for t in snap["targets"]))

    def test_unknown_engagement_refused(self):
        _mk_engagement(self.root, "a")
        resp = cc.start_fleet(self.root, {"ids": ["a", "ghost"]})
        self.assertFalse(resp["ok"])
        self.assertIn("ghost", resp["error"])

    def test_destructive_preauth_hard_refused_benign_written(self):
        eng = _mk_engagement(self.root, "a")
        resp = cc.start_fleet(self.root, {
            "ids": ["a"], "max_concurrency": 1, "poll_seconds": 0.02,
            "pre_auth": ["csrf", "upload-rce"], "pre_auth_paths": ["/api"],
        })
        self.assertTrue(resp["ok"])
        refused = {r["class"] for r in resp.get("preauth_refusals", [])}
        self.assertIn("upload-rce", refused)                   # destructive stays HARD-gated
        saved = json.loads((eng / "runtime" / "approvals.json").read_text(encoding="utf-8"))
        # exactly the benign grant was written; the destructive class produced NO grant
        self.assertEqual(len(saved["grants"]), 1)
        self.assertIn("csrf", saved["grants"][0]["scope_granted"])
        self.assertNotIn("upload-rce", json.dumps(saved))


class _CliStub:
    """Stubs cc._run_cli: a foreground approve returns rc 0; a background run returns a tracked fake proc."""
    def __init__(self):
        self.calls = []

    def __call__(self, args, *, capture=True, background=False):
        self.calls.append((list(args), background))
        if background:
            return _FakeProc(pid=5000 + len(self.calls))

        class _P:
            returncode = 0
            stdout = ""
            stderr = ""
        return _P()


class TestApproveAutoResume(unittest.TestCase):
    def setUp(self):
        self._orig = cc._run_cli
        self.stub = _CliStub()
        cc._run_cli = self.stub
        cc._RUNS.clear()
        cc._ENDED.clear()
        cc._FLEET["sched"] = None
        cc._FLEET["thread"] = None

    def tearDown(self):
        cc._run_cli = self._orig
        cc._RUNS.clear()
        cc._ENDED.clear()

    def _handler(self, token="tok"):
        cls = cc.make_control_handler(pathlib.Path("."), token)
        inst = cls.__new__(cls)
        inst._captured = []
        inst._json = lambda status, obj: inst._captured.append((status, obj))  # type: ignore[attr-defined]
        return inst

    def test_approve_with_resume_auto_launches(self):
        h = self._handler()
        h._approve("eng-x", {"all": True, "resume": True})
        status, obj = h._captured[-1]
        self.assertEqual(status, HTTPStatus.OK)
        self.assertTrue(obj["ok"])
        self.assertEqual(obj["auto_resume"], "launched")       # the gap this closes: it auto-resumes
        # a background `run --autonomous --resume` was launched and tracked
        self.assertTrue(any(bg and "--resume" in a for a, bg in self.stub.calls))
        self.assertIn("eng-x", cc._RUNS)

    def test_approve_without_resume_does_not_relaunch(self):
        h = self._handler()
        h._approve("eng-x", {"all": True})
        status, obj = h._captured[-1]
        self.assertTrue(obj["ok"])
        self.assertNotIn("auto_resume", obj)                   # unchanged legacy behavior
        self.assertNotIn("eng-x", cc._RUNS)
        self.assertFalse(any(bg for _, bg in self.stub.calls))  # nothing launched


if __name__ == "__main__":
    unittest.main()
