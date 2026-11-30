"""Tests for the autonomy loop-enforcement changes (Tier 2): transport block-adaptation (DELIVER 1),
in-loop deterministic replanning (DELIVER 2), and the per-host scheduling seed (DELIVER 3).

Kept in a DISTINCT file from test_runloop.py (per the task) with a small self-contained harness so it
never couples to that file's internals. Every assertion guards the ABSOLUTE INVARIANT where relevant:
the adaptations are ORDER / BUDGET / ADAPT-TIMING only and NEVER skip or gate coverage — a stopped run
leaves every category exactly as re-drivable as before.
"""
import json
import os
import pathlib
import sys
import tempfile
import unittest
from contextlib import contextmanager
from types import SimpleNamespace

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))  # cli/

from redstrike_cli import autorun, engines, runloop  # noqa: E402

REPO = pathlib.Path(runloop.__file__).resolve().parents[2]  # the worktree root (has scripts/, skills/)


@contextmanager
def _set_env(name, value):
    old = os.environ.get(name)
    if value is None:
        os.environ.pop(name, None)
    else:
        os.environ[name] = str(value)
    try:
        yield
    finally:
        if old is None:
            os.environ.pop(name, None)
        else:
            os.environ[name] = old


# --- minimal scripted fakes (no real `claude`) -------------------------------
class _Leg:
    def __init__(self, cost=0.1, tool_calls=5, rc=0, side_effect=None):
        self.cost, self.tool_calls, self.rc, self.side_effect = cost, tool_calls, rc, side_effect


class _FakeEngine:
    def __init__(self, legs):
        self.legs = list(legs)
        self.run_count = 0
        self.prompts = []

    def build_invocation(self, prep, repo, prompt, *, mode="autonomous", allow=None,
                         max_turns=200, max_budget=20.0, resume=False, model=None, shard_models=None):
        self.prompts.append(prompt)
        return SimpleNamespace(argv=["fake"], allowed=[], model=model)

    def run(self, prep, eng_dir, inv, *, mode="autonomous", audit=None):
        leg = self.legs[self.run_count] if self.run_count < len(self.legs) else self.legs[-1]
        self.run_count += 1
        if leg.side_effect:
            leg.side_effect(pathlib.Path(eng_dir))
        s = autorun.RunSummary(cost_usd=leg.cost, tool_calls=leg.tool_calls)
        return engines.RunResult(rc=leg.rc, summary=s, started="2026-01-01T00:00:00Z",
                                 ended="2026-01-01T00:05:00Z")


def _gate(values):
    seq, st = list(values), {"i": 0}

    def _g(repo, eng):
        i = min(st["i"], len(seq) - 1)
        st["i"] += 1
        return seq[i]
    return _g


def _prep():
    return SimpleNamespace(engagement_id="acme-eng", session_id="sess-1", scope={})


def _write_ledger(eng_dir, cats):
    (pathlib.Path(eng_dir) / "coverage_ledger.json").write_text(
        json.dumps({"categories": cats}), encoding="utf-8")


def _write_rate_state(eng_dir, *, host="api.acme.com", requests=20, blocks=18, waf="cloudflare"):
    """A rate_state.json whose rollup is 'blocked' (block_rate >= 0.5) for `host`."""
    (pathlib.Path(eng_dir) / "runtime").mkdir(parents=True, exist_ok=True)
    (pathlib.Path(eng_dir) / "runtime" / "rate_state.json").write_text(json.dumps({
        "hosts": {host: {"total_requests": requests, "total_blocks": blocks,
                         "statuses": {"403": blocks}, "challenges": 0, "waf": waf}}
    }), encoding="utf-8")


class _Eng:
    def __enter__(self):
        self._td = tempfile.TemporaryDirectory()
        self.dir = pathlib.Path(self._td.name)
        (self.dir / "runtime").mkdir()
        return self.dir

    def __exit__(self, *a):
        self._td.cleanup()


def _drive(engine, eng_dir, *, gate, repo=REPO, max_budget_usd=100.0, sleeps=None):
    return runloop.drive(
        engine, _prep(), repo, eng_dir, first_prompt="GO", extra_allow=[], max_turns=50,
        max_budget_usd=max_budget_usd, first_resume=False, audit=eng_dir / "runtime" / "autorun.jsonl",
        engagement_id="acme-eng", gate_verify=gate, emit=lambda _l: None, now=None,
        sleep=(sleeps.append if sleeps is not None else (lambda _s: None)))


# ============================================================================
# DELIVER 1 — transport block-adaptation
# ============================================================================
class TestTransportPureHelpers(unittest.TestCase):
    def test_backoff_is_exponential_and_capped(self):
        self.assertEqual(runloop.transport_backoff_seconds(0), 0.0)        # not blocked -> no backoff
        self.assertEqual(runloop.transport_backoff_seconds(1, base=30, cap=300), 30.0)
        self.assertEqual(runloop.transport_backoff_seconds(2, base=30, cap=300), 60.0)
        self.assertEqual(runloop.transport_backoff_seconds(3, base=30, cap=300), 120.0)
        self.assertEqual(runloop.transport_backoff_seconds(99, base=30, cap=300), 300.0)  # capped

    def test_reduced_shards_only_shrinks_when_blocked(self):
        ms = ["A", "B", "C", "D"]
        self.assertEqual(runloop.reduced_shards(ms, 0), ms)      # healthy path unchanged
        self.assertEqual(runloop.reduced_shards(ms, 1), ["A", "B"])    # halve
        self.assertEqual(runloop.reduced_shards(ms, 2), ["A"])         # halve again, floored
        self.assertEqual(runloop.reduced_shards(ms, 9), ["A"])         # never below 1
        self.assertEqual(runloop.reduced_shards(["A"], 5), ["A"])      # single shard stays

    def test_block_rate_read_from_rate_state(self):
        with _Eng() as eng:
            self.assertEqual(runloop.transport_block_rate(eng), 0.0)   # absent -> healthy
            _write_rate_state(eng, requests=20, blocks=18)
            self.assertAlmostEqual(runloop.transport_block_rate(eng), 0.9)
            rate, worst, waf = runloop._transport_detail(eng)
            self.assertAlmostEqual(rate, 0.9)
            self.assertEqual(worst, "api.acme.com")
            self.assertEqual(waf, "cloudflare")


class TestDecideStopTransportBreaker(unittest.TestCase):
    def test_breaker_trips_after_consecutive_blocked_legs(self):
        with _Eng() as eng:
            _write_ledger(eng, [{"id": "xss", "status": "pending"}])  # never clears -> gate != 0
            cur = runloop.Snapshot(pending=frozenset({"xss"}), findings=0, tool_calls=5, block_rate=0.9)
            # first blocked leg: counter 0 -> 1, keep looping
            stop, stalls, tstalls = runloop._decide_stop(
                REPO, eng, gate_verify=_gate([2]), prev=None, cur=cur, stalls=0, transport_stalls=0)
            self.assertIsNone(stop)
            self.assertEqual(tstalls, 1)
            # second consecutive blocked leg: counter 1 -> 2 == limit -> trip
            stop, stalls, tstalls = runloop._decide_stop(
                REPO, eng, gate_verify=_gate([2]), prev=cur, cur=cur, stalls=0, transport_stalls=1)
            self.assertEqual(stop, runloop.BLOCKED_ON_TRANSPORT)
            self.assertEqual(tstalls, 2)

    def test_a_clear_leg_resets_the_breaker(self):
        with _Eng() as eng:
            _write_ledger(eng, [{"id": "xss", "status": "pending"}])
            healthy = runloop.Snapshot(pending=frozenset({"xss"}), findings=1, tool_calls=5, block_rate=0.0)
            stop, _s, tstalls = runloop._decide_stop(
                REPO, eng, gate_verify=_gate([2]), prev=None, cur=healthy, stalls=0, transport_stalls=1)
            self.assertIsNone(stop)
            self.assertEqual(tstalls, 0)   # a non-blocked leg zeroes the consecutive counter

    def test_done_wins_over_a_blocked_transport(self):
        with _Eng() as eng:
            _write_ledger(eng, [{"id": "xss", "status": "attempted", "findings_count": 1}])
            cur = runloop.Snapshot(pending=frozenset(), findings=1, tool_calls=5, block_rate=0.9)
            stop, _s, _t = runloop._decide_stop(
                REPO, eng, gate_verify=_gate([0]), prev=None, cur=cur, stalls=0, transport_stalls=1)
            self.assertEqual(stop, runloop.DONE)   # a finished engagement is finished regardless of block

    def test_custom_stall_limit_env(self):
        with _Eng() as eng, _set_env("REDSTRIKE_TRANSPORT_STALL_LIMIT", "1"):
            _write_ledger(eng, [{"id": "xss", "status": "pending"}])
            cur = runloop.Snapshot(pending=frozenset({"xss"}), findings=0, tool_calls=5, block_rate=0.8)
            stop, _s, tstalls = runloop._decide_stop(
                REPO, eng, gate_verify=_gate([2]), prev=None, cur=cur, stalls=0, transport_stalls=0)
            self.assertEqual(stop, runloop.BLOCKED_ON_TRANSPORT)   # limit 1 -> trips on the first blocked leg


class TestDriveTransportBreakerIntegration(unittest.TestCase):
    def test_drive_stops_on_blocked_transport_and_backs_off(self):
        with _Eng() as eng, _set_env("REDSTRIKE_TRANSPORT_BACKOFF_SECONDS", "30"):
            _write_ledger(eng, [{"id": "xss", "status": "pending"},
                                {"id": "sqli", "status": "pending"}])
            _write_rate_state(eng, requests=20, blocks=18)   # estate-wide 403 wall from the first leg
            sleeps = []
            engine = _FakeEngine([_Leg(cost=0.1, tool_calls=5)])   # real tool work (not a no-progress stall)
            res = _drive(engine, eng, gate=_gate([2]), max_budget_usd=1000.0, sleeps=sleeps)
            # the 403/429 circuit breaker tripped after 2 consecutive blocked legs — NOT no-progress/budget
            self.assertEqual(res.reason, runloop.BLOCKED_ON_TRANSPORT)
            self.assertEqual(res.invocations, 2)
            self.assertIn("transport is BLOCKED", res.stop_detail)
            self.assertIn("--resume", res.stop_detail)
            # a pre-leg backoff fired before the 2nd leg (consumed the recorded block state between legs)
            self.assertIn(30.0, sleeps)
            # INVARIANT: nothing was skipped/gated — every category is still re-drivable (pending), the run
            # is just 'partial', identical in kind to budget-exhausted.
            led = json.loads((eng / "coverage_ledger.json").read_text())
            self.assertTrue(all(c["status"] == "pending" for c in led["categories"]))
            self.assertEqual(res.pending_count, 2)

    def test_loop_degraded_reason_transport_message(self):
        d = runloop.loop_degraded_reason(
            runloop.BLOCKED_ON_TRANSPORT, invocations=2, cumulative_cost=1.0, max_budget=20.0,
            pending_count=7, pending_approvals=0, block_rate=0.91, worst_host="api.acme.com",
            waf="cloudflare", transport_stalls=2)
        self.assertIn("BLOCKED", d)
        self.assertIn("api.acme.com", d)
        self.assertIn("cloudflare", d)
        self.assertIn("7 categor", d)
        self.assertIn("PARTIAL", d)


# ============================================================================
# DELIVER 2 — in-loop deterministic replanning
# ============================================================================
class TestReconvergeFixpoint(unittest.TestCase):
    def test_loops_until_converged(self):
        seq, calls = [2, 2, 0], {"n": 0}

        def fake_rc(repo, rel, args, **k):
            calls["n"] += 1
            return seq[min(calls["n"] - 1, len(seq) - 1)]
        orig = runloop._run_script_rc
        runloop._run_script_rc = fake_rc
        try:
            applied = runloop._reconverge_to_fixpoint(pathlib.Path("/repo"), pathlib.Path("/e"))
            self.assertEqual(applied, 2)   # two apply rounds (rc 2,2) then converged (rc 0)
            self.assertEqual(calls["n"], 3)
        finally:
            runloop._run_script_rc = orig

    def test_bounded_by_max_rounds(self):
        orig = runloop._run_script_rc
        runloop._run_script_rc = lambda repo, rel, args, **k: 2   # never converges
        try:
            applied = runloop._reconverge_to_fixpoint(pathlib.Path("/r"), pathlib.Path("/e"), max_rounds=3)
            self.assertEqual(applied, 3)   # capped, does not spin forever
        finally:
            runloop._run_script_rc = orig

    def test_missing_script_is_noop(self):
        orig = runloop._run_script_rc
        runloop._run_script_rc = lambda repo, rel, args, **k: None
        try:
            self.assertEqual(runloop._reconverge_to_fixpoint(pathlib.Path("/r"), pathlib.Path("/e")), 0)
        finally:
            runloop._run_script_rc = orig

    def test_real_reconverge_reopens_a_class_to_fixpoint(self):
        """End-to-end against the REAL reconverge.py: a mid-hunt discovery signal re-opens the class it
        routes to (terminal -> pending) and a second pass converges — the loop folds it deterministically."""
        m = json.loads((REPO / "skills" / "_contract" / "routing-map.json").read_text(encoding="utf-8"))
        cat = next(c for c in m["categories"]
                   if c.get("triggers") and not c.get("baseline") and c.get("phase") == "web")
        cid, trig = cat["id"], cat["triggers"][0]
        with _Eng() as eng:
            (eng / "coverage_ledger.json").write_text(json.dumps(
                {"categories": [{"id": cid, "status": "attempted", "findings_count": 1}],
                 "signals_used": []}), encoding="utf-8")
            (eng / "surface_ledger.json").write_text(json.dumps(
                {"engagement": eng.name, "surfaces": []}), encoding="utf-8")
            (eng / "reconvergence").mkdir()
            (eng / "reconvergence" / "inbox.jsonl").write_text(
                json.dumps({"source": "test", "signals": [trig]}) + "\n", encoding="utf-8")
            applied = runloop._reconverge_to_fixpoint(REPO, eng)
            self.assertGreaterEqual(applied, 1)
            led = json.loads((eng / "coverage_ledger.json").read_text(encoding="utf-8"))
            hit = next(c for c in led["categories"] if c["id"] == cid)
            self.assertEqual(hit["status"], "pending")   # re-opened (ORDER/replan — never a skip)


class TestSurfaceDriftStep(unittest.TestCase):
    def test_new_surface_routed_to_inbox_across_legs(self):
        with _Eng() as eng:
            hd = eng / "host-discovery"
            hd.mkdir()
            (hd / "host_discovery.json").write_text(json.dumps(
                {"live_hosts": [{"host": "app.acme.com", "url": "https://app.acme.com", "status": 200}],
                 "subdomains": ["app.acme.com"]}), encoding="utf-8")
            # leg 1: writes the baseline, nothing to diff yet
            runloop._surface_drift_step(REPO, eng)
            self.assertTrue((eng / "runtime" / "surface_baseline.json").is_file())
            inbox = eng / "reconvergence" / "inbox.jsonl"
            self.assertFalse(inbox.is_file() and inbox.read_text().strip())
            # a new subdomain appears during leg 2's hunt
            (hd / "host_discovery.json").write_text(json.dumps(
                {"live_hosts": [{"host": "app.acme.com", "url": "https://app.acme.com", "status": 200},
                                {"host": "beta.acme.com", "url": "https://beta.acme.com", "status": 200}],
                 "subdomains": ["app.acme.com", "beta.acme.com"]}), encoding="utf-8")
            runloop._surface_drift_step(REPO, eng)
            self.assertTrue(inbox.is_file())
            body = inbox.read_text(encoding="utf-8")
            self.assertIn("beta.acme.com", body)   # the drift was routed back to re-convergence


class TestStrategistRerankFlag(unittest.TestCase):
    def _touch(self, p, mtime):
        p.write_text("{}" if p.suffix == ".json" else "x", encoding="utf-8")
        os.utime(p, (mtime, mtime))

    def test_absent_plan_is_flagged_not_blocked(self):
        with _Eng() as eng:
            st = runloop.strategist_rerank_status(eng)
            self.assertFalse(st["present"])
            self.assertFalse(st["stale"])
            self.assertIn("coverage-map order", st["reason"])

    def test_stale_when_findings_newer_than_plan(self):
        with _Eng() as eng:
            plan = eng / "hunt_plan.json"
            plan.write_text(json.dumps({"iteration": 1, "queue": []}), encoding="utf-8")
            os.utime(plan, (1000.0, 1000.0))
            (eng / "idor").mkdir()
            f = eng / "idor" / "findings.json"
            f.write_text("[]", encoding="utf-8")
            os.utime(f, (2000.0, 2000.0))   # findings landed AFTER the last rank
            st = runloop.strategist_rerank_status(eng)
            self.assertTrue(st["present"])
            self.assertTrue(st["stale"])
            self.assertEqual(st["iteration"], 1)

    def test_current_when_plan_newer_than_findings(self):
        with _Eng() as eng:
            (eng / "idor").mkdir()
            f = eng / "idor" / "findings.json"
            f.write_text("[]", encoding="utf-8")
            os.utime(f, (1000.0, 1000.0))
            plan = eng / "hunt_plan.json"
            plan.write_text(json.dumps({"iteration": 3, "queue": []}), encoding="utf-8")
            os.utime(plan, (2000.0, 2000.0))
            st = runloop.strategist_rerank_status(eng)
            self.assertFalse(st["stale"])

    def test_flag_writes_marker_and_continue_prompt_directive(self):
        with _Eng() as eng:
            plan = eng / "hunt_plan.json"
            plan.write_text(json.dumps({"iteration": 1, "queue": []}), encoding="utf-8")
            os.utime(plan, (1000.0, 1000.0))
            (eng / "idor").mkdir()
            f = eng / "idor" / "findings.json"
            f.write_text("[]", encoding="utf-8")
            os.utime(f, (2000.0, 2000.0))
            emitted = []
            st = runloop.flag_strategist_rerank(eng, emit=emitted.append)
            self.assertTrue(st["stale"])
            marker = json.loads((eng / "runtime" / "strategist_status.json").read_text())
            self.assertTrue(marker["stale"])
            self.assertTrue(any("strategist" in e.lower() for e in emitted))
            # the detection becomes an ACTIONABLE continue-prompt directive (not silent prose)
            self.assertIn("STRATEGIST RE-RANK OWED", runloop.continue_prompt("e", eng))


class TestRunPlanStepsOrchestration(unittest.TestCase):
    def test_run_plan_steps_flags_strategist_and_is_best_effort(self):
        # Against a no-scripts repo path the script steps no-op; the strategist flag still runs + records.
        with _Eng() as eng:
            _write_ledger(eng, [{"id": "xss", "status": "attempted", "findings_count": 1}])
            runloop.run_plan_steps(eng / "no-such-repo", eng)   # must not raise
            self.assertTrue((eng / "runtime" / "strategist_status.json").is_file())


# ============================================================================
# DELIVER 3 — per-host scheduling seed
# ============================================================================
class TestHostFocusClause(unittest.TestCase):
    def _plan(self, eng, hosts):
        (pathlib.Path(eng) / "host_plan.json").write_text(json.dumps({"hosts": hosts}), encoding="utf-8")

    def test_empty_when_no_plan(self):
        with _Eng() as eng:
            self.assertEqual(runloop.host_focus_clause(eng), "")

    def test_orders_deep_and_samples_tail_never_skips(self):
        with _Eng() as eng:
            self._plan(eng, [{"host": "a.acme.com", "tier": "deep"},
                             {"host": "b.acme.com", "tier": "deep"},
                             {"host": "c.acme.com", "tier": "sample"}])
            clause = runloop.host_focus_clause(eng)
            self.assertIn("a.acme.com", clause)
            self.assertIn("DEEP", clause)
            self.assertIn("SAMPLE", clause)
            self.assertIn("never a skip", clause)   # the invariant is stated in the directive

    def test_shards_slice_the_deep_hosts(self):
        with _Eng() as eng:
            self._plan(eng, [{"host": "h0", "tier": "deep"}, {"host": "h1", "tier": "deep"},
                             {"host": "h2", "tier": "deep"}, {"host": "h3", "tier": "deep"}])
            c0 = runloop.host_focus_clause(eng, shard_idx=0, n_shards=2)
            c1 = runloop.host_focus_clause(eng, shard_idx=1, n_shards=2)
            self.assertIn("h0", c0)
            self.assertIn("h2", c0)   # deep[0::2]
            self.assertIn("h1", c1)
            self.assertIn("h3", c1)   # deep[1::2]
            self.assertNotIn("h1", c0)


class TestDrivePoolShardReduction(unittest.TestCase):
    def test_pool_reduces_shards_when_transport_blocked(self):
        # Import the pool harness lazily from the sibling test module to avoid duplicating it.
        import importlib
        tr = importlib.import_module("test_runloop")
        with _Eng() as eng, _set_env("REDSTRIKE_TRANSPORT_STALL_LIMIT", "9"), \
                _set_env("REDSTRIKE_MAX_INVOCATIONS", "2"):
            _write_ledger(eng, [{"id": "xss", "status": "pending"}])   # never clears
            _write_rate_state(eng, requests=20, blocks=18)             # blocked from the first wave
            engine = tr._FakePoolEngine(
                {m: [tr._PoolLeg(cost=0.1, tool_calls=5)] for m in ("A", "B", "C", "D")},
                default=tr._PoolLeg(cost=0.1, tool_calls=5))
            res = runloop.drive_pool(
                engine, _prep(), REPO, eng, first_prompt="GO", extra_allow=[], max_turns=50,
                max_budget_usd=1000.0, first_resume=False, audit=eng / "runtime" / "autorun.jsonl",
                engagement_id="acme-eng", shard_models="A,B,C,D", gate_verify=_gate([2]),
                emit=lambda _l: None, sleep=lambda _s: None, executor_factory=tr._RecordingFactory())
            self.assertEqual(res.invocations, 2)
            # wave 1 fanned out all 4 shards; wave 2 (after a blocked wave) halved to 2
            models = engine.models_seen
            self.assertEqual(models[:4], ["A", "B", "C", "D"])   # wave 1: full fan-out
            self.assertEqual(models[4:], ["A", "B"])             # wave 2: reduced to 4>>1 == 2 shards
            # INVARIANT: the category is still pending (nothing skipped), just fewer parallel workers
            led = json.loads((eng / "coverage_ledger.json").read_text())
            self.assertEqual(led["categories"][0]["status"], "pending")


if __name__ == "__main__":
    unittest.main()
