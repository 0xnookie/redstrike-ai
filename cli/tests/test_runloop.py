import concurrent.futures
import io
import json
import os
import pathlib
import sys
import tempfile
import threading
import unittest
from contextlib import contextmanager, redirect_stdout
from types import SimpleNamespace


@contextmanager
def _set_env(name, value):
    """Temporarily set (or, if value is None, unset) an env var; restore it afterward."""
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

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))  # cli/

from redstrike_cli import autorun, diagnostics, engagement, engines, runloop  # noqa: E402
from redstrike_cli.__main__ import main  # noqa: E402


# --- scripted fakes (no real `claude`) ---------------------------------------
class _Leg:
    """One scripted engine invocation: its cost, the tool calls it made, its rc, and an optional
    side effect that mutates the engagement dir (write the ledger / findings / approvals)."""

    def __init__(self, cost=0.0, tool_calls=0, rc=0, side_effect=None):
        self.cost = cost
        self.tool_calls = tool_calls
        self.rc = rc
        self.side_effect = side_effect


class _FakeEngine:
    def __init__(self, legs):
        self.legs = list(legs)
        self.budgets = []
        self.prompts = []
        self.resumes = []
        self.run_count = 0

    def build_invocation(self, prep, repo, prompt, *, mode="autonomous", allow=None,
                         max_turns=200, max_budget=20.0, resume=False):
        self.budgets.append(max_budget)
        self.prompts.append(prompt)
        self.resumes.append(resume)
        return SimpleNamespace(argv=["fake"], allowed=[])

    def run(self, prep, eng_dir, inv, *, mode="autonomous", audit=None):
        leg = self.legs[self.run_count] if self.run_count < len(self.legs) else self.legs[-1]
        self.run_count += 1
        if leg.side_effect:
            leg.side_effect(pathlib.Path(eng_dir))
        s = autorun.RunSummary(cost_usd=leg.cost, tool_calls=leg.tool_calls)
        return engines.RunResult(rc=leg.rc, summary=s, started="2026-01-01T00:00:00Z",
                                 ended="2026-01-01T00:05:00Z")


def _gate(values):
    """A gate.verify stand-in that returns the scripted ints in order, repeating the last."""
    seq = list(values)
    state = {"i": 0}

    def _g(repo, eng):
        i = min(state["i"], len(seq) - 1)
        state["i"] += 1
        return seq[i]
    return _g


def _clock(values):
    seq = list(values)
    state = {"i": 0}

    def _c():
        i = min(state["i"], len(seq) - 1)
        state["i"] += 1
        return seq[i]
    return _c


def _prep():
    return SimpleNamespace(engagement_id="acme-eng", session_id="sess-1", scope={})


def _write_ledger(eng_dir, cats):
    (pathlib.Path(eng_dir) / "coverage_ledger.json").write_text(
        json.dumps({"categories": cats}), encoding="utf-8")


def _advancing_ledger():
    """A per-leg side_effect that makes GENUINE ledger progress every leg (monotone findings on a still-
    pending category) WITHOUT ever clearing the gate — so a ceiling test (budget / max-invocations) exercises
    the ceiling, not the ledger-advancement no-progress breaker (which now ignores raw tool calls)."""
    n = {"i": 0}

    def _se(e):
        n["i"] += 1
        _write_ledger(e, [{"id": "xss", "status": "pending", "findings_count": n["i"]}])
    return _se


def _silent(_line):
    return None


class _Eng:
    """A temp engagement dir with runtime/ ready."""

    def __enter__(self):
        self._td = tempfile.TemporaryDirectory()
        self.dir = pathlib.Path(self._td.name)
        (self.dir / "runtime").mkdir()
        return self.dir

    def __exit__(self, *a):
        self._td.cleanup()


def _drive(engine, eng_dir, *, gate, max_budget_usd=100.0, first_resume=False, now=None,
           prep=None):
    return runloop.drive(
        engine, prep or _prep(), pathlib.Path("/repo"), eng_dir,
        first_prompt="GO", extra_allow=[], max_turns=50, max_budget_usd=max_budget_usd,
        first_resume=first_resume, audit=eng_dir / "runtime" / "autorun.jsonl",
        engagement_id="acme-eng", gate_verify=gate, emit=_silent, now=now,
        sleep=lambda _s: None,   # no real backoff sleeps in tests
    )


# --- the loop behaviors -------------------------------------------------------
class TestDriveCompletion(unittest.TestCase):
    def test_resumes_until_gate_clear(self):
        with _Eng() as eng:
            _write_ledger(eng, [{"id": "xss", "status": "pending", "findings_count": 0},
                                {"id": "sqli", "status": "pending", "findings_count": 0}])

            def done(e):
                _write_ledger(e, [{"id": "xss", "status": "attempted", "findings_count": 1},
                                  {"id": "sqli", "status": "attempted", "findings_count": 0}])

            legs = [_Leg(cost=0.1, tool_calls=5), _Leg(cost=0.1, tool_calls=5),
                    _Leg(cost=0.1, tool_calls=5, side_effect=done)]
            engine = _FakeEngine(legs)
            res = _drive(engine, eng, gate=_gate([2, 2, 0]), first_resume=False)

            self.assertEqual(res.reason, runloop.DONE)
            self.assertEqual(res.invocations, 3)
            # first leg honors the operator resume flag (False here); every later leg resumes
            self.assertFalse(engine.resumes[0])
            self.assertTrue(all(engine.resumes[1:]))
            # first prompt is the launch prompt; resume legs get a continue-prompt
            self.assertEqual(engine.prompts[0], "GO")
            self.assertIn("Continue Redstrike engagement", engine.prompts[1])
            # combined result carries first→last bounds + cumulative cost on the summary
            self.assertEqual(res.result.started, "2026-01-01T00:00:00Z")
            self.assertAlmostEqual(res.result.summary.cost_usd, 0.3)

    def test_first_resume_flag_is_honored(self):
        with _Eng() as eng:
            _write_ledger(eng, [{"id": "xss", "status": "pending"}])
            engine = _FakeEngine([_Leg(cost=0.1, tool_calls=5, side_effect=lambda e: _write_ledger(
                e, [{"id": "xss", "status": "attempted", "findings_count": 1}]))])
            res = _drive(engine, eng, gate=_gate([0]), first_resume=True)
            self.assertEqual(res.reason, runloop.DONE)
            self.assertEqual(res.invocations, 1)
            self.assertTrue(engine.resumes[0])  # operator --resume carried into the first leg


class TestDriveCeilings(unittest.TestCase):
    def test_global_budget_respected(self):
        with _Eng() as eng:
            _write_ledger(eng, [{"id": "xss", "status": "pending"}])  # never clears
            # each leg makes genuine ledger progress (so the BUDGET ceiling trips, not the no-progress breaker)
            engine = _FakeEngine([_Leg(cost=7.0, tool_calls=5, side_effect=_advancing_ledger())])
            res = _drive(engine, eng, gate=_gate([2]), max_budget_usd=20.0)

            self.assertEqual(res.reason, runloop.BUDGET_EXHAUSTED)
            self.assertEqual(res.invocations, 3)
            # each leg is capped at the REMAINING global budget, never more than the total
            self.assertEqual(engine.budgets, [20.0, 13.0, 6.0])
            self.assertTrue(all(b <= 20.0 for b in engine.budgets))
            self.assertAlmostEqual(res.cumulative_cost, 21.0)

    def test_max_invocations_cap(self):
        with _Eng() as eng:
            _write_ledger(eng, [{"id": "xss", "status": "pending"}])
            # progress each leg so the INVOCATION ceiling trips, not the no-progress breaker
            engine = _FakeEngine([_Leg(cost=0.1, tool_calls=5, side_effect=_advancing_ledger())])
            old = os.environ.get("REDSTRIKE_MAX_INVOCATIONS")
            os.environ["REDSTRIKE_MAX_INVOCATIONS"] = "3"
            try:
                res = _drive(engine, eng, gate=_gate([2]), max_budget_usd=1000.0)
            finally:
                if old is None:
                    os.environ.pop("REDSTRIKE_MAX_INVOCATIONS", None)
                else:
                    os.environ["REDSTRIKE_MAX_INVOCATIONS"] = old
            self.assertEqual(res.reason, runloop.MAX_INVOCATIONS)
            self.assertEqual(res.invocations, 3)

    def test_wall_clock_backstop(self):
        with _Eng() as eng:
            _write_ledger(eng, [{"id": "xss", "status": "pending"}])
            engine = _FakeEngine([_Leg(cost=0.1, tool_calls=5)])
            old = os.environ.get("REDSTRIKE_MAX_WALL_SECONDS")
            os.environ["REDSTRIKE_MAX_WALL_SECONDS"] = "10"
            try:
                # clock: start=0 (deadline=10), then 100 at the next ceiling check
                res = _drive(engine, eng, gate=_gate([2]), max_budget_usd=1000.0,
                             now=_clock([0.0, 100.0]))
            finally:
                if old is None:
                    os.environ.pop("REDSTRIKE_MAX_WALL_SECONDS", None)
                else:
                    os.environ["REDSTRIKE_MAX_WALL_SECONDS"] = old
            self.assertEqual(res.reason, runloop.WALL_CLOCK)
            self.assertEqual(res.invocations, 1)


class TestDriveBreakers(unittest.TestCase):
    def test_no_progress_breaker(self):
        with _Eng() as eng:
            _write_ledger(eng, [{"id": "xss", "status": "pending"}])  # constant; no findings
            engine = _FakeEngine([_Leg(cost=0.1, tool_calls=0)])      # zero tool work every leg
            res = _drive(engine, eng, gate=_gate([2]), max_budget_usd=1000.0)
            self.assertEqual(res.reason, runloop.NO_PROGRESS)
            # CORRECTED: the ledger-advancement breaker trips on STALL_LIMIT (3) consecutive no-advancement
            # legs (raised 2->3 so a deep single-class leg isn't false-stalled).
            self.assertEqual(res.invocations, 3)

    def test_blocked_on_approval(self):
        with _Eng() as eng:
            _write_ledger(eng, [{"id": "xss", "status": "pending"}])

            def advance_and_defer(e):
                # leg 1 ADVANCED the ledger (a finding) AND deferred an exploit → real progress, keep going
                _write_ledger(e, [{"id": "xss", "status": "pending", "findings_count": 1}])
                (pathlib.Path(e) / "runtime" / "approvals_pending.json").write_text(
                    json.dumps([{"fingerprint": "abc123", "summary": "Bash(sqlmap ...)"}]),
                    encoding="utf-8")

            legs = [_Leg(cost=0.1, tool_calls=5, side_effect=advance_and_defer),  # advanced + deferred
                    _Leg(cost=0.1, tool_calls=0)]                                  # then only waiting
            engine = _FakeEngine(legs)
            res = _drive(engine, eng, gate=_gate([2]), max_budget_usd=1000.0)
            self.assertEqual(res.reason, runloop.BLOCKED_ON_APPROVAL)
            self.assertEqual(res.invocations, 2)
            self.assertIn("await operator approval", res.stop_detail)

    def test_deferral_only_legs_park_not_loop(self):
        # Regression (the autonomous money-burn loop): an engine that defers a DIFFERENT command every
        # leg — so the pending-approvals queue climbs — must PARK on BLOCKED_ON_APPROVAL after a single
        # non-advancing leg, NOT treat the growing queue as progress and resume until the budget is gone.
        with _Eng() as eng:
            _write_ledger(eng, [{"id": "xss", "status": "pending"}])
            seen = {"n": 0}

            def defer_a_new_command(e):
                seen["n"] += 1   # a new fingerprint each leg (engine phrased the deferred command differently)
                pend = [{"fingerprint": f"fp{i}", "summary": f"dig variant {i}"} for i in range(seen["n"])]
                (pathlib.Path(e) / "runtime" / "approvals_pending.json").write_text(
                    json.dumps(pend), encoding="utf-8")

            legs = [_Leg(cost=0.5, tool_calls=3, side_effect=defer_a_new_command) for _ in range(6)]
            engine = _FakeEngine(legs)
            res = _drive(engine, eng, gate=_gate([2]), max_budget_usd=1000.0)
            self.assertEqual(res.reason, runloop.BLOCKED_ON_APPROVAL)
            self.assertLessEqual(res.invocations, 2)   # parks fast — does NOT burn through all 6 legs
            self.assertIn("await operator approval", res.stop_detail)

    def test_gate_exception_does_not_crash(self):
        with _Eng() as eng:
            _write_ledger(eng, [{"id": "xss", "status": "pending"}])
            engine = _FakeEngine([_Leg(cost=0.1, tool_calls=0)])

            def boom(repo, eng_):
                raise RuntimeError("verify_completion blew up")

            # gate throws -> "cannot confirm done"; the no-progress breaker still stops the loop
            res = _drive(engine, eng, gate=boom, max_budget_usd=1000.0)
            self.assertEqual(res.reason, runloop.NO_PROGRESS)


# --- pure helpers -------------------------------------------------------------
class TestPureHelpers(unittest.TestCase):
    def test_pending_ids(self):
        led = {"categories": [{"id": "xss", "status": "pending"},
                              {"id": "sqli", "status": "attempted"},
                              {"id": "idor", "status": "pending"}]}
        self.assertEqual(runloop.pending_ids(led), frozenset({"xss", "idor"}))
        self.assertEqual(runloop.pending_ids(None), frozenset())

    def test_made_progress_first_leg(self):
        # CORRECTED (ledger-advancement redefinition): progress is LEDGER advancement, not raw tool calls.
        # On the first leg (no baseline) only a CONCRETE OUTPUT the leg produced counts — a finding; tool
        # calls alone (busy-but-unproductive) do NOT, and cumulative-state counts (covered/surface_tested)
        # are not attributable to this leg without a baseline.
        self.assertFalse(runloop.made_progress(None, runloop.Snapshot(tool_calls=5)))   # tool work != progress
        self.assertTrue(runloop.made_progress(None, runloop.Snapshot(findings=1)))
        # a newly-deferred approval is NOT progress — it is pending work + the signal to PARK for the
        # operator, never forward motion (else a defer-every-leg engine burns the whole budget).
        self.assertFalse(runloop.made_progress(None, runloop.Snapshot(approvals=1)))
        self.assertFalse(runloop.made_progress(None, runloop.Snapshot(tool_calls=0, findings=0)))

    def test_made_progress_vs_prev(self):
        # CORRECTED: progress vs the prior leg is advancement in the ON-DISK LEDGERS, never raw tool calls.
        prev = runloop.Snapshot(pending=frozenset({"a", "b"}), findings=0, surface_tested=2,
                                covered=1, escalation_depth=1, approvals=0, tool_calls=3)
        same = dict(pending=frozenset({"a", "b"}), findings=0, surface_tested=2,
                    covered=1, escalation_depth=1, approvals=0)
        # identical ledger + ~zero/huge tool calls == NO progress (tool calls no longer count)
        self.assertFalse(runloop.made_progress(prev, runloop.Snapshot(**same, tool_calls=0)))
        self.assertFalse(runloop.made_progress(prev, runloop.Snapshot(**same, tool_calls=99)))
        # a shrunk pending set is progress
        self.assertTrue(runloop.made_progress(
            prev, runloop.Snapshot(**{**same, "pending": frozenset({"a"})})))
        # a new finding is progress
        self.assertTrue(runloop.made_progress(prev, runloop.Snapshot(**{**same, "findings": 1})))
        # a newly-tested surface element is progress
        self.assertTrue(runloop.made_progress(prev, runloop.Snapshot(**{**same, "surface_tested": 3})))
        # a newly-covered/terminal category is progress
        self.assertTrue(runloop.made_progress(prev, runloop.Snapshot(**{**same, "covered": 2})))
        # a deepened escalation ladder on a producing class is progress
        self.assertTrue(runloop.made_progress(prev, runloop.Snapshot(**{**same, "escalation_depth": 2})))
        # a newly-deferred approval with NO other ledger delta is NOT progress — it is pending work that
        # parks the run for the operator; counting it let a defer-every-leg engine burn the whole budget.
        self.assertFalse(runloop.made_progress(prev, runloop.Snapshot(**{**same, "approvals": 1})))

    def test_continue_prompt_names_outstanding(self):
        with _Eng() as eng:
            _write_ledger(eng, [{"id": "xss", "status": "attempted", "findings_count": 2},
                                {"id": "sqli", "status": "pending"},
                                {"id": "idor", "status": "attempted", "findings_count": 0}])
            p = runloop.continue_prompt("acme-eng", eng)
            self.assertIn("sqli", p)       # pending -> outstanding
            self.assertIn("idor", p)       # attempted-with-0-findings -> outstanding
            self.assertNotIn("- xss", p)   # attempted-with-findings -> done, not listed
            self.assertIn("do not re-ask", p.lower())

    def test_continue_prompt_fallback_when_no_ledger(self):
        with _Eng() as eng:  # no ledger written
            p = runloop.continue_prompt("acme-eng", eng)
            self.assertIn("coverage_ledger.json", p)
            self.assertIn("write the report", p)

    def test_loop_degraded_reason(self):
        self.assertIsNone(runloop.loop_degraded_reason(
            runloop.DONE, invocations=3, cumulative_cost=1.0, max_budget=20.0,
            pending_count=0, pending_approvals=0))
        r = runloop.loop_degraded_reason(
            runloop.BUDGET_EXHAUSTED, invocations=4, cumulative_cost=19.9, max_budget=20.0,
            pending_count=5, pending_approvals=0)
        self.assertIn("budget", r.lower())
        self.assertIn("5 categor", r)
        b = runloop.loop_degraded_reason(
            runloop.BLOCKED_ON_APPROVAL, invocations=2, cumulative_cost=1.0, max_budget=20.0,
            pending_count=3, pending_approvals=2)
        self.assertIn("approval", b.lower())


class TestAnnotateRecord(unittest.TestCase):
    def _loop(self, reason, detail):
        return runloop.LoopResult(result=engines.RunResult(rc=0), reason=reason, stop_detail=detail)

    def test_done_leaves_record_untouched(self):
        rec = diagnostics.Diagnostics(outcome=diagnostics.CLEAN).to_record()
        out = runloop.annotate_record(rec, self._loop(runloop.DONE, None))
        self.assertEqual(out["outcome"], diagnostics.CLEAN)

    def test_produced_is_never_downgraded(self):
        rec = diagnostics.Diagnostics(outcome=diagnostics.PRODUCED).to_record()
        out = runloop.annotate_record(
            rec, self._loop(runloop.BUDGET_EXHAUSTED, "budget spent, 3 pending"))
        self.assertEqual(out["outcome"], diagnostics.PRODUCED)

    def test_truncated_is_marked_degraded_with_reason(self):
        rec = diagnostics.Diagnostics(outcome=diagnostics.CLEAN, degraded_reason=None).to_record()
        out = runloop.annotate_record(
            rec, self._loop(runloop.MAX_INVOCATIONS, "stopped after the max of 10 ..."))
        self.assertEqual(out["outcome"], diagnostics.DEGRADED)
        self.assertIn("stopped after the max", out["degraded_reason"])

    def test_structured_loop_reason_and_redrivable_persisted(self):
        # KEYSTONE B: the structured loop_reason + outstanding redrivable count land on the record as typed
        # fields other code (fleet / solo auto-resume / console) can branch on — for EVERY outcome, incl. done.
        loop = runloop.LoopResult(result=engines.RunResult(rc=0),
                                  reason=runloop.MAX_INVOCATIONS, stop_detail="hit the cap", pending_count=4)
        out = runloop.annotate_record(diagnostics.Diagnostics(outcome=diagnostics.CLEAN).to_record(), loop)
        self.assertEqual(out["loop_reason"], runloop.MAX_INVOCATIONS)
        self.assertIn(out["loop_reason"], runloop.LOOP_REASONS)
        self.assertEqual(out["redrivable"], 4)

    def test_done_run_still_carries_loop_reason(self):
        loop = runloop.LoopResult(result=engines.RunResult(rc=0), reason=runloop.DONE, pending_count=0)
        out = runloop.annotate_record(diagnostics.Diagnostics(outcome=diagnostics.PRODUCED).to_record(), loop)
        self.assertEqual(out["loop_reason"], runloop.DONE)
        self.assertEqual(out["redrivable"], 0)


class TestLedgerSnapshot(unittest.TestCase):
    """The ledger-advancement snapshot fields that drive the no-progress breaker."""

    def test_snapshot_reads_ledger_advancement(self):
        with _Eng() as eng:
            _write_ledger(eng, [
                {"id": "xss", "status": "attempted", "findings_count": 2,
                 "escalations": [{"step": 1}, {"step": 2}]},     # producing -> escalation_depth 2
                {"id": "sqli", "status": "pending"},             # redrivable -> not covered
                {"id": "idor", "status": "skipped"},             # terminal -> covered
            ])
            (eng / "surface_ledger.json").write_text(json.dumps({"surfaces": [
                {"value": "a", "status": "tested"}, {"value": "b", "status": "tested"},
                {"value": "c", "status": "discovered"}]}), encoding="utf-8")
            snap = runloop._ledger_snapshot(eng)
            self.assertEqual(snap["covered"], 2)            # xss(attempted) + idor(skipped); sqli pending is not
            self.assertEqual(snap["surface_tested"], 2)
            self.assertEqual(snap["escalation_depth"], 2)   # only the producing xss ladder
            self.assertEqual(snap["pending"], frozenset({"sqli"}))


class TestClassifyResume(unittest.TestCase):
    """The shared auto-resume decision (fleet + solo wrapper must never diverge)."""

    def test_ceiling_partial_with_work_resumes_now(self):
        self.assertEqual(runloop.classify_resume(runloop.MAX_INVOCATIONS, 3, 0, resumes=0, max_resumes=8),
                         runloop.RESUME_NOW)
        self.assertEqual(runloop.classify_resume(runloop.WALL_CLOCK, 1, 0, resumes=2, max_resumes=8),
                         runloop.RESUME_NOW)

    def test_ceiling_partial_with_no_work_stops(self):
        # hit the invocation cap but nothing is re-drivable -> genuinely finished, don't spin
        self.assertEqual(runloop.classify_resume(runloop.MAX_INVOCATIONS, 0, 0, resumes=0, max_resumes=8),
                         runloop.STOP)

    def test_transport_block_cools_off(self):
        self.assertEqual(runloop.classify_resume(runloop.BLOCKED_ON_TRANSPORT, 5, 0, resumes=1, max_resumes=8),
                         runloop.RESUME_COOLOFF)

    def test_approval_waits_until_drained(self):
        self.assertEqual(runloop.classify_resume(runloop.BLOCKED_ON_APPROVAL, 2, 3, resumes=0, max_resumes=8),
                         runloop.WAIT_APPROVAL)
        self.assertEqual(runloop.classify_resume(runloop.BLOCKED_ON_APPROVAL, 2, 0, resumes=0, max_resumes=8),
                         runloop.RESUME_NOW)

    def test_terminal_reasons_stop(self):
        for r in (runloop.DONE, runloop.BUDGET_EXHAUSTED, runloop.NO_PROGRESS, runloop.ENGINE_CRASH):
            self.assertEqual(runloop.classify_resume(r, 5, 0, resumes=0, max_resumes=8), runloop.STOP)

    def test_resume_bound_is_respected(self):
        self.assertEqual(runloop.classify_resume(runloop.MAX_INVOCATIONS, 3, 0, resumes=8, max_resumes=8),
                         runloop.STOP)

    def test_cooloff_backoff_grows_and_caps(self):
        base, cap = 900.0, 21600.0
        self.assertEqual(runloop.resume_cooloff_seconds(0, base=base, cap=cap), 900.0)
        self.assertEqual(runloop.resume_cooloff_seconds(1, base=base, cap=cap), 1800.0)
        self.assertEqual(runloop.resume_cooloff_seconds(99, base=base, cap=cap), cap)  # capped


class TestReadLoopOutcome(unittest.TestCase):
    def test_reads_latest_run(self):
        with _Eng() as eng:
            (eng / "runtime" / "diagnostics.json").write_text(json.dumps({"runs": [
                {"loop_reason": "done", "redrivable": 0},
                {"loop_reason": "max-invocations", "redrivable": 5}]}), encoding="utf-8")
            self.assertEqual(runloop.read_loop_outcome(eng), ("max-invocations", 5))

    def test_absent_is_none_zero(self):
        with _Eng() as eng:
            self.assertEqual(runloop.read_loop_outcome(eng), (None, 0))


class TestAutoResumeLoop(unittest.TestCase):
    """The solo --auto-resume supervisor decision loop (fakes for run_once + the disk readers)."""

    def _driver(self, outcomes):
        """outcomes: a list of (loop_reason, redrivable, pending) read AFTER each run; run_once records its
        resume flag. The loop stops when classify_resume says STOP/WAIT_APPROVAL or the bound is hit."""
        calls = {"n": 0, "resumes": []}
        state = {"i": 0}

        def run_once(resume):
            calls["n"] += 1
            calls["resumes"].append(resume)
            return 0

        def read_outcome():
            i = min(state["i"], len(outcomes) - 1)
            return outcomes[i][0], outcomes[i][1]

        def read_pending():
            i = min(state["i"], len(outcomes) - 1)
            p = outcomes[i][2]
            state["i"] += 1
            return p
        return calls, run_once, read_outcome, read_pending

    def test_terminal_first_outcome_runs_once(self):
        calls, run_once, ro, rp = self._driver([("done", 0, 0)])
        runloop.auto_resume_loop(run_once, ro, rp, max_resumes=8, sleep=lambda _s: None)
        self.assertEqual(calls["n"], 1)
        self.assertEqual(calls["resumes"], [False])

    def test_resumes_a_ceiling_partial_then_stops(self):
        # two resumable partials, then done
        calls, run_once, ro, rp = self._driver([
            ("max-invocations", 3, 0), ("wall-clock", 2, 0), ("done", 0, 0)])
        runloop.auto_resume_loop(run_once, ro, rp, max_resumes=8, sleep=lambda _s: None)
        self.assertEqual(calls["resumes"], [False, True, True])  # initial + 2 resumes, then done stops

    def test_wait_approval_holds(self):
        calls, run_once, ro, rp = self._driver([("blocked-on-approval", 1, 2)])  # approvals still pending
        runloop.auto_resume_loop(run_once, ro, rp, max_resumes=8, sleep=lambda _s: None)
        self.assertEqual(calls["n"], 1)  # held, never spun on the human

    def test_resume_bound_caps_resumes(self):
        calls, run_once, ro, rp = self._driver([("max-invocations", 5, 0)])  # never clears
        runloop.auto_resume_loop(run_once, ro, rp, max_resumes=2, sleep=lambda _s: None)
        self.assertEqual(calls["n"], 3)  # initial + exactly 2 bounded resumes

    def test_transport_block_cools_off_then_resumes(self):
        slept = []
        calls, run_once, ro, rp = self._driver([("blocked-on-transport", 4, 0), ("done", 0, 0)])
        runloop.auto_resume_loop(run_once, ro, rp, max_resumes=8, sleep=slept.append)
        self.assertEqual(calls["resumes"], [False, True])
        self.assertTrue(slept and slept[0] > 0)  # a cool-off was applied before the resume


class TestAutonomousDryRunUnchanged(unittest.TestCase):
    """The --dry-run path must NOT enter the resume loop: it prints the plan and returns, exactly
    as before the loop existed."""

    def test_autonomous_dry_run_prints_plan_and_skips_loop(self):
        with tempfile.TemporaryDirectory() as d:
            repo = pathlib.Path(d)
            (repo / "engagements").mkdir()
            main(["--repo", str(repo), "--no-color", "--no-banner",
                  "init", "Acme", "--authorized-by", "x", "--domain", "*.acme.com",
                  "--i-confirm-authorization"])
            eid = engagement.engagement_id("Acme")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main(["--repo", str(repo), "--no-color", "--no-banner",
                           "run", eid, "--autonomous", "--dry-run"])
            out = buf.getvalue()
            self.assertEqual(rc, 0, out)
            self.assertIn("DRY RUN", out)
            self.assertIn("stream-json", out)            # the autonomous argv was printed
            self.assertNotIn("autonomous loop complete", out)  # the loop was never driven


class TestBlockedCategoriesRedriven(unittest.TestCase):
    """The real failure mode: an autonomous engine ran recon + baseline, marked the vuln categories
    `blocked` ("approval-gated exploitation"), and the coverage gate PASSES (gate==0) even with no
    report. The loop must NOT call that done — it must resume and re-drive the blocked categories."""

    def test_redrivable_ids_includes_blocked(self):
        led = {"categories": [{"id": "xss", "status": "pending"},
                              {"id": "idor", "status": "blocked"},
                              {"id": "sqli", "status": "attempted", "findings_count": 0},
                              {"id": "cors", "status": "skipped"}]}
        self.assertEqual(runloop.redrivable_ids(led), frozenset({"xss", "idor"}))
        self.assertEqual(runloop.pending_ids(led), frozenset({"xss"}))  # blocked is NOT pending
        self.assertEqual(runloop.redrivable_ids(None), frozenset())

    def test_blocked_blocks_done_and_is_redriven(self):
        with _Eng() as eng:
            _write_ledger(eng, [{"id": "xss", "status": "blocked"},
                                {"id": "idor", "status": "blocked"}])

            def run_them(e):  # leg 2: the re-driven categories actually run
                _write_ledger(e, [{"id": "xss", "status": "attempted", "findings_count": 1},
                                  {"id": "idor", "status": "attempted", "findings_count": 0}])

            legs = [_Leg(cost=0.1, tool_calls=8),                        # leg1: blocked, gate==0
                    _Leg(cost=0.1, tool_calls=8, side_effect=run_them)]  # leg2: runs them -> done
            engine = _FakeEngine(legs)
            # gate==0 on EVERY leg, yet leg1 must not finish because blocked categories remain
            res = _drive(engine, eng, gate=_gate([0]), max_budget_usd=100.0)
            self.assertEqual(res.invocations, 2)        # did NOT stop at leg 1
            self.assertEqual(res.reason, runloop.DONE)  # done only once nothing is blocked
            self.assertIn("xss", engine.prompts[1])     # the continue-prompt named the blocked cats
            self.assertIn("idor", engine.prompts[1])

    def test_continue_prompt_drives_blocked_without_stop_wording(self):
        with _Eng() as eng:
            _write_ledger(eng, [{"id": "auth-bypass", "status": "blocked"}])
            p = runloop.continue_prompt("acme-eng", eng)
            self.assertIn("auth-bypass", p)            # blocked category is named
            self.assertIn("NON-DESTRUCTIVE", p)        # told to run its detection
            # the old "stop at the gate" framing must be gone from resume prompts
            self.assertNotIn("instead of proceeding", p)
            self.assertNotIn("STOP/defer", p)


# --- rc-branching: crashed leg vs stalled leg --------------------------------
class TestDriveCrashBranching(unittest.TestCase):
    """The defect: a leg whose `claude -p` exits rc!=0 used to be indistinguishable from a leg that
    merely did no work — two crashes tripped NO_PROGRESS ("the run is stuck") and each non-final
    crash's cause was thrown away. Now a crash is branched on rc, retried, and (for resume legs)
    recovered via a fresh-session fallback; only an unrecoverable crash stops, with engine-crash."""

    def test_unrecoverable_crash_is_engine_crash_not_no_progress(self):
        with _Eng() as eng:
            _write_ledger(eng, [{"id": "xss", "status": "pending"}])  # never clears
            engine = _FakeEngine([_Leg(cost=0.1, tool_calls=0, rc=1)])  # always crashes
            res = _drive(engine, eng, gate=_gate([2]), max_budget_usd=100.0)
            # the whole point: NOT reported as a stall
            self.assertEqual(res.reason, runloop.ENGINE_CRASH)
            self.assertNotEqual(res.reason, runloop.NO_PROGRESS)
            self.assertEqual(res.invocations, 1)              # one logical leg (retries are not legs)
            # default 2 retries => 3 attempts, all captured as legs (none thrown away)
            self.assertEqual(engine.run_count, 3)
            self.assertEqual(len(res.legs), 3)
            self.assertEqual([l["kind"] for l in res.legs], ["initial", "retry", "retry"])
            self.assertTrue(all(l["rc"] == 1 for l in res.legs))
            # the honest terminal reason names an ENGINE crash and explicitly disclaims "stuck"
            detail = res.stop_detail.lower()
            self.assertIn("crash", detail)
            self.assertIn("engine", detail)
            self.assertIn("not a stuck run", detail)
            # combined result propagates the non-zero rc so diagnostics classifies FAILED
            self.assertNotEqual(res.result.rc, 0)

    def test_retry_recovers_then_loop_completes(self):
        with _Eng() as eng:
            _write_ledger(eng, [{"id": "xss", "status": "pending"}])

            def done(e):
                _write_ledger(e, [{"id": "xss", "status": "attempted", "findings_count": 1}])

            # attempt 1 crashes, the retry succeeds (and finishes the engagement)
            legs = [_Leg(cost=0.1, tool_calls=0, rc=1),
                    _Leg(cost=0.1, tool_calls=5, rc=0, side_effect=done)]
            engine = _FakeEngine(legs)
            # the retry completes the engagement within the first logical leg -> gate clear at once
            res = _drive(engine, eng, gate=_gate([0]), max_budget_usd=100.0)
            self.assertEqual(res.reason, runloop.DONE)
            self.assertEqual(res.invocations, 1)       # recovered within the one logical leg
            self.assertEqual(engine.run_count, 2)      # initial crash + the successful retry
            self.assertEqual([l["kind"] for l in res.legs], ["initial", "retry"])
            self.assertEqual(res.legs[0]["rc"], 1)
            self.assertEqual(res.legs[1]["rc"], 0)

    def test_crash_retries_are_bounded_and_budget_capped(self):
        with _Eng() as eng:
            _write_ledger(eng, [{"id": "xss", "status": "pending"}])
            engine = _FakeEngine([_Leg(cost=0.1, tool_calls=0, rc=1)])
            with _set_env("REDSTRIKE_CRASH_RETRIES", "4"):
                res = _drive(engine, eng, gate=_gate([2]), max_budget_usd=100.0)
            self.assertEqual(res.reason, runloop.ENGINE_CRASH)
            self.assertEqual(engine.run_count, 5)      # 1 + 4 bounded retries
            self.assertEqual(len(res.legs), 5)


class TestResumeFailureFallback(unittest.TestCase):
    """A resume leg that crashes is a common un-resumable-session cause. Before giving up, the loop
    starts ONE fresh --session-id leg seeded by the continue-prompt (engagement state is persisted on
    disk), and only an unrecoverable crash after that stops the run."""

    def test_resume_crash_falls_back_to_fresh_session_and_recovers(self):
        with _Eng() as eng:
            _write_ledger(eng, [{"id": "xss", "status": "pending"}])

            def still_pending(e):
                _write_ledger(e, [{"id": "xss", "status": "pending"}])  # leg1: work, not done

            def complete(e):
                _write_ledger(e, [{"id": "xss", "status": "attempted", "findings_count": 1}])

            legs = [_Leg(cost=0.1, tool_calls=5, rc=0, side_effect=still_pending),  # leg1 ok (resume=False)
                    _Leg(cost=0.1, tool_calls=0, rc=1),                              # leg2 resume CRASH
                    _Leg(cost=0.1, tool_calls=5, rc=0, side_effect=complete)]        # fresh fallback -> done
            engine = _FakeEngine(legs)
            prep = _prep()
            with _set_env("REDSTRIKE_CRASH_RETRIES", "0"):   # straight to the fallback
                res = _drive(engine, eng, gate=_gate([2, 0]), max_budget_usd=100.0, prep=prep)
            self.assertEqual(res.reason, runloop.DONE)
            self.assertEqual(res.invocations, 2)
            self.assertEqual(engine.run_count, 3)                 # leg1 + crashed resume + fresh fallback
            # the fallback leg is a FRESH --session-id leg (resume=False), after a resume (True)
            self.assertEqual(engine.resumes, [False, True, False])
            self.assertIn("Continue Redstrike engagement", engine.prompts[2])  # seeded by continue-prompt
            # a fresh session id was minted for the fallback (the resume anchor was reseeded)
            self.assertNotEqual(prep.session_id, "sess-1")
            # the crashed resume attempt + the fallback are both captured
            kinds = [l["kind"] for l in res.legs]
            self.assertIn("resume", kinds)
            self.assertIn("resume-fallback", kinds)

    def test_resume_crash_then_fallback_crash_is_engine_crash(self):
        with _Eng() as eng:
            _write_ledger(eng, [{"id": "xss", "status": "pending"}])

            def still_pending(e):
                _write_ledger(e, [{"id": "xss", "status": "pending"}])

            legs = [_Leg(cost=0.1, tool_calls=5, rc=0, side_effect=still_pending),  # leg1 ok
                    _Leg(cost=0.1, tool_calls=0, rc=1),                              # resume crash
                    _Leg(cost=0.1, tool_calls=0, rc=1)]                             # fallback also crashes
            engine = _FakeEngine(legs)
            with _set_env("REDSTRIKE_CRASH_RETRIES", "0"):
                res = _drive(engine, eng, gate=_gate([2, 2]), max_budget_usd=100.0)
            self.assertEqual(res.reason, runloop.ENGINE_CRASH)
            self.assertEqual(res.invocations, 2)
            self.assertEqual(engine.resumes, [False, True, False])  # fallback attempted once
            self.assertNotEqual(res.result.rc, 0)
            kinds = [l["kind"] for l in res.legs]
            self.assertIn("resume-fallback", kinds)


class TestLegRecord(unittest.TestCase):
    """diagnostics.leg_record: per-leg cause capture (the structure the loop's legs[] holds)."""

    def test_captures_subtype_exception_and_sample(self):
        s = autorun.RunSummary(subtype="error_during_execution", tool_calls=3,
                               non_json_lines=2, non_json_sample="traceback boom")
        rec = diagnostics.leg_record(attempt=2, kind="resume", rc=1, cost=0.5, summary=s)
        self.assertEqual(rec["attempt"], 2)
        self.assertEqual(rec["kind"], "resume")
        self.assertEqual(rec["rc"], 1)
        self.assertEqual(rec["subtype"], "error_during_execution")
        self.assertEqual(rec["tool_calls"], 3)
        self.assertAlmostEqual(rec["cost"], 0.5)
        self.assertIsNotNone(rec["first_exception"])
        self.assertEqual(rec["non_json_sample"], "traceback boom")

    def test_bare_nonzero_exit_synthesizes_cause(self):
        rec = diagnostics.leg_record(attempt=1, kind="initial", rc=2, cost=0.0, summary=None)
        self.assertEqual(rec["rc"], 2)
        self.assertIsNotNone(rec["first_exception"])
        self.assertIn("code 2", diagnostics.leg_cause(rec))

    def test_clean_leg_has_no_exception(self):
        s = autorun.RunSummary(subtype="success", tool_calls=10)
        rec = diagnostics.leg_record(attempt=1, kind="initial", rc=0, cost=1.0, summary=s)
        self.assertIsNone(rec["first_exception"])
        self.assertIsNone(rec["non_json_sample"])


class TestAnnotateRecordEngineCrash(unittest.TestCase):
    def _loop(self, reason, detail, legs=None):
        return runloop.LoopResult(result=engines.RunResult(rc=1), reason=reason,
                                  stop_detail=detail, legs=legs or [])

    def test_engine_crash_is_failed_not_degraded(self):
        rec = diagnostics.Diagnostics(outcome=diagnostics.FAILED, engine_rc=1).to_record()
        legs = [diagnostics.leg_record(attempt=1, kind="resume", rc=1, cost=0.2, summary=None)]
        out = runloop.annotate_record(
            rec, self._loop(runloop.ENGINE_CRASH, "the engine CRASHED and could not be recovered", legs))
        self.assertEqual(out["outcome"], diagnostics.FAILED)
        self.assertIn("crash", out["degraded_reason"].lower())
        self.assertEqual(out["legs"], legs)          # per-leg causes are attached to the record

    def test_engine_crash_overrides_stale_clean_and_is_not_downgraded(self):
        # even if classify had said CLEAN, an engine-crash loop forces FAILED (never DEGRADED-empty)
        rec = diagnostics.Diagnostics(outcome=diagnostics.CLEAN).to_record()
        out = runloop.annotate_record(
            rec, self._loop(runloop.ENGINE_CRASH, "engine crashed; retries + fallback exhausted"))
        self.assertEqual(out["outcome"], diagnostics.FAILED)
        self.assertNotEqual(out["outcome"], diagnostics.DEGRADED)

    def test_legs_attached_for_non_crash_outcomes_too(self):
        rec = diagnostics.Diagnostics(outcome=diagnostics.CLEAN).to_record()
        legs = [diagnostics.leg_record(attempt=1, kind="initial", rc=0, cost=0.1, summary=None)]
        out = runloop.annotate_record(rec, self._loop(runloop.DONE, None, legs))
        self.assertEqual(out["outcome"], diagnostics.CLEAN)   # DONE untouched
        self.assertEqual(out["legs"], legs)                   # but legs still surfaced


def _write_chain_pending(eng_dir, pending):
    (pathlib.Path(eng_dir) / "runtime" / "chain-pending.json").write_text(
        json.dumps({"generated_at": "t", "count": len(pending), "pending": pending}), encoding="utf-8")


class TestChainPending(unittest.TestCase):
    """Guard B wiring: the SubagentStop chain_pressure hook writes runtime/chain-pending.json; the loop keeps
    the engagement out of report-ready while it is non-empty, and the continue-prompt names the feeders."""

    def test_chain_pending_readers(self):
        with _Eng() as eng:
            self.assertEqual(runloop.chain_pending_ids(eng), frozenset())
            _write_chain_pending(eng, [{"id": "RS-2026-010", "class": "cors",
                                        "anchors": ["credentialed read"]}])
            self.assertEqual(runloop.chain_pending_ids(eng), frozenset({"RS-2026-010"}))
            self.assertEqual(runloop.chain_pending_feeders(eng)[0]["class"], "cors")

    def test_continue_prompt_names_pending_feeders(self):
        with _Eng() as eng:
            _write_ledger(eng, [{"id": "xss", "status": "attempted", "findings_count": 1}])
            _write_chain_pending(eng, [{"id": "RS-2026-010", "class": "cors",
                                        "anchors": ["credentialed endpoint ACAC:true"]}])
            p = runloop.continue_prompt("acme-eng", eng)
            self.assertIn("CHAIN-PRESSURE", p)
            self.assertIn("RS-2026-010", p)
            self.assertIn("attack-chain-discovery", p)

    def test_continue_prompt_no_clause_when_empty(self):
        with _Eng() as eng:
            _write_ledger(eng, [{"id": "xss", "status": "pending"}])
            p = runloop.continue_prompt("acme-eng", eng)
            self.assertNotIn("CHAIN-PRESSURE", p)

    def test_pending_feeder_blocks_done_then_drains(self):
        with _Eng() as eng:
            # ledger fully covered (nothing redrivable) and the gate is CLEAR — only chain-pending remains
            _write_ledger(eng, [{"id": "xss", "status": "attempted", "findings_count": 1}])
            _write_chain_pending(eng, [{"id": "RS-2026-010", "class": "cors", "anchors": ["x"]}])

            def drain(e):  # leg 2: the chainer attempted it -> chain-pending clears
                _write_chain_pending(e, [])

            legs = [_Leg(cost=0.1, tool_calls=5),                         # leg1: gate==0 but feeder pending
                    _Leg(cost=0.1, tool_calls=5, side_effect=drain)]      # leg2: drains -> done
            engine = _FakeEngine(legs)
            res = _drive(engine, eng, gate=_gate([0]), max_budget_usd=100.0)
            self.assertEqual(res.invocations, 2)        # did NOT stop at leg 1 (feeder blocked DONE)
            self.assertEqual(res.reason, runloop.DONE)  # done only once chain-pending is empty
            self.assertIn("RS-2026-010", engine.prompts[1])  # continue-prompt named the feeder

    def test_unchained_feeder_loop_is_bounded_by_no_progress(self):
        with _Eng() as eng:
            # gate clear, nothing redrivable, no findings signal — only a never-draining chain-pending remains
            _write_ledger(eng, [{"id": "xss", "status": "attempted", "findings_count": 0}])
            _write_chain_pending(eng, [{"id": "RS-2026-010", "class": "cors", "anchors": ["x"]}])
            # the engine never chains it and does no tool work -> the no-progress breaker must stop the loop
            engine = _FakeEngine([_Leg(cost=0.1, tool_calls=0)])
            res = _drive(engine, eng, gate=_gate([0]), max_budget_usd=1000.0)
            self.assertEqual(res.reason, runloop.NO_PROGRESS)   # bounded, not an infinite chain-pressure loop
            self.assertEqual(res.invocations, 3)                # STALL_LIMIT (3) consecutive no-advance legs


def _write_hunt_plan(eng_dir, queue):
    (pathlib.Path(eng_dir) / "hunt_plan.json").write_text(
        json.dumps({"version": 1, "engagement": "acme-eng", "generated_at": "x",
                    "iteration": 0, "queue": queue}), encoding="utf-8")


class TestHuntPlanOrdering(unittest.TestCase):
    """#4: continue_prompt consumes hunt_plan.json — orders the outstanding set by `rank` and emits each
    class's depth_budget / diversity_pass. Absent/malformed plan falls back to ledger order."""

    def test_order_outstanding_by_rank_unranked_last(self):
        outstanding = [{"id": "xss", "status": "pending"},
                       {"id": "sqli", "status": "pending"},
                       {"id": "idor", "status": "pending"}]  # idor is NOT in the plan
        plan = {"queue": [{"rank": 2, "class": "xss", "depth_budget": {"tier": "standard"}},
                          {"rank": 1, "class": "sqli",
                           "depth_budget": {"tier": "deep", "diversity_pass": True}}]}
        ordered = runloop.order_outstanding(outstanding, plan)
        # rank 1 first, rank 2 next, unranked (idor) keeps its ledger position AFTER the ranked ones
        self.assertEqual([c["id"] for c in ordered], ["sqli", "xss", "idor"])
        self.assertEqual(ordered[0]["_rank"], 1)
        self.assertEqual(ordered[0]["_depth"], "deep")
        self.assertTrue(ordered[0]["_diversity"])
        self.assertEqual(ordered[1]["_rank"], 2)
        self.assertFalse(ordered[1]["_diversity"])
        self.assertIsNone(ordered[2]["_rank"])      # unranked -> no annotation

    def test_order_outstanding_family_fallback(self):
        # a family-level plan class (ssrf / xss) still ranks its hyphenated category ids
        outstanding = [{"id": "ssrf-cloud", "status": "pending"},
                       {"id": "xss-reflected", "status": "pending"}]
        plan = {"queue": [{"rank": 1, "class": "ssrf", "depth_budget": {"tier": "standard"}},
                          {"rank": 2, "class": "xss", "depth_budget": {"tier": "deep"}}]}
        ordered = runloop.order_outstanding(outstanding, plan)
        self.assertEqual([c["id"] for c in ordered], ["ssrf-cloud", "xss-reflected"])
        self.assertEqual(ordered[0]["_rank"], 1)
        self.assertEqual(ordered[1]["_depth"], "deep")

    def test_order_outstanding_no_plan_keeps_ledger_order(self):
        outstanding = [{"id": "ssrf-cloud", "status": "pending"},
                       {"id": "xss-reflected", "status": "pending"}]
        ordered = runloop.order_outstanding(outstanding, None)
        self.assertEqual([c["id"] for c in ordered], ["ssrf-cloud", "xss-reflected"])
        self.assertIsNone(ordered[0]["_rank"])

    def test_continue_prompt_orders_by_rank_and_emits_depth(self):
        with _Eng() as eng:
            _write_ledger(eng, [{"id": "xss", "status": "pending"},
                                {"id": "sqli", "status": "pending"}])
            _write_hunt_plan(eng, [
                {"rank": 2, "class": "xss", "depth_budget": {"tier": "standard"}},
                {"rank": 1, "class": "sqli",
                 "depth_budget": {"tier": "deep", "diversity_pass": True}}])
            p = runloop.continue_prompt("acme-eng", eng)
            # ordered by rank: sqli (rank 1) listed before xss (rank 2)
            self.assertLess(p.index("- sqli"), p.index("- xss"))
            # each class's rank + depth budget + diversity pass is emitted
            self.assertIn("rank 1", p)
            self.assertIn("depth deep", p)
            self.assertIn("diversity pass", p)
            self.assertIn("rank 2", p)
            # still a resume prompt that drives concurrent waves
            self.assertIn("Continue Redstrike engagement", p)
            self.assertIn("WAVES", p)

    def test_continue_prompt_without_plan_still_names_outstanding(self):
        with _Eng() as eng:  # ledger but no hunt_plan.json
            _write_ledger(eng, [{"id": "sqli", "status": "pending"}])
            p = runloop.continue_prompt("acme-eng", eng)
            self.assertIn("- sqli", p)
            self.assertNotIn("[rank", p)  # no plan -> no per-bullet rank/depth annotation

    def test_continue_prompt_requires_per_class_labeling_and_verify(self):
        # the resume prompt must drive per-class VISIBILITY (a slug-named TaskCreate per class so the
        # console folds a distinct per-class node) and VERIFY gating (each class's own *-verify reviewer),
        # and must forbid the anonymous general-purpose family batches that hid the live headless run.
        with _Eng() as eng:
            _write_ledger(eng, [{"id": "xss", "status": "pending"},
                                {"id": "sqli", "status": "pending"}])
            p = runloop.continue_prompt("acme-eng", eng)
            self.assertIn("TaskCreate", p)          # per-class emission unit
            self.assertIn("per-class node", p)      # … that the console folds into a distinct node
            self.assertIn("<skill>-verify", p)      # each class handed to its own reviewer
            self.assertIn("NON-SKIPPABLE", p)       # the verify gate cannot be skipped
            self.assertIn("general-purpose", p)     # the anonymous-batch anti-pattern is named + forbidden


def _write_estate_plan(eng_dir, next_actions):
    (pathlib.Path(eng_dir) / "estate_plan.json").write_text(
        json.dumps({"version": 1, "engagement": "acme-eng", "generated_at": "x", "iteration": 0,
                    "nodes": [], "edges": [], "next_actions": next_actions}), encoding="utf-8")


class TestEstatePlanOrdering(unittest.TestCase):
    """C1: continue_prompt consumes estate_plan.json as an ESTATE-ORDERING overlay one altitude ABOVE the
    hunt_plan — it lifts the next_actions[] host×class to the FRONT and emits an estate-focus clause. Pure
    ORDER/objective overlay: never drops a class, never lowers the recall floor, absent plan is a no-op."""

    def test_order_lifts_estate_class_to_front(self):
        outstanding = [{"id": "xss", "status": "pending"}, {"id": "sqli", "status": "pending"},
                       {"id": "ad-adcs", "status": "pending"}]
        plan = {"next_actions": [{"rank": 1, "class": "ad-adcs"}, {"rank": 2, "class": "sqli"}]}
        ordered = runloop.order_outstanding_by_estate(outstanding, plan)
        self.assertEqual([c["id"] for c in ordered], ["ad-adcs", "sqli", "xss"])  # estate rank first, rest after
        self.assertEqual(ordered[0]["_estate_rank"], 1)
        self.assertNotIn("_estate_rank", ordered[2])  # unnamed class carries no estate annotation

    def test_order_never_drops_a_class_or_lowers_floor(self):
        # RECALL FLOOR: a class the estate plan does NOT name stays in the queue (normal priority); a plan that
        # names a non-outstanding class adds nothing — the outstanding set is preserved exactly (no skip).
        outstanding = [{"id": "xss", "status": "pending"}, {"id": "sqli", "status": "pending"}]
        ordered = runloop.order_outstanding_by_estate(outstanding, {"next_actions": [{"rank": 1, "class": "ssrf"}]})
        self.assertEqual(sorted(c["id"] for c in ordered), ["sqli", "xss"])  # every class still present

    def test_family_fallback(self):
        outstanding = [{"id": "xss-reflected", "status": "pending"}, {"id": "idor", "status": "pending"}]
        ordered = runloop.order_outstanding_by_estate(outstanding, {"next_actions": [{"rank": 1, "class": "xss"}]})
        self.assertEqual([c["id"] for c in ordered], ["xss-reflected", "idor"])  # 'xss' covers 'xss-reflected'

    def test_absent_or_empty_plan_is_noop(self):
        outstanding = [{"id": "a", "status": "pending"}, {"id": "b", "status": "pending"}]
        self.assertEqual([c["id"] for c in runloop.order_outstanding_by_estate(outstanding, None)], ["a", "b"])
        self.assertEqual([c["id"] for c in runloop.order_outstanding_by_estate(outstanding, {"next_actions": []})],
                         ["a", "b"])

    def test_continue_prompt_reorders_and_emits_estate_clause(self):
        with _Eng() as eng:
            _write_ledger(eng, [{"id": "xss", "status": "pending"}, {"id": "ad-adcs", "status": "pending"}])
            _write_estate_plan(eng, [{"rank": 1, "class": "ad-adcs", "host": "ca01", "objective": "obj-da",
                                      "advances_edge": "e2", "depth_hint": "deep", "rationale": "confirm ESC1"}])
            p = runloop.continue_prompt("acme-eng", eng)
            self.assertLess(p.index("- ad-adcs"), p.index("- xss"))  # estate class lifted to the front
            self.assertIn("ESTATE PLAN", p)
            self.assertIn("ca01", p)           # the host to hunt on
            self.assertIn("obj-da", p)         # the objective it advances
            # the clause RESTATES the invariants so the engine can't read it as license
            self.assertIn("never a skip", p.lower())              # no class can be skipped
            self.assertIn("full coverage", p.lower())             # every unnamed class still owes full coverage
            self.assertIn("never below it", p.lower())            # depth_hint only ADDS above the floor
            self.assertIn("never authorizes an exploit", p.lower())  # approval gate stays the sole path

    def test_continue_prompt_no_estate_clause_when_absent(self):
        with _Eng() as eng:
            _write_ledger(eng, [{"id": "sqli", "status": "pending"}])
            self.assertNotIn("ESTATE PLAN", runloop.continue_prompt("acme-eng", eng))


class TestSoloStopGuidance(unittest.TestCase):
    """C3: a stopped SOLO autonomous invocation surfaces the structured loop_reason + the exact relaunch
    command on EVERY non-DONE stop; DONE prints nothing."""

    def test_done_is_none(self):
        self.assertIsNone(runloop.solo_stop_guidance(runloop.DONE, "acme"))
        self.assertIsNone(runloop.solo_stop_guidance(None, "acme"))

    def test_ceiling_partial_relaunches_resume(self):
        g = runloop.solo_stop_guidance(runloop.MAX_INVOCATIONS, "acme-eng")
        self.assertIn("max-invocations", g)
        self.assertIn("redstrike run acme-eng --autonomous --resume", g)

    def test_budget_relaunch_wants_higher_cap(self):
        g = runloop.solo_stop_guidance(runloop.BUDGET_EXHAUSTED, "acme-eng", max_budget_usd=20.0)
        self.assertIn("budget-exhausted", g)
        self.assertIn("--max-budget-usd", g)
        self.assertIn("20.00", g)

    def test_scope_misconfig_is_not_redrivable(self):
        # D5b: a scope/config misconfig tells the operator to FIX scope.yaml + relaunch WITHOUT --resume
        # (a bare resume would re-hit the same unfixable wall).
        g = runloop.solo_stop_guidance(runloop.SCOPE_MISCONFIG, "acme-eng")
        self.assertIn(runloop.SCOPE_MISCONFIG, g)
        self.assertIn("NOT redrivable", g)
        self.assertIn("redstrike run acme-eng --autonomous", g)
        self.assertNotIn("--resume", g)


def _write_scope_json(eng_dir, scope):
    (pathlib.Path(eng_dir) / "runtime" / "scope.json").write_text(json.dumps(scope), encoding="utf-8")


class TestScopeMisconfigPreflight(unittest.TestCase):
    """D5b: a genuine scope/config misconfig (a path in the host-only `domains` field) makes the scope gate
    deny EVERY active request -> degraded-empty. The loop catches it in a PREFLIGHT and fails FAST, before
    spending a single leg, with the exact fix — instead of re-driving the same unfixable blocker ~3x."""

    def test_drive_fails_fast_without_running_a_leg(self):
        with _Eng() as eng:
            _write_ledger(eng, [{"id": "xss", "status": "pending", "findings_count": 0}])
            _write_scope_json(eng, {"in_scope": {"domains": ["acme.com/app/login"], "urls": []}})
            engine = _FakeEngine([_Leg(cost=5.0, tool_calls=9)])  # would be expensive IF it ran
            res = _drive(engine, eng, gate=_gate([2]))
            self.assertEqual(res.reason, runloop.SCOPE_MISCONFIG)
            self.assertEqual(res.invocations, 0)
            self.assertEqual(engine.run_count, 0)          # NO leg ran -> $0 wasted
            self.assertEqual(res.cumulative_cost, 0.0)
            self.assertIn("MISCONFIGURED", res.stop_detail)

    def test_scope_misconfig_is_terminal_not_resumable(self):
        # the preflight reason classifies to STOP (non-redrivable) even with outstanding re-drivable work.
        self.assertIn(runloop.SCOPE_MISCONFIG, runloop.TERMINAL_STOP_REASONS)
        self.assertEqual(
            runloop.classify_resume(runloop.SCOPE_MISCONFIG, 5, 0, resumes=0, max_resumes=8),
            runloop.STOP)

    def test_wellformed_scope_does_not_trip_preflight(self):
        with _Eng() as eng:
            _write_ledger(eng, [{"id": "xss", "status": "pending", "findings_count": 0}])
            _write_scope_json(eng, {"in_scope": {"domains": ["acme.com", "*.acme.com"],
                                                 "urls": ["https://acme.com/app/login"]}})
            engine = _FakeEngine([_Leg(cost=0.1, tool_calls=5, side_effect=lambda e: _write_ledger(
                e, [{"id": "xss", "status": "attempted", "findings_count": 1}]))])
            res = _drive(engine, eng, gate=_gate([0]))
            self.assertEqual(res.reason, runloop.DONE)
            self.assertEqual(engine.run_count, 1)           # the leg ran normally

    def test_absent_scope_json_does_not_trip_preflight(self):
        # no runtime/scope.json (fail-safe) => never a false stop; the loop runs as before.
        with _Eng() as eng:
            _write_ledger(eng, [{"id": "xss", "status": "pending", "findings_count": 0}])
            engine = _FakeEngine([_Leg(cost=0.1, tool_calls=5, side_effect=lambda e: _write_ledger(
                e, [{"id": "xss", "status": "attempted", "findings_count": 1}]))])
            res = _drive(engine, eng, gate=_gate([0]))
            self.assertEqual(res.reason, runloop.DONE)


class TestPlanPreSteps(unittest.TestCase):
    """#4: the loop runs the plan scripts ITSELF as deterministic pre-steps instead of relying on the model.
    surface.py --plan is an idempotent merge (safe every resume); coverage.py --plan only runs when the
    ledger is absent (a rebuild would clobber progress)."""

    def test_coverage_plan_only_when_ledger_missing(self):
        calls = []
        orig = runloop._run_script
        runloop._run_script = lambda repo, rel, args, **k: (calls.append((rel, list(args))) or True)

        def _cov_plan_calls():
            # coverage.py invocations that REBUILD the ledger (--plan) — NOT the --host-plan ranking artifact.
            return [a for r, a in calls if r == "coverage.py" and "--plan" in a]

        def _host_plan_calls():
            return [a for r, a in calls if r == "coverage.py" and "--host-plan" in a]
        try:
            with _Eng() as eng:
                runloop.run_plan_steps(pathlib.Path("/repo"), eng)
                rels = [c[0] for c in calls]
                self.assertIn("surface.py", rels)
                self.assertTrue(_cov_plan_calls())    # ledger absent -> deterministically plan it
                self.assertTrue(_host_plan_calls())   # host plan is (re)built every resume (DELIVER 3)
                calls.clear()
                _write_ledger(eng, [{"id": "xss", "status": "attempted", "findings_count": 1}])
                runloop.run_plan_steps(pathlib.Path("/repo"), eng)
                rels = [c[0] for c in calls]
                self.assertIn("surface.py", rels)        # idempotent merge still runs
                self.assertFalse(_cov_plan_calls())      # --plan guarded off -> attempted/count preserved
                self.assertTrue(_host_plan_calls())      # --host-plan still runs (idempotent, writes no ledger)
        finally:
            runloop._run_script = orig

    def test_wire_reconciliation_runs_before_reconverge(self):
        # #3b: surface_observed.py --apply folds endpoints touched on the wire but never tracked into the
        # re-convergence inbox, and must run BEFORE the fixpoint so the emission is routed the same pass.
        # (surface_observed goes through _run_script; reconverge through _run_script_rc — mock both.)
        calls = []
        orig, orig_rc = runloop._run_script, runloop._run_script_rc
        runloop._run_script = lambda repo, rel, args, **k: (calls.append((rel, list(args))) or True)
        runloop._run_script_rc = lambda repo, rel, args, **k: (calls.append((rel, list(args))) or 0)
        try:
            with _Eng() as eng:
                runloop.run_plan_steps(pathlib.Path("/repo"), eng)
                rels = [c[0] for c in calls]
                self.assertIn("surface_observed.py", rels)
                so_args = next(a for r, a in calls if r == "surface_observed.py")
                self.assertIn("--apply", so_args)
                # ordering: the wire reconciler emits before reconverge folds the inbox to a fixpoint.
                self.assertLess(rels.index("surface_observed.py"), rels.index("reconverge.py"))
        finally:
            runloop._run_script, runloop._run_script_rc = orig, orig_rc

    def test_coverage_plan_passes_signals_when_present(self):
        calls = []
        orig = runloop._run_script
        runloop._run_script = lambda repo, rel, args, **k: (calls.append((rel, list(args))) or True)
        try:
            with _Eng() as eng:
                (eng / "signals.json").write_text("[]", encoding="utf-8")
                runloop.run_plan_steps(pathlib.Path("/repo"), eng)
                # the ledger-REBUILD call (--plan), not the --host-plan ranking artifact, carries the signals.
                cov_args = next(a for r, a in calls if r == "coverage.py" and "--plan" in a)
                self.assertIn("--signals", cov_args)
        finally:
            runloop._run_script = orig

    def test_coverage_plan_prefers_diff_scope_signals(self):
        # C2: when ci_scope wrote runtime/diff_scope_signals.json, the ledger-create PREFERS it (restricted
        # CHANGED-surface scope) over the full recon signals.json, and passes --scope-provenance so the ledger
        # records explicit_operator_scope — never a silent recall cut.
        calls = []
        orig = runloop._run_script
        runloop._run_script = lambda repo, rel, args, **k: (calls.append((rel, list(args))) or True)
        try:
            with _Eng() as eng:
                (eng / "signals.json").write_text("[]", encoding="utf-8")
                (eng / "runtime" / "diff_scope_signals.json").write_text('["endpoint:api"]', encoding="utf-8")
                (eng / "runtime" / "ci_scope.json").write_text("{}", encoding="utf-8")
                runloop.run_plan_steps(pathlib.Path("/repo"), eng)
                cov = next(a for r, a in calls if r == "coverage.py" and "--plan" in a)
                self.assertIn("--signals", cov)
                # the diff-scope signal file wins over signals.json
                self.assertIn(str(eng / "runtime" / "diff_scope_signals.json"), cov)
                self.assertNotIn(str(eng / "signals.json"), cov)
                self.assertIn("--scope-provenance", cov)  # provenance recorded => explicit_operator_scope
        finally:
            runloop._run_script = orig

    def test_run_plan_steps_best_effort_no_scripts(self):
        with _Eng() as eng:
            # real _run_script against a repo with no scripts/ -> no-op: must not raise, must not fabricate
            # a coverage ledger
            runloop.run_plan_steps(pathlib.Path(eng) / "no-such-repo", eng)
            self.assertFalse((eng / "coverage_ledger.json").is_file())

    def test_drive_runs_plan_steps_before_each_resume_leg_only(self):
        calls = []
        orig = runloop.run_plan_steps
        runloop.run_plan_steps = lambda repo, eng, **k: calls.append(str(eng))
        try:
            with _Eng() as eng:
                _write_ledger(eng, [{"id": "xss", "status": "pending"}])

                def done(e):
                    _write_ledger(e, [{"id": "xss", "status": "attempted", "findings_count": 1}])

                legs = [_Leg(cost=0.1, tool_calls=5),
                        _Leg(cost=0.1, tool_calls=5, side_effect=done)]
                engine = _FakeEngine(legs)
                res = _drive(engine, eng, gate=_gate([2, 0]))
                self.assertEqual(res.invocations, 2)
                self.assertEqual(len(calls), 1)   # ran before the one resume leg, NOT the first leg
        finally:
            runloop.run_plan_steps = orig


_REPO = pathlib.Path(__file__).resolve().parents[2]   # worktree/repo root holding scripts/


class TestHostPlanGeneration(unittest.TestCase):
    """DELIVER 3 turn-on: run_plan_steps GENERATES host_plan.json each resume (via coverage.py --host-plan),
    so the shipped host_focus_clause + drive_pool host-sharding actually fire. End-to-end against the REAL
    scripts/coverage.py: a multi-host engagement yields a non-empty, tiered host_plan.json and the loop
    orders/shards by it (rich hosts deep, long-tail/zero-surface hosts sampled — never dropped)."""

    def _seed_recon(self, eng):
        # a multi-host estate: app (3 surfaces) + admin (2) are rich; cdn + two subdomains have none.
        (eng / "host-discovery").mkdir(parents=True, exist_ok=True)
        (eng / "host-discovery" / "host_discovery.json").write_text(json.dumps({
            "live_hosts": [{"host": "app.acme.com"}, {"host": "admin.acme.com"}, {"host": "cdn.acme.com"}],
            "subdomains": ["lonely.acme.com", "quiet.acme.com"],
        }), encoding="utf-8")
        surfaces = [
            {"id": "e1", "kind": "endpoint", "value": "https://app.acme.com/a"},
            {"id": "e2", "kind": "endpoint", "value": "https://app.acme.com/b"},
            {"id": "e3", "kind": "endpoint", "value": "https://app.acme.com/c"},
            {"id": "e4", "kind": "endpoint", "value": "https://admin.acme.com/x"},
            {"id": "e5", "kind": "endpoint", "value": "https://admin.acme.com/y"},
        ]
        (eng / "surface_ledger.json").write_text(
            json.dumps({"engagement": eng.name, "surfaces": surfaces}), encoding="utf-8")

    def test_run_plan_steps_generates_tiered_host_plan(self):
        if not (_REPO / "scripts" / "coverage.py").is_file():
            self.skipTest("scripts/coverage.py not found from the test's repo-root guess")
        with _Eng() as eng:
            self._seed_recon(eng)
            runloop.run_plan_steps(_REPO, eng)   # real scripts: surface.py --plan then coverage.py --host-plan
            hp = eng / "host_plan.json"
            self.assertTrue(hp.is_file(), "run_plan_steps must GENERATE host_plan.json")
            doc = json.loads(hp.read_text(encoding="utf-8"))
            hosts = {h["host"]: h for h in doc.get("hosts", [])}
            self.assertTrue(hosts, "host_plan must be non-empty for a multi-host engagement")
            # every discovered host is still listed — ORDER/budget only, never a drop.
            self.assertEqual(set(hosts), {"app.acme.com", "admin.acme.com", "cdn.acme.com",
                                          "lonely.acme.com", "quiet.acme.com"})
            self.assertEqual(hosts["app.acme.com"]["tier"], "deep")       # richest host -> deep
            self.assertEqual(hosts["cdn.acme.com"]["tier"], "sample")     # zero-surface -> sampled (floored)
            self.assertEqual(hosts["lonely.acme.com"]["tier"], "sample")
            self.assertIn("ORDER", doc.get("note", ""))                   # host_plan is ORDER-only, no ledger

    def test_host_focus_clause_orders_and_shards_generated_plan(self):
        if not (_REPO / "scripts" / "coverage.py").is_file():
            self.skipTest("scripts/coverage.py not found from the test's repo-root guess")
        with _Eng() as eng:
            self._seed_recon(eng)
            runloop.run_plan_steps(_REPO, eng)
            # the loop ORDERS by the generated plan: rich hosts hunted DEEP first, long tail SAMPLED.
            clause = runloop.host_focus_clause(eng)
            self.assertIn("HOST SCHEDULE", clause)
            self.assertIn("app.acme.com", clause)        # the deep host is named for depth-first effort
            self.assertIn("SAMPLE", clause)              # the long tail is sampled (floor), not skipped
            # the drive_pool seam SHARDS the deep hosts so two shards never pile onto the same host.
            s0 = runloop.host_focus_clause(eng, shard_idx=0, n_shards=2)
            s1 = runloop.host_focus_clause(eng, shard_idx=1, n_shards=2)
            self.assertIn("app.acme.com", s0)            # deep[0::2]
            self.assertNotIn("app.acme.com", s1)         # partitioned away from shard 1
            self.assertIn("admin.acme.com", s1)          # deep[1::2]


class TestBudgetPressureClause(unittest.TestCase):
    """BUDGET-WALL LANDING seam: when remaining budget enters the final reserve band, the resume prompt
    carries a 'land the engagement + write the report now' clause so a run that hits the ceiling flushes its
    findings instead of stranding them — ORDER/PRIORITY only, never a skip or an asserted closure."""

    def test_healthy_budget_emits_no_clause(self):
        # 20 of 25 left: well above the reserve band (max(0.5, 0.12*25)=3.0) -> normal prompt, unchanged.
        self.assertEqual(runloop.budget_pressure_clause(20.0, 25.0), "")

    def test_low_budget_emits_landing_clause(self):
        clause = runloop.budget_pressure_clause(2.0, 25.0)
        self.assertIn("BUDGET WALL", clause)
        self.assertIn("report-ready", clause)
        # the clause must carry the never-skip / never-assert-closure guard (same discipline as host_focus).
        self.assertIn("do NOT skip", clause)

    def test_unknown_or_nonpositive_budget_is_recall_safe(self):
        for rem, total in ((None, 25.0), (5.0, None), (5.0, 0.0), (0.0, 25.0), (-1.0, 25.0), ("x", 25.0)):
            self.assertEqual(runloop.budget_pressure_clause(rem, total), "", (rem, total))

    def test_reserve_band_is_the_larger_of_floor_or_fraction(self):
        # small total: 2*BUDGET_FLOOR (0.5) dominates 0.12*total; 0.6 left on a 1.0 budget is still healthy.
        self.assertEqual(runloop.budget_pressure_clause(0.6, 1.0), "")
        self.assertNotEqual(runloop.budget_pressure_clause(0.4, 1.0), "")
        # large total: the fraction dominates; 4 left on 50 (reserve=6.0) is inside the band.
        self.assertNotEqual(runloop.budget_pressure_clause(4.0, 50.0), "")


class TestNeedsEnablementContinuePrompt(unittest.TestCase):
    """DELIVER 2 (runloop side): a class blocked because an operator ENABLEMENT is missing is surfaced
    HONESTLY in the continue-prompt — queued for the operator, explicitly NOT 'run detection now' — so a
    shallow pass can't masquerade as a clear. It stays outstanding (honest 'partial'), never dropped."""

    def test_needs_enablement_block_rendered_distinctly(self):
        with _Eng() as eng:
            _write_ledger(eng, [
                {"id": "authz", "status": "blocked", "blocked_kind": "needs-enablement",
                 "needs_enablement": ["identity-B"],
                 "reason": "needs-enablement: identity-B — ...", "blocked_subsurfaces": ["idor", "privesc"]},
                {"id": "csrf", "status": "blocked", "reason": "approval-gated"},
            ])
            p = runloop.continue_prompt("acme-eng", eng)
            self.assertIn("authz", p)
            self.assertIn("needs identity-B", p)          # the missing enablement is named
            self.assertIn("queued for the operator", p)   # honest: awaiting the operator, not run-now
            # the ordinary (approval) block still gets the run-detection-now wording — the two are distinct.
            self.assertIn("NON-DESTRUCTIVE detection now", p)

    def test_needs_enablement_block_keeps_run_outstanding(self):
        # it is still outstanding/redrivable, so the run can never read 'complete' with it open.
        with _Eng() as eng:
            led = {"categories": [{"id": "authz", "status": "blocked",
                                   "blocked_kind": "needs-enablement",
                                   "needs_enablement": ["identity-B"]}]}
            self.assertIn("authz", runloop.redrivable_ids(led))
            self.assertEqual([c["id"] for c in runloop.outstanding_categories(led)], ["authz"])


# --- Wave-2 (2b) multi-process worker-pool scheduler -------------------------
class _PoolLeg:
    """One scripted shard leg (per model, per wave): its cost, tool calls, rc, and an optional side effect
    that mutates the engagement dir (serialized by the fake engine's lock so test ledger writes can't tear)."""

    def __init__(self, cost=0.1, tool_calls=5, rc=0, side_effect=None):
        self.cost = cost
        self.tool_calls = tool_calls
        self.rc = rc
        self.side_effect = side_effect


class _FakePoolEngine:
    """Thread-safe fake engine for drive_pool: scripts per-MODEL wave outcomes. Records every
    build_invocation's (model, max_budget, resume, session_id), and serializes run() — including the ledger
    side effect — under a lock so concurrent shards can't tear the test's ledger writes."""

    def __init__(self, scripts, default=None):
        # scripts: {model: [ _PoolLeg per sequential run of THAT model ]}; `default` when a model runs past
        # the end of its script (e.g. a model that crashes every wave).
        self.scripts = scripts
        self.default = default or _PoolLeg(cost=0.1, tool_calls=5)
        self._lock = threading.Lock()
        self.calls = []          # (model, max_budget, resume, session_id) per build_invocation
        self.models_seen = []
        self.session_ids = []
        self.prompts = []        # the prompt each build_invocation got
        self.run_counts = {}     # per-model run index

    def build_invocation(self, prep, repo, prompt, *, mode="autonomous", allow=None, max_turns=200,
                         max_budget=20.0, resume=False, model=None, shard_models=None):
        with self._lock:
            sid = getattr(prep, "session_id", None)
            self.calls.append((model, max_budget, resume, sid))
            self.models_seen.append(model)
            self.session_ids.append(sid)
            self.prompts.append(prompt)
        return SimpleNamespace(argv=["fake"], allowed=[], model=model)

    def run(self, prep, eng_dir, inv, *, mode="autonomous", audit=None):
        with self._lock:  # serialize side effects so concurrent ledger writes stay deterministic in tests
            model = getattr(inv, "model", None)
            i = self.run_counts.get(model, 0)
            self.run_counts[model] = i + 1
            script = self.scripts.get(model, [])
            leg = script[i] if i < len(script) else self.default
            if leg.side_effect:
                leg.side_effect(pathlib.Path(eng_dir))
            s = autorun.RunSummary(cost_usd=leg.cost, tool_calls=leg.tool_calls)
            return engines.RunResult(rc=leg.rc, summary=s, started="2026-01-01T00:00:00Z",
                                     ended="2026-01-01T00:05:00Z")


class _SyncExecutor:
    """A ThreadPoolExecutor-shaped stand-in that runs each submitted task INLINE (no real threads), so the
    pool tests are fully deterministic. Mirrors the `with factory(max_workers=n) as ex: ex.submit(...)` +
    `as_completed` protocol drive_pool uses."""

    def __init__(self, max_workers=None):
        self.max_workers = max_workers

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def submit(self, fn, *args, **kw):
        f = concurrent.futures.Future()
        try:
            f.set_result(fn(*args, **kw))
        except BaseException as e:   # pragma: no cover - drive_pool traps shard errors itself
            f.set_exception(e)
        return f


class _RecordingFactory:
    """Records the max_workers drive_pool requested, then delegates to `cls` (default: the sync executor)."""

    def __init__(self, cls=_SyncExecutor):
        self.cls = cls
        self.max_workers = None
        self.made = 0

    def __call__(self, max_workers=None):
        self.max_workers = max_workers
        self.made += 1
        return self.cls(max_workers=max_workers)


def _drive_pool(engine, eng_dir, *, gate, models, max_budget_usd=100.0, first_resume=False,
                now=None, prep=None, executor_factory=None):
    return runloop.drive_pool(
        engine, prep or _prep(), pathlib.Path("/repo"), eng_dir,
        first_prompt="GO", extra_allow=[], max_turns=50, max_budget_usd=max_budget_usd,
        first_resume=first_resume, audit=eng_dir / "runtime" / "autorun.jsonl",
        engagement_id="acme-eng", shard_models=models, gate_verify=gate, emit=_silent,
        now=now, sleep=lambda _s: None, executor_factory=executor_factory,
    )


class TestShardModelList(unittest.TestCase):
    """Backward-compat DISPATCH predicate: no / one shard-model stays on `drive`; >1 selects `drive_pool`."""

    def test_normalizes_list_and_string(self):
        self.assertEqual(runloop.shard_model_list(None), [])
        self.assertEqual(runloop.shard_model_list(""), [])
        self.assertEqual(runloop.shard_model_list("x"), ["x"])
        self.assertEqual(runloop.shard_model_list("a,b"), ["a", "b"])
        self.assertEqual(runloop.shard_model_list(" a , ,b "), ["a", "b"])  # trimmed, blanks dropped
        self.assertEqual(runloop.shard_model_list(["a", "", " b "]), ["a", "b"])

    def test_dispatch_threshold(self):
        # the CLI rule: len(...) > 1 ⇒ pool, else the unchanged single-session drive
        self.assertFalse(len(runloop.shard_model_list(None)) > 1)
        self.assertFalse(len(runloop.shard_model_list("solo")) > 1)
        self.assertTrue(len(runloop.shard_model_list("a,b")) > 1)
        # drive and drive_pool are distinct entry points
        self.assertIsNot(runloop.drive, runloop.drive_pool)


class TestDrivePool(unittest.TestCase):
    def test_fanout_threads_models_and_sessions_then_completes(self):
        with _Eng() as eng:
            _write_ledger(eng, [{"id": "xss", "status": "pending"},
                                {"id": "sqli", "status": "pending"}])

            def done(e):  # the "A" shard finishes the engagement in wave 1
                _write_ledger(e, [{"id": "xss", "status": "attempted", "findings_count": 1},
                                  {"id": "sqli", "status": "attempted", "findings_count": 1}])

            engine = _FakePoolEngine({
                "A": [_PoolLeg(cost=0.2, tool_calls=5, side_effect=done)],
                "B": [_PoolLeg(cost=0.3, tool_calls=5)],
            })
            factory = _RecordingFactory()
            prep = _prep()
            res = _drive_pool(engine, eng, gate=_gate([0]), models="A,B", prep=prep,
                              executor_factory=factory)

            self.assertEqual(res.reason, runloop.DONE)
            self.assertEqual(res.invocations, 1)                  # one wave
            self.assertEqual(factory.max_workers, 2)              # N shards -> N workers
            # BOTH shard models were threaded through to build_invocation
            self.assertEqual(set(engine.models_seen), {"A", "B"})
            # each shard ran as a FRESH (resume=False) leg, each with its OWN (distinct) session id
            self.assertTrue(all(resume is False for (_, _, resume, _) in engine.calls))
            self.assertEqual(len(set(engine.session_ids)), 2)
            self.assertNotIn("sess-1", engine.session_ids)        # cloned, not the shared operator session
            self.assertEqual(prep.session_id, "sess-1")           # the original prep is untouched
            # costs combine across both shards
            self.assertAlmostEqual(res.cumulative_cost, 0.5)
            self.assertAlmostEqual(res.result.summary.cost_usd, 0.5)
            # every shard attempt is aggregated + tagged with its shard/model
            self.assertEqual(len(res.legs), 2)
            self.assertEqual({l["model"] for l in res.legs}, {"A", "B"})
            self.assertEqual({l["shard"] for l in res.legs}, {0, 1})

    def test_aggregate_budget_is_partitioned_across_shards(self):
        with _Eng() as eng:
            _write_ledger(eng, [{"id": "xss", "status": "pending"}])
            engine = _FakePoolEngine({
                "A": [_PoolLeg(cost=1.0, tool_calls=5,
                               side_effect=lambda e: _write_ledger(
                                   e, [{"id": "xss", "status": "attempted", "findings_count": 1}]))],
                "B": [_PoolLeg(cost=1.0, tool_calls=5)],
            })
            res = _drive_pool(engine, eng, gate=_gate([0]), models="A,B", max_budget_usd=60.0,
                              executor_factory=_RecordingFactory())
            self.assertEqual(res.reason, runloop.DONE)
            shard_budgets = [b for (_, b, _, _) in engine.calls]
            # the remaining global budget (60) is split evenly: each shard gets 30, never more
            self.assertEqual(shard_budgets, [30.0, 30.0])
            self.assertEqual(sum(shard_budgets), 60.0)            # aggregate == global, not more
            self.assertTrue(all(b <= 60.0 for b in shard_budgets))
            self.assertEqual(res.budgets, [30.0])                 # one per-shard slice recorded per wave

    def test_budget_exhausted_stops_the_pool(self):
        with _Eng() as eng:
            _write_ledger(eng, [{"id": "xss", "status": "pending"}])  # never clears
            engine = _FakePoolEngine(
                {"A": [_PoolLeg(cost=3.0, tool_calls=5)], "B": [_PoolLeg(cost=3.0, tool_calls=5)]},
                default=_PoolLeg(cost=3.0, tool_calls=5),   # every wave past the script still spends 3/shard
            )
            # gate never clears; each wave spends 6; budget 10 -> exhausted before the 3rd wave
            res = _drive_pool(engine, eng, gate=_gate([2]), models="A,B", max_budget_usd=10.0,
                              executor_factory=_RecordingFactory())
            self.assertEqual(res.reason, runloop.BUDGET_EXHAUSTED)
            self.assertEqual(res.invocations, 2)                  # two waves, then the ceiling trips
            self.assertAlmostEqual(res.cumulative_cost, 12.0)
            # first wave split 10/2=5 each; second wave split (10-6)/2=2 each
            self.assertEqual(res.budgets, [5.0, 2.0])

    def test_one_shard_crashes_pool_continues_and_ends_honestly(self):
        with _Eng() as eng:
            _write_ledger(eng, [{"id": "xss", "status": "pending"}])

            def complete(e):
                _write_ledger(e, [{"id": "xss", "status": "attempted", "findings_count": 1}])

            engine = _FakePoolEngine({
                "A": [_PoolLeg(cost=0.1, tool_calls=0, rc=1),      # wave1: A crashes
                      _PoolLeg(cost=0.1, tool_calls=0, rc=1)],     # wave2: A crashes again
                "B": [_PoolLeg(cost=0.1, tool_calls=5),            # wave1: B works, not done
                      _PoolLeg(cost=0.1, tool_calls=5, side_effect=complete)],  # wave2: B completes
            })
            with _set_env("REDSTRIKE_CRASH_RETRIES", "0"):         # one attempt per shard per wave
                res = _drive_pool(engine, eng, gate=_gate([2, 0]), models="A,B",
                                  executor_factory=_RecordingFactory())
            # a single crashed shard did NOT fail the run — B's progress carried it to DONE
            self.assertEqual(res.reason, runloop.DONE)
            self.assertEqual(res.invocations, 2)
            # both the crashed (A, rc=1) and the healthy (B, rc=0) attempts are captured, tagged by model
            a_legs = [l for l in res.legs if l["model"] == "A"]
            b_legs = [l for l in res.legs if l["model"] == "B"]
            self.assertTrue(a_legs and all(l["rc"] == 1 for l in a_legs))
            self.assertTrue(b_legs and all(l["rc"] == 0 for l in b_legs))

    def test_all_shards_crash_is_engine_crash(self):
        with _Eng() as eng:
            _write_ledger(eng, [{"id": "xss", "status": "pending"}])
            engine = _FakePoolEngine({
                "A": [_PoolLeg(cost=0.1, tool_calls=0, rc=1)],
                "B": [_PoolLeg(cost=0.1, tool_calls=0, rc=1)],
            })
            with _set_env("REDSTRIKE_CRASH_RETRIES", "0"):
                res = _drive_pool(engine, eng, gate=_gate([2]), models="A,B",
                                  executor_factory=_RecordingFactory())
            self.assertEqual(res.reason, runloop.ENGINE_CRASH)
            self.assertNotEqual(res.reason, runloop.NO_PROGRESS)
            self.assertEqual(res.invocations, 1)
            self.assertNotEqual(res.result.rc, 0)                 # combined rc propagates the crash
            detail = (res.stop_detail or "").lower()
            self.assertIn("crash", detail)
            self.assertIn("engine", detail)

    def test_worker_exception_is_isolated_not_fatal(self):
        with _Eng() as eng:
            _write_ledger(eng, [{"id": "xss", "status": "pending"}])

            class _ExplodingThenFine:
                """Shard 'A' raises from run() (a worker-level exception), 'B' completes the engagement."""

                def __init__(self):
                    self._lock = threading.Lock()
                    self.models_seen = []

                def build_invocation(self, prep, repo, prompt, *, mode="autonomous", allow=None,
                                     max_turns=200, max_budget=20.0, resume=False, model=None,
                                     shard_models=None):
                    with self._lock:
                        self.models_seen.append(model)
                    return SimpleNamespace(argv=["fake"], allowed=[], model=model)

                def run(self, prep, eng_dir, inv, *, mode="autonomous", audit=None):
                    model = getattr(inv, "model", None)
                    if model == "A":
                        raise RuntimeError("shard A blew up inside run()")
                    with self._lock:
                        _write_ledger(pathlib.Path(eng_dir),
                                      [{"id": "xss", "status": "attempted", "findings_count": 1}])
                    s = autorun.RunSummary(cost_usd=0.1, tool_calls=5)
                    return engines.RunResult(rc=0, summary=s, started="2026-01-01T00:00:00Z",
                                             ended="2026-01-01T00:05:00Z")

            engine = _ExplodingThenFine()
            with _set_env("REDSTRIKE_CRASH_RETRIES", "0"):
                res = _drive_pool(engine, eng, gate=_gate([0]), models="A,B",
                                  executor_factory=_RecordingFactory())
            # A raising did NOT crash the pool; B finished the engagement
            self.assertEqual(res.reason, runloop.DONE)
            self.assertEqual(res.invocations, 1)

    def test_real_threadpool_executor_end_to_end(self):
        # exercise the DEFAULT concurrent.futures.ThreadPoolExecutor (real threads) with the lock-guarded
        # fake engine — proves the scheduler is thread-safe end to end, not just under the sync executor.
        with _Eng() as eng:
            _write_ledger(eng, [{"id": "xss", "status": "pending"},
                                {"id": "sqli", "status": "pending"}])

            def done(e):
                _write_ledger(e, [{"id": "xss", "status": "attempted", "findings_count": 1},
                                  {"id": "sqli", "status": "attempted", "findings_count": 1}])

            engine = _FakePoolEngine({
                "A": [_PoolLeg(cost=0.1, tool_calls=5, side_effect=done)],
                "B": [_PoolLeg(cost=0.1, tool_calls=5)],
                "C": [_PoolLeg(cost=0.1, tool_calls=5)],
            })
            res = _drive_pool(engine, eng, gate=_gate([0]), models="A,B,C",
                              executor_factory=None)   # None -> real ThreadPoolExecutor
            self.assertEqual(res.reason, runloop.DONE)
            self.assertEqual(res.invocations, 1)
            self.assertEqual(set(engine.models_seen), {"A", "B", "C"})
            self.assertEqual(len(res.legs), 3)

    def test_later_waves_use_continue_prompt(self):
        with _Eng() as eng:
            _write_ledger(eng, [{"id": "sqli", "status": "pending"}])

            def complete(e):
                _write_ledger(e, [{"id": "sqli", "status": "attempted", "findings_count": 1}])

            engine = _FakePoolEngine({
                "A": [_PoolLeg(cost=0.1, tool_calls=5),            # wave1: progress, not done
                      _PoolLeg(cost=0.1, tool_calls=5, side_effect=complete)],
                "B": [_PoolLeg(cost=0.1, tool_calls=5),
                      _PoolLeg(cost=0.1, tool_calls=5)],
            })
            res = _drive_pool(engine, eng, gate=_gate([2, 0]), models="A,B",
                              executor_factory=_RecordingFactory())
            self.assertEqual(res.reason, runloop.DONE)
            self.assertEqual(res.invocations, 2)
            # 4 build_invocations: wave1 (A,B) then wave2 (A,B), deterministic under the sync executor
            self.assertEqual(len(engine.prompts), 4)
            # wave 1 shards get the launch prompt ("GO"); wave 2 shards get the continue-prompt
            self.assertEqual(engine.prompts[0], "GO")
            self.assertEqual(engine.prompts[1], "GO")
            self.assertIn("Continue Redstrike engagement", engine.prompts[2])
            self.assertIn("Continue Redstrike engagement", engine.prompts[3])
            self.assertIn("sqli", engine.prompts[2])  # the continue-prompt names the still-outstanding class

    def test_pool_fails_fast_on_scope_misconfig_without_a_wave(self):
        # D5b: the pool honours the SAME non-redrivable preflight as drive — no shard fans out.
        with _Eng() as eng:
            _write_ledger(eng, [{"id": "xss", "status": "pending"}])
            _write_scope_json(eng, {"in_scope": {"domains": ["acme.com/app"], "urls": []}})
            engine = _FakePoolEngine({"A": [_PoolLeg(cost=5.0, tool_calls=9)],
                                      "B": [_PoolLeg(cost=5.0, tool_calls=9)]})
            factory = _RecordingFactory()
            res = _drive_pool(engine, eng, gate=_gate([2]), models="A,B", executor_factory=factory)
            self.assertEqual(res.reason, runloop.SCOPE_MISCONFIG)
            self.assertEqual(res.invocations, 0)
            self.assertEqual(factory.made, 0)        # no executor was even created -> $0 wasted
            self.assertEqual(res.cumulative_cost, 0.0)


# ============================================================================
# OUTPUT-MAX findings-per-$ levers: class-shard partition, yield-weighted budget,
# cache-stable prompt ordering, reused per-shard sessions.
# ============================================================================
class TestClassShardPartition(unittest.TestCase):
    """DELIVER 1: partition the OUTSTANDING classes across shards — DISJOINT work, but COVERAGE stays whole
    across the pool (the sacred invariant: partition WORK, never drop a class)."""

    def test_partition_covers_full_outstanding_disjointly(self):
        ordered = [{"id": f"c{i}", "status": "pending"} for i in range(7)]
        shards, partitioned = runloop.partition_outstanding(ordered, 3)
        self.assertTrue(partitioned)
        self.assertEqual(len(shards), 3)
        union, seen_twice = set(), []
        for disjoint, _diversity in shards:
            for c in disjoint:
                if c["id"] in union:
                    seen_twice.append(c["id"])
                union.add(c["id"])
        # COVERAGE: the union across the pool is the FULL outstanding set …
        self.assertEqual(union, {f"c{i}" for i in range(7)})
        # … and DISJOINT: no class is owned by two shards (no N× re-hunt)
        self.assertEqual(seen_twice, [])

    def test_partition_keeps_diversity_classes_on_every_shard(self):
        ordered = [{"id": "a", "status": "pending"}, {"id": "b", "status": "pending"},
                   {"id": "c", "status": "pending"},
                   {"id": "d", "status": "pending", "_diversity": True}]
        shards, partitioned = runloop.partition_outstanding(ordered, 2)
        self.assertTrue(partitioned)
        # the diversity-pass class d is on BOTH shards (full overlap kept where it earns recall) …
        for _disjoint, diversity in shards:
            self.assertEqual([c["id"] for c in diversity], ["d"])
        # … while a/b/c are partitioned disjointly, and the union still covers everything
        cover = set()
        for disjoint, diversity in shards:
            cover |= {c["id"] for c in disjoint} | {c["id"] for c in diversity}
        self.assertEqual(cover, {"a", "b", "c", "d"})

    def test_partition_full_overlap_when_classes_scarcer_than_shards(self):
        shards, partitioned = runloop.partition_outstanding([{"id": "a", "status": "pending"}], 4)
        self.assertFalse(partitioned)                       # scarcity → full overlap (no idle shard)
        for disjoint, _diversity in shards:
            self.assertEqual([c["id"] for c in disjoint], ["a"])   # every shard works the whole set

    def test_class_focus_clause_restricts_only_when_partitioned(self):
        shard = (([{"id": "xss"}, {"id": "idor"}]), [{"id": "ssrf"}])
        clause = runloop.class_focus_clause(shard, 0, 2, partitioned=True)
        self.assertIn("CLASS SHARD (1 of 2)", clause)
        self.assertIn("xss", clause)
        self.assertIn("idor", clause)
        self.assertIn("ssrf", clause)                       # the diversity class is named as all-shard
        self.assertIn("never the COVERAGE", clause)         # the invariant is stated in the directive
        # not partitioned (scarcity / single shard) → no restriction at all
        self.assertEqual(runloop.class_focus_clause(shard, 0, 1, partitioned=False), "")


class TestYieldWeightedBudget(unittest.TestCase):
    """DELIVER 2: weight each wave's budget toward producing classes and away from exhausted ones — but
    every class keeps its escalation FLOOR (never zero). The recall floor is untouched."""

    def test_class_yield_ranks_producing_over_fresh_over_exhausted(self):
        producing = runloop.class_yield({"status": "attempted", "findings_count": 3})
        fresh = runloop.class_yield({"status": "pending"})
        exhausted = runloop.class_yield(
            {"status": "attempted", "findings_count": 0, "escalations": [1, 2, 3]})
        self.assertGreater(producing, fresh)
        self.assertGreater(fresh, exhausted)
        self.assertGreaterEqual(exhausted, runloop.EXHAUSTED_MIN_YIELD)   # never below the hard floor

    def test_yield_tilts_to_producers_but_floors_the_exhausted_shard(self):
        producing = ([{"id": "p", "status": "attempted", "findings_count": 5}], [])
        exhausted = ([{"id": "x", "status": "attempted", "findings_count": 0,
                       "escalations": [1, 2, 3, 4]}], [])
        budgets = runloop.weighted_shard_budgets(100.0, [producing, exhausted])
        self.assertEqual(len(budgets), 2)
        self.assertGreater(budgets[0], budgets[1])          # more $ to the producing shard
        self.assertGreater(budgets[1], 0.0)                 # but the exhausted shard is NEVER zero
        # it keeps at least its FLOOR share (floor_frac · its slot share of the pool)
        self.assertGreaterEqual(budgets[1], runloop.YIELD_FLOOR_FRAC * 0.5 * 100.0 - 1e-6)
        self.assertAlmostEqual(sum(budgets), 100.0, places=6)   # weights sum to 1 → Σ slices == the pool

    def test_floor_funds_every_shard_even_when_all_classes_exhausted(self):
        ex = {"status": "attempted", "findings_count": 0, "escalations": [1, 2, 3, 4, 5]}
        shards = [([dict(ex, id=f"x{i}")], []) for i in range(3)]
        budgets = runloop.weighted_shard_budgets(90.0, shards)
        self.assertEqual(len(budgets), 3)
        self.assertTrue(all(b > 0.0 for b in budgets))      # the recall floor: nobody is starved to zero
        self.assertAlmostEqual(sum(budgets), 90.0, places=6)   # identical-yield → even split

    def test_cost_per_finding_from_live_spend(self):
        self.assertIsNone(runloop.cost_per_finding(0.0, 0))      # no spend/findings yet
        self.assertIsNone(runloop.cost_per_finding(5.0, 0))      # spend but no finding
        self.assertAlmostEqual(runloop.cost_per_finding(6.0, 3), 2.0)


class TestCacheStablePrompt(unittest.TestCase):
    """DELIVER 3: order continue_prompt STABLE-directive-first, VOLATILE-list-last so the provider prompt
    cache hits on the invariant prefix. Cost-only — zero recall effect."""

    def test_directive_precedes_the_volatile_outstanding_list(self):
        with _Eng() as eng:
            _write_ledger(eng, [{"id": "xss", "status": "pending"},
                                {"id": "sqli", "status": "pending"}])
            p = runloop.continue_prompt("acme-eng", eng)
            self.assertIn("OUTSTANDING WORK", p)
            # the STABLE orchestrator directive comes BEFORE the volatile outstanding list …
            self.assertLess(p.index("Invoke the redstrike orchestrator"), p.index("OUTSTANDING WORK"))
            # … and the per-class bullets are in the trailing volatile block
            self.assertLess(p.index("OUTSTANDING WORK"), p.index("- xss"))

    def test_stable_prefix_is_byte_identical_across_different_outstanding_sets(self):
        # The directive prefix is invariant even as the outstanding set changes wave to wave — so the
        # provider's ~1h prompt cache hits on it.
        with _Eng() as a, _Eng() as b:
            _write_ledger(a, [{"id": "xss", "status": "pending"}])
            _write_ledger(b, [{"id": "sqli", "status": "pending"},
                              {"id": "idor", "status": "pending"}])
            pa = runloop.continue_prompt("acme-eng", a)
            pb = runloop.continue_prompt("acme-eng", b)
            anchor = "then write the report."           # end of the invariant directive block
            self.assertEqual(pa.split(anchor)[0], pb.split(anchor)[0])   # identical stable prefix
            self.assertNotEqual(pa, pb)                                  # but the volatile tails differ


class TestPoolSessionReuseAndPartition(unittest.TestCase):
    """DELIVER 4: a drive_pool shard REUSES its own --resume session across waves (fresh to seed, resume
    after) and is handed a DISJOINT class slice — both cost-only / coverage-safe."""

    def test_pool_reuses_sessions_and_partitions_classes_across_waves(self):
        with _Eng() as eng:
            _write_ledger(eng, [{"id": "xss", "status": "pending"},
                                {"id": "sqli", "status": "pending"},
                                {"id": "idor", "status": "pending"},
                                {"id": "ssrf", "status": "pending"}])

            def complete(e):
                _write_ledger(e, [{"id": c, "status": "attempted", "findings_count": 1}
                                  for c in ("xss", "sqli", "idor", "ssrf")])

            engine = _FakePoolEngine({
                "A": [_PoolLeg(cost=0.1, tool_calls=5),
                      _PoolLeg(cost=0.1, tool_calls=5, side_effect=complete)],
                "B": [_PoolLeg(cost=0.1, tool_calls=5),
                      _PoolLeg(cost=0.1, tool_calls=5)],
            })
            res = _drive_pool(engine, eng, gate=_gate([2, 0]), models="A,B",
                              executor_factory=_RecordingFactory())
            self.assertEqual(res.reason, runloop.DONE)
            self.assertEqual(res.invocations, 2)
            # only TWO distinct session ids across 4 build_invocations — each shard REUSED its own session
            self.assertEqual(len(set(engine.session_ids)), 2)
            by_model = {}
            for (m, _b, r, sid) in engine.calls:
                by_model.setdefault(m, []).append((r, sid))
            for m in ("A", "B"):
                (r1, sid1), (r2, sid2) = by_model[m]
                self.assertFalse(r1)          # wave 1: fresh seed
                self.assertTrue(r2)           # wave 2: RESUME the same session (the prompt-cache win)
                self.assertEqual(sid1, sid2)  # the SAME session id reused across waves
            # 4 classes over 2 shards ⇒ a real CLASS-SHARD partition was handed to the shards
            self.assertTrue(any("CLASS SHARD" in p for p in engine.prompts))
            # INVARIANT across the pool: the two shards' disjoint slices still union to all 4 classes
            shard0 = next(p for p in engine.prompts if "CLASS SHARD (1 of 2)" in p)
            shard1 = next(p for p in engine.prompts if "CLASS SHARD (2 of 2)" in p)
            covered = set()
            for cid in ("xss", "sqli", "idor", "ssrf"):
                head0 = shard0.split("CLASS SHARD", 1)[1]
                head1 = shard1.split("CLASS SHARD", 1)[1]
                if cid in head0:
                    covered.add(cid)
                if cid in head1:
                    covered.add(cid)
            self.assertEqual(covered, {"xss", "sqli", "idor", "ssrf"})


class TestProbeJournal(unittest.TestCase):
    """The negative-probe journal's runloop seam: a PURE re-probe-ORDER clause fed by a leg-boundary
    consume. ADVISORY ONLY — it reorders re-probing WITHIN a still-pending class; it never skips, never
    ranks classes, never gates, never marks a ledger. See scripts/probe_journal.py."""

    _REPO = pathlib.Path(__file__).resolve().parents[2]  # the real repo (has scripts/probe_journal.py)

    @staticmethod
    def _stage(eng, groups):
        (pathlib.Path(eng) / "runtime" / "probe_journal_active.json").write_text(
            json.dumps(groups), encoding="utf-8")

    def test_clause_empty_when_nothing_staged(self):
        with _Eng() as eng:
            self.assertEqual(runloop._probe_journal_clause(eng), "")

    def test_clause_renders_order_hint_and_restates_invariant(self):
        with _Eng() as eng:
            self._stage(eng, [{"class": "idor", "subsurface": None, "routes": [
                {"route": "/a", "param": None, "verdict": "negative", "reason": "cross-owner 403"},
                {"route": "/b", "param": "id@/b", "verdict": "inconclusive", "reason": "blocked by waf"}]}])
            c = runloop._probe_journal_clause(eng)
            self.assertIn("PRIOR-PROBE JOURNAL", c)
            self.assertIn("/a", c)
            self.assertIn("/b (id@/b)", c)
            # order-only, with the firewall restated in the clause's own words
            self.assertIn("re-probe ORDER hint only", c)
            self.assertIn("NOT proof of coverage", c)
            self.assertIn("NEVER skips", c)
            self.assertIn("owes", c)

    def test_clause_caps_routes_per_class(self):
        with _Eng() as eng:
            routes = [{"route": f"/r{i}", "param": None, "verdict": "negative", "reason": "ruled out"}
                      for i in range(20)]
            self._stage(eng, [{"class": "sqli", "subsurface": "sqli-blind", "routes": routes}])
            c = runloop._probe_journal_clause(eng)
            self.assertIn("sqli/sqli-blind", c)
            self.assertIn("/r0", c)
            self.assertIn("(+8 more)", c)   # 20 routes, 12 shown
            self.assertNotIn("/r12", c)     # capped off

    def test_continue_prompt_includes_clause_in_trailing_volatile_region(self):
        with _Eng() as eng:
            _write_ledger(eng, [{"id": "idor", "status": "pending"}])
            self._stage(eng, [{"class": "idor", "subsurface": None, "routes": [
                {"route": "/a", "param": None, "verdict": "negative", "reason": "cross-owner 403"}]}])
            p = runloop.continue_prompt("acme-eng", eng)
            self.assertIn("PRIOR-PROBE JOURNAL", p)
            # it is volatile: it sits AFTER the stable directive anchor, not in the cached prefix
            self.assertLess(p.index("then write the report."), p.index("PRIOR-PROBE JOURNAL"))

    def test_continue_prompt_clause_preserves_stable_prefix(self):
        # the journal clause is volatile (after the anchor), so the ~1h-cached prefix stays byte-identical
        with _Eng() as a, _Eng() as b:
            _write_ledger(a, [{"id": "idor", "status": "pending"}])
            _write_ledger(b, [{"id": "idor", "status": "pending"}])
            self._stage(a, [{"class": "idor", "subsurface": None, "routes": [
                {"route": "/a", "param": None, "verdict": "negative", "reason": "cross-owner 403"}]}])
            pa = runloop.continue_prompt("acme-eng", a)   # a has a staged journal
            pb = runloop.continue_prompt("acme-eng", b)   # b does not
            anchor = "then write the report."
            self.assertEqual(pa.split(anchor)[0], pb.split(anchor)[0])   # identical cached prefix
            self.assertIn("PRIOR-PROBE JOURNAL", pa)
            self.assertNotIn("PRIOR-PROBE JOURNAL", pb)

    def test_step_6b_invokes_consume_at_leg_boundary(self):
        # run_plan_steps step 6b path-loads probe_journal.py and calls consume(eng). Mock the loader so
        # this asserts the WIRING deterministically, independent of the module's internals.
        called = {}

        class _FakePJ:
            @staticmethod
            def consume(eng):
                called["eng"] = pathlib.Path(eng)
                (pathlib.Path(eng) / "runtime" / "probe_journal_active.json").write_text("[]")
                return [{"class": "idor", "subsurface": None, "routes": []}]

        orig_load = runloop._load_scripts_module
        orig, orig_rc = runloop._run_script, runloop._run_script_rc
        runloop._run_script = lambda *a, **k: True
        runloop._run_script_rc = lambda *a, **k: 0
        runloop._load_scripts_module = (
            lambda repo, rel, mod: _FakePJ if rel == "probe_journal.py" else orig_load(repo, rel, mod))
        try:
            with _Eng() as eng:
                runloop.run_plan_steps(pathlib.Path("/repo"), eng)
                self.assertEqual(called.get("eng"), eng)   # step 6b invoked consume at the boundary
        finally:
            runloop._load_scripts_module = orig_load
            runloop._run_script, runloop._run_script_rc = orig, orig_rc

    def test_step_6b_no_op_without_module(self):
        # module absent (repo has no scripts/) → step 6b degrades to a no-op: no active file, no raise.
        with _Eng() as eng:
            runloop.run_plan_steps(pathlib.Path("/repo-no-scripts"), eng)
            self.assertFalse((eng / "runtime" / "probe_journal_active.json").is_file())

    def test_step_6b_end_to_end_with_real_module(self):
        # integration: the REAL module stages an outstanding-class negative on resume, without raising.
        orig, orig_rc = runloop._run_script, runloop._run_script_rc
        runloop._run_script = lambda *a, **k: True
        runloop._run_script_rc = lambda *a, **k: 0
        try:
            with _Eng() as eng:
                (eng / "runtime" / "scope.json").write_text(
                    json.dumps({"in_scope": {"domains": ["app.test"], "urls": []}}), encoding="utf-8")
                _write_ledger(eng, [{"id": "idor", "status": "pending", "findings_count": 0}])
                pj = runloop._load_scripts_module(self._REPO, "probe_journal.py", "rs_pj_rt_test")
                self.assertIsNotNone(pj)
                rc, _ = pj.append(eng, "idor", "/api/orders/1", "negative",
                                  "cross-owner RWX all 403; id-band sweep clean; derive-not-assume ladder run")
                self.assertEqual(rc, 0)
                runloop.run_plan_steps(self._REPO, eng)   # must not raise; step 6b consumes
                self.assertTrue((eng / "runtime" / "probe_journal_active.json").is_file())
        finally:
            runloop._run_script, runloop._run_script_rc = orig, orig_rc


if __name__ == "__main__":
    unittest.main()
