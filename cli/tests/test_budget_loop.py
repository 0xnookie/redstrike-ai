#!/usr/bin/env python3
"""Budget loop integration: budget policy (task cap + reserve forced wrap-up), provider/model pool
failover with cooldown, and cost/token attribution in LoopResult + diagnostics annotation."""
import json
import os
import pathlib
import sys
import tempfile
import unittest
import unittest.mock as mock
from types import SimpleNamespace

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))  # cli/

from redstrike_cli import autorun, diagnostics, engines, runloop  # noqa: E402


class _Engine:
    def __init__(self, legs):
        self.legs = list(legs)
        self.n = 0
        self.budgets = []
        self.prompts = []
        self.models = []
        self.run_count = 0

    def build_invocation(self, prep, repo, prompt, *, mode="autonomous", allow=None,
                         max_turns=200, max_budget=20.0, resume=False, model=None):
        self.budgets.append(max_budget)
        self.prompts.append(prompt)
        self.models.append(model)
        return SimpleNamespace(argv=["fake"], allowed=[])

    def run(self, prep, eng_dir, inv, *, mode="autonomous", audit=None):
        leg = self.legs[min(self.run_count, len(self.legs) - 1)]
        self.run_count += 1
        if leg.get("side_effect"):
            leg["side_effect"](pathlib.Path(eng_dir))
        s = autorun.RunSummary(cost_usd=leg.get("cost", 0.0), tool_calls=leg.get("tool_calls", 5),
                               tokens_in=leg.get("tokens_in", 0), tokens_out=leg.get("tokens_out", 0),
                               subtype=leg.get("subtype", "success"))
        return engines.RunResult(rc=leg.get("rc", 0), summary=s,
                                 started="2026-01-01T00:00:00Z", ended="2026-01-01T00:05:00Z")


def _prep():
    return SimpleNamespace(engagement_id="acme-eng", session_id="sess-1", scope={})


def _drive(engine, eng, **kw):
    base = dict(first_prompt="GO", extra_allow=[], max_turns=50, max_budget_usd=100.0,
                first_resume=False, audit=eng / "runtime" / "autorun.jsonl",
                engagement_id="acme-eng", emit=lambda _l: None, sleep=lambda _s: None)
    base.update(kw)
    return runloop.drive(engine, _prep(), pathlib.Path("/repo"), eng, **base)


class _Eng:
    def __enter__(self):
        self._td = tempfile.TemporaryDirectory()
        self.dir = pathlib.Path(self._td.name)
        (self.dir / "runtime").mkdir()
        return self.dir

    def __exit__(self, *a):
        self._td.cleanup()


def _write_ledger(eng, cats):
    (pathlib.Path(eng) / "coverage_ledger.json").write_text(json.dumps({"categories": cats}),
                                                            encoding="utf-8")


class TestCostPolicyInLoop(unittest.TestCase):
    def test_task_cap_and_reserve_forced_wrapup(self):
        with _Eng() as eng:
            _write_ledger(eng, [{"id": "xss", "status": "pending", "findings_count": 0}])
            n = {"i": 0}

            def advance(e):
                n["i"] += 1
                _write_ledger(e, [{"id": "xss", "status": "pending", "findings_count": n["i"]}])

            engine = _Engine([{"cost": 2.0, "tool_calls": 5, "side_effect": advance}])
            res = _drive(engine, eng, max_budget_usd=10.0, task_budget_usd=2.0, reserve_usd=3.0,
                         gate_verify=lambda repo, e: 2)
            self.assertEqual(res.reason, runloop.BUDGET_EXHAUSTED)
            # rem 10 -> task 2; rem 8 -> 2; rem 6 -> 2; rem 4 -> spendable 1; rem 2 <= reserve 3 -> wrap-up 2
            self.assertEqual(engine.budgets, [2.0, 2.0, 2.0, 1.0, 2.0])
            self.assertIn("BUDGET WALL", engine.prompts[4])
            self.assertNotIn("BUDGET WALL", engine.prompts[0])   # first leg healthy -> unchanged prompt
            self.assertTrue(res.budget_policy["enforce_reserve"])
            self.assertEqual(res.budget_policy["task_budget_usd"], 2.0)
            self.assertEqual(res.budget_policy["reserve_usd"], 3.0)

    def test_cost_attribution_and_diagnostics_annotation(self):
        with _Eng() as eng:
            _write_ledger(eng, [{"id": "xss", "status": "pending", "findings_count": 0}])

            def done(e):
                _write_ledger(e, [{"id": "xss", "status": "attempted", "findings_count": 1}])

            engine = _Engine([{"cost": 0.5, "tool_calls": 5, "tokens_in": 100, "tokens_out": 20,
                               "side_effect": done}])
            res = _drive(engine, eng, max_budget_usd=20.0, gate_verify=lambda repo, e: 0)
            self.assertEqual(res.reason, runloop.DONE)
            self.assertEqual(res.cost_attribution["total_cost_usd"], 0.5)
            self.assertEqual(res.cost_attribution["tokens_in"], 100)
            self.assertEqual(res.cost_attribution["tokens_out"], 20)
            self.assertIn("opus", res.cost_attribution["by_model"])  # convention model recorded
            p = eng / "runtime" / "cost_attribution.json"
            self.assertTrue(p.is_file())
            doc = json.loads(p.read_text(encoding="utf-8"))
            self.assertEqual(doc["stop_reason"], "done")
            self.assertEqual(doc["attribution"]["tokens_in"], 100)
            rec = diagnostics.Diagnostics(outcome=diagnostics.PRODUCED).to_record()
            out = runloop.annotate_record(rec, res)
            self.assertEqual(out["cost_attribution"]["total_cost_usd"], 0.5)


class TestModelPoolFailoverInLoop(unittest.TestCase):
    POOL = [{"provider": "anthropic", "model": "A"}, {"provider": "anthropic", "model": "B"}]

    def test_crashed_leg_fails_over_to_next_healthy_entry(self):
        with _Eng() as eng:
            _write_ledger(eng, [{"id": "xss", "status": "pending", "findings_count": 0}])

            def done(e):
                _write_ledger(e, [{"id": "xss", "status": "attempted", "findings_count": 1}])

            engine = _Engine([
                {"rc": 1, "cost": 0.1, "tool_calls": 0, "subtype": "error_during_execution"},
                {"rc": 0, "cost": 0.2, "tool_calls": 5, "side_effect": done},
            ])
            with mock.patch.dict(os.environ, {"REDSTRIKE_CRASH_RETRIES": "0"}):
                res = _drive(engine, eng, max_budget_usd=100.0, model_pool=self.POOL,
                             gate_verify=lambda repo, e: 0)
            self.assertEqual(res.reason, runloop.DONE)
            self.assertEqual(engine.models[0], "A")
            self.assertEqual(engine.models[1], "B")
            state = json.loads((eng / "runtime" / "llm_pool_state.json").read_text(encoding="utf-8"))
            es = state["entries"]["anthropic=A"]
            self.assertEqual(es["failures"], 1)
            self.assertGreater(es["cooldown_until"], 0)
            self.assertEqual(state["entries"]["anthropic=B"]["failures"], 0)

    def test_all_pool_entries_failing_ends_as_engine_crash_pool_exhausted(self):
        with _Eng() as eng:
            _write_ledger(eng, [{"id": "xss", "status": "pending", "findings_count": 0}])
            engine = _Engine([{"rc": 1, "cost": 0.1, "tool_calls": 0,
                               "subtype": "error_during_execution"}])
            with mock.patch.dict(os.environ, {"REDSTRIKE_CRASH_RETRIES": "0"}):
                res = _drive(engine, eng, max_budget_usd=100.0, model_pool=self.POOL,
                             gate_verify=lambda repo, e: 2)
            self.assertEqual(res.reason, runloop.ENGINE_CRASH)
            self.assertEqual(engine.models[0], "A")
            self.assertTrue(engine.models[1] and set(engine.models[1:]) == {"B"})
            self.assertIn("model pool exhausted", (res.stop_detail or "").lower())

    def test_pool_skips_entry_already_in_cooldown_state(self):
        with _Eng() as eng:
            # pre-seed A as failed / long cooldown
            (eng / "runtime" / "llm_pool_state.json").write_text(json.dumps({
                "version": 1, "entries": {"anthropic=A": {"failures": 3, "cooldown_until": 9e12}}}),
                encoding="utf-8")
            _write_ledger(eng, [{"id": "xss", "status": "pending", "findings_count": 0}])

            def done(e):
                _write_ledger(e, [{"id": "xss", "status": "attempted", "findings_count": 1}])

            engine = _Engine([{"rc": 0, "cost": 0.1, "tool_calls": 5, "side_effect": done}])
            res = _drive(engine, eng, max_budget_usd=100.0, model_pool=self.POOL,
                         gate_verify=lambda repo, e: 0)
            self.assertEqual(res.reason, runloop.DONE)
            self.assertEqual(engine.models, ["B"])


class TestPoolBudgetPolicy(unittest.TestCase):
    def test_pool_shards_respect_task_cap_and_reserve(self):
        with _Eng() as eng:
            _write_ledger(eng, [{"id": "xss", "status": "pending", "findings_count": 0}])
            calls = []

            class _PoolFake(_Engine):
                def build_invocation(self, prep, repo, prompt, *, mode="autonomous", allow=None,
                                     max_turns=200, max_budget=20.0, resume=False, model=None):
                    calls.append((model, max_budget))
                    return super().build_invocation(prep, repo, prompt, mode=mode, allow=allow,
                                                    max_turns=max_turns, max_budget=max_budget,
                                                    resume=resume, model=model)

            import threading
            lock = threading.Lock()
            n = {"i": 0}

            def advance(e):
                with lock:
                    n["i"] += 1
                    _write_ledger(e, [{"id": "xss", "status": "pending", "findings_count": n["i"]}])

            engine = _PoolFake([{"cost": 1.0, "tool_calls": 5, "side_effect": advance}])
            import concurrent.futures

            res = runloop.drive_pool(
                engine, _prep(), pathlib.Path("/repo"), eng, first_prompt="GO", extra_allow=[],
                max_turns=50, max_budget_usd=10.0, first_resume=False,
                audit=eng / "runtime" / "autorun.jsonl", engagement_id="acme-eng",
                shard_models="A,B", gate_verify=lambda repo, e: 2, emit=lambda _l: None,
                sleep=lambda _s: None, executor_factory=concurrent.futures.ThreadPoolExecutor,
                task_budget_usd=2.0, reserve_usd=3.0)
            self.assertEqual(res.reason, runloop.BUDGET_EXHAUSTED)
            # first wave: remaining 10 - reserve 3 = 7 pool, even slice 3.5 per shard, task cap clamps
            # each shard's actual --max-budget to 2.0; later waves shrink as the reserve is protected.
            # The two shards run concurrently, so only the (model, cap) multiset is ordered.
            self.assertEqual(sorted(calls[:2]), [("A", 2.0), ("B", 2.0)])
            self.assertTrue(all(b <= 2.0 for _m, b in calls), calls)
            self.assertLess(min(b for _m, b in calls), 2.0)
            self.assertEqual(res.budget_policy["task_budget_usd"], 2.0)
            self.assertGreater(res.cost_attribution["total_cost_usd"], 0)


if __name__ == "__main__":
    unittest.main()
