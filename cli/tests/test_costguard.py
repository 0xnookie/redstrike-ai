import json
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))  # cli/

from redstrike_cli import costguard  # noqa: E402


class TestBudgetPolicy(unittest.TestCase):
    def test_legacy_default_is_unchanged(self):
        pol = costguard.build_policy(20.0)
        self.assertFalse(pol.enforce_reserve)
        self.assertEqual(pol.leg_budget(20.0), 20.0)
        self.assertEqual(pol.leg_budget(13.0), 13.0)
        self.assertEqual(pol.leg_budget(6.0), 6.0)
        self.assertEqual(pol.leg_budget(0.1), 0.25)       # floor
        self.assertAlmostEqual(pol.reserve_usd, max(0.5, 0.12 * 20.0))

    def test_task_budget_enforces_default_reserve_and_caps_leg(self):
        pol = costguard.build_policy(10.0, task_budget_usd=2.0)
        self.assertTrue(pol.enforce_reserve)
        self.assertAlmostEqual(pol.reserve_usd, 1.2)       # 0.12*10
        self.assertEqual(pol.leg_budget(10.0), 2.0)        # capped by task
        self.assertEqual(pol.leg_budget(5.0), 2.0)
        self.assertEqual(pol.leg_budget(2.0), 0.8)         # spendable 2.0-1.2=0.8 (< task 2)
        # when remaining is in the reserve band, wrap_up grants the remainder for the landing leg
        self.assertTrue(pol.wrap_up(1.2))
        self.assertEqual(pol.leg_budget(1.2), 1.2)
        self.assertFalse(pol.wrap_up(1.3))

    def test_explicit_reserve_and_task_budget(self):
        pol = costguard.build_policy(10.0, task_budget_usd=2.0, reserve_usd=3.0)
        self.assertEqual(pol.reserve_usd, 3.0)
        self.assertEqual(pol.leg_budget(10.0), 2.0)        # min(2, 7)
        self.assertEqual(pol.leg_budget(4.0), 1.0)        # spendable 1 -> min(1,2)
        self.assertEqual(pol.leg_budget(3.0), 3.0)        # in reserve -> wrap-up grants all
        self.assertTrue(pol.wrap_up(3.0))
        self.assertFalse(pol.wrap_up(3.01))
        self.assertEqual(pol.wave_budget(10.0, 2), 7.0)
        self.assertEqual(pol.wave_budget(2.0, 2), 2.0)    # wrap-up -> full remaining
        self.assertEqual(pol.clamp_shard(5.0), 2.0)       # task cap
        self.assertEqual(pol.clamp_shard(0.01), 0.25)     # floor

    def test_explicit_reserve_only(self):
        pol = costguard.build_policy(10.0, reserve_usd=4.0)
        self.assertTrue(pol.enforce_reserve)
        self.assertIsNone(pol.task_budget_usd)
        self.assertEqual(pol.leg_budget(10.0), 6.0)
        self.assertEqual(pol.leg_budget(4.0), 4.0)
        self.assertEqual(pol.wave_budget(10.0), 6.0)

    def test_invalid_or_nonpositive_inputs_are_safe(self):
        pol = costguard.build_policy(None, task_budget_usd=-1, reserve_usd=None)
        self.assertEqual(pol.leg_budget(5.0), 5.0)
        self.assertFalse(pol.wrap_up(0))
        pol2 = costguard.build_policy(10.0, reserve_usd=99.0)
        self.assertEqual(pol2.reserve_usd, 10.0)           # clamped to total

    def test_to_dict(self):
        d = costguard.build_policy(10.0, task_budget_usd=2.0, reserve_usd=3.0).to_dict()
        self.assertEqual(d["max_budget_usd"], 10.0)
        self.assertEqual(d["task_budget_usd"], 2.0)
        self.assertEqual(d["reserve_usd"], 3.0)
        self.assertTrue(d["enforce_reserve"])


class TestCostAttribution(unittest.TestCase):
    def test_breakdown_by_model_shard_role_kind(self):
        legs = [
            {"kind": "initial", "role": "executor", "model": "A", "cost": 1.0, "tokens_in": 100, "tokens_out": 10},
            {"kind": "resume", "role": "executor", "model": "A", "cost": 0.5, "tokens_in": 50, "tokens_out": 5},
            {"kind": "resume", "role": "reviewer", "model": "B", "shard": 2, "cost": 0.25, "tokens_in": 20},
        ]
        out = costguard.attribute_costs(legs, findings=2)
        self.assertEqual(out["legs"], 3)
        self.assertAlmostEqual(out["total_cost_usd"], 1.75)
        self.assertEqual(out["tokens_in"], 170)
        self.assertEqual(out["tokens_out"], 15)
        self.assertAlmostEqual(out["cost_per_finding_usd"], 0.875)
        self.assertEqual(out["by_model"]["A"]["legs"], 2)
        self.assertAlmostEqual(out["by_model"]["A"]["cost_usd"], 1.5)
        self.assertAlmostEqual(out["by_model"]["B"]["cost_usd"], 0.25)
        self.assertIn("shard-2", out["by_shard"])
        self.assertEqual(out["by_role"]["executor"]["legs"], 2)
        self.assertEqual(out["by_role"]["reviewer"]["legs"], 1)
        self.assertEqual(out["by_kind"]["resume"]["legs"], 2)

    def test_empty_and_no_finding(self):
        out = costguard.attribute_costs([], findings=0)
        self.assertEqual(out["total_cost_usd"], 0.0)
        self.assertIsNone(out["cost_per_finding_usd"])
        self.assertIsNone(costguard.attribute_costs([], findings=3)["cost_per_finding_usd"])

    def test_write_cost_attribution(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            pol = costguard.build_policy(10.0, task_budget_usd=2.0)
            attr = costguard.attribute_costs([{"kind": "initial", "model": "A", "cost": 1.0}], findings=1)
            p = costguard.write_cost_attribution(eng, attr, policy=pol, reason="done", spent=1.0)
            self.assertTrue(p.is_file())
            doc = json.loads(p.read_text(encoding="utf-8"))
            self.assertEqual(doc["stop_reason"], "done")
            self.assertEqual(doc["spent_usd"], 1.0)
            self.assertEqual(doc["remaining_usd"], 9.0)
            self.assertEqual(doc["policy"]["task_budget_usd"], 2.0)
            self.assertEqual(doc["attribution"]["by_model"]["A"]["legs"], 1)


if __name__ == "__main__":
    unittest.main()
