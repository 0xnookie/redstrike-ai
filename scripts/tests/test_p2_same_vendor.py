#!/usr/bin/env python3
"""P2 same-vendor reviewer detection for High/Critical findings: per-finding vendor audit in
model_ledger + the strengthened verify_completion._vendor_cross_check path (an unrelated anchor
reviewer must not launder a High/Critical finding whose own reviewer is same-vendor as its executor)."""
import importlib.util
import json
import pathlib
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve()
REPO = HERE.parents[2]
sys.path.insert(0, str(REPO / "scripts"))

import model_ledger as ml  # noqa: E402


def _load_vc():
    p = REPO / "skills" / "_contract" / "verify_completion.py"
    spec = importlib.util.spec_from_file_location("rs_test_vc_p2vendor", str(p))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


vc = _load_vc()


class TestFindingVendorAudit(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.eng = pathlib.Path(self._tmp.name)

    def test_anchor_only_is_noop(self):
        ml.record(self.eng, "executor", "xss", "opus", agent_id="exec")
        ml.record(self.eng, "reviewer", "xss", "sonnet", agent_id="xss-reflected-verify")
        res = ml.finding_reviewer_vendor_audit(self.eng, reviewer="xss-reflected-verify", category="xss")
        self.assertFalse(res["applicable"])
        self.assertFalse(res["same_vendor"])

    def test_nonanchor_same_vendor_flagged(self):
        ml.record(self.eng, "executor", "bola-bfla", "deepseek-v4-pro", agent_id="exec")
        ml.record(self.eng, "reviewer", "bola-bfla", "deepseek-v4-flash", agent_id="bola-bfla-verify")
        res = ml.finding_reviewer_vendor_audit(self.eng, reviewer="bola-bfla-verify", category="bola-bfla")
        self.assertTrue(res["applicable"])
        self.assertTrue(res["same_vendor"], res)
        self.assertEqual(res["executor_vendors"], ["deepseek"])

    def test_nonanchor_anchor_reviewer_is_green(self):
        ml.record(self.eng, "executor", "bola-bfla", "deepseek-v4-pro", agent_id="exec")
        ml.record(self.eng, "reviewer", "bola-bfla", "sonnet", agent_id="bola-bfla-verify")
        res = ml.finding_reviewer_vendor_audit(self.eng, reviewer="bola-bfla-verify", category="bola-bfla")
        self.assertTrue(res["applicable"])
        self.assertFalse(res["same_vendor"], res)
        self.assertFalse(res["unmeasured"])

    def test_unmeasured_specific_reviewer(self):
        ml.record(self.eng, "executor", "bola-bfla", "deepseek-v4-pro", agent_id="exec")
        ml.record(self.eng, "reviewer", "other", "sonnet", agent_id="other-verify")
        res = ml.finding_reviewer_vendor_audit(self.eng, reviewer="bola-bfla-verify", category="bola-bfla")
        self.assertTrue(res["applicable"])
        self.assertTrue(res["unmeasured"], res)
        self.assertFalse(res["same_vendor"])

    def test_secondary_anchor_reviewer_satisfies_cross_vendor(self):
        ml.record(self.eng, "executor", "c", "deepseek-v4-pro", agent_id="exec")
        ml.record(self.eng, "reviewer", "c", "deepseek-v4-flash", agent_id="c-verify")
        ml.record(self.eng, "secondary-review", "c", "anthropic/claude-sonnet", agent_id="adversarial-verify")
        res = ml.finding_reviewer_vendor_audit(self.eng, reviewer="c-verify",
                                               secondary_reviewer="adversarial-verify", category="c")
        self.assertTrue(res["applicable"])
        self.assertFalse(res["same_vendor"], res)

    def test_category_narrowing(self):
        ml.record(self.eng, "executor", "xss", "anthropic/claude-opus", agent_id="exec-xss")
        ml.record(self.eng, "executor", "bola-bfla", "deepseek-v4-pro", agent_id="exec-bola")
        ml.record(self.eng, "reviewer", "bola-bfla", "deepseek-v4-flash", agent_id="bola-bfla-verify")
        res = ml.finding_reviewer_vendor_audit(self.eng, reviewer="bola-bfla-verify", category="bola-bfla")
        self.assertEqual(res["executor_vendors"], ["deepseek"])
        self.assertTrue(res["same_vendor"], res)


class TestPerFindingVendorGate(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.eng = pathlib.Path(self._tmp.name)

    def _high(self, reviewer="bola-bfla-verify"):
        return {"id": "RS-2026-090", "severity": "high",
                "review": {"verdict": "accepted", "reviewer": reviewer}}

    def _arm(self):
        (self.eng / "report").mkdir(exist_ok=True)
        (self.eng / "report" / "findings_consolidated.json").write_text(
            json.dumps({"findings": [], "attack_chains": []}), encoding="utf-8")

    def _mixed_ledger(self):
        ml.record(self.eng, "executor", "xss", "deepseek-v4-pro", agent_id="exec-xss")
        ml.record(self.eng, "executor", "bola-bfla", "deepseek-v4-pro", agent_id="exec-bola")
        ml.record(self.eng, "reviewer", "xss", "sonnet", agent_id="xss-reflected-verify")
        ml.record(self.eng, "reviewer", "bola-bfla", "deepseek-v4-flash", agent_id="bola-bfla-verify")

    def test_per_finding_same_vendor_hard_at_close_even_when_another_reviewer_is_anchor(self):
        self._arm()
        self._mixed_ledger()
        # engagement-level assessment has an anchor reviewer (xss) -> legacy block is green
        va = ml.vendor_diversity_assessment(self.eng)
        self.assertTrue(va["cross_vendor_available"])
        hard, warns = vc._vendor_cross_check(self.eng, [self._high("bola-bfla-verify")])
        self.assertTrue(hard, "specific finding's same-vendor reviewer must HARD-fail at close")
        joined = " ".join(hard)
        self.assertIn("RS-2026-090", joined)
        self.assertIn("per-finding", joined.lower())
        self.assertIn("same-vendor", joined.lower())
        self.assertIn("needs-evidence", joined.lower())

    def test_per_finding_same_vendor_warns_before_close(self):
        self._mixed_ledger()
        hard, warns = vc._vendor_cross_check(self.eng, [self._high("bola-bfla-verify")])
        self.assertEqual(hard, [])
        self.assertTrue(any("per-finding" in w.lower() and "same-vendor" in w.lower() for w in warns), warns)

    def test_finding_with_anchor_reviewer_is_green(self):
        self._arm()
        self._mixed_ledger()
        hard, warns = vc._vendor_cross_check(self.eng, [self._high("xss-reflected-verify")])
        self.assertEqual(hard, [])
        self.assertEqual(warns, [])

    def test_default_all_anchor_stays_noop(self):
        self._arm()
        ml.record(self.eng, "executor", "xss", "opus", agent_id="exec")
        ml.record(self.eng, "reviewer", "xss", "sonnet", agent_id="xss-reflected-verify")
        hard, warns = vc._vendor_cross_check(self.eng, [self._high("xss-reflected-verify")])
        self.assertEqual((hard, warns), ([], []))


if __name__ == "__main__":
    unittest.main()
