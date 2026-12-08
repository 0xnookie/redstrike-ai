#!/usr/bin/env python3
"""
Unit tests for the CROWN-JEWEL depth lens in scripts/recall_audit.py (V9a) -- the recall altitude's
"were the crown jewels hunted the DEEPEST?" question.

Guarantee: a class whose routed surface TOUCHES a crown-jewel / sensitive asset but which cleared without
full-depth hunting surfaces a `crown-jewel-shallow` HIGH recall gap -- and this lens is PURELY ADDITIVE
(value is a TAG, never a routing signal): it only ADDS a gap, never removes an existing gap, lowers the
recall floor, or changes a verdict. Absent target_model / surface asset_value ⇒ a byte-identical recall
report. Reuses escalation.assess for the "ladder unexhausted" test exactly as the shallow-clear branch does.

Stdlib only, runnable as `python test_recall_audit_crownjewel.py` (the CI convention).
"""
import json
import pathlib
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
sys.path.insert(0, str(SCRIPTS))

import escalation as esc  # noqa: E402
import recall_audit as ra  # noqa: E402
import value_rank as vr  # noqa: E402

MAPC = [
    {"id": "xss", "triggers": ["sink:html-reflect", "sink:dom", "param:any"]},
    {"id": "sqli", "triggers": ["param:injectable"]},
    {"id": "idor", "triggers": ["flow:auth", "param:id"]},
    {"id": "auth", "triggers": ["flow:auth"], "pattern": "family",
     "agents": ["auth-bypass", "jwt", "oauth"]},
]


class CrownJewelPure(unittest.TestCase):
    """The pure emitter crown_jewel_gaps(): inputs injected, no I/O."""

    CJ = [{"id": "sqli", "status": "attempted", "findings_count": 0,
           "triggers_matched": ["param:injectable"]}]

    def test_empty_unexhausted_crown_jewel_class_is_one_gap(self):
        g = ra.crown_jewel_gaps(self.CJ, {"sqli": vr.CROWN_JEWEL}, {"param:injectable"}, MAPC)
        self.assertEqual(len(g), 1)
        self.assertEqual(g[0]["type"], "crown-jewel-shallow")
        self.assertEqual(g[0]["severity"], "high")
        self.assertEqual(g[0]["category"], "sqli")
        self.assertIn("crown-jewel", g[0]["detail"])

    def test_sensitive_tier_also_fires_empty_branch(self):
        g = ra.crown_jewel_gaps(self.CJ, {"sqli": vr.SENSITIVE}, {"param:injectable"}, MAPC)
        self.assertEqual(len(g), 1)
        self.assertEqual(g[0]["type"], "crown-jewel-shallow")
        self.assertIn("sensitive", g[0]["detail"])

    def test_exhausted_ladder_is_not_a_gap(self):
        g = ra.crown_jewel_gaps(self.CJ, {"sqli": vr.CROWN_JEWEL}, {"param:injectable"}, MAPC,
                                escalations={"sqli": esc.ladder_for("sqli")})
        self.assertEqual(g, [])

    def test_no_crown_jewel_classes_is_none(self):
        self.assertEqual(ra.crown_jewel_gaps(self.CJ, {}, {"param:injectable"}, MAPC), [])
        self.assertEqual(ra.crown_jewel_gaps(self.CJ, None, {"param:injectable"}, MAPC), [])

    def test_class_not_reaching_crown_jewel_is_no_gap_but_shallow_clear_unchanged(self):
        # a low-value shallow class raises the ORDINARY shallow-clear gap (audit), but NO crown-jewel gap.
        self.assertEqual(ra.crown_jewel_gaps(self.CJ, {"xss": vr.CROWN_JEWEL}, {"param:injectable"}, MAPC), [])
        self.assertEqual(ra.audit(self.CJ, {"param:injectable"}, MAPC)["gaps"][0]["type"], "shallow-clear")

    def test_lower_tier_value_is_ignored(self):
        # standard/low tiers are not crown-jewel/sensitive -> the lens ignores them (UNKNOWN=NEUTRAL spirit).
        self.assertEqual(ra.crown_jewel_gaps(self.CJ, {"sqli": "standard"}, {"param:injectable"}, MAPC), [])
        self.assertEqual(ra.crown_jewel_gaps(self.CJ, {"sqli": "low"}, {"param:injectable"}, MAPC), [])

    def test_depth_below_deep_on_crown_jewel_is_a_gap_even_with_findings(self):
        led = [{"id": "idor", "status": "attempted", "findings_count": 2,
                "triggers_matched": ["flow:auth"], "depth_budget": "standard"}]
        g = ra.crown_jewel_gaps(led, {"idor": vr.CROWN_JEWEL}, {"flow:auth"}, MAPC)
        self.assertEqual(len(g), 1)
        self.assertEqual(g[0]["type"], "crown-jewel-shallow")
        self.assertIn("below 'deep'", g[0]["detail"])

    def test_deep_budget_and_absent_budget_fire_nothing_on_depth_branch(self):
        deep = [{"id": "idor", "status": "attempted", "findings_count": 2, "depth_budget": "deep"}]
        absent = [{"id": "idor", "status": "attempted", "findings_count": 2}]  # UNKNOWN = NEUTRAL
        self.assertEqual(ra.crown_jewel_gaps(deep, {"idor": vr.CROWN_JEWEL}, set(), MAPC), [])
        self.assertEqual(ra.crown_jewel_gaps(absent, {"idor": vr.CROWN_JEWEL}, set(), MAPC), [])

    def test_depth_branch_is_crown_jewel_only(self):
        # a SENSITIVE class at a shallow budget WITH findings is not flagged (depth branch = crown-jewel only).
        led = [{"id": "idor", "status": "attempted", "findings_count": 2, "depth_budget": "standard"}]
        self.assertEqual(ra.crown_jewel_gaps(led, {"idor": vr.SENSITIVE}, set(), MAPC), [])

    def test_low_prior_empty_crown_jewel_class_is_not_a_gap(self):
        # no recon signal matches -> prior is low -> assess clears it (not every crown-jewel empty is a gap).
        led = [{"id": "sqli", "status": "attempted", "findings_count": 0, "triggers_matched": []}]
        self.assertEqual(ra.crown_jewel_gaps(led, {"sqli": vr.CROWN_JEWEL}, set(), MAPC), [])


class CrownJewelFold(unittest.TestCase):
    """The fold into load_and_audit: crown-jewel-touching classes are discovered from target_model.json
    crown_jewels (surface_refs/asset_ref) + surface_ledger asset_value tags. ADDITIVE + best-effort."""

    def _eng(self, ledger_cat):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        eng = pathlib.Path(self._tmp.name)
        (eng / "coverage_ledger.json").write_text(json.dumps({"categories": [ledger_cat]}), encoding="utf-8")
        return eng

    _SHALLOW_SQLI = {"id": "sqli", "status": "attempted", "findings_count": 0,
                     "triggers_matched": ["param:injectable"]}

    def test_surface_asset_value_tag_folds_a_crown_jewel_gap(self):
        eng = self._eng(self._SHALLOW_SQLI)
        base = ra.load_and_audit(eng)
        self.assertFalse(any(g["type"] == "crown-jewel-shallow" for g in base["gaps"]))  # no value model yet
        (eng / "surface_ledger.json").write_text(json.dumps({"surfaces": [
            {"id": "param:q", "kind": "param", "value": "id@/account", "status": "tested",
             "consumed_by": ["sqli"], "asset_value": {"tier": "crown-jewel", "score": 90}}]}), encoding="utf-8")
        folded = ra.load_and_audit(eng)
        self.assertTrue(any(g["type"] == "crown-jewel-shallow" and g["category"] == "sqli"
                            for g in folded["gaps"]), folded["gaps"])
        self.assertEqual(folded["summary"]["by_type"].get("crown-jewel-shallow"), 1)

    def test_target_model_surface_ref_folds_a_crown_jewel_gap(self):
        eng = self._eng(self._SHALLOW_SQLI)
        (eng / "surface_ledger.json").write_text(json.dumps({"surfaces": [
            {"id": "ep:accounts", "kind": "endpoint", "value": "/account", "status": "tested",
             "consumed_by": ["sqli"]}]}), encoding="utf-8")
        (eng / "target_model.json").write_text(json.dumps({
            "engagement": "x", "generated_at": "2026-12-08T00:00:00Z", "crown_jewels": [
                {"id": "cj1", "name": "accounts", "surface_refs": ["ep:accounts"],
                 "value": {"tier": "crown-jewel", "score": 92}}]}), encoding="utf-8")
        res = ra.load_and_audit(eng)
        self.assertTrue(any(g["type"] == "crown-jewel-shallow" and g["category"] == "sqli"
                            for g in res["gaps"]), res["gaps"])

    def test_sensitive_surface_element_folds_a_gap(self):
        eng = self._eng(self._SHALLOW_SQLI)
        (eng / "surface_ledger.json").write_text(json.dumps({"surfaces": [
            {"id": "param:q", "kind": "param", "value": "id@/orders", "status": "tested",
             "consumed_by": ["sqli"], "asset_value": {"tier": "sensitive", "score": 55}}]}), encoding="utf-8")
        res = ra.load_and_audit(eng)
        g = next(x for x in res["gaps"] if x["type"] == "crown-jewel-shallow")
        self.assertIn("sensitive", g["detail"])

    def test_absent_value_model_is_additive_byte_identical(self):
        # Without a value model the recall report carries NO crown-jewel gap; adding one ONLY adds gaps --
        # every pre-existing (type,category) gap is unchanged (additive / never removes a gap).
        eng = self._eng(self._SHALLOW_SQLI)
        base = ra.load_and_audit(eng)
        base_keys = sorted((g["type"], g["category"]) for g in base["gaps"])
        self.assertNotIn(("crown-jewel-shallow", "sqli"), base_keys)
        (eng / "surface_ledger.json").write_text(json.dumps({"surfaces": [
            {"id": "param:q", "kind": "param", "value": "id@/account", "status": "tested",
             "consumed_by": ["sqli"], "asset_value": {"tier": "crown-jewel", "score": 90}}]}), encoding="utf-8")
        folded = ra.load_and_audit(eng)
        folded_keys = sorted((g["type"], g["category"]) for g in folded["gaps"]
                             if g["type"] != "crown-jewel-shallow")
        # NOTE: the surface_ledger also now exists, so a `tested` element adds no untested-surface gap; the
        # pre-existing gaps (the ordinary shallow-clear) are preserved verbatim -- the lens only ADDED.
        self.assertEqual(folded_keys, base_keys)

    def test_honest_accept_routes_through_the_same_writer(self):
        eng = self._eng(self._SHALLOW_SQLI)
        (eng / "surface_ledger.json").write_text(json.dumps({"surfaces": [
            {"id": "param:q", "kind": "param", "value": "id@/account", "status": "tested",
             "consumed_by": ["sqli"], "asset_value": {"tier": "crown-jewel", "score": 90}}]}), encoding="utf-8")
        ok, msg = ra.write_accept(eng, "crown-jewel-shallow:sqli", blockers=["opaque-session"],
                                  ladder_run=[], reason="unseeded crown-jewel store; nothing to extract")
        self.assertTrue(ok, msg)
        data = json.loads((eng / "reviews" / "recall_audit_accepts.json").read_text(encoding="utf-8"))
        self.assertEqual(data[0]["id"], "crown-jewel-shallow:sqli")
        self.assertEqual(data[0]["blocker"], ["opaque-session"])
        self.assertNotIn("ladder_run", data[0])  # not a shallow-clear -> no ladder-run requirement


class SelfTest(unittest.TestCase):
    def test_module_selftest_includes_crown_jewel(self):
        ra.selftest()


if __name__ == "__main__":
    unittest.main()
