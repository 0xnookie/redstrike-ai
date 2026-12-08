#!/usr/bin/env python3
"""
Unit tests for V5 — the per-element VALUE tag (asset_value) in scripts/surface.py.

Guarantee: when the engagement has a post-recon VALUE model (<eng>/target_model.json), surface.py --plan
stamps each surface element's OPTIONAL `asset_value` — matched from a crown-jewel / sensitive-flow
surface_ref, else derived from the element string's neutral lexicon via value_rank.score(). ADDITIVE and
ORDER + DEPTH-BUDGET ONLY: it never changes status/routed_to/consumed_by, never a skip, is idempotent, and
with NO target_model.json it writes NO asset_value (the ledger is byte-identical to the legacy value-less
one). Every emitted asset_value conforms to surface_ledger.schema.json $defs/value.

Stdlib only, runnable as `python test_surface_value.py` (the CI convention).
"""
import json
import pathlib
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
ROOT = SCRIPTS.parent
sys.path.insert(0, str(SCRIPTS))

import surface as sf  # noqa: E402

TM = {
    "engagement": "demo", "generated_at": "t",
    "crown_jewels": [
        {"id": "cj-001", "name": "API /api/payment/charge",
         "surface_refs": ["ae-001", "/api/payment/charge"],
         "value": {"tier": "crown-jewel", "score": 92, "confidence": "medium",
                   "rationale": "pci + payment boundary", "status": "NOT-A-VALUE-KEY"}},
        {"id": "cj-002", "name": "admin boundary", "surface_refs": ["/admin"],
         "value": {"tier": "sensitive", "score": 47}},
    ],
    "sensitive_flows": [
        {"id": "sf-001", "name": "Export customers", "kind": "data-export",
         "surface_refs": ["ac-001", "/export/customers"], "value_tier": "sensitive"},
    ],
}


class Index(unittest.TestCase):
    def test_build_index_shapes_and_keys(self):
        idx = sf.build_value_index(TM)
        # crown-jewel value is copied, shaped down to schema keys (junk key dropped).
        self.assertEqual(idx["/api/payment/charge"]["score"], 92)
        self.assertNotIn("status", idx["/api/payment/charge"])
        self.assertEqual(idx["ae-001"]["tier"], "crown-jewel")
        # a flow ref gets a synthesized value object (tier + banded score + flow signal).
        self.assertEqual(idx["/export/customers"]["tier"], "sensitive")
        self.assertEqual(idx["/export/customers"]["score"], sf._band_score("sensitive"))
        self.assertIn("flow:data-export", idx["/export/customers"]["signals"])

    def test_collision_keeps_higher_score(self):
        tm = {"crown_jewels": [
            {"id": "a", "name": "a", "surface_refs": ["/x"], "value": {"tier": "sensitive", "score": 50}},
            {"id": "b", "name": "b", "surface_refs": ["/x"], "value": {"tier": "crown-jewel", "score": 88}}]}
        self.assertEqual(sf.build_value_index(tm)["/x"]["score"], 88)


class Stamp(unittest.TestCase):
    def _led(self):
        return sf.plan_from_items("demo", [
            {"kind": "endpoint", "value": "https://h/api/payment/charge"},   # matches crown-jewel (path)
            {"kind": "param", "value": "id@/export/customers"},              # matches a flow (path-after-@)
            {"kind": "endpoint", "value": "/admin"},                         # matches crown-jewel /admin
            {"kind": "param", "value": "ssn@/api/profile"},                  # derives (lexicon: gov-id)
            {"kind": "endpoint", "value": "/about"},                         # derives neutral (standard)
        ])

    def test_match_and_derive(self):
        led = self._led()
        n = sf.stamp_asset_values(led, TM)
        by = {s["value"]: s for s in led["surfaces"]}
        self.assertEqual(n, len(led["surfaces"]))                            # all elements tagged
        self.assertEqual(by["https://h/api/payment/charge"]["asset_value"]["score"], 92)  # copied crown jewel
        self.assertEqual(by["id@/export/customers"]["asset_value"]["tier"], "sensitive")  # copied flow
        self.assertEqual(by["/admin"]["asset_value"]["score"], 47)
        av_ssn = by["ssn@/api/profile"]["asset_value"]
        self.assertEqual(av_ssn["confidence"], "low")                        # derived -> low confidence
        self.assertIn("gov-id", av_ssn.get("data_classes", []))
        self.assertEqual(by["/about"]["asset_value"]["tier"], "standard")    # neutral derive

    def test_additive_never_touches_status_or_routing(self):
        led = self._led()
        before = {s["value"]: (s["status"], tuple(s.get("routed_to") or []), tuple(s.get("consumed_by") or []))
                  for s in led["surfaces"]}
        sf.stamp_asset_values(led, TM)
        after = {s["value"]: (s["status"], tuple(s.get("routed_to") or []), tuple(s.get("consumed_by") or []))
                 for s in led["surfaces"]}
        self.assertEqual(before, after)                                      # status/routed_to/consumed_by intact
        # the surface validate result is unchanged by the value tag (asset_value is not a gap axis).
        ok_plain, _l, _m = sf.validate(sf.plan_from_items("demo", [{"kind": "endpoint", "value": "/about"}]))
        led2 = sf.plan_from_items("demo", [{"kind": "endpoint", "value": "/about"}])
        sf.stamp_asset_values(led2, TM)
        self.assertEqual(sf.validate(led2)[0], ok_plain)

    def test_idempotent(self):
        led = self._led()
        sf.stamp_asset_values(led, TM)
        snap = {s["value"]: dict(s["asset_value"]) for s in led["surfaces"]}
        sf.stamp_asset_values(led, TM)                                       # re-stamp
        self.assertEqual({s["value"]: s["asset_value"] for s in led["surfaces"]}, snap)


class AbsentTargetModelByteIdentical(unittest.TestCase):
    """The backward-compat invariant: with no target_model.json the ledger is byte-identical (no asset_value)."""

    def test_stamp_from_engagement_absent_is_noop(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            led = sf.plan_from_items("demo", [{"kind": "endpoint", "value": "https://h/api/payment/charge"}])
            snap = json.dumps(led, sort_keys=True)
            self.assertEqual(sf.stamp_from_engagement(eng, led), 0)          # no target_model.json present
            self.assertNotIn("asset_value", led["surfaces"][0])
            self.assertEqual(json.dumps(led, sort_keys=True), snap)          # byte-identical
            # drop the model in: the SAME element now gets a tag.
            (eng / sf.TARGET_MODEL_NAME).write_text(json.dumps(TM), encoding="utf-8")
            self.assertEqual(sf.stamp_from_engagement(eng, led), 1)
            self.assertIn("asset_value", led["surfaces"][0])

    def test_full_plan_absent_vs_present(self):
        # run the REAL --plan path through main() twice: once without a target_model (no asset_value), once
        # with one (asset_value present), proving the gate is the file's existence.
        import io
        from contextlib import redirect_stdout
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            (eng / "content-discovery").mkdir()
            (eng / "content-discovery" / "endpoints.txt").write_text(
                "/api/payment/charge\n/about\n", encoding="utf-8")
            argv = sys.argv
            try:
                sys.argv = ["surface.py", "--plan", "--engagement", str(eng)]
                with redirect_stdout(io.StringIO()):
                    sf.main()
                led1 = json.loads((eng / "surface_ledger.json").read_text(encoding="utf-8"))
                self.assertTrue(all("asset_value" not in s for s in led1["surfaces"]))  # no model -> none
                # now add the model and re-plan (merge preserves progress, stamping lights up).
                (eng / sf.TARGET_MODEL_NAME).write_text(json.dumps(TM), encoding="utf-8")
                sys.argv = ["surface.py", "--plan", "--engagement", str(eng)]
                with redirect_stdout(io.StringIO()):
                    sf.main()
                led2 = json.loads((eng / "surface_ledger.json").read_text(encoding="utf-8"))
                by = {s["value"]: s for s in led2["surfaces"]}
                self.assertEqual(by["/api/payment/charge"]["asset_value"]["score"], 92)  # matched crown jewel
                self.assertTrue(all("asset_value" in s for s in led2["surfaces"]))       # every element tagged
            finally:
                sys.argv = argv


class SchemaConformance(unittest.TestCase):
    """Every emitted asset_value validates against surface_ledger.schema.json $defs/value."""

    def test_stamped_ledger_validates(self):
        try:
            import structvalidate  # noqa: E402
        except Exception:  # pragma: no cover
            self.skipTest("structvalidate unavailable")
        schema = json.loads((ROOT / "skills" / "_contract" / "surface_ledger.schema.json")
                            .read_text(encoding="utf-8"))
        led = sf.plan_from_items("demo", [
            {"kind": "endpoint", "value": "https://h/api/payment/charge"},
            {"kind": "param", "value": "ssn@/api/profile"},
            {"kind": "endpoint", "value": "/about"}])
        led["generated_at"] = "2026-12-08T00:00:00+00:00"
        sf.stamp_asset_values(led, TM)
        violations = structvalidate.validate(led, schema)
        self.assertEqual(violations, [], violations)
        # and each element really did get a schema-shaped asset_value.
        for s in led["surfaces"]:
            av = s["asset_value"]
            self.assertTrue(set(av).issubset(set(sf._ASSET_VALUE_KEYS)), av)
            self.assertIsInstance(av["score"], int)
            self.assertIn(av["tier"], ("crown-jewel", "sensitive", "standard", "low"))


if __name__ == "__main__":
    unittest.main()
