#!/usr/bin/env python3
"""
Unit tests for scripts/value_rank.py -- the deterministic per-asset VALUE scorer (the target-value / HVT
ordering axis for the strategist).

Guarantees under test:
  * the NAMED weights sum to 100 and match the spec exactly
    (data_sensitivity 40 / trust_boundary 25 / reachability 20 / exploitability_prior 15);
  * the tier bands are exactly crown-jewel >=70 / sensitive 45-69 / standard 20-44 / low <20;
  * scoring is PURE + DETERMINISTIC (same record -> same score);
  * rank() ORDERS but NEVER DROPS a record (an order-only signal can never cause a silent miss);
  * UNKNOWN data-sensitivity is NEUTRAL, never auto-high (an empty record lands in `standard`);
  * --aggregate emits measured value numbers (by_tier + provenance).

Stdlib only, runnable as `python test_value_rank.py` (the CI convention).
"""
import io
import json
import pathlib
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
sys.path.insert(0, str(SCRIPTS))

import value_rank as vr  # noqa: E402


class Weights(unittest.TestCase):
    def test_weights_sum_to_100_and_match_spec(self):
        self.assertEqual(vr.W_DATA_SENSITIVITY, 40)
        self.assertEqual(vr.W_TRUST_BOUNDARY, 25)
        self.assertEqual(vr.W_REACHABILITY, 20)
        self.assertEqual(vr.W_EXPLOITABILITY_PRIOR, 15)
        self.assertEqual(vr.W_DATA_SENSITIVITY + vr.W_TRUST_BOUNDARY
                         + vr.W_REACHABILITY + vr.W_EXPLOITABILITY_PRIOR, 100)

    def test_data_sensitivity_mapping(self):
        f = lambda v: vr._sensitivity(v)[0]
        self.assertEqual(f("none"), 0)
        self.assertEqual(f("low"), 10)
        for t in ("pii", "financial", "health"):
            self.assertEqual(f(t), 30, t)
        for t in ("pci", "phi", "credential", "secret"):
            self.assertEqual(f(t), 40, t)

    def test_trust_boundary_mapping(self):
        f = lambda v: vr._trust_boundary(v)[0]
        for t in ("payment", "privilege", "tenant", "auth"):
            self.assertEqual(f(t), 25, t)
        self.assertEqual(f("network"), 15)
        self.assertEqual(f("none"), 0)
        self.assertEqual(f("unknown"), 0)
        self.assertEqual(f(None), 0)

    def test_reachability_mapping(self):
        f = lambda v: vr._reachability(v)[0]
        self.assertEqual(f("internet-unauth"), 20)
        self.assertEqual(f("authed"), 12)
        self.assertEqual(f("unknown"), 10)
        self.assertEqual(f("internal-only"), 5)
        self.assertEqual(f(None), 10)  # absent => unknown (recall-safe mid)

    def test_exploitability_mapping(self):
        f = lambda v: vr._exploitability(v)[0]
        self.assertEqual(f("high"), 15)
        self.assertEqual(f("unknown"), 12)
        self.assertEqual(f("low"), 5)
        self.assertEqual(f(None), 12)  # absent => unknown (recall-safe mid-high)

    def test_components_never_exceed_caps(self):
        for rec in ({"data_sensitivity": "credential"}, {"trust_boundary": "payment"},
                    {"reachability": "internet-unauth"}, {"exploitability_prior": "high"}):
            c = vr.score(rec)["components"]
            self.assertLessEqual(c["data_sensitivity"], vr.W_DATA_SENSITIVITY)
            self.assertLessEqual(c["trust_boundary"], vr.W_TRUST_BOUNDARY)
            self.assertLessEqual(c["reachability"], vr.W_REACHABILITY)
            self.assertLessEqual(c["exploitability_prior"], vr.W_EXPLOITABILITY_PRIOR)


class Bands(unittest.TestCase):
    def test_tier_bands_at_boundaries(self):
        self.assertEqual(vr.tier_for(100), "crown-jewel")
        self.assertEqual(vr.tier_for(70), "crown-jewel")
        self.assertEqual(vr.tier_for(69), "sensitive")
        self.assertEqual(vr.tier_for(45), "sensitive")
        self.assertEqual(vr.tier_for(44), "standard")
        self.assertEqual(vr.tier_for(20), "standard")
        self.assertEqual(vr.tier_for(19), "low")
        self.assertEqual(vr.tier_for(0), "low")

    def test_max_record_is_crown_jewel_100(self):
        r = vr.score({"id": "x", "data_sensitivity": "credential", "trust_boundary": "auth",
                      "reachability": "internet-unauth", "exploitability_prior": "high"})
        self.assertEqual(r["score"], 100)
        self.assertEqual(r["tier"], "crown-jewel")


class UnknownIsNeutral(unittest.TestCase):
    def test_empty_record_lands_in_standard_not_crown(self):
        r = vr.score({"id": "empty"})
        # unknown sensitivity contributes NEUTRAL 0; unknown reach=10 + unknown prior=12 => 22 (standard)
        self.assertEqual(r["components"]["data_sensitivity"], 0)
        self.assertEqual(r["score"], 22)
        self.assertEqual(r["tier"], "standard")

    def test_unknown_and_garbage_sensitivity_are_neutral(self):
        self.assertEqual(vr.score({"data_sensitivity": "unknown"})["components"]["data_sensitivity"], 0)
        self.assertEqual(vr.score({"data_sensitivity": "mystery"})["components"]["data_sensitivity"], 0)

    def test_extra_tokens_gov_id_and_proprietary(self):
        # the 2 data-class tokens not spelled in the weights table: gov-id top band, proprietary mid band
        self.assertEqual(vr._sensitivity("gov-id")[0], 40)
        self.assertEqual(vr._sensitivity("proprietary")[0], 30)

    def test_data_classes_list_scores_as_max(self):
        self.assertEqual(vr._sensitivity(["pii", "pci"])[0], 40)
        self.assertEqual(vr._sensitivity(["low", "pii"])[0], 30)
        self.assertEqual(vr.score({"data_classes": ["pii", "credential"]})["components"]["data_sensitivity"], 40)


class Determinism(unittest.TestCase):
    def test_same_record_same_score(self):
        rec = {"id": "d", "data_sensitivity": "pii", "trust_boundary": "tenant", "reachability": "authed"}
        self.assertEqual(vr.score(rec), vr.score(dict(rec)))

    def test_returned_shape_is_the_public_contract(self):
        self.assertEqual(set(vr.score({"id": "k"}).keys()),
                         {"id", "score", "tier", "components", "provenance", "rationale"})


class RankOrdersNeverDrops(unittest.TestCase):
    def _recs(self):
        return [
            {"id": "low-x", "data_sensitivity": "none", "reachability": "internal-only",
             "exploitability_prior": "low"},                                    # 10 -> low
            {"id": "crown", "data_sensitivity": "pci", "trust_boundary": "payment",
             "reachability": "internet-unauth", "exploitability_prior": "high"},  # 100 -> crown-jewel
            {"id": "mid", "data_sensitivity": "pii", "reachability": "authed"},    # 54 -> sensitive
        ]

    def test_rank_keeps_every_record(self):
        recs = self._recs()
        ranked = vr.rank(recs)
        self.assertEqual(len(ranked), len(recs), "rank must never drop a record")
        self.assertEqual({r["id"] for r in ranked}, {r["id"] for r in recs})

    def test_rank_orders_highest_value_first(self):
        order = [r["id"] for r in vr.rank(self._recs())]
        self.assertEqual(order[0], "crown")
        self.assertLess(order.index("crown"), order.index("mid"))
        self.assertLess(order.index("mid"), order.index("low-x"))

    def test_ties_break_stable_by_id(self):
        tied = vr.rank([{"id": "b", "data_sensitivity": "pii"}, {"id": "a", "data_sensitivity": "pii"}])
        self.assertEqual([r["id"] for r in tied], ["a", "b"])

    def test_rank_enriches_each_record(self):
        for r in vr.rank(self._recs()):
            self.assertIn("score", r)
            self.assertIn("tier", r)
            self.assertIn("rationale", r)

    def test_rank_empty_is_empty(self):
        self.assertEqual(vr.rank([]), [])


class Aggregate(unittest.TestCase):
    def test_aggregate_measured_numbers(self):
        agg = vr.aggregate([
            {"id": "a", "data_sensitivity": "pci", "trust_boundary": "payment",
             "reachability": "internet-unauth", "exploitability_prior": "high"},        # 100 crown-jewel
            {"id": "b", "data_sensitivity": "none", "reachability": "internal-only",
             "exploitability_prior": "low", "provenance": "operator-asserted"},         # 10 low
        ])
        self.assertEqual(agg["n"], 2)
        self.assertEqual(agg["max"], 100)
        self.assertEqual(agg["min"], 10)
        self.assertEqual(agg["by_tier"]["crown-jewel"], 1)
        self.assertEqual(agg["by_tier"]["low"], 1)
        self.assertEqual(agg["provenance"]["operator-asserted"], 1)
        self.assertEqual(agg["provenance"]["derived"], 1)

    def test_aggregate_empty(self):
        self.assertEqual(vr.aggregate([])["n"], 0)

    def test_provenance_normalizes(self):
        self.assertEqual(vr.score({"provenance": "operator-asserted"})["provenance"], "operator-asserted")
        self.assertEqual(vr.score({"provenance": "garbage"})["provenance"], "derived")
        self.assertEqual(vr.score({})["provenance"], "derived")


class Cli(unittest.TestCase):
    def test_selftest_passes(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = vr.selftest()
        self.assertEqual(rc, 0)
        self.assertIn("OK", buf.getvalue())

    def test_rank_and_aggregate_cli(self):
        recs = [{"id": "a", "data_sensitivity": "pci", "trust_boundary": "payment",
                 "reachability": "internet-unauth", "exploitability_prior": "high"},
                {"id": "b", "data_sensitivity": "pii"}]
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / "assets.json"
            p.write_text(json.dumps(recs), encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                vr.main(["--rank", str(p), "--json"])
            ranked = json.loads(out.getvalue())
            self.assertEqual([r["id"] for r in ranked], ["a", "b"])
            out2 = io.StringIO()
            with redirect_stdout(out2):
                vr.main(["--aggregate", str(p)])
            agg = json.loads(out2.getvalue())
            self.assertEqual(agg["n"], 2)


if __name__ == "__main__":
    unittest.main()
