#!/usr/bin/env python3
"""
Unit tests for scripts/value_rank.py::program_prior -- the coarse program-tier ORDER-only exploitability
prior (V8a of the target-value axis).

Guarantees under test:
  * program_prior maps the neutral program_tier ordinal to an exploitability_prior token:
    flagship -> "high" (the one band that RAISES order); standard/emerging/unknown/absent/garbage ->
    "unknown" (the NEUTRAL path, byte-identical in effect to an absent prior);
  * the prior flows ONLY through the EXISTING exploitability_prior component (15-pt cap) — it adds NO new
    weight and leaves the weights-sum-to-100 invariant intact;
  * a flagship prior lifts exploitability_prior 12 -> 15 (+3) and nothing else; a non-flagship prior is
    byte-identical to an absent prior;
  * UNKNOWN = NEUTRAL: an empty record still scores 22/standard regardless of the prior.

Stdlib only, runnable as `python test_value_rank_program_prior.py` (the CI convention).
"""
import pathlib
import sys
import unittest

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
sys.path.insert(0, str(SCRIPTS))

import value_rank as vr  # noqa: E402


class ProgramPriorMapping(unittest.TestCase):
    def test_flagship_maps_to_high(self):
        self.assertEqual(vr.program_prior("flagship"), "high")
        self.assertEqual(vr.program_prior("FLAGSHIP"), "high")  # case-insensitive
        self.assertEqual(vr.program_prior(" Flagship "), "high")  # whitespace-tolerant

    def test_non_flagship_maps_to_neutral(self):
        for t in (vr.PROGRAM_STANDARD, vr.PROGRAM_EMERGING, vr.PROGRAM_UNKNOWN,
                  "standard", "emerging", "unknown", "", None, "mystery-tier", 123):
            self.assertEqual(vr.program_prior(t), "unknown", t)

    def test_program_tiers_vocabulary_is_the_locked_set(self):
        self.assertEqual(vr.PROGRAM_TIERS, ("flagship", "standard", "emerging", "unknown"))


class WeightsInvariantUntouched(unittest.TestCase):
    def test_weights_still_sum_to_100(self):
        # the prior adds no component; the four NAMED weights still sum to 100.
        self.assertEqual(vr.W_DATA_SENSITIVITY + vr.W_TRUST_BOUNDARY
                         + vr.W_REACHABILITY + vr.W_EXPLOITABILITY_PRIOR, 100)


class PriorFlowsThroughExploitabilityComponent(unittest.TestCase):
    def test_flagship_prior_lifts_only_exploitability_by_3(self):
        base = vr.score({"id": "p"})
        flag = vr.score({"id": "p", "exploitability_prior": vr.program_prior("flagship")})
        self.assertEqual(base["components"]["exploitability_prior"], 12)
        self.assertEqual(flag["components"]["exploitability_prior"], 15)
        self.assertEqual(flag["score"], base["score"] + 3)
        # only the exploitability component moved — every other component is unchanged.
        for comp in ("data_sensitivity", "trust_boundary", "reachability"):
            self.assertEqual(base["components"][comp], flag["components"][comp], comp)

    def test_non_flagship_prior_is_byte_identical_to_absent(self):
        base = vr.score({"id": "p"})
        for t in ("standard", "emerging", "unknown", "garbage"):
            neutral = vr.score({"id": "p", "exploitability_prior": vr.program_prior(t)})
            self.assertEqual(neutral, base, t)


class UnknownIsNeutral(unittest.TestCase):
    def test_empty_record_unchanged_by_prior_machinery(self):
        # the prior can never auto-promote: an empty record is still 22/standard.
        r = vr.score({"id": "e"})
        self.assertEqual(r["score"], 22)
        self.assertEqual(r["tier"], "standard")

    def test_flagship_prior_alone_never_reaches_crown_jewel(self):
        # a flagship program prior on an otherwise-neutral asset stays well below crown-jewel (70):
        # 0 (unknown data) + 0 (no boundary) + 10 (unknown reach) + 15 (high prior) = 25 -> standard.
        r = vr.score({"id": "e", "exploitability_prior": vr.program_prior("flagship")})
        self.assertEqual(r["score"], 25)
        self.assertEqual(r["tier"], "standard")


if __name__ == "__main__":
    unittest.main()
