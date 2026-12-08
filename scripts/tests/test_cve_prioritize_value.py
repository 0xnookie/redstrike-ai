#!/usr/bin/env python3
"""
Unit tests for scripts/cve_prioritize.py::rank asset_value tie-break (V8b of the target-value axis).

`asset_value` (0-100 — the scripts/value_rank.py value score of the component/asset the CVE sits on) is the
LAST co-factor in the sort key: after `-cvss`, before the `id` string tie-break. It is a LOW co-factor that
breaks ties among otherwise-equal-priority CVEs toward the higher-value asset, and can NEVER move a CVE
across the n-day / KEV / reachability / EPSS / CVSS urgency bands above it.

Guarantees under test (the four spec cases):
  (i)   two CVEs equal on EVERY band but different asset_value -> the higher-value asset ranks first
        (and this overrides even the id tie-break);
  (ii)  a higher-asset_value CVE that is LOWER-CVSS does NOT jump a higher-CVSS CVE (CVSS still dominates);
  (iii) absent asset_value -> byte-identical legacy order;
  (iv)  a low-value KEV still beats a high-value non-KEV (the bands dominate the tie-break).

Stdlib only, runnable as `python test_cve_prioritize_value.py` (the CI convention).
"""
import pathlib
import sys
import unittest

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
sys.path.insert(0, str(SCRIPTS))

import cve_prioritize as cp  # noqa: E402


def _order(records, kev=None, epss=None):
    return [r["id"] for r in cp.rank(records, set(kev or []), dict(epss or {}))]


class AssetValueTieBreak(unittest.TestCase):
    def test_i_equal_bands_higher_value_first_overrides_id(self):
        # ids chosen so the alphabetical id tie-break alone would REVERSE the result; only the
        # asset_value co-factor puts the higher-value (alphabetically-later) CVE first.
        recs = [{"id": "CVE-A", "cvss": 7.0, "epss": 0.20, "reachable": "yes", "asset_value": 10},
                {"id": "CVE-Z", "cvss": 7.0, "epss": 0.20, "reachable": "yes", "asset_value": 90}]
        self.assertEqual(_order(recs), ["CVE-Z", "CVE-A"])

    def test_ii_cvss_still_dominates_asset_value(self):
        # a max-value but lower-CVSS CVE must NOT jump a zero-value higher-CVSS CVE.
        recs = [{"id": "CVE-LC", "cvss": 5.0, "epss": 0.20, "reachable": "yes", "asset_value": 100},
                {"id": "CVE-HC", "cvss": 9.0, "epss": 0.20, "reachable": "yes", "asset_value": 0}]
        self.assertEqual(_order(recs), ["CVE-HC", "CVE-LC"])

    def test_iii_absent_asset_value_is_unchanged_legacy_order(self):
        legacy = [{"id": "CVE-A", "cvss": 9.8, "epss": 0.02, "reachable": "yes"},
                  {"id": "CVE-B", "cvss": 5.0, "epss": 0.90, "reachable": "yes"}]
        # EPSS beats CVSS among equal-reachability non-KEV CVEs; asset_value absent changes nothing.
        self.assertEqual(_order(legacy), ["CVE-B", "CVE-A"])
        # and adding an EQUAL asset_value to both leaves that order intact (a flat co-factor is inert).
        flat = [dict(r, asset_value=50) for r in legacy]
        self.assertEqual(_order(flat), ["CVE-B", "CVE-A"])

    def test_iv_low_value_kev_beats_high_value_non_kev(self):
        recs = [{"id": "CVE-NK", "cvss": 9.9, "epss": 0.99, "reachable": "yes", "asset_value": 100},
                {"id": "CVE-K", "cvss": 1.0, "epss": 0.00, "reachable": "yes", "asset_value": 0,
                 "kev": True}]
        self.assertEqual(_order(recs)[0], "CVE-K")

    def test_value_never_crosses_reachability_band(self):
        # a max-value UNREACHABLE CVE must still sit below a zero-value REACHABLE CVE (reachability band
        # dominates the asset_value co-factor below it).
        recs = [{"id": "CVE-UR", "cvss": 7.0, "epss": 0.20, "reachable": "no", "asset_value": 100},
                {"id": "CVE-R", "cvss": 7.0, "epss": 0.20, "reachable": "yes", "asset_value": 0}]
        self.assertEqual(_order(recs), ["CVE-R", "CVE-UR"])

    def test_rank_still_orders_never_drops(self):
        recs = [{"id": "CVE-A", "cvss": 7.0, "asset_value": 10},
                {"id": "CVE-B", "cvss": 7.0, "asset_value": 90},
                {"id": "CVE-C", "cvss": 7.0}]
        ranked = cp.rank(recs, set(), {})
        self.assertEqual(len(ranked), 3)
        self.assertEqual({r["id"] for r in ranked}, {"CVE-A", "CVE-B", "CVE-C"})


class SelftestStillPasses(unittest.TestCase):
    def test_module_selftest(self):
        self.assertEqual(cp.selftest(), 0)


if __name__ == "__main__":
    unittest.main()
