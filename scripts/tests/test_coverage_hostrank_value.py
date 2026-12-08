#!/usr/bin/env python3
"""
Unit tests for V5 — VALUE-WEIGHTED host ranking + choke-point in scripts/coverage.py.

Guarantee: a per-host VALUE prior (from surface asset_value / target_model crown jewels) lets a high-VALUE
host (a payment/admin/PII choke-point) out-rank a higher-SURFACE low-value host ("position over severity")
and bumps a standard choke-point host to `deep` — ORDER + DEPTH-BUDGET ONLY. It never drops a host, never
lifts a blocked/zero-surface `sample` host, and with NO target_model / NO asset_value the ranking is
BYTE-IDENTICAL to the surface-only order (no `value` key added).

Stdlib only, runnable as `python test_coverage_hostrank_value.py` (the CI convention).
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

import coverage as c  # noqa: E402


def _surf(*vals_with_value):
    """surface_ledger from (value, asset_value_score_or_None) pairs."""
    surfaces = []
    for i, (val, score) in enumerate(vals_with_value):
        s = {"id": f"s{i}", "kind": "endpoint", "value": val}
        if score is not None:
            s["asset_value"] = {"score": score, "tier": c._value_tier_for(score)}
        surfaces.append(s)
    return {"surfaces": surfaces}


class ValueTierBands(unittest.TestCase):
    def test_bands_match_value_rank(self):
        self.assertEqual(c._value_tier_for(70), "crown-jewel")
        self.assertEqual(c._value_tier_for(69), "sensitive")
        self.assertEqual(c._value_tier_for(45), "sensitive")
        self.assertEqual(c._value_tier_for(44), "standard")
        self.assertEqual(c._value_tier_for(20), "standard")
        self.assertEqual(c._value_tier_for(19), "low")
        self.assertEqual(c._value_tier_for(0), "low")
        self.assertEqual(c._value_tier_for(None), "low")


class BackwardCompatByteIdentical(unittest.TestCase):
    """The core invariant: absent target_model AND no asset_value => the ranking is byte-identical to today,
    with NO `value` key on any host dict."""

    HD = {"live_hosts": [{"host": "a.x"}, {"host": "b.x"}, {"host": "c.x"}]}
    SURF = {"surfaces": [{"kind": "endpoint", "value": f"https://a.x/{i}"} for i in range(4)]
            + [{"kind": "endpoint", "value": f"https://b.x/{i}"} for i in range(2)]
            + [{"kind": "endpoint", "value": "https://c.x/0"}]}

    def test_no_target_model_is_byte_identical(self):
        base = c.host_ranking(self.HD, self.SURF)
        # target_model=None and an empty/no-asset_value surface ledger are strict no-ops.
        self.assertEqual(c.host_ranking(self.HD, self.SURF, target_model=None), base)
        self.assertEqual(c.host_ranking(self.HD, self.SURF, target_model={}), base)
        self.assertEqual(c.host_ranking(self.HD, self.SURF, target_model={"crown_jewels": []}), base)
        # NO host carries a `value` key when there is no value info.
        self.assertTrue(all("value" not in h for h in base))
        # order + fields are exactly the surface-only expectation.
        self.assertEqual([h["host"] for h in base], ["a.x", "b.x", "c.x"])

    def test_asset_value_absent_on_surfaces_is_noop(self):
        # a surface ledger with NO asset_value tags contributes nothing even if a (sparse) target_model dict
        # is passed.
        base = c.host_ranking(self.HD, self.SURF)
        self.assertEqual(c.host_ranking(self.HD, self.SURF, target_model={"crown_jewels": [{"id": "x"}]}),
                         base)


class ValueOutranksSurface(unittest.TestCase):
    """A high-VALUE low-surface host out-ranks a higher-SURFACE low-value host — position over severity."""

    def test_value_flips_the_order(self):
        hd = {"live_hosts": [{"host": "pay.x"}, {"host": "cdn.x"}]}
        # baseline: NO value anywhere -> surface-only order (cdn.x, 5 elements, out-ranks pay.x, 1).
        plain = _surf(("https://pay.x/checkout", None), *[(f"https://cdn.x/{i}", None) for i in range(5)])
        base = c.host_ranking(hd, plain)
        self.assertEqual([h["host"] for h in base], ["cdn.x", "pay.x"])
        self.assertTrue(all("value" not in h for h in base))
        # pay.x's single element is a crown jewel (score 90) -> the value prior flips the order.
        valued = _surf(("https://pay.x/checkout", 90), *[(f"https://cdn.x/{i}", None) for i in range(5)])
        wtd = c.host_ranking(hd, valued)
        self.assertEqual(wtd[0]["host"], "pay.x")
        self.assertEqual(wtd[0]["value"], {"score": 90, "tier": "crown-jewel"})
        self.assertEqual(len(wtd), 2)                            # never drops a host
        # cdn.x still listed, still owed coverage, no value key (no value info).
        self.assertNotIn("value", wtd[1])


class CrownJewelFallback(unittest.TestCase):
    """When the ledger wasn't re-stamped, a target_model crown jewel whose surface_ref resolves to a KNOWN
    host still lands the value prior; a ref that is a bare id (no host) is ignored (no bogus pseudo-host)."""

    def test_crown_jewel_ref_resolves_to_host(self):
        hd = {"live_hosts": [{"host": "admin.x"}, {"host": "shop.x"}]}
        surf = _surf(*[("https://admin.x/a", None), ("https://admin.x/b", None)]
                     + [(f"https://shop.x/{i}", None) for i in range(3)])     # shop.x richer by surface
        tm = {"crown_jewels": [
            {"id": "cj-1", "name": "admin panel", "surface_refs": ["cj-asset-1", "https://admin.x/panel"],
             "value": {"score": 80, "tier": "crown-jewel"}}]}
        wtd = c.host_ranking(hd, surf, target_model=tm)
        by = {h["host"]: h for h in wtd}
        self.assertEqual(by["admin.x"]["value"], {"score": 80, "tier": "crown-jewel"})  # fallback landed
        self.assertEqual(wtd[0]["host"], "admin.x")                                     # out-ranks richer shop.x
        self.assertNotIn("value", by["shop.x"])                                         # no value for shop.x
        # the bare-id ref "cj-asset-1" must NOT have created a phantom host.
        self.assertEqual(set(by), {"admin.x", "shop.x"})


class ChokePointDeepBump(unittest.TestCase):
    """host_value >= threshold bumps a `standard` host -> `deep` (the choke-point rule). value_weight=0
    isolates the TIER bump from the ORDER lever."""

    def test_standard_to_deep_on_high_value(self):
        hd = {"live_hosts": [{"host": "big.x"}, {"host": "mid.x"}, {"host": "low.x"}]}
        surf = _surf(*[(f"https://big.x/{i}", None) for i in range(10)]
                     + [("https://mid.x/0", 60), ("https://mid.x/1", None), ("https://mid.x/2", None)]
                     + [("https://low.x/0", None)])
        ranked = c.host_ranking(hd, surf, target_model={}, value_weight=0)   # order stays pure-surface
        by = {h["host"]: h for h in ranked}
        self.assertEqual([h["host"] for h in ranked], ["big.x", "mid.x", "low.x"])   # order intact
        self.assertEqual(by["big.x"]["tier"], "deep")       # richest -> deep (deep_cut)
        self.assertEqual(by["mid.x"]["tier"], "deep")       # standard host bumped to deep by its value
        self.assertEqual(by["mid.x"]["value"], {"score": 60, "tier": "sensitive"})
        self.assertEqual(by["low.x"]["tier"], "standard")   # no value, no finding -> stays standard
        self.assertEqual(len(ranked), 3)                    # never drops a host

    def test_below_threshold_does_not_bump(self):
        hd = {"live_hosts": [{"host": "big.x"}, {"host": "mid.x"}]}
        surf = _surf(*[(f"https://big.x/{i}", None) for i in range(5)]
                     + [("https://mid.x/0", 30)])           # standard-band value (< 45 threshold)
        by = {h["host"]: h for h in c.host_ranking(hd, surf, target_model={}, value_weight=0)}
        self.assertEqual(by["mid.x"]["tier"], "standard")   # 30 < 45 -> no deep bump
        self.assertEqual(by["mid.x"]["value"], {"score": 30, "tier": "standard"})


class ValueNeverLiftsSampleOrDropsHost(unittest.TestCase):
    """A blocked host or a zero-surface host stays `sample` even when it carries a high value — the recall
    floor / WAF-wall demotion is untouched. And no host is ever dropped."""

    def test_blocked_high_value_host_stays_sample(self):
        hd = {"live_hosts": [{"host": "a.x"}, {"host": "pay.x"}]}
        surf = _surf(("https://a.x/0", None), ("https://pay.x/checkout", 95))
        th = {"hosts": [{"host": "pay.x", "classification": "blocked"}]}
        ranked = c.host_ranking(hd, surf, th, target_model={})
        by = {h["host"]: h for h in ranked}
        self.assertTrue(by["pay.x"]["blocked"])
        self.assertEqual(by["pay.x"]["tier"], "sample")     # blocked -> sampled even with crown-jewel value
        self.assertEqual(by["pay.x"]["value"], {"score": 95, "tier": "crown-jewel"})  # value still recorded
        self.assertEqual(len(ranked), 2)                    # never drops a host

    def test_zero_surface_high_value_host_stays_sample(self):
        # a host with surface + value, and a zero-surface host that a crown jewel points at: the zero-surface
        # one stays `sample` (floor), never lifted off its floor tier by value.
        hd = {"live_hosts": [{"host": "app.x"}, {"host": "ghost.x"}]}
        surf = _surf(("https://app.x/0", 50))               # ghost.x has NO surface element
        tm = {"crown_jewels": [{"id": "cj", "name": "ghost", "surface_refs": ["https://ghost.x/x"],
                                "value": {"score": 90, "tier": "crown-jewel"}}]}
        by = {h["host"]: h for h in c.host_ranking(hd, surf, target_model=tm)}
        self.assertEqual(by["ghost.x"]["surface_count"], 0)
        self.assertEqual(by["ghost.x"]["tier"], "sample")   # zero-surface -> floor, value cannot lift it
        self.assertEqual(by["ghost.x"]["value"], {"score": 90, "tier": "crown-jewel"})


class HostPlanWriterWithValue(unittest.TestCase):
    """build_host_plan / host_plan_cmd thread the target_model through — a valued host carries a `value`
    field; writes NO ledger; absent target_model is byte-identical."""

    def test_build_host_plan_threads_target_model(self):
        hd = {"live_hosts": [{"host": "pay.x"}, {"host": "cdn.x"}]}
        surf = _surf(("https://pay.x/checkout", 85), *[(f"https://cdn.x/{i}", None) for i in range(4)])
        doc = c.build_host_plan("eng", hd, surf, target_model={})
        by = {h["host"]: h for h in doc["hosts"]}
        self.assertEqual(doc["hosts"][0]["host"], "pay.x")               # value ranks the choke-point first
        self.assertEqual(by["pay.x"]["value"], {"score": 85, "tier": "crown-jewel"})
        self.assertNotIn("value", by["cdn.x"])
        # NO value anywhere (no asset_value, no target_model) -> no `value` key (byte-identical to legacy).
        plain = _surf(("https://pay.x/0", None), *[(f"https://cdn.x/{i}", None) for i in range(4)])
        base = c.build_host_plan("eng", hd, plain)["hosts"]
        self.assertTrue(all("value" not in h for h in base))

    def test_host_plan_cmd_reads_target_model_and_writes_no_ledger(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            (eng / "host-discovery").mkdir()
            (eng / "host-discovery" / "host_discovery.json").write_text(json.dumps({
                "live_hosts": [{"host": "pay.x"}, {"host": "cdn.x"}]}), encoding="utf-8")
            (eng / "surface_ledger.json").write_text(json.dumps({"surfaces": [
                {"id": "a", "kind": "endpoint", "value": "https://pay.x/checkout",
                 "asset_value": {"score": 88, "tier": "crown-jewel"}},
                {"id": "b", "kind": "endpoint", "value": "https://cdn.x/1"},
                {"id": "e", "kind": "endpoint", "value": "https://cdn.x/2"},
                {"id": "f", "kind": "endpoint", "value": "https://cdn.x/3"}]}), encoding="utf-8")
            (eng / "target_model.json").write_text(json.dumps({
                "engagement": "x", "generated_at": "t", "crown_jewels": []}), encoding="utf-8")
            with redirect_stdout(io.StringIO()):
                rc = c.host_plan_cmd(eng)
            self.assertEqual(rc, 0)
            doc = json.loads((eng / "host_plan.json").read_text(encoding="utf-8"))
            by = {h["host"]: h for h in doc["hosts"]}
            self.assertEqual(doc["hosts"][0]["host"], "pay.x")           # value choke-point ranks first
            self.assertEqual(by["pay.x"]["value"], {"score": 88, "tier": "crown-jewel"})
            self.assertEqual(set(by), {"pay.x", "cdn.x"})                # never drops a host
            self.assertNotIn("coverage_ledger.json", [p.name for p in eng.iterdir()])  # writes NO ledger


if __name__ == "__main__":
    unittest.main()
