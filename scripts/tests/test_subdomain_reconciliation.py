#!/usr/bin/env python3
"""
Unit tests for the CROSS-FEEDER subdomain reconciliation (G2) — the ledger-leak fix.

Guarantee: every enumerated subdomain (OSINT ∪ host-discovery) lands in EXACTLY ONE bucket — live (in the
host ledger), out_of_scope (ownership), or non-live WITH an explicit reason/disposition — so a discovered
subdomain never silently vanishes. An orphan is a `subdomain-unaccounted` recall gap (high). Also exercises
the surface.py side: resolved subdomains fold into the ledger as endpoints; non-live ones route back to
host-discovery as follow-ups.

Stdlib only, runnable as `python test_subdomain_reconciliation.py` (the CI convention).
"""
import json
import pathlib
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
sys.path.insert(0, str(SCRIPTS))

import recall_audit as ra  # noqa: E402
import surface as sf  # noqa: E402


class SubdomainReconciliationGaps(unittest.TestCase):
    def test_orphan_fires(self):
        enum = ["a.acme.com", "b.acme.com", "c.acme.com", "legacy.acme.com"]
        g = ra.subdomain_reconciliation_gaps(enum, ["https://a.acme.com", "b.acme.com:443"], ["c.acme.com"])
        self.assertEqual(len(g), 1)
        self.assertEqual(g[0]["type"], "subdomain-unaccounted")
        self.assertEqual(g[0]["severity"], "high")
        self.assertIn("legacy.acme.com", g[0]["detail"])

    def test_bucketed_passes(self):
        enum = ["a.acme.com", "c.acme.com"]
        self.assertEqual(ra.subdomain_reconciliation_gaps(enum, ["a.acme.com"], ["c.acme.com"]), [])

    def test_non_live_reason_accounts_for_it(self):
        enum = ["a.acme.com", "legacy.acme.com"]
        g = ra.subdomain_reconciliation_gaps(
            enum, ["a.acme.com"], [],
            non_live_reasons={"legacy.acme.com": "non-resolving; routed back to host-discovery for a probe"})
        self.assertEqual(g, [])

    def test_url_and_port_normalization(self):
        # the live/oos sets tolerate URLs / host:port while enumerated are bare hosts
        g = ra.subdomain_reconciliation_gaps(["app.acme.com"], ["https://app.acme.com:8443/x"], [])
        self.assertEqual(g, [])

    def test_dict_shaped_entries_tolerated(self):
        g = ra.subdomain_reconciliation_gaps(
            [{"host": "x.acme.com"}], [], [{"host": "x.acme.com", "reason": "3rd-party SaaS"}])
        self.assertEqual(g, [])

    def test_nothing_enumerated_is_silent(self):
        self.assertEqual(ra.subdomain_reconciliation_gaps([], ["a.acme.com"], []), [])

    def test_dedup_on_normalized_name(self):
        g = ra.subdomain_reconciliation_gaps(["dup.acme.com", "DUP.acme.com", "https://dup.acme.com"],
                                             [], [])
        self.assertEqual(len(g), 1)  # one orphan, not three


class EngagementReconciliationFold(unittest.TestCase):
    def test_osint_sub_not_live_is_an_orphan(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            (eng / "osint").mkdir()
            (eng / "osint" / "osint.json").write_text(
                json.dumps({"subdomains": ["legacy.acme.com", "app.acme.com"]}), encoding="utf-8")
            (eng / "host-discovery").mkdir()
            (eng / "host-discovery" / "host_discovery.json").write_text(json.dumps({
                "live_hosts": [{"host": "app.acme.com"}], "subdomains": ["app.acme.com"],
                "out_of_scope": []}), encoding="utf-8")
            gaps = ra._subdomain_reconciliation_for_engagement(eng)
            self.assertTrue(any(g["type"] == "subdomain-unaccounted" and "legacy.acme.com" in g["detail"]
                                for g in gaps))

    def test_out_of_scope_sub_is_accounted(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            (eng / "host-discovery").mkdir()
            (eng / "host-discovery" / "host_discovery.json").write_text(json.dumps({
                "live_hosts": [{"host": "app.acme.com"}],
                "subdomains": ["app.acme.com", "partner.acme.com"],
                "out_of_scope": ["partner.acme.com"]}), encoding="utf-8")
            self.assertEqual(ra._subdomain_reconciliation_for_engagement(eng), [])

    def test_folds_into_load_and_audit(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            (eng / "coverage_ledger.json").write_text(json.dumps({"categories": []}), encoding="utf-8")
            (eng / "host-discovery").mkdir()
            (eng / "host-discovery" / "host_discovery.json").write_text(json.dumps({
                "live_hosts": [{"host": "app.acme.com"}],
                "subdomains": ["app.acme.com", "orphan.acme.com"], "out_of_scope": []}), encoding="utf-8")
            res = ra.load_and_audit(eng)
            self.assertTrue(any(g["type"] == "subdomain-unaccounted" for g in res["gaps"]))
            self.assertEqual(res["summary"]["by_type"].get("subdomain-unaccounted"), 1)


class SurfaceSubdomainFollowup(unittest.TestCase):
    def test_non_live_subdomain_does_not_fold_as_surface(self):
        # per the G2 contract a non-live subdomain is NOT a testable ledger element (it routes back as a
        # follow-up) — so it must not be counted as tested surface (keeps host-tier sizing honest).
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            (eng / "host-discovery").mkdir()
            (eng / "host-discovery" / "host_discovery.json").write_text(json.dumps({
                "live_hosts": [{"url": "https://app.acme.com"}],
                "subdomains": ["lonely.acme.com", "partner.acme.com"],
                "out_of_scope": ["partner.acme.com"]}), encoding="utf-8")
            items = sf.load_recon_surfaces(eng)
            vals = {it["value"] for it in items}
            self.assertNotIn("lonely.acme.com", vals)     # non-live -> not folded as surface
            self.assertNotIn("partner.acme.com", vals)    # out-of-scope -> not folded

    def test_load_subdomain_reroutes_routes_non_live_only(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            (eng / "osint").mkdir()
            (eng / "osint" / "osint.json").write_text(
                json.dumps({"subdomains": ["legacy.acme.com", "app.acme.com"]}), encoding="utf-8")
            (eng / "host-discovery").mkdir()
            (eng / "host-discovery" / "host_discovery.json").write_text(json.dumps({
                "live_hosts": [{"url": "https://app.acme.com"}],
                "subdomains": ["app.acme.com", "quiet.acme.com"],
                "out_of_scope": ["partner.acme.com"]}), encoding="utf-8")
            sr = sf.load_subdomain_reroutes(eng)
            # app.acme.com is live (not routed back); legacy + quiet are non-live follow-ups; partner is oos.
            self.assertEqual({d["value"] for d in sr}, {"legacy.acme.com", "quiet.acme.com"})
            self.assertTrue(all(d["route_to"] == "host-discovery" and d["kind"] == "subdomain" for d in sr))

    def test_subdomain_reroutes_pure_non_live_only(self):
        sr = sf.subdomain_reroutes(["a.acme.com", "b.acme.com", "legacy.acme.com"],
                                   live_hosts=["https://a.acme.com"], out_of_scope=["b.acme.com"])
        self.assertEqual({d["value"] for d in sr}, {"legacy.acme.com"})
        self.assertEqual(sr[0]["route_to"], "host-discovery")
        self.assertEqual(sr[0]["kind"], "subdomain")


if __name__ == "__main__":
    unittest.main()
