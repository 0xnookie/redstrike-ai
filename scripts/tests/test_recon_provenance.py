#!/usr/bin/env python3
"""
Unit tests for the PER-SOURCE recon-provenance floor (G1) and the diagnostics partial-recon-failure
classification — the anti-silent-failure (false-green) machinery.

Guarantee: a recon SOURCE that partially failed green — a subdomain enumerator that found a fraction of the
surface, a CT/passive-DNS pull empty on a registered apex, a brute-force source with no args fingerprint, or a
degraded-tool source with no fallback — is surfaced as a recall gap AND classifies a zero-finding run as
degraded-empty (not clean). Also exercises the candidate-consumption loader (G3).

Stdlib only, runnable as `python test_recon_provenance.py` (the CI convention).
"""
import json
import pathlib
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
REPO = HERE.parents[2]
sys.path.insert(0, str(SCRIPTS))
sys.path.insert(0, str(REPO / "cli"))

import recall_audit as ra  # noqa: E402
import surface as sf  # noqa: E402
from redstrike_cli import diagnostics as dg  # noqa: E402


def _full_osint():
    return {s: {"ran": True, "result_count": 7} for s in ra.OSINT_SOURCES}


def _full_hd():
    return {
        "subdomain_enum": {"ran": True, "result_count": 9,
                           "args_fingerprint": {"wordlist_size": 100000, "resolver_count": 50}},
        "dns_resolve": {"ran": True, "result_count": 9},
        "http_probe": {"ran": True, "result_count": 6},
        "port_scan": {"ran": True, "result_count": 4},
    }


class SourceProvenanceGaps(unittest.TestCase):
    def test_full_declaration_is_clean(self):
        self.assertEqual(ra.source_provenance_gaps(_full_osint(), _full_hd()), [])

    def test_suspicious_empty_on_registered_apex(self):
        osint = {**_full_osint(), "passive_dns": {"ran": True, "result_count": 0}}
        g = ra.source_provenance_gaps(osint, _full_hd())
        self.assertEqual(len(g), 1)
        self.assertEqual(g[0]["type"], "suspicious-empty-source")
        self.assertEqual(g[0]["severity"], "high")
        self.assertEqual(g[0]["category"], "passive_dns")

    def test_not_suspicious_when_apex_unregistered_or_blocked(self):
        osint = {**_full_osint(), "passive_dns": {"ran": True, "result_count": 0}}
        self.assertEqual(ra.source_provenance_gaps(osint, _full_hd(), apex_registered=False), [])
        osint_blk = {**_full_osint(),
                     "passive_dns": {"ran": True, "result_count": 0, "blocker": "provider 429 on all retries"}}
        self.assertEqual(ra.source_provenance_gaps(osint_blk, _full_hd()), [])

    def test_brute_force_unverified_without_fingerprint(self):
        hd = {**_full_hd(), "subdomain_enum": {"ran": True, "result_count": 3}}
        g = ra.source_provenance_gaps(_full_osint(), hd)
        self.assertEqual([x["type"] for x in g], ["brute-force-unverified"])
        self.assertEqual(g[0]["category"], "subdomain_enum")
        # wordlist present but no resolver fan-out still fails
        hd2 = {**_full_hd(),
               "subdomain_enum": {"ran": True, "result_count": 3, "args_fingerprint": {"wordlist_size": 50000}}}
        self.assertTrue(any(x["type"] == "brute-force-unverified"
                            for x in ra.source_provenance_gaps(_full_osint(), hd2)))

    def test_degraded_tool_needs_fallback_or_blocker(self):
        hd = {**_full_hd(), "http_probe": {"ran": True, "result_count": 0, "tool": "httpx"}}
        g = ra.source_provenance_gaps(_full_osint(), hd, degraded_tools={"httpx"})
        self.assertEqual([x["type"] for x in g], ["source-tool-degraded"])
        # a degraded tool WITH a positive fallback result is fine
        hd_ok = {**_full_hd(), "http_probe": {"ran": True, "result_count": 5, "tool": "httpx"}}
        self.assertEqual(ra.source_provenance_gaps(_full_osint(), hd_ok, degraded_tools={"httpx"}), [])

    def test_free_text_evidence_does_not_satisfy(self):
        osint = {**_full_osint(), "leaks_dork": {"ran": True, "evidence": "ran the dork search"}}
        g = ra.source_provenance_gaps(osint, _full_hd())
        self.assertTrue(any(x["type"] == "recon-source-incomplete" and x["category"] == "leaks_dork" for x in g))

    def test_artifact_backed_evidence_satisfies(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            (eng / "osint").mkdir()
            (eng / "osint" / "leaks.txt").write_text("hit1\nhit2\n", encoding="utf-8")
            osint = {**_full_osint(), "leaks_dork": {"ran": True, "evidence": "osint/leaks.txt"}}
            self.assertEqual(ra.source_provenance_gaps(osint, _full_hd(), eng=eng), [])

    def test_undeclared_source_is_incomplete(self):
        osint = {k: v for k, v in _full_osint().items() if k != "cloud_enum"}
        g = ra.source_provenance_gaps(osint, _full_hd())
        self.assertTrue(any(x["type"] == "recon-source-incomplete" and x["category"] == "cloud_enum" for x in g))


class EngagementProvenanceFold(unittest.TestCase):
    def _eng(self, d, osint_prov=None, hd_prov=None, live=("app.acme.com",)):
        eng = pathlib.Path(d)
        (eng / "host-discovery").mkdir(parents=True)
        (eng / "host-discovery" / "host_discovery.json").write_text(
            json.dumps({"live_hosts": [{"host": h} for h in live]}), encoding="utf-8")
        if osint_prov is not None:
            (eng / "osint").mkdir(parents=True)
            (eng / "osint" / "source_provenance.json").write_text(
                json.dumps({"osint": osint_prov, "apex_registered": True}), encoding="utf-8")
        if hd_prov is not None:
            (eng / "host-discovery" / "source_provenance.json").write_text(
                json.dumps({"host_discovery": hd_prov, "apex_registered": True}), encoding="utf-8")
        return eng

    def test_dedicated_provenance_file_is_read(self):
        with tempfile.TemporaryDirectory() as d:
            osint = {**_full_osint(), "ct_transparency": {"ran": True, "result_count": 0}}
            eng = self._eng(d, osint_prov=osint, hd_prov=_full_hd())
            gaps = ra._source_provenance_for_engagement(eng)
            self.assertTrue(any(g["type"] == "suspicious-empty-source" and g["category"] == "ct_transparency"
                                for g in gaps))

    def test_no_provenance_and_no_live_host_is_silent(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)  # no host_discovery, no provenance -> pure source audit
            self.assertEqual(ra._source_provenance_for_engagement(eng), [])


class DiagnosticsPartialFailureClassify(unittest.TestCase):
    """The headline: a source that found a FRACTION of the surface (a live sibling signal says more exists)
    classifies a zero-finding run DEGRADED-EMPTY, not clean — the subfinder-found-1-of-40 false green."""

    def _transport(self):
        return {"hosts": [], "overall": {"block_rate": 0.0, "worst_host": None, "status": "healthy"}}

    def test_one_of_n_found_with_live_sibling_is_degraded_not_clean(self):
        # recon_provenance carries a suspicious-empty-source gap (e.g. a resolver found 0 while OSINT found subs)
        prov = [{"type": "suspicious-empty-source", "feeder": "host-discovery", "source": "dns_resolve",
                 "category": "dns_resolve", "severity": "high", "detail": "..."}]
        out, reason = dg.classify_outcome(
            {"findings_count": 0, "engine_rc": 0},
            {"categories": [{"status": "attempted"}]},   # something WAS tested
            {"surfaces": [{"status": "tested"}]},         # a tested surface
            self._transport(),                            # healthy transport
            recon_provenance=prov)
        self.assertEqual(out, dg.DEGRADED)
        self.assertIn("PARTIAL recon failure", reason)
        self.assertIn("dns_resolve", reason)

    def test_no_provenance_gap_stays_clean(self):
        out, reason = dg.classify_outcome(
            {"findings_count": 0, "engine_rc": 0},
            {"categories": [{"status": "attempted"}]},
            {"surfaces": [{"status": "tested"}]},
            self._transport(),
            recon_provenance=[])
        self.assertEqual(out, dg.CLEAN)
        self.assertIsNone(reason)

    def test_findings_present_overrides_partial_failure(self):
        prov = [{"type": "suspicious-empty-source", "source": "dns_resolve", "category": "dns_resolve"}]
        out, _ = dg.classify_outcome({"findings_count": 3, "engine_rc": 0}, None, None,
                                     self._transport(), recon_provenance=prov)
        self.assertEqual(out, dg.PRODUCED)


class CandidateConsumptionLoader(unittest.TestCase):
    """G3: backup_candidates.json + route_sibling_candidates.json surface_items fold into the ledger, each
    OWED to its downstream class by kind (backups->exposed-surface via endpoint; route siblings->fuzzing)."""

    def test_surface_items_are_folded(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            cd = eng / "content-discovery"
            cd.mkdir(parents=True)
            (cd / "backup_candidates.json").write_text(json.dumps({
                "candidates": [{"value": "/app.zip", "kind": "endpoint", "source": "backup-gen",
                                "rationale": "common backup name on /app"}],
                "surface_items": [{"kind": "endpoint", "value": "/app.zip"},
                                  {"kind": "endpoint", "value": "/config.php.bak"}]}), encoding="utf-8")
            (cd / "route_sibling_candidates.json").write_text(json.dumps({
                "candidates": [{"value": "/api/v2/users", "kind": "endpoint", "source": "route-sib",
                                "rationale": "sibling of /api/v1/users"}],
                "surface_items": [{"kind": "endpoint", "value": "/api/v2/users"},
                                  {"kind": "param", "value": "debug@/api/v2/users"}]}), encoding="utf-8")
            items = sf.load_recon_surfaces(eng)
            by = {(it["kind"], it["value"]): it["discovered_by"] for it in items}
            self.assertEqual(by.get(("endpoint", "/app.zip")), "backup-candidates")
            self.assertEqual(by.get(("endpoint", "/config.php.bak")), "backup-candidates")
            self.assertEqual(by.get(("endpoint", "/api/v2/users")), "route-siblings")
            self.assertEqual(by.get(("param", "debug@/api/v2/users")), "route-siblings")
            # the folded items carry valid kinds -> a clean plan routes them (endpoint->exposed-surface, etc.)
            good, bad = sf.partition_items(items)
            self.assertEqual(bad, [])
            led = sf.plan_from_items("demo", items)
            routed = {s["value"]: s["routed_to"] for s in led["surfaces"]}
            self.assertIn("exposed-surface", routed.get("/app.zip", []))

    def test_missing_candidate_files_tolerated(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            (eng / "content-discovery").mkdir(parents=True)
            # no candidate files -> no crash, no extra surface
            self.assertEqual(sf.load_recon_surfaces(eng), [])


if __name__ == "__main__":
    unittest.main()
