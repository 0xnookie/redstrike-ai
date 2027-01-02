#!/usr/bin/env python3
"""Unit tests for scripts/infra_map.py -- the target-infrastructure graph aggregator.

Core guarantees: the aggregator reads the recon feeders best-effort (never fatal on a missing/garbled
file), assembles ONE typed node/edge graph with stable joinable ids + per-fact provenance, links the
previously-invisible non-web feeders (service-enum / cloud / tls-attacks / subdomain-takeover) into the
same graph as host-discovery, and stays a recon-context document (ledger_owner marker, never a ledger).

Stdlib only, runnable as `python -m pytest scripts/tests/test_infra_map.py`.
"""
import json
import pathlib
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
sys.path.insert(0, str(SCRIPTS))

import infra_map as im  # noqa: E402


def _mk_engagement(root: pathlib.Path) -> pathlib.Path:
    eng = root / "acme-2026-12"
    eng.mkdir(parents=True)
    (eng / "host_discovery.json").write_text(json.dumps({
        "live_hosts": [{"url": "https://www.acme.test", "ip": "203.0.113.10", "port": 443,
                        "scheme": "https", "app": "Next.js", "stack": ["Next.js 14.1.0", "nginx 1.18.0"],
                        "server": "nginx", "status": 200, "fingerprint": {"tls": "LE / TLS1.3"}}],
        "api_endpoints": [{"host": "api.acme.test", "path": "/orders/{id}", "method": "GET"}]}),
        encoding="utf-8")
    (eng / "cve_intel.json").write_text(json.dumps({
        "cves": [{"cve": "CVE-2025-29927", "component": "Next.js", "version": "14.1.0",
                  "cvss": "9.1", "kev": True}]}), encoding="utf-8")
    se = eng / "service-enum"; se.mkdir()
    (se / "services.json").write_text(json.dumps({
        "services": [{"host": "db.acme.test", "port": 5432, "service": "postgresql",
                      "product": "PostgreSQL", "version": "14.2"}]}), encoding="utf-8")
    return eng


class Assemble(unittest.TestCase):
    def test_module_selftest(self):
        self.assertEqual(im._selftest(), 0)

    def test_stable_ids_and_provenance(self):
        with tempfile.TemporaryDirectory() as td:
            m = im.assemble(_mk_engagement(pathlib.Path(td)))
        ids = {n["id"] for n in m["nodes"]}
        self.assertIn("host:www.acme.test", ids)
        self.assertIn("ip:203.0.113.10", ids)
        self.assertIn("svc:www.acme.test:443/tcp", ids)
        self.assertIn("tech:nginx@1.18.0", ids)
        # every node carries a provenance array
        for n in m["nodes"]:
            self.assertTrue(n.get("provenance"), f"{n['id']} has no provenance")
        self.assertEqual(m["ledger_owner"], "coverage.py")

    def test_cve_linked_to_tech_not_host(self):
        with tempfile.TemporaryDirectory() as td:
            m = im.assemble(_mk_engagement(pathlib.Path(td)))
        cve = next(n for n in m["nodes"] if n["kind"] == "cve")
        self.assertTrue(cve["id"].startswith("cve:CVE-2025-29927@tech:"))
        self.assertTrue(any(e["rel"] == "affected_by" and e["target"] == cve["id"] for e in m["edges"]))

    def test_non_web_service_enum_folds_in(self):
        # the previously-invisible non-HTTP inventory reaches the same graph as host-discovery.
        with tempfile.TemporaryDirectory() as td:
            m = im.assemble(_mk_engagement(pathlib.Path(td)))
        ids = {n["id"] for n in m["nodes"]}
        self.assertIn("svc:db.acme.test:5432/tcp", ids)
        self.assertIn("host:db.acme.test", ids)
        self.assertIn("service-enum/services.json", m.get("inputs_seen", []))

    def test_edges_reference_real_nodes(self):
        with tempfile.TemporaryDirectory() as td:
            m = im.assemble(_mk_engagement(pathlib.Path(td)))
        ids = {n["id"] for n in m["nodes"]}
        for e in m["edges"]:
            self.assertIn(e["source"], ids)
            self.assertIn(e["target"], ids)
            self.assertIn(e["rel"], im.EDGE_RELS)

    def test_empty_engagement_is_valid_and_near_empty(self):
        with tempfile.TemporaryDirectory() as td:
            empty = pathlib.Path(td) / "empty"
            empty.mkdir()
            m = im.assemble(empty)
        self.assertEqual(m["nodes"], [])
        self.assertEqual(m["edges"], [])
        self.assertIn("No recon feeders", m.get("notes", ""))

    def test_schema_validation_clean(self):
        with tempfile.TemporaryDirectory() as td:
            m = im.assemble(_mk_engagement(pathlib.Path(td)))
        contract = SCRIPTS.parent / "skills" / "_contract"
        ok, viol = im.validate_against_schema(m, contract)
        self.assertTrue(ok, f"schema violations: {viol}")


class Primitives(unittest.TestCase):
    def test_host_of(self):
        self.assertEqual(im._host_of("https://api.example.test:443/x"), "api.example.test")
        self.assertEqual(im._host_of("Api.Example.Test"), "api.example.test")
        self.assertEqual(im._host_of(""), "")

    def test_split_tech(self):
        self.assertEqual(im._split_tech("Next.js 14.1.0"), ("Next.js", "14.1.0"))
        self.assertEqual(im._split_tech("nginx"), ("nginx", ""))


if __name__ == "__main__":
    unittest.main()
