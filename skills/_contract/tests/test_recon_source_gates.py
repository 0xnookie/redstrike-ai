#!/usr/bin/env python3
"""
Gate coverage for the recon-completeness spine (G1 + G2) in verify_completion.py:
  * _recon_source_errors              — per-SOURCE OSINT / host-discovery execution provenance (the
                                        false-green PARTIAL-failure floor), armed identically to
                                        _recon_depth_errors.
  * _subdomain_reconciliation_errors  — cross-feeder subdomain reconciliation (the ledger leak).

Both reuse the deterministic engine in scripts/recall_audit.py, HARD-fail only once the gates ARM (a report
present, or findings + a terminal run), and fold into validate_engagement's pass verdict + JSON payload.

Stdlib only, runnable as `python test_recon_source_gates.py` (the CI convention).
"""
import contextlib
import io
import json
import pathlib
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve()
CONTRACT = HERE.parents[1]                 # skills/_contract
REPO = HERE.parents[3]                     # repo root
sys.path.insert(0, str(CONTRACT))
sys.path.insert(0, str(REPO / "scripts"))

import verify_completion as vc  # noqa: E402


FULL_HD = {
    "subdomain_enum": {"ran": True, "result_count": 9,
                       "args_fingerprint": {"wordlist_size": 100000, "resolver_count": 50}},
    "dns_resolve": {"ran": True, "result_count": 9},
    "http_probe": {"ran": True, "result_count": 6},
    "port_scan": {"ran": True, "result_count": 4},
}


def _full_osint():
    import recall_audit as ra
    return {s: {"ran": True, "result_count": 7} for s in ra.OSINT_SOURCES}


def _report(eng):
    (eng / "report").mkdir(parents=True, exist_ok=True)
    (eng / "report" / "findings_consolidated.json").write_text(
        json.dumps({"engagement": "acme-2026", "findings": []}), encoding="utf-8")


def _host_discovery(eng, *, live=("app.acme.com",), subdomains=None, out_of_scope=None, hd_prov=None):
    (eng / "host-discovery").mkdir(parents=True, exist_ok=True)
    doc = {"live_hosts": [{"host": h} for h in live]}
    if subdomains is not None:
        doc["subdomains"] = subdomains
    if out_of_scope is not None:
        doc["out_of_scope"] = out_of_scope
    (eng / "host-discovery" / "host_discovery.json").write_text(json.dumps(doc), encoding="utf-8")
    if hd_prov is not None:
        (eng / "host-discovery" / "source_provenance.json").write_text(
            json.dumps({"host_discovery": hd_prov, "apex_registered": True}), encoding="utf-8")


def _osint_prov(eng, osint):
    (eng / "osint").mkdir(parents=True, exist_ok=True)
    (eng / "osint" / "source_provenance.json").write_text(
        json.dumps({"osint": osint, "apex_registered": True}), encoding="utf-8")


class ReconSourceGate(unittest.TestCase):
    def test_silent_before_gates_arm(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            _host_discovery(eng)                      # live host, no provenance, but NO report -> not armed
            self.assertEqual(vc._recon_source_errors(eng), [])

    def test_no_recon_is_silent(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            _report(eng)                              # armed, but no osint / host_discovery at all
            self.assertEqual(vc._recon_source_errors(eng), [])

    def test_missing_provenance_with_live_host_fails(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            _host_discovery(eng)                      # live host, NO source_provenance declared
            _report(eng)
            errs = vc._recon_source_errors(eng)
            self.assertTrue(errs)
            self.assertIn("recon-source gate", errs[0])

    def test_suspicious_empty_source_fails(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            _host_discovery(eng, hd_prov=FULL_HD)
            _osint_prov(eng, {**_full_osint(), "ct_transparency": {"ran": True, "result_count": 0}})
            _report(eng)
            errs = vc._recon_source_errors(eng)
            self.assertTrue(any("ct_transparency" in e for e in errs), errs)

    def test_full_provenance_passes(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            _host_discovery(eng, hd_prov=FULL_HD)
            _osint_prov(eng, _full_osint())
            _report(eng)
            self.assertEqual(vc._recon_source_errors(eng), [])

    def test_blocker_satisfies(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            hd = {**FULL_HD, "port_scan": {"ran": False, "blocker": "scope forbids port scanning"}}
            _host_discovery(eng, hd_prov=hd)
            _osint_prov(eng, _full_osint())
            _report(eng)
            self.assertEqual(vc._recon_source_errors(eng), [])


class SubdomainReconciliationGate(unittest.TestCase):
    def test_silent_before_gates_arm(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            _host_discovery(eng, subdomains=["orphan.acme.com"])   # not armed (no report)
            self.assertEqual(vc._subdomain_reconciliation_errors(eng), [])

    def test_orphan_fails_once_armed(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            _host_discovery(eng, live=["app.acme.com"],
                            subdomains=["app.acme.com", "legacy.acme.com"], out_of_scope=[])
            _report(eng)
            errs = vc._subdomain_reconciliation_errors(eng)
            self.assertTrue(errs)
            self.assertIn("subdomain-reconciliation gate", errs[0])
            self.assertIn("legacy.acme.com", errs[0])

    def test_bucketed_passes(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            _host_discovery(eng, live=["app.acme.com"],
                            subdomains=["app.acme.com", "partner.acme.com"],
                            out_of_scope=["partner.acme.com"])
            _report(eng)
            self.assertEqual(vc._subdomain_reconciliation_errors(eng), [])

    def test_no_subdomains_is_silent(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            _host_discovery(eng, live=["app.acme.com"])   # no subdomains key
            _report(eng)
            self.assertEqual(vc._subdomain_reconciliation_errors(eng), [])


class FoldsIntoEngagementGate(unittest.TestCase):
    def test_payload_carries_the_new_gate_keys_and_fails(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            (eng / "scope.yaml").write_text("scope:\n  in:\n    - app.acme.com\n", encoding="utf-8")
            # a live host with no source_provenance + an orphan subdomain -> both new gates fire
            _host_discovery(eng, live=["app.acme.com"],
                            subdomains=["app.acme.com", "orphan.acme.com"], out_of_scope=[])
            _report(eng)
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                ok = vc.validate_engagement(eng, as_json=True)
            payload = json.loads(buf.getvalue())
            self.assertIn("recon_source_errors", payload)
            self.assertIn("subdomain_reconciliation_errors", payload)
            self.assertTrue(payload["recon_source_errors"])
            self.assertTrue(payload["subdomain_reconciliation_errors"])
            self.assertFalse(payload["pass"])
            self.assertFalse(ok)


if __name__ == "__main__":
    unittest.main()
