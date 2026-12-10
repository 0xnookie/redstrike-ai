#!/usr/bin/env python3
"""
Unit tests for scripts/scan_import.py -- the STATIC offline-scanner importer (nmap -oX / nuclei -jsonl /
httpx -json / ffuf JSON) and its fold-in into the surface-coverage ledger.

Guarantees under test:
  * each format autodetects + parses to {endpoints, hosts, leads} using ONLY typed fields;
  * redaction is applied on import (the SAME `redact_text` choke point as the proxy-context export) --
    a token in a nuclei matched-at URL never lands in the written surface/leads;
  * a scanner match is an UNVERIFIED lead (verified:false), never a finding;
  * re-importing the same scan is idempotent (surface union + lead merge add no duplicates);
  * surface.load_recon_surfaces folds the imported endpoints in as discovered_by="scan-import" surface.

Stdlib only, runnable as `python test_scan_import.py` (the CI convention).
"""
import json
import pathlib
import sys
import tempfile
import unittest
from pathlib import Path

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
sys.path.insert(0, str(SCRIPTS))

import scan_import as si  # noqa: E402
import surface as sf  # noqa: E402


class SelfTest(unittest.TestCase):
    def test_module_selftest(self):
        si.selftest()  # raises on any failure


class Detect(unittest.TestCase):
    def test_autodetect(self):
        self.assertEqual(si.detect_format(si._SAMPLE_NMAP), "nmap")
        self.assertEqual(si.detect_format(si._SAMPLE_NUCLEI), "nuclei")
        self.assertEqual(si.detect_format(si._SAMPLE_HTTPX), "httpx")
        self.assertEqual(si.detect_format(si._SAMPLE_FFUF), "ffuf")

    def test_doctype_rejected(self):
        with self.assertRaises(ValueError):
            si.parse_nmap_xml('<!DOCTYPE x [<!ENTITY e "y">]><nmaprun></nmaprun>')

    def test_unknown_rejected(self):
        for bad in ("", "random text", "<notnmap/>"):
            with self.assertRaises(ValueError):
                si.detect_format(bad)


class Redaction(unittest.TestCase):
    def test_token_in_nuclei_url_is_redacted(self):
        out = si.normalize(si._SAMPLE_NUCLEI)
        blob = json.dumps(out)
        self.assertNotIn("SECRET123456789abcdef", blob)
        self.assertIn("[REDACTED", blob)


class LeadsAreUnverified(unittest.TestCase):
    def test_merge_stamps_unverified_and_ids(self):
        parsed = si.normalize(si._SAMPLE_NUCLEI)
        merged, added = si.merge_leads([], parsed["leads"])
        self.assertEqual(added, 2)
        self.assertTrue(all(m["verified"] is False for m in merged))
        self.assertTrue(all(m["id"].startswith("lead-") for m in merged))
        # idempotent: a second merge of the same leads adds nothing
        _, added2 = si.merge_leads(merged, parsed["leads"])
        self.assertEqual(added2, 0)


class ImportAndFold(unittest.TestCase):
    def test_import_writes_surface_and_leads_idempotently(self):
        with tempfile.TemporaryDirectory() as d:
            eng = Path(d)
            scan = eng / "nuclei.jsonl"
            scan.write_text(si._SAMPLE_NUCLEI, encoding="utf-8")
            r1 = si.import_scan(str(scan), eng, engagement_id="eng")
            self.assertEqual(r1["format"], "nuclei")
            self.assertEqual(r1["leads_added"], 2)
            self.assertTrue((eng / "recon-import" / "scan_surface.json").is_file())
            self.assertTrue((eng / "recon-import" / "scan_leads.jsonl").is_file())
            # re-import is idempotent: no new leads, same endpoint count
            r2 = si.import_scan(str(scan), eng, engagement_id="eng")
            self.assertEqual(r2["leads_added"], 0)
            self.assertEqual(r1["endpoints"], r2["endpoints"])

    def test_imported_surface_folds_into_ledger(self):
        with tempfile.TemporaryDirectory() as d:
            eng = Path(d)
            scan = eng / "ffuf.json"
            scan.write_text(si._SAMPLE_FFUF, encoding="utf-8")
            si.import_scan(str(scan), eng, engagement_id="eng")
            items = sf.load_recon_surfaces(eng)
            eps = {it["value"] for it in items if it["kind"] == "endpoint"}
            by = {it["value"]: it["discovered_by"] for it in items if it["kind"] == "endpoint"}
            self.assertIn("/admin", eps)
            self.assertIn("/backup.zip", eps)
            self.assertEqual(by.get("/admin"), "scan-import")


if __name__ == "__main__":
    unittest.main()
