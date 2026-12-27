#!/usr/bin/env python3
"""
Unit tests for scripts/cve_applicable.py -- the deterministic CVE version-APPLICABILITY gate.

Guarantees locked here:
  * the range decision is REAL version-range semantics, not substring/LIKE (the schema's own example:
    3.5.0 is NOT in <3.4.0), across exact / bounded-AND / OR(||) / bare-version bands and zero-padding,
  * the comparator NEVER guesses an ordering -> the ONLY way to NOT_AFFECTED is a PROVABLY-false clause;
    anything undecidable (unpinned version, unparseable/empty range, ambiguous pre-release suffix) is
    UNKNOWN == an open-proof-gap (fail-closed -- the recall-safe verdict, never a silent drop),
  * `fixed_version` is a patch-gate that wins over an affected-range match, and decides the range-less
    "affected = everything before the fix" feed shape,
  * gate() PARTITIONS and never drops (affected + not_applicable + open_proof_gap == input count),
  * the CLI contract holds: --selftest exits 0; --check exits 0/4/3 for affected/not_affected/unknown;
    --gate --json emits the three buckets.

CI runs each scripts/tests/test_*.py standalone under `bash -e`; stdlib only, runnable as
`python test_cve_applicable.py`.
"""
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
sys.path.insert(0, str(SCRIPTS))

import cve_applicable as ca  # noqa: E402


class VersionParseCompare(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(ca.parse_version("1.2.3"), ((1, 2, 3), ""))
        self.assertEqual(ca.parse_version(" 6.4.2 "), ((6, 4, 2), ""))
        self.assertEqual(ca.parse_version("v2.4.58"), ((2, 4, 58), ""))      # go-style 'v'
        self.assertEqual(ca.parse_version("1.2.3+build7"), ((1, 2, 3), ""))  # build metadata ignored
        self.assertEqual(ca.parse_version("1.2.3-rc1"), ((1, 2, 3), "rc1"))
        for bad in (None, "", "abc", "latest", 123):
            self.assertIsNone(ca.parse_version(bad))

    def test_compare(self):
        pv = ca.parse_version
        self.assertEqual(ca.compare(pv("1.2"), pv("1.2.0")), 0)          # zero-pad equality
        self.assertEqual(ca.compare(pv("1.2.3"), pv("1.3.0")), -1)
        self.assertEqual(ca.compare(pv("2.0.0"), pv("1.9.9")), 1)
        self.assertEqual(ca.compare(pv("1.2.3"), pv("1.2.3-rc1")), 1)    # clean > pre-release
        self.assertEqual(ca.compare(pv("1.3.0-rc1"), pv("1.2.3")), 1)    # pre-release still after prior release
        self.assertIsNone(ca.compare(pv("1.2.3-a"), pv("1.2.3-b")))      # ambiguous suffix
        self.assertIsNone(ca.compare(pv("1.2.3"), None))                 # unparseable operand -> unknown


class Applicability(unittest.TestCase):
    def verdict(self, *a, **k):
        return ca.applicability(*a, **k)[0]

    def test_schema_example_range_not_substring(self):
        # the cve_kb schema's own example: 3.5.0 is NOT in <3.4.0 (a RANGE decision, not substring)
        self.assertEqual(self.verdict("3.5.0", "<3.4.0"), ca.NOT_AFFECTED)
        self.assertEqual(self.verdict("3.3.0", "<3.4.0"), ca.AFFECTED)

    def test_exact(self):
        self.assertEqual(self.verdict("6.4.2", "=6.4.2"), ca.AFFECTED)
        self.assertEqual(self.verdict("6.4.2", "==6.4.2"), ca.AFFECTED)
        self.assertEqual(self.verdict("6.4.3", "=6.4.2"), ca.NOT_AFFECTED)

    def test_bounded_and_band(self):
        self.assertEqual(self.verdict("4.17.20", ">=4.0.0 <4.17.21"), ca.AFFECTED)
        self.assertEqual(self.verdict("4.17.21", ">=4.0.0 <4.17.21"), ca.NOT_AFFECTED)
        self.assertEqual(self.verdict("3.9.0", ">=4.0.0 <4.17.21"), ca.NOT_AFFECTED)

    def test_or_bands(self):
        rng = "<1.0.0 || >=2.0.0"
        self.assertEqual(self.verdict("0.9.0", rng), ca.AFFECTED)
        self.assertEqual(self.verdict("2.5.0", rng), ca.AFFECTED)
        self.assertEqual(self.verdict("1.5.0", rng), ca.NOT_AFFECTED)

    def test_bare_version_band_is_exact(self):
        self.assertEqual(self.verdict("1.4.1", "1.4.1"), ca.AFFECTED)
        self.assertEqual(self.verdict("1.4.2", "1.4.1"), ca.NOT_AFFECTED)

    def test_zero_padding_across_bounds(self):
        self.assertEqual(self.verdict("1.2", ">=1.2.0"), ca.AFFECTED)
        self.assertEqual(self.verdict("1.2", ">1.2.0"), ca.NOT_AFFECTED)

    def test_fixed_version_patch_gate_wins(self):
        self.assertEqual(self.verdict("2.6.3", ">=2.0.0 <2.6.3", "2.6.3"), ca.NOT_AFFECTED)  # patched
        self.assertEqual(self.verdict("2.6.2", ">=2.0.0 <2.6.3", "2.6.3"), ca.AFFECTED)

    def test_fixed_version_only_decides_rangeless(self):
        self.assertEqual(self.verdict("1.0.0", "", "1.2.0"), ca.AFFECTED)      # < fixed
        self.assertEqual(self.verdict("1.3.0", "", "1.2.0"), ca.NOT_AFFECTED)  # >= fixed
        self.assertEqual(self.verdict("1.2.0", "", "1.2.0"), ca.NOT_AFFECTED)  # == fixed => patched

    def test_fail_closed_unknown(self):
        # every undecidable case is UNKNOWN (open-proof-gap), NEVER a silent not_affected
        self.assertEqual(self.verdict(None, "<3.4.0"), ca.UNKNOWN)          # version not pinned
        self.assertEqual(self.verdict("abc", "<3.4.0"), ca.UNKNOWN)         # version unparseable
        self.assertEqual(self.verdict("1.2.3", ""), ca.UNKNOWN)            # no range, no fixed
        self.assertEqual(self.verdict("1.2.3", "garbage!!"), ca.UNKNOWN)   # unparseable range
        self.assertEqual(self.verdict("1.2.3-beta", ">=1.2.3-alpha"), ca.UNKNOWN)  # ambiguous suffix
        # one undecidable clause + no provably-false clause => UNKNOWN, not AFFECTED
        self.assertEqual(self.verdict("1.2.3-beta", ">=1.0.0 <1.2.3-zzz"), ca.UNKNOWN)

    def test_reason_present(self):
        for ver, rng in (("3.3.0", "<3.4.0"), ("3.5.0", "<3.4.0"), (None, "<3.4.0")):
            _, reason = ca.applicability(ver, rng)
            self.assertTrue(isinstance(reason, str) and reason)


class GatePartition(unittest.TestCase):
    RECS = [
        {"cve": "CVE-A", "component": "jquery", "version": "3.4.1", "affected_range": ">=1.2.0 <3.5.0"},  # affected
        {"cve": "CVE-B", "component": "jquery", "version": "3.5.1", "affected_range": "<3.4.0"},          # not
        {"cve": "CVE-C", "component": "lodash", "affected_range": "<4.17.21"},                            # unknown (no ver)
        {"cve": "CVE-D", "component": "apache", "version": "2.4.58", "fixed_version": "2.4.60"},          # affected (<fixed)
    ]

    def test_partition_and_no_drop(self):
        g = ca.gate(self.RECS)
        self.assertEqual({r["cve"] for r in g["affected"]}, {"CVE-A", "CVE-D"})
        self.assertEqual([r["cve"] for r in g["not_applicable"]], ["CVE-B"])
        self.assertEqual([r["cve"] for r in g["open_proof_gap"]], ["CVE-C"])
        total = sum(len(v) for v in g.values())
        self.assertEqual(total, len(self.RECS), "gate must never drop a record")

    def test_classify_record_is_pure(self):
        rec = {"version": "3.5.0", "affected_range": "<3.4.0"}
        out = ca.classify_record(rec)
        self.assertEqual(out["applicable"], ca.NOT_AFFECTED)
        self.assertIn("applicable_reason", out)
        self.assertNotIn("applicable", rec, "classify_record must not mutate its input")


class CliContract(unittest.TestCase):
    def _run(self, *args, check=False):
        return subprocess.run([sys.executable, str(SCRIPTS / "cve_applicable.py"), *args],
                              capture_output=True, text=True, check=check)

    def test_selftest_exit0(self):
        self.assertEqual(self._run("--selftest").returncode, 0)

    def test_check_exit_codes(self):
        self.assertEqual(self._run("--check", "4.17.20", ">=4.0.0 <4.17.21").returncode, 0)   # affected
        self.assertEqual(self._run("--check", "3.5.0", "<3.4.0").returncode, 4)               # not_affected
        self.assertEqual(self._run("--check", "x", "<3.4.0").returncode, 3)                   # unknown

    def test_gate_json(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d) / "cves.json"
            p.write_text(json.dumps(GatePartition.RECS), encoding="utf-8")
            r = self._run("--gate", str(p), "--json")
            self.assertEqual(r.returncode, 0)
            out = json.loads(r.stdout)
            self.assertEqual(set(out), {"affected", "open_proof_gap", "not_applicable"})
            self.assertEqual(sum(len(v) for v in out.values()), len(GatePartition.RECS))


if __name__ == "__main__":
    unittest.main()
