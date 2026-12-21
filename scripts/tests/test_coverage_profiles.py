#!/usr/bin/env python3
"""P1.2 adaptive coverage profiles (full default vs ctf single-objective mode)."""
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
sys.path.insert(0, str(SCRIPTS))

import coverage as cov  # noqa: E402


class TestCoverageProfiles(unittest.TestCase):
    def test_full_profile_is_unchanged(self):
        m = cov.load_map()
        led = cov.plan(m, None, {"web"})
        self.assertNotIn("coverage_profile", led)
        self.assertEqual(sum(1 for c in led["categories"] if c["status"] == "pending") > 20, True)
        # empty/full explicit are no-ops
        self.assertIs(cov.apply_coverage_profile(led, "full"), led)
        self.assertIs(cov.apply_coverage_profile(led, ""), led)

    def test_ctf_profile_skips_pending_with_reason_and_records_scope(self):
        m = cov.load_map()
        led = cov.plan(m, None, {"web"}, profile="ctf")
        self.assertEqual(led["coverage_profile"], "ctf")
        self.assertTrue(led["explicit_operator_scope"])
        self.assertEqual(led["scope_provenance"]["source"], "coverage-profile")
        web = [c for c in led["categories"] if c["phase"] == "web"]
        self.assertTrue(web)
        self.assertTrue(all(c["status"] == "skipped" for c in web))
        self.assertTrue(all("ctf" in c["reason"].lower() for c in web))
        # capability pipeline stages are not pending -> left as pipeline
        cap = [c for c in led["categories"] if c["phase"] == "capability"]
        self.assertTrue(all(c["status"] == "pipeline" for c in cap))

    def test_ctf_ledger_validates_without_pending_gaps(self):
        m = cov.load_map()
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            led = cov.plan(m, None, {"web"}, eng.name, profile="ctf")
            (eng / cov.LEDGER_NAME).write_text(json.dumps(led), encoding="utf-8")
            ok, lines, msgs = cov.validate(eng, m)
            self.assertTrue(ok, msgs)

    def test_unknown_profile_raises(self):
        with self.assertRaises(ValueError):
            cov.apply_coverage_profile({"categories": []}, "turbo")

    def test_cli_set_profile_applies_to_existing_ledger(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            m = cov.load_map()
            led = cov.plan(m, None, {"web"}, eng.name)
            (eng / cov.LEDGER_NAME).write_text(json.dumps(led), encoding="utf-8")
            r = subprocess.run([sys.executable, str(SCRIPTS / "coverage.py"), "--set-profile", "ctf",
                                "--engagement", str(eng), "--json"], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            back = json.loads((eng / cov.LEDGER_NAME).read_text(encoding="utf-8"))
            self.assertEqual(back["coverage_profile"], "ctf")
            self.assertTrue(back["explicit_operator_scope"])
            self.assertTrue(all(c["status"] != "pending" for c in back["categories"]
                                if c["phase"] == "web"))
            # --plan --profile ctf directly also produces the profile
            r2 = subprocess.run([sys.executable, str(SCRIPTS / "coverage.py"), "--plan", "--profile", "ctf",
                                 "--engagement", str(eng), "--json"], capture_output=True, text=True)
            self.assertEqual(r2.returncode, 0, r2.stderr)
            self.assertEqual(json.loads(r2.stdout)["coverage_profile"], "ctf")


if __name__ == "__main__":
    unittest.main()
