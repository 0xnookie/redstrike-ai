#!/usr/bin/env python3
"""redirect_matrix.py tests -- open-redirect / return_to bypass matrix generator."""
import io
import json
import pathlib
import sys
import unittest
from contextlib import redirect_stdout, redirect_stderr

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
sys.path.insert(0, str(SCRIPTS))

import redirect_matrix as rm  # noqa: E402


class TestFamilies(unittest.TestCase):
    def test_core_families_present(self):
        res = rm.build_matrix("https://app.example.com/login", "returnTo")
        labels = {c["label"] for c in res["cases"]}
        for e in ("absolute", "scheme-relative", "triple-slash", "backslash", "encoded-slashes",
                  "userinfo-at", "host-in-path", "subdomain-label", "missing-dot", "scheme-downgrade"):
            self.assertIn(e, labels)

    def test_client_and_crlf_excluded_by_default(self):
        labels = {c["label"] for c in rm.build_matrix("https://h/x", "u")["cases"]}
        self.assertNotIn("js-scheme", labels)
        self.assertNotIn("crlf-header-canary", labels)

    def test_opt_ins_add_families_with_mechanism(self):
        res = rm.build_matrix("https://h/x", "u", include_client=True, include_crlf=True)
        mech = {c["label"]: c["mechanism"] for c in res["cases"]}
        self.assertEqual(mech.get("js-scheme"), rm.MECH_CLIENT)
        self.assertEqual(mech.get("data-scheme"), rm.MECH_CLIENT)
        self.assertEqual(mech.get("crlf-header-canary"), rm.MECH_CRLF)

    def test_allowlist_flag(self):
        res = rm.build_matrix("https://app.example.com/x", "u")
        byp = {c["label"] for c in res["cases"] if c["bypasses_allowlist"]}
        self.assertIn("userinfo-at", byp)
        self.assertNotIn("absolute", byp)


class TestQueryInjection(unittest.TestCase):
    def test_raw_value_and_preserves_existing(self):
        res = rm.build_matrix("https://app.example.com/login?next=/home", "returnTo")
        c = next(c for c in res["cases"] if c["label"] == "scheme-relative")
        self.assertEqual(c["test_url"],
                         "https://app.example.com/login?next=/home&returnTo=//evil.example")

    def test_replaces_same_named_param(self):
        res = rm.build_matrix("https://h/x?returnTo=orig", "returnTo")
        c = next(c for c in res["cases"] if c["label"] == "absolute")
        self.assertEqual(c["test_url"].count("returnTo="), 1)
        self.assertNotIn("orig", c["test_url"])

    def test_userinfo_embeds_legit_host(self):
        res = rm.build_matrix("https://app.example.com/x", "u", attacker="evil.example")
        c = next(c for c in res["cases"] if c["label"] == "userinfo-at")
        self.assertEqual(c["payload"], "https://app.example.com@evil.example/")

    def test_explicit_legit_host(self):
        res = rm.build_matrix("https://proxy/x", "u", legit="trusted.example")
        c = next(c for c in res["cases"] if c["label"] == "subdomain-label")
        self.assertEqual(c["payload"], "https://trusted.example.evil.example/")


class TestPlacements(unittest.TestCase):
    def test_header_and_cookie_directives(self):
        res = rm.build_matrix("https://h/x", "returnTo", placements=("header", "cookie"),
                              header_name="X-Return-To", cookie_name="rt")
        hdr = next(c for c in res["cases"] if c["placement"] == "header" and c["label"] == "absolute")
        self.assertEqual(hdr["header"], "X-Return-To: https://evil.example")
        self.assertNotIn("test_url", hdr)
        ck = next(c for c in res["cases"] if c["placement"] == "cookie" and c["label"] == "absolute")
        self.assertEqual(ck["cookie"], "rt=https://evil.example")

    def test_path_placement(self):
        res = rm.build_matrix("https://h/go", "u", placements=("path",))
        c = next(c for c in res["cases"] if c["label"] == "scheme-relative")
        self.assertTrue(c["test_url"].startswith("https://h/go/"))

    def test_all_placements_multiply(self):
        q = rm.build_matrix("https://h/x", "u", placements=("query",))["case_count"]
        allp = rm.build_matrix("https://h/x", "u", placements=rm._ALL_PLACEMENTS)["case_count"]
        self.assertEqual(allp, 4 * q)

    def test_relative_url_rejected(self):
        with self.assertRaises(ValueError):
            rm.build_matrix("/relative", "u")


class TestCli(unittest.TestCase):
    def test_json(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = rm.main(["--url", "https://app.example.com/login", "--param", "returnTo", "--json"])
        self.assertEqual(rc, 0)
        obj = json.loads(buf.getvalue())
        self.assertEqual(obj["param"], "returnTo")
        self.assertEqual(obj["record_schema"], rm.RECORD_SCHEMA)
        self.assertTrue(obj["case_count"] > 0)

    def test_all_placement_flag(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = rm.main(["--url", "https://h/x", "--placement", "all", "--json"])
        self.assertEqual(rc, 0)
        self.assertEqual(set(json.loads(buf.getvalue())["placements"]), set(rm._ALL_PLACEMENTS))

    def test_requires_url(self):
        with redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                rm.main(["--param", "u"])

    def test_selftest(self):
        with redirect_stdout(io.StringIO()):
            self.assertEqual(rm.selftest(), 0)


if __name__ == "__main__":
    unittest.main()
