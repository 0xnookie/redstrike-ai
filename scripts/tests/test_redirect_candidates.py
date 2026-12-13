#!/usr/bin/env python3
"""
Unit tests for scripts/redirect_candidates.py -- the value-aware open-redirect candidate harvester.

Guarantee under test: a param that carries an absolute-URL value on a concrete route is recovered as a
redirect lead whether it is flagged by its NAME (ci_scope catalog) or by its VALUE (the structural URL
heuristic the catalog alone misses), de-scoped to the host it lives on, with operator-surfaced leads
treated as first-class. Stdlib only.
"""
import json
import pathlib
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
sys.path.insert(0, str(SCRIPTS))

import redirect_candidates as rc  # noqa: E402


class ValueHeuristic(unittest.TestCase):
    def test_structural_url_markers_flag(self):
        for v in ("https://evil.example", "http://evil.example", "//evil.example", "/\\evil.example",
                  "\\\\evil.example", "https:/evil.example", "https:evil.example",
                  "%2f%2fevil.example", "%5cevil.example", "https%3A%2F%2Fevil.example",
                  "ftp://evil.example", "ws://evil.example"):
            self.assertTrue(rc.value_is_urlish(v)[0], v)

    def test_dangerous_schemes_flag_with_hint(self):
        self.assertEqual(rc.value_is_urlish("javascript:alert(1)")[2], "javascript")
        self.assertEqual(rc.value_is_urlish("data:text/html,x")[2], "data")

    def test_benign_values_do_not_trip(self):
        for v in ("search", "report.json", "42", "", "en-US", "a b c", "true"):
            self.assertFalse(rc.value_is_urlish(v)[0], v)


class ClassifyParam(unittest.TestCase):
    def test_operator_katana_url_flagged_by_name_and_value(self):
        c = rc.classify_param("url", "https%3A%2F%2Fevil.example%2F")
        self.assertIsNotNone(c)
        self.assertIn("name", c["reasons"])
        self.assertTrue(any(r.startswith("value:") for r in c["reasons"]))

    def test_odd_named_param_caught_by_value_alone(self):
        # ci_scope's name catalog has no `x`; the value heuristic must still catch it.
        self.assertIsNotNone(rc.classify_param("x", "https://evil.example"))
        self.assertIsNone(rc.classify_param("x", "search"))

    def test_scope_host_value_needs_scope(self):
        self.assertIsNotNone(rc.classify_param("foo", "app.target.com/n", scope_domains=["target.com"]))
        self.assertIsNone(rc.classify_param("foo", "app.target.com/n"))

    def test_client_scheme_hands_off_to_xss_dom(self):
        c = rc.classify_param("next", "javascript:alert(1)")
        self.assertEqual(c["mechanism_hint"], "client_side_scheme")
        self.assertIn("xss-dom", c["handoff"])


class HarvestAndJoin(unittest.TestCase):
    def test_rejoins_route_param_value_and_drops_noise(self):
        cands = rc.harvest([
            "https://www.example.com/go/launch?url=https%3A%2F%2Fevil.example%2F",
            "www.example.com/search?q=hello",                   # not redirect-ish -> dropped
            "https://www.example.com/go?r=//evil.example&x=1",  # odd name `r`, URL value -> candidate
        ])
        got = {(c["host"], c["route"], c["param"]) for c in cands}
        self.assertIn(("www.example.com", "/go/launch", "url"), got)
        self.assertIn(("www.example.com", "/go", "r"), got)
        self.assertFalse(any(c["param"] == "q" for c in cands))

    def test_scheme_less_url_resolves_host(self):
        # a scheme-less 'host/path?query' line must still yield its host (de-scoping depends on it)
        self.assertEqual(rc._split("www.example.com/go/x?url=//e"),
                         ("www.example.com", "/go/x", [("url", "//e")]))
        self.assertEqual(rc._split("/go/x?url=//e")[0], "")  # bare path -> no host

    def test_surface_items_are_host_less_params(self):
        cands = rc.harvest(["https://www.example.com/go/launch?url=https://x"])
        items = rc.to_surface_items(cands)
        self.assertIn("url@/go/launch", {it["value"] for it in items})
        self.assertTrue(all(it["kind"] == "param" for it in items))


class BuildDeScopes(unittest.TestCase):
    def test_build_drops_out_of_scope_host_and_reads_leads(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            cd = eng / "content-discovery"
            cd.mkdir()
            (eng / "scope.yaml").write_text(
                "in_scope:\n  domains:\n    - www.example.com\nout_of_scope:\n  domains:\n    - '*.example.com'\n")
            cd.joinpath("crawl.txt").write_text(
                "https://www.example.com/go/launch?url=https%3A%2F%2Fext%2F\n"
                "https://evil-oos.example/go?r=//attacker\n")
            cd.joinpath("redirect_leads.txt").write_text(
                "https://www.example.com/go/open?target=https://x.test\n")
            res = rc.build(eng, [], [])
            hosts = {c["host"] for c in res["candidates"]}
            self.assertEqual(hosts, {"www.example.com"})  # OOS host dropped
            params = {(c["route"], c["param"]) for c in res["candidates"]}
            self.assertIn(("/go/launch", "url"), params)
            self.assertIn(("/go/open", "target"), params)  # operator lead ingested


class SelfTest(unittest.TestCase):
    def test_module_selftest_passes(self):
        rc.selftest()  # raises on failure


if __name__ == "__main__":
    unittest.main(verbosity=2)
