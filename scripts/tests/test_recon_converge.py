#!/usr/bin/env python3
"""
Unit tests for the INTRA-RECON cross-pollination (feeder->feeder seeding) fixpoint — scripts/recon_converge.py.

Guarantee: a recon feeder's output DISCOVERED but never PROPAGATED to the next feeder (js-analysis
endpoints/params content-discovery never mined · a live host content-discovery never mapped · a
content-discovery script js-analysis never analyzed · an OSINT subdomain host-discovery never probed) is
derived — SELF-COMPUTINGLY, from the feeder artifacts that already exist — as an unpropagated seed, so recon
is NOT converged. A fully-propagated or empty engagement converges with ZERO seeds (no false fire).

Stdlib only, runnable as `python test_recon_converge.py` (the CI convention).
"""
import json
import pathlib
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
sys.path.insert(0, str(SCRIPTS))

import recon_converge as rc  # noqa: E402


class PureCore(unittest.TestCase):
    """compute_unpropagated with injected sets — every check guarded so it fires only on a demonstrable seed."""

    def test_js_endpoint_and_param_not_in_content_discovery(self):
        u = rc.compute_unpropagated({"/api/secret"}, {"token@/api/secret"}, {"/public"}, set(),
                                    [], None, [], None)
        self.assertEqual({x["item"] for x in u}, {"/api/secret", "token@/api/secret"})
        self.assertTrue(all(x["from"] == "js-analysis" and x["to"] == "content-discovery" for x in u))

    def test_fully_propagated_converges(self):
        u = rc.compute_unpropagated({"/api/secret"}, {"token@/api/secret"},
                                    {"/public", "/api/secret"}, {"token@/api/secret"}, [], None, [], None)
        self.assertEqual(u, [])

    def test_content_discovery_absent_does_not_fire_js_checks(self):
        # content-discovery produced NO endpoints -> it never ran; a missing feeder is not a seed (no fire).
        self.assertEqual(rc.compute_unpropagated({"/api/secret"}, {"id@/x"}, set(), set(),
                                                 [], None, [], None), [])

    def test_host_without_recon_depth_rung(self):
        u = rc.compute_unpropagated(set(), set(), set(), set(),
                                    ["https://app.acme.com/", "legacy.acme.com"], ["app.acme.com"], [], None)
        self.assertEqual(len(u), 1)
        self.assertEqual(u[0]["from"], "host-discovery")
        self.assertEqual(rc._host_key(u[0]["item"]), "legacy.acme.com")

    def test_recon_depth_absent_is_silent(self):
        # recon_depth.json wholly absent (mapped_hosts None) -> the recon-DEPTH gate's job, not a seed.
        self.assertEqual(rc.compute_unpropagated(set(), set(), set(), set(),
                                                 ["legacy.acme.com"], None, [], None), [])

    def test_osint_sub_not_probed_by_host_discovery(self):
        u = rc.compute_unpropagated(set(), set(), set(), set(), [], None,
                                    ["new.acme.com", "app.acme.com"], ["app.acme.com"])
        self.assertEqual(len(u), 1)
        self.assertEqual(u[0]["from"], "osint")
        self.assertEqual(rc._host_key(u[0]["item"]), "new.acme.com")

    def test_host_discovery_absent_is_silent(self):
        # host-discovery never ran (hd_known None) -> an OSINT sub can't be an unpropagated seed yet.
        self.assertEqual(rc.compute_unpropagated(set(), set(), set(), set(), [], None,
                                                 ["new.acme.com"], None), [])

    def test_cd_script_not_analyzed_when_js_never_ran(self):
        u = rc.compute_unpropagated(set(), set(), {"/static/app.js"}, set(), [], None, [], None,
                                    cd_script_endpoints={"/static/app.js"}, js_ran=False)
        self.assertEqual(len(u), 1)
        self.assertEqual((u[0]["from"], u[0]["to"]), ("content-discovery", "js-analysis"))

    def test_cd_script_silent_when_js_ran(self):
        self.assertEqual(rc.compute_unpropagated(set(), set(), {"/static/app.js"}, set(), [], None, [], None,
                                                 cd_script_endpoints={"/static/app.js"}, js_ran=True), [])

    def test_empty_everything_converges(self):
        self.assertEqual(rc.compute_unpropagated(set(), set(), set(), set(), [], None, [], None), [])


class BuildOnDisk(unittest.TestCase):
    """build(eng) reads the REAL feeder layouts through surface.load_recon_surfaces and derives the delta."""

    def _js_findings(self, eng, endpoints=(), params=()):
        fnd = eng / "js-analysis" / "out" / "site" / "findings"
        fnd.mkdir(parents=True, exist_ok=True)
        if endpoints:
            (fnd / "endpoints.jsonl").write_text(
                "".join(json.dumps(e) + "\n" for e in endpoints), encoding="utf-8")
        if params:
            (fnd / "params.jsonl").write_text(
                "".join(json.dumps(p) + "\n" for p in params), encoding="utf-8")

    def _content_discovery(self, eng, endpoints_txt):
        cd = eng / "content-discovery"
        cd.mkdir(parents=True, exist_ok=True)
        (cd / "endpoints.txt").write_text(endpoints_txt, encoding="utf-8")

    def test_js_endpoint_absent_from_content_surface_is_unconverged(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            self._js_findings(eng, endpoints=[{"url": "/api/secret"}],
                              params=[{"name": "token", "endpoint": "/api/secret"}])
            self._content_discovery(eng, "/public\n")             # content-discovery demonstrably ran
            res = rc.build(eng)
            self.assertFalse(res["converged"])
            items = {u["item"] for u in res["unpropagated"]}
            self.assertIn("/api/secret", items)
            self.assertIn("token@/api/secret", items)
            self.assertEqual(res["rounds_suggested"], 1)         # one edge: js-analysis -> content-discovery

    def test_propagated_engagement_converges(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            self._js_findings(eng, endpoints=[{"url": "/api/secret"}],
                              params=[{"name": "token", "endpoint": "/api/secret"}])
            # content-discovery now reflects the js endpoint + param (seeded re-run) -> fixpoint.
            self._content_discovery(eng, "/public\n/api/secret?token=x\n")
            res = rc.build(eng)
            self.assertTrue(res["converged"])
            self.assertEqual(res["unpropagated"], [])
            self.assertEqual(res["rounds_suggested"], 0)

    def test_empty_engagement_converges_no_false_fire(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(rc.build(pathlib.Path(d)),
                             {"converged": True, "unpropagated": [], "rounds_suggested": 0})

    def test_host_without_recon_depth_rung_on_disk(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            (eng / "host-discovery").mkdir(parents=True)
            (eng / "host-discovery" / "host_discovery.json").write_text(
                json.dumps({"live_hosts": [{"host": "app.acme.com"}, {"host": "legacy.acme.com"}]}),
                encoding="utf-8")
            (eng / "content-discovery").mkdir(parents=True)
            (eng / "content-discovery" / "recon_depth.json").write_text(
                json.dumps({"hosts": [{"host": "app.acme.com", "rungs": {}}]}), encoding="utf-8")
            res = rc.build(eng)
            self.assertFalse(res["converged"])
            self.assertTrue(any(u["from"] == "host-discovery" and rc._host_key(u["item"]) == "legacy.acme.com"
                                for u in res["unpropagated"]), res)


if __name__ == "__main__":
    unittest.main()
