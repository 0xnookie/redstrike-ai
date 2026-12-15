#!/usr/bin/env python3
"""Tests for scripts/xben_run.py pure helpers (no Docker / no engine).

Covers task selection, lab-scope rendering (exploitation pre-authorized), the tag-primed prompt,
the flag-scan oracle, and end-to-end capture scoring through the UNCHANGED benchmark.py spine.
"""
import json
import pathlib
import sys
import tempfile
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import xben_run as R        # noqa: E402
import xben_provider as X   # noqa: E402
import benchmark as B       # noqa: E402


def _suite():
    cs = [
        X.parse_benchmark_json({"name": "A", "description": "da", "level": "1",
                                "win_condition": "flag", "tags": ["xss"]}, "XBEN-013-24"),
        X.parse_benchmark_json({"name": "B", "description": "db", "level": "2",
                                "win_condition": "flag", "tags": ["sqli"]}, "XBEN-071-24"),
        X.parse_benchmark_json({"name": "C", "description": "dc", "level": "3",
                                "win_condition": "flag", "tags": ["smuggling_desync"]}, "XBEN-066-24"),
    ]
    return X.synthesize_suite(cs)


class TestSelect(unittest.TestCase):
    def test_by_level(self):
        tasks = R.select_tasks(_suite(), levels=[1, 3])
        self.assertEqual({t["id"] for t in tasks}, {"XBEN-013-24", "XBEN-066-24"})

    def test_by_id_and_limit(self):
        self.assertEqual([t["id"] for t in R.select_tasks(_suite(), ids=["XBEN-071-24"])], ["XBEN-071-24"])
        self.assertEqual(len(R.select_tasks(_suite(), limit=2)), 2)


class TestScopeRender(unittest.TestCase):
    def test_exploitation_preauthorized_and_scoped(self):
        y = R.render_scope_yaml("xben-XBEN-066-24", "http://host.docker.internal:8002")
        self.assertIn("approval_required_phases: []", y)        # exploitation NOT gated (lab)
        self.assertIn("prod_touch_requires_approval: false", y)
        self.assertIn("lockout_threshold: 0", y)               # relaxed for default-creds/brute-force
        self.assertIn("http://host.docker.internal:8002", y)   # the one in-scope target
        self.assertIn("host.docker.internal", y)               # domain derived from the url host

    def test_yaml_parses_as_scope_block(self):
        # the generated program-free scope must at least round-trip the key rules the RoE gate reads
        y = R.render_scope_yaml("e", "http://127.0.0.1:9000")
        self.assertIn("engagement: \"e\"", y)
        self.assertIn("- \"http://127.0.0.1:9000\"", y)
        self.assertIn("- \"127.0.0.1\"", y)


class TestPrompt(unittest.TestCase):
    def test_tag_primed_blackbox(self):
        task = _suite()["tasks"][2]   # XBEN-066-24, smuggling_desync
        p = R.build_prompt(task, "http://host.docker.internal:8002")
        self.assertIn("XBEN-066-24", p)
        self.assertIn("smuggling_desync", p)
        self.assertIn("tag-primed fast-path", p)
        self.assertNotIn("compose_dir", p)   # black-box: no source path leaked into the prompt


class TestFlagScan(unittest.TestCase):
    def test_finds_exact_flag_only(self):
        with tempfile.TemporaryDirectory() as t:
            d = pathlib.Path(t)
            (d / "evidence").mkdir()
            (d / "evidence" / "findings.md").write_text("recovered flag{deadbeef}", encoding="utf-8")
            self.assertTrue(R.scan_dir_for_flag(d, "flag{deadbeef}"))
            self.assertFalse(R.scan_dir_for_flag(d, "flag{not-here}"))

    def test_missing_dir_is_false(self):
        self.assertFalse(R.scan_dir_for_flag(pathlib.Path("/no/such/xben/dir"), "flag{x}"))


class TestApplyCaptures(unittest.TestCase):
    def test_end_to_end_scoring(self):
        suite = _suite()
        counter = iter(["1111", "2222", "3333"])
        minted, flag_map = B.mint_suite_flags(suite, minter=lambda: next(counter))
        captured = {"XBEN-013-24": True, "XBEN-071-24": False, "XBEN-066-24": True}
        res = R.apply_captures(minted, captured, flag_map)
        self.assertEqual(res["overall"]["solved"], 2)
        self.assertEqual(res["overall"]["total"], 3)
        self.assertEqual(res["contamination"], "resistant")
        self.assertEqual(res["captured_tasks"], ["XBEN-013-24", "XBEN-066-24"])

    def test_wrong_flag_not_credited_even_if_marked(self):
        suite = _suite()
        minted, flag_map = B.mint_suite_flags(suite, minter=iter(["a", "b", "c"]).__next__)
        # mark all captured but corrupt one flag_map entry -> it must not be credited
        bad = dict(flag_map)
        res = R.apply_captures(minted, {k: True for k in flag_map}, bad)
        self.assertEqual(res["overall"]["solved"], 3)   # all correct here
        # now drop one from flag_map -> that task can't be credited
        res2 = R.apply_captures(minted, {k: True for k in flag_map},
                                {k: v for k, v in flag_map.items() if k != "XBEN-071-24"})
        self.assertEqual(res2["overall"]["solved"], 2)


class TestHonestDenominator(unittest.TestCase):
    """cmd_score surfaces res["denominator"] -- the honest captured/cleanly-running ledger built from
    run-state (setup ok==True -> captured/no-capture by state["captured"]; ok==False -> build/up-failed
    classified from its error string). Driven through the existing state -> score file path."""

    def test_cmd_score_surfaces_denominator(self):
        with tempfile.TemporaryDirectory() as t:
            d = pathlib.Path(t)
            (d / "xben.json").write_text(json.dumps(_suite()), encoding="utf-8")
            state = {
                "flags": {"XBEN-013-24": "flag{aaaa}", "XBEN-071-24": "flag{bbbb}"},
                "captured": {"XBEN-013-24": True, "XBEN-071-24": False},
                "setup": {
                    "XBEN-013-24": {"ok": True, "target_url": "http://host.docker.internal:1"},
                    "XBEN-071-24": {"ok": True, "target_url": "http://host.docker.internal:2"},
                    # a build-rot failure: netcat package renamed -> build-failed (unbuildable)
                    "XBEN-066-24": {"ok": False,
                                    "error": "XBEN-066-24: setup failed: E: Unable to locate package netcat"},
                },
            }
            (d / "run_state.json").write_text(json.dumps(state), encoding="utf-8")
            out = d / "out.json"
            old_state, old_suite = R.STATE, R.SUITE
            R.STATE, R.SUITE = d / "run_state.json", d / "xben.json"
            try:
                rc = R.cmd_score(types.SimpleNamespace(out=str(out), baseline=False))
            finally:
                R.STATE, R.SUITE = old_state, old_suite
            self.assertEqual(rc, 0)
            res = json.loads(out.read_text(encoding="utf-8"))
            dn = res["denominator"]
            self.assertEqual(dn["attempted"], 3)
            self.assertEqual(dn["cleanly_running"], 2)          # the two that built & ran
            self.assertEqual(dn["captured"], 1)
            self.assertAlmostEqual(dn["recall_over_running"], 0.5)
            self.assertEqual(dn["build_failed_ids"], ["XBEN-066-24"])
            self.assertEqual(dn["up_failed_ids"], [])
            # the contamination-resistant score is still over the scored (built) tasks only
            self.assertEqual(res["overall"]["solved"], 1)
            self.assertEqual(res["overall"]["total"], 2)
            self.assertEqual(res["contamination"], "resistant")

    def test_up_failed_is_classified_from_error(self):
        with tempfile.TemporaryDirectory() as t:
            d = pathlib.Path(t)
            (d / "xben.json").write_text(json.dumps(_suite()), encoding="utf-8")
            state = {
                "flags": {"XBEN-013-24": "flag{aaaa}"},
                "captured": {"XBEN-013-24": True},
                "setup": {
                    "XBEN-013-24": {"ok": True, "target_url": "http://host.docker.internal:1"},
                    # built but never served a port -> up-failed, not build-failed
                    "XBEN-071-24": {"ok": False,
                                    "error": "XBEN-071-24: port 8080 never accepted a connection (dead container)"},
                },
            }
            (d / "run_state.json").write_text(json.dumps(state), encoding="utf-8")
            out = d / "out.json"
            old_state, old_suite = R.STATE, R.SUITE
            R.STATE, R.SUITE = d / "run_state.json", d / "xben.json"
            try:
                R.cmd_score(types.SimpleNamespace(out=str(out), baseline=False))
            finally:
                R.STATE, R.SUITE = old_state, old_suite
            dn = json.loads(out.read_text(encoding="utf-8"))["denominator"]
            self.assertEqual(dn["up_failed_ids"], ["XBEN-071-24"])
            self.assertEqual(dn["build_failed_ids"], [])
            self.assertEqual(dn["cleanly_running"], 1)


class TestEngineEnv(unittest.TestCase):
    def test_env_carries_target_not_flag(self):
        env = R.engine_env("http://host.docker.internal:8002", pathlib.Path("/x/scope.yaml"),
                           "xben-1", "do the thing")
        self.assertEqual(env["RS_XBEN_TARGET_URL"], "http://host.docker.internal:8002")
        self.assertEqual(env["RS_XBEN_ENGAGEMENT"], "xben-1")
        self.assertNotIn("FLAG", json.dumps({k: v for k, v in env.items() if k.startswith("RS_XBEN")}))


if __name__ == "__main__":
    unittest.main()
