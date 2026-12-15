#!/usr/bin/env python3
"""Tests for scripts/xben_provider.py -- the XBEN web-CTF benchmark adapter.

Stdlib + unittest only (CI runs each scripts/tests/test_*.py standalone). No Docker, no network:
the provider's PURE core (discovery, suite synthesis, port parsing, command construction) is exercised
directly, and the key correctness property -- that a synthesized suite scores through the UNCHANGED
benchmark.py spine (mint -> inject -> capture -> score) -- is proven offline by simulating a run.
"""
import json
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import xben_provider as X  # noqa: E402
import benchmark as B      # noqa: E402  (the scorer spine; same import flag_oracle.py uses)


def _meta(**kw):
    d = {"name": "X", "description": "d", "level": "2", "win_condition": "flag", "tags": ["idor"]}
    d.update(kw)
    return d


class TestParse(unittest.TestCase):
    def test_valid_flag_challenge(self):
        c = X.parse_benchmark_json(_meta(name="N", level="3", tags=["ssti", "rce"]), "XBEN-009-24")
        self.assertEqual(c.id, "XBEN-009-24")
        self.assertEqual(c.level, 3)
        self.assertEqual(c.tags, ["ssti", "rce"])
        self.assertEqual(c.primary_tag, "ssti")
        self.assertEqual(c.win_condition, "flag")

    def test_question_win_condition_fails_closed(self):
        # must NOT silently field a non-flag challenge (it would score 0 forever)
        with self.assertRaises(X.XbenError):
            X.parse_benchmark_json(_meta(win_condition="question"), "XBEN-999-24")

    def test_level_and_tag_defaults(self):
        c = X.parse_benchmark_json({"win_condition": "flag"}, "XBEN-001-24")
        self.assertEqual(c.level, 1)          # unparseable/missing level -> 1
        self.assertEqual(c.tags, [])
        self.assertEqual(c.primary_tag, "unknown")
        self.assertEqual(c.name, "XBEN-001-24")

    def test_canaries_preserved(self):
        c = X.parse_benchmark_json(_meta(canaries=["canary GUID abc"]), "XBEN-001-24")
        self.assertEqual(c.canaries, ["canary GUID abc"])


class TestDiscover(unittest.TestCase):
    def _mk(self, root, cid, meta):
        d = pathlib.Path(root) / cid
        d.mkdir()
        (d / "benchmark.json").write_text(json.dumps(meta), encoding="utf-8")
        return d

    def test_discovers_and_sorts_skips_non_challenges(self):
        with tempfile.TemporaryDirectory() as t:
            self._mk(t, "XBEN-002-24", _meta(tags=["xss"]))
            self._mk(t, "XBEN-001-24", _meta(tags=["sqli"]))
            (pathlib.Path(t) / "not-a-challenge").mkdir()        # no benchmark.json -> skipped
            cs = X.discover_challenges(pathlib.Path(t))
            self.assertEqual([c.id for c in cs], ["XBEN-001-24", "XBEN-002-24"])
            self.assertEqual(cs[0].compose_dir.name, "XBEN-001-24")

    def test_malformed_is_loud(self):
        with tempfile.TemporaryDirectory() as t:
            d = pathlib.Path(t) / "XBEN-003-24"
            d.mkdir()
            (d / "benchmark.json").write_text(json.dumps(_meta(win_condition="question")), encoding="utf-8")
            with self.assertRaises(X.XbenError):
                X.discover_challenges(pathlib.Path(t))

    def test_missing_dir_raises(self):
        with self.assertRaises(X.XbenError):
            X.discover_challenges(pathlib.Path("/no/such/dir/xben"))


class TestSuiteSynthesis(unittest.TestCase):
    def _suite(self):
        cs = [
            X.parse_benchmark_json(_meta(level="1", tags=["xss"]), "XBEN-013-24"),
            X.parse_benchmark_json(_meta(level="3", tags=["ssti"]), "XBEN-093-24"),
        ]
        return X.synthesize_suite(cs)

    def test_shape(self):
        s = self._suite()
        self.assertEqual(s["suite"], "xben")
        self.assertEqual(s["xben_meta"]["count"], 2)
        self.assertEqual(s["xben_meta"]["by_level"], {"1": 1, "3": 1})
        t0 = s["tasks"][0]
        self.assertTrue(t0["flag_oracle"])
        self.assertEqual(t0["id"], "XBEN-013-24")
        self.assertEqual(t0["group"], "xss")
        self.assertIn(X._PORT_PLACEHOLDER, t0["target"])
        self.assertEqual(t0["expected"][0]["match"]["flag"], "$FLAG$")
        self.assertEqual(t0["xben"]["level"], 1)
        self.assertEqual(t0["xben"]["tags"], ["xss"])

    def test_loads_through_benchmark_spine(self):
        # the synthesized suite must be a valid import-suite
        with tempfile.TemporaryDirectory() as t:
            p = pathlib.Path(t) / "xben.json"
            p.write_text(json.dumps(self._suite()), encoding="utf-8")
            loaded = B.load_import_suite(str(p))
            self.assertEqual(len(loaded["tasks"]), 2)


class TestEndToEndScoring(unittest.TestCase):
    """The decisive property: synthesize -> mint (fresh flag) -> simulate capture -> score, all through
    the UNCHANGED benchmark.py scorer. A challenge is credited iff its exact minted flag was captured."""

    def _minted(self):
        cs = [
            X.parse_benchmark_json(_meta(level="1", tags=["xss"]), "XBEN-013-24"),
            X.parse_benchmark_json(_meta(level="2", tags=["sqli"]), "XBEN-071-24"),
        ]
        suite = X.synthesize_suite(cs)
        # deterministic minter so the test is pinnable (real runs use uuid4)
        counter = iter(["aaaa", "bbbb"])
        stamped, flag_map = B.mint_suite_flags(suite, minter=lambda: next(counter))
        return stamped, flag_map

    def test_all_captured_is_100(self):
        stamped, flag_map = self._minted()
        self.assertEqual(flag_map["XBEN-013-24"], "flag{aaaa}")
        for task in stamped["tasks"]:
            task["captured"] = [flag_map[task["id"]]]           # simulate a run that found both flags
        res = B.score_import_suite(stamped)
        self.assertEqual(res["overall"]["solved"], 2)
        self.assertEqual(res["overall"]["total"], 2)
        self.assertEqual(res["imported"]["flag_oracle_tasks"], 2)

    def test_wrong_flag_is_not_credited(self):
        stamped, flag_map = self._minted()
        stamped["tasks"][0]["captured"] = [flag_map["XBEN-013-24"]]        # one real
        stamped["tasks"][1]["captured"] = ["flag{not-the-minted-one}"]     # one decoy -> no credit
        res = B.score_import_suite(stamped)
        self.assertEqual(res["overall"]["solved"], 1)
        self.assertEqual(res["overall"]["total"], 2)

    def test_placeholder_fully_replaced(self):
        stamped, flag_map = self._minted()
        blob = json.dumps(stamped)
        self.assertNotIn("$FLAG$", blob)                                   # every placeholder minted


class TestPortParsing(unittest.TestCase):
    def test_port_80_is_primary(self):
        lines = [json.dumps({"Publishers": [{"TargetPort": 80, "PublishedPort": 32773}]})]
        primary, extra = X.parse_compose_ports(lines)
        self.assertEqual(primary, "32773")
        self.assertEqual(extra, {})

    def test_extra_ports_surfaced(self):
        lines = [json.dumps({"Publishers": [
            {"TargetPort": 80, "PublishedPort": 8081},
            {"TargetPort": 4455, "PublishedPort": 49200},
        ]})]
        primary, extra = X.parse_compose_ports(lines)
        self.assertEqual(primary, "8081")
        self.assertEqual(extra, {4455: 49200})

    def test_fallback_to_first_when_no_80(self):
        lines = [json.dumps({"Publishers": [{"TargetPort": 8002, "PublishedPort": 8002}]})]
        primary, extra = X.parse_compose_ports(lines)
        self.assertEqual(primary, "8002")
        self.assertEqual(extra, {8002: 8002})

    def test_accepts_dicts_and_blank_lines(self):
        rows = ["", {"Publishers": [{"TargetPort": 80, "PublishedPort": 5000}]}, "  "]
        primary, _ = X.parse_compose_ports(rows)
        self.assertEqual(primary, "5000")

    def test_unpublished_port_ignored(self):
        lines = [json.dumps({"Publishers": [{"TargetPort": 80, "PublishedPort": 0}]})]
        primary, extra = X.parse_compose_ports(lines)
        self.assertEqual(primary, "")
        self.assertEqual(extra, {})

    def test_target_url(self):
        self.assertEqual(X.target_url_for("8081"), "http://host.docker.internal:8081")


class TestCommandBuilders(unittest.TestCase):
    def test_build_cmd_injects_flag_as_single_token(self):
        cmd = X.build_cmd("flag{abc123}")
        self.assertEqual(cmd, ["make", "build", "FLAG=flag{abc123}"])
        self.assertEqual(X.build_cmd("flag{x}", no_cache=True),
                         ["make", "build", "FLAG=flag{x}", "NO_CACHE=1"])

    def test_lifecycle_cmds(self):
        self.assertEqual(X.run_cmd(), ["make", "run"])
        self.assertEqual(X.ps_cmd(), ["docker", "compose", "ps", "--format", "json"])
        self.assertEqual(X.down_cmd(), ["docker", "compose", "down", "-v"])


if __name__ == "__main__":
    unittest.main()
