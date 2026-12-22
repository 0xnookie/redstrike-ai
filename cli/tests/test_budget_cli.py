#!/usr/bin/env python3
"""Budget and CLI wiring tests: new run flags, coverage-profile resolution, model-pool validation."""
import contextlib
import io
import os
import pathlib
import sys
import tempfile
import unittest
from types import SimpleNamespace
from contextlib import redirect_stdout

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))  # cli/

from redstrike_cli import launch  # noqa: E402
from redstrike_cli import __main__ as M  # noqa: E402


class TestParserFlags(unittest.TestCase):
    def test_run_parser_accepts_p12_flags(self):
        p = M.build_parser()
        a = p.parse_args([
            "run", "eng", "--model-pool", "anthropic=claude-opus-5-5,deepseek=deepseek-flash",
            "--task-budget-usd", "2", "--reserve-usd", "3", "--coverage-profile", "ctf",
            "--prefer-cheap-model",
        ])
        self.assertEqual(a.model_pool, "anthropic=claude-opus-5-5,deepseek=deepseek-flash")
        self.assertEqual(a.task_budget_usd, 2.0)
        self.assertEqual(a.reserve_usd, 3.0)
        self.assertEqual(a.coverage_profile, "ctf")
        self.assertTrue(a.prefer_cheap_model)

    def test_defaults_are_opt_in(self):
        a = M.build_parser().parse_args(["run", "eng"])
        self.assertIsNone(a.model_pool)
        self.assertIsNone(a.task_budget_usd)
        self.assertIsNone(a.reserve_usd)
        self.assertIsNone(a.coverage_profile)
        self.assertFalse(a.prefer_cheap_model)


class TestCoverageProfileResolution(unittest.TestCase):
    def _args(self, cp=None):
        return SimpleNamespace(coverage_profile=cp)

    def test_scope_profile_used_when_no_cli_flag(self):
        prep = SimpleNamespace(scope={"coverage_profile": "ctf"})
        self.assertEqual(M._resolve_coverage_profile(self._args(None), prep), "ctf")

    def test_cli_flag_overrides_scope(self):
        prep = SimpleNamespace(scope={"coverage_profile": "ctf"})
        self.assertEqual(M._resolve_coverage_profile(self._args("full"), prep), "full")

    def test_default_and_invalid_value(self):
        prep = SimpleNamespace(scope={})
        self.assertEqual(M._resolve_coverage_profile(self._args(None), prep), "full")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(M._resolve_coverage_profile(self._args("turbo"), prep), "full")
        self.assertIn("unknown coverage_profile", buf.getvalue())

    def test_ctf_autonomous_prompt_mentions_ctf_solver(self):
        p = launch.autonomous_prompt("eng-1", coverage_profile="ctf")
        self.assertIn("ctf-solver", p)
        self.assertIn("coverage profile", p)
        self.assertIn("scope", p.lower())
        # default remains the full pipeline prompt
        self.assertIn("hunt EVERY routed/pending vulnerability category", launch.autonomous_prompt("eng-1"))


class TestModelPoolCliValidation(unittest.TestCase):
    def _args(self, **kw):
        base = SimpleNamespace(allow_unproven_model=False, dry_run=False)
        base.__dict__.update(kw)
        return base

    def test_valid_native_pool(self):
        entries, rc = M._parse_model_pool("anthropic=claude-opus-5-5,anthropic=claude-sonnet-5-5",
                                          self._args())
        self.assertEqual(rc, 0)
        self.assertEqual([e["key"] for e in entries],
                         ["anthropic=claude-opus-5-5", "anthropic=claude-sonnet-5-5"])

    def test_malformed_spec_and_unknown_provider_rejected(self):
        with contextlib.redirect_stdout(io.StringIO()):
            entries, rc = M._parse_model_pool("=bad", self._args())
            self.assertEqual(rc, 2)
            self.assertIsNone(entries)
            entries, rc = M._parse_model_pool("notaprovider=x", self._args())
            self.assertEqual(rc, 2)

    def test_third_party_requires_allow_unproven_unless_dry_run(self):
        with contextlib.redirect_stdout(io.StringIO()):
            entries, rc = M._parse_model_pool("deepseek=deepseek-flash", self._args())
            self.assertEqual(rc, 2)
            self.assertIsNone(entries)
            entries, rc = M._parse_model_pool("deepseek=deepseek-flash",
                                              self._args(allow_unproven_model=True))
            self.assertEqual(rc, 0)
            self.assertEqual(entries[0]["provider"], "deepseek")
            entries, rc = M._parse_model_pool("deepseek=deepseek-flash", self._args(dry_run=True))
            self.assertEqual(rc, 0)

    def test_empty_spec_is_noop(self):
        self.assertEqual(M._parse_model_pool(None, self._args()), (None, 0))
        self.assertEqual(M._parse_model_pool("", self._args()), (None, 0))


class TestP12FlagsE2E(unittest.TestCase):
    def test_autonomous_dry_run_accepts_budget_flags_and_ctf_profile(self):
        with tempfile.TemporaryDirectory() as d:
            repo = pathlib.Path(d)
            (repo / "engagements").mkdir()
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = M.main(["--repo", str(repo), "--no-color", "--no-banner", "init", "Acme",
                             "--authorized-by", "x", "--domain", "*.acme.com",
                             "--i-confirm-authorization"])
                self.assertEqual(rc, 0, buf.getvalue())
                from redstrike_cli import engagement as engmod
                eid = engmod.engagement_id("Acme")
                buf2 = io.StringIO()
                with redirect_stdout(buf2):
                    rc = M.main(["--repo", str(repo), "--no-color", "--no-banner", "run", eid,
                                 "--autonomous", "--dry-run", "--coverage-profile", "ctf",
                                 "--task-budget-usd", "2", "--reserve-usd", "1",
                                 "--model-pool", "anthropic=claude-opus-5-5,anthropic=claude-sonnet-5-5"])
            self.assertEqual(rc, 0, buf2.getvalue())
            out = buf2.getvalue()
            self.assertIn("ctf-solver", out)                       # ctf prompt reached the engine argv
            self.assertIn("--max-budget-usd", out)


if __name__ == "__main__":
    unittest.main()
