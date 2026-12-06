#!/usr/bin/env python3
"""
Unit tests for scripts/conversion_kit.py -- the D1 Operator Conversion Kit.

Guarantee: the read-only aggregator turns the framework's honest STOPS (coverage `blocked:needs-enablement`,
per-skill `blocked` verdicts + `open-proof-gap` rejections, a captured server-action session, un-cleaned
residuals) into a prioritized, deterministic task list of candidates that are ONE operator action from
CONFIRMED — and writes report/CONVERSION_KIT.{md,json} ONLY when there is something to convert. It adds no
attack capability and never fails/raises.

Exercised against TEMP engagement fixtures only (never engagements/). Stdlib only, runnable as
`python test_conversion_kit.py` (the CI convention).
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

import conversion_kit as ck  # noqa: E402


class TestSelftest(unittest.TestCase):
    def test_module_selftest_passes(self):
        ck.selftest()  # asserts internally


class TestClassifyBlocker(unittest.TestCase):
    def test_needs_enablement_wins(self):
        self.assertEqual(ck.classify_blocker("ignored prose", ["identity-B"]), ck.KIND_IDENTITY_B)
        self.assertEqual(ck.classify_blocker("", ["oob"]), ck.KIND_OOB)
        self.assertEqual(ck.classify_blocker("", ["browser"]), ck.KIND_BROWSER)

    def test_prose_phrases(self):
        self.assertEqual(ck.classify_blocker("needs a Next-Action server-action replay"),
                         ck.KIND_CAPTURED_SESSION)
        self.assertEqual(ck.classify_blocker("declined a real browser drive"), ck.KIND_BROWSER)
        self.assertEqual(ck.classify_blocker("needs a second identity"), ck.KIND_IDENTITY_B)
        self.assertEqual(ck.classify_blocker("no collaborator callback"), ck.KIND_OOB)

    def test_env_fallback(self):
        self.assertEqual(ck.classify_blocker("unseeded prod DB blocked the extraction"), ck.KIND_ENV)


class TestOperatorAction(unittest.TestCase):
    def test_every_kind_has_action_and_confirm(self):
        for k in (ck.KIND_CAPTURED_SESSION, ck.KIND_IDENTITY_B, ck.KIND_OOB,
                  ck.KIND_BROWSER, ck.KIND_ENV, ck.KIND_RESIDUAL):
            a = ck.operator_action(k, locus="https://t/x")
            self.assertTrue(a["action"].strip())
            self.assertTrue(a["confirm"].strip())

    def test_captured_session_confirm_names_the_replay_tool(self):
        self.assertIn("replay_server_action", ck.operator_action(ck.KIND_CAPTURED_SESSION)["confirm"])

    def test_identity_b_role_hint_in_action(self):
        self.assertIn("admin", ck.operator_action(ck.KIND_IDENTITY_B, role_hint="admin")["action"])


class TestSourceExtractors(unittest.TestCase):
    def _findings(self):
        return [
            {"id": "RS-2026-001", "asset": "https://app/profile", "severity": "medium",
             "potential_severity": "high", "vrt": {"path": "a > b"},
             "review": {"verdict": "blocked", "notes": "needs server-action replay"}},
            {"id": "RS-2026-002", "asset": "https://app/order", "severity": "high",
             "review": {"verdict": "rejected", "rejection_class": "open-proof-gap",
                        "notes": "needs a second identity"}},
            {"id": "RS-2026-003", "asset": "https://app/x", "severity": "low",
             "review": {"verdict": "accepted"}},
            {"id": "RS-2026-004", "asset": "https://app/y", "composite": True,
             "review": {"verdict": "blocked"}},
            # a rejected false-positive is a clean drop, NOT a conversion candidate
            {"id": "RS-2026-005", "asset": "https://app/z", "severity": "high",
             "review": {"verdict": "rejected", "rejection_class": "false-positive"}},
        ]

    def test_findings_only_blocked_and_open_proof_gap(self):
        c = ck.candidates_from_findings(self._findings())
        self.assertEqual({r["ref"] for r in c}, {"RS-2026-001", "RS-2026-002"})

    def test_expected_severity_prefers_potential(self):
        c = ck.candidates_from_findings(self._findings())
        c1 = next(r for r in c if r["ref"] == "RS-2026-001")
        self.assertEqual(c1["expected_severity"], "high")
        self.assertEqual(c1["expected_vrt"], "a > b")

    def test_captured_session_on_disk_flips_browser_to_replay(self):
        f = [{"id": "RS-2026-010", "asset": "u", "severity": "high",
              "review": {"verdict": "blocked", "notes": "needs browser"}}]
        c = ck.candidates_from_findings(f, has_captured_session=True)
        self.assertEqual(c[0]["blocker_kind"], ck.KIND_CAPTURED_SESSION)

    def test_coverage_only_needs_enablement(self):
        led = {"categories": [
            {"id": "authz", "blocked_kind": "needs-enablement", "needs_enablement": ["identity-B"]},
            {"id": "rce", "status": "blocked"},            # blocked but not needs-enablement
            {"id": "xss", "status": "attempted"},
        ]}
        c = ck.candidates_from_coverage(led)
        self.assertEqual({r["ref"] for r in c}, {"authz"})
        self.assertEqual(c[0]["blocker_kind"], ck.KIND_IDENTITY_B)

    def test_residuals_uncleaned_and_flagged(self):
        rs = {"reconciliation": {"uncleaned": [
            {"kind": "external-comment", "ref": "comment:42", "finding_id": "RS-9", "reversible": False},
            {"kind": "uploaded-file", "ref": "/up/x", "reversible": True},
        ]}}
        c = ck.candidates_from_residuals(rs)
        self.assertEqual({r["ref"] for r in c}, {"RS-9", "/up/x"})
        self.assertTrue(any(r["state"] == "residual-flagged" for r in c))


class TestRankAndBuild(unittest.TestCase):
    def test_rank_is_severity_first_and_deterministic(self):
        findings = [
            {"id": "A", "asset": "u", "severity": "low", "review": {"verdict": "blocked"}},
            {"id": "B", "asset": "u", "severity": "critical", "review": {"verdict": "blocked"}},
            {"id": "C", "asset": "u", "severity": "medium", "review": {"verdict": "blocked"}},
        ]
        kit = ck.build_kit(findings, {}, {})
        self.assertEqual([c["ref"] for c in kit["candidates"]], ["B", "C", "A"])
        kit2 = ck.build_kit(list(reversed(findings)), {}, {})
        self.assertEqual([c["ref"] for c in kit["candidates"]], [c["ref"] for c in kit2["candidates"]])

    def test_build_counts_and_by_kind(self):
        findings = [{"id": "A", "asset": "u", "severity": "high",
                     "review": {"verdict": "blocked", "notes": "needs browser"}}]
        led = {"categories": [{"id": "authz", "blocked_kind": "needs-enablement",
                               "needs_enablement": ["identity-B"]}]}
        kit = ck.build_kit(findings, led, {})
        self.assertEqual(kit["count"], 2)
        self.assertIn(ck.KIND_BROWSER, kit["by_kind"])
        self.assertIn(ck.KIND_IDENTITY_B, kit["by_kind"])


class TestRenderMarkdown(unittest.TestCase):
    def test_table_and_allclear(self):
        kit = ck.build_kit([{"id": "RS-1", "asset": "https://t/x", "severity": "high",
                             "review": {"verdict": "blocked", "notes": "needs browser"}}], {}, {})
        md = ck.render_markdown(kit)
        self.assertIn("Operator Conversion Kit", md)
        self.assertIn("RS-1", md)
        self.assertIn("ONE operator action", md)
        self.assertIn("No convertible candidates", ck.render_markdown({"candidates": []}))

    def test_pipes_escaped(self):
        kit = ck.build_kit([{"id": "RS-1", "asset": "a|b", "severity": "high",
                             "title": "x | y", "review": {"verdict": "blocked"}}], {}, {})
        md = ck.render_markdown(kit)
        self.assertNotIn("a|b", md)  # the raw pipe is escaped
        self.assertIn(r"a\|b", md)


class TestSurfaceAndGlue(unittest.TestCase):
    def _eng(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        return pathlib.Path(self._tmp.name)

    def test_clean_engagement_writes_nothing(self):
        eng = self._eng()
        (eng / "findings.json").write_text(json.dumps([
            {"id": "RS-1", "asset": "u", "severity": "high", "review": {"verdict": "accepted"}}]),
            encoding="utf-8")
        kit = ck.surface(eng, emit=lambda _l: None)
        self.assertEqual(kit["count"], 0)
        self.assertFalse(ck.kit_json_path(eng).exists())
        self.assertFalse(ck.kit_md_path(eng).exists())

    def test_convertible_engagement_writes_both(self):
        eng = self._eng()
        (eng / "security-headers").mkdir()
        (eng / "security-headers" / "findings.json").write_text(json.dumps([
            {"id": "RS-2", "asset": "https://t/profile", "severity": "high",
             "review": {"verdict": "blocked", "notes": "needs server-action replay"}}]), encoding="utf-8")
        kit = ck.surface(eng, emit=lambda _l: None)
        self.assertEqual(kit["count"], 1)
        self.assertTrue(ck.kit_json_path(eng).is_file())
        self.assertTrue(ck.kit_md_path(eng).is_file())
        reread = json.loads(ck.kit_json_path(eng).read_text(encoding="utf-8"))
        self.assertEqual(reread["candidates"][0]["ref"], "RS-2")

    def test_has_captured_session_detects_server_action(self):
        eng = self._eng()
        (eng / "proxy-context").mkdir()
        hist = {"exchanges": [{"id": "h7", "host": "app", "method": "POST", "path": "/p",
                              "req": {"headers": [["Next-Action", "abc"],
                                                  ["Content-Type", "multipart/form-data; boundary=b"]],
                                      "body": "--b\r\nContent-Disposition: form-data; name=\"x\"\r\n\r\nv\r\n--b--\r\n"}}]}
        (eng / "proxy-context" / "http_history.json").write_text(json.dumps(hist), encoding="utf-8")
        self.assertTrue(ck._has_captured_session(eng))
        # absent proxy-context -> False (no raise)
        self.assertFalse(ck._has_captured_session(self._eng()))

    def test_surface_never_raises_on_garbage(self):
        eng = self._eng()
        (eng / "findings.json").write_text("not json", encoding="utf-8")
        # must not raise
        kit = ck.surface(eng, emit=lambda _l: None)
        self.assertEqual(kit["count"], 0)


class TestCli(unittest.TestCase):
    def test_cli_builds_and_writes(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            (eng / "findings.json").write_text(json.dumps([
                {"id": "RS-3", "asset": "https://t/x", "severity": "high",
                 "review": {"verdict": "blocked", "notes": "needs oob callback"}}]), encoding="utf-8")
            r = subprocess.run([sys.executable, str(SCRIPTS / "conversion_kit.py"), "--engagement", str(eng)],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("convertible candidate", r.stdout)
            self.assertTrue((eng / "report" / "CONVERSION_KIT.md").is_file())

    def test_cli_print_mode_no_writes(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            (eng / "findings.json").write_text(json.dumps([]), encoding="utf-8")
            r = subprocess.run([sys.executable, str(SCRIPTS / "conversion_kit.py"),
                                "--engagement", str(eng), "--print"], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            doc = json.loads(r.stdout)
            self.assertEqual(doc["count"], 0)
            self.assertFalse((eng / "report" / "CONVERSION_KIT.json").exists())


if __name__ == "__main__":
    unittest.main()
