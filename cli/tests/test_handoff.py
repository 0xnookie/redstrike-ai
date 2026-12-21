#!/usr/bin/env python3
"""P1.3 fresh-context policy + file-backed handoff tests."""
import json
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))  # cli/

from redstrike_cli import handoff  # noqa: E402


class TestContextPolicy(unittest.TestCase):
    def test_defaults_and_env(self):
        p = handoff.build_context_policy(env={})
        self.assertEqual(p.mode, "resume")
        self.assertEqual(p.token_threshold, handoff.DEFAULT_TOKEN_THRESHOLD)
        self.assertEqual(p.reset_every_legs, 0)
        p2 = handoff.build_context_policy(env={
            "REDSTRIKE_CONTEXT_MODE": "auto", "REDSTRIKE_CONTEXT_TOKEN_THRESHOLD": "1234",
            "REDSTRIKE_CONTEXT_RESET_EVERY": "5"})
        self.assertEqual((p2.mode, p2.token_threshold, p2.reset_every_legs), ("auto", 1234, 5))
        self.assertEqual(p2.to_dict(), {"mode": "auto", "token_threshold": 1234, "reset_every_legs": 5})

    def test_explicit_args_override_env_and_invalid_mode_raises(self):
        p = handoff.build_context_policy("fresh", 99, 2, env={"REDSTRIKE_CONTEXT_MODE": "auto"})
        self.assertEqual((p.mode, p.token_threshold, p.reset_every_legs), ("fresh", 99, 2))
        with self.assertRaises(ValueError):
            handoff.build_context_policy("turbo", env={})

    def test_plan_context_resume_mode(self):
        p = handoff.ContextPolicy(mode="resume")
        self.assertEqual(handoff.plan_context(leg_index=0, session_legs=0, session_tokens=999999,
                                              first_resume=True, policy=p),
                         {"fresh": False, "resume": True, "reason": "resume-mode"})
        self.assertEqual(handoff.plan_context(leg_index=1, session_legs=1, session_tokens=0,
                                              first_resume=False, policy=p)["resume"], True)

    def test_plan_context_fresh_mode_always_reseeds(self):
        p = handoff.ContextPolicy(mode="fresh")
        d = handoff.plan_context(leg_index=0, session_legs=0, session_tokens=0,
                                 first_resume=True, policy=p)
        self.assertTrue(d["fresh"])
        self.assertFalse(d["resume"])
        d2 = handoff.plan_context(leg_index=3, session_legs=3, session_tokens=0,
                                  first_resume=False, policy=p)
        self.assertTrue(d2["fresh"])

    def test_plan_context_auto_thresholds(self):
        p = handoff.ContextPolicy(mode="auto", token_threshold=1000, reset_every_legs=0)
        # leg 0 honors first_resume, no reseed
        self.assertFalse(handoff.plan_context(leg_index=0, session_legs=0, session_tokens=5000,
                                              first_resume=True, policy=p)["fresh"])
        self.assertFalse(handoff.plan_context(leg_index=1, session_legs=1, session_tokens=999,
                                              first_resume=False, policy=p)["fresh"])
        d = handoff.plan_context(leg_index=1, session_legs=1, session_tokens=1000,
                                 first_resume=False, policy=p)
        self.assertTrue(d["fresh"])
        self.assertIn("token", d["reason"])
        p2 = handoff.ContextPolicy(mode="auto", token_threshold=0, reset_every_legs=2)
        self.assertFalse(handoff.plan_context(leg_index=1, session_legs=1, session_tokens=999999,
                                              first_resume=False, policy=p2)["fresh"])
        d2 = handoff.plan_context(leg_index=2, session_legs=2, session_tokens=0,
                                  first_resume=False, policy=p2)
        self.assertTrue(d2["fresh"])
        self.assertIn("leg", d2["reason"])


class TestHandoffBuild(unittest.TestCase):
    def _eng(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        eng = pathlib.Path(td.name) / "acme-2026-12"
        (eng / "runtime").mkdir(parents=True)
        (eng / "runtime" / "scope.json").write_text(json.dumps({
            "engagement": "acme-2026-12", "mission": "pentest", "coverage_profile": "full",
            "in_scope": {"domains": ["*.acme.com"], "cidrs": [], "urls": []},
        }), encoding="utf-8")
        (eng / "coverage_ledger.json").write_text(json.dumps({
            "coverage_profile": "full",
            "categories": [
                {"id": "xss", "status": "attempted", "findings_count": 1},
                {"id": "sqli", "status": "pending", "findings_count": 0},
                {"id": "ssrf", "status": "blocked", "findings_count": 0},
                {"id": "cors", "status": "skipped", "findings_count": 0, "reason": "no trigger"},
            ],
        }), encoding="utf-8")
        (eng / "findings.json").write_text(json.dumps([
            {"id": "RS-2", "title": "Low thing", "severity": "low", "status": "verified",
             "asset": "https://app.acme.com/low", "category": {"cwe": "CWE-200"}},
            {"id": "RS-1", "title": "High XSS", "severity": "high", "status": "verified",
             "asset": "https://app.acme.com/x", "category": {"cwe": "CWE-79"}},
            {"id": "RS-3", "title": "Rejected", "severity": "high", "status": "rejected",
             "review": {"verdict": "rejected"}, "asset": "https://app.acme.com/r"},
        ]), encoding="utf-8")
        (eng / "runtime" / "chain-pending.json").write_text(json.dumps(
            {"count": 2, "pending": [{"id": "a"}, {"id": "b"}]}), encoding="utf-8")
        (eng / "runtime" / "probe_journal_active.json").write_text(json.dumps(
            [{"a": 1}, {"b": 2}, {"c": 3}]), encoding="utf-8")
        (eng / "runtime" / "diagnostics.json").write_text(json.dumps({"runs": [
            {"outcome": "produced-findings", "loop_reason": "done", "findings_count": 2,
             "degraded_reason": None}]}), encoding="utf-8")
        return eng

    def test_build_handoff_and_markdown(self):
        eng = self._eng()
        h = handoff.build_handoff(
            eng, engagement_id="acme-2026-12", leg_index=4, context_mode="fresh", fresh=True,
            fresh_reason="fresh-mode", session_id="sess-new",
            budget={"spent_usd": 1.0, "remaining_usd": 9.0, "reserve_usd": 1.2, "wrap_up": False},
            prior_knowledge=[{"engagement_id": "old-eng", "host": "app.acme.com", "category": "CWE-79",
                              "severity": "medium", "status": "verified", "verdict": "accepted",
                              "title": "old xss"}])
        self.assertEqual(h["version"], 1)
        self.assertEqual(h["engagement"], "acme-2026-12")
        self.assertEqual(h["context"]["leg"], 4)
        self.assertTrue(h["context"]["fresh"])
        self.assertEqual(h["context"]["fresh_reason"], "fresh-mode")
        self.assertEqual(h["objective"]["coverage_profile"], "full")
        self.assertEqual(h["coverage"]["attempted"], 1)
        self.assertEqual(h["coverage"]["pending"], 1)
        self.assertEqual(h["coverage"]["blocked"], 1)
        self.assertEqual(h["coverage"]["skipped"], 1)
        self.assertEqual(h["coverage"]["outstanding_total"], 2)
        self.assertEqual([o["id"] for o in h["coverage"]["outstanding"]], ["sqli", "ssrf"])
        self.assertEqual(h["findings"]["total"], 3)
        self.assertEqual(h["findings"]["accepted"], 2)
        # accepted sorted by severity (high first)
        self.assertEqual([f["id"] for f in h["findings"]["recent_accepted"]], ["RS-1", "RS-2"])
        self.assertEqual(h["findings"]["recent_accepted"][0]["host"], "app.acme.com")
        self.assertEqual(h["pending_work"]["chain_pending"], 2)
        self.assertEqual(h["pending_work"]["probe_journal_groups"], 3)
        self.assertEqual(h["pending_work"]["last_run"]["outcome"], "produced-findings")
        self.assertEqual(len(h["prior_knowledge"]), 1)
        md = handoff.render_markdown(h)
        self.assertIn("# Handoff -- acme-2026-12", md)
        self.assertIn("`sqli`", md)
        self.assertIn("High XSS", md)
        self.assertIn("Prior cross-engagement knowledge", md)
        clause = handoff.handoff_clause(h)
        self.assertIn("FRESH CONTEXT HANDOFF", clause)
        self.assertIn("runtime/handoff.json", clause)
        self.assertIn("sqli", clause)
        self.assertIn("accepted findings=2", clause)

    def test_write_handoff_files_and_policy(self):
        eng = self._eng()
        pol = handoff.ContextPolicy(mode="auto", token_threshold=1000, reset_every_legs=2)
        h = handoff.build_handoff(eng, leg_index=1, context_mode="auto", fresh=False)
        paths = handoff.write_handoff(eng, h, policy=pol)
        self.assertIn("runtime/handoff.json", paths)
        self.assertIn("runtime/handoff.md", paths)
        self.assertIn("runtime/context_policy.json", paths)
        doc = json.loads((eng / "runtime" / "handoff.json").read_text(encoding="utf-8"))
        self.assertEqual(doc["coverage"]["pending"], 1)
        self.assertIn("Handoff", (eng / "runtime" / "handoff.md").read_text(encoding="utf-8"))
        pdoc = json.loads((eng / "runtime" / "context_policy.json").read_text(encoding="utf-8"))
        self.assertEqual(pdoc["policy"]["mode"], "auto")
        self.assertEqual(pdoc["policy"]["token_threshold"], 1000)

    def test_malformed_artifacts_are_safe(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            (eng / "runtime").mkdir()
            (eng / "coverage_ledger.json").write_text("{bad json", encoding="utf-8")
            h = handoff.build_handoff(eng, engagement_id="x")
            self.assertEqual(h["coverage"]["total"], 0)
            self.assertEqual(h["findings"]["accepted"], 0)


if __name__ == "__main__":
    unittest.main()
