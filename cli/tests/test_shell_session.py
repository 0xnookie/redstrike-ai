#!/usr/bin/env python3
"""P1.5 persistent shell-session broker tests (real detached broker; scope-gated commands)."""
import json
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))  # cli/

from redstrike_cli import engagement, launch, shell_session as ss  # noqa: E402


class TestShellSession(unittest.TestCase):
    def _eng(self, td):
        repo = pathlib.Path(td) / "repo"
        (repo / "engagements").mkdir(parents=True)
        fields = engagement.build_fields(client="Acme", authorized_by="sec",
                                         domains=["*.acme.test"])
        engagement.scaffold(repo, fields, operator="t")
        eng = repo / "engagements" / fields["engagement"]
        launch.prepare_runtime(eng, repo, sys.executable)
        return eng

    def test_gate_command_fail_closed(self):
        with tempfile.TemporaryDirectory() as d:
            eng = self._eng(d)
            self.assertEqual(ss.gate_command(eng, "echo hi", defer=True)["decision"], "pass")
            self.assertEqual(ss.gate_command(eng, "curl https://evil.com/x", defer=True)["decision"],
                             "deny")
            # an unapproved non-readonly command defers under the agent approval boundary
            self.assertEqual(ss.gate_command(eng, "python --version", defer=True)["decision"], "defer")
            self.assertEqual(ss.gate_command(eng, "python --version", defer=False)["decision"], "pass")
        with tempfile.TemporaryDirectory() as d:
            bad = pathlib.Path(d) / "noscope"
            (bad / "runtime").mkdir(parents=True)
            self.assertEqual(ss.gate_command(bad, "echo hi", defer=True)["decision"], "deny")

    def test_open_refuses_without_scope(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d) / "eng"
            (eng / "runtime").mkdir(parents=True)
            with self.assertRaises(FileNotFoundError):
                ss.open_session(eng)

    def test_open_run_persist_deny_defer_close(self):
        with tempfile.TemporaryDirectory() as d:
            eng = self._eng(d)
            st = ss.open_session(eng, session_id="p15-test")
            try:
                self.assertEqual(st["session_id"], "p15-test")
                self.assertTrue((eng / "runtime" / "shells" / "p15-test.json").is_file())
                r = ss.run_command(eng, "p15-test", "echo p15hello", timeout=15)
                self.assertTrue(r["ok"], r)
                self.assertIn("p15hello", r["output"])
                self.assertEqual(r["exit_code"], 0)
                # denials never reach the shell
                denied = ss.run_command(eng, "p15-test", "curl https://evil.com/x", timeout=10)
                self.assertFalse(denied["ok"])
                self.assertEqual(denied["status"], "denied")
                # unapproved non-readonly command defers first, executes with defer disabled
                deferred = ss.run_command(eng, "p15-test", "python --version", timeout=10)
                self.assertEqual(deferred["status"], "deferred")
                ran = ss.run_command(eng, "p15-test", "python --version", timeout=15, defer=False)
                self.assertTrue(ran["ok"], ran)
                self.assertIn("Python", ran["output"])
                # state persists across calls (list shows the live session)
                rows = ss.list_sessions(eng)
                self.assertEqual([x["session_id"] for x in rows if x["alive"]], ["p15-test"])
                log = (eng / "runtime" / "shell_log.jsonl").read_text(encoding="utf-8")
                self.assertIn("p15hello", log)
                self.assertIn("denied", log)
            finally:
                ss.close_session(eng, "p15-test")
            self.assertEqual(ss.list_sessions(eng), [])
            self.assertFalse((eng / "runtime" / "shells" / "p15-test.json").exists())

    def test_open_is_idempotent_for_live_session_and_rejects_bad_id(self):
        with tempfile.TemporaryDirectory() as d:
            eng = self._eng(d)
            with self.assertRaises(ValueError):
                ss.open_session(eng, session_id="../escape")
            st = ss.open_session(eng, session_id="same")
            try:
                st2 = ss.open_session(eng, session_id="same")
                self.assertEqual(st["port"], st2["port"])
            finally:
                ss.close_session(eng, "same")


if __name__ == "__main__":
    unittest.main()
