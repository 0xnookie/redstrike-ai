#!/usr/bin/env python3
"""Persistent shell-session broker tests (real detached broker; scope-gated commands).

Covers both the default pipe/marker mode (unchanged) and the Phase-1 pty-backed interactive mode:
the prompt-detection/expect state machine is tested cross-platform as a pure function; a real pty
open->expect->send->expect->close round trip is exercised only on POSIX (Python stdlib has no
Windows pty), and Windows asserts the clean "unavailable" report."""
import json
import os
import pathlib
import re
import shlex
import sys
import tempfile
import time
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))  # cli/

from redstrike_cli import engagement, launch, shell_session as ss  # noqa: E402

_POSIX = os.name != "nt"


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


class TestExpectStateMachine(unittest.TestCase):
    """Pure prompt-detection/expect decision + buffer-cap, tested without a real pty (any OS)."""

    def test_append_capped_under_and_over(self):
        # under the cap: nothing dropped
        self.assertEqual(ss._append_capped("abc", "def", 100), ("abcdef", False))
        # exactly at the cap: nothing dropped
        self.assertEqual(ss._append_capped("abcd", "ef", 6), ("abcdef", False))
        # over the cap: keep the most recent tail and flag truncation
        buf, trunc = ss._append_capped("abcdef", "ghij", 8)
        self.assertEqual((buf, trunc), ("cdefghij", True))
        # non-positive cap disables the cap entirely
        self.assertEqual(ss._append_capped("x" * 100, "y" * 100, 0), ("x" * 100 + "y" * 100, False))

    def test_decision_match_wins_even_at_deadline(self):
        pat = re.compile(r"msf6 > ")
        dec = ss.expect_decision("banner...\nmsf6 > ", pat,
                                 now=100.0, last_data_at=100.0, idle_timeout=2.0, deadline=50.0)
        self.assertEqual(dec["state"], "match")
        self.assertEqual(dec["match_end"], len("banner...\nmsf6 > "))

    def test_decision_idle_after_quiet_window(self):
        pat = re.compile(r"NEVER")
        dec = ss.expect_decision("working...", pat,
                                 now=10.0, last_data_at=7.0, idle_timeout=2.0, deadline=100.0)
        self.assertEqual(dec["state"], "idle")

    def test_decision_idle_takes_precedence_over_timeout(self):
        # both the idle window AND the overall deadline have passed -> idle (the informative stop)
        dec = ss.expect_decision("done", re.compile(r"NO"),
                                 now=20.0, last_data_at=15.0, idle_timeout=2.0, deadline=18.0)
        self.assertEqual(dec["state"], "idle")

    def test_decision_timeout_when_still_streaming(self):
        # data kept arriving (not idle) but the overall deadline passed -> timeout
        dec = ss.expect_decision("streaming", re.compile(r"NO"),
                                 now=20.0, last_data_at=19.9, idle_timeout=2.0, deadline=18.0)
        self.assertEqual(dec["state"], "timeout")

    def test_decision_pending_otherwise(self):
        dec = ss.expect_decision("partial", re.compile(r"PROMPT"),
                                 now=5.0, last_data_at=4.9, idle_timeout=2.0, deadline=100.0)
        self.assertEqual(dec["state"], "pending")

    def test_decision_idle_disabled_with_zero(self):
        # idle_timeout<=0 disables idle; with no match and before the deadline -> pending
        dec = ss.expect_decision("quiet", re.compile(r"NO"),
                                 now=100.0, last_data_at=1.0, idle_timeout=0, deadline=1000.0)
        self.assertEqual(dec["state"], "pending")


class TestInteractivePlatformGuard(unittest.TestCase):
    """The Windows / non-pty path must cleanly report 'unavailable' and never launch a broker."""

    @unittest.skipIf(_POSIX, "Windows-only: pty is unavailable here")
    def test_open_interactive_unavailable_on_windows(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d) / "eng"
            (eng / "runtime").mkdir(parents=True)
            res = ss.open_interactive(eng, "echo hi")
            self.assertFalse(res["ok"])
            self.assertEqual(res["status"], "unavailable")
            self.assertIn("POSIX", res["reason"])


@unittest.skipUnless(_POSIX, "pty-backed interactive mode is POSIX-only")
class TestInteractivePty(unittest.TestCase):
    """Real pty round trip: open an interactive tool, drive its sub-prompts, confirm the session
    is NOT killed on a sub-prompt or on an expect timeout (the exact failure this phase fixes)."""

    def _eng(self, td):
        repo = pathlib.Path(td) / "repo"
        (repo / "engagements").mkdir(parents=True)
        fields = engagement.build_fields(client="Acme", authorized_by="sec",
                                         domains=["*.acme.test"])
        engagement.scaffold(repo, fields, operator="t")
        eng = repo / "engagements" / fields["engagement"]
        launch.prepare_runtime(eng, repo, sys.executable)
        return eng

    def _interactive_cmd(self):
        # A trivial interactive REPL: prints a prompt, echoes each line, exits on 'quit'. The prompt
        # ('PROMPT> '), the echo prefix ('echo:') and 'BYE' are assembled via chr() so these exact
        # tokens never appear in the command text the pty echoes back -- an expect match therefore
        # proves we matched real program OUTPUT, not the echoed command source.
        prog = (
            "import sys\n"
            "P = chr(80) + 'ROMPT> '\n"       # 'PROMPT> '
            "E = chr(101) + 'cho:'\n"         # 'echo:'
            "while True:\n"
            "    sys.stdout.write(P); sys.stdout.flush()\n"
            "    line = sys.stdin.readline()\n"
            "    if not line:\n"
            "        break\n"
            "    line = line.strip()\n"
            "    if line == 'quit':\n"
            "        sys.stdout.write(chr(66) + 'YE\\n'); sys.stdout.flush(); break\n"  # 'BYE'
            "    sys.stdout.write(E + line + '\\n'); sys.stdout.flush()\n"
        )
        return f"{shlex.quote(sys.executable)} -u -c {shlex.quote(prog)}"

    def test_open_expect_send_roundtrip_keeps_session_alive(self):
        with tempfile.TemporaryDirectory() as d:
            eng = self._eng(d)
            sid = "pty-it"
            # The initial command is scope-gated exactly like run_command (defer disabled so the
            # in-scope python tool passes without an approval round trip).
            # read_timeout=0.0 => open writes the tool and returns at once, leaving the tool's echo
            # and first prompt in the buffer for the first expect (no drain race with expect below).
            opened = ss.open_interactive(eng, self._interactive_cmd(), session_id=sid, defer=False,
                                         read_timeout=0.0)
            self.assertTrue(opened.get("ok"), opened)
            self.assertTrue(opened.get("interactive"))
            try:
                # the tool's first prompt is detectable (match, not merely idle)
                r0 = ss.expect_output(eng, sid, pattern=r"PROMPT> ", idle_timeout=3.0, timeout=10.0)
                self.assertEqual(r0.get("status"), "match", r0)
                # drive a sub-prompt: send input (write-only), expect the program's response
                ss.send_input(eng, sid, "ping", append_newline=True, read_timeout=0.0)
                r = ss.expect_output(eng, sid, pattern=r"echo:ping", idle_timeout=3.0, timeout=10.0)
                self.assertTrue(r.get("ok"), r)
                self.assertEqual(r.get("status"), "match")
                self.assertTrue(r.get("matched"))
                self.assertIn("echo:ping", r.get("output", ""))
                # the next prompt is detectable again
                r2 = ss.expect_output(eng, sid, pattern=r"PROMPT> ", idle_timeout=3.0, timeout=5.0)
                self.assertEqual(r2.get("status"), "match")
                # an expect that never matches must TIME OUT -- not kill the session (the bug fixed)
                r3 = ss.expect_output(eng, sid, pattern=r"WILL_NOT_MATCH_XYZ",
                                      idle_timeout=0, timeout=1.0)
                self.assertEqual(r3.get("status"), "timeout")
                self.assertFalse(r3.get("ok"))
                alive = [x for x in ss.list_sessions(eng) if x["session_id"] == sid and x["alive"]]
                self.assertEqual(len(alive), 1, "session must survive an expect timeout")
                # drive the tool to exit; the persistent shell itself stays alive underneath it
                ss.send_input(eng, sid, "quit", append_newline=True, read_timeout=0.0)
                r4 = ss.expect_output(eng, sid, pattern=r"BYE", idle_timeout=3.0, timeout=5.0)
                self.assertEqual(r4.get("status"), "match")
                alive2 = [x for x in ss.list_sessions(eng) if x["session_id"] == sid and x["alive"]]
                self.assertEqual(len(alive2), 1, "the shell must survive the tool exiting")
            finally:
                ss.close_session(eng, sid)
            self.assertFalse((eng / "runtime" / "shells" / f"{sid}.json").exists())

    def test_open_interactive_is_scope_gated_fail_closed(self):
        with tempfile.TemporaryDirectory() as d:
            eng = self._eng(d)
            # an out-of-scope host is denied BEFORE any broker/tool launches
            res = ss.open_interactive(eng, "curl https://evil.com/x", session_id="pty-deny")
            self.assertFalse(res["ok"])
            self.assertEqual(res["status"], "denied")
            self.assertFalse((eng / "runtime" / "shells" / "pty-deny.json").exists())


if __name__ == "__main__":
    unittest.main()
