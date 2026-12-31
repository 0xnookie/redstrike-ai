import contextlib
import io
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))  # cli/

from redstrike_cli import approvals, autorun, engagement, launch, roe, settings, ui  # noqa: E402
from redstrike_cli.hooks import scope_gate as sg  # noqa: E402
import redstrike_cli.__main__ as M  # noqa: E402
from redstrike_cli.__main__ import main  # noqa: E402
from redstrike_cli.commands import run as _runmod  # noqa: E402  (cmd_run resolves the autonomous entry points here)

_REPO = pathlib.Path(__file__).resolve().parents[2]  # worktree/repo root holding scripts/


class TestAutonomousSettings(unittest.TestCase):
    def test_allowlist_and_bash_globs(self):
        base = settings.autonomous_allowlist()
        self.assertIn("WebFetch", base)
        self.assertIn("Bash", base)  # broad, but hook-gated (defers un-approved shell)
        self.assertEqual(settings.bash_allow_globs(["Bash(nmap *)", "WebFetch"]), ["nmap *"])
        self.assertEqual(settings.bash_allow_globs(["Bash"]), ["*"])
        self.assertEqual(settings.bash_allow_globs([]), [])

    def test_broad_allow_warnings(self):
        # bare Bash / wildcard glob → runs anything with no deferral
        self.assertTrue(settings.broad_allow_warnings(["Bash"]))
        self.assertTrue(settings.broad_allow_warnings(["Bash(*)"]))
        # an active-exploit tool pre-allow is flagged
        w = settings.broad_allow_warnings(["Bash(sqlmap --dump *)"])
        self.assertEqual(len(w), 1)
        self.assertIn("sqlmap", w[0])
        # a leading-wildcard glob is broad
        self.assertTrue(settings.broad_allow_warnings(["Bash(* --batch)"]))
        # a narrow recon pre-allow is NOT flagged
        self.assertEqual(settings.broad_allow_warnings(["Bash(nmap *)", "WebFetch"]), [])
        self.assertEqual(settings.broad_allow_warnings([]), [])

    def test_render_settings_mode_wires_defer(self):
        s = settings.render_settings(
            python_exe="py", hook_script=pathlib.Path("/h.py"), scope_json=pathlib.Path("/s.json"),
            mode="autonomous", gate_policy=pathlib.Path("/p.json"), approvals=pathlib.Path("/a.json"),
        )
        self.assertIn("WebFetch", s["permissions"]["allow"])
        self.assertIn("Bash", s["permissions"]["allow"])
        cmd = s["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
        self.assertIn("--defer", cmd)
        self.assertIn("--policy", cmd)
        self.assertIn("--approvals", cmd)
        si = settings.render_settings(
            python_exe="py", hook_script=pathlib.Path("/h.py"), scope_json=pathlib.Path("/s.json"),
        )
        self.assertNotIn("WebFetch", si["permissions"]["allow"])  # interactive stays read-only
        self.assertNotIn("--defer", si["hooks"]["PreToolUse"][0]["hooks"][0]["command"])


_SCOPE = {"in_scope": {"domains": ["*.a.com"], "cidrs": [], "urls": []}, "out_of_scope": {"domains": [], "cidrs": []}}
_PROT = [pathlib.Path("/eng/runtime"), pathlib.Path("/eng/scope.yaml")]


class TestDeferGate(unittest.TestCase):
    def _d(self, cmd, **kw):
        return sg.evaluate("Bash", {"command": cmd}, _SCOPE, _PROT, pathlib.Path("/eng"), **kw)["decision"]

    def test_unapproved_shell_defers(self):
        self.assertEqual(self._d("whoami", defer=True), "defer")  # not read-only, no pre-allow → defer

    def test_pre_allowed_glob_passes(self):
        self.assertEqual(self._d("nmap -sV a.com", defer=True, bash_allow=["nmap *"]), "pass")

    def test_approved_fingerprint_passes(self):
        fp = sg.fingerprint("Bash", {"command": "whoami"})
        self.assertEqual(self._d("whoami", defer=True, approvals=frozenset([fp])), "pass")

    def test_out_of_scope_denies_even_in_defer(self):
        self.assertEqual(self._d("curl https://evil-x.example-attacker.com/", defer=True), "deny")

    def test_no_defer_mode_passes(self):
        self.assertEqual(self._d("whoami"), "pass")  # interactive: not deferred

    def test_readonly_local_reads_pass_without_approval(self):
        # The orchestrator inspects its own ledgers with ls/cat/find/grep; these are the shell form
        # of the always-allowed Read/Grep/Glob tools and must PASS, not defer — otherwise an
        # autonomous run livelocks re-deferring the same `ls` every resumed leg (see the Kali report).
        for cmd in (
            "ls -la /eng/engagements/x/",
            "ls -la /eng/host-discovery/ 2>/dev/null && cat /eng/notebook.json",
            "find . -maxdepth 2 -name '*.json' -not -path './runtime/*' 2>/dev/null | sort",
            'ls -d */ 2>/dev/null; echo "==="; ls *.json 2>/dev/null; echo "==="; cat surface_ledger.json',
            "cat /eng/coverage_ledger.json",
            "grep -r token /eng/content-discovery/",
        ):
            self.assertEqual(self._d(cmd, defer=True), "pass", cmd)

    def test_readonly_fastpath_does_not_wave_through_danger(self):
        # the fast-path is read-only only: writes, exec, network and shell-spawn still defer/deny
        for cmd in (
            "cat /etc/passwd > /tmp/out",            # redirect to a file = a write
            "find . -name '*.py' -delete",           # find that deletes
            "find . -type f -exec rm {} ;",          # find that executes
            "cat urls.txt | xargs curl",             # pipes into a non-read-only command
            "echo pwned | sh",                       # pipe to shell
            "ls $(whoami)",                           # command substitution
            "tail -f /var/log/syslog",               # follow never returns
            "rm -rf /eng",                            # destructive
        ):
            self.assertIn(self._d(cmd, defer=True), ("defer", "deny"), cmd)


class TestAutonomousArgv(unittest.TestCase):
    def test_argv_shape(self):
        with tempfile.TemporaryDirectory() as d:
            repo = pathlib.Path(d)
            fields = engagement.build_fields(client="Acme", authorized_by="s", domains=["*.a.com"])
            engagement.scaffold(repo, fields, operator="t")
            eng = repo / "engagements" / fields["engagement"]
            prep = launch.prepare_runtime(eng, repo, "py", mode="autonomous", extra_allow=["Bash(nmap *)"])
            self.assertTrue((eng / "runtime" / "gate-policy.json").is_file())
            self.assertTrue((eng / "runtime" / "approvals.json").is_file())
            self.assertTrue(prep.pending_path.name == "approvals_pending.json")
            allowed = ["Read", "WebFetch", "Bash(nmap *)"]
            argv = launch.build_autonomous_argv("claude", repo, prep, "go", allowed, max_turns=50, max_budget=5.0)
            for tok in ("-p", "stream-json", "dontAsk", "--max-turns", "50", "--session-id", "--strict-mcp-config"):
                self.assertIn(tok, argv)
            i = argv.index("--allowedTools")  # must be last, consuming the allowlist
            self.assertEqual(argv[i + 1:], allowed)
            rargv = launch.build_autonomous_argv("claude", repo, prep, "go", allowed, max_turns=50, max_budget=5.0, resume=True)
            self.assertIn("--resume", rargv)
            self.assertNotIn("--session-id", rargv)


class TestAutorunParser(unittest.TestCase):
    def test_handle_events(self):
        s = autorun.RunSummary()
        buf = io.StringIO()
        autorun.handle_event(
            {"type": "system", "subtype": "init", "model": "m",
             "slash_commands": ["redstrike", "redstrike-xss-reflected", "other"], "mcp_servers": []},
            s, buf,
        )
        self.assertEqual(s.skills_loaded, 2)
        autorun.handle_event(
            {"type": "assistant", "message": {"content": [
                {"type": "tool_use", "name": "Bash", "input": {"command": "nmap x"}},
                {"type": "text", "text": "hi"}]}},
            s, buf,
        )
        self.assertEqual(s.tool_calls, 1)
        autorun.handle_event(
            {"type": "result", "subtype": "success", "num_turns": 3, "total_cost_usd": 0.12,
             "stop_reason": "end_turn", "permission_denials": [{"tool_name": "Bash"}], "result": "done\nmore"},
            s, buf,
        )
        self.assertEqual(s.subtype, "success")
        self.assertEqual(s.num_turns, 3)
        self.assertEqual(len(s.denials), 1)
        self.assertAlmostEqual(s.cost_usd, 0.12)

    def test_tool_result_errors_counted(self):
        s = autorun.RunSummary()
        buf = io.StringIO()
        # an assistant tool_use establishes the id->name correlation
        autorun.handle_event(
            {"type": "assistant", "message": {"content": [
                {"type": "tool_use", "id": "tu_1", "name": "Bash", "input": {"command": "ffuf ..."}}]}},
            s, buf,
        )
        # a failed tool_result (is_error) for that id is counted against the tool name
        autorun.handle_event(
            {"type": "user", "message": {"content": [
                {"type": "tool_result", "tool_use_id": "tu_1", "is_error": True, "content": "boom"}]}},
            s, buf,
        )
        # a successful tool_result is NOT counted
        autorun.handle_event(
            {"type": "user", "message": {"content": [
                {"type": "tool_result", "tool_use_id": "tu_1", "is_error": False}]}},
            s, buf,
        )
        self.assertEqual(s.tool_failures, [{"tool": "Bash", "exit_code": None, "phase": None, "count": 1}])

    def test_tokens_skills_agents_accounted(self):
        s = autorun.RunSummary()
        buf = io.StringIO()
        autorun.handle_event(
            {"type": "assistant", "message": {"usage": {"input_tokens": 1200, "output_tokens": 340},
             "content": [{"type": "tool_use", "name": "Skill", "id": "k1",
                          "input": {"skill": "redstrike-xss-reflected"}}]}}, s, buf)
        autorun.handle_event(
            {"type": "assistant", "message": {"usage": {"output_tokens": 210},
             "content": [{"type": "tool_use", "name": "Agent", "id": "a1",
                          "input": {"subagent_type": "xss-reflected-verify"}}]}}, s, buf)
        self.assertEqual(s.skills_run, 1)
        self.assertEqual(s.agents_run, 1)
        self.assertEqual(s.tokens_out, 550)      # 340 + 210 summed from per-turn usage
        self.assertEqual(s.tokens_in, 1200)
        # the Skill/Agent starts are still counted as tool calls, and rendered as distinct markers
        self.assertEqual(s.tool_calls, 2)
        out = buf.getvalue()
        self.assertIn("skill", out)
        self.assertIn("xss-reflected", out)
        self.assertNotIn("\x1b", out)            # 3-arg (no status) path stays plain — no escape codes
        self.assertNotIn("\r", out)
        # the terminal result's cumulative usage wins only when it's >= the running sum (never shrinks)
        autorun.handle_event(
            {"type": "result", "subtype": "success", "usage": {"input_tokens": 1500, "output_tokens": 400}}, s, buf)
        self.assertEqual(s.tokens_in, 1500)      # 1500 > 1200 -> adopted
        self.assertEqual(s.tokens_out, 550)      # 400 < 550 -> kept, no apparent regression

    def test_non_json_line_counting(self):
        import pathlib as _pl
        import tempfile as _tf
        # drive run_autonomous against a fake "claude" that emits a mix of JSON and chatty lines
        with _tf.TemporaryDirectory() as d:
            d = _pl.Path(d)
            script = d / "fake.py"
            script.write_text(
                "import sys\n"
                "print('a stray warning line')\n"
                "print('{\"type\": \"result\", \"subtype\": \"success\"}')\n"
                "print('another non-json line')\n"
            )
            argv = [sys.executable, str(script)]
            rc, s = autorun.run_autonomous(sys.executable, argv, d, d / "audit.jsonl", stream=io.StringIO())
            self.assertEqual(rc, 0)
            self.assertEqual(s.non_json_lines, 2)
            self.assertEqual(s.non_json_sample, "a stray warning line")


class _FakeProc:
    """A mock Popen for the interrupt-teardown path. In `hang` mode the first bounded wait times out
    (modelling a `claude -p` leg that ignores the polite terminate), forcing a hard kill."""

    def __init__(self, *, exits_within_grace=False, pid=4321):
        self.pid = pid
        self.returncode = 0 if exits_within_grace else None
        self._exits_within_grace = exits_within_grace
        self.killed = False
        self.terminated = False
        self.signals = []

    def send_signal(self, sig):
        self.signals.append(sig)

    def terminate(self):
        self.terminated = True

    def kill(self):
        self.killed = True
        self.returncode = -9

    def wait(self, timeout=None):
        if self._exits_within_grace or self.killed:
            return self.returncode
        raise subprocess.TimeoutExpired(cmd="claude", timeout=timeout)


class TestInterruptTeardown(unittest.TestCase):
    def test_bounded_wait_then_hard_kill(self):
        # A leg that ignores the polite terminate (wait times out) must be HARD-killed, not waited on
        # forever — and the returncode still comes back.
        proc = _FakeProc()
        rc = autorun._terminate_proc_group(proc, stream=io.StringIO(), grace=0.01)
        self.assertTrue(proc.killed)
        self.assertEqual(rc, -9)

    def test_clean_exit_within_grace_no_kill(self):
        # A leg that honours the terminate within the grace window is NOT hard-killed.
        proc = _FakeProc(exits_within_grace=True)
        rc = autorun._terminate_proc_group(proc, stream=io.StringIO(), grace=0.01)
        self.assertFalse(proc.killed)
        self.assertEqual(rc, 0)


class TestLiveStatus(unittest.TestCase):
    def test_formatters(self):
        self.assertEqual(ui.human_count(999), "999")
        self.assertEqual(ui.human_count(1540), "1.5k")
        self.assertEqual(ui.human_count(2_300_000), "2.3M")
        self.assertEqual(ui.fmt_elapsed(6), "6s")
        self.assertEqual(ui.fmt_elapsed(75), "1m15s")
        self.assertEqual(ui.short_skill("redstrike-xss-reflected"), "xss-reflected")
        self.assertEqual(ui.short_skill("offensive-xss"), "xss")

    def test_disabled_off_non_tty_is_plain(self):
        buf = io.StringIO()                       # StringIO is not a TTY -> disabled
        st = ui.LiveStatus(buf)
        self.assertFalse(st.enabled)
        st.start()                                # no-op
        st.log("hello")
        st.set_action("x"); st.set_tokens(10)
        st.stop(); st.stop()                      # idempotent, no escape codes emitted
        self.assertEqual(buf.getvalue(), "hello\n")

    def test_enabled_renders_status_line(self):
        buf = io.StringIO()
        st = ui.LiveStatus(buf, enabled=True)
        st.set_action("xss-reflected", verb="Running")
        st.set_tokens(1540)
        line = st._render()
        self.assertIn("Running xss-reflected", line)
        self.assertIn("1.5k tokens", line)
        self.assertIn("ctrl-c to stop", line)

    def test_enabled_log_clears_and_repaints(self):
        buf = io.StringIO()
        st = ui.LiveStatus(buf, enabled=True)
        st.log("permanent line")
        raw = buf.getvalue()
        self.assertIn("permanent line\n", raw)
        self.assertGreaterEqual(raw.count("\r\033[2K"), 2)   # clear-before-print + repaint-after


class TestBannerPanda(unittest.TestCase):
    def tearDown(self):
        ui.set_color(None)  # reset global colour override

    def test_panda_none_without_unicode(self):
        import os
        prev = os.environ.get("REDSTRIKE_ASCII")
        os.environ["REDSTRIKE_ASCII"] = "1"
        try:
            self.assertIsNone(ui.panda())             # legacy/ASCII console -> no half-block art
        finally:
            if prev is None:
                os.environ.pop("REDSTRIKE_ASCII", None)
            else:
                os.environ["REDSTRIKE_ASCII"] = prev

    def test_panda_renders_with_red_eye(self):
        from redstrike_cli.art import PANDA_RED
        ui.set_color(True)
        buf = io.StringIO()                            # StringIO has no .encoding -> unicode_ok True
        lines = ui.panda(stream=buf)
        self.assertIsNotNone(lines)
        self.assertGreater(len(lines), 10)             # dense multi-row character art
        # every line is pure printable ASCII apart from the ANSI colour codes
        for ln in lines:
            stripped = ln.replace(ui.BRIGHT_RED, "").replace(ui.BOLD, "").replace(ui.RESET, "")
            self.assertTrue(all(0x20 <= ord(c) <= 0x7E for c in stripped))
        red_rows = [i for i, ln in enumerate(lines) if ui.BRIGHT_RED in ln]
        self.assertTrue(red_rows)                      # the eye is coloured red
        self.assertLess(len(red_rows), len(lines))     # …only the eye, not every row
        self.assertEqual(set(red_rows), set(PANDA_RED))  # exactly the eye spans, nothing else

    def test_hero_banner_includes_panda_above_wordmark(self):
        from redstrike_cli import art
        ui.set_color(False)
        buf = io.StringIO()
        hero = ui.banner("sub", stream=buf, hero=True)
        plain = ui.banner("sub", stream=buf, hero=False)
        sig = max((r.strip() for r in art.PANDA), key=len)  # a distinctive panda row
        self.assertIn(sig, hero)                       # a panda row is present…
        self.assertNotIn(sig, plain)                   # …only when hero=True
        self.assertIn("█████", hero)                   # the REDSTRIKE wordmark still follows


class TestAutonomousRoe(unittest.TestCase):
    def test_autonomous_note(self):
        proj = {"authorized_by": "x", "window": {"start": "", "end": ""},
                "in_scope": {"domains": ["*.a.com"]}, "out_of_scope": {},
                "rules": {"approval_required_phases": ["exploitation"]}}
        t = roe.render_roe(proj, "eid", autonomous=True)
        self.assertIn("AUTONOMOUS", t)
        self.assertIn("HARD STOP", t)
        self.assertIn("deferred for operator approval", t)
        self.assertNotIn("deferred for operator approval", roe.render_roe(proj, "eid", autonomous=False))


class TestApprovals(unittest.TestCase):
    def test_pending_approve_roundtrip(self):
        with tempfile.TemporaryDirectory() as d:
            ap_path = pathlib.Path(d) / "approvals.json"
            pend_path = pathlib.Path(d) / "pending.json"
            approvals.ensure_files(ap_path, pend_path)
            deferred = [{"id": "t1", "name": "Bash", "input": {"command": "nmap -sV a.com"}}]
            self.assertEqual(approvals.record_deferred(pend_path, deferred), 1)
            self.assertEqual(approvals.record_deferred(pend_path, deferred), 0)  # dedupe
            pend = approvals.list_pending(pend_path)
            self.assertEqual(len(pend), 1)
            fp = pend[0]["fingerprint"]
            self.assertEqual(fp, sg.fingerprint("Bash", {"command": "nmap -sV a.com"}))  # matches hook
            moved = approvals.approve(ap_path, pend_path, [fp])
            self.assertEqual(len(moved), 1)
            self.assertEqual(approvals.list_pending(pend_path), [])
            self.assertIn(fp, json.loads(ap_path.read_text(encoding="utf-8"))["approved"])


class TestAutoResumeDefault(unittest.TestCase):
    """C3: --auto-resume is DEFAULT ON for --autonomous (so a bare `run --autonomous` drives to completion
    across resumed legs), with --no-auto-resume opting out to the one-shot behaviour. The supervisor itself
    still STOPS on terminal reasons (classify_resume), which is covered in test_runloop."""

    def _init_engagement(self):
        d = tempfile.mkdtemp()
        repo = pathlib.Path(d)
        (repo / "engagements").mkdir()
        main(["--repo", str(repo), "--no-color", "--no-banner", "init", "Acme",
              "--authorized-by", "x", "--domain", "*.acme.com", "--i-confirm-authorization"])
        return repo, engagement.engagement_id("Acme")

    def _run(self, repo, eid, *extra):
        # stub BOTH autonomous entry points so the dispatch is observable without a real engine/loop.
        # cmd_run resolves them as module globals of redstrike_cli.commands.run, so patch them there.
        orig_sup, orig_solo = _runmod._run_autonomous_supervised, _runmod._run_autonomous
        _runmod._run_autonomous_supervised = lambda *a, **k: 42   # the supervised (auto-resume) path
        _runmod._run_autonomous = lambda *a, **k: 7               # the one-shot (single drive) path
        try:
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = main(["--repo", str(repo), "--no-color", "--no-banner", "run", eid, "--autonomous", *extra])
            return rc
        finally:
            _runmod._run_autonomous_supervised, _runmod._run_autonomous = orig_sup, orig_solo

    def test_autonomous_defaults_to_supervised(self):
        repo, eid = self._init_engagement()
        self.assertEqual(self._run(repo, eid), 42)  # neither flag -> auto-resume ON -> supervised

    def test_no_auto_resume_opts_out(self):
        repo, eid = self._init_engagement()
        self.assertEqual(self._run(repo, eid, "--no-auto-resume"), 7)  # opted out -> single one-shot drive

    def test_explicit_auto_resume_supervised(self):
        repo, eid = self._init_engagement()
        self.assertEqual(self._run(repo, eid, "--auto-resume"), 42)  # explicit on -> supervised


class TestSeedCoverageDiffScope(unittest.TestCase):
    """C2: launch._seed_coverage_ledger PREFERS runtime/diff_scope_signals.json (the explicit operator CI
    diff-scope) when the ledger is absent, and records explicit_operator_scope on the created ledger."""

    def test_seed_uses_diff_scope_and_marks_explicit(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            (eng / "runtime").mkdir()
            (eng / "runtime" / "diff_scope_signals.json").write_text(json.dumps(["endpoint:api"]), encoding="utf-8")
            (eng / "runtime" / "ci_scope.json").write_text(
                json.dumps({"mode": "surface-diff", "base": "v1", "head": "v2",
                            "out_of_scope_classes": [{"class": "xxe", "reason": "r"}],
                            "baseline_engagement_ref": "acme-2026-10"}), encoding="utf-8")
            launch._seed_coverage_ledger(eng, _REPO, sys.executable)
            led = json.loads((eng / "coverage_ledger.json").read_text(encoding="utf-8"))
            self.assertIs(led.get("explicit_operator_scope"), True)
            self.assertEqual(led.get("baseline_engagement_ref"), "acme-2026-10")
            byid = {c["id"]: c for c in led["categories"]}
            self.assertEqual(byid["api"]["status"], "pending")        # the changed surface is in scope
            self.assertEqual(byid["xxe"]["status"], "skipped")        # unchanged surface skipped-with-reason
            self.assertTrue(byid["xxe"]["reason"])

    def test_seed_plain_run_has_no_explicit_scope(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            (eng / "runtime").mkdir()                                  # no diff_scope_signals.json
            launch._seed_coverage_ledger(eng, _REPO, sys.executable)
            led = json.loads((eng / "coverage_ledger.json").read_text(encoding="utf-8"))
            self.assertNotIn("explicit_operator_scope", led)          # unchanged: attempt-all, no narrowing
            self.assertEqual({c["id"]: c["status"] for c in led["categories"]}.get("xxe"), "pending")


if __name__ == "__main__":
    unittest.main()
