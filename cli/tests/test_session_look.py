"""The redstrike look: the "REDSTRIKE AI" wordmark, and the Claude Code UI settings (spinner verbs,
tips, startup announcement, status line) that restyle an interactive session."""
import io
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))  # cli/

from redstrike_cli import settings, ui  # noqa: E402
from redstrike_cli.hooks import statusline  # noqa: E402

_STATUSLINE = pathlib.Path(statusline.__file__)
_LOOK_KEYS = ("spinnerVerbs", "spinnerTipsOverride", "companyAnnouncements", "statusLine")
_SCOPE = {
    "engagement": "acme-2026-12-17",
    "window": {"start": "2026-12-17T00:00:00Z", "end": "2026-12-31T23:59:59Z"},
    "in_scope": {"domains": ["*.acme.com", "api.acme.com"], "cidrs": ["10.0.5.0/24"], "urls": []},
    "out_of_scope": {"domains": [], "cidrs": [], "urls": []},
}


class TestWordmark(unittest.TestCase):
    def tearDown(self):
        ui.set_color(None)

    def test_ai_in_red_beside_white_redstrike_when_wide(self):
        ui.set_color(True)
        out = ui.banner(stream=io.StringIO(), width=120)
        rows = out.split("\n")
        self.assertEqual(len(rows), 6)
        for row, ai in zip(rows, ui._AI_MARK):
            self.assertIn(ui.BOLD + ui.BRIGHT_WHITE, row)          # REDSTRIKE: white
            self.assertIn(ui.BOLD + ui.BRIGHT_RED + ai + ui.RESET, row)  # AI: red
            self.assertLess(row.index(ui.BRIGHT_WHITE), row.index(ui.BRIGHT_RED))

    def test_ai_dropped_on_a_narrow_terminal(self):
        ui.set_color(True)
        out = ui.banner(stream=io.StringIO(), width=80)
        self.assertNotIn(ui.BRIGHT_RED, out)       # no AI block to wrap and break the layout
        self.assertIn("██████╗ ███████╗", out)       # REDSTRIKE still shown

    def test_no_color_is_plain_text(self):
        ui.set_color(False)
        out = ui.banner(stream=io.StringIO(), width=120)
        self.assertNotIn("\033[", out)
        self.assertIn("█████╗ ██╗", out)

    def test_hero_panda_centred_over_the_wordmark(self):
        from redstrike_cli import art
        ui.set_color(False)
        out = ui.banner(stream=io.StringIO(), hero=True, width=120).split("\n")
        widest = max(art.PANDA, key=len)
        row = next(r for r in out if r.endswith(widest.rstrip()) and widest.strip() in r)
        lead = len(row) - len(row.lstrip(" "))
        self.assertGreater(lead, 10)                 # indented towards the middle, not flush-left
        self.assertLessEqual(max(len(r) for r in art.PANDA), 40)  # the small panda

    def test_ascii_fallback_names_ai(self):
        prev = os.environ.get("REDSTRIKE_ASCII")
        os.environ["REDSTRIKE_ASCII"] = "1"
        try:
            ui.set_color(False)
            out = ui.banner(stream=io.StringIO())
        finally:
            if prev is None:
                os.environ.pop("REDSTRIKE_ASCII", None)
            else:
                os.environ["REDSTRIKE_ASCII"] = prev
        self.assertIn("R E D S T R I K E  A I", out)


class TestSessionLookSettings(unittest.TestCase):
    def _render(self, mode, scope=_SCOPE):
        d = pathlib.Path(tempfile.mkdtemp())
        return settings.render_settings(
            python_exe="python3", hook_script=d / "hooks" / "scope_gate.py",
            scope_json=d / "runtime" / "scope.json", mode=mode, scope=scope,
        )

    def test_interactive_session_gets_the_look(self):
        s = self._render("interactive")
        self.assertEqual(s["spinnerVerbs"], {"mode": "replace", "verbs": list(ui.HACK_VERBS)})
        tips = s["spinnerTipsOverride"]
        self.assertTrue(tips["excludeDefault"])
        self.assertEqual(tips["label"], "redstrike")
        self.assertTrue(tips["tips"])
        self.assertTrue(all(isinstance(t, str) and "\n" not in t and len(t) <= 500 for t in tips["tips"]))
        self.assertLessEqual(len(tips["label"]), 40)
        (ann,) = s["companyAnnouncements"]
        self.assertIn("acme-2026-12-17", ann)
        self.assertIn("3 targets in scope", ann)
        self.assertIn("2026-12-31", ann)
        sl = s["statusLine"]
        self.assertEqual(sl["type"], "command")
        self.assertIn("statusline.py", sl["command"])
        self.assertIn("scope.json", sl["command"])

    def test_headless_run_has_none_of_it(self):
        s = self._render("autonomous")
        for k in _LOOK_KEYS:
            self.assertNotIn(k, s)

    def test_scope_gate_stays_the_first_hook(self):
        s = self._render("interactive")
        self.assertIn("scope_gate.py", s["hooks"]["PreToolUse"][0]["hooks"][0]["command"])

    def test_no_announcement_without_a_scope(self):
        s = self._render("interactive", scope=None)
        self.assertNotIn("companyAnnouncements", s)
        self.assertIn("spinnerVerbs", s)


class TestStatusLine(unittest.TestCase):
    NOW = statusline._dt.datetime(2026, 12, 20, tzinfo=statusline._dt.timezone.utc)

    def test_line(self):
        line = statusline.build_line(
            {"model": {"display_name": "Opus 5.5"}, "cost": {"total_cost_usd": 0.4231}},
            _SCOPE, [{"id": 1}, {"id": 2}], color=False, now=self.NOW,
        )
        self.assertEqual(
            line, "redstrike · acme-2026-12-17 · 3 in scope · 2 findings · window ends 2026-12-31 · Opus 5.5 · $0.42"
        )

    def test_singular_and_closed_window(self):
        later = statusline._dt.datetime(2027, 1, 5, tzinfo=statusline._dt.timezone.utc)
        line = statusline.build_line({}, _SCOPE, [{"id": 1}], color=False, now=later)
        self.assertIn("1 finding ·", line)
        self.assertIn("window closed", line)

    def _run(self, args, stdin):
        env = {**os.environ, "NO_COLOR": "1", "PYTHONIOENCODING": "utf-8"}
        return subprocess.run([sys.executable, str(_STATUSLINE), *args], input=stdin, capture_output=True,
                              text=True, encoding="utf-8", env=env, timeout=30)

    def test_script_reads_scope_and_findings(self):
        with tempfile.TemporaryDirectory() as d:
            rt = pathlib.Path(d) / "eng" / "runtime"
            rt.mkdir(parents=True)
            (rt / "scope.json").write_text(json.dumps(_SCOPE), encoding="utf-8")
            (rt.parent / "findings.json").write_text("[{}, {}, {}]", encoding="utf-8")
            r = self._run(["--scope", str(rt / "scope.json")], '{"model": {"display_name": "Opus 5.5"}}')
        self.assertEqual(r.returncode, 0)
        self.assertIn("acme-2026-12-17 · 3 in scope · 3 findings", r.stdout)
        self.assertIn("Opus 5.5", r.stdout)

    def test_script_never_fails(self):
        # a non-zero exit blanks Claude Code's status line, so bad input must still exit 0
        for args, stdin in ((["--scope", "/nonexistent/runtime/scope.json"], "not json"), ([], "{}")):
            r = self._run(args, stdin)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertTrue(r.stdout.startswith("redstrike"))


if __name__ == "__main__":
    unittest.main()
