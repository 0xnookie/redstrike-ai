import argparse
import contextlib
import io
import json
import os
import pathlib
import sys
import tempfile
import time
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))  # cli/

from redstrike_cli import engagement, home, ui  # noqa: E402
from redstrike_cli import nl_scope as nlscopemod  # noqa: E402
import redstrike_cli.__main__ as M  # noqa: E402


def _scaffold(repo, client, *, domains=(), cidrs=(), authorized_by="sec@x / SOW-1", window=None):
    fields = engagement.build_fields(client=client, authorized_by=authorized_by, domains=list(domains),
                                     cidrs=list(cidrs), window=window)
    return engagement.scaffold(repo, fields, operator="t")


def _script(*answers):
    """An `ask` that replays answers in order (None = EOF) and records the prompts it was shown."""
    it = iter(answers)
    prompts = []

    def ask(prompt):
        prompts.append(prompt)
        return next(it)
    ask.prompts = prompts
    return ask


class _Launch:
    def __init__(self, rc=7):
        self.calls, self.rc = [], rc

    def __call__(self, eid, mode, model=None):
        self.calls.append((eid, mode, model))
        return self.rc


class HomeTestCase(unittest.TestCase):
    def setUp(self):
        ui.set_color(False)
        self._tmp = tempfile.TemporaryDirectory()
        self.repo = pathlib.Path(self._tmp.name)
        (self.repo / "engagements").mkdir()

    def tearDown(self):
        ui.set_color(None)
        self._tmp.cleanup()

    def home(self, ask, launch=None, run_cli=None):
        launch = launch or _Launch()
        out = io.StringIO()
        rc = home.run_home(self.repo, launch=launch, operator="t", ask=ask, stream=out, banner=False,
                           run_cli=run_cli)
        return rc, launch, out.getvalue()


class TestListEngagements(HomeTestCase):
    def test_order_counts_and_template_skipped(self):
        acme = _scaffold(self.repo, "Acme", domains=["*.acme.com", "api.acme.com"])
        beta = _scaffold(self.repo, "Beta", cidrs=["10.0.0.0/24"])
        (acme / "findings.json").write_text(json.dumps([{"id": 1}, {"id": 2}]), encoding="utf-8")
        audit = beta / "runtime" / "autorun.jsonl"
        audit.write_text("# run\n", encoding="utf-8")
        future = time.time() + 3600
        os.utime(audit, (future, future))                      # beta ran most recently
        tpl = self.repo / "engagements" / "_template"
        tpl.mkdir()
        (tpl / "scope.yaml").write_text("engagement: tpl\n", encoding="utf-8")

        engs = home.list_engagements(self.repo)
        self.assertEqual([e.id for e in engs], [beta.name, acme.name])   # most recent first, no _template
        a = engs[1]
        self.assertEqual(a.findings, 2)
        self.assertIsNone(a.last_run)                          # never run
        self.assertEqual(a.targets, ["*.acme.com", "api.acme.com"])
        self.assertIsNotNone(engs[0].last_run)

    def test_unsigned_and_window_closed_flags(self):
        _scaffold(self.repo, "Old", domains=["old.example.com"], authorized_by=nlscopemod.UNSIGNED,
                  window=("2020-01-01T00:00:00Z", "2020-01-02T23:59:59Z"))
        (e,) = home.list_engagements(self.repo)
        self.assertTrue(e.unsigned)
        self.assertTrue(e.window_closed)
        lines = "\n".join(home.render_list([e]))
        self.assertIn("unsigned draft", lines)
        self.assertIn("window closed", lines)
        self.assertIn("never run", lines)
        self.assertIn("old.example.com", lines)


class TestHomeLoop(HomeTestCase):
    def test_open_existing_engagement_interactive(self):
        eng = _scaffold(self.repo, "Acme", domains=["*.acme.com"])
        rc, launch, out = self.home(_script("1", "", ""))       # open · interactive · default model
        self.assertEqual(launch.calls, [(eng.name, "interactive", None)])
        self.assertEqual(rc, 7)                                 # the session's exit code is returned
        self.assertIn(eng.name, out)

    def test_open_by_id_autonomous(self):
        eng = _scaffold(self.repo, "Acme", domains=["*.acme.com"])
        _, launch, _ = self.home(_script(eng.name, "a", ""))
        self.assertEqual(launch.calls, [(eng.name, "autonomous", None)])

    def test_pick_model_numbered_and_custom(self):
        eng = _scaffold(self.repo, "Acme", domains=["*.acme.com"])
        default, models = home.native_models()
        _, launch, out = self.home(_script("1", "", "1"))       # first catalogued model
        self.assertEqual(launch.calls, [(eng.name, "interactive", models[0])])
        self.assertIn(models[0], out)                           # shown on the picked-session rule
        _, launch, _ = self.home(_script("1", "", "claude-opus-4-7"))   # any slug, used as typed
        self.assertEqual(launch.calls, [(eng.name, "interactive", "claude-opus-4-7")])

    def test_autonomous_picker_shows_opus_4_6_default(self):
        from redstrike_cli import launch
        eng = _scaffold(self.repo, "Acme", domains=["*.acme.com"])
        # autonomous · Enter (keep the autonomous default) → launch gets model=None; cmd_run applies 4.6
        _, launch_cb, out = self.home(_script("1", "a", ""))
        self.assertEqual(launch_cb.calls, [(eng.name, "autonomous", None)])
        self.assertIn(launch.AUTONOMOUS_DEFAULT_MODEL, out)          # named on the picker's Enter line
        self.assertIn("default (autonomous)", out)

    def test_back_from_mode_then_quit(self):
        _scaffold(self.repo, "Acme", domains=["*.acme.com"])
        rc, launch, _ = self.home(_script("1", "b", "q"))       # back at mode: no model prompt
        self.assertEqual((rc, launch.calls), (0, []))

    def test_back_from_model_then_quit(self):
        _scaffold(self.repo, "Acme", domains=["*.acme.com"])
        rc, launch, _ = self.home(_script("1", "", "b", "q"))   # back at model → list, then quit
        self.assertEqual((rc, launch.calls), (0, []))

    def test_quit_and_eof(self):
        _scaffold(self.repo, "Acme", domains=["*.acme.com"])
        rc, launch, _ = self.home(_script("q"))
        self.assertEqual((rc, launch.calls), (0, []))
        rc, launch, _ = self.home(_script(None))                # Ctrl+D / EOF
        self.assertEqual((rc, launch.calls), (0, []))

    def test_help_lists_commands(self):
        _scaffold(self.repo, "Acme", domains=["*.acme.com"])
        _, _, out = self.home(_script("h", "q"))
        self.assertIn("redstrike run <eng> --autonomous", out)


class TestNewEngagement(HomeTestCase):
    def test_plain_language_sets_up_signed_engagement(self):
        _scaffold(self.repo, "Other", domains=["other.example.com"])
        ask = _script("test *.acme.com and api.acme.com, exclude admin.acme.com",
                      "",                       # accept the default client name
                      "sec@acme / SOW-1",       # authorized_by
                      "y",                      # confirm written authorization
                      "",                       # traffic identity: skip User-Agent
                      "",                       # traffic identity: skip header
                      "d",                      # dry-run
                      "")                       # default model
        rc, launch, out = self.home(ask)
        eid = engagement.engagement_id("acme.com")
        self.assertEqual(launch.calls, [(eid, "dry-run", None)])
        eng = self.repo / "engagements" / eid
        from redstrike_cli import yamlio
        scope = yamlio.load(eng / "scope.yaml")
        self.assertEqual(scope["authorized_by"], "sec@acme / SOW-1")
        self.assertEqual(scope["in_scope"]["domains"], ["*.acme.com", "api.acme.com"])
        self.assertEqual(scope["out_of_scope"]["domains"], ["admin.acme.com"])
        auth = json.loads((eng / "runtime" / "authorization.json").read_text(encoding="utf-8"))
        self.assertTrue(auth["operator_confirmed"])
        self.assertIn("excluded", out)

    def test_traffic_identity_captured_into_scope(self):
        ask = _script("test api.acme.com",
                      "",                                  # default client name
                      "sec@acme / SOW-1",                  # authorized_by
                      "y",                                 # confirm
                      "redstrike-h1-nookie/1",             # research User-Agent
                      "X-Bug-Bounty: nookie",              # identifier header
                      "d",                                 # dry-run
                      "")                                  # default model
        rc, launch, out = self.home(ask)
        from redstrike_cli import yamlio
        scope = yamlio.load(self._only_scope())
        self.assertEqual(scope["traffic_identity"]["user_agent"], "redstrike-h1-nookie/1")
        self.assertEqual(scope["traffic_identity"]["header"], "X-Bug-Bounty: nookie")

    def test_traffic_identity_skipped_leaves_scope_clean(self):
        ask = _script("test api.acme.com", "", "sec@acme / SOW-1", "y",
                      "", "",                              # skip both identity prompts
                      "d", "")
        rc, launch, out = self.home(ask)
        self.assertNotIn("traffic_identity", self._only_scope().read_text(encoding="utf-8"))

    def test_malformed_identity_header_is_ignored(self):
        ask = _script("test api.acme.com", "", "sec@acme / SOW-1", "y",
                      "",                                  # skip UA
                      "no-colon-here",                     # malformed header → ignored
                      "d", "")
        rc, launch, out = self.home(ask)
        self.assertNotIn("traffic_identity", self._only_scope().read_text(encoding="utf-8"))
        self.assertIn("ignoring header", out)

    def _only_scope(self):
        """The scope.yaml of the single engagement these tests create (no pre-scaffolded ones)."""
        engs = [p for p in (self.repo / "engagements").iterdir()
                if p.is_dir() and p.name != "_template" and (p / "scope.yaml").is_file()]
        self.assertEqual(len(engs), 1, f"expected exactly one engagement, got {engs}")
        return engs[0] / "scope.yaml"

    def test_not_confirmed_writes_nothing(self):
        # no engagements → the setup questions start right away
        rc, launch, out = self.home(_script("test api.acme.com", "", "sec@acme / SOW-1", "n", "q"))
        self.assertEqual((rc, launch.calls), (0, []))
        self.assertEqual(list((self.repo / "engagements").iterdir()), [])
        self.assertIn("nothing was written", out)

    def test_blank_authorization_writes_nothing(self):
        rc, launch, out = self.home(_script("test api.acme.com", "", "", "q"))
        self.assertEqual((rc, launch.calls), (0, []))
        self.assertEqual(list((self.repo / "engagements").iterdir()), [])
        self.assertIn("authorization record is required", out)

    def test_no_target_reprompts_then_backs_out(self):
        _scaffold(self.repo, "Acme", domains=["*.acme.com"])
        rc, launch, out = self.home(_script("pentest everything", "", "q"))
        self.assertEqual((rc, launch.calls), (0, []))
        self.assertIn("couldn't find a target", out)
        self.assertEqual(len(list((self.repo / "engagements").iterdir())), 1)

    def test_name_clash_is_reported(self):
        _scaffold(self.repo, "api.acme.com", domains=["api.acme.com"])   # same default name as below
        rc, launch, out = self.home(_script("test api.acme.com", "", "sec", "y", "", "", "q"))
        self.assertEqual(launch.calls, [])
        self.assertIn("already exists", out)


class _RunCli:
    """A fake `run_cli` hand-off that records each argv the console dispatches to the CLI."""
    def __init__(self, rc=0):
        self.calls, self.rc = [], rc

    def __call__(self, argv):
        self.calls.append(list(argv))
        return self.rc


class TestConsolePalette(HomeTestCase):
    def test_slash_handoff_commands(self):
        _scaffold(self.repo, "Acme", domains=["*.acme.com"])
        rc = _RunCli()
        self.home(_script("/doctor", "/models", "q"), run_cli=rc)
        self.assertEqual(rc.calls, [["doctor"], ["models"]])

    def test_slash_status_passes_engagement_arg(self):
        eng = _scaffold(self.repo, "Acme", domains=["*.acme.com"])
        rc = _RunCli()
        self.home(_script(f"/status {eng.name}", "q"), run_cli=rc)
        self.assertEqual(rc.calls, [["status", eng.name]])

    def test_slash_status_without_arg_asks(self):
        _scaffold(self.repo, "Acme", domains=["*.acme.com"])
        rc = _RunCli()
        _, _, out = self.home(_script("/status", "q"), run_cli=rc)
        self.assertEqual(rc.calls, [])                       # no id → nothing dispatched
        self.assertIn("which engagement", out.lower())

    def test_slash_handoff_without_run_cli_prints_hint(self):
        _scaffold(self.repo, "Acme", domains=["*.acme.com"])
        _, _, out = self.home(_script("/doctor", "q"))       # run_cli is None
        self.assertIn("redstrike doctor", out)

    def test_slash_open_launches(self):
        eng = _scaffold(self.repo, "Acme", domains=["*.acme.com"])
        _, launch, _ = self.home(_script(f"/open {eng.name}", "", ""))   # open · interactive · default
        self.assertEqual(launch.calls, [(eng.name, "interactive", None)])

    def test_slash_open_unknown_id_is_reported(self):
        _scaffold(self.repo, "Acme", domains=["*.acme.com"])
        _, launch, out = self.home(_script("/open nope", "q"))
        self.assertEqual(launch.calls, [])
        self.assertIn("no engagement", out.lower())

    def test_slash_quit(self):
        _scaffold(self.repo, "Acme", domains=["*.acme.com"])
        rc, launch, _ = self.home(_script("/quit"))
        self.assertEqual((rc, launch.calls), (0, []))

    def test_slash_new_seeds_description(self):
        _scaffold(self.repo, "Other", domains=["other.example.com"])
        # /new <desc> → new_engagement runs with that description; decline authorization → back to prompt → quit
        _, launch, out = self.home(_script("/new test api.acme.com", "", "sec@acme / SOW-1", "n", "q"))
        self.assertEqual(launch.calls, [])
        self.assertIn("nothing was written", out)

    def test_unknown_slash_command_warns(self):
        _scaffold(self.repo, "Acme", domains=["*.acme.com"])
        _, _, out = self.home(_script("/bogus", "q"))
        self.assertIn("unknown command", out.lower())

    def test_footer_line_is_shown(self):
        _scaffold(self.repo, "Acme", domains=["*.acme.com"])
        _, _, out = self.home(_script("q"))
        self.assertIn("redstrike", out)
        self.assertIn("1 engagement", out)                   # singular, one engagement

    def test_footer_line_pure(self):
        for _ in range(3):
            _scaffold(self.repo, f"c{_}", domains=[f"c{_}.example.com"])
        line = home.footer_line(self.repo, n_engagements=3)
        self.assertIn("3 engagements", line)
        self.assertIn("redstrike", line)


class TestOnboard(HomeTestCase):
    def test_onboard_runs_doctor_and_persists_model(self):
        rc = _RunCli()
        default, models = home.native_models()
        out = io.StringIO()
        # keep engine · doctor · pick first catalogued model (persist)
        home.onboard(self.repo, _script("", "1"), stream=out, run_cli=rc)
        self.assertIn(["doctor"], rc.calls)
        self.assertIn(["models", "use", "anthropic", "--model", models[0]], rc.calls)
        self.assertIn("onboarding complete", out.getvalue())

    def test_onboard_switch_to_opencode(self):
        rc = _RunCli()
        out = io.StringIO()
        home.onboard(self.repo, _script("o", ""), stream=out, run_cli=rc)   # switch engine, keep model default
        self.assertIn(["models", "use", "opencode"], rc.calls)
        self.assertIn(["doctor"], rc.calls)


class TestMainWiring(HomeTestCase):
    def test_engagement_shortcut(self):
        eng = _scaffold(self.repo, "Acme", domains=["*.acme.com"])
        r = str(self.repo)
        self.assertEqual(M._engagement_shortcut(["--repo", r, eng.name]), ["--repo", r, "run", eng.name])
        self.assertEqual(M._engagement_shortcut(["--repo", r, "--no-color", eng.name, "--dry-run"]),
                         ["--repo", r, "--no-color", "run", eng.name, "--dry-run"])
        for argv in (["--repo", r, "status", eng.name], ["--repo", r, "engagements"], ["--repo", r]):
            self.assertEqual(M._engagement_shortcut(argv), argv)   # subcommand / non-engagement / none

    def test_home_launch_builds_gated_run(self):
        seen = []
        orig = M._DISPATCH["run"]
        M._DISPATCH["run"] = lambda a, repo: seen.append(a) or 0
        try:
            launch = M._home_launch(argparse.Namespace(engine=None, no_color=True), self.repo)
            launch("eng-1", "autonomous")
            launch("eng-1", "dry-run")
            launch("eng-1", "interactive")
            launch("eng-1", "interactive", "claude-opus-4-8")
        finally:
            M._DISPATCH["run"] = orig
        a, d, i, m = seen
        self.assertEqual((a.engagement, a.autonomous, a.dry_run, a.no_banner, a.no_color),
                         ("eng-1", True, False, True, True))
        self.assertEqual((d.autonomous, d.dry_run), (False, True))
        self.assertEqual((i.autonomous, i.dry_run), (False, False))
        self.assertIsNone(i.model)                              # no model picked → engine default
        self.assertEqual(m.model, "claude-opus-4-8")           # picked model → `run --model`

    def test_bare_main_off_tty_prints_help(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = M.main(["--repo", str(self.repo), "--no-banner"])
        self.assertEqual(rc, 0)
        self.assertIn("usage: redstrike", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
