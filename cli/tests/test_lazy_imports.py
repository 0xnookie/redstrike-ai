"""Hot-path import hygiene for the `redstrike` launcher (see __main__._LazyModule).

Locks two things so the startup optimization can't silently regress:

  1. Importing redstrike_cli.__main__ and building the full arg parser must NOT import the heavy,
     command-specific submodules — above all the autonomous stack (`runloop` -> `concurrent.futures`)
     and the `fleet` scheduler (which imports `runloop`). Only running a command that actually needs a
     module may pull it in. Checked in a FRESH interpreter (subprocess) because the rest of the test
     suite imports these modules in-process, which would otherwise mask a regression.

  2. build_parser() inlines the fleet / source-audit argument defaults as literals (so building the
     parser does not re-import those lazy modules on every invocation). This asserts each inlined
     parser default still equals its module constant, so the two cannot drift apart unnoticed.
"""
import argparse
import os
import pathlib
import subprocess
import sys
import unittest

CLI_DIR = pathlib.Path(__file__).resolve().parents[1]  # cli/
REPO = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(CLI_DIR))

# Every submodule __main__ defers via _LazyModule, plus concurrent.futures (reached only through
# runloop). None of these may be in sys.modules after a bare import + build_parser().
_HEAVY = [
    "redstrike_cli.runloop", "redstrike_cli.fleet", "redstrike_cli.launch",
    "redstrike_cli.curlparse", "redstrike_cli.diagnostics", "redstrike_cli.engagement",
    "redstrike_cli.reasoning_trace", "redstrike_cli.source_audit", "redstrike_cli.containment",
    "redstrike_cli.browser_backend", "redstrike_cli.approvals", "redstrike_cli.home",
    "redstrike_cli.engines", "redstrike_cli.login_replay", "redstrike_cli.retest",
    "redstrike_cli.nl_scope", "redstrike_cli.notifier", "redstrike_cli.settings",
    "concurrent.futures",
]


def _run(code: str) -> subprocess.CompletedProcess:
    env = {**os.environ, "PYTHONPATH": str(CLI_DIR)}
    return subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=env)


class TestHotPathStaysLight(unittest.TestCase):
    def test_import_and_build_parser_pull_no_heavy_modules(self):
        code = (
            "import sys\n"
            "import redstrike_cli.__main__ as m\n"
            "m.build_parser()\n"
            f"print(';'.join(n for n in {_HEAVY!r} if n in sys.modules))\n"
        )
        out = _run(code)
        self.assertEqual(out.returncode, 0, out.stderr)
        leaked = [n for n in out.stdout.strip().split(";") if n]
        self.assertEqual(leaked, [], f"hot path leaked heavy imports: {leaked}\n{out.stderr}")

    def test_version_command_stays_off_autonomous_stack(self):
        code = (
            "import sys, io, contextlib\n"
            "import redstrike_cli.__main__ as m\n"
            "with contextlib.redirect_stdout(io.StringIO()):  # keep the command's own output off our probe line\n"
            f"    m.main(['--repo', {str(REPO)!r}, '--no-color', '--no-banner', 'version'])\n"
            "watch = ('redstrike_cli.runloop', 'redstrike_cli.fleet', 'concurrent.futures')\n"
            "print(';'.join(n for n in watch if n in sys.modules))\n"
        )
        out = _run(code)
        self.assertEqual(out.returncode, 0, out.stderr)
        leaked = [n for n in out.stdout.strip().split(";") if n]
        self.assertEqual(leaked, [], f"`version` pulled the autonomous stack: {leaked}\n{out.stderr}")


class TestLazyModuleProxy(unittest.TestCase):
    def test_proxy_resolves_through_to_the_real_module(self):
        from redstrike_cli.__main__ import fleetmod, runloop
        # Attribute access resolves to the real module (and triggers the deferred import).
        self.assertTrue(callable(runloop.drive))
        self.assertEqual(fleetmod.DEFAULT_MAX_CONCURRENCY, 2)


class TestInlinedParserDefaultsMatchConstants(unittest.TestCase):
    """build_parser() uses inlined literals; these assert they still equal the module constants."""

    def _sub_default(self, parser, subcmd, dest):
        subparsers = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
        sub = subparsers.choices[subcmd]
        act = next(a for a in sub._actions if a.dest == dest)
        return act.default

    def test_fleet_defaults(self):
        from redstrike_cli import fleet
        from redstrike_cli.__main__ import build_parser
        p = build_parser()
        self.assertEqual(self._sub_default(p, "fleet", "max_concurrency"), fleet.DEFAULT_MAX_CONCURRENCY)
        self.assertEqual(self._sub_default(p, "fleet", "global_rps"), fleet.DEFAULT_GLOBAL_RPS)
        self.assertEqual(self._sub_default(p, "fleet", "max_turns"), fleet.DEFAULT_MAX_TURNS)
        self.assertEqual(self._sub_default(p, "fleet", "max_resumes"), fleet.DEFAULT_MAX_RESUMES)
        self.assertEqual(self._sub_default(p, "fleet", "poll_seconds"), fleet.DEFAULT_POLL_SECONDS)

    def test_audit_clone_timeout_default(self):
        from redstrike_cli import source_audit
        from redstrike_cli.__main__ import build_parser
        p = build_parser()
        self.assertEqual(self._sub_default(p, "audit", "clone_timeout"), source_audit.DEFAULT_TIMEOUT)


if __name__ == "__main__":
    unittest.main()
