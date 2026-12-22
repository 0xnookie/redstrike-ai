import io
import pathlib
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))  # cli/

from redstrike_cli import engagement, engines, launch  # noqa: E402
from redstrike_cli.__main__ import main  # noqa: E402


class TestRegistry(unittest.TestCase):
    def test_default_is_claude_code_and_gated(self):
        eng = engines.get_engine()
        self.assertEqual(eng.name, "claude-code")
        self.assertTrue(eng.supports_tool_gating)
        self.assertIn("claude-code", engines.available())

    def test_ungated_engine_refused_by_default(self):
        with self.assertRaises(RuntimeError):
            engines.get_engine("codex")
        # lab/offline escape hatch
        self.assertEqual(engines.get_engine("codex", allow_ungated=True).name, "codex")
        self.assertNotIn("codex", engines.available())

    def test_unknown_engine(self):
        with self.assertRaises(KeyError):
            engines.get_engine("does-not-exist")

    def test_codex_adapter_is_fail_closed_not_a_skeleton(self):
        codex = engines.get_engine("codex", allow_ungated=True)  # import/construct is fine
        self.assertEqual(codex.name, "codex")
        self.assertFalse(codex.supports_tool_gating)
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as d:
            eng_dir = pathlib.Path(d)
            (eng_dir / "runtime").mkdir(parents=True)
            prep = SimpleNamespace(scope_json=eng_dir / "runtime" / "scope.json",
                                   scope={}, session_id="s")
            res = codex.run(prep, eng_dir, engines.Invocation(argv=["x"]), mode="autonomous")
            self.assertEqual(res.rc, 2)

    def test_opencode_is_live_safe(self):
        # engine: opencode's scope gate is proven fail-closed at parity and the adapter now enforces
        # the bounded autonomous contract (turn/cost/wall caps), so it is live-safe / available().
        oc = engines.get_engine("opencode")
        self.assertEqual(oc.name, "opencode")
        self.assertTrue(oc.supports_tool_gating)
        self.assertTrue(oc.supports_subagents)
        self.assertIn("opencode", engines.available())
        from redstrike_cli.engines import opencode as ocmod
        self.assertTrue(ocmod._bridge_path().is_file())


class _FakeEngine(engines.Engine):
    """A gated engine that records the dispatch and delegates prepare to the real launcher
    (so the scope summary still renders), proving cmd_run routes through the selected engine."""
    name = "fake"
    supports_tool_gating = True

    def __init__(self):
        self.calls: list[str] = []

    def preflight(self, repo):
        return []

    def is_available(self) -> bool:
        return False  # force the "print the plan" path without needing a real engine binary

    def auth_status(self):
        return (True, "")

    def prepare(self, engagement_dir, repo, python_exe, *, mode="interactive", extra_allow=None):
        self.calls.append(f"prepare:{mode}")
        return launch.prepare_runtime(engagement_dir, repo, python_exe, mode=mode, extra_allow=extra_allow)

    def gate(self, prep):
        self.calls.append("gate")
        return []

    def runtime_artifacts(self, prep, repo):
        return [("fake-config", "runtime/fake.json"), ("session", prep.session_id)]

    def build_invocation(self, prep, repo, prompt, *, mode="interactive", permission_mode="default",
                         allow=None, max_turns=200, max_budget=20.0, resume=False):
        self.calls.append(f"build:{mode}")
        allowed = ["Read", "WebFetch"] if mode == "autonomous" else None
        return engines.Invocation(argv=["fake-engine-bin", "--go", prompt], allowed=allowed)

    def run(self, prep, eng_dir, inv, *, mode="interactive", audit=None):
        self.calls.append(f"run:{mode}")
        return engines.RunResult(rc=0)


class TestRunWiring(unittest.TestCase):
    def _scaffold(self, repo: pathlib.Path) -> str:
        (repo / "engagements").mkdir()
        fields = engagement.build_fields(client="Acme", authorized_by="s", domains=["*.a.com"])
        engagement.scaffold(repo, fields, operator="t")
        return fields["engagement"]

    def test_run_dispatches_through_selected_engine(self):
        fake = _FakeEngine()
        # register a factory returning THIS instance so we can inspect .calls afterwards
        engines._REGISTRY["fake"] = lambda: fake  # type: ignore[assignment]
        try:
            with tempfile.TemporaryDirectory() as d:
                repo = pathlib.Path(d)
                eid = self._scaffold(repo)
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = main(["--repo", str(repo), "--no-color", "--no-banner",
                               "--engine", "fake", "run", eid, "--dry-run"])
                out = buf.getvalue()
            self.assertEqual(rc, 0, out)
            # dispatch actually went through the fake engine
            self.assertIn("prepare:interactive", fake.calls)
            self.assertIn("gate", fake.calls)
            self.assertIn("build:interactive", fake.calls)
            # and its invocation + artifacts were printed on the dry run
            self.assertIn("fake-engine-bin", out)
            self.assertIn("fake-config", out)
        finally:
            engines._REGISTRY.pop("fake", None)

    def test_ungated_engine_blocks_run_with_rc2(self):
        with tempfile.TemporaryDirectory() as d:
            repo = pathlib.Path(d)
            eid = self._scaffold(repo)
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main(["--repo", str(repo), "--no-color", "--no-banner",
                           "--engine", "codex", "run", eid, "--dry-run"])
            out = buf.getvalue()
        self.assertEqual(rc, 2, out)
        self.assertIn("fail-closed", out.lower())  # refused before any launch

    def test_default_engine_run_dry_run_unchanged(self):
        # the claude-code path must behave exactly as before (artifacts + key flags)
        with tempfile.TemporaryDirectory() as d:
            repo = pathlib.Path(d)
            eid = self._scaffold(repo)
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main(["--repo", str(repo), "--no-color", "--no-banner", "run", eid, "--dry-run"])
            out = buf.getvalue()
            eng = repo / "engagements" / eid
            self.assertEqual(rc, 0, out)
            self.assertTrue((eng / "runtime" / "settings.json").is_file())
            self.assertIn("--append-system-prompt-file", out)
            self.assertIn("--add-dir", out)


class TestOpencodePrepare(unittest.TestCase):
    """The opencode adapter renders real artifacts (reusing launch.prepare_runtime) and builds
    opencode argv — exercised without needing the opencode binary present."""

    def _scaffold(self, repo: pathlib.Path) -> tuple[str, pathlib.Path]:
        (repo / "engagements").mkdir()
        fields = engagement.build_fields(client="Acme", authorized_by="s", domains=["*.a.com"])
        engagement.scaffold(repo, fields, operator="t")
        eid = fields["engagement"]
        return eid, repo / "engagements" / eid

    def test_prepare_renders_config_plugin_roe_and_builds_argv(self):
        import sys as _sys
        oc = engines.get_engine("opencode", allow_ungated=True)
        with tempfile.TemporaryDirectory() as d:
            repo = pathlib.Path(d)
            _eid, eng_dir = self._scaffold(repo)
            prep = oc.prepare(eng_dir, repo, _sys.executable)

            # rendered opencode runtime
            oc_jsonc = eng_dir / "opencode.jsonc"
            plug = eng_dir / ".opencode" / "plugins" / "redstrike-scope-gate"
            self.assertTrue(oc_jsonc.is_file())
            self.assertTrue((plug / "index.mjs").is_file())
            self.assertTrue((plug / "package.json").is_file())
            self.assertTrue((eng_dir / "AGENTS.md").is_file())
            cfg_text = oc_jsonc.read_text(encoding="utf-8")
            self.assertIn("redstrike-scope-gate", cfg_text)
            self.assertIn("permission.hook", (plug / "index.mjs").read_text(encoding="utf-8"))

            # deny-all MCP isolation: no project servers + an mcp.use hard-deny in the config,
            # and OPENCODE_CONFIG_DIR relocated to an empty, engagement-local dir (no ambient global).
            self.assertIn('"servers": {}', cfg_text)
            self.assertIn("mcp.use", cfg_text)
            env = oc._gate_env(prep, eng_dir, "interactive")
            iso = pathlib.Path(env["OPENCODE_CONFIG_DIR"])
            self.assertTrue(iso.is_dir())
            self.assertEqual(iso.parent.resolve(), pathlib.Path(eng_dir).resolve())  # engagement-local
            self.assertFalse((iso / "opencode.json").exists())  # empty: no ambient global config

            # interactive invocation: TUI in the engagement dir with the prompt
            inv = oc.build_invocation(prep, repo, "do the thing")
            self.assertIn("--prompt", inv.argv)
            self.assertIn("do the thing", inv.argv)
            # prepare() resolves the engagement path (8.3 short -> long on Windows CI runners),
            # so compare the same resolved form the engine puts in argv, not the raw temp path.
            self.assertIn(str(pathlib.Path(eng_dir).resolve()), inv.argv)

            # autonomous invocation: headless `run --auto`, per-leg model
            inv2 = oc.build_invocation(prep, repo, "p", mode="autonomous",
                                       model="opencode/deepseek-v4.1-flash-free")
            self.assertEqual(inv2.argv[1], "run")
            self.assertIn("--auto", inv2.argv)
            self.assertIn("opencode/deepseek-v4.1-flash-free", inv2.argv)


if __name__ == "__main__":
    unittest.main()
