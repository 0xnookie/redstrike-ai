#!/usr/bin/env python3
"""CLI integration tests for opencode / DeepSeek model selection (stdlib, offline)."""
import io
import json
import os
import pathlib
import sys
import tempfile
import unittest
import unittest.mock as mock
from contextlib import redirect_stdout

HERE = pathlib.Path(__file__).resolve()
CLI = HERE.parents[1]
REPO = HERE.parents[2]
sys.path.insert(0, str(CLI))

from redstrike_cli import engagement, home, local_models as LM, providers, ui  # noqa: E402
from redstrike_cli.__main__ import build_parser, main  # noqa: E402

DISCOVERED = ["opencode/deepseek-v4.1-flash-free", "opencode-go/deepseek-v4-pro",
              "ollama/llama3.2:latest"]


def _run(argv):
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = main(argv)
    return rc, buf.getvalue()


class _IsolatedConfig(unittest.TestCase):
    """Keep the global ~/.redstrike/config.json out of tests; every test gets its own temp home."""

    def setUp(self):
        ui.set_color(False)
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = pathlib.Path(self._tmp.name).resolve()
        self.rs_home = self.tmp / ".redstrike"
        self._patch = mock.patch.object(providers, "_redstrike_dir", lambda: self.rs_home)
        self._patch.start()
        self.addCleanup(self._patch.stop)
        self._env_patch = mock.patch.dict(os.environ, {
            "REDSTRIKE_ENGINE": "", "OPENCODE_MODEL": "", "REDSTRIKE_MODEL": "",
            "ANTHROPIC_MODEL": "", "REDSTRIKE_SKILLS_DIR": str(self.tmp / "skills"),
        }, clear=False)
        self._env_patch.start()
        self.addCleanup(self._env_patch.stop)
        for k in ("REDSTRIKE_ENGINE", "OPENCODE_MODEL", "REDSTRIKE_MODEL", "ANTHROPIC_MODEL"):
            os.environ.pop(k, None)

    def _cfg(self):
        return providers.load_config()

    def _init_engagement(self, client="Acme", domain="*.acme.com"):
        repo = self.tmp / "repo"
        (repo / "engagements").mkdir(parents=True, exist_ok=True)
        fields = engagement.build_fields(client=client, authorized_by="sec@acme / auth-1",
                                         domains=[domain])
        eng = engagement.scaffold(repo, fields, operator="t")
        return repo, eng.name, eng


class TestEngineResolutionPure(unittest.TestCase):
    def test_looks_like_opencode_model(self):
        for m in ("opencode/deepseek-v4.1-flash-free", "opencode-go/deepseek-v4-pro",
                  "ollama/llama3.2:latest", "vllm/served-model", "OPENCODE/x"):
            self.assertTrue(LM.looks_like_opencode_model(m), m)
        for m in (None, "", "claude-opus-5-5", "deepseek-v4-pro",
                  "deepseek/deepseek-v4.1-flash", "anthropic/claude-opus-5-5"):
            self.assertFalse(LM.looks_like_opencode_model(m), m)

    def test_resolve_engine_name_precedence(self):
        self.assertEqual(LM.resolve_engine_name(), "claude-code")
        self.assertEqual(LM.resolve_engine_name(model="opencode/deepseek-v4.1-flash-free"), "opencode")
        self.assertEqual(LM.resolve_engine_name(model="ollama/llama3.2:latest"), "opencode")
        # flag beats env/config/model
        self.assertEqual(LM.resolve_engine_name("claude-code", env={"REDSTRIKE_ENGINE": "opencode"},
                                                config={"engine": "opencode"},
                                                model="opencode/x"), "claude-code")
        # env beats config/model
        self.assertEqual(LM.resolve_engine_name(env={"REDSTRIKE_ENGINE": "opencode"},
                                                config={}, model="claude-opus-5-5"), "opencode")
        # recognized model id beats the saved default engine (home picker cross-selection)
        self.assertEqual(LM.resolve_engine_name(config={"engine": "opencode"},
                                                model="claude-opus-5-5"), "claude-code")
        self.assertEqual(LM.resolve_engine_name(config={"engine": "claude-code"},
                                                model="opencode/x"), "opencode")
        self.assertFalse(LM.looks_like_native_claude_model("anthropic/claude-opus-5-5"))
        self.assertTrue(LM.looks_like_native_claude_model("claude-opus-5-5"))
        # unclassified custom model keeps the saved engine
        self.assertEqual(LM.resolve_engine_name(config={"engine": "opencode"},
                                                model="deepseek/custom"), "opencode")


class TestModelsCli(_IsolatedConfig):
    def test_models_list_shows_opencode_catalog_with_deepseek(self):
        with mock.patch.object(LM, "discover_opencode_models", lambda *a, **k: {
                "ok": True, "models": list(DISCOVERED), "source": "cli"}):
            rc, out = _run(["--repo", str(REPO), "--no-banner", "--no-color", "models", "list"])
        self.assertEqual(rc, 0, out)
        self.assertIn("opencode engine (live-safe)", out)
        self.assertIn("opencode/deepseek-v4.1-flash-free", out)
        self.assertIn("opencode-go/deepseek-v4-pro", out)
        self.assertIn("engine      claude-code", out)
        with mock.patch.object(LM, "discover_opencode_models", lambda *a, **k: {
                "ok": True, "models": list(DISCOVERED), "source": "cli"}):
            rc2, out2 = _run(["--repo", str(REPO), "--no-banner", "--no-color", "models", "providers"])
        self.assertEqual(rc2, 0, out2)
        self.assertIn("opencode-go/deepseek-v4-pro", out2)

    def test_models_use_opencode_and_switch_back(self):
        rc, out = _run(["--repo", str(REPO), "--no-banner", "--no-color", "models", "use",
                        "opencode", "--model", "opencode-go/deepseek-v4-pro"])
        self.assertEqual(rc, 0, out)
        self.assertEqual(self._cfg(), {"engine": "opencode", "model": "opencode-go/deepseek-v4-pro"})
        self.assertIn("engine      opencode", out)
        self.assertIn("opencode-go/deepseek-v4-pro", out)
        # active selection reflects opencode (no Shape-A provider resolution)
        with mock.patch.object(LM, "discover_opencode_models", lambda *a, **k: {
                "ok": True, "models": list(DISCOVERED), "source": "cli"}):
            rc2, out2 = _run(["--repo", str(REPO), "--no-banner", "--no-color", "models", "list"])
        self.assertEqual(rc2, 0, out2)
        self.assertIn("engine      opencode", out2)
        self.assertIn("opencode-go/deepseek-v4-pro", out2)
        # switching to a Shape-A profile clears the opencode engine + model
        rc3, out3 = _run(["--repo", str(REPO), "--no-banner", "--no-color", "models", "use",
                          "max-trust"])
        self.assertEqual(rc3, 0, out3)
        cfg = self._cfg()
        self.assertEqual(cfg.get("profile"), "max-trust")
        self.assertNotIn("engine", cfg)
        self.assertNotIn("model", cfg)
        # switching to Shape-A provider + model also works afterwards
        rc4, out4 = _run(["--repo", str(REPO), "--no-banner", "--no-color", "models", "use",
                          "deepseek", "--model", "deepseek-v4-pro"])
        self.assertEqual(rc4, 0, out4)
        cfg2 = self._cfg()
        self.assertEqual((cfg2.get("provider"), cfg2.get("model")), ("deepseek", "deepseek-v4-pro"))
        self.assertNotIn("engine", cfg2)

    def test_models_use_opencode_default_and_direct_model_target(self):
        rc, out = _run(["--repo", str(REPO), "--no-banner", "--no-color", "models", "use",
                        "opencode"])
        self.assertEqual(rc, 0, out)
        self.assertEqual(self._cfg(), {"engine": "opencode", "model": LM.OPENCODE_DEFAULT_MODEL})
        # retaining an existing opencode model when `use opencode` runs again
        providers.save_config({"engine": "opencode", "model": "opencode-go/deepseek-v4-pro"})
        rc2, _ = _run(["--repo", str(REPO), "--no-banner", "--no-color", "models", "use", "opencode"])
        self.assertEqual(rc2, 0)
        self.assertEqual(self._cfg()["model"], "opencode-go/deepseek-v4-pro")
        # direct target shorthand
        rc3, out3 = _run(["--repo", str(REPO), "--no-banner", "--no-color", "models", "use",
                          "opencode/deepseek-v4.1-flash-free"])
        self.assertEqual(rc3, 0, out3)
        self.assertEqual(self._cfg(), {"engine": "opencode", "model": "opencode/deepseek-v4.1-flash-free"})
        # unknown target still rejected
        rc4, out4 = _run(["--repo", str(REPO), "--no-banner", "--no-color", "models", "use", "nope"])
        self.assertEqual(rc4, 2, out4)
        self.assertIn("unknown profile/provider/engine", out4)

    def test_opencode_accepts_any_catalog_or_configured_provider_id(self):
        # The bundled catalog uses opencode/ and opencode-go/ prefixes, but a user-configured opencode
        # provider may expose any other provider/model id: `models use opencode --model <id>` accepts it and
        # persists engine=opencode so it routes to opencode regardless of prefix.
        rc, out = _run(["--repo", str(REPO), "--no-banner", "--no-color", "models", "use",
                        "opencode", "--model", "deepseek/deepseek-chat"])
        self.assertEqual(rc, 0, out)
        self.assertEqual(self._cfg(), {"engine": "opencode", "model": "deepseek/deepseek-chat"})
        repo, eid, _eng = self._init_engagement()
        rc2, out2 = _run(["--repo", str(repo), "--no-banner", "--no-color", "run", eid,
                          "--autonomous", "--dry-run"])
        self.assertEqual(rc2, 0, out2)
        self.assertIn("opencode engine selected - model: deepseek/deepseek-chat", out2)
        self.assertIn("-m deepseek/deepseek-chat", out2)
        self.assertNotIn("--allow-unproven-model", out2)

    def test_models_key_opencode_is_informational(self):
        rc, out = _run(["--repo", str(REPO), "--no-banner", "--no-color", "models", "key", "opencode"])
        self.assertEqual(rc, 0, out)
        self.assertIn("opencode manages its own provider auth", out)
        self.assertIn("opencode auth login", out)

    def test_config_engine_set_clears_incompatible_model(self):
        providers.save_config({"model": "claude-opus-5-5"})
        rc, out = _run(["--repo", str(REPO), "--no-banner", "--no-color", "config", "set",
                        "engine", "opencode"])
        self.assertEqual(rc, 0, out)
        cfg = self._cfg()
        self.assertEqual(cfg.get("engine"), "opencode")
        self.assertNotIn("model", cfg)
        providers.save_config({"engine": "opencode", "model": "opencode/deepseek-v4.1-flash-free"})
        rc2, out2 = _run(["--repo", str(REPO), "--no-banner", "--no-color", "config", "set",
                          "engine", "claude-code"])
        self.assertEqual(rc2, 0, out2)
        cfg2 = self._cfg()
        self.assertEqual(cfg2.get("engine"), "claude-code")
        self.assertNotIn("model", cfg2)
        rc3, out3 = _run(["--repo", str(REPO), "--no-banner", "--no-color", "config", "set",
                          "engine", "bogus"])
        self.assertEqual(rc3, 0, out3)
        self.assertIn("not a known engine", out3)


class TestRunOpencodeDryRun(_IsolatedConfig):
    def test_model_id_auto_selects_opencode_engine_autonomous(self):
        repo, eid, _eng = self._init_engagement()
        rc, out = _run(["--repo", str(repo), "--no-banner", "--no-color", "run", eid,
                        "--autonomous", "--dry-run",
                        "--model", "opencode/deepseek-v4.1-flash-free"])
        self.assertEqual(rc, 0, out)
        self.assertIn("opencode engine selected - model: opencode/deepseek-v4.1-flash-free", out)
        self.assertIn("run --archived --auto --format json -m opencode/deepseek-v4.1-flash-free", out)
        self.assertIn("model       opencode/deepseek-v4.1-flash-free", out)
        self.assertNotIn("--allow-unproven-model", out)
        self.assertEqual(os.environ.get("OPENCODE_MODEL"), "opencode/deepseek-v4.1-flash-free")

    def test_explicit_engine_opencode_accepts_any_catalog_id_and_local_model_prepare(self):
        repo, eid, _eng = self._init_engagement()
        rc, out = _run(["--repo", str(repo), "--engine", "opencode", "--no-banner", "--no-color",
                        "run", eid, "--autonomous", "--dry-run",
                        "--model", "opencode-go/deepseek-v4-pro"])
        self.assertEqual(rc, 0, out)
        self.assertIn("-m opencode-go/deepseek-v4-pro", out)
        # local Ollama model id: OPENCODE_MODEL is exported BEFORE prepare, so the provider block renders
        rc2, out2 = _run(["--repo", str(repo), "--no-banner", "--no-color", "run", eid,
                          "--autonomous", "--dry-run", "--model", "ollama/llama3.2:latest"])
        self.assertEqual(rc2, 0, out2)
        cfg = (_eng / "opencode.jsonc").read_text(encoding="utf-8")
        self.assertIn('"ollama"', cfg)
        self.assertIn("http://127.0.0.1:11434/v1", cfg)
        self.assertIn("-m ollama/llama3.2:latest", out2)

    def test_interactive_dry_run_sets_opencode_model_env(self):
        repo, eid, _eng = self._init_engagement()
        rc, out = _run(["--repo", str(repo), "--no-banner", "--no-color", "run", eid,
                        "--dry-run", "--model", "opencode/deepseek-v4.1-flash-free"])
        self.assertEqual(rc, 0, out)
        self.assertIn("opencode engine selected - model: opencode/deepseek-v4.1-flash-free", out)
        self.assertIn("opencode config", out)
        self.assertIn("--prompt", out)
        self.assertEqual(os.environ.get("OPENCODE_MODEL"), "opencode/deepseek-v4.1-flash-free")

    def test_saved_opencode_selection_applies_without_flags(self):
        repo, eid, _eng = self._init_engagement()
        providers.save_config({"engine": "opencode", "model": "opencode-go/deepseek-v4-pro"})
        rc, out = _run(["--repo", str(repo), "--no-banner", "--no-color", "run", eid,
                        "--autonomous", "--dry-run"])
        self.assertEqual(rc, 0, out)
        self.assertIn("opencode engine selected - model: opencode-go/deepseek-v4-pro", out)
        self.assertIn("-m opencode-go/deepseek-v4-pro", out)
        self.assertEqual(os.environ.get("OPENCODE_MODEL"), "opencode-go/deepseek-v4-pro")

    def test_explicit_claude_engine_overrides_saved_opencode_cleanly(self):
        repo, eid, _eng = self._init_engagement()
        providers.save_config({"engine": "opencode", "model": "opencode/deepseek-v4.1-flash-free"})
        rc, out = _run(["--repo", str(repo), "--engine", "claude-code", "--no-banner", "--no-color",
                        "run", eid, "--dry-run"])
        self.assertEqual(rc, 0, out)
        self.assertNotIn("opencode/deepseek", out)
        self.assertNotIn("--model opencode", out)
        # explicit Claude engine + opencode model id is refused with a clear hint (instead of passing
        # an opencode slug to claude)
        rc2, out2 = _run(["--repo", str(repo), "--engine", "claude-code", "--no-banner",
                          "--no-color", "run", eid, "--dry-run",
                          "--model", "opencode/deepseek-v4.1-flash-free"])
        self.assertEqual(rc2, 2, out2)
        self.assertIn("opencode/local model id", out2)

    def test_doctor_reports_opencode_selection(self):
        providers.save_config({"engine": "opencode", "model": "opencode-go/deepseek-v4-pro"})
        with mock.patch.object(LM, "discover_opencode_models", lambda *a, **k: {
                "ok": True, "models": list(DISCOVERED), "source": "cli"}), \
             mock.patch("redstrike_cli.engines.opencode.OpencodeEngine.is_available", lambda self: True), \
             mock.patch("redstrike_cli.engines.opencode.OpencodeEngine.preflight",
                        lambda self, repo: []), \
             mock.patch("redstrike_cli.preflight.run_doctor",
                        lambda *a, **k: (0, "roster ok")):
            from redstrike_cli import __main__ as M
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = M._doctor_provider_block("opencode")
            out = buf.getvalue()
        self.assertEqual(rc, None)
        self.assertIn("engine model (opencode)", out)
        self.assertIn("opencode-go/deepseek-v4-pro", out)
        self.assertIn("opencode/deepseek-v4.1-flash-free", out)
        self.assertIn("live-safe", out)


class TestHomePickerOpencode(_IsolatedConfig):
    def test_picker_lists_and_selects_opencode_deepseek_model(self):
        repo, eid, _eng = self._init_engagement()
        default, native = home.native_models()
        calls = []

        def launch(eid_, mode, model=None):
            calls.append((eid_, mode, model))
            return 7

        it = iter(["1", "", str(len(native) + 1)])  # engagement, interactive, first opencode model
        out = io.StringIO()
        with mock.patch.object(home, "opencode_models", lambda: list(DISCOVERED)):
            rc = home.run_home(repo, launch=launch, operator="t", ask=lambda p: next(it),
                               stream=out, banner=False, engine=None)
        self.assertEqual(rc, 7)
        self.assertEqual(calls, [(eid, "interactive", "opencode/deepseek-v4.1-flash-free")])
        text = out.getvalue()
        self.assertIn("opencode (auto-selects the opencode engine", text)
        self.assertIn("opencode/deepseek-v4.1-flash-free", text)
        self.assertIn("opencode-go/deepseek-v4-pro", text)

    def test_saved_opencode_selection_marks_default_and_banner(self):
        repo, eid, _eng = self._init_engagement()
        providers.save_config({"engine": "opencode", "model": "opencode-go/deepseek-v4-pro"})
        calls = []
        it = iter(["1", "", ""])  # keep the default model

        def launch(eid_, mode, model=None):
            calls.append((eid_, mode, model))
            return 0

        out = io.StringIO()
        with mock.patch.object(home, "opencode_models", lambda: list(DISCOVERED)):
            rc = home.run_home(repo, launch=launch, operator="t", ask=lambda p: next(it),
                               stream=out, banner=True, engine=None)
        self.assertEqual(rc, 0)
        self.assertEqual(calls, [(eid, "interactive", None)])
        text = out.getvalue()
        self.assertIn("engine: opencode", text)
        self.assertIn("keep opencode default (opencode-go/deepseek-v4-pro)", text)
        self.assertIn("opencode-go/deepseek-v4-pro  (default)", text)

    def test_picker_numbers_and_custom_slug_still_work(self):
        repo, eid, _eng = self._init_engagement()
        default, native = home.native_models()
        calls = []
        it = iter(["1", "", "1"])
        with mock.patch.object(home, "opencode_models", lambda: list(DISCOVERED)):
            home.run_home(repo, launch=lambda e, m, x=None: calls.append((e, m, x)) or 0,
                          operator="t", ask=lambda p: next(it), stream=io.StringIO(),
                          banner=False, engine=None)
        self.assertEqual(calls, [(eid, "interactive", native[0])])


if __name__ == "__main__":
    unittest.main()
