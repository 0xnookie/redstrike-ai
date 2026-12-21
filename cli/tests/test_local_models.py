#!/usr/bin/env python3
"""P1.4 local model discovery / opencode provider config tests (stdlib only)."""
import json
import pathlib
import sys
import tempfile
import unittest
import unittest.mock as mock
from types import SimpleNamespace

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))  # cli/

from redstrike_cli import local_models as LM  # noqa: E402


class TestDefaultsAndParse(unittest.TestCase):
    def test_default_opencode_model_and_parse(self):
        self.assertEqual(LM.opencode_model_for_run(None, env={}), LM.OPENCODE_DEFAULT_MODEL)
        self.assertEqual(LM.opencode_model_for_run("x/y", env={"OPENCODE_MODEL": "a/b"}), "x/y")
        self.assertEqual(LM.opencode_model_for_run(None, env={"OPENCODE_MODEL": "ollama/llama3.2"}),
                         "ollama/llama3.2")
        self.assertEqual(LM.parse_local_model("ollama/llama3.2:latest"), ("ollama", "llama3.2:latest"))
        self.assertEqual(LM.parse_local_model("vllm/meta/llama-3"), ("vllm", "meta/llama-3"))
        self.assertIsNone(LM.parse_local_model("opencode/deepseek-v4.1-flash-free"))

    def test_resolve_base_url_normalization_and_env_override(self):
        self.assertEqual(LM.resolve_base_url("ollama", env={}), "http://127.0.0.1:11434")
        self.assertEqual(LM.resolve_base_url("vllm", env={}), "http://127.0.0.1:8000/v1")
        self.assertEqual(LM.resolve_base_url("ollama", env={"OLLAMA_HOST": "localhost:11435"}),
                         "http://localhost:11435")
        self.assertEqual(LM.resolve_base_url("vllm", env={"REDSTRIKE_VLLM_URL": "http://127.0.0.1:9000"}),
                         "http://127.0.0.1:9000/v1")
        self.assertEqual(LM.resolve_base_url("ollama", env={}, override="http://127.0.0.1:1/"),
                         "http://127.0.0.1:1")
        with self.assertRaises(ValueError):
            LM.resolve_base_url("nope", env={})


class TestLoopbackGovernance(unittest.TestCase):
    def test_loopback_allowed_and_remote_refused(self):
        ok, why = LM.local_url_allowed("http://127.0.0.1:11434", env={})
        self.assertTrue(ok, why)
        self.assertTrue(LM.local_url_allowed("http://localhost:8000/v1", env={})[0])
        self.assertTrue(LM.local_url_allowed("http://[::1]:11434", env={})[0])
        ok2, why2 = LM.local_url_allowed("http://10.1.2.3:11434", env={})
        self.assertFalse(ok2)
        self.assertIn("non-loopback", why2)
        self.assertFalse(LM.local_url_allowed("ftp://127.0.0.1/x", env={})[0])
        # explicit LAN/sovereign opt-in
        ok3, _ = LM.local_url_allowed("http://10.1.2.3:11434",
                                      env={"REDSTRIKE_ALLOW_REMOTE_LOCAL_MODELS": "1"})
        self.assertTrue(ok3)

    def test_remote_listing_refused_without_probe(self):
        calls = []
        res = LM.list_local_models(
            "ollama", env={"OLLAMA_BASE_URL": "http://10.9.9.9:11434"},
            fetcher=lambda url, **kw: calls.append(url) or {"models": []},
        )
        self.assertFalse(res["ok"])
        self.assertEqual(res["source"], "refused")
        self.assertEqual(calls, [])


class TestLocalListing(unittest.TestCase):
    def test_ollama_catalog_parse_and_prefix(self):
        def fake(url, **kw):
            self.assertEqual(url, "http://127.0.0.1:11434/api/tags")
            return {"models": [{"name": "llama3.2:latest"}, {"model": "qwen2.5-coder:7b"},
                               {"name": "llama3.2:latest"}]}
        res = LM.list_local_models("ollama", env={}, fetcher=fake)
        self.assertTrue(res["ok"])
        self.assertEqual(res["source"], "local-catalog")
        self.assertEqual(res["models"], ["ollama/llama3.2:latest", "ollama/qwen2.5-coder:7b"])

    def test_vllm_catalog_parse_and_prefix(self):
        def fake(url, **kw):
            self.assertEqual(url, "http://127.0.0.1:8000/v1/models")
            return {"data": [{"id": "meta-llama/Llama-3-8B"}, {"id": "meta-llama/Llama-3-8B"}]}
        res = LM.list_local_models("vllm", env={}, fetcher=fake)
        self.assertTrue(res["ok"])
        self.assertEqual(res["models"], ["vllm/meta-llama/Llama-3-8B"])

    def test_probe_failure_degrades_to_seed(self):
        def boom(url, **kw):
            raise TimeoutError("down")
        res = LM.list_local_models("ollama", env={}, fetcher=boom)
        self.assertTrue(res["ok"])
        self.assertEqual(res["source"], "seed-fallback")
        self.assertEqual(res["models"], LM.LOCAL_PROVIDERS["ollama"]["models"])

    def test_probe_false_returns_seed(self):
        res = LM.list_local_models("vllm", env={}, probe=False)
        self.assertEqual(res["source"], "seed")
        self.assertEqual(res["models"], ["vllm/local-model"])

    def test_reachable_empty_server_is_honest_empty(self):
        res = LM.list_local_models("vllm", env={}, fetcher=lambda url, **kw: {"data": []})
        self.assertTrue(res["ok"])
        self.assertEqual(res["models"], [])
        self.assertEqual(res["source"], "local-catalog")


class TestOpencodeCatalog(unittest.TestCase):
    def test_parse_cli_output_strips_ansi_and_annotations(self):
        raw = (
            "\x1b[32mopencode/deepseek-v4.1-flash-free\x1b[0m   free bundled\n"
            "opencode/gpt-5-nano\n"
            "not a model line\n"
            "opencode/gpt-5-nano\n"
        )
        self.assertEqual(LM._parse_opencode_models(raw),
                         ["opencode/deepseek-v4.1-flash-free", "opencode/gpt-5-nano"])

    def test_discover_uses_runner_and_degrades(self):
        def runner(cmd, timeout=None):
            self.assertEqual(cmd[1], "models")
            return SimpleNamespace(returncode=0, stdout="opencode/a\nopencode/b\n", stderr="")
        res = LM.discover_opencode_models(opencode_bin="opencode", runner=runner)
        self.assertEqual(res["source"], "cli")
        self.assertEqual(res["models"], ["opencode/a", "opencode/b"])

        def bad_runner(cmd, timeout=None):
            return SimpleNamespace(returncode=1, stdout="", stderr="boom")
        res2 = LM.discover_opencode_models(opencode_bin="opencode", runner=bad_runner)
        self.assertEqual(res2["source"], "seed-fallback")
        self.assertEqual(res2["models"], LM.OPENCODE_SEED_MODELS)

        with mock.patch.object(LM.shutil, "which", lambda _n: None):
            res3 = LM.discover_opencode_models()
        self.assertEqual(res3["source"], "seed-fallback")
        self.assertEqual(res3["models"], LM.OPENCODE_SEED_MODELS)


class TestProviderBlocks(unittest.TestCase):
    def test_selected_by_model_prefix_and_provider_env(self):
        b = LM.opencode_provider_blocks(env={}, model="ollama/llama3.2:latest")
        self.assertEqual(list(b), ["ollama"])
        self.assertEqual(b["ollama"]["options"]["baseURL"], "http://127.0.0.1:11434/v1")
        self.assertIn("llama3.2:latest", b["ollama"]["models"])
        b2 = LM.opencode_provider_blocks(env={"OPENCODE_PROVIDER": "vllm"},
                                         model="vllm/served-model")
        self.assertIn("vllm", b2)
        self.assertEqual(b2["vllm"]["options"]["baseURL"], "http://127.0.0.1:8000/v1")
        self.assertIn("served-model", b2["vllm"]["models"])
        # remote endpoint raises (fail-closed)
        with self.assertRaises(ValueError):
            LM.opencode_provider_blocks(env={"OLLAMA_BASE_URL": "http://192.168.1.10:11434"},
                                        model="ollama/llama3.2:latest")

    def test_no_local_selection_returns_empty(self):
        self.assertEqual(LM.opencode_provider_blocks(env={}, model="opencode/x"), {})


class TestModelsLocalCli(unittest.TestCase):
    def test_parser_and_local_command(self):
        from redstrike_cli.__main__ import build_parser, cmd_models
        import contextlib
        import io
        a = build_parser().parse_args(["models", "local", "--json"])
        self.assertEqual(a.action, "local")
        self.assertTrue(a.as_json)
        with mock.patch.object(LM, "local_provider_summary", lambda env=None: [
                {"provider": "ollama", "label": "Ollama", "base_url": "http://127.0.0.1:11434",
                 "allowed": True, "posture": "ok"}]), \
             mock.patch.object(LM, "list_local_models", lambda *a, **k: {
                 "ok": True, "models": ["ollama/llama3.2"], "source": "local-catalog"}), \
             mock.patch.object(LM, "discover_opencode_models", lambda *a, **k: {
                 "models": ["opencode/a"], "source": "cli"}):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cmd_models(a, pathlib.Path("."))
            self.assertEqual(rc, 0)
            doc = json.loads(buf.getvalue())
            self.assertEqual(doc["opencode"]["models"], ["opencode/a"])
            self.assertEqual(doc["local"][0]["models"], ["ollama/llama3.2"])


if __name__ == "__main__":
    unittest.main()
