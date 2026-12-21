#!/usr/bin/env python3
"""P1.4 console provider tests: connect opencode + model chooser + local Ollama/vLLM."""
import json
import pathlib
import sys
import unittest
from http import HTTPStatus
from types import SimpleNamespace

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
sys.path.insert(0, str(SCRIPTS))

import console_control as cc  # noqa: E402

_ENV_VARS = (
    "ANTHROPIC_BASE_URL", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_API_KEY",
    "CLAUDE_CODE_OAUTH_TOKEN", "ANTHROPIC_MODEL",
    "ANTHROPIC_DEFAULT_OPUS_MODEL", "ANTHROPIC_DEFAULT_SONNET_MODEL",
    "ANTHROPIC_DEFAULT_HAIKU_MODEL", "CLAUDE_CODE_SUBAGENT_MODEL",
    "CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS",
    "OPENCODE_MODEL", "OPENCODE_PROVIDER", "OLLAMA_BASE_URL", "VLLM_BASE_URL",
    "OLLAMA_HOST", "REDSTRIKE_VLLM_URL", "REDSTRIKE_ALLOW_REMOTE_LOCAL_MODELS",
    "REDSTRIKE_ENGINE",
)


def _instance(token="tok"):
    cls = cc.make_control_handler(pathlib.Path("."), token)
    inst = cls.__new__(cls)
    inst._captured = []
    inst._json = lambda status, obj: inst._captured.append((status, obj))  # type: ignore[attr-defined]
    return inst


class _Base(unittest.TestCase):
    def setUp(self):
        import os
        self.os = os
        self._saved_env = {k: os.environ.get(k) for k in _ENV_VARS}
        for k in _ENV_VARS:
            os.environ.pop(k, None)
        self._saved_target = cc._ENGINE_TARGET
        self._saved_consent = dict(cc._CONSENT)
        self._saved_source = dict(cc._CRED_SOURCE)
        self._saved_cache = dict(cc._MODELS_CACHE)
        self._saved_selected = dict(cc._SELECTED_MODEL)
        cc._ENGINE_TARGET = "claude"
        cc._CONSENT.clear()
        cc._CRED_SOURCE.clear()
        cc._MODELS_CACHE.clear()
        cc._SELECTED_MODEL.clear()

    def tearDown(self):
        for k, v in self._saved_env.items():
            if v is None:
                self.os.environ.pop(k, None)
            else:
                self.os.environ[k] = v
        cc._ENGINE_TARGET = self._saved_target
        cc._CONSENT.clear()
        cc._CONSENT.update(self._saved_consent)
        cc._CRED_SOURCE.clear()
        cc._CRED_SOURCE.update(self._saved_source)
        cc._MODELS_CACHE.clear()
        cc._MODELS_CACHE.update(self._saved_cache)
        cc._SELECTED_MODEL.clear()
        cc._SELECTED_MODEL.update(self._saved_selected)


class TestRegistryAndConnect(_Base):
    def test_opencode_entry_and_local_entries(self):
        oc = cc._PROVIDERS["opencode"]
        self.assertTrue(oc["live"])
        self.assertTrue(oc["authless"])
        self.assertEqual(oc["engine"], "opencode")
        self.assertEqual(oc["model_var"], "OPENCODE_MODEL")
        self.assertIn("opencode/deepseek-v4.1-flash-free", oc["models"])
        self.assertEqual(oc["catalog"], "opencode")
        self.assertFalse(oc["third_party"])
        for pid, base in (("ollama", "http://127.0.0.1:11434"),
                          ("vllm", "http://127.0.0.1:8000/v1")):
            p = cc._PROVIDERS[pid]
            self.assertTrue(p["authless"])
            self.assertTrue(p["local"])
            self.assertEqual(p["engine"], "opencode")
            self.assertEqual(p["base_url"], base)
            self.assertEqual(p["catalog"], pid)

    def test_connect_opencode_activates_engine_and_choose_model(self):
        inst = _instance()
        inst._set_auth("opencode", {})
        status, body = inst._captured[-1]
        self.assertEqual(status, HTTPStatus.OK)
        self.assertEqual(cc._ENGINE_TARGET, "opencode")
        self.assertEqual(body["engine"], "opencode")
        self.assertEqual(body["engine_target"], "opencode")
        self.assertFalse(body["third_party"])
        self.assertIsNone(body["consent"])
        oc = body["providers"]["opencode"]
        self.assertTrue(oc["connected"])
        self.assertEqual(oc["via"], "engine")
        self.assertTrue(oc["is_active_engine"])
        self.assertEqual(oc["model"], cc._PROVIDERS["opencode"]["default_model"])
        self.assertNotIn("sk-", json.dumps(body))

        # choose a model -> OPENCODE_MODEL set, snapshot reflects it
        inst._set_auth("opencode", {"action": "set_model", "model": "opencode/gpt-5-nano"})
        status2, body2 = inst._captured[-1]
        self.assertEqual(status2, HTTPStatus.OK)
        self.assertEqual(self.os.environ["OPENCODE_MODEL"], "opencode/gpt-5-nano")
        self.assertEqual(body2["providers"]["opencode"]["model"], "opencode/gpt-5-nano")
        self.assertEqual(body2["model"], "opencode/gpt-5-nano")
        # child env for launched runs pins engine + chosen model (never argv/secrets)
        env = cc._active_run_env({})
        self.assertEqual(env["REDSTRIKE_ENGINE"], "opencode")
        self.assertEqual(env["OPENCODE_MODEL"], "opencode/gpt-5-nano")
        self.assertNotIn("OPENCODE_PROVIDER", env)

    def test_remembered_model_reapplied_after_switching_engines(self):
        inst = _instance()
        inst._set_auth("opencode", {"model": "opencode/chosen-model"})
        self.assertEqual(self.os.environ["OPENCODE_MODEL"], "opencode/chosen-model")
        # switch to Shape-A gateway -> opencode env scrubbed, engine back to claude-code
        inst._set_auth("openrouter", {"method": "api_key", "value": "sk-or-KEY123456",
                                      "consent": True})
        status, body = inst._captured[-1]
        self.assertEqual(status, HTTPStatus.OK)
        self.assertEqual(cc._ENGINE_TARGET, "openrouter")
        self.assertEqual(body["engine"], "claude-code")
        self.assertNotIn("OPENCODE_MODEL", self.os.environ)
        self.assertFalse(body["providers"]["opencode"]["connected"])
        # reconnect opencode with no model -> remembered choice reapplied
        inst._set_auth("opencode", {})
        self.assertEqual(cc._ENGINE_TARGET, "opencode")
        self.assertEqual(self.os.environ["OPENCODE_MODEL"], "opencode/chosen-model")

    def test_disconnect_opencode_returns_to_claude(self):
        inst = _instance()
        inst._set_auth("opencode", {})
        inst._set_auth("opencode", {"action": "disconnect"})
        status, body = inst._captured[-1]
        self.assertEqual(status, HTTPStatus.OK)
        self.assertEqual(cc._ENGINE_TARGET, "claude")
        self.assertEqual(body["engine"], "claude-code")
        self.assertEqual(body["engine_target"], "claude")
        self.assertFalse(body["providers"]["opencode"]["connected"])
        self.assertNotIn("OPENCODE_MODEL", self.os.environ)
        self.assertNotIn("REDSTRIKE_ENGINE", self.os.environ)

    def test_local_ollama_and_vllm_connect_and_exclusion(self):
        inst = _instance()
        inst._set_auth("ollama", {})
        status, body = inst._captured[-1]
        self.assertEqual(status, HTTPStatus.OK)
        self.assertEqual(cc._ENGINE_TARGET, "ollama")
        self.assertEqual(body["engine"], "opencode")
        self.assertTrue(body["local"])
        self.assertEqual(body["providers"]["ollama"]["base_url"], "127.0.0.1:11434")
        self.assertTrue(body["providers"]["ollama"]["connected"])
        self.assertEqual(self.os.environ["OPENCODE_PROVIDER"], "ollama")
        self.assertEqual(self.os.environ["OLLAMA_BASE_URL"], "http://127.0.0.1:11434")
        self.assertTrue(self.os.environ["OPENCODE_MODEL"].startswith("ollama/"))
        env = cc._active_run_env({})
        self.assertEqual(env["REDSTRIKE_ENGINE"], "opencode")
        self.assertEqual(env["OPENCODE_PROVIDER"], "ollama")
        # switching to vllm clears ollama env; one active at a time
        inst._set_auth("vllm", {"model": "vllm/served"})
        self.assertEqual(cc._ENGINE_TARGET, "vllm")
        self.assertEqual(self.os.environ["OPENCODE_PROVIDER"], "vllm")
        self.assertNotIn("OLLAMA_BASE_URL", self.os.environ)
        self.assertEqual(self.os.environ["OPENCODE_MODEL"], "vllm/served")
        self.assertFalse(inst._captured[-1][1]["providers"]["ollama"]["connected"])
        # back to plain opencode clears local provider env
        inst._set_auth("opencode", {})
        self.assertEqual(cc._ENGINE_TARGET, "opencode")
        self.assertNotIn("OPENCODE_PROVIDER", self.os.environ)
        self.assertNotIn("VLLM_BASE_URL", self.os.environ)

    def test_set_model_for_inactive_provider_does_not_clobber_active(self):
        inst = _instance()
        inst._set_auth("opencode", {})
        active_before = self.os.environ["OPENCODE_MODEL"]
        # active target is opencode; asking to set ollama's model is ignored on env (remembered only)
        inst._set_auth("ollama", {"action": "set_model", "model": "ollama/other"})
        self.assertEqual(self.os.environ["OPENCODE_MODEL"], active_before)
        self.assertEqual(cc._SELECTED_MODEL.get("ollama"), "ollama/other")
        # anthropic shared var: inactive gateway set_model cannot clobber active claude env
        cc._ENGINE_TARGET = "claude"
        self.os.environ["ANTHROPIC_MODEL"] = "claude-opus-5-5"
        inst._set_auth("openrouter", {"action": "set_model", "model": "anthropic/foo"})
        self.assertEqual(self.os.environ["ANTHROPIC_MODEL"], "claude-opus-5-5")

    def test_run_cli_pins_engine_env_without_touching_argv(self):
        inst = _instance()
        inst._set_auth("opencode", {"model": "opencode/foo"})
        import unittest.mock as mock
        seen = {}

        def fake_run(argv, **kw):
            seen["argv"] = argv
            seen["env"] = kw.get("env")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        with mock.patch.object(cc, "_redstrike_base", lambda: (["redstrike"], None)), \
             mock.patch.object(cc.subprocess, "run", fake_run):
            cc._run_cli(["run", "acme", "--autonomous"])
        self.assertNotIn("opencode/foo", " ".join(seen["argv"]))
        self.assertNotIn("--engine", seen["argv"])
        self.assertEqual(seen["env"]["REDSTRIKE_ENGINE"], "opencode")
        self.assertEqual(seen["env"]["OPENCODE_MODEL"], "opencode/foo")


class TestProviderModelsOpencode(_Base):
    def test_opencode_models_uses_catalog_and_caches(self):
        calls = []

        def fake_discover(*a, **k):
            calls.append(1)
            return {"ok": True, "models": ["opencode/a", "opencode/b"], "source": "cli"}

        orig = cc.local_models_mod.discover_opencode_models
        cc.local_models_mod.discover_opencode_models = fake_discover
        try:
            res = cc.provider_models("opencode")
            self.assertTrue(res["ok"])
            self.assertEqual(res["models"], ["opencode/a", "opencode/b"])
            self.assertEqual(res["source"], "cli")
            res2 = cc.provider_models("opencode")
            self.assertEqual(res2["source"], "catalog-cache")
            self.assertEqual(len(calls), 1)
        finally:
            cc.local_models_mod.discover_opencode_models = orig

    def test_ollama_and_vllm_models_use_local_listing_with_base_env(self):
        seen = {}

        def fake_list(provider, **kw):
            seen[provider] = kw
            return {"ok": True, "models": [f"{provider}/served"], "source": "local-catalog"}

        orig = cc.local_models_mod.list_local_models
        cc.local_models_mod.list_local_models = fake_list
        try:
            self.os.environ["OLLAMA_BASE_URL"] = "http://127.0.0.1:11500"
            r1 = cc.provider_models("ollama")
            r2 = cc.provider_models("vllm")
            self.assertTrue(r1["ok"])
            self.assertEqual(r1["models"], ["ollama/served"])
            self.assertEqual(seen["ollama"]["base_url"], "http://127.0.0.1:11500")
            self.assertTrue(r2["ok"])
            self.assertEqual(r2["models"], ["vllm/served"])
            self.assertEqual(seen["vllm"]["base_url"], "http://127.0.0.1:8000/v1")
        finally:
            cc.local_models_mod.list_local_models = orig

    def test_refused_remote_local_endpoint_is_reported(self):
        orig = cc.local_models_mod.list_local_models
        cc.local_models_mod.list_local_models = lambda *a, **k: {
            "ok": False, "models": [], "source": "refused",
            "error": "refusing non-loopback local-model endpoint"}
        try:
            res = cc.provider_models("ollama")
            self.assertFalse(res["ok"])
            self.assertIn("non-loopback", res["error"])
        finally:
            cc.local_models_mod.list_local_models = orig

    def test_route_dispatch_for_opencode_models(self):
        inst = _instance()
        orig = cc.local_models_mod.discover_opencode_models
        cc.local_models_mod.discover_opencode_models = lambda *a, **k: {
            "ok": True, "models": ["opencode/x"], "source": "seed"}
        try:
            inst._api_get("/api/auth/opencode/models")
            status, body = inst._captured[-1]
            self.assertEqual(status, HTTPStatus.OK)
            self.assertEqual(body["provider"], "opencode")
            self.assertIn("opencode/x", body["models"])
        finally:
            cc.local_models_mod.discover_opencode_models = orig


if __name__ == "__main__":
    unittest.main()
