#!/usr/bin/env python3
"""Focused tests for the control plane's multi-provider (Shape A) wiring (scripts/console_control.py).

Covers the B-owned surface of the OpenRouter + DeepSeek rollout:
  * the `_PROVIDERS` registry matches the LOCKED spec (base URLs / env var names / model slugs);
  * a third-party connect WITHOUT data-egress consent is refused and activates nothing;
  * a consented connect points the ONE ClaudeCodeEngine at the gateway (ANTHROPIC_BASE_URL + auth
    token + model/tier pins + compat flag), empties ANTHROPIC_API_KEY, and sets `_ENGINE_TARGET`;
  * reconnecting / disconnecting claude restores the native api-key/oauth path (mutual exclusion);
  * `_augment_run_args` adds --allow-unproven-model only for a consented third-party run --autonomous;
  * the model-catalog endpoint degrades to the seed list on any fetch failure;
  * no secret ever leaks into the /api/auth snapshot.

Everything drives the module directly (no socket). Env + module globals are snapshotted/restored per
test so nothing bleeds across. Mirrors test_console_control_audit.py's harness."""
import json
import pathlib
import sys
import unittest
from http import HTTPStatus

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
sys.path.insert(0, str(SCRIPTS))

import console_control as cc  # noqa: E402

# Every env var the Shape-A paths touch — saved + cleared in setUp, restored in tearDown.
_ENV_VARS = (
    "ANTHROPIC_BASE_URL", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_API_KEY",
    "CLAUDE_CODE_OAUTH_TOKEN", "ANTHROPIC_MODEL",
    "ANTHROPIC_DEFAULT_OPUS_MODEL", "ANTHROPIC_DEFAULT_SONNET_MODEL",
    "ANTHROPIC_DEFAULT_HAIKU_MODEL", "CLAUDE_CODE_SUBAGENT_MODEL",
    "CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS",
)


def _instance(token="tok"):
    """A Control handler instance without a socket (bypass __init__), with _json captured."""
    cls = cc.make_control_handler(pathlib.Path("."), token)
    inst = cls.__new__(cls)
    inst._captured = []
    inst._json = lambda status, obj: inst._captured.append((status, obj))  # type: ignore[attr-defined]
    return inst


class _ProviderTestBase(unittest.TestCase):
    def setUp(self):
        import os
        self.os = os
        self._saved_env = {k: os.environ.get(k) for k in _ENV_VARS}
        for k in _ENV_VARS:
            os.environ.pop(k, None)
        self._saved_target = cc._ENGINE_TARGET
        cc._ENGINE_TARGET = "claude"
        self._saved_consent = dict(cc._CONSENT)
        self._saved_source = dict(cc._CRED_SOURCE)
        self._saved_cache = dict(cc._MODELS_CACHE)
        cc._CONSENT.clear()
        cc._CRED_SOURCE.clear()
        cc._MODELS_CACHE.clear()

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


class TestProviderRegistryMatchesSpec(_ProviderTestBase):
    """The LOCKED provider data table (spec §2) — base URLs / env vars / slugs must be byte-exact."""

    def test_openrouter_entry(self):
        p = cc._PROVIDERS["openrouter"]
        self.assertEqual(p["label"], "OpenRouter")
        self.assertEqual(p["engine_group"], "anthropic")
        self.assertTrue(p["third_party"])
        self.assertTrue(p["live"])
        self.assertEqual(p["base_url"], "https://openrouter.ai/api")
        self.assertEqual(p["base_url_var"], "ANTHROPIC_BASE_URL")
        self.assertEqual(p["methods"], {"api_key": "ANTHROPIC_AUTH_TOKEN"})
        self.assertEqual(p["model_var"], "ANTHROPIC_MODEL")
        self.assertEqual(p["default_model"], "anthropic/claude-opus-5-5")
        self.assertEqual(p["tier_defaults"], {"opus": "anthropic/claude-opus-5-5",
                                              "sonnet": "anthropic/claude-sonnet-5-5",
                                              "haiku": "anthropic/claude-haiku-5-5"})
        self.assertEqual(p["models"], ["anthropic/claude-opus-5-5", "anthropic/claude-sonnet-5-5",
                                       "anthropic/claude-haiku-5-5", "deepseek/deepseek-v4.1-flash",
                                       "deepseek/deepseek-v4-pro"])
        self.assertEqual(p["catalog_url"], "https://openrouter.ai/api/v1/models")
        self.assertNotIn("login_cmd", p)  # api-key-only UI, no login flow
        # the ROOT-not-/v1 gotcha: the base must NOT end with /v1 (Claude Code appends /v1/messages)
        self.assertFalse(p["base_url"].rstrip("/").endswith("/v1"))

    def test_deepseek_entry(self):
        p = cc._PROVIDERS["deepseek"]
        self.assertEqual(p["label"], "DeepSeek")
        self.assertEqual(p["engine_group"], "anthropic")
        self.assertTrue(p["third_party"])
        self.assertEqual(p["base_url"], "https://api.deepseek.com/anthropic")
        self.assertEqual(p["base_url_var"], "ANTHROPIC_BASE_URL")
        self.assertEqual(p["methods"], {"api_key": "ANTHROPIC_AUTH_TOKEN"})
        self.assertEqual(p["default_model"], "deepseek-flash")
        self.assertEqual(p["tier_defaults"], {"opus": "deepseek-v4-pro", "sonnet": "deepseek-flash",
                                              "haiku": "deepseek-flash"})
        self.assertEqual(p["models"], ["deepseek-flash", "deepseek-v4-pro"])
        self.assertIsNone(p["catalog_url"])
        self.assertNotIn("login_cmd", p)
        self.assertFalse(p["base_url"].rstrip("/").endswith("/v1"))

    def test_claude_entry_gets_symmetry_fields_without_behavior_change(self):
        p = cc._PROVIDERS["claude"]
        self.assertEqual(p["engine_group"], "anthropic")
        self.assertIsNone(p["base_url"])
        self.assertFalse(p["third_party"])
        # its existing surface is intact (oauth + api-key methods, login flow, cred paths)
        self.assertEqual(p["methods"], {"oauth_token": "CLAUDE_CODE_OAUTH_TOKEN",
                                        "api_key": "ANTHROPIC_API_KEY"})
        self.assertEqual(p["login_cmd"], ["claude", "setup-token"])
        self.assertEqual(p["cred_paths"], ["~/.claude/.credentials.json"])
        self.assertEqual(p["default_model"], "claude-opus-5-5")

    def test_other_providers_intact(self):
        for key in ("codex", "gemini", "grok"):
            self.assertIn(key, cc._PROVIDERS)
        self.assertEqual(cc._PROVIDERS["codex"]["methods"], {"api_key": "OPENAI_API_KEY"})
        self.assertEqual(cc._PROVIDERS["gemini"]["methods"], {"api_key": "GEMINI_API_KEY"})
        self.assertEqual(cc._PROVIDERS["grok"]["methods"], {"api_key": "XAI_API_KEY"})

    def test_vendor_of_slug(self):
        self.assertEqual(cc._vendor_of_slug("claude-opus-5-5"), "anthropic")
        self.assertEqual(cc._vendor_of_slug("anthropic/claude-sonnet-5-5"), "anthropic")
        self.assertEqual(cc._vendor_of_slug("deepseek-v4-pro"), "deepseek")
        self.assertEqual(cc._vendor_of_slug("deepseek/deepseek-v4.1-flash"), "deepseek")
        self.assertEqual(cc._vendor_of_slug("gpt-5.5"), "unknown")


class TestThirdPartyConsentGate(_ProviderTestBase):
    def test_connect_without_consent_is_refused_and_activates_nothing(self):
        inst = _instance()
        inst._set_auth("openrouter", {"method": "api_key", "value": "sk-or-SECRETKEY1234"})
        status, body = inst._captured[-1]
        self.assertEqual(status, HTTPStatus.BAD_REQUEST)
        self.assertIn("consent", body["error"])
        # nothing activated: engine still claude, no gateway env, no token stored, no consent
        self.assertEqual(cc._ENGINE_TARGET, "claude")
        self.assertNotIn("ANTHROPIC_BASE_URL", self.os.environ)
        self.assertNotIn("ANTHROPIC_AUTH_TOKEN", self.os.environ)
        self.assertFalse(cc._CONSENT.get("openrouter"))
        # the rejected secret is never echoed back
        self.assertNotIn("sk-or-SECRETKEY1234", json.dumps(body))

    def test_consent_false_still_refused(self):
        inst = _instance()
        inst._set_auth("deepseek", {"method": "api_key", "value": "sk-ds-KEY123456", "consent": False})
        status, _ = inst._captured[-1]
        self.assertEqual(status, HTTPStatus.BAD_REQUEST)
        self.assertEqual(cc._ENGINE_TARGET, "claude")


class TestThirdPartyActivation(_ProviderTestBase):
    def test_openrouter_connect_points_engine_at_gateway(self):
        inst = _instance()
        inst._set_auth("openrouter", {"method": "api_key", "value": "sk-or-TOKEN12345", "consent": True})
        status, body = inst._captured[-1]
        self.assertEqual(status, HTTPStatus.OK)
        env = self.os.environ
        self.assertEqual(cc._ENGINE_TARGET, "openrouter")
        self.assertEqual(env["ANTHROPIC_BASE_URL"], "https://openrouter.ai/api")
        self.assertEqual(env["ANTHROPIC_AUTH_TOKEN"], "sk-or-TOKEN12345")
        # ANTHROPIC_API_KEY beats the auth token, so it must be EMPTIED (present, value "")
        self.assertEqual(env.get("ANTHROPIC_API_KEY"), "")
        self.assertNotIn("CLAUDE_CODE_OAUTH_TOKEN", env)
        self.assertEqual(env["ANTHROPIC_MODEL"], "anthropic/claude-opus-5-5")
        self.assertEqual(env["ANTHROPIC_DEFAULT_OPUS_MODEL"], "anthropic/claude-opus-5-5")
        self.assertEqual(env["ANTHROPIC_DEFAULT_SONNET_MODEL"], "anthropic/claude-sonnet-5-5")
        self.assertEqual(env["ANTHROPIC_DEFAULT_HAIKU_MODEL"], "anthropic/claude-haiku-5-5")
        self.assertEqual(env["CLAUDE_CODE_SUBAGENT_MODEL"], "anthropic/claude-sonnet-5-5")
        self.assertEqual(env["CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS"], "1")
        self.assertTrue(cc._CONSENT.get("openrouter"))
        # snapshot surfaces the active engine + host (NOT the key), and never leaks the secret
        self.assertEqual(body["engine_target"], "openrouter")
        self.assertTrue(body["third_party"])
        self.assertEqual(body["base_url"], "openrouter.ai")
        self.assertTrue(body["consent"])
        self.assertNotIn("sk-or-TOKEN12345", json.dumps(body))

    def test_deepseek_connect_uses_its_tier_defaults(self):
        inst = _instance()
        inst._set_auth("deepseek", {"method": "api_key", "value": "sk-ds-KEY9876543", "consent": True})
        env = self.os.environ
        self.assertEqual(cc._ENGINE_TARGET, "deepseek")
        self.assertEqual(env["ANTHROPIC_BASE_URL"], "https://api.deepseek.com/anthropic")
        self.assertEqual(env["ANTHROPIC_AUTH_TOKEN"], "sk-ds-KEY9876543")
        self.assertEqual(env["ANTHROPIC_MODEL"], "deepseek-flash")
        self.assertEqual(env["ANTHROPIC_DEFAULT_OPUS_MODEL"], "deepseek-v4-pro")
        self.assertEqual(env["ANTHROPIC_DEFAULT_SONNET_MODEL"], "deepseek-flash")
        self.assertEqual(env["CLAUDE_CODE_SUBAGENT_MODEL"], "deepseek-flash")

    def test_explicit_model_overrides_default(self):
        inst = _instance()
        inst._set_auth("openrouter", {"method": "api_key", "value": "sk-or-abc12345",
                                      "model": "deepseek/deepseek-v4-pro", "consent": True})
        self.assertEqual(self.os.environ["ANTHROPIC_MODEL"], "deepseek/deepseek-v4-pro")

    def test_snapshot_marks_only_active_gateway_connected(self):
        # Both gateways share ANTHROPIC_AUTH_TOKEN; only the ACTIVE one must show connected off it
        # (otherwise deepseek would falsely show connected on openrouter's key). Claude's own
        # connectedness depends on host state (an on-disk CLI login) so it's not asserted here.
        inst = _instance()
        inst._set_auth("openrouter", {"method": "api_key", "value": "sk-or-onlyactive1", "consent": True})
        snap = cc.auth_snapshot()
        self.assertTrue(snap["providers"]["openrouter"]["connected"])
        self.assertTrue(snap["providers"]["openrouter"]["is_active_engine"])
        self.assertFalse(snap["providers"]["deepseek"]["connected"])
        self.assertFalse(snap["providers"]["deepseek"]["is_active_engine"])


class TestMutualExclusionRestore(_ProviderTestBase):
    def test_claude_reconnect_tears_down_gateway(self):
        inst = _instance()
        inst._set_auth("openrouter", {"method": "api_key", "value": "sk-or-TOKEN12345", "consent": True})
        self.assertEqual(cc._ENGINE_TARGET, "openrouter")
        # now connect native claude via api key — the gateway must be fully torn down
        inst._set_auth("claude", {"method": "api_key", "value": "sk-ant-nativekey99"})
        env = self.os.environ
        self.assertEqual(cc._ENGINE_TARGET, "claude")
        self.assertEqual(env["ANTHROPIC_API_KEY"], "sk-ant-nativekey99")
        for gone in ("ANTHROPIC_BASE_URL", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_MODEL",
                     "ANTHROPIC_DEFAULT_OPUS_MODEL", "ANTHROPIC_DEFAULT_SONNET_MODEL",
                     "ANTHROPIC_DEFAULT_HAIKU_MODEL", "CLAUDE_CODE_SUBAGENT_MODEL",
                     "CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS"):
            self.assertNotIn(gone, env, f"{gone} should be scrubbed on return to native claude")
        self.assertFalse(cc._CONSENT.get("openrouter"))

    def test_claude_oauth_reconnect_clears_empty_api_key_sentinel(self):
        inst = _instance()
        inst._set_auth("deepseek", {"method": "api_key", "value": "sk-ds-KEY111222", "consent": True})
        self.assertEqual(self.os.environ.get("ANTHROPIC_API_KEY"), "")
        inst._set_auth("claude", {"method": "oauth_token", "value": "sk-ant-oat-token123"})
        env = self.os.environ
        self.assertEqual(cc._ENGINE_TARGET, "claude")
        self.assertEqual(env["CLAUDE_CODE_OAUTH_TOKEN"], "sk-ant-oat-token123")
        self.assertNotIn("ANTHROPIC_API_KEY", env)  # the "" sentinel is removed
        self.assertNotIn("ANTHROPIC_BASE_URL", env)

    def test_disconnect_third_party_restores_claude(self):
        inst = _instance()
        inst._set_auth("openrouter", {"method": "api_key", "value": "sk-or-DISC12345", "consent": True})
        inst._set_auth("openrouter", {"action": "disconnect"})
        env = self.os.environ
        self.assertEqual(cc._ENGINE_TARGET, "claude")
        self.assertNotIn("ANTHROPIC_BASE_URL", env)
        self.assertNotIn("ANTHROPIC_AUTH_TOKEN", env)
        self.assertNotIn("ANTHROPIC_API_KEY", env)  # emptied sentinel cleaned up
        self.assertFalse(cc._CONSENT.get("openrouter"))

    def test_default_claude_connect_is_unchanged(self):
        # No gateway ever touched: a plain claude connect sets ONLY the chosen method var — no
        # gateway/tier env appears, matching pre-multiprovider behavior (byte-identical default).
        inst = _instance()
        inst._set_auth("claude", {"method": "api_key", "value": "sk-ant-plainkey42"})
        env = self.os.environ
        self.assertEqual(env["ANTHROPIC_API_KEY"], "sk-ant-plainkey42")
        self.assertEqual(cc._ENGINE_TARGET, "claude")
        for v in ("ANTHROPIC_BASE_URL", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_MODEL",
                  "ANTHROPIC_DEFAULT_OPUS_MODEL", "CLAUDE_CODE_SUBAGENT_MODEL",
                  "CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS"):
            self.assertNotIn(v, env)


class TestAllowUnprovenArgvGate(_ProviderTestBase):
    def test_native_run_is_not_augmented(self):
        self.assertEqual(cc._ENGINE_TARGET, "claude")
        args = ["run", "acme-2026-12-08", "--autonomous", "--max-turns", "200"]
        self.assertEqual(cc._augment_run_args(list(args)), args)

    def test_consented_third_party_run_gets_the_flag(self):
        cc._ENGINE_TARGET = "openrouter"
        cc._CONSENT["openrouter"] = True
        out = cc._augment_run_args(["run", "acme", "--autonomous"])
        self.assertIn("--allow-unproven-model", out)
        # the key is NEVER placed on argv
        self.assertTrue(all("sk-" not in a for a in out))

    def test_third_party_without_consent_is_not_augmented(self):
        cc._ENGINE_TARGET = "deepseek"
        cc._CONSENT.clear()
        out = cc._augment_run_args(["run", "acme", "--autonomous"])
        self.assertNotIn("--allow-unproven-model", out)

    def test_non_run_commands_are_untouched(self):
        cc._ENGINE_TARGET = "openrouter"
        cc._CONSENT["openrouter"] = True
        for argv in (["approve", "acme", "--all"], ["init", "acme"], ["run", "acme"]):  # run w/o --autonomous
            self.assertNotIn("--allow-unproven-model", cc._augment_run_args(list(argv)))

    def test_flag_not_duplicated(self):
        cc._ENGINE_TARGET = "openrouter"
        cc._CONSENT["openrouter"] = True
        out = cc._augment_run_args(["run", "acme", "--autonomous", "--allow-unproven-model"])
        self.assertEqual(out.count("--allow-unproven-model"), 1)


class TestModelCatalogEndpoint(_ProviderTestBase):
    def test_deepseek_returns_seed_no_catalog(self):
        res = cc.provider_models("deepseek")
        self.assertTrue(res["ok"])
        self.assertEqual(res["source"], "seed")
        self.assertEqual(res["models"], ["deepseek-flash", "deepseek-v4-pro"])

    def test_openrouter_degrades_to_seed_on_fetch_failure(self):
        orig = cc._fetch_catalog
        cc._fetch_catalog = lambda url, **kw: (_ for _ in ()).throw(TimeoutError("boom"))
        try:
            res = cc.provider_models("openrouter")
        finally:
            cc._fetch_catalog = orig
        self.assertTrue(res["ok"])
        self.assertEqual(res["source"], "seed-fallback")
        self.assertEqual(res["models"], cc._PROVIDERS["openrouter"]["models"])

    def test_openrouter_uses_live_catalog_then_caches(self):
        calls = {"n": 0}

        def fake(url, **kw):
            calls["n"] += 1
            return ["anthropic/claude-opus-5-5", "x-ai/grok-4", "meta/llama-4"]

        orig = cc._fetch_catalog
        cc._fetch_catalog = fake
        try:
            first = cc.provider_models("openrouter")
            second = cc.provider_models("openrouter")
        finally:
            cc._fetch_catalog = orig
        self.assertEqual(first["source"], "catalog")
        self.assertIn("meta/llama-4", first["models"])
        self.assertEqual(second["source"], "catalog-cache")  # served from cache, not re-fetched
        self.assertEqual(calls["n"], 1)

    def test_unknown_provider(self):
        res = cc.provider_models("nope")
        self.assertFalse(res["ok"])
        self.assertEqual(res["models"], [])

    def test_route_dispatch(self):
        inst = _instance()
        inst._api_get("/api/auth/deepseek/models")
        status, body = inst._captured[-1]
        self.assertEqual(status, HTTPStatus.OK)
        self.assertEqual(body["models"], ["deepseek-flash", "deepseek-v4-pro"])


class TestCatalogParsing(unittest.TestCase):
    """_fetch_catalog parses the {"data":[{"id":...}]} shape, de-dupes, and rejects an empty set."""

    def test_parse_openrouter_shape(self):
        import io
        import urllib.request as ur
        payload = json.dumps({"data": [{"id": "a/b"}, {"id": "c/d"}, {"id": "a/b"}]}).encode()
        orig = ur.urlopen
        ur.urlopen = lambda req, timeout=None: io.BytesIO(payload)  # BytesIO is a context manager
        try:
            out = cc._fetch_catalog("https://openrouter.ai/api/v1/models")
        finally:
            ur.urlopen = orig
        self.assertEqual(out, ["a/b", "c/d"])  # de-duped, order preserved

    def test_empty_catalog_raises(self):
        import io
        import urllib.request as ur
        orig = ur.urlopen
        ur.urlopen = lambda req, timeout=None: io.BytesIO(json.dumps({"data": []}).encode())
        try:
            with self.assertRaises(Exception):
                cc._fetch_catalog("https://openrouter.ai/api/v1/models")
        finally:
            ur.urlopen = orig


if __name__ == "__main__":
    unittest.main()
