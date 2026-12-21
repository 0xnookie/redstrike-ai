import json
import pathlib
import sys
import tempfile
import types
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))  # cli/

from redstrike_cli import llmpool  # noqa: E402


class TestParsePoolSpec(unittest.TestCase):
    def test_parses_provider_model_and_bare_model(self):
        got = llmpool.parse_pool_spec("anthropic=claude-opus-5-5, openrouter=deepseek/deepseek-v4.1-flash")
        self.assertEqual([(e["provider"], e["model"]) for e in got],
                         [("anthropic", "claude-opus-5-5"),
                          ("openrouter", "deepseek/deepseek-v4.1-flash")])
        self.assertEqual(got[0]["key"], "anthropic=claude-opus-5-5")
        bare = llmpool.parse_pool_spec("m1; m2", default_provider="deepseek")
        self.assertEqual([(e["provider"], e["model"]) for e in bare],
                         [("deepseek", "m1"), ("deepseek", "m2")])

    def test_optional_cost_rank_suffix(self):
        got = llmpool.parse_pool_spec("anthropic=claude-opus-5-5#9, anthropic=claude-sonnet-5-5#3")
        self.assertEqual([e.get("cost_rank") for e in got], [9.0, 3.0])
        pool = llmpool.ModelPool(got, now_fn=lambda: 1.0)
        self.assertEqual(llmpool.entry_key(pool.select(prefer_cheap=True)), "anthropic=claude-sonnet-5-5")
        self.assertEqual(llmpool.entry_key(pool.select()), "anthropic=claude-opus-5-5")
        with self.assertRaises(ValueError):
            llmpool.parse_pool_spec("anthropic=claude-opus-5-5#abc")

    def test_dedupes_and_rejects_malformed(self):
        got = llmpool.parse_pool_spec("a=m1,a=m1,b=m2")
        self.assertEqual([e["key"] for e in got], ["a=m1", "b=m2"])
        for bad in ("provider=", "=model", ",,,"):
            # blank-only parses empty; provider= / =model raise
            if bad == ",,,":
                self.assertEqual(llmpool.parse_pool_spec(bad), [])
            else:
                with self.assertRaises(ValueError):
                    llmpool.parse_pool_spec(bad)


class TestFailureClassification(unittest.TestCase):
    def test_classifies_messages(self):
        self.assertEqual(llmpool.classify_failure("HTTP 429 rate limit exceeded"), "rate-limit")
        self.assertEqual(llmpool.classify_failure("insufficient_quota"), "rate-limit")
        self.assertEqual(llmpool.classify_failure("401 invalid api key"), "auth")
        self.assertEqual(llmpool.classify_failure("529 overloaded"), "unavailable")
        self.assertEqual(llmpool.classify_failure("engine exited with code 2"), "crash")

    def test_exponential_cooldown_capped(self):
        self.assertEqual(llmpool.cooldown_for(1), 60.0)
        self.assertEqual(llmpool.cooldown_for(2), 120.0)
        self.assertEqual(llmpool.cooldown_for(3, base=60, cap=200), 200.0)
        self.assertEqual(llmpool.cooldown_for(0), 60.0)


class TestModelPool(unittest.TestCase):
    ENTRIES = [
        {"provider": "anthropic", "model": "A"},
        {"provider": "openrouter", "model": "B", "cost_rank": 0},
        {"provider": "deepseek", "model": "C"},
    ]

    def test_select_priority_and_prefer_cheap(self):
        pool = llmpool.ModelPool(self.ENTRIES, now_fn=lambda: 100.0)
        self.assertEqual(llmpool.entry_key(pool.select()), "anthropic=A")
        self.assertEqual(llmpool.entry_key(pool.select(prefer_cheap=True)), "openrouter=B")

    def test_failover_cooldown_and_success_reset(self):
        now = {"t": 1000.0}
        pool = llmpool.ModelPool(self.ENTRIES, now_fn=lambda: now["t"])
        a = pool.entries[0]
        pool.note_failure(a, "HTTP 429 rate limit")
        self.assertEqual(llmpool.entry_key(pool.select()), "openrouter=B")
        self.assertFalse(pool.summary()["entries"][0]["healthy"])
        # cooldown expires after 60s -> A healthy again but priority order still puts it first
        now["t"] += 61.0
        self.assertEqual(llmpool.entry_key(pool.select()), "anthropic=A")
        pool.note_success(a)
        self.assertEqual(pool._entry_state(llmpool.entry_key(a))["failures"], 0)
        self.assertTrue(pool.summary()["entries"][0]["healthy"])
        self.assertEqual(llmpool.entry_key(pool.select()), "anthropic=A")

    def test_all_in_cooldown_returns_none(self):
        pool = llmpool.ModelPool(self.ENTRIES, now_fn=lambda: 5.0)
        for e in pool.entries:
            pool.note_failure(e, "auth failed")
        self.assertIsNone(pool.select())
        self.assertFalse(pool.has_healthy())
        self.assertEqual(pool.summary()["healthy"], 0)

    def test_state_persists_and_reloads(self):
        with tempfile.TemporaryDirectory() as d:
            sp = pathlib.Path(d) / "runtime" / "llm_pool_state.json"
            pool = llmpool.ModelPool(self.ENTRIES, state_path=sp, now_fn=lambda: 10.0)
            pool.note_failure(pool.entries[0], "HTTP 503 unavailable")
            self.assertTrue(sp.is_file())
            doc = json.loads(sp.read_text(encoding="utf-8"))
            self.assertEqual(doc["version"], 1)
            pool2 = llmpool.ModelPool(self.ENTRIES, state_path=sp, now_fn=lambda: 11.0)
            self.assertEqual(llmpool.entry_key(pool2.select()), "openrouter=B")
            self.assertEqual(pool2.summary()["healthy"], 2)
            pool2.reset()
            self.assertEqual(llmpool.entry_key(pool2.select()), "anthropic=A")

    def test_state_string_entries_are_parsed(self):
        pool = llmpool.ModelPool(["deepseek=deepseek-v4-pro,deepseek=deepseek-flash"])
        self.assertEqual([e["key"] for e in pool.entries],
                         ["deepseek=deepseek-v4-pro", "deepseek=deepseek-flash"])


class TestPoolEnvController(unittest.TestCase):
    def test_native_restores_baseline_and_returns_model(self):
        env = {"ANTHROPIC_BASE_URL": "https://third.example", "ANTHROPIC_MODEL": "old",
               "ANTHROPIC_AUTH_TOKEN": "secret"}
        ctl = llmpool.PoolEnvController(env=env)
        # simulate a third-party apply by mutating env, then switching back to native
        env["ANTHROPIC_BASE_URL"] = "https://openrouter.ai/api"
        env["ANTHROPIC_MODEL"] = "deepseek/x"
        model_arg, warns = ctl.apply({"provider": "anthropic", "model": "claude-opus-5-5"})
        self.assertEqual(model_arg, "claude-opus-5-5")
        self.assertEqual(warns, [])
        self.assertEqual(env["ANTHROPIC_BASE_URL"], "https://third.example")
        self.assertEqual(env["ANTHROPIC_MODEL"], "old")

    def test_third_party_uses_provider_plan_and_never_returns_secret(self):
        class _Res:
            native = False
            suppress_alias_model = True

        applied = {}

        def resolve_env(*, profile=None, provider=None, model=None, config=None, process_env=None):
            applied["args"] = (provider, model)
            return _Res()

        def apply_resolution(res, env, secret=None):
            env["ANTHROPIC_BASE_URL"] = "https://api.deepseek.com/anthropic"
            env["ANTHROPIC_MODEL"] = "deepseek-flash"
            env["ANTHROPIC_AUTH_TOKEN"] = "sk-secret"
            return ["third-party endpoint warning"]

        fake = types.SimpleNamespace(resolve_env=resolve_env, apply_resolution=apply_resolution)
        env = {}
        ctl = llmpool.PoolEnvController(env=env)
        model_arg, warns = ctl.apply({"provider": "deepseek", "model": "deepseek-flash"},
                                     providers_mod=fake)
        self.assertIsNone(model_arg)                      # alias suppressed -> env drives the model
        self.assertEqual(applied["args"], ("deepseek", "deepseek-flash"))
        self.assertEqual(env["ANTHROPIC_MODEL"], "deepseek-flash")
        self.assertEqual(warns, ["third-party endpoint warning"])
        self.assertNotIn("sk-secret", " ".join(warns))

    def test_missing_provider_model_raises(self):
        ctl = llmpool.PoolEnvController(env={})
        with self.assertRaises(ValueError):
            ctl.apply({"provider": "anthropic", "model": ""})


if __name__ == "__main__":
    unittest.main()
