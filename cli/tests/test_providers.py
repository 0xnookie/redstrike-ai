"""Tests for redstrike_cli.providers — the pure multi-provider resolver + its data table.

Covers: default resolve == no env mutation; explicit model on anthropic sets only ANTHROPIC_MODEL;
the /v1 base-url gotcha; third-party resolve (base_url + cleared ANTHROPIC_API_KEY + suppress_alias
+ requires_secret); profile tier-pin expansion (balanced cross-vendor, cheap single-vendor);
precedence (explicit > process_env > config > default); live_eligible (native / unproven / lab);
routing_collapse_check; vendor_of_slug; the LOCKED data table; config round-trip; secret store
round-trip + describe_* redaction; and resolver purity. Uses tmp paths + stdlib mock — never the real
~/.redstrike.

Stdlib unittest (no pytest / no third-party deps) so CI can run it as `python cli/tests/test_providers.py`.
"""
import json
import pathlib
import shutil
import sys
import tempfile
import unittest
import unittest.mock as mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))  # cli/

from redstrike_cli import providers as P  # noqa: E402


class ProviderTestBase(unittest.TestCase):
    """Base for every providers test. Force the FILE secret store at a tmp path and disable keyring,
    so no test can read or write the real keyring / ~/.redstrike/credentials (parity with the pytest
    autouse `_file_backed_secret_store` fixture). self.tmp is the per-test temp dir."""

    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        p_keyring = mock.patch.object(P, "_keyring", lambda: None)
        p_creds = mock.patch.object(P, "credentials_path", lambda: self.tmp / "credentials")
        p_keyring.start()
        self.addCleanup(p_keyring.stop)
        p_creds.start()
        self.addCleanup(p_creds.stop)


# --------------------------------------------------------------------------- locked data table
class TestLockedTable(ProviderTestBase):
    def test_locked_provider_table_matches_spec(self):
        an = P.PROVIDERS["anthropic"]
        self.assertIs(an.native, True)
        self.assertIsNone(an.base_url)
        self.assertEqual(an.vendor, "anthropic")
        self.assertEqual(an.auth_env, "ANTHROPIC_API_KEY")
        self.assertEqual(an.default_model, "claude-opus-5-5")

        orr = P.PROVIDERS["openrouter"]
        self.assertIs(orr.native, False)
        self.assertEqual(orr.vendor, "openrouter")
        self.assertEqual(orr.base_url, "https://openrouter.ai/api")            # ROOT, not /v1
        self.assertEqual(orr.auth_env, "ANTHROPIC_AUTH_TOKEN")
        self.assertEqual(orr.default_model, "anthropic/claude-opus-5-5")
        self.assertEqual(orr.catalog_url, "https://openrouter.ai/api/v1/models")

        ds = P.PROVIDERS["deepseek"]
        self.assertIs(ds.native, False)
        self.assertEqual(ds.vendor, "deepseek")
        self.assertEqual(ds.base_url, "https://api.deepseek.com/anthropic")    # ROOT
        self.assertEqual(ds.auth_env, "ANTHROPIC_AUTH_TOKEN")
        self.assertEqual(ds.default_model, "deepseek-flash")
        self.assertEqual(ds.tier_defaults, {"opus": "deepseek-v4-pro", "sonnet": "deepseek-flash",
                                            "haiku": "deepseek-flash"})

        self.assertTrue(all(s.engine_group == "anthropic" for s in P.PROVIDERS.values()))

    def test_locked_profiles_match_spec(self):
        self.assertEqual(P.DEFAULT_PROFILE, "max-trust")
        self.assertEqual(set(P.PROFILES), {"max-trust", "balanced", "cheap"})
        self.assertIs(P.PROFILES["max-trust"].live_default, True)
        self.assertIs(P.PROFILES["balanced"].live_default, False)
        self.assertIs(P.PROFILES["cheap"].live_default, False)
        self.assertEqual(P.PROFILES["max-trust"].provider, "anthropic")
        self.assertEqual(P.PROFILES["balanced"].provider, "openrouter")
        self.assertEqual(P.PROFILES["cheap"].provider, "deepseek")
        self.assertIs(P.PROFILES["balanced"].cross_vendor_review, True)
        self.assertIs(P.PROFILES["cheap"].cross_vendor_review, False)
        self.assertEqual(P.PROFILES["balanced"].executor.model, "deepseek/deepseek-v4.1-flash")
        self.assertEqual(P.PROFILES["balanced"].reviewer.model, "anthropic/claude-sonnet-5-5")

    def test_all_provider_base_urls_pass_shape_check(self):
        # the locked table must not itself contain the /v1 gotcha
        for s in P.PROVIDERS.values():
            with self.subTest(provider=s.key):
                ok, _ = P.base_url_shape_ok(s.base_url)
                self.assertTrue(ok, s.key)


# --------------------------------------------------------------------------- default = zero mutation
class TestDefaultResolve(ProviderTestBase):
    def test_default_resolve_is_zero_mutation(self):
        res = P.resolve_env(config={}, process_env={})
        self.assertIs(res.native, True)
        self.assertEqual(res.provider, "anthropic")
        self.assertEqual(res.profile, "max-trust")
        self.assertEqual(res.env_set, {})            # the load-bearing invariant: default unchanged
        self.assertEqual(res.env_clear, [])
        self.assertIs(res.requires_secret, False)
        self.assertIs(res.suppress_alias_model, False)
        self.assertIsNone(res.auth_env)
        self.assertEqual(res.model, "claude-opus-5-5")

    def test_explicit_model_on_anthropic_sets_only_model(self):
        res = P.resolve_env(model="claude-opus-4-8", config={}, process_env={})
        self.assertIs(res.native, True)
        self.assertEqual(res.env_set, {"ANTHROPIC_MODEL": "claude-opus-4-8"})
        self.assertEqual(res.env_clear, [])
        self.assertIs(res.requires_secret, False)
        self.assertIs(res.suppress_alias_model, False)

    def test_explicit_provider_anthropic_still_zero_mutation(self):
        res = P.resolve_env(provider="anthropic", config={}, process_env={})
        self.assertIs(res.native, True)
        self.assertEqual(res.env_set, {})


# --------------------------------------------------------------------------- /v1 gotcha
class TestBaseUrlShape(ProviderTestBase):
    def test_base_url_shape_ok_rejects_v1(self):
        self.assertIs(P.base_url_shape_ok("https://openrouter.ai/api")[0], True)
        self.assertIs(P.base_url_shape_ok("https://api.deepseek.com/anthropic")[0], True)
        self.assertIs(P.base_url_shape_ok(None)[0], True)          # native default
        self.assertIs(P.base_url_shape_ok("")[0], True)
        self.assertIs(P.base_url_shape_ok("https://openrouter.ai/api/v1")[0], False)
        self.assertIs(P.base_url_shape_ok("https://openrouter.ai/api/v1/")[0], False)
        self.assertIs(P.base_url_shape_ok("https://x.example/v1beta")[0], True)   # not /v1


# --------------------------------------------------------------------------- third-party resolve
class TestThirdPartyResolve(ProviderTestBase):
    def test_third_party_bare_provider_resolve(self):
        res = P.resolve_env(provider="deepseek", config={}, process_env={})
        self.assertIs(res.native, False)
        self.assertEqual(res.env_set["ANTHROPIC_BASE_URL"], "https://api.deepseek.com/anthropic")
        self.assertIn("ANTHROPIC_API_KEY", res.env_clear)
        self.assertIs(res.suppress_alias_model, True)
        self.assertIs(res.requires_secret, True)
        self.assertEqual(res.auth_env, "ANTHROPIC_AUTH_TOKEN")
        self.assertEqual(res.env_set["CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS"], "1")
        # bare provider => tier_defaults for every tier (single-vendor)
        self.assertEqual(res.env_set["ANTHROPIC_MODEL"], "deepseek-flash")
        self.assertEqual(res.env_set["ANTHROPIC_DEFAULT_OPUS_MODEL"], "deepseek-v4-pro")
        self.assertEqual(res.env_set["CLAUDE_CODE_SUBAGENT_MODEL"], "deepseek-flash")


# --------------------------------------------------------------------------- profile tier pins
class TestProfileTierPins(ProviderTestBase):
    def test_balanced_profile_tier_pin_expansion(self):
        res = P.resolve_env(profile="balanced", config={}, process_env={})
        self.assertIs(res.native, False)
        self.assertEqual(res.provider, "openrouter")
        self.assertEqual(res.env_set["ANTHROPIC_BASE_URL"], "https://openrouter.ai/api")
        # reviewer / sonnet pin resolves to an anthropic/claude slug ...
        sonnet = res.env_set["ANTHROPIC_DEFAULT_SONNET_MODEL"]
        self.assertEqual(sonnet, "anthropic/claude-sonnet-5-5")
        self.assertEqual(P.vendor_of_slug(sonnet), "anthropic")
        self.assertEqual(res.env_set["CLAUDE_CODE_SUBAGENT_MODEL"], sonnet)   # subagents = the *-verify reviewers
        # ... while executor / opus pin resolves to a deepseek slug
        self.assertEqual(P.vendor_of_slug(res.env_set["ANTHROPIC_MODEL"]), "deepseek")
        self.assertEqual(P.vendor_of_slug(res.env_set["ANTHROPIC_DEFAULT_OPUS_MODEL"]), "deepseek")
        self.assertIs(res.cross_vendor_review, True)
        self.assertTrue(any("UNVERIFIED" in n for n in res.notes))

    def test_cheap_profile_all_deepseek(self):
        res = P.resolve_env(profile="cheap", config={}, process_env={})
        self.assertEqual(res.provider, "deepseek")
        self.assertEqual(res.env_set["ANTHROPIC_BASE_URL"], "https://api.deepseek.com/anthropic")
        for var in ("ANTHROPIC_MODEL", "ANTHROPIC_DEFAULT_OPUS_MODEL", "ANTHROPIC_DEFAULT_SONNET_MODEL",
                    "ANTHROPIC_DEFAULT_HAIKU_MODEL", "CLAUDE_CODE_SUBAGENT_MODEL"):
            with self.subTest(var=var):
                self.assertEqual(P.vendor_of_slug(res.env_set[var]), "deepseek", var)
        self.assertIs(res.cross_vendor_review, False)

    def test_profile_explicit_model_overrides_executor_pin(self):
        res = P.resolve_env(profile="cheap", model="deepseek-flash", config={}, process_env={})
        self.assertEqual(res.env_set["ANTHROPIC_MODEL"], "deepseek-flash")
        # the opus tier still reflects the profile pin, not the override
        self.assertEqual(res.env_set["ANTHROPIC_DEFAULT_OPUS_MODEL"], "deepseek-v4-pro")


# --------------------------------------------------------------------------- precedence
class TestPrecedence(ProviderTestBase):
    def test_model_precedence_explicit_env_config_default(self):
        # explicit arg wins
        self.assertEqual(P.resolve_env(model="M_ARG", process_env={"ANTHROPIC_MODEL": "M_ENV"},
                                       config={"model": "M_CFG"}).model, "M_ARG")
        # then process_env
        self.assertEqual(P.resolve_env(process_env={"ANTHROPIC_MODEL": "M_ENV"},
                                       config={"model": "M_CFG"}).model, "M_ENV")
        # then config
        self.assertEqual(P.resolve_env(process_env={}, config={"model": "M_CFG"}).model, "M_CFG")
        # then default
        self.assertEqual(P.resolve_env(process_env={}, config={}).model, "claude-opus-5-5")

    def test_provider_precedence_explicit_config_env(self):
        # explicit provider beats config
        self.assertEqual(P.resolve_env(provider="anthropic", config={"provider": "deepseek"},
                                       process_env={}).provider, "anthropic")
        # config provider used when no explicit arg
        self.assertEqual(P.resolve_env(config={"provider": "deepseek"}, process_env={}).provider,
                         "deepseek")
        # inferred from an already-set base_url when nothing else selects a provider
        inferred = P.resolve_env(config={},
                                 process_env={"ANTHROPIC_BASE_URL": "https://openrouter.ai/api"})
        self.assertEqual(inferred.provider, "openrouter")
        # explicit profile beats config profile
        self.assertEqual(P.resolve_env(profile="cheap", config={"profile": "balanced"},
                                       process_env={}).profile, "cheap")


# --------------------------------------------------------------------------- live_eligible
class TestLiveEligible(ProviderTestBase):
    def test_live_eligible_native_ok(self):
        res = P.resolve_env(config={}, process_env={})
        ok, why = P.live_eligible(res)
        self.assertIs(ok, True)
        self.assertIn("trust anchor", why)

    def test_live_eligible_third_party_gated(self):
        res = P.resolve_env(provider="deepseek", config={}, process_env={})
        ok, why = P.live_eligible(res)
        self.assertIs(ok, False)
        self.assertIn("UNPROVEN", why)
        self.assertIs(P.live_eligible(res, allow_unproven=True)[0], True)
        self.assertIs(P.live_eligible(res, is_lab=True)[0], True)

    def test_live_eligible_current_sha_attestation_pass(self):
        # §2.5 loop-close: a passing attestation grants live ONLY at the CURRENT sha.
        res = P.resolve_env(provider="deepseek", config={}, process_env={})
        sha = P._current_sha()
        cur = [{"provider": "deepseek", "model": res.model, "status": "pass", "redstrike_sha": sha}]
        if sha:  # repo is a git checkout → current-sha pass is live-eligible
            self.assertIs(P.live_eligible(res, attestations=cur)[0], True)
        # a STALE-sha pass must NOT grant live (re-attestation-due), regardless of git availability
        stale = [{"provider": "deepseek", "model": res.model, "status": "pass",
                  "redstrike_sha": "0000000deadbeefstale"}]
        self.assertIs(P.live_eligible(res, attestations=stale)[0], False)
        # a passing attestation WITHOUT a sha is not enough anymore (sha is required)
        nosha = [{"provider": "deepseek", "model": res.model, "status": "pass"}]
        self.assertIs(P.live_eligible(res, attestations=nosha)[0], False)

    def test_current_sha_is_str(self):
        self.assertIsInstance(P._current_sha(), str)

    def test_sha_match_prefix_and_empty(self):
        self.assertIs(P._sha_match("abcdef1", "abcdef1234"), True)     # short is a prefix of long
        self.assertIs(P._sha_match("abcdef1234", "abcdef1"), True)     # and vice-versa
        self.assertIs(P._sha_match("abcdef1", "deadbee1"), False)
        self.assertIs(P._sha_match("", "abcdef1"), False)              # unverifiable sha fails closed
        self.assertIs(P._sha_match("abcdef1", ""), False)

    def test_live_eligible_auto_loads_when_none(self):
        # §2.5: live_eligible(attestations=None) AUTO-LOADS the ledger. A current-sha pass there → live-eligible.
        res = P.resolve_env(provider="deepseek", config={}, process_env={})
        sha = P._current_sha() or "abc1234"
        p_sha = mock.patch.object(P, "_current_sha", lambda: sha)
        p_sha.start()
        self.addCleanup(p_sha.stop)
        p_load = mock.patch.object(P, "load_attestations",
                                   lambda *a, **k: [{"provider": "deepseek", "model": res.model,
                                                     "status": "pass", "redstrike_sha": sha}])
        p_load.start()
        self.addCleanup(p_load.stop)
        self.assertIs(P.live_eligible(res)[0], True)                   # attestations=None → auto-load consulted

    def test_live_eligible_absent_file_gated_as_before(self):
        # The CRITICAL invariant: with NO attestations (absent model_profiles.json → load returns []), a
        # third-party stays gated EXACTLY as at end of P1 — balanced/cheap remain lab-only.
        res = P.resolve_env(provider="deepseek", config={}, process_env={})
        p_load = mock.patch.object(P, "load_attestations", lambda *a, **k: [])
        p_load.start()
        self.addCleanup(p_load.stop)
        ok, why = P.live_eligible(res)                                 # attestations=None → auto-load → []
        self.assertIs(ok, False)
        self.assertIn("UNPROVEN", why)
        # the explicit opt-in / lab escape hatches still work unchanged
        self.assertIs(P.live_eligible(res, allow_unproven=True)[0], True)
        self.assertIs(P.live_eligible(res, is_lab=True)[0], True)

    def test_live_eligible_auto_loads_stale_not_live(self):
        # A STALE-sha pass in the auto-loaded ledger must NOT grant live.
        res = P.resolve_env(provider="deepseek", config={}, process_env={})
        p_sha = mock.patch.object(P, "_current_sha", lambda: "current9")
        p_sha.start()
        self.addCleanup(p_sha.stop)
        p_load = mock.patch.object(P, "load_attestations",
                                   lambda *a, **k: [{"provider": "deepseek", "model": res.model,
                                                     "status": "pass", "redstrike_sha": "staleaaa"}])
        p_load.start()
        self.addCleanup(p_load.stop)
        self.assertIs(P.live_eligible(res)[0], False)

    def test_live_eligible_native_never_consults_ledger(self):
        # The all-Claude default is the trust anchor: it returns live WITHOUT ever touching the ledger.
        def _boom(*a, **k):
            raise AssertionError("native path must not load attestations")
        p_load = mock.patch.object(P, "load_attestations", _boom)
        p_load.start()
        self.addCleanup(p_load.stop)
        res = P.resolve_env(config={}, process_env={})
        self.assertIs(res.native, True)
        ok, why = P.live_eligible(res)
        self.assertIs(ok, True)
        self.assertIn("trust anchor", why)


# --------------------------------------------------------------------------- routing_collapse_check
class TestRoutingCollapse(ProviderTestBase):
    def test_routing_collapse_check(self):
        cheap = P.resolve_env(profile="cheap", config={}, process_env={})
        self.assertTrue(P.routing_collapse_check(cheap))                 # single-vendor -> warns
        balanced = P.resolve_env(profile="balanced", config={}, process_env={})
        self.assertEqual(P.routing_collapse_check(balanced), [])         # cross-vendor -> no warning
        maxtrust = P.resolve_env(config={}, process_env={})
        self.assertEqual(P.routing_collapse_check(maxtrust), [])         # trust anchor -> no warning


# --------------------------------------------------------------------------- vendor_of_slug
class TestVendorOfSlug(ProviderTestBase):
    def test_vendor_of_slug(self):
        self.assertEqual(P.vendor_of_slug("claude-opus-5-5"), "anthropic")
        self.assertEqual(P.vendor_of_slug("anthropic/claude-sonnet-5-5"), "anthropic")
        self.assertEqual(P.vendor_of_slug("deepseek-flash"), "deepseek")
        self.assertEqual(P.vendor_of_slug("deepseek/deepseek-v4-pro"), "deepseek")
        self.assertEqual(P.vendor_of_slug("mistral-large"), "unknown")
        self.assertEqual(P.vendor_of_slug(""), "unknown")
        self.assertEqual(P.vendor_of_slug(None), "unknown")


# --------------------------------------------------------------------------- config round-trip
class TestConfigRoundTrip(ProviderTestBase):
    def test_config_round_trip(self):
        p = self.tmp / "config.json"
        cfg = {"profile": "balanced", "provider": "openrouter", "model": "anthropic/claude-opus-5-5"}
        P.save_config(cfg, path=p)
        self.assertEqual(P.load_config(path=p), cfg)
        self.assertEqual(json.loads(p.read_text(encoding="utf-8")), cfg)
        self.assertEqual(P.load_config(path=self.tmp / "nope.json"), {})      # absent -> {}


# --------------------------------------------------------------------------- secret store
class TestSecretStore(ProviderTestBase):
    def test_secret_store_round_trip(self):
        self.assertIsNone(P.load_secret("openrouter"))
        P.save_secret("openrouter", "sk-or-SECRET-abcd1234")
        self.assertEqual(P.load_secret("openrouter"), "sk-or-SECRET-abcd1234")
        self.assertIsNone(P.load_secret("deepseek"))                     # isolated per provider
        P.save_secret("deepseek", "sk-ds-TOKEN-wxyz9876")
        self.assertEqual(P.load_secret("deepseek"), "sk-ds-TOKEN-wxyz9876")
        P.clear_secret("openrouter")
        self.assertIsNone(P.load_secret("openrouter"))
        self.assertEqual(P.load_secret("deepseek"), "sk-ds-TOKEN-wxyz9876")   # unaffected

    def test_describe_never_leaks_secret(self):
        P.save_secret("deepseek", "SUPERSECRET-TOKEN-DO-NOT-LEAK-0001")
        providers_blob = json.dumps(P.describe_providers())
        profiles_blob = json.dumps(P.describe_profiles())
        self.assertNotIn("SUPERSECRET-TOKEN-DO-NOT-LEAK-0001", providers_blob)
        self.assertNotIn("SUPERSECRET-TOKEN-DO-NOT-LEAK-0001", profiles_blob)
        ds = next(d for d in P.describe_providers() if d["key"] == "deepseek")
        self.assertIs(ds["key_status"]["present"], True)
        self.assertTrue(ds["key_status"]["mask"].startswith("…"))        # masked hint only


# --------------------------------------------------------------------------- apply_resolution
class TestApplyResolution(ProviderTestBase):
    def test_apply_resolution_native_no_mutation(self):
        env = {"PRE": "x"}
        warns = P.apply_resolution(P.resolve_env(config={}, process_env={}), env=env)
        self.assertEqual(env, {"PRE": "x"})                              # zero mutation
        self.assertEqual(warns, [])

    def test_apply_resolution_third_party_with_secret(self):
        res = P.resolve_env(provider="deepseek", config={}, process_env={})
        env = {"ANTHROPIC_API_KEY": "old-key-should-be-cleared"}
        warns = P.apply_resolution(res, env=env, secret="sk-ds-LIVE-1234")
        self.assertEqual(env["ANTHROPIC_BASE_URL"], "https://api.deepseek.com/anthropic")
        self.assertEqual(env["ANTHROPIC_API_KEY"], "")                   # cleared
        self.assertEqual(env["ANTHROPIC_AUTH_TOKEN"], "sk-ds-LIVE-1234")
        self.assertEqual(warns, [])
        # the secret must never surface in the returned warnings
        self.assertTrue(all("sk-ds-LIVE-1234" not in w for w in warns))

    def test_apply_resolution_third_party_pops_first_party_oauth(self):
        # A first-party Anthropic OAuth token (e.g. from `claude login` / a CI env) must not linger and
        # shadow the gateway bearer. resolve_env marks it for removal; apply_resolution pops it (parity
        # with the console control-plane). Native resolves never touch it.
        res = P.resolve_env(provider="deepseek", config={}, process_env={})
        self.assertIn("CLAUDE_CODE_OAUTH_TOKEN", res.env_pop)
        env = {"CLAUDE_CODE_OAUTH_TOKEN": "sk-ant-oat-should-be-removed", "ANTHROPIC_API_KEY": "x"}
        P.apply_resolution(res, env=env, secret="sk-ds-LIVE-1234")
        self.assertNotIn("CLAUDE_CODE_OAUTH_TOKEN", env)                  # popped, not blanked
        self.assertEqual(env["ANTHROPIC_API_KEY"], "")
        # native path leaves a first-party OAuth token untouched
        native = P.resolve_env(config={}, process_env={})
        self.assertEqual(native.env_pop, [])
        env2 = {"CLAUDE_CODE_OAUTH_TOKEN": "keep-me"}
        P.apply_resolution(native, env=env2)
        self.assertEqual(env2["CLAUDE_CODE_OAUTH_TOKEN"], "keep-me")

    def test_apply_resolution_third_party_missing_secret_warns(self):
        res = P.resolve_env(provider="openrouter", config={}, process_env={})
        env = {}
        warns = P.apply_resolution(res, env=env)
        self.assertTrue(warns)
        self.assertIn("openrouter", warns[0])
        self.assertNotIn("ANTHROPIC_AUTH_TOKEN", env)                    # nothing set without a key

    def test_apply_resolution_uses_stored_secret(self):
        P.save_secret("deepseek", "sk-ds-STORED-5678")
        res = P.resolve_env(provider="deepseek", config={}, process_env={})
        env = {}
        warns = P.apply_resolution(res, env=env)
        self.assertEqual(env["ANTHROPIC_AUTH_TOKEN"], "sk-ds-STORED-5678")
        self.assertEqual(warns, [])


# --------------------------------------------------------------------------- purity
class TestPurity(ProviderTestBase):
    def test_resolve_env_is_pure(self):
        pe = {"EXISTING": "1"}
        cfg = {"provider": "deepseek"}
        P.resolve_env(provider="deepseek", config=cfg, process_env=pe)
        self.assertEqual(pe, {"EXISTING": "1"})          # process_env untouched
        self.assertEqual(cfg, {"provider": "deepseek"})  # config untouched


# --------------------------------------------------------------------------- catalog accessors
class TestCatalogAccessors(ProviderTestBase):
    def test_get_provider_and_profile_errors(self):
        self.assertEqual(P.get_provider("deepseek").key, "deepseek")
        self.assertEqual(P.get_profile("cheap").key, "cheap")
        with self.assertRaises(ValueError):
            P.get_provider("nope")
        with self.assertRaises(ValueError):
            P.get_profile("nope")

    def test_load_attestations_absent_is_empty(self):
        self.assertEqual(P.load_attestations(repo_root=self.tmp), [])


if __name__ == "__main__":
    unittest.main()
