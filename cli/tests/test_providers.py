"""Tests for redstrike_cli.providers — the pure multi-provider resolver + its data table.

Covers: default resolve == no env mutation; explicit model on anthropic sets only ANTHROPIC_MODEL;
the /v1 base-url gotcha; third-party resolve (base_url + cleared ANTHROPIC_API_KEY + suppress_alias
+ requires_secret); profile tier-pin expansion (balanced cross-vendor, cheap single-vendor);
precedence (explicit > process_env > config > default); live_eligible (native / unproven / lab);
routing_collapse_check; vendor_of_slug; the LOCKED data table; config round-trip; secret store
round-trip + describe_* redaction; and resolver purity. Uses tmp paths/monkeypatch — never the real
~/.redstrike.
"""
import json
import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))  # cli/

from redstrike_cli import providers as P  # noqa: E402


# --------------------------------------------------------------------------- fixtures
@pytest.fixture(autouse=True)
def _file_backed_secret_store(tmp_path, monkeypatch):
    """Force the FILE secret store at a tmp path and disable keyring for every test, so no test
    can read or write the real keyring / ~/.redstrike/credentials."""
    monkeypatch.setattr(P, "_keyring", lambda: None)
    monkeypatch.setattr(P, "credentials_path", lambda: tmp_path / "credentials")
    return tmp_path


# --------------------------------------------------------------------------- locked data table
def test_locked_provider_table_matches_spec():
    an = P.PROVIDERS["anthropic"]
    assert an.native is True and an.base_url is None and an.vendor == "anthropic"
    assert an.auth_env == "ANTHROPIC_API_KEY" and an.default_model == "claude-opus-5-5"

    orr = P.PROVIDERS["openrouter"]
    assert orr.native is False and orr.vendor == "openrouter"
    assert orr.base_url == "https://openrouter.ai/api"            # ROOT, not /v1
    assert orr.auth_env == "ANTHROPIC_AUTH_TOKEN"
    assert orr.default_model == "anthropic/claude-opus-5-5"
    assert orr.catalog_url == "https://openrouter.ai/api/v1/models"

    ds = P.PROVIDERS["deepseek"]
    assert ds.native is False and ds.vendor == "deepseek"
    assert ds.base_url == "https://api.deepseek.com/anthropic"    # ROOT
    assert ds.auth_env == "ANTHROPIC_AUTH_TOKEN"
    assert ds.default_model == "deepseek-chat"
    assert ds.tier_defaults == {"opus": "deepseek-reasoner", "sonnet": "deepseek-chat",
                                "haiku": "deepseek-chat"}

    assert all(s.engine_group == "anthropic" for s in P.PROVIDERS.values())


def test_locked_profiles_match_spec():
    assert P.DEFAULT_PROFILE == "max-trust"
    assert set(P.PROFILES) == {"max-trust", "balanced", "cheap"}
    assert P.PROFILES["max-trust"].live_default is True
    assert P.PROFILES["balanced"].live_default is False
    assert P.PROFILES["cheap"].live_default is False
    assert P.PROFILES["max-trust"].provider == "anthropic"
    assert P.PROFILES["balanced"].provider == "openrouter"
    assert P.PROFILES["cheap"].provider == "deepseek"
    assert P.PROFILES["balanced"].cross_vendor_review is True
    assert P.PROFILES["cheap"].cross_vendor_review is False
    assert P.PROFILES["balanced"].executor.model == "deepseek/deepseek-chat"
    assert P.PROFILES["balanced"].reviewer.model == "anthropic/claude-sonnet-5-5"


def test_all_provider_base_urls_pass_shape_check():
    # the locked table must not itself contain the /v1 gotcha
    for s in P.PROVIDERS.values():
        ok, _ = P.base_url_shape_ok(s.base_url)
        assert ok, s.key


# --------------------------------------------------------------------------- default = zero mutation
def test_default_resolve_is_zero_mutation():
    res = P.resolve_env(config={}, process_env={})
    assert res.native is True
    assert res.provider == "anthropic"
    assert res.profile == "max-trust"
    assert res.env_set == {}            # the load-bearing invariant: default unchanged
    assert res.env_clear == []
    assert res.requires_secret is False
    assert res.suppress_alias_model is False
    assert res.auth_env is None
    assert res.model == "claude-opus-5-5"


def test_explicit_model_on_anthropic_sets_only_model():
    res = P.resolve_env(model="claude-opus-4-8", config={}, process_env={})
    assert res.native is True
    assert res.env_set == {"ANTHROPIC_MODEL": "claude-opus-4-8"}
    assert res.env_clear == []
    assert res.requires_secret is False
    assert res.suppress_alias_model is False


def test_explicit_provider_anthropic_still_zero_mutation():
    res = P.resolve_env(provider="anthropic", config={}, process_env={})
    assert res.native is True
    assert res.env_set == {}


# --------------------------------------------------------------------------- /v1 gotcha
def test_base_url_shape_ok_rejects_v1():
    assert P.base_url_shape_ok("https://openrouter.ai/api")[0] is True
    assert P.base_url_shape_ok("https://api.deepseek.com/anthropic")[0] is True
    assert P.base_url_shape_ok(None)[0] is True          # native default
    assert P.base_url_shape_ok("")[0] is True
    assert P.base_url_shape_ok("https://openrouter.ai/api/v1")[0] is False
    assert P.base_url_shape_ok("https://openrouter.ai/api/v1/")[0] is False
    assert P.base_url_shape_ok("https://x.example/v1beta")[0] is True   # not /v1


# --------------------------------------------------------------------------- third-party resolve
def test_third_party_bare_provider_resolve():
    res = P.resolve_env(provider="deepseek", config={}, process_env={})
    assert res.native is False
    assert res.env_set["ANTHROPIC_BASE_URL"] == "https://api.deepseek.com/anthropic"
    assert "ANTHROPIC_API_KEY" in res.env_clear
    assert res.suppress_alias_model is True
    assert res.requires_secret is True
    assert res.auth_env == "ANTHROPIC_AUTH_TOKEN"
    assert res.env_set["CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS"] == "1"
    # bare provider => tier_defaults for every tier (single-vendor)
    assert res.env_set["ANTHROPIC_MODEL"] == "deepseek-chat"
    assert res.env_set["ANTHROPIC_DEFAULT_OPUS_MODEL"] == "deepseek-reasoner"
    assert res.env_set["CLAUDE_CODE_SUBAGENT_MODEL"] == "deepseek-chat"


# --------------------------------------------------------------------------- profile tier pins
def test_balanced_profile_tier_pin_expansion():
    res = P.resolve_env(profile="balanced", config={}, process_env={})
    assert res.native is False
    assert res.provider == "openrouter"
    assert res.env_set["ANTHROPIC_BASE_URL"] == "https://openrouter.ai/api"
    # reviewer / sonnet pin resolves to an anthropic/claude slug ...
    sonnet = res.env_set["ANTHROPIC_DEFAULT_SONNET_MODEL"]
    assert sonnet == "anthropic/claude-sonnet-5-5"
    assert P.vendor_of_slug(sonnet) == "anthropic"
    assert res.env_set["CLAUDE_CODE_SUBAGENT_MODEL"] == sonnet   # subagents = the *-verify reviewers
    # ... while executor / opus pin resolves to a deepseek slug
    assert P.vendor_of_slug(res.env_set["ANTHROPIC_MODEL"]) == "deepseek"
    assert P.vendor_of_slug(res.env_set["ANTHROPIC_DEFAULT_OPUS_MODEL"]) == "deepseek"
    assert res.cross_vendor_review is True
    assert any("UNVERIFIED" in n for n in res.notes)


def test_cheap_profile_all_deepseek():
    res = P.resolve_env(profile="cheap", config={}, process_env={})
    assert res.provider == "deepseek"
    assert res.env_set["ANTHROPIC_BASE_URL"] == "https://api.deepseek.com/anthropic"
    for var in ("ANTHROPIC_MODEL", "ANTHROPIC_DEFAULT_OPUS_MODEL", "ANTHROPIC_DEFAULT_SONNET_MODEL",
                "ANTHROPIC_DEFAULT_HAIKU_MODEL", "CLAUDE_CODE_SUBAGENT_MODEL"):
        assert P.vendor_of_slug(res.env_set[var]) == "deepseek", var
    assert res.cross_vendor_review is False


def test_profile_explicit_model_overrides_executor_pin():
    res = P.resolve_env(profile="cheap", model="deepseek-chat", config={}, process_env={})
    assert res.env_set["ANTHROPIC_MODEL"] == "deepseek-chat"
    # the opus tier still reflects the profile pin, not the override
    assert res.env_set["ANTHROPIC_DEFAULT_OPUS_MODEL"] == "deepseek-reasoner"


# --------------------------------------------------------------------------- precedence
def test_model_precedence_explicit_env_config_default():
    # explicit arg wins
    assert P.resolve_env(model="M_ARG", process_env={"ANTHROPIC_MODEL": "M_ENV"},
                         config={"model": "M_CFG"}).model == "M_ARG"
    # then process_env
    assert P.resolve_env(process_env={"ANTHROPIC_MODEL": "M_ENV"},
                         config={"model": "M_CFG"}).model == "M_ENV"
    # then config
    assert P.resolve_env(process_env={}, config={"model": "M_CFG"}).model == "M_CFG"
    # then default
    assert P.resolve_env(process_env={}, config={}).model == "claude-opus-5-5"


def test_provider_precedence_explicit_config_env():
    # explicit provider beats config
    assert P.resolve_env(provider="anthropic", config={"provider": "deepseek"},
                         process_env={}).provider == "anthropic"
    # config provider used when no explicit arg
    assert P.resolve_env(config={"provider": "deepseek"}, process_env={}).provider == "deepseek"
    # inferred from an already-set base_url when nothing else selects a provider
    inferred = P.resolve_env(config={}, process_env={"ANTHROPIC_BASE_URL": "https://openrouter.ai/api"})
    assert inferred.provider == "openrouter"
    # explicit profile beats config profile
    assert P.resolve_env(profile="cheap", config={"profile": "balanced"},
                         process_env={}).profile == "cheap"


# --------------------------------------------------------------------------- live_eligible
def test_live_eligible_native_ok():
    res = P.resolve_env(config={}, process_env={})
    ok, why = P.live_eligible(res)
    assert ok is True and "trust anchor" in why


def test_live_eligible_third_party_gated():
    res = P.resolve_env(provider="deepseek", config={}, process_env={})
    ok, why = P.live_eligible(res)
    assert ok is False and "UNPROVEN" in why
    assert P.live_eligible(res, allow_unproven=True)[0] is True
    assert P.live_eligible(res, is_lab=True)[0] is True


def test_live_eligible_current_sha_attestation_pass():
    # §2.5 loop-close: a passing attestation grants live ONLY at the CURRENT sha.
    res = P.resolve_env(provider="deepseek", config={}, process_env={})
    sha = P._current_sha()
    cur = [{"provider": "deepseek", "model": res.model, "status": "pass", "redstrike_sha": sha}]
    if sha:  # repo is a git checkout → current-sha pass is live-eligible
        assert P.live_eligible(res, attestations=cur)[0] is True
    # a STALE-sha pass must NOT grant live (re-attestation-due), regardless of git availability
    stale = [{"provider": "deepseek", "model": res.model, "status": "pass",
              "redstrike_sha": "0000000deadbeefstale"}]
    assert P.live_eligible(res, attestations=stale)[0] is False
    # a passing attestation WITHOUT a sha is not enough anymore (sha is required)
    nosha = [{"provider": "deepseek", "model": res.model, "status": "pass"}]
    assert P.live_eligible(res, attestations=nosha)[0] is False


def test_current_sha_is_str():
    assert isinstance(P._current_sha(), str)


def test_sha_match_prefix_and_empty():
    assert P._sha_match("abcdef1", "abcdef1234") is True     # short is a prefix of long
    assert P._sha_match("abcdef1234", "abcdef1") is True     # and vice-versa
    assert P._sha_match("abcdef1", "deadbee1") is False
    assert P._sha_match("", "abcdef1") is False              # unverifiable sha fails closed
    assert P._sha_match("abcdef1", "") is False


def test_live_eligible_auto_loads_when_none(monkeypatch):
    # §2.5: live_eligible(attestations=None) AUTO-LOADS the ledger. A current-sha pass there → live-eligible.
    res = P.resolve_env(provider="deepseek", config={}, process_env={})
    sha = P._current_sha() or "abc1234"
    monkeypatch.setattr(P, "_current_sha", lambda: sha)
    monkeypatch.setattr(P, "load_attestations",
                        lambda *a, **k: [{"provider": "deepseek", "model": res.model,
                                          "status": "pass", "redstrike_sha": sha}])
    assert P.live_eligible(res)[0] is True                   # attestations=None → auto-load consulted


def test_live_eligible_absent_file_gated_as_before(monkeypatch):
    # The CRITICAL invariant: with NO attestations (absent model_profiles.json → load returns []), a
    # third-party stays gated EXACTLY as at end of P1 — balanced/cheap remain lab-only.
    res = P.resolve_env(provider="deepseek", config={}, process_env={})
    monkeypatch.setattr(P, "load_attestations", lambda *a, **k: [])
    ok, why = P.live_eligible(res)                           # attestations=None → auto-load → []
    assert ok is False and "UNPROVEN" in why
    # the explicit opt-in / lab escape hatches still work unchanged
    assert P.live_eligible(res, allow_unproven=True)[0] is True
    assert P.live_eligible(res, is_lab=True)[0] is True


def test_live_eligible_auto_loads_stale_not_live(monkeypatch):
    # A STALE-sha pass in the auto-loaded ledger must NOT grant live.
    res = P.resolve_env(provider="deepseek", config={}, process_env={})
    monkeypatch.setattr(P, "_current_sha", lambda: "current9")
    monkeypatch.setattr(P, "load_attestations",
                        lambda *a, **k: [{"provider": "deepseek", "model": res.model,
                                          "status": "pass", "redstrike_sha": "staleaaa"}])
    assert P.live_eligible(res)[0] is False


def test_live_eligible_native_never_consults_ledger(monkeypatch):
    # The all-Claude default is the trust anchor: it returns live WITHOUT ever touching the ledger.
    def _boom(*a, **k):
        raise AssertionError("native path must not load attestations")
    monkeypatch.setattr(P, "load_attestations", _boom)
    res = P.resolve_env(config={}, process_env={})
    assert res.native is True
    ok, why = P.live_eligible(res)
    assert ok is True and "trust anchor" in why


# --------------------------------------------------------------------------- routing_collapse_check
def test_routing_collapse_check():
    cheap = P.resolve_env(profile="cheap", config={}, process_env={})
    assert P.routing_collapse_check(cheap)                       # single-vendor -> warns
    balanced = P.resolve_env(profile="balanced", config={}, process_env={})
    assert P.routing_collapse_check(balanced) == []              # cross-vendor -> no warning
    maxtrust = P.resolve_env(config={}, process_env={})
    assert P.routing_collapse_check(maxtrust) == []              # trust anchor -> no warning


# --------------------------------------------------------------------------- vendor_of_slug
def test_vendor_of_slug():
    assert P.vendor_of_slug("claude-opus-5-5") == "anthropic"
    assert P.vendor_of_slug("anthropic/claude-sonnet-5-5") == "anthropic"
    assert P.vendor_of_slug("deepseek-chat") == "deepseek"
    assert P.vendor_of_slug("deepseek/deepseek-reasoner") == "deepseek"
    assert P.vendor_of_slug("mistral-large") == "unknown"
    assert P.vendor_of_slug("") == "unknown"
    assert P.vendor_of_slug(None) == "unknown"


# --------------------------------------------------------------------------- config round-trip
def test_config_round_trip(tmp_path):
    p = tmp_path / "config.json"
    cfg = {"profile": "balanced", "provider": "openrouter", "model": "anthropic/claude-opus-5-5"}
    P.save_config(cfg, path=p)
    assert P.load_config(path=p) == cfg
    assert json.loads(p.read_text(encoding="utf-8")) == cfg
    assert P.load_config(path=tmp_path / "nope.json") == {}      # absent -> {}


# --------------------------------------------------------------------------- secret store
def test_secret_store_round_trip():
    assert P.load_secret("openrouter") is None
    P.save_secret("openrouter", "sk-or-SECRET-abcd1234")
    assert P.load_secret("openrouter") == "sk-or-SECRET-abcd1234"
    assert P.load_secret("deepseek") is None                     # isolated per provider
    P.save_secret("deepseek", "sk-ds-TOKEN-wxyz9876")
    assert P.load_secret("deepseek") == "sk-ds-TOKEN-wxyz9876"
    P.clear_secret("openrouter")
    assert P.load_secret("openrouter") is None
    assert P.load_secret("deepseek") == "sk-ds-TOKEN-wxyz9876"   # unaffected


def test_describe_never_leaks_secret():
    P.save_secret("deepseek", "SUPERSECRET-TOKEN-DO-NOT-LEAK-0001")
    providers_blob = json.dumps(P.describe_providers())
    profiles_blob = json.dumps(P.describe_profiles())
    assert "SUPERSECRET-TOKEN-DO-NOT-LEAK-0001" not in providers_blob
    assert "SUPERSECRET-TOKEN-DO-NOT-LEAK-0001" not in profiles_blob
    ds = next(d for d in P.describe_providers() if d["key"] == "deepseek")
    assert ds["key_status"]["present"] is True
    assert ds["key_status"]["mask"].startswith("…")              # masked hint only


# --------------------------------------------------------------------------- apply_resolution
def test_apply_resolution_native_no_mutation():
    env = {"PRE": "x"}
    warns = P.apply_resolution(P.resolve_env(config={}, process_env={}), env=env)
    assert env == {"PRE": "x"}                                   # zero mutation
    assert warns == []


def test_apply_resolution_third_party_with_secret():
    res = P.resolve_env(provider="deepseek", config={}, process_env={})
    env = {"ANTHROPIC_API_KEY": "old-key-should-be-cleared"}
    warns = P.apply_resolution(res, env=env, secret="sk-ds-LIVE-1234")
    assert env["ANTHROPIC_BASE_URL"] == "https://api.deepseek.com/anthropic"
    assert env["ANTHROPIC_API_KEY"] == ""                        # cleared
    assert env["ANTHROPIC_AUTH_TOKEN"] == "sk-ds-LIVE-1234"
    assert warns == []
    # the secret must never surface in the returned warnings
    assert all("sk-ds-LIVE-1234" not in w for w in warns)


def test_apply_resolution_third_party_pops_first_party_oauth():
    # A first-party Anthropic OAuth token (e.g. from `claude login` / a CI env) must not linger and
    # shadow the gateway bearer. resolve_env marks it for removal; apply_resolution pops it (parity
    # with the console control-plane). Native resolves never touch it.
    res = P.resolve_env(provider="deepseek", config={}, process_env={})
    assert "CLAUDE_CODE_OAUTH_TOKEN" in res.env_pop
    env = {"CLAUDE_CODE_OAUTH_TOKEN": "sk-ant-oat-should-be-removed", "ANTHROPIC_API_KEY": "x"}
    P.apply_resolution(res, env=env, secret="sk-ds-LIVE-1234")
    assert "CLAUDE_CODE_OAUTH_TOKEN" not in env                   # popped, not blanked
    assert env["ANTHROPIC_API_KEY"] == ""
    # native path leaves a first-party OAuth token untouched
    native = P.resolve_env(config={}, process_env={})
    assert native.env_pop == []
    env2 = {"CLAUDE_CODE_OAUTH_TOKEN": "keep-me"}
    P.apply_resolution(native, env=env2)
    assert env2["CLAUDE_CODE_OAUTH_TOKEN"] == "keep-me"


def test_apply_resolution_third_party_missing_secret_warns():
    res = P.resolve_env(provider="openrouter", config={}, process_env={})
    env = {}
    warns = P.apply_resolution(res, env=env)
    assert warns and "openrouter" in warns[0]
    assert "ANTHROPIC_AUTH_TOKEN" not in env                     # nothing set without a key


def test_apply_resolution_uses_stored_secret():
    P.save_secret("deepseek", "sk-ds-STORED-5678")
    res = P.resolve_env(provider="deepseek", config={}, process_env={})
    env = {}
    warns = P.apply_resolution(res, env=env)
    assert env["ANTHROPIC_AUTH_TOKEN"] == "sk-ds-STORED-5678"
    assert warns == []


# --------------------------------------------------------------------------- purity
def test_resolve_env_is_pure():
    pe = {"EXISTING": "1"}
    cfg = {"provider": "deepseek"}
    P.resolve_env(provider="deepseek", config=cfg, process_env=pe)
    assert pe == {"EXISTING": "1"}          # process_env untouched
    assert cfg == {"provider": "deepseek"}  # config untouched


# --------------------------------------------------------------------------- catalog accessors
def test_get_provider_and_profile_errors():
    assert P.get_provider("deepseek").key == "deepseek"
    assert P.get_profile("cheap").key == "cheap"
    with pytest.raises(ValueError):
        P.get_provider("nope")
    with pytest.raises(ValueError):
        P.get_profile("nope")


def test_load_attestations_absent_is_empty(tmp_path):
    assert P.load_attestations(repo_root=tmp_path) == []
