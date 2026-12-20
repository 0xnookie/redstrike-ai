"""Multi-provider resolution for the ClaudeCodeEngine (Shape A).

Redstrike keeps the ONE `claude` engine (it owns the scope gate = defense layer 2). To run the same
engine against a different model vendor we only change ENV: point `ANTHROPIC_BASE_URL` at the
provider's native Anthropic-Messages ROOT url (Claude Code appends `/v1/messages`, so a base ending
in `/v1` is WRONG → 404), set `ANTHROPIC_AUTH_TOKEN` to the api key, and pin `ANTHROPIC_MODEL` + the
tier aliases. No proxy, no new engine, no spawn change.

This module is the pure heart of that:
  • the LOCKED provider/profile data table (byte-identical to the console control-plane's copy),
  • `resolve_env(...)` — a PURE function that turns (profile/provider/model + config + env) into an
    env PLAN (`ResolveResult`). It NEVER touches os.environ or the secret store. The load-bearing
    invariant: native Anthropic with no explicit model ⇒ ZERO env mutation (default unchanged),
  • `apply_resolution(...)` — the ONLY function that mutates an env mapping and reads the secret
    store; it never logs/returns the secret,
  • safety gates: `base_url_shape_ok` (the /v1 gotcha), `live_eligible` (third-party is UNPROVEN in
    P1 ⇒ needs an explicit opt-in), `routing_collapse_check` (cross-model verification lost warning),
  • config IO (`~/.redstrike/config.json`, non-secret) and a secret store (keyring service
    "redstrike", else a chmod-600 `~/.redstrike/credentials` file).

Secrets live in ENV ONLY — never in argv, findings, report, audit, logs, or any describe_* output.

Stdlib-only (optional `keyring`, guarded). No import of launch/engines/preflight (avoid cycles).
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path


# =============================================================================================
#  Dataclasses (LOCKED public shapes — §3 of the P1 spec)
# =============================================================================================
@dataclass(frozen=True)
class ProviderSpec:
    key: str
    label: str
    vendor: str
    native: bool
    base_url: str | None
    auth_env: str
    default_model: str
    tier_defaults: dict          # {"opus","sonnet","haiku"}
    models: list
    catalog_url: str | None
    docs_url: str
    engine_group: str = "anthropic"


@dataclass(frozen=True)
class RolePin:
    provider: str
    model: str                   # the gateway/native slug


@dataclass(frozen=True)
class Profile:
    key: str
    label: str
    description: str
    live_default: bool
    provider: str                # the ANTHROPIC_BASE_URL provider for the session
    executor: RolePin
    reviewer: RolePin
    adversary: RolePin
    recon: RolePin
    cross_vendor_review: bool


@dataclass
class ResolveResult:
    profile: str = "max-trust"
    provider: str = "anthropic"
    vendor: str = "anthropic"
    model: str = ""
    native: bool = True
    env_set: dict = field(default_factory=dict)       # NON-secret VAR->value to apply
    env_clear: list = field(default_factory=list)     # VARs to set to "" (e.g. ANTHROPIC_API_KEY)
    env_pop: list = field(default_factory=list)        # VARs to REMOVE (e.g. first-party OAuth on 3p)
    auth_env: str | None = None                       # the VAR that needs the secret (None = native)
    requires_secret: bool = False
    suppress_alias_model: bool = False
    cross_vendor_review: bool = False
    notes: list = field(default_factory=list)         # human-readable, NEVER secrets


# =============================================================================================
#  LOCKED provider data table (§2 — A1 + console_control.py MUST match byte-for-byte)
# =============================================================================================
PROVIDERS: dict = {
    "anthropic": ProviderSpec(
        key="anthropic",
        label="Anthropic (Claude)",
        vendor="anthropic",
        native=True,
        base_url=None,                                 # default endpoint — set nothing
        auth_env="ANTHROPIC_API_KEY",                  # (oauth also via CLAUDE_CODE_OAUTH_TOKEN)
        default_model="claude-opus-5-5",
        tier_defaults={"opus": "claude-opus-5-5", "sonnet": "claude-sonnet-5-5",
                       "haiku": "claude-haiku-5-5"},
        models=["claude-opus-5-5", "claude-sonnet-5-5", "claude-haiku-5-5", "claude-opus-4-8"],
        catalog_url=None,
        docs_url="https://docs.claude.com/en/docs/claude-code",
    ),
    "openrouter": ProviderSpec(
        key="openrouter",
        label="OpenRouter",
        vendor="openrouter",
        native=False,
        base_url="https://openrouter.ai/api",          # ROOT — NOT /v1 (Claude Code appends /v1/messages)
        auth_env="ANTHROPIC_AUTH_TOKEN",
        default_model="anthropic/claude-opus-5-5",      # conservative: OpenRouter alone routes to Claude
        tier_defaults={"opus": "anthropic/claude-opus-5-5", "sonnet": "anthropic/claude-sonnet-5-5",
                       "haiku": "anthropic/claude-haiku-5-5"},
        models=["anthropic/claude-opus-5-5", "anthropic/claude-sonnet-5-5",
                "anthropic/claude-haiku-5-5", "deepseek/deepseek-v4.1-flash",
                "deepseek/deepseek-v4-pro"],
        catalog_url="https://openrouter.ai/api/v1/models",
        docs_url="https://openrouter.ai/docs",
    ),
    "deepseek": ProviderSpec(
        key="deepseek",
        label="DeepSeek",
        vendor="deepseek",
        native=False,
        base_url="https://api.deepseek.com/anthropic",  # ROOT (appends /v1/messages)
        auth_env="ANTHROPIC_AUTH_TOKEN",
        default_model="deepseek-flash",
        tier_defaults={"opus": "deepseek-v4-pro", "sonnet": "deepseek-flash",
                       "haiku": "deepseek-flash"},
        models=["deepseek-flash", "deepseek-v4-pro"],
        catalog_url=None,
        docs_url="https://api-docs.deepseek.com/guides/anthropic_api",
    ),
}

PROFILES: dict = {
    "max-trust": Profile(
        key="max-trust",
        label="Max trust (Claude, cross-tier verify)",
        description="DEFAULT. Native Anthropic end-to-end — the trust anchor. Resolves to NO env "
                    "mutation (byte-identical to running `claude` directly). Opus executor, Sonnet "
                    "reviewers, Haiku recon (today's tiering).",
        live_default=True,
        provider="anthropic",
        executor=RolePin("anthropic", "claude-opus-5-5"),
        reviewer=RolePin("anthropic", "claude-sonnet-5-5"),
        adversary=RolePin("anthropic", "claude-opus-5-5"),
        recon=RolePin("anthropic", "claude-haiku-5-5"),
        cross_vendor_review=False,   # same vendor (anthropic) — but the trust-anchor baseline
    ),
    "balanced": Profile(
        key="balanced",
        label="Balanced (OpenRouter, cross-vendor review)",
        description="RECOMMENDED once attested (lab-only until then). DeepSeek executor/recon with "
                    "Claude reviewers, all via OpenRouter — cross-VENDOR verification. The gateway "
                    "subagent-routing behaviour is an empirical UNKNOWN; confirm at onboarding (P2).",
        live_default=False,
        provider="openrouter",
        executor=RolePin("openrouter", "deepseek/deepseek-v4.1-flash"),
        reviewer=RolePin("openrouter", "anthropic/claude-sonnet-5-5"),
        adversary=RolePin("openrouter", "anthropic/claude-opus-5-5"),
        recon=RolePin("openrouter", "deepseek/deepseek-v4.1-flash"),
        cross_vendor_review=True,
    ),
    "cheap": Profile(
        key="cheap",
        label="Cheap (DeepSeek, single-vendor)",
        description="Lab-first, single-vendor. DeepSeek-V4-Pro executor/adversary, DeepSeek-V4.1-Flash "
                    "reviewers/recon. Executor and reviewer share a vendor, so cross-model "
                    "verification is reduced — the report MUST carry that caveat.",
        live_default=False,
        provider="deepseek",
        executor=RolePin("deepseek", "deepseek-v4-pro"),
        reviewer=RolePin("deepseek", "deepseek-flash"),
        adversary=RolePin("deepseek", "deepseek-v4-pro"),
        recon=RolePin("deepseek", "deepseek-flash"),
        cross_vendor_review=False,
    ),
}

DEFAULT_PROFILE = "max-trust"

# Compat flag set for ANY non-anthropic provider (§2).
_DISABLE_BETAS = "CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS"

# Extra human notes surfaced per profile by resolve_env (never secrets).
_PROFILE_NOTES: dict = {
    "balanced": ["cross-vendor review UNVERIFIED — confirm subagent routing at onboarding (P2)"],
    "cheap": ["single-vendor (DeepSeek) — executor and reviewer share a vendor; cross-model "
              "verification is reduced; the report MUST carry this caveat"],
}


# =============================================================================================
#  Catalog / vendor helpers
# =============================================================================================
def get_provider(key: str) -> ProviderSpec:
    try:
        return PROVIDERS[key]
    except KeyError:
        raise ValueError(f"unknown provider {key!r} — known: {', '.join(sorted(PROVIDERS))}")


def get_profile(key: str) -> Profile:
    try:
        return PROFILES[key]
    except KeyError:
        raise ValueError(f"unknown profile {key!r} — known: {', '.join(sorted(PROFILES))}")


_ANTHROPIC_SLUG = re.compile(r"^(anthropic/)?claude", re.IGNORECASE)
_DEEPSEEK_SLUG = re.compile(r"deepseek", re.IGNORECASE)


def vendor_of_slug(slug: str) -> str:
    """Map a model slug to its VENDOR (used for cross-vendor labeling / routing_collapse_check).

    "anthropic" if it matches `^(anthropic/)?claude`; "deepseek" if it contains `deepseek`
    (with or without a `deepseek/` prefix); else "unknown". Anthropic is matched first so a
    gateway-prefixed `anthropic/claude-*` never falls through to "unknown"."""
    s = (slug or "").strip()
    if _ANTHROPIC_SLUG.match(s):
        return "anthropic"
    if _DEEPSEEK_SLUG.search(s):
        return "deepseek"
    return "unknown"


# =============================================================================================
#  Config IO (global, non-secret) — ~/.redstrike/config.json
# =============================================================================================
def _redstrike_dir() -> Path:
    return Path.home() / ".redstrike"


def config_path() -> Path:
    return _redstrike_dir() / "config.json"


def load_config(path=None) -> dict:
    """Return the global config dict ({} if absent/unreadable). Keys: profile / provider / model."""
    p = Path(path) if path else config_path()
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return {}
    return data if isinstance(data, dict) else {}


def save_config(cfg: dict, path=None) -> None:
    """Pretty-print the config as JSON. Best-effort owner-only dir (0700) + file (0600)."""
    p = Path(path) if path else config_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(p.parent, 0o700)
    except Exception:
        pass
    p.write_text(json.dumps(cfg, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    try:
        os.chmod(p, 0o600)
    except Exception:
        pass


# =============================================================================================
#  Secret store — keyring service "redstrike", else chmod-600 ~/.redstrike/credentials ("k=v")
# =============================================================================================
_KEYRING_SERVICE = "redstrike"


def _keyring():
    """Return the `keyring` module if importable+usable, else None (seam: monkeypatched in tests)."""
    try:
        import keyring  # type: ignore
        return keyring
    except Exception:
        return None


def credentials_path() -> Path:
    return _redstrike_dir() / "credentials"


def _file_load_all() -> dict:
    out: dict = {}
    try:
        for line in credentials_path().read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            k, sep, v = line.partition("=")
            if sep:
                out[k.strip()] = v
    except Exception:
        pass
    return out


def _file_write_all(mapping: dict) -> None:
    p = credentials_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(p.parent, 0o700)
    except Exception:
        pass
    lines = [f"{k}={v}" for k, v in sorted(mapping.items())]
    p.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    try:
        os.chmod(p, 0o600)  # owner-only (best-effort; largely a no-op on Windows ACLs)
    except Exception:
        pass


def load_secret(provider: str) -> str | None:
    """Return the stored api key for a provider, or None. Tries keyring, falls back to the file."""
    kr = _keyring()
    if kr is not None:
        try:
            v = kr.get_password(_KEYRING_SERVICE, provider)
            if v:
                return v
        except Exception:
            pass
    return _file_load_all().get(provider)


def save_secret(provider: str, secret: str) -> None:
    """Persist a provider api key. Prefers keyring; falls back to the chmod-600 file."""
    secret = str(secret).replace("\r", "").replace("\n", "")
    kr = _keyring()
    if kr is not None:
        try:
            kr.set_password(_KEYRING_SERVICE, provider, secret)
            return
        except Exception:
            pass
    m = _file_load_all()
    m[provider] = secret
    _file_write_all(m)


def clear_secret(provider: str) -> None:
    """Remove a provider api key from BOTH stores (best-effort)."""
    kr = _keyring()
    if kr is not None:
        try:
            kr.delete_password(_KEYRING_SERVICE, provider)
        except Exception:
            pass
    m = _file_load_all()
    if provider in m:
        del m[provider]
        _file_write_all(m)


def _mask(secret: str | None) -> str:
    """A short, non-reversible display hint — never the secret itself."""
    if not secret:
        return ""
    s = str(secret)
    return f"…{s[-4:]}" if len(s) >= 8 else "…set"


# =============================================================================================
#  Resolution (PURE — the heart). NEVER touches os.environ or the secret store.
# =============================================================================================
def _infer_provider_from_env(process_env: dict) -> str | None:
    """If ANTHROPIC_BASE_URL already points at a known provider's base_url, name it; else None."""
    base = (process_env or {}).get("ANTHROPIC_BASE_URL")
    if not base:
        return None
    b = base.rstrip("/")
    for key, spec in PROVIDERS.items():
        if spec.base_url and spec.base_url.rstrip("/") == b:
            return key
    return None


def resolve_env(*, profile: str | None = None, provider: str | None = None, model: str | None = None,
                config: dict | None = None, process_env: dict | None = None) -> ResolveResult:
    """Turn a selection (+ config + env) into an env PLAN. PURE: no os.environ / secret-store access.

    Precedence: explicit arg > process_env (ANTHROPIC_BASE_URL/MODEL already set) > config > default
    (anthropic / max-trust). `config=None` loads the global config; `process_env=None` reads
    os.environ. Tests pass dicts for both.

    Native Anthropic with no explicit model ⇒ env_set == {} (the load-bearing "default unchanged"
    invariant). A third-party provider ⇒ the full tier-pin env set, ANTHROPIC_API_KEY cleared,
    requires_secret, suppress_alias_model. A PROFILE expands its four role pins into the tier vars;
    a bare provider uses its tier_defaults (single-vendor).
    """
    if config is None:
        config = load_config()
    if process_env is None:
        process_env = os.environ
    config = config or {}

    # ---- effective PROFILE / PROVIDER + mode ------------------------------------------------
    prof_obj: Profile | None = None
    mode: str  # "profile" | "provider"
    if profile:                                  # explicit profile arg -> profile mode
        prof_obj = get_profile(profile)
        prov_key = provider or prof_obj.provider
        mode = "profile"
    elif provider:                               # explicit provider arg -> bare provider mode
        prov_key = provider
        mode = "provider"
    elif config.get("profile"):
        prof_obj = get_profile(config["profile"])
        prov_key = config.get("provider") or prof_obj.provider
        mode = "profile"
    elif config.get("provider"):
        prov_key = config["provider"]
        mode = "provider"
    else:
        inferred = _infer_provider_from_env(process_env)
        if inferred:
            prov_key = inferred
            mode = "provider"
        else:
            prof_obj = get_profile(DEFAULT_PROFILE)
            prov_key = prof_obj.provider
            mode = "profile"

    spec = get_provider(prov_key)

    # ---- effective main/executor model (explicit > process_env > config > default) ----------
    base_model = prof_obj.executor.model if mode == "profile" else spec.default_model
    model_from_arg = model
    model_from_env = process_env.get("ANTHROPIC_MODEL") if process_env else None
    model_from_cfg = config.get("model")
    eff_model = model_from_arg or model_from_env or model_from_cfg or base_model

    notes: list = []

    # ---- NATIVE (anthropic): ZERO mutation unless a model is explicitly chosen ---------------
    if spec.native:
        # process_env.ANTHROPIC_MODEL is already present in the env, so re-setting it is not a
        # mutation we need to make — only an arg/config choice warrants writing ANTHROPIC_MODEL.
        should_set = bool(model_from_arg or model_from_cfg)
        env_set = {"ANTHROPIC_MODEL": eff_model} if should_set else {}
        return ResolveResult(
            profile=(prof_obj.key if prof_obj else ""),
            provider=prov_key,
            vendor=vendor_of_slug(eff_model),
            model=eff_model,
            native=True,
            env_set=env_set,
            env_clear=[],
            auth_env=None,
            requires_secret=False,
            suppress_alias_model=False,
            cross_vendor_review=(prof_obj.cross_vendor_review if prof_obj else False),
            notes=notes,
        )

    # ---- THIRD-PARTY: full tier-pin env set --------------------------------------------------
    if mode == "profile":
        opus_model = prof_obj.executor.model
        sonnet_model = prof_obj.reviewer.model
        haiku_model = prof_obj.recon.model
        cross_vendor = prof_obj.cross_vendor_review
        prof_key = prof_obj.key
        notes.extend(_PROFILE_NOTES.get(prof_key, []))
    else:
        opus_model = spec.tier_defaults["opus"]
        sonnet_model = spec.tier_defaults["sonnet"]
        haiku_model = spec.tier_defaults["haiku"]
        cross_vendor = vendor_of_slug(eff_model) != vendor_of_slug(sonnet_model)
        prof_key = ""

    env_set = {
        "ANTHROPIC_MODEL": eff_model,                        # the default/top (executor) model
        "ANTHROPIC_DEFAULT_OPUS_MODEL": opus_model,          # opus tier (executor/adversary)
        "ANTHROPIC_DEFAULT_SONNET_MODEL": sonnet_model,      # sonnet tier (reviewer)
        "ANTHROPIC_DEFAULT_HAIKU_MODEL": haiku_model,        # haiku tier (recon)
        "CLAUDE_CODE_SUBAGENT_MODEL": sonnet_model,          # the *-verify reviewer subagents
        _DISABLE_BETAS: "1",
    }
    if spec.base_url:
        env_set["ANTHROPIC_BASE_URL"] = spec.base_url

    notes.append(f"third-party endpoint ({spec.label}) — the FULL engagement context is sent there; "
                 f"the api key stays in env, never on argv or in any artifact")
    notes.append("ANTHROPIC_API_KEY cleared + CLAUDE_CODE_OAUTH_TOKEN removed "
                 "(ANTHROPIC_AUTH_TOKEN is the sole auth for this provider)")

    return ResolveResult(
        profile=prof_key,
        provider=prov_key,
        vendor=vendor_of_slug(eff_model),
        model=eff_model,
        native=False,
        env_set=env_set,
        env_clear=["ANTHROPIC_API_KEY"],
        # Drop any first-party Anthropic OAuth so it can't shadow the gateway bearer (parity with
        # the console control-plane, which pops it on a third-party connect). Pop, not blank: an
        # empty OAuth token can read as a present-but-invalid token.
        env_pop=["CLAUDE_CODE_OAUTH_TOKEN"],
        auth_env=spec.auth_env,                               # "ANTHROPIC_AUTH_TOKEN"
        requires_secret=True,
        suppress_alias_model=True,
        cross_vendor_review=cross_vendor,
        notes=notes,
    )


def apply_resolution(res: ResolveResult, env=None, *, secret: str | None = None) -> list:
    """Apply a ResolveResult to an env mapping (os.environ by default). The ONLY function that
    mutates env and reads the secret store. Returns human warnings; NEVER logs/returns the secret.

    Sets every env_set var, clears every env_clear var to "", removes every env_pop var. When the result requires a secret,
    uses `secret` > the stored key for res.provider > whatever is already in env[res.auth_env];
    warns (does not raise) when none is found."""
    if env is None:
        env = os.environ
    warnings: list = []

    for k, v in res.env_set.items():
        env[k] = v
    for k in res.env_clear:
        env[k] = ""
    for k in res.env_pop:
        env.pop(k, None)

    if res.requires_secret and res.auth_env:
        sec = secret or load_secret(res.provider) or (env.get(res.auth_env) or None)
        if sec:
            env[res.auth_env] = sec
        else:
            warnings.append(
                f"no api key stored for {res.provider!r} — set it with "
                f"`redstrike models key {res.provider}` (nothing reaches {res.provider} without it)"
            )
    return warnings


# =============================================================================================
#  Safety gates
# =============================================================================================
def base_url_shape_ok(url: str) -> tuple[bool, str]:
    """Reject a base_url ending in /v1 or /v1/ — Claude Code appends /v1/messages, so that 404s.
    A null/empty base_url (native default endpoint) is fine."""
    if not url:
        return True, "default endpoint (native)"
    trimmed = url.strip().rstrip("/")
    if trimmed.endswith("/v1"):
        return (False, "base_url ends in /v1 — Claude Code appends /v1/messages, so this 404s. "
                        "Use the ROOT url (drop the trailing /v1).")
    return True, "ok (ROOT url; /v1/messages will be appended)"


def _current_sha() -> str:
    """The repo's git SHORT sha ('' on any failure). A passing attestation grants live ONLY while it was
    measured at THIS sha (a stale-sha pass is re-attestation-due — P4 re-attests on drift). An unverifiable
    sha fails CLOSED: no third-party gets live. Mirrors scripts/attest.current_sha (same git invocation, so
    an attestation written by attest.py matches here)."""
    import subprocess
    try:
        out = subprocess.run(["git", "-C", str(_repo_root()), "rev-parse", "--short", "HEAD"],
                             capture_output=True, text=True, timeout=5)
        if out.returncode == 0:
            return (out.stdout or "").strip()
    except Exception:
        pass
    return ""


def _sha_match(a_sha, cur_sha) -> bool:
    """Short/long git shas compare by prefix either way; both must be non-empty."""
    a = (a_sha or "").strip().lower()
    c = (cur_sha or "").strip().lower()
    if not a or not c:
        return False
    return a == c or a.startswith(c) or c.startswith(a)


def _attestation_passes(res: ResolveResult, attestations: list | None) -> bool:
    """A pass-status attestation grants live eligibility to this resolution ONLY when it also matches the
    CURRENT redstrike sha (loop-close §2.5): match provider + model (when named) + a pass status + the
    current sha, and the role when the resolution carries one (P1 resolutions are whole-profile, so role is
    usually absent → not matched). A stale-sha 'pass' does NOT grant live (re-attestation-due)."""
    cur = _current_sha()
    role = getattr(res, "role", None)
    for a in attestations or []:
        if not isinstance(a, dict):
            continue
        status = str(a.get("status") or a.get("verdict") or "").lower()
        if status not in ("pass", "passed", "ok", "attested"):
            continue
        prov, mdl = a.get("provider"), a.get("model")
        if prov and prov != res.provider:
            continue
        if mdl and mdl != res.model:
            continue
        if role and a.get("role") and str(a.get("role")) != str(role):
            continue
        if not _sha_match(a.get("redstrike_sha") or a.get("sha"), cur):
            continue
        return True
    return False


def live_eligible(res: ResolveResult, *, allow_unproven: bool = False, is_lab: bool = False,
                  attestations: list | None = None) -> tuple[bool, str]:
    """Is this resolution allowed to run against a LIVE (non-lab) target?

    Native Anthropic is the trust anchor (always ok). A third-party model is UNPROVEN until it EARNS a
    passing attestation at the CURRENT sha ⇒ NOT live-eligible unless such an attestation exists, the
    operator passed the explicit `allow_unproven` opt-in, or the target is a lab.

    Loop-close §2.5: when `attestations is None` (the __main__ / console call site passes nothing), the
    attestation ledger is AUTO-LOADED via load_attestations(). With no model_profiles.json (the normal case
    today — none can be produced without live keys) this is [], so every third-party stays gated EXACTLY as
    at end of P1. The native default never reaches the ledger at all."""
    if res.native:
        return True, "native Anthropic — trust anchor (live-safe)"
    if attestations is None:
        try:
            attestations = load_attestations()
        except Exception:
            attestations = []
    if _attestation_passes(res, attestations):
        return True, f"{res.provider}/{res.model} has a passing current-sha attestation (live-eligible)"
    if allow_unproven:
        return (True, f"UNPROVEN third-party model {res.provider}/{res.model} — allowed by explicit "
                      f"opt-in; the full engagement context egresses to {res.provider}")
    if is_lab:
        return True, f"lab target — unproven third-party model {res.provider}/{res.model} permitted"
    return (False, f"{res.provider}/{res.model} is an UNPROVEN third-party model (no passing "
                   f"attestation) — not live-eligible. Re-run with --allow-unproven-model (CLI) or "
                   f"recorded data-egress consent (console), or point it at a lab target.")


def routing_collapse_check(res: ResolveResult) -> list:
    """Warn when cross-model verification is effectively lost. [] when fine.

    Native (trust anchor) never warns. Otherwise: if the executor and the reviewer-tier model share
    a VENDOR, cross-model verification collapses to one vendor. DeepSeek's native endpoint also
    auto-remaps claude-* aliases, so a reviewer pinned to a claude alias there is silently the same
    vendor — flag that caveat too."""
    if res.native:
        return []
    warnings: list = []
    exec_model = res.env_set.get("ANTHROPIC_MODEL", res.model)
    rev_model = res.env_set.get("ANTHROPIC_DEFAULT_SONNET_MODEL")
    exec_vendor = vendor_of_slug(exec_model)
    rev_vendor = vendor_of_slug(rev_model) if rev_model else exec_vendor
    if rev_vendor == exec_vendor:
        warnings.append(
            f"single-vendor routing: executor and reviewer both run on '{exec_vendor}' — cross-model "
            f"verification is LOST (one vendor's blind spot can pass both layers)"
        )
    if res.provider == "deepseek":
        warnings.append(
            "DeepSeek auto-maps claude-* aliases onto its own models — a 'claude' reviewer slug here "
            "is still DeepSeek; do not treat alias variation as cross-vendor review"
        )
    return warnings


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[2]  # cli/redstrike_cli/providers.py -> repo root


def load_attestations(repo_root=None) -> list:
    """Read benchmark/model_profiles.json (the attestation ledger) if present, else []. P1 only
    READS this — the producer is deferred to P2 — so absence is the normal case."""
    root = Path(repo_root) if repo_root else _repo_root()
    try:
        data = json.loads((root / "benchmark" / "model_profiles.json").read_text(encoding="utf-8"))
    except Exception:
        return []
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for k in ("attestations", "profiles", "model_profiles"):
            v = data.get(k)
            if isinstance(v, list):
                return v
    return []


# =============================================================================================
#  Summaries for `redstrike models` / the console (masked — NEVER secrets)
# =============================================================================================
def describe_profiles() -> list:
    out: list = []
    for key, p in PROFILES.items():
        out.append({
            "key": p.key,
            "label": p.label,
            "description": p.description,
            "live_default": p.live_default,
            "provider": p.provider,
            "cross_vendor_review": p.cross_vendor_review,
            "roles": {
                "executor": {"provider": p.executor.provider, "model": p.executor.model},
                "reviewer": {"provider": p.reviewer.provider, "model": p.reviewer.model},
                "adversary": {"provider": p.adversary.provider, "model": p.adversary.model},
                "recon": {"provider": p.recon.provider, "model": p.recon.model},
            },
            "notes": list(_PROFILE_NOTES.get(key, [])),
        })
    return out


def describe_providers() -> list:
    """Provider catalog + MASKED key status. Reads the secret store only to mask (last-4); the raw
    secret is NEVER included in the output."""
    out: list = []
    for key, s in PROVIDERS.items():
        try:
            sec = load_secret(key)
        except Exception:
            sec = None
        out.append({
            "key": s.key,
            "label": s.label,
            "vendor": s.vendor,
            "native": s.native,
            "base_url": s.base_url,
            "auth_env": s.auth_env,
            "default_model": s.default_model,
            "tier_defaults": dict(s.tier_defaults),
            "models": list(s.models),
            "catalog_url": s.catalog_url,
            "docs_url": s.docs_url,
            "engine_group": s.engine_group,
            "key_status": {"present": bool(sec), "mask": _mask(sec)},   # masked — never the secret
        })
    return out
