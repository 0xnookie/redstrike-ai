"""Engine provider / profile / model selection + config (Shape A multi-provider) and the
`doctor` provider block. Native Anthropic is the default trust anchor; third-party
selections are lab-only + opt-in."""
from __future__ import annotations

import json
import os
from pathlib import Path

from .. import ui
from .._common import (
    enginesmod,
    _parse_id_header_flag,
)


def _providers():
    """Import-safe handle to the providers module (A1 builds it concurrently). Returns None when it is
    absent or not importable, so the default (native) engine path NEVER breaks on its account."""
    try:
        from .. import providers as providersmod
        return providersmod
    except Exception:
        return None


def _provider_selection_requested(args) -> bool:
    return bool(getattr(args, "provider", None) or getattr(args, "profile", None))


def _load_provider_config(providers=None) -> dict:
    """Read the global non-secret config ({} when unavailable)."""
    p = providers if providers is not None else _providers()
    if p is None:
        return {}
    try:
        cfg = p.load_config()
    except Exception:
        return {}
    return cfg if isinstance(cfg, dict) else {}


def _resolve_engine_name(args, model: str | None = None) -> str:
    """Resolve the engine for a CLI command: flag > $REDSTRIKE_ENGINE > saved config > model id > default."""
    try:
        from .. import local_models
        return local_models.resolve_engine_name(
            getattr(args, "engine", None), config=_load_provider_config(),
            model=model if model is not None else getattr(args, "model", None),
        )
    except Exception:
        return getattr(args, "engine", None) or os.environ.get("REDSTRIKE_ENGINE") or "claude-code"


def _apply_opencode_model(args) -> int | None:
    """Resolve + export the opencode model before prepare/run (opencode ids never go through Shape-A env).

    Precedence: explicit --model > saved config model (only when config engine=opencode) > existing
    OPENCODE_MODEL / REDSTRIKE_MODEL env > opencode's own default (left unset so opencode chooses).
    Never touches ANTHROPIC_* vars; opencode manages its own provider auth."""
    from .. import local_models
    cfg = _load_provider_config()
    if getattr(args, "provider", None) or getattr(args, "profile", None):
        print(ui.warn("--provider/--profile select a Claude Code gateway; opencode uses its own model "
                      "catalog (pass --model <opencode-model-id> instead)"))
    explicit = str(getattr(args, "model", None) or "").strip()
    cfg_model = ""
    if str(cfg.get("engine") or "").strip() == "opencode":
        cfg_model = str(cfg.get("model") or "").strip()
    env_model = str(os.environ.get("OPENCODE_MODEL") or "").strip()
    legacy_env = str(os.environ.get("REDSTRIKE_MODEL") or "").strip()
    chosen = explicit or cfg_model or env_model or legacy_env
    if chosen:
        os.environ["OPENCODE_MODEL"] = chosen
        if not explicit:
            args.model = chosen
        print(ui.info(f"opencode engine selected - model: {chosen}  "
                      f"(opencode manages provider auth; `opencode auth login` for paid providers)"))
    else:
        print(ui.info("opencode engine selected - model: opencode default  "
                      "(pick one with `--model <id>` or `redstrike models use opencode --model <id>`)"))
    return None


def _mask_secret_value(secret: str) -> str:
    """A non-reversible display hint for an api key — never the key itself (``…abcd``)."""
    s = (secret or "").strip()
    if len(s) <= 4:
        return "…" + ("*" * len(s))
    return "…" + s[-4:]


def _base_url_host(env_set: dict) -> str:
    url = (env_set or {}).get("ANTHROPIC_BASE_URL") or ""
    try:
        from urllib.parse import urlparse
        return urlparse(url).netloc or url
    except Exception:
        return url


def _masked_key_state(providers, provider_key: str, native: bool = False) -> str:
    """Masked presence of the stored api key for a provider — NEVER the secret itself."""
    secret = None
    try:
        secret = providers.load_secret(provider_key)
    except Exception:
        secret = None
    if secret:
        return f"stored ({_mask_secret_value(secret)})"
    if native:
        return "n/a — native auth (`claude login` / ANTHROPIC_API_KEY)"
    return f"not set — `redstrike models key {provider_key}`"


def _apply_traffic_identity(args, eng_dir: Path) -> int | None:
    """Resolve the authorized-research traffic marker (User-Agent + identifier header) and EXPORT it
    to the env BEFORE any engine spawn, so every outbound surface stamps the SAME marker on in-scope
    traffic: bespoke probes via scripts/rs_http.py (reads $RS_USER_AGENT / $RS_ID_HEADER), the
    autonomous worker tree (inherits os.environ through fleet.worker_env), and the engine's own
    curl / browser sessions (the _contract/traffic-identity.md directive, value in the env).

    Precedence per field: the ``--user-agent`` / ``--id-header`` flag, else an already-exported
    env var, else the engagement scope.yaml ``traffic_identity:`` block (the durable store the home
    intake writes). Idempotent across resumed legs (each re-reads the same scope / inherited env). A
    malformed ``--id-header`` flag ABORTS the run (fail-closed, rc 2); a malformed env/scope value is
    dropped by rs_http at send time. Never derives a marker from the operator's identity — it is
    operator-chosen and opt-in. Returns an int rc to abort, else None."""
    scope_ti: dict = {}
    try:
        from .. import yamlio
        sy = eng_dir / "scope.yaml"
        if sy.is_file():
            ti = (yamlio.load(sy) or {}).get("traffic_identity")
            if isinstance(ti, dict):
                scope_ti = ti
    except Exception:
        scope_ti = {}

    # User-Agent: flag > exported env > scope.
    ua = (getattr(args, "user_agent", None) or "").strip()
    if ua:
        os.environ["RS_USER_AGENT"] = ua
    elif not (os.environ.get("RS_USER_AGENT") or "").strip():
        scope_ua = str(scope_ti.get("user_agent") or "").strip()
        if scope_ua:
            os.environ["RS_USER_AGENT"] = scope_ua

    # Identifier header: flag (validated, fail-closed) > exported env > scope.
    raw_hdr = getattr(args, "id_header", None)
    if raw_hdr is not None and raw_hdr.strip():
        parsed = _parse_id_header_flag(raw_hdr)
        if parsed is None:
            print(ui.err("--id-header must be 'Name: Value' — an HTTP token name and a value with no "
                         "line breaks, e.g. --id-header 'X-Bug-Bounty: myhandle'"))
            return 2
        os.environ["RS_ID_HEADER"] = f"{parsed[0]}: {parsed[1]}"
    elif not (os.environ.get("RS_ID_HEADER") or "").strip():
        scope_hdr = str(scope_ti.get("header") or "").strip()
        if scope_hdr:
            os.environ["RS_ID_HEADER"] = scope_hdr

    active_ua = (os.environ.get("RS_USER_AGENT") or "").strip()
    active_hdr = (os.environ.get("RS_ID_HEADER") or "").strip()
    if active_ua or active_hdr:
        marks = []
        if active_ua:
            marks.append(f"User-Agent: {active_ua}")
        if active_hdr:
            marks.append(active_hdr)
        print(ui.info("traffic identity active — stamped on every in-scope request · "
                      + "  ·  ".join(marks)))
    return None


def _apply_provider_env(args) -> int | None:
    """Resolve + APPLY the active provider/profile env BEFORE any engine spawn (Shape A).

    Returns an int exit code to ABORT a real run (an ineligible third-party selection without the
    explicit opt-in), or None to proceed. Mutates ``os.environ`` with the resolved NON-secret vars +
    the stored secret (loaded from the secret store; never argv/logs). When the selection suppresses
    bare alias models (third-party gateways reject ``opus``/``sonnet``), ``args.model`` is cleared so
    ``ANTHROPIC_MODEL`` (now in env) drives the child instead. Robust: any failure falls back to
    today's native behavior so the default path is never broken."""
    providers = _providers()
    if providers is None:
        if _provider_selection_requested(args):
            print(ui.warn("provider selection unavailable (multi-provider module not importable) — "
                          "using the default engine/model"))
        return None
    try:
        cfg = providers.load_config()
    except Exception:
        cfg = {}
    if str((cfg or {}).get("engine") or "").strip() == "opencode":
        # A saved opencode selection is not a Shape-A provider/profile selection: drop its engine +
        # opencode model when the operator explicitly overrides `--engine claude-code`.
        cfg = {k: v for k, v in cfg.items() if k not in ("engine", "profile", "provider", "model")}
    try:
        res = providers.resolve_env(
            profile=getattr(args, "profile", None),
            provider=getattr(args, "provider", None),
            model=getattr(args, "model", None),
            config=cfg,
        )
        warnings = providers.apply_resolution(res, os.environ)
    except Exception as e:
        if _provider_selection_requested(args):
            print(ui.warn(f"provider resolution failed ({type(e).__name__}) — using the default engine/model"))
        return None

    # Eligibility gate: third-party is UNPROVEN in P1 → needs an explicit opt-in (--allow-unproven-model).
    try:
        ok, why = providers.live_eligible(
            res, allow_unproven=bool(getattr(args, "allow_unproven_model", False)), is_lab=False)
    except Exception:
        ok, why = True, ""
    if not ok:
        if getattr(args, "dry_run", False):
            print(ui.warn(f"provider not live-eligible: {why}"))
            print(ui.info("dry-run — showing the plan anyway; a REAL run needs --allow-unproven-model "
                          "(authorized lab / non-production targets only)"))
        else:
            print(ui.err(f"provider not live-eligible: {why}"))
            print(ui.info("opt in with --allow-unproven-model (authorized lab / non-production only), "
                          "or switch back with `redstrike models use max-trust`"))
            return 2

    # Third-party: loud one-time DATA-EGRESS warning + the cross-model-verification caveats.
    if not getattr(res, "native", True):
        host = _base_url_host(getattr(res, "env_set", {}) or {})
        print(ui.warn(
            "DATA EGRESS: this run sends the WHOLE engagement context to a THIRD-PARTY endpoint"
            + (f" ({host})" if host else "") + " — authorized lab / non-production targets only."))
        for w in (warnings or []):
            print(ui.warn(w))
        try:
            for w in providers.routing_collapse_check(res):
                print(ui.warn(w))
        except Exception:
            pass

    # Gateways reject bare aliases (opus/sonnet); let ANTHROPIC_MODEL (in env) drive instead of --model.
    if getattr(res, "suppress_alias_model", False):
        args.model = None
    return None


def _resolve_coverage_profile(args, prep) -> str:
    """CLI --coverage-profile overrides scope.yaml coverage_profile; default 'full'. Validates the
    name (a bad scope value degrades to 'full' with a warning instead of crashing the run)."""
    from_scope = ""
    scope = getattr(prep, "scope", None)
    if isinstance(scope, dict):
        from_scope = str(scope.get("coverage_profile") or "").strip().lower()
    prof = str(getattr(args, "coverage_profile", None) or from_scope or "full").strip().lower()
    if prof not in ("full", "ctf"):
        print(ui.warn(f"unknown coverage_profile {prof!r} (known: full, ctf) -- using full"))
        prof = "full"
    return prof


def _parse_model_pool(spec, args):
    """Parse + gate a --model-pool spec. Returns (entries, rc): entries=list[dict] on success, rc=0;
    on an invalid/unknown provider or a non-live-eligible third-party entry returns (None, 2).
    Reuses the same live-eligibility / --allow-unproven-model rule as a single provider selection."""
    if not spec:
        return None, 0
    try:
        from .. import llmpool as _llmpool
    except Exception:
        print(ui.warn("model pool unavailable (llmpool module not importable) -- ignoring --model-pool"))
        return None, 0
    providers = _providers()
    if providers is None:
        print(ui.err("model pool needs the multi-provider module (providers not importable)"))
        return None, 2
    try:
        entries = _llmpool.parse_pool_spec(spec)
    except ValueError as e:
        print(ui.err(f"invalid --model-pool: {e}"))
        return None, 2
    if not entries:
        print(ui.err("--model-pool parsed no entries; expected a comma-separated list of provider=model"))
        return None, 2
    warned_egress = False
    for entry in entries:
        prov = entry["provider"]
        if prov not in providers.PROVIDERS:
            print(ui.err(f"model pool entry {entry['key']}: unknown provider {prov!r} "
                         f"(known: {', '.join(sorted(providers.PROVIDERS))})"))
            return None, 2
        try:
            res = providers.resolve_env(profile=None, provider=prov, model=entry["model"],
                                        config={}, process_env={})
            ok, why = providers.live_eligible(
                res, allow_unproven=bool(getattr(args, "allow_unproven_model", False)), is_lab=False)
        except Exception as e:
            print(ui.err(f"model pool entry {entry['key']}: provider resolution failed ({type(e).__name__})"))
            return None, 2
        if not ok:
            if getattr(args, "dry_run", False):
                print(ui.warn(f"model pool entry {entry['key']} not live-eligible: {why}"))
            else:
                print(ui.err(f"model pool entry {entry['key']} not live-eligible: {why}"))
                print(ui.info("opt in with --allow-unproven-model (authorized lab / non-production only), "
                              "or use a native/attested provider in the pool"))
                return None, 2
        if not getattr(res, "native", True) and not warned_egress:
            warned_egress = True
            print(ui.warn("model pool includes a third-party provider -- the engagement context will egress to "
                          "that endpoint on failover (authorized lab / non-production only)"))
    return entries, 0


def _print_providers(providers) -> None:
    print(ui.rule("providers"))
    for p in providers.describe_providers():
        tag = "native · trust anchor" if p.get("native") else "third-party · lab-only / unproven"
        print(f"  {ui.style(str(p.get('key', '')), ui.YELLOW)}  {p.get('label', '')}  ({tag})")
        print(ui.kv("  vendor", str(p.get("vendor") or "—")))
        print(ui.kv("  base_url", str(p.get("base_url") or "(default endpoint)")))
        print(ui.kv("  default", str(p.get("default_model") or "—")))
        models = p.get("models") or []
        if models:
            print(ui.kv("  models", ", ".join(map(str, models))))
        print(ui.kv("  api key", _masked_key_state(providers, str(p.get("key", "")), bool(p.get("native")))))


def _print_profiles(providers) -> None:
    print(ui.rule("profiles"))
    for pr in providers.describe_profiles():
        live = "live-default" if pr.get("live_default") else "lab-only (opt-in)"
        xmv = "cross-vendor review" if pr.get("cross_vendor_review") else "single-vendor review"
        print(f"  {ui.style(str(pr.get('key', '')), ui.YELLOW)}  {pr.get('label', '')}  ({live} · {xmv})")
        if pr.get("provider"):
            print(ui.kv("  provider", str(pr.get("provider"))))
        if pr.get("description"):
            print(ui.kv("  note", str(pr.get("description"))))


def _print_opencode_block() -> None:
    """Show the opencode engine's model catalog (discovered from the local opencode CLI, seed fallback)."""
    try:
        from .. import local_models
        oc = local_models.discover_opencode_models(timeout=2.0)
        models = [str(m) for m in (oc.get("models") or []) if str(m).strip()]
        source = str(oc.get("source") or "-")
        default = local_models.OPENCODE_DEFAULT_MODEL
    except Exception as e:  # noqa: BLE001
        print(ui.rule("opencode engine (live-safe)"))
        print(ui.warn(f"opencode catalog unavailable: {type(e).__name__}: {e}"))
        return
    print(ui.rule("opencode engine (live-safe)"))
    print(f"  {ui.style('opencode', ui.YELLOW)}  opencode engine  "
          f"(live-safe - bundled catalog + local Ollama/vLLM)")
    print(ui.kv("  default", default))
    print(ui.kv("  models", ", ".join(models) or "(none discovered)"))
    print(ui.kv("  source", source))
    print(ui.kv("  select", "`redstrike models use opencode --model <id>`  or  "
                           "`redstrike --engine opencode run <eng> --model <id>`"))


def _print_opencode_plan(cfg: dict) -> None:
    from .. import local_models
    model = str(cfg.get("model") or "").strip() or local_models.OPENCODE_DEFAULT_MODEL
    print(ui.rule("resolved opencode plan"))
    print(ui.kv("engine", "opencode"))
    print(ui.kv("model", model))
    print(ui.kv("auth", "opencode manages its own provider auth (bundled opencode/* models need none)"))
    if model.startswith(("ollama/", "vllm/")):
        print(ui.info("local model id: loopback endpoint is validated at prepare time (fail-closed)"))
    print(ui.ok("safety posture: live-safe (opencode engine: fail-closed scope-gate plugin + bounded runner)"))
    print(ui.info("this only SAVED the selection - nothing was launched"))


def _print_active_selection(providers) -> None:
    print(ui.rule("active selection"))
    try:
        cfg = providers.load_config()
    except Exception:
        cfg = {}
    try:
        from .. import local_models
        active_engine = local_models.resolve_engine_name(config=cfg)
    except Exception:
        active_engine = "claude-code"
    if active_engine == "opencode":
        model = (str(cfg.get("model") or "").strip()
                 if str(cfg.get("engine") or "").strip() == "opencode" else "")
        model = model or str(os.environ.get("OPENCODE_MODEL") or "").strip() \
            or str(os.environ.get("REDSTRIKE_MODEL") or "").strip() \
            or local_models.OPENCODE_DEFAULT_MODEL
        print(ui.kv("engine", "opencode  (live-safe: scope-gate plugin + bounded runner)"))
        print(ui.kv("model", model))
        print(ui.kv("auth", "opencode manages its own provider auth (bundled models need none)"))
        print(ui.ok("safety posture: live-safe (opencode engine)"))
        print(ui.info("saved config: " + (", ".join(f"{k}={v}" for k, v in sorted(cfg.items())) or "(none)")))
        return
    try:
        res = providers.resolve_env(config=cfg)
    except Exception as e:
        print(ui.warn(f"could not resolve the active selection ({type(e).__name__})"))
        return
    native = getattr(res, "native", True)
    print(ui.kv("engine", "claude-code"))
    print(ui.kv("profile", getattr(res, "profile", None) or "—"))
    print(ui.kv("provider", f"{getattr(res, 'provider', '—')}  ({getattr(res, 'vendor', '—')})"))
    print(ui.kv("model", getattr(res, "model", None) or "(global default / ANTHROPIC_MODEL)"))
    base = (getattr(res, "env_set", {}) or {}).get("ANTHROPIC_BASE_URL")
    print(ui.kv("base_url", base or "(default endpoint)"))
    print(ui.kv("api key", _masked_key_state(providers, getattr(res, "provider", ""), native)))
    posture = "live-safe (native Anthropic trust anchor)" if native \
        else "lab-only / UNPROVEN — a real run needs --allow-unproven-model"
    print((ui.ok if native else ui.warn)(f"safety posture: {posture}"))
    if cfg:
        print(ui.info("saved config: " + ", ".join(f"{k}={v}" for k, v in sorted(cfg.items()))))
    else:
        print(ui.info("no saved config — `redstrike models use <profile|provider>` to persist a selection"))


def _print_resolution_plan(providers, res) -> None:
    print(ui.rule("resolved env plan"))
    print(ui.kv("profile", getattr(res, "profile", None) or "—"))
    print(ui.kv("provider", f"{getattr(res, 'provider', '—')}  ({getattr(res, 'vendor', '—')})"))
    env_set = getattr(res, "env_set", {}) or {}
    if env_set:
        for k in sorted(env_set):
            print(ui.kv("  " + k, str(env_set[k]), key_width=34))
    else:
        print(ui.info("no env mutation (native default — byte-identical to today)"))
    for v in (getattr(res, "env_clear", []) or []):
        print(ui.kv("  " + v, '"" (cleared)', key_width=34))
    if getattr(res, "requires_secret", False):
        print(ui.kv("api key", _masked_key_state(providers, getattr(res, "provider", ""),
                                                  getattr(res, "native", False))))
    native = getattr(res, "native", True)
    posture = "live-safe (native Anthropic trust anchor)" if native \
        else "lab-only / UNPROVEN — a real run needs --allow-unproven-model"
    print((ui.ok if native else ui.warn)(f"safety posture: {posture}"))
    if not native:
        host = _base_url_host(env_set)
        print(ui.warn(f"DATA EGRESS: a run routes the whole engagement context to "
                      f"{host or 'a third party'} — authorized lab / non-production only"))
        try:
            for w in providers.routing_collapse_check(res):
                print(ui.warn(w))
        except Exception:
            pass
    print(ui.info("this only SAVED the selection — nothing was launched"))


def _models_use(args, providers) -> int:
    target = getattr(args, "target", None)
    if not target:
        print(ui.err("usage: redstrike models use <profile|provider|opencode|opencode-model-id> [--model SLUG]"))
        return 2
    try:
        cfg = providers.load_config()
        if not isinstance(cfg, dict):
            cfg = {}
    except Exception:
        cfg = {}
    known_profiles = set(providers.PROFILES.keys())
    known_providers = set(providers.PROVIDERS.keys())
    from .. import local_models
    arg_model = getattr(args, "model", None)
    is_opencode_model_target = (
        target not in known_profiles and target not in known_providers
        and (local_models.looks_like_opencode_model(target) or "/" in target)
    )
    if target == "opencode" or is_opencode_model_target:
        if target == "opencode":
            if arg_model:
                chosen = str(arg_model).strip()
            elif (str(cfg.get("engine") or "").strip() == "opencode"
                  and str(cfg.get("model") or "").strip()):
                chosen = str(cfg["model"]).strip()
            else:
                chosen = local_models.OPENCODE_DEFAULT_MODEL
        else:
            if arg_model:
                print(ui.err("pass the opencode model as the target or with --model, not both"))
                return 2
            chosen = str(target).strip()
        if not chosen:
            print(ui.err("opencode selection needs a model id (e.g. opencode/deepseek-v4.1-flash-free)"))
            return 2
        cfg = {"engine": "opencode", "model": chosen}
        try:
            providers.save_config(cfg)
        except Exception as e:
            print(ui.err(f"could not save config: {e}"))
            return 1
        if not args.no_banner:
            ui.print_banner("opencode model selection")
        print(ui.ok(f"selection saved -> {providers.config_path()}"))
        _print_opencode_plan(cfg)
        return 0
    if target == "claude-code":
        cfg["engine"] = "claude-code"
        if local_models.looks_like_opencode_model(cfg.get("model")):
            cfg.pop("model", None)  # an opencode/local id is not a Claude slug
    elif target in known_profiles:
        cfg.pop("engine", None)
        if local_models.looks_like_opencode_model(cfg.get("model")):
            cfg.pop("model", None)
        cfg["profile"] = target
        cfg.pop("provider", None)  # a profile pins its own provider
    elif target in known_providers:
        cfg.pop("engine", None)
        if local_models.looks_like_opencode_model(cfg.get("model")):
            cfg.pop("model", None)
        cfg["provider"] = target
        cfg.pop("profile", None)
    else:
        print(ui.err(f"unknown profile/provider/engine '{target}'"))
        print(ui.info(f"profiles: {', '.join(sorted(known_profiles))}  -  "
                      f"providers: {', '.join(sorted(known_providers))}  -  "
                      f"engines: {local_models.ENGINE_CLAUDE}, {local_models.ENGINE_OPENCODE} "
                      f"(or opencode/<id>)"))
        return 2
    if arg_model:
        cfg["model"] = arg_model
    try:
        providers.save_config(cfg)
    except Exception as e:
        print(ui.err(f"could not save config: {e}"))
        return 1
    if not args.no_banner:
        ui.print_banner("provider selection")
    print(ui.ok(f"selection saved -> {providers.config_path()}"))
    try:
        res = providers.resolve_env(profile=cfg.get("profile"), provider=cfg.get("provider"),
                                    model=cfg.get("model"), config=cfg)
    except Exception as e:
        print(ui.warn(f"saved, but could not resolve a plan ({type(e).__name__})"))
        return 0
    _print_resolution_plan(providers, res)
    if getattr(res, "requires_secret", False):
        state = _masked_key_state(providers, getattr(res, "provider", ""), getattr(res, "native", False))
        if "not set" in state:
            print(ui.warn(f"no api key stored for '{res.provider}' - set it: "
                          f"redstrike models key {res.provider}"))
    return 0


def _models_key(args, providers) -> int:
    provider_key = getattr(args, "target", None)
    if not provider_key:
        print(ui.err("usage: redstrike models key <provider> [--clear]"))
        return 2
    if provider_key == "opencode":
        print(ui.ok("opencode manages its own provider auth - redstrike stores no key for it"))
        print(ui.info("bundled opencode/* models need no key; for configured providers run `opencode auth login`"))
        return 0
    try:
        providers.get_provider(provider_key)
    except Exception:
        print(ui.err(f"unknown provider '{provider_key}' "
                     f"(known: {', '.join(sorted(providers.PROVIDERS.keys()))})"))
        return 2
    if getattr(args, "clear", False):
        try:
            providers.clear_secret(provider_key)
        except Exception as e:
            print(ui.err(f"could not clear the key: {e}"))
            return 1
        print(ui.ok(f"cleared the stored api key for '{provider_key}'"))
        return 0
    import getpass
    try:
        secret = getpass.getpass(f"  api key for {provider_key} (hidden — not echoed): ").strip()
    except (EOFError, KeyboardInterrupt):
        print()
        print(ui.warn("aborted — no key stored"))
        return 1
    if not secret:
        print(ui.err("empty key — nothing stored"))
        return 2
    try:
        providers.save_secret(provider_key, secret)
    except Exception as e:
        print(ui.err(f"could not store the key: {e}"))
        return 1
    # NEVER echo the secret — only the non-reversible mask.
    print(ui.ok(f"stored the api key for '{provider_key}' ({_mask_secret_value(secret)}) — "
                f"kept in the secret store, never in argv/logs"))
    return 0


def _models_local(args) -> int:
    """`redstrike models local [--json]` -- local Ollama/vLLM endpoints + opencode catalog."""
    try:
        from .. import local_models
    except Exception as e:  # pragma: no cover
        print(ui.err(f"local model helpers unavailable: {e}"))
        return 2
    rows = []
    for row in local_models.local_provider_summary():
        entry = dict(row)
        if row.get("allowed"):
            res = local_models.list_local_models(row["provider"], timeout=0.6)
            entry["models"] = res.get("models", [])
            entry["source"] = res.get("source", "")
            if res.get("error"):
                entry["error"] = res["error"]
        else:
            entry["models"] = []
            entry["source"] = "refused"
        rows.append(entry)
    oc = local_models.discover_opencode_models(timeout=2.0)
    doc = {"local": rows, "opencode": {"models": oc.get("models", []), "source": oc.get("source", ""),
                                       "default_model": local_models.OPENCODE_DEFAULT_MODEL}}
    if getattr(args, "as_json", False):
        print(json.dumps(doc, indent=2))
        return 0
    print(ui.rule("local model endpoints (governed loopback mode)"))
    for row in rows:
        print(f"  {ui.style(row['provider'], ui.YELLOW)}  {row['label']}  [{row['posture']}]")
        print(ui.kv("  base_url", row.get("base_url") or "(none)"))
        print(ui.kv("  models", ", ".join(row.get("models") or []) or "(none discovered)"))
        print(ui.kv("  source", row.get("source") or "-"))
        if row.get("error"):
            print(ui.kv("  note", str(row["error"])[:160]))
    print(ui.rule("opencode catalog"))
    print(ui.kv("  default", doc["opencode"]["default_model"]))
    print(ui.kv("  models", ", ".join(doc["opencode"]["models"]) or "(none)"))
    print(ui.kv("  source", doc["opencode"]["source"]))
    print(ui.info("use in the console (Connect opencode -> model dropdown) or CLI: "
                  "`redstrike --engine opencode run <eng> --autonomous --model <id>`"))
    return 0


def cmd_models(args, repo: Path) -> int:
    """List/select the engine provider + profile (Shape A: same engine, model/base_url via env).
    Default is the native Anthropic trust anchor; third-party selections are lab-only + opt-in."""
    action = getattr(args, "action", None) or "list"
    if action == "local":
        return _models_local(args)
    providers = _providers()
    if providers is None:
        print(ui.err("multi-provider support is unavailable (providers module not importable)"))
        return 2
    if action == "key":
        return _models_key(args, providers)
    if action == "use":
        return _models_use(args, providers)
    if not args.no_banner:
        ui.print_banner("engine providers + profiles")
    if action in ("list", "providers"):
        _print_providers(providers)
        _print_opencode_block()
    if action in ("list", "profiles"):
        _print_profiles(providers)
    if action == "list":
        _print_active_selection(providers)
    return 0


_CONFIG_KEYS = ("engine", "profile", "provider", "model")


def cmd_config(args, repo: Path) -> int:
    """Thin get/set/path wrapper over the global provider config (~/.redstrike/config.json)."""
    providers = _providers()
    if providers is None:
        print(ui.err("multi-provider support is unavailable (providers module not importable)"))
        return 2
    action = args.action
    if action == "path":
        print(str(providers.config_path()))
        return 0
    try:
        cfg = providers.load_config()
    except Exception as e:
        print(ui.err(f"could not read config: {e}"))
        return 1
    if action == "get":
        key = getattr(args, "key", None)
        if key:
            if key not in _CONFIG_KEYS:
                print(ui.err(f"unknown config key '{key}' (known: {', '.join(_CONFIG_KEYS)})"))
                return 2
            val = cfg.get(key)
            print(val if val is not None else "")
            return 0
        if not cfg:
            print(ui.info("empty config — `redstrike models use <profile|provider>` to set one"))
            return 0
        for k in sorted(cfg):
            print(ui.kv(k, str(cfg[k])))
        return 0
    # set
    key = getattr(args, "key", None)
    value = getattr(args, "value", None)
    if not key or value is None:
        print(ui.err("usage: redstrike config set <profile|provider|model> <value>"))
        return 2
    if key not in _CONFIG_KEYS:
        print(ui.err(f"unknown config key '{key}' (known: {', '.join(_CONFIG_KEYS)})"))
        return 2
    # Soft validation (thin wrapper — still saves): warn, don't block, on an unknown profile/provider.
    try:
        if key == "profile" and value not in providers.PROFILES:
            print(ui.warn(f"'{value}' is not a known profile ({', '.join(sorted(providers.PROFILES))})"))
        if key == "provider" and value not in providers.PROVIDERS:
            print(ui.warn(f"'{value}' is not a known provider ({', '.join(sorted(providers.PROVIDERS))})"))
        if key == "engine":
            try:
                known_engines = set(enginesmod.available()) | {"claude-code", "opencode"}
            except Exception:
                known_engines = {"claude-code", "opencode"}
            if value not in known_engines:
                print(ui.warn(f"'{value}' is not a known engine ({', '.join(sorted(known_engines))})"))
    except Exception:
        pass
    if key == "engine":
        from .. import local_models
        if value == "opencode":
            if cfg.get("model") and not local_models.looks_like_opencode_model(cfg.get("model")):
                cfg.pop("model", None)  # an Anthropic alias is not an opencode model id
        elif local_models.looks_like_opencode_model(cfg.get("model")):
            cfg.pop("model", None)      # an opencode/local id is not a Claude slug
    cfg[key] = value
    try:
        providers.save_config(cfg)
    except Exception as e:
        print(ui.err(f"could not save config: {e}"))
        return 1
    print(ui.ok(f"{key} = {value} → {providers.config_path()}"))
    return 0


def _doctor_provider_block(active_engine: str = "claude-code") -> None:
    """`doctor` provider block: resolved engine/provider/model, base_url shape, masked key, posture."""
    print()
    if active_engine == "opencode":
        try:
            from .. import local_models
        except Exception as e:  # noqa: BLE001
            print(ui.warn(f"opencode model helpers unavailable: {e}"))
            return
        cfg = _load_provider_config()
        model = ""
        if str(cfg.get("engine") or "").strip() == "opencode":
            model = str(cfg.get("model") or "").strip()
        model = model or str(os.environ.get("OPENCODE_MODEL") or "").strip() \
            or str(os.environ.get("REDSTRIKE_MODEL") or "").strip() \
            or local_models.OPENCODE_DEFAULT_MODEL
        print(ui.rule("engine model (opencode)"))
        print(ui.kv("engine", "opencode  (live-safe: fail-closed scope-gate plugin + bounded runner)"))
        print(ui.kv("model", model))
        try:
            oc = local_models.discover_opencode_models(timeout=2.0)
            print(ui.kv("catalog", f"{len(oc.get('models') or [])} model(s) via {oc.get('source') or '-'}"))
            print(ui.kv("models", ", ".join(oc.get("models") or []) or "(none discovered)"))
        except Exception as e:  # noqa: BLE001
            print(ui.kv("catalog", f"unavailable ({type(e).__name__})"))
        print(ui.kv("auth", "opencode manages its own provider auth (bundled opencode/* models need none)"))
        print(ui.ok("safety posture: live-safe (opencode engine scope gate + launcher-enforced caps)"))
        return
    print(ui.rule("engine provider (Shape A)"))
    providers = _providers()
    if providers is None:
        print(ui.info("multi-provider module not importable - native Anthropic only (default)"))
        return
    try:
        res = providers.resolve_env()
    except Exception as e:
        print(ui.warn(f"could not resolve the active provider ({type(e).__name__})"))
        return
    native = getattr(res, "native", True)
    print(ui.kv("profile", getattr(res, "profile", None) or "—"))
    print(ui.kv("provider", f"{getattr(res, 'provider', '—')}  ({getattr(res, 'vendor', '—')})"))
    print(ui.kv("model", getattr(res, "model", None) or "(global default / ANTHROPIC_MODEL)"))
    env_set = getattr(res, "env_set", {}) or {}
    base = env_set.get("ANTHROPIC_BASE_URL")
    if base:
        print(ui.kv("base_url", base))
        try:
            shape_ok, why = providers.base_url_shape_ok(base)
        except Exception:
            shape_ok, why = True, ""
        print((ui.ok if shape_ok else ui.err)(f"base_url shape: {why or ('ok' if shape_ok else 'invalid')}"))
    else:
        print(ui.kv("base_url", "(default endpoint)"))
    print(ui.kv("api key", _masked_key_state(providers, getattr(res, "provider", ""), native)))
    if native:
        print(ui.ok("safety posture: live-safe (native Anthropic trust anchor)"))
    else:
        print(ui.warn("safety posture: lab-only / UNPROVEN — a real run needs --allow-unproven-model"))
    print(ui.info("opencode engine also available (e.g. DeepSeek) - "
                  "`redstrike models use opencode --model opencode/deepseek-v4.1-flash-free`"))
