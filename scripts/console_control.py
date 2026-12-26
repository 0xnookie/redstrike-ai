#!/usr/bin/env python3
"""console_control.py -- EXPERIMENTAL control plane for the Redstrike console.

`console.py` is a READ-ONLY viewer (no backend). This wraps it with a small, guarded control
plane so the web console can *launch and steer* an engagement instead of only rendering
results — closing the "viewer vs. doer" gap. The Next.js frontend's **Control plane** view
(console/app/control/) drives these routes: connect with the token, scaffold or pick an
engagement, launch an autonomous run, watch the live event stream, and approve deferrals.
init validation is minimal (delegated to the CLI), and only autonomous runs are supported
(a web server has no TTY for an interactive Claude Code session).

    SECURITY MODEL (read before enabling)
    -------------------------------------
    A read-only viewer is low-risk. An endpoint that LAUNCHES offensive tooling is a real
    attack surface — a browser-reachable path to running a pentest. So this plane:
      * refuses to start without --enable-control (opt-in, never the default),
      * binds 127.0.0.1 ONLY,
      * requires a bearer token (Authorization: Bearer <token>) on every /api/* route —
        a header, not a cookie, so a cross-site page cannot be tricked into sending it (CSRF),
      * rejects requests whose Host isn't localhost (anti DNS-rebinding) and cross-origin
        requests outright, and sends no permissive CORS headers,
      * shells out to the SAME `redstrike` CLI the terminal uses — all the governance
        (scope gate, fail-closed launch gate, deny-by-default allowlist, audit trail) is
        enforced by the launcher, not re-implemented here.

    It does NOT bypass any gate: a launched run still defers every un-allowlisted command
    for approval, exactly as `redstrike run --autonomous` does from a terminal.

    Routes (all require the bearer token):
      GET  /api/status                         -> { ok, engagements:[...], runs:{id:pid} }
      GET  /api/queue                           -> the fleet supervisor's live queue (queued/running/blocked/done)
      POST /api/queue                           -> enqueue K engagements → run concurrently to a global budget
                                                   (body: ids[], max_budget, max_concurrency, global_rps, allow[],
                                                   shard_models, max_turns, max_resumes, pre_auth[], pre_auth_paths[])
      POST /api/queue/stop                      -> stop the whole fleet (running workers → stopped, resumable)
      POST /api/engagements                     -> redstrike init  (body: client, domains[], authorized_by, confirm_authorization)
      POST /api/engagements/audit               -> redstrike audit <repo_url> (clone+scaffold a white-box
                                                   source engagement, then launch it autonomously)
      POST /api/engagements/<id>/run            -> redstrike run <id> --autonomous (body: allow[], max_turns, max_budget, resume)
      GET  /api/engagements/<id>/stream         -> SSE tail of runtime/autorun.jsonl
      GET  /api/engagements/<id>/approvals      -> runtime/approvals_pending.json
      POST /api/engagements/<id>/approve        -> redstrike approve <id> (body: ids[] | all; resume:true auto-resumes)
      POST /api/engagements/<id>/stop           -> terminate the tracked run process group
      POST /api/engagements/<id>/delete         -> remove the engagement directory (refused while running)
      POST /api/engagements/<id>/steer          -> redstrike steer <id> (body: text, kind) — append an
                                                   operator steering directive to the mid-run inbox the
                                                   runloop folds at the NEXT leg (ORDER + context only)
      POST /api/engagements/<id>/chat           -> conversational wrapper over steer (body: text, kind):
                                                   persist the operator message to runtime/chat.jsonl,
                                                   then fold it as a governed steer at the NEXT leg —
                                                   adds NO execution authority (approvals stay the gate)
      GET  /api/engagements/<id>/chat_stream     -> SSE tail of runtime/chat.jsonl (operator messages +
                                                   the engine's steer-consumption acks; the frontend
                                                   merges run events + pending approvals client-side)
      POST /api/engagements/<id>/report         -> render the client-grade PDF on demand (shells
                                                   scripts/render_report.py --format pdf) and return the
                                                   fresh deliverables manifest so the console can download it

    Run:
      python scripts/console_control.py --enable-control                 # all engagements/
      python scripts/console_control.py --enable-control engagements/<id>
      REDSTRIKE_CONSOLE_TOKEN=... python scripts/console_control.py --enable-control
"""
from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
import re
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import threading
import time
from http import HTTPStatus
from pathlib import Path

_LOOPBACK_BINDS = frozenset({"127.0.0.1", "::1", "localhost"})


def bind_is_loopback(host) -> bool:
    return str(host or "").strip().lower() in _LOOPBACK_BINDS


def bind_guard(host, *, allow_non_loopback: bool = False) -> tuple[bool, str]:
    """fail-closed bind policy for the launch-capable control plane.

    A loopback bind is always allowed. A non-loopback bind (e.g. 0.0.0.0 inside a container) now
    requires the explicit ``--allow-non-loopback`` flag; a bare ``REDSTRIKE_CONSOLE_HOST=0.0.0.0``
    (or the old default behaviour) is refused so the plane cannot be exposed by accident. When the
    flag is passed a warning is returned for the startup banner."""
    if bind_is_loopback(host):
        return True, ""
    if allow_non_loopback:
        return True, (f"WARNING: control plane bound to NON-LOOPBACK address {host!r} because "
                      f"--allow-non-loopback was passed. Expose it ONLY behind a trusted boundary "
                      f"(e.g. container port published to host 127.0.0.1); the bearer token + "
                      f"Host/Origin checks remain the access control.")
    return False, ("refusing to bind the launch-capable control plane to non-loopback address "
                   f"{host!r} -- pass --allow-non-loopback explicitly if this is intentional "
                   "(e.g. inside a container published to host loopback only)")


# Reuse the read-only console: same dir, stdlib import.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import console  # type: ignore  # noqa: E402  (console.py — static serving + engagement discovery)

# The fleet scheduler lives in the CLI package; add cli/ to the path so it imports whether the control
# plane runs from an installed CLI or straight from the repo (mirrors _redstrike_base's PYTHONPATH).
sys.path.insert(0, str(console.ROOT / "cli"))
try:
    from redstrike_cli import fleet as fleetmod  # type: ignore  # noqa: E402
except Exception:  # pragma: no cover - the queue endpoints degrade to 503 if the CLI isn't importable
    fleetmod = None  # type: ignore

# engine: local Ollama/vLLM + opencode catalog seam (stdlib-only, shared with the CLI opencode engine).
try:
    from redstrike_cli import local_models as local_models_mod  # type: ignore  # noqa: E402
except Exception:  # pragma: no cover - degrade to the inline seed lists below
    local_models_mod = None  # type: ignore

import http.server  # noqa: E402

# operator-steering kinds the mid-run inbox accepts (mirrors runloop.STEERING_KINDS / the CLI `steer`
# --kind choices); an unknown kind is clamped to "note" rather than letting the CLI argparse hard-fail.
_STEER_KINDS = ("focus", "deprioritize", "note", "enablement", "scope-fact")

# doc-types the on-demand report render may produce (mirrors render_report.py's DOC_SPECS keys + its
# `all` fan-out). An allowlist: render_report.py is shelled with argv as a LIST, so a doc-type outside
# this set is rejected before any subprocess runs — an arbitrary string is never passed through.
_REPORT_DOC_TYPES = ("report", "all", "roe", "attestation", "retest")

# in-flight runs: engagement id -> Popen (process-group leader)
_RUNS: dict[str, subprocess.Popen] = {}
_RUNS_LOCK = threading.Lock()

# The fleet supervisor: ONE at a time. {"sched": FleetScheduler, "thread": Thread}. The scheduler ticks on
# its own daemon thread (so the HTTP server never blocks) and spawns its workers through the SAME _RUNS
# machinery as a solo run, so /status /stream /stop keep working per engagement for fleet-launched runs.
_FLEET: dict = {"sched": None, "thread": None}
_FLEET_LOCK = threading.Lock()
# engagement id -> how its last run ended THIS session: {"how": "stopped"} (operator Stop)
# or {"how": "exited", "rc": n} (the run finished on its own). Lets the console say
# Paused vs Completed instead of guessing from whether a report exists.
_ENDED: dict[str, dict] = {}

# -- external-run detection ------------------------------------------------
# When a run is launched from the CLI (not the console), it isn't registered
# in _RUNS.  The stream endpoint and /api/status still need to know the run
# is live so the orchestration / agents views work.  We detect an active
# writer on autorun.jsonl via /proc (Linux) or mtime recency (fallback).

_EXTERNAL_CACHE: dict[str, tuple[float, bool]] = {}   # eid -> (checked_at, alive)
_EXTERNAL_TTL = 3.0  # seconds — avoid hammering /proc on every SSE poll


def _file_has_writer(path: Path) -> bool:
    """Return True if any OTHER process holds *path* open for writing (Linux /proc)."""
    try:
        inode = path.stat().st_ino
        dev = path.stat().st_dev
    except OSError:
        return False
    my_pid = os.getpid()
    try:
        for pid_dir in Path("/proc").iterdir():
            if not pid_dir.name.isdigit():
                continue
            pid = int(pid_dir.name)
            if pid == my_pid:
                continue
            fd_dir = pid_dir / "fd"
            try:
                for fd in fd_dir.iterdir():
                    try:
                        st = fd.stat()
                        if st.st_ino == inode and st.st_dev == dev:
                            flags_path = pid_dir / "fdinfo" / fd.name
                            try:
                                for line in flags_path.read_text().splitlines():
                                    if line.startswith("flags:"):
                                        fl = int(line.split(":", 1)[1].strip(), 8)
                                        if fl & (os.O_WRONLY | os.O_RDWR):
                                            return True
                            except OSError:
                                return True
                    except OSError:
                        continue
            except OSError:
                continue
    except OSError:
        pass
    return False


def _externally_live(eid: str, root: Path) -> bool:
    """Is engagement *eid* (under engagements-root *root*) being written to by a process NOT in _RUNS?

    *root* is the console's engagements target; the engagement dir is resolved the same way the
    request handler's local helper does — `console.discover(root)` filtered by name. (console.py has
    no module-level `engagement_dir`, so the resolution must go through discover.)"""
    now = time.time()
    cached = _EXTERNAL_CACHE.get(eid)
    if cached and now - cached[0] < _EXTERNAL_TTL:
        return cached[1]
    eng = next((e for e in console.discover(root) if e.name == eid), None)
    if not eng:
        _EXTERNAL_CACHE[eid] = (now, False)
        return False
    log = eng / "runtime" / "autorun.jsonl"
    if not log.is_file():
        _EXTERNAL_CACHE[eid] = (now, False)
        return False
    alive = _file_has_writer(log)
    if not alive:
        try:
            age = now - log.stat().st_mtime
            alive = age < 10.0
        except OSError:
            pass
    _EXTERNAL_CACHE[eid] = (now, alive)
    return alive


def _rmtree_robust(path: Path) -> None:
    """shutil.rmtree, tolerant of Windows read-only files. On Windows rmtree raises
    PermissionError (WinError 5) trying to unlink a read-only file — and engagement dirs
    routinely contain them (tool outputs, .git objects, files the engine marked read-only).
    An onerror handler clears the read-only bit and retries, so delete works cross-platform."""
    def _onerror(func, p, _exc):
        try:
            os.chmod(p, stat.S_IWRITE)
        except OSError:
            pass
        func(p)  # retry the unlink/rmdir; if it still fails it re-raises to the caller
    shutil.rmtree(path, onerror=_onerror)


# --- LLM provider auth (set from the console, inherited by launched runs) ------------------
# The console's "Connect LLM" card POSTs a key/token here; we set it in THIS process's
# environment so every `redstrike run` child inherits it — the user never edits a .env file.
# In-memory only: nothing is written to disk, and it is lost on restart. Reachable only over the
# loopback, bearer-token-gated /api surface, exactly like every other control endpoint.
#
# MULTI-PROVIDER (Shape A): `claude`, `openrouter` and `deepseek` all share ONE engine — the
# ClaudeCodeEngine that owns the scope gate. A third-party gateway is selected by pointing that
# engine at the provider's native Anthropic-Messages endpoint via ANTHROPIC_BASE_URL +
# ANTHROPIC_AUTH_TOKEN + model/tier pins (NO proxy, NO new engine). Exactly ONE anthropic-group
# provider is active at a time (_ENGINE_TARGET); connecting one clears the others' vars. A
# third-party gateway ships the whole engagement context off-box, so a connect to it requires an
# explicit data-egress consent and marks the run "unproven" (lab-only) until attested.
_PROVIDERS = {
    "claude": {"label": "Claude", "live": True, "engine_group": "anthropic",
               "base_url": None, "third_party": False,
               "methods": {"oauth_token": "CLAUDE_CODE_OAUTH_TOKEN", "api_key": "ANTHROPIC_API_KEY"},
               "model_var": "ANTHROPIC_MODEL", "default_model": "claude-opus-5-5",
               "models": ["claude-opus-5-5", "claude-sonnet-5-5", "claude-haiku-5-5", "claude-opus-4-8"],
               "login_cmd": ["claude", "setup-token"], "cred_paths": ["~/.claude/.credentials.json"]},
    # Shape-A gateways: same ClaudeCodeEngine, pointed at the provider via ANTHROPIC_BASE_URL (the
    # native Anthropic-Messages ROOT — Claude Code appends /v1/messages, so NO trailing /v1). API-key
    # only (no login flow); the key lands in ANTHROPIC_AUTH_TOKEN (ANTHROPIC_API_KEY is emptied, since
    # it would otherwise win). third_party => unproven => requires data-egress consent to connect.
    "openrouter": {"label": "OpenRouter", "live": True, "engine_group": "anthropic",
                   "base_url": "https://openrouter.ai/api", "base_url_var": "ANTHROPIC_BASE_URL",
                   "third_party": True,
                   "methods": {"api_key": "ANTHROPIC_AUTH_TOKEN"},
                   "model_var": "ANTHROPIC_MODEL", "default_model": "anthropic/claude-opus-5-5",
                   "tier_defaults": {"opus": "anthropic/claude-opus-5-5",
                                     "sonnet": "anthropic/claude-sonnet-5-5",
                                     "haiku": "anthropic/claude-haiku-5-5"},
                   "models": ["anthropic/claude-opus-5-5", "anthropic/claude-sonnet-5-5",
                              "anthropic/claude-haiku-5-5", "deepseek/deepseek-v4.1-flash",
                              "deepseek/deepseek-v4-pro"],
                   "catalog_url": "https://openrouter.ai/api/v1/models"},
    "deepseek": {"label": "DeepSeek", "live": True, "engine_group": "anthropic",
                 "base_url": "https://api.deepseek.com/anthropic", "base_url_var": "ANTHROPIC_BASE_URL",
                 "third_party": True,
                 "methods": {"api_key": "ANTHROPIC_AUTH_TOKEN"},
                 "model_var": "ANTHROPIC_MODEL", "default_model": "deepseek-flash",
                 "tier_defaults": {"opus": "deepseek-v4-pro", "sonnet": "deepseek-flash",
                                   "haiku": "deepseek-flash"},
                 "models": ["deepseek-flash", "deepseek-v4-pro"],
                 "catalog_url": None},
    # engine engine generality: opencode is a SECOND live-safe engine (its own fail-closed plugin
    # scope gate + launcher-enforced turn/budget caps). It needs no key for bundled models; the
    # card's "Connect" activates the engine and the model dropdown chooses the `-m` model. Local
    # Ollama / vLLM are authless loopback providers that also drive opencode (governed local mode).
    "opencode": {"label": "opencode", "live": True, "engine_group": "opencode",
                 "engine": "opencode", "third_party": False, "authless": True,
                 "base_url": None, "base_url_var": None,
                 "methods": {},
                 "model_var": "OPENCODE_MODEL",
                 "default_model": (getattr(local_models_mod, "OPENCODE_DEFAULT_MODEL", None)
                                   or "opencode/deepseek-v4.1-flash-free"),
                 "models": list(getattr(local_models_mod, "OPENCODE_SEED_MODELS", None)
                                or ["opencode/deepseek-v4.1-flash-free"]),
                 "catalog": "opencode"},
    "ollama": {"label": "Ollama (local)", "live": True, "engine_group": "local",
               "engine": "opencode", "third_party": False, "authless": True, "local": True,
               "base_url": "http://127.0.0.1:11434", "base_url_var": "OLLAMA_BASE_URL",
               "methods": {},
               "model_var": "OPENCODE_MODEL",
               "default_model": "ollama/llama3.2:latest",
               "models": ["ollama/llama3.2:latest", "ollama/qwen2.5-coder:7b"],
               "catalog": "ollama"},
    "vllm": {"label": "vLLM (local)", "live": True, "engine_group": "local",
             "engine": "opencode", "third_party": False, "authless": True, "local": True,
             "base_url": "http://127.0.0.1:8000/v1", "base_url_var": "VLLM_BASE_URL",
             "methods": {},
             "model_var": "OPENCODE_MODEL",
             "default_model": "vllm/local-model",
             "models": ["vllm/local-model"],
             "catalog": "vllm"},
    "codex":  {"label": "Codex (OpenAI)", "live": False,
               "methods": {"api_key": "OPENAI_API_KEY"},
               "model_var": "OPENAI_MODEL", "default_model": "gpt-5.5",
               "models": ["gpt-5.5", "gpt-5.4", "gpt-5.3-codex"],
               "login_cmd": ["codex", "login"], "cred_paths": ["~/.codex/auth.json"]},
    "gemini": {"label": "Gemini (Google)", "live": False,
               "methods": {"api_key": "GEMINI_API_KEY"},
               "model_var": "GEMINI_MODEL", "default_model": "gemini-2.5-pro",
               "models": ["gemini-2.5-pro", "gemini-2.5-flash", "gemini-3-pro-preview"],
               "login_cmd": ["gemini"], "cred_paths": ["~/.gemini/oauth_creds.json"]},
    "grok":   {"label": "Grok (xAI)", "live": False,
               "methods": {"api_key": "XAI_API_KEY"},
               "model_var": "XAI_MODEL", "default_model": "grok-code-fast-1",
               "models": ["grok-code-fast-1", "grok-4", "grok-4-fast-reasoning", "grok-4-fast-non-reasoning"]},
}
_CRED_SOURCE: dict[str, str] = {}   # provider -> "ui" (set here) | "env" (present at startup)
_LOGIN: dict[str, dict] = {}        # provider -> {proc, out:[lines]} for an in-flight CLI login
# engine: remembered model choice per provider, applied on (re)connect (never a secret).
_SELECTED_MODEL: dict[str, str] = {}

# Shape-A multi-provider state --------------------------------------------------------------
# Which provider currently drives the launched engine. "claude" is the default / trust anchor;
# "openrouter"/"deepseek" point the ClaudeCodeEngine at a gateway; "opencode"/"ollama"/"vllm"
# activate the opencode engine (and select its model via OPENCODE_MODEL).
_ENGINE_TARGET = "claude"
# Env vars owned by the opencode/local engine group (cleared on switch back to the Anthropic group).
_OPENCODE_ENGINE_VARS = ("OPENCODE_MODEL", "OPENCODE_PROVIDER", "OLLAMA_BASE_URL", "VLLM_BASE_URL")
# Third-party providers the operator has given explicit data-egress consent to (in-memory, like
# _CRED_SOURCE). A recorded consent is the console's opt-in that makes a run live-eligible.
_CONSENT: dict[str, bool] = {}
# Env vars that belong ONLY to a third-party gateway activation. Cleared when switching to another
# anthropic-group member so a stale base_url / tier pin / compat flag can never bleed across.
# ANTHROPIC_MODEL (shared with native claude) and ANTHROPIC_API_KEY (the native cred) are handled
# separately in the activate/deactivate helpers.
_ANTHROPIC_TP_VARS = (
    "ANTHROPIC_BASE_URL", "ANTHROPIC_AUTH_TOKEN",
    "ANTHROPIC_DEFAULT_OPUS_MODEL", "ANTHROPIC_DEFAULT_SONNET_MODEL",
    "ANTHROPIC_DEFAULT_HAIKU_MODEL", "CLAUDE_CODE_SUBAGENT_MODEL",
    "CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS",
)
# OpenRouter live-catalog cache: provider -> (fetched_at, [model ids]). Short TTL; degrades to the
# seed `models` list on any fetch error/timeout so the UI never blocks or errors on the catalog.
_MODELS_CACHE: dict[str, tuple[float, list]] = {}
_MODELS_TTL = 300.0  # seconds
# A generic client name for the catalog fetch — carries NO user/engagement identity.
_CATALOG_UA = "model-catalog/1.0"
# vendor-of-slug (mirrors the CLI providers.py helper) — for the honest cross-model hint.
_SLUG_ANTHROPIC_RE = re.compile(r"^(anthropic/)?claude", re.I)
_SLUG_DEEPSEEK_RE = re.compile(r"deepseek", re.I)


def _mask(val: str):
    return ("…" + val[-4:]) if val and len(val) >= 8 else ("set" if val else None)


def _host_only(url):
    """Host of a base_url for display — NEVER the path, query, or any secret. None for a null base."""
    if not url:
        return None
    try:
        from urllib.parse import urlparse
        return urlparse(url).netloc or None
    except Exception:  # noqa: BLE001
        return None


def _vendor_of_slug(slug: str) -> str:
    """"anthropic" | "deepseek" | "unknown" — matches the CLI providers.py contract."""
    s = (slug or "").strip()
    if _SLUG_ANTHROPIC_RE.match(s):
        return "anthropic"
    if _SLUG_DEEPSEEK_RE.search(s):
        return "deepseek"
    return "unknown"


def _cross_model_hint(provider: str) -> bool:
    """True when the active engine target's executor-tier and reviewer-tier resolve to DIFFERENT
    vendors (genuine cross-model verification). For a single-provider console activation this is the
    provider's own opus-tier vs sonnet-tier — currently always same-vendor (so False), surfaced
    honestly so the UI never implies cross-vendor review that isn't actually happening."""
    spec = _PROVIDERS.get(provider) or {}
    tiers = spec.get("tier_defaults") or {}
    executor = tiers.get("opus") or spec.get("default_model") or ""
    reviewer = tiers.get("sonnet") or ""
    if not executor or not reviewer:
        return False
    return _vendor_of_slug(executor) != _vendor_of_slug(reviewer)


def _resolve_provider_base(provider: str | None = None, spec: dict | None = None) -> str | None:
    """Resolved base URL for a provider (local providers honor env overrides via local_models)."""
    if spec is None:
        spec = _PROVIDERS.get(provider or "", {}) or {}
    catalog = spec.get("catalog")
    if catalog in ("ollama", "vllm") and local_models_mod is not None:
        try:
            return local_models_mod.resolve_base_url(catalog)
        except Exception:
            pass
    return spec.get("base_url")


def _scrub_opencode_engine_env() -> None:
    for var in _OPENCODE_ENGINE_VARS:
        os.environ.pop(var, None)


def _activate_engine_provider(provider: str, spec: dict, model=None) -> None:
    """Activate an authless opencode/local provider (mutual exclusion across the opencode group)."""
    global _ENGINE_TARGET
    for pid, other in _PROVIDERS.items():
        if pid == provider or other.get("engine_group") not in ("opencode", "local"):
            continue
        var = other.get("base_url_var")
        if var:
            os.environ.pop(var, None)
    os.environ.pop("OPENCODE_PROVIDER", None)
    if spec.get("engine_group") == "local":
        os.environ["OPENCODE_PROVIDER"] = provider
        base = _resolve_provider_base(provider, spec)
        if base and spec.get("base_url_var"):
            os.environ[spec["base_url_var"]] = base
    if model and str(model).strip():
        _SELECTED_MODEL[provider] = str(model).strip()
    chosen = (str(model).strip() if model else "") or _SELECTED_MODEL.get(provider) or str(
        spec.get("default_model") or "")
    if chosen and spec.get("model_var"):
        os.environ[spec["model_var"]] = chosen
    _ENGINE_TARGET = provider


def _deactivate_engine_provider(provider: str, spec: dict) -> None:
    """Tear down an opencode/local provider's env; fall back to native claude if it was active."""
    global _ENGINE_TARGET
    was_active = (_ENGINE_TARGET == provider)
    if was_active and spec.get("model_var"):
        os.environ.pop(spec["model_var"], None)
    var = spec.get("base_url_var")
    if var:
        os.environ.pop(var, None)
    if spec.get("engine_group") == "local" and os.environ.get("OPENCODE_PROVIDER") == provider:
        os.environ.pop("OPENCODE_PROVIDER", None)
    _CRED_SOURCE.pop(provider, None)
    if was_active:
        _ENGINE_TARGET = "claude"


def _activate_anthropic_group(provider: str, spec: dict, method: str, value: str, model) -> None:
    """Mutual-exclusion connect within the anthropic engine group (claude / openrouter / deepseek):
    exactly ONE drives the single ClaudeCodeEngine at a time.

    Third-party => point the engine at the gateway (ANTHROPIC_BASE_URL + auth token + model/tier
    pins + the experimental-betas compat flag) and clear the native creds. Claude => set the chosen
    native method var, and (only when returning FROM a gateway) scrub the gateway's base_url / tier
    pins / stale model so the native api-key/oauth path resolves cleanly. Secrets land in env only —
    never on argv, never in any response."""
    global _ENGINE_TARGET
    prev = _ENGINE_TARGET
    if (_PROVIDERS.get(prev) or {}).get("engine_group") in ("opencode", "local"):
        _scrub_opencode_engine_env()
    # Consent is meaningful only for the ACTIVE third-party; a switch invalidates any prior consent
    # (the caller re-records it for a newly-connected gateway). Keeps the snapshot honest.
    _CONSENT.clear()
    if spec.get("third_party"):
        for var in _ANTHROPIC_TP_VARS:
            os.environ.pop(var, None)
        os.environ.pop("ANTHROPIC_MODEL", None)
        # ANTHROPIC_API_KEY beats ANTHROPIC_AUTH_TOKEN, so it must be EMPTIED (not just unset);
        # drop any native oauth token too.
        os.environ["ANTHROPIC_API_KEY"] = ""
        os.environ.pop("CLAUDE_CODE_OAUTH_TOKEN", None)
        os.environ[spec["methods"][method]] = value           # ANTHROPIC_AUTH_TOKEN = <gateway key>
        os.environ[spec["base_url_var"]] = spec["base_url"]    # ANTHROPIC_BASE_URL = <ROOT>, not /v1
        chosen = (str(model).strip() if model else "") or str(spec.get("default_model") or "")
        if chosen:
            os.environ[spec["model_var"]] = chosen             # ANTHROPIC_MODEL (real slug, no alias)
        tiers = spec.get("tier_defaults") or {}
        for env_name, tier in (("ANTHROPIC_DEFAULT_OPUS_MODEL", "opus"),
                               ("ANTHROPIC_DEFAULT_SONNET_MODEL", "sonnet"),
                               ("ANTHROPIC_DEFAULT_HAIKU_MODEL", "haiku")):
            if tiers.get(tier):
                os.environ[env_name] = tiers[tier]
        if tiers.get("sonnet"):
            os.environ["CLAUDE_CODE_SUBAGENT_MODEL"] = tiers["sonnet"]   # the *-verify reviewers
        os.environ["CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS"] = "1"
        _ENGINE_TARGET = provider
    else:
        # native claude: set the chosen method var, clear the other (existing behavior, unchanged)
        for m, var in spec["methods"].items():
            if m == method:
                os.environ[var] = value
            else:
                os.environ.pop(var, None)
        if prev != "claude":
            # returning from a gateway: scrub its base_url / tier pins / stale model + the empty
            # api-key sentinel so the native path resolves cleanly (a leftover gateway slug in
            # ANTHROPIC_MODEL would otherwise break Claude).
            for var in _ANTHROPIC_TP_VARS:
                os.environ.pop(var, None)
            os.environ.pop("ANTHROPIC_MODEL", None)
            if os.environ.get("ANTHROPIC_API_KEY") == "":
                os.environ.pop("ANTHROPIC_API_KEY", None)
        if spec.get("model_var") and model:
            os.environ[spec["model_var"]] = str(model).strip()
        _ENGINE_TARGET = "claude"


def _deactivate_anthropic_group(provider: str) -> None:
    """Tear a third-party gateway down: drop its base_url / auth token / tier pins / model / compat
    flag + recorded consent, and hand the single ClaudeCodeEngine back to native claude."""
    global _ENGINE_TARGET
    for var in _ANTHROPIC_TP_VARS:
        os.environ.pop(var, None)
    os.environ.pop("ANTHROPIC_MODEL", None)
    # the third-party connect emptied ANTHROPIC_API_KEY (to beat the auth token); remove the sentinel
    if os.environ.get("ANTHROPIC_API_KEY") == "":
        os.environ.pop("ANTHROPIC_API_KEY", None)
    _CONSENT.pop(provider, None)
    _ENGINE_TARGET = "claude"


def _augment_run_args(args: list[str]) -> list[str]:
    """Shape-A live-eligibility opt-in. When a third-party gateway drives the engine AND the operator
    recorded data-egress consent at connect, a `redstrike run --autonomous` becomes live-eligible via
    the CLI's --allow-unproven-model gate — the console's explicit opt-in IS the CLI's opt-in. The
    gateway key stays in env; it is NEVER placed on argv. A native (claude) run is untouched, so the
    default behavior is unchanged."""
    if (args and args[0] == "run" and "--autonomous" in args
            and "--allow-unproven-model" not in args):
        spec = _PROVIDERS.get(_ENGINE_TARGET)
        if spec and spec.get("third_party") and _CONSENT.get(_ENGINE_TARGET):
            return args + ["--allow-unproven-model"]
    return args


def _fetch_catalog(url: str, *, timeout: float = 4.0) -> list:
    """Fetch an OpenRouter-style model catalog with NO user/engagement identity (generic client),
    a short timeout and a bounded read. Returns a de-duped list of model id strings, or raises on
    any failure (the caller degrades to the seed list)."""
    import urllib.request
    req = urllib.request.Request(url, headers={"User-Agent": _CATALOG_UA, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (fixed https catalog URL)
        raw = resp.read(4_000_000)  # cap the read; a models catalog is small
    data = json.loads(raw.decode("utf-8", "replace"))
    items = data.get("data") if isinstance(data, dict) else data
    out, seen = [], set()
    for it in (items or []):
        mid = it.get("id") if isinstance(it, dict) else (it if isinstance(it, str) else None)
        if mid and mid not in seen:
            seen.add(mid)
            out.append(str(mid))
    if not out:
        raise ValueError("empty catalog")
    return out


def provider_models(provider: str) -> dict:
    """Model list for a provider. OpenRouter uses a live catalog fetch; opencode queries its CLI
    catalog and local Ollama/vLLM probe their loopback catalog -- all short-TTL cached and
    degrading to the seed `models` on ANY error/timeout. Never blocks long, never carries user
    identity, and local endpoints are loopback-only (fail-closed on a remote URL)."""
    spec = _PROVIDERS.get(provider)
    if not spec:
        return {"ok": False, "error": f"unknown provider {provider}", "models": []}
    seed = list(spec.get("models", []))
    catalog = spec.get("catalog")
    if catalog in ("opencode", "ollama", "vllm"):
        now = time.time()
        hit = _MODELS_CACHE.get(provider)
        if hit and now - hit[0] < _MODELS_TTL:
            return {"ok": True, "provider": provider, "models": list(hit[1]),
                    "source": "catalog-cache"}
        models = None
        source = "seed-fallback"
        if local_models_mod is not None:
            try:
                if catalog == "opencode":
                    res = local_models_mod.discover_opencode_models()
                else:
                    base = os.environ.get(spec.get("base_url_var") or "") or _resolve_provider_base(
                        provider, spec)
                    res = local_models_mod.list_local_models(catalog, base_url=base)
                if isinstance(res, dict) and res.get("ok", True):
                    models = [str(m) for m in (res.get("models") or []) if m]
                    source = str(res.get("source") or source)
                elif isinstance(res, dict) and res.get("error"):
                    return {"ok": False, "provider": provider, "models": [],
                            "source": "refused", "error": str(res.get("error"))[:300]}
            except Exception:  # noqa: BLE001 -- degrade to seed on any catalog error
                models = None
        if models:
            _MODELS_CACHE[provider] = (now, models)
            return {"ok": True, "provider": provider, "models": models, "source": source}
        if catalog in ("ollama", "vllm"):
            return {"ok": True, "provider": provider,
                    "models": models if models is not None else seed,
                    "source": source if models is not None else "seed-fallback"}
        return {"ok": True, "provider": provider, "models": seed, "source": source}
    catalog_url = spec.get("catalog_url")
    if not catalog_url:
        return {"ok": True, "provider": provider, "models": seed, "source": "seed"}
    now = time.time()
    hit = _MODELS_CACHE.get(provider)
    if hit and now - hit[0] < _MODELS_TTL:
        return {"ok": True, "provider": provider, "models": list(hit[1]), "source": "catalog-cache"}
    try:
        models = _fetch_catalog(catalog_url)
    except Exception:  # noqa: BLE001 -- ANY failure degrades to the seed list
        models = None
    if models:
        _MODELS_CACHE[provider] = (now, models)
        return {"ok": True, "provider": provider, "models": models, "source": "catalog"}
    return {"ok": True, "provider": provider, "models": seed, "source": "seed-fallback"}


def _login_present(spec: dict) -> bool:
    """True if the provider CLI already has a persisted login on disk (mounted config dir)."""
    for p in spec.get("cred_paths", []):
        try:
            if os.path.isfile(os.path.expanduser(p)):
                return True
        except OSError:
            pass
    return False


# The CLI login flows are terminal UIs (Ink): under a PTY they emit cursor/color codes and
# OSC-8 hyperlinks. Strip them so the captured text reads cleanly and the OAuth URL is extractable.
_ANSI_RE = re.compile(
    r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"   # OSC … BEL / ST  (incl. OSC-8 hyperlinks)
    r"|\x1b[@-Z\\-_]"                       # two-char escapes
    r"|\x1b\[[0-?]*[ -/]*[@-~]"             # CSI … final byte
    r"|[\x00-\x08\x0b\x0c\x0e-\x1f]")       # stray control chars (keep \t \n)
_OSC8_RE = re.compile(r"\x1b\]8;[^;]*;(https?://[^\x07\x1b]+)")   # hyperlink target = clean URL
_OAT_RE = re.compile(r"sk-ant-[A-Za-z0-9._-]{20,}")              # long-lived token from setup-token


def _strip_ansi(s: str) -> str:
    return _ANSI_RE.sub("", s).replace("\r", "")


def _extract_login_url(raw: str):
    """The clean OAuth URL — from an OSC-8 hyperlink target (unwrapped by redraws) if present,
    else the first URL in the stripped visible text."""
    m = _OSC8_RE.search(raw)
    if m:
        return m.group(1)
    m = re.search(r"https?://[^\s'\"]+", _strip_ansi(raw))
    return m.group(0) if m else None


def _provider_connected(spec: dict) -> bool:
    for var in spec.get("methods", {}).values():
        if os.environ.get(var):
            return True
    return _login_present(spec)


def _login_capture(provider: str, spec: dict, out: list[str]):
    """On login-process exit, adopt a long-lived token the CLI printed (setup-token) into this
    process's env, so launched runs inherit it — the same effect as the 'Use a key' path.
    Idempotent."""
    var = spec.get("methods", {}).get("oauth_token")
    if not var or os.environ.get(var):
        return
    m = _OAT_RE.search(_strip_ansi("".join(out)))
    if m:
        os.environ[var] = m.group(0)
        _CRED_SOURCE[provider] = "ui"


def start_login(provider: str) -> dict:
    """Spawn the provider CLI's own login flow UNDER A PTY, capturing its output (the URL/code to
    follow). These login UIs are terminal apps (Ink): with no TTY they render nothing and stall,
    so we allocate a pty, surface the URL, and keep the master end writable so the console can
    submit the pasted-back OAuth code (POST .../login/code). A persisted login lands in the
    mounted config dir; a printed token is adopted into env on exit (see _login_capture)."""
    spec = _PROVIDERS.get(provider)
    if not spec or not spec.get("login_cmd"):
        return {"ok": False, "error": "no login flow for this provider"}
    cur = _LOGIN.get(provider)
    if cur and cur["proc"].poll() is None:
        raw = "".join(cur["out"])
        cur["url"] = cur.get("url") or _extract_login_url(raw)
        return {"ok": True, "running": True, "output": _strip_ansi(raw)[-2000:], "url": cur.get("url")}
    # A prior login for this provider has exited (else we returned above). Its PTY master is
    # normally closed by _pump_pty's finally, but close it defensively before we replace the entry
    # so a retry can never leak the old master fd (double-close is harmless).
    if cur and cur.get("master") is not None:
        try:
            os.close(cur["master"])
        except OSError:
            pass
    out: list[str] = []
    master = None
    try:
        import pty  # Unix only; the container is Linux
        master, slave = pty.openpty()
        proc = subprocess.Popen(spec["login_cmd"], stdin=slave, stdout=slave, stderr=slave,
                                cwd=str(console.ROOT), start_new_session=True, close_fds=True,
                                env={**os.environ, "TERM": "xterm-256color"})
        os.close(slave)  # the child holds the slave; the parent keeps the master (read + write)
    except (ImportError, OSError, FileNotFoundError):
        if master is not None:
            try:
                os.close(master)
            except OSError:
                pass
            master = None
        try:  # fallback for non-PTY platforms (may not render an interactive UI)
            proc = subprocess.Popen(spec["login_cmd"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    stdin=subprocess.PIPE, text=True, bufsize=1,
                                    cwd=str(console.ROOT), start_new_session=True)
        except (FileNotFoundError, OSError) as e2:
            return {"ok": False, "error": f"could not start {spec['login_cmd'][0]}: {e2}"}

    def _pump_pty(fd: int):
        try:
            while True:
                try:
                    data = os.read(fd, 4096)
                except OSError:
                    break
                if not data:
                    break
                out.append(data.decode("utf-8", "replace"))
                if len(out) > 800:
                    del out[: len(out) - 800]
        finally:
            _login_capture(provider, spec, out)
            try:
                os.close(fd)  # release the PTY master fd on exit (otherwise it leaks per login)
            except OSError:
                pass

    def _pump_pipe(stream):
        try:
            for line in stream:
                out.append(line)
                if len(out) > 800:
                    del out[: len(out) - 800]
        except Exception:  # noqa: BLE001
            pass
        finally:
            _login_capture(provider, spec, out)

    if master is not None:
        threading.Thread(target=_pump_pty, args=(master,), daemon=True).start()
        _LOGIN[provider] = {"proc": proc, "out": out, "master": master, "url": None}
    else:
        threading.Thread(target=_pump_pipe, args=(proc.stdout,), daemon=True).start()
        _LOGIN[provider] = {"proc": proc, "out": out, "stdin": proc.stdin, "url": None}
    return {"ok": True, "running": True, "output": "", "url": None}


def submit_login_code(provider: str, code: str) -> dict:
    """Write the user's pasted-back OAuth code to the in-flight login process (the PTY master,
    or the pipe stdin on the fallback path) so the CLI can finish the handshake."""
    cur = _LOGIN.get(provider)
    if not cur:
        return {"ok": False, "error": "no login in progress"}
    if cur["proc"].poll() is not None:
        return {"ok": False, "error": "login process already exited"}
    data = (str(code or "").strip() + "\r")
    try:
        if cur.get("master") is not None:
            os.write(cur["master"], data.encode("utf-8"))
        elif cur.get("stdin") is not None:
            cur["stdin"].write(data)
            cur["stdin"].flush()
        else:
            return {"ok": False, "error": "login has no writable input"}
    except OSError as e:
        return {"ok": False, "error": f"could not submit code: {e}"}
    return {"ok": True, "submitted": True}


def login_status(provider: str) -> dict:
    cur = _LOGIN.get(provider)
    running = bool(cur and cur["proc"].poll() is None)
    spec = _PROVIDERS.get(provider, {})
    if cur and not running:
        _login_capture(provider, spec, cur["out"])  # idempotent; catch the token if the pump raced
    raw = "".join(cur["out"]) if cur else ""
    if cur:
        cur["url"] = cur.get("url") or _extract_login_url(raw)  # cache so it survives buffer rollover
    return {"ok": True, "running": running,
            "output": _strip_ansi(raw)[-2000:],
            "url": (cur.get("url") if cur else None),
            "connected": _provider_connected(spec) if spec else False}


def _active_engine_id() -> str:
    """Engine id a launched CLI child will resolve (opencode when an opencode/local target is active)."""
    spec = _PROVIDERS.get(_ENGINE_TARGET) or {}
    if spec.get("engine"):
        return str(spec["engine"])
    if _ENGINE_TARGET in ("openrouter", "deepseek"):
        return "claude-code"
    return os.environ.get("REDSTRIKE_ENGINE", "claude-code")


def _active_run_env(env: dict | None = None, *, engine_target: str | None = None) -> dict:
    """Child env for a launched CLI/worker: inherit + pin the active engine/model selection.

    opencode/local targets set REDSTRIKE_ENGINE=opencode and OPENCODE_MODEL (chosen in the console
    model dropdown) so the spawned `redstrike run` resolves the right adapter; local targets also
    carry OPENCODE_PROVIDER + their loopback base URL. The default/anthropic path leaves engine env
    untouched (native `claude` behavior byte-identical); third-party gateways are always Claude Code.
    """
    e = dict(os.environ if env is None else env)
    target = _ENGINE_TARGET if engine_target is None else engine_target
    spec = _PROVIDERS.get(target) or {}
    if spec.get("engine"):
        e["REDSTRIKE_ENGINE"] = str(spec["engine"])
        if spec.get("engine_group") == "local":
            e["OPENCODE_PROVIDER"] = target
            base = e.get(spec.get("base_url_var") or "") or _resolve_provider_base(target, spec)
            if base and spec.get("base_url_var"):
                e[spec["base_url_var"]] = str(base)
        else:
            e.pop("OPENCODE_PROVIDER", None)
        if spec.get("model_var"):
            chosen = (e.get(spec["model_var"]) or _SELECTED_MODEL.get(target)
                      or spec.get("default_model"))
            if chosen:
                e[spec["model_var"]] = str(chosen)
    elif target in ("openrouter", "deepseek"):
        e["REDSTRIKE_ENGINE"] = "claude-code"
    return e


def auth_snapshot() -> dict:
    """Per-provider connection state for the console (never returns the secret itself)."""
    providers = {}
    for pid, spec in _PROVIDERS.items():
        connected, via, masked = False, None, None
        authless = bool(spec.get("authless"))
        if authless:
            # Connect == activate this engine/model runtime (no key stored). Exactly one authless
            # target is active at a time; the others render as Not connected.
            connected = (_ENGINE_TARGET == pid)
            via = "engine" if connected else None
        else:
            for method, var in spec["methods"].items():
                v = os.environ.get(var)
                if v:
                    # Third-party anthropic-group gateways SHARE ANTHROPIC_AUTH_TOKEN, so only the
                    # ACTIVE engine target "owns" the live token -- otherwise openrouter+deepseek
                    # would BOTH show connected off one key.
                    if spec.get("third_party") and _ENGINE_TARGET != pid:
                        continue
                    connected, via, masked = True, method, _mask(v)
                    break
            if not connected and _login_present(spec):
                connected, via = True, "login"
        base_for_display = spec.get("base_url")
        if spec.get("base_url_var") and os.environ.get(spec["base_url_var"]):
            base_for_display = os.environ.get(spec["base_url_var"])
        elif spec.get("catalog") in ("ollama", "vllm"):
            base_for_display = _resolve_provider_base(pid, spec)
        entry = {"label": spec["label"], "live": spec["live"],
                 "methods": list(spec["methods"].keys()),
                 "connected": connected, "via": via, "masked": masked,
                 "source": _CRED_SOURCE.get(pid, "env" if connected else None),
                 "models": spec.get("models", []),
                 "can_login": bool(spec.get("login_cmd")),
                 "can_disconnect": bool(connected and via and via != "login"),
                 "login_running": bool((lp := _LOGIN.get(pid)) and lp["proc"].poll() is None),
                 # Shape-A + engine metadata for the UI (never a secret): grouping, engine, local
                 # endpoint host, live catalog, egress-consent state.
                 "engine_group": spec.get("engine_group"),
                 "engine": spec.get("engine"),
                 "third_party": bool(spec.get("third_party")),
                 "authless": authless,
                 "local": bool(spec.get("local")),
                 "catalog": spec.get("catalog"),
                 "base_url": _host_only(base_for_display),
                 "catalog_url": spec.get("catalog_url"),
                 "is_active_engine": bool(_ENGINE_TARGET == pid)}
        if spec.get("third_party"):
            entry["consent"] = bool(_CONSENT.get(pid))
        if spec.get("model_var"):
            entry["model"] = (os.environ.get(spec["model_var"]) or _SELECTED_MODEL.get(pid)
                              or spec.get("default_model"))
        providers[pid] = entry
    active = _PROVIDERS.get(_ENGINE_TARGET, {})
    active_base = active.get("base_url")
    if active.get("base_url_var") and os.environ.get(active["base_url_var"]):
        active_base = os.environ.get(active["base_url_var"])
    elif active.get("catalog") in ("ollama", "vllm"):
        active_base = _resolve_provider_base(_ENGINE_TARGET, active)
    return {"providers": providers, "engine": _active_engine_id(),
            # Active runtime target: what actually drives a launched run.
            "engine_target": _ENGINE_TARGET,
            "provider": _ENGINE_TARGET,
            "third_party": bool(active.get("third_party")),
            "local": bool(active.get("local")),
            "base_url": _host_only(active_base),   # HOST only -- never the key
            "model": (os.environ.get(active.get("model_var", "")) or _SELECTED_MODEL.get(_ENGINE_TARGET)
                      or active.get("default_model")),
            "cross_model": _cross_model_hint(_ENGINE_TARGET),
            "consent": (bool(_CONSENT.get(_ENGINE_TARGET)) if active.get("third_party") else None)}


# --- redstrike CLI resolution ----------------------------------------------
def _redstrike_base() -> tuple[list[str], dict | None]:
    """argv prefix + env to invoke the `redstrike` CLI (installed binary, else module)."""
    exe = shutil.which("redstrike")
    if exe:
        return [exe], None
    env = dict(os.environ)
    cli_dir = console.ROOT / "cli"
    env["PYTHONPATH"] = str(cli_dir) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    return [sys.executable, "-m", "redstrike_cli"], env


def _run_cli(args: list[str], *, capture: bool = True, background: bool = False):
    """Invoke the redstrike CLI. Global flags (e.g. --no-banner) go before the subcommand."""
    base, env = _redstrike_base()
    # Pin the active engine/model selection into the child env (opencode/local targets) without
    # touching argv or the console process env. Shape-A consent handling stays unchanged below.
    env = _active_run_env(env)
    # Shape-A: a consented third-party gateway run gets the CLI's --allow-unproven-model opt-in
    # (native/claude runs are untouched). Operates on a copy; never adds the key to argv.
    args = _augment_run_args(list(args))
    argv = base + ["--no-banner", "--no-color", *args]
    cwd = str(console.ROOT)
    if background:
        # own process group / job so /stop can signal the whole run (CLI -> engine child tree)
        popen_kw: dict = (
            {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP}
            if os.name == "nt"
            else {"start_new_session": True}
        )
        return subprocess.Popen(
            argv, cwd=cwd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            **popen_kw,
        )
    p = subprocess.run(argv, cwd=cwd, env=env, capture_output=capture, text=True,
                       encoding="utf-8", errors="replace")
    return p


def _terminate(proc: subprocess.Popen) -> None:
    """Terminate a backgrounded run and its child tree, cross-platform.
    Windows: `taskkill /T` kills the CLI and the engine (claude) process tree it spawned.
    POSIX: signal the whole process group the run leads (spawned with start_new_session)."""
    if os.name == "nt":
        subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
    else:
        os.killpg(os.getpgid(proc.pid), signal.SIGTERM)


# The SSE run-log tail reads only the last _TAIL_BYTES of autorun.jsonl to find the current run's
# boundary marker, instead of loading the whole (append-only, unbounded) log into RAM for every
# connecting client. 256 KiB comfortably spans one run's boundary line + its live output.
_TAIL_BYTES = 256 * 1024


def _tail_boundary_lines(f, size: int, max_bytes: int = _TAIL_BYTES) -> list[str]:
    """Replay lines for the CURRENT run — from the last run-boundary marker (a line starting with
    '#') to EOF — read from a BOUNDED tail (the last `max_bytes`) of the open binary file `f`,
    not the whole file. Leaves `f` positioned at EOF so the caller follows new appends with no gap.
    When no boundary is found within the window, replays the whole window (best effort)."""
    start = max(0, size - max_bytes)
    f.seek(start)
    chunk = f.read()  # read to EOF; f is now positioned to tail new appends
    raw = chunk.split(b"\n")
    if start > 0 and raw:
        raw = raw[1:]  # we sliced into the middle of a line — drop that partial first fragment
    boundary = 0
    for i in range(len(raw) - 1, -1, -1):
        if raw[i].lstrip().startswith(b"#"):
            boundary = i
            break
    return [b.decode("utf-8", "replace") for b in raw[boundary:]]


def _tail_window_lines(f, size: int, max_bytes: int = _TAIL_BYTES) -> list[str]:
    """Replay EVERY line in a BOUNDED tail (the last `max_bytes`) of the open binary file `f` — NO
    run-boundary marker (a transcript like chat.jsonl has none; every line belongs to the view).
    Leaves `f` positioned at EOF so the caller follows new appends with no gap. The partial first
    fragment (when the window slices into the middle of a line) is dropped."""
    start = max(0, size - max_bytes)
    f.seek(start)
    chunk = f.read()  # read to EOF; f is now positioned to tail new appends
    raw = chunk.split(b"\n")
    if start > 0 and raw:
        raw = raw[1:]  # we sliced into the middle of a line — drop that partial first fragment
    return [b.decode("utf-8", "replace") for b in raw]


# --- fleet supervisor (queue of concurrent engagements) ---------------------
# One operator, K engagements, fire-and-forget. The scheduler (cli/redstrike_cli/fleet.py) partitions a
# GLOBAL budget, caps global concurrency + per-run rps (the shared-WAF egress governor), auto-advances to
# the next queued target when a slot frees, and AUTO-RESUMES a run that parked on an approval once it is
# signed off. It spawns each worker through the SAME backgrounded `redstrike run --autonomous` path a solo
# launch uses — registered into _RUNS so /status /stream /stop all keep working per engagement. It NEVER
# pre-approves a gated action: every worker still defers destructive steps to the operator exactly as a
# solo run does.

def _make_fleet_spawn(run_opts: dict):
    """A spawn callback for the FleetScheduler: launch `redstrike run <id> --autonomous` in its own process
    group with the governor's per-run rps cap in its env, and REGISTER it in _RUNS under its engagement id so
    the existing per-engagement stream/stop/status endpoints track fleet workers too."""
    base, base_env = _redstrike_base()
    base_env = _active_run_env(base_env)

    def _spawn(fleet_target, *, budget, rps_cap, resume):
        argv = fleetmod.build_run_argv(
            fleet_target.id, budget=budget, max_turns=run_opts.get("max_turns", fleetmod.DEFAULT_MAX_TURNS),
            allow=run_opts.get("allow"), shard_models=run_opts.get("shard_models"),
            resume=resume, base=base)
        env = fleetmod.worker_env(rps_cap, base_env if base_env else None)
        popen_kw: dict = (
            {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if os.name == "nt"
            else {"start_new_session": True}
        )
        proc = subprocess.Popen(argv, cwd=str(console.ROOT), env=env,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **popen_kw)
        with _RUNS_LOCK:
            _RUNS[fleet_target.id] = proc
            _ENDED.pop(fleet_target.id, None)
        return proc

    return _spawn


def _fleet_running() -> bool:
    th = _FLEET.get("thread")
    return bool(th and th.is_alive())


def _fleet_manages(eid: str) -> bool:
    """True when a LIVE fleet supervisor still owns this engagement (it is queued / running / blocked under
    the fleet). Used so a manual approve auto-resume doesn't double-launch a run the fleet will resume itself."""
    if not _fleet_running():
        return False
    sched = _FLEET.get("sched")
    if sched is None:
        return False
    active = {fleetmod.QUEUED, fleetmod.RUNNING, fleetmod.BLOCKED}
    try:
        return any(t.id == eid and t.status in active for t in sched.targets)
    except Exception:
        return False


def start_fleet(target: Path, body: dict) -> dict:
    """Enqueue K engagements and run them concurrently under one global budget + egress governor. Returns the
    initial queue snapshot, or an error dict. Only ONE fleet runs at a time."""
    if fleetmod is None:
        return {"ok": False, "error": "fleet scheduler unavailable (CLI package not importable)"}
    ids = [str(i) for i in (body.get("ids") or body.get("engagements") or []) if str(i).strip()]
    if not ids:
        return {"ok": False, "error": "ids[] required"}
    known = {e.name for e in console.discover(target)}
    missing = [i for i in ids if i not in known]
    if missing:
        return {"ok": False, "error": f"unknown engagement(s): {', '.join(missing)}"}
    with _FLEET_LOCK:
        if _fleet_running():
            return {"ok": False, "error": "a fleet is already running — stop it first", "running": True}

        def _eng_dir_for(eid: str) -> Path:
            return next((e for e in console.discover(target) if e.name == eid), target / eid)

        # Optional standing BENIGN pre-authorization applied to every target up front (destructive classes
        # are HARD-refused by escalation.preauth_grant). This only records grants the scope gate already
        # honours — it never relaxes the gate.
        preauth = body.get("pre_auth") or body.get("preauth") or []
        refusals: list = []
        if preauth:
            gb = str(body.get("authorized_by") or "operator (console fleet pre-authorization)")
            for eid in ids:
                out = fleetmod.write_preauth_grants(
                    _eng_dir_for(eid), preauth, granted_by=gb,
                    path_prefixes=body.get("pre_auth_paths") or body.get("paths") or [],
                    repo=console.ROOT)
                refusals.extend(out.get("refusals") or [])

        run_opts = {
            "allow": [str(a) for a in (body.get("allow") or [])],
            "shard_models": body.get("shard_models"),
            "max_turns": int(body.get("max_turns", fleetmod.DEFAULT_MAX_TURNS)),
        }
        sched = fleetmod.FleetScheduler(
            ids,
            global_budget=float(body.get("max_budget", 40.0)),
            max_concurrency=int(body.get("max_concurrency", fleetmod.DEFAULT_MAX_CONCURRENCY)),
            global_rps=float(body.get("global_rps", fleetmod.DEFAULT_GLOBAL_RPS)),
            run_opts=run_opts, engagements_root=target, eng_dir_for=_eng_dir_for,
            spawn=_make_fleet_spawn(run_opts),
            notify=fleetmod.make_notifier(_eng_dir_for),
            max_resumes=int(body.get("max_resumes", fleetmod.DEFAULT_MAX_RESUMES)),
            state_path=(target / "fleet_state.json"),
        )
        th = threading.Thread(
            target=lambda: sched.run(poll_seconds=float(body.get("poll_seconds", fleetmod.DEFAULT_POLL_SECONDS))),
            name="redstrike-fleet", daemon=True)
        _FLEET["sched"] = sched
        _FLEET["thread"] = th
        th.start()
        snap = sched.snapshot()
        snap["ok"] = True
        snap["preauth_refusals"] = [{"class": c, "reason": r} for c, r in refusals]
        return snap


def fleet_snapshot() -> dict:
    with _FLEET_LOCK:
        sched = _FLEET.get("sched")
    if sched is None:
        return {"ok": True, "active": False, "targets": [], "counts": {}}
    snap = sched.snapshot()
    snap["ok"] = True
    snap["active"] = _fleet_running()
    return snap


def stop_fleet() -> dict:
    with _FLEET_LOCK:
        sched = _FLEET.get("sched")
    if sched is None:
        return {"ok": True, "active": False, "note": "no fleet running"}
    snap = sched.stop(terminate=_terminate)
    snap["ok"] = True
    snap["active"] = False
    return snap


# --- request handler --------------------------------------------------------
def make_control_handler(target: Path, token: str):
    Base = console.make_handler(target)  # read-only GET/HEAD for static + engagement JSON

    def engagement_dir(eid: str) -> Path | None:
        return next((e for e in console.discover(target) if e.name == eid), None)

    class Control(Base):  # type: ignore[valid-type, misc]
        # -- guards ----------------------------------------------------------
        def _host_ok(self) -> bool:
            host = (self.headers.get("Host") or "").split(":")[0].lower()
            return host in ("localhost", "127.0.0.1", "::1", "")

        def _origin_ok(self) -> bool:
            origin = self.headers.get("Origin")
            if not origin:
                return True  # non-browser / same-origin fetch without Origin
            return origin.split("://")[-1].split(":")[0].lower() in ("localhost", "127.0.0.1")

        def _authed(self) -> bool:
            auth = self.headers.get("Authorization", "")
            want = f"Bearer {token}"
            # constant-time-ish compare
            return len(auth) == len(want) and secrets.compare_digest(auth, want)

        def _api_guard(self) -> bool:
            if not self._host_ok() or not self._origin_ok():
                self._json(HTTPStatus.FORBIDDEN, {"error": "bad host/origin"})
                return False
            if not self._authed():
                self.send_response(HTTPStatus.UNAUTHORIZED)
                self.send_header("WWW-Authenticate", "Bearer")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return False
            return True

        # -- helpers ---------------------------------------------------------
        def _json(self, status: int, obj: dict):
            body = json.dumps(obj, default=str).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                self.wfile.write(body)
            except BrokenPipeError:
                pass

        def _body(self) -> dict:
            n = int(self.headers.get("Content-Length") or 0)
            if not n:
                return {}
            try:
                return json.loads(self.rfile.read(n) or b"{}")
            except (ValueError, OSError):
                return {}

        # -- routing ---------------------------------------------------------
        def do_GET(self):
            path = self.path.split("?")[0]
            if path.startswith("/api/"):
                if path == "/api/bootstrap":
                    # Hand the access token to the SAME-ORIGIN console page so it self-connects
                    # (no manual paste). Host/Origin-guarded but NOT bearer-gated: a cross-origin
                    # page is rejected (can't read the token), and since a cross-origin fetch that
                    # could read the body always carries an Origin, and DNS-rebinding is caught by
                    # the Host check, the token stays unreadable to hostile sites. It therefore
                    # still can't forge /api/* calls — the CSRF/rebinding defense is unchanged.
                    if not self._host_ok() or not self._origin_ok():
                        return self._json(HTTPStatus.FORBIDDEN, {"error": "bad host/origin"})
                    return self._json(HTTPStatus.OK, {"token": token})
                if not self._api_guard():
                    return
                return self._api_get(path)
            super().do_GET()  # read-only static + engagement JSON (console.py)

        def do_POST(self):
            path = self.path.split("?")[0]
            if not path.startswith("/api/"):
                return self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            if not self._api_guard():
                return
            self._api_post(path)

        def _api_get(self, path: str):
            if path == "/api/status":
                with _RUNS_LOCK:
                    runs = {k: v.pid for k, v in _RUNS.items() if v.poll() is None}
                    ended = dict(_ENDED)
                    for k, v in _RUNS.items():
                        if v.poll() is not None:  # finished on its own (still tracked)
                            ended[k] = {"how": "exited", "rc": v.returncode}
                engs = [e.name for e in console.discover(target)]
                for eid in engs:
                    if eid not in runs and _externally_live(eid, target):
                        runs[eid] = -1  # sentinel pid: externally-launched run
                return self._json(HTTPStatus.OK, {
                    "ok": True,
                    "engagements": engs,
                    "runs": runs,
                    "ended": ended,
                })
            if path == "/api/auth":
                return self._json(HTTPStatus.OK, auth_snapshot())
            if path == "/api/queue":
                # the fleet supervisor's live queue (queued / running / blocked / done) + budget + governor
                return self._json(HTTPStatus.OK, fleet_snapshot())
            parts = path.strip("/").split("/")  # api / engagements / <id> / <verb>
            if len(parts) == 4 and parts[1] == "auth" and parts[3] == "login":
                return self._json(HTTPStatus.OK, login_status(parts[2]))
            if len(parts) == 4 and parts[1] == "auth" and parts[3] == "models":
                # provider model list — OpenRouter from a live (short-TTL-cached) catalog fetch that
                # degrades to the seed list on any error; everyone else returns the seed list.
                return self._json(HTTPStatus.OK, provider_models(parts[2]))
            if len(parts) == 4 and parts[1] == "engagements":
                eid, verb = parts[2], parts[3]
                eng = engagement_dir(eid)
                if not eng:
                    return self._json(HTTPStatus.NOT_FOUND, {"error": f"no engagement {eid}"})
                if verb == "approvals":
                    pend = eng / "runtime" / "approvals_pending.json"
                    data = console._read_json(pend) or {"pending": []}
                    return self._json(HTTPStatus.OK, data)
                if verb == "coverage":
                    # authoritative per-category run state the console's live view reads
                    data = console._read_json(eng / "coverage_ledger.json") or {"categories": []}
                    return self._json(HTTPStatus.OK, data)
                if verb == "stream":
                    return self._stream_jsonl(eng / "runtime" / "autorun.jsonl", eid=eid)
                if verb == "chat_stream":
                    # the operator↔engine transcript (runtime/chat.jsonl): no run-boundary markers,
                    # and it is followed before a launch / after a run ends (no live pid), so replay
                    # the whole tail and keep following to the deadline instead of auto-closing idle.
                    return self._stream_jsonl(eng / "runtime" / "chat.jsonl", eid=eid,
                                              from_marker=False, close_when_idle=False)
            return self._json(HTTPStatus.NOT_FOUND, {"error": "unknown api route"})

        def _api_post(self, path: str):
            parts = path.strip("/").split("/")
            if len(parts) == 5 and parts[1] == "auth" and parts[3] == "login" and parts[4] == "code":
                return self._json(HTTPStatus.OK, submit_login_code(parts[2], self._body().get("code", "")))
            if len(parts) == 4 and parts[1] == "auth" and parts[3] == "login":  # api / auth / <p> / login
                return self._json(HTTPStatus.OK, start_login(parts[2]))
            if len(parts) == 3 and parts[1] == "auth":  # api / auth / <provider>
                return self._set_auth(parts[2], self._body())
            if path == "/api/queue":
                # enqueue K engagements → run them concurrently to a global budget, fire-and-forget
                return self._json(HTTPStatus.OK, start_fleet(target, self._body()))
            if path == "/api/queue/stop":
                return self._json(HTTPStatus.OK, stop_fleet())
            if path == "/api/engagements":
                return self._init_engagement(self._body())
            if path == "/api/engagements/audit":
                return self._audit_engagement(self._body())
            if len(parts) == 4 and parts[1] == "engagements":
                eid, verb = parts[2], parts[3]
                eng = engagement_dir(eid)
                if not eng and verb != "run":  # run may target a freshly-scaffolded id
                    return self._json(HTTPStatus.NOT_FOUND, {"error": f"no engagement {eid}"})
                body = self._body()
                if verb == "run":
                    return self._run_engagement(eid, body)
                if verb == "approve":
                    return self._approve(eid, body)
                if verb == "stop":
                    return self._stop(eid)
                if verb == "delete":
                    return self._delete(eid, eng)
                if verb == "accounts":
                    return self._accounts(eid, eng, body)
                if verb == "steer":
                    return self._steer(eid, eng, body)
                if verb == "chat":
                    return self._chat(eid, eng, body)
                if verb == "report":
                    return self._report(eid, eng, body)
            return self._json(HTTPStatus.NOT_FOUND, {"error": "unknown api route"})

        # -- actions (thin wrappers over the redstrike CLI) ------------------
        def _init_engagement(self, body: dict):
            client = (body.get("client") or "").strip()
            domains = body.get("domains") or []
            authorized_by = (body.get("authorized_by") or "").strip()
            if not client or not domains or not authorized_by:
                return self._json(HTTPStatus.BAD_REQUEST,
                                  {"error": "client, domains[], authorized_by required"})
            if not body.get("confirm_authorization"):
                # mirrors the CLI's --i-confirm-authorization: asserting written auth is on file
                return self._json(HTTPStatus.BAD_REQUEST,
                                  {"error": "confirm_authorization:true required (written authorization on file)"})
            args = ["init", client, "--authorized-by", authorized_by, "--i-confirm-authorization"]
            for d in domains:
                args += ["--domain", str(d)]
            for c in (body.get("cidrs") or []):
                args += ["--cidr", str(c)]
            if body.get("window_days"):
                args += ["--window-days", str(int(body["window_days"]))]
            p = _run_cli(args)
            ok = p.returncode == 0
            return self._json(HTTPStatus.OK if ok else HTTPStatus.BAD_REQUEST,
                              {"ok": ok, "rc": p.returncode, "stdout": p.stdout, "stderr": p.stderr})

        def _audit_engagement(self, body: dict):
            """Paste a repo URL -> a white-box source-audit engagement, launched. Shells to
            `redstrike audit <url> --no-launch` (clone + scaffold only), resolves the new
            engagement id, then launches its autonomous run through the SAME tracked path as a
            normal run (so stream / stop / approve all work). All the governance — URL validation,
            untrusted-clone hardening, the authorization gate, the scope + launch gates — is enforced
            by the CLI, not re-implemented here. Clone failures surface as a non-2xx with the error."""
            repo_url = (body.get("repo_url") or "").strip()
            authorized_by = (body.get("authorized_by") or "").strip()
            if not repo_url or not authorized_by:
                return self._json(HTTPStatus.BAD_REQUEST, {"error": "repo_url and authorized_by required"})
            if not body.get("confirm_authorization"):
                # mirrors the CLI's --i-confirm-authorization: asserting written auth is on file
                return self._json(HTTPStatus.BAD_REQUEST,
                                  {"error": "confirm_authorization:true required (written authorization on file)"})
            before = {e.name for e in console.discover(target)}
            # --flag=value form so a leading-dash value can't be misread as an option; argv is a list
            # (no shell), so every value is passed literally. --no-launch: clone + scaffold only here.
            args = ["audit", repo_url, f"--authorized-by={authorized_by}",
                    "--i-confirm-authorization", "--no-launch"]
            if body.get("branch"):
                args.append(f"--branch={body['branch']}")
            if body.get("client"):
                args.append(f"--client={body['client']}")
            if body.get("window_days"):
                args.append(f"--window-days={int(body['window_days'])}")
            p = _run_cli(args)
            if p.returncode != 0:
                err = (p.stderr or p.stdout or "clone/scaffold failed").strip()
                return self._json(HTTPStatus.BAD_REQUEST,
                                  {"ok": False, "rc": p.returncode, "stdout": p.stdout, "stderr": p.stderr,
                                   "error": err[:600]})
            # Resolve the new engagement id from the CLI's machine marker (deterministic), falling
            # back to a before/after discovery diff only if the marker is missing.
            import re as _re
            m = _re.search(r"^engagement_id=(\S+)$", p.stdout or "", _re.M)
            eid = m.group(1) if m else ""
            if not eid:
                new = sorted({e.name for e in console.discover(target)} - before)
                eid = new[0] if len(new) == 1 else ""
            if not eid:
                # Scaffolded, but we can't identify which engagement to launch — surface it as a
                # non-success (the audit did NOT start) rather than a silent, misleading green toast.
                return self._json(HTTPStatus.OK,
                                  {"ok": False, "rc": 0, "stdout": p.stdout,
                                   "error": "source engagement scaffolded but its id could not be "
                                            "resolved to launch — open it in Engagements and launch it manually"})
            # launch the autonomous run in the background, tracked like any other run
            return self._run_engagement(eid, body)

        def _launch_run(self, eid: str, body: dict) -> tuple[int, dict]:
            """Build the argv + ATOMIC guard→spawn→register; return (status, dict) WITHOUT writing the
            response, so callers (the /run route and the approve auto-resume) can both reuse it."""
            # Build the argv outside the lock (it touches no shared state), so the critical
            # section stays tight.
            # Web server has no TTY -> autonomous only (interactive needs a terminal).
            args = ["run", eid, "--autonomous"]
            args += ["--max-turns", str(int(body.get("max_turns", 200)))]
            args += ["--max-budget-usd", str(float(body.get("max_budget", 20)))]
            for a in (body.get("allow") or []):
                args += ["--allow", str(a)]
            if body.get("resume"):
                args.append("--resume")
            # Guard -> spawn -> register must be ATOMIC: hold _RUNS_LOCK across all three so two
            # near-simultaneous runs for the same eid (e.g. a double-click) can't both pass the
            # guard and both launch. _run_cli(background=True) is a non-blocking subprocess.Popen
            # (returns immediately), so holding the lock across it is cheap; the loser of the race
            # then sees the winner's tracked, still-live proc and returns CONFLICT.
            with _RUNS_LOCK:
                existing = _RUNS.get(eid)
                if existing and existing.poll() is None:
                    return HTTPStatus.CONFLICT, {"error": "run already in progress", "pid": existing.pid}
                proc = _run_cli(args, background=True)
                _RUNS[eid] = proc
                _ENDED.pop(eid, None)  # a fresh run: forget how the last one ended
            return HTTPStatus.ACCEPTED, {"ok": True, "pid": proc.pid, "engagement": eid}

        def _run_engagement(self, eid: str, body: dict):
            status, obj = self._launch_run(eid, body)
            return self._json(status, obj)

        def _approve(self, eid: str, body: dict):
            args = ["approve", eid]
            if body.get("all"):
                args.append("--all")
            else:
                ids = body.get("ids") or []
                if not ids:
                    return self._json(HTTPStatus.BAD_REQUEST, {"error": "ids[] or all:true required"})
                for fp in ids:
                    args += ["--id", str(fp)]
            p = _run_cli(args)
            resp = {"ok": p.returncode == 0, "rc": p.returncode, "stdout": p.stdout, "stderr": p.stderr}
            # AUTO-RESUME after approval (Deliverable 2): today a console approve left the engagement parked
            # until the operator manually relaunched. When `resume:true` is requested, relaunch the run with
            # --resume so the approved action actually fires — fire-and-forget. Skipped when a run is already
            # live for this engagement, or when the FLEET supervisor manages it (the fleet auto-resumes it
            # itself once the pending queue drains, so a manual relaunch here would double-launch).
            if p.returncode == 0 and body.get("resume"):
                if _fleet_manages(eid):
                    resp["auto_resume"] = "deferred-to-fleet"
                else:
                    with _RUNS_LOCK:
                        live = _RUNS.get(eid)
                        is_live = bool(live and live.poll() is None)
                    if is_live:
                        resp["auto_resume"] = "skipped-run-live"
                    else:
                        status, obj = self._launch_run(eid, {**body, "resume": True})
                        resp["auto_resume"] = "launched" if status == HTTPStatus.ACCEPTED else "failed"
                        resp["resume_launch"] = obj
            return self._json(HTTPStatus.OK, resp)

        def _stop(self, eid: str):
            with _RUNS_LOCK:
                proc = _RUNS.get(eid)
            if not proc or proc.poll() is not None:
                with _RUNS_LOCK:
                    _RUNS.pop(eid, None)
                return self._json(HTTPStatus.OK, {"ok": True, "note": "no running process"})
            try:
                _terminate(proc)
            except Exception as e:  # noqa: BLE001 — surface any platform signal/kill failure
                return self._json(HTTPStatus.OK, {"ok": False, "note": str(e)})
            # drop the handle so /status stops reporting it as a live run right away, and
            # remember it was STOPPED (paused, resumable) rather than finished
            with _RUNS_LOCK:
                _RUNS.pop(eid, None)
                _ENDED[eid] = {"how": "stopped"}
            return self._json(HTTPStatus.OK, {"ok": True, "stopped": proc.pid})

        def _delete(self, eid: str, eng: Path):
            # refuse while a run is live — the operator must stop it first
            with _RUNS_LOCK:
                proc = _RUNS.get(eid)
            if proc and proc.poll() is None:
                return self._json(HTTPStatus.CONFLICT, {"ok": False, "error": "a run is in progress — stop it first"})
            resolved = eng.resolve()
            root = target.resolve()
            # only ever remove a direct child engagement dir under the served root
            if resolved == root or resolved.parent != root or not resolved.is_dir():
                return self._json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "refusing to delete this path"})
            try:
                _rmtree_robust(resolved)
            except OSError as e:
                # Still failing after clearing read-only bits usually means a file is OPEN
                # (Windows WinError 32): a console tab tailing this engagement's run log, or a
                # run that didn't fully exit. Say so instead of a bare errno.
                msg = str(e)
                if getattr(e, "winerror", None) == 32:
                    msg = ("a file in this engagement is open — close any console tab viewing it "
                           "(or stop its run) and try again · " + msg)
                return self._json(HTTPStatus.OK, {"ok": False, "error": msg})
            with _RUNS_LOCK:
                _RUNS.pop(eid, None)
                _ENDED.pop(eid, None)
            return self._json(HTTPStatus.OK, {"ok": True, "deleted": eid})

        def _accounts(self, eid: str, eng: Path, body: dict):
            """Register (action:add) or remove (action:remove) a test-account credential by
            shelling to `redstrike accounts`. The raw secret only ever lands in
            <eng>/runtime/creds.json (gitignored, never console-served); the CLI mirrors a
            REDACTED projection into notebook.json. No raw secret is echoed back (the CLI prints
            only a masked hint)."""
            action = (body.get("action") or "add").strip()
            acct_id = (body.get("id") or "").strip()
            if not acct_id:
                return self._json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "id required"})
            # pass the resolved engagement path (not just the id) so it resolves regardless of
            # which root this control plane serves; eng is already a vetted discovered engagement.
            if action == "remove":
                p = _run_cli(["accounts", "rm", str(eng), f"--id={acct_id}"])
                return self._json(HTTPStatus.OK if p.returncode == 0 else HTTPStatus.BAD_REQUEST,
                                  {"ok": p.returncode == 0, "rc": p.returncode, "stdout": p.stdout, "stderr": p.stderr})
            if action != "add":
                return self._json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": f"unknown action {action!r}"})
            headers = body.get("headers") if isinstance(body.get("headers"), dict) else {}
            has_secret = any(str(body.get(k) or "").strip() for k in ("password", "token", "cookie")) or bool(headers)
            if not has_secret:
                return self._json(HTTPStatus.BAD_REQUEST,
                                  {"ok": False, "error": "a secret is required (password / token / cookie / headers)"})
            # --flag=value form: a leading-dash secret is never mis-parsed as an option. argv is a
            # list (no shell), so every value is passed literally — no injection surface.
            args = ["accounts", "add", str(eng), f"--id={acct_id}"]
            for flag, key in (("--role", "role"), ("--tenant", "tenant"), ("--identity", "identity"),
                              ("--auth", "auth"), ("--used-for", "used_for"), ("--status", "status"),
                              ("--password", "password"), ("--token", "token"), ("--cookie", "cookie")):
                val = body.get(key)
                if val is not None and str(val) != "":
                    args.append(f"{flag}={val}")
            for k, v in headers.items():
                if k:
                    args.append(f"--header={k}: {v}")
            p = _run_cli(args)
            return self._json(HTTPStatus.OK if p.returncode == 0 else HTTPStatus.BAD_REQUEST,
                              {"ok": p.returncode == 0, "rc": p.returncode, "stdout": p.stdout, "stderr": p.stderr})

        def _steer(self, eid: str, eng: Path, body: dict):
            """Append an operator STEERING record to the engagement's mid-run inbox by shelling to
            `redstrike steer <eng> --kind <kind> -- <text>`. The autonomous loop folds it at the NEXT
            leg boundary (no stop/relaunch) as ORDER + context for the strategist re-rank. It can NEVER
            skip a class, lower the recall floor, or pre-approve a gated exploit — the CLI/runloop enforce
            that invariant; approvals stay the SOLE approval path, and this adds no new authority. argv is
            a list (no shell) and the free-text steer is passed AFTER `--` so a leading-dash message can
            never be mis-parsed as an option."""
            text = (body.get("text") or "").strip()
            if not text:
                return self._json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "text required"})
            kind = (body.get("kind") or "note").strip()
            if kind not in _STEER_KINDS:
                kind = "note"
            p = _run_cli(["steer", str(eng), "--kind", kind, "--", text])
            ok = p.returncode == 0
            return self._json(HTTPStatus.OK if ok else HTTPStatus.BAD_REQUEST,
                              {"ok": ok, "rc": p.returncode, "stdout": p.stdout, "stderr": p.stderr,
                               "kind": kind})

        def _chat(self, eid: str, eng: Path, body: dict):
            """Operator chat message = a persisted transcript entry + a GOVERNED steer folded at the
            NEXT leg. A conversational wrapper over `_steer`: it adds NO execution authority — a chat
            message can never skip a class, lower the recall floor, or pre-approve a gated exploit
            (approvals stay the SOLE gate), exactly like a steer. Two steps: (a) persist the operator
            row to the append-only transcript (runtime/chat.jsonl) BEFORE returning — no optimistic
            echo; the frontend merges run-stream events + pending approvals into the view client-side,
            so ONLY the operator message + the engine's steer-consumption ack are stored here — then
            (b) issue the governed steer exactly as `_steer` does (argv as a list, free text AFTER
            `--`, no shell), returning the same CliResult shape."""
            text = (body.get("text") or "").strip()
            if not text:
                return self._json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "text required"})
            kind = (body.get("kind") or "note").strip()
            if kind not in _STEER_KINDS:
                kind = "note"
            # (a) PERSIST the operator row first (append-only, one JSON object per line). Best-effort:
            # a transcript write must never block the governed steer that follows. ts is ISO8601 with a
            # trailing Z, the chat.jsonl contract format (shared with the runloop's ack rows).
            row = {"ts": _dt.datetime.now(_dt.timezone.utc).isoformat().replace("+00:00", "Z"),
                   "role": "operator", "kind": "message", "text": text,
                   "meta": {"steer_kind": kind}}
            try:
                chat_path = eng / "runtime" / "chat.jsonl"
                chat_path.parent.mkdir(parents=True, exist_ok=True)
                with open(chat_path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(row) + "\n")
            except OSError:
                pass  # never fail the steer on a transcript-write hiccup
            # (b) issue the governed steer — identical to _steer's invocation (no shell; text after `--`)
            p = _run_cli(["steer", str(eng), "--kind", kind, "--", text])
            ok = p.returncode == 0
            return self._json(HTTPStatus.OK if ok else HTTPStatus.BAD_REQUEST,
                              {"ok": ok, "rc": p.returncode, "stdout": p.stdout, "stderr": p.stderr,
                               "kind": kind})

        def _report(self, eid: str, eng: Path, body: dict):
            """Render the client-grade PDF ON DEMAND by shelling the standalone report renderer
            (scripts/render_report.py) for this engagement, then return a CliResult-shaped body PLUS
            the fresh deliverables manifest so the console can offer the download without guessing.

            render_report.py is a standalone SCRIPT, not a `redstrike` subcommand, so it is invoked
            directly with THIS interpreter (sys.executable) rather than through `_run_cli`. argv is a
            LIST (no shell), and the doc-type is validated against a small allowlist — an arbitrary
            string is never passed to the renderer. When reportlab is absent the renderer degrades the
            PDF to a print-ready HTML and still exits 0; the re-read manifest then simply won't carry
            `pdf` (it will still carry the other exports), which is surfaced honestly rather than
            claimed as a PDF."""
            doc_type = (body.get("doc_type") or "report").strip()
            if doc_type not in _REPORT_DOC_TYPES:
                return self._json(HTTPStatus.BAD_REQUEST,
                                  {"ok": False, "error": f"doc_type must be one of {list(_REPORT_DOC_TYPES)}"})
            script = console.ROOT / "scripts" / "render_report.py"
            argv = [sys.executable, str(script), "--engagement", str(eng),
                    "--format", "pdf", "--doc-type", doc_type]
            p = subprocess.run(argv, cwd=str(console.ROOT), capture_output=True, text=True,
                               encoding="utf-8", errors="replace")
            ok = p.returncode == 0
            resp = {"ok": ok, "rc": p.returncode, "stdout": p.stdout, "stderr": p.stderr}
            if ok:
                # re-read which deliverables now exist so the client reveals the download immediately.
                # No `pdf` key ⇒ reportlab degraded it to a print-ready HTML — honest, not a false PDF.
                resp["deliverables"] = console.deliverables_manifest(eng)
            return self._json(HTTPStatus.OK if ok else HTTPStatus.BAD_REQUEST, resp)

        # -- LLM provider auth ----------------------------------------------
        def _set_auth(self, provider: str, body: dict):
            spec = _PROVIDERS.get(provider)
            if not spec:
                return self._json(HTTPStatus.NOT_FOUND, {"error": f"unknown provider {provider}"})
            anthropic_group = spec.get("engine_group") == "anthropic"
            engine_group = spec.get("engine_group") in ("opencode", "local")
            third_party = bool(spec.get("third_party"))
            authless = bool(spec.get("authless"))
            if body.get("action") == "disconnect":
                for var in spec["methods"].values():
                    os.environ.pop(var, None)
                _CRED_SOURCE.pop(provider, None)
                if third_party:
                    # tearing down a gateway: also drop its base_url / tier pins / consent and hand
                    # the single ClaudeCodeEngine back to native claude.
                    _deactivate_anthropic_group(provider)
                elif engine_group:
                    # opencode / local runtime: clear engine/provider/model env and return to claude
                    _deactivate_engine_provider(provider, spec)
                return self._json(HTTPStatus.OK, auth_snapshot())
            if body.get("action") == "set_model":
                new_model = str(body.get("model") or "").strip()
                if spec.get("model_var") and new_model:
                    # Remember the choice so a later reconnect re-applies it (never a secret).
                    _SELECTED_MODEL[provider] = new_model
                    if anthropic_group or engine_group:
                        # Shared model vars (ANTHROPIC_MODEL / OPENCODE_MODEL): only mutate for the
                        # ACTIVE target so picking a model for an inactive provider can't clobber
                        # the live engine's model.
                        if _ENGINE_TARGET == provider:
                            os.environ[spec["model_var"]] = new_model
                    else:
                        os.environ[spec["model_var"]] = new_model
                return self._json(HTTPStatus.OK, auth_snapshot())
            if authless:
                # No credential required (opencode bundled/free models, loopback Ollama/vLLM).
                # Connect == activate this runtime; the model dropdown can change the chosen model.
                model = body.get("model")
                _activate_engine_provider(provider, spec, model)
                _CRED_SOURCE[provider] = "ui"
                return self._json(HTTPStatus.OK, auth_snapshot())
            method = body.get("method")
            value = (body.get("value") or "").strip()
            if method not in spec["methods"]:
                return self._json(HTTPStatus.BAD_REQUEST,
                                  {"error": f"method must be one of {list(spec['methods'])}"})
            if not value:
                return self._json(HTTPStatus.BAD_REQUEST, {"error": "value required"})
            # DATA-EGRESS CONSENT: pointing the engine at a third-party gateway ships the whole
            # engagement context off-box, so a connect to one requires an explicit per-connect opt-in.
            if third_party and body.get("consent") is not True:
                return self._json(HTTPStatus.BAD_REQUEST, {
                    "error": "data-egress consent required: connecting a third-party provider points "
                             "the engine at it and sends the engagement context there -- resend with "
                             "consent:true to confirm"})
            model = body.get("model")
            if anthropic_group:
                # mutual exclusion: exactly one of claude/openrouter/deepseek drives the engine.
                _activate_anthropic_group(provider, spec, method, value, model)
                if third_party:
                    _CONSENT[provider] = True
            else:
                # codex / gemini / grok: unchanged per-provider behavior -- set the chosen var, clear
                # this provider's other method so status stays unambiguous.
                for m, var in spec["methods"].items():
                    if m == method:
                        os.environ[var] = value
                    else:
                        os.environ.pop(var, None)
                if spec.get("model_var") and model:
                    os.environ[spec["model_var"]] = str(model).strip()
            if model and spec.get("model_var"):
                _SELECTED_MODEL[provider] = str(model).strip()
            _CRED_SOURCE[provider] = "ui"
            return self._json(HTTPStatus.OK, auth_snapshot())

        # -- SSE tail --------------------------------------------------------
        def _stream_jsonl(self, path: Path, *, eid=None, max_seconds: int = 1800,
                          from_marker: bool = True, close_when_idle: bool = True):
            # from_marker=True  : replay only the CURRENT run — from the last '#' run-boundary marker
            #                     (the run-stream default). False: replay the whole bounded tail (a
            #                     transcript like chat.jsonl has no markers — every line belongs).
            # close_when_idle=True: a finished run (pid gone from _RUNS) ends the stream after a short
            #                     grace (the run-stream default). False: keep following until the
            #                     max_seconds deadline regardless of run liveness — operators chat
            #                     before a launch and after a run ends, when there is no live pid.
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            self.end_headers()
            deadline = time.time() + max_seconds

            def _run_live() -> bool:
                # The autonomous run is a LOOP: one wrapper process spawns many engine
                # invocations, so its pid stays in _RUNS for the WHOLE run (not just one
                # invocation). Liveness therefore tracks the whole run — True between
                # invocations, False only when the run is truly over. Unknown id → check
                # for an externally-launched run (CLI-started, not registered in _RUNS).
                if not eid:
                    return True
                with _RUNS_LOCK:
                    proc = _RUNS.get(eid)
                if proc and proc.poll() is None:
                    return True
                return _externally_live(eid, target)

            f = None
            try:
                self.wfile.write(b": connected\n\n")
                self.wfile.flush()
                if not path.is_file():
                    # no run log yet — say so and close rather than holding the socket open
                    self.wfile.write(b": no-run\n\n")
                    self.wfile.flush()
                    return
                # Replay the CURRENT run (from the last run-boundary marker) so a refresh or late
                # join rebuilds the live view, THEN follow new lines appended after. Read only a
                # BOUNDED tail to find the boundary — autorun.jsonl is append-only and unbounded, so
                # f.readlines() would load the whole run history into RAM for every SSE client.
                f = path.open("rb")
                f.seek(0, os.SEEK_END)
                size = f.tell()
                # from_marker gates _tail_boundary_lines: the run stream replays only the current run
                # (from the last '#' marker); a markerless transcript replays the whole bounded tail.
                replay = _tail_boundary_lines(f, size) if from_marker else _tail_window_lines(f, size)
                for s in replay:  # leaves f positioned at EOF for the follow
                    if s:
                        self.wfile.write(b"data: " + s.encode("utf-8") + b"\n\n")
                self.wfile.flush()
                gone_since = None  # when we first hit EOF with the run no longer live
                while time.time() < deadline:
                    line = f.readline()  # bytes (f is binary) — may be a partial line at EOF
                    if line:
                        self.wfile.write(b"data: " + line.rstrip(b"\n") + b"\n\n")
                        self.wfile.flush()
                        gone_since = None
                        continue
                    # At EOF. If the run process has exited (the whole loop is done, NOT just
                    # between invocations), give the writer a short grace to flush its final
                    # lines, then close — so a finished run ends the stream cleanly instead of
                    # holding an idle socket until the deadline. A still-live run keeps tailing.
                    # close_when_idle=False skips this entirely: a transcript stream follows until
                    # the deadline even with no live run pid (operators chat before/after a run).
                    if close_when_idle and not _run_live():
                        if gone_since is None:
                            gone_since = time.time()
                        elif time.time() - gone_since > 2.0:
                            break
                    time.sleep(0.5)
            except (BrokenPipeError, ConnectionResetError):
                pass  # client went away
            finally:
                try:
                    if f:
                        f.close()
                except Exception:
                    pass

        def end_headers(self):
            # Base console adds Cache-Control: no-store; keep that, add nothing permissive.
            super().end_headers()

    return Control


def main() -> int:
    ap = argparse.ArgumentParser(description="EXPERIMENTAL control plane for the Redstrike console.")
    ap.add_argument("target", nargs="?", default=str(console.ROOT / "engagements"),
                    help="an engagement dir, or a directory of engagements (default: engagements/)")
    ap.add_argument("--port", type=int, default=8788, help="port (default 8788; viewer uses 8787)")
    ap.add_argument("--enable-control", action="store_true",
                    help="REQUIRED: acknowledge this exposes launch/steer endpoints (opt-in)")
    ap.add_argument("--build", action="store_true", help="force a fresh console build")
    ap.add_argument("--host", default=os.environ.get("REDSTRIKE_CONSOLE_HOST", "127.0.0.1"),
                    help="bind address (default 127.0.0.1 / $REDSTRIKE_CONSOLE_HOST). Use 0.0.0.0 ONLY "
                         "behind a trusted boundary — e.g. a container published to the host loopback "
                         "(-p 127.0.0.1:8788:8788). The bearer token and the Host/Origin checks remain "
                         "the access control regardless of bind address.")
    ap.add_argument("--allow-non-loopback", action="store_true", dest="allow_non_loopback",
                    help="explicitly allow a non-loopback bind (e.g. 0.0.0.0 inside a container); "
                         "refused by default so the launch-capable plane is not exposed by accident")
    args = ap.parse_args()

    ok_bind, bind_msg = bind_guard(args.host, allow_non_loopback=getattr(args, "allow_non_loopback", False))
    if not ok_bind:
        print(bind_msg, file=sys.stderr)
        return 2
    if bind_msg:
        print(bind_msg, file=sys.stderr)

    if not args.enable_control:
        print("refusing to start: this plane can LAUNCH engagements from the browser.", file=sys.stderr)
        print("re-run with --enable-control once you understand the security model (see the docstring),", file=sys.stderr)
        print("or use `python scripts/console.py` for the read-only viewer.", file=sys.stderr)
        return 2

    target = Path(args.target).resolve()
    if not target.exists():
        print(f"error: path not found: {target}", file=sys.stderr)
        return 2

    token = os.environ.get("REDSTRIKE_CONSOLE_TOKEN") or secrets.token_urlsafe(24)
    console.ensure_build(args.build)

    handler = make_control_handler(target, token)
    httpd = http.server.ThreadingHTTPServer((args.host, args.port), handler)
    loopback = args.host in ("127.0.0.1", "::1", "localhost")
    browse_host = "127.0.0.1" if loopback or args.host in ("0.0.0.0", "", "::") else args.host
    url = f"http://{browse_host}:{args.port}/"
    print(f"\n  Redstrike console CONTROL PLANE (experimental)")
    print(f"  source : {target}")
    print(f"  bind   : {args.host}:{args.port}")
    print(f"  url    : {url}")
    if not loopback:
        print(f"  note   : bound to {args.host} (not loopback) — expose ONLY behind a trusted boundary")
        print(f"           (e.g. published to the host loopback). The bearer token + Host/Origin checks")
        print(f"           are the access control, so keep them and never put this on a public interface.")
    print(f"  token  : {token}")
    print(f"  use    : send  Authorization: Bearer {token}  on every /api/* request")
    print(f"  (Ctrl+C to stop)\n")
    # Flush the banner explicitly: under Docker (no TTY) stdout is block-buffered, so without this the
    # randomly generated token can stay stuck in the buffer and never reach `docker compose logs`.
    sys.stdout.flush()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped.")
        if _fleet_running():
            try:
                stop_fleet()
            except Exception:
                pass
        with _RUNS_LOCK:
            for proc in _RUNS.values():
                if proc.poll() is None:
                    try:
                        _terminate(proc)
                    except Exception:
                        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
