"""Local model backends + opencode model catalog.

This module is the small, stdlib-only seam that makes

  * **opencode**'s own provider/model catalog discoverable (`opencode models`), and
  * **local Ollama / vLLM** endpoints first-class in governed mode.

Why a separate module? The Shape-A provider table in ``providers.py`` is the locked
Anthropic-Messages gateway table (claude / openrouter / deepseek). opencode and local
OpenAI-compatible servers are a different axis: they select another *engine* (opencode) or a
*local model* the engine talks to over loopback, not an Anthropic Base URL. Keeping the tables
separate avoids mutating the Shape-A contract while still giving the CLI/console/opencode
adapter one shared source of truth.

Governed local mode
-------------------
Local endpoints are LOOPBACK ONLY by default (``127.0.0.1``, ``localhost``, ``::1``). A
non-loopback ``OLLAMA_*``/``VLLM_*`` URL is refused fail-closed unless the operator explicitly
sets ``REDSTRIKE_ALLOW_REMOTE_LOCAL_MODELS=1`` (an intentional LAN/sovereign-deployment opt-in).
Catalog probes are short-timeout, read-bounded, carry no user/engagement identity, and *degrade*
to the seed model list on any error so the UI never blocks.

Nothing here writes files or mutates ``os.environ``. Stdlib-only.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import subprocess
import urllib.parse
import urllib.request
from typing import Callable


# --- opencode -------------------------------------------------------------------------------
OPENCODE_DEFAULT_MODEL = "opencode/deepseek-v4.1-flash-free"
# Bundled-catalog seed used only when the `opencode models` CLI is unavailable/fails. The
# authoritative list is always the local CLI (`discover_opencode_models`).
OPENCODE_SEED_MODELS = [
    OPENCODE_DEFAULT_MODEL,
]

# A model line from `opencode models` is usually one `provider/model` id per line (possibly with
# extra whitespace / trailing annotations). Keep only the first token that looks like an id.
_MODEL_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@+\-]*/[A-Za-z0-9|._:/@+\-]+$")
_ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")

ENGINE_CLAUDE = "claude-code"
ENGINE_OPENCODE = "opencode"
_OPENCODE_MODEL_PREFIXES = ("opencode/", "opencode-go/", "ollama/", "vllm/")


def looks_like_opencode_model(model: str | None) -> bool:
    """True when a model id names an opencode/local model (not a Claude/Shape-A alias).

    Prefix-only and pure: the full opencode catalog can change, but its bundled ids use
    ``opencode/`` / ``opencode-go/`` and local endpoints use ``ollama/`` / ``vllm/``. Explicit
    ``--engine opencode`` still accepts ANY id from the operator's opencode setup (configured
    providers may use other prefixes)."""
    s = str(model or "").strip().lower()
    return any(s.startswith(p) for p in _OPENCODE_MODEL_PREFIXES)


def looks_like_native_claude_model(model: str | None) -> bool:
    """True for a bare Claude Code model slug (e.g. claude-opus-5-5, not a gateway/opencode path)."""
    s = str(model or "").strip().lower()
    return s.startswith("claude-") and "/" not in s


def resolve_engine_name(flag: str | None = None, *, env: dict | None = None,
                        config: dict | None = None, model: str | None = None) -> str:
    """Resolve which engine a CLI run should use (pure; never imports the engine registry).

    Precedence: explicit ``--engine`` flag > ``$REDSTRIKE_ENGINE`` > recognized model id
    (opencode/local id -> opencode, bare ``claude-*`` -> claude-code) > saved config ``engine``
    > default ``claude-code``. The model inference is what lets
    `redstrike run <eng> --model opencode/deepseek-v4.1-flash-free` work without repeating
    `--engine opencode`, and lets a native Claude model picked from the home screen override a
    saved opencode default."""
    if flag and str(flag).strip():
        return str(flag).strip()
    env = os.environ if env is None else env
    env_engine = str(env.get("REDSTRIKE_ENGINE") or "").strip()
    if env_engine:
        return env_engine
    if looks_like_opencode_model(model):
        return ENGINE_OPENCODE
    if looks_like_native_claude_model(model):
        return ENGINE_CLAUDE
    cfg = config or {}
    cfg_engine = str(cfg.get("engine") or "").strip()
    if cfg_engine:
        return cfg_engine
    return ENGINE_CLAUDE


# --- local Ollama / vLLM --------------------------------------------------------------------
# `model_prefix` is the id prefix used on the opencode `-m` command line / console model dropdown:
#   ollama/<tag>  or  vllm/<served-model-id>
LOCAL_PROVIDERS: dict[str, dict] = {
    "ollama": {
        "label": "Ollama (local)",
        "api_style": "ollama",
        "default_base_url": "http://127.0.0.1:11434",
        "base_url_envs": ("REDSTRIKE_OLLAMA_URL", "OLLAMA_BASE_URL", "OLLAMA_HOST"),
        "base_url_var": "OLLAMA_BASE_URL",
        "catalog_path": "/api/tags",
        "model_prefix": "ollama/",
        "default_model": "ollama/llama3.2:latest",
        "models": ["ollama/llama3.2:latest", "ollama/qwen2.5-coder:7b"],
    },
    "vllm": {
        "label": "vLLM (local OpenAI-compatible)",
        "api_style": "openai",
        "default_base_url": "http://127.0.0.1:8000/v1",
        "base_url_envs": ("REDSTRIKE_VLLM_URL", "VLLM_BASE_URL"),
        "base_url_var": "VLLM_BASE_URL",
        "catalog_path": "/models",
        "model_prefix": "vllm/",
        "default_model": "vllm/local-model",
        "models": ["vllm/local-model"],
    },
}

_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_REMOTE_ENV = "REDSTRIKE_ALLOW_REMOTE_LOCAL_MODELS"
_CATALOG_UA = "redstrike-local-models/1.0"


def _normalize_base_url(url: str, *, api_style: str, provider: str | None = None) -> str:
    """Accept ``host:port`` (OLLAMA_HOST style) or a URL and return a clean http(s) base URL."""
    s = str(url or "").strip()
    if not s:
        s = LOCAL_PROVIDERS.get(provider or "", {}).get("default_base_url", "")
    if s and "://" not in s:
        s = "http://" + s
    s = s.rstrip("/")
    # A vLLM/OpenAI base should end in /v1; Ollama's native catalog lives at the ROOT.
    if api_style == "openai" and s and not s.endswith("/v1"):
        s += "/v1"
    return s


def resolve_base_url(provider: str, *, env: dict | None = None, override: str | None = None) -> str:
    """Resolve a local provider's base URL: override > provider env vars > default."""
    spec = LOCAL_PROVIDERS.get(provider)
    if not spec:
        raise ValueError(f"unknown local provider {provider!r} (known: {', '.join(LOCAL_PROVIDERS)})")
    env = os.environ if env is None else env
    raw = override
    if not raw:
        for name in spec["base_url_envs"]:
            v = env.get(name)
            if v and str(v).strip():
                raw = str(v).strip()
                break
    return _normalize_base_url(raw or spec["default_base_url"], api_style=spec["api_style"], provider=provider)


def _is_loopback_url(url: str) -> bool:
    try:
        p = urllib.parse.urlparse(url)
        host = (p.hostname or "").strip().lower()
    except Exception:
        return False
    if not host:
        return False
    if host in _LOOPBACK_HOSTS:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def local_url_allowed(url: str, *, env: dict | None = None, allow_remote: bool | None = None) -> tuple[bool, str]:
    """Fail-closed check that a local-model endpoint is loopback (unless explicitly opted out)."""
    if not url:
        return False, "empty base URL"
    try:
        p = urllib.parse.urlparse(url)
    except Exception:
        return False, "unparseable base URL"
    if p.scheme not in ("http", "https"):
        return False, f"unsupported URL scheme '{p.scheme}' (http/https only)"
    env = os.environ if env is None else env
    if allow_remote is None:
        allow_remote = str(env.get(_REMOTE_ENV, "")).strip().lower() in ("1", "true", "yes", "on")
    if _is_loopback_url(url):
        return True, "ok (loopback local endpoint)"
    if allow_remote:
        return True, f"ok (non-loopback explicitly allowed via {_REMOTE_ENV})"
    return (
        False,
        f"refusing non-loopback local-model endpoint {p.hostname or url!r} (local Ollama/vLLM is "
        f"loopback-only by default; set {_REMOTE_ENV}=1 to explicitly allow a LAN/remote endpoint)",
    )


def fetch_json(url: str, *, timeout: float = 2.0, max_bytes: int = 2_000_000) -> object:
    """GET a JSON document with a bounded timeout/read and no user or engagement identity."""
    req = urllib.request.Request(url, headers={"User-Agent": _CATALOG_UA, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - validated http(s) URL
        raw = resp.read(max_bytes)
    return json.loads(raw.decode("utf-8", "replace"))


def _prefix_models(provider: str, names: list[str]) -> list[str]:
    prefix = LOCAL_PROVIDERS[provider]["model_prefix"]
    out, seen = [], set()
    for n in names:
        s = str(n or "").strip()
        if not s:
            continue
        mid = s if s.startswith(prefix) else prefix + s
        if mid not in seen:
            seen.add(mid)
            out.append(mid)
    return out


def parse_local_model(model: str | None) -> tuple[str, str] | None:
    """Split ``ollama/<tag>`` / ``vllm/<id>`` into (provider, raw-model-id), else None."""
    s = str(model or "").strip()
    for pid, spec in LOCAL_PROVIDERS.items():
        pref = spec["model_prefix"]
        if s.startswith(pref) and len(s) > len(pref):
            return pid, s[len(pref):]
    return None


def _parse_ollama_tags(data: object) -> list[str]:
    items = data.get("models") if isinstance(data, dict) else data
    out = []
    for it in items or []:
        if isinstance(it, dict):
            name = it.get("name") or it.get("model")
            if name:
                out.append(str(name))
        elif isinstance(it, str):
            out.append(it)
    return out


def _parse_openai_models(data: object) -> list[str]:
    items = data.get("data") if isinstance(data, dict) else data
    out = []
    for it in items or []:
        if isinstance(it, dict):
            mid = it.get("id") or it.get("model")
            if mid:
                out.append(str(mid))
        elif isinstance(it, str):
            out.append(it)
    return out


def list_local_models(
    provider: str,
    *,
    base_url: str | None = None,
    env: dict | None = None,
    timeout: float = 2.0,
    probe: bool = True,
    fetcher: Callable[..., object] | None = None,
) -> dict:
    """Return the served model list for a local provider, degrading to the seed list.

    Shape: ``{ok, provider, models, source, base_url, error?}`` where ``source`` is one of
    ``local-catalog`` / ``seed`` / ``seed-fallback``. A refused non-loopback endpoint returns
    ``ok: False`` with an empty model list (fail-closed) — it never probes it.
    """
    spec = LOCAL_PROVIDERS.get(provider)
    if not spec:
        return {"ok": False, "provider": provider, "models": [], "source": "unknown",
                "error": f"unknown local provider {provider!r}"}
    env = os.environ if env is None else env
    try:
        base = resolve_base_url(provider, env=env, override=base_url)
    except ValueError as e:
        return {"ok": False, "provider": provider, "models": [], "source": "error", "error": str(e)}
    ok, why = local_url_allowed(base, env=env)
    if not ok:
        return {"ok": False, "provider": provider, "models": [], "source": "refused",
                "base_url": base, "error": why}
    seed = _prefix_models(provider, list(spec.get("models", [])))
    if not probe:
        return {"ok": True, "provider": provider, "models": seed, "source": "seed", "base_url": base}
    url = base.rstrip("/") + spec["catalog_path"]
    try:
        data = (fetcher or fetch_json)(url, timeout=timeout)
        raw_names = (_parse_ollama_tags(data) if spec["api_style"] == "ollama"
                     else _parse_openai_models(data))
        models = _prefix_models(provider, raw_names)
        if models:
            return {"ok": True, "provider": provider, "models": models,
                    "source": "local-catalog", "base_url": base}
        # A reachable server with no models is honest (empty) — still a successful probe.
        return {"ok": True, "provider": provider, "models": [], "source": "local-catalog",
                "base_url": base}
    except Exception as e:  # noqa: BLE001 - any probe failure degrades to seed
        return {"ok": True, "provider": provider, "models": seed, "source": "seed-fallback",
                "base_url": base, "error": f"{type(e).__name__}: {e}"}


# --- opencode catalog -----------------------------------------------------------------------
def _parse_opencode_models(stdout: str) -> list[str]:
    out, seen = [], set()
    for raw in str(stdout or "").splitlines():
        line = _ANSI_RE.sub("", raw).strip()
        if not line or line.startswith(("#", "-", "•")):
            continue
        # Take the first whitespace-delimited token (some builds append annotations/columns).
        tok = line.split()[0].strip("`\"'")
        if not _MODEL_ID_RE.match(tok):
            continue
        if tok not in seen:
            seen.add(tok)
            out.append(tok)
    return out


def discover_opencode_models(
    *,
    opencode_bin: str | None = None,
    env: dict | None = None,
    timeout: float = 5.0,
    probe: bool = True,
    runner: Callable[..., object] | None = None,
) -> dict:
    """List opencode's bundled/configured model ids via `opencode models` with seed fallback."""
    seed = list(OPENCODE_SEED_MODELS)
    if not probe:
        return {"ok": True, "models": seed, "source": "seed"}
    cb = opencode_bin or shutil.which("opencode")
    if not cb:
        return {"ok": True, "models": seed, "source": "seed-fallback", "error": "opencode not on PATH"}
    try:
        if runner is not None:
            p = runner([cb, "models"], timeout=timeout)
            rc = getattr(p, "returncode", 0)
            out = getattr(p, "stdout", "") or ""
        else:
            p = subprocess.run([cb, "models"], capture_output=True, text=True,
                               timeout=timeout, check=False, env=env)
            rc, out = p.returncode, p.stdout or ""
        models = _parse_opencode_models(out) if rc == 0 else []
        if models:
            return {"ok": True, "models": models, "source": "cli"}
        return {"ok": True, "models": seed, "source": "seed-fallback",
                "error": (getattr(p, "stderr", "") or "").strip()[:200] or "empty model list"}
    except Exception as e:  # noqa: BLE001 - catalog probe must never fail the UI
        return {"ok": True, "models": seed, "source": "seed-fallback",
                "error": f"{type(e).__name__}: {e}"}


def opencode_model_for_run(model: str | None = None, *, env: dict | None = None) -> str:
    """Resolve the model an opencode invocation should use: explicit > OPENCODE_MODEL > default."""
    if model and str(model).strip():
        return str(model).strip()
    env = os.environ if env is None else env
    for key in ("OPENCODE_MODEL", "REDSTRIKE_MODEL"):
        v = env.get(key)
        if v and str(v).strip():
            return str(v).strip()
    return OPENCODE_DEFAULT_MODEL


def opencode_provider_blocks(
    *,
    env: dict | None = None,
    model: str | None = None,
    base_urls: dict | None = None,
) -> dict:
    """Render the opencode ``provider`` config block for selected local Ollama/vLLM endpoints.

    A local provider is included when:
      * ``OPENCODE_PROVIDER`` names it, or
      * the selected model id starts with ``ollama/`` / ``vllm/``, or
      * its base URL env var is explicitly present in ``env``.

    Raises ``ValueError`` when a selected endpoint is non-loopback/refused (fail-closed) so the
    engine's ``prepare`` refuses rather than silently falling back to a cloud provider.
    """
    env = os.environ if env is None else env
    base_urls = dict(base_urls or {})
    chosen = opencode_model_for_run(model, env=env)
    parsed = parse_local_model(chosen)
    selected: list[str] = []
    if parsed:
        selected.append(parsed[0])
    prov_env = str(env.get("OPENCODE_PROVIDER") or "").strip().lower()
    if prov_env in LOCAL_PROVIDERS and prov_env not in selected:
        selected.append(prov_env)
    for pid, spec in LOCAL_PROVIDERS.items():
        if any(env.get(k) for k in spec["base_url_envs"]) and pid not in selected:
            selected.append(pid)
    blocks: dict = {}
    for pid in selected:
        spec = LOCAL_PROVIDERS[pid]
        base = resolve_base_url(pid, env=env, override=base_urls.get(pid))
        ok, why = local_url_allowed(base, env=env)
        if not ok:
            raise ValueError(f"local provider {pid}: {why}")
        models: dict = {}
        raw_model = parsed[1] if parsed and parsed[0] == pid else ""
        if raw_model:
            models[raw_model] = {"name": raw_model}
        else:
            # Seed model ids (raw, un-prefixed) keep the rendered config self-describing.
            for mid in spec.get("models", []):
                raw = mid[len(spec["model_prefix"]):] if mid.startswith(spec["model_prefix"]) else mid
                models.setdefault(raw, {"name": raw})
        # opencode's OpenAI-compatible provider wants a /v1 base URL for both Ollama and vLLM.
        base_for_config = base if base.endswith("/v1") else base + "/v1"
        blocks[pid] = {
            "npm": "@ai-sdk/openai-compatible",
            "name": spec["label"],
            "options": {"baseURL": base_for_config},
            "models": models,
        }
    return blocks


def local_provider_summary(env: dict | None = None) -> list[dict]:
    """Non-secret summary rows for CLI/console (provider, base_url, loopback posture)."""
    env = os.environ if env is None else env
    out = []
    for pid, spec in LOCAL_PROVIDERS.items():
        try:
            base = resolve_base_url(pid, env=env)
            ok, why = local_url_allowed(base, env=env)
        except Exception as e:  # noqa: BLE001
            base, ok, why = "", False, str(e)
        out.append({"provider": pid, "label": spec["label"], "base_url": base,
                    "allowed": bool(ok), "posture": why,
                    "default_model": spec.get("default_model", "")})
    return out
