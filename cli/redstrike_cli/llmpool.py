"""Provider/model failover pool with health, circuit breaker and cooldown (P1.2).

The launcher normally runs one provider/model selection for the whole engagement. A quota
exhaustion, expired key, rate-limit or provider outage then ends the run. ``ModelPool`` keeps an
ordered list of ``provider=model`` entries, persists failure state under
``runtime/llm_pool_state.json``, skips entries whose circuit breaker is in cooldown, and fails over
to the next healthy entry on a crashed attempt. ``PoolEnvController`` applies a third-party
provider's env plan (via ``providers.resolve_env / apply_resolution``) before a leg and restores
the baseline env when switching back to native Anthropic -- secrets still live only in env/the
secret store, never on argv or in artifacts.

Stdlib only. CLI spec examples:
  --model-pool "anthropic=claude-opus-5-5,openrouter=deepseek/deepseek-v4.1-flash"
  --model-pool "deepseek=deepseek-v4-pro,deepseek=deepseek-flash"   (model-level failover)
  --model-pool "anthropic=claude-opus-5-5#9,anthropic=claude-sonnet-5-5#3" --prefer-cheap-model
                 (optional #cost_rank orders entries cheapest-first with --prefer-cheap-model)
"""
from __future__ import annotations

import datetime as _dt
import json
import os
import re
from pathlib import Path

STATE_REL = "runtime/llm_pool_state.json"
STATE_VERSION = 1
DEFAULT_COOLDOWN_BASE = 60.0
DEFAULT_COOLDOWN_MAX = 3600.0

_ENV_KEYS = (
    "ANTHROPIC_BASE_URL",
    "ANTHROPIC_MODEL",
    "ANTHROPIC_AUTH_TOKEN",
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_DEFAULT_OPUS_MODEL",
    "ANTHROPIC_DEFAULT_SONNET_MODEL",
    "ANTHROPIC_DEFAULT_HAIKU_MODEL",
    "CLAUDE_CODE_SUBAGENT_MODEL",
    "CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS",
    "CLAUDE_CODE_OAUTH_TOKEN",
)

_RATE_LIMIT_RE = re.compile(r"(?i)\b429\b|rate[\s_-]*limit|too many requests|quota|insufficient_quota|"
                            r"resource_exhausted")
_AUTH_RE = re.compile(r"(?i)\b401\b|\b403\b|invalid[\s_-]*(?:api[\s_-]*)?key|unauthori[sz]ed|"
                      r"authentication|forbidden|expired key|invalid token")
_UNAVAILABLE_RE = re.compile(r"(?i)\b502\b|\b503\b|\b504\b|\b529\b|overloaded|unavailable|"
                             r"service down|capacity|connection refused|connection reset|timed out|timeout")


def parse_pool_spec(spec, *, default_provider: str = "anthropic") -> list[dict]:
    """Parse a comma/semicolon-separated pool spec into ordered unique entries
    ``[{provider, model}, ...]``. Each item is ``provider=model`` (preferred) or a bare ``model``
    which uses ``default_provider``. Invalid/empty items raise ValueError (fail closed at CLI)."""
    out: list[dict] = []
    seen: set = set()
    if isinstance(spec, (list, tuple)):
        items = [str(x) for x in spec]
    else:
        items = re.split(r"[,;]+", str(spec or ""))
    for raw in items:
        item = str(raw or "").strip()
        if not item:
            continue
        cost_rank = None
        if "#" in item:
            item, cr = item.rsplit("#", 1)
            try:
                cost_rank = float(cr.strip())
            except ValueError as e:
                raise ValueError(f"malformed pool entry {raw!r}: cost_rank after '#' must be a number") from e
            item = item.strip()
        if "=" in item:
            prov, model = item.split("=", 1)
            prov, model = prov.strip().lower(), model.strip()
            if not prov or not model:
                raise ValueError(f"malformed pool entry {raw!r}: expected provider=model")
        else:
            prov, model = str(default_provider or "anthropic").strip().lower(), item
        key = f"{prov}={model}"
        if key in seen:
            continue
        seen.add(key)
        entry = {"provider": prov, "model": model, "key": key}
        if cost_rank is not None:
            entry["cost_rank"] = cost_rank
        out.append(entry)
    return out


def entry_key(entry: dict) -> str:
    """Stable key for a pool entry (``provider=model``)."""
    if entry.get("key"):
        return str(entry["key"])
    return f"{str(entry.get('provider') or 'anthropic').strip().lower()}={str(entry.get('model') or '').strip()}"


def classify_failure(text) -> str:
    """Classify a failure message into rate-limit / auth / unavailable / crash. Pure."""
    s = str(text or "")
    if _RATE_LIMIT_RE.search(s):
        return "rate-limit"
    if _AUTH_RE.search(s):
        return "auth"
    if _UNAVAILABLE_RE.search(s):
        return "unavailable"
    return "crash"


def cooldown_for(failures: int, *, base: float = DEFAULT_COOLDOWN_BASE,
                 cap: float = DEFAULT_COOLDOWN_MAX) -> float:
    """Exponential cooldown for the Nth consecutive failure: base * 2^(N-1), capped."""
    n = max(1, int(failures or 1))
    try:
        return float(min(float(cap), float(base) * (2 ** (n - 1))))
    except Exception:
        return float(base)


def _now(now=None) -> float:
    return float(now) if now is not None else _dt.datetime.now(_dt.timezone.utc).timestamp()


class ModelPool:
    """Persistent ordered model/provider pool with per-entry circuit breaker + cooldown."""

    def __init__(self, entries, *, state_path=None, cooldown_base: float = DEFAULT_COOLDOWN_BASE,
                 cooldown_max: float = DEFAULT_COOLDOWN_MAX, now_fn=None):
        normalized = []
        for i, raw in enumerate(entries or []):
            if isinstance(raw, str):
                parsed = parse_pool_spec(raw)
                if not parsed:
                    continue
                for j, p in enumerate(parsed):
                    normalized.append({**p, "priority": len(normalized)})
                continue
            if not isinstance(raw, dict):
                continue
            prov = str(raw.get("provider") or "").strip().lower()
            model = str(raw.get("model") or "").strip()
            if not prov or not model:
                continue
            normalized.append({
                "provider": prov, "model": model, "key": f"{prov}={model}",
                "priority": int(raw.get("priority", 0) or 0),
                "cost_rank": raw.get("cost_rank"),
            })
        # de-dup by key, preserve order
        seen, uniq = set(), []
        for e in normalized:
            if e["key"] in seen:
                continue
            seen.add(e["key"])
            uniq.append(e)
        self.entries = uniq
        self.state_path = Path(state_path) if state_path else None
        self.cooldown_base = float(cooldown_base)
        self.cooldown_max = float(cooldown_max)
        self._now_fn = now_fn
        self.state = self._load_state()

    # --- state IO -------------------------------------------------------------
    def _load_state(self) -> dict:
        st = {"version": STATE_VERSION, "entries": {}}
        if self.state_path and self.state_path.is_file():
            try:
                raw = json.loads(self.state_path.read_text(encoding="utf-8"))
                if isinstance(raw, dict) and isinstance(raw.get("entries"), dict):
                    st["entries"] = raw["entries"]
            except Exception:
                pass
        return st

    def _entry_state(self, key: str) -> dict:
        e = self.state.setdefault("entries", {}).setdefault(key, {})
        return e if isinstance(e, dict) else {}

    def save(self) -> None:
        if not self.state_path:
            return
        try:
            self.state_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.state_path.with_name(self.state_path.name + ".tmp")
            tmp.write_text(json.dumps(self.state, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            os.replace(tmp, self.state_path)
        except Exception:
            pass

    # --- selection / breaker --------------------------------------------------
    def _healthy(self, entry: dict, now: float) -> bool:
        es = self._entry_state(entry_key(entry))
        failures = int(es.get("failures") or 0)
        if failures <= 0:
            return True
        try:
            return float(es.get("cooldown_until") or 0.0) <= now
        except (TypeError, ValueError):
            return True

    def select(self, now=None, *, prefer_cheap: bool = False, exclude=()):
        """Return the first healthy entry in priority order, or None when every entry is in
        cooldown. ``prefer_cheap`` orders by ``cost_rank`` (then priority) when any entry carries
        one (cost-aware routing). ``exclude`` is a set of entry keys to skip this call."""
        t = _now(self._now_fn() if now is None and self._now_fn else now)
        ex = set(exclude or ())
        cands = [(i, e) for i, e in enumerate(self.entries) if entry_key(e) not in ex]
        if prefer_cheap:
            cands.sort(key=lambda ie: (
                ie[1]["cost_rank"] if isinstance(ie[1].get("cost_rank"), (int, float)) else 1e9,
                int(ie[1].get("priority", ie[0]) or 0), ie[0]))
        else:
            cands.sort(key=lambda ie: (int(ie[1].get("priority", ie[0]) or 0), ie[0]))
        for _i, e in cands:
            if self._healthy(e, t):
                return e
        return None

    def has_healthy(self, now=None, *, exclude=()) -> bool:
        return self.select(now=now, exclude=exclude) is not None

    def note_success(self, entry: dict, now=None) -> dict:
        key = entry_key(entry)
        es = self._entry_state(key)
        es.update({"failures": 0, "cooldown_until": 0.0, "last_error": None,
                   "last_success_at": _now(self._now_fn() if now is None and self._now_fn else now),
                   "last_used_at": _now(self._now_fn() if now is None and self._now_fn else now)})
        self.save()
        return es

    def note_failure(self, entry: dict, reason: str, now=None) -> dict:
        t = _now(self._now_fn() if now is None and self._now_fn else now)
        key = entry_key(entry)
        es = self._entry_state(key)
        failures = int(es.get("failures") or 0) + 1
        kind = classify_failure(reason)
        cd = cooldown_for(failures, base=self.cooldown_base, cap=self.cooldown_max)
        es.update({
            "failures": failures,
            "cooldown_until": t + cd,
            "last_error": str(reason or "")[:240],
            "last_failure_kind": kind,
            "last_failure_at": t,
            "last_used_at": t,
        })
        self.save()
        return es

    def reset(self) -> None:
        self.state = {"version": STATE_VERSION, "entries": {}}
        self.save()

    def summary(self, now=None) -> dict:
        t = _now(self._now_fn() if now is None and self._now_fn else now)
        rows = []
        for e in self.entries:
            key = entry_key(e)
            es = self._entry_state(key)
            cooldown_until = float(es.get("cooldown_until") or 0.0)
            rows.append({
                "key": key, "provider": e["provider"], "model": e["model"],
                "failures": int(es.get("failures") or 0),
                "cooldown_until": cooldown_until or None,
                "cooldown_remaining_s": round(max(0.0, cooldown_until - t), 1),
                "healthy": self._healthy(e, t),
                "last_error": es.get("last_error"),
                "last_failure_kind": es.get("last_failure_kind"),
            })
        return {"entries": rows, "healthy": sum(1 for r in rows if r["healthy"]),
                "total": len(rows)}


class PoolEnvController:
    """Applies a pool entry's provider env before a leg and restores the baseline on switches.

    Native ``anthropic`` entries need no env mutation (the model slug is passed on argv); a
    third-party entry uses ``providers.resolve_env(provider=..., model=...)`` + ``apply_resolution``
    and returns ``model_arg=None`` when the provider suppresses alias models (the env
    ``ANTHROPIC_MODEL`` drives it). Never logs/returns secrets.
    """

    def __init__(self, env=None):
        self.env = env if env is not None else os.environ
        self.baseline = {k: self.env.get(k) for k in _ENV_KEYS}

    def restore(self) -> None:
        for k, v in self.baseline.items():
            if v is None:
                self.env.pop(k, None)
            else:
                self.env[k] = v

    def apply(self, entry: dict, *, providers_mod=None, secret=None) -> tuple[str | None, list]:
        prov = str((entry or {}).get("provider") or "anthropic").strip().lower()
        model = str((entry or {}).get("model") or "").strip()
        if not prov or not model:
            raise ValueError("pool entry needs provider + model")
        if prov == "anthropic":
            self.restore()
            return model, []
        p = providers_mod
        if p is None:
            try:
                from . import providers as p  # type: ignore
            except Exception as e:  # pragma: no cover
                raise RuntimeError(f"providers module unavailable for pool entry {prov}={model}: {e}") from e
        self.restore()   # start clean from baseline so a previous third-party provider cannot leak env/secrets
        res = p.resolve_env(profile=None, provider=prov, model=model, config={},
                            process_env=dict(self.env))
        warnings = p.apply_resolution(res, self.env, secret=secret)
        model_arg = None if getattr(res, "suppress_alias_model", False) else model
        return model_arg, list(warnings or [])
