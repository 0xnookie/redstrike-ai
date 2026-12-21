"""Browser-drive backend resolver (D2) — the AUTO-FIRE-WHEN-PRESENT detector.

`skills/_contract/browser-session.md` defines the **browser-drive** capability: drive a REAL browser
autonomously (login -> navigate -> state-changing action) to PROVE a browser-gated write instead of
flagging it for a human. The contract names the backends; this module is the single place that resolves
*which one is configured* for an engagement, so the rest of the system can AUTO-FIRE the capability when a
backend is present and otherwise DEGRADE to the human-capture floor.

Resolution precedence (highest first):
  1. the ``RS_BROWSER_BACKEND`` environment variable (operator / container profile override);
  2. the engagement scope's ``enablements.browser_backend`` (scope.yaml, carried into runtime/scope.json).

An unset / blank / unrecognized value resolves to ``None`` — backend NOT configured, so the floor (human
capture) stands. This module NEVER drives a browser, never hard-codes an engine, and never spoofs a client;
it only answers "which authorized backend did the operator wire up?". The actual drive is performed by the
connected backend's own tool surface, under the full browser-session.md safety posture (TEST accounts, benign
markers, approval-gated + reverted writes, NO fingerprint spoofing, NO CAPTCHA bypass, human-capture floor).

Stdlib-only + pure (env/scope in, name out) so it is unit-testable with no network and no browser.
"""
from __future__ import annotations

import os

# The authorized backends, spelled EXACTLY as skills/_contract/browser-session.md names them. Keep this
# list in lock-step with that contract's capability table — the names are the integration contract.
KNOWN_BACKENDS = ("claude-in-chrome", "chrome-devtools-mcp", "playwright", "puppeteer")

RS_BROWSER_BACKEND_ENV = "RS_BROWSER_BACKEND"

# A few forgiving spellings an operator might type -> the canonical contract name. Deliberately small: an
# unknown value stays unresolved (None) rather than being guessed into a backend that isn't wired.
_ALIASES = {
    "claude-in-chrome": "claude-in-chrome",
    "claude_in_chrome": "claude-in-chrome",
    "claude-chrome": "claude-in-chrome",
    "chrome-devtools-mcp": "chrome-devtools-mcp",
    "chrome-devtools": "chrome-devtools-mcp",
    "devtools-mcp": "chrome-devtools-mcp",
    "cdp": "chrome-devtools-mcp",
    "playwright": "playwright",
    "puppeteer": "puppeteer",
}


def normalize(name) -> str | None:
    """Canonicalize a backend name to one of ``KNOWN_BACKENDS`` (via a small alias table), or ``None`` when
    it is blank / unrecognized. Case-insensitive; trims surrounding whitespace. Pure."""
    s = str(name or "").strip().lower()
    if not s:
        return None
    return _ALIASES.get(s)


def _from_scope(scope) -> str | None:
    """The declared ``enablements.browser_backend`` from a scope projection (runtime/scope.json), or None."""
    if not isinstance(scope, dict):
        return None
    en = scope.get("enablements")
    if not isinstance(en, dict):
        return None
    return normalize(en.get("browser_backend"))


def resolve(scope=None, env=None) -> str | None:
    """Resolve the configured browser-drive backend for this engagement, or ``None`` when none is wired
    (backend NOT present -> the human-capture floor stands). Precedence: ``RS_BROWSER_BACKEND`` env override,
    then the scope's ``enablements.browser_backend``. ``env`` defaults to ``os.environ`` (injectable for
    tests). Pure given its inputs."""
    env = os.environ if env is None else env
    from_env = normalize(env.get(RS_BROWSER_BACKEND_ENV)) if hasattr(env, "get") else None
    if from_env:
        return from_env
    return _from_scope(scope)


def is_configured(scope=None, env=None) -> bool:
    """True iff a browser-drive backend is wired (so the owning skill AUTO-FIRES browser-exploit instead of
    degrading to human capture). False keeps the human-capture floor. Pure."""
    return resolve(scope, env) is not None


def driver_status(backend: str | None = None, *, scope=None, env=None) -> dict:
    """Readiness of a browser-drive backend for this host (non-secret, never launches a browser).

    ``playwright`` is the headless driver implemented by ``browser_driver.py``; the other
    contract names are operator/MCP tool surfaces, reported honestly rather than guessed as ready.
    """
    import importlib.util
    import shutil
    env = os.environ if env is None else env
    pid = normalize(backend) if backend else resolve(scope, env=env)
    if not pid:
        return {"backend": None, "configured": False, "available": False,
                "driver": False, "status": "needs-browser",
                "detail": "no browser-drive backend configured -- human-capture floor stands"}
    if pid == "playwright":
        present = importlib.util.find_spec("playwright") is not None
        return {"backend": pid, "configured": True, "available": bool(present),
                "driver": True, "status": "ready" if present else "backend-unavailable",
                "detail": ("playwright package importable (headless Chromium driver ready)"
                           if present else
                           "playwright package not installed -- install `playwright` or configure "
                           "an operator/MCP backend")}
    if pid == "chrome-devtools-mcp":
        exe = shutil.which("chrome-devtools-mcp")
        return {"backend": pid, "configured": True, "available": bool(exe), "driver": False,
                "status": "operator-managed" if exe else "backend-unavailable",
                "detail": ("chrome-devtools-mcp on PATH (drive via its MCP tool surface)"
                           if exe else "chrome-devtools-mcp not on PATH")}
    if pid == "puppeteer":
        exe = shutil.which("puppeteer")
        return {"backend": pid, "configured": True, "available": bool(exe), "driver": False,
                "status": "operator-managed" if exe else "backend-unavailable",
                "detail": ("puppeteer on PATH (drive via its tool surface)"
                           if exe else "puppeteer CLI not on PATH")}
    # claude-in-chrome drives the operator's own Chrome via its extension/connector
    return {"backend": pid, "configured": True, "available": True, "driver": False,
            "status": "operator-managed",
            "detail": "operator's own Chrome connector (not a headless scripted driver)"}


def selftest() -> int:
    assert normalize("Playwright") == "playwright"
    assert normalize(" chrome-devtools ") == "chrome-devtools-mcp"
    assert normalize("claude_in_chrome") == "claude-in-chrome"
    assert normalize("") is None and normalize(None) is None
    assert normalize("selenium") is None, "an unknown engine stays unresolved (never guessed)"
    # env override beats scope; scope used when env is absent; neither -> None (floor stands)
    scope = {"enablements": {"browser_backend": "puppeteer"}}
    assert resolve(scope, env={}) == "puppeteer"
    assert resolve(scope, env={RS_BROWSER_BACKEND_ENV: "playwright"}) == "playwright"
    assert resolve({}, env={}) is None and resolve(None, env={}) is None
    assert is_configured(scope, env={}) is True
    assert is_configured({}, env={}) is False
    # a bogus env value does NOT mask a valid scope backend (it just doesn't resolve from env)
    assert resolve(scope, env={RS_BROWSER_BACKEND_ENV: "nonsense"}) == "puppeteer"
    print("browser_backend.py selftest: OK (normalize/alias, env>scope precedence, floor on none)")
    return 0


if __name__ == "__main__":  # pragma: no cover
    import sys
    if "--selftest" in sys.argv:
        raise SystemExit(selftest())
    print(resolve())
