"""Real browser-drive executor (P1.5) -- Playwright-backed, scope-gated, approval + takeover aware.

The long-standing `browser_backend` resolver answered *which* browser-drive backend the operator
wired. This module is the actual driver: it turns a declarative navigation plan into a real
browser session, enforces the engagement scope on every navigation, refuses state-changing actions
without an explicit approval, supports an operator-takeover pause (MFA/CAPTCHA), captures DOM +
screenshots + storage state, and deposits DOM captures through ``scripts/evidence_capture.py``
(so browser evidence earns the same execution receipt as HTTP evidence).

Backends:
  * ``playwright`` -- implemented here (headless Chromium via the optional ``playwright`` package;
    proxy/cookie-jar/declared traffic-identity user-agent are applied to the context).
  * the other contract backends (``claude-in-chrome`` / ``chrome-devtools-mcp`` / ``puppeteer``)
    are operator/MCP-driven tool surfaces outside this headless driver; configuring one without a
    matching connector degrades cleanly to ``needs-browser`` / ``backend-unavailable`` (fail-closed,
    never a silent spoofed/ungated browser).

Plan shape (JSON)::

    {
      "backend": "playwright",                 // optional; default resolve(scope, env)
      "proxy": "http://127.0.0.1:8899",        // optional; default $RS_PROXY/$HTTP_PROXY
      "cookie_jar": "auth/storage_state.json", // optional Playwright storage-state (read + saved)
      "user_agent": "...", "extra_headers": {"X-Bug-Bounty": "me"},
      "state_change": true,                    // plan contains a state-changing action
      "takeover_before": "Complete MFA",       // optional operator takeover prompt
      "actions": [
        {"op": "navigate", "url": "https://app.example/login"},
        {"op": "fill", "selector": "#user", "value": "tester"},
        {"op": "click", "selector": "button[type=submit]", "state_change": true},
        {"op": "dom_capture", "name": "after-login.html"},
        {"op": "screenshot", "name": "after-login.png"},
        {"op": "expect_text", "selector": "body", "text": "Welcome"},
        {"op": "wait", "ms": 250}
      ]
    }

Sync stdlib + optional playwright; all core policy logic is dependency-free and unit-testable
with an injected ``backend_factory``.
"""
from __future__ import annotations

import datetime as _dt
import json
import os
import re
import sys
import uuid
from pathlib import Path
from urllib.parse import urlsplit

from . import browser_backend
from .hooks import scope_gate as scope_gate_mod

SESSION_DIR_REL = "browser-sessions"
_SLUG_RE = re.compile(r"[^A-Za-z0-9._-]+")
_SAFE_OPS = frozenset({
    "navigate", "goto", "fill", "click", "wait", "sleep", "expect_text", "evaluate",
    "screenshot", "dom_capture", "reload", "save_cookie_jar",
})


def _now_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat()


def _safe_name(name: str, default: str) -> str:
    s = _SLUG_RE.sub("-", str(name or "").strip()).strip("-.")
    return (s or default)[:120]


def _load_scope(eng: Path) -> dict | None:
    try:
        doc = json.loads((eng / "runtime" / "scope.json").read_text(encoding="utf-8"))
        return doc if isinstance(doc, dict) else None
    except Exception:
        return None


def url_in_scope(url: str, scope: dict | None) -> bool:
    """Fail-closed scope check for a browser navigation target (http/https + in-scope host)."""
    if not isinstance(scope, dict):
        return False
    try:
        p = urlsplit(str(url or "").strip())
        if p.scheme not in ("http", "https") or not p.hostname:
            return False
        return scope_gate_mod.classify(p.hostname, scope) == "in"
    except Exception:
        return False


def _default_takeover(reason: str) -> bool:
    """Interactive operator-takeover pause (MFA/CAPTCHA). Non-TTY fails closed (declined)."""
    if not sys.stdin.isatty():
        print(f"[browser-driver] operator takeover required ({reason}) but no TTY -- declining.",
              file=sys.stderr)
        return False
    try:
        ans = input(f"[operator takeover] {reason}\nComplete it in the browser, then press Enter "
                    f"to continue (or type 'abort'): ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        return False
    return ans not in ("abort", "no", "n", "cancel")


class PlaywrightBackend:
    """Real headless Chromium backend via the optional ``playwright`` package."""

    def __init__(self, *, headless: bool = True, proxy: str | None = None,
                 user_agent: str | None = None, extra_headers: dict | None = None,
                 storage_state: str | None = None, timeout_ms: int = 30000,
                 scope: dict | None = None):
        self.scope = scope
        self.blocked_urls: list[str] = []
        self.headless = bool(headless)
        self.proxy = proxy or None
        self.user_agent = user_agent or None
        self.extra_headers = dict(extra_headers or {}) or None
        self.storage_state = storage_state or None
        self.timeout_ms = int(timeout_ms)
        self._pw = None
        self._browser = None
        self._context = None
        self._page = None

    def __enter__(self) -> "PlaywrightBackend":
        from playwright.sync_api import sync_playwright  # type: ignore
        self._pw = sync_playwright().start()
        launch_kwargs: dict = {"headless": self.headless}
        if self.proxy:
            launch_kwargs["proxy"] = {"server": self.proxy}
        self._browser = self._pw.chromium.launch(**launch_kwargs)
        ctx_kwargs: dict = {}
        if self.user_agent:
            ctx_kwargs["user_agent"] = self.user_agent
        if self.extra_headers:
            ctx_kwargs["extra_http_headers"] = self.extra_headers
        if self.storage_state and Path(self.storage_state).is_file():
            ctx_kwargs["storage_state"] = self.storage_state
        self._context = self._browser.new_context(**ctx_kwargs)
        self._context.set_default_timeout(self.timeout_ms)
        self._page = self._context.new_page()
        if isinstance(self.scope, dict):
            # Defense-in-depth: abort out-of-scope requests BEFORE they leave the browser (not
            # only after a navigation). The recording proxy enforces the same scope at transport.
            def _route(route):
                try:
                    u = str(route.request.url or "")
                    if u.startswith(("http://", "https://")) and not url_in_scope(u, self.scope):
                        self.blocked_urls.append(u)
                        route.abort()
                        return
                    route.continue_()
                except Exception:
                    try:
                        route.abort()
                    except Exception:
                        pass
            self._page.route("**/*", _route)
        return self

    def __exit__(self, *exc):
        for obj, method in ((self._context, "close"), (self._browser, "close")):
            try:
                if obj is not None:
                    getattr(obj, method)()
            except Exception:
                pass
        try:
            if self._pw is not None:
                self._pw.stop()
        except Exception:
            pass
        return False

    @property
    def current_url(self) -> str:
        try:
            return str(self._page.url or "")
        except Exception:
            return ""

    def goto(self, url: str):
        return self._page.goto(url, wait_until="domcontentloaded", timeout=self.timeout_ms)

    def fill(self, selector: str, value: str):
        return self._page.fill(selector, str(value))

    def click(self, selector: str):
        return self._page.click(selector)

    def wait(self, ms: int):
        return self._page.wait_for_timeout(int(ms))

    def expect_text(self, selector: str, text: str) -> bool:
        loc = self._page.locator(selector)
        return str(text) in str(loc.inner_text(timeout=self.timeout_ms))

    def evaluate(self, script: str):
        return self._page.evaluate(str(script))

    def screenshot(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self._page.screenshot(path=str(path), full_page=True)
        return path

    def content(self) -> str:
        return str(self._page.content())

    def save_storage_state(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self._context.storage_state(path=str(path))
        return path

    def reload(self):
        return self._page.reload(wait_until="domcontentloaded", timeout=self.timeout_ms)


def _load_evidence_capture(eng: Path):
    candidates = [
        Path(__file__).resolve().parents[2] / "scripts" / "evidence_capture.py",
        eng.resolve().parent.parent / "scripts" / "evidence_capture.py",
    ]
    for p in candidates:
        if p.is_file():
            import importlib.util
            scripts_dir = str(p.parent)
            if scripts_dir not in sys.path:
                sys.path.insert(0, scripts_dir)
            spec = importlib.util.spec_from_file_location("redstrike_evidence_capture", p)
            mod = importlib.util.module_from_spec(spec)
            sys.modules[spec.name] = mod
            spec.loader.exec_module(mod)
            return mod
    raise FileNotFoundError("scripts/evidence_capture.py not found")


def _write_manifest(art_dir: Path, manifest: dict) -> Path:
    art_dir.mkdir(parents=True, exist_ok=True)
    p = art_dir / "session_manifest.json"
    p.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return p


def _parse_id_header(raw: str | None) -> dict:
    if not raw:
        return {}
    name, sep, value = str(raw).partition(":")
    if not sep or not name.strip():
        return {}
    return {name.strip(): value.strip()}


def execute_plan(
    engagement_dir,
    plan: dict,
    *,
    finding_id: str | None = None,
    approve_state_change: bool = False,
    operator_takeover=None,
    backend_factory=None,
    env: dict | None = None,
    audit: bool = True,
) -> dict:
    """Execute a declarative browser plan against an engagement (fail-closed).

    ``backend_factory`` is injectable for offline tests: it receives the session config dict and
    returns a context-manager backend with goto/fill/click/wait/expect_text/evaluate/screenshot/
    content/current_url/save_storage_state/reload. Production uses ``PlaywrightBackend``.
    """
    eng = Path(engagement_dir).resolve()
    env = os.environ if env is None else env
    scope = _load_scope(eng)
    if not isinstance(scope, dict):
        return {"ok": False, "status": "scope-missing",
                "detail": "runtime/scope.json missing/unreadable -- refusing browser drive (fail-closed)"}
    if not isinstance(plan, dict):
        return {"ok": False, "status": "invalid-plan", "detail": "plan must be a JSON object"}
    actions = plan.get("actions")
    if not isinstance(actions, list):
        return {"ok": False, "status": "invalid-plan", "detail": "plan.actions must be a list"}
    for i, act in enumerate(actions):
        if not isinstance(act, dict) or str(act.get("op") or "").lower() not in _SAFE_OPS:
            return {"ok": False, "status": "invalid-plan",
                    "detail": f"action[{i}] has an unsupported op: {act!r}"}
        if str(act.get("op") or "").lower() in ("navigate", "goto"):
            if not url_in_scope(act.get("url") or plan.get("start_url") or "", scope):
                return {"ok": False, "status": "scope-denied",
                        "detail": f"navigation target is out of scope: {act.get('url')!r}"}
    start_url = plan.get("start_url")
    if start_url and not url_in_scope(start_url, scope):
        return {"ok": False, "status": "scope-denied",
                "detail": f"start_url is out of scope: {start_url!r}"}

    # Approval gate: state-changing plans/actions need an explicit approval BEFORE any browser opens.
    needs_approval = bool(plan.get("state_change")) or any(bool(a.get("state_change")) for a in actions)
    if needs_approval and not approve_state_change:
        return {"ok": False, "status": "approval-required",
                "detail": "plan includes a state-changing browser action; pass approve_state_change=True "
                          "(CLI --approve-state-change) after recording approval"}

    backend_name = plan.get("backend") or browser_backend.resolve(scope, env=env)
    if not backend_name:
        return {"ok": False, "status": "needs-browser", "floor": "human-capture",
                "detail": "no browser-drive backend configured (set enablements.browser_backend or "
                          "RS_BROWSER_BACKEND); degrade to the human/operator capture floor"}
    backend_name = str(backend_name)
    if backend_factory is None:
        if backend_name != "playwright":
            return {"ok": False, "status": "backend-unavailable", "backend": backend_name,
                    "detail": f"backend '{backend_name}' is an operator/MCP tool surface; the headless "
                              f"driver executes 'playwright' plans. Use the MCP/operator browser tool "
                              f"directly or configure enablements.browser_backend=playwright."}
        st = browser_backend.driver_status("playwright", env=env, scope=scope)
        if not st.get("available"):
            return {"ok": False, "status": "backend-unavailable", "backend": backend_name,
                    "detail": st.get("detail") or "playwright package not installed"}

    session_id = "bs-" + uuid.uuid4().hex[:10]
    art_dir = eng / SESSION_DIR_REL / session_id
    art_dir.mkdir(parents=True, exist_ok=True)
    manifest = {
        "session_id": session_id,
        "engagement": eng.name,
        "backend": backend_name,
        "started_at": _now_iso(),
        "finished_at": None,
        "status": "starting",
        "scope_checked": True,
        "approved_state_change": bool(approve_state_change),
        "needs_approval": needs_approval,
        "steps": [],
        "artifacts": [],
        "evidence": [],
        "finding": finding_id,
        "error": None,
    }
    takeover = operator_takeover or _default_takeover
    proxy = plan.get("proxy") or env.get("RS_PROXY") or env.get("HTTP_PROXY") or env.get("http_proxy")
    cookie_jar = plan.get("cookie_jar")
    if cookie_jar and not Path(cookie_jar).is_absolute():
        cookie_jar = str((eng / cookie_jar).resolve())
    user_agent = plan.get("user_agent") or env.get("RS_USER_AGENT")
    extra_headers = dict(plan.get("extra_headers") or {})
    extra_headers.update(_parse_id_header(env.get("RS_ID_HEADER")))
    storage_state = str(cookie_jar) if cookie_jar and str(cookie_jar).endswith(".json") else None
    cfg = {
        "headless": bool(plan.get("headless", True)),
        "proxy": proxy,
        "user_agent": user_agent,
        "extra_headers": extra_headers or None,
        "storage_state": storage_state,
        "timeout_ms": int(plan.get("timeout_ms", 30000)),
        "art_dir": str(art_dir),
        "session_id": session_id,
        "scope": scope,
    }
    if backend_factory is not None:
        factory = backend_factory
    else:
        def factory(c):
            return PlaywrightBackend(
                headless=c.get("headless", True), proxy=c.get("proxy"),
                user_agent=c.get("user_agent"), extra_headers=c.get("extra_headers"),
                storage_state=c.get("storage_state"), timeout_ms=c.get("timeout_ms", 30000),
                scope=c.get("scope"),
            )

    def _record(op, status="ok", **extra):
        row = {"op": op, "status": status, "ts": _now_iso()}
        row.update(extra)
        manifest["steps"].append(row)

    try:
        with factory(cfg) as backend:
            # optional plan-level takeover before any state-changing action / login
            t_reason = plan.get("takeover_before")
            if t_reason:
                if not takeover(str(t_reason)):
                    manifest["status"] = "operator-declined"
                    manifest["error"] = "operator declined/takeover unavailable"
                    manifest["finished_at"] = _now_iso()
                    p = _write_manifest(art_dir, manifest)
                    return {"ok": False, "status": "operator-declined", "session_id": session_id,
                            "manifest": str(p), "detail": manifest["error"]}
                _record("operator_takeover", reason=str(t_reason))
            if start_url:
                backend.goto(start_url)
                cur = str(getattr(backend, "current_url", "") or "")
                if cur and not url_in_scope(cur, scope):
                    raise RuntimeError(f"post-navigation URL left scope: {cur}")
                _record("navigate", url=start_url)
            for act in actions:
                op = str(act.get("op") or "").lower()
                if act.get("operator_takeover"):
                    reason = str(act.get("operator_takeover"))
                    if not takeover(reason):
                        manifest["status"] = "operator-declined"
                        manifest["error"] = "operator declined/takeover unavailable"
                        manifest["finished_at"] = _now_iso()
                        p = _write_manifest(art_dir, manifest)
                        return {"ok": False, "status": "operator-declined", "session_id": session_id,
                                "manifest": str(p), "detail": manifest["error"]}
                    _record("operator_takeover", reason=reason)
                if op in ("navigate", "goto"):
                    target = act.get("url") or start_url
                    if not url_in_scope(target, scope):
                        raise RuntimeError(f"navigation target is out of scope: {target!r}")
                    backend.goto(target)
                    cur = str(getattr(backend, "current_url", "") or "")
                    if cur and not url_in_scope(cur, scope):
                        raise RuntimeError(f"post-navigation URL left scope: {cur}")
                    _record("navigate", url=target)
                elif op == "fill":
                    backend.fill(str(act.get("selector") or ""), str(act.get("value") or ""))
                    _record("fill", selector=act.get("selector"))
                elif op == "click":
                    backend.click(str(act.get("selector") or ""))
                    _record("click", selector=act.get("selector"),
                            state_change=bool(act.get("state_change")))
                elif op == "wait":
                    backend.wait(int(act.get("ms", 0)))
                    _record("wait", ms=int(act.get("ms", 0)))
                elif op == "sleep":
                    backend.wait(int(float(act.get("seconds", 0)) * 1000))
                    _record("sleep", seconds=act.get("seconds"))
                elif op == "expect_text":
                    ok = bool(backend.expect_text(str(act.get("selector") or "body"),
                                                  str(act.get("text") or "")))
                    _record("expect_text", ok=ok, text=act.get("text"))
                    if not ok:
                        raise RuntimeError(f"expect_text failed: {act.get('text')!r}")
                elif op == "evaluate":
                    val = backend.evaluate(str(act.get("script") or "null"))
                    _record("evaluate", result=str(val)[:500])
                elif op == "reload":
                    backend.reload()
                    _record("reload")
                elif op == "screenshot":
                    name = _safe_name(act.get("name") or "screenshot.png", "screenshot.png")
                    if not Path(name).suffix:
                        name += ".png"
                    out = backend.screenshot(art_dir / name)
                    rel = str(Path(out).resolve().relative_to(eng)) if out else f"{SESSION_DIR_REL}/{session_id}/{name}"
                    manifest["artifacts"].append(rel)
                    _record("screenshot", path=rel)
                elif op == "dom_capture":
                    name = _safe_name(act.get("name") or "dom.html", "dom.html")
                    if not Path(name).suffix:
                        name += ".html"
                    out = art_dir / name
                    out.parent.mkdir(parents=True, exist_ok=True)
                    html = backend.content()
                    out.write_text(str(html), encoding="utf-8")
                    rel = str(out.resolve().relative_to(eng))
                    manifest["artifacts"].append(rel)
                    ev_obj = None
                    if finding_id:
                        cur_url = str(getattr(backend, "current_url", "") or start_url or "")
                        parts = urlsplit(cur_url)
                        try:
                            ec = _load_evidence_capture(eng)
                            ev_obj = ec.capture(
                                str(eng), str(finding_id), "dom_capture",
                                content=str(html), filename=name,
                                req_method="GET", req_host=parts.hostname or "",
                                req_path=(parts.path or "/") + (("?" + parts.query) if parts.query else ""),
                                outcome="success", actor="browser-driver",
                            )
                            manifest["evidence"].append(ev_obj)
                        except Exception as e:
                            manifest["error"] = f"evidence capture failed: {type(e).__name__}: {e}"
                            raise
                    _record("dom_capture", path=rel, evidence=(ev_obj or {}).get("ref"))
                elif op == "save_cookie_jar":
                    target = act.get("path") or cookie_jar or str(eng / "auth" / "storage_state.json")
                    tp = Path(target)
                    if not tp.is_absolute():
                        tp = eng / tp
                    backend.save_storage_state(tp)
                    _record("save_cookie_jar", path=str(tp))
            if cookie_jar:
                try:
                    backend.save_storage_state(Path(cookie_jar))
                    manifest.setdefault("artifacts", []).append(str(cookie_jar))
                except Exception:
                    pass
            blocked = list(getattr(backend, "blocked_urls", []) or [])
            if blocked:
                manifest["blocked_requests"] = blocked
                _record("scope_blocked_requests", urls=blocked)
        manifest["status"] = "success"
        manifest["finished_at"] = _now_iso()
        p = _write_manifest(art_dir, manifest)
        if audit:
            try:
                from . import audit as auditmod
                auditmod.append_line(eng / "runtime" / "audit.jsonl", auditmod.redact_text(json.dumps({
                    "ts": _now_iso(), "action": "browser-drive", "session_id": session_id,
                    "backend": backend_name, "status": "success",
                    "steps": len(manifest["steps"]), "evidence": len(manifest["evidence"]),
                }) + "\n"))
            except Exception:
                pass
        return {"ok": True, "status": "success", "session_id": session_id,
                "manifest": str(p), "artifacts": manifest["artifacts"],
                "evidence": manifest["evidence"]}
    except Exception as e:  # noqa: BLE001 -- always record an honest failed session manifest
        manifest["status"] = "failed"
        manifest["error"] = f"{type(e).__name__}: {e}"
        manifest["finished_at"] = _now_iso()
        p = _write_manifest(art_dir, manifest)
        return {"ok": False, "status": "failed", "session_id": session_id,
                "manifest": str(p), "detail": manifest["error"],
                "error": manifest["error"]}
