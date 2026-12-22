"""Fail-closed containment preflight for AUTONOMOUS runs.

`preflight.sandbox_status()` DETECTS whether OS-level network confinement is live on this host; this
module turns that detection into an opt-in, auditable LAUNCH GATE. When an engagement requires
confinement (`scope.rules.require_confinement`, or `REDSTRIKE_REQUIRE_SANDBOX=1`) and it is NOT live, an
autonomous launch is REFUSED unless the operator records an explicit `--allow-no-sandbox` override — a
timestamped record written into `runtime/`, so "we ran without confinement" is on the engagement record.

This can only ADD safety: it never weakens a gate and never auto-approves. The override is the ONLY
escape, and it is explicit + audited. DEFAULT (no require flag) is warn-only — byte-identical to before.
INTERACTIVE mode stays warn-only (only the autonomous path consults `evaluate`).
"""
from __future__ import annotations

import datetime as _dt
import json
import os
from dataclasses import dataclass
from pathlib import Path

REQUIRE_SANDBOX_ENV = "REDSTRIKE_REQUIRE_SANDBOX"
OVERRIDE_REL = "sandbox_override.json"   # written under the engagement's runtime/
_TRUEY = ("1", "true", "yes", "on")


def _now_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat()


def _env_require() -> bool:
    return os.environ.get(REQUIRE_SANDBOX_ENV, "").strip().lower() in _TRUEY


def require_confinement(scope) -> bool:
    """Is OS-level network confinement REQUIRED for this run? True when the engagement opts in (the
    scope projection's top-level ``require_confinement``, or its ``rules.require_confinement``), or the
    operator sets ``REDSTRIKE_REQUIRE_SANDBOX=1``. Default False => warn-only, unchanged. The only
    impurity is the env read."""
    if _env_require():
        return True
    scope = scope or {}
    if scope.get("require_confinement") is True:
        return True
    rules = scope.get("rules") or {}
    return bool(rules.get("require_confinement"))


def require_source(scope) -> str:
    """Which opt-in turned the requirement on, for the audit record (env override wins)."""
    if _env_require():
        return f"{REQUIRE_SANDBOX_ENV}=1 (env override)"
    return "scope.rules.require_confinement"


@dataclass
class ContainmentDecision:
    action: str          # "proceed" | "refuse" | "override"
    message: str = ""
    source: str = ""     # which requirement forced this decision (for the audit override record)


def evaluate(scope, *, autonomous: bool, sandbox_ok: bool, sandbox_detail: str,
             allow_no_sandbox: bool, native_windows: bool = False,
             dry_run: bool = False) -> ContainmentDecision:
    """The fail-closed containment decision.

    Explicit requirement path (unchanged): an autonomous run that requires confinement
    (``scope.rules.require_confinement`` / ``REDSTRIKE_REQUIRE_SANDBOX=1``) on a host where OS network
    confinement is NOT live is REFUSED unless the operator passes ``--allow-no-sandbox`` (which records a
    timestamped override and proceeds).

    Native-Windows default: native Windows has NO OS sandbox at all. A REAL autonomous launch
    (not ``--dry-run``) on native Windows therefore fails closed by default even without the opt-in
    require flag -- run in WSL2/Linux or the hardened Docker image, or pass ``--allow-no-sandbox`` to
    record an audited override. Dry-run and interactive stay unchanged.

    Pure apart from ``require_confinement``'s env read. Never returns ``override`` without the operator
    having passed ``--allow-no-sandbox`` -- the gate only ADDS safety, never auto-approves."""
    if not autonomous:
        return ContainmentDecision("proceed")           # interactive stays warn-only
    if require_confinement(scope):
        src = require_source(scope)
        if sandbox_ok:
            return ContainmentDecision("proceed")       # confinement live -- nothing to enforce
        if allow_no_sandbox:
            return ContainmentDecision("override", source=src)
        return ContainmentDecision(
            "refuse",
            "OS network confinement is REQUIRED for this engagement (require_confinement) but is NOT live "
            f"on this host: {sandbox_detail}",
            source=src,
        )
    # Native Windows: native Windows has no OS sandbox. Fail closed on a real (non-dry-run) autonomous launch.
    if native_windows and not sandbox_ok and not dry_run:
        src = "native-windows:no-os-sandbox"
        if allow_no_sandbox:
            return ContainmentDecision("override", source=src)
        return ContainmentDecision(
            "refuse",
            "native Windows has NO OS sandbox (no network confinement boundary); autonomous runs execute "
            "unconfined here unless you run in WSL2/Linux or the hardened Docker container, or pass "
            f"--allow-no-sandbox to record an audited override. Detail: {sandbox_detail}",
            source=src,
        )
    return ContainmentDecision("proceed")               # default on sandboxed hosts -- unchanged


def record_override(runtime_dir, *, operator: str = "", sandbox_detail: str = "",
                    source: str = "") -> Path:
    """Record a timestamped operator override of the fail-closed containment preflight into
    ``runtime/sandbox_override.json`` (append-only history — mirrors the approvals grant-record idiom), so
    "this autonomous run proceeded WITHOUT OS network confinement, by explicit operator choice" is on the
    engagement record. Returns the path written."""
    runtime_dir = Path(runtime_dir)
    runtime_dir.mkdir(parents=True, exist_ok=True)
    path = runtime_dir / OVERRIDE_REL
    try:
        history = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(history, list):
            history = [history]
    except Exception:
        history = []
    history.append({
        "overridden_at": _now_iso(),
        "operator": operator,
        "flag": "--allow-no-sandbox",
        "require_source": source,
        "sandbox_status": sandbox_detail,
        "confinement": "OFF",
        "note": ("autonomous run proceeded WITHOUT OS network confinement by explicit operator "
                 "override; the input-matching scope gate was the only boundary"),
    })
    path.write_text(json.dumps(history, indent=2) + "\n", encoding="utf-8")
    return path
