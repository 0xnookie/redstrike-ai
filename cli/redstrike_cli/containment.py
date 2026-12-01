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


def evaluate(scope, *, autonomous: bool, sandbox_ok: bool, sandbox_detail: str,
             allow_no_sandbox: bool) -> ContainmentDecision:
    """The fail-closed containment decision. It engages ONLY for an autonomous run that requires
    confinement on a host where it is not live:

      * interactive, OR requirement off, OR confinement live  -> ``proceed`` (warn-only, unchanged)
      * requirement on + autonomous + confinement NOT live:
          - ``allow_no_sandbox`` False -> ``refuse`` (caller exits non-zero; message names what's missing)
          - ``allow_no_sandbox`` True  -> ``override`` (caller records the override, then proceeds)

    Pure apart from ``require_confinement``'s env read. It never returns ``override`` without the operator
    having passed ``--allow-no-sandbox`` — so the gate can only ADD safety, never auto-approve."""
    if not autonomous:
        return ContainmentDecision("proceed")           # interactive stays warn-only
    if not require_confinement(scope):
        return ContainmentDecision("proceed")           # default (no require flag) — unchanged
    if sandbox_ok:
        return ContainmentDecision("proceed")           # confinement live — nothing to enforce
    if allow_no_sandbox:
        return ContainmentDecision("override")          # explicit operator override -> record + proceed
    return ContainmentDecision(
        "refuse",
        "OS network confinement is REQUIRED for this engagement (require_confinement) but is NOT live "
        f"on this host: {sandbox_detail}",
    )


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
