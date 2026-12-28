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


# Launch actions. ROUTE_CONTAINER = run the engagement in the hardened Kali Docker container (the
# auto-isolation path when there is no live OS sandbox and the host is not Linux, e.g. native Windows).
PROCEED = "proceed"
REFUSE = "refuse"
OVERRIDE = "override"
ROUTE_CONTAINER = "route_container"


@dataclass
class ContainmentDecision:
    action: str          # PROCEED | REFUSE | OVERRIDE | ROUTE_CONTAINER
    message: str = ""
    source: str = ""     # which requirement/tier drove this decision (for the audit override record)


def plan_launch(scope, *, autonomous: bool, sandbox_ok: bool, on_linux: bool, docker_ok: bool,
                in_container: bool, allow_no_sandbox: bool, dry_run: bool = False,
                sandbox_detail: str = "") -> ContainmentDecision:
    """The launch-containment decision — a 3-tier isolation policy: live OS sandbox → Docker → warn+run.

    Order (pure apart from ``require_confinement``'s env read):
      1. INTERACTIVE → PROCEED (warn-only, unchanged — the native prompt loop owns approvals).
      2. require_confinement (scope opt-in / ``REDSTRIKE_REQUIRE_SANDBOX=1``) + OS sandbox NOT live →
         REFUSE unless ``--allow-no-sandbox`` (→ OVERRIDE). This STRONG opt-in is unchanged: the hardened
         Docker container does not substitute for the required OS network-confinement boundary (its egress
         is a host-firewall concern), so a require_confinement engagement still refuses rather than routing.
      3. OS sandbox LIVE (WSL2/Linux with bwrap+socat) → PROCEED (confined).
      4. ``--dry-run`` → PROCEED (print the local plan; never launch a container for a dry run).
      5. already INSIDE the container → PROCEED (the container is the boundary; the warning still prints).
      6. on a Linux host (WSL2 or native Linux) → PROCEED (run locally; the fix is to install bwrap+socat
         for the OS sandbox, not to nest a container).
      7. NOT Linux (native Windows / macOS) with Docker available → ROUTE_CONTAINER (run the engagement in
         the hardened Kali image — so a Windows operator needs only Docker Desktop, not a WSL2/Linux setup).
      8. NOT Linux, no Docker → PROCEED (run unconfined; the caller prints a LOUD warning — the scope gate
         is the only boundary).

    Never returns OVERRIDE without the operator having passed ``--allow-no-sandbox`` — the gate only ever
    ADDS safety and never auto-approves."""
    if not autonomous:
        return ContainmentDecision(PROCEED)                      # interactive stays warn-only
    if require_confinement(scope) and not sandbox_ok:            # strong opt-in, NOT dry-run-exempt
        src = require_source(scope)
        if allow_no_sandbox:
            return ContainmentDecision(OVERRIDE, source=src)
        return ContainmentDecision(
            REFUSE,
            "OS network confinement is REQUIRED for this engagement (require_confinement) but is NOT live "
            f"on this host: {sandbox_detail}",
            source=src,
        )
    if sandbox_ok:
        return ContainmentDecision(PROCEED)                      # tier 1: confined on WSL2/Linux
    if dry_run:
        return ContainmentDecision(PROCEED)                      # a dry run prints the local plan, never routes
    if in_container:
        return ContainmentDecision(PROCEED, source="in-container")
    if on_linux:
        return ContainmentDecision(PROCEED, source="linux:no-os-sandbox")   # install bwrap+socat
    if docker_ok:
        return ContainmentDecision(ROUTE_CONTAINER, source="no-os-sandbox:route-docker")
    return ContainmentDecision(PROCEED, source="no-os-sandbox:unconfined")  # tier 3: warn + run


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
