#!/usr/bin/env python3
"""Redstrike scope gate — opencode bridge.

opencode (v2+) has no PreToolUse hook that reliably blocks; its load-bearing dynamic
deny path is a plugin `ctx.permission.hook("evaluate", ...)` callback. That callback is
TypeScript/JavaScript, but Redstrike's real gate logic lives in `scope_gate.py` (Python,
stdlib-only) and must stay the single source of truth. So the rendered opencode plugin
shells out to THIS script once per tool call, and we reuse `scope_gate.evaluate()`
verbatim — only the I/O envelope changes.

Protocol (plugin <-> this script), all on stdio, exit code always 0:
  stdin : one JSON object  {"action","resources":[...],"agent","cwd"}  (opencode's
          PermissionEvaluation, trimmed) — `resources` carries the path / URL / command.
  stdout: one JSON object  {"decision":"deny"|"defer"|"pass","message": "..."}
          The plugin maps decision -> opencode effect: deny->deny; pass->leave as-is;
          defer->"ask" interactively, or "deny" under --auto (RS_OPENCODE_AUTO=1).

Fail closed: a missing scope record, an unmapped network-capable action, or ANY internal
error yields a deny (mirrors scope_gate.main()). opencode additionally fails closed on a
thrown hook (verified on v2.5.1), so a crash of this bridge also denies — defence in depth.

Usage (wired by OpencodeEngine into the rendered plugin):
  python opencode_scope_gate.py --scope <engagement>/runtime/scope.json \
      [--policy ... --approvals ... --defer]  < evaluation.json
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

# Reuse the REAL gate: same decision logic, loaders and scope projection as the
# Claude Code PreToolUse hook. Supports both `python -m` and direct-script execution.
try:
    from .scope_gate import (  # type: ignore
        evaluate,
        protected_paths,
        _load_approvals,
        _load_bash_allow,
        _load_always_defer,
        _load_grants,
    )
except ImportError:  # run as a plain script (no package context)
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from scope_gate import (  # type: ignore
        evaluate,
        protected_paths,
        _load_approvals,
        _load_bash_allow,
        _load_always_defer,
        _load_grants,
    )


# opencode action -> the Claude-shaped (tool_name, tool_input) that scope_gate.evaluate
# understands. Only the keys evaluate() reads are synthesised.
#   - network / mutating / write actions get the REAL evaluate() treatment
#   - read-only local actions pass (evaluate() would pass them too)
#   - an unknown action is treated as needing sign-off (defer), never silently allowed
_GATED = {
    "webfetch": ("WebFetch", "url"),
    "shell": ("Bash", "command"),
    "edit": ("Write", "file_path"),
    "write": ("Write", "file_path"),
    "patch": ("Write", "file_path"),
}
_BENIGN = frozenset({
    "read", "grep", "glob", "list", "ls", "tree",
    "todowrite", "todoread", "question", "skill", "subagent",
    "task", "websearch", "external_directory",
})


def _result(decision: str, message: str = "") -> int:
    sys.stdout.write(json.dumps({"decision": decision, "message": message}))
    return 0


def _has_token(text: str, name: str) -> bool:
    """Whole-segment match of an allowlisted server name inside an action/resource string."""
    if not name:
        return False
    return re.search(r"(?:^|[^a-z0-9])" + re.escape(name.lower()) + r"(?:[^a-z0-9]|$)",
                     str(text or "").lower()) is not None


def _allowed_mcp_server(action: str, resources, scope) -> str | None:
    """Return the allowlisted mcp_servers name this MCP action targets, else None.

    `scope.mcp_servers` is the sanitized operator allowlist from scope.yaml (mcp_wiring.py).
    An MCP action is only considered when it names a declared server as a whole segment/token;
    everything else stays deny-all. The returned name is fed into a synthetic
    mcp__<server>__tool call so the shared scope gate scans the call's resources/inputs for
    out-of-scope hosts (fail-closed, same as every other tool).
    """
    allowed = [str(k) for k in ((scope or {}).get("mcp_servers") or {}).keys() if str(k).strip()]
    if not allowed:
        return None
    a = (action or "").lower()
    for name in allowed:
        if _has_token(a, name):
            return name
    if a in ("mcp", "mcp.use", "mcp.tool", "mcp.call") and resources:
        first = resources[0] if isinstance(resources, (list, tuple)) and resources else (
            resources if isinstance(resources, str) else "")
        for name in allowed:
            if _has_token(str(first), name):
                return name
    return None


def _map_action(action: str, resources, scope=None):
    """opencode (action, resources) -> (tool_name, tool_input) | None (= let caller pass)."""
    res0 = ""
    if isinstance(resources, (list, tuple)) and resources:
        res0 = str(resources[0])
    elif isinstance(resources, str):
        res0 = resources
    a = (action or "").lower()
    if a == "mcp" or a.startswith("mcp.") or a.startswith("mcp_"):
        # MCP is deny-all by default. When the operator declared mcp_servers, ONLY actions naming
        # a declared server are allowed through -- and then only via the shared scope gate (which
        # scans the call's inputs/resources for out-of-scope hosts). No ambient server can pass.
        server = _allowed_mcp_server(action, resources, scope)
        if server:
            return f"mcp__{server}__tool", {"resources": resources}
        return "__DENY__", {"_action": a, "_resource": res0}
    if a in _GATED:
        tool_name, key = _GATED[a]
        return tool_name, {key: res0}
    if a in _BENIGN:
        return None  # read-only / local: pass
    # Unknown action (a plugin tool, a future built-in): do not silently allow a possibly
    # network-capable tool — hand it to the operator (defer).
    return "__UNKNOWN__", {"_action": a, "_resource": res0}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(add_help=False)
    ap.add_argument("--scope", required=True)
    ap.add_argument("--policy", default=None)
    ap.add_argument("--approvals", default=None)
    ap.add_argument("--defer", action="store_true")
    args, _ = ap.parse_known_args(argv)

    try:
        payload = json.loads(sys.stdin.read() or "{}")
    except Exception:
        return _result("deny", "scope-gate(opencode): unreadable evaluation payload — failing closed")

    action = payload.get("action", "")
    resources = payload.get("resources", [])
    cwd = Path(payload.get("cwd") or ".")

    scope_file = Path(args.scope) if args.scope else None
    if not scope_file or not scope_file.is_file():
        return _result("deny", "scope-gate(opencode): scope record unavailable (runtime/scope.json "
                               "missing) -- refusing tool call")
    try:
        scope = json.loads(scope_file.read_text(encoding="utf-8"))
    except Exception as e:  # fail closed on any internal error (mirrors scope_gate.main)
        return _result("deny", f"scope-gate(opencode): scope record unreadable ({type(e).__name__}) -- "
                               f"failing closed")

    mapped = _map_action(action, resources, scope)
    if mapped is None:
        return _result("pass")
    tool_name, tool_input = mapped
    if tool_name == "__DENY__":
        return _result("deny", "scope-gate(opencode): MCP tool use is disabled/not allowlisted for "
                               "this engagement (isolated) -- failing closed")
    if tool_name == "__UNKNOWN__":
        return _result("defer", f"scope-gate(opencode): unrecognised action '{action}' needs "
                                f"operator sign-off")

    try:
        decision = evaluate(
            tool_name, tool_input, scope, protected_paths(scope_file), cwd,
            defer=args.defer,
            bash_allow=_load_bash_allow(args.policy),
            approvals=_load_approvals(args.approvals),
            always_defer=frozenset(_load_always_defer(args.policy)),
            grants=_load_grants(args.approvals),
        )
    except Exception as e:  # fail closed on any internal error (mirrors scope_gate.main)
        return _result("deny", f"scope-gate(opencode): internal error ({type(e).__name__}) -- "
                               f"failing closed")

    return _result(decision.get("decision", "deny"), decision.get("reason", ""))


if __name__ == "__main__":
    raise SystemExit(main())
