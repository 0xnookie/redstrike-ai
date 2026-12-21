"""Governed MCP wiring across engines (P1.5).

The operator declares the ONLY MCP servers an engagement may use in scope.yaml::

    mcp_servers:
      caido:
        command: caido-mcp
        args: ["--stdio"]
        env: {CAIDO_TOKEN: "..."}        # optional
      remote-tool:
        type: http
        url: https://mcp.example/mcp
        headers: {Authorization: "Bearer ..."}

``scope.normalize_mcp_servers`` sanitizes that block into the scope projection. This module is the
single engine-neutral translation layer: each engine renders the SAME allowlist in its own
config format -- never an ambient/global config, and never a server the operator did not declare.

  * Claude Code: ``{"mcpServers": {...}}`` written to runtime/mcp-governed.json and passed with
    ``--strict-mcp-config`` by ``launch.prepare_runtime``.
  * opencode: the ``mcp.servers`` block in the engagement's opencode.jsonc + the static policy
    backstop (deny-all only when the allowlist is empty). The plugin bridge additionally
    allowlists MCP actions to the declared server names and runs the shared scope gate over their
    inputs -- so an allowlisted server is reachable WITHOUT reopening ambient MCP.
  * Codex stays fail-closed (no MCP) until its gating parity lands.

Stdlib-only; pure functions over the scope projection.
"""
from __future__ import annotations

from . import scope as scopemod


def governed_servers(scope_or_proj: dict | None) -> dict:
    """Sanitized allowlist of MCP servers from a scope projection ({} when absent/invalid)."""
    if not isinstance(scope_or_proj, dict):
        return {}
    raw = scope_or_proj.get("mcp_servers")
    if not isinstance(raw, dict):
        return {}
    return scopemod.normalize_mcp_servers(raw)


def governed_names(scope_or_proj: dict | None) -> list[str]:
    return sorted(governed_servers(scope_or_proj))


def claude_config(scope_or_proj: dict | None) -> dict:
    """Claude Code --mcp-config shape for the declared allowlist."""
    return {"mcpServers": governed_servers(scope_or_proj)}


def opencode_servers(scope_or_proj: dict | None) -> dict:
    """Translate the allowlist to opencode's ``mcp.servers`` entry shape.

    stdio entries -> {type:"local", command:[command,*args], enabled:true, environment?}
    http entries  -> {type:"remote", url:..., enabled:true, headers?}
    """
    out: dict = {}
    for name, spec in governed_servers(scope_or_proj).items():
        if spec.get("command"):
            entry = {
                "type": "local",
                "command": [str(spec["command"])] + [str(a) for a in (spec.get("args") or [])],
                "enabled": True,
            }
            env = spec.get("env")
            if isinstance(env, dict) and env:
                entry["environment"] = {str(k): str(v) for k, v in env.items()}
            out[name] = entry
        elif spec.get("url"):
            entry = {"type": "remote", "url": str(spec["url"]), "enabled": True}
            headers = spec.get("headers")
            if isinstance(headers, dict) and headers:
                entry["headers"] = {str(k): str(v) for k, v in headers.items()}
            out[name] = entry
    return out


def opencode_config(scope_or_proj: dict | None) -> dict:
    """opencode.jsonc ``mcp`` section."""
    return {"servers": opencode_servers(scope_or_proj)}


def opencode_policies(scope_or_proj: dict | None) -> list[dict]:
    """Static policy backstop for opencode.

    With NO declared servers this emits the deny-all ``mcp.use`` hard-deny (plus destructive-shell
    guards) -- byte-compatible with the pre-allowlist isolation. With a declared allowlist the
    static deny-all is omitted (otherwise it would block the allowed servers); the plugin bridge
    now enforces the allowlist dynamically and still runs the shared scope gate on each call.
    """
    policies: list[dict] = []
    if not governed_servers(scope_or_proj):
        policies.append({"action": "mcp.use", "resource": "*", "effect": "deny"})
    policies.extend([
        {"action": "tool.use", "resource": "shell:rm -rf *", "effect": "deny"},
        {"action": "tool.use", "resource": "shell:sudo *", "effect": "deny"},
    ])
    return policies


def describe(scope_or_proj: dict | None) -> dict:
    """Non-secret wiring summary for doctor/CLI/tests."""
    servers = governed_servers(scope_or_proj)
    return {
        "governed": sorted(servers),
        "count": len(servers),
        "mcp_enabled": bool(servers),
        "claude": "runtime/mcp-governed.json (--strict-mcp-config)" if servers else "runtime/mcp-none.json (isolated)",
        "opencode": "allowlisted servers + plugin scope-gate allowlist" if servers else "deny-all (isolated)",
        "codex": "disabled (fail-closed adapter)",
    }
