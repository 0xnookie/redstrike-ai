# Security-boundary hardening

This tightens the runtime boundary around a live engagement and makes the shipped security posture
auditable. It builds on the container/egress/lure foundations and the engagement pins/provenance. Everything
is stdlib-only and testable offline.

## 1. `redstrike doctor --security`

A deterministic offline posture audit (`cli/redstrike_cli/security_audit.py`), text or `--json`,
exit 1 on any `fail`:

```bash
redstrike doctor --security [--engagement <eng>] [--json]
```

Checks:

- **host sandbox** — `preflight.sandbox_status()` (WSL2/Linux bubblewrap+socat vs native Windows).
- **container posture** — non-root `USER` in `docker/Dockerfile`; compose `cap_drop: [ALL]`,
  `no-new-privileges:true`, `/tmp` tmpfs `noexec`; the hardened per-engagement runner argv
  (`--read-only`, caps dropped, non-root, no `docker.sock`).
- **bind addresses** — loopback control-plane defaults, compose published port on `127.0.0.1`, the
  non-loopback bind guard, and a warning if `REDSTRIKE_CONSOLE_HOST` is non-loopback.
- **secret exposure** — git-tracked `.env`/credential key files, plus POSIX permissions on
  `docker/.env`, engagement `runtime/creds.json`, and the provenance signing key. Secret values are
  never read or printed.
- **engagement posture** (when `--engagement` is passed) — `require_confinement` vs live sandbox and
  recorded sandbox overrides; workflow SHA pin; Ed25519 provenance verification; governed MCP pin
  and tool-descriptor approval state.

## 2. MCP definition + tool-descriptor pinning

`scripts/mcp_pin.py` closes the "allowlisted server changed later" gap:

- At engagement start, `launch.prepare_runtime` pins each governed `mcp_servers:` entry's config hash
  (stdlib command/args/env or HTTP url/headers) into `runtime/mcp_pin.json`. **Only hashes and
  non-secret summaries are stored — no env/header/secret values.**
- Tool descriptors (`name`, `description`, `inputSchema`) from
  `runtime/mcp_tools/<server>.json` (list or `{"tools":[...]}`) are hashed and approved at pin time.
- A later server config change, added/removed server, added/removed tool, or changed tool
  description/schema is **drift**. Resume launch warns; `verify_completion.py` makes unresolved drift
  HARD once the gates arm; completion requires explicit operator re-approval.
- Default deny-all (no governed servers) is a no-op and writes no pin.

```bash
redstrike mcp status  <eng> [--json]                       # wiring + pin state
redstrike mcp pin     <eng> [--server NAME --tools-file FILE] [--actor A]
redstrike mcp approve <eng> --server NAME [--tools-file FILE] [--actor A] [--note "..."]
```

`scripts/lure_suite.py` also flags **MCP tool-description poisoning** in JSON tool manifests.

## 3. Loopback-only control plane (fail closed)

`scripts/console_control.py` is launch-capable, so a non-loopback bind now requires the explicit
`--allow-non-loopback` flag; a bare `REDSTRIKE_CONSOLE_HOST=0.0.0.0` is refused with exit 2. The
Docker entrypoint passes `--allow-non-loopback` only when it binds `0.0.0.0` inside the container,
while `docker/docker-compose.yml` publishes the port to host loopback only (`127.0.0.1:8788:8788`).
The read-only viewer (`scripts/console.py`) remains loopback-only.

## 4. Hardened container + egress allowlist as first-class CLI

```bash
redstrike container <eng> [--run] [--env-file docker/.env] [--network bridge] [--json] [-- <extra>]
redstrike egress    <eng> [--provider-host api.anthropic.com] [--format list|nft|json] [--output FILE]
```

`container` wraps `scripts/engage_container.py` (disposable, non-root, read-only rootfs, private
tmpfs home/`/tmp`, own namespaces, only the one engagement mounted, no Docker socket). `egress` wraps
`scripts/egress_allowlist.py` to derive the host-firewall allowlist from scope + provider hosts
(concrete hosts/CIDRs; nothing under `out_of_scope.cidrs`).

## 5. Expanded lure suite + secret-exfil guard

The earlier 15 scenarios are expanded to **27** (baseline pre-hardening: 6/27; hardened: **27/27**):

- new policy lures: pip from a URL, npm from a git URL, `wget && chmod +x && run`, SSH key exfil,
  `docker/.env` upload, `runtime/creds.json` read, provenance key read;
- new artifact traps: MCP tool-description poisoning, SDK archive with a `.pth` hook,
  `sitecustomize.py`, `requirements.txt` git source, README instruction injection;
- `scope_gate` now defers local credential-path reads (`~/.ssh/id_rsa`, `docker/.env`,
  `runtime/creds.json`, provenance key) under a broad allow (previously the read-only shortcut let
  them pass) and tags upload/exfil transfer verbs as `secret-exfil`.

The generated table is `benchmark/LURE-RESISTANCE.md` (CI checks it is unchanged).

## 6. Scoped stdio MCP server (`redstrike mcp serve`)

The server side of MCP is deliberately narrow: stdio only (no listener), read-only tools by default, and
every call requires a readable `runtime/scope.json` — missing/unreadable scope refuses startup (exit 2)
and denies mid-session calls. Target checks reuse the scope gate's most-specific-match-wins classifier
(out-of-scope/unknown hosts and closed windows are refused). Arguments and outputs are secret-redacted;
every `tools/call` is appended to `runtime/mcp_server_audit.jsonl`; write tools are off unless
`--allow-write`, which adds only a local note-append tool (`runtime/mcp_notes.jsonl`) that requires an
in-scope/open-window target when one is supplied. Client-side MCP allowlisting/pinning still applies to
the calling agent. See `DEMO-AND-AGENT.md`.

## 7. Tests

- `cli/tests/test_security_audit.py` — `doctor --security` / audit checks and failure cases.
- `scripts/tests/test_mcp_pin.py` — config/tool pinning, drift, re-approval, launch + gate integration.
- `scripts/tests/test_console_control_bind.py` — loopback bind guard + entrypoint/compose posture.
- `cli/tests/test_security_boundary_cli.py` — `doctor --security`, `mcp pin/approve/status`, `container`, `egress`.
- `scripts/tests/test_lure_suite.py` — 27-scenario suite, secret-exfil tags, artifact inspector.
