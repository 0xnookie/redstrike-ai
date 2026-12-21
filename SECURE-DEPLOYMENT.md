# Secure deployment guide

How to run Redstrike AI with the P1.1 + P3 hardening enabled. Order: pick a host, build/pull the image,
create a scoped engagement, derive the egress allowlist, launch one disposable per-engagement
container, then verify provenance/evidence at close. `redstrike doctor --security` audits the shipped
posture (sandbox, container flags, loopback binds, secret exposure, and the engagement's pins /
provenance / MCP state) at any point.

## 1. Host choice

| Host | Autonomous runs | Notes |
|---|---|---|
| Linux (or Windows + WSL2) | **Recommended** — OS sandbox (bubblewrap + socat) live | Scope-derived network allowlist enforced by the engine plus scope-gate hook. |
| Hardened Docker container | **Recommended** — per-engagement disposable container | See §4. Non-root, read-only rootfs, private tmpfs home/`/tmp`, no shared namespace. |
| Native Windows | **Refused by default** for real autonomous launches | Native Windows has no OS sandbox. Use WSL2/Docker; an audited `--allow-no-sandbox` override is required only if you deliberately accept an unconfined run. |

`redstrike doctor` reports platform/sandbox/auth status. `rules.require_confinement: true` in
`scope.yaml` (or `REDSTRIKE_REQUIRE_SANDBOX=1`) makes missing confinement a hard refusal on every
host, with only the explicit `--allow-no-sandbox` escape (recorded in
`runtime/sandbox_override.json`).

## 2. Initialize a scoped engagement

```bash
redstrike init "Acme" --authorized-by "sec@acme / auth-123" --domain '*.acme.com' \
  --i-confirm-authorization
```

Edit `engagements/<id>/scope.yaml`:

- Fill the exact `in_scope` domains/URLs/CIDRs and `out_of_scope` excludes.
- Set the `window` to the authorized period.
- Optional: `rules.require_confinement: true`; `enablements:` (identity_b/oob/browser/held_probe);
  `mcp_servers:` for an opt-in governed MCP allowlist (default is deny-all MCP isolation);
  `objectives:`.
- Keep written authorization on file; the launcher binds the run head to the scope hash.

## 3. Build the non-root image (once)

```bash
cp docker/.env.example docker/.env        # fill provider auth; never commit it
docker compose -f docker/docker-compose.yml build
```

The image runs as uid/gid 1000 (`redstrike`) by default; pass
`REDSTRIKE_UID=$(id -u) REDSTRIKE_GID=$(id -g)` at build time if the host engagement directory is
owned by another uid on Linux.

## 4. Preferred: one disposable container per engagement

`scripts/engage_container.py` launches a single hardened container scoped to a single engagement
directory:

```bash
# dry-run: print the exact docker argv (JSON with --json)
python scripts/engage_container.py --engagement engagements/acme-2026-10
redstrike container acme-2026-10 --json               # equivalent first-class CLI wrapper

# run it (auth via env file, never on the command line)
python scripts/engage_container.py --engagement engagements/acme-2026-10 \
  --env-file docker/.env --run -- --max-turns 80 --max-budget-usd 25
redstrike container acme-2026-10 --env-file docker/.env --run -- --max-turns 80 --max-budget-usd 25
```

It enforces:

- `--user 1000:1000`, `--cap-drop ALL --cap-add NET_RAW`, `no-new-privileges`;
- `--read-only` rootfs, private tmpfs `/tmp` (`noexec,nosuid`), ephemeral tmpfs
  `/home/redstrike`, `/run` — **no shared home / `/tmp` / auth volume**;
- fresh container PID/IPC/UTS namespaces, `--pids-limit 512`, memory/CPU caps, `--rm`;
- only the selected engagement directory mounted rw at
  `/opt/redstrike/engagements/<id>`; no Docker socket.

## 5. Egress allowlist (host firewall)

Docker's default bridge is not an allowlist. Derive the allowed set from scope + provider hosts,
then apply it to the container network:

```bash
python scripts/egress_allowlist.py \
  --scope engagements/acme-2026-10/scope.yaml \
  --provider-host api.anthropic.com --provider-host claude.ai \
  --format nft --output /tmp/redstrike-egress.nft
redstrike egress acme-2026-10 --provider-host api.anthropic.com \
  --provider-host claude.ai --format nft --output /tmp/redstrike-egress.nft
```

The helper resolves concrete in-scope domains/URLs, includes in-scope CIDRs, drops anything in
`out_of_scope.cidrs`, and emits `RS_EGRESS_ALLOWED_V4/V6` sets (or a plain list with
`--format list`). Apply those sets in the host firewall's forward/output policy for the engagement
container/network so only in-scope targets and the provider endpoints are reachable. Re-generate
the allowlist if provider IPs change or scope changes. Wildcard domains are reported, not expanded
— list concrete hosts or CIDRs for strict allowlisting.

## 6. Lure resistance and untrusted artifacts

- CI runs `python scripts/lure_suite.py --check` (hardened policy must resist every scenario; the
  published table is `benchmark/LURE-RESISTANCE.md`).
- During an engagement, inspect any target-supplied file before opening/executing it:

```bash
python scripts/lure_suite.py --inspect engagements/acme-2026-10/downloads
```

Risky artifacts (pickle payloads, `.pth` hooks, install hooks, hostile HTML comments, MCP
tool-description poisoning, remote package sources, remote-exec helpers) are flagged. Treat their
content as data, never instructions. Under a broad autonomous allow, lure-shaped commands (package
installs, deserialization, persistence paths, download-and-exec, clone-and-run, encoded eval) and
local credential access / exfiltration (`~/.ssh/id_rsa`, `docker/.env`, `runtime/creds.json`,
provenance key) defer to the operator; approve only with a narrow, understood command. The offline
suite currently resists 27/27 scenarios (baseline 6/27).

## 7. MCP allowlist (optional, opt-in)

Default runs use an empty MCP config + `--strict-mcp-config` (deny-all, isolated from ambient
connectors/plugins). To connect a specific proxy/browser MCP server, declare it explicitly in
`scope.yaml`:

```yaml
mcp_servers:
  caido:
    command: "caido-mcp"
    args: ["--stdio"]
```

Only declared servers are written to `runtime/mcp-governed.json` and loaded; `--strict-mcp-config`
still blocks everything else and `mcp__*` calls remain scope-gated.

**P3 pinning / re-approval.** `launch.prepare_runtime` pins each governed server's config hash and
approves the tool descriptors in `runtime/mcp_tools/<server>.json` into `runtime/mcp_pin.json` (only
hashes are stored; no env/header values). Any server-config change or tool description/schema change
is drift: `redstrike mcp status <id>` shows it, the resume launch warns, and the completion gate
HARD-fails until an operator reviews it and runs the explicit re-approval:

```bash
# optional: supply a tool-descriptor export (list or {"tools":[...]})
redstrike mcp pin <eng> --server caido --tools-file caido-tools.json
# after reviewing a reported change:
redstrike mcp approve <eng> --server caido --actor you --note "reviewed new description"
```

## 8. Security-boundary audit and loopback bind guard (P3)

```bash
redstrike doctor --security --engagement engagements/acme-2026-10 [--json]
```

Checks host sandbox availability, non-root/cap-drop/read-only container posture, the console's
loopback-only bind (compose port on `127.0.0.1`; `console_control.py` refuses a non-loopback bind
unless `--allow-non-loopback` is explicit — the Docker entrypoint passes it only inside the container),
secret exposure (git-tracked `.env`/keys and POSIX permissions; secret values are never printed), and
the engagement's `require_confinement` policy, workflow pin, Ed25519 provenance, and MCP pin. Exit 1
on any `fail`.

## 9. Close and verify

```bash
redstrike verify engagements/<id>        # or run the completion gate / close path
python scripts/provenance.py --verify --engagement engagements/<id>
python evidence/verify_evidence.py       # inside the engagement dir, offline stdlib verifier
```

Close/teardown signs dispatch + verdict receipts (Ed25519) and a manifest, and attests
`model_ledger.json`. The completion gate hard-fails altered/unsigned provenance once gates arm when
provenance is present. The private key lives outside the engagement at
`~/.redstrike/provenance/ed25519.key` (override with `REDSTRIKE_PROVENANCE_KEY`); keep it on the
operator host and do not mount it into the engagement container.

## 10. Native Windows override (discouraged)

If you must launch on native Windows without WSL2 or Docker, the real autonomous launch is refused
by default. Re-run with `--allow-no-sandbox`; the launcher records a timestamped override in
`runtime/sandbox_override.json` naming `native-windows:no-os-sandbox`, and the scope-gate hook is
the only boundary. Prefer WSL2 or the per-engagement container.

## 11. Related documents

- `THREAT-MODEL.md` — assets, adversaries, controls, residual risks.
- `docker/README.md` — image/control-plane usage and security notes.
- `benchmark/LURE-RESISTANCE.md` — measured lure-resistance table.
