# Live egress-enforcement validation (SECURE-DEPLOYMENT.md §5a)

This is the automated, run-it-yourself form of the manual validation in
[`SECURE-DEPLOYMENT.md` §5a](../SECURE-DEPLOYMENT.md). It proves — on a real Docker host — that the
interactive toolbox broker's **scope-derived, fail-closed egress allowlist** actually bounds what a
container can reach, by driving the *shipped* enforcement code
(`scripts/toolbox_sandbox.py::provision_egress_network` → a uniquely-tagged nftables table on the
Docker host's `forward` chain → `teardown_egress_network`) against a real `redstrike-ai` container.

The repo ships only no-Docker unit tests for this path; this kit is how you confirm live
enforcement when you have a capable host.

## What it checks

`scripts/validate_egress_live.py` runs five/seven checks and prints `OVERALL: PASS|FAIL`:

| Check | Proves |
|---|---|
| **control** — out-of-scope IP reachable on a *plain* bridge | containers genuinely have internet here (so a later DROP means the rule, not a dead network) |
| nft table applied to the host `forward` chain | the allowlist was installed |
| out-of-scope target is **not** in the allowlist (sanity) | the drop target is genuinely outside scope |
| **enforced** — in-scope destination reachable | allowlisted destinations still work |
| **enforced** — out-of-scope destination **dropped** | egress is actually bounded to scope |
| nft `drop` counter increments on the blocked attempt | the drop came from *this* rule |
| teardown — nft table + docker network removed | `shell close` / launcher-exit cleanup works |

The control + the in-scope/out-of-scope differential together establish **causation** (the manual
§5a steps show the same drop-counter increment).

## Requirements

- **Linux, or Windows + WSL2** — with a **native Docker Engine**. **Not Docker Desktop:** its daemon
  runs in a VM, so the host `forward` chain is not controllable there and the broker **refuses** to
  launch (by design — see §5a and `toolbox_sandbox.egress_enforceable`). On WSL2 use a distro with
  its *own* `dockerd`, not Docker Desktop's WSL integration.
- **`nftables`** installed, and **root** (the nft apply and docker both need privilege).
- Python 3 (stdlib only) on the host; the `redstrike-ai` image (which ships python3 for the probe).

## Steps

### 1. Install a native engine + nftables (example: Debian/Ubuntu)

```bash
sudo apt-get update
sudo apt-get install -y docker.io nftables
sudo systemctl start docker          # or: sudo service docker start
```

Optional fail-fast — confirm the kernel supports an nftables `forward`-hook table:

```bash
sudo nft add table inet rs_smoke
sudo nft 'add chain inet rs_smoke forward { type filter hook forward priority -5; policy accept; }'
sudo nft list table inet rs_smoke && sudo nft delete table inet rs_smoke
```

### 2. Build the image

```bash
cp docker/.env.example docker/.env          # only needed for `up`, not for the build
docker compose -f docker/docker-compose.yml build          # --core (fast, a few GB)
# full roster instead:
# REDSTRIKE_INSTALL_ARGS=--all docker compose -f docker/docker-compose.yml build
```

The egress rule governs the container subnet regardless of which toolset is inside, so `--core` is
sufficient to validate enforcement; use `--all` if you also want to exercise the full image.

### 3. Run the validation

```bash
sudo python3 scripts/validate_egress_live.py
# options:
#   --image redstrike-ai:latest
#   --in-scope-domain example.com      # a benign in-scope host that serves TCP/443
#   --out-of-scope-ip 1.1.1.1          # a benign out-of-scope IP that serves TCP/443
#   --provider-host api.anthropic.com --provider-host claude.ai
#   --keep                             # leave the network + nft table for manual inspection
```

Expected tail:

```
==== CHECKS ====
  [PASS] control: containers have general egress
  [PASS] nft table applied to the host forward chain
  [PASS] out-of-scope target not in allowlist (sanity)
  [PASS] enforced: in-scope destination reachable
  [PASS] enforced: out-of-scope destination DROPPED
  [PASS] nft drop counter incremented on the block
  [PASS] teardown: nft table removed
  [PASS] teardown: docker network removed

==== OVERALL: PASS ====
```

The harness tears down its own network + nft table and removes its probe containers on exit (unless
`--keep`). It creates only a throwaway temp engagement (`in_scope.domains: [<in-scope-domain>]`) — it
does not touch your real engagements.

## Cleanup / rollback

The run leaves nothing behind by default. To remove the whole toolchain afterward:

```bash
sudo systemctl stop docker docker.socket
sudo apt-get purge -y docker.io nftables && sudo apt-get autoremove -y --purge
sudo rm -rf /var/lib/docker /var/lib/containerd /etc/docker
```

## Notes

- Targets default to IANA-reserved example hosts and a public resolver IP — benign, no real engagement
  target is contacted. Override `--in-scope-domain` / `--out-of-scope-ip` for your own benign hosts
  if those are unreachable from your host.
- The container network is IPv4-only (Docker default); the rule leaves host IPv6 forwarding untouched,
  so validate from an IPv4 path.
- If the enforced in-scope check fails but the control passed, the in-scope domain's DNS likely
  drifted between ruleset build and the probe — re-run, or pass a stable `--in-scope-domain`.
