# Governed range / workload control plane

`redstrike range` is a small, scope-bound lifecycle manager for **opt-in lab workloads** attached to
an engagement's egress-blocked Docker network (from `redstrike isolated-net`). It gives an
engagement a controlled "range" plane — start/stop/status/teardown a fixed catalog of hardened,
disposable fixtures — with the same fail-closed, auditable posture as the rest of Redstrike.

It is deliberately **not** a C2 or attack-execution orchestrator: there is no command-and-control
server, beacon, implant, payload or tasking surface, and no way to run arbitrary images or docker
flags. The operator starts containers explicitly; agents get no authority to do so.

> **Docs map:** this file covers the range control plane. For the isolated network helper see
> [`README.md`](README.md#security-boundary-hardening); for live tooling see
> [`LIVE-TOOLING.md`](LIVE-TOOLING.md).

## What it guarantees

| Property | How |
|---|---|
| **Scope-bound** | Every engagement command (`plan`, `up`, `down`, `status`, `teardown`) requires an engagement directory with a signed `scope.yaml`; missing scope exits `2` before any Docker call or state write. `list` is global. |
| **Allowlisted** | Workloads come from a fixed in-code catalog (`web-fixture`, `redis-fixture`). Unknown names are rejected before any Docker call. No arbitrary image, command, env, bind mount, host port or extra flag is accepted. |
| **Opt-in / dry-run by default** | Only `--run` executes Docker or queries it. `plan`, `up`, `down`, `teardown` without `--run` print the exact argv(s) and touch nothing. |
| **Isolated network** | Workloads attach only to the engagement's `--internal` network (`redstrike-lab-<id>`), created/reused via the same logic as `scripts/isolated_net.py`. No host ports are published. |
| **Hardened containers** | Every container runs with `--read-only`, `--cap-drop ALL`, `no-new-privileges`, a non-root `--user`, tmpfs-only writable paths, and CPU/memory/PID caps. An argv validator rejects `--privileged`, `--cap-add`, host namespaces, `docker.sock`, `--mount`/`-v`/`--volume`, and `-p`/`--publish`. |
| **Audited** | Each executed/refused step appends one JSON line to `<engagement>/runtime/range_control.jsonl` (action, workload/container, argv, rc, result, error; no secrets are accepted in the catalog). |
| **Recorded state** | Started workloads are recorded in `<engagement>/runtime/range_state.json` so `status` works offline and `teardown` knows what belongs to the range. |
| **Ownership-checked teardown** | `down`/`teardown` inspect a container's `redstrike.range` + `redstrike.workload` labels before `docker rm -f`. A name collision with a container this range did not create is refused (exit `2`), never removed. |

## Workload catalog

| Workload | Image | Purpose |
|---|---|---|
| `web-fixture` | `python:3.12-alpine` | Empty static HTTP file server (`python -m http.server 8080`) inside `/srv` — RAM-only, non-root, no host ports. A benign local target/peer for lab exercises. |
| `redis-fixture` | `redis:7-alpine` | Disposable Redis with persistence disabled, RAM-only (`--save "" --appendonly no`), non-root, no host ports. |

Both run on the isolated network only, so a fixture container cannot reach the internet and is not
reachable from the host unless the operator explicitly attaches another container to that network.
Adding a workload is a code change to the `CATALOG` in `scripts/range_control.py`; each spec is
re-validated at import time (`validate_spec`) and its generated argv is checked by
`_assert_safe_argv`.

## CLI

```bash
# list the allowlisted workloads (global; no engagement needed)
redstrike range list [--json]

# dry-run: show the exact network + docker run argv for one or more workloads
redstrike range plan <engagement> [--workload NAME ...] [--json]

# start allowlisted workloads (dry-run unless --run)
redstrike range up <engagement> --workload web-fixture [--workload redis-fixture] [--run] [--json]

# stop + remove specific workloads (ownership labels verified; dry-run unless --run)
redstrike range down <engagement> --workload web-fixture [--run] [--json]

# recorded state, or add --run to also query live labelled containers
redstrike range status <engagement> [--run] [--json]

# remove all range containers for the engagement + its isolated network
redstrike range teardown <engagement> [--run] [--json]
```

Example lifecycle:

```bash
redstrike --repo . range plan  acme-2026-12 --workload web-fixture        # review argv
redstrike --repo . range up    acme-2026-12 --workload web-fixture --run  # ensure network + start
redstrike --repo . range status acme-2026-12 --run --json                 # state + live containers
redstrike --repo . range down  acme-2026-12 --workload web-fixture --run  # remove one workload
redstrike --repo . range teardown acme-2026-12 --run                      # remove all + network
```

Exit codes: `0` success, `1` Docker operation failed, `2` usage/scope/allowlist/ownership refusal,
`127` Docker not found on PATH. `up` is idempotent for an owned container that already exists
(`already-exists`) and never starts a second copy; a foreign container holding the expected name is
refused.

## State and audit files

- `runtime/range_control.jsonl` — append-only audit. Each record has `ts`, `action`, and result
  fields (`result`, `rc`, `workload`/`container`, `argv`, truncated `error`). Only written when
  `--run` performs an action (including refusals/errors); dry-runs write nothing.
- `runtime/range_state.json` — last recorded set of started workloads
  (`{engagement, network, workloads: {name: {container, status, started_at}}}`). Written atomically
  after each successful state change; cleared to `workloads: {}` by `teardown`.

## What is intentionally out of scope

- No C2 servers, beacons, implants, payloads, or tasking of compromised hosts.
- No arbitrary workload definition from operator input: only the reviewed in-code catalog.
- No host ports, bind mounts, privileged containers, added capabilities, host namespaces, or Docker
  socket access.
- No automatic provisioning of vulnerable target topologies — `scripts/bench_labgen.py` remains the
  separate, explicitly `unverified` benchmark scaffold generator.

## Implementation notes

- Module: `scripts/range_control.py` (stdlib only); CLI wiring: `cli/redstrike_cli/__main__.py`
  (`redstrike range ...`).
- Reuses `scripts/isolated_net.py` for network naming/creation/removal so `redstrike isolated-net`
  and `redstrike range` always agree on the engagement's network.
- All Docker calls go through one injectable runner (`runner(argv) -> {rc, stdout, stderr}`), so the
  full lifecycle is unit-tested offline without Docker (see `scripts/tests/test_range_control.py`
  and `cli/tests/test_range_cli.py`).
