# Docker build validation (issue #245 fixes)

Run-it-yourself validation that the `docker/Dockerfile` repairs merged for
[issue #245](https://github.com/0xnookie/redstrike-ai/issues/245) actually hold on a real build.
`scripts/validate_docker_build.py` inspects and exercises a **built** `redstrike-ai` image and prints
`OVERALL: PASS|FAIL`.

The repo ships static hardening tests (`scripts/tests/test_hardening_files.py`) that assert the
Dockerfile *source*; this kit confirms the built *image*.

## What it checks (each maps to a #245 problem)

| # | Fix | Check |
|---|---|---|
| 245.1 | image size doubled by a final `chown -R` | no recursive `chown -R .../opt/redstrike` layer in `docker history`; `/opt/redstrike` owned by `redstrike` via `COPY --chown`; total size + largest layers reported |
| 245.2 | root-owned auth volumes broke `claude login` | a **fresh** named volume mounted at `/home/redstrike/.claude` is writable by the uid-1000 container |
| 245.3 | `.dockerignore` dropped `benchmark` → `redstrike demo` FileNotFoundError | the fp-trap fixture is present in the image **and** `redstrike demo --json` runs offline |
| 245.4 | console token never reached logs (block buffering) | `PYTHONUNBUFFERED=1` is baked in **and** the `token  :` banner line appears in `docker logs` promptly |
| — | non-root runtime (P1.1) | the image's default user is uid 1000 / `redstrike` |

## Requirements

- A real Docker host (Linux, or a native engine in WSL2, or Docker Desktop — this kit does **not**
  touch the host firewall, so Docker Desktop is fine here, unlike the egress kit).
- docker access (root or the `docker` group); Python 3 (stdlib only).

## Steps

### 1. Build the image

```bash
# default --core (fast, a few GB):
docker compose -f docker/docker-compose.yml build
# the full roster (~168 tools; large, compiles from source) — the build whose size #245.1 is about:
# REDSTRIKE_INSTALL_ARGS=--all docker compose -f docker/docker-compose.yml build
```

### 2. Validate

```bash
python3 scripts/validate_docker_build.py            # or: --image redstrike-ai:latest
```

Expected tail:

```
==== CHECKS ====
  [PASS] hardening: image runs as non-root (uid 1000 / redstrike)
  [PASS] #245.4: PYTHONUNBUFFERED=1 baked into the image
  [PASS] #245.1: no recursive chown-over-/opt/redstrike layer (anti-doubling)
  [PASS] #245.1: /opt/redstrike owned by redstrike (COPY --chown)
  [PASS] #245.2: fresh auth volume writable by uid-1000 (claude login)
  [PASS] #245.3: benchmark fp-trap fixture present in image (.dockerignore)
  [PASS] #245.3: `redstrike demo` runs offline (no FileNotFoundError)
  [PASS] #245.4: `token  :` banner appears in docker logs promptly (buffering)

==== OVERALL: PASS ====
```

## Notes on the size claim (#245.1)

The "image size roughly halves" headline is about the **`--all`** image (the issue measured ~74 GB
before the fix). Absolute size depends on the host and the build cache, so the kit's **deterministic**
proof is structural: it fails if a recursive `chown -R` over `/opt/redstrike` reappears in the layer
history (that was the line that copied the whole re-owned tree into a second layer and doubled the
image). To see the raw before/after, build the pre-#245 `docker/Dockerfile` (e.g. `git stash`/an older
commit) and compare `docker image inspect -f '{{.Size}}'`. The kit prints the total size and the five
largest layers so a doubling is obvious at a glance.

## Cleanup

The kit removes its own throwaway volume and console container. To drop the image afterward:

```bash
docker image rm redstrike-ai:latest
docker system prune -f        # reclaim the build cache / dangling layers
```
