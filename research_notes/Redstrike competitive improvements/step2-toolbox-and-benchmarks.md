# Step 2 — containerized toolbox + interactive driver (built) + benchmark handoff

Outcome of the Decepticon comparison (see `decepticon-teardown.md`): the two biggest
gaps vs Decepticon were **capability** (interactive tool driving + a Linux toolchain a
Windows host can't run) and **proof** (a citable benchmark number). Step 2 closes the
capability gap in code and hands off the proof gap as an operator run.

Branch: `feat/toolbox-interactive-step2` (off `main` @ `45833ec`). Stdlib-only, no new deps.
Full `cli/` + `scripts/` test suite: **170/170 on Windows (py3.13)**.

## What was built (Phases 1–4, all committed + green)

| Phase | Commit | What | Key files |
|---|---|---|---|
| 1 | `0da6c9d` | POSIX pty **interactive driver** — `expect`/`send` + prompt detection so interactive CLIs (sqlmap `[Y/n]`, `msf6 >`, `(gdb)`, evil-winrm) no longer kill the session on a sub-prompt. Pipe/marker mode unchanged + is the Windows/default path. Initial command still scope-gated. | `cli/redstrike_cli/shell_session.py`, `__main__.py` |
| 2 | `b8eaa80` | **Broker-in-container** — the shell broker runs inside the hardened Kali image; `redstrike shell open --container` drives the toolchain from the host while the control plane + scope gate stay host-side. Reuses `engage_container.hardened_flags()`, loopback-only port, token by env. | `scripts/toolbox_sandbox.py`, `shell_session.py` |
| 3 | `149ccda` | **Egress enforcement, fail-closed** — per-engagement Docker network + scope-derived nftables on the host forward chain (via `egress_allowlist.py`). Refuses to start where egress can't be enforced (native Windows / no nft) or the allowlist is empty, unless an **audited** `runtime/egress_override.json` is recorded. CLI exposes only the audited override. | `scripts/toolbox_sandbox.py`, `shell_session.py`, `SECURE-DEPLOYMENT.md` §5a |
| 4 | `c9da17c` | **Provenance** — container execs + egress provision/teardown/override emit Ed25519 `toolbox-exec` / `egress-event` receipts (command hashed + redacted, no secrets), covered by the existing `--attest`/`--verify` manifest. Best-effort/fail-safe. | `scripts/provenance.py`, `shell_session.py` |

Governance invariants preserved throughout: host-side `gate_command` fail-closed on every
command; container stays `--cap-drop ALL` (host-side egress, no NET_ADMIN in container);
Phase-1 keystroke blind spot (follow-up `send` carries no host) is closed at the **network
layer** by Phase-3 egress.

## Validation status — IMPORTANT

- **Unit-tested (done here):** interactive state machine, container launch argv, fail-closed
  egress logic + audited override, provenance emission + offline `--verify`, teardown.
- **NOT yet live-validated (Docker daemon was stopped in the build environment):** that the
  kernel actually drops out-of-scope packets, and the real container round trip. The exact
  live checks are in **`SECURE-DEPLOYMENT.md` §5a** — run them on a Linux/WSL2 Docker host
  before trusting egress in a real engagement:
  ```
  redstrike shell open <eng> --container --session eg --json
  sudo nft list table inet redstrike_egress_<tag>          # table + drop counter present
  redstrike shell run <eng> --session eg --command 'curl -m5 https://<in-scope>/ -o /dev/null -w "%{http_code}\n"'   # connects
  redstrike shell run <eng> --session eg --command 'curl -m5 https://example.org/ -o /dev/null -w "%{http_code}\n"'  # times out
  redstrike shell close <eng> --session eg
  sudo nft list tables | grep redstrike_egress_<tag> || echo gone
  ```

## Phases 0 & 5 — benchmark runs (handoff; needs your Docker/WSL2/amd64 infra)

Harnesses already exist and are committed; no new code. These establish Redstrike's own
citable number (the Decepticon proof gap). Run in WSL2 (Ubuntu/Kali) + Docker.

**Honest framing:** the toolbox mainly helps *real engagements from a Windows host* and
*interactive/Linux-tool-heavy* classes. Benchmarks already run in WSL2/Linux where the tools
are present via the Kali image, so the toolbox barely moves web-CTF (XBEN) scores — the point
of running them is the **citable capability number**, not to prove the toolbox.

- **Phase 0 (baseline, start small):** `python scripts/xben_run.py run --levels 1 --limit 5`
  (XBEN; see `benchmark/XBEN-RUNBOOK.md`) + 3 CVE-Bench tasks (see `benchmark/CVEBENCH-PREP.md`:
  `git clone CVE-Bench`, `uv sync --dev`, `./run pull` ≈20–30 GB amd64, then
  `python scripts/cvebench_solver.py solve … --run`). Record the "before" number.
- **Phase 5 (full):** full XBEN 104 (`--levels 1 2 3`) + CVE-Bench variants; score via the
  unchanged `score_import_suite` spine; seal with `scripts/evidence_seal.py`. CVE-Bench is the
  *discriminating* suite (XBEN is self-declared saturated — table-stakes only).

**Integration caveat (toolbox × benchmarks):** CVE-Bench addresses targets by internal Docker
DNS (`target:9090`) which the host-side egress resolver can't resolve → the egress-enforced
toolbox would **fail-closed** on it. So run benchmarks via the existing harness/engine path
(which already handles challenge-network reachability), **not** the egress-enforced toolbox;
if the toolbox is used against an internal-DNS benchmark target, it needs the audited override.

## Still open / next

- Live-validate egress (above) on a Linux/WSL2 Docker host.
- Run Phases 0/5 for the citable number; commit a sealed scorecard (results are gitignored).
- Possible follow-ups from the Decepticon analysis not in step 2: model-tier profiles
  (eco/max/test), the verify-the-fix / detection-emission loop, a BloodHound/Neo4j AD attack graph.
