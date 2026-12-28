# Redstrike AI — Docker bundle

Run the whole thing from a browser: the **console** + the **control plane** (launch & steer an
authorized engagement) + the **full tool roster**, in one container, on **macOS, Linux, or
Windows**. Download the repo, set your auth, `docker compose up`, open the console, authorize a
scope, and run.

> **Authorized testing only.** This image launches real offensive tooling. Only point it at
> assets you own or have **written authorization** to test. The scope gate, launch gate,
> deny-by-default allowlist and audit trail are all enforced by the `redstrike` launcher inside
> the container — the console does not bypass them.

> **Windows / macOS, no WSL2 needed.** If you drive the native `redstrike` CLI (instead of the console),
> an **autonomous** run auto-routes into *this* image when there is no OS sandbox on the host and Docker
> Desktop is available — a confined Kali runtime with the full toolchain, no WSL2/Ubuntu install. The
> easy path:
>
> 1. install Docker Desktop;
> 2. make sure you're logged in to the engine on the host (`claude login`, or a `CLAUDE_CODE_OAUTH_TOKEN`
>    / `ANTHROPIC_API_KEY` in your shell);
> 3. `redstrike run <eng> --autonomous`.
>
> On first use it offers to **build the image for you** (or run `redstrike container build` yourself), and
> it **reuses the auth you already have** — any `CLAUDE_CODE_OAUTH_TOKEN` / `ANTHROPIC_API_KEY` in your
> shell is forwarded into the container *by name* (the value never appears in the command line), so you
> usually don't need to hand-edit `docker/.env`. Opt out of the container with `--no-container` (runs
> locally, unconfined — scope gate only); point auth at a file with `--container-env-file PATH`.
>
> A **Linux/Kali host does not need this image at all** — there the run stays local and is confined by
> the OS sandbox (bwrap + socat). Building is only for Windows / macOS.

---

## What you get

| Piece | In the image |
|---|---|
| Web console (dashboard, findings, assets, coverage, CVE intel, …) | ✅ prebuilt |
| Control plane (init engagement, launch autonomous run, live stream, approvals, stop) | ✅ |
| Tool roster — `--core` web-pentest set by default (`--all` ~168 tools is opt-in) | ✅ |
| **Claude** engine | ✅ **live** (authorized runs) |
| **Codex** CLI | ⬜ opt-in (`REDSTRIKE_EXTRA_ENGINES=1`) — **not a live engine yet** (lab-only until parity) |
| **Gemini** CLI | ⬜ opt-in (`REDSTRIKE_EXTRA_ENGINES=1`) — **no redstrike engine yet** |

Only the **Claude** engine can drive a live engagement today, so the default image ships only it.
Codex and Gemini stay out of the stock image to keep it lean; build with
`REDSTRIKE_EXTRA_ENGINES=1` to install + auth-wire them for lab use (see `cli/ENGINES.md`). They are
ready the moment their engine adapters land.

---

## Prerequisites

- **macOS / Windows:** [Docker Desktop](https://www.docker.com/products/docker-desktop/) (it runs
  Linux containers via its built-in VM / WSL2 — nothing else to install).
- **Linux:** Docker Engine + the Compose plugin.
- Disk + patience: the default `--core` roster builds in minutes (a few GB). The opt-in `--all`
  roster is a **large image** and a long first build (it compiles many Go/Rust tools from source).
  Subsequent builds are cached.

---

## 1. Get the code & set auth

```sh
git clone https://github.com/0xnookie/redstrike-ai.git
cd redstrike-ai
cp docker/.env.example docker/.env      # then edit docker/.env
```

In `docker/.env`, give Claude **one** of:

- `CLAUDE_CODE_OAUTH_TOKEN` — best for unattended runs. Create it with:
  ```sh
  docker compose -f docker/docker-compose.yml run --rm redstrike claude setup-token
  ```
- `ANTHROPIC_API_KEY` — a plain API key.
- …or persist an interactive login (saved in a volume, reused every start):
  ```sh
  docker compose -f docker/docker-compose.yml run --rm redstrike claude login
  ```
  Recent Claude Code opens its interactive app rather than a bare prompt — type `/login` inside it to
  start the sign-in, then exit once it reports you're logged in (the login is saved in the `claude-auth`
  volume).

Pin the model with `ANTHROPIC_MODEL=claude-opus-5-5` (already set in the example).

Codex / Gemini auth (optional, staged for later; requires an image built with
`REDSTRIKE_EXTRA_ENGINES=1`): set `OPENAI_API_KEY` / `GEMINI_API_KEY`, or run
`... run --rm redstrike codex login` / `... run --rm redstrike gemini`.

---

## 2. Build

```sh
docker compose -f docker/docker-compose.yml build                  # default: --core (fast)
```

**Tool scope.** The image bakes in the `--core` web-pentest set by default (glue + recon + web +
password + interceptors). For the full roster or specific categories, set `REDSTRIKE_INSTALL_ARGS`:

```sh
REDSTRIKE_INSTALL_ARGS=--all docker compose -f docker/docker-compose.yml build          # everything (~168 tools; large, slow)
REDSTRIKE_INSTALL_ARGS="recon web ad cloud" docker compose -f docker/docker-compose.yml build   # named categories
```

**Extra engines (lab-only).** The default image ships only the live Claude engine. To also install
the Codex / Gemini CLIs (auth-wired, not yet live engines), build with `REDSTRIKE_EXTRA_ENGINES=1`:

```sh
REDSTRIKE_EXTRA_ENGINES=1 docker compose -f docker/docker-compose.yml build
```

**Engine version.** The image installs `@anthropic-ai/claude-code@latest`, and the build **fails** if that
version is below the launcher's floor (`MIN_CLAUDE_VERSION`) — so a stale cached layer can't silently ship an
old `claude`. To force a refresh (or pin a channel/version), set `CLI_CHANNEL`:

```sh
docker compose -f docker/docker-compose.yml build --build-arg CLI_CHANNEL=stable
```

---

## 3. Run

```sh
docker compose -f docker/docker-compose.yml up
```

Then:

1. Open **http://localhost:8788** in your browser.
2. Copy the **token** printed in the compose logs. (Prefer a stable token you choose? Set
   `REDSTRIKE_CONSOLE_TOKEN` in `docker/.env` and that value is used instead of a random one.)
3. Go to **Control plane** in the sidebar and paste the token (held only in the browser tab).
4. **New engagement** → fill client + in-scope domain(s)/CIDR(s) + who authorized it, and tick the
   written-authorization box (this is the same assertion as the CLI's
   `--i-confirm-authorization`).
5. **Launch** an autonomous run (set the allowlist + turn/budget caps), **watch** the live stream,
   and **approve** any deferred commands. Findings persist on your host under `engagements/`.

Stop with `Ctrl+C`, or `docker compose -f docker/docker-compose.yml down`.

---

## Verify it's wired (smoke test)

```sh
# engine + auth + platform + tool-roster preflight, inside the image:
docker compose -f docker/docker-compose.yml run --rm redstrike redstrike doctor

# the control plane answers (from the host; use the token from the logs):
curl -s -H "Authorization: Bearer <TOKEN>" http://localhost:8788/api/status
```

A healthy `doctor` shows the `claude-code` engine as live-safe and Claude auth present; `/api/status`
returns JSON listing discovered engagements.

---

## Security notes (read these)

- **Loopback only.** The control plane is published to `127.0.0.1:8788` on your host. It is a
  launch-capable endpoint — **do not** republish it on `0.0.0.0` or a public interface. Every
  `/api/*` call needs the bearer token, and the server rejects non-localhost `Host`/cross-origin
  requests.
- **Bind address.** Inside the container the server binds `0.0.0.0` (so Docker's published loopback
  port can reach it); on a bare CLI it still defaults to `127.0.0.1`. `console_control.py`
  refuses a non-loopback bind unless `--allow-non-loopback` is explicit; the entrypoint passes it
  only for the container's `0.0.0.0` bind, while compose publishes only `127.0.0.1:8788:8788`. The
  token + Host/Origin checks are the access control either way.
- **Defense layers.** Layer 1 = the model's RoE self-refusal; layer 2 = the in-session scope-gate
  hook; layer 3 = the Bash sandbox (bubblewrap/socat). Docker may drop the kernel privileges
  bubblewrap needs — if a run reports a sandbox/bwrap failure, uncomment `cap_add: [SYS_ADMIN]` /
  `security_opt: [seccomp=unconfined]` in `docker-compose.yml`. Without them layer 3 degrades, but
  layers 1–2 still apply.
- **Non-root container.** The image runs as uid/gid 1000 (`redstrike`) with `cap_drop: [ALL]` + `NET_RAW` only,
  `no-new-privileges`, tmpfs `/tmp` (`noexec,nosuid`), and a PID limit; auth volumes are under `/home/redstrike`.
  For one engagement at a time, prefer the hardened disposable runner `scripts/engage_container.py`
  (read-only rootfs, private tmpfs home/`/tmp`, own namespaces, only that engagement mounted) and pair
  it with `scripts/egress_allowlist.py` — or the CLI wrappers `redstrike container <eng> --run` and
  `redstrike egress <eng>`. See `../THREAT-MODEL.md` and `../SECURE-DEPLOYMENT.md`; audit the posture
  with `redstrike doctor --security [--engagement <eng>]`.
- Secrets live in `docker/.env` (git-ignored) and in the `*-auth` volumes. Don't commit them.

---

## Handy commands

```sh
# a shell in the image:
docker compose -f docker/docker-compose.yml run --rm redstrike bash
# re-install / check the tool roster:
docker compose -f docker/docker-compose.yml run --rm redstrike redstrike doctor
# tear down (keeps auth volumes; add -v to wipe them):
docker compose -f docker/docker-compose.yml down
```

## Limits (honest)

- **Autonomous runs only** over the web (a browser has no TTY for an interactive session).
- **Claude is the only live engine**; Codex/Gemini are auth-ready but not yet live (next stage).
- Engagements run inside the container's Linux userspace — the same model as `INSTALL.md`'s
  WSL2/Kali path, just packaged.
