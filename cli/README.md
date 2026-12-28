# `redstrike` CLI

A thin launcher that runs **Claude Code as the engagement engine**. The user runs
`redstrike` instead of `claude`; the launcher bootstraps an engagement (authorization
+ scope), enforces a scope/RoE gate, and starts Claude Code preloaded with the repo's
`.claude/` skills + subagents. Interactive and human-gated by default.

Unlike a self-contained agent framework, this does **not** reimplement an agent loop —
Claude Code stays the engine; the CLI is governance + orchestration glue. Everything
coordinates through files in the engagement directory, so a run can be bootstrapped,
gated, and resumed by reading/writing that directory.

## Status
`v0.1.0` — **interactive, gated**, plus an opt-in **autonomous headless** mode with a defer → approve →
resume loop (M0–M5.1). The engine is pluggable behind a seam (global `--engine`; **Claude Code** is the
one live-safe engine today — see [`ENGINES.md`](ENGINES.md)), and an opt-in **web control plane**
(`scripts/console_control.py`) can launch and steer runs from the console's **Control plane** view.
See `PLAN.md`.

## Install
One command — Linux (Kali/Ubuntu/Debian), macOS, or WSL. After it, **`redstrike` is a global command**
you run from anywhere (the repo path is baked into the launcher):
```bash
git clone https://github.com/0xnookie/redstrike-ai.git
cd redstrike-ai
./cli/install.sh          # installs `redstrike` to ~/.local/bin (needs python3 + its venv module)
redstrike doctor
```
Debian/Ubuntu/WSL: if it asks, `sudo apt install -y python3-venv` first. Add `~/.local/bin` to `PATH` if the
installer says so. Also needs the **`claude`** CLI (Claude Code) on `PATH` + `claude login`.

Alternatives: `pipx install ./cli`, or run in place without installing: `PYTHONPATH=cli python3 -m redstrike_cli --help`.

Stdlib-only (PyYAML used if present, else a bundled reader). Engagements run confined on **WSL2/Linux**
(the OS sandbox the scope gate leans on is Linux-only). On **native Windows / macOS** there is no OS
sandbox, so an autonomous run **auto-routes into the hardened Kali Docker image** (`redstrike-ai:latest`)
when Docker Desktop is available — no WSL2/Ubuntu install needed; if Docker is absent it runs locally,
unconfined, with a loud warning (`--no-container` forces that). See the 3-tier policy under *Sandbox* below.

## Quickstart
```bash
redstrike doctor                       # engine + auth + platform + tool roster preflight
redstrike install --core               # install the offensive tool roster (wraps scripts/install.sh; --all / cats)
redstrike init "Acme Corp" \           # scaffold engagements/acme-corp-<date>/ + scope.yaml
  --authorized-by "sec@acme / auth-ref" \
  --domain '*.acme.com' --domain api.acme.com \
  --exclude-domain admin.acme.com \
  --i-confirm-authorization            # assert written authorization is on file
# review the generated scope.yaml, then:
redstrike run acme-corp-<date>         # launch Claude Code, scoped + gated (interactive)
redstrike run acme-corp-<date> --console   # …then bring up the web console when the run finishes
redstrike run acme-corp-<date> --dry-run   # inspect the exact argv + generated runtime/ files
redstrike run acme-corp-<date> --autonomous --max-turns 200 --max-budget-usd 20 --allow 'Bash(nmap *)'
redstrike status acme-corp-<date>      # findings-by-severity/status + scope summary (--json for machine output)
redstrike verify acme-corp-<date>      # run the deterministic gate (verify_completion.py)
redstrike console                      # open the web console over ALL engagements (idempotent)
redstrike console acme-corp-<date>     # …or just one engagement
```

**Shell completion.** `redstrike completion <bash|zsh|fish>` prints a completion stub — eval it
(`eval "$(redstrike completion bash)"`) or save it per the instructions in its header. It completes
subcommands, each command's flags, and live engagement ids under `engagements/`.

`--console` (or `REDSTRIKE_CONSOLE=1`) brings up the web console (`scripts/console.py`) when a
run finishes. It's **idempotent** — if a console is already serving the port it just opens the
browser instead of stacking a second server — and the console re-scans `engagements/` on every
request, so a scan that finished after launch shows up on refresh. `redstrike console` starts it
on demand (foreground; `--background` to detach, `--no-open` to skip the browser).

The console is **read-only** by default (it renders results; engagements are launched from this CLI).
To launch and steer from the console's **Control plane** view instead, serve it with the opt-in
backend — `python scripts/console_control.py --enable-control` — which exposes token-gated,
localhost-only `/api/*` routes that shell out to this same `redstrike` CLI (so every gate still
applies). See `scripts/CONSOLE_CONTROL.md`.

## Home screen (bare `redstrike`)
On a terminal, `redstrike` with no subcommand opens an **interactive console** (off a TTY — pipes,
CI — it prints `--help` instead, so scripts never block). From it you can:

- **Open an engagement** — pick it by number from the list, or type its id.
- **Set one up in plain words** — type what you want to test (e.g. `test *.acme.com and api.acme.com,
  exclude admin.acme.com`); the description seeds the **targets only**. It then shows a **scope preview**,
  asks who authorized the test and for an explicit written-authorization confirmation — the **same gate as
  `redstrike init`** — before anything is written. There is no unscoped prompt: every session is bound to a
  signed `scope.yaml`.

**Slash-command palette.** Type `/` at the prompt for a live, filterable command list — `/open`, `/new`,
`/status <id>`, `/verify <id>`, `/doctor`, `/models`, `/onboard`, `/console`, `/refresh`, `/help`, `/quit`
(↑/↓ to select, Tab to complete, Enter to run, Esc to close). `/doctor`, `/status`, `/verify`, `/models`
and `/console` run the matching subcommand in-process without leaving the console. A persistent **status
footer** (`redstrike · N engagements · engine · model`) sits under the list, and ↑/↓ recall your recent
input. The live raw-key palette is used only on a real terminal; where that isn't available (or with
`REDSTRIKE_NO_RAW=1`) it falls back to a numbered menu, and you can always just type a command
(`/doctor`↵).

**First-run setup.** `redstrike onboard` (or `/onboard`) walks you through picking the engine, running the
`doctor` preflight (engine · auth · platform · tools), and choosing + persisting a default model. It never
authorizes a test — scoping stays per-engagement.

After you pick an engagement it asks two things, then hands off to the **same gated session** `redstrike run`
launches:

- **Mode** — `[Enter]` interactive · `a` autonomous · `d` dry-run.
- **Model** — `[Enter]` keeps the default, a number picks a catalogued native model, or you can type any
  model id. The choice maps to `claude --model <slug>` (same as `run --model`). The autonomous default is
  noted below.

Equivalents outside the home screen: `redstrike <engagement>` is shorthand for `redstrike run <engagement>`,
and the same flags (`--autonomous` / `--dry-run`, `--model <slug>`) do this on the command line.

**In-session look.** An interactive session is styled as redstrike *through Claude Code settings* — not a
custom agent loop; Claude Code is still the engine: the spinner shows hacking verbs (`Hacking…`, `Probing…`,
`Fuzzing…`) instead of the stock words, redstrike tips replace the defaults, a startup line names the
engagement and scope, and a status line under the prompt shows `engagement · scope · findings · window ·
model · cost`. Claude Code's own header, name and input box are unchanged, and these keys live only in
redstrike's generated `runtime/settings.json` — your normal Claude Code is untouched.

## Autonomous mode (`--autonomous`)
Runs headless via `claude -p` with a **live Claude-Code-style progress view** — a spinner status line
(`⠋ Running xss-reflected… (6s · 1.2k tokens · ctrl-c to stop)`) with the active skill/subagent named,
elapsed time and a running token count, distinct `✶ skill` / `✶ agent` start markers scrolling above it,
and a run summary — **deny-by-default**
(`--permission-mode dontAsk`), bounded by `--max-turns` / `--max-budget-usd`, MCP-isolated by default
(`--strict-mcp-config`; operator-allowlisted `mcp_servers:` in scope.yaml opt in), with every event teed to `runtime/autorun.jsonl` as an audit trail.

On the native engine, an autonomous run with **no pinned model defaults to Opus 4.6** (`claude-opus-4-6`)
— long-horizon, reasoning-heavy work. An explicit `--model`, a selected provider/profile, or a set
`ANTHROPIC_MODEL` each win over it; interactive mode keeps the global engine default. Override per run with
`--model <slug>` (or change the default in `launch.AUTONOMOUS_DEFAULT_MODEL`).

Read-only recon (`Read`/`Grep`/`Glob`/`Skill`/`Agent`/`WebSearch`/`WebFetch`, in-scope) runs on its own.
**Shell is gated by the scope-gate hook**: a command you pre-allowed with `--allow` (e.g.
`--allow 'Bash(nmap *)'`, or broadly `--allow Bash`) runs; anything else is **deferred for your approval**
rather than run; out-of-scope is denied outright.

### Approve → resume loop
When a command is deferred the run pauses (`stop: tool_deferred`) and records it. Review, approve, resume —
the gate then lets the approved command run and the engagement continues (new un-approved actions defer again):

```bash
redstrike approve <eng> --list                # see pending deferrals (by fingerprint)
redstrike approve <eng>                        # interactive y/N per item  (or --all / --id <fp>)
redstrike run <eng> --autonomous --resume      # approved commands re-run; new ones defer again
```

Approvals and the pending queue live in `runtime/approvals.json` + `runtime/approvals_pending.json`
(launcher-owned; the agent is denied writing `runtime/`). For a fully unattended host, authenticate with a
long-lived token: `claude setup-token` → `export CLAUDE_CODE_OAUTH_TOKEN=…` (the launcher inherits it).

## Engines (`--engine`)
The launcher drives an **engine** behind a small seam, so the methodology isn't hardwired to one
backend. Select it with the **global** `--engine <id>` flag (it goes *before* the subcommand) or
`$REDSTRIKE_ENGINE`; the default is `claude-code`:

```bash
redstrike --engine claude-code doctor      # global flag precedes the subcommand
REDSTRIKE_ENGINE=claude-code redstrike run <eng>
```

`redstrike doctor` prints the active engine and the **live-safe** set. An engine is live-safe only if
it enforces tool gating at parity with the Claude Code scope gate — **fail-closed** — so `get_engine()`
refuses to hand back one that doesn't, and `run` against such an engine **fails closed** instead of
launching ungated (`doctor` still *reports* any engine, for triage). Today **`claude-code`** and **`opencode`** are the live-safe engines (opencode's scope
gate is proven fail-closed and its headless runner enforces turn/budget/wall caps); `codex` and
`agent-sdk` are implemented fail-closed adapters that refuse live runs until their gating reaches
parity. Local loopback Ollama/vLLM models and the console's opencode connect + model dropdown are
covered in [`LOCAL-MODELS.md`](LOCAL-MODELS.md). The seam and how to add an engine are documented in [`ENGINES.md`](ENGINES.md).

## How it works
`redstrike run` materializes a per-engagement `runtime/` and execs:
```
claude "<begin prompt>" --add-dir <repo> --append-system-prompt-file runtime/roe.md \
  --settings runtime/settings.json --setting-sources project,local \
  --permission-mode default --session-id <uuid> -n <engagement>
```
- **`--add-dir <repo>`** loads the repo's `.claude/skills` + `.claude/agents`.
- **`runtime/roe.md`** (appended system prompt) states the scope + RoE and that authorization
  intake is already satisfied, so a launched session doesn't stall re-asking for a go-ahead.
- **`runtime/settings.json`** carries the governance: a **PreToolUse scope-gate hook**, the
  **`sandbox.network` allowlist** derived from the engagement scope, denies that keep the agent
  out of the launcher-owned governance files, a modest read-only tool allowlist, and
  subagent/memory bounds. Offensive tools are **not** pre-approved. In **interactive** mode it also
  carries the redstrike session look (spinner verbs, tips, a startup announcement, a status-line command).
- **`runtime/scope.json`** is a machine projection of the canonical, signed `scope.yaml`
  (re-derived on every run). The scope gate reads the JSON; the operator edits the YAML.

## Safety model (and honest limits)
- The scope gate (`hooks/scope_gate.py`) **denies** tool calls that reach an out-of-scope asset
  (WebFetch / active Bash), blocks writes to `runtime/` and `scope.yaml` (self-approval guard), and
  denies active tooling once the **engagement window** closes. It **fails closed** when the scope
  record is missing.
- A hook matching tool *input* is a **safety net, not a boundary** — the real network boundary is
  the OS sandbox allowlist (`settings.sandbox.network`), which the launcher now generates from the
  in-scope domains/cidrs/urls and enforces on WSL2/Linux. Bash permission rules are pattern-based,
  not a boundary either.
- **No OS sandbox → 3-tier containment (autonomous runs).** The `run` path prints a
  **network-confinement banner** when the OS sandbox is OFF, then: **(1)** live OS sandbox on
  WSL2/Linux → run locally, confined; **(2)** no OS sandbox on a *non-Linux* host (native Windows /
  macOS) with Docker Desktop → **auto-route into the hardened Kali image** (`redstrike-ai:latest`;
  stamped `REDSTRIKE_IN_CONTAINER=1` so it never nests); **(3)** no Docker → run locally **unconfined**
  (scope gate only, loud warning). On the Docker path it **offers to build the image** if it's missing
  (or run `redstrike container build`) and **reuses your host engine auth** — any `CLAUDE_CODE_OAUTH_TOKEN`
  / `ANTHROPIC_API_KEY` in your shell is forwarded into the container by name (value never inlined), so
  `docker/.env` is optional. `--no-container` forces a local unconfined run; `--container-env-file PATH`
  points auth at a file. A `require_confinement` engagement is stricter — it still refuses without
  `--allow-no-sandbox` (Docker is not the required OS network boundary). A **Linux/Kali host never needs
  the image** (it runs locally); interactive runs stay warn-only.
- **Auth:** personal use via `claude login` (subscription) or `CLAUDE_CODE_OAUTH_TOKEN`.
  `ANTHROPIC_API_KEY`, if set, overrides and bills the key. A product distributed to others must
  use API keys per Anthropic's terms.

## Development
```bash
# run the unit tests (stdlib unittest)
for t in cli/tests/test_*.py; do python "$t"; done
```

## Cost controls, adaptive coverage, and model failover

See [`COST-RESILIENCE.md`](COST-RESILIENCE.md) for `--task-budget-usd`, `--reserve-usd`,
`--coverage-profile ctf`, `--model-pool`, cost/token attribution (`runtime/cost_attribution.json`),
and provider failover with cooldown/circuit-breaker state (`runtime/llm_pool_state.json`).

## Fresh-context handoff and durable state

See [`CONTEXT-AND-STATE.md`](CONTEXT-AND-STATE.md) for `--context-mode resume|fresh|auto`,
`--context-token-threshold`, `--context-reset-every`, `runtime/handoff.json` / `handoff.md` file-backed
handoffs, and the optional shared SQLite target-knowledge store (`--state-db`, `redstrike state sync|lookup`).

## Engine generality, local models, and console opencode

See [`LOCAL-MODELS.md`](LOCAL-MODELS.md) for the live-safe opencode engine (launcher-enforced
turn/budget caps), the fail-closed Codex and Agent SDK adapters, opencode model selection (incl. DeepSeek)
from `redstrike models list` / `redstrike models use opencode --model opencode/deepseek-v4.1-flash-free`
and the home-screen model picker, local loopback Ollama/vLLM support, and connecting opencode + choosing
models in the console.

## Live tooling, evidence capture, and governed MCP

See [`LIVE-TOOLING.md`](LIVE-TOOLING.md) for the built-in loopback recording proxy (`proxy serve`,
`proxy backfill`), the scope-gated Playwright browser driver (`browser drive`), persistent
scope-gated shell sessions (`shell open|run|list|close`), and the per-engine governed MCP wiring
(`mcp status`, `mcp_servers` allowlist with opencode allowlisted bridge).

## Engagement state and provenance hardening

See [`STATE-AND-PROVENANCE.md`](STATE-AND-PROVENANCE.md) for the versioned objective/evidence DAG
(`redstrike dag show|check|add|update|revoke|link`, transitive blocking on revocation), the finding
contract (positive PoC + equivalent negative control + expected-vs-observed + complete CVSS 3.1 base
vector), engagement-start workflow/skill/agent SHA pinning (`redstrike workflow pin|verify`), and
tightened provenance bindings including per-finding same-vendor verification for High/Critical findings.

A **governed kill-chain recorder** (`redstrike kill-chain record|list|summary|project`) captures
post-exploitation progression as an append-only, **secret-redacted** log and projects it onto that
same DAG as a chain of `kill-chain` nodes — turning a multi-step compromise into an auditable attack
path tied to confirmed findings (scope-gated like every other engagement write).

## Security-boundary hardening

See [`SECURITY-BOUNDARY.md`](SECURITY-BOUNDARY.md) for `redstrike doctor --security` (sandbox,
container posture, loopback binds, secret exposure, engagement pins/provenance/MCP), MCP server
config + tool-descriptor pinning with explicit re-approval (`redstrike mcp pin|approve`), the
loopback-only control-plane bind guard (`--allow-non-loopback`), first-class `redstrike container` /
`redstrike egress` wrappers, and the expanded 27-scenario lure + secret-exfil guard. For authorized
lab work, `redstrike isolated-net create|rm|ls` stands up an **egress-blocked** (`docker network
--internal`) per-engagement network so a compromised lab target has no route off the host — blast-radius
containment that reuses the hardened-runner posture (no docker socket, no `--privileged`, no host net).

On top of that network, a **governed range/workload control plane**
(`redstrike range list|plan|up|down|status|teardown`) manages opt-in, allowlisted, hardened lab
fixtures (`web-fixture`, `redis-fixture`) on the isolated network — dry-run by default, scope-gated,
audited to `runtime/range_control.jsonl`, and ownership-checked before any container is removed. See
[`RANGE-CONTROL.md`](RANGE-CONTROL.md).

## Turnkey demo, scoped MCP server, and Agent Skills

See [`DEMO-AND-AGENT.md`](DEMO-AND-AGENT.md) for `redstrike demo` (offline fixture engagement + sample
report + console link), `redstrike mcp serve <engagement>` (scoped stdio MCP server with read-only
defaults, fail-closed scope, and an audit log), and `redstrike skill list|lint|test|add` (contract
linting plus Agent Skill packaging).

## CI action and releases

See [`CI-RELEASE.md`](CI-RELEASE.md) for the reusable `redstrike-scan` GitHub Action (diff-scoped CI gate
with SARIF/JUnit exports, severity threshold, new-finding budget, and wall-clock budget), the SemVer tag
release workflow with changelog notes, SHA256SUMS, CycloneDX 1.5 SBOM and optional multi-arch Docker
publish, and the console unit-test step in CI.
