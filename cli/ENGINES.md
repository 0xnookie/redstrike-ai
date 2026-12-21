# Engine adapters — driving Redstrike with an engine other than Claude Code

**Status: wired (P1.4).** `redstrike_cli/engines/__init__.py` defines the seam and `redstrike
run` / `doctor` resolve an engine via `get_engine()` and drive it through the adapter. A
`--engine <id>` flag (default `$REDSTRIKE_ENGINE` or `claude-code`) selects it. **`claude-code`
and `opencode` are live-safe** (both in `engines.available()`): opencode's scope-gate plugin is
proven fail-closed at parity with the Claude PreToolUse hook, MCP is deny-all + isolated, and the
adapter's headless runner now enforces the bounded autonomous contract itself (turn/cost/wall caps).
**`codex` and `agent-sdk` are implemented fail-closed adapters** (`supports_tool_gating=False`):
they render real artifacts and expose the full contract, but `get_engine` refuses them for live
targets unless a lab/offline caller opts out (`allow_ungated=True`). `agent-sdk` ships and tests the
in-process `ScopeInterceptor` / `gate_tool_call` seam (reusing `hooks/scope_gate.evaluate`); its SDK
loop is not wired yet. Local **Ollama / vLLM** endpoints are governed loopback providers driving
opencode, and the console can connect opencode and choose its model -- see
[`LOCAL-MODELS.md`](LOCAL-MODELS.md). The `claude-code` path is behaviorally unchanged (same
runtime artifacts, same argv, same gates).

## Why

The launcher is hardwired to the native `claude` binary (`launch.py` / `autorun.py`). But the
**methodology is already engine-neutral** — skills are markdown + JSON schemas under `skills/`,
and the scope record, finding schemas and RoE are plain files on disk. What is tied to Claude
Code is the *plumbing*:

| Concern | Claude Code mechanism | Engine-neutral? |
|---|---|---|
| Agent loop | provided by `claude` | ❌ engine-specific |
| System prompt / RoE injection | `--append-system-prompt-file runtime/roe.md` | RoE text ✅ / injection ❌ |
| Skill + subagent loading | `--add-dir <repo>` (`.claude/skills`, `.claude/agents`) | content ✅ / loading ❌ |
| **In-session tool gating** | PreToolUse **scope-gate hook** in `runtime/settings.json` | gate *logic* ✅ / wiring ❌ |
| Reviewer sub-agents | the `Agent` tool | pattern ✅ / spawn ❌ |
| Isolation | `--strict-mcp-config --mcp-config runtime/mcp-none.json` (or `runtime/mcp-governed.json` with only the operator's `mcp_servers:` allowlist) | ❌ engine-specific |
| Caps | `--max-turns` / `--max-budget-usd` | ❌ engine-specific |

An `Engine` adapter maps the neutral artifacts onto one concrete engine.

## The contract

```python
class Engine(ABC):
    name: str
    supports_tool_gating: bool   # fail-closed in-session gating — see invariant below
    supports_subagents: bool

    def preflight(repo) -> list[Check]
    def prepare(engagement_dir, repo, python_exe, *, mode, extra_allow) -> PreparedRuntime
    def gate(prep) -> list[str]                        # fail-closed scope/window (shared)
    def run_interactive(prep, repo, prompt, permission_mode) -> int
    def run_autonomous(prep, repo, prompt, *, allow, max_turns, max_budget, resume, audit) -> RunResult
```

`prepare()` is where the engine-specific config is rendered. For Claude Code that is
`runtime/settings.json` (hook + denies + bounds); another engine renders its own tool-permission
config from the *same* scope projection. Everything downstream of `prepare()` — the scope.yaml ->
scope.json projection, the RoE text, the finding schemas, the completion gate — stays shared.

### The load-bearing safety invariant

The scope gate is Redstrike's real in-session boundary (defense **layer 2**, over the OS sandbox
which is layer 3; the model's own RoE self-refusal is layer 1). Therefore:

> **An engine MUST NOT be offered for live targets until its `gate_tool_call` equivalent is
> fail-closed at parity with the Claude Code scope gate** — it denies out-of-scope asset access,
> blocks writes to the launcher-owned governance files (`runtime/`, `scope.yaml`), and fails
> CLOSED when the scope record is missing.

`supports_tool_gating` advertises this per engine. `get_engine()` refuses to return an engine that
reports `False` unless the caller passes `allow_ungated=True` (offline/lab only). An engine with no
tool-gating hook at all cannot provide layer 2 and leans entirely on the OS sandbox — do not point
it at a real target.

## Capability matrix

| Engine | id | gating | subagents | state |
|---|---|---|---|---|
| Claude Code (native `claude`) | `claude-code` | yes: PreToolUse hook | yes: `Agent` tool | **implemented, live-safe** (factored from `launch.py`) |
| opencode (anomalyco/opencode) | `opencode` | yes: plugin `permission.evaluate` gate (**proven fail-closed**) | yes: native `subagent` tool | **implemented, live-safe (P1.4)** -- launcher-enforced turn/budget/wall caps |
| OpenAI Codex CLI | `codex` | no proven hook parity yet | no | **implemented, fail-closed** adapter (lab/offline only) |
| Claude Agent SDK / own loop | `agent-sdk` | in-process `ScopeInterceptor` (fail-closed, tested); SDK loop pending | no | **implemented, fail-closed** adapter (lab/offline only) |

## Per-engine work

**`opencode`** — the strongest fit, and now **implemented** in `engines/opencode.py` (open-source
terminal agent; repo `anomalyco/opencode`, formerly `sst/opencode`; docs opencode.ai; verified against
the installed **v2.5.1**). Most of the adapter is *projection*, not reimplementation, because opencode
supplies the hard primitives natively:
- **Skills load unchanged.** opencode discovers `.claude/skills/` (and `~/.claude/skills`) directly as a
  compatibility source; its `skill` tool / `@id` mirror Claude Code's Skill tool, so Redstrike's skills are
  picked up with **no conversion**.
- **Per-agent model pinning + subagents.** Agents/subagents live in `.opencode/agents/*.md` with
  `model: provider/model#variant`, spawned via a built-in `subagent` tool into fresh child context — the
  `*-verify` reviewer pattern AND the reviewer-on-one-model / executor-on-another split both map cleanly.
- **MCP**, **per-agent allow/ask/deny permissions**, **`AGENTS.md`** rules, and headless **`opencode run`**
  (flags `--agent`, `--format json`, `--session/-c/--fork`, `--archived`, `--auto`).

What the adapter does (all exercised end-to-end on v2.5.1):
- `prepare()` reuses `launch.prepare_runtime` (same `scope.json` projection as Claude Code) and renders
  `.opencode/` into the engagement: `opencode.jsonc` (registers the gate plugin + a coarse `policies`
  backstop), the **scope-gate plugin**, and `AGENTS.md` from the RoE.
- `build_invocation()` builds the `opencode run` argv (interactive TUI with `--prompt`; autonomous
  `run --auto --format json -m <model>`); `run()` execs opencode with the gate env + an audit head/footer.
- **the scope gate (defense layer 2) — PROVEN, not theoretical.** opencode's `execute.before` hook can
  inspect but not reliably block; its load-bearing dynamic-deny path is the plugin
  **`ctx.permission.hook("evaluate")`**, which fires per tool call with `{action, resources, agent}` and
  can set `effect = "deny"`. The rendered plugin shells to `hooks/opencode_scope_gate.py`, a thin bridge
  that reuses `scope_gate.evaluate()` **verbatim** (one source of truth) and maps opencode actions ⇄ the
  gate's tool shape. Verified live: out-of-scope `curl` denied with Redstrike's own message, in-scope
  allowed, and a thrown / missing-scope / bridge-error evaluation **fails CLOSED** (opencode denies across
  read/shell/grep/glob, even under `--auto`). The plugin spawns the bridge **through the shell** so a
  Windows Store-Python App Execution Alias resolves as it would in a terminal.
- **MCP is isolated -- deny-all by default, governed allowlist on opt-in (P1.5).** (1) `prepare()`
  points `OPENCODE_CONFIG_DIR` at an empty, engagement-local `.opencode-config/` so opencode loads
  **no** ambient `~/.config/opencode` (where global MCP servers live; verified on v2.5.1). Provider
  auth lives in the separate *data* dir, so models still work. (2) With no allowlist the rendered
  `opencode.jsonc` declares no project servers (`mcp.servers: {}`) and carries the policies hard-deny
  `{action: "mcp.use", resource: "*"}`; the bridge hard-denies every `mcp*` action. When the operator
  declares `scope.yaml` `mcp_servers:`, `mcp_wiring.py` renders ONLY those servers into
  `mcp.servers`, omits the static deny-all, and the bridge allowlists MCP actions to those declared
  server names while still running the shared `scope_gate.evaluate` over the call's resources/inputs
  (out-of-scope hosts denied). An undeclared/ambient server remains denied.
- **Live-safe (P1.4).** `supports_tool_gating = True` and opencode is in `engines.available()`.
  The gate is proven fail-closed; MCP is deny-all by default / allowlisted + scope-gated on opt-in; `OpencodeEngine.run` streams
  `opencode run --format json`, counts tool calls/steps, sums cost events (/ result totals), enforces
  `--max-turns`, `--max-budget-usd` and `REDSTRIKE_OPENCODE_WALL_SECONDS`, and kills the process group
  on a cap. A cap stop returns `rc=0` with `error_max_turns` / `error_max_budget` / `error_timeout` so
  the loop treats it as a bounded leg, not a crash. Local Ollama/vLLM provider config is injected into
  `opencode.jsonc` when selected (loopback-only; non-loopback raises ValueError at prepare).
- **Console model choice (P1.4).** The Connections view's **opencode** card connects authless to the
  engine and shows a model dropdown fed by `GET /api/auth/opencode/models`; selecting a model sets
  `OPENCODE_MODEL`, which launched CLI children inherit (`REDSTRIKE_ENGINE=opencode` +
  `OPENCODE_MODEL`). Ollama/vLLM cards work the same way as loopback local providers. See
  [`LOCAL-MODELS.md`](LOCAL-MODELS.md).
- **Any model, incl. DeepSeek:** opencode runs any provider/model (models.dev catalog, custom
  OpenAI-compatible providers, local Ollama/vLLM, OpenRouter). DeepSeek V4.1 Flash ships in the bundled
  catalog as **`opencode/deepseek-v4.1-flash-free`** (confirmed via `opencode models` on v2.5.1, runs
  unauthenticated); a direct-provider `deepseek/…` slug needs a configured provider + key, so take the
  exact id from opencode's own `/models` catalog rather than hardcoding one. Per-agent pinning is how you
  **avoid the single-model cross-review collapse** below (pin the reviewer/adversary to a 2nd model).

**`codex`** -- **implemented fail-closed** in `engines/codex.py` (P1.4). `prepare()` writes
`AGENTS.md` (RoE + lab-gated policy), an engagement-local isolated `.codex-home/config.toml`, and
`runtime/codex-policy.json` (`fail_closed: true`, `live_eligible: false`); `build_invocation()`
emits `codex exec --json ... --model <m> <prompt>`; `run()` refuses a missing scope record (rc 2)
and uses the isolated `CODEX_HOME`. **`supports_tool_gating` stays `False`** until a Codex
approval/sandbox policy proves out-of-scope + governance-write denial with fail-closed parity, so
`get_engine` refuses it for live targets. Subagents remain future work.

**`agent-sdk`** -- **implemented fail-closed** in `engines/agent_sdk.py` (P1.4). The
in-process tool-call interceptor is real: `ScopeInterceptor` / `gate_tool_call` reuse
`hooks/scope_gate.evaluate` verbatim and fail closed on missing/unreadable scope, unrecognised
tools, invalid decisions, and internal errors. `prepare()` renders `.agent-sdk/config.json` +
`runtime/agent-sdk-policy.json` and runs a fail-closed self-check (unknown tool must deny).
`run()` verifies the interceptor before spawning `engines/agent_sdk_runner.py`, which returns rc 2
with an explicit message rather than starting an ungated loop. The full SDK loop, sub-agent spawner
and turn/budget accounting are still pending, so **`supports_tool_gating` stays `False`** and
`get_engine` refuses it for live targets. Flip it to `True` only once every SDK tool call routes
through `ScopeInterceptor` and parity tests pass.

## Model routing + the concurrent shard pool

`build_invocation` takes two model knobs, both omitted-by-default (no flag ⇒ the engine keeps its single
global default, byte-for-byte the legacy behavior):

- **`--model <m>`** routes THIS leg to one model — reasoning-heavy work (orchestration, chaining, the
  white-box code-audit, the adversarial second reviewer) to a top model; mechanical / reviewer / recon
  legs to a cheaper one.
- **`--shard-models a,b,…`** drives the **concurrent multi-process hunt pool** (`runloop.drive_pool`).
  With **>1** entry, `redstrike run --autonomous` fans one **shard per model** out at once — each a fresh
  `claude -p` leg on its own session — and joins them into a *wave*, then resumes wave after wave until the
  completion contract trips. A different model per shard is a cheap **diversity pass** that raises recall.
  With no / one entry the run stays on the single-session resumer (`runloop.drive`), unchanged.

The pool is threads over subprocess-blocking legs (not `ProcessPoolExecutor`): one crashed shard is isolated
and never kills the others; the global budget is **partitioned** across shards up front (no shared mutable
counter); the shared ledgers (`coverage.py` / `surface.py` / `dedup.py`) are concurrency-safe via a
cross-process file lock + atomic rename; and every shard's attempts are aggregated into the run diagnostics.

## Multi-provider (Shape A) — same engine, a different model/vendor via env

This is a **different axis** from the engine-adapter work above. The adapters swap the whole agent loop
(`claude` → Codex / Agent SDK). **Shape A keeps the one `ClaudeCodeEngine`** — and therefore the scope
gate (defense **layer 2**) and the OS sandbox wiring — and simply points that same `claude` binary at a
provider other than Anthropic by setting environment variables. No proxy, no new engine, no change to the
spawn code: the launcher already lets `os.environ` flow into the `claude` child, so the provider is chosen
entirely in env.

Three providers are modelled, all in the same `engine_group = "anthropic"` (they speak the native
Anthropic **Messages** API):

| provider | kind | base_url (ROOT) | auth var | default model |
|---|---|---|---|---|
| `anthropic` | native · trust anchor | *(default endpoint — set nothing)* | `ANTHROPIC_API_KEY` (or `CLAUDE_CODE_OAUTH_TOKEN`) | `claude-opus-5-5` |
| `openrouter` | third-party gateway (can be cross-vendor) | `https://openrouter.ai/api` | `ANTHROPIC_AUTH_TOKEN` | `anthropic/claude-opus-5-5` |
| `deepseek` | third-party single-vendor | `https://api.deepseek.com/anthropic` | `ANTHROPIC_AUTH_TOKEN` | `deepseek-flash` |

A selection expands into `ANTHROPIC_BASE_URL`, `ANTHROPIC_MODEL` + the tier pins
(`ANTHROPIC_DEFAULT_{OPUS,SONNET,HAIKU}_MODEL`, `CLAUDE_CODE_SUBAGENT_MODEL`), the auth token, and
`CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS=1`. The **native default resolves to NO env mutation at all** —
`redstrike run` with no provider selection is byte-identical to running `claude` directly.

> **DeepSeek model ids (refreshed 2026-12-20).** Per DeepSeek's live API docs the current ids are
> `deepseek-flash` (served by DeepSeek-V4.1-Flash) and `deepseek-v4-pro` (base URLs unchanged —
> `https://api.deepseek.com` / `…/anthropic`, no `/v1`); the older V3-era names were retired. `providers.py`, `scripts/console_control.py` and the tier pins above use the live
> ids; on OpenRouter the matching slugs are `deepseek/deepseek-v4.1-flash` and
> `deepseek/deepseek-v4-pro`. Re-check the provider docs when bumping versions. (This is the
> Claude-path provider axis; opencode is separate — its bundled catalog exposes DeepSeek V4.1 Flash as
> `opencode/deepseek-v4.1-flash-free`, confirmed via `opencode models` on v2.5.1.)

### The three gotchas (why a careless setup 404s / 400s / double-bills)

1. **ROOT base_url, not `/v1`.** Claude Code appends `/v1/messages` itself. A base_url ending in `/v1`
   becomes `/v1/v1/messages` → **404**. Always give the provider's ROOT (e.g. `…/api`, `…/anthropic`),
   never the `…/v1` endpoint. `doctor` and the preflight surface this shape check.
2. **`ANTHROPIC_API_KEY` must be empty** when using a third-party `ANTHROPIC_AUTH_TOKEN`: if both are set
   the API key wins and the run silently goes back to (and bills) native Anthropic. Selecting a
   third-party provider therefore *clears* `ANTHROPIC_API_KEY` to `""`.
3. **Real slugs vs. auto-map.** A gateway needs the provider's real model slug (e.g.
   `anthropic/claude-opus-5-5`), not a bare alias like `opus`/`sonnet` — OpenRouter 400s a bare alias,
   and DeepSeek only auto-maps `claude-*` names. So on a third-party run the launcher **does not pass
   `--model <alias>`**; the resolved `ANTHROPIC_MODEL` env var drives the model instead.

### Profiles (role → provider/slug pins)

- **`max-trust`** *(default, live-safe)* — native Anthropic end-to-end: the trust anchor. Opus executor,
  Sonnet reviewers, Haiku recon (today's tiering). Resolves to no env mutation.
- **`balanced`** *(lab-only until attested)* — via OpenRouter: a DeepSeek executor/recon with Claude
  reviewers → **cross-vendor** verification. Whether subagent tier-pins route under a gateway is an
  empirical UNKNOWN to confirm at onboarding.
- **`cheap`** *(lab-only)* — single-vendor DeepSeek end-to-end. Executor and reviewer share a vendor, so
  cross-model verification is reduced; the report must carry that caveat.

### The lab-only / unproven gate (the safety line)

A non-native provider/profile is **UNPROVEN** in P1 (there is no attestation producer yet) and is
therefore **not live-eligible by default**. It runs only behind an explicit opt-in — `--allow-unproven-model`
on the CLI (or the console's recorded data-egress consent) — mirroring how `get_engine(allow_ungated=…)`
gates a half-built engine. Pointing `ANTHROPIC_BASE_URL` at a third party means the **whole engagement
context egresses to that endpoint**, so `redstrike run` prints a one-time data-egress warning plus the
cross-model-verification caveats before a third-party leg. Keys live in env / the secret store only, never
in argv, logs, findings, or the report.

### CLI surface

- `redstrike models` — list providers + profiles + the active selection + masked key status
  (`redstrike models providers` / `… profiles` sub-list).
- `redstrike models use <profile|provider> [--model SLUG]` — persist a selection to
  `~/.redstrike/config.json` and print the resolved env plan + safety posture + routing caveats. Runs nothing.
- `redstrike models key <provider> [--clear]` — store (hidden `getpass`) / clear the provider api key in the
  secret store. Never echoed.
- `redstrike config get|set|path` — thin accessor over `~/.redstrike/config.json` (`profile`/`provider`/`model`).
- `redstrike run … [--provider P] [--profile PR] [--model SLUG] [--allow-unproven-model]` — resolve + apply
  the provider env, gate eligibility, then launch. `doctor` shows the resolved provider block + base_url
  shape + masked key + safety posture.

## Wiring (done)

1. `redstrike --engine <id> …` (global flag; default `$REDSTRIKE_ENGINE` or `claude-code`) selects
   the backend; `cmd_run` / `_run_autonomous` / `doctor` resolve it via `engines.get_engine(...)`.
2. `cmd_run` / `_run_autonomous` drive `eng.prepare` → `eng.gate` → `eng.build_invocation` →
   (`eng.runtime_artifacts` + argv on `--dry-run` / unavailable engine) → `eng.auth_status` →
   `eng.run`. No module calls `launch.*` / `preflight.*` for the run path directly any more.
3. `doctor` prints the selected engine (+ whether it's live-safe), lists `engines.available()`,
   and renders `eng.preflight(repo)` (guarded: a not-yet-implemented engine is reported, not fatal).
4. Tests (`cli/tests/test_engines.py` + `cli/tests/test_p14_engines.py`): registry defaults +
   fail-closed refusal, implemented Codex/Agent SDK adapters, bounded live-safe opencode runner;
   a fake engine asserts `run` dispatches through the adapter; the `claude-code` dry-run is asserted
   unchanged (runtime artifacts + key flags). Existing CLI/autonomous tests stay green.

`get_engine()` is fail-closed by default, so selecting a half-built engine (`--engine codex`) for a
live run is refused rather than running ungated — adding an engine can't silently weaken a run.

## Next (per-engine, still open)

`OpencodeEngine` is live-safe and selectable from the CLI and console (including local Ollama/vLLM
models and the console model dropdown). `CodexEngine` and `AgentSDKEngine` are implemented
fail-closed adapters: Codex needs a proven PreToolUse-equivalent hook (or wrapper) before flipping
`supports_tool_gating`; Agent SDK needs its loop wired through the tested `ScopeInterceptor` plus
the sub-agent spawner. Non-loopback local model endpoints remain an explicit opt-in
(`REDSTRIKE_ALLOW_REMOTE_LOCAL_MODELS=1`) and should be paired with OS-level confinement in
production deployments.
