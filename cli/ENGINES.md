# Engine adapters — driving Redstrike with an engine other than Claude Code

**Status: wired.** `redstrike_cli/engines/__init__.py` defines the seam and names today's Claude
Code engine; `redstrike run` / `doctor` resolve an engine via `get_engine()` and drive it through
the adapter. A `--engine <id>` flag (default `$REDSTRIKE_ENGINE` or `claude-code`) selects it. The
other adapters are still skeletons — selecting one is refused fail-closed for live runs. The
`claude-code` path is behaviorally unchanged (same runtime artifacts, same argv, same gates).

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
| Isolation | `--strict-mcp-config --mcp-config runtime/mcp-none.json` | ❌ engine-specific |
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
| Claude Code (native `claude`) | `claude-code` | ✅ PreToolUse hook | ✅ `Agent` tool | **implemented** (factored from `launch.py`) |
| opencode (anomalyco/opencode) | `opencode` | ⬜ needs plugin/MCP scope-gate parity | ✅ native `subagent` tool | skeleton (**strongest-fit**) |
| OpenAI Codex CLI | `codex` | ⬜ needs sandbox/approval parity | ⬜ | skeleton |
| Claude Agent SDK / own loop | `agent-sdk` | ⬜ in-process interceptor | ⬜ | skeleton |

## Per-engine work

**`opencode`** — the strongest fit (open-source terminal agent; repo `anomalyco/opencode`, formerly
`sst/opencode`; docs opencode.ai). Most of the adapter is *projection*, not reimplementation, because
opencode supplies the hard primitives natively:
- **Skills load unchanged.** opencode's skill system discovers `.claude/skills/` (and `~/.claude/skills`)
  directly; its `skill` tool / `@id` mirror Claude Code's Skill tool. Redstrike's 136 skills +
  `.claude/skills` tree are picked up with **no conversion** (do NOT set `OPENCODE_DISABLE_CLAUDE_CODE`).
- **Per-agent model pinning + subagents.** Agents/subagents live in `.opencode/agents/*.md` (or JSONC)
  with `model: provider/model`, spawned via a built-in `subagent` tool into fresh child context. The
  `*-verify` reviewer pattern AND the reviewer-on-one-model / executor-on-another split both map cleanly.
- **MCP** (local + remote), **per-agent allow/ask/deny permissions**, **`AGENTS.md`** (falls back to
  `CLAUDE.md`) rules, and headless **`opencode run` / `opencode serve --attach`** for programmatic driving.
- `prepare()`: project the RoE into `AGENTS.md`; render an opencode permission config (`opencode.jsonc`)
  from the **same** `scope.json` projection used for `settings.json`; isolate ambient config.
- `build_invocation()`: build `opencode run`/`serve` argv with per-leg model routing.
- `run()`: parse opencode's event stream into the audit / defer path.
- **gating parity — the one real risk:** opencode's permission model is **static** `{action, resource,
  effect}` rules, but Redstrike's scope gate is **dynamic per-request** ("is *this* asset in scope?") and
  must FAIL CLOSED. Reproduce it with an opencode **plugin / pre-tool hook** or an **MCP-mediated gate**
  reusing `hooks/scope_gate` logic. Until that denies out-of-scope assets + governance-file writes and
  fails closed, `supports_tool_gating` stays False (so `get_engine` refuses it for live targets).
- **Any model, incl. DeepSeek:** opencode runs any provider/model (models.dev catalog, custom
  OpenAI-compatible providers, local Ollama/vLLM, OpenRouter). DeepSeek V4.1 Flash is `deepseek/deepseek-flash`
  (provider id `deepseek`, key via `/connect` or `DEEPSEEK_API_KEY`, opencode ≥ v1.18.30). Per-agent pinning
  is how you **avoid the single-model cross-review collapse** below (pin the reviewer/adversary to a 2nd model).

**`codex`** — plausible: Codex reads `AGENTS.md` and has approval modes.
- `prepare()`: project the RoE into `AGENTS.md`; render a Codex-shaped tool-permission/sandbox
  policy from `scope.json` in place of `settings.json`.
- gating parity: Codex's approval/sandbox policy must deny out-of-scope + governance writes and
  fail closed. Until then `supports_tool_gating = False`.
- subagents: map the reviewer pattern onto Codex sub-invocations.

**`agent-sdk`** — Redstrike owns the loop, so the scope gate becomes an **in-process tool-call
interceptor** reusing `hooks/scope_gate` logic directly. This can be the *strongest* gating of the
three (no reliance on an external hook contract). Work: the loop, tool wiring, a sub-agent spawner
for reviewers, turn/budget accounting. `PLAN.md` already names the Agent SDK the escape hatch for
autonomous / in-process approval UI (M5+).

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
| `deepseek` | third-party single-vendor | `https://api.deepseek.com/anthropic` | `ANTHROPIC_AUTH_TOKEN` | `deepseek-chat` |

A selection expands into `ANTHROPIC_BASE_URL`, `ANTHROPIC_MODEL` + the tier pins
(`ANTHROPIC_DEFAULT_{OPUS,SONNET,HAIKU}_MODEL`, `CLAUDE_CODE_SUBAGENT_MODEL`), the auth token, and
`CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS=1`. The **native default resolves to NO env mutation at all** —
`redstrike run` with no provider selection is byte-identical to running `claude` directly.

> **⚠ DeepSeek model-id drift (verify before relying on it).** The DeepSeek pins above
> (`deepseek-chat` / `deepseek-reasoner`, also the OpenRouter `deepseek/*` slugs and the
> `scripts/console_control.py` provider table) predate DeepSeek's **V4 generation**: per DeepSeek's
> current docs the live ids are `deepseek-flash` (served by DeepSeek-V4.1-Flash) and `deepseek-v4-pro`
> (base URLs unchanged — `https://api.deepseek.com` / `…/anthropic`, no `/v1`); the older
> `deepseek-chat` / `deepseek-reasoner` ids appear deprecated. Confirm against DeepSeek's live docs
> before updating the `providers.py` / `console_control.py` defaults. (opencode spells the same model
> `deepseek/deepseek-flash`.)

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
4. Tests (`cli/tests/test_engines.py`): registry defaults + fail-closed refusal + skeleton-on-use;
   a fake engine asserts `run` dispatches through the adapter; the `claude-code` dry-run is asserted
   unchanged (runtime artifacts + key flags). Existing CLI/autonomous tests stay green.

`get_engine()` is fail-closed by default, so selecting a half-built engine (`--engine codex`) for a
live run is refused rather than running ungated — adding an engine can't silently weaken a run.

## Next (per-engine, still open)

Implement an `OpencodeEngine` (closest to drop-in — opencode loads `.claude/skills/` natively and has
per-agent model pinning + a `subagent` tool; see **Per-engine work**) / `CodexEngine` / `AgentSDKEngine`,
and flip its capability flags to `True` only once its tool-gating reaches fail-closed parity (then it
appears in `engines.available()` and `get_engine` stops refusing it).
