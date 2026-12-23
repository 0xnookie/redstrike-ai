# Engine generality, local models, and console opencode

This makes the engine seam real beyond Claude Code: **opencode is now live-safe**, the **Codex** and
**Agent SDK** adapters are implemented fail-closed, **local Ollama / vLLM** endpoints are first-class
in governed (loopback-only) mode, and the console can **connect opencode and choose its model**.

## 1. Engine capability matrix

| Engine id | Status | In-session gate | Subagents | Bounded autonomous caps |
|---|---|---|---|---|
| `claude-code` | live-safe (default) | PreToolUse `scope_gate` hook | yes (`Agent`) | `--max-turns`, `--max-budget-usd` |
| `opencode` | **live-safe** | plugin `permission.evaluate` -> `hooks/opencode_scope_gate.py` (same `scope_gate.evaluate`, fail-closed) | yes (native `subagent`) | **launcher-enforced** in `OpencodeEngine.run` |
| `codex` | implemented, **fail-closed** | not yet at parity (`supports_tool_gating=False`) | no | lab/offline only; refused for live by `get_engine` |
| `agent-sdk` | implemented, **fail-closed** | in-process `ScopeInterceptor` / `gate_tool_call` ships and is tested; full SDK loop not wired (`supports_tool_gating=False`) | no | lab/offline only; refused for live by `get_engine` |

`engines.available()` now returns `["claude-code", "opencode"]`. Selecting `--engine codex` or
`--engine agent-sdk` is still refused for live targets unless a lab caller passes
`allow_ungated=True`; the adapters implement the full contract (`prepare` / `gate` /
`build_invocation` / `run` / `preflight`) instead of raising `NotImplementedError`, and fail closed
on missing scope / unknown tool.

### opencode live-safe details

- **Turn cap.** `OpencodeEngine.run` streams `opencode run --format json`, folds each event into an
  `autorun.RunSummary`, and counts unique tool-call ids + step-finish events. Reaching
  `max_turns` terminates the whole process group (`taskkill /T` on Windows, `killpg` on POSIX).
- **Budget cap.** Per-step `step_finish.part.cost` values are summed (or a `result` event's
  cumulative `total_cost_usd` / `cost_usd` is taken as the max) and the leg is stopped when the cap
  is reached. Cost/tokens flow into `RunSummary` and therefore into the cost attribution,
  budget guardrails, and fresh-context token thresholds.
- **Wall-clock backstop.** `REDSTRIKE_OPENCODE_WALL_SECONDS` (default `3600`) stops a runaway leg.
- **Cap stops are clean legs, not crashes.** A cap exit returns `rc=0` with a diagnostic subtype
  (`error_max_turns`, `error_max_budget`, `error_timeout`) and `stop_reason` set so the resume loop
  does not waste crash retries; the audit trail records the head/footer like any other leg.
- **Gate + MCP isolation unchanged and fail-closed.** The rendered plugin calls the shared Python
  bridge, which reuses `scope_gate.evaluate()` verbatim, denies MCP actions, and denies on any
  error/missing scope. `OPENCODE_CONFIG_DIR` is relocated to an empty engagement-local dir and the
  rendered `opencode.jsonc` declares no MCP servers + `mcp.use` hard-deny.
- **OS sandbox honesty.** Like the Claude Code path, the OS network sandbox is host-dependent
  (absent on native Windows); the shared run banner / `doctor` preflight reports it. The scope gate
  plus bounded runner are the engine-level boundary; run in the disposable container or WSL2/Linux
  when OS-level confinement is required.

### Codex adapter (`cli/redstrike_cli/engines/codex.py`)

`CodexEngine` prepares shared runtime artifacts plus `AGENTS.md` (RoE + lab-gated policy),
`.codex-home/config.toml` (engagement-local isolated config, no ambient MCP) and
`runtime/codex-policy.json` (`fail_closed: true`, `live_eligible: false`, protected paths).
`build_invocation` produces `codex exec --json ... --model <m> <prompt>` for autonomous runs; `run`
rejects a missing/unreadable scope record before spawning (rc 2). It stays
`supports_tool_gating = False` until Codex has a proven PreToolUse-equivalent gate.

### Agent SDK adapter (`cli/redstrike_cli/engines/agent_sdk.py`)

The in-process interceptor is real and reusable:

```python
from redstrike_cli.engines.agent_sdk import ScopeInterceptor, gate_tool_call

ic = ScopeInterceptor(eng_dir / "runtime" / "scope.json", defer=True)
verdict = ic.evaluate("WebFetch", {"url": "https://evil.test/"})   # -> deny
assert verdict["decision"] == "deny"
```

`ScopeInterceptor` / `gate_tool_call` reuse `hooks/scope_gate.evaluate` verbatim and **fail closed**
on a missing/unreadable scope, an unrecognised tool, an invalid decision, or any internal error.
`prepare()` renders `.agent-sdk/config.json` + `runtime/agent-sdk-policy.json` and runs a
fail-closed self-check (unknown tool must deny). `run()` verifies the interceptor before spawning
`engines/agent_sdk_runner.py`, which returns rc 2 with an explicit message rather than starting an
ungated model loop. Flip `supports_tool_gating` to `True` only once the SDK loop routes every tool
call through `ScopeInterceptor` and parity tests pass.

## 2. Local Ollama / vLLM (governed loopback mode)

`cli/redstrike_cli/local_models.py` is the stdlib-only shared seam (CLI + console + opencode
engine). Both local backends run through the **opencode engine**, so they inherit its fail-closed
scope gate and bounded runner.

| Provider | Default base URL | Env overrides (first set wins) | Model id prefix |
|---|---|---|---|
| `ollama` | `http://127.0.0.1:11434` | `REDSTRIKE_OLLAMA_URL`, `OLLAMA_BASE_URL`, `OLLAMA_HOST` | `ollama/<tag>` |
| `vllm` | `http://127.0.0.1:8000/v1` | `REDSTRIKE_VLLM_URL`, `VLLM_BASE_URL` | `vllm/<served-id>` |

- **Loopback-only by default (fail-closed).** A non-loopback endpoint is refused with
  `ok: false, source: "refused"` in discovery and makes `OpencodeEngine.prepare` raise
  `ValueError` rather than silently falling back to a cloud model. For an intentional LAN /
  sovereign deployment set `REDSTRIKE_ALLOW_REMOTE_LOCAL_MODELS=1`.
- **Discovery.** Ollama `GET /api/tags`, vLLM `GET /v1/models` (bounded timeout/read, generic
  User-Agent, no user/engagement identity), degrading to the seed list on any error. A reachable
  server with zero models returns an honest empty list.
- **opencode config injection.** When the selected model starts with `ollama/` or `vllm/`, or
  `OPENCODE_PROVIDER` names a local provider, or a local base-URL env var is set, `prepare()`
  injects an `@ai-sdk/openai-compatible` provider block into the rendered `opencode.jsonc`
  (`provider.<id>.options.baseURL`, model entries).
- **CLI:**

```bash
# `models list` shows the Shape-A providers/profiles AND the opencode engine catalog (DeepSeek etc.)
redstrike models list
redstrike models providers

# list local endpoints + discovered models + opencode catalog (JSON with --json)
redstrike models local
redstrike models local --json

# persist the opencode engine + a model (writes engine+model to ~/.redstrike/config.json)
redstrike models use opencode --model opencode/deepseek-v4.1-flash-free
redstrike models use opencode               # retains/sets the bundled default (DeepSeek V4.1 Flash free)
redstrike models use opencode-go/deepseek-v4-pro   # direct opencode/<id> shorthand
redstrike models use max-trust              # switch back to native Claude (clears the opencode model)

# after `models use opencode`, plain run uses opencode/DeepSeek; a recognized model id also
# auto-selects the engine without --engine (opencode*/ollama/vllm -> opencode; claude-* -> Claude):
redstrike run <engagement> --autonomous
redstrike run <engagement> --autonomous --model opencode-go/deepseek-v4-pro
redstrike --engine opencode run <engagement> --autonomous --model opencode/deepseek-v4.1-flash-free

# or a local model (loopback Ollama/vLLM; provider block is rendered before prepare)
redstrike --engine opencode run <engagement> --autonomous --model ollama/llama3.2:latest
OPENCODE_MODEL=vllm/served-model redstrike --engine opencode run <engagement> --autonomous
```

The interactive home screen's model picker lists both **Claude Code (native)** models and the
**opencode** catalog (DeepSeek, local Ollama/vLLM, ...); selecting an opencode model auto-selects the
opencode engine, and selecting a native `claude-*` model uses Claude Code even when an opencode selection
was saved. `redstrike models use opencode` never stores a key (bundled `opencode/*` models are authless);
`redstrike models key opencode` explains that opencode manages its own provider auth (`opencode auth login`
for configured providers). Explicit `--engine claude-code` with an opencode/local model id is refused with a
hint instead of sending the slug to Claude.

## 3. Console: connect opencode + choose the model

The Connections view now has cards for **opencode**, **Ollama (local)** and **vLLM (local)**:

1. Click **Connect** on the **opencode** card (no key is required for bundled/free models; the
   provider is authless). The plane activates `_ENGINE_TARGET = "opencode"`, the snapshot reports
   `engine: "opencode"` and `engine_target: "opencode"`, and the launched CLI child inherits
   `REDSTRIKE_ENGINE=opencode`.
2. The card renders the **model dropdown**. Options come from `GET /api/auth/opencode/models`
   (backed by `opencode models` with a short-TTL cache and seed fallback; **Custom...** always
   remains). Selecting a model calls `POST /api/auth/opencode` with
   `{"action":"set_model","model":"..."}`, sets `OPENCODE_MODEL`, remembers the choice per provider,
   and surfaces it in the snapshot. The launched run receives the model via env (never argv/logs).
3. **Ollama / vLLM** cards work the same way: Connect activates opencode with
   `OPENCODE_PROVIDER=<id>`, the loopback base URL env, and the chosen model; their dropdowns call
   `GET /api/auth/ollama/models` / `GET /api/auth/vllm/models`. Switching between opencode / Ollama /
   vLLM scrubs the previous local provider env; connecting a Claude/OpenRouter/DeepSeek card returns
   to `claude-code` and scrubs opencode env. Disconnecting an authless card returns to native Claude.
4. Existing Shape-A providers (Claude/OpenRouter/DeepSeek) and their consent/model behavior are
   unchanged. Raw secrets are never placed in responses, argv, or logs.

## 4. Verification

- `cli/tests/test_local_models.py` — base URL normalization, loopback enforcement, Ollama/vLLM
  catalog parsing + seed fallbacks, opencode catalog CLI parsing, provider block rendering, CLI
  `models local`.
- `cli/tests/test_engine_generality.py` — opencode live-safe registry, local provider rendering,
  fail-closed remote URL refusal, bounded runner turn/budget/normal/missing-binary cases, event
  parser; Codex prepare/gate/invocation/scope-missing fail-closed; Agent SDK interceptor
  deny/pass/unknown/missing/corrupt scope + prepare/build/fail-closed run.
- `scripts/tests/test_console_control_opencode.py` — registry entries, authless connect/set_model/
  remembered model/switch/disconnect, local Ollama/vLLM activation + mutual exclusion, child env
  pinning, opencode/ollama/vllm model catalogs + cache + refused remote endpoint + route dispatch.
