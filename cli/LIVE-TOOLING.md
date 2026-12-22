# Live tooling, evidence capture, and governed MCP

This closes the live-tooling gap without adding a multi-service stack: a built-in recording proxy,
a real Playwright browser-drive executor, persistent scope-gated shell sessions, and governed MCP
wiring across engines. Everything is stdlib-only except the optional `playwright` package used by
the real browser driver; local fixture tests run fully offline.

## 1. Built-in recording proxy (`recording_proxy.py`)

`RecordingProxy` is a loopback HTTP forward proxy bound to one engagement:

```bash
redstrike proxy serve --engagement <eng> [--port 0] [--json]
# prints url + writes runtime/proxy.json (history path, port, pid)
export HTTP_PROXY=http://127.0.0.1:<port> HTTPS_PROXY=http://127.0.0.1:<port> RS_PROXY=...
```

- **Scope at transport (fail-closed).** Every request/CONNECT host is classified with the same
  `hooks/scope_gate.classify` logic. A missing `runtime/scope.json` refuses to start; an
  out-of-scope host gets `403` before any upstream connection is opened and is logged only to
  `runtime/proxy_denied.jsonl` (never mixed into target history). The proxy binds loopback only.
- **Canonical history.** In-scope exchanges are appended atomically to
  `proxy-context/http_history.json` in the canonical `exchanges[]` shape (`id: px-…`, method/host/
  path/status/mime/length/ms/ts/params/req/res, `source: "redstrike-proxy"`). Duplicate ids are
  suffixed idempotently.
- **Redaction.** Header names + param names survive; secret values are stripped through the shared
  `audit.redact_text` choke point plus header-level redaction for `Authorization`/`Cookie`/
  `Set-Cookie`/API-key headers. Replay-faithful structure is preserved: `Next-Action` and the
  multipart `Content-Type` boundary / bound-state body survive verbatim.
- **Protocols (honest limits).** Plain HTTP request/response and streaming/SSE bodies are recorded.
  WebSocket upgrades are recorded as handshake metadata (`protocol: "websocket"`, frames not
  captured). `CONNECT` tunnels for HTTPS are scope-checked and recorded as opaque tunnel metadata
  (`protocol: "tunnel"`, bytes up/down, note: TLS not decrypted). For decrypted HTTPS capture use a
  TLS-terminating proxy (Caido/Burp) and `redstrike proxy import` / its MCP export.
- **Evidence back-fill.**
  ```bash
  redstrike proxy backfill --engagement <eng> --exchange px-… --finding RS-2026-001 --json
  ```
  The raw request+response is captured through `scripts/evidence_capture.py` (sha256 + success
  execution receipt), and the exchange is updated with `finding`, `evidence_ref`, `receipt_id` so
  a finding cites both the history id and the sealed vault artifact.
- **Env helper.** `RecordingProxy.env()` returns `HTTP_PROXY`/`HTTPS_PROXY`/`RS_PROXY`; browser
  plans and tools inherit `RS_PROXY` automatically.

## 2. Real browser driver (`browser_driver.py`)

`browser_backend.py` resolves/configures a backend (`enablements.browser_backend` or
`RS_BROWSER_BACKEND`) and now exposes `driver_status()` readiness. `browser_driver.py` executes a
declarative, scope-gated navigation plan:

```bash
redstrike browser status <eng> --json
redstrike browser drive <eng> --plan plan.json [--finding-id RS-2026-001] \
    --approve-state-change [--takeover] --json
```

```json
{
  "backend": "playwright",
  "proxy": "http://127.0.0.1:8899",
  "cookie_jar": "auth/storage_state.json",
  "takeover_before": "Complete MFA",
  "state_change": true,
  "actions": [
    {"op": "navigate", "url": "https://app.example/login"},
    {"op": "fill", "selector": "#user", "value": "tester"},
    {"op": "click", "selector": "button[type=submit]", "state_change": true},
    {"op": "dom_capture", "name": "after.html"},
    {"op": "screenshot", "name": "after.png"},
    {"op": "expect_text", "selector": "body", "text": "Welcome"},
    {"op": "wait", "ms": 250}
  ]
}
```

Supported ops: `navigate`/`goto`, `fill`, `click`, `wait`, `sleep`, `expect_text`, `evaluate`,
`reload`, `screenshot`, `dom_capture`, `save_cookie_jar`.

- **Scope fail-closed.** Missing scope or any navigation/start URL outside ignored scope is refused
  BEFORE the browser launches. With Playwright, a `page.route` guard additionally aborts out-of-scope
  requests before they leave the browser, and a post-navigation check catches redirects.
- **Approval + takeover.** Any `state_change` plan/action requires `approve_state_change` /
  `--approve-state-change` or the drive stops at `approval-required`. `takeover_before` or an
  action's `operator_takeover` calls the operator callback (default: interactive TTY prompt;
  non-TTY declines fail-closed) for MFA/CAPTCHA pauses — no CAPTCHA bypass/spoofing.
- **Context attribution.** `RS_PROXY`/`HTTP_PROXY` routes the context through the recording proxy;
  `RS_USER_AGENT` + `RS_ID_HEADER` are applied as the declared traffic identity (identification,
  never fingerprint spoofing); a Playwright storage-state `cookie_jar` is loaded and saved back.
- **Evidence.** DOM captures with `--finding-id` are deposited via `scripts/evidence_capture.py`
  (`dom_capture` type with execution receipt) and listed in the session manifest.
- **Artifacts.** Every run writes `<eng>/browser-sessions/<session>/session_manifest.json` plus
  screenshots/DOM/storage-state; failures still write an honest `failed` manifest.
- **Backend limits.** `playwright` is the headless driver implemented here. The other contract
  names (`claude-in-chrome`, `chrome-devtools-mcp`, `puppeteer`) are operator/MCP tool surfaces;
  configuring one without a matching connector returns `needs-browser` / `backend-unavailable`
  (fail-closed, never a silent swapped/ungated driver).

## 3. Persistent shell sessions (`shell_session.py`)

Cross-platform stdlib broker — no tmux dependency:

```bash
redstrike shell open  <eng> [--session ID] --json
redstrike shell run   <eng> --session ID --command "ls -la" [--allow-defer] [--timeout 30] --json
redstrike shell list  <eng> --json
redstrike shell close <eng> --session ID
```

- `open` launches a detached broker process owning ONE persistent shell (`cmd /Q /K` on Windows,
  `$SHELL` / `/bin/sh` on POSIX). It listens on `127.0.0.1:<ephemeral>` with a random per-session
  token stored in `runtime/shells/<id>.json` (agent-denied governance path). Cwd/env/shell state
  survive across CLI calls; output is framed with unique markers (status + exit code).
- **Same scope/approval boundary.** Every command is first evaluated by `hooks/scope_gate.evaluate`
  with the engagement scope, gate policy, approvals and protected paths: out-of-scope hosts and
  governance writes are **denied** (no shell execution), unapproved non-readonly commands **defer**
  by default (read-only local commands such as `echo`/`ls`/`cat` pass), and missing/corrupt scope
  fails closed. `--allow-defer` evaluates in-scope commands without waiting for approval (out-of-
  scope still denied); `--no-gate` is an explicit operator-only escape hatch.
- A redacted transcript is appended to `runtime/shell_log.jsonl`; `close` terminates the broker +
  shell and removes the state file.
- The broker refuses to start without `runtime/scope.json` and binds loopback only.

## 4. Governed MCP wiring (`mcp_wiring.py`)

The single `scope.yaml` `mcp_servers:` allowlist is now translated by one engine-neutral module:

| Engine | Rendering |
|---|---|
| Claude Code | `runtime/mcp-governed.json` via `mcp_wiring.claude_config()` + `--strict-mcp-config` (unchanged shape) |
| opencode | `mcp.servers` block in `opencode.jsonc` (`local`/`remote` shape) + static policies; deny-all `mcp.use` only when the allowlist is empty |
| Codex | stays disabled (fail-closed adapter) |

The opencode gate bridge (`hooks/opencode_scope_gate.py`) now **allowlists MCP actions to the
declared server names only** (whole-segment match on action/resource) and passes an allowed call
through the shared `scope_gate.evaluate` so its resources/inputs are still scanned for out-of-scope
hosts. Undeclared servers and the no-allowlist default remain denied. Ambient global MCP is still
cut off by the empty `OPENCODE_CONFIG_DIR` isolation.

```bash
redstrike mcp status <eng> --json
```

New tools exposed via an allowlisted MCP server therefore ride the same governance boundary as the
native proxy/browser/shell tools — no ambient MCP reopen.

## 5. Verification (offline)

- `cli/tests/test_recording_proxy.py` — local fixture HTTP/SSE/CONNECT server, scope refusal
  before upstream, denied log separation, redaction + replay-faithful header preservation, atomic
  history/idempotent ids, evidence backfill receipt, env helper.
- `cli/tests/test_browser_driver.py` — injected fake backend: scope deny, approval-required,
  operator takeover decline/accept, full plan artifacts + dom_capture evidence receipt, failure
  manifest, traffic identity/proxy config, backend readiness statuses.
- `cli/tests/test_shell_session.py` — real detached broker: open/run/list/close, state persistence,
  readonly pass, out-of-scope deny, deferred vs executed command, missing-scope refusal/idempotency.
- `cli/tests/test_mcp_wiring.py` — allowlist shapes, opencode allowlist rendering (and default
  deny-all), bridge allowlist + input scope scan, `mcp status` CLI.
- `cli/tests/test_live_tooling_cli.py` — parser flags + CLI handlers for proxy/browser/shell/mcp.
