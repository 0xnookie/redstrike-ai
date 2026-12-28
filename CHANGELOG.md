# Changelog

All notable changes to Redstrike AI are documented here. Releases follow [Semantic Versioning](https://semver.org/)
and tags are `vMAJOR.MINOR.PATCH`; the release workflow verifies the tag against `cli/redstrike_cli/__init__.py`
and extracts the matching section below for GitHub Release notes.

## [Unreleased]

### Added

- Interactive **console** for the home screen (bare `redstrike` on a TTY), modeled on a chat-style
  TUI: a **slash-command palette** (type `/` for a live, filterable list — `/open /new /status
  /verify /doctor /models /onboard /console /refresh /help /quit`; `/doctor`, `/status <id>`,
  `/verify <id>`, `/models` and `/console` run the matching subcommand in-process), a persistent
  **status footer** (`redstrike · N engagements · engine · model`), and command history (↑/↓).
  Raw-key mode is used only on a real terminal and auto-falls back to the existing line-based menu
  when a tty/termios is unavailable or `REDSTRIKE_NO_RAW=1` is set — the slash commands also work by
  typing them (`/doctor`↵) in line mode.
- `redstrike onboard` — guided first-run setup: pick the engine, run the `doctor` preflight (engine ·
  auth · platform · tools), and choose + persist a default model. Also reachable as `/onboard` in the
  console. It never authorizes a test — every engagement still needs its own signed scope.
- `redstrike completion <bash|zsh|fish>` — shell tab-completion. A thin stub delegates to a hidden
  `__complete` resolver that introspects the parser for subcommand names, per-command flags, and
  positional `choices`, and completes live engagement ids from `engagements/`.
- `redstrike --version` / `-V` (root alias; the rich `version` subcommand stays).
- `redstrike status --json` — machine-readable scope + findings summary (mirrors the human view).
- Global `--debug` flag (and `REDSTRIKE_DEBUG=1`): print the full traceback on an unexpected error.

### Changed

- `--help` is grouped by area with a readable usage line (the 35-subcommand brace dump is collapsed to `<command>`).

### Fixed

- **Autonomous money-burn loop on repeated approvals.** An autonomous run could resume indefinitely —
  deferring a slightly-different command each leg and spending its whole `--max-budget-usd` for zero
  coverage — because a newly-queued operator approval was counted as "progress" (`made_progress`),
  defeating the no-progress and blocked-on-approval breakers. A deferral is now treated as *pending
  work*, not advancement: a leg whose only output is a deferral correctly parks the run as
  `blocked-on-approval` (and the `--auto-resume` supervisor holds for `redstrike approve`) instead of
  looping.
- **Passive DNS recon deferred for approval in autonomous mode.** `dig` / `host` / `nslookup` against
  an in-scope host now PASS the scope gate in defer mode (they are read-only, reach only a resolver,
  and mutate nothing) instead of stalling the hunt before recon could start. The strict segment
  discipline still defers any compound that mixes in a non-passive head, and out-of-scope / mutating
  commands still take precedence.
- `redstrike doctor` tool roster rendered mojibake (`âœ—`/`âœ“`) on Windows — the shelled-out
  `doctor.sh` output is now decoded as UTF-8.
- Unexpected handler errors and Ctrl-C now produce a clean one-line message + conventional exit code
  (130 on interrupt) instead of a raw Python traceback.

## [0.1.0] - 2026-12-22

### Added

- **Scoped, gated engagement launcher** (`redstrike`): interactive and autonomous Claude Code runs with an
  authorization record, scope projection, PreToolUse scope gate, OS network-confinement preflight, approval
  defer/approve/resume loop, fleet supervision, and diagnostics.
- **Trust and provenance spine**: deterministic completion and coverage gates, per-class independent reviewers,
  finding contract (positive PoC + equivalent negative control + expected-vs-observed + CVSS 3.1), objective DAG,
  engagement-start workflow/skill/agent pinning, and MCP server config/tool-descriptor pinning.
- **Engagement intelligence**: multi-provider model selection and failover pool, cost/token attribution, adaptive
  coverage profiles, fresh-context handoff, durable state store, local loopback models, and the read-only web
  console with an opt-in localhost control plane.
- **Vulnerability coverage**: skills and reviewer agents across web, API, cloud, Active Directory, container,
  mobile, wireless, IoT, AI-agent, and smart-contract classes, with context feeders and a deterministic routing map.
- **Benchmark proof**: contamination-resistant flag-oracle labs, FP-trap false-positive discipline fixture,
  XBEN scorecard and protocol cards, CVE-Bench solver bridge and runbook, and a stdlib flag-oracle harness.
- **Security boundary**: `doctor --security`, loopback bind guards, first-class `container`/`egress` wrappers,
  and the lure-resistance suite.
- **Turnkey demo + agent surfaces**: `redstrike demo` offline fixture engagement, `redstrike mcp serve` scoped
  stdio MCP server with audit logging, and `redstrike skill list|lint|test|add` Agent Skill packaging.
- **CI/CD**: reusable `redstrike-scan` GitHub Action wrapping diff-scoped CI mode with SARIF/JUnit exports and
  severity/new-finding/wall-clock budgets, SemVer release workflow with changelog notes, SHA256SUMS, and a
  CycloneDX 1.5 SBOM, plus console unit tests in CI.
