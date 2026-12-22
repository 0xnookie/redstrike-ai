# Turnkey demo, scoped MCP server, and Agent Skills

Three operator/agent surfaces that make a fresh Redstrike checkout usable without a live engine or cloud key.
All three are stdlib-only and offline-testable.

## 1. `redstrike demo` — offline fixture engagement

```bash
redstrike demo                      # stages engagements/redstrike-demo-fp-trap/ from the committed fp-trap fixture
redstrike demo --json               # machine-readable result (paths, counts, console link)
redstrike demo --fixture flag-oracle --name "Lab Demo" --out /tmp/rs-demo   # lab-ready scope, no fabricated flags
redstrike console redstrike-demo-fp-trap    # open the staged engagement in the web console
```

What `demo` does (no engine, no network, no Docker, no API key):

1. Scaffolds a normal engagement under `<out>/engagements/<id>/` — `scope.yaml`, the operator
   `runtime/authorization.json`, and the projected `runtime/scope.json` — scoped to the local fixture only
   (`127.0.0.1` / `localhost`).
2. **`fp-trap` fixture (default):** stages the five accepted fixture findings from
   `benchmark/fixtures/fp-trap/runs/gated/findings.json` into `report/findings_consolidated.json`, writes
   clearly-labelled fixture evidence placeholders under `findings/evidence/`, renders a sample
   `report/report.md` + `report/package/report.html` and SARIF/JUnit/issues exports under `report/exports/`.
3. **`flag-oracle` fixture:** stages scope for `http://127.0.0.1:8001-8009` and a lab-run report with **zero
   findings** and next-step commands; it never mints or invents flags.
4. Records provenance in `runtime/demo.json` (`offline: true`, `live: false`, fixture source) and prints the
   report path, console command/URL, status command, and `redstrike mcp serve <id>` hint.

`--serve` (fp-trap only) additionally serves the stdlib false-positive lab on `127.0.0.1:8099` (or `--port`);
it blocks until Ctrl-C. `redstrike demo` is repeatable: re-running refreshes the same demo engagement.

**Honesty:** fixture findings are committed sample data, never a new live result. The sample report says so up
front, and `live` is `false` in `runtime/demo.json`.

## 2. `redstrike mcp serve <engagement>` — scoped stdio MCP server

Expose one engagement to a coding agent as a Model Context Protocol server over stdio (newline-delimited
JSON-RPC 2.0):

```bash
redstrike mcp serve acme-corp-2026-12-22                      # read-only tools, audited
redstrike mcp serve acme-corp-2026-12-22 --allow-write        # adds the local note-append tool
redstrike mcp serve acme-corp-2026-12-22 --audit-file /tmp/mcp-audit.jsonl
```

Client config example (Claude Code / any MCP stdio client):

```json
{
  "mcpServers": {
    "redstrike-acme": {
      "command": "redstrike",
      "args": ["mcp", "serve", "acme-corp-2026-12-22"]
    }
  }
}
```

### Tools (read-only default)

| Tool | Inputs | Returns |
|---|---|---|
| `redstrike_scope` | — | in/out scope lists, window open/closed + reason, rules, projection path |
| `redstrike_policy` | — | read-only flag, allowed tools, fail-closed/scope/audit policy, limits |
| `redstrike_status` | — | scope summary, finding counts by severity/status, coverage summary, report/exports paths |
| `redstrike_findings` | `severity?`, `status?`, `limit?`, `include_composite?` | bounded, severity-sorted finding summaries (composites excluded by default) |
| `redstrike_finding` | `id` | one finding's full record (secret-redacted) |
| `redstrike_check_target` | `target` | pure scope check: extracted hosts, per-host `in`/`out`/`unknown`, window state, `allowed` |
| `redstrike_verify` | — | runs the local `verify_completion.py` completion gate + `coverage.py --validate` (bounded by timeout) |
| `redstrike_report` | `excerpt?` | report excerpt (redacted, max 20k chars) + report HTML/PDF and SARIF/JUnit paths |
| `redstrike_note_append` | `note`, `target?` | **only with `--allow-write`**: appends a redacted note to `runtime/mcp_notes.jsonl`; an optional target must pass scope + window checks |

### Security boundary

- **Fail-closed scope:** every tool call requires a readable `runtime/scope.json` (with `in_scope`). If the
  projection is missing, unreadable, or removed mid-session, every call returns `scope-unavailable`; startup
  refuses to serve (exit 2) when scope is absent. Scope is re-read on each call, so edits take effect live.
- **Shared scope rules:** target classification uses the same `scope_gate.classify` logic as the PreToolUse
  hook (most-specific-match-wins, explicit excludes beat wildcards). Out-of-scope and unknown hosts are denied.
  A closed engagement window denies target checks (`allowed: false`) while local artifact reads still work.
- **Read-only default:** no tool contacts a target or mutates engagement artifacts. `--allow-write` adds only
  the local note appender; notes are secret-redacted, capped at 4000 chars, and never write to `scope.yaml`,
  `runtime/scope.json`, approvals, or findings.
- **Audit trail:** every `tools/call` appends one JSON line to `runtime/mcp_server_audit.jsonl`
  (`ts`, `event`, `tool`, `decision`, `reason`, `args_sha256`, redacted `args_redacted` excerpt, actor,
  version). Write tools log intent before mutating and refuse if the audit log is unavailable. Arguments and
  results are passed through the same redaction rules as the autorun trail.
- **Pinning (optional):** the server's `tools/list` descriptors are deterministic and can be fed to the existing
  MCP pin workflow (`scripts/mcp_pin.py` / `redstrike mcp pin`) like any other allowlisted MCP server.

Scope of trust: `mcp serve` governs what this server exposes. Client-side MCP allowlisting/pinning for the
coding agent is still configured by the operator (see `SECURITY-BOUNDARY.md` and `mcp_servers:` in `scope.yaml`).

## 3. `redstrike skill` — Agent Skill lint, test, and packaging

```bash
redstrike skill list                                  # repo skills + installed packages (--json for machines)
redstrike skill lint xss-reflected                    # contract lint for one skill (or all repo skills)
redstrike skill test xss-reflected --out /tmp/out     # run the real completion gate against an output dir
redstrike skill add xss-reflected                     # validate + package as ~/.redstrike/skills/redstrike-xss-reflected
redstrike skill add ./my-skill --name redstrike-my    # package an external full-contract skill
```

- **`lint`** enforces the framework contract without needing the heavyweight validator: `SKILL.md` +
  `checklist.md` + `review.md`; a parseable `artifacts` manifest with unique ids, safe relative paths, known
  types (`text|json|jsonl|dir|glob`), existing `skills/_contract/*.schema.json` refs, the mandatory
  `finding.schema.json` wiring for `findings.json`, and the reviewer rules for findings producers (`verify.md`
  references `verify-base.md`, has a gauntlet heading + all four verdicts, `SKILL.md` references `roe-gate.md`,
  and the matching `.claude/agents/<name>-verify.md` exists). Portable skills outside `skills/` must carry
  `name` + `description` YAML frontmatter matching their directory.
- **`test`** runs `lint` + loads the manifest with the real `verify_completion.py` loader. Without `--out` it
  is a fast contract test; with `--out <dir>` it executes the real completion gate and returns its exit code.
- **`add`** packages a full-contract skill as an Agent Skill package under the installed directory
  (`$REDSTRIKE_SKILLS_DIR` or `~/.redstrike/skills/<name>/`): copied `SKILL.md` (prepended with portable
  frontmatter `name`/`description`), `checklist.md`, `review.md`, optional `verify.md`/`refs/`, plus a
  `skill-package.json` manifest with per-file SHA-256 hashes. Existing packages require `--force`.
  Canonical `skills/<name>/` is packaged as `redstrike-<name>/` by default so it matches the Skill-tool binding
  naming. The packaged directory is re-linted before it replaces anything.
- **`list`** shows repo skills (`source=repo`) and installed packages (`source=installed`), with verify/review
  flags, artifact counts, descriptions, and lint status.

Using a packaged skill with Claude Code or another Agent Skills runtime: copy or symlink the package directory
under your runtime's skills directory (for Claude Code, `~/.claude/skills/<package-name>/`). The package is
self-describing via its `SKILL.md` frontmatter; `review.md`/`verify.md` keep the mechanical + semantic gates
attached for Redstrike-native runs.
