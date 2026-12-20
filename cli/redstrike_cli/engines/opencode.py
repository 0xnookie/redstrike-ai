"""opencode engine adapter — drive Redstrike with opencode (anomalyco/opencode, v2+).

opencode is the strongest-fit alternative engine: it discovers Redstrike's ``.claude/skills/``
unchanged, pins a model per agent/subagent, speaks MCP, and reads ``AGENTS.md`` rules. The one
load-bearing piece — Redstrike's fail-closed scope gate (defense layer 2) — is reproduced with an
opencode **plugin** that calls the SAME ``scope_gate`` logic as the Claude Code PreToolUse hook,
via the Python bridge ``hooks/opencode_scope_gate.py``. This is verified end-to-end on opencode
v2.5.1: an out-of-scope fetch is denied with Redstrike's own message, an in-scope one passes, and a
thrown / missing-scope / bridge-error evaluation fails CLOSED (opencode denies the call).

LAB-GATED ON PURPOSE. ``supports_tool_gating`` stays ``False`` so ``get_engine`` still refuses this
engine for live targets unless the caller opts out (``allow_ungated=True`` / ``--allow-...``). The
*gate* is proven and MCP is isolated to a deny-all config (no project servers + an ``mcp.use``
hard-deny, with ``OPENCODE_CONFIG_DIR`` relocated to an empty engagement-local dir so no ambient
global MCP loads). The remaining gaps to live parity: opencode's headless ``run`` has no turn/budget
caps (so the bounded autonomous contract has no equivalent — autonomous here is best-effort), and
there is no OS-sandbox layer-3 on Windows. Flip the flag to ``True`` only once those hold.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

from . import Engine, Invocation, RunResult


# The gate plugin, rendered verbatim into each engagement. It carries no engagement-specific
# values — everything (bridge path, scope path, mode) arrives via RS_* env vars set in run(), so
# the same bytes serve every engagement and re-rendering is idempotent.
_PLUGIN_INDEX_MJS = r"""// Redstrike scope-gate plugin for opencode. Every tool call is evaluated by Redstrike's own
// scope_gate logic (via the Python bridge), fail-closed. Config arrives through RS_* env vars.
import fs from "node:fs";
import { spawn } from "node:child_process";

const PY = process.env.RS_PYTHON || "python";
const BRIDGE = process.env.RS_BRIDGE || "";
const SCOPE = process.env.RS_SCOPE || "";
const DEFER = process.env.RS_DEFER === "1";
const AUTO = process.env.RS_OPENCODE_AUTO === "1";
const POLICY = process.env.RS_POLICY || "";
const APPROVALS = process.env.RS_APPROVALS || "";
const LOG = process.env.RS_GATE_LOG || "";

function log(m) { if (!LOG) return; try { fs.appendFileSync(LOG, m + "\n"); } catch (e) {} }

// Quote one launcher-controlled token for the shell. Paths only (no attacker input reaches the
// command line; the tool payload goes via stdin), so double-quoting handles spaces on both cmd
// and sh. Spawning via the shell is deliberate: it resolves a Windows App Execution Alias
// (Store Python's bare `python`) exactly as a terminal does, which a direct execFile cannot.
function q(s) { return '"' + String(s).replace(/"/g, '""') + '"'; }

function gate(payload) {
  return new Promise((resolve) => {
    if (!BRIDGE || !SCOPE) { resolve({ decision: "deny", message: "scope-gate not configured (fail-closed)" }); return; }
    let cmd = q(PY) + " " + q(BRIDGE) + " --scope " + q(SCOPE);
    if (DEFER) cmd += " --defer";
    if (POLICY) cmd += " --policy " + q(POLICY);
    if (APPROVALS) cmd += " --approvals " + q(APPROVALS);
    const child = spawn(cmd, { shell: true, windowsHide: true });
    let out = "", err = "", settled = false;
    const done = (v) => { if (!settled) { settled = true; resolve(v); } };
    const timer = setTimeout(() => { try { child.kill(); } catch (e) {} done({ decision: "deny", message: "scope-gate timeout (fail-closed)" }); }, 15000);
    child.stdout.on("data", (d) => { out += d; });
    child.stderr.on("data", (d) => { err += d; });
    child.on("error", (e) => { clearTimeout(timer); done({ decision: "deny", message: "scope-gate spawn error (fail-closed): " + e.message }); });
    child.on("close", (code) => {
      clearTimeout(timer);
      if (code !== 0 && !out) { done({ decision: "deny", message: "scope-gate exit " + code + " (fail-closed): " + err.slice(0, 200) }); return; }
      try { done(JSON.parse((out || "").trim() || "{}")); }
      catch (e) { done({ decision: "deny", message: "scope-gate unparseable output (fail-closed)" }); }
    });
    try { child.stdin.write(JSON.stringify(payload)); child.stdin.end(); } catch (e) {}
  });
}

export default {
  id: "redstrike-scope-gate",
  async setup(ctx) {
    log("setup BRIDGE=" + BRIDGE + " SCOPE=" + SCOPE + " AUTO=" + AUTO + " DEFER=" + DEFER);
    await ctx.permission.hook("evaluate", async (K) => {
      try {
        if (K.effect === "deny") return; // an explicit static deny is already final
        const d = await gate({ action: K.action, resources: K.resources, agent: K.agent, cwd: process.cwd() });
        log("EVAL " + K.action + " " + JSON.stringify(K.resources) + " -> " + d.decision);
        if (d.decision === "deny") { K.effect = "deny"; K.message = d.message || "out of scope"; }
        else if (d.decision === "defer") {
          if (AUTO) { K.effect = "deny"; K.message = "(auto) " + (d.message || "needs operator sign-off"); }
          else { K.effect = "ask"; K.message = d.message || "needs operator sign-off"; }
        }
        // decision === "pass": leave opencode's own effect untouched
      } catch (e) {
        K.effect = "deny"; K.message = "scope-gate failure (fail-closed): " + String(e);
        log("ERR " + String(e));
      }
    });
    log("evaluate hook registered");
  },
};
"""

_PLUGIN_PACKAGE_JSON = '{\n  "name": "redstrike-scope-gate",\n  "version": "0.0.0",\n  "type": "module",\n  "main": "index.mjs"\n}\n'

# Coarse static backstop (defense-in-depth if the plugin ever fails to load). The plugin is the
# real scope gate; these policies hard-deny MCP tool use and a couple of intrinsically destructive
# shell shapes regardless. `mcp.use` / `tool.use` and the effect vocab are verified against the
# installed opencode (v2.5.1): the policies are retained and canonicalised, not dropped.
_OPENCODE_JSONC = """{
  // Generated by Redstrike (OpencodeEngine). The real scope gate is the redstrike-scope-gate
  // plugin below; these settings are a coarse static backstop plus deny-all MCP isolation.
  "$schema": "https://opencode.ai/config.json",
  "plugins": ["./.opencode/plugins/redstrike-scope-gate"],
  // Deny-all MCP (layer 2 of 2): declare no project MCP servers and hard-deny every MCP tool
  // call. Ambient GLOBAL MCP is additionally cut off (layer 1) by relocating OPENCODE_CONFIG_DIR
  // to an empty engagement-local dir in run() -- see _isolated_config_dir / _gate_env.
  "mcp": { "servers": {} },
  "policies": [
    { "action": "mcp.use", "resource": "*", "effect": "deny" },
    { "action": "tool.use", "resource": "shell:rm -rf *", "effect": "deny" },
    { "action": "tool.use", "resource": "shell:sudo *", "effect": "deny" }
  ]
}
"""


def _bridge_path() -> Path:
    # cli/redstrike_cli/engines/opencode.py -> cli/redstrike_cli/hooks/opencode_scope_gate.py
    return Path(__file__).resolve().parent.parent / "hooks" / "opencode_scope_gate.py"


def _isolated_config_dir(eng_dir: Path) -> Path:
    """An EMPTY, engagement-local opencode config dir (deny-all MCP isolation, layer 1).

    Pointing ``OPENCODE_CONFIG_DIR`` here stops opencode from loading the operator's ambient
    ``~/.config/opencode`` — where GLOBAL MCP servers (and global plugins/permissions) live — so no
    ambient MCP is reachable for the engagement. Verified on v2.5.1: ``OPENCODE_CONFIG_DIR`` moves
    the resolved config path, and ``mcp add --global`` writes ``mcp.servers.*`` into that dir's
    ``opencode.json``, so an empty dir means no global servers. Provider auth lives in the separate
    *data* dir, which is left untouched, so bundled and authenticated models still work.
    """
    return Path(eng_dir) / ".opencode-config"


def _resolve_python(python_exe: str | None) -> str:
    """A Python the opencode plugin (Node) can actually spawn via execFile.

    Windows Store Python's ``sys.executable`` is an App Execution Alias under ``WindowsApps`` that
    CreateProcess/Node ``execFile`` cannot launch by absolute path (it only works resolved through
    PATH). In that one case prefer the bare ``python`` name, which Node resolves via PATH; otherwise
    use the exact interpreter path (venvs, real installs, POSIX) unchanged.
    """
    cand = python_exe or sys.executable
    if os.name == "nt" and "WindowsApps" in (cand or ""):
        return "python"
    return cand


class OpencodeEngine(Engine):
    name = "opencode"
    supports_tool_gating = False  # LAB-GATED (see module docstring) — gate proven, adapter not yet live-hardened
    supports_subagents = True     # native: per-agent model pins + the `subagent` tool

    # -- discovery / health -------------------------------------------------
    def _bin(self) -> str | None:
        return shutil.which("opencode")

    def preflight(self, repo):
        from .. import preflight as pf
        checks = []
        cb = self._bin()
        if not cb:
            checks.append(pf.Check("err", "opencode CLI", "not on PATH — install opencode (opencode.ai)"))
            return checks
        ver = ""
        try:
            ver = subprocess.run([cb, "--version"], capture_output=True, text=True, timeout=10).stdout.strip()
        except Exception:
            pass
        checks.append(pf.Check("ok", "opencode CLI", f"{cb}{(' (' + ver + ')') if ver else ''}"))
        checks.append(pf.Check("warn", "opencode engine",
                               "lab-gated: scope gate proven fail-closed; run live only with the explicit opt-in"))
        return checks

    def is_available(self) -> bool:
        return self._bin() is not None

    def auth_status(self) -> tuple:
        if not self._bin():
            return (None, "opencode not on PATH")
        # opencode manages provider auth itself (bundled `opencode/*` models need none); unknown here.
        return (None, "opencode manages its own provider auth")

    # -- runtime prep + gate ------------------------------------------------
    def prepare(self, engagement_dir, repo, python_exe, *, mode="interactive", extra_allow=None, resume=False):
        from .. import launch
        base = launch.prepare_runtime(
            engagement_dir, repo, python_exe, mode=mode, extra_allow=extra_allow, resume=resume
        )
        eng_dir = Path(engagement_dir).resolve()
        self._render_opencode(eng_dir, base)
        # Stash what build_invocation()/run() need (build_invocation isn't handed eng_dir).
        setattr(base, "_oc_eng_dir", eng_dir)
        setattr(base, "_oc_python", python_exe or sys.executable)
        setattr(base, "_oc_mode", mode)
        return base

    def _render_opencode(self, eng_dir: Path, prep) -> None:
        ocdir = eng_dir / ".opencode"
        plug = ocdir / "plugins" / "redstrike-scope-gate"
        plug.mkdir(parents=True, exist_ok=True)
        (plug / "index.mjs").write_text(_PLUGIN_INDEX_MJS, encoding="utf-8")
        (plug / "package.json").write_text(_PLUGIN_PACKAGE_JSON, encoding="utf-8")
        (eng_dir / "opencode.jsonc").write_text(_OPENCODE_JSONC, encoding="utf-8")
        # Deny-all MCP isolation (layer 1): an empty engagement-local config dir so opencode loads
        # no ambient global config (incl. global MCP servers). OPENCODE_CONFIG_DIR points here in run().
        _isolated_config_dir(eng_dir).mkdir(parents=True, exist_ok=True)
        # Project the RoE into AGENTS.md so opencode injects the engagement rules as project context.
        try:
            roe = Path(prep.roe_path).read_text(encoding="utf-8")
        except Exception:
            roe = ""
        (eng_dir / "AGENTS.md").write_text(
            "# Redstrike engagement rules (authoritative)\n\n"
            "These rules govern this engagement. The redstrike-scope-gate plugin enforces the\n"
            "network/scope/governance boundary fail-closed; treat these as binding.\n\n" + roe,
            encoding="utf-8",
        )

    def gate(self, prep) -> list:
        from .. import launch
        return launch.gate(prep)  # scope completeness + window (fail-closed), shared with Claude Code

    def runtime_artifacts(self, prep, repo) -> list:
        repo = Path(repo)

        def rel(p) -> str:
            try:
                return str(Path(p).relative_to(repo))
            except ValueError:
                return str(p)

        eng_dir = getattr(prep, "_oc_eng_dir", Path(repo))
        return [
            ("scope.json", rel(prep.scope_json)),
            ("opencode config", rel(eng_dir / "opencode.jsonc")),
            ("scope-gate plugin", rel(eng_dir / ".opencode" / "plugins" / "redstrike-scope-gate")),
            ("scope-gate bridge", rel(_bridge_path())),
            ("AGENTS.md (RoE)", rel(eng_dir / "AGENTS.md")),
            ("mcp", "deny-all: no servers + mcp.use hard-deny + OPENCODE_CONFIG_DIR isolated"),
            ("session", prep.session_id),
        ]

    # -- invocation + run ---------------------------------------------------
    def build_invocation(self, prep, repo, prompt, *, mode="interactive", permission_mode="default",
                         allow=None, max_turns=200, max_budget=20.0, resume=False,
                         model=None, shard_models=None) -> Invocation:
        cb = self._bin() or "opencode"
        eng_dir = getattr(prep, "_oc_eng_dir", Path(repo))
        if mode == "autonomous":
            # Headless one-shot. NOTE: opencode `run` has no --max-turns/--max-budget; the bounded
            # autonomous contract has no equivalent, so this is best-effort (lab-gated).
            argv = [cb, "run", "--archived", "--auto", "--format", "json"]
            if model:
                argv += ["-m", model]
            argv.append(prompt)
            return Invocation(argv=argv, allowed=(allow or None),
                              meta={"model": model, "note": "no turn/budget caps on opencode run"})
        # Interactive: launch the opencode TUI in the engagement dir with the initial prompt. The
        # scope gate runs via the plugin; a `defer` surfaces as an opencode `ask` (human approves).
        argv = [cb, str(eng_dir), "--prompt", prompt]
        return Invocation(argv=argv, allowed=None, meta={"model": model})

    def _gate_env(self, prep, eng_dir: Path, mode: str) -> dict:
        env = dict(os.environ)
        runtime = eng_dir / "runtime"
        policy = runtime / "gate-policy.json"
        approvals = getattr(prep, "approvals_path", runtime / "approvals.json")
        iso = _isolated_config_dir(eng_dir)
        iso.mkdir(parents=True, exist_ok=True)  # self-sufficient even if run() precedes a render
        env.update({
            "RS_PYTHON": _resolve_python(getattr(prep, "_oc_python", sys.executable)),
            "RS_BRIDGE": str(_bridge_path()),
            "RS_SCOPE": str(prep.scope_json),
            "RS_DEFER": "1" if mode == "autonomous" else "0",
            "RS_OPENCODE_AUTO": "1" if mode == "autonomous" else "0",
            "RS_GATE_LOG": str(runtime / "opencode_gate.log"),
            # Deny-all MCP isolation (layer 1): no ambient ~/.config/opencode -> no global MCP.
            "OPENCODE_CONFIG_DIR": str(iso),
        })
        if policy.is_file():
            env["RS_POLICY"] = str(policy)
        if Path(approvals).is_file():
            env["RS_APPROVALS"] = str(approvals)
        return env

    def run(self, prep, eng_dir, inv, *, mode="interactive", audit=None) -> RunResult:
        import datetime as _dt
        from .. import audit as auditmod
        eng_dir = Path(eng_dir)
        if audit is None:
            audit = eng_dir / "runtime" / "autorun.jsonl"
        head = auditmod.run_head(
            scope_yaml_path=eng_dir / "scope.yaml",
            authorized_by=(getattr(prep, "scope", None) or {}).get("authorized_by", ""),
            session_id=getattr(prep, "session_id", ""),
            mode=mode,
        )
        env = self._gate_env(prep, eng_dir, mode)
        started = _dt.datetime.now(_dt.timezone.utc).isoformat()
        auditmod.append_line(audit, head)
        try:
            rc = subprocess.run(inv.argv, cwd=str(eng_dir), env=env, check=False).returncode
        except KeyboardInterrupt:
            rc = 130
        except FileNotFoundError:
            print("error: `opencode` not found on PATH.", file=sys.stderr)
            rc = 127
        ended = _dt.datetime.now(_dt.timezone.utc).isoformat()
        auditmod.append_line(audit, auditmod.run_footer(mode, rc))
        return RunResult(rc=rc, started=started, ended=ended)
