"""opencode engine adapter — drive Redstrike with opencode (anomalyco/opencode, v2+).

opencode is the strongest-fit alternative engine: it discovers Redstrike's ``.claude/skills/``
unchanged, pins a model per agent/subagent, speaks MCP, and reads ``AGENTS.md`` rules. The one
load-bearing piece — Redstrike's fail-closed scope gate (defense layer 2) — is reproduced with an
opencode **plugin** that calls the SAME ``scope_gate`` logic as the Claude Code PreToolUse hook,
via the Python bridge ``hooks/opencode_scope_gate.py``. This is verified end-to-end on opencode
v2.5.1: an out-of-scope fetch is denied with Redstrike's own message, an in-scope one passes, and a
thrown / missing-scope / bridge-error evaluation fails CLOSED (opencode denies the call).

LIVE-SAFE (P1.4). ``supports_tool_gating`` is ``True`` and the engine is in
``engines.available()``: the scope-gate plugin + bridge is fail-closed at parity with the Claude
Code PreToolUse gate, MCP is deny-all + isolated, and the adapter's headless runner now enforces
the bounded autonomous contract itself (turn cap, cost cap from streamed cost events, and a
wall-clock backstop -- opencode's own ``run`` has no such flags, so the launcher owns them). The OS
network sandbox remains host-dependent exactly like the Claude Code path (absent on native Windows),
which the shared run banner/doctor report; on Linux/WSL2 run inside the disposable container or
other OS confinement when available.
"""
from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
import threading
from pathlib import Path

from .. import local_models, mcp_wiring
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
  // Local Ollama / vLLM OpenAI-compatible providers are injected here by prepare() when selected
  // (loopback-only by default; see cli/LOCAL-MODELS.md). Empty in the default/cloud path.
  "provider": {},
  // Governed MCP (layer 2 of 2): only operator-allowlisted mcp_servers are declared here; with
  // none the config is deny-all (policies mcp.use hard-deny) + ambient GLOBAL MCP is cut off
  // (layer 1) by relocating OPENCODE_CONFIG_DIR to an engagement-local empty dir in run().
  "mcp": { "servers": __MCP_SERVERS__ },
  "policies": __OPENCODE_POLICIES__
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


# --- bounded-run stream parsing + process-tree teardown (pure/testable helpers) --------------
def _int(v) -> int:
    try:
        return int(v or 0)
    except (TypeError, ValueError):
        return 0


def _float(v) -> float:
    try:
        return float(v or 0.0)
    except (TypeError, ValueError):
        return 0.0


def _usage_tokens(u: object) -> tuple[int, int]:
    if not isinstance(u, dict):
        return 0, 0
    ti = _int(u.get("input") if u.get("input") is not None else (
        u.get("input_tokens") if u.get("input_tokens") is not None else u.get("prompt_tokens")))
    to = _int(u.get("output") if u.get("output") is not None else (
        u.get("output_tokens") if u.get("output_tokens") is not None else u.get("completion_tokens")))
    cache = u.get("cache")
    if isinstance(cache, dict):
        ti += _int(cache.get("read")) + _int(cache.get("write"))
    ti += _int(u.get("cache_read_input_tokens")) + _int(u.get("cache_creation_input_tokens"))
    return ti, to


def apply_opencode_event(obj: dict, summary, state: dict) -> None:
    """Fold one opencode json event into an autorun.RunSummary + bounded-run state."""
    if not isinstance(obj, dict):
        return
    state.setdefault("tool_ids", set())
    state.setdefault("step_ids", set())
    state.setdefault("steps", 0)
    state.setdefault("cost", 0.0)
    state.setdefault("tokens_in", 0)
    state.setdefault("tokens_out", 0)
    state.setdefault("text", [])
    part = obj.get("part") if isinstance(obj.get("part"), dict) else {}
    etype = str(obj.get("type") or "").strip().lower()
    ptype = str(part.get("type") or "").strip().lower()

    def _count_tool(tid) -> None:
        key = str(tid) if tid else ""
        if key and key in state["tool_ids"]:
            return
        if key:
            state["tool_ids"].add(key)
        summary.tool_calls += 1

    if etype in ("tool", "tool_use", "tool_call", "tool_start", "tool.call",
                 "tool-invocation") or ptype in ("tool", "tool_use", "tool_call",
                                                  "tool-invocation"):
        _count_tool(part.get("callID") or part.get("callId") or part.get("id")
                    or obj.get("callID") or obj.get("callId") or obj.get("id"))
    for b in ((obj.get("message") or {}).get("content")
              if isinstance(obj.get("message"), dict) else None) or []:
        if isinstance(b, dict) and b.get("type") == "tool_use":
            _count_tool(b.get("id"))

    step_like = (ptype in ("step_finish", "step-finish")
                 or etype in ("step_finish", "step-finish", "step_final", "turn"))
    step_id = part.get("id") or obj.get("id") or obj.get("step_id")
    step_new = False
    if step_like:
        key = str(step_id) if step_id else ""
        if not key or key not in state["step_ids"]:
            if key:
                state["step_ids"].add(key)
            state["steps"] = int(state.get("steps", 0)) + 1
            step_new = True

    if etype == "result":
        total = None
        for k in ("total_cost_usd", "cost_usd", "total_cost"):
            if obj.get(k) is not None:
                total = _float(obj.get(k))
                break
        if total is not None:
            state["cost"] = max(_float(state.get("cost")), total)
    else:
        c = part.get("cost")
        if c is None and not ptype and "cost" in obj:
            c = obj.get("cost")
        if c is not None and ((step_like and step_new) or not step_like):
            state["cost"] = _float(state.get("cost")) + _float(c)
    summary.cost_usd = round(_float(state.get("cost")), 8)

    usage = None
    if isinstance(part.get("tokens"), dict):
        usage = part["tokens"]
    elif isinstance(obj.get("usage"), dict):
        usage = obj["usage"]
    elif isinstance(obj.get("message"), dict) and isinstance(obj["message"].get("usage"), dict):
        usage = obj["message"]["usage"]
    if usage is not None and (step_new or etype in ("assistant", "result") or not step_like):
        ti, to = _usage_tokens(usage)
        state["tokens_in"] = int(state.get("tokens_in", 0)) + ti
        state["tokens_out"] = int(state.get("tokens_out", 0)) + to
    summary.tokens_in = int(state.get("tokens_in", 0))
    summary.tokens_out = int(state.get("tokens_out", 0))

    if isinstance(part.get("text"), str) and part.get("text"):
        state["text"].append(part["text"])
    if etype == "text" and isinstance(obj.get("text"), str) and obj.get("text"):
        state["text"].append(obj["text"])
    if etype == "result":
        if obj.get("result") is not None:
            summary.result_text = str(obj.get("result") or "")
        nt = _int(obj.get("num_turns"))
        if nt:
            summary.num_turns = max(summary.num_turns, nt)
        if obj.get("subtype"):
            summary.subtype = str(obj.get("subtype"))
        if obj.get("stop_reason"):
            summary.stop_reason = str(obj.get("stop_reason"))
    elif etype in ("error", "step_error"):
        summary.subtype = "error"
        msg = obj.get("error") or part.get("error") or obj.get("message")
        if msg:
            summary.result_text = str(msg)[:500]
    summary.num_turns = max(summary.num_turns, int(state.get("steps", 0)))
    if summary.result_text == "" and state["text"]:
        summary.result_text = "".join(state["text"])[-2000:]


def _kill_process_tree(proc) -> int:
    """Terminate an opencode leg AND its child process group; returns wait code (-1 on failure)."""
    if proc is None:
        return -1
    if os.name == "nt":
        try:
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
        except Exception:
            pass
        try:
            proc.kill()
        except Exception:
            pass
    else:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        except Exception:
            try:
                proc.terminate()
            except Exception:
                pass
        try:
            return proc.wait(timeout=5)
        except Exception:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except Exception:
                pass
            try:
                proc.kill()
            except Exception:
                pass
    try:
        return proc.wait(timeout=5)
    except Exception:
        return proc.returncode if proc.returncode is not None else -1


class OpencodeEngine(Engine):
    name = "opencode"
    supports_tool_gating = True   # proven fail-closed plugin gate + launcher-enforced bounded runner (P1.4)
    supports_subagents = True     # native: per-agent model pins + the `subagent` tool     # native: per-agent model pins + the `subagent` tool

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
        checks.append(pf.Check("ok", "opencode engine",
                               "live-safe: fail-closed scope-gate plugin + launcher-enforced turn/budget caps"))
        try:
            ok_sb, detail_sb = pf.sandbox_status()
            if not ok_sb:
                checks.append(pf.Check("warn", "OS sandbox", detail_sb))
        except Exception:
            pass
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
        # Inject local Ollama/vLLM provider config when selected. This validates the endpoint
        # loopback-only and raises ValueError on a refused remote URL (fail-closed prepare).
        blocks = local_models.opencode_provider_blocks(
            env=os.environ, model=os.environ.get("OPENCODE_MODEL"))
        scope_proj = getattr(prep, "scope", None)
        mcp_servers = mcp_wiring.opencode_config(scope_proj).get("servers", {})
        policies = mcp_wiring.opencode_policies(scope_proj)
        cfg = _OPENCODE_JSONC
        cfg = cfg.replace("__MCP_SERVERS__", json.dumps(mcp_servers, indent=2), 1)
        cfg = cfg.replace("__OPENCODE_POLICIES__", json.dumps(policies, indent=2), 1)
        if blocks:
            cfg = cfg.replace('"provider": {}', '"provider": ' + json.dumps(blocks, indent=2), 1)
        (eng_dir / "opencode.jsonc").write_text(cfg, encoding="utf-8")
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
        rows = [
            ("scope.json", rel(prep.scope_json)),
            ("opencode config", rel(eng_dir / "opencode.jsonc")),
            ("scope-gate plugin", rel(eng_dir / ".opencode" / "plugins" / "redstrike-scope-gate")),
            ("scope-gate bridge", rel(_bridge_path())),
            ("AGENTS.md (RoE)", rel(eng_dir / "AGENTS.md")),
            ("mcp", ("governed allowlist: " + ", ".join(mcp_wiring.governed_names(getattr(prep, "scope", None)))
                     + " + plugin scope-gate allowlist + OPENCODE_CONFIG_DIR isolated")
                    if mcp_wiring.governed_names(getattr(prep, "scope", None)) else
                    "deny-all: no servers + mcp.use hard-deny + OPENCODE_CONFIG_DIR isolated"),
            ("session", prep.session_id),
        ]
        try:
            blocks = local_models.opencode_provider_blocks(
                env=os.environ, model=os.environ.get("OPENCODE_MODEL"))
            if blocks:
                rows.append(("models", "local provider(s): " + ", ".join(sorted(blocks))))
        except Exception:
            pass
        return rows

    # -- invocation + run ---------------------------------------------------
    def build_invocation(self, prep, repo, prompt, *, mode="interactive", permission_mode="default",
                         allow=None, max_turns=200, max_budget=20.0, resume=False,
                         model=None, shard_models=None) -> Invocation:
        cb = self._bin() or "opencode"
        eng_dir = getattr(prep, "_oc_eng_dir", Path(repo))
        # Model selection: explicit --model > OPENCODE_MODEL env (console model dropdown / local
        # provider) > opencode's own default when neither is set.
        chosen = (str(model).strip() if model else "") or str(
            os.environ.get("OPENCODE_MODEL") or "").strip()
        if mode == "autonomous":
            # Headless. opencode `run` has no --max-turns/--max-budget flags, so the adapter's run()
            # enforces the bounded contract from the streamed JSON events (turn/cost/wall caps).
            argv = [cb, "run", "--archived", "--auto", "--format", "json"]
            if chosen:
                argv += ["-m", chosen]
            argv.append(prompt)
            return Invocation(argv=argv, allowed=(allow or None),
                              meta={"model": chosen or None, "max_turns": int(max_turns),
                                    "max_budget": float(max_budget), "resume": bool(resume),
                                    "note": "launcher-enforced turn/budget caps on opencode run"})
        # Interactive: launch the opencode TUI in the engagement dir with the initial prompt. The
        # scope gate runs via the plugin; a `defer` surfaces as an opencode `ask` (human approves).
        argv = [cb, str(eng_dir), "--prompt", prompt]
        return Invocation(argv=argv, allowed=None, meta={"model": chosen or None})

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
        from .. import audit as auditmod, autorun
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
        if mode != "autonomous":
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

        # --- BOUNDED AUTONOMOUS RUN (P1.4) ------------------------------------------------
        # opencode's headless `run` has no --max-turns / --max-budget. Enforce the same contract
        # here by streaming its JSON events, counting tool calls/steps/cost, and terminating the
        # process group on a cap. A cap stop is returned as rc=0 with a diagnostic subtype so the
        # resume loop treats it as a completed bounded leg, not as an engine crash to retry.
        summary = autorun.RunSummary()
        state: dict = {}
        max_turns = int(inv.meta.get("max_turns", 200) or 0)
        try:
            max_budget = float(inv.meta.get("max_budget", 20.0) or 0.0)
        except (TypeError, ValueError):
            max_budget = 0.0
        try:
            wall_seconds = float(os.environ.get("REDSTRIKE_OPENCODE_WALL_SECONDS", "3600") or 0)
        except (TypeError, ValueError):
            wall_seconds = 3600.0
        group_kwargs: dict = {}
        if os.name == "nt":
            group_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        else:
            group_kwargs["start_new_session"] = True
        try:
            proc = subprocess.Popen(
                inv.argv, cwd=str(eng_dir), env=env, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, text=True, bufsize=1, encoding="utf-8",
                errors="replace", **group_kwargs,
            )
        except FileNotFoundError:
            print("error: `opencode` not found on PATH.", file=sys.stderr)
            ended = _dt.datetime.now(_dt.timezone.utc).isoformat()
            auditmod.append_line(audit, auditmod.run_footer(mode, 127))
            return RunResult(rc=127, summary=summary, started=started, ended=ended)
        timed_out = {"v": False}

        def _on_timeout():
            timed_out["v"] = True
            _kill_process_tree(proc)

        timer = None
        if wall_seconds and wall_seconds > 0:
            timer = threading.Timer(wall_seconds, _on_timeout)
            timer.daemon = True
            timer.start()
        cap_reason: str | None = None
        try:
            if proc.stdout is not None:
                for raw in proc.stdout:
                    auditmod.append_line(audit, auditmod.redact_text(raw.rstrip("\n")))
                    line = raw.strip()
                    if not line:
                        continue
                    try:
                        obj = json.loads(line)
                    except Exception:
                        summary.non_json_lines += 1
                        if not summary.non_json_sample:
                            summary.non_json_sample = line[:200]
                        continue
                    if not isinstance(obj, dict):
                        continue
                    apply_opencode_event(obj, summary, state)
                    if max_turns and (summary.tool_calls >= max_turns
                                      or int(state.get("steps", 0) or 0) >= max_turns):
                        cap_reason = "max_turns"
                        _kill_process_tree(proc)
                        break
                    if max_budget > 0 and summary.cost_usd >= max_budget:
                        cap_reason = "max_budget"
                        _kill_process_tree(proc)
                        break
            rc = proc.wait()
        except KeyboardInterrupt:
            rc = _kill_process_tree(proc)
        finally:
            if timer is not None:
                timer.cancel()
            try:
                if proc.stdout is not None:
                    proc.stdout.close()
            except Exception:
                pass
        if timed_out["v"] and not cap_reason and proc.poll() is not None and rc != 0:
            cap_reason = "wall_clock"
        if cap_reason:
            rc = 0
            summary.subtype = {
                "max_turns": "error_max_turns",
                "max_budget": "error_max_budget",
                "wall_clock": "error_timeout",
            }.get(cap_reason, "error_" + cap_reason)
            summary.stop_reason = cap_reason
            if not summary.result_text:
                summary.result_text = f"opencode leg stopped by launcher cap ({cap_reason})"
        else:
            if not summary.subtype:
                summary.subtype = "success" if rc == 0 else "error"
            if not summary.stop_reason and rc == 0:
                summary.stop_reason = "end_turn"
        if not summary.num_turns:
            summary.num_turns = int(state.get("steps", 0) or 0)
        ended = _dt.datetime.now(_dt.timezone.utc).isoformat()
        auditmod.append_line(audit, auditmod.run_footer(mode, rc))
        return RunResult(rc=rc, summary=summary, started=started, ended=ended)
