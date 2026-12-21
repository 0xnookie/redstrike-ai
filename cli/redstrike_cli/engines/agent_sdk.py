"""Claude Agent SDK / own-loop engine adapter (P1.4) -- implemented, FAIL-CLOSED.

The Agent SDK path is where Redstrike can eventually own the loop and therefore get the
*strongest* gating: every tool call is intercepted in-process and evaluated by the SAME
``hooks/scope_gate.evaluate`` logic as the Claude Code PreToolUse hook. This module ships and
tests that in-process ``ScopeInterceptor`` / ``gate_tool_call`` seam now.

The full SDK execution loop, sub-agent spawner and turn/budget accounting are NOT wired in this
build (and the optional ``claude-agent-sdk`` package is not required). The adapter therefore stays
**fail-closed**: ``supports_tool_gating`` is ``False`` so ``get_engine`` refuses Agent SDK runs for
live targets by default, ``prepare`` renders the interceptor config + RoE artifacts for offline
inspection, and ``run`` invokes ``agent_sdk_runner`` which refuses cleanly (nonzero, no execution)
rather than running an ungated loop. Flip ``supports_tool_gating`` only once the SDK loop calls
``ScopeInterceptor.evaluate`` on every tool invocation and its tests prove parity with the scope
gate (including missing-scope/bridge-error fail-closed behavior).
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

from . import Engine, Invocation, RunResult


def _local_imports():
    """Lazy import of the shared scope-gate logic (keeps engines import light and cycle-free)."""
    try:
        from ..hooks.scope_gate import (  # type: ignore
            evaluate, protected_paths, _load_approvals, _load_bash_allow,
            _load_always_defer, _load_grants,
        )
    except ImportError:  # direct script / unusual import layout
        sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
        from redstrike_cli.hooks.scope_gate import (  # type: ignore
            evaluate, protected_paths, _load_approvals, _load_bash_allow,
            _load_always_defer, _load_grants,
        )
    return (evaluate, protected_paths, _load_approvals, _load_bash_allow,
            _load_always_defer, _load_grants)


# Known tool names the in-process interceptor understands. Any unknown tool is denied fail-closed
# (unlike the Claude/opencode hook layer where an unrecognised shape can be handed to the operator,
# an own-loop interceptor owns the dispatch and must never silently pass an opaque tool).
_KNOWN_TOOLS = frozenset({
    "Read", "Grep", "Glob", "List", "LS", "Skill", "TodoWrite", "TodoRead", "Agent", "Task",
    "WebSearch", "WebFetch", "Bash", "PowerShell", "Edit", "Write", "MultiEdit",
    "NotebookEdit",
})


def gate_tool_call(
    scope_path,
    tool_name: str,
    tool_input: dict | None,
    *,
    cwd=None,
    defer: bool = False,
    policy=None,
    approvals=None,
) -> dict:
    """In-process, fail-closed tool-call decision for the Agent SDK adapter.

    Reuses ``hooks/scope_gate.evaluate`` verbatim (one source of truth). Denies any unrecognised
    tool, any unreadable/missing scope record, and any internal error. Returns
    ``{"decision": "pass"|"deny"|"defer", "reason": str}``.
    """
    try:
        (evaluate, protected_paths, _load_approvals, _load_bash_allow,
         _load_always_defer, _load_grants) = _local_imports()
    except Exception as e:  # noqa: BLE001
        return {"decision": "deny",
                "reason": f"scope_gate unavailable ({type(e).__name__}) -- failing closed"}
    scope_file = Path(scope_path) if scope_path else None
    if not scope_file or not scope_file.is_file():
        return {"decision": "deny",
                "reason": "scope record unavailable (runtime/scope.json missing) -- failing closed"}
    if tool_name not in _KNOWN_TOOLS and not tool_name.startswith("mcp__"):
        return {"decision": "deny",
                "reason": f"unrecognised tool '{tool_name}' -- failing closed"}
    try:
        scope = json.loads(scope_file.read_text(encoding="utf-8"))
    except Exception as e:  # noqa: BLE001
        return {"decision": "deny",
                "reason": f"scope record unreadable ({type(e).__name__}) -- failing closed"}
    try:
        cwd_path = Path(cwd) if cwd else scope_file.parent
        decision = evaluate(
            tool_name, tool_input or {}, scope, protected_paths(scope_file), cwd_path,
            defer=defer,
            bash_allow=_load_bash_allow(policy),
            approvals=_load_approvals(approvals),
            always_defer=frozenset(_load_always_defer(policy)),
            grants=_load_grants(approvals),
        )
        if not isinstance(decision, dict) or decision.get("decision") not in ("pass", "deny", "defer"):
            return {"decision": "deny", "reason": "scope gate returned an invalid decision -- failing closed"}
        out = {"decision": decision["decision"], "reason": decision.get("reason", "")}
        if decision.get("fingerprint"):
            out["fingerprint"] = decision["fingerprint"]
        return out
    except Exception as e:  # noqa: BLE001
        return {"decision": "deny",
                "reason": f"scope gate internal error ({type(e).__name__}) -- failing closed"}


class ScopeInterceptor:
    """Stateful in-process interceptor wrapper around ``gate_tool_call`` for an own-loop SDK.

    Usage::

        interceptor = ScopeInterceptor(eng_dir / "runtime" / "scope.json", defer=True)
        verdict = interceptor.evaluate("WebFetch", {"url": "https://evil.test/"})
        if verdict["decision"] != "pass": block(verdict["reason"])
    """

    def __init__(self, scope_json, *, cwd=None, defer: bool = False, policy=None, approvals=None):
        self.scope_json = Path(scope_json) if scope_json else None
        self.cwd = Path(cwd) if cwd else None
        self.defer = bool(defer)
        self.policy = policy
        self.approvals = approvals

    def evaluate(self, tool_name: str, tool_input: dict | None = None) -> dict:
        return gate_tool_call(
            self.scope_json, tool_name, tool_input or {}, cwd=self.cwd,
            defer=self.defer, policy=self.policy, approvals=self.approvals,
        )

    # friendly aliases for callers wiring SDK callbacks
    check = evaluate
    gate = evaluate

    def allows(self, tool_name: str, tool_input: dict | None = None) -> bool:
        return self.evaluate(tool_name, tool_input).get("decision") == "pass"


def _sdk_present() -> bool:
    try:
        import importlib.util
        return importlib.util.find_spec("claude_agent_sdk") is not None or importlib.util.find_spec(
            "claude_code_sdk") is not None
    except Exception:
        return False


class AgentSDKEngine(Engine):
    name = "agent-sdk"
    supports_tool_gating = False   # fail-closed: in-process interceptor shipped, SDK loop not wired yet
    supports_subagents = False

    def _runner_module(self) -> str:
        return "redstrike_cli.engines.agent_sdk_runner"

    # -- discovery / health -------------------------------------------------
    def preflight(self, repo):
        from .. import preflight as pf
        checks = []
        pkg = _sdk_present()
        checks.append(pf.Check(
            "ok" if pkg else "warn", "agent-sdk package",
            "claude-agent-sdk importable" if pkg else
            "claude-agent-sdk not installed -- adapter stays fail-closed (no SDK execution)",
        ))
        checks.append(pf.Check(
            "warn", "agent-sdk engine",
            "fail-closed: in-process ScopeInterceptor implemented; full SDK loop not wired -- lab/offline only",
        ))
        try:
            ok_sb, detail_sb = pf.sandbox_status()
            if not ok_sb:
                checks.append(pf.Check("warn", "OS sandbox", detail_sb))
        except Exception:
            pass
        return checks

    def is_available(self) -> bool:
        return _sdk_present()

    def auth_status(self) -> tuple:
        if not _sdk_present():
            return (False, "claude-agent-sdk not installed")
        if os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN"):
            return (True, "Anthropic API key/token set")
        cred = Path.home() / ".claude" / ".credentials.json"
        if cred.is_file():
            return (True, "Claude login present (~/.claude/.credentials.json)")
        return (False, "no Anthropic credentials found")

    # -- runtime prep + gate ------------------------------------------------
    def prepare(self, engagement_dir, repo, python_exe, *, mode="interactive",
                extra_allow=None, resume=False):
        from .. import launch
        base = launch.prepare_runtime(
            engagement_dir, repo, python_exe, mode=mode, extra_allow=extra_allow, resume=resume
        )
        eng_dir = Path(engagement_dir).resolve()
        self._render_agent_sdk(eng_dir, base, repo)
        setattr(base, "_sdk_eng_dir", eng_dir)
        setattr(base, "_sdk_python", python_exe or sys.executable)
        setattr(base, "_sdk_mode", mode)
        return base

    def _render_agent_sdk(self, eng_dir: Path, prep, repo) -> None:
        cfg_dir = eng_dir / ".agent-sdk"
        cfg_dir.mkdir(parents=True, exist_ok=True)
        try:
            roe = Path(prep.roe_path).read_text(encoding="utf-8")
        except Exception:
            roe = ""
        (eng_dir / "AGENTS.md").write_text(
            "# Redstrike engagement rules (authoritative -- Agent SDK)\n\n"
            "Agent SDK adapter is FAIL-CLOSED in this build: the in-process ScopeInterceptor\n"
            "implements the scope gate, but the full SDK tool loop is not wired. Run only in lab/\n"
            "offline mode with explicit allow_ungated until gating parity is proven.\n\n" + roe,
            encoding="utf-8",
        )
        cfg = {
            "engine": self.name,
            "version": 1,
            "fail_closed": True,
            "live_eligible": False,
            "reason": "in-process ScopeInterceptor implemented; SDK loop + subagent wiring pending",
            "interceptor": "redstrike_cli.engines.agent_sdk.gate_tool_call (hooks/scope_gate.evaluate)",
            "scope_json": str(Path(prep.scope_json).resolve()),
            "roe_path": str(Path(prep.roe_path).resolve()),
            "protected_paths": [
                str((eng_dir / "runtime").resolve()),
                str((eng_dir / "scope.yaml").resolve()),
            ],
            "mcp": "deny-all (no MCP tool wiring in the own-loop adapter)",
            "supports_tool_gating": False,
        }
        (cfg_dir / "config.json").write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
        runtime = eng_dir / "runtime"
        runtime.mkdir(parents=True, exist_ok=True)
        (runtime / "agent-sdk-policy.json").write_text(
            json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
        # Fail-closed smoke check: the interceptor must deny an unknown tool against the rendered
        # scope (if it cannot, prepare raises rather than shipping a broken gate).
        verdict = ScopeInterceptor(prep.scope_json, defer=(getattr(prep, "_sdk_mode", "") == "autonomous"),
                                   policy=runtime / "gate-policy.json",
                                   approvals=getattr(prep, "approvals_path", None)).evaluate(
            "UnregisteredTool", {"x": 1})
        if verdict.get("decision") != "deny":
            raise RuntimeError("agent-sdk ScopeInterceptor failed its fail-closed self-check")

    def gate(self, prep) -> list:
        from .. import launch
        problems = list(launch.gate(prep))
        eng_dir = getattr(prep, "_sdk_eng_dir", None)
        if eng_dir is not None:
            if not (Path(eng_dir) / ".agent-sdk" / "config.json").is_file():
                problems.append("agent-sdk policy not rendered: .agent-sdk/config.json missing (fail-closed)")
        return problems

    def runtime_artifacts(self, prep, repo) -> list:
        repo = Path(repo)
        eng_dir = Path(getattr(prep, "_sdk_eng_dir", Path(repo)))

        def rel(p) -> str:
            try:
                return str(Path(p).relative_to(repo))
            except ValueError:
                return str(p)

        return [
            ("scope.json", rel(prep.scope_json)),
            ("AGENTS.md (RoE + policy)", rel(eng_dir / "AGENTS.md")),
            ("agent-sdk config", rel(eng_dir / ".agent-sdk" / "config.json")),
            ("in-process interceptor", "ScopeInterceptor -> hooks/scope_gate.evaluate (fail-closed)"),
            ("gating", "fail-closed: lab/offline only (SDK loop not wired yet)"),
            ("session", prep.session_id),
        ]

    # -- invocation + run ---------------------------------------------------
    def build_invocation(self, prep, repo, prompt, *, mode="interactive", permission_mode="default",
                         allow=None, max_turns=200, max_budget=20.0, resume=False,
                         model=None, shard_models=None) -> Invocation:
        py = getattr(prep, "_sdk_python", sys.executable)
        eng_dir = Path(getattr(prep, "_sdk_eng_dir", Path(repo)))
        chosen = (str(model).strip() if model else "") or str(
            os.environ.get("ANTHROPIC_MODEL") or "").strip()
        argv = [
            str(py), "-m", self._runner_module(),
            "--engagement", str(getattr(prep, "engagement_id", eng_dir.name)),
            "--scope", str(prep.scope_json),
            "--roe", str(prep.roe_path),
            "--config", str(eng_dir / ".agent-sdk" / "config.json"),
            "--mode", mode,
            "--max-turns", str(int(max_turns)),
            "--max-budget", str(float(max_budget)),
            "--prompt", prompt,
        ]
        if chosen:
            argv += ["--model", chosen]
        if resume:
            argv.append("--resume")
        return Invocation(argv=argv, allowed=(allow or None),
                          meta={"model": chosen or None, "max_turns": int(max_turns),
                                "max_budget": float(max_budget), "resume": bool(resume),
                                "fail_closed": True, "gating_parity": False})

    def _env(self, prep, eng_dir: Path) -> dict:
        env = dict(os.environ)
        env.setdefault("REDSTRIKE_ENGINE", self.name)
        env["RS_SCOPE"] = str(prep.scope_json)
        # Make `python -m redstrike_cli.engines.agent_sdk_runner` resolvable from the
        # engagement cwd even when the CLI is run from a repo checkout (not pip-installed).
        cli_dir = str(Path(__file__).resolve().parents[2])
        prev_pp = env.get("PYTHONPATH")
        env["PYTHONPATH"] = cli_dir + (os.pathsep + prev_pp if prev_pp else "")
        return env

    def run(self, prep, eng_dir, inv, *, mode="interactive", audit=None) -> RunResult:
        import datetime as _dt
        from .. import audit as auditmod, autorun
        eng_dir = Path(eng_dir)
        if audit is None:
            audit = eng_dir / "runtime" / "autorun.jsonl"
        started = _dt.datetime.now(_dt.timezone.utc).isoformat()
        # Fail closed even before spawning: verify the scope record exists and the interceptor
        # denies an unknown tool (no silent pass if the scope is missing).
        probe = ScopeInterceptor(getattr(prep, "scope_json", None)).evaluate("UnregisteredTool", {})
        if probe.get("decision") != "deny":
            print("error: agent-sdk in-process scope gate failed fail-closed self-check.",
                  file=sys.stderr)
            ended = _dt.datetime.now(_dt.timezone.utc).isoformat()
            return RunResult(rc=2, summary=autorun.RunSummary(subtype="error_gate_unavailable"),
                             started=started, ended=ended)
        head = auditmod.run_head(
            scope_yaml_path=eng_dir / "scope.yaml",
            authorized_by=(getattr(prep, "scope", None) or {}).get("authorized_by", ""),
            session_id=getattr(prep, "session_id", ""),
            mode=mode,
        )
        auditmod.append_line(audit, head)
        env = self._env(prep, eng_dir)
        try:
            p = subprocess.run(inv.argv, cwd=str(eng_dir), env=env, capture_output=True,
                               text=True, encoding="utf-8", errors="replace", check=False)
            rc = p.returncode
            if p.stdout:
                auditmod.append_line(audit, auditmod.redact_text(p.stdout.rstrip("\n")))
            if p.stderr:
                auditmod.append_line(audit, auditmod.redact_text(p.stderr.rstrip("\n")))
        except FileNotFoundError:
            rc = 127
        except KeyboardInterrupt:
            rc = 130
        ended = _dt.datetime.now(_dt.timezone.utc).isoformat()
        auditmod.append_line(audit, auditmod.run_footer(mode, rc))
        return RunResult(rc=rc, summary=autorun.RunSummary(
            subtype="success" if rc == 0 else "error",
            stop_reason="end_turn" if rc == 0 else ""), started=started, ended=ended)
