"""Autonomous (headless `-p`) run: stream Claude Code's events, show progress, summarize.

Merges stderr into stdout and skips non-JSON lines, so a chatty warning can't deadlock
the pipe. Every raw event is teed to runtime/autorun.jsonl as the run's audit trail.
"""
from __future__ import annotations

import datetime as _dt
import json
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

from . import approvals as approvalsmod
from . import audit as auditmod
from . import ui


@dataclass
class RunSummary:
    subtype: str = ""
    num_turns: int = 0
    cost_usd: float = 0.0
    stop_reason: str = ""
    skills_loaded: int = 0
    tool_calls: int = 0
    denials: list = field(default_factory=list)
    deferred: list = field(default_factory=list)
    result_text: str = ""
    # --- reliability signals (fed to diagnostics) ---
    tool_failures: list = field(default_factory=list)   # [{tool, exit_code, phase, count}] aggregated
    non_json_lines: int = 0                              # stream lines we could not parse as JSON
    non_json_sample: str = ""                            # first such line (truncated), for the log
    tool_names: dict = field(default_factory=dict)       # tool_use id -> tool name (internal corr.)
    tokens_in: int = 0                                   # cumulative input tokens (prompt+cache) seen
    tokens_out: int = 0                                  # cumulative output tokens generated
    skills_run: int = 0                                  # Skill tool invocations observed
    agents_run: int = 0                                  # Agent (subagent) invocations observed


def _bump_tool_failure(s: "RunSummary", tool: str, exit_code=None, phase=None) -> None:
    """Aggregate a failed tool invocation into s.tool_failures (by tool/exit_code/phase)."""
    for e in s.tool_failures:
        if e["tool"] == tool and e["exit_code"] == exit_code and e["phase"] == phase:
            e["count"] += 1
            return
    s.tool_failures.append({"tool": tool, "exit_code": exit_code, "phase": phase, "count": 1})


_INPUT_KEYS = ("command", "url", "file_path", "pattern", "path", "description", "prompt")


def _tool_uses(obj: dict):
    msg = obj.get("message") or {}
    for b in msg.get("content") or []:
        if isinstance(b, dict) and b.get("type") == "tool_use":
            yield b.get("name", ""), (b.get("input") or {}), b.get("id", "")


def _tool_results(obj: dict):
    """Yield (tool_use_id, is_error) for every tool_result block in a `user` stream event."""
    msg = obj.get("message") or {}
    for b in msg.get("content") or []:
        if isinstance(b, dict) and b.get("type") == "tool_result":
            yield b.get("tool_use_id", ""), bool(b.get("is_error"))


def _short_input(inp: dict) -> str:
    for k in _INPUT_KEYS:
        if k in inp:
            v = str(inp[k]).replace("\n", " ")
            return (v[:70] + "…") if len(v) > 71 else v
    return ""


def _usage(o: dict) -> dict:
    """Pull the token-usage block off an assistant/result event (shapes vary across engines)."""
    msg = o.get("message")
    if isinstance(msg, dict) and isinstance(msg.get("usage"), dict):
        return msg["usage"]
    if isinstance(o.get("usage"), dict):
        return o["usage"]
    return {}


def _add_usage(s: RunSummary, u: dict) -> None:
    if not u:
        return
    s.tokens_in += int(u.get("input_tokens") or 0) + int(u.get("cache_read_input_tokens") or 0) \
        + int(u.get("cache_creation_input_tokens") or 0)
    s.tokens_out += int(u.get("output_tokens") or 0)


def handle_event(o: dict, s: RunSummary, stream, status=None) -> None:
    # Permanent scrollback goes through the live status line when one is attached (it clears the
    # spinner, prints above it, and repaints); otherwise straight to the stream — so 3-arg callers
    # (tests, non-TTY) keep today's plain line-by-line output unchanged.
    emit = status.log if status is not None else (lambda text: print(text, file=stream))
    t = o.get("type")
    if t == "system" and o.get("subtype") == "init":
        sc = o.get("slash_commands") or []
        s.skills_loaded = sum(1 for x in sc if "redstrike" in str(x).lower())
        emit(
            ui.info(
                f"engine up · model {o.get('model')} · {s.skills_loaded} redstrike skills · "
                f"mcp {len(o.get('mcp_servers') or [])}"
            )
        )
    elif t == "assistant":
        _add_usage(s, _usage(o))
        if status is not None:
            status.set_tokens(s.tokens_out)
        for name, inp, tid in _tool_uses(o):
            s.tool_calls += 1
            if tid:
                s.tool_names[tid] = name
            if name == "Skill":
                skill = str(inp.get("skill") or inp.get("name") or "").strip() or "(skill)"
                s.skills_run += 1
                emit(ui.skill_line(skill, stream=stream))
                if status is not None:
                    status.set_action(ui.short_skill(skill), verb="Running")
            elif name in ("Agent", "Task"):
                sub = str(inp.get("subagent_type") or inp.get("description") or "").strip() or "(agent)"
                s.agents_run += 1
                emit(ui.agent_line(sub, stream=stream))
                if status is not None:
                    verb = "Verifying" if ui.short_skill(sub).endswith("-verify") else "Delegating"
                    status.set_action(ui.short_skill(sub), verb=verb)
            else:
                si = _short_input(inp)
                arrow = ui.style("→", ui.CYAN, stream=stream)
                tail = f"  {ui.style(si, ui.DIM, stream=stream)}" if si else ""
                emit(f"  {arrow} {name}{tail}")
                if status is not None:
                    status.set_action(None)  # ordinary tool → rotating themed verb
    elif t == "user":
        # A tool_result flagged is_error means that tool invocation failed — count it (correlating
        # the tool_use id back to the tool name). exit_code/phase aren't in the stream → null.
        for tid, is_err in _tool_results(o):
            if is_err:
                _bump_tool_failure(s, s.tool_names.get(tid, "?"))
    elif t == "result":
        s.subtype = o.get("subtype", "")
        s.num_turns = o.get("num_turns", 0)
        s.cost_usd = o.get("total_cost_usd", 0.0) or 0.0
        s.stop_reason = o.get("stop_reason", "")
        s.denials = o.get("permission_denials") or []
        d = o.get("deferred_tool_use")
        if d:
            s.deferred = d if isinstance(d, list) else [d]
        s.result_text = o.get("result") or ""
        # The terminal result may carry a cumulative usage block; take it only when it's at least
        # as large as our per-turn running sum, so the reported total never appears to shrink
        # (engines differ: some put final-turn usage here, some put session totals).
        ru = _usage(o)
        if ru:
            ti = int(ru.get("input_tokens") or 0) + int(ru.get("cache_read_input_tokens") or 0) \
                + int(ru.get("cache_creation_input_tokens") or 0)
            s.tokens_in = max(s.tokens_in, ti)
            s.tokens_out = max(s.tokens_out, int(ru.get("output_tokens") or 0))


def _print_summary(s: RunSummary, rc: int, stream) -> None:
    print("", file=stream)
    print(ui.rule("autonomous run summary", stream=stream), file=stream)
    good = s.subtype == "success"
    head = f"outcome: {s.subtype or 'unknown'}  (stop: {s.stop_reason or '-'}, exit {rc})"
    print((ui.ok if good else ui.warn)(head, stream=stream), file=stream)
    print(ui.kv("turns", str(s.num_turns), stream=stream), file=stream)
    print(ui.kv("tokens", f"{ui.human_count(s.tokens_in)} in / {ui.human_count(s.tokens_out)} out",
                stream=stream), file=stream)
    print(ui.kv("cost", f"${s.cost_usd:.4f}", stream=stream), file=stream)
    tc = str(s.tool_calls)
    if s.skills_run or s.agents_run:
        tc += f"  ({s.skills_run} skill(s), {s.agents_run} agent(s))"
    print(ui.kv("tool calls", tc, stream=stream), file=stream)
    print(ui.kv("denied", str(len(s.denials)), stream=stream), file=stream)
    n_fail = sum(int(e.get("count", 1)) for e in s.tool_failures)
    if n_fail or s.non_json_lines:
        print(ui.kv("tool errors", f"{n_fail} failed invocation(s), {s.non_json_lines} non-JSON line(s)",
                    stream=stream), file=stream)
    for d in s.denials[:5]:
        nm = (d or {}).get("tool_name") or (d or {}).get("name") or "?"
        print(f"    {ui.style('✗', ui.RED, stream=stream)} {nm}", file=stream)
    if s.deferred:
        print(ui.warn(f"{len(s.deferred)} action(s) deferred for approval", stream=stream), file=stream)
        for d in s.deferred[:5]:
            inp = (d or {}).get("input") or {}
            what = inp.get("command") or inp.get("url") or (d or {}).get("name", "?")
            print(f"    • {str(what)[:90]}", file=stream)
        print(ui.info("review + approve: `redstrike approve <eng>`  →  `redstrike run <eng> --autonomous --resume`", stream=stream), file=stream)
    if s.result_text.strip():
        print(ui.kv("note", s.result_text.strip().splitlines()[0][:120], stream=stream), file=stream)


def _terminate_proc_group(proc, *, stream=None, grace: float = 5.0) -> int:
    """Tear down an interrupted engine leg AND its child process group — bounded and cross-platform.

    The leg is spawned in its own process group (POSIX session / Windows CREATE_NEW_PROCESS_GROUP) so
    its tool children (nmap/sqlmap/ffuf) can be signalled as a GROUP and don't orphan. A polite
    group-terminate goes out first; a ``claude -p`` leg that ignores it is HARD-killed after ``grace``
    seconds (so a hung leg can't wedge the CLI). A second Ctrl+C during the bounded wait is swallowed
    here and falls through to the hard kill — it never escapes uncaught (which would skip
    ``audit.close()`` + the summary)."""
    import os
    import signal

    def _group_terminate() -> None:
        try:
            if sys.platform == "win32":
                proc.send_signal(signal.CTRL_BREAK_EVENT)  # delivered to the new process group
            else:
                os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        except Exception:
            try:
                proc.terminate()   # fall back to the leader if the group signal is unavailable
            except Exception:
                pass

    def _group_kill() -> None:
        if sys.platform != "win32":
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except Exception:
                pass
        try:
            proc.kill()            # hard-kill the leader (Windows: TerminateProcess)
        except Exception:
            pass

    _group_terminate()
    try:
        return proc.wait(timeout=grace)
    except subprocess.TimeoutExpired:
        pass
    except KeyboardInterrupt:
        if stream is not None:
            print(ui.warn("second interrupt — hard-killing engine", stream=stream), file=stream)
    _group_kill()
    try:
        return proc.wait(timeout=grace)
    except Exception:
        return proc.returncode if proc.returncode is not None else -1


def run_autonomous(
    claude_bin: str, argv: list[str], cwd: Path, audit_path: Path, pending_path: Path | None = None,
    stream=None, audit_head: str | None = None,
) -> tuple[int, RunSummary]:
    stream = stream or sys.stdout
    s = RunSummary()
    try:
        audit = open(audit_path, "a", encoding="utf-8")  # append: keep the chain of custody across resumes
        # Tamper-evident, `#`-prefixed head (also the console's run-boundary marker): stamps the run
        # with sha256(scope.yaml) + the authorizing reference when the caller supplies one.
        audit.write(audit_head or f"# --- redstrike autonomous run {_dt.datetime.now(_dt.timezone.utc).isoformat()} ---\n")
    except Exception:
        audit = None
    # Spawn the leg in its OWN process group (POSIX session / Windows CREATE_NEW_PROCESS_GROUP) so an
    # interrupt teardown can signal the whole group and its tool children (nmap/sqlmap/ffuf) don't
    # orphan. No effect on the normal stdout-stream-then-wait path below.
    group_kwargs: dict = {}
    if sys.platform == "win32":
        group_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        group_kwargs["start_new_session"] = True
    try:
        proc = subprocess.Popen(
            argv, cwd=str(cwd), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, bufsize=1, encoding="utf-8", errors="replace", **group_kwargs,
        )
    except FileNotFoundError:
        print(ui.err("`claude` not found on PATH", stream=stream), file=stream)
        if audit:
            audit.close()
        return 127, s
    # Live status line (spinner + action + elapsed + tokens + interrupt hint). Self-disables off a
    # TTY, so piped/CI/`-p`-capture and tests keep plain output; permanent lines route through it.
    status = ui.LiveStatus(stream)
    status.start()
    try:
        assert proc.stdout is not None
        for raw in proc.stdout:
            # Redact captured credential material (hashes/tokens/creds) BEFORE it ever hits disk.
            if audit:
                audit.write(auditmod.redact_text(raw))
            line = raw.strip()
            if not line:
                continue
            try:
                o = json.loads(line)
            except Exception:
                # A non-JSON stream line (a chatty warning / stray stderr merged in): count it and
                # keep a sample instead of silently dropping it — it feeds the diagnostics record.
                s.non_json_lines += 1
                if not s.non_json_sample:
                    s.non_json_sample = line[:200]
                continue
            handle_event(o, s, stream, status)
        rc = proc.wait()
    except KeyboardInterrupt:
        status.stop()
        print(ui.warn("interrupted — terminating engine", stream=stream), file=stream)
        # Bounded, cross-platform teardown of the leg + its process group (no unbounded wait that a
        # SIGTERM-ignoring leg could hang on, no second Ctrl+C escaping past the cleanup below).
        rc = _terminate_proc_group(proc, stream=stream)
    finally:
        status.stop()  # idempotent: clears the spinner line before the summary prints
    if audit:
        audit.close()
    if s.deferred and pending_path is not None:
        approvalsmod.record_deferred(pending_path, s.deferred)
    _print_summary(s, rc, stream)
    return rc, s
