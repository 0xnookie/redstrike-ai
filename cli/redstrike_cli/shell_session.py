"""Persistent, scope-gated shell sessions (P1.5).

Long-running engagements need a shell that keeps its cwd/env across calls without orphaning tools
or bypassing the scope/approval boundary. This module ships a stdlib-only broker:

  * ``open_session(eng_dir)`` launches a small detached broker process (``python -m
    redstrike_cli.shell_session --broker ...``) that owns one persistent shell (``cmd /Q /K`` on
    Windows, ``$SHELL`` / ``/bin/sh`` on POSIX) and listens on ``127.0.0.1:<ephemeral>`` with a
    per-session random bearer token stored in ``<engagement>/runtime/shells/<id>.json``;
  * every command sent through ``run_command`` is FIRST evaluated by the SAME fail-closed
    ``hooks/scope_gate.py`` logic (out-of-scope hosts and governance writes denied, unapproved
    commands deferred unless allowed/approved; a missing scope record denies);
  * the broker runs the command in the persistent shell, frames output with a unique marker, and
    returns ``{status, output, exit_code}``; the session state (cwd/env/shell vars) survives across
    CLI invocations;
  * a transcript (redacted) is appended to ``runtime/shell_log.jsonl``; ``close_session`` terminates
    the broker + shell and removes the state file. ``list_sessions`` reports live sessions.

The broker binds loopback only and refuses to start without an engagement scope record. A tmux
operator can still use their own tmux; this module does not depend on it and works on Windows too.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
import queue
import re
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path

from . import audit as auditmod
from .hooks import scope_gate as scope_gate_mod

STATE_DIR_REL = "runtime/shells"
LOG_REL = "runtime/shell_log.jsonl"
_SESSION_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_BROKERS: dict = {}   # (eng path, session_id) -> Popen (kept so Windows does not warn; reaped on close)


def _now_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat()


def _atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".tmp.{os.getpid()}.{threading.get_ident()}")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def _eng(engagement_dir) -> Path:
    return Path(engagement_dir).resolve()


def _state_dir(eng: Path) -> Path:
    return eng / STATE_DIR_REL


def _state_path(eng: Path, session_id: str) -> Path:
    return _state_dir(eng) / f"{session_id}.json"


def _validate_id(session_id: str) -> str:
    sid = str(session_id or "").strip()
    if not _SESSION_RE.match(sid) or ".." in sid:
        raise ValueError("session id must match [A-Za-z0-9._-]{1,64} (no path separators)")
    return sid


# --- command gate -----------------------------------------------------------
def gate_command(engagement_dir, command: str, *, defer: bool = True,
                 policy=None, approvals=None, cwd=None) -> dict:
    """Evaluate a persistent-shell command through the SAME fail-closed scope gate.

    Returns ``{"decision": "pass"|"deny"|"defer", "reason": str}``. Missing/unreadable scope or
    any internal error -> deny (fail-closed). ``policy`` defaults to runtime/gate-policy.json and
    ``approvals`` to runtime/approvals.json when those files exist."""
    eng = _eng(engagement_dir)
    scope_file = eng / "runtime" / "scope.json"
    if not scope_file.is_file():
        return {"decision": "deny",
                "reason": "scope-gate(shell): scope record unavailable (runtime/scope.json missing) "
                          "-- failing closed"}
    try:
        scope = json.loads(scope_file.read_text(encoding="utf-8"))
    except Exception as e:
        return {"decision": "deny",
                "reason": f"scope-gate(shell): scope record unreadable ({type(e).__name__}) -- failing closed"}
    if policy is None:
        cand = eng / "runtime" / "gate-policy.json"
        policy = cand if cand.is_file() else None
    if approvals is None:
        cand = eng / "runtime" / "approvals.json"
        approvals = cand if cand.is_file() else None
    try:
        # Use the Bash evaluation shape on every OS: the scope extraction is identical for
        # Bash/PowerShell, and readonly-local detection (echo/ls/cat/...) is enabled for Bash --
        # a benign read must pass rather than stall a persistent session.
        tool = "Bash"
        decision = scope_gate_mod.evaluate(
            tool, {"command": str(command or "")}, scope,
            scope_gate_mod.protected_paths(scope_file),
            Path(cwd) if cwd else eng,
            defer=bool(defer),
            bash_allow=scope_gate_mod._load_bash_allow(policy),
            approvals=scope_gate_mod._load_approvals(approvals),
            always_defer=frozenset(scope_gate_mod._load_always_defer(policy)),
            grants=scope_gate_mod._load_grants(approvals),
        )
        if not isinstance(decision, dict) or decision.get("decision") not in ("pass", "deny", "defer"):
            return {"decision": "deny", "reason": "scope-gate(shell): invalid decision -- failing closed"}
        return {"decision": decision["decision"], "reason": decision.get("reason", "")}
    except Exception as e:  # noqa: BLE001
        return {"decision": "deny",
                "reason": f"scope-gate(shell): internal error ({type(e).__name__}) -- failing closed"}


# --- broker process ----------------------------------------------------------
class _ShellBroker:
    def __init__(self, eng: Path, session_id: str, state_path: Path, *, shell: str | None = None):
        self.eng = eng
        self.session_id = session_id
        self.state_path = state_path
        self.shell_arg = shell
        self.token = secrets.token_urlsafe(24)
        self.proc: subprocess.Popen | None = None
        self.q: "queue.Queue[str | None]" = queue.Queue()
        self._exec_lock = threading.Lock()
        self._stop = threading.Event()
        self._sock: socket.socket | None = None
        self.port = 0
        self.shell_path = ""

    def _start_shell(self) -> None:
        env = dict(os.environ)
        if os.name == "nt":
            comspec = self.shell_arg or env.get("COMSPEC") or "cmd.exe"
            env["PROMPT"] = ""
            argv = [comspec, "/Q", "/K"]
            self.shell_path = comspec
        else:
            sh = self.shell_arg or env.get("SHELL") or "/bin/sh"
            if not Path(sh).is_file():
                sh = shutil.which(sh) or "/bin/sh"
            argv = [sh]
            self.shell_path = sh
        self.proc = subprocess.Popen(
            argv, cwd=str(self.eng), env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True, bufsize=1, encoding="utf-8",
            errors="replace",
        )

        def _reader():
            try:
                assert self.proc is not None and self.proc.stdout is not None
                for line in self.proc.stdout:
                    self.q.put(line)
            except Exception:
                pass
            finally:
                self.q.put(None)

        threading.Thread(target=_reader, daemon=True).start()

    def _exec(self, command: str, timeout: float) -> dict:
        with self._exec_lock:
            if self.proc is None or self.proc.poll() is not None:
                return {"status": "exited", "output": "", "exit_code": self.proc.returncode if self.proc else None}
            marker = "__RS_DONE_" + uuid.uuid4().hex[:16] + "__"
            echo_line = (f"echo {marker}:%ERRORLEVEL%\n" if os.name == "nt"
                         else f"echo {marker}:$?\n")
            try:
                assert self.proc.stdin is not None
                self.proc.stdin.write(str(command) + "\n" + echo_line)
                self.proc.stdin.flush()
            except Exception as e:  # noqa: BLE001
                return {"status": "error", "output": f"stdin write failed: {type(e).__name__}: {e}",
                        "exit_code": None}
            deadline = time.time() + max(0.1, float(timeout))
            out: list[str] = []
            status = "ok"
            exit_code = None
            marker_re = re.compile(re.escape(marker) + r":?(-?\d+)?")
            while True:
                remaining = deadline - time.time()
                if remaining <= 0:
                    status = "timeout"
                    try:
                        self.proc.kill()
                    except Exception:
                        pass
                    break
                try:
                    item = self.q.get(timeout=remaining)
                except queue.Empty:
                    status = "timeout"
                    try:
                        self.proc.kill()
                    except Exception:
                        pass
                    break
                if item is None:
                    status = "exited"
                    break
                s = item.rstrip("\r\n")
                if marker in s:
                    m = marker_re.search(s)
                    if m and m.group(1) is not None:
                        try:
                            exit_code = int(m.group(1))
                        except ValueError:
                            exit_code = None
                    pre = s[:s.find(marker)]
                    if pre:
                        out.append(pre + "\n")
                    break
                out.append(item if item.endswith("\n") else item + "\n")
            return {"status": status, "output": "".join(out), "exit_code": exit_code}

    def _handle_conn(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(30.0)
            raw = b""
            while b"\n" not in raw and len(raw) < 2_000_000:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                raw += chunk
            try:
                req = json.loads(raw.decode("utf-8", "replace").strip() or "{}")
            except Exception:
                req = {}
            if not isinstance(req, dict) or not secrets.compare_digest(
                    str(req.get("token") or ""), self.token):
                resp = {"ok": False, "error": "unauthorized"}
            else:
                action = str(req.get("action") or "").lower()
                if action == "ping":
                    resp = {"ok": True, "action": "ping", "session_id": self.session_id,
                            "alive": bool(self.proc and self.proc.poll() is None),
                            "shell": self.shell_path, "port": self.port}
                elif action == "exec":
                    r = self._exec(str(req.get("command") or ""), float(req.get("timeout") or 30.0))
                    resp = {"ok": r.get("status") in ("ok", "exited"), **r}
                elif action == "close":
                    resp = {"ok": True, "action": "close"}
                    self._stop.set()
                else:
                    resp = {"ok": False, "error": f"unknown action {action!r}"}
            conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def serve(self) -> int:
        self._start_shell()
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", 0))
        sock.listen(16)
        sock.settimeout(0.25)
        self._sock = sock
        self.port = int(sock.getsockname()[1])
        doc = {
            "session_id": self.session_id,
            "engagement": self.eng.name,
            "host": "127.0.0.1",
            "port": self.port,
            "token": self.token,
            "pid": os.getpid(),
            "shell_pid": self.proc.pid if self.proc else None,
            "shell": self.shell_path,
            "cwd": str(self.eng),
            "created_at": _now_iso(),
        }
        try:
            self.state_path.parent.mkdir(parents=True, exist_ok=True)
            _atomic_write(self.state_path, json.dumps(doc, indent=2) + "\n")
            try:
                os.chmod(self.state_path, 0o600)
            except Exception:
                pass
        except Exception:
            pass
        try:
            while not self._stop.is_set():
                try:
                    conn, _addr = sock.accept()
                except socket.timeout:
                    if self.proc is not None and self.proc.poll() is not None:
                        break
                    continue
                except OSError:
                    break
                threading.Thread(target=self._handle_conn, args=(conn,), daemon=True).start()
        finally:
            try:
                sock.close()
            except Exception:
                pass
            try:
                if self.proc is not None and self.proc.poll() is None:
                    self.proc.terminate()
                    try:
                        self.proc.wait(timeout=2)
                    except Exception:
                        self.proc.kill()
            except Exception:
                pass
            try:
                if self.state_path.is_file():
                    cur = json.loads(self.state_path.read_text(encoding="utf-8"))
                    if int(cur.get("pid") or -1) == os.getpid():
                        self.state_path.unlink()
            except Exception:
                pass
        return 0


def _broker_main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(add_help=False)
    ap.add_argument("--broker", action="store_true")
    ap.add_argument("--engagement", required=True)
    ap.add_argument("--session-id", required=True)
    ap.add_argument("--state-path", required=True)
    ap.add_argument("--shell", default=None)
    args, _ = ap.parse_known_args(argv)
    eng = _eng(args.engagement)
    sid = _validate_id(args.session_id)
    return _ShellBroker(eng, sid, Path(args.state_path), shell=args.shell).serve()


# --- client API --------------------------------------------------------------
def _load_state(eng: Path, session_id: str) -> dict:
    sid = _validate_id(session_id)
    p = _state_path(eng, sid)
    if not p.is_file():
        raise FileNotFoundError(f"shell session '{sid}' not found in {eng}")
    return json.loads(p.read_text(encoding="utf-8"))


def _request(state: dict, payload: dict, *, timeout: float = 35.0) -> dict:
    body = {"token": state.get("token", ""), **payload}
    host = state.get("host") or "127.0.0.1"
    port = int(state.get("port") or 0)
    with socket.create_connection((host, port), timeout=timeout) as s:
        s.settimeout(timeout)
        s.sendall((json.dumps(body) + "\n").encode("utf-8"))
        raw = b""
        while b"\n" not in raw and len(raw) < 4_000_000:
            chunk = s.recv(65536)
            if not chunk:
                break
            raw += chunk
    return json.loads(raw.decode("utf-8", "replace").strip() or "{}")


def _cli_dir() -> str:
    # file is cli/redstrike_cli/shell_session.py -> parent of package is cli/
    return str(Path(__file__).resolve().parents[1])


def open_session(engagement_dir, *, session_id: str | None = None,
                 shell: str | None = None, wait_seconds: float = 10.0) -> dict:
    """Open (or return an already-live) persistent shell session for the engagement."""
    eng = _eng(engagement_dir)
    if not (eng / "runtime" / "scope.json").is_file():
        raise FileNotFoundError(
            "engagement scope record missing (runtime/scope.json) -- refusing to open an "
            "ungoverned persistent shell (fail-closed)"
        )
    sid = _validate_id(session_id) if session_id else "sh-" + uuid.uuid4().hex[:8]
    sp = _state_path(eng, sid)
    if sp.is_file():
        try:
            st = json.loads(sp.read_text(encoding="utf-8"))
            ping = _request(st, {"action": "ping"}, timeout=2.0)
            if ping.get("ok"):
                return st
        except Exception:
            pass
    _state_dir(eng).mkdir(parents=True, exist_ok=True)
    if sp.is_file():
        try:
            sp.unlink()
        except OSError:
            pass
    argv = [sys.executable, "-m", "redstrike_cli.shell_session", "--broker",
            "--engagement", str(eng), "--session-id", sid, "--state-path", str(sp)]
    if shell:
        argv += ["--shell", shell]
    env = dict(os.environ)
    prev = env.get("PYTHONPATH")
    env["PYTHONPATH"] = _cli_dir() + (os.pathsep + prev if prev else "")
    kw: dict = {}
    if os.name == "nt":
        flags = 0
        for name in ("CREATE_NEW_PROCESS_GROUP", "DETACHED_PROCESS", "CREATE_NO_WINDOW"):
            flags |= int(getattr(subprocess, name, 0) or 0)
        kw["creationflags"] = flags
    else:
        kw["start_new_session"] = True
    proc = subprocess.Popen(argv, cwd=str(eng), env=env, stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **kw)
    _BROKERS[(str(eng), sid)] = proc
    deadline = time.time() + max(0.5, float(wait_seconds))
    while time.time() < deadline:
        if sp.is_file():
            try:
                st = json.loads(sp.read_text(encoding="utf-8"))
                ping = _request(st, {"action": "ping"}, timeout=2.0)
                if ping.get("ok"):
                    return st
            except Exception:
                pass
        if proc.poll() is not None:
            raise RuntimeError(f"shell broker exited early (rc={proc.returncode})")
        time.sleep(0.1)
    try:
        proc.kill()
    except Exception:
        pass
    raise TimeoutError("shell broker did not become ready in time")


def _log_row(eng: Path, row: dict) -> None:
    try:
        line = auditmod.redact_text(json.dumps(row) + "\n")
        p = eng / LOG_REL
        p.parent.mkdir(parents=True, exist_ok=True)
        with open(p, "a", encoding="utf-8") as fh:
            fh.write(line)
    except Exception:
        pass


def run_command(engagement_dir, session_id: str, command: str, *, timeout: float = 30.0,
                gate: bool = True, defer: bool = True, policy=None, approvals=None,
                cwd=None) -> dict:
    """Run a command in a persistent session, gated by the scope gate first (fail-closed)."""
    eng = _eng(engagement_dir)
    st = _load_state(eng, session_id)
    if gate:
        dec = gate_command(eng, command, defer=defer, policy=policy, approvals=approvals, cwd=cwd)
        if dec.get("decision") != "pass":
            status = "denied" if dec.get("decision") == "deny" else "deferred"
            out = {"ok": False, "status": status, "session_id": session_id,
                   "decision": dec.get("decision"), "reason": dec.get("reason", ""), "output": ""}
            _log_row(eng, {"ts": _now_iso(), "session_id": session_id, "command": str(command)[:2000],
                           "status": status, "reason": dec.get("reason", "")})
            return out
    try:
        resp = _request(st, {"action": "exec", "command": str(command), "timeout": float(timeout)},
                        timeout=max(5.0, float(timeout) + 5.0))
    except Exception as e:  # broker gone / connection error -> fail closed, honestly unavailable
        out = {"ok": False, "status": "unavailable", "session_id": session_id,
               "reason": f"{type(e).__name__}: {e}", "output": ""}
        _log_row(eng, {"ts": _now_iso(), "session_id": session_id, "command": str(command)[:2000],
                       "status": "unavailable", "reason": out["reason"]})
        return out
    out = {"ok": bool(resp.get("ok")), "status": resp.get("status", "error" if not resp.get("ok") else "ok"),
           "session_id": session_id, "exit_code": resp.get("exit_code"),
           "output": resp.get("output", "")}
    if resp.get("error"):
        out["reason"] = resp["error"]
    _log_row(eng, {"ts": _now_iso(), "session_id": session_id, "command": str(command)[:2000],
                   "status": out["status"], "exit_code": out.get("exit_code"),
                   "output": str(out.get("output", ""))[:4000]})
    return out


def close_session(engagement_dir, session_id: str) -> dict:
    eng = _eng(engagement_dir)
    sid = _validate_id(session_id)
    sp = _state_path(eng, sid)
    result = {"ok": True, "session_id": sid, "status": "closed"}
    if sp.is_file():
        st = None
        try:
            st = json.loads(sp.read_text(encoding="utf-8"))
            _request(st, {"action": "close"}, timeout=3.0)
        except Exception:
            pass
        # The broker removes its own state file after terminating the shell process (releasing the
        # engagement cwd). Wait briefly for that clean shutdown so callers can remove/move the dir.
        deadline = time.time() + 3.0
        while time.time() < deadline and sp.is_file():
            time.sleep(0.05)
        if sp.is_file():
            try:
                sp.unlink()
            except OSError:
                pass
            if os.name == "nt" and isinstance(st, dict) and st.get("pid"):
                try:
                    subprocess.run(["taskkill", "/F", "/T", "/PID", str(int(st["pid"]))],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
                except Exception:
                    pass
        proc = _BROKERS.pop((str(eng), sid), None)
        if proc is not None:
            try:
                proc.wait(timeout=2.0)
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=2.0)
                except Exception:
                    pass
    return result


def list_sessions(engagement_dir) -> list[dict]:
    eng = _eng(engagement_dir)
    out = []
    d = _state_dir(eng)
    if not d.is_dir():
        return out
    for p in sorted(d.glob("*.json")):
        try:
            st = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            continue
        alive = False
        try:
            alive = bool(_request(st, {"action": "ping"}, timeout=1.0).get("alive"))
        except Exception:
            alive = False
        out.append({"session_id": st.get("session_id"), "engagement": st.get("engagement"),
                    "shell": st.get("shell"), "cwd": st.get("cwd"), "port": st.get("port"),
                    "pid": st.get("pid"), "shell_pid": st.get("shell_pid"),
                    "created_at": st.get("created_at"), "alive": alive})
    return out


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--broker" in argv:
        return _broker_main(argv)
    ap = argparse.ArgumentParser(description="persistent, scope-gated shell sessions")
    ap.add_argument("action", choices=["open", "run", "list", "close"])
    ap.add_argument("engagement")
    ap.add_argument("--session", dest="session_id")
    ap.add_argument("--command")
    ap.add_argument("--timeout", type=float, default=30.0)
    ap.add_argument("--no-gate", action="store_true")
    ap.add_argument("--allow-defer", action="store_true",
                    help="gate with defer=False (in-scope commands pass without approval; out-of-scope still denied)")
    ap.add_argument("--json", action="store_true", dest="as_json")
    args, rest = ap.parse_known_args(argv)
    eng = _eng(args.engagement)
    if args.action == "open":
        st = open_session(eng, session_id=args.session_id)
        print(json.dumps(st if args.as_json else {"session_id": st["session_id"], "port": st["port"],
                                                   "shell": st.get("shell")}, indent=2))
        return 0
    if args.action == "list":
        print(json.dumps(list_sessions(eng), indent=2))
        return 0
    if args.action == "close":
        if not args.session_id:
            print("--session is required for close", file=sys.stderr)
            return 2
        print(json.dumps(close_session(eng, args.session_id), indent=2))
        return 0
    if not args.session_id:
        print("--session is required for run", file=sys.stderr)
        return 2
    cmd = args.command if args.command is not None else " ".join(rest or [])
    if not cmd:
        print("--command (or a trailing command) is required for run", file=sys.stderr)
        return 2
    res = run_command(eng, args.session_id, cmd, timeout=args.timeout, gate=not args.no_gate,
                      defer=not args.allow_defer)
    print(json.dumps(res, indent=2))
    if res.get("ok"):
        return 0
    return 2 if res.get("status") in ("denied", "deferred") else 3


if __name__ == "__main__":
    raise SystemExit(main())
