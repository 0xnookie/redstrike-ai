"""Persistent, scope-gated shell sessions.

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
import hashlib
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

# Bind discipline (mirrors scripts/console_control.py bind_guard): a loopback bind is always allowed;
# a non-loopback bind (e.g. 0.0.0.0 inside the Phase-2 container, published to host loopback only)
# requires an explicit allow flag -- fail-closed otherwise so the broker is never put on the network.
_LOOPBACK_BINDS = frozenset({"127.0.0.1", "::1", "localhost", ""})


def _bind_is_loopback(host) -> bool:
    return str(host or "").strip().lower() in _LOOPBACK_BINDS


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


# --- interactive (pty) helpers ----------------------------------------------
# Interactive tools (sqlmap [Y/n], msf6 >, (gdb), *Evil-WinRM* PS>) render terminal escape
# sequences; strip them so prompt-detection regexes match the human-readable text. Mirrors the
# existing stdlib pattern in scripts/console_control.py (_ANSI_RE / _strip_ansi).
_ANSI_RE = re.compile(
    r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"   # OSC … BEL / ST  (incl. OSC-8 hyperlinks)
    r"|\x1b[@-Z\\-_]"                       # two-char escapes
    r"|\x1b\[[0-?]*[ -/]*[@-~]"             # CSI … final byte
    r"|[\x00-\x08\x0b\x0c\x0e-\x1f]")       # stray control chars (keep \t \n)

# Default in-flight output cap for an interactive session (bytes/chars of ANSI-stripped output
# held unconsumed). An interactive tool can stream unbounded output; we keep only the most recent
# tail (prompt detection cares about the latest output) and flag that a truncation happened.
DEFAULT_BUF_CAP = 256_000


def _strip_ansi(s: str) -> str:
    return _ANSI_RE.sub("", s).replace("\r", "")


def _append_capped(buffer: str, chunk: str, cap: int) -> tuple:
    """Append ``chunk`` to ``buffer`` keeping at most ``cap`` chars (the most recent tail).

    Pure/testable (no I/O). Returns ``(new_buffer, truncated)`` where ``truncated`` is True iff
    head characters were dropped on this call. A non-positive ``cap`` disables the cap."""
    combined = buffer + chunk
    if cap and cap > 0 and len(combined) > cap:
        return combined[-cap:], True
    return combined, False


def expect_decision(buffer: str, pattern, *, now: float, last_data_at: float,
                    idle_timeout: float, deadline) -> dict:
    """Pure decision for the interactive ``expect`` loop -- no pty / no I/O, so it is fully
    unit-testable cross-platform.

    Given the current *unconsumed* output ``buffer`` (str), a compiled regex ``pattern`` (or
    ``None`` to wait only for idle/timeout) and the timing state, decide the next state. Returns
    ``{"state": "match"|"idle"|"timeout"|"pending", "match_end": int|None, "match_start": int|None}``.

    Precedence (documented and tested): a pattern match wins even at the deadline; otherwise an
    idle window (no new data for >= ``idle_timeout`` seconds) -- the useful "tool reached a prompt
    and went quiet" signal -- wins over the overall ``deadline`` timeout; else keep waiting.
    ``idle_timeout`` <= 0 disables idle detection; ``deadline`` ``None`` disables the overall cap."""
    if pattern is not None:
        m = pattern.search(buffer)
        if m:
            return {"state": "match", "match_end": m.end(), "match_start": m.start()}
    if idle_timeout and idle_timeout > 0 and (now - last_data_at) >= idle_timeout:
        return {"state": "idle", "match_end": None, "match_start": None}
    if deadline is not None and now >= deadline:
        return {"state": "timeout", "match_end": None, "match_start": None}
    return {"state": "pending", "match_end": None, "match_start": None}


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
    def __init__(self, eng: Path, session_id: str, state_path: Path, *, shell: str | None = None,
                 interactive: bool = False, buf_cap: int = 0, bind_host: str = "127.0.0.1",
                 bind_port: int = 0, token: str | None = None, allow_non_loopback: bool = False):
        self.eng = eng
        self.session_id = session_id
        self.state_path = state_path
        self.shell_arg = shell
        # A caller-supplied token (Phase-2 container broker: the host generates it and injects it by
        # env so both ends share it) else a fresh random one (the default local path).
        self.token = token or secrets.token_urlsafe(24)
        # Bind target: loopback:ephemeral by default (local broker). The container broker binds a
        # fixed port on 0.0.0.0 (published to host loopback) and must pass allow_non_loopback.
        self.bind_host = bind_host or "127.0.0.1"
        self.bind_port = int(bind_port or 0)
        self.allow_non_loopback = bool(allow_non_loopback)
        self.proc: subprocess.Popen | None = None
        self.q: "queue.Queue[str | None]" = queue.Queue()
        self._exec_lock = threading.Lock()
        self._stop = threading.Event()
        self._sock: socket.socket | None = None
        self.port = 0
        self.shell_path = ""
        # Interactive (pty) mode -- POSIX only; see _start_shell_pty / _send / _expect.
        self.interactive = bool(interactive)      # requested at launch
        self.buf_cap = int(buf_cap) if buf_cap and int(buf_cap) > 0 else DEFAULT_BUF_CAP
        self.master_fd: int | None = None
        self._use_pty = False                      # True iff a pty was actually allocated
        self._pending = ""                         # unconsumed, ANSI-stripped interactive output
        self._buf_lock = threading.Lock()
        self._last_data_at = 0.0
        self._truncated = False                    # head bytes dropped since last consume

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

    # --- interactive (pty) mode ---------------------------------------------
    def _start_shell_pty(self) -> None:
        """POSIX-only: run the persistent shell under a pty so interactive sub-prompts
        (sqlmap ``[Y/n]``, ``msf6 >``, ``(gdb)``, ``*Evil-WinRM* PS>``) can be driven without the
        marker/one-shot ``_exec`` stalling and killing the session. Mirrors the working stdlib pty
        pattern in ``scripts/console_control.py`` (``pty.openpty`` + ``Popen`` with the slave as the
        child's tty + a pump thread + ANSI stripping). Raises on a platform without ``pty``; the
        caller degrades to pipe mode."""
        import pty  # POSIX only (Linux/WSL/the future Linux toolbox container); ImportError on Windows
        env = dict(os.environ)
        env.setdefault("TERM", "xterm-256color")
        sh = self.shell_arg or env.get("SHELL") or "/bin/sh"
        if not Path(sh).is_file():
            sh = shutil.which(sh) or "/bin/sh"
        self.shell_path = sh
        master, slave = pty.openpty()
        self.proc = subprocess.Popen(
            [sh], stdin=slave, stdout=slave, stderr=slave, cwd=str(self.eng), env=env,
            start_new_session=True, close_fds=True,
        )
        os.close(slave)  # the child owns the slave tty; the broker keeps the master (read + write)
        self.master_fd = master
        self._use_pty = True
        self._last_data_at = time.time()
        threading.Thread(target=self._pump_pty, args=(master,), daemon=True).start()

    def _pump_pty(self, fd: int) -> None:
        """Drain the pty master into the capped in-flight buffer until EOF/close."""
        try:
            while not self._stop.is_set():
                try:
                    data = os.read(fd, 65536)
                except OSError:
                    break           # EIO on the master once the child/tty is gone
                if not data:
                    break           # EOF
                text = _strip_ansi(data.decode("utf-8", "replace"))
                with self._buf_lock:
                    self._pending, trunc = _append_capped(self._pending, text, self.buf_cap)
                    if trunc:
                        self._truncated = True
                    self._last_data_at = time.time()
        finally:
            try:
                os.close(fd)
            except OSError:
                pass
            self.q.put(None)

    def _drain_pending(self, *, consume: bool = True) -> tuple:
        with self._buf_lock:
            out = self._pending
            trunc = self._truncated
            if consume:
                self._pending = ""
                self._truncated = False
        return out, trunc

    def _send(self, data: str, *, read_timeout: float) -> dict:
        """Write caller-supplied keystrokes/lines to the live pty and return any output that
        becomes available within a short grace window.

        GOVERNANCE BLIND SPOT (documented, intentional for Phase 1): follow-up keystrokes carry no
        target host, so unlike the initial ``open_interactive`` command (which passes the SAME
        fail-closed scope gate as ``run_command``) they CANNOT be host-gated here. A later
        egress-enforcement phase (the Linux toolbox container's network boundary) closes this; do
        not rely on per-keystroke scope gating."""
        if not self._use_pty or self.master_fd is None:
            return {"status": "error", "output": "",
                    "error": "interactive mode unavailable (no pty on this session)"}
        if self.proc is None or self.proc.poll() is not None:
            return {"status": "exited", "output": "",
                    "exit_code": self.proc.returncode if self.proc else None}
        with self._exec_lock:
            try:
                os.write(self.master_fd, str(data).encode("utf-8"))
            except OSError as e:
                return {"status": "error", "output": "",
                        "error": f"pty write failed: {type(e).__name__}: {e}"}
            if read_timeout and float(read_timeout) > 0:
                time.sleep(min(2.0, float(read_timeout)))
            out, trunc = self._drain_pending(consume=True)
        return {"status": "ok", "output": out, "truncated": trunc}

    def _expect(self, pattern_str, idle_timeout, timeout: float) -> dict:
        """Wait until the live pty output matches ``pattern_str`` (regex) OR goes idle for
        ``idle_timeout`` seconds OR the overall ``timeout`` elapses -- whichever first -- then
        return the output accumulated up to that point and LEAVE THE SESSION ALIVE. The pure
        decision lives in ``expect_decision`` (unit-tested without a pty)."""
        if not self._use_pty:
            return {"status": "error", "output": "",
                    "error": "interactive mode unavailable (no pty on this session)"}
        try:
            pat = re.compile(pattern_str) if pattern_str else None
        except re.error as e:
            return {"status": "error", "output": "", "error": f"invalid expect pattern: {e}"}
        idle = float(idle_timeout or 0)
        with self._exec_lock:
            start = time.time()
            deadline = start + max(0.1, float(timeout))
            # Measure idle from the start of this call (not from output buffered by a prior call).
            with self._buf_lock:
                self._last_data_at = start
            while True:
                if self.proc is None or self.proc.poll() is not None:
                    out, trunc = self._drain_pending(consume=True)
                    return {"status": "exited", "output": out, "truncated": trunc,
                            "exit_code": self.proc.returncode if self.proc else None}
                if self._stop.is_set():
                    out, trunc = self._drain_pending(consume=True)
                    return {"status": "closed", "output": out, "truncated": trunc}
                with self._buf_lock:
                    buf = self._pending
                    last = self._last_data_at
                dec = expect_decision(buf, pat, now=time.time(), last_data_at=last,
                                      idle_timeout=idle, deadline=deadline)
                state = dec["state"]
                if state == "pending":
                    time.sleep(0.05)
                    continue
                # Terminal state: consume output up to the match end (match) or everything
                # (idle/timeout). Report any dropped head once, then clear the flag.
                with self._buf_lock:
                    end = dec.get("match_end")
                    if state == "match" and end is not None:
                        out = self._pending[:end]
                        self._pending = self._pending[end:]
                    else:
                        out = self._pending
                        self._pending = ""
                    trunc = self._truncated
                    self._truncated = False
                return {"status": state, "output": out, "truncated": trunc,
                        "matched": state == "match"}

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
                            "shell": self.shell_path, "port": self.port,
                            "interactive": self.interactive, "pty": self._use_pty}
                elif action == "exec":
                    if self._use_pty:
                        resp = {"ok": False, "status": "error",
                                "error": "session is interactive (pty); use send/expect "
                                         "(exec is marker-based and not available in pty mode)"}
                    else:
                        r = self._exec(str(req.get("command") or ""), float(req.get("timeout") or 30.0))
                        resp = {"ok": r.get("status") in ("ok", "exited"), **r}
                elif action == "send":
                    # honor an explicit read_timeout of 0 (write-only, no drain); only default
                    # when the key is absent -- `x or 0.2` would wrongly rewrite 0.0 to 0.2.
                    rt = req.get("read_timeout")
                    rt = 0.2 if rt is None else float(rt)
                    r = self._send(str(req.get("data") or ""), read_timeout=rt)
                    resp = {"ok": r.get("status") == "ok", **r}
                elif action == "expect":
                    r = self._expect(req.get("pattern"), req.get("idle_timeout"),
                                     float(req.get("timeout") or 30.0))
                    resp = {"ok": r.get("status") in ("match", "idle", "exited"), **r}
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
        # Interactive (pty) mode is POSIX-only (stdlib has no Windows pty). On a platform without
        # pty we degrade to the default pipe/marker shell; the interactive send/expect actions then
        # report "interactive mode unavailable". The pipe/marker path is unchanged for normal runs.
        # Fail-closed bind policy BEFORE starting a shell: never put the broker on a non-loopback
        # address unless the launcher explicitly allowed it (the container case, published to host
        # loopback only). Mirrors scripts/console_control.py's bind_guard.
        if not _bind_is_loopback(self.bind_host) and not self.allow_non_loopback:
            sys.stderr.write(
                f"shell broker: refusing to bind non-loopback address {self.bind_host!r} -- pass "
                "--allow-non-loopback (the container is published to host loopback only)\n")
            return 3
        if self.interactive and os.name != "nt":
            try:
                self._start_shell_pty()
            except (ImportError, OSError, FileNotFoundError):
                self._use_pty = False
                self._start_shell()
        else:
            self._start_shell()
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.bind_host, self.bind_port))
        sock.listen(16)
        sock.settimeout(0.25)
        self._sock = sock
        self.port = int(sock.getsockname()[1])
        doc = {
            "session_id": self.session_id,
            "engagement": self.eng.name,
            "host": self.bind_host,
            "port": self.port,
            "token": self.token,
            "pid": os.getpid(),
            "shell_pid": self.proc.pid if self.proc else None,
            "shell": self.shell_path,
            "cwd": str(self.eng),
            "created_at": _now_iso(),
            "interactive": bool(self._use_pty),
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
    ap.add_argument("--interactive", action="store_true")
    ap.add_argument("--buf-cap", type=int, default=0, dest="buf_cap")
    ap.add_argument("--bind", default="127.0.0.1", help="bind address (default loopback)")
    ap.add_argument("--port", type=int, default=0, help="bind port (default ephemeral)")
    ap.add_argument("--token-env", default=None, dest="token_env",
                    help="read the bearer token from this env var instead of generating one "
                         "(Phase-2 container broker: shared with the host launcher)")
    ap.add_argument("--allow-non-loopback", action="store_true", dest="allow_non_loopback",
                    help="permit a non-loopback bind (container published to host loopback only)")
    args, _ = ap.parse_known_args(argv)
    eng = _eng(args.engagement)
    # Fail-closed: the broker refuses to start without an engagement scope record -- the same
    # discipline the host-side open_* enforce, repeated here because the container broker is reached
    # over a published port (belt-and-suspenders; the local happy path always has scope.json).
    if not (eng / "runtime" / "scope.json").is_file():
        sys.stderr.write("shell broker: runtime/scope.json missing -- refusing to start (fail-closed)\n")
        return 3
    sid = _validate_id(args.session_id)
    token = os.environ.get(args.token_env) if args.token_env else None
    return _ShellBroker(eng, sid, Path(args.state_path), shell=args.shell,
                        interactive=bool(args.interactive), buf_cap=int(args.buf_cap or 0),
                        bind_host=args.bind, bind_port=int(args.port or 0), token=token,
                        allow_non_loopback=bool(args.allow_non_loopback)).serve()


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


def _spawn_and_wait(eng: Path, sid: str, sp: Path, *, shell: str | None,
                    interactive: bool, buf_cap: int, wait_seconds: float) -> dict:
    """Clear any stale state file, launch a detached broker (pipe/marker by default, or pty
    interactive when ``interactive``), and wait for it to publish a live, pingable state doc.
    Shared by ``open_session`` and ``open_interactive`` so the launch/wait path stays identical."""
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
    if interactive:
        argv += ["--interactive"]
        if buf_cap and int(buf_cap) > 0:
            argv += ["--buf-cap", str(int(buf_cap))]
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
    return _spawn_and_wait(eng, sid, sp, shell=shell, interactive=False, buf_cap=0,
                           wait_seconds=wait_seconds)


def open_interactive(engagement_dir, command: str, *, session_id: str | None = None,
                     shell: str | None = None, buf_cap: int = 0, wait_seconds: float = 10.0,
                     gate: bool = True, defer: bool = True, policy=None, approvals=None,
                     cwd=None, read_timeout: float = 0.3) -> dict:
    """Open a pty-backed interactive persistent shell and run an initial (gated) command/tool.

    POSIX-only: Python's stdlib has no Windows pty, so on Windows this returns
    ``{"ok": False, "status": "unavailable", ...}`` WITHOUT launching anything -- callers keep
    using ``run_command`` (the unchanged pipe/marker mode). The initial ``command`` passes through
    the SAME fail-closed scope gate as ``run_command`` BEFORE the tool starts (constraint); a
    denial/deferral returns without launching a broker. Follow-up keystrokes sent via ``send_input``
    carry no target host and are NOT host-gated -- a known blind spot a later egress-enforcement
    phase closes (see ``_ShellBroker._send``)."""
    eng = _eng(engagement_dir)
    if os.name == "nt":
        return {"ok": False, "status": "unavailable", "session_id": session_id, "output": "",
                "reason": "interactive pty mode is unavailable on this platform (POSIX pty "
                          "required); use `shell run` (pipe/marker mode) instead"}
    if not (eng / "runtime" / "scope.json").is_file():
        raise FileNotFoundError(
            "engagement scope record missing (runtime/scope.json) -- refusing to open an "
            "ungoverned interactive shell (fail-closed)"
        )
    if gate:
        dec = gate_command(eng, command, defer=defer, policy=policy, approvals=approvals, cwd=cwd)
        if dec.get("decision") != "pass":
            status = "denied" if dec.get("decision") == "deny" else "deferred"
            _log_row(eng, {"ts": _now_iso(), "session_id": session_id, "action": "open_interactive",
                           "command": str(command)[:2000], "status": status,
                           "reason": dec.get("reason", "")})
            return {"ok": False, "status": status, "session_id": session_id,
                    "decision": dec.get("decision"), "reason": dec.get("reason", ""), "output": ""}
    sid = _validate_id(session_id) if session_id else "psh-" + uuid.uuid4().hex[:8]
    sp = _state_path(eng, sid)
    # A live session with this explicit id is a conflict (we must run the initial command fresh).
    if sp.is_file():
        try:
            prev = json.loads(sp.read_text(encoding="utf-8"))
            if _request(prev, {"action": "ping"}, timeout=2.0).get("ok"):
                return {"ok": False, "status": "conflict", "session_id": sid, "output": "",
                        "reason": f"interactive session '{sid}' already live; close it first"}
        except Exception:
            pass
    st = _spawn_and_wait(eng, sid, sp, shell=shell, interactive=True, buf_cap=buf_cap,
                         wait_seconds=wait_seconds)
    # Write the (already-gated) initial command into the pty and grab the immediate output.
    initial = ""
    try:
        resp = _request(st, {"action": "send", "data": str(command) + "\n",
                             "read_timeout": float(read_timeout)}, timeout=15.0)
        initial = resp.get("output", "")
        if not resp.get("ok") and resp.get("error"):
            # pty unavailable (degraded on a pty-less POSIX host): surface honestly, tear down.
            close_session(eng, sid)
            return {"ok": False, "status": "unavailable", "session_id": sid, "output": initial,
                    "reason": resp.get("error")}
    except Exception as e:  # noqa: BLE001
        close_session(eng, sid)
        return {"ok": False, "status": "unavailable", "session_id": sid, "output": "",
                "reason": f"{type(e).__name__}: {e}"}
    out = dict(st)
    out.update({"ok": True, "status": "opened", "session_id": sid, "interactive": True,
                "initial_output": initial})
    _log_row(eng, {"ts": _now_iso(), "session_id": sid, "action": "open_interactive",
                   "command": str(command)[:2000], "status": "opened",
                   "output": str(initial)[:4000]})
    # Phase 4: open_interactive builds a LOCAL pty session (container interactive execs flow through
    # send_input, attested above), so this is container-only and no-ops for a local broker. Kept for
    # uniformity across the three exec entry points and to cover a future container initial-command.
    _emit_toolbox_exec(eng, st, command, action="open_interactive", decision="pass",
                       status="opened", exit_code=None)
    return out


# --- container session (Phase 2): broker in a hardened container, driven from the host ----------
_TOOLBOX = None   # cache the by-path load so repeated container ops don't re-exec it (and so a test
                  # monkeypatch on the returned module is stable across calls)


def _load_toolbox():
    """Load scripts/toolbox_sandbox.py by path (the installed CLI does not ship scripts/ as a
    package). Repo root is two levels up from cli/redstrike_cli/shell_session.py. Cached."""
    global _TOOLBOX
    if _TOOLBOX is not None:
        return _TOOLBOX
    import importlib.util
    repo = Path(__file__).resolve().parents[2]
    p = repo / "scripts" / "toolbox_sandbox.py"
    if not p.is_file():
        raise FileNotFoundError(f"toolbox_sandbox launcher not found at {p}")
    spec = importlib.util.spec_from_file_location("rs_toolbox_sandbox", p)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    _TOOLBOX = mod
    return mod


# --- provenance (Phase 4): sign toolbox executions + the egress lifecycle -----------------------
# Container-toolbox commands and the egress provision/teardown/override events previously left only
# the unsigned runtime/shell_log.jsonl trail. These best-effort helpers fold them into the
# launcher-signed receipt stream (scripts/provenance.py -> runtime/provenance/receipts/), so the
# existing `provenance --attest` manifest + `--verify` cover them. ALL emission is fail-safe: a
# provenance failure logs nothing and returns, never breaking command execution or teardown.
_PROVENANCE = None


def _provenance_mod():
    """Best-effort path-load scripts/provenance.py (the Ed25519 receipt signer lives outside the
    installed CLI package, two levels up from this file -- same convention as _load_toolbox). Returns
    the module, or None on any failure (so every emit path degrades to a no-op). Cached on success."""
    global _PROVENANCE
    if _PROVENANCE is not None:
        return _PROVENANCE
    try:
        import importlib.util
        repo = Path(__file__).resolve().parents[2]
        p = repo / "scripts" / "provenance.py"
        if not p.is_file():
            return None
        spec = importlib.util.spec_from_file_location("rs_shell_provenance", str(p))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        _PROVENANCE = mod
        return mod
    except Exception:
        return None


def _state_is_container(st) -> bool:
    return isinstance(st, dict) and (st.get("mode") == "container" or bool(st.get("container")))


def _egress_digest(egress) -> str | None:
    """A stable SHA-256 over the RESOLVED egress posture (network/subnet/table/allowed_count/
    unresolved) -- binds the allowlist without storing the full destination list. None on failure."""
    try:
        if not isinstance(egress, dict):
            return None
        sub = {k: egress.get(k) for k in ("network", "subnet", "table", "allowed_count", "unresolved")}
        return hashlib.sha256(json.dumps(sub, sort_keys=True, default=str).encode("utf-8")).hexdigest()
    except Exception:
        return None


def _emit_toolbox_exec(eng: Path, st, command, *, action: str, decision: str,
                       status=None, exit_code=None) -> None:
    """Best-effort: sign a `toolbox-exec` receipt for a command confirmed run through a CONTAINER
    session, and append a custody line to runtime/audit.jsonl. Local-broker sessions are host-side
    and already covered by the scope-gate chain of custody, so this only fires for container mode.
    NO SECRETS: the command is bound by SHA-256 + a redacted/truncated string (never the raw bytes).
    Never raises."""
    try:
        if not _state_is_container(st):
            return
        cont = st.get("container") or {}
        cmd = str(command or "")
        cmd_sha = hashlib.sha256(cmd.encode("utf-8")).hexdigest()
        try:
            cmd_red = auditmod.redact_text(cmd)[:2000]
        except Exception:
            cmd_red = cmd[:2000]
        try:
            targets = scope_gate_mod.extract_targets(cmd)
        except Exception:
            targets = []
        try:
            host = socket.gethostname()
        except Exception:
            host = ""
        prov = _provenance_mod()
        if prov is not None:
            try:
                prov.emit_toolbox_exec_safe(
                    eng, session_id=st.get("session_id"), mode="container",
                    container=cont.get("name"), command_sha256=cmd_sha, command_redacted=cmd_red,
                    targets=targets, gate_decision=decision, status=status, exit_code=exit_code,
                    action=action, interactive=bool(cont.get("interactive")), host=host)
            except Exception:
                pass   # a broken signer must never drop the independent custody line below
        # Custody line in the same log as the scope-gate chain of custody (schema:
        # skills/_contract/audit.schema.json). Additive + best-effort; no receipt_id so the
        # completion gate's execution-receipt reader ignores it.
        try:
            tgt = cont.get("name") or "container"
            if targets:
                tgt = f"{tgt}:{targets[0]}"
            scope_gate_mod._append_audit(eng / "runtime", actor="toolbox", action="exec",
                                         target=tgt, detail=f"{action} {cmd_red}"[:300], sha256=cmd_sha)
        except Exception:
            pass
    except Exception:
        pass


def _emit_egress_event_safe(eng: Path, **kwargs) -> None:
    """Best-effort: sign an `egress-event` receipt for a point in the container egress lifecycle.
    Never raises."""
    try:
        prov = _provenance_mod()
        if prov is None:
            return
        if "host" not in kwargs:
            try:
                kwargs["host"] = socket.gethostname()
            except Exception:
                kwargs["host"] = ""
        prov.emit_egress_event_safe(eng, **kwargs)
    except Exception:
        pass


def _default_container_launch(argv: list[str], eng: Path, env: dict) -> subprocess.Popen:
    """Launch the ``docker run`` (container broker) as a detached host process, mirroring the local
    broker launch in ``_spawn_and_wait`` (detached so it survives across CLI invocations; tracked in
    ``_BROKERS`` and reaped on close). Teardown later removes the container by name."""
    kw: dict = {}
    if os.name == "nt":
        flags = 0
        for name in ("CREATE_NEW_PROCESS_GROUP", "DETACHED_PROCESS", "CREATE_NO_WINDOW"):
            flags |= int(getattr(subprocess, name, 0) or 0)
        kw["creationflags"] = flags
    else:
        kw["start_new_session"] = True
    return subprocess.Popen(argv, cwd=str(eng), env=env, stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **kw)


def _write_container_state(eng: Path, sid: str, *, host_port: int, token: str, image: str,
                           container: dict, pid=None) -> dict:
    """Write the host-side session state file for a container session. This is the canonical state
    the existing client verbs read (host=127.0.0.1, the published host port, the shared token), plus
    a ``mode='container'`` marker + a ``container`` block so ``close_session`` tears the container
    down. (The in-container broker writes its OWN state file to the container tmpfs, not here.)"""
    doc = {
        "session_id": sid,
        "engagement": eng.name,
        "host": "127.0.0.1",
        "port": int(host_port),
        "token": token,
        "pid": pid,
        "shell_pid": None,
        "shell": f"container:{image}",
        "cwd": str(eng),
        "created_at": _now_iso(),
        "interactive": bool(container.get("interactive")),
        "mode": "container",
        "container": container,
    }
    sp = _state_path(eng, sid)
    sp.parent.mkdir(parents=True, exist_ok=True)
    _atomic_write(sp, json.dumps(doc, indent=2) + "\n")
    try:
        os.chmod(sp, 0o600)
    except Exception:
        pass
    return doc


def _container_teardown(state: dict):
    """Stop+remove the container backing a container session AND its Phase-3 egress rules/network
    (best-effort, never raises). Factored out as a module function so tests can stub it without a
    Docker daemon."""
    name = None
    egress = None
    try:
        if isinstance(state, dict):
            cont = state.get("container") or {}
            name = cont.get("name")
            egress = cont.get("egress")
    except Exception:
        name, egress = None, None
    rc = None
    tb = None
    if name:
        try:
            tb = _load_toolbox()
            rc = tb.teardown_container(name, run=True)
        except Exception:
            rc = None
    # Remove the per-engagement egress nft table + network AFTER the container is gone (so no
    # traffic is mid-flight). Only when enforcement actually created them.
    if isinstance(egress, dict) and (egress.get("table") or egress.get("network")):
        try:
            (tb or _load_toolbox()).teardown_egress_network(egress)
        except Exception:
            pass
    # Attest the egress teardown (best-effort). The engagement dir is recovered from the session
    # state's cwd (set by _write_container_state); the minimal {"container": ...} dicts the early
    # open-failure paths pass carry no cwd, so those simply skip emission.
    try:
        eng_cwd = state.get("cwd") if isinstance(state, dict) else None
        if eng_cwd and isinstance(egress, dict) and (
                egress.get("table") or egress.get("network") or egress.get("override")):
            _emit_egress_event_safe(
                Path(eng_cwd), event="teardown", container=name,
                network=egress.get("network"), table=egress.get("table"),
                subnet=egress.get("subnet"), allowed_count=egress.get("allowed_count"),
                enforced=bool(egress.get("enforced")), override=bool(egress.get("override")),
                allowlist_digest=_egress_digest(egress))
    except Exception:
        pass
    return rc


def _establish_egress(eng: Path, tb, *, enforce_egress: bool, allow_unrestricted_egress: bool,
                      provider_hosts, operator: str, egress_subnet, provisioner, base_network: str) -> dict:
    """Decide + apply the Phase-3 egress posture for a container session, returning the egress-state
    dict stored on the session (and consulted at teardown). Fail-closed with an audited override:

      * ``enforce_egress=False`` -> no enforcement (internal callers only; the CLI never sets this).
      * enforceable host -> provision the per-engagement network + nft allowlist; on any EgressError,
        REFUSE (raise RuntimeError) unless ``allow_unrestricted_egress`` records an audited override.
      * un-enforceable host (native Windows / no nft) -> REFUSE unless the audited override is set.

    Records every outcome to the engagement audit trail (runtime/shell_log.jsonl), and the override
    to runtime/egress_override.json (via toolbox_sandbox.record_egress_override)."""
    if not enforce_egress:
        _log_row(eng, {"ts": _now_iso(), "action": "egress", "status": "disabled",
                       "note": "egress enforcement disabled by caller (internal)"})
        _emit_egress_event_safe(eng, event="disabled", enforced=False, override=False,
                                reason="disabled by caller")
        return {"enforced": False, "override": False, "reason": "disabled by caller"}

    enforceable, detail = tb.egress_enforceable()
    net_name = tb.egress_network_name(eng.name)

    def _override(reason: str, det: str) -> dict:
        p = tb.record_egress_override(eng / "runtime", operator=operator, detail=det, reason=reason)
        _log_row(eng, {"ts": _now_iso(), "action": "egress", "status": "override-unrestricted",
                       "reason": reason, "detail": det, "override_record": str(p)})
        _emit_egress_event_safe(eng, event="override", enforced=False, override=True,
                                network=net_name, reason=reason, detail=det, operator=operator)
        return {"enforced": False, "override": True, "reason": reason, "detail": det,
                "override_record": str(p)}

    if not enforceable:
        if not allow_unrestricted_egress:
            raise RuntimeError(
                f"toolbox egress cannot be enforced on this host ({detail}); refusing to launch an "
                "unconstrained container broker (fail-closed). Run on a Linux/WSL2 Docker host with "
                "nftables, or pass allow_unrestricted_egress=True to record an audited override.")
        return _override("egress-unenforceable", detail)

    provision = provisioner or tb.provision_egress_network
    try:
        state = provision(eng, network_name=net_name, provider_hosts=provider_hosts,
                          subnet=egress_subnet)
    except tb.EgressError as e:
        if not allow_unrestricted_egress:
            raise RuntimeError(
                f"toolbox egress enforcement failed ({e}); refusing to launch (fail-closed). Fix the "
                "scope/allowlist, or pass allow_unrestricted_egress=True to record an audited override.")
        return _override("egress-apply-failed", str(e))
    if not isinstance(state, dict):
        state = {"enforced": True, "network": net_name}
    state.setdefault("enforced", True)
    state.setdefault("override", False)
    _log_row(eng, {"ts": _now_iso(), "action": "egress", "status": "enforced",
                   "network": state.get("network"), "subnet": state.get("subnet"),
                   "table": state.get("table"), "allowed_count": state.get("allowed_count"),
                   "unresolved": state.get("unresolved")})
    _emit_egress_event_safe(eng, event="provision", enforced=True, override=False,
                            network=state.get("network"), table=state.get("table"),
                            subnet=state.get("subnet"), allowed_count=state.get("allowed_count"),
                            allowlist_digest=_egress_digest(state))
    return state


def open_container_session(engagement_dir, *, session_id: str | None = None, image: str | None = None,
                           host_port: int | None = None, container_port: int | None = None,
                           interactive: bool = False, buf_cap: int = 0, uid: int = 1000,
                           gid: int = 1000, env_file=None, network: str = "bridge",
                           memory: str = "4g", cpus: str = "2", pids_limit: int = 512,
                           wait_seconds: float = 40.0, egress_rules=None, launcher=None,
                           enforce_egress: bool = True, allow_unrestricted_egress: bool = False,
                           provider_hosts=(), operator: str = "", egress_subnet=None,
                           egress_provisioner=None) -> dict:
    """Launch the Phase-1 shell broker INSIDE a hardened Kali container and record a normal session
    state file so the EXISTING ``run_command`` / ``send_input`` / ``expect_output`` / ``close_session``
    drive it transparently over the published loopback port.

    Topology: the control plane (and the fail-closed scope gate) stays on the HOST; only the broker
    runs in the container, where the Linux tools live. The broker is published to HOST LOOPBACK ONLY
    (``127.0.0.1:<host_port>``) with a per-session bearer token injected by env (never on the docker
    argv). ``interactive=False`` opens a pipe/marker broker (``run_command`` works); ``interactive=True``
    opens a pty broker (``send_input`` / ``expect_output`` work). ``close_session`` on the returned
    session TEARS THE CONTAINER DOWN. Fail-closed: refuses without ``runtime/scope.json``.

    PHASE 3 -- scope-derived egress enforcement (``enforce_egress=True``, default): the broker is
    launched on a dedicated per-engagement bridge network whose subnet is default-DROPped on the
    Docker HOST's nftables forward chain, allowing only the scope/provider destinations. This closes
    the per-keystroke / per-tool egress blind spot (the host scope gate only sees the initial
    command). If egress cannot be enforced here (native Windows / no ``nft``) or the allowlist is
    empty/unresolvable or the nft apply fails, the launch is REFUSED -- unless
    ``allow_unrestricted_egress=True`` records an audited ``runtime/egress_override.json`` and
    proceeds UNRESTRICTED. ``egress_provisioner`` is a test seam (defaults to
    ``toolbox_sandbox.provision_egress_network``). ``egress_rules`` is forwarded to the pure argv
    builder for validation only (``None`` is normal)."""
    eng = _eng(engagement_dir)
    if not (eng / "runtime" / "scope.json").is_file():
        raise FileNotFoundError(
            "engagement scope record missing (runtime/scope.json) -- refusing to open an "
            "ungoverned container shell (fail-closed)"
        )
    tb = _load_toolbox()
    image = image or tb.DEFAULT_IMAGE
    container_port = int(container_port or tb.DEFAULT_CONTAINER_PORT)
    sid = _validate_id(session_id) if session_id else "csh-" + uuid.uuid4().hex[:8]
    sp = _state_path(eng, sid)
    # Idempotent: a live container session with this id -> return it.
    if sp.is_file():
        try:
            st = json.loads(sp.read_text(encoding="utf-8"))
            if _request(st, {"action": "ping"}, timeout=2.0).get("ok"):
                return st
        except Exception:
            pass
    # Phase-3 egress: enforce scope-derived egress on a dedicated per-engagement network (fail-closed;
    # audited override). Done BEFORE launch so the broker joins the governed network. ``network`` is
    # rebound to the per-engagement egress network on the enforced path.
    egress_state = _establish_egress(
        eng, tb, enforce_egress=enforce_egress, allow_unrestricted_egress=allow_unrestricted_egress,
        provider_hosts=provider_hosts, operator=operator, egress_subnet=egress_subnet,
        provisioner=egress_provisioner, base_network=network)
    if egress_state.get("enforced") and egress_state.get("network"):
        network = egress_state["network"]
    token = secrets.token_urlsafe(24)
    host_port = int(host_port or tb.free_loopback_port())
    cname = f"redstrike-shell-{tb._safe_name(eng.name)}-{uuid.uuid4().hex[:8]}"
    argv = tb.build_broker_argv(
        eng, host_port=host_port, session_id=sid, image=image, container_port=container_port,
        token_env=tb.BROKER_ENV_TOKEN, interactive=bool(interactive), buf_cap=int(buf_cap or 0),
        uid=uid, gid=gid, env_file=env_file, network=network, name=cname, memory=memory, cpus=cpus,
        pids_limit=pids_limit, egress_rules=egress_rules,
    )
    env = dict(os.environ)
    env[tb.BROKER_ENV_TOKEN] = token                 # injected by env; NOT on argv (see ps-safety)
    launch = launcher or _default_container_launch
    _state_dir(eng).mkdir(parents=True, exist_ok=True)
    proc = launch(argv, eng, env)
    _BROKERS[(str(eng), sid)] = proc
    container = {"name": cname, "image": image, "host_port": int(host_port),
                 "container_port": int(container_port), "network": network,
                 "interactive": bool(interactive), "egress": egress_state}
    # Wait for the published port to answer a token-authenticated ping.
    probe = {"host": "127.0.0.1", "port": int(host_port), "token": token}
    deadline = time.time() + max(1.0, float(wait_seconds))
    ready = False
    while time.time() < deadline:
        try:
            if _request(probe, {"action": "ping"}, timeout=2.0).get("ok"):
                ready = True
                break
        except Exception:
            pass
        if proc is not None and getattr(proc, "poll", lambda: None)() is not None:
            _container_teardown({"container": container})
            _BROKERS.pop((str(eng), sid), None)
            raise RuntimeError("container shell broker exited early (see the container logs)")
        time.sleep(0.3)
    if not ready:
        _container_teardown({"container": container})
        _BROKERS.pop((str(eng), sid), None)
        try:
            proc.kill()
        except Exception:
            pass
        raise TimeoutError("container shell broker did not become ready in time")
    doc = _write_container_state(eng, sid, host_port=host_port, token=token, image=image,
                                 container=container, pid=getattr(proc, "pid", None))
    _log_row(eng, {"ts": _now_iso(), "session_id": sid, "action": "open_container",
                   "status": "opened", "container": cname})
    out = dict(doc)
    out.update({"ok": True, "status": "opened", "session_id": sid})
    return out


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
    # Phase 4: the command reached the broker (the gate passed above, defaulting to this path only on
    # a resp) -- sign a toolbox-exec receipt for container sessions. Best-effort / container-only.
    _emit_toolbox_exec(eng, st, command, action="run_command", decision="pass",
                       status=out.get("status"), exit_code=out.get("exit_code"))
    return out


def send_input(engagement_dir, session_id: str, data: str, *, append_newline: bool = False,
               read_timeout: float = 0.2, timeout: float = 35.0) -> dict:
    """Write caller-supplied input (a line or raw keys) to a live interactive (pty) session and
    return any immediately-available output.

    NOTE (governance blind spot, documented in ``_ShellBroker._send``): keystrokes sent here are
    NOT re-run through the scope gate -- only the initial ``open_interactive`` command is gated.
    A later egress-enforcement phase closes this; do not rely on per-keystroke host gating."""
    eng = _eng(engagement_dir)
    st = _load_state(eng, session_id)
    payload = str(data) + ("\n" if append_newline else "")
    try:
        resp = _request(st, {"action": "send", "data": payload, "read_timeout": float(read_timeout)},
                        timeout=timeout)
    except Exception as e:  # noqa: BLE001  broker gone -> fail closed, honestly unavailable
        out = {"ok": False, "status": "unavailable", "session_id": session_id, "output": "",
               "reason": f"{type(e).__name__}: {e}"}
        _log_row(eng, {"ts": _now_iso(), "session_id": session_id, "action": "send",
                       "status": "unavailable", "reason": out["reason"]})
        return out
    out = {"ok": bool(resp.get("ok")),
           "status": resp.get("status", "error" if not resp.get("ok") else "ok"),
           "session_id": session_id, "output": resp.get("output", ""),
           "truncated": bool(resp.get("truncated")), "exit_code": resp.get("exit_code")}
    if resp.get("error"):
        out["reason"] = resp["error"]
    _log_row(eng, {"ts": _now_iso(), "session_id": session_id, "action": "send",
                   "status": out["status"], "output": str(out.get("output", ""))[:4000]})
    # Phase 4: keystrokes to a container interactive session are NOT host-gated (documented blind
    # spot) -- the egress boundary constrains them, and this signs that they happened. decision is
    # recorded honestly as "ungated". Best-effort / container-only.
    _emit_toolbox_exec(eng, st, data, action="send_input", decision="ungated",
                       status=out.get("status"), exit_code=out.get("exit_code"))
    return out


def expect_output(engagement_dir, session_id: str, *, pattern: str | None = None,
                  idle_timeout: float = 2.0, timeout: float = 30.0) -> dict:
    """Wait on a live interactive (pty) session until its output matches ``pattern`` (regex) OR
    goes idle for ``idle_timeout`` seconds OR the overall ``timeout`` elapses -- whichever first --
    and return the output accumulated up to that point WITHOUT closing the session."""
    eng = _eng(engagement_dir)
    st = _load_state(eng, session_id)
    try:
        resp = _request(st, {"action": "expect", "pattern": pattern,
                             "idle_timeout": float(idle_timeout or 0), "timeout": float(timeout)},
                        timeout=max(5.0, float(timeout) + 5.0))
    except Exception as e:  # noqa: BLE001  broker gone -> fail closed, honestly unavailable
        out = {"ok": False, "status": "unavailable", "session_id": session_id, "output": "",
               "reason": f"{type(e).__name__}: {e}"}
        _log_row(eng, {"ts": _now_iso(), "session_id": session_id, "action": "expect",
                       "status": "unavailable", "reason": out["reason"]})
        return out
    out = {"ok": bool(resp.get("ok")),
           "status": resp.get("status", "error" if not resp.get("ok") else "ok"),
           "session_id": session_id, "matched": bool(resp.get("matched")),
           "output": resp.get("output", ""), "truncated": bool(resp.get("truncated")),
           "exit_code": resp.get("exit_code")}
    if resp.get("error"):
        out["reason"] = resp["error"]
    _log_row(eng, {"ts": _now_iso(), "session_id": session_id, "action": "expect",
                   "status": out["status"], "matched": out["matched"],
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
        # Container session: tear the container down (the in-container broker + its published port
        # go with it). The host OWNS this state file (the broker's own state lives on container
        # tmpfs), so remove it directly rather than waiting for the broker to unlink it.
        if isinstance(st, dict) and (st.get("mode") == "container" or st.get("container")):
            _container_teardown(st)
            result["status"] = "torn_down"
            try:
                if sp.is_file():
                    sp.unlink()
            except OSError:
                pass
            proc = _BROKERS.pop((str(eng), sid), None)
            if proc is not None:
                try:
                    proc.wait(timeout=5.0)
                except Exception:
                    try:
                        proc.kill()
                        proc.wait(timeout=2.0)
                    except Exception:
                        pass
            _log_row(eng, {"ts": _now_iso(), "session_id": sid, "action": "close_container",
                           "status": "torn_down"})
            return result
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
    ap.add_argument("action", choices=["open", "open-interactive", "run", "expect", "send",
                                        "list", "close"])
    ap.add_argument("engagement")
    ap.add_argument("--session", dest="session_id")
    ap.add_argument("--command")
    ap.add_argument("--timeout", type=float, default=30.0)
    ap.add_argument("--no-gate", action="store_true")
    ap.add_argument("--allow-defer", action="store_true",
                    help="gate with defer=False (in-scope commands pass without approval; out-of-scope still denied)")
    ap.add_argument("--interactive", action="store_true",
                    help="open: pty-backed interactive session (POSIX only)")
    ap.add_argument("--buf-cap", type=int, default=0, dest="buf_cap",
                    help="open-interactive: in-flight output byte cap (default 256000)")
    ap.add_argument("--pattern", help="expect: regex to wait for in the live output")
    ap.add_argument("--idle-timeout", type=float, default=2.0, dest="idle_timeout",
                    help="expect: seconds of no output that counts as idle (default 2)")
    ap.add_argument("--data", help="send: input to write to the live pty")
    ap.add_argument("--newline", action="store_true", help="send: append a newline to --data")
    ap.add_argument("--json", action="store_true", dest="as_json")
    args, rest = ap.parse_known_args(argv)
    eng = _eng(args.engagement)
    if args.action in ("open", "open-interactive"):
        if args.action == "open-interactive" or args.interactive:
            cmd = args.command if args.command is not None else " ".join(rest or [])
            if not cmd:
                print("--command (the initial tool) is required for open-interactive", file=sys.stderr)
                return 2
            res = open_interactive(eng, cmd, session_id=args.session_id, buf_cap=args.buf_cap,
                                   defer=not args.allow_defer, gate=not args.no_gate)
            print(json.dumps(res, indent=2))
            return 0 if res.get("ok") else (2 if res.get("status") in ("denied", "deferred") else 3)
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
    if args.action == "expect":
        if not args.session_id:
            print("--session is required for expect", file=sys.stderr)
            return 2
        res = expect_output(eng, args.session_id, pattern=args.pattern,
                            idle_timeout=args.idle_timeout, timeout=args.timeout)
        print(json.dumps(res, indent=2))
        return 0 if res.get("ok") else 3
    if args.action == "send":
        if not args.session_id or args.data is None:
            print("--session and --data are required for send", file=sys.stderr)
            return 2
        res = send_input(eng, args.session_id, args.data, append_newline=args.newline)
        print(json.dumps(res, indent=2))
        return 0 if res.get("ok") else 3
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
