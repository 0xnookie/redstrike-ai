"""Terminal branding + output helpers for the Redstrike CLI.

Zero-dependency: ANSI colour is used only on a real TTY and when NO_COLOR is unset,
so output degrades cleanly in pipes, CI and `-p`/headless contexts. The REDSTRIKE
wordmark is an embedded FIGlet "ANSI Shadow" block (no pyfiglet needed).
"""
from __future__ import annotations

import itertools
import os
import shutil
import sys
import threading
import time

# --- ANSI palette ---------------------------------------------------------
RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
RED = "\033[31m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
CYAN = "\033[36m"
BRIGHT_RED = "\033[91m"
BRIGHT_WHITE = "\033[97m"

# REDSTRIKE, FIGlet "ANSI Shadow" — 68 columns wide, 6 rows.
_WORDMARK = [
    "██████╗ ███████╗██████╗ ███████╗████████╗██████╗ ██╗██╗  ██╗███████╗",
    "██╔══██╗██╔════╝██╔══██╗██╔════╝╚══██╔══╝██╔══██╗██║██║ ██╔╝██╔════╝",
    "██████╔╝█████╗  ██║  ██║███████╗   ██║   ██████╔╝██║█████╔╝ █████╗  ",
    "██╔══██╗██╔══╝  ██║  ██║╚════██║   ██║   ██╔══██╗██║██╔═██╗ ██╔══╝  ",
    "██║  ██║███████╗██████╔╝███████║   ██║   ██║  ██║██║██║  ██╗███████╗",
    "╚═╝  ╚═╝╚══════╝╚═════╝ ╚══════╝   ╚═╝   ╚═╝  ╚═╝╚═╝╚═╝  ╚═╝╚══════╝",
]

# "AI" in the same ANSI Shadow font — set beside REDSTRIKE (white) in red.
_AI_MARK = [
    " █████╗ ██╗",
    "██╔══██╗██║",
    "███████║██║",
    "██╔══██║██║",
    "██║  ██║██║",
    "╚═╝  ╚═╝╚═╝",
]
_MARK_GAP = "  "

_FORCE: bool | None = None  # set by set_color()


def set_color(force: bool | None) -> None:
    """Override colour autodetection: True=always, False=never, None=auto."""
    global _FORCE
    _FORCE = force


def color_enabled(stream=None) -> bool:
    if _FORCE is not None:
        return _FORCE
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("TERM") == "dumb":
        return False
    stream = stream or sys.stdout
    try:
        return bool(stream.isatty())
    except Exception:
        return False


def unicode_ok(stream=None) -> bool:
    """Can this stream encode the box-art/glyphs? (False on a legacy cp1252 console.)"""
    if os.environ.get("REDSTRIKE_ASCII"):
        return False
    stream = stream or sys.stdout
    enc = getattr(stream, "encoding", None)
    if not enc:  # e.g. StringIO holds str
        return True
    try:
        "✓█─•⚠✗".encode(enc)
        return True
    except Exception:
        return False


def style(text: str, *codes: str, stream=None) -> str:
    if not codes or not color_enabled(stream):
        return text
    return "".join(codes) + text + RESET


def panda(*, indent: str = "  ", stream=None) -> list[str] | None:
    """The hooded-panda mascot (one glowing red eye) as Unicode half-block art.

    Returns the rendered lines, or None when the terminal can't show the glyphs (then the
    caller falls back to the wordmark). The red eye is coloured only when colour is enabled;
    the rest stays the terminal's default ink, matching the logo's white face on black.
    """
    if not unicode_ok(stream):
        return None
    try:
        from .art import PANDA, PANDA_RED
    except Exception:
        return None
    on = color_enabled(stream)
    out = []
    for i, line in enumerate(PANDA):
        span = PANDA_RED.get(i)
        if on and span:
            c0, c1 = span
            c0, c1 = min(c0, len(line)), min(c1, len(line))
            line = line[:c0] + BRIGHT_RED + BOLD + line[c0:c1] + RESET + line[c1:]
        out.append(indent + line)
    return out


def _wordmark(indent: str, stream, width: int | None) -> tuple[list[str], int]:
    """The "REDSTRIKE AI" wordmark rows — REDSTRIKE in white, AI in red — and its plain width.

    "AI" is set beside REDSTRIKE in the same ANSI Shadow font when the terminal is wide enough;
    on a narrower one it is dropped rather than letting the 6-row block wrap and break.
    """
    on = color_enabled(stream)

    def white(s: str) -> str:
        return (BOLD + BRIGHT_WHITE + s + RESET) if on else s

    def red(s: str) -> str:
        return (BOLD + BRIGHT_RED + s + RESET) if on else s

    if not unicode_ok(stream):
        line = f"{indent}######  {white('R E D S T R I K E')}  {red('A I')}  ######"
        return [line], len(f"{indent}######  R E D S T R I K E  A I  ######")
    rs_w = max(len(r) for r in _WORDMARK)
    full_w = len(indent) + rs_w + len(_MARK_GAP) + max(len(r) for r in _AI_MARK)
    cols = width if width is not None else shutil.get_terminal_size(fallback=(120, 24)).columns
    if cols > full_w:  # strictly wider: a line exactly the terminal's width can still wrap
        rows = [indent + white(rs.ljust(rs_w)) + _MARK_GAP + red(ai) for rs, ai in zip(_WORDMARK, _AI_MARK)]
        return rows, full_w
    return [indent + white(rs.rstrip()) for rs in _WORDMARK], len(indent) + rs_w


def banner(subtitle: str | None = None, *, indent: str = "  ", stream=None, hero: bool = False,
           width: int | None = None) -> str:
    """Render the "REDSTRIKE AI" wordmark (+ optional subtitle) as a string.

    With ``hero=True`` the hooded-panda mascot is centred above the wordmark — the front-door
    splash (bare ``redstrike``, ``version``, ``doctor``, ``run``). ``width`` overrides the detected
    terminal width (tests pass it to make the AI/no-AI choice deterministic).
    """
    on = color_enabled(stream)
    mark, mark_w = _wordmark(indent, stream, width)
    out: list[str] = []
    if hero:
        try:
            from .art import PANDA
            pw = max(len(r) for r in PANDA)
        except Exception:
            pw = 0
        pad = max(0, (mark_w - len(indent) - pw) // 2)
        p = panda(indent=indent + " " * pad, stream=stream)
        if p:
            out.extend(p)
            out.append("")
    out.extend(mark)
    if subtitle:
        sub = indent + subtitle
        out.append((DIM + sub + RESET) if on else sub)
    return "\n".join(out)


def rule(label: str | None = None, width: int = 66, stream=None) -> str:
    dash = "─" if unicode_ok(stream) else "-"
    if not label:
        line = dash * width
    else:
        line = f"{dash * 2} {label} " + dash * max(0, width - len(label) - 4)
    return style(line, DIM, stream=stream)


def kv(key: str, value: str, *, key_width: int = 12, stream=None) -> str:
    k = style(f"{key:<{key_width}}", DIM, stream=stream)
    return f"  {k}{value}"


def _glyph(uni: str, ascii_: str, stream) -> str:
    return uni if unicode_ok(stream) else ascii_


def ok(msg: str, stream=None) -> str:
    return f"  {style(_glyph('✓', '[ok]', stream), GREEN, stream=stream)} {msg}"


def warn(msg: str, stream=None) -> str:
    return f"  {style(_glyph('⚠', '[!]', stream), YELLOW, stream=stream)} {msg}"


def err(msg: str, stream=None) -> str:
    return f"  {style(_glyph('✗', '[x]', stream), RED, stream=stream)} {msg}"


def info(msg: str, stream=None) -> str:
    return f"  {style(_glyph('•', '[-]', stream), CYAN, stream=stream)} {msg}"


def print_banner(subtitle: str | None = None, *, stream=None, hero: bool = False) -> None:
    stream = stream or sys.stdout
    print(banner(subtitle, stream=stream, hero=hero), file=stream)
    print(file=stream)


# --- live progress (Claude-Code-style status line) ------------------------
#
# A bottom-of-screen status line — spinner + action verb + elapsed + token
# count + interrupt hint — repainted by a background thread while the headless
# engine streams events, with permanent scrollback lines printed above it. It
# engages ONLY on a real TTY (and can be killed with REDSTRIKE_NO_SPINNER), so
# pipes, CI, `-p` capture and unit tests keep plain line-by-line output.

_SPIN_UNI = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
_SPIN_ASCII = "|/-\\"
# Themed gerunds rotated while no specific skill/agent is active, so a long
# "thinking" gap still reads as live work (like Claude Code's rotating verb).
HACK_VERBS = (
    "Hacking", "Probing", "Enumerating", "Scanning", "Hunting", "Fuzzing",
    "Pivoting", "Sniffing", "Snooping", "Prowling", "Digging", "Poking",
    "Recon-ing", "Mapping", "Inspecting",
)


def human_count(n) -> str:
    """Compact token/count formatting: 999, 1.2k, 3.4M."""
    try:
        n = int(n)
    except Exception:
        return "0"
    if n < 1000:
        return str(n)
    if n < 1_000_000:
        return f"{n / 1000:.1f}k".replace(".0k", "k")
    return f"{n / 1_000_000:.1f}M".replace(".0M", "M")


def fmt_elapsed(sec: float) -> str:
    sec = int(sec)
    if sec < 60:
        return f"{sec}s"
    m, s = divmod(sec, 60)
    if m < 60:
        return f"{m}m{s:02d}s"
    h, m = divmod(m, 60)
    return f"{h}h{m:02d}m"


def short_skill(name: str) -> str:
    """`redstrike-xss-reflected` -> `xss-reflected`; trims a skill path to its tail."""
    n = (name or "").strip()
    for pre in ("redstrike-", "redstrike:", "offensive-"):
        if n.startswith(pre):
            n = n[len(pre):]
    return n.split(":")[-1] or name


def skill_line(name: str, *, stream=None) -> str:
    """A highlighted scrollback marker for a skill starting — the 'start the skill' cue."""
    star = style(_glyph("✶", "*", stream), BRIGHT_RED, BOLD, stream=stream)
    tag = style("skill", DIM, stream=stream)
    return f"  {star} {tag} {style(short_skill(name), BOLD, stream=stream)}"


def agent_line(name: str, *, stream=None) -> str:
    """A highlighted scrollback marker for a subagent (Agent tool) starting."""
    star = style(_glyph("✶", "*", stream), CYAN, BOLD, stream=stream)
    tag = style("agent", DIM, stream=stream)
    return f"  {star} {tag} {style(short_skill(name), BOLD, stream=stream)}"


def _spinner_ok(stream) -> bool:
    if os.environ.get("REDSTRIKE_NO_SPINNER"):
        return False
    try:
        return bool(stream.isatty())
    except Exception:
        return False


class LiveStatus:
    """A threaded, carriage-return status line that coexists with scrollback.

    Use ``log(text)`` for permanent lines (they scroll above the status line);
    ``set_action(subject, verb)`` to name the current step (a skill/agent) or
    ``set_action(None)`` to fall back to a rotating themed verb; and
    ``set_tokens(n)`` to update the running token count. ``start()``/``stop()``
    bracket the live view. When not on a TTY the whole thing degrades to plain
    ``print`` — no threads, no escape codes — so captured/piped output is clean.
    """

    def __init__(self, stream=None, *, interval: float = 0.12, enabled: bool | None = None):
        self._stream = stream or sys.stdout
        self._interval = interval
        self.enabled = _spinner_ok(self._stream) if enabled is None else bool(enabled)
        self._uni = unicode_ok(self._stream)
        self._frames = _SPIN_UNI if self._uni else _SPIN_ASCII
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._spin = itertools.cycle(self._frames)
        self._frame = self._frames[0]
        self._subject: str | None = None
        self._verb = "Working"
        self._tokens = 0
        now = time.monotonic()
        self._phase_start = now
        self._stopped = False

    # -- state updates (cheap; safe from the reader thread) ----------------
    def set_action(self, subject: str | None, verb: str = "Running") -> None:
        with self._lock:
            self._subject = subject
            if subject:
                self._verb = verb

    def set_tokens(self, n: int) -> None:
        with self._lock:
            if n > self._tokens:
                self._tokens = n

    def add_tokens(self, n: int) -> None:
        with self._lock:
            self._tokens += max(0, int(n))

    # -- output ------------------------------------------------------------
    def log(self, text: str) -> None:
        """Emit a permanent scrollback line above the live status line."""
        if not self.enabled:
            print(text, file=self._stream)
            return
        with self._lock:
            self._stream.write("\r\033[2K" + text + "\n")
            self._phase_start = time.monotonic()  # a new line = a new step → reset the timer
            self._paint_locked()
            self._flush()

    def _label(self) -> str:
        if self._subject:
            return f"{self._verb} {self._subject}"
        return HACK_VERBS[int(time.monotonic() / 3.5) % len(HACK_VERBS)]

    def _render(self) -> str:
        elapsed = fmt_elapsed(time.monotonic() - self._phase_start)
        spin = style(self._frame, BRIGHT_RED, BOLD, stream=self._stream)
        label = style(self._label(), BOLD, stream=self._stream)
        meta = style(
            f"({elapsed} · {human_count(self._tokens)} tokens · ctrl-c to stop)",
            DIM, stream=self._stream,
        )
        return f"  {spin} {label}… {meta}"

    def _paint_locked(self) -> None:
        self._stream.write("\r\033[2K" + self._render())

    def _flush(self) -> None:
        try:
            self._stream.flush()
        except Exception:
            pass

    def _loop(self) -> None:
        while not self._stop.wait(self._interval):
            with self._lock:
                self._frame = next(self._spin)
                self._paint_locked()
                self._flush()

    def start(self) -> None:
        if not self.enabled or self._thread is not None:
            return
        with self._lock:
            self._phase_start = time.monotonic()
            self._paint_locked()
            self._flush()
        self._thread = threading.Thread(target=self._loop, name="redstrike-status", daemon=True)
        self._thread.start()

    def stop(self, *, clear: bool = True) -> None:
        if self._stopped:
            return
        self._stopped = True
        self._stop.set()
        t = self._thread
        self._thread = None
        if t is not None:
            t.join(timeout=1.0)
        if self.enabled and clear:
            with self._lock:
                self._stream.write("\r\033[2K")
                self._flush()

    def __enter__(self) -> "LiveStatus":
        self.start()
        return self

    def __exit__(self, *exc) -> None:
        self.stop()
