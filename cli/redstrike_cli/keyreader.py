"""Raw single-key reader for the interactive console — stdlib-only, with a clean fallback.

On a POSIX tty it puts the terminal in cbreak mode and decodes keystrokes (arrow/nav escape
sequences included) into normalized tokens; on Windows it uses ``msvcrt``. When raw mode is not
available — not a tty, no ``termios``/``msvcrt``, or ``REDSTRIKE_NO_RAW`` set — :func:`supported`
returns False and callers fall back to line-based ``input()`` (the console's existing behavior).

The byte/char -> token decode is factored into pure functions (:func:`decode_posix`,
:func:`decode_windows`) so it is unit-testable without a real terminal.
"""
from __future__ import annotations

import os
import sys

# --- normalized key tokens --------------------------------------------------
ENTER = "ENTER"
TAB = "TAB"
SHIFT_TAB = "SHIFT_TAB"
BACKSPACE = "BACKSPACE"
DELETE = "DELETE"
ESC = "ESC"
UP = "UP"
DOWN = "DOWN"
LEFT = "LEFT"
RIGHT = "RIGHT"
HOME = "HOME"
END = "END"
CTRL_C = "CTRL_C"
CTRL_D = "CTRL_D"
CTRL_U = "CTRL_U"   # cut to line start
CTRL_W = "CTRL_W"   # cut previous word
CTRL_A = "CTRL_A"   # line start
CTRL_E = "CTRL_E"   # line end


def supported(stream=None) -> bool:
    """True when we can read keystrokes one at a time (a tty + a raw-mode backend, not opted out)."""
    if os.environ.get("REDSTRIKE_NO_RAW"):
        return False
    stream = stream or sys.stdin
    try:
        if not stream.isatty():
            return False
    except Exception:
        return False
    if os.name == "nt":
        try:
            import msvcrt  # noqa: F401
            return True
        except Exception:
            return False
    try:
        import termios  # noqa: F401
        import tty  # noqa: F401
        return True
    except Exception:
        return False


# --- pure decoders (unit-testable) ------------------------------------------
_POSIX_CSI = {
    "A": UP, "B": DOWN, "C": RIGHT, "D": LEFT,
    "H": HOME, "F": END,
    "3~": DELETE, "1~": HOME, "4~": END, "7~": HOME, "8~": END,
    "Z": SHIFT_TAB,
}

_POSIX_CTRL = {
    "\x01": CTRL_A, "\x03": CTRL_C, "\x04": CTRL_D, "\x05": CTRL_E,
    "\x15": CTRL_U, "\x17": CTRL_W, "\x08": BACKSPACE, "\x7f": BACKSPACE,
    "\t": TAB, "\r": ENTER, "\n": ENTER,
}


def decode_posix(seq: str):
    """Decode one fully-read keystroke `seq` (already a str) to a token or a printable char.

    `seq` is either a single character, or an escape sequence beginning with ESC. Returns a token
    string (one of the constants above), the printable character itself, or None to ignore."""
    if not seq:
        return None
    if seq[0] == "\x1b":
        body = seq[1:]
        if not body:
            return ESC
        if body[0] in ("[", "O"):
            rest = body[1:]
            return _POSIX_CSI.get(rest)  # None for an unrecognized CSI -> ignored
        return None  # Alt-<key> and other ESC-prefixed combos: ignored in this reader
    if seq in _POSIX_CTRL:
        return _POSIX_CTRL[seq]
    if seq < " " or seq == "\x7f":
        return None  # other control chars: ignored
    return seq  # a printable character


def decode_windows(ch: str, nxt=None):
    """Decode a Windows ``msvcrt.getwch`` result. Special keys arrive as a lead char ('\\x00' or
    '\\xe0') followed by a code read separately (`nxt`). Returns a token, a printable char, or None."""
    if ch in ("\x00", "\xe0"):
        return {"H": UP, "P": DOWN, "K": LEFT, "M": RIGHT, "G": HOME, "O": END, "S": DELETE}.get(nxt)
    return {
        "\x01": CTRL_A, "\x03": CTRL_C, "\x04": CTRL_D, "\x05": CTRL_E,
        "\x15": CTRL_U, "\x17": CTRL_W, "\x08": BACKSPACE,
        "\t": TAB, "\r": ENTER, "\n": ENTER, "\x1b": ESC,
    }.get(ch) or (ch if ch >= " " else None)


# --- live readers (thin I/O over the decoders) ------------------------------
def _read_key_posix(stdin):
    import select
    import termios
    import tty

    fd = stdin.fileno()
    old = termios.tcgetattr(fd)
    try:
        tty.setcbreak(fd)
        ch = stdin.read(1)
        if ch != "\x1b":
            return decode_posix(ch)
        # ESC: gather the rest of the sequence if more bytes are already waiting (so a lone ESC,
        # with nothing following, still resolves promptly rather than blocking).
        seq = ch
        while select.select([stdin], [], [], 0.02)[0]:
            seq += stdin.read(1)
            if len(seq) >= 2 and seq[1] not in ("[", "O"):
                break
            if len(seq) >= 3 and seq[-1].isalpha() or seq.endswith("~"):
                break
        return decode_posix(seq)
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)


def _read_key_windows():
    import msvcrt
    ch = msvcrt.getwch()
    if ch in ("\x00", "\xe0"):
        return decode_windows(ch, msvcrt.getwch())
    return decode_windows(ch)


def read_key(stream=None):
    """Block for one keystroke and return its normalized token / printable char, or None to ignore.

    Only call when :func:`supported` is True. Raises if the backend is missing — callers should have
    checked ``supported()`` and otherwise use line input."""
    if os.name == "nt":
        return _read_key_windows()
    return _read_key_posix(stream or sys.stdin)
