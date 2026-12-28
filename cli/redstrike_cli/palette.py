"""The slash-command palette — a pure state machine, so it is unit-testable without a real tty.

The console feeds it normalized key tokens (see :mod:`keyreader`); it tracks the typed query and the
highlighted match, and answers each key with one of:

* ``("update", None, None)``   — redraw (query/selection changed)
* ``("run", name, args)``      — Enter on a match: run command ``name`` with the trailing ``args`` string
* ``("cancel", None, None)``   — Esc, or Backspace past the empty query: close the palette

Commands are ``{"name": str, "aliases": [str], "desc": str}`` with ``name`` stored WITHOUT the leading
slash; the display prepends ``/``. A line-mode fallback (:func:`line_menu`) renders a numbered list for
terminals without raw-key input.
"""
from __future__ import annotations

from . import keyreader as _k
from . import ui


class Palette:
    def __init__(self, commands, *, query: str = ""):
        self.commands = list(commands)
        self.query = query
        self.index = 0

    # -- matching ----------------------------------------------------------
    @staticmethod
    def _names(c) -> list:
        return [c["name"], *c.get("aliases", [])]

    def _token(self) -> str:
        q = self.query.strip().lower()
        return q.split()[0] if q else ""

    def _args(self) -> str:
        parts = self.query.strip().split(None, 1)
        return parts[1] if len(parts) > 1 else ""

    def matches(self) -> list:
        tok = self._token()
        if not tok:
            return list(self.commands)
        starts = [c for c in self.commands if any(n.lower().startswith(tok) for n in self._names(c))]
        if starts:
            return starts
        return [c for c in self.commands if any(tok in n.lower() for n in self._names(c))]

    def _clamp(self) -> None:
        n = len(self.matches())
        self.index = 0 if n == 0 else max(0, min(self.index, n - 1))

    def selected(self):
        m = self.matches()
        return m[self.index] if m else None

    # -- input -------------------------------------------------------------
    def feed(self, key):
        """Advance the palette by one key token. Returns (action, name, args)."""
        if key == _k.ESC:
            return ("cancel", None, None)
        if key == _k.UP:
            self.index -= 1
            self._clamp()
            return ("update", None, None)
        if key == _k.DOWN:
            self.index += 1
            self._clamp()
            return ("update", None, None)
        if key == _k.TAB:
            sel = self.selected()
            if sel is not None:
                self.query = sel["name"] + " "  # complete to the command, ready for args
                self.index = 0
            return ("update", None, None)
        if key == _k.ENTER:
            sel = self.selected()
            if sel is None:
                return ("cancel", None, None)
            return ("run", sel["name"], self._args())
        if key in (_k.BACKSPACE, _k.CTRL_U):
            if not self.query:
                return ("cancel", None, None)  # backspacing past the empty query closes the palette
            self.query = "" if key == _k.CTRL_U else self.query[:-1]
            self.index = 0
            return ("update", None, None)
        if isinstance(key, str) and len(key) == 1 and key >= " ":
            self.query += key
            self.index = 0
            return ("update", None, None)
        return ("update", None, None)

    # -- rendering ---------------------------------------------------------
    def render_lines(self, *, stream=None, max_rows: int = 8) -> list:
        """The palette as printable lines: the `/query` input line, then the filtered commands with the
        selected one marked. The caller owns cursor positioning / repaint."""
        m = self.matches()
        cursor = ui.style("/", ui.BRIGHT_RED, ui.BOLD, stream=stream) + self.query + ui.style("▏", ui.DIM, stream=stream)
        lines = [f"  {cursor}"]
        if not m:
            lines.append(ui.style("    (no matching command — Esc to cancel)", ui.DIM, stream=stream))
            return lines
        namew = max(len(c["name"]) for c in m[:max_rows])
        for i, c in enumerate(m[:max_rows]):
            sel = i == self.index
            marker = ui.style("❯", ui.BRIGHT_RED, ui.BOLD, stream=stream) if sel else " "
            name = f"/{c['name']:<{namew}}"
            name = ui.style(name, ui.BOLD, stream=stream) if sel else name
            desc = ui.style(c.get("desc", ""), ui.DIM, stream=stream)
            lines.append(f"  {marker} {name}  {desc}")
        if len(m) > max_rows:
            lines.append(ui.style(f"    …and {len(m) - max_rows} more — keep typing to filter", ui.DIM, stream=stream))
        return lines


def line_menu(commands, ask, *, stream=None):
    """Line-mode fallback for a terminal without raw-key input: print a numbered command list and read
    one line. Returns (name, args) or (None, None) if cancelled. `ask` is the console's input function."""
    import sys
    stream = stream or sys.stdout
    print(ui.style("  commands — type a number, a /name (optionally with args), or Enter to cancel:",
                   ui.BOLD, stream=stream), file=stream)
    for i, c in enumerate(commands, 1):
        num = ui.style(f"{i:>3}", ui.BRIGHT_RED, ui.BOLD, stream=stream)
        print(f"  {num}  /{c['name']:<10} {ui.style(c.get('desc', ''), ui.DIM, stream=stream)}", file=stream)
    raw = ask(ui.style("  / ", ui.BRIGHT_RED, ui.BOLD, stream=stream))
    if raw is None:
        return (None, None)
    val = raw.strip()
    if not val:
        return (None, None)
    if val.isdigit():
        i = int(val)
        if 1 <= i <= len(commands):
            return (commands[i - 1]["name"], "")
        return (None, None)
    val = val.lstrip("/")
    parts = val.split(None, 1)
    tok, args = parts[0].lower(), (parts[1] if len(parts) > 1 else "")
    for c in commands:
        if tok in [n.lower() for n in [c["name"], *c.get("aliases", [])]]:
            return (c["name"], args)
    # prefix match
    for c in commands:
        if any(n.lower().startswith(tok) for n in [c["name"], *c.get("aliases", [])]):
            return (c["name"], args)
    return (None, None)
