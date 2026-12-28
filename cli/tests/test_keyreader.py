#!/usr/bin/env python3
"""Tests for the raw-key decoders + raw-mode availability detection (pure logic; no real tty)."""
import io
import os
import pathlib
import sys
import unittest

HERE = pathlib.Path(__file__).resolve()
sys.path.insert(0, str(HERE.parents[1]))

from redstrike_cli import keyreader as k  # noqa: E402


class DecodePosix(unittest.TestCase):
    def test_printable(self):
        self.assertEqual(k.decode_posix("a"), "a")
        self.assertEqual(k.decode_posix("/"), "/")
        self.assertEqual(k.decode_posix(" "), " ")

    def test_controls(self):
        self.assertEqual(k.decode_posix("\r"), k.ENTER)
        self.assertEqual(k.decode_posix("\n"), k.ENTER)
        self.assertEqual(k.decode_posix("\t"), k.TAB)
        self.assertEqual(k.decode_posix("\x7f"), k.BACKSPACE)
        self.assertEqual(k.decode_posix("\x08"), k.BACKSPACE)
        self.assertEqual(k.decode_posix("\x03"), k.CTRL_C)
        self.assertEqual(k.decode_posix("\x04"), k.CTRL_D)
        self.assertEqual(k.decode_posix("\x15"), k.CTRL_U)
        self.assertEqual(k.decode_posix("\x01"), k.CTRL_A)

    def test_escape_sequences(self):
        self.assertEqual(k.decode_posix("\x1b"), k.ESC)
        self.assertEqual(k.decode_posix("\x1b[A"), k.UP)
        self.assertEqual(k.decode_posix("\x1b[B"), k.DOWN)
        self.assertEqual(k.decode_posix("\x1b[C"), k.RIGHT)
        self.assertEqual(k.decode_posix("\x1b[D"), k.LEFT)
        self.assertEqual(k.decode_posix("\x1bOF"), k.END)
        self.assertEqual(k.decode_posix("\x1b[3~"), k.DELETE)
        self.assertEqual(k.decode_posix("\x1b[Z"), k.SHIFT_TAB)

    def test_ignored(self):
        self.assertIsNone(k.decode_posix("\x02"))       # unmapped control char
        self.assertIsNone(k.decode_posix("\x1b[99"))    # unknown CSI
        self.assertIsNone(k.decode_posix(""))           # empty


class DecodeWindows(unittest.TestCase):
    def test_special(self):
        self.assertEqual(k.decode_windows("\xe0", "H"), k.UP)
        self.assertEqual(k.decode_windows("\x00", "P"), k.DOWN)
        self.assertEqual(k.decode_windows("\xe0", "K"), k.LEFT)
        self.assertEqual(k.decode_windows("\xe0", "M"), k.RIGHT)
        self.assertIsNone(k.decode_windows("\xe0", "?"))  # unknown scan code

    def test_plain(self):
        self.assertEqual(k.decode_windows("a"), "a")
        self.assertEqual(k.decode_windows("\r"), k.ENTER)
        self.assertEqual(k.decode_windows("\t"), k.TAB)
        self.assertEqual(k.decode_windows("\x08"), k.BACKSPACE)
        self.assertEqual(k.decode_windows("\x1b"), k.ESC)
        self.assertEqual(k.decode_windows("\x03"), k.CTRL_C)


class Supported(unittest.TestCase):
    def test_not_a_tty_is_false(self):
        self.assertFalse(k.supported(io.StringIO()))

    def test_opt_out_env(self):
        class _TTY(io.StringIO):
            def isatty(self):
                return True
        old = os.environ.get("REDSTRIKE_NO_RAW")
        os.environ["REDSTRIKE_NO_RAW"] = "1"
        try:
            self.assertFalse(k.supported(_TTY()))
        finally:
            if old is None:
                del os.environ["REDSTRIKE_NO_RAW"]
            else:
                os.environ["REDSTRIKE_NO_RAW"] = old


if __name__ == "__main__":
    unittest.main()
