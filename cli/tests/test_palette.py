#!/usr/bin/env python3
"""Tests for the slash-command palette state machine + the line-mode fallback."""
import pathlib
import sys
import unittest

HERE = pathlib.Path(__file__).resolve()
sys.path.insert(0, str(HERE.parents[1]))

from redstrike_cli import keyreader as k  # noqa: E402
from redstrike_cli.palette import Palette, line_menu  # noqa: E402

CMDS = [
    {"name": "open", "aliases": ["o"], "desc": "open an engagement"},
    {"name": "new", "aliases": ["n"], "desc": "new engagement"},
    {"name": "status", "aliases": [], "desc": "findings + scope"},
    {"name": "onboard", "aliases": [], "desc": "setup wizard"},
    {"name": "quit", "aliases": ["q", "exit"], "desc": "leave"},
]


def _type(p, s):
    for ch in s:
        p.feed(ch)


class Matching(unittest.TestCase):
    def test_empty_query_lists_all(self):
        self.assertEqual(len(Palette(CMDS).matches()), len(CMDS))

    def test_prefix_filter(self):
        p = Palette(CMDS)
        _type(p, "o")
        names = [c["name"] for c in p.matches()]
        self.assertEqual(names, ["open", "onboard"])  # both start with 'o'

    def test_substring_when_no_prefix(self):
        p = Palette(CMDS)
        _type(p, "tat")  # no name starts with 'tat'; 'status' contains it
        self.assertEqual([c["name"] for c in p.matches()], ["status"])

    def test_alias_match(self):
        p = Palette(CMDS)
        _type(p, "exit")
        self.assertEqual(p.selected()["name"], "quit")


class Navigation(unittest.TestCase):
    def test_down_up_clamped(self):
        p = Palette(CMDS)
        self.assertEqual(p.index, 0)
        p.feed(k.UP)  # clamp at top
        self.assertEqual(p.index, 0)
        p.feed(k.DOWN)
        self.assertEqual(p.index, 1)
        for _ in range(20):
            p.feed(k.DOWN)
        self.assertEqual(p.index, len(CMDS) - 1)  # clamp at bottom

    def test_typing_resets_selection(self):
        p = Palette(CMDS)
        p.feed(k.DOWN)
        p.feed("o")
        self.assertEqual(p.index, 0)


class Actions(unittest.TestCase):
    def test_enter_runs_selected(self):
        p = Palette(CMDS)
        _type(p, "stat")
        self.assertEqual(p.feed(k.ENTER), ("run", "status", ""))

    def test_enter_with_args(self):
        p = Palette(CMDS)
        _type(p, "open acme-2026-01")
        self.assertEqual(p.feed(k.ENTER), ("run", "open", "acme-2026-01"))

    def test_tab_completes_to_selected(self):
        p = Palette(CMDS)
        _type(p, "onb")
        p.feed(k.TAB)
        self.assertEqual(p.query, "onboard ")
        self.assertEqual(p.feed(k.ENTER), ("run", "onboard", ""))

    def test_backspace_edits_then_cancels(self):
        p = Palette(CMDS)
        _type(p, "x")
        self.assertEqual(p.feed(k.BACKSPACE), ("update", None, None))  # query now ""
        self.assertEqual(p.query, "")
        self.assertEqual(p.feed(k.BACKSPACE), ("cancel", None, None))  # past empty -> close

    def test_esc_cancels(self):
        self.assertEqual(Palette(CMDS).feed(k.ESC), ("cancel", None, None))

    def test_enter_on_no_match_cancels(self):
        p = Palette(CMDS)
        _type(p, "zzzz")
        self.assertEqual(p.matches(), [])
        self.assertEqual(p.feed(k.ENTER), ("cancel", None, None))


class Render(unittest.TestCase):
    def test_render_marks_selection_and_query(self):
        p = Palette(CMDS)
        _type(p, "o")
        p.feed(k.DOWN)  # select 'onboard'
        lines = p.render_lines()
        self.assertIn("/o", lines[0])             # the query line
        joined = "\n".join(lines)
        self.assertIn("open", joined)
        self.assertIn("onboard", joined)


class LineMenu(unittest.TestCase):
    def test_number_selection(self):
        self.assertEqual(line_menu(CMDS, lambda _p: "3"), ("status", ""))

    def test_slash_name_with_args(self):
        self.assertEqual(line_menu(CMDS, lambda _p: "/open acme"), ("open", "acme"))

    def test_prefix(self):
        self.assertEqual(line_menu(CMDS, lambda _p: "onb"), ("onboard", ""))

    def test_cancel_on_blank(self):
        self.assertEqual(line_menu(CMDS, lambda _p: ""), (None, None))

    def test_alias(self):
        self.assertEqual(line_menu(CMDS, lambda _p: "q"), ("quit", ""))


if __name__ == "__main__":
    unittest.main()
