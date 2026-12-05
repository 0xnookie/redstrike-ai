#!/usr/bin/env python3
"""Focused tests for the control plane's /api/engagements/<id>/steer route (scripts/console_control.py).

Exercises `_steer` directly (no socket): the empty-text gate, the CLI argv it builds (the free-text
message is passed AFTER `--` so a leading-dash steer can't be mis-parsed as an option), and the
unknown-kind clamp to "note". The redstrike CLI is stubbed so nothing is actually appended; we assert
the plane's own wiring. Mirrors test_console_control_audit.py's harness."""
import pathlib
import sys
import tempfile
import unittest
from http import HTTPStatus

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
sys.path.insert(0, str(SCRIPTS))

import console_control as cc  # noqa: E402


class _FakeProc:
    def __init__(self, rc=0, stdout="", stderr=""):
        self.returncode = rc
        self.stdout = stdout
        self.stderr = stderr
        self.pid = 4242

    def poll(self):
        return None


def _instance(target, token="tok"):
    cls = cc.make_control_handler(pathlib.Path(target), token)
    inst = cls.__new__(cls)
    inst._captured = []
    inst._json = lambda status, obj: inst._captured.append((status, obj))  # type: ignore[attr-defined]
    return inst


class TestSteerRoute(unittest.TestCase):
    def tearDown(self):
        cc._RUNS.clear()
        cc._ENDED.clear()

    def _patch_cli(self):
        calls = []

        def fake(args, *, capture=True, background=False):
            calls.append(list(args))
            return _FakeProc(rc=0, stdout="steering recorded")

        return fake, calls

    def test_empty_text_is_400_without_shelling(self):
        with tempfile.TemporaryDirectory() as d:
            target = pathlib.Path(d)
            fake, calls = self._patch_cli()
            orig, cc._run_cli = cc._run_cli, fake
            try:
                inst = _instance(target)
                inst._steer("acme", target / "acme", {"text": "   ", "kind": "focus"})
            finally:
                cc._run_cli = orig
            status, body = inst._captured[-1]
            self.assertEqual(status, HTTPStatus.BAD_REQUEST)
            self.assertFalse(body["ok"])
            self.assertEqual(calls, [])  # never shelled on an empty steer

    def test_valid_steer_shells_steer_with_text_after_double_dash(self):
        with tempfile.TemporaryDirectory() as d:
            target = pathlib.Path(d)
            eng = target / "acme"
            fake, calls = self._patch_cli()
            orig, cc._run_cli = cc._run_cli, fake
            try:
                inst = _instance(target)
                inst._steer("acme", eng, {"text": "focus on the admin API", "kind": "focus"})
            finally:
                cc._run_cli = orig
            status, body = inst._captured[-1]
            self.assertEqual(status, HTTPStatus.OK)
            self.assertTrue(body["ok"])
            self.assertEqual(body["kind"], "focus")
            # argv: steer <eng> --kind focus -- <text> ; the free text sits AFTER the `--` separator
            argv = calls[0]
            self.assertEqual(argv[0], "steer")
            self.assertEqual(argv[1], str(eng))
            self.assertIn("--kind", argv)
            self.assertEqual(argv[argv.index("--kind") + 1], "focus")
            self.assertIn("--", argv)
            self.assertEqual(argv[-1], "focus on the admin API")
            self.assertGreater(argv.index("--"), argv.index("--kind"))  # text is after `--`

    def test_leading_dash_text_is_passed_after_double_dash(self):
        with tempfile.TemporaryDirectory() as d:
            target = pathlib.Path(d)
            eng = target / "acme"
            fake, calls = self._patch_cli()
            orig, cc._run_cli = cc._run_cli, fake
            try:
                inst = _instance(target)
                inst._steer("acme", eng, {"text": "-rf looks like a flag but is a steer", "kind": "note"})
            finally:
                cc._run_cli = orig
            argv = calls[0]
            self.assertEqual(argv[-1], "-rf looks like a flag but is a steer")
            self.assertEqual(argv[argv.index("--") + 1], "-rf looks like a flag but is a steer")

    def test_unknown_kind_is_clamped_to_note(self):
        with tempfile.TemporaryDirectory() as d:
            target = pathlib.Path(d)
            eng = target / "acme"
            fake, calls = self._patch_cli()
            orig, cc._run_cli = cc._run_cli, fake
            try:
                inst = _instance(target)
                inst._steer("acme", eng, {"text": "hi", "kind": "bogus"})
            finally:
                cc._run_cli = orig
            status, body = inst._captured[-1]
            self.assertEqual(body["kind"], "note")
            self.assertEqual(calls[0][calls[0].index("--kind") + 1], "note")


if __name__ == "__main__":
    unittest.main()
