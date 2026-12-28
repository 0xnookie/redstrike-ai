"""Range-control CLI wiring: `redstrike range list|plan|up|down|status|teardown`.

Covers parser registration + dispatch, the scope.yaml gate, missing-engagement handling, and the
dry-run plan (no docker is ever executed -- the --run path is covered by scripts/tests/
test_range_control.py with a fake runner). Run as a script (`python cli/tests/test_range_cli.py`).
"""
import io
import json
import pathlib
import sys
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))  # cli/
REPO = pathlib.Path(__file__).resolve().parents[2]

from redstrike_cli.__main__ import build_parser, _DISPATCH, cmd_range  # noqa: E402


def _eng(d, name="acme-2026-12", scoped=True):
    eng = pathlib.Path(d) / name
    (eng / "runtime").mkdir(parents=True)
    if scoped:
        (eng / "scope.yaml").write_text("engagement: acme\n", encoding="utf-8")
    return eng


def _run(args):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = cmd_range(args, REPO)
    return rc, out.getvalue() + err.getvalue()


class TestWiring(unittest.TestCase):
    def test_command_registered(self):
        self.assertIs(_DISPATCH.get("range"), cmd_range)

    def test_parser_shape(self):
        a = build_parser().parse_args(["range", "up", "e1", "--workload", "web-fixture",
                                       "--workload", "redis-fixture", "--run", "--json"])
        self.assertEqual(a.command, "range")
        self.assertEqual(a.action, "up")
        self.assertEqual(a.engagement, "e1")
        self.assertEqual(a.workloads, ["web-fixture", "redis-fixture"])
        self.assertTrue(a.run)
        self.assertTrue(a.as_json)

    def test_parser_list_no_engagement(self):
        a = build_parser().parse_args(["range", "list", "--json"])
        self.assertEqual((a.action, a.engagement, a.as_json), ("list", None, True))

    def test_parser_rejects_unknown_action(self):
        with self.assertRaises(SystemExit):
            build_parser().parse_args(["range", "launch", "e1"])


class TestRangeCmd(unittest.TestCase):
    def test_list_is_global(self):
        a = build_parser().parse_args(["range", "list", "--json"])
        rc, out = _run(a)
        self.assertEqual(rc, 0)
        obj = json.loads(out)
        names = [w["name"] for w in obj["workloads"]]
        self.assertIn("web-fixture", names)
        self.assertIn("redis-fixture", names)

    def test_plan_dry_run_prints_argv(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d)
            a = build_parser().parse_args(["range", "plan", str(eng), "--workload", "web-fixture"])
            rc, out = _run(a)
            self.assertEqual(rc, 0, out)
            self.assertIn("docker run -d", out)
            self.assertIn("--read-only", out)
            self.assertIn("--internal", out)
            self.assertIn("dry-run", out)
            self.assertFalse((eng / "runtime" / "range_state.json").exists())

    def test_up_dry_run_prints_argv(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d)
            a = build_parser().parse_args(["range", "up", str(eng), "--workload", "redis-fixture"])
            rc, out = _run(a)
            self.assertEqual(rc, 0, out)
            self.assertIn("docker run -d", out)
            self.assertIn("redis:7-alpine", out)
            self.assertIn("dry-run", out)

    def test_scope_gate(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d, scoped=False)
            for argv in (["range", "plan", str(eng)],
                         ["range", "up", str(eng), "--workload", "web-fixture"],
                         ["range", "down", str(eng), "--workload", "web-fixture"],
                         ["range", "status", str(eng)],
                         ["range", "teardown", str(eng)]):
                a = build_parser().parse_args(argv)
                rc, out = _run(a)
                self.assertEqual(rc, 2, argv)
                self.assertIn("scope.yaml", out)

    def test_missing_engagement_for_action(self):
        a = build_parser().parse_args(["range", "plan"])
        rc, out = _run(a)
        self.assertEqual(rc, 2)
        self.assertIn("usage", out)

    def test_unknown_engagement_returns_1(self):
        a = build_parser().parse_args(["range", "status", "no-such-engagement-xyz"])
        rc, out = _run(a)
        self.assertEqual(rc, 1)
        self.assertIn("not found", out)


if __name__ == "__main__":
    unittest.main()
