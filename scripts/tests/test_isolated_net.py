#!/usr/bin/env python3
"""isolated_net.py tests -- egress-blocked lab network (pure argv + CLI dry-run)."""
import io
import json
import pathlib
import sys
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
sys.path.insert(0, str(SCRIPTS))

import isolated_net as inet  # noqa: E402


def _eng(d, name="acme-2026-12", scoped=True):
    eng = pathlib.Path(d) / name
    (eng / "runtime").mkdir(parents=True)
    if scoped:
        (eng / "scope.yaml").write_text("engagement: acme\n", encoding="utf-8")
    return eng


class TestArgv(unittest.TestCase):
    def test_name_is_slugged(self):
        self.assertEqual(inet.network_name("acme/../2026 prod"), "redstrike-lab-acme-..-2026-prod"[:60])
        self.assertTrue(inet.network_name("x").startswith("redstrike-lab-"))

    def test_create_internal_by_default(self):
        argv = inet.create_argv("acme-2026-12")
        s = " ".join(argv)
        self.assertEqual(argv[:4], ["docker", "network", "create", "--driver"])
        self.assertIn("--internal", argv)              # egress blocked by default
        self.assertIn("redstrike-lab-acme-2026-12", argv)
        self.assertIn(f"--label", s)
        self.assertIn(f"{inet.LABEL}=redstrike-lab-acme-2026-12", s)

    def test_allow_egress_drops_internal(self):
        argv = inet.create_argv("e1", internal=False)
        self.assertNotIn("--internal", argv)           # explicit opt-out only

    def test_argv_has_no_dangerous_flags(self):
        # containment helper: it must never grant privilege, host net, or the docker socket.
        for argv in (inet.create_argv("e1"), inet.create_argv("e1", internal=False),
                     inet.rm_argv("e1"), inet.ls_argv()):
            s = " ".join(argv)
            for bad in ("docker.sock", "/var/run/docker.sock", "--privileged",
                        "--network host", "--cap-add", "-v "):
                self.assertNotIn(bad, s, f"{bad!r} must not appear in {s!r}")

    def test_ls_filters_by_label(self):
        argv = inet.ls_argv()
        self.assertIn("--filter", argv)
        self.assertIn(f"label={inet.LABEL}", argv)

    def test_plan_shape_and_warning(self):
        pl = inet.plan("e1")
        self.assertEqual(set(pl), {"network", "internal", "create_argv", "rm_argv", "label", "warnings"})
        self.assertTrue(pl["internal"])
        self.assertEqual(pl["warnings"], [])
        pl2 = inet.plan("e1", internal=False)
        self.assertFalse(pl2["internal"])
        self.assertTrue(pl2["warnings"])               # egress opt-out is warned


class TestCli(unittest.TestCase):
    def test_create_refuses_without_scope(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d, scoped=False)
            buf = io.StringIO()
            with redirect_stderr(buf):
                rc = inet.main(["create", "--engagement", str(eng)])
            self.assertEqual(rc, 2)
            self.assertIn("scope.yaml", buf.getvalue())

    def test_create_missing_engagement(self):
        rc = inet.main(["create", "--engagement", "/no/such/eng/xyz"])
        self.assertEqual(rc, 2)

    def test_create_dry_run_prints_argv_no_launch(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d)
            calls = []
            buf = io.StringIO()
            with redirect_stdout(buf), redirect_stderr(io.StringIO()):
                rc = inet.main(["create", "--engagement", str(eng)], launch=lambda a: calls.append(a) or 0)
            self.assertEqual(rc, 0)
            self.assertEqual(calls, [])                 # dry-run never launches docker
            self.assertIn("docker network create", buf.getvalue())
            self.assertIn("--internal", buf.getvalue())

    def test_create_run_invokes_launch_with_argv(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d)
            calls = []
            with redirect_stdout(io.StringIO()):
                rc = inet.main(["create", "--engagement", str(eng), "--run"],
                               launch=lambda a: calls.append(a) or 0)
            self.assertEqual(rc, 0)
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0], inet.create_argv(eng.name))
            self.assertIn("--internal", calls[0])

    def test_create_json(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d)
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = inet.main(["create", "--engagement", str(eng), "--json"], launch=lambda a: 0)
            self.assertEqual(rc, 0)
            obj = json.loads(buf.getvalue())
            self.assertTrue(obj["dry_run"])
            self.assertTrue(obj["internal"])

    def test_rm_dry_run(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d)
            calls = []
            with redirect_stdout(io.StringIO()):
                rc = inet.main(["rm", "--engagement", str(eng)], launch=lambda a: calls.append(a) or 0)
            self.assertEqual(rc, 0)
            self.assertEqual(calls, [])

    def test_ls_is_global_no_scope_needed(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = inet.main(["ls"], launch=lambda a: 0)
        self.assertEqual(rc, 0)
        self.assertIn("docker network ls", buf.getvalue())

    def test_run_handles_missing_docker(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d)
            def boom(_a):
                raise FileNotFoundError("docker")
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                rc = inet.main(["create", "--engagement", str(eng), "--run"], launch=boom)
            self.assertEqual(rc, 127)


if __name__ == "__main__":
    unittest.main()
