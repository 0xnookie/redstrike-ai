"""Live-ops CLI wiring: `redstrike kill-chain` + `redstrike isolated-net`.

Covers parser registration + dispatch, the kill-chain record/list/summary handlers (incl. secret
redaction on disk + the scope.yaml gate), and the isolated-net dry-run containment handler (no docker
is ever executed — the handler delegates to the module whose --run path we do not take). Run as a
script (`python cli/tests/test_live_ops_cli.py`), matching the CLI test convention.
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

from redstrike_cli.__main__ import build_parser, _DISPATCH, cmd_kill_chain, cmd_isolated_net  # noqa: E402


def _eng(d, name="acme-2026-12", scoped=True):
    eng = pathlib.Path(d) / name
    (eng / "runtime").mkdir(parents=True)
    if scoped:
        (eng / "scope.yaml").write_text("engagement: acme\n", encoding="utf-8")
    return eng


def _run(fn, args):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = fn(args, REPO)
    return rc, out.getvalue() + err.getvalue()   # handlers/modules split messages across both


class TestWiring(unittest.TestCase):
    def test_commands_registered(self):
        self.assertIs(_DISPATCH.get("kill-chain"), cmd_kill_chain)
        self.assertIs(_DISPATCH.get("isolated-net"), cmd_isolated_net)

    def test_kill_chain_parser_shape(self):
        a = build_parser().parse_args(["kill-chain", "record", "e1", "--phase", "privilege-escalation",
                                       "--host", "h1", "--technique", "t"])
        self.assertEqual((a.command, a.action, a.phase, a.host), ("kill-chain", "record",
                                                                   "privilege-escalation", "h1"))

    def test_kill_chain_rejects_unknown_phase(self):
        with self.assertRaises(SystemExit):   # argparse choices gate
            build_parser().parse_args(["kill-chain", "record", "e1", "--phase", "not-a-phase"])

    def test_isolated_net_parser_shape(self):
        a = build_parser().parse_args(["isolated-net", "create", "e1", "--run"])
        self.assertEqual((a.command, a.action, a.run), ("isolated-net", "create", True))


class TestKillChainCmd(unittest.TestCase):
    def test_record_then_summary_and_redaction(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d)
            rec = build_parser().parse_args(["kill-chain", "record", str(eng),
                                             "--phase", "credential-access", "--host", "dc01",
                                             "--technique", "dumped creds password=hunter2",
                                             "--no-dag"])
            rc, out = _run(cmd_kill_chain, rec)
            self.assertEqual(rc, 0)
            self.assertIn("recorded", out)
            blob = (eng / "runtime" / "kill_chain.jsonl").read_text(encoding="utf-8")
            self.assertNotIn("hunter2", blob)           # redacted before disk
            self.assertIn("[REDACTED]", blob)
            sm = build_parser().parse_args(["kill-chain", "summary", str(eng), "--json"])
            rc, out = _run(cmd_kill_chain, sm)
            self.assertEqual(rc, 0)
            obj = json.loads(out)
            self.assertEqual(obj["step_count"], 1)
            self.assertEqual(obj["phases_reached"], ["credential-access"])
            self.assertEqual(obj["hosts"], ["dc01"])

    def test_record_requires_phase(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d)
            a = build_parser().parse_args(["kill-chain", "record", str(eng)])
            rc, out = _run(cmd_kill_chain, a)
            self.assertEqual(rc, 2)
            self.assertIn("usage", out)

    def test_scope_gate(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d, scoped=False)
            a = build_parser().parse_args(["kill-chain", "record", str(eng),
                                           "--phase", "recon", "--host", "h1"])
            rc, out = _run(cmd_kill_chain, a)
            self.assertEqual(rc, 2)
            self.assertIn("scope.yaml", out)


class TestIsolatedNetCmd(unittest.TestCase):
    def test_create_dry_run_no_docker(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d)
            a = build_parser().parse_args(["isolated-net", "create", str(eng)])
            rc, out = _run(cmd_isolated_net, a)
            self.assertEqual(rc, 0)
            self.assertIn("docker network create", out)
            self.assertIn("--internal", out)           # egress-blocked by default
            self.assertIn("dry-run", out)

    def test_create_scope_gate(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d, scoped=False)
            a = build_parser().parse_args(["isolated-net", "create", str(eng)])
            rc, out = _run(cmd_isolated_net, a)
            self.assertEqual(rc, 2)
            self.assertIn("scope.yaml", out)

    def test_ls_is_global(self):
        a = build_parser().parse_args(["isolated-net", "ls"])
        rc, out = _run(cmd_isolated_net, a)
        self.assertEqual(rc, 0)
        self.assertIn("docker network ls", out)


if __name__ == "__main__":
    unittest.main()
