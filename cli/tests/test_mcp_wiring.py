#!/usr/bin/env python3
"""P1.5 governed MCP wiring across engines + opencode bridge allowlist tests."""
import io
import json
import os
import pathlib
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))  # cli/

from redstrike_cli import engagement, engines, launch, mcp_wiring  # noqa: E402
from redstrike_cli.hooks import opencode_scope_gate as bridge  # noqa: E402


def _run_bridge(payload: dict, scope_path) -> dict:
    old = sys.stdin
    sys.stdin = io.StringIO(json.dumps(payload))
    buf = io.StringIO()
    try:
        with redirect_stdout(buf):
            rc = bridge.main(["--scope", str(scope_path)])
    finally:
        sys.stdin = old
    assert rc == 0
    return json.loads(buf.getvalue() or "{}")


class TestMcpWiring(unittest.TestCase):
    def test_no_allowlist_is_deny_all(self):
        proj = {}
        self.assertEqual(mcp_wiring.governed_servers(proj), {})
        self.assertEqual(mcp_wiring.claude_config(proj), {"mcpServers": {}})
        self.assertEqual(mcp_wiring.opencode_config(proj), {"servers": {}})
        pol = mcp_wiring.opencode_policies(proj)
        self.assertIn({"action": "mcp.use", "resource": "*", "effect": "deny"}, pol)
        d = mcp_wiring.describe(proj)
        self.assertFalse(d["mcp_enabled"])
        self.assertEqual(d["governed"], [])

    def test_declared_allowlist_renders_claude_and_opencode_shapes(self):
        proj = {"mcp_servers": {
            "caido": {"command": "caido-mcp", "args": ["--stdio", "1"], "env": {"A": "1"}},
            "remote": {"type": "http", "url": "https://mcp.example/x", "headers": {"X-T": "t"}},
            "bad": {"command": "  "},
        }}
        self.assertEqual(set(mcp_wiring.governed_servers(proj)), {"caido", "remote"})
        self.assertEqual(mcp_wiring.claude_config(proj)["mcpServers"]["caido"]["command"], "caido-mcp")
        oc = mcp_wiring.opencode_config(proj)["servers"]
        self.assertEqual(oc["caido"], {"type": "local", "command": ["caido-mcp", "--stdio", "1"],
                                       "enabled": True, "environment": {"A": "1"}})
        self.assertEqual(oc["remote"], {"type": "remote", "url": "https://mcp.example/x",
                                        "enabled": True, "headers": {"X-T": "t"}})
        pol = mcp_wiring.opencode_policies(proj)
        self.assertNotIn({"action": "mcp.use", "resource": "*", "effect": "deny"}, pol)
        self.assertTrue(any(p["action"] == "tool.use" for p in pol))
        d = mcp_wiring.describe(proj)
        self.assertTrue(d["mcp_enabled"])
        self.assertEqual(d["governed"], ["caido", "remote"])
        self.assertIn("mcp-governed.json", d["claude"])
        self.assertIn("disabled", d["codex"])

    def test_opencode_prepare_renders_allowlist_and_omits_denyall_policy(self):
        with tempfile.TemporaryDirectory() as d:
            repo = pathlib.Path(d)
            (repo / "engagements").mkdir()
            fields = engagement.build_fields(client="Acme", authorized_by="sec",
                                             domains=["*.acme.test"])
            engagement.scaffold(repo, fields, operator="t")
            eng = repo / "engagements" / fields["engagement"]
            p = eng / "scope.yaml"
            p.write_text(p.read_text(encoding="utf-8") +
                         "\nmcp_servers:\n  caido:\n    command: caido-mcp\n    args: ['--stdio']\n",
                         encoding="utf-8")
            oc = engines.get_engine("opencode")
            prep = oc.prepare(eng, repo, sys.executable, mode="autonomous")
            cfg = (eng / "opencode.jsonc").read_text(encoding="utf-8")
            self.assertIn('"caido"', cfg)
            self.assertIn('"type": "local"', cfg)
            self.assertIn("caido-mcp", cfg)
            self.assertNotIn('"action": "mcp.use"', cfg)
            arts = dict(oc.runtime_artifacts(prep, repo))
            self.assertIn("governed allowlist", arts["mcp"])
            self.assertIn("caido", arts["mcp"])

    def test_opencode_prepare_default_keeps_deny_all(self):
        with tempfile.TemporaryDirectory() as d:
            repo = pathlib.Path(d)
            (repo / "engagements").mkdir()
            fields = engagement.build_fields(client="Acme", authorized_by="sec",
                                             domains=["*.acme.test"])
            engagement.scaffold(repo, fields, operator="t")
            eng = repo / "engagements" / fields["engagement"]
            oc = engines.get_engine("opencode")
            oc.prepare(eng, repo, sys.executable, mode="autonomous")
            cfg = (eng / "opencode.jsonc").read_text(encoding="utf-8")
            self.assertIn('"servers": {}', cfg)
            self.assertIn('"action": "mcp.use"', cfg)

    def test_bridge_allowlists_declared_servers_and_still_scans_inputs(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d) / "eng"
            (eng / "runtime").mkdir(parents=True)
            scope_path = eng / "runtime" / "scope.json"
            scope = {
                "in_scope": {"domains": ["example.com", "*.example.com"], "urls": [], "cidrs": []},
                "out_of_scope": {"domains": ["evil.com"], "cidrs": []},
                "mcp_servers": {"caido": {"command": "caido-mcp"}},
            }
            scope_path.write_text(json.dumps(scope), encoding="utf-8")
            # allowlisted server + in-scope resource -> pass
            d1 = _run_bridge({"action": "mcp.caido.search",
                              "resources": ["https://api.example.com/x"]}, scope_path)
            self.assertEqual(d1["decision"], "pass", d1)
            # allowlisted server + out-of-scope resource -> shared scope gate denies
            d2 = _run_bridge({"action": "mcp.caido.search",
                              "resources": ["https://evil.com/x"]}, scope_path)
            self.assertEqual(d2["decision"], "deny")
            # undeclared server -> deny (deny-all default)
            d3 = _run_bridge({"action": "mcp.other.tool", "resources": ["https://example.com"]},
                             scope_path)
            self.assertEqual(d3["decision"], "deny")
            # no allowlist -> old deny-all behavior unchanged
            scope.pop("mcp_servers")
            scope_path.write_text(json.dumps(scope), encoding="utf-8")
            d4 = _run_bridge({"action": "mcp.caido.search",
                              "resources": ["https://example.com"]}, scope_path)
            self.assertEqual(d4["decision"], "deny")

    def test_cli_mcp_status_command(self):
        from redstrike_cli.__main__ import cmd_mcp, build_parser
        with tempfile.TemporaryDirectory() as d:
            repo = pathlib.Path(d)
            (repo / "engagements").mkdir()
            fields = engagement.build_fields(client="Acme", authorized_by="sec",
                                             domains=["*.acme.test"])
            engagement.scaffold(repo, fields, operator="t")
            eng = repo / "engagements" / fields["engagement"]
            p = eng / "scope.yaml"
            p.write_text(p.read_text(encoding="utf-8") +
                         "\nmcp_servers:\n  caido:\n    command: caido-mcp\n", encoding="utf-8")
            launch.prepare_runtime(eng, repo, sys.executable)
            a = build_parser().parse_args(["mcp", "status", fields["engagement"], "--json"])
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cmd_mcp(a, repo)
            self.assertEqual(rc, 0)
            doc = json.loads(buf.getvalue())
            self.assertEqual(doc["governed"], ["caido"])
            self.assertTrue(doc["mcp_enabled"])


if __name__ == "__main__":
    unittest.main()
