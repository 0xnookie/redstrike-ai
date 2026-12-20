import json
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))  # cli/

from redstrike_cli import engagement, launch, scope  # noqa: E402


class TestNormalizeMcpServers(unittest.TestCase):
    def test_absent_or_bad_shape_is_empty(self):
        self.assertEqual(scope.normalize_mcp_servers(None), {})
        self.assertEqual(scope.normalize_mcp_servers([]), {})
        self.assertEqual(scope.normalize_mcp_servers({"x": "nope"}), {})
        self.assertEqual(scope.normalize_mcp_servers({"": {"command": "x"}}), {})
        self.assertEqual(scope.normalize_mcp_servers({"x": {"command": "  "}}), {})

    def test_stdio_and_http_entries_are_sanitized(self):
        got = scope.normalize_mcp_servers({
            "caido": {"command": "caido-mcp", "args": ["--stdio", 1], "env": {"A": "1", "": "drop"},
                      "extra": "ignored"},
            "remote": {"type": "HTTP", "url": "https://mcp.example/x", "headers": {"X-Token": "t"}},
            "badtype": {"type": "tcp", "url": "x"},
            "badurl": {"type": "http", "url": ""},
        })
        self.assertEqual(set(got), {"caido", "remote"})
        self.assertEqual(got["caido"], {"command": "caido-mcp", "args": ["--stdio", "1"],
                                        "env": {"A": "1"}})
        self.assertEqual(got["remote"], {"type": "http", "url": "https://mcp.example/x",
                                         "headers": {"X-Token": "t"}})

    def test_projection_includes_allowlist_only_when_declared(self):
        base = {"in_scope": {"domains": ["*.acme.com"]}}
        self.assertNotIn("mcp_servers", scope.build_projection(base))
        proj = scope.build_projection({**base, "mcp_servers": {"caido": {"command": "caido-mcp"}}})
        self.assertEqual(proj["mcp_servers"], {"caido": {"command": "caido-mcp"}})


class TestPrepareMcpConfig(unittest.TestCase):
    def _prep(self, extra_yaml=""):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        repo = pathlib.Path(d.name).resolve()
        (repo / "engagements").mkdir()
        fields = engagement.build_fields(client="Acme", authorized_by="sec@acme", domains=["*.acme.com"])
        engagement.scaffold(repo, fields, operator="t")
        eng = repo / "engagements" / fields["engagement"]
        if extra_yaml:
            p = eng / "scope.yaml"
            p.write_text(p.read_text(encoding="utf-8") + extra_yaml, encoding="utf-8")
        return launch.prepare_runtime(eng, repo, sys.executable)

    def test_default_is_empty_mcp_none(self):
        prep = self._prep()
        self.assertEqual(prep.mcp_config.name, "mcp-none.json")
        self.assertEqual(json.loads(prep.mcp_config.read_text(encoding="utf-8")), {"mcpServers": {}})

    def test_declared_allowlist_writes_mcp_governed_and_keeps_strict(self):
        prep = self._prep("\nmcp_servers:\n  caido:\n    command: caido-mcp\n    args: ['--stdio']\n")
        self.assertEqual(prep.mcp_config.name, "mcp-governed.json")
        cfg = json.loads(prep.mcp_config.read_text(encoding="utf-8"))
        self.assertEqual(cfg, {"mcpServers": {"caido": {"command": "caido-mcp", "args": ["--stdio"]}}})
        argv = launch.build_autonomous_argv("claude", pathlib.Path("."), prep, "p", ["Read"],
                                            max_turns=1, max_budget=1.0)
        self.assertIn("--strict-mcp-config", argv)
        self.assertIn(str(prep.mcp_config), argv)
        self.assertFalse((prep.mcp_config.parent / "mcp-none.json").exists())


if __name__ == "__main__":
    unittest.main()
