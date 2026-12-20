import io
import json
import pathlib
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))  # cli/

from redstrike_cli.hooks import opencode_scope_gate as bridge  # noqa: E402

_SCOPE = {
    "in_scope": {"domains": ["example.com", "*.example.com"], "urls": ["https://example.com"], "cidrs": []},
    "out_of_scope": {"domains": ["evil.com"], "cidrs": []},
}


def _run(payload: dict, scope_path) -> dict:
    """Invoke the bridge in-process: feed the evaluation on stdin, capture the decision JSON."""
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


class TestOpencodeScopeGateBridge(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        eng = pathlib.Path(self._tmp.name) / "eng"
        (eng / "runtime").mkdir(parents=True)
        self.scope_path = eng / "runtime" / "scope.json"
        self.scope_path.write_text(json.dumps(_SCOPE), encoding="utf-8")
        self.eng = eng

    def tearDown(self):
        self._tmp.cleanup()

    def test_in_scope_webfetch_passes(self):
        d = _run({"action": "webfetch", "resources": ["https://api.example.com/x"]}, self.scope_path)
        self.assertEqual(d["decision"], "pass")

    def test_out_of_scope_webfetch_denies(self):
        d = _run({"action": "webfetch", "resources": ["https://evil.com/x"]}, self.scope_path)
        self.assertEqual(d["decision"], "deny")
        self.assertIn("evil.com", d["message"])

    def test_unknown_host_denies(self):
        d = _run({"action": "webfetch", "resources": ["https://not-listed.org/x"]}, self.scope_path)
        self.assertEqual(d["decision"], "deny")

    def test_shell_out_of_scope_denies(self):
        d = _run({"action": "shell", "resources": ["curl https://evil.com/x"]}, self.scope_path)
        self.assertEqual(d["decision"], "deny")

    def test_governance_write_denies(self):
        d = _run({"action": "write", "resources": [str(self.scope_path)]}, self.scope_path)
        self.assertEqual(d["decision"], "deny")

    def test_read_passes(self):
        d = _run({"action": "read", "resources": ["/etc/hosts"]}, self.scope_path)
        self.assertEqual(d["decision"], "pass")

    def test_unknown_action_defers(self):
        d = _run({"action": "frobnicate", "resources": ["x"]}, self.scope_path)
        self.assertEqual(d["decision"], "defer")

    def test_mcp_tool_use_denies(self):
        # Deny-all MCP: any MCP-prefixed action is hard-denied (belt to the config-level policy).
        for action in ("mcp.use", "mcp", "mcp_github_search"):
            d = _run({"action": action, "resources": ["whatever"]}, self.scope_path)
            self.assertEqual(d["decision"], "deny", action)
            self.assertIn("MCP", d["message"])

    def test_missing_scope_fails_closed(self):
        d = _run({"action": "webfetch", "resources": ["https://example.com"]},
                 self.eng / "runtime" / "does-not-exist.json")
        self.assertEqual(d["decision"], "deny")

    def test_unreadable_payload_fails_closed(self):
        old = sys.stdin
        sys.stdin = io.StringIO("not json {{{")
        buf = io.StringIO()
        try:
            with redirect_stdout(buf):
                bridge.main(["--scope", str(self.scope_path)])
        finally:
            sys.stdin = old
        self.assertEqual(json.loads(buf.getvalue())["decision"], "deny")


if __name__ == "__main__":
    unittest.main()
