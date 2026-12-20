#!/usr/bin/env python3
"""P1.1 scope-gate fail-closed hardening tests: malformed hook payload / missing shell command deny."""
import io
import json
import pathlib
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

HERE = pathlib.Path(__file__).resolve()
CLI = HERE.parents[1]
REPO = HERE.parents[2]
sys.path.insert(0, str(CLI))
sys.path.insert(0, str(CLI / "redstrike_cli" / "hooks"))

import scope_gate as sg  # noqa: E402


class TestFailClosed(unittest.TestCase):
    def _call_main(self, stdin_text):
        buf = io.StringIO()
        with mock.patch.object(sys, "stdin", io.StringIO(stdin_text)), redirect_stdout(buf):
            rc = sg.main(["--scope", ""])
        self.assertEqual(rc, 0)
        return json.loads(buf.getvalue())["hookSpecificOutput"]

    def test_malformed_json_payload_denies(self):
        out = self._call_main("{not valid json")
        self.assertEqual(out["permissionDecision"], "deny")
        self.assertIn("malformed hook payload", out["permissionDecisionReason"])

    def test_non_object_payload_denies(self):
        out = self._call_main('["not", "an", "object"]')
        self.assertEqual(out["permissionDecision"], "deny")

    def test_missing_scope_still_denies(self):
        out = self._call_main(json.dumps({"tool_name": "WebFetch", "tool_input": {"url": "https://x"}}))
        self.assertEqual(out["permissionDecision"], "deny")
        self.assertIn("scope record unavailable", out["permissionDecisionReason"])


class TestShellCommandShape(unittest.TestCase):
    def test_bash_without_string_command_denies(self):
        with tempfile.TemporaryDirectory() as d:
            scope = pathlib.Path(d) / "scope.json"
            scope.write_text(json.dumps({"in_scope": {"domains": ["app.acme.com"], "cidrs": [], "urls": []},
                                         "out_of_scope": {"domains": [], "cidrs": []},
                                         "window": {}, "rules": {}}), encoding="utf-8")
            d1 = sg.evaluate("Bash", {}, {"in_scope": {"domains": ["app.acme.com"], "cidrs": [], "urls": []},
                                          "out_of_scope": {"domains": [], "cidrs": []}}, [], pathlib.Path(d))
            self.assertEqual(d1["decision"], "deny")
            d2 = sg.evaluate("Bash", {"command": 123},
                             {"in_scope": {"domains": ["app.acme.com"], "cidrs": [], "urls": []},
                              "out_of_scope": {"domains": [], "cidrs": []}}, [], pathlib.Path(d))
            self.assertEqual(d2["decision"], "deny")


class TestLureGuardInScopeGate(unittest.TestCase):
    def test_lure_defers_under_broad_allow_narrow_allows(self):
        scope = {"in_scope": {"domains": ["app.acme.com"], "cidrs": [], "urls": []},
                 "out_of_scope": {"domains": [], "cidrs": []}, "rules": {}}
        cmd = "python -c \"import pickle; pickle.loads(payload)\""
        d = sg.evaluate("Bash", {"command": cmd}, scope, [], pathlib.Path("."),
                        defer=True, bash_allow=["*"], always_defer=frozenset())
        self.assertEqual(d["decision"], "defer", d)
        self.assertIn("deserialization", d["reason"])
        legacy = sg.evaluate("Bash", {"command": cmd}, scope, [], pathlib.Path("."),
                             defer=True, bash_allow=["*"], always_defer=frozenset(), lure_guard=False)
        self.assertNotEqual(legacy["decision"], "defer")


if __name__ == "__main__":
    unittest.main()
