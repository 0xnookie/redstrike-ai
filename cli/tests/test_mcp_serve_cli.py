#!/usr/bin/env python3
"""Tests for `redstrike mcp serve`: stdio JSON-RPC MCP server with hard scope, audit, read-only default."""
import copy
import datetime as _dt
import io
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve()
CLI = HERE.parents[1]
REPO = HERE.parents[2]
sys.path.insert(0, str(CLI))

from redstrike_cli import mcp_server  # noqa: E402
from redstrike_cli.__main__ import build_parser, _DISPATCH  # noqa: E402

FINDINGS = [
    {"id": "RS-2026-001", "title": "Reflected XSS", "severity": "high", "status": "verified",
     "asset": "https://app.acme.test/search?q=1", "category": {"cwe": "CWE-79"},
     "evidence": [{"type": "request_response", "ref": "evidence/x.txt"}],
     "reproduction": ["GET /search?q=<script>"], "impact": "script runs",
     "review": {"verdict": "accepted", "reviewer": "xss-reflected-verify"}},
    {"id": "RS-2026-002", "title": "Low info leak", "severity": "low", "status": "verified",
     "asset": "https://app.acme.test/help", "evidence": [{"type": "request_response", "ref": "e"}],
     "reproduction": ["x"], "impact": "minor", "review": {"verdict": "accepted", "reviewer": "info-verify"}},
    {"id": "RS-2026-003", "title": "Composite chain", "severity": "critical", "composite": True,
     "status": "verified", "asset": "https://app.acme.test/chain",
     "review": {"verdict": "accepted", "reviewer": "attack-chain-discovery-verify"}},
]


def _scope(now=None, window=("2020-01-01T00:00:00Z", "2099-01-01T00:00:00Z")):
    return {
        "engagement": "eng-mcp", "authorized_by": "sec@acme / auth-1",
        "window": {"start": window[0], "end": window[1]},
        "in_scope": {"domains": ["*.acme.test", "acme.test"], "cidrs": [],
                     "urls": ["https://app.acme.test/api"]},
        "out_of_scope": {"domains": ["admin.acme.test"], "cidrs": []},
        "rules": {"rate_limit_rps": 5, "no_dos": True},
        "source": "scope.yaml",
    }


def _mk_eng(tmp: pathlib.Path, *, with_scope=True, window=None, findings=None) -> pathlib.Path:
    eng = tmp / "eng-mcp"
    (eng / "runtime").mkdir(parents=True, exist_ok=True)
    (eng / "report").mkdir(parents=True, exist_ok=True)
    if with_scope:
        (eng / "runtime" / "scope.json").write_text(
            json.dumps(_scope(window=window or ("2020-01-01T00:00:00Z", "2099-01-01T00:00:00Z"))),
            encoding="utf-8")
    (eng / "report" / "findings_consolidated.json").write_text(
        json.dumps({"findings": FINDINGS if findings is None else findings}), encoding="utf-8")
    (eng / "report" / "report.md").write_text(
        "# Sample Report\n\nCaptured token: password=supersecretvalue\n", encoding="utf-8")
    return eng


def _rpc(server, method, params=None, msg_id=1):
    msg = {"jsonrpc": "2.0", "method": method}
    if msg_id is not None:
        msg["id"] = msg_id
    if params is not None:
        msg["params"] = params
    return server.handle(msg)


class TestMcpParser(unittest.TestCase):
    def test_registered_and_parses_serve(self):
        self.assertIn("mcp", _DISPATCH)
        a = build_parser().parse_args(["mcp", "serve", "eng-1", "--allow-write", "--audit-file", "a.jsonl"])
        self.assertEqual((a.command, a.action, a.engagement, a.allow_write, a.audit_file),
                         ("mcp", "serve", "eng-1", True, "a.jsonl"))
        b = build_parser().parse_args(["mcp", "serve", "eng-1"])
        self.assertFalse(b.allow_write)
        self.assertEqual(b.audit_file, "")
        # existing mcp actions still parse
        self.assertEqual(build_parser().parse_args(["mcp", "status", "eng"]).action, "status")


class TestMcpProtocolAndTools(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = pathlib.Path(self._tmp.name).resolve()
        self.eng = _mk_eng(self.tmp)
        self.srv = mcp_server.McpServer(self.eng, REPO)

    def test_initialize_and_tools_list_read_only_default(self):
        r = _rpc(self.srv, "initialize", {"protocolVersion": "2024-11-05",
                                          "clientInfo": {"name": "tester", "version": "1"}})
        self.assertEqual(r["result"]["protocolVersion"], "2024-11-05")
        self.assertEqual(r["result"]["serverInfo"]["name"], "redstrike")
        self.assertIn("tools", r["result"]["capabilities"])
        names = [t["name"] for t in self.srv.tools()]
        for n in ("redstrike_scope", "redstrike_policy", "redstrike_status", "redstrike_findings",
                  "redstrike_finding", "redstrike_check_target", "redstrike_verify", "redstrike_report"):
            self.assertIn(n, names)
        self.assertNotIn("redstrike_note_append", names)
        self.assertIsNone(self.srv.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        listed = _rpc(self.srv, "tools/list")["result"]["tools"]
        self.assertEqual({t["name"] for t in listed}, set(names))
        self.assertEqual(listed[0]["inputSchema"]["type"], "object")
        # allow-write adds exactly the local note tool
        w = mcp_server.McpServer(self.eng, REPO, allow_write=True)
        self.assertIn("redstrike_note_append", [t["name"] for t in w.tools()])

    def test_scope_and_policy_are_fail_closed_on_missing_scope(self):
        for it in self.eng.iterdir():
            pass
        (self.eng / "runtime" / "scope.json").unlink()
        r = _rpc(self.srv, "tools/call", {"name": "redstrike_scope", "arguments": {}})
        self.assertTrue(r["result"]["isError"])
        self.assertEqual(r["result"]["structuredContent"]["code"], "scope-unavailable")
        r2 = _rpc(self.srv, "tools/call", {"name": "redstrike_findings", "arguments": {}})
        self.assertTrue(r2["result"]["isError"])
        lines = [json.loads(x) for x in (self.eng / "runtime" / "mcp_server_audit.jsonl")
                 .read_text(encoding="utf-8").splitlines()]
        self.assertTrue(any(e["tool"] == "redstrike_findings" and e["decision"] == "denied"
                            and "scope-unavailable" in e["reason"] for e in lines))
        # serve_stdio refuses to start at all without scope (fail closed)
        out, err = io.StringIO(), io.StringIO()
        rc = mcp_server.serve_stdio(self.eng, REPO, stdin=io.StringIO(""), stdout=out, stderr=err)
        self.assertEqual(rc, 2)
        self.assertIn("refusing to serve", err.getvalue())
        self.assertEqual(out.getvalue(), "")

    def test_check_target_enforces_scope_with_hard_denials(self):
        scope = _rpc(self.srv, "tools/call", {"name": "redstrike_scope", "arguments": {}})
        self.assertFalse(scope["result"]["isError"])
        self.assertEqual(scope["result"]["structuredContent"]["engagement"], "eng-mcp")
        ok = _rpc(self.srv, "tools/call", {"name": "redstrike_check_target",
                                           "arguments": {"target": "https://app.acme.test/api/orders?x=1"}})
        d = ok["result"]["structuredContent"]
        self.assertTrue(d["allowed"], d)
        self.assertEqual(d["decision"], "in")
        self.assertEqual(d["classifications"], {"app.acme.test": "in"})
        out = _rpc(self.srv, "tools/call", {"name": "redstrike_check_target",
                                            "arguments": {"target": "https://admin.acme.test/"}})
        d2 = out["result"]["structuredContent"]
        self.assertFalse(d2["allowed"])
        self.assertEqual(d2["decision"], "out")
        self.assertEqual(d2["classifications"]["admin.acme.test"], "out")
        unk = _rpc(self.srv, "tools/call", {"name": "redstrike_check_target",
                                            "arguments": {"target": "https://evil.example/"}})
        self.assertFalse(unk["result"]["structuredContent"]["allowed"])
        self.assertEqual(unk["result"]["structuredContent"]["decision"], "unknown")
        bad = _rpc(self.srv, "tools/call", {"name": "redstrike_check_target",
                                            "arguments": {"target": "not a target"}})
        self.assertFalse(bad["result"]["structuredContent"]["allowed"])
        self.assertEqual(bad["result"]["structuredContent"]["decision"], "invalid")
        # audit records the deny decision for the out-of-scope classification
        lines = [json.loads(x) for x in (self.eng / "runtime" / "mcp_server_audit.jsonl")
                 .read_text(encoding="utf-8").splitlines()]
        self.assertTrue(any(e["tool"] == "redstrike_check_target" and e["decision"] == "scope-denied"
                            for e in lines))

    def test_window_closed_denies_active_target_but_allows_local_reads(self):
        closed = ("2020-01-01T00:00:00Z", "2021-01-01T00:00:00Z")
        eng = _mk_eng(self.tmp / "closed", window=closed)
        srv = mcp_server.McpServer(eng, REPO)
        r = _rpc(srv, "tools/call", {"name": "redstrike_check_target",
                                     "arguments": {"target": "https://app.acme.test/search"}})
        d = r["result"]["structuredContent"]
        self.assertFalse(d["allowed"])
        self.assertEqual(d["decision"], "in")
        self.assertFalse(d["window_open"])
        self.assertIn("closed", d["window_reason"])
        # local artifacts remain readable
        f = _rpc(srv, "tools/call", {"name": "redstrike_findings", "arguments": {}})
        self.assertFalse(f["result"]["isError"])
        self.assertEqual(f["result"]["structuredContent"]["count"], 2)  # composite excluded by default

    def test_findings_finding_status_report_and_policy(self):
        f = _rpc(self.srv, "tools/call", {"name": "redstrike_findings", "arguments": {}})
        d = f["result"]["structuredContent"]
        # composite excluded by default; sorted by severity
        self.assertEqual(d["total"], 2)
        self.assertEqual([x["id"] for x in d["findings"]], ["RS-2026-001", "RS-2026-002"])
        allf = _rpc(self.srv, "tools/call", {"name": "redstrike_findings",
                                             "arguments": {"include_composite": True}})["result"]["structuredContent"]
        self.assertEqual(allf["total"], 3)
        sev = _rpc(self.srv, "tools/call", {"name": "redstrike_findings",
                                            "arguments": {"severity": "low"}})["result"]["structuredContent"]
        self.assertEqual([x["id"] for x in sev["findings"]], ["RS-2026-002"])
        limit = _rpc(self.srv, "tools/call", {"name": "redstrike_findings",
                                              "arguments": {"limit": 1}})["result"]["structuredContent"]
        self.assertEqual(limit["count"], 1)
        bad = _rpc(self.srv, "tools/call", {"name": "redstrike_findings",
                                            "arguments": {"limit": 0}})
        self.assertTrue(bad["result"]["isError"])
        one = _rpc(self.srv, "tools/call", {"name": "redstrike_finding", "arguments": {"id": "RS-2026-001"}})
        self.assertEqual(one["result"]["structuredContent"]["title"], "Reflected XSS")
        missing = _rpc(self.srv, "tools/call", {"name": "redstrike_finding", "arguments": {"id": "NOPE"}})
        self.assertTrue(missing["result"]["isError"])
        st = _rpc(self.srv, "tools/call", {"name": "redstrike_status", "arguments": {}})["result"]["structuredContent"]
        self.assertEqual(st["findings"]["count"], 3)
        self.assertEqual(st["findings"]["by_severity"]["high"], 1)
        self.assertEqual(st["report"]["markdown"], str(self.eng / "report" / "report.md"))
        pol = _rpc(self.srv, "tools/call", {"name": "redstrike_policy", "arguments": {}})["result"]["structuredContent"]
        self.assertTrue(pol["read_only"])
        self.assertTrue(pol["scope_required"])
        self.assertTrue(pol["fail_closed"])
        self.assertNotIn("redstrike_note_append", pol["allowed_tools"])
        rep = _rpc(self.srv, "tools/call", {"name": "redstrike_report", "arguments": {}})
        self.assertFalse(rep["result"]["isError"])
        text = json.dumps(rep["result"])
        self.assertNotIn("supersecretvalue", text)          # redacted in excerpt + structured content
        self.assertIn("[REDACTED:", text)
        noex = _rpc(self.srv, "tools/call", {"name": "redstrike_report", "arguments": {"excerpt": False}})
        self.assertIsNone(noex["result"]["structuredContent"]["markdown"])

    def test_verify_runs_local_gate_and_returns_structured_status(self):
        r = _rpc(self.srv, "tools/call", {"name": "redstrike_verify", "arguments": {}})
        self.assertFalse(r["result"]["isError"])
        d = r["result"]["structuredContent"]
        self.assertIn("completion", d)
        self.assertIsInstance(d["completion"]["exit_code"], int)
        self.assertIn("ok", d)

    def test_write_tool_disabled_by_default_and_audited_when_enabled(self):
        denied = _rpc(self.srv, "tools/call", {"name": "redstrike_note_append", "arguments": {"note": "x"}})
        self.assertTrue(denied["result"]["isError"])
        self.assertEqual(denied["result"]["structuredContent"]["code"], "unknown-tool")
        w = mcp_server.McpServer(self.eng, REPO, allow_write=True)
        in_scope = _rpc(w, "tools/call", {"name": "redstrike_note_append",
                                          "arguments": {"note": "follow up token=topsecret123",
                                                        "target": "https://app.acme.test/api/x"}})
        self.assertFalse(in_scope["result"]["isError"], in_scope)
        notes = (self.eng / "runtime" / "mcp_notes.jsonl").read_text(encoding="utf-8")
        self.assertIn("follow up", notes)
        self.assertNotIn("topsecret123", notes)
        self.assertIn("scope_decision", json.loads(notes.splitlines()[0]))
        banned = _rpc(w, "tools/call", {"name": "redstrike_note_append",
                                        "arguments": {"note": "x", "target": "https://admin.acme.test/"}})
        self.assertTrue(banned["result"]["isError"])
        self.assertEqual(banned["result"]["structuredContent"]["code"], "scope-denied")
        self.assertEqual(len((self.eng / "runtime" / "mcp_notes.jsonl").read_text(encoding="utf-8").splitlines()), 1)

    def test_protocol_errors_and_audit_redaction(self):
        self.assertEqual(_rpc(self.srv, "nope/method")["error"]["code"], -32601)
        self.assertEqual(self.srv.handle("not an object")["error"]["code"], -32600)
        r = _rpc(self.srv, "tools/call", {"name": "redstrike_check_target",
                                          "arguments": {"target": "https://app.acme.test/?token=abc123secret"}})
        self.assertFalse(r["result"]["isError"])
        audit_text = (self.eng / "runtime" / "mcp_server_audit.jsonl").read_text(encoding="utf-8")
        self.assertNotIn("abc123secret", audit_text)
        entries = [json.loads(x) for x in audit_text.splitlines()]
        self.assertTrue(all("args_sha256" in e and "ts" in e for e in entries))
        self.assertTrue(any(e.get("decision") == "allowed" for e in entries))

    def test_scope_change_mid_session_is_seen_on_next_call(self):
        ok = _rpc(self.srv, "tools/call", {"name": "redstrike_check_target",
                                           "arguments": {"target": "https://app.acme.test/"}})
        self.assertTrue(ok["result"]["structuredContent"]["allowed"])
        # tighten scope on disk -> the next call is evaluated against the live projection
        s = _scope()
        s["out_of_scope"]["domains"] = ["*.acme.test"]
        s["in_scope"]["domains"] = ["other.test"]
        s["in_scope"]["urls"] = []
        (self.eng / "runtime" / "scope.json").write_text(json.dumps(s), encoding="utf-8")
        nope = _rpc(self.srv, "tools/call", {"name": "redstrike_check_target",
                                             "arguments": {"target": "https://app.acme.test/"}})
        self.assertFalse(nope["result"]["structuredContent"]["allowed"])
        # corrupt the projection -> fail closed
        (self.eng / "runtime" / "scope.json").write_text("{not json", encoding="utf-8")
        gone = _rpc(self.srv, "tools/call", {"name": "redstrike_scope", "arguments": {}})
        self.assertTrue(gone["result"]["isError"])


class TestMcpStdioCli(unittest.TestCase):
    def test_cli_mcp_serve_end_to_end(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _mk_eng(pathlib.Path(d).resolve())
            msgs = [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                 "params": {"protocolVersion": "2025-03-26", "clientInfo": {"name": "ci-agent", "version": "0.1"}}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                 "params": {"name": "redstrike_check_target", "arguments": {"target": "https://admin.acme.test/"}}},
            ]
            stdin = "\n".join(json.dumps(m) for m in msgs) + "\n"
            env = dict(os.environ, PYTHONPATH=str(CLI))
            proc = subprocess.run(
                [sys.executable, "-m", "redstrike_cli", "--repo", str(REPO), "--no-banner", "--no-color",
                 "mcp", "serve", str(eng)],
                input=stdin, capture_output=True, text=True, env=env, timeout=60, check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            lines = [json.loads(x) for x in proc.stdout.splitlines() if x.strip()]
            by_id = {r.get("id"): r for r in lines}
            self.assertEqual(by_id[1]["result"]["protocolVersion"], "2025-03-26")
            self.assertEqual(len(by_id[2]["result"]["tools"]), 8)
            self.assertFalse(by_id[3]["result"]["structuredContent"]["allowed"])
            self.assertEqual(by_id[3]["result"]["structuredContent"]["decision"], "out")
            audit = (eng / "runtime" / "mcp_server_audit.jsonl").read_text(encoding="utf-8")
            self.assertIn("initialize", audit)
            self.assertIn("redstrike_check_target", audit)
            self.assertIn("scope-denied", audit)
            # missing scope -> fail closed exit 2, nothing on stdout
            (eng / "runtime" / "scope.json").unlink()
            proc2 = subprocess.run(
                [sys.executable, "-m", "redstrike_cli", "--repo", str(REPO), "--no-banner", "--no-color",
                 "mcp", "serve", str(eng)],
                input="", capture_output=True, text=True, env=env, timeout=60, check=False,
            )
            self.assertEqual(proc2.returncode, 2)
            self.assertEqual(proc2.stdout, "")
            self.assertIn("missing", proc2.stderr.lower())


if __name__ == "__main__":
    unittest.main()
