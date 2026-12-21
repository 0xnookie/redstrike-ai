#!/usr/bin/env python3
"""P1.4 engine generality tests: live-safe opencode bounded runner, fail-closed codex + agent-sdk."""
import json
import os
import pathlib
import sys
import tempfile
import unittest
import unittest.mock as mock
from types import SimpleNamespace

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))  # cli/

from redstrike_cli import engagement, engines  # noqa: E402
from redstrike_cli.engines import Invocation, agent_sdk, codex, opencode  # noqa: E402


def _scaffold(repo: pathlib.Path):
    (repo / "engagements").mkdir(exist_ok=True)
    fields = engagement.build_fields(client="Acme", authorized_by="sec@acme", domains=["*.a.com"])
    engagement.scaffold(repo, fields, operator="t")
    return fields["engagement"], repo / "engagements" / fields["engagement"]


class TestOpencodeLiveSafe(unittest.TestCase):
    def test_opencode_is_live_safe_and_available(self):
        oc = engines.get_engine("opencode")
        self.assertIsInstance(oc, opencode.OpencodeEngine)
        self.assertTrue(oc.supports_tool_gating)
        self.assertIn("opencode", engines.available())
        self.assertIn("claude-code", engines.available())

    def test_prepare_renders_local_provider_and_builds_bounded_invocation(self):
        with tempfile.TemporaryDirectory() as d:
            repo = pathlib.Path(d)
            eid, eng_dir = _scaffold(repo)
            oc = engines.get_engine("opencode")
            with mock.patch.dict(os.environ, {"OPENCODE_MODEL": "ollama/llama3.2:latest",
                                              "OPENCODE_PROVIDER": "ollama"}, clear=False):
                prep = oc.prepare(eng_dir, repo, sys.executable, mode="autonomous")
                cfg = (eng_dir / "opencode.jsonc").read_text(encoding="utf-8")
                self.assertIn('"ollama"', cfg)
                self.assertIn("http://127.0.0.1:11434/v1", cfg)
                self.assertIn("@ai-sdk/openai-compatible", cfg)
                inv = oc.build_invocation(prep, repo, "go", mode="autonomous", max_turns=7,
                                          max_budget=3.5)
                self.assertEqual(inv.meta["max_turns"], 7)
                self.assertEqual(inv.meta["max_budget"], 3.5)
                self.assertIn("-m", inv.argv)
                self.assertIn("ollama/llama3.2:latest", inv.argv)
                self.assertEqual(inv.argv[1], "run")
                self.assertIn("--auto", inv.argv)
                inv2 = oc.build_invocation(prep, repo, "go", mode="autonomous",
                                           model="opencode/deepseek-v4.1-flash-free")
                self.assertIn("opencode/deepseek-v4.1-flash-free", inv2.argv)
                arts = dict(oc.runtime_artifacts(prep, repo))
                self.assertIn("models", arts)
                # shared scope gate + window are clear on a fresh scaffold
                self.assertEqual(oc.gate(prep), [])

    def test_refuses_remote_local_model_url_fail_closed(self):
        with tempfile.TemporaryDirectory() as d:
            repo = pathlib.Path(d)
            _eid, eng_dir = _scaffold(repo)
            oc = engines.get_engine("opencode")
            with mock.patch.dict(os.environ, {
                "OPENCODE_MODEL": "ollama/llama3.2:latest",
                "OLLAMA_BASE_URL": "http://10.0.0.5:11434",
            }, clear=False):
                with self.assertRaises(ValueError) as cm:
                    oc.prepare(eng_dir, repo, sys.executable, mode="autonomous")
                self.assertIn("non-loopback", str(cm.exception))

    def _prep(self, td: tempfile.TemporaryDirectory):
        eng = pathlib.Path(td.name) / "eng"
        (eng / "runtime").mkdir(parents=True)
        scope = eng / "runtime" / "scope.json"
        scope.write_text(json.dumps({"in_scope": {"domains": ["example.com"]},
                                     "out_of_scope": {}}), encoding="utf-8")
        return eng, SimpleNamespace(scope_json=scope, scope={"authorized_by": "x"},
                                    session_id="sess-1",
                                    approvals_path=eng / "runtime" / "approvals.json")

    def test_bounded_runner_turn_cap(self):
        with tempfile.TemporaryDirectory() as d:
            td = tempfile.TemporaryDirectory()
            self.addCleanup(td.cleanup)
            eng, prep = self._prep(td)
            script = (
                "import json\n"
                "for i in range(8):\n"
                " print(json.dumps({'type':'tool','part':{'type':'tool','id':'t%d'%i,"
                "'cost':0.1,'tokens':{'input':10,'output':5}}}), flush=True)\n"
                "print(json.dumps({'type':'result','subtype':'success','total_cost_usd':0.8,"
                "'result':'done'}), flush=True)\n"
            )
            oc = engines.get_engine("opencode")
            inv = Invocation(argv=[sys.executable, "-c", script],
                             meta={"max_turns": 3, "max_budget": 10.0})
            res = oc.run(prep, eng, inv, mode="autonomous", audit=eng / "runtime" / "autorun.jsonl")
            self.assertEqual(res.rc, 0)                     # bounded stop is not an engine crash
            self.assertEqual(res.summary.stop_reason, "max_turns")
            self.assertEqual(res.summary.subtype, "error_max_turns")
            self.assertEqual(res.summary.tool_calls, 3)
            self.assertGreaterEqual(res.summary.cost_usd, 0.29)
            self.assertTrue((eng / "runtime" / "autorun.jsonl").is_file())

    def test_bounded_runner_budget_cap(self):
        with tempfile.TemporaryDirectory() as d:
            td = tempfile.TemporaryDirectory()
            self.addCleanup(td.cleanup)
            eng, prep = self._prep(td)
            script = (
                "import json\n"
                "for i in range(6):\n"
                " print(json.dumps({'type':'tool','part':{'type':'tool','id':'b%d'%i,"
                "'cost':0.6}}), flush=True)\n"
            )
            oc = engines.get_engine("opencode")
            inv = Invocation(argv=[sys.executable, "-c", script],
                             meta={"max_turns": 100, "max_budget": 1.0})
            res = oc.run(prep, eng, inv, mode="autonomous", audit=eng / "runtime" / "autorun.jsonl")
            self.assertEqual(res.rc, 0)
            self.assertEqual(res.summary.stop_reason, "max_budget")
            self.assertEqual(res.summary.subtype, "error_max_budget")
            self.assertLessEqual(res.summary.tool_calls, 2)

    def test_bounded_runner_parses_normal_result(self):
        with tempfile.TemporaryDirectory() as d:
            td = tempfile.TemporaryDirectory()
            self.addCleanup(td.cleanup)
            eng, prep = self._prep(td)
            script = (
                "import json\n"
                "print(json.dumps({'type':'tool','part':{'type':'tool','id':'n1'}}), flush=True)\n"
                "print(json.dumps({'type':'step_finish','part':{'type':'step-finish','id':'s1',"
                "'cost':0.12,'tokens':{'input':100,'output':20}}}), flush=True)\n"
                "print(json.dumps({'type':'result','subtype':'success','total_cost_usd':0.12,"
                "'num_turns':1,'result':'finished'}), flush=True)\n"
            )
            oc = engines.get_engine("opencode")
            inv = Invocation(argv=[sys.executable, "-c", script],
                             meta={"max_turns": 20, "max_budget": 10.0})
            res = oc.run(prep, eng, inv, mode="autonomous", audit=eng / "runtime" / "autorun.jsonl")
            self.assertEqual(res.rc, 0)
            self.assertEqual(res.summary.subtype, "success")
            self.assertEqual(res.summary.stop_reason, "end_turn")
            self.assertEqual(res.summary.tool_calls, 1)
            self.assertEqual(res.summary.tokens_in, 100)
            self.assertEqual(res.summary.tokens_out, 20)
            self.assertAlmostEqual(res.summary.cost_usd, 0.12)
            self.assertEqual(res.summary.result_text, "finished")

    def test_missing_binary_fails_closed_rc127(self):
        with tempfile.TemporaryDirectory() as d:
            td = tempfile.TemporaryDirectory()
            self.addCleanup(td.cleanup)
            eng, prep = self._prep(td)
            oc = engines.get_engine("opencode")
            inv = Invocation(argv=["definitely-not-real-opencode-xyz"], meta={"max_turns": 5,
                                                                              "max_budget": 1.0})
            res = oc.run(prep, eng, inv, mode="autonomous", audit=eng / "runtime" / "autorun.jsonl")
            self.assertEqual(res.rc, 127)

    def test_apply_event_counts_unique_ids_and_tokens(self):
        from redstrike_cli.autorun import RunSummary
        s, st = RunSummary(), {}
        opencode.apply_opencode_event({"type": "tool", "part": {"type": "tool", "id": "x"}}, s, st)
        opencode.apply_opencode_event({"type": "tool", "part": {"type": "tool", "id": "x"}}, s, st)
        self.assertEqual(s.tool_calls, 1)
        opencode.apply_opencode_event({"type": "step_finish", "part": {
            "type": "step-finish", "id": "step1", "cost": 0.25,
            "tokens": {"input": 50, "output": 11}}}, s, st)
        self.assertEqual(s.num_turns, 1)
        self.assertAlmostEqual(s.cost_usd, 0.25)
        self.assertEqual((s.tokens_in, s.tokens_out), (50, 11))
        opencode.apply_opencode_event({"type": "result", "subtype": "success",
                                       "result": "ok", "total_cost_usd": 0.25}, s, st)
        self.assertEqual(s.subtype, "success")
        self.assertEqual(s.result_text, "ok")


class TestCodexAdapterFailClosed(unittest.TestCase):
    def test_refused_live_but_implemented_lab_adapter(self):
        with self.assertRaises(RuntimeError):
            engines.get_engine("codex")
        eng = engines.get_engine("codex", allow_ungated=True)
        self.assertIsInstance(eng, codex.CodexEngine)
        self.assertFalse(eng.supports_tool_gating)
        self.assertNotIn("codex", engines.available())

    def test_prepare_gate_build_invocation_and_artifacts(self):
        with tempfile.TemporaryDirectory() as d:
            repo = pathlib.Path(d)
            _eid, eng_dir = _scaffold(repo)
            eng = engines.get_engine("codex", allow_ungated=True)
            prep = eng.prepare(eng_dir, repo, sys.executable, mode="autonomous")
            self.assertTrue((eng_dir / "AGENTS.md").is_file())
            self.assertIn("REDSTRIPE-LAB-GATED", (eng_dir / "AGENTS.md").read_text(encoding="utf-8"))
            self.assertTrue((eng_dir / ".codex-home" / "config.toml").is_file())
            policy = json.loads((eng_dir / "runtime" / "codex-policy.json").read_text(encoding="utf-8"))
            self.assertTrue(policy["fail_closed"])
            self.assertFalse(policy["live_eligible"])
            self.assertEqual(eng.gate(prep), [])
            arts = dict(eng.runtime_artifacts(prep, repo))
            self.assertIn("codex policy", arts)
            self.assertIn("fail-closed", arts["gating"].lower())
            inv = eng.build_invocation(prep, repo, "go", mode="autonomous", model="gpt-5.5",
                                       max_turns=8, max_budget=2.0)
            self.assertEqual(inv.argv[1], "exec")
            self.assertIn("--json", inv.argv)
            self.assertIn("gpt-5.5", inv.argv)
            self.assertTrue(inv.meta["fail_closed"])
            self.assertFalse(inv.meta["gating_parity"])
            env = eng._gate_env(prep, eng_dir, "autonomous")
            self.assertEqual(pathlib.Path(env["CODEX_HOME"]).resolve(),
                             (eng_dir / ".codex-home").resolve())

    def test_direct_run_without_scope_fails_closed(self):
        with tempfile.TemporaryDirectory() as d:
            eng_dir = pathlib.Path(d) / "eng"
            (eng_dir / "runtime").mkdir(parents=True)
            prep = SimpleNamespace(scope_json=eng_dir / "runtime" / "scope.json",
                                   scope={}, session_id="s")
            eng = engines.get_engine("codex", allow_ungated=True)
            inv = Invocation(argv=[sys.executable, "-c", "print('SHOULD NOT RUN')"])
            res = eng.run(prep, eng_dir, inv, mode="autonomous")
            self.assertEqual(res.rc, 2)
            self.assertEqual(res.summary.subtype, "error_scope_missing")


class TestAgentSDKAdapterFailClosed(unittest.TestCase):
    def _scope_file(self, td_name):
        eng = pathlib.Path(td_name) / "eng"
        (eng / "runtime").mkdir(parents=True)
        scope = eng / "runtime" / "scope.json"
        scope.write_text(json.dumps({
            "in_scope": {"domains": ["example.com", "*.example.com"], "urls": [], "cidrs": []},
            "out_of_scope": {"domains": ["evil.test"], "cidrs": []},
        }), encoding="utf-8")
        return eng, scope

    def test_refused_live_but_interceptor_fail_closed(self):
        with self.assertRaises(RuntimeError):
            engines.get_engine("agent-sdk")
        eng = engines.get_engine("agent-sdk", allow_ungated=True)
        self.assertIsInstance(eng, agent_sdk.AgentSDKEngine)
        self.assertFalse(eng.supports_tool_gating)
        self.assertNotIn("agent-sdk", engines.available())
        with tempfile.TemporaryDirectory() as d:
            eng_dir, scope = self._scope_file(d)
            ic = agent_sdk.ScopeInterceptor(scope, defer=True)
            self.assertEqual(ic.evaluate("WebFetch", {"url": "https://api.example.com/x"})["decision"],
                             "pass")
            self.assertEqual(ic.evaluate("WebFetch", {"url": "https://evil.test/x"})["decision"],
                             "deny")
            self.assertEqual(ic.evaluate("WebFetch", {"url": "https://unknown.org/x"})["decision"],
                             "deny")
            self.assertEqual(ic.evaluate("SomeFutureTool", {"x": 1})["decision"], "deny")
            self.assertEqual(ic.evaluate("Write", {"file_path": str(scope)})["decision"], "deny")
            self.assertFalse(ic.allows("Bash", {"command": "curl https://evil.test/"}))
            # missing scope record fails closed
            missing = agent_sdk.gate_tool_call(eng_dir / "runtime" / "nope.json",
                                               "WebFetch", {"url": "https://example.com"})
            self.assertEqual(missing["decision"], "deny")
            # unreadable scope JSON fails closed
            bad = eng_dir / "runtime" / "bad.json"
            bad.write_text("{not json", encoding="utf-8")
            self.assertEqual(agent_sdk.gate_tool_call(bad, "WebFetch",
                                                       {"url": "https://example.com"})["decision"],
                             "deny")

    def test_prepare_gate_build_and_run_fail_closed(self):
        with tempfile.TemporaryDirectory() as d:
            repo = pathlib.Path(d)
            _eid, eng_dir = _scaffold(repo)
            eng = engines.get_engine("agent-sdk", allow_ungated=True)
            prep = eng.prepare(eng_dir, repo, sys.executable, mode="autonomous")
            self.assertTrue((eng_dir / ".agent-sdk" / "config.json").is_file())
            self.assertTrue((eng_dir / "AGENTS.md").is_file())
            cfg = json.loads((eng_dir / ".agent-sdk" / "config.json").read_text(encoding="utf-8"))
            self.assertTrue(cfg["fail_closed"])
            self.assertFalse(cfg["supports_tool_gating"])
            self.assertEqual(eng.gate(prep), [])
            arts = dict(eng.runtime_artifacts(prep, repo))
            self.assertIn("agent-sdk config", arts)
            inv = eng.build_invocation(prep, repo, "go", mode="autonomous", model="claude-opus-5-5",
                                       max_turns=9, max_budget=4.0)
            self.assertIn("redstrike_cli.engines.agent_sdk_runner", inv.argv)
            self.assertIn("--scope", inv.argv)
            self.assertIn("claude-opus-5-5", inv.argv)
            self.assertTrue(inv.meta["fail_closed"])
            # invoke the adapter for real: runner is fail-closed (no ungated loop starts)
            res = eng.run(prep, eng_dir, inv, mode="autonomous",
                          audit=eng_dir / "runtime" / "autorun.jsonl")
            self.assertEqual(res.rc, 2)
            self.assertEqual(res.summary.subtype, "error")
            self.assertTrue((eng_dir / "runtime" / "autorun.jsonl").is_file())

    def test_runner_direct_missing_scope_fails_closed(self):
        from redstrike_cli.engines import agent_sdk_runner
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(agent_sdk_runner.main(["--scope", str(pathlib.Path(d) / "no.json")]), 2)


if __name__ == "__main__":
    unittest.main()
