#!/usr/bin/env python3
"""Fresh-context loop integration: fresh-context handoff, auto threshold reseed, state-store prior knowledge."""
import json
import os
import pathlib
import sys
import tempfile
import unittest
import unittest.mock as mock
from types import SimpleNamespace

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))  # cli/

from redstrike_cli import autorun, engines, runloop, state_store  # noqa: E402
from redstrike_cli import __main__ as M  # noqa: E402


class _CtxEngine:
    def __init__(self, legs):
        self.legs = list(legs)
        self.calls = []       # (session_id, resume, model, tokens)
        self.run_count = 0

    def build_invocation(self, prep, repo, prompt, *, mode="autonomous", allow=None,
                         max_turns=200, max_budget=20.0, resume=False, model=None):
        self.calls.append({"session_id": getattr(prep, "session_id", None), "resume": bool(resume),
                           "model": model, "prompt": prompt, "budget": max_budget})
        return SimpleNamespace(argv=["fake"], allowed=[])

    def run(self, prep, eng_dir, inv, *, mode="autonomous", audit=None):
        leg = self.legs[min(self.run_count, len(self.legs) - 1)]
        self.run_count += 1
        if leg.get("side_effect"):
            leg["side_effect"](pathlib.Path(eng_dir))
        s = autorun.RunSummary(cost_usd=leg.get("cost", 0.1), tool_calls=leg.get("tool_calls", 5),
                               tokens_in=leg.get("tokens_in", 0), tokens_out=leg.get("tokens_out", 0))
        return engines.RunResult(rc=leg.get("rc", 0), summary=s,
                                 started="2026-01-01T00:00:00Z", ended="2026-01-01T00:05:00Z")


class _Eng:
    def __enter__(self):
        self._td = tempfile.TemporaryDirectory()
        self.dir = pathlib.Path(self._td.name) / "acme-eng"
        (self.dir / "runtime").mkdir(parents=True)
        (self.dir / "runtime" / "scope.json").write_text(json.dumps({
            "engagement": "acme-eng", "in_scope": {"domains": ["*.acme.com"], "cidrs": [], "urls": []},
        }), encoding="utf-8")
        self.write_ledger(0)
        return self.dir

    def write_ledger(self, n):
        (self.dir / "coverage_ledger.json").write_text(json.dumps({"categories": [
            {"id": "xss", "status": "pending", "findings_count": n}]}), encoding="utf-8")

    def __exit__(self, *a):
        self._td.cleanup()


def _prep():
    return SimpleNamespace(engagement_id="acme-eng", session_id="sess-original", scope={})


def _drive(engine, eng, prep, **kw):
    base = dict(first_prompt="GO", extra_allow=[], max_turns=50, max_budget_usd=100.0,
                first_resume=False, audit=eng / "runtime" / "autorun.jsonl",
                engagement_id="acme-eng", emit=lambda _l: None, sleep=lambda _s: None)
    base.update(kw)
    return runloop.drive(engine, prep, pathlib.Path("/repo"), eng, **base)


class TestFreshContextDispatch(unittest.TestCase):
    def test_fresh_mode_new_session_handoff_every_leg(self):
        with _Eng() as eng:
            n = {"i": 0}

            def advance(e):
                n["i"] += 1
                # write via helper logic inline
                (e / "coverage_ledger.json").write_text(json.dumps(
                    {"categories": [{"id": "xss", "status": "pending", "findings_count": n["i"]}]}),
                    encoding="utf-8")

            def done(e):
                (e / "coverage_ledger.json").write_text(json.dumps(
                    {"categories": [{"id": "xss", "status": "attempted", "findings_count": 1}]}),
                    encoding="utf-8")

            prep = _prep()
            engine = _CtxEngine([
                {"side_effect": advance}, {"side_effect": advance}, {"side_effect": done},
            ])
            res = _drive(engine, eng, prep, context_mode="fresh",
                         gate_verify=lambda repo, e: 0 if e.joinpath("coverage_ledger.json").read_text(
                             encoding="utf-8").find('"attempted"') >= 0 else 2)
            self.assertEqual(res.reason, runloop.DONE)
            self.assertEqual(res.invocations, 3)
            sess = [c["session_id"] for c in engine.calls]
            self.assertEqual(len(set(sess)), 3)                   # a NEW session every leg
            self.assertNotIn("sess-original", sess)
            self.assertTrue(all(c["resume"] is False for c in engine.calls))
            self.assertTrue(all("FRESH CONTEXT HANDOFF" in c["prompt"] for c in engine.calls))
            self.assertTrue(all("runtime/handoff.json" in c["prompt"] for c in engine.calls))
            # handoff files exist and carry the latest leg context
            hdoc = json.loads((eng / "runtime" / "handoff.json").read_text(encoding="utf-8"))
            self.assertEqual(hdoc["context"]["mode"], "fresh")
            self.assertEqual(hdoc["context"]["leg"], 3)
            self.assertTrue(hdoc["context"]["fresh"])
            self.assertTrue((eng / "runtime" / "handoff.md").is_file())
            pdoc = json.loads((eng / "runtime" / "context_policy.json").read_text(encoding="utf-8"))
            self.assertEqual(pdoc["policy"]["mode"], "fresh")
            # session.json reflects the fresh session id (last one)
            stored = json.loads((eng / "runtime" / "session.json").read_text(encoding="utf-8"))
            self.assertEqual(stored["session_id"], sess[-1])

    def test_auto_mode_reseeds_after_reset_every_legs(self):
        with _Eng() as eng:
            n = {"i": 0}

            def advance(e):
                n["i"] += 1
                (e / "coverage_ledger.json").write_text(json.dumps(
                    {"categories": [{"id": "xss", "status": "pending", "findings_count": n["i"]}]}),
                    encoding="utf-8")

            prep = _prep()
            engine = _CtxEngine([{"side_effect": advance}])
            with mock.patch.dict(os.environ, {"REDSTRIKE_MAX_INVOCATIONS": "4"}):
                res = _drive(engine, eng, prep, context_mode="auto", context_reset_every=2,
                             gate_verify=lambda repo, e: 2)
            self.assertEqual(res.reason, runloop.MAX_INVOCATIONS)
            # leg1 fresh initial (orig session? prepare gave sess-original; no reseed -> resume False)
            # leg2 resume same session; after 2 legs on session -> leg3 fresh new session;
            # leg4 resume that new session (1 leg on it).
            s = [c["session_id"] for c in engine.calls]
            self.assertEqual([c["resume"] for c in engine.calls], [False, True, False, True])
            self.assertEqual(s[0], "sess-original")
            self.assertEqual(s[1], "sess-original")
            self.assertNotEqual(s[2], "sess-original")
            self.assertEqual(s[3], s[2])
            self.assertNotIn("FRESH CONTEXT HANDOFF", engine.calls[0]["prompt"])
            self.assertNotIn("FRESH CONTEXT HANDOFF", engine.calls[1]["prompt"])
            self.assertIn("FRESH CONTEXT HANDOFF", engine.calls[2]["prompt"])
            self.assertIn("fresh", engine.calls[2]["prompt"].lower())

    def test_auto_mode_token_threshold_reseed(self):
        with _Eng() as eng:
            n = {"i": 0}

            def advance(e):
                n["i"] += 1
                (e / "coverage_ledger.json").write_text(json.dumps(
                    {"categories": [{"id": "xss", "status": "pending", "findings_count": n["i"]}]}),
                    encoding="utf-8")

            prep = _prep()
            engine = _CtxEngine([
                {"side_effect": advance, "tokens_in": 600, "tokens_out": 100},
                {"side_effect": advance, "tokens_in": 200},
                {"side_effect": advance},
            ])
            with mock.patch.dict(os.environ, {"REDSTRIKE_MAX_INVOCATIONS": "3"}):
                res = _drive(engine, eng, prep, context_mode="auto",
                             context_token_threshold=500, gate_verify=lambda repo, e: 2)
            self.assertEqual(res.reason, runloop.MAX_INVOCATIONS)
            self.assertEqual([c["resume"] for c in engine.calls], [False, False, True])
            # leg1 tokens 700 >= 500 -> leg2 is fresh; leg2 200 tokens cumulative 200 -> leg3 resumes
            self.assertIn("FRESH CONTEXT HANDOFF", engine.calls[1]["prompt"])
            self.assertNotIn("FRESH CONTEXT HANDOFF", engine.calls[2]["prompt"])

    def test_legacy_resume_mode_prompt_unchanged_and_handoff_written(self):
        with _Eng() as eng:
            def done(e):
                (e / "coverage_ledger.json").write_text(json.dumps(
                    {"categories": [{"id": "xss", "status": "attempted", "findings_count": 1}]}),
                    encoding="utf-8")
            prep = _prep()
            engine = _CtxEngine([{"side_effect": done}])
            res = _drive(engine, eng, prep, gate_verify=lambda repo, e: 0)
            self.assertEqual(res.reason, runloop.DONE)
            self.assertEqual(engine.calls[0]["prompt"], "GO")       # unchanged in resume mode
            self.assertEqual(engine.calls[0]["session_id"], "sess-original")
            self.assertEqual(engine.calls[0]["resume"], False)
            self.assertTrue((eng / "runtime" / "handoff.json").is_file())


class _PoolCtxEngine:
    def __init__(self, on_third_call):
        self.lock = __import__("threading").Lock()
        self.calls = []
        self.n = 0
        self.on_third_call = on_third_call

    def build_invocation(self, prep, repo, prompt, *, mode="autonomous", allow=None,
                         max_turns=200, max_budget=20.0, resume=False, model=None):
        with self.lock:
            self.calls.append({"session_id": getattr(prep, "session_id", None),
                               "resume": bool(resume), "model": model, "prompt": prompt})
        return SimpleNamespace(argv=["fake"], allowed=[])

    def run(self, prep, eng_dir, inv, *, mode="autonomous", audit=None):
        with self.lock:
            self.n += 1
            n = self.n
        if n >= 3:
            self.on_third_call(pathlib.Path(eng_dir))
        s = autorun.RunSummary(cost_usd=0.1, tool_calls=5)
        return engines.RunResult(rc=0, summary=s, started="2026-01-01T00:00:00Z",
                                 ended="2026-01-01T00:05:00Z")


class TestPoolFreshContext(unittest.TestCase):
    def test_fresh_mode_reseeds_every_shard_wave(self):
        with _Eng() as eng:
            def drain(e):
                (e / "coverage_ledger.json").write_text(json.dumps(
                    {"categories": [{"id": "xss", "status": "attempted", "findings_count": 1}]}),
                    encoding="utf-8")
            engine = _PoolCtxEngine(drain)
            prep = _prep()
            res = runloop.drive_pool(
                engine, prep, pathlib.Path("/repo"), eng, first_prompt="GO", extra_allow=[],
                max_turns=50, max_budget_usd=20.0, first_resume=False,
                audit=eng / "runtime" / "autorun.jsonl", engagement_id="acme-eng",
                shard_models="A,B", gate_verify=lambda repo, e: 0, emit=lambda _l: None,
                sleep=lambda _s: None, context_mode="fresh")
            self.assertEqual(res.reason, runloop.DONE)
            self.assertEqual(len(engine.calls), 4)                     # 2 waves x 2 shards
            sess = [c["session_id"] for c in engine.calls]
            self.assertEqual(len(set(sess)), 4)                        # new session per wave/shard
            self.assertTrue(all(c["resume"] is False for c in engine.calls))
            self.assertTrue(all("FRESH CONTEXT HANDOFF" in c["prompt"] for c in engine.calls))
            hdoc = json.loads((eng / "runtime" / "handoff.json").read_text(encoding="utf-8"))
            self.assertEqual(hdoc["context"]["mode"], "fresh")


class TestStateDbIntegration(unittest.TestCase):
    def test_prior_knowledge_in_handoff_and_close_sync(self):
        with tempfile.TemporaryDirectory() as d:
            db = pathlib.Path(d) / "shared.sqlite3"
            old = pathlib.Path(d) / "old-eng"
            (old / "runtime").mkdir(parents=True)
            (old / "runtime" / "scope.json").write_text(json.dumps(
                {"in_scope": {"domains": ["*.acme.com"], "cidrs": [], "urls": []}}), encoding="utf-8")
            (old / "findings.json").write_text(json.dumps([
                {"id": "RS-OLD", "title": "Old XSS", "severity": "high", "status": "verified",
                 "asset": "https://app.acme.com/x", "category": {"cwe": "CWE-79"}}]), encoding="utf-8")
            state_store.sync_engagement(old, db_path=db)

            with _Eng() as eng:
                def done(e):
                    (e / "findings.json").write_text(json.dumps([
                        {"id": "RS-NEW", "title": "New SSRF", "severity": "medium", "status": "verified",
                         "asset": "https://api.acme.com/f", "category": {"cwe": "CWE-918"}}]),
                        encoding="utf-8")
                    (e / "coverage_ledger.json").write_text(json.dumps(
                        {"categories": [{"id": "xss", "status": "attempted", "findings_count": 1}]}),
                        encoding="utf-8")

                engine = _CtxEngine([{"side_effect": done}])
                res = _drive(engine, eng, _prep(), context_mode="fresh", state_db=str(db),
                             gate_verify=lambda repo, e: 0)
                self.assertEqual(res.reason, runloop.DONE)
                hdoc = json.loads((eng / "runtime" / "handoff.json").read_text(encoding="utf-8"))
                prior = hdoc.get("prior_knowledge") or []
                self.assertEqual(len(prior), 1)
                self.assertEqual(prior[0]["engagement_id"], "old-eng")
                self.assertEqual(prior[0]["finding_id"], "RS-OLD")
                self.assertIn("Prior cross-engagement knowledge",
                              (eng / "runtime" / "handoff.md").read_text(encoding="utf-8"))
                # close-time sync persisted acme-eng's new finding
                lk = state_store.lookup_target("api.acme.com", db_path=db)
                self.assertIn("acme-eng", [e["engagement_id"] for e in lk["engagements"]])
                self.assertTrue(any(f["finding_id"] == "RS-NEW" for f in lk["findings"]))


class TestStateCliAndParser(unittest.TestCase):
    def test_parser_accepts_p13_flags(self):
        a = M.build_parser().parse_args([
            "run", "eng", "--context-mode", "auto", "--context-token-threshold", "1000",
            "--context-reset-every", "3", "--state-db", "/tmp/state.sqlite3"])
        self.assertEqual((a.context_mode, a.context_token_threshold, a.context_reset_every,
                          a.state_db), ("auto", 1000, 3, "/tmp/state.sqlite3"))
        s = M.build_parser().parse_args(["state", "lookup", "app.acme.com", "--db", "/tmp/x.db", "--json"])
        self.assertEqual((s.action, s.target, s.db, s.as_json),
                         ("lookup", "app.acme.com", "/tmp/x.db", True))

    def test_cmd_state_sync_lookup(self):
        with tempfile.TemporaryDirectory() as d:
            repo = pathlib.Path(d)
            (repo / "engagements").mkdir()
            eng = repo / "engagements" / "acme-2026-12"
            (eng / "runtime").mkdir(parents=True)
            (eng / "runtime" / "scope.json").write_text(json.dumps(
                {"in_scope": {"domains": ["*.acme.com"], "cidrs": [], "urls": []}}), encoding="utf-8")
            (eng / "findings.json").write_text(json.dumps([
                {"id": "RS-1", "title": "t", "severity": "low", "status": "verified",
                 "asset": "https://app.acme.com/x"}]), encoding="utf-8")
            db = pathlib.Path(d) / "s.db"
            import contextlib
            import io
            with contextlib.redirect_stdout(io.StringIO()) as buf:
                rc = M.cmd_state(SimpleNamespace(action="sync", target="acme-2026-12",
                                                 db=str(db), as_json=True), repo)
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(buf.getvalue())["findings"], 1)
            with contextlib.redirect_stdout(io.StringIO()) as buf2:
                rc2 = M.cmd_state(SimpleNamespace(action="lookup", target="app.acme.com",
                                                  db=str(db), as_json=True), repo)
            self.assertEqual(rc2, 0)
            self.assertEqual(len(json.loads(buf2.getvalue())["findings"]), 1)


if __name__ == "__main__":
    unittest.main()
