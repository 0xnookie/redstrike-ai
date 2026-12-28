#!/usr/bin/env python3
"""Kill-chain recorder tests: phase ordering + validation, secret redaction on disk, append-only
jsonl roundtrip, summary shape, and best-effort objective-DAG projection (kill-chain nodes chained by
prereq edges, link_evidence, bounded RevisionConflict retry, idempotent backfill), plus the scope.yaml
CLI refusal. Stdlib only; run AS A SCRIPT (python scripts/tests/test_kill_chain.py)."""
import pathlib
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
sys.path.insert(0, str(SCRIPTS))

import kill_chain as kc  # noqa: E402
import objective_dag as od  # noqa: E402


class TestKillChain(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.eng = pathlib.Path(self._tmp.name)

    def _scope(self):
        (self.eng / "scope.yaml").write_text("engagement: lab\n", encoding="utf-8")

    def _kc_nodes(self):
        doc = od.load_graph(self.eng, strict=False)
        return {nid: n for nid, n in (doc.get("nodes") or {}).items()
                if isinstance(n, dict) and n.get("kind") == "kill-chain"}

    # 1 -----------------------------------------------------------------
    def test_phases_and_phase_index_ordering(self):
        self.assertEqual(kc.PHASES[0], "recon")
        self.assertEqual(kc.PHASES[-1], "impact")
        self.assertEqual(len(kc.PHASES), 12)
        self.assertEqual(kc.phase_index("recon"), 0)
        self.assertEqual(kc.phase_index("lateral-movement"), 7)
        self.assertEqual(kc.phase_index("impact"), 11)
        # ordering is monotonic and matches the tuple
        self.assertEqual([kc.phase_index(p) for p in kc.PHASES], list(range(len(kc.PHASES))))
        with self.assertRaises(ValueError):
            kc.phase_index("totally-not-a-phase")

    # 2 -----------------------------------------------------------------
    def test_unknown_phase_rejected_and_not_recorded(self):
        with self.assertRaises(ValueError):
            kc.record_step(self.eng, phase="pivoting", technique="x", host="h1", dag=False)
        # nothing was written to the log
        self.assertFalse(kc.chain_path(self.eng).exists())
        self.assertEqual(kc.load_steps(self.eng), [])

    # 3 -----------------------------------------------------------------
    def test_record_load_roundtrip_is_append_only(self):
        kc.record_step(self.eng, phase="recon", technique="nmap -sV", host="h1", dag=False)
        after_one = kc.chain_path(self.eng).read_bytes()
        kc.record_step(self.eng, phase="initial-access", technique="phish", host="h1",
                       status="success", dag=False)
        kc.record_step(self.eng, phase="execution", technique="macro", host="h2", dag=False)
        steps = kc.load_steps(self.eng)
        self.assertEqual(len(steps), 3)
        self.assertEqual([s["phase"] for s in steps],
                         ["recon", "initial-access", "execution"])
        self.assertEqual(steps[0]["phase_index"], 0)
        self.assertEqual(steps[1]["status"], "success")
        # append-only: the first line's bytes are an unchanged prefix of the grown file
        grown = kc.chain_path(self.eng).read_bytes()
        self.assertTrue(grown.startswith(after_one))
        self.assertGreater(len(grown), len(after_one))

    # 4 -----------------------------------------------------------------
    def test_secrets_are_redacted_before_hitting_disk(self):
        kc.record_step(
            self.eng, phase="credential-access",
            technique="dumped creds password=hunter2 and token=sk-ABCDEF0123456789abcdef",
            host="dc01.corp.local",
            note=("aws key AKIAIOSFODNN7EXAMPLE sha=deadbeefdeadbeefdeadbeefdeadbeef1234 "
                  "Authorization: Bearer eyJhbGciOi.JsdWInaWQ.Z2hqa2xtbg"),
            dag=False)
        raw = kc.chain_path(self.eng).read_bytes()
        for secret in (b"hunter2", b"sk-ABCDEF0123456789abcdef", b"AKIAIOSFODNN7EXAMPLE",
                       b"deadbeefdeadbeefdeadbeefdeadbeef1234", b"eyJhbGciOi.JsdWInaWQ.Z2hqa2xtbg"):
            self.assertNotIn(secret, raw, f"unredacted secret leaked to disk: {secret!r}")
        self.assertIn(b"[REDACTED]", raw)
        # a plain hostname is NOT over-redacted
        step = kc.load_steps(self.eng)[0]
        self.assertEqual(step["host"], "dc01.corp.local")

    # 5 -----------------------------------------------------------------
    def test_summary_shape_and_values(self):
        kc.record_step(self.eng, phase="recon", technique="nmap", host="h1", dag=False)
        kc.record_step(self.eng, phase="recon", technique="dns", host="h2", dag=False)
        kc.record_step(self.eng, phase="lateral-movement", technique="psexec", host="h2",
                       status="success", dag=False)
        sm = kc.summary(self.eng)
        self.assertEqual(set(sm), {"phases_reached", "step_count", "by_phase", "hosts", "latest"})
        self.assertEqual(sm["step_count"], 3)
        self.assertEqual(sm["by_phase"], {"recon": 2, "lateral-movement": 1})
        # phases_reached is in fixed ATT&CK order, not insertion/alpha order
        self.assertEqual(sm["phases_reached"], ["recon", "lateral-movement"])
        self.assertEqual(sm["hosts"], ["h1", "h2"])
        self.assertEqual(sm["latest"]["phase"], "lateral-movement")

    # 6 -----------------------------------------------------------------
    def test_dag_projection_chains_nodes_and_links_evidence(self):
        (self.eng / "evidence").mkdir()
        ev = "evidence/proof.txt"
        (self.eng / ev).write_text("HTTP/1.1 200 OK\nproof\n", encoding="utf-8")
        r1 = kc.record_step(self.eng, phase="initial-access", technique="phish", host="h1", dag=True)
        r2 = kc.record_step(self.eng, phase="privilege-escalation", technique="sudo", host="h1",
                            evidence_ref=ev, dag=True)
        self.assertTrue(r1["dag"]["ok"])
        self.assertTrue(r2["dag"]["ok"])
        nodes = self._kc_nodes()
        self.assertEqual(len(nodes), 2)
        n1, n2 = r1["dag"]["node_id"], r2["dag"]["node_id"]
        self.assertIn(n1, nodes)
        self.assertIn(n2, nodes)
        # every projected node is kind="kill-chain"
        for n in nodes.values():
            self.assertEqual(n["kind"], "kill-chain")
        # consecutive steps are chained: step 2 requires step 1
        self.assertEqual(nodes[n2].get("requires"), [n1])
        self.assertEqual(nodes[n1].get("requires") or [], [])
        # evidence linked onto the node when evidence_ref given
        self.assertTrue(r2["dag"]["linked"])
        self.assertIn(ev, nodes[n2].get("evidence_refs") or [])
        # the resulting objective graph still validates cleanly (kind accepted, no corruption)
        self.assertEqual(od.validate_graph(od.load_graph(self.eng, strict=False), self.eng), [])

    # 7 -----------------------------------------------------------------
    def test_dag_revision_conflict_is_retried_then_succeeds(self):
        real_add = kc._dag.add_node
        calls = {"n": 0}

        def flaky_add(*a, **kw):
            calls["n"] += 1
            if calls["n"] == 1:
                raise kc._dag.RevisionConflict("simulated concurrent writer")
            return real_add(*a, **kw)

        kc._dag.add_node = flaky_add
        try:
            res = kc.record_step(self.eng, phase="recon", technique="nmap", host="h1", dag=True)
        finally:
            kc._dag.add_node = real_add
        self.assertGreaterEqual(calls["n"], 2, "the first conflict must be retried")
        self.assertTrue(res["dag"]["ok"])
        node = od.get_node(self.eng, res["dag"]["node_id"])
        self.assertIsNotNone(node)
        self.assertEqual(node["kind"], "kill-chain")

    # 8 -----------------------------------------------------------------
    def test_dag_false_skips_projection_but_writes_jsonl(self):
        res = kc.record_step(self.eng, phase="recon", technique="nmap", host="h1", dag=False)
        self.assertFalse(res["dag"]["enabled"])
        self.assertEqual(len(kc.load_steps(self.eng)), 1)
        # no objective DAG was created, and no kill-chain nodes exist
        self.assertFalse((self.eng / "runtime" / "objective_dag.json").exists())
        self.assertEqual(self._kc_nodes(), {})

    # 9 -----------------------------------------------------------------
    def test_to_dag_is_idempotent(self):
        for ph in ("recon", "execution", "lateral-movement"):
            kc.record_step(self.eng, phase=ph, technique="t-" + ph, host="h1", dag=False)
        first = kc.to_dag(self.eng)
        self.assertEqual(first["created"], 3)
        count_after_first = len(self._kc_nodes())
        second = kc.to_dag(self.eng)
        self.assertEqual(second["created"], 0)
        self.assertEqual(second["skipped"], 3)
        # running it again did not duplicate any node
        self.assertEqual(len(self._kc_nodes()), count_after_first)
        self.assertEqual(count_after_first, 3)
        # consecutive chaining held across the backfill
        nodes = self._kc_nodes()
        self.assertEqual(nodes["KC-0002"].get("requires"), ["KC-0001"])
        self.assertEqual(nodes["KC-0003"].get("requires"), ["KC-0002"])

    # 10 ----------------------------------------------------------------
    def test_projection_failure_is_best_effort_and_noted(self):
        # (a) a raising add_node must not lose the jsonl and must surface the error in the result
        real_add = kc._dag.add_node

        def boom(*a, **kw):
            raise kc._dag.DagError("simulated projection failure")

        kc._dag.add_node = boom
        try:
            res = kc.record_step(self.eng, phase="recon", technique="nmap", host="h1", dag=True)
        finally:
            kc._dag.add_node = real_add
        self.assertEqual(len(kc.load_steps(self.eng)), 1)  # jsonl still written
        self.assertTrue(res["dag"]["enabled"])
        self.assertFalse(res["dag"]["ok"])
        self.assertIn("simulated projection failure", res["dag"]["error"])

        # (b) objective_dag unavailable entirely -> still records, notes it
        real_mod = kc._dag
        kc._dag = None
        try:
            res2 = kc.record_step(self.eng, phase="execution", technique="x", host="h1", dag=True)
        finally:
            kc._dag = real_mod
        self.assertEqual(len(kc.load_steps(self.eng)), 2)
        self.assertFalse(res2["dag"]["enabled"])
        self.assertIn("unavailable", res2["dag"]["reason"])

    # 11 ----------------------------------------------------------------
    def test_main_refuses_without_scope_yaml(self):
        # no scope.yaml => rc 2 for every subcommand
        self.assertEqual(kc.main(["summary", "--engagement", str(self.eng)]), 2)
        self.assertEqual(kc.main(["record", "--engagement", str(self.eng),
                                  "--phase", "recon", "--technique", "nmap", "--host", "h1"]), 2)
        self.assertFalse(kc.chain_path(self.eng).exists())  # refusal happened before any write

    # 12 ----------------------------------------------------------------
    def test_main_missing_engagement_dir_is_handled(self):
        missing = self.eng / "does-not-exist"
        # no unhandled traceback; clean rc 2
        self.assertEqual(kc.main(["summary", "--engagement", str(missing)]), 2)

    # 13 ----------------------------------------------------------------
    def test_main_happy_path_subcommands(self):
        self._scope()
        self.assertEqual(kc.main(["record", "--engagement", str(self.eng),
                                  "--phase", "recon", "--technique", "nmap", "--host", "h1"]), 0)
        self.assertEqual(kc.main(["record", "--engagement", str(self.eng),
                                  "--phase", "lateral-movement", "--technique", "psexec",
                                  "--host", "h2", "--status", "success"]), 0)
        self.assertEqual(kc.main(["list", "--engagement", str(self.eng), "--json"]), 0)
        self.assertEqual(kc.main(["summary", "--engagement", str(self.eng), "--json"]), 0)
        self.assertEqual(kc.main(["project", "--engagement", str(self.eng), "--json"]), 0)
        self.assertEqual(len(kc.load_steps(self.eng)), 2)
        # an unknown --phase at the CLI is a clean rc 2 (record_step rejects it), nothing extra recorded
        self.assertEqual(kc.main(["record", "--engagement", str(self.eng),
                                  "--phase", "bogus", "--technique", "x", "--host", "h1"]), 2)
        self.assertEqual(len(kc.load_steps(self.eng)), 2)


if __name__ == "__main__":
    unittest.main()
