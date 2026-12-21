#!/usr/bin/env python3
"""P2 objective DAG tests: versioned nodes, revision CAS, AND/OR prerequisites, evidence refs, typed
outcomes, transitive blocking on revocation, and completion-gate integration. Stdlib only."""
import importlib.util
import json
import pathlib
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
REPO = HERE.parents[2]
sys.path.insert(0, str(SCRIPTS))

import objective_dag as od  # noqa: E402


def _load_vc():
    p = REPO / "skills" / "_contract" / "verify_completion.py"
    spec = importlib.util.spec_from_file_location("rs_test_vc_dag", str(p))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestObjectiveDag(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.eng = pathlib.Path(self._tmp.name)
        (self.eng / "evidence").mkdir()
        self.ev = "evidence/proof.txt"
        (self.eng / self.ev).write_text("HTTP/1.1 200 OK\nproof\n", encoding="utf-8")

    def test_add_update_revision_cas(self):
        n = od.add_node(self.eng, "FACT-1", "fact", "the endpoint is reachable",
                        evidence_refs=[self.ev], status="open")
        self.assertEqual(n["revision"], 1)
        n2 = od.update_node(self.eng, "FACT-1", expected_revision=1, status="supported")
        self.assertEqual(n2["revision"], 2)
        with self.assertRaises(od.RevisionConflict):
            od.update_node(self.eng, "FACT-1", expected_revision=1, status="refuted")
        with self.assertRaises(od.RevisionConflict):
            od.add_node(self.eng, "FACT-1", "fact", "duplicate", expected_revision=0)
        doc = od.load_graph(self.eng)
        self.assertEqual(doc["nodes"]["FACT-1"]["status"], "supported")
        self.assertGreaterEqual(doc["revision"], 2)

    def test_requires_and_requires_any_semantics(self):
        od.add_node(self.eng, "FACT-A", "fact", "fact A", status="supported")
        od.add_node(self.eng, "FACT-B", "fact", "fact B", status="supported")
        od.add_node(self.eng, "FACT-C", "fact", "fact C", status="supported")
        od.add_node(self.eng, "TASK-1", "task", "needs A and B", requires=["FACT-A", "FACT-B"])
        od.update_node(self.eng, "TASK-1", expected_revision=1, status="supported")
        od.add_node(self.eng, "OBJ-OR", "objective", "either A or B answers it",
                    requires_any=["FACT-A", "FACT-B"], status="achieved")
        od.add_node(self.eng, "OBJ-AND", "objective", "needs TASK-1 and C",
                    requires=["TASK-1", "FACT-C"], status="achieved")
        # revoke A: TASK-1 blocks, OBJ-AND blocks transitively; OBJ-OR survives on B
        res = od.revoke_node(self.eng, "FACT-A", reason="refuted")
        self.assertEqual(res["revoked"], "FACT-A")
        self.assertIn("TASK-1", res["blocked"])
        self.assertIn("OBJ-AND", res["blocked"])
        self.assertNotIn("OBJ-OR", res["blocked"])
        doc = od.load_graph(self.eng)
        self.assertEqual(doc["nodes"]["TASK-1"]["status"], "blocked")
        self.assertEqual(doc["nodes"]["OBJ-AND"]["status"], "blocked")
        self.assertEqual(doc["nodes"]["OBJ-OR"]["status"], "achieved")
        self.assertEqual(od.blocked_objectives(doc), ["OBJ-AND"])
        # revoking B leaves OBJ-OR with no alternative -> blocked too
        res2 = od.revoke_node(self.eng, "FACT-B", reason="refuted")
        self.assertIn("OBJ-OR", res2["blocked"])
        doc2 = od.load_graph(self.eng)
        self.assertEqual(doc2["nodes"]["OBJ-OR"]["status"], "blocked")
        self.assertEqual(od.blocked_objectives(doc2), ["OBJ-AND", "OBJ-OR"])

    def test_blocked_node_cannot_be_claimed_supported(self):
        od.add_node(self.eng, "FACT-1", "fact", "a")
        od.revoke_node(self.eng, "FACT-1", reason="refuted")
        od.add_node(self.eng, "TASK-1", "task", "b", requires=["FACT-1"], status="open")
        with self.assertRaises(od.DagError):
            od.update_node(self.eng, "TASK-1", expected_revision=1, status="supported")

    def test_cycle_rejected_and_graph_unchanged(self):
        od.add_node(self.eng, "A", "fact", "a")
        od.add_node(self.eng, "B", "fact", "b", requires=["A"])
        with self.assertRaises(od.DagError):
            od.update_node(self.eng, "A", expected_revision=1, requires=["B"])
        doc = od.load_graph(self.eng)
        self.assertEqual(doc["nodes"]["A"].get("requires") or [], [])

    def test_evidence_ref_and_outcome_validation(self):
        with self.assertRaises(od.DagError):
            od.add_node(self.eng, "F1", "fact", "x", evidence_refs=["../escape.txt"])
        with self.assertRaises(od.DagError):
            od.add_node(self.eng, "F2", "fact", "x", evidence_refs=["evidence/missing.txt"])
        with self.assertRaises(od.DagError):
            od.add_node(self.eng, "F3", "fact", "x", evidence_refs=["/etc/hosts"])
        with self.assertRaises(od.DagError):
            od.add_node(self.eng, "F4", "fact", "x", outcome={"result": "bogus"})
        with self.assertRaises(od.DagError):
            od.add_node(self.eng, "F5", "fact", "x",
                        outcome={"result": "confirmed", "evidence_refs": ["evidence/nope.txt"]})
        n = od.add_node(self.eng, "F6", "fact", "x", evidence_refs=[self.ev],
                        outcome={"result": "confirmed", "expected": "200", "observed": "200",
                                 "evidence_refs": [self.ev]})
        self.assertEqual(n["outcome"]["result"], "confirmed")
        ok = od.validate_graph(od.load_graph(self.eng), self.eng)
        self.assertEqual(ok, [])

    def test_link_evidence_bumps_revision(self):
        od.add_node(self.eng, "FACT-1", "fact", "x")
        n = od.link_evidence(self.eng, "FACT-1", self.ev, expected_revision=1)
        self.assertEqual(n["evidence_refs"], [self.ev])
        self.assertEqual(n["revision"], 2)
        with self.assertRaises(od.DagError):
            od.link_evidence(self.eng, "FACT-1", "../nope")

    def test_engagement_check_and_gate_integration(self):
        vc = _load_vc()
        hard, warns, summary = vc._objective_dag_check(self.eng, [])
        self.assertEqual((hard, warns), ([], []))
        self.assertFalse(summary.get("present"))
        od.add_node(self.eng, "FACT-1", "fact", "revoked")
        od.add_node(self.eng, "OBJ-1", "objective", "blocked objective", requires=["FACT-1"])
        od.revoke_node(self.eng, "FACT-1", reason="refuted")
        hard, warns, summary = vc._objective_dag_check(self.eng, [])
        self.assertEqual(hard, [])           # mid-hunt: warning only
        self.assertTrue(any("OBJ-1" in w for w in warns), warns)
        (self.eng / "report").mkdir()
        (self.eng / "report" / "findings_consolidated.json").write_text(
            json.dumps({"findings": [], "attack_chains": []}), encoding="utf-8")
        hard2, _warns2, _summary2 = vc._objective_dag_check(self.eng, [])
        self.assertTrue(hard2, "blocked objective must HARD-fail once the gates arm")
        self.assertTrue(any("OBJ-1" in h for h in hard2), hard2)


if __name__ == "__main__":
    unittest.main()
