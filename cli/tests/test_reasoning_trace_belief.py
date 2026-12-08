"""V7 — reasoning_trace BELIEF OVERLAY (prior/belief/status on intent nodes + inline derived_from).

Covers: the belief overlay from target_hypotheses.json onto the intent nodes, the inline derived_from
fact->intent edge, backward-compatibility (no hypotheses => byte-identical to the legacy trace), and
assemble() reading <eng>/target_hypotheses.json.
"""
import json
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))  # cli/

from redstrike_cli import reasoning_trace as rt  # noqa: E402

SCOPE = {"engagement": "acme-2026", "target": "acme.com",
         "in_scope": {"domains": ["acme.com"]}, "notes": "Assess acme.com for vulnerabilities"}

COVERAGE = {"categories": [
    {"id": "idor", "name": "IDOR", "status": "attempted", "findings_count": 1,
     "skills": ["authz-context", "idor"]},
    {"id": "race-condition", "name": "Race condition", "status": "pending", "findings_count": 0,
     "skills": ["race-condition"]},
]}

FINDINGS = [{
    "id": "RS-2026-003", "title": "IDOR on /api/orders/{id}", "severity": "high", "status": "verified",
    "evidence": [{"type": "request_response", "ref": "idor/evidence/orders.txt"}],
    "reproduction": ["GET /api/orders/7 as user A returns user B's order."],
    "review": {"verdict": "accepted", "reviewer": "idor-verify"},
}]

HYPS = {
    "engagement": "acme-2026", "generated_at": "2026-12-08T00:00:00Z", "version": 1,
    "ledger_owner": "coverage.py",
    "hypotheses": [
        {"id": "TH-1", "claim": "transfer flow lacks idempotency -> double-spend",
         "anchor": {"host": "api.acme.com", "path": "/api/transfer", "class": "race-condition"},
         "prior": 0.6, "belief": 0.6, "value_tier": "crown-jewel",
         "evidence": ["RS-2026-003"], "test": "fire 5 concurrent transfers", "status": "open"},
        {"id": "TH-2", "claim": "already-decided thesis", "anchor": {"class": "idor"},
         "prior": 0.4, "belief": 0.2, "status": "refuted", "evidence": []},
    ],
}


class TestBeliefOverlay(unittest.TestCase):
    def setUp(self):
        self.doc = rt.build_trace(SCOPE, COVERAGE, FINDINGS, None, rt.hypotheses_list(HYPS))
        self.by_id = {n["id"]: n for n in self.doc["nodes"]}
        self.edges = {(e["source"], e["target"]): e["rel"] for e in self.doc["edges"]}

    def test_belief_stamped_onto_intent(self):
        node = self.by_id.get("intent:race-condition")
        self.assertIsNotNone(node)  # a thesis anchored to an un-explored class creates its intent (grounded)
        self.assertEqual(node["prior"], 0.6)
        self.assertEqual(node["belief"], 0.6)
        self.assertEqual(node["status"], "open")
        self.assertEqual(node["meta"]["hypothesis_id"], "TH-1")

    def test_refuted_thesis_overlaid_onto_existing_intent(self):
        node = self.by_id.get("intent:idor")
        self.assertEqual(node["status"], "refuted")
        self.assertEqual(node["belief"], 0.2)

    def test_derived_from_edge_emitted_inline(self):
        # TH-1 cites RS-2026-003 as prior evidence -> derived_from fact:RS-2026-003 -> intent:race-condition
        self.assertEqual(self.edges.get(("fact:RS-2026-003", "intent:race-condition")), rt.DERIVED_FROM)

    def test_finding_provenance_chain_intact(self):
        # the base goal->intent->fact->finding chain still holds for the real finding
        self.assertEqual(self.edges.get(("intent:idor", "fact:RS-2026-003")), rt.YIELDS)
        self.assertEqual(self.edges.get(("fact:RS-2026-003", "finding:RS-2026-003")), rt.PROVES)

    def test_deterministic(self):
        again = rt.build_trace(SCOPE, COVERAGE, FINDINGS, None, rt.hypotheses_list(HYPS))
        self.assertEqual(self.doc["nodes"], again["nodes"])
        self.assertEqual(self.doc["edges"], again["edges"])


class TestBackwardCompatible(unittest.TestCase):
    def test_no_hypotheses_is_byte_identical_to_legacy(self):
        legacy = rt.build_trace(SCOPE, COVERAGE, FINDINGS)              # old 4-arg call
        with_none = rt.build_trace(SCOPE, COVERAGE, FINDINGS, None, None)
        self.assertEqual(legacy, with_none)
        # and no belief fields leak onto any node when there are no hypotheses
        for n in legacy["nodes"]:
            self.assertNotIn("prior", n)
            self.assertNotIn("belief", n)
        self.assertNotIn(rt.DERIVED_FROM, {e["rel"] for e in legacy["edges"]})

    def test_malformed_belief_values_are_skipped_not_fatal(self):
        hyps = [{"id": "TH-x", "claim": "c", "anchor": {"class": "idor"},
                 "prior": "not-a-number", "belief": 5.0, "status": "weird"}]
        doc = rt.build_trace(SCOPE, COVERAGE, FINDINGS, None, hyps)
        node = {n["id"]: n for n in doc["nodes"]}["intent:idor"]
        self.assertNotIn("prior", node)      # non-numeric prior dropped
        self.assertNotIn("belief", node)     # out-of-range belief (>1) dropped
        self.assertNotEqual(node.get("status"), "weird")  # unknown status not applied


class TestAssembleReadsLedger(unittest.TestCase):
    def test_assemble_overlays_target_hypotheses_json(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            (eng / "runtime").mkdir()
            (eng / "runtime" / "scope.json").write_text(json.dumps(SCOPE), encoding="utf-8")
            (eng / "coverage_ledger.json").write_text(json.dumps(COVERAGE), encoding="utf-8")
            (eng / "idor").mkdir()
            (eng / "idor" / "findings.json").write_text(json.dumps(FINDINGS), encoding="utf-8")
            (eng / "target_hypotheses.json").write_text(json.dumps(HYPS), encoding="utf-8")
            doc = rt.assemble(eng)
            node = {n["id"]: n for n in doc["nodes"]}.get("intent:race-condition")
            self.assertIsNotNone(node)
            self.assertEqual(node["belief"], 0.6)
            # and the close-time write still works with belief fields present
            path = rt.write(eng, doc)
            self.assertTrue(path.is_file())
            self.assertEqual(json.loads(path.read_text(encoding="utf-8"))["version"], rt.TRACE_SCHEMA_VERSION)

    def test_assemble_without_ledger_still_writes_legacy_trace(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            (eng / "runtime").mkdir()
            (eng / "runtime" / "scope.json").write_text(json.dumps(SCOPE), encoding="utf-8")
            (eng / "coverage_ledger.json").write_text(json.dumps(COVERAGE), encoding="utf-8")
            doc = rt.assemble(eng)        # no target_hypotheses.json
            for n in doc["nodes"]:
                self.assertNotIn("belief", n)


if __name__ == "__main__":
    unittest.main()
