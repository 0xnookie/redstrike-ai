"""V7 — runloop target-hypothesis loop: open_theses ordering, _hypothesis_clause (PURE ORDER+CONTEXT),
continue_prompt wiring, the leg-boundary reasoning-trace emit, and the new schema + a minimal fixture.
"""
import importlib.util
import json
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))  # cli/

from redstrike_cli import runloop  # noqa: E402

REPO = pathlib.Path(__file__).resolve().parents[2]
CONTRACT = REPO / "skills" / "_contract"


def _structvalidate():
    p = REPO / "scripts" / "structvalidate.py"
    spec = importlib.util.spec_from_file_location("rs_structvalidate", str(p))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# A minimal, schema-valid fixture (the one reported to the parent for validate.py registration).
FIXTURE = {
    "version": 1, "engagement": "acme-2026", "generated_at": "2026-12-08T00:00:00Z",
    "ledger_owner": "coverage.py",
    "hypotheses": [
        {"id": "TH-1",
         "claim": "the /api/transfer money-movement flow lacks a server-side idempotency guard -> double-spend",
         "anchor": {"host": "api.acme.com", "path": "/api/transfer", "class": "race-condition"},
         "prior": 0.6, "belief": 0.6, "value_tier": "crown-jewel", "evidence": ["RS-2026-003"],
         "test": "benign: fire 5 concurrent identical transfers, read the balance before/after",
         "status": "open", "updated_at": "2026-12-08T00:00:00Z"}
    ],
}


class TestSchemaAndFixture(unittest.TestCase):
    def test_fixture_validates_against_schema(self):
        sv = _structvalidate()
        schema = json.loads((CONTRACT / "target_hypotheses.schema.json").read_text(encoding="utf-8"))
        self.assertEqual(sv.validate(FIXTURE, schema), [])          # strict: no violations

    def test_empty_hypotheses_ledger_is_valid(self):
        sv = _structvalidate()
        schema = json.loads((CONTRACT / "target_hypotheses.schema.json").read_text(encoding="utf-8"))
        empty = {"engagement": "e", "generated_at": "t", "hypotheses": []}
        self.assertEqual(sv.validate(empty, schema), [])

    def test_bad_status_is_rejected(self):
        sv = _structvalidate()
        schema = json.loads((CONTRACT / "target_hypotheses.schema.json").read_text(encoding="utf-8"))
        bad = {"engagement": "e", "generated_at": "t",
               "hypotheses": [{"id": "TH-1", "claim": "c", "status": "maybe"}]}
        self.assertTrue(sv.validate(bad, schema))                   # non-empty => violations


class TestOpenTheses(unittest.TestCase):
    def test_ordering_gap_then_tier_then_prior_refuted_excluded(self):
        doc = {"hypotheses": [
            {"id": "A", "claim": "a", "anchor": {"class": "idor"}, "prior": 0.9,
             "value_tier": "standard", "status": "open"},
            {"id": "B", "claim": "b", "anchor": {"class": "race-condition"}, "prior": 0.5,
             "value_tier": "crown-jewel", "status": "open"},
            {"id": "C", "claim": "c", "anchor": {"class": "sqli"}, "prior": 0.8,
             "value_tier": "crown-jewel", "status": "refuted"},
            {"id": "D", "claim": "d", "anchor": {"class": "cors"}, "prior": 0.3,
             "value_tier": "low", "status": "supported"},
        ]}
        # idor is an exhaustion gap => its open thesis is surfaced FIRST even at a lower tier
        got = runloop.open_theses(doc, gap_classes={"idor"})
        ids = [t["id"] for t in got]
        self.assertEqual(ids[0], "A")                 # gap-flagged open first
        self.assertEqual(ids[1], "B")                 # then open crown-jewel
        self.assertNotIn("C", ids)                    # refuted is NEVER surfaced as work
        self.assertEqual(ids[-1], "D")                # supported (unpromoted) last
        self.assertTrue(got[0]["gap_flagged"])

    def test_supported_with_resulted_in_is_not_pending_work(self):
        doc = {"hypotheses": [{"id": "X", "claim": "x", "anchor": {"class": "idor"},
                               "status": "supported", "resulted_in": "RS-2026-001"}]}
        self.assertEqual(runloop.open_theses(doc), [])

    def test_absent_ledger_is_empty(self):
        self.assertEqual(runloop.open_theses(None), [])


class TestHypothesisClause(unittest.TestCase):
    def _eng(self, td, doc=None, exhaustion=None):
        eng = pathlib.Path(td) / "eng"
        (eng / "runtime").mkdir(parents=True)
        if doc is not None:
            (eng / "target_hypotheses.json").write_text(json.dumps(doc), encoding="utf-8")
        if exhaustion is not None:
            (eng / "runtime" / "exhaustion_review.json").write_text(json.dumps(exhaustion), encoding="utf-8")
        return eng

    def test_absent_ledger_is_empty_string(self):
        with tempfile.TemporaryDirectory() as td:
            self.assertEqual(runloop._hypothesis_clause(self._eng(td)), "")

    def test_clause_names_theses_and_restates_invariant(self):
        with tempfile.TemporaryDirectory() as td:
            eng = self._eng(td, FIXTURE)
            clause = runloop._hypothesis_clause(eng)
            self.assertIn("TARGET THESES", clause)
            self.assertIn("TH-1", clause)
            self.assertIn("idempotency", clause)
            # the PURE ORDER+CONTEXT invariant is restated so the engine can't read it as license
            self.assertIn("never a control plane", clause)
            self.assertIn("*-verify", clause)
            self.assertIn("FULL", clause)
            self.assertIn("re-ranks its class DOWN", clause)

    def test_gap_flagged_thesis_marked_in_clause(self):
        with tempfile.TemporaryDirectory() as td:
            doc = {"hypotheses": [{"id": "TH-9", "claim": "gap claim", "anchor": {"class": "idor"},
                                   "prior": 0.5, "status": "open"}]}
            exhaustion = {"verdict": "found_gaps", "model": "m", "reviewer": "r", "checked": [],
                          "gaps": [{"category": "idor", "gap": "shallow", "remediation": "escalate"}]}
            eng = self._eng(td, doc, exhaustion)
            clause = runloop._hypothesis_clause(eng)
            self.assertIn("GAP-flagged", clause)


class TestContinuePromptWiring(unittest.TestCase):
    def test_continue_prompt_includes_thesis_clause_when_present(self):
        with tempfile.TemporaryDirectory() as td:
            eng = pathlib.Path(td) / "eng"
            (eng / "runtime").mkdir(parents=True)
            (eng / "coverage_ledger.json").write_text(json.dumps(
                {"categories": [{"id": "race-condition", "status": "pending", "findings_count": 0}]}),
                encoding="utf-8")
            (eng / "target_hypotheses.json").write_text(json.dumps(FIXTURE), encoding="utf-8")
            prompt = runloop.continue_prompt("acme-2026", eng)
            self.assertIn("TARGET THESES", prompt)
            self.assertIn("TH-1", prompt)

    def test_continue_prompt_omits_thesis_clause_when_absent(self):
        with tempfile.TemporaryDirectory() as td:
            eng = pathlib.Path(td) / "eng"
            (eng / "runtime").mkdir(parents=True)
            (eng / "coverage_ledger.json").write_text(json.dumps(
                {"categories": [{"id": "idor", "status": "pending", "findings_count": 0}]}),
                encoding="utf-8")
            prompt = runloop.continue_prompt("acme-2026", eng)
            self.assertNotIn("TARGET THESES", prompt)      # healthy legacy path unchanged


class TestLegBoundaryTraceEmit(unittest.TestCase):
    def test_run_plan_steps_writes_reasoning_trace_at_leg_boundary(self):
        # repo with NO scripts dir => every _run_script no-ops fast; step 7 still emits the trace.
        with tempfile.TemporaryDirectory() as td:
            repo = pathlib.Path(td) / "repo"
            repo.mkdir()
            eng = pathlib.Path(td) / "eng"
            (eng / "runtime").mkdir(parents=True)
            (eng / "runtime" / "scope.json").write_text(json.dumps(
                {"engagement": "acme-2026", "target": "acme.com"}), encoding="utf-8")
            (eng / "coverage_ledger.json").write_text(json.dumps(
                {"categories": [{"id": "idor", "status": "attempted", "findings_count": 0,
                                 "reason": "no ownership gap"}]}), encoding="utf-8")
            (eng / "target_hypotheses.json").write_text(json.dumps(FIXTURE), encoding="utf-8")
            runloop.run_plan_steps(repo, eng)              # must not raise
            trace = eng / "runtime" / "reasoning_trace.json"
            self.assertTrue(trace.is_file())
            doc = json.loads(trace.read_text(encoding="utf-8"))
            node = {n["id"]: n for n in doc["nodes"]}.get("intent:race-condition")
            self.assertIsNotNone(node)                     # the thesis overlay landed at the leg boundary
            self.assertEqual(node["belief"], 0.6)


if __name__ == "__main__":
    unittest.main()
