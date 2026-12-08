#!/usr/bin/env python3
"""
Unit tests for scripts/target_model.py -- the thin post-recon target-VALUE aggregator.

Guarantees under test:
  * the NEUTRAL lexicon classifies data-classes / flow-kinds / trust-boundaries from path/param/scope cues
    (no external source names), and leaves unknown assets neutral;
  * assemble() reads the recon feeders present in an engagement and builds a target_model with the spec
    shape — data_classes, role_matrix, sensitive_flows, trust_boundaries, and crown_jewels whose `value`
    block is populated by value_rank.score() (score + tier);
  * the assembled model VALIDATES against skills/_contract/target_model.schema.json using the repo's own
    stdlib structural validator (scripts/structvalidate.py) — the same checker console.py uses at serve
    time. (Agent A authors that schema in parallel; if it isn't present yet this assertion is SKIPPED, not
    failed — the parent re-runs the full gate after integration.);
  * it is ROBUST to missing feeders — an empty engagement dir yields a valid, near-empty model, never a
    crash, and writes NO ledger.

Stdlib only, runnable as `python test_target_model.py` (the CI convention).
"""
import io
import json
import pathlib
import sys
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
ROOT = HERE.parents[2]
CONTRACT = ROOT / "skills" / "_contract"
sys.path.insert(0, str(SCRIPTS))

import target_model as tm  # noqa: E402
import value_rank as vr    # noqa: E402

try:
    import structvalidate as sv  # noqa: E402  (the repo's stdlib JSON-schema checker)
except Exception:  # noqa: BLE001
    sv = None

SCHEMA_FILE = CONTRACT / "target_model.schema.json"


def _write(eng, name, obj):
    (eng / name).write_text(json.dumps(obj), encoding="utf-8")


def _fixture_engagement(base):
    """A tiny but representative set of recon feeders under a fresh engagement dir."""
    eng = pathlib.Path(base) / "acme-2026-12"
    eng.mkdir(parents=True)
    _write(eng, "api_context.json", {
        "target": "acme.example", "generated_at": "2026-12-08T00:00:00Z",
        "endpoints": [
            {"id": "ae-001", "path": "/api/payment/charge", "method": "POST",
             "required_role": "user", "returns_fields": ["card_number", "amount"]},
            {"id": "ae-002", "path": "/api/export/users", "method": "GET",
             "returns_fields": ["email", "ssn", "dob"]},
            {"id": "ae-003", "path": "/api/catalog", "method": "GET", "returns_fields": ["title"]},
        ]})
    _write(eng, "authz_context.json", {
        "target": "acme.example", "generated_at": "2026-12-08T00:00:00Z",
        "identities": [{"label": "userA", "role": "customer"}, {"label": "admin", "role": "admin"}],
        "endpoints": [{"path": "/admin/users", "method": "GET", "required_role": "admin",
                       "reachable_by": ["admin"]}]})
    _write(eng, "flow_context.json", {
        "target": "acme.example", "generated_at": "2026-12-08T00:00:00Z",
        "identities": [{"label": "userA", "role": "customer"}],
        "states": [{"id": "st-001", "name": "checkout", "actions": [
            {"id": "ac-001", "name": "Pay order", "method": "POST", "route": "/checkout/pay",
             "state_change": True, "single_use": True}]}],
        "invariants": [{"id": "inv-001", "statement": "an order can be paid at most once",
                        "kind": "single-use", "break_impact": "double-charge / money loss"}],
        "transitions": [{"id": "tr-001", "from": "st-001", "to": "st-001",
                         "guard": "role is admin", "guard_kind": "role-required"}]})
    # a js-analysis secret (its canonical engagement layout)
    jdir = eng / "js-analysis" / "site" / "findings"
    jdir.mkdir(parents=True)
    (jdir / "secrets.jsonl").write_text(
        json.dumps({"type": "private-key", "source_file": "app.js"}) + "\n", encoding="utf-8")
    return eng


class NeutralLexicon(unittest.TestCase):
    def test_data_class_cues(self):
        self.assertIn("gov-id", tm._classes_in("ssn"))
        self.assertIn("pci", tm._classes_in("card_number"))
        self.assertIn("credential", tm._classes_in("api_key"))
        self.assertIn("pii", tm._classes_in("email"))
        self.assertEqual(tm._classes_in("product color size"), [])

    def test_boundary_cues(self):
        self.assertEqual(tm._boundary_in("/admin/panel"), "privilege")
        self.assertEqual(tm._boundary_in("/api/payment/charge"), "payment")
        self.assertEqual(tm._boundary_in("/login"), "auth")
        self.assertIsNone(tm._boundary_in("/products"))

    def test_flow_kind_cues(self):
        self.assertEqual(tm._flow_kind_in("withdraw funds"), "money-movement")
        self.assertEqual(tm._flow_kind_in("export users csv"), "data-export")
        self.assertEqual(tm._flow_kind_in("reset password"), "account-change")
        self.assertEqual(tm._flow_kind_in("browse catalog"), "other")

    def test_reachability_inference(self):
        self.assertEqual(tm._reach_from_roles(None, ["anonymous"]), "internet-unauth")
        self.assertEqual(tm._reach_from_roles("admin", None), "authed")
        self.assertEqual(tm._reach_from_roles(None, None), "unknown")

    def test_no_external_source_names_in_module(self):
        # the lexicon must be source-agnostic; a cheap guard against an obvious slip
        src = (SCRIPTS / "target_model.py").read_text(encoding="utf-8").lower()
        for banned in ("owasp", "mitre", "hacktricks", "burp", "nuclei"):
            self.assertNotIn(banned, src, f"external source name {banned!r} must not appear")


class Assemble(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.eng = _fixture_engagement(self._td.name)
        self.model = tm.assemble(self.eng)

    def tearDown(self):
        self._td.cleanup()

    def test_required_top_level_keys(self):
        for k in ("engagement", "generated_at", "crown_jewels"):
            self.assertIn(k, self.model)
        self.assertEqual(self.model["engagement"], "acme-2026-12")
        self.assertEqual(self.model["ledger_owner"], "coverage.py")

    def test_data_classes_classified(self):
        found = {d["class"] for d in self.model.get("data_classes", [])}
        self.assertTrue({"pci", "pii", "gov-id", "secret"} <= found, found)
        for d in self.model["data_classes"]:
            self.assertIn(d["class"], tm.value_rank._DATA_CLASS_TOKENS)
            self.assertIn(d["confidence"], tm.CONFIDENCE)

    def test_role_matrix(self):
        labels = {r["identity_label"] for r in self.model.get("role_matrix", [])}
        self.assertTrue({"userA", "admin"} <= labels, labels)

    def test_sensitive_flows(self):
        kinds = {f["kind"] for f in self.model.get("sensitive_flows", [])}
        self.assertIn("money-movement", kinds)
        self.assertIn("data-export", kinds)
        for f in self.model["sensitive_flows"]:
            self.assertIn(f["kind"], tm.FLOW_KINDS)
            self.assertIn(f["value_tier"], vr.TIERS)

    def test_trust_boundaries(self):
        crosses = {b["crosses"] for b in self.model.get("trust_boundaries", [])}
        self.assertIn("privilege", crosses)
        for b in self.model["trust_boundaries"]:
            self.assertIn(b["crosses"], tm.BOUNDARY_CROSSES)

    def test_crown_jewels_have_value_from_value_rank(self):
        self.assertTrue(self.model["crown_jewels"], "expected >=1 crown jewel")
        for cj in self.model["crown_jewels"]:
            self.assertIn("value", cj)
            self.assertIn(cj["value"]["tier"], (vr.CROWN_JEWEL, vr.SENSITIVE))
            self.assertIsInstance(cj["value"]["score"], int)
            self.assertTrue(0 <= cj["value"]["score"] <= 100)
            # the score+tier must agree with a fresh value_rank computation on the same inputs
            self.assertEqual(vr.tier_for(cj["value"]["score"]), cj["value"]["tier"])
        # crown jewels are ranked highest-value first (orders never drops happens inside the builder)
        scores = [cj["value"]["score"] for cj in self.model["crown_jewels"]]
        self.assertEqual(scores, sorted(scores, reverse=True), "crown jewels must be value-ordered")
        # the payment endpoint (pci + payment boundary + authed) must be a crown-jewel-tier asset
        pci_jewels = [cj for cj in self.model["crown_jewels"]
                      if "pci" in cj["value"].get("data_classes", [])]
        self.assertTrue(pci_jewels, "the pci payment endpoint must surface as a crown jewel")
        self.assertEqual(pci_jewels[0]["value"]["tier"], "crown-jewel")

    def test_writes_no_ledger(self):
        # the aggregator must NOT emit a coverage/surface ledger (value is order-only, not a ledger)
        for forbidden in ("coverage_ledger.json", "surface_ledger.json"):
            self.assertFalse((self.eng / forbidden).exists(),
                             f"target_model must never write {forbidden}")


class Robustness(unittest.TestCase):
    def test_empty_engagement_is_valid_and_near_empty(self):
        with tempfile.TemporaryDirectory() as td:
            eng = pathlib.Path(td) / "empty-eng"
            eng.mkdir()
            model = tm.assemble(eng)  # must not raise
            self.assertEqual(model["engagement"], "empty-eng")
            self.assertEqual(model["crown_jewels"], [])
            self.assertIn("No recon feeders", model.get("notes", ""))

    def test_malformed_feeder_is_tolerated(self):
        with tempfile.TemporaryDirectory() as td:
            eng = pathlib.Path(td) / "broken-eng"
            eng.mkdir()
            (eng / "api_context.json").write_text("{ this is not json", encoding="utf-8")
            model = tm.assemble(eng)  # must not raise
            self.assertEqual(model["crown_jewels"], [])

    def test_plan_cli_writes_target_model(self):
        with tempfile.TemporaryDirectory() as td:
            eng = _fixture_engagement(td)
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                rc = tm.main(["--plan", "--engagement", str(eng)])
            self.assertEqual(rc, 0)
            out = eng / tm.TM_NAME
            self.assertTrue(out.is_file())
            doc = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(doc["engagement"], "acme-2026-12")


class SchemaValidation(unittest.TestCase):
    """The assembled model must validate against skills/_contract/target_model.schema.json.

    Agent A authors that schema in parallel. If it isn't present yet, SKIP (not fail) — the parent re-runs
    the full gate after integration. We validate with the repo's stdlib structvalidate (what console.py
    uses), not a third-party jsonschema dependency."""

    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.eng = _fixture_engagement(self._td.name)
        self.model = tm.assemble(self.eng)

    def tearDown(self):
        self._td.cleanup()

    def test_assembled_model_validates_against_schema(self):
        if not SCHEMA_FILE.is_file():
            self.skipTest("target_model.schema.json not present yet (Agent A authors it in parallel)")
        if sv is None:
            self.skipTest("structvalidate not importable")
        schema = json.loads(SCHEMA_FILE.read_text(encoding="utf-8"))
        violations = sv.validate(self.model, schema)
        self.assertEqual(violations, [], f"assembled model violates schema: {violations}")

    def test_empty_model_validates_against_schema(self):
        if not SCHEMA_FILE.is_file():
            self.skipTest("target_model.schema.json not present yet (Agent A authors it in parallel)")
        if sv is None:
            self.skipTest("structvalidate not importable")
        with tempfile.TemporaryDirectory() as td:
            eng = pathlib.Path(td) / "empty-eng"
            eng.mkdir()
            model = tm.assemble(eng)
            schema = json.loads(SCHEMA_FILE.read_text(encoding="utf-8"))
            self.assertEqual(sv.validate(model, schema), [],
                             "the near-empty model must also validate (legacy/sparse engagements)")


if __name__ == "__main__":
    unittest.main()
