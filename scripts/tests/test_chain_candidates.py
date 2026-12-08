#!/usr/bin/env python3
"""
Unit tests for V6 chain-first, VALUE-TARGETED attack-chain CANDIDATE discovery:
  - chain_candidates.schema.json is a valid, versioned, CLOSED, additive advisory artifact whose shape
    ENFORCES the LEAD-only invariant: a `ledger_owner` pinned to coverage.py (it writes no ledger), a leg
    `status` that is EXACTLY {candidate, confirmed, refuted} (no 'assumed'/'hypothesized' state that could
    launder an unproven leg), a candidate `status` of {candidate, confirmed, dropped}, legs minItems 2
    (a promoted chain needs >=2 steps), and a finding_id pattern so a fabricated id is caught by the schema.
  - a well-formed candidate doc validates (via scripts/structvalidate.py, the repo's structural validator,
    AND via verify_completion._stdlib_schema_errors, the checker the MECHANICAL gate uses); the
    invariant-violating variants FAIL (bad leg status, extra root key, missing required field, malformed
    finding id, bad candidate status).
  - the CONFIRMED-vs-CANDIDATE rule is well-defined + self-consistent, proven against the reference
    implementation scripts/chain_candidates.invariant_errors: a confirmed leg cites a finding_id, a
    candidate/refuted leg cites none, a candidate's status is never stronger than its weakest leg, and
    promoted_to is reserved for a fully-confirmed candidate. This is what keeps a candidate from EVER
    shipping as a finding.
  - the UNCHANGED scripts/chain_validate.py promotion gate still passes its selftest (candidates feed it;
    they never replace it), and a candidate's confirmed legs' finding_ids form a chains.json chain that
    chain_validate accepts only when they resolve to accepted findings.
  - attack-chain-discovery is wired to declare chain_candidates.json (optional, schema-ref'd) in its
    review.md manifest and documents the value-targeted candidate flow in SKILL.md + checklist.md.

Stdlib only, runnable as `python test_chain_candidates.py` (the CI convention).
"""
import importlib.util
import json
import pathlib
import re
import unittest

HERE = pathlib.Path(__file__).resolve()
ROOT = HERE.parents[2]
CONTRACT = ROOT / "skills" / "_contract"
SCHEMA_PATH = CONTRACT / "chain_candidates.schema.json"
SKILL = ROOT / "skills" / "attack-chain-discovery"


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


CC = _load("rs_cc_test", "scripts/chain_candidates.py")
SV = _load("rs_sv_cctest", "scripts/structvalidate.py")
VC = _load("rs_vc_cctest", "skills/_contract/verify_completion.py")
CHV = _load("rs_chv_cctest", "scripts/chain_validate.py")


def _valid_doc():
    """A money-movement candidate (2 candidate legs) + a fully-confirmed+promoted candidate."""
    return {
        "version": 1,
        "target": "bank.example",
        "engagement": "bank-2026-12",
        "generated_at": "2026-12-08T00:00:00Z",
        "ledger_owner": "coverage.py",
        "inputs_seen": ["flow_context.json", "target_model.json"],
        "candidates": [
            {
                "id": "cand-001",
                "title": "wire transfer -> move victim funds",
                "target_end_state": {"kind": "money-movement", "label": "move victim funds",
                                     "node_ref": "sf-1", "value_tier": "crown-jewel"},
                "legs": [
                    {"order": 1, "class": "idor", "role": "entry", "anchor": "tr-001",
                     "provides": "in-context position on the transfer flow",
                     "status": "candidate", "feasibility": "high",
                     "rationale": "ownership transition enforced client-only"},
                    {"order": 2, "class": "business-logic", "role": "exfil", "anchor": "/api/transfer",
                     "precondition": "in-context position on the transfer flow",
                     "provides": "funds moved", "status": "candidate", "feasibility": "medium",
                     "rationale": "abuse the transfer action"},
                ],
                "value": {"tier": "crown-jewel", "score": 77, "data_classes": ["financial"]},
                "feasibility": "medium", "rank": 1, "score": 8, "status": "candidate",
                "source_refs": ["sf-1", "/api/transfer"],
                "rationale": "crown-jewel flow via a weak idor entry then a business-logic abuse",
            },
            {
                "id": "cand-002",
                "title": "open-redirect -> oauth code leak -> ATO",
                "target_end_state": {"kind": "account-takeover", "label": "take over a victim account",
                                     "value_tier": "crown-jewel"},
                "legs": [
                    {"order": 1, "class": "open-redirect", "role": "entry", "anchor": "/login/return",
                     "status": "confirmed", "finding_id": "RS-2026-003", "feasibility": "high",
                     "rationale": "external redirect confirmed by open-redirect-verify"},
                    {"order": 2, "class": "oauth", "role": "exfil", "anchor": "/oauth/callback",
                     "precondition": "attacker-controlled redirect carrying the code",
                     "status": "confirmed", "finding_id": "RS-2026-012", "feasibility": "high",
                     "rationale": "redirect carries the code -> ATO, confirmed by oauth-verify"},
                ],
                "value": {"tier": "crown-jewel"}, "feasibility": "high", "rank": 2, "score": 12,
                "status": "confirmed", "promoted_to": "chain-004",
                "rationale": "every leg reviewer-accepted -> promoted into chains.json chain-004",
            },
        ],
        "notes": "initial value-targeted candidate pass",
    }


class SchemaShape(unittest.TestCase):
    def setUp(self):
        self.schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

    def test_valid_json_versioned_closed_root(self):
        self.assertIn("version", self.schema.get("properties", {}))
        self.assertIs(self.schema.get("additionalProperties"), False, "root must be a closed object")
        for req in ("target", "generated_at", "candidates"):
            self.assertIn(req, self.schema.get("required", []))

    def test_leg_status_is_exactly_candidate_confirmed_refuted(self):
        enum = self.schema["$defs"]["leg"]["properties"]["status"]["enum"]
        self.assertEqual(enum, ["candidate", "confirmed", "refuted"],
                         "INVARIANT: an unproven leg is a candidate -- no 'assumed'/'hypothesized' state")
        for laundering in ("assumed", "hypothesized", "likely", "proven", "skipped"):
            self.assertNotIn(laundering, enum)

    def test_candidate_status_is_candidate_confirmed_dropped(self):
        enum = self.schema["$defs"]["candidate"]["properties"]["status"]["enum"]
        self.assertEqual(enum, ["candidate", "confirmed", "dropped"])
        self.assertNotIn("skipped", enum, "a candidate is a lead, never a skip")

    def test_legs_need_at_least_two(self):
        self.assertEqual(self.schema["$defs"]["candidate"]["properties"]["legs"]["minItems"], 2,
                         "a promoted chain needs >= 2 steps (mirrors chain_validate / attack_chain)")

    def test_finding_id_pattern_present(self):
        self.assertEqual(self.schema["$defs"]["leg"]["properties"]["finding_id"].get("pattern"),
                         "^RS-[0-9]{4}-[0-9]{3,}$", "a fabricated finding id must be schema-caught")
        self.assertEqual(self.schema["$defs"]["candidate"]["properties"]["promoted_to"].get("pattern"),
                         "^chain-[0-9]{3,}$")

    def test_ledger_owner_pinned_to_coverage(self):
        self.assertEqual(self.schema["properties"]["ledger_owner"].get("const"), "coverage.py")

    def test_no_skip_truth_state_anywhere(self):
        self.assertNotIn('"skipped"', SCHEMA_PATH.read_text(encoding="utf-8"))


class SchemaValidation(unittest.TestCase):
    """Validate sample docs with BOTH the repo structvalidate helper (spec) and the gate's own checker."""

    def setUp(self):
        self.schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

    def _sv(self, doc):  # structvalidate strict
        return SV.validate(doc, self.schema)

    def _gate(self, doc):  # the checker verify_completion uses when jsonschema is absent
        return VC._stdlib_schema_errors(doc, self.schema)

    def test_valid_doc_passes_both(self):
        self.assertEqual(self._sv(_valid_doc()), [], "well-formed candidate doc must validate (structvalidate)")
        self.assertEqual(self._gate(_valid_doc()), [], "well-formed candidate doc must validate (gate checker)")

    def test_bad_leg_status_fails(self):
        bad = _valid_doc()
        bad["candidates"][0]["legs"][0]["status"] = "assumed"
        self.assertTrue(self._sv(bad), "an off-enum leg status must be rejected")
        self.assertTrue(self._gate(bad))

    def test_extra_root_key_fails(self):
        bad = _valid_doc()
        bad["signals_used"] = ["param:injectable"]  # a ledger-ish field a lead must not add
        self.assertTrue(any("signals_used" in str(v) for v in self._sv(bad)))
        self.assertTrue(any("signals_used" in e for e in self._gate(bad)))

    def test_missing_required_candidate_field_fails(self):
        bad = _valid_doc()
        del bad["candidates"][0]["status"]
        self.assertTrue(self._sv(bad))
        self.assertTrue(self._gate(bad))

    def test_malformed_finding_id_fails(self):
        bad = _valid_doc()
        bad["candidates"][1]["legs"][0]["finding_id"] = "not-an-id"
        self.assertTrue(self._sv(bad), "a finding id outside RS-YYYY-NNN must be rejected")
        self.assertTrue(self._gate(bad))

    def test_single_leg_candidate_fails(self):
        bad = _valid_doc()
        bad["candidates"][0]["legs"] = bad["candidates"][0]["legs"][:1]
        self.assertTrue(self._sv(bad), "a <2-leg candidate is not a chain")
        self.assertTrue(self._gate(bad))

    def test_minimal_doc_validates(self):
        minimal = {"target": "t", "generated_at": "2026-12-08T00:00:00Z", "candidates": []}
        self.assertEqual(self._sv(minimal), [], "an empty candidate set is valid + additive")
        self.assertEqual(self._gate(minimal), [])


class ConfirmedCandidateInvariant(unittest.TestCase):
    """The LEAD-only / confirmed-vs-candidate rule -- the critical architecture invariant."""

    def test_valid_doc_honors_the_rule(self):
        self.assertEqual(CC.invariant_errors(_valid_doc()), [])

    def test_confirmed_leg_without_finding_id_is_rejected(self):
        bad = _valid_doc()
        bad["candidates"][1]["legs"][0]["finding_id"] = None
        del bad["candidates"][1]["legs"][0]["finding_id"]
        self.assertTrue(any("cites NO finding_id" in e for e in CC.invariant_errors(bad)),
                        "a confirmed leg MUST resolve to a reviewer-accepted finding")

    def test_candidate_leg_with_finding_id_is_rejected(self):
        bad = _valid_doc()
        bad["candidates"][0]["legs"][0]["finding_id"] = "RS-2026-099"
        self.assertTrue(any("carries a finding_id" in e for e in CC.invariant_errors(bad)),
                        "a proven leg must be 'confirmed', never laundered as a candidate")

    def test_candidate_status_never_stronger_than_weakest_leg(self):
        bad = _valid_doc()
        # mark cand-001 confirmed while a leg is still candidate
        bad["candidates"][0]["status"] = "confirmed"
        self.assertTrue(any("never stronger than its weakest leg" in e for e in CC.invariant_errors(bad)))

    def test_refuted_leg_drops_the_candidate(self):
        bad = _valid_doc()
        bad["candidates"][0]["legs"][1]["status"] = "refuted"
        # status still 'candidate' -> inconsistent (derived is 'dropped')
        self.assertTrue(any("never stronger than its weakest leg" in e for e in CC.invariant_errors(bad)))
        bad["candidates"][0]["status"] = "dropped"
        self.assertEqual([e for e in CC.invariant_errors(bad) if "cand-001" in e], [],
                         "a refuted leg -> dropped candidate is consistent (it never ships)")

    def test_promoted_to_requires_confirmed(self):
        bad = _valid_doc()
        bad["candidates"][0]["promoted_to"] = "chain-009"  # but cand-001 is a candidate
        self.assertTrue(any("only a candidate whose every leg" in e for e in CC.invariant_errors(bad)))

    def test_ledger_owner_guard(self):
        bad = _valid_doc()
        bad["ledger_owner"] = "chain_candidates.py"
        self.assertTrue(any("coverage.py" in e for e in CC.invariant_errors(bad)))


class PromotionFeedsUnchangedGate(unittest.TestCase):
    """A candidate never SHIPS -- it feeds the UNCHANGED chain_validate.py gate, which re-verifies legs."""

    def test_chain_validate_selftest_still_passes(self):
        CHV.selftest()  # asserts internally; raises on regression

    def test_confirmed_candidate_legs_form_a_gate_valid_chain(self):
        doc = _valid_doc()
        cand = doc["candidates"][1]  # the fully-confirmed, promoted one
        # the promotion the skill performs: confirmed legs' finding_ids -> chains.json steps
        chain = {"id": cand["promoted_to"],
                 "steps": [{"finding_id": l["finding_id"], "role": l["role"]} for l in cand["legs"]]}
        findings = {"RS-2026-003": {"id": "RS-2026-003", "review": {"verdict": "accepted"}},
                    "RS-2026-012": {"id": "RS-2026-012", "review": {"verdict": "accepted"}}}
        # the UNCHANGED gate accepts it ONLY because every leg resolves to an accepted finding
        self.assertEqual(CHV.validate_chains([chain], findings), [])
        # drop one leg's acceptance -> the gate rejects the promotion (the candidate could never have shipped)
        findings["RS-2026-012"] = {"id": "RS-2026-012", "review": {"verdict": "rejected"}}
        self.assertTrue(CHV.validate_chains([chain], findings),
                        "a leg that was not reviewer-accepted makes the promotion fail the gate")


class SeedingFromFeeders(unittest.TestCase):
    def test_seeds_only_high_value_end_states(self):
        tm = {"sensitive_flows": [
            {"id": "sf-1", "name": "transfer", "kind": "money-movement", "value_tier": "crown-jewel",
             "break_impact": "move funds", "surface_refs": ["/api/transfer"], "data_classes": ["financial"]},
            {"id": "sf-2", "name": "search", "kind": "other", "value_tier": "standard"}],
            "trust_boundaries": [{"id": "tb-1", "crosses": "auth"}]}
        seeded = CC.seed_candidates({}, tm)
        self.assertEqual(len(seeded), 1, "only the crown-jewel flow leads a candidate, not the standard one")
        self.assertEqual(seeded[0]["target_end_state"]["kind"], "money-movement")
        self.assertTrue(all(l["status"] == "candidate" and "finding_id" not in l for l in seeded[0]["legs"]))

    def test_ranked_doc_validates_and_honors_invariant(self):
        tm = {"sensitive_flows": [{"id": "sf-1", "name": "t", "kind": "money-movement",
                                   "value_tier": "crown-jewel", "break_impact": "x",
                                   "surface_refs": ["/api/t"]}],
              "trust_boundaries": [{"id": "tb", "crosses": "auth"}]}
        doc = CC.build_document("t", CC.seed_candidates({}, tm), inputs_seen=["target_model.json"])
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        self.assertEqual(SV.validate(doc, schema), [])
        self.assertEqual(CC.invariant_errors(doc), [])
        self.assertEqual(doc["candidates"][0]["rank"], 1)

    def test_no_feeders_is_empty_and_valid(self):
        doc = CC.build_document("t", CC.seed_candidates({}, {}))
        self.assertEqual(doc["candidates"], [])
        self.assertEqual(CC.invariant_errors(doc), [])


class SkillWiring(unittest.TestCase):
    def test_review_manifest_declares_optional_candidate_artifact(self):
        text = (SKILL / "review.md").read_text(encoding="utf-8")
        m = re.search(r"```json\s*(\{.*?\})\s*```", text, re.DOTALL)
        self.assertIsNotNone(m)
        manifest = json.loads(m.group(1))
        arts = manifest.get("artifacts", [])
        cc = [a for a in arts if a.get("path") == "chain_candidates.json"]
        self.assertTrue(cc, "manifest must declare chain_candidates.json")
        self.assertEqual(cc[0].get("schema"), "skills/_contract/chain_candidates.schema.json")
        self.assertFalse(cc[0].get("required", True),
                         "chain_candidates.json must be OPTIONAL (legacy runs emit none -> still PASS)")

    def test_skill_documents_value_targeted_candidates(self):
        text = (SKILL / "SKILL.md").read_text(encoding="utf-8").lower()
        self.assertIn("chain_candidates.json", text)
        self.assertIn("candidate", text)
        self.assertIn("end-state", text)
        self.assertIn("coverage.py", text)  # the ledger-owner invariant is stated
        # it must keep the UNCHANGED promotion gate as the authority
        self.assertIn("chain_validate", text)

    def test_checklist_has_candidate_section(self):
        text = (SKILL / "checklist.md").read_text(encoding="utf-8").lower()
        self.assertIn("candidate", text)


if __name__ == "__main__":
    unittest.main()
