#!/usr/bin/env python3
"""
Unit tests for the estate-planner / internal-estate attack-graph planner (Tier-3 capability, one altitude
ABOVE the strategist):
  - estate_plan.schema.json is a valid, versioned, CLOSED planning artifact whose shape ENFORCES the
    planner invariant: a `ledger_owner` pinned to coverage.py (it writes no ledger), an edge `status` that
    is EXACTLY {confirmed, candidate} (no third 'assumed'/'hypothesized' state that could launder an
    unproven transition into a solid edge), an `evidence` $def so a confirmed edge cites its
    finding/chain/AD-path source, and a path `status` that is also {confirmed, candidate}.
  - a well-formed estate_plan validates; the invariant-violating variants (a bad edge status, an extra
    root key, a missing required edge field, a malformed finding id, a bad path status) FAIL — proven
    against the same stdlib schema checker the mechanical gate (verify_completion.py) uses when
    `jsonschema` isn't installed.
  - the CONFIRMED-vs-CANDIDATE rule is well-defined and self-consistent — proven with a reference
    implementation (`estate_plan_invariant_errors`) that mirrors skills/estate-planner/SKILL.md "CONFIRMED
    vs CANDIDATE edges": every confirmed edge cites real evidence; every candidate edge cites none; a path
    is confirmed only if every edge is confirmed. (The planner itself is an LLM-driven skill; the reference
    rule proves the contract it must satisfy.)
  - the estate-planner skill is wired review-only (emits estate_plan.json, NOT findings → no verify.md)
    with its review.md manifest declaring estate_plan.json + the schema, and carries its Skill-tool binding.

Stdlib only, runnable as `python test_estate_planner.py` (the CI convention).
"""
import importlib.util
import json
import pathlib
import re
import unittest

HERE = pathlib.Path(__file__).resolve()
ROOT = HERE.parents[2]
CONTRACT = ROOT / "skills" / "_contract"
SCHEMA_PATH = CONTRACT / "estate_plan.schema.json"
ESTATE = ROOT / "skills" / "estate-planner"
BINDING = ROOT / ".claude" / "skills" / "redstrike-estate-planner" / "SKILL.md"


def _load_vc():
    """Load verify_completion.py by path (reuse its stdlib schema checker)."""
    spec = importlib.util.spec_from_file_location("rs_vc_estatetest", CONTRACT / "verify_completion.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _valid_plan():
    """A well-formed estate plan: a confirmed kerberoast leg + a candidate ADCS leg toward domain-admin."""
    return {
        "version": 1,
        "engagement": "acme-estate-2026-12",
        "generated_at": "2026-12-05T00:00:00Z",
        "iteration": 0,
        "inputs_seen": ["findings.json", "chains.json", "ad_context.json", "host_discovery.json",
                        "coverage_ledger.json", "surface_ledger.json"],
        "ledger_owner": "coverage.py",
        "objectives": [
            {"id": "obj-da", "label": "Domain Admin", "node": "priv:da", "kind": "domain-admin",
             "priority": 1, "rationale": "full domain control = engagement crown jewel"},
        ],
        "nodes": [
            {"id": "host:foothold", "kind": "reached-state", "label": "assumed-breach foothold",
             "host": "ws01", "reached": True},
            {"id": "cred:svc_sql", "kind": "credential", "label": "svc_sql hash", "principal": "SVC_SQL"},
            {"id": "priv:da", "kind": "objective", "label": "Domain Admin", "principal": "DOMAIN ADMINS"},
        ],
        "edges": [
            {"id": "e1", "from": "host:foothold", "to": "cred:svc_sql",
             "technique": "ad-kerberos:kerberoast", "status": "confirmed",
             "evidence": {"finding_ids": ["RS-2026-014"], "notes": "roastable SPN cracked offline"},
             "class": "ad-kerberos", "severity": "high", "rationale": "roastable SPN cracked"},
            {"id": "e2", "from": "cred:svc_sql", "to": "priv:da",
             "technique": "ad-adcs:esc1", "status": "candidate", "candidate_for": "ad-adcs",
             "class": "ad-adcs", "severity": "critical",
             "rationale": "ESC1 template looks abusable from svc_sql — hunt to confirm"},
        ],
        "paths": [
            {"objective": "obj-da", "edges": ["e1", "e2"], "rank": 1, "status": "candidate",
             "confidence": "medium", "impact": "critical", "score": 7.5,
             "rationale": "kerberoast (confirmed) then ESC1 (candidate — confirm via ad-adcs)"},
        ],
        "next_actions": [
            {"rank": 1, "class": "ad-adcs", "host": "ca01", "objective": "obj-da",
             "advances_edge": "e2", "depth_hint": "deep",
             "rationale": "confirm the ESC1 candidate to complete the #1 path to DA"},
        ],
        "notes": "initial post-foothold graph",
    }


class SchemaShape(unittest.TestCase):
    def setUp(self):
        self.schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

    def test_valid_json_and_versioned_closed_root(self):
        self.assertIn("version", self.schema.get("properties", {}),
                      "estate_plan schema must declare a root 'version' (drift guard)")
        self.assertIs(self.schema.get("additionalProperties"), False,
                      "root must be a closed object")
        for req in ("version", "engagement", "generated_at", "iteration", "nodes", "edges"):
            self.assertIn(req, self.schema.get("required", []))

    def test_edge_status_is_exactly_confirmed_candidate(self):
        enum = self.schema["$defs"]["edge"]["properties"]["status"]["enum"]
        self.assertEqual(enum, ["confirmed", "candidate"],
                         "INVARIANT: an unproven transition is a candidate — no third 'assumed' state")
        for laundering in ("assumed", "hypothesized", "likely", "proven"):
            self.assertNotIn(laundering, enum)

    def test_edge_requires_status_and_has_evidence_def(self):
        req = self.schema["$defs"]["edge"]["required"]
        for k in ("id", "from", "to", "technique", "status"):
            self.assertIn(k, req)
        self.assertIn("evidence", self.schema["$defs"],
                      "a confirmed edge must be able to cite its finding/chain/AD-path source")
        ev = self.schema["$defs"]["evidence"]["properties"]
        for k in ("finding_ids", "chain_ids", "ad_paths"):
            self.assertIn(k, ev)
        # finding ids must carry the RS-YYYY-NNN pattern so a fabricated id is caught by the schema
        self.assertEqual(ev["finding_ids"]["items"].get("pattern"), "^RS-[0-9]{4}-[0-9]{3,}$")

    def test_path_status_is_confirmed_candidate(self):
        enum = self.schema["$defs"]["path"]["properties"]["status"]["enum"]
        self.assertEqual(enum, ["confirmed", "candidate"],
                         "a path is confirmed only if every edge is confirmed, else candidate")

    def test_ledger_owner_pinned_to_coverage(self):
        self.assertEqual(self.schema["properties"]["ledger_owner"].get("const"), "coverage.py",
                         "the estate-planner asserts coverage.py is the sole ledger owner")

    def test_no_skip_state_anywhere(self):
        # neither edges, paths, nor next_actions carry a 'skipped' truth-state — the planner never skips
        txt = SCHEMA_PATH.read_text(encoding="utf-8")
        edge_status = self.schema["$defs"]["edge"]["properties"]["status"]["enum"]
        path_status = self.schema["$defs"]["path"]["properties"]["status"]["enum"]
        self.assertNotIn("skipped", edge_status)
        self.assertNotIn("skipped", path_status)
        self.assertNotIn('"skipped"', txt, "no 'skipped' enum value anywhere in the planning schema")


class SchemaValidation(unittest.TestCase):
    """Validate sample docs with the mechanical gate's own stdlib checker."""

    def setUp(self):
        self.vc = _load_vc()
        self.schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

    def _errs(self, doc):
        return self.vc._stdlib_schema_errors(doc, self.schema)

    def test_valid_plan_passes(self):
        self.assertEqual(self._errs(_valid_plan()), [],
                         "a well-formed estate_plan must validate clean")

    def test_bad_edge_status_fails(self):
        bad = _valid_plan()
        bad["edges"][1]["status"] = "assumed"
        errs = self._errs(bad)
        self.assertTrue(errs, "an off-enum edge status must be rejected by the schema")
        self.assertTrue(any("not one of" in e for e in errs))

    def test_extra_root_key_fails(self):
        bad = _valid_plan()
        bad["signals_used"] = ["param:injectable"]  # a ledger-ish field the planner must not add
        errs = self._errs(bad)
        self.assertTrue(any("unexpected property 'signals_used'" in e for e in errs),
                        "the closed root must reject stray keys")

    def test_missing_required_edge_field_fails(self):
        bad = _valid_plan()
        del bad["edges"][0]["status"]
        errs = self._errs(bad)
        self.assertTrue(any("missing required 'status'" in e for e in errs))

    def test_malformed_finding_id_fails(self):
        bad = _valid_plan()
        bad["edges"][0]["evidence"]["finding_ids"] = ["not-an-id"]
        errs = self._errs(bad)
        self.assertTrue(errs, "a finding id outside RS-YYYY-NNN must be rejected")
        self.assertTrue(any("does not match pattern" in e for e in errs))

    def test_bad_path_status_fails(self):
        bad = _valid_plan()
        bad["paths"][0]["status"] = "walkable"
        self.assertTrue(self._errs(bad), "an off-enum path status must be rejected")

    def test_empty_path_edges_fails(self):
        bad = _valid_plan()
        bad["paths"][0]["edges"] = []
        self.assertTrue(self._errs(bad), "a path with no edges (empty evidence chain) must be rejected")

    def test_minimal_plan_without_optional_sections_validates(self):
        minimal = {
            "version": 1, "engagement": "x", "generated_at": "2026-12-05T00:00:00Z",
            "iteration": 0, "nodes": [], "edges": [],
        }
        self.assertEqual(self._errs(minimal), [],
                         "a minimal (web-only / pre-objective) estate_plan must still validate — additive shape")


# ---------------------------------------------------------------------------
# CONFIRMED-vs-CANDIDATE edge rule — the critical architecture invariant.
# A reference implementation (mirrors skills/estate-planner/SKILL.md "CONFIRMED vs CANDIDATE edges"),
# so the test proves the rule is well-defined, schema-supported, and self-consistent. The estate-planner
# itself is an LLM-driven skill; this is the contract its output must satisfy.
# ---------------------------------------------------------------------------

def _edge_has_evidence(edge):
    ev = edge.get("evidence") or {}
    return bool(ev.get("finding_ids") or ev.get("chain_ids") or ev.get("ad_paths"))


def estate_plan_invariant_errors(plan):
    """Return error strings for a plan that violates the CONFIRMED-vs-CANDIDATE + graph-coherence rules.
    [] => the plan honors the contract. ORDER + objective-prioritization only; every solid edge is proven."""
    out = []
    node_ids = {n["id"] for n in plan.get("nodes", [])}
    if len(node_ids) != len(plan.get("nodes", [])):
        out.append("duplicate node id")
    edges = {e["id"]: e for e in plan.get("edges", [])}
    if len(edges) != len(plan.get("edges", [])):
        out.append("duplicate edge id")
    obj_ids = {o["id"] for o in plan.get("objectives", [])}

    for e in plan.get("edges", []):
        if e["from"] not in node_ids:
            out.append(f"edge {e['id']}: from '{e['from']}' is not a node")
        if e["to"] not in node_ids:
            out.append(f"edge {e['id']}: to '{e['to']}' is not a node")
        if e["status"] == "confirmed":
            # THE RULE: a confirmed edge is SOLID => it MUST cite real evidence.
            if not _edge_has_evidence(e):
                out.append(f"edge {e['id']}: confirmed edge cites NO evidence "
                           f"(finding_ids/chain_ids/ad_paths) — unproven edges must be 'candidate'")
        elif e["status"] == "candidate":
            # THE RULE: a candidate edge is UNPROVEN => it carries no solid proof; it names what to hunt.
            if _edge_has_evidence(e):
                out.append(f"edge {e['id']}: candidate edge carries evidence — a proven edge must be "
                           f"'confirmed', not laundered as a candidate")
            if not e.get("candidate_for"):
                out.append(f"edge {e['id']}: candidate edge should name candidate_for (the class to hunt)")

    for o in plan.get("objectives", []):
        if o["node"] not in node_ids:
            out.append(f"objective {o['id']}: node '{o['node']}' is not a graph node")

    for i, p in enumerate(plan.get("paths", [])):
        if p["objective"] not in obj_ids:
            out.append(f"path[{i}]: objective '{p['objective']}' is not an objective")
        leg_edges = [edges.get(eid) for eid in p["edges"]]
        if any(le is None for le in leg_edges):
            out.append(f"path[{i}]: references an edge id with no edge")
            continue
        all_confirmed = all(le["status"] == "confirmed" for le in leg_edges)
        # THE RULE: a path's status is never stronger than its weakest edge.
        if p["status"] == "confirmed" and not all_confirmed:
            out.append(f"path[{i}]: marked confirmed but has a candidate leg — a path is confirmed "
                       f"only if EVERY edge is confirmed")
        if p["status"] == "candidate" and all_confirmed:
            out.append(f"path[{i}]: marked candidate but every edge is confirmed — it is a confirmed path")

    for a in plan.get("next_actions", []):
        if not a.get("class"):
            out.append("next_action: must name a routed class to hunt (order-only, never a skip)")
        if a.get("advances_edge") and a["advances_edge"] not in edges:
            out.append(f"next_action: advances_edge '{a['advances_edge']}' is not an edge")
    return out


class ConfirmedCandidateInvariant(unittest.TestCase):
    def test_valid_plan_honors_the_rule(self):
        self.assertEqual(estate_plan_invariant_errors(_valid_plan()), [],
                         "the reference plan must honor the confirmed/candidate + coherence contract")

    def test_confirmed_edge_without_evidence_is_rejected(self):
        bad = _valid_plan()
        bad["edges"][0]["evidence"] = {}  # a confirmed edge with no proof
        errs = estate_plan_invariant_errors(bad)
        self.assertTrue(any("cites NO evidence" in e for e in errs),
                        "a confirmed edge MUST resolve to a real finding/chain/AD-path")

    def test_confirmed_edge_missing_evidence_key_is_rejected(self):
        bad = _valid_plan()
        del bad["edges"][0]["evidence"]
        self.assertTrue(any("cites NO evidence" in e for e in estate_plan_invariant_errors(bad)))

    def test_candidate_edge_with_evidence_is_rejected(self):
        bad = _valid_plan()
        bad["edges"][1]["evidence"] = {"finding_ids": ["RS-2026-099"]}  # proven => must be confirmed
        self.assertTrue(any("laundered as a candidate" in e for e in estate_plan_invariant_errors(bad)))

    def test_confirmed_path_with_candidate_leg_is_rejected(self):
        bad = _valid_plan()
        bad["paths"][0]["status"] = "confirmed"  # but e2 is a candidate
        self.assertTrue(any("marked confirmed but has a candidate leg" in e
                            for e in estate_plan_invariant_errors(bad)))

    def test_fully_confirmed_path_must_not_be_candidate(self):
        plan = _valid_plan()
        plan["edges"][1]["status"] = "confirmed"
        plan["edges"][1]["evidence"] = {"chain_ids": ["chain-adcs-esc1"]}
        plan["edges"][1].pop("candidate_for", None)
        # path still says candidate but now every leg is confirmed
        self.assertTrue(any("every edge is confirmed" in e for e in estate_plan_invariant_errors(plan)))
        # fix the path status => clean
        plan["paths"][0]["status"] = "confirmed"
        self.assertEqual(estate_plan_invariant_errors(plan), [])

    def test_edge_endpoints_must_be_nodes(self):
        bad = _valid_plan()
        bad["edges"][0]["to"] = "cred:ghost"
        self.assertTrue(any("is not a node" in e for e in estate_plan_invariant_errors(bad)))

    def test_next_action_must_name_a_class(self):
        bad = _valid_plan()
        bad["next_actions"][0]["class"] = ""
        self.assertTrue(any("must name a routed class" in e for e in estate_plan_invariant_errors(bad)))


class SkillWiring(unittest.TestCase):
    def test_skill_files_present(self):
        for f in ("SKILL.md", "checklist.md", "review.md"):
            self.assertTrue((ESTATE / f).is_file(), f"estate-planner missing {f}")

    def test_review_only_no_verify(self):
        self.assertFalse((ESTATE / "verify.md").is_file(),
                         "estate-planner emits estate_plan.json, not findings — it must stay review-only")

    def test_required_sections(self):
        text = (ESTATE / "SKILL.md").read_text(encoding="utf-8")
        for h in ("## Interview", "## Goal", "## Phases", "## Safety"):
            self.assertIn(h, text)
        self.assertTrue("## Steps" in text or "## Orchestration" in text)

    def test_invariant_and_rule_stated_prominently(self):
        text = (ESTATE / "SKILL.md").read_text(encoding="utf-8").lower()
        self.assertIn("absolute invariant", text)
        self.assertIn("coverage.py", text)
        self.assertIn("never", text)
        self.assertIn("confirmed", text)
        self.assertIn("candidate", text)
        # it must position itself ABOVE the strategist
        self.assertIn("strategist", text)

    def test_review_manifest_declares_schema(self):
        text = (ESTATE / "review.md").read_text(encoding="utf-8")
        m = re.search(r"```json\s*(\{.*?\})\s*```", text, re.DOTALL)
        self.assertIsNotNone(m, "review.md must embed a JSON manifest")
        manifest = json.loads(m.group(1))
        arts = manifest.get("artifacts", [])
        self.assertTrue(
            any(a.get("path") == "estate_plan.json"
                and a.get("schema") == "skills/_contract/estate_plan.schema.json"
                for a in arts),
            "manifest must declare estate_plan.json with the estate_plan schema ref")
        self.assertFalse(any(a.get("path") == "findings.json" for a in arts),
                         "a planning skill must not declare findings.json")

    def test_skill_tool_binding_present(self):
        self.assertTrue(BINDING.is_file(),
                        "estate-planner must carry its .claude/skills/redstrike-estate-planner/SKILL.md binding")
        text = BINDING.read_text(encoding="utf-8")
        self.assertIn("name: redstrike-estate-planner", text)
        self.assertIn("estate_plan.json", text)


if __name__ == "__main__":
    unittest.main()
