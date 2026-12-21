#!/usr/bin/env python3
"""
T2.1 — the OBJECTIVES / acceptance-criteria AXIS: a completion axis ORTHOGONAL to vuln-class coverage.

redstrike gates vuln-CLASS coverage (coverage_ledger) + hunts false negatives (recall-audit), but scope.yaml
can also declare the client's STATED questions ("is customer PII reachable?", "can an unauth user take over an
account?") as `objectives:`. An engagement can run every class, clear coverage, and still never answer one.

These tests pin the whole axis end to end:
  * objectives are EMITTED into the runtime projection ONLY when declared (absent => byte-identical to before);
  * an unresolved objective is an OPEN-PROOF-GAP — a warning while hunting, a HARD fail once a report exists;
  * an objective answered by a mapped accepted finding is satisfied;
  * an objective answered by a receipt-backed reviewer negative is satisfied;
  * objectives NEVER reduce coverage (SACRED: additive-assert only — can only ADD a proof-gap).

Stdlib only, runnable as `python test_objectives.py` (the CI convention — see scripts/tests/).
"""
import io
import json
import pathlib
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]                   # scripts/
REPO = HERE.parents[2]                      # repo root
sys.path.insert(0, str(SCRIPTS))
sys.path.insert(0, str(REPO / "skills" / "_contract"))
sys.path.insert(0, str(REPO / "cli"))

import recall_audit as ra            # noqa: E402 — the deterministic recall engine (objective_gaps live here)
import verify_completion as vc       # noqa: E402 — the completion gate (_objectives_check)
from redstrike_cli import scope      # noqa: E402 — build_projection (scope.yaml -> runtime projection)


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def valid_finding(**over) -> dict:
    """A finding conforming to the real finding.schema.json, accepted by its inline review block."""
    f = {
        "id": "RS-2026-001",
        "title": "IDOR on the order endpoint",
        "asset": "https://app.acme.com/api/orders/1",
        "category": {"owasp": "A01:2021", "cwe": "CWE-639"},
        "severity": "high",
        "confidence": "confirmed",
        "status": "verified",
        "evidence": [{"type": "request_response", "ref": "findings/evidence/idor-1.txt"}],
        "reproduction": ["As user A request `GET /api/orders/2`", "Observe user B's order returned"],
        "positive_poc": {
            "description": "As user A request user B's order id; the response returns user B's order.",
            "evidence_refs": ["findings/evidence/idor-1.txt"],
        },
        "negative_control": {
            "description": "As user A request user A's own order id (the equivalent in-scope control).",
            "expected": "user A's own order returned",
            "observed": "user A's own order returned",
            "equivalent": True,
            "evidence_refs": ["findings/evidence/idor-negative.txt"],
        },
        "expected_vs_observed": {"expected": "user B's order is returned to user A",
                                 "observed": "user B's order is returned to user A", "result": "confirmed"},
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "evidence_score": {"score": 90, "decision": "pass"},
        "review": {"verdict": "accepted", "reviewer": "idor-verify", "scope_ok": True},
    }
    f.update(over)
    if "cvss_vector" not in over:
        f["cvss_vector"] = {
            "critical": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "high": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            "medium": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
            "low": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
            "info": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
        }.get(str(f.get("severity", "high")).lower(), f.get("cvss_vector"))
    return f


def write_evidence(eng: pathlib.Path, finding: dict) -> None:
    refs = [(item or {}).get("ref") for item in finding.get("evidence", [])]
    for key in ("positive_poc", "negative_control"):
        blk = finding.get(key)
        if isinstance(blk, dict):
            refs += [r for r in (blk.get("evidence_refs") or []) if isinstance(r, str)]
    for ref in dict.fromkeys(r for r in refs if r):
        p = eng / ref
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("GET /api/orders/2\n\nHTTP/1.1 200 OK\n{\"owner\":\"userB\"}\n", encoding="utf-8")


def write_scope_json(eng: pathlib.Path, objectives) -> None:
    """Write the generated runtime/scope.json carrying `objectives` (what scope.build_projection emits)."""
    (eng / "runtime").mkdir(parents=True, exist_ok=True)
    (eng / "runtime" / "scope.json").write_text(
        json.dumps({"engagement": "acme-2026", "source": "scope.yaml", "objectives": objectives}),
        encoding="utf-8")


def arm_report(eng: pathlib.Path) -> None:
    """Make _gates_armed() fire the HARD path (a consolidated report exists = claiming DONE)."""
    (eng / "report").mkdir(parents=True, exist_ok=True)
    (eng / "report" / "findings_consolidated.json").write_text(
        json.dumps({"findings": [], "attack_chains": []}), encoding="utf-8")


BASE_SCOPE = {
    "engagement": "acme-2026-12",
    "authorized_by": "sec@acme / auth-1",
    "window": {"start": "2026-12-01T00:00:00Z", "end": "2026-12-14T23:59:59Z"},
    "in_scope": {"domains": ["*.acme.com"], "cidrs": [], "urls": ["https://app.acme.com"]},
    "out_of_scope": {"domains": ["admin.acme.com"], "cidrs": []},
    "rules": {"no_dos": True, "rate_limit_rps": 20},
}


# --------------------------------------------------------------------------- #
# 1) objectives are projected ONLY when declared (absent => byte-identical)
# --------------------------------------------------------------------------- #
class TestProjectionConditionalEmit(unittest.TestCase):
    @staticmethod
    def _strip_ts(proj: dict) -> dict:
        d = dict(proj)
        d.pop("generated_at", None)   # a per-call timestamp — not part of the shape
        return d

    def test_absent_objectives_not_projected(self):
        proj = scope.build_projection(dict(BASE_SCOPE))
        self.assertNotIn("objectives", proj)
        json.dumps(proj)  # serializable

    def test_absent_is_byte_identical_except_for_the_key(self):
        """Declaring objectives adds EXACTLY one key; every other projection field is untouched."""
        without = scope.build_projection(dict(BASE_SCOPE))
        with_objs = scope.build_projection(
            {**BASE_SCOPE, "objectives": [{"id": "OBJ-1", "question": "account takeover?",
                                           "maps_to": ["idor", "auth-bypass"]}]})
        self.assertIn("objectives", with_objs)
        # the ONLY delta vs the no-objectives projection is the objectives key
        delta = dict(self._strip_ts(with_objs))
        delta.pop("objectives")
        self.assertEqual(delta, self._strip_ts(without))

    def test_scope_targets_and_rules_unchanged_by_objectives(self):
        """SACRED: objectives never touch in_scope / out_of_scope / rules / window (never narrow the hunt)."""
        without = scope.build_projection(dict(BASE_SCOPE))
        with_objs = scope.build_projection({**BASE_SCOPE, "objectives": [{"id": "OBJ-1"}]})
        for k in ("in_scope", "out_of_scope", "rules", "window", "authorized_by"):
            self.assertEqual(with_objs[k], without[k], k)

    def test_projected_shape_and_maps_to(self):
        proj = scope.build_projection(
            {**BASE_SCOPE, "objectives": [
                {"id": "OBJ-1", "question": "Is PII reachable?", "maps_to": ["idor", "CWE-200"]},
                {"id": "OBJ-2", "question": "acct takeover?"},     # no maps_to
                {"question": "dropped — no id"},                    # dropped: missing id
            ]})
        objs = proj["objectives"]
        self.assertEqual([o["id"] for o in objs], ["OBJ-1", "OBJ-2"])
        self.assertEqual(objs[0]["maps_to"], ["idor", "CWE-200"])
        self.assertNotIn("maps_to", objs[1])
        json.dumps(proj)

    def test_empty_objectives_list_not_projected(self):
        self.assertNotIn("objectives", scope.build_projection({**BASE_SCOPE, "objectives": []}))


# --------------------------------------------------------------------------- #
# 2) an unresolved objective -> open-proof-gap (warn pre-report / HARD at report)
# --------------------------------------------------------------------------- #
class TestUnresolvedObjectiveGate(unittest.TestCase):
    def _eng(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        return pathlib.Path(self._tmp.name)

    def test_warns_while_hunting(self):
        eng = self._eng()
        write_scope_json(eng, [{"id": "OBJ-1", "question": "account takeover?", "maps_to": ["idor"]}])
        hard, warns = vc._objectives_check(eng, [])  # no accepted finding, no report -> mid-hunt
        self.assertEqual(hard, [])
        self.assertTrue(any("OBJ-1" in w for w in warns))
        self.assertTrue(any("becomes a hard gate once a report exists" in w for w in warns))

    def test_hard_at_report(self):
        eng = self._eng()
        write_scope_json(eng, [{"id": "OBJ-1", "question": "account takeover?", "maps_to": ["idor"]}])
        arm_report(eng)
        hard, warns = vc._objectives_check(eng, [])
        self.assertTrue(any("OBJ-1" in h for h in hard))
        self.assertTrue(any("objectives gate" in h for h in hard))

    def test_no_objectives_is_noop(self):
        # No objectives declared => the gate returns nothing, even once a report exists (byte-identical).
        eng = self._eng()
        arm_report(eng)
        self.assertEqual(vc._objectives_check(eng, [valid_finding()]), ([], []))

    def test_validate_engagement_surfaces_objective_errors(self):
        """End-to-end: the JSON gate output carries a non-empty objective_errors and does not PASS when a
        report-present engagement leaves an objective unanswered (gate_ok binding)."""
        eng = self._eng()
        (eng / "scope.yaml").write_text("engagement: acme\n", encoding="utf-8")
        f = valid_finding()
        write_evidence(eng, f)
        (eng / "findings.json").write_text(json.dumps([f]), encoding="utf-8")
        write_scope_json(eng, [{"id": "OBJ-9", "question": "unanswered question"}])
        arm_report(eng)
        buf = io.StringIO()
        with redirect_stdout(buf):
            ok = vc.validate_engagement(eng, as_json=True)
        payload = json.loads(buf.getvalue())
        self.assertFalse(ok)
        self.assertTrue(payload["objective_errors"])
        self.assertTrue(any("OBJ-9" in e for e in payload["objective_errors"]))


# --------------------------------------------------------------------------- #
# 3) an objective answered by a mapped accepted finding -> satisfied
# --------------------------------------------------------------------------- #
class TestObjectiveResolvedByFinding(unittest.TestCase):
    def _eng(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        return pathlib.Path(self._tmp.name)

    def test_maps_to_matches_accepted_finding_category(self):
        eng = self._eng()
        arm_report(eng)
        write_scope_json(eng, [{"id": "OBJ-1", "question": "PII reachable?", "maps_to": ["CWE-639"]}])
        f = valid_finding()  # accepted (inline review), category.cwe == CWE-639
        hard, warns = vc._objectives_check(eng, [f])
        self.assertEqual(hard, [])
        self.assertEqual(warns, [])

    def test_objective_ref_on_finding_resolves_even_without_maps_to(self):
        eng = self._eng()
        arm_report(eng)
        write_scope_json(eng, [{"id": "OBJ-2", "question": "acct takeover?"}])  # no maps_to
        f = valid_finding(id="RS-2026-002", objective_ref=["OBJ-2"])
        self.assertEqual(vc._objectives_check(eng, [f]), ([], []))

    def test_rejected_finding_does_not_resolve(self):
        """Only a REPORTABLE (accepted/blocked) finding answers an objective — a rejected one does not."""
        eng = self._eng()
        arm_report(eng)
        write_scope_json(eng, [{"id": "OBJ-1", "maps_to": ["CWE-639"]}])
        f = valid_finding(status="rejected",
                          review={"verdict": "rejected", "reviewer": "idor-verify",
                                  "rejection_class": "false-positive"})
        hard, _ = vc._objectives_check(eng, [f])
        self.assertTrue(hard)  # the rejected finding doesn't answer it -> still an open-proof-gap


# --------------------------------------------------------------------------- #
# 4) an objective answered by a receipt-backed negative -> satisfied
# --------------------------------------------------------------------------- #
class TestObjectiveResolvedByReceiptNegative(unittest.TestCase):
    def _eng(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        return pathlib.Path(self._tmp.name)

    def _write_answer(self, eng, entry):
        rd = eng / "reviews"
        rd.mkdir(parents=True, exist_ok=True)
        (rd / "objective_answers.json").write_text(json.dumps(entry), encoding="utf-8")

    def test_receipt_backed_negative_resolves(self):
        eng = self._eng()
        arm_report(eng)
        write_scope_json(eng, [{"id": "OBJ-3", "question": "can an unauth user take over an account?"}])
        (eng / "reviews").mkdir(parents=True, exist_ok=True)
        (eng / "reviews" / "obj3_proof.md").write_text(
            "Tested every auth/reset flow with two identities; takeover NOT possible. See run log.\n",
            encoding="utf-8")
        self._write_answer(eng, {"OBJ-3": {"answer": "negative", "reviewer": "recall-audit",
                                           "evidence_ref": "reviews/obj3_proof.md"}})
        self.assertEqual(vc._objectives_check(eng, []), ([], []))

    def test_receipt_id_backed_negative_resolves(self):
        eng = self._eng()
        arm_report(eng)
        write_scope_json(eng, [{"id": "OBJ-3", "question": "x"}])
        self._write_answer(eng, [{"id": "OBJ-3", "answer": "negative", "receipt": "operator-captured"}])
        self.assertEqual(vc._objectives_check(eng, []), ([], []))

    def test_unbacked_assertion_is_not_an_answer(self):
        """A bare "it's negative" with NO receipt and NO resolving evidence is NOT an answer — still a gap."""
        eng = self._eng()
        arm_report(eng)
        write_scope_json(eng, [{"id": "OBJ-3", "question": "x"}])
        self._write_answer(eng, {"OBJ-3": {"answer": "negative"}})  # no receipt, no evidence_ref
        hard, _ = vc._objectives_check(eng, [])
        self.assertTrue(any("OBJ-3" in h for h in hard))

    def test_evidence_ref_to_missing_file_is_not_backed(self):
        eng = self._eng()
        arm_report(eng)
        write_scope_json(eng, [{"id": "OBJ-3", "question": "x"}])
        self._write_answer(eng, {"OBJ-3": {"answer": "negative", "evidence_ref": "reviews/nope.md"}})
        hard, _ = vc._objectives_check(eng, [])
        self.assertTrue(hard)


# --------------------------------------------------------------------------- #
# 5) objectives NEVER reduce coverage (SACRED: additive-assert only)
# --------------------------------------------------------------------------- #
class TestObjectivesNeverReduceCoverage(unittest.TestCase):
    def _eng(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        return pathlib.Path(self._tmp.name)

    def _run_json(self, eng):
        buf = io.StringIO()
        with redirect_stdout(buf):
            ok = vc.validate_engagement(eng, as_json=True)
        return ok, json.loads(buf.getvalue())

    def test_pure_emitter_only_adds(self):
        objs = [{"id": "OBJ-1"}, {"id": "OBJ-2"}]
        # resolving an id only REMOVES gaps (never adds a coverage obligation)
        self.assertEqual(len(ra.objective_gaps(objs, set())), 2)
        self.assertEqual(len(ra.objective_gaps(objs, {"OBJ-1"})), 1)
        self.assertEqual(ra.objective_gaps(objs, {"OBJ-1", "OBJ-2"}), [])
        self.assertEqual(ra.objective_gaps([], set()), [])  # no objectives -> nothing

    def test_coverage_fields_unchanged_by_declaring_objectives(self):
        """Declaring objectives changes ONLY the objective axis — every coverage-related gate output is
        byte-identical, and the class-level finding results are untouched (objectives never narrow the hunt)."""
        # a mid-hunt engagement (no report): coverage is a warning, not a hard gate
        base = self._eng()
        (base / "scope.yaml").write_text("engagement: acme\n", encoding="utf-8")
        f = valid_finding()
        write_evidence(base, f)
        (base / "findings.json").write_text(json.dumps([f]), encoding="utf-8")
        ok_a, a = self._run_json(base)

        # IDENTICAL engagement + a declared (unresolved) objective
        with_objs = self._eng()
        (with_objs / "scope.yaml").write_text("engagement: acme\n", encoding="utf-8")
        f2 = valid_finding()
        write_evidence(with_objs, f2)
        (with_objs / "findings.json").write_text(json.dumps([f2]), encoding="utf-8")
        write_scope_json(with_objs, [{"id": "OBJ-1", "question": "unanswered"}])
        ok_b, b = self._run_json(with_objs)

        # the coverage axis + the per-finding results are unchanged
        for key in ("coverage_errors", "coverage_floor_errors", "recon_depth_errors",
                    "whitebox_errors", "candidate_reconciliation_errors"):
            self.assertEqual(a[key], b[key], key)
        self.assertEqual(a["results"], b["results"])
        # both still PASS mid-hunt (the objective is only a WARNING pre-report — it never fails a clean run)
        self.assertTrue(ok_a)
        self.assertTrue(ok_b)
        # the only delta is the objective axis: a[] had none, b[] surfaces an unresolved-objective warning
        self.assertEqual(a["objective_errors"], [])
        self.assertEqual(b["objective_errors"], [])
        self.assertTrue(any("OBJ-1" in w for w in b["warnings"]))
        self.assertFalse(any("OBJ-1" in w for w in a["warnings"]))


if __name__ == "__main__":
    unittest.main()
