#!/usr/bin/env python3
"""
Unit tests for EXECUTION-PROVENANCE BINDING (T1.1) -- the fix that closes the fabrication hole: a
fork/subagent could `Write` a plausible-looking dynamic evidence artifact (request_response / oob_callback /
dom_capture) that seals clean, resolves clean, reads non-circular, yet was NEVER sent. This proves:

  * scripts/evidence_capture.py stamps an execution RECEIPT (receipt_id + outcome + request fingerprint)
    into runtime/audit.jsonl for a dynamic artifact and returns the receipt_id on the evidence object, and
    verify_completion._load_audit_receipts resolves it;
  * the verify_completion.py --engagement gate (_execution_provenance_check) FLAGS a confirmed/Medium+
    dynamic-evidence finding whose dynamic artifact has no success receipt -- WARN before a report, HARD once
    a report exists -- and routes it to needs-evidence (never reject-FP);
  * the exemptions are explicit: a white-box code_citation finding (no wire artifact) and an operator-captured
    artifact (receipt_id sentinel) are never flagged;
  * a fail/unknown-outcome receipt does NOT satisfy the gate, and discounts the evidence_score
    request_response + readback components (T2.6).

Exercised against TEMP engagement fixtures only (never engagements/). Stdlib only, runnable as
`python test_evidence_provenance.py` (the CI convention).
"""
import importlib.util
import json
import pathlib
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
ROOT = HERE.parents[2]
CONTRACT = ROOT / "skills" / "_contract"
sys.path.insert(0, str(SCRIPTS))

import evidence_capture  # noqa: E402
import evidence_score  # noqa: E402
import rs_http  # noqa: E402


def _load(modname, path):
    spec = importlib.util.spec_from_file_location(modname, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[modname] = mod
    spec.loader.exec_module(mod)
    return mod


vc = _load("rs_vc_provtest", CONTRACT / "verify_completion.py")


def finding(evidence, **over):
    f = {"id": "RS-2026-001", "title": "Dynamic-evidence finding", "asset": "https://app.acme.com/x",
         "category": {"cwe": "CWE-79"}, "severity": "high", "confidence": "confirmed", "status": "verified",
         "evidence": evidence, "reproduction": ["send payload"],
         "review": {"verdict": "accepted", "reviewer": "xss-reflected-verify"}}
    f.update(over)
    return f


def build_eng(d, f, report):
    eng = pathlib.Path(d)
    (eng / "scope.yaml").write_text("engagement: x\nauthorized_by: sec@acme / auth-1\n", encoding="utf-8")
    (eng / "findings.json").write_text(json.dumps([f]), encoding="utf-8")
    if report:  # a consolidated report present => the gates arm (the engagement claims DONE)
        (eng / "report").mkdir(parents=True, exist_ok=True)
        (eng / "report" / "findings_consolidated.json").write_text(json.dumps([f]), encoding="utf-8")
    return eng


def gate(f, report):
    """(hard, warns) from the execution-provenance gate against a one-finding engagement (no receipts)."""
    with tempfile.TemporaryDirectory() as d:
        eng = build_eng(d, f, report)
        findings, _ = vc._discover_engagement_findings(eng)
        return vc._execution_provenance_check(eng, findings)


# --------------------------------------------------------------------------- #
# 1) receipt stamping through evidence_capture.py (the sanctioned path)
# --------------------------------------------------------------------------- #
class ReceiptStamping(unittest.TestCase):
    def test_dynamic_capture_stamps_resolvable_success_receipt(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            obj = evidence_capture.capture(
                eng, "RS-2026-001", "request_response",
                content="GET /x HTTP/1.1\nHost: app.acme.com\n\nHTTP/1.1 200 OK\nmarker",
                outcome="success", req_method="GET", req_host="app.acme.com", req_path="/x")
            # the evidence object carries a receipt_id
            self.assertIn("receipt_id", obj)
            self.assertTrue(obj["receipt_id"].startswith("rcpt-"))
            # the audit.jsonl receipt resolves to outcome:success
            receipts = vc._load_audit_receipts(eng)
            self.assertEqual(receipts.get(obj["receipt_id"]), "success")
            # the raw receipt line carries the custody fields + the receipt fields
            line = json.loads((eng / "runtime" / "audit.jsonl").read_text(encoding="utf-8").strip().splitlines()[-1])
            self.assertEqual(line["action"], "receipt")
            self.assertEqual(line["outcome"], "success")
            self.assertEqual(line["receipt_id"], obj["receipt_id"])
            self.assertIn("GET app.acme.com/x", line["request_fingerprint"])

    def test_receipt_id_is_stable_and_content_bound(self):
        with tempfile.TemporaryDirectory() as d1, tempfile.TemporaryDirectory() as d2:
            a = evidence_capture.capture(pathlib.Path(d1), "RS-2026-001", "oob_callback",
                                         content='{"hit":"dns"}', outcome="success",
                                         req_method="GET", req_host="h", req_path="/p")
            b = evidence_capture.capture(pathlib.Path(d2), "RS-2026-001", "oob_callback",
                                         content='{"hit":"dns"}', outcome="success",
                                         req_method="GET", req_host="h", req_path="/p")
            self.assertEqual(a["receipt_id"], b["receipt_id"])  # stable (reproducible)
            c = evidence_capture.capture(pathlib.Path(d2), "RS-2026-001", "oob_callback",
                                         content='{"hit":"DIFFERENT"}', outcome="success",
                                         req_method="GET", req_host="h", req_path="/p")
            self.assertNotEqual(a["receipt_id"], c["receipt_id"])  # different bytes -> different id

    def test_static_type_gets_no_receipt(self):
        with tempfile.TemporaryDirectory() as d:
            obj = evidence_capture.capture(pathlib.Path(d), "RS-2026-001", "poc_script",
                                           content="print('poc')")
            self.assertNotIn("receipt_id", obj)  # poc_script is not a dynamic wire artifact

    def test_operator_captured_stamps_sentinel(self):
        with tempfile.TemporaryDirectory() as d:
            obj = evidence_capture.capture(pathlib.Path(d), "RS-2026-001", "dom_capture",
                                           content="<html>marker</html>", operator_captured=True)
            self.assertEqual(obj["receipt_id"], evidence_capture.OPERATOR_RECEIPT_ID)


# --------------------------------------------------------------------------- #
# 2) the gate: a confirmed/Medium+ dynamic finding needs a success receipt
# --------------------------------------------------------------------------- #
class GateNoReceipt(unittest.TestCase):
    def test_dynamic_finding_no_receipt_warns_before_report(self):
        hard, warns = gate(finding([{"type": "request_response", "ref": "e.txt"}]), report=False)
        self.assertEqual(hard, [])          # warn-only before a report (legacy-safe)
        self.assertTrue(warns)
        self.assertIn("receipt", warns[0].lower())

    def test_dynamic_finding_no_receipt_hard_at_report(self):
        # STRICT enforcement (T1.1 rollout complete): mere ABSENCE of a receipt HARD-fails once a report
        # exists. The sanctioned tooling (rs_http / evidence_capture.py) stamps a receipt on every dynamic
        # capture, so no receipt means the sanctioned proof path was not used (a hand-written file seals +
        # resolves clean yet never hit the wire). Routes to needs-evidence / open-proof-gap, never reject-FP.
        hard, warns = gate(finding([{"type": "request_response", "ref": "e.txt"}]), report=True)
        self.assertTrue(hard)               # absence is now a HARD blocker at report
        self.assertIn("needs-evidence", hard[0].lower())   # routes to needs-evidence, never reject-FP
        self.assertIn("open-proof-gap", hard[0].lower())

    def test_low_tentative_finding_is_out_of_scope(self):
        # the gate only bites a confirmed OR Medium+ finding; a low/tentative one is untouched.
        f = finding([{"type": "request_response", "ref": "e.txt"}], severity="low", confidence="tentative")
        hard, warns = gate(f, report=True)
        self.assertEqual(hard, [])
        self.assertEqual(warns, [])

    def test_non_reportable_finding_is_out_of_scope(self):
        f = finding([{"type": "request_response", "ref": "e.txt"}],
                    review={"verdict": "rejected", "reviewer": "xss-reflected-verify"})
        hard, warns = gate(f, report=True)
        self.assertEqual(hard, [])


class GateBacked(unittest.TestCase):
    def test_success_receipt_satisfies_the_gate(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            (eng / "scope.yaml").write_text("engagement: x\n", encoding="utf-8")
            obj = evidence_capture.capture(eng, "RS-2026-001", "request_response",
                                           content="GET /x\n\n200 marker", outcome="success",
                                           req_method="GET", req_host="app.acme.com", req_path="/x")
            f = finding([obj])
            (eng / "findings.json").write_text(json.dumps([f]), encoding="utf-8")
            (eng / "report").mkdir(parents=True, exist_ok=True)
            (eng / "report" / "findings_consolidated.json").write_text(json.dumps([f]), encoding="utf-8")
            findings, _ = vc._discover_engagement_findings(eng)
            hard, warns = vc._execution_provenance_check(eng, findings)
            self.assertEqual(hard, [])      # a real success receipt backs the artifact -> clean

    def test_fail_receipt_does_not_satisfy_the_gate(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            (eng / "scope.yaml").write_text("engagement: x\n", encoding="utf-8")
            obj = evidence_capture.capture(eng, "RS-2026-001", "request_response",
                                           content="GET /x\n\n403 denied", outcome="fail",
                                           req_method="GET", req_host="app.acme.com", req_path="/x")
            f = finding([obj])
            (eng / "findings.json").write_text(json.dumps([f]), encoding="utf-8")
            (eng / "report").mkdir(parents=True, exist_ok=True)
            (eng / "report" / "findings_consolidated.json").write_text(json.dumps([f]), encoding="utf-8")
            findings, _ = vc._discover_engagement_findings(eng)
            hard, _ = vc._execution_provenance_check(eng, findings)
            self.assertTrue(hard)           # outcome=fail does NOT count as a backing success receipt
            self.assertIn("not 'success'", hard[0])


# --------------------------------------------------------------------------- #
# 3) explicit exemptions
# --------------------------------------------------------------------------- #
class Exemptions(unittest.TestCase):
    def test_code_citation_only_is_exempt(self):
        f = finding([{"type": "code_citation", "file": "a.php", "line": 10, "snippet": "system($x)"}])
        hard, warns = gate(f, report=True)
        self.assertEqual(hard, [])          # white-box: no dynamic wire artifact -> gate no-ops
        self.assertEqual(warns, [])

    def test_operator_captured_is_exempt(self):
        f = finding([{"type": "dom_capture", "ref": "d.html",
                      "receipt_id": evidence_capture.OPERATOR_RECEIPT_ID}])
        hard, warns = gate(f, report=True)
        self.assertEqual(hard, [])          # a human captured it; no automated execution to log


# --------------------------------------------------------------------------- #
# 4) end-to-end wiring through validate_engagement + the evidence_score discount
# --------------------------------------------------------------------------- #
class EndToEnd(unittest.TestCase):
    def test_validate_engagement_surfaces_execution_provenance_errors(self):
        import io
        from contextlib import redirect_stdout
        with tempfile.TemporaryDirectory() as d:
            # STRICT enforcement: once a report exists BOTH a CONTRADICTION (a finding that CLAIMS a receipt_id
            # which does not resolve to a success receipt in runtime/audit.jsonl) AND pure absence HARD-fail
            # (absence asserted in GateNoReceipt). This exercises the contradiction hard error end-to-end and
            # its binding into the overall verdict.
            dyn = {"type": "request_response", "ref": "e.txt", "receipt_id": "rcpt-unresolved"}
            eng = build_eng(d, finding([dyn]), report=True)
            buf = io.StringIO()
            with redirect_stdout(buf):
                vc.validate_engagement(eng, as_json=True)
            payload = json.loads(buf.getvalue())
            self.assertIn("execution_provenance_errors", payload)
            self.assertTrue(payload["execution_provenance_errors"])
            self.assertFalse(payload["pass"])  # the gate is bound into the overall verdict


class EvidenceScoreDiscount(unittest.TestCase):
    def test_fail_outcome_discounts_request_response_and_readback(self):
        good = evidence_score.score_components(has_request_response=True, has_readback=True,
                                               has_impact_artifact=True, has_independent_artifact=True)
        self.assertEqual(good.decision, evidence_score.DECISION_PASS)  # outcome defaults success
        bad = evidence_score.score_components(has_request_response=True, has_readback=True,
                                              has_impact_artifact=True, has_independent_artifact=True,
                                              dynamic_outcome="fail")
        self.assertEqual(bad.components["request_response"], 0)
        self.assertEqual(bad.components["readback"], 0)
        self.assertEqual(bad.decision, evidence_score.DECISION_KILL)

    def test_receipts_feed_the_discount_through_inputs_from_finding(self):
        f = {"evidence": [{"type": "request_response", "ref": "e.txt", "receipt_id": "rcpt-x"}]}
        self.assertEqual(evidence_score.inputs_from_finding(f).dynamic_outcome, "success")  # no receipts
        self.assertEqual(evidence_score.inputs_from_finding(f, {"rcpt-x": "fail"}).dynamic_outcome, "fail")
        r = evidence_score.score(evidence_score.inputs_from_finding(f, {"rcpt-x": "fail"}))
        self.assertEqual(r.components["request_response"], 0)

    def test_white_box_code_citation_never_discounted(self):
        wb = evidence_score.score(evidence_score.EvidenceInputs(
            has_request_response=True, white_box=True, has_readback=True,
            has_independent_artifact=True, dynamic_outcome="fail"))
        self.assertEqual(wb.components["request_response"], evidence_score.W_REQUEST_RESPONSE)
        self.assertEqual(wb.components["readback"], evidence_score.W_READBACK)


# --------------------------------------------------------------------------- #
# 5) the sanctioned SEND path (rs_http capture helper) stamps a resolvable success receipt end-to-end
# --------------------------------------------------------------------------- #
class SanctionedPathEndToEnd(unittest.TestCase):
    def test_rs_http_capture_yields_success_receipt_that_satisfies_the_gate(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            (eng / "scope.yaml").write_text("engagement: x\nauthorized_by: sec@acme / auth-1\n",
                                            encoding="utf-8")
            # a COMPLETED HTTP exchange captured through the mandated rs_http spine
            resp = rs_http.Response(
                200, {"Content-Type": "text/html"}, b"<html>marker</html>",
                "https://app.acme.com/x", 12.0, method="GET",
                request_headers={"Accept": "text/html"}, request_body=None)
            obj = resp.capture_evidence(engagement=eng, finding_id="RS-2026-001")
            # the sanctioned capture AUTO-carries a resolvable success receipt — no per-skill change
            self.assertEqual(obj["type"], "request_response")
            self.assertIn("receipt_id", obj)
            self.assertTrue(obj["receipt_id"].startswith("rcpt-"))
            receipts = vc._load_audit_receipts(eng)
            self.assertEqual(receipts.get(obj["receipt_id"]), "success")
            # end-to-end: a confirmed/High finding resting on it PASSES the strict gate at report
            f = finding([obj])
            (eng / "findings.json").write_text(json.dumps([f]), encoding="utf-8")
            (eng / "report").mkdir(parents=True, exist_ok=True)
            (eng / "report" / "findings_consolidated.json").write_text(json.dumps([f]), encoding="utf-8")
            findings, _ = vc._discover_engagement_findings(eng)
            hard, warns = vc._execution_provenance_check(eng, findings)
            self.assertEqual(hard, [])      # the sanctioned send path backs the artifact -> clean

    def test_rs_http_transport_error_stamps_fail_receipt(self):
        # a transport error (no response) is not a success wire send — it must NOT satisfy the gate.
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            resp = rs_http.Response(None, {}, b"", "https://app.acme.com/x", 0.0, error="timed out",
                                    method="GET", request_headers={}, request_body=None)
            obj = resp.capture_evidence(engagement=eng, finding_id="RS-2026-002")
            self.assertIn("receipt_id", obj)
            self.assertEqual(vc._load_audit_receipts(eng).get(obj["receipt_id"]), "fail")


if __name__ == "__main__":
    unittest.main()
