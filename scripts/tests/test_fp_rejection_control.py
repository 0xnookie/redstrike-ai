#!/usr/bin/env python3
"""
Unit tests for the FP-REJECTION-CONTROL gate (T2.2) in skills/_contract/verify_completion.py.

counterevidence.md says a candidate is only "ruled out" when it is disproven WITH evidence (a negative
control / a verified in-path control), and biases to open-proof-gap when unsure — but until this gate NOTHING
mechanically required a cited control for a `false-positive` rejection, so a reviewer could stamp
`rejection_class: false-positive` with no control at all (a false NEGATIVE hiding a real bug). This proves the
gate makes that rule mechanical:

  * a `rejected` + `rejection_class: false-positive` finding WITH a non-empty false_positive_checks[] AND a
    cited control (a decisive/control note, a control keyword in the checks, or a negative-control artifact
    ref) STANDS — no error, no warning;
  * the same finding WITHOUT a cited control / without checks is DOWNGRADED to open-proof-gap — a WARNING
    before a report, a HARD fail once the gates arm (a report present) — recall-safe (surfaced, never a
    silent reject);
  * a NON-false-positive rejection (duplicate / out-of-scope / open-proof-gap) is untouched;
  * an ACCEPTED finding is untouched;
  * the inline review{} block and the authoritative reviews/<id>.verdict.json are merged (a control cited in
    EITHER place supports the rejection);
  * SACRED: the gate never forces a reject — it only converts an unsupported reject to a surfaced gap.

Exercised against TEMP engagement fixtures only (never engagements/). Stdlib only, runnable as
`python test_fp_rejection_control.py` (the CI convention).
"""
import importlib.util
import io
import json
import pathlib
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

HERE = pathlib.Path(__file__).resolve()
ROOT = HERE.parents[2]
CONTRACT = ROOT / "skills" / "_contract"


def _load(modname, path):
    spec = importlib.util.spec_from_file_location(modname, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[modname] = mod
    spec.loader.exec_module(mod)
    return mod


vc = _load("rs_vc_fptest", CONTRACT / "verify_completion.py")


def finding(review, **over):
    """A rejected finding shell (the gate reads id / review / evidence); other fields keep it schema-plausible
    for the end-to-end path."""
    f = {"id": "RS-2026-001", "title": "A refuted candidate", "asset": "https://app.acme.com/x",
         "category": {"cwe": "CWE-89"}, "severity": "info", "confidence": "tentative", "status": "rejected",
         "evidence": [{"type": "tool_output", "ref": "sqli/log.txt"}], "reproduction": ["probe param q"],
         "review": review}
    f.update(over)
    return f


def rej(rejection_class="false-positive", checks=None, **extra):
    r = {"verdict": "rejected", "reviewer": "sqli-inband-verify", "rejection_class": rejection_class}
    if checks is not None:
        r["false_positive_checks"] = checks
    r.update(extra)
    return r


def build_eng(d, findings, report, verdict_files=None):
    eng = pathlib.Path(d)
    (eng / "scope.yaml").write_text("engagement: x\nauthorized_by: sec@acme / auth-1\n", encoding="utf-8")
    (eng / "findings.json").write_text(json.dumps(findings), encoding="utf-8")
    if verdict_files:
        (eng / "reviews").mkdir(parents=True, exist_ok=True)
        for fid, vd in verdict_files.items():
            (eng / "reviews" / f"{fid}.verdict.json").write_text(json.dumps(vd), encoding="utf-8")
    if report:  # a consolidated report present => the gates arm (the engagement claims DONE)
        (eng / "report").mkdir(parents=True, exist_ok=True)
        (eng / "report" / "findings_consolidated.json").write_text(json.dumps(findings), encoding="utf-8")
    return eng


def gate(f, report, verdict_files=None):
    """(hard, warns) from the FP-rejection-control gate against a one-finding engagement."""
    with tempfile.TemporaryDirectory() as d:
        eng = build_eng(d, [f], report, verdict_files)
        findings, _ = vc._discover_engagement_findings(eng)
        return vc._fp_rejection_control_check(eng, findings)


# --------------------------------------------------------------------------- #
# 1) a SUPPORTED false-positive rejection stands (checks + a cited control)
# --------------------------------------------------------------------------- #
class Supported(unittest.TestCase):
    def test_decisive_note_plus_checks_stands(self):
        f = finding(rej(checks=["re-sent a well-formed body"],
                        decisive="auth sits behind the sanitiser: a well-formed body returns 401"))
        for report in (False, True):
            hard, warns = gate(f, report=report)
            self.assertEqual(hard, [], f"report={report}")
            self.assertEqual(warns, [], f"report={report}")

    def test_control_keyword_in_checks_stands(self):
        # checks themselves name the negative control -> control cited, no decisive needed
        f = finding(rej(checks=["negative control: payload rejected, benign variant accepted — attributable"]))
        hard, warns = gate(f, report=True)
        self.assertEqual(hard, [])
        self.assertEqual(warns, [])

    def test_negative_control_artifact_ref_stands(self):
        # a negative-control evidence artifact backs the rejection
        f = finding(rej(checks=["compared against the control request"]),
                    evidence=[{"type": "request_response", "ref": "sqli/negative-control.txt"}])
        hard, warns = gate(f, report=True)
        self.assertEqual(hard, [])
        self.assertEqual(warns, [])


# --------------------------------------------------------------------------- #
# 2) an UNSUPPORTED false-positive is downgraded (warn pre-report / hard at report)
# --------------------------------------------------------------------------- #
class Unsupported(unittest.TestCase):
    def test_no_checks_no_control_warns_before_report(self):
        f = finding(rej())  # no false_positive_checks, no decisive/control note
        hard, warns = gate(f, report=False)
        self.assertEqual(hard, [])              # warn-only while hunting
        self.assertTrue(warns)
        self.assertIn("open-proof-gap", warns[0].lower())
        self.assertIn("RS-2026-001", warns[0])

    def test_no_checks_no_control_hard_at_report(self):
        f = finding(rej())
        hard, warns = gate(f, report=True)      # the gates arm -> HARD
        self.assertTrue(hard)
        self.assertEqual(warns, [])
        self.assertIn("fp-rejection-control gate", hard[0])
        self.assertIn("open-proof-gap", hard[0].lower())

    def test_checks_present_but_no_cited_control_is_downgraded(self):
        # a non-empty checks list whose entries cite NO control, and no decisive note -> still unsupported
        f = finding(rej(checks=["looked at the response", "the 500 went away"]))
        hard, warns = gate(f, report=True)
        self.assertTrue(hard)
        self.assertIn("cited control", hard[0])

    def test_cited_control_but_empty_checks_is_downgraded(self):
        # a decisive control note but an EMPTY checks list -> still missing the checks requirement
        f = finding(rej(checks=[], decisive="the in-path control handles it"))
        hard, warns = gate(f, report=True)
        self.assertTrue(hard)
        self.assertIn("non-empty false_positive_checks", hard[0])

    def test_blank_checks_entries_do_not_count(self):
        f = finding(rej(checks=["  ", ""], decisive="in-path control"))
        hard, _ = gate(f, report=True)
        self.assertTrue(hard)                   # whitespace-only entries are not a non-empty checks list


# --------------------------------------------------------------------------- #
# 3) non-false-positive rejections + accepted findings are untouched
# --------------------------------------------------------------------------- #
class OutOfScope(unittest.TestCase):
    def test_duplicate_rejection_untouched(self):
        f = finding(rej(rejection_class="duplicate"))   # no checks, no control — still untouched
        hard, warns = gate(f, report=True)
        self.assertEqual(hard, [])
        self.assertEqual(warns, [])

    def test_out_of_scope_rejection_untouched(self):
        f = finding(rej(rejection_class="out-of-scope"))
        hard, warns = gate(f, report=True)
        self.assertEqual(hard, [])
        self.assertEqual(warns, [])

    def test_open_proof_gap_rejection_untouched(self):
        # already an open-proof-gap — the recall-safe target state, never re-flagged
        f = finding(rej(rejection_class="open-proof-gap"))
        hard, warns = gate(f, report=True)
        self.assertEqual(hard, [])
        self.assertEqual(warns, [])

    def test_accepted_finding_untouched(self):
        f = finding({"verdict": "accepted", "reviewer": "sqli-inband-verify"}, status="verified")
        hard, warns = gate(f, report=True)
        self.assertEqual(hard, [])
        self.assertEqual(warns, [])


# --------------------------------------------------------------------------- #
# 4) inline block + authoritative verdict file are merged
# --------------------------------------------------------------------------- #
class VerdictFileMerge(unittest.TestCase):
    def test_rejection_class_from_verdict_file_is_honored(self):
        # inline carries no rejection_class; the authoritative verdict file says false-positive + a control
        f = finding({"verdict": "rejected", "reviewer": "sqli-inband-verify"})
        vf = {"verdict": "rejected", "reviewer": "sqli-inband-verify", "rejection_class": "false-positive"}
        hard, _ = gate(f, report=True, verdict_files={"RS-2026-001": vf})
        self.assertTrue(hard)                   # unsupported (file gave no checks / control) -> downgraded

    def test_control_in_verdict_file_supports_inline_fp(self):
        # inline says false-positive with no control; the verdict FILE supplies the checks + decisive control
        f = finding(rej())
        vf = {"verdict": "rejected", "reviewer": "sqli-inband-verify", "rejection_class": "false-positive",
              "false_positive_checks": ["well-formed body re-sent"], "decisive": "auth behind the sanitiser"}
        hard, warns = gate(f, report=True, verdict_files={"RS-2026-001": vf})
        self.assertEqual(hard, [])              # a control cited in the FILE supports the rejection
        self.assertEqual(warns, [])


# --------------------------------------------------------------------------- #
# 5) end-to-end wiring through validate_engagement
# --------------------------------------------------------------------------- #
class EndToEnd(unittest.TestCase):
    def test_validate_engagement_surfaces_and_binds_the_error(self):
        with tempfile.TemporaryDirectory() as d:
            eng = build_eng(d, [finding(rej())], report=True)
            buf = io.StringIO()
            with redirect_stdout(buf):
                vc.validate_engagement(eng, as_json=True)
            payload = json.loads(buf.getvalue())
            self.assertIn("fp_rejection_control_errors", payload)
            self.assertTrue(payload["fp_rejection_control_errors"])
            self.assertFalse(payload["pass"])   # the gate is bound into the overall verdict

    def test_validate_engagement_key_present_when_clean(self):
        with tempfile.TemporaryDirectory() as d:
            # a supported false-positive -> the FP-control gate contributes no error
            f = finding(rej(checks=["well-formed body re-sent"], decisive="auth behind the sanitiser"))
            eng = build_eng(d, [f], report=False)
            buf = io.StringIO()
            with redirect_stdout(buf):
                vc.validate_engagement(eng, as_json=True)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["fp_rejection_control_errors"], [])


if __name__ == "__main__":
    unittest.main()
