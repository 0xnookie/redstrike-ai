#!/usr/bin/env python3
"""Tests for T1.6 — true one-click retest (cli/redstrike_cli/retest.py).

Covers the DETERMINISTIC machinery (the LLM executor leg is stubbed behind the injectable runner seam):
  • finding + reproduction + evidence loading from the engagement's single source of truth;
  • owning-class derivation (explicit field / review.reviewer / CWE map / unresolved);
  • the session-staleness decision (offline JWT-exp), pure over an accounts list;
  • reading the gated retest workspace (executor findings + `<class>-verify` verdict) → confirmed/absent;
  • classification into still-open-fresh-evidence / fixed / changed / needs-engine, incl. the HARD
    no-false-fix rule (fixed requires the gate to have RE-RUN);
  • the verdict validates against skills/_contract/retest_verdict.schema.json;
  • the scan_diff one-finding adapter (a retest verdict drives fixed/open classification);
  • the render_report / engagement-docs retest wiring (retest.md is located + parsed + rendered);
  • the destructive carve-out (capability-level only);
  • end-to-end run_retest with a stub runner (still-open / fixed / needs-engine).

Stdlib only, runnable as `python test_retest.py` (the CI convention). No engine, no network.
"""
import base64
import json
import pathlib
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve()
CLI = HERE.parents[1]
REPO = HERE.parents[2]
sys.path.insert(0, str(CLI))                       # cli/
sys.path.insert(0, str(REPO / "scripts"))          # scripts/ (scan_diff, structvalidate, dedup, render_report)

from redstrike_cli import retest as rt  # noqa: E402
import structvalidate  # noqa: E402
import scan_diff as sd  # noqa: E402
import dedup  # noqa: E402
import render_report  # noqa: E402

CANON = dedup.canonical_key
SCHEMA = json.loads(
    (REPO / "skills" / "_contract" / "retest_verdict.schema.json").read_text(encoding="utf-8"))


def _finding(fid="RS-2026-001", asset="https://app.acme.com/api/orders?id=1", cwe="CWE-639",
             sev="high", reviewer="idor-verify", **over):
    f = {"id": fid, "title": f"IDOR at {asset}", "asset": asset, "category": {"cwe": cwe},
         "severity": sev, "confidence": "confirmed", "status": "verified",
         "evidence": [{"type": "http", "ref": "poc/idor.http"}],
         "reproduction": ["GET /api/orders?id=1 as user A", "observe user B's order"]}
    if reviewer:
        f["review"] = {"verdict": "accepted", "reviewer": reviewer}
    f.update(over)
    return f


def _mk_engagement(tmp: pathlib.Path, finding: dict) -> pathlib.Path:
    eng = tmp / "engagements" / "acme-2026"
    (eng / "report").mkdir(parents=True)
    (eng / "report" / "findings_consolidated.json").write_text(
        json.dumps({"findings": [finding]}), encoding="utf-8")
    return eng


def _jwt(exp: int) -> str:
    """A 3-segment JWT carrying only an `exp` claim (decode_jwt_exp reads the payload, never verifies)."""
    def b64(obj):
        raw = json.dumps(obj).encode()
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
    return f"{b64({'alg': 'none', 'typ': 'JWT'})}.{b64({'exp': exp})}."


# --------------------------------------------------------------------------------------------------
class LoadFinding(unittest.TestCase):
    def test_loads_from_consolidated_report(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _mk_engagement(pathlib.Path(d), _finding())
            f = rt.load_finding(eng, "RS-2026-001")
            self.assertIsNotNone(f)
            self.assertEqual(f["asset"], "https://app.acme.com/api/orders?id=1")
            self.assertEqual(rt.reproduction_of(f), ["GET /api/orders?id=1 as user A",
                                                     "observe user B's order"])
            self.assertEqual(rt.evidence_refs_of(f), ["poc/idor.http"])

    def test_falls_back_to_per_skill_findings(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d) / "engagements" / "acme-2026"
            (eng / "idor").mkdir(parents=True)
            (eng / "idor" / "findings.json").write_text(json.dumps([_finding("RS-2026-009")]),
                                                        encoding="utf-8")
            self.assertIsNotNone(rt.load_finding(eng, "RS-2026-009"))

    def test_missing_finding_is_none(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _mk_engagement(pathlib.Path(d), _finding())
            self.assertIsNone(rt.load_finding(eng, "RS-2026-999"))


class OwningClass(unittest.TestCase):
    def test_explicit_class_field_wins(self):
        self.assertEqual(rt.owning_class({"class": "sqli-inband"}), "sqli-inband")

    def test_reviewer_name_derives_class(self):
        self.assertEqual(rt.owning_class(_finding(reviewer="xss-reflected-verify")), "xss-reflected")

    def test_cwe_map_fallback(self):
        self.assertEqual(rt.owning_class({"category": {"cwe": "CWE-89"}}), "sqli-inband")

    def test_unresolved_is_none(self):
        self.assertIsNone(rt.owning_class({"category": {"cwe": "CWE-99999"}}))


class Destructive(unittest.TestCase):
    def test_destructive_class(self):
        self.assertTrue(rt.is_destructive({}, "upload-rce"))

    def test_cleanup_record_implies_destructive(self):
        self.assertTrue(rt.is_destructive({"cleanup": {"mechanism": "x", "removed": True}}, "idor"))

    def test_benign_class(self):
        self.assertFalse(rt.is_destructive(_finding(), "idor"))


class SessionStaleness(unittest.TestCase):
    def test_expired_jwt_is_stale(self):
        accts = [{"id": "userA", "secret": {"token": _jwt(1000)}}]
        d = rt.session_staleness(accts, now=5000.0)
        self.assertTrue(d["stale"])
        self.assertEqual(d["identities"][0]["status"], "expired")

    def test_live_jwt_is_not_stale(self):
        accts = [{"id": "userA", "secret": {"token": _jwt(99999)}}]
        d = rt.session_staleness(accts, now=1000.0)
        self.assertFalse(d["stale"])

    def test_no_accounts(self):
        d = rt.session_staleness([], now=1000.0)
        self.assertFalse(d["stale"])
        self.assertIn("nothing to refresh", d["reason"])


class ReadWorkspace(unittest.TestCase):
    def _ws(self, eng, fid):
        ws = eng / "retest" / fid
        (ws / "reviews").mkdir(parents=True)
        return ws

    def test_accepted_fresh_finding_is_confirmed_present(self):
        with tempfile.TemporaryDirectory() as d:
            orig = _finding()
            eng = _mk_engagement(pathlib.Path(d), orig)
            ws = self._ws(eng, "RS-2026-001")
            fresh = _finding("RS-2026-100", sev="high", reviewer=None)
            ws.joinpath("findings.json").write_text(json.dumps([fresh]), encoding="utf-8")
            ws.joinpath("reviews", "RS-2026-100.verdict.json").write_text(
                json.dumps({"verdict": "accepted", "reviewer": "idor-verify"}), encoding="utf-8")
            res = rt.read_retest_results(eng, orig, "idor", canonical_key=CANON)
            self.assertTrue(res.gate_ran)
            self.assertTrue(res.confirmed_present)
            self.assertEqual(res.fresh_severity, "high")
            self.assertEqual(res.reviewer_verdict, "accepted")

    def test_rejected_fresh_finding_is_not_present_but_gate_ran(self):
        with tempfile.TemporaryDirectory() as d:
            orig = _finding()
            eng = _mk_engagement(pathlib.Path(d), orig)
            ws = self._ws(eng, "RS-2026-001")
            fresh = _finding("RS-2026-100", reviewer=None)
            ws.joinpath("findings.json").write_text(json.dumps([fresh]), encoding="utf-8")
            ws.joinpath("reviews", "RS-2026-100.verdict.json").write_text(
                json.dumps({"verdict": "rejected", "reviewer": "idor-verify"}), encoding="utf-8")
            res = rt.read_retest_results(eng, orig, "idor", canonical_key=CANON)
            self.assertTrue(res.gate_ran)
            self.assertFalse(res.confirmed_present)

    def test_empty_workspace_gate_did_not_run(self):
        with tempfile.TemporaryDirectory() as d:
            orig = _finding()
            eng = _mk_engagement(pathlib.Path(d), orig)
            res = rt.read_retest_results(eng, orig, "idor", canonical_key=CANON)
            self.assertFalse(res.gate_ran)


class Classify(unittest.TestCase):
    def test_still_open_same_severity(self):
        res = rt.RetestLegResult(gate_ran=True, confirmed_present=True, fresh_severity="high")
        self.assertEqual(rt.classify("high", True, res), rt.STILL_OPEN)

    def test_changed_severity(self):
        res = rt.RetestLegResult(gate_ran=True, confirmed_present=True, fresh_severity="medium")
        self.assertEqual(rt.classify("high", True, res), rt.CHANGED)

    def test_fixed_requires_gate_ran_and_absent(self):
        res = rt.RetestLegResult(gate_ran=True, confirmed_present=False)
        self.assertEqual(rt.classify("high", True, res), rt.FIXED)

    def test_leg_not_run_is_needs_engine_never_fixed(self):
        res = rt.RetestLegResult(gate_ran=False, confirmed_present=False)
        self.assertEqual(rt.classify("high", False, res), rt.NEEDS_ENGINE)

    def test_gate_not_run_is_needs_engine_never_fixed(self):
        # leg ran but produced no gated evidence -> must NOT be called fixed.
        res = rt.RetestLegResult(gate_ran=False, confirmed_present=False)
        self.assertEqual(rt.classify("high", True, res), rt.NEEDS_ENGINE)


class Verdict(unittest.TestCase):
    def _verdict(self, status, res, *, destructive=False):
        leg = rt.LegRun(ran=(status != rt.NEEDS_ENGINE), rc=0)
        return rt.build_verdict(_finding(), "idor", status, leg, res,
                                {"stale": False, "reason": "live", "refreshed": []},
                                destructive=destructive, canonical_key=CANON,
                                engine_name="claude-code", generated="2026-12-01T00:00:00Z")

    def test_still_open_verdict_validates(self):
        res = rt.RetestLegResult(gate_ran=True, confirmed_present=True, reviewer_verdict="accepted",
                                 fresh_severity="high", fresh_finding_id="RS-2026-100",
                                 evidence_refs=["poc/retest.http"])
        v = self._verdict(rt.STILL_OPEN, res)
        self.assertEqual(structvalidate.validate(v, SCHEMA), [])
        self.assertEqual(v["status"], "still-open-fresh-evidence")
        self.assertEqual(v["baseline"]["key"]["class"], "cwe:cwe-639")

    def test_fixed_verdict_validates(self):
        res = rt.RetestLegResult(gate_ran=True, confirmed_present=False)
        v = self._verdict(rt.FIXED, res)
        self.assertEqual(structvalidate.validate(v, SCHEMA), [])

    def test_needs_engine_verdict_validates_and_asserts_no_fix(self):
        res = rt.RetestLegResult(gate_ran=False)
        v = self._verdict(rt.NEEDS_ENGINE, res)
        self.assertEqual(structvalidate.validate(v, SCHEMA), [])
        self.assertFalse(v["retest"]["gate_ran"])
        self.assertIn("NO fix", v["note"])

    def test_destructive_verdict_is_capability_only(self):
        res = rt.RetestLegResult(gate_ran=True, confirmed_present=True, fresh_severity="critical")
        v = rt.build_verdict(_finding(sev="critical"), "upload-rce", rt.STILL_OPEN,
                             rt.LegRun(ran=True, rc=0), res,
                             {"stale": False, "reason": "", "refreshed": []},
                             destructive=True, canonical_key=CANON)
        self.assertTrue(v["retest"]["destructive"])
        self.assertTrue(v["retest"]["capability_only"])


class ScanDiffWiring(unittest.TestCase):
    def test_verdict_feeds_scan_diff_adapter(self):
        v = {"status": "fixed"}
        rep = sd.retest_report(v, _finding(sev="high"))
        self.assertEqual(rep["summary"]["fixed"], 1)


class RenderReportWiring(unittest.TestCase):
    def test_retest_md_is_located_parsed_and_rendered(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _mk_engagement(pathlib.Path(d), _finding())
            verdict = {"finding_id": "RS-2026-001", "class": "idor",
                       "status": "still-open-fresh-evidence",
                       "baseline": {"severity": "high", "title": "IDOR"},
                       "retest": {"reviewer_verdict": "accepted", "evidence_refs": ["poc/retest.http"]},
                       "reproduction": ["GET /api/orders?id=1"]}
            diff = sd.retest_report({"status": "still-open-fresh-evidence",
                                     "retest": {"fresh_severity": "high"}}, _finding(sev="high"))
            md = rt.render_retest_markdown(verdict, _finding(), diff)
            rt.write_retest_doc(eng, md)
            # render_report locates the retest doc-type source under the engagement...
            spec = render_report.DOC_SPECS["retest"]
            src = render_report.resolve_input(eng, spec)
            self.assertIsNotNone(src)
            # ...parses it into a structured model with the expected sections...
            model = render_report.parse_markdown_report(src.read_text(encoding="utf-8"))
            titles = [s.title for s in model.sections]
            self.assertIn("Retest Verdict", titles)
            self.assertIn("Changes since last assessment", titles)
            # ...and packages it (HTML always-on, stdlib) without raising.
            results = render_report.render_document(model, eng / "report" / "package", ["html"],
                                                    stem=spec.stem, spec=spec)
            self.assertTrue(any(r.rendered for r in results))
            self.assertTrue((eng / "report" / "package" / "retest.html").is_file())


class EndToEnd(unittest.TestCase):
    """run_retest with a STUB runner that writes the workspace the executor+reviewer would write."""

    def _stub(self, eng, fid, *, fresh_sev=None, verdict="accepted", write=True):
        def runner(prompt):
            if write:
                ws = eng / "retest" / fid
                (ws / "reviews").mkdir(parents=True, exist_ok=True)
                fresh = _finding("RS-2026-100", sev=(fresh_sev or "high"), reviewer=None)
                ws.joinpath("findings.json").write_text(json.dumps([fresh]), encoding="utf-8")
                ws.joinpath("reviews", "RS-2026-100.verdict.json").write_text(
                    json.dumps({"verdict": verdict, "reviewer": "idor-verify"}), encoding="utf-8")
            return rt.LegRun(ran=True, rc=0, note="stub")
        return runner

    def test_still_open_end_to_end(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _mk_engagement(pathlib.Path(d), _finding())
            out = rt.run_retest(REPO, eng, "RS-2026-001",
                                runner=self._stub(eng, "RS-2026-001", fresh_sev="high"))
            self.assertEqual(out.status, rt.STILL_OPEN)
            self.assertEqual(out.class_slug, "idor")
            # verdict file written + schema-valid
            v = json.loads(pathlib.Path(out.verdict_path).read_text(encoding="utf-8"))
            self.assertEqual(structvalidate.validate(v, SCHEMA), [])
            # scan_diff + retest doc produced
            self.assertTrue((eng / "retest" / "RS-2026-001.scan_diff.json").is_file())
            self.assertTrue((eng / "engagement-docs" / "retest.md").is_file())
            self.assertEqual(out.scan_diff["summary"]["unchanged"], 1)

    def test_changed_end_to_end(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _mk_engagement(pathlib.Path(d), _finding(sev="high"))
            out = rt.run_retest(REPO, eng, "RS-2026-001",
                                runner=self._stub(eng, "RS-2026-001", fresh_sev="medium"))
            self.assertEqual(out.status, rt.CHANGED)
            self.assertEqual(out.scan_diff["summary"]["severity_changed"], 1)

    def test_fixed_end_to_end(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _mk_engagement(pathlib.Path(d), _finding())
            # executor wrote a fresh finding but the reviewer REJECTED it -> re-proved absent -> fixed
            out = rt.run_retest(REPO, eng, "RS-2026-001",
                                runner=self._stub(eng, "RS-2026-001", verdict="rejected"))
            self.assertEqual(out.status, rt.FIXED)
            self.assertEqual(out.scan_diff["summary"]["fixed"], 1)

    def test_needs_engine_when_leg_does_not_run(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _mk_engagement(pathlib.Path(d), _finding())
            out = rt.run_retest(REPO, eng, "RS-2026-001",
                                runner=lambda prompt: rt.LegRun(ran=False, note="no engine"))
            self.assertEqual(out.status, rt.NEEDS_ENGINE)
            # NO fix asserted, and no scan_diff fed (a non-result can't be a fix)
            self.assertIsNone(out.scan_diff)
            v = json.loads(pathlib.Path(out.verdict_path).read_text(encoding="utf-8"))
            self.assertFalse(v["retest"]["gate_ran"])

    def test_default_runner_without_engine_is_needs_engine(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _mk_engagement(pathlib.Path(d), _finding())
            out = rt.run_retest(REPO, eng, "RS-2026-001", engine=None)  # default runner, no engine
            self.assertEqual(out.status, rt.NEEDS_ENGINE)

    def test_unknown_finding_errors(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _mk_engagement(pathlib.Path(d), _finding())
            out = rt.run_retest(REPO, eng, "RS-2026-404", runner=lambda p: rt.LegRun(ran=True))
            self.assertEqual(out.status, "error")

    def test_unresolved_class_errors(self):
        with tempfile.TemporaryDirectory() as d:
            # a finding with no class/reviewer and an unmapped CWE can't derive its owning class
            f = _finding(cwe="CWE-99999", reviewer=None)
            eng = _mk_engagement(pathlib.Path(d), f)
            out = rt.run_retest(REPO, eng, "RS-2026-001", runner=lambda p: rt.LegRun(ran=True))
            self.assertEqual(out.status, "error")

    def test_dry_run_builds_prompt_and_invokes_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _mk_engagement(pathlib.Path(d), _finding())
            called = {"n": 0}

            def runner(prompt):
                called["n"] += 1
                return rt.LegRun(ran=True)
            out = rt.run_retest(REPO, eng, "RS-2026-001", runner=runner, dry_run=True)
            self.assertEqual(out.status, "dry-run")
            self.assertEqual(called["n"], 0)
            self.assertIn("idor", out.prompt)
            self.assertFalse((eng / "retest").exists())


if __name__ == "__main__":
    unittest.main()
