#!/usr/bin/env python3
"""
Unit tests for scripts/ci_scope.py -- the CI diff-scoped continuous mode.

Guarantee: the mode SCOPES an engagement to only the CHANGED attack surface by reducing that change to the
routing SIGNALS it observably produces, feeding them through the SAME coverage.py plan() the orchestrator
uses (so an out-of-scope class is `skipped` WITH a reason, never silently dropped, and an in-scope class
keeps its full escalation floor), and returns a CI-gating result (exit 1 on a new in-scope finding vs a
baseline) alongside the existing machine-readable exports. It composes surface_diff + coverage routing +
scan_diff + export_formats; it adds no new attack class, findings producer, or reviewer.

Stdlib only, runnable as `python test_ci_scope.py` (the CI convention).
"""
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
REPO = HERE.parents[2]
sys.path.insert(0, str(SCRIPTS))

import ci_scope as ci  # noqa: E402
import surface_diff  # noqa: E402
import scan_diff  # noqa: E402
import coverage  # noqa: E402


def F(fid, asset="https://app.acme.com/x?id=1", cwe="CWE-79", sev="high", **over):
    f = {"id": fid, "title": f"Finding {fid}", "asset": asset, "category": {"cwe": cwe},
         "severity": sev, "confidence": "confirmed", "status": "verified",
         "evidence": [{"type": "log", "ref": "e"}], "reproduction": ["x"],
         "review": {"verdict": "accepted", "reviewer": "xss-reflected-verify"}}
    f.update(over)
    return f


class UrlToSignals(unittest.TestCase):
    def test_api_endpoint_signals(self):
        s = ci.signals_from_url("https://app.acme.com/api/orders?id=1")
        self.assertIn("endpoint:api", s)
        self.assertIn("param:any", s)
        self.assertIn("endpoint:https", s)

    def test_auth_and_login_and_reset_and_register(self):
        self.assertIn("flow:login-form", ci.signals_from_url("https://a.com/account/login"))
        self.assertIn("flow:auth", ci.signals_from_url("https://a.com/oauth/authorize"))
        self.assertIn("flow:password-reset", ci.signals_from_url("https://a.com/reset-password"))
        self.assertIn("flow:registration", ci.signals_from_url("https://a.com/signup"))

    def test_graphql_upload_redirect_websocket(self):
        self.assertIn("endpoint:graphql", ci.signals_from_url("https://a.com/graphql"))
        self.assertIn("endpoint:upload", ci.signals_from_url("https://a.com/files/upload"))
        self.assertIn("param:redirect", ci.signals_from_url("https://a.com/go?returnUrl=/x"))
        self.assertIn("endpoint:websocket", ci.signals_from_url("wss://a.com/socket"))

    def test_does_not_fabricate_probe_confirmed_signals(self):
        # observing a URL can NEVER assert a signal that requires a probe (injectable / template / command).
        s = ci.signals_from_url("https://a.com/render?tpl=x&q=1")
        self.assertNotIn("param:injectable", s)
        self.assertNotIn("sink:template", s)
        self.assertNotIn("sink:command", s)

    def test_empty(self):
        self.assertEqual(ci.signals_from_url(""), set())


class TechToSignal(unittest.TestCase):
    def test_known_stacks(self):
        self.assertEqual(ci.signal_for_tech("Next.js 14"), "tech:nextjs")
        self.assertEqual(ci.signal_for_tech("ASP.NET Core 8"), "tech:aspnet")
        self.assertEqual(ci.signal_for_tech("Spring Boot 3.1"), "tech:springboot")

    def test_unrouted_stack_is_none(self):
        self.assertIsNone(ci.signal_for_tech("nginx"))
        self.assertIsNone(ci.signal_for_tech(""))


class SurfaceDiffToSignals(unittest.TestCase):
    def setUp(self):
        base = {"subdomains": ["app.acme.com"],
                "nodes": {"https://app.acme.com/api/orders": {"status": 403, "tech": ["nginx"]}},
                "secrets": []}
        curr = {"subdomains": ["app.acme.com", "beta.acme.com"],
                "nodes": {"https://app.acme.com/api/orders": {"status": 200, "tech": ["nginx", "next.js"]},
                          "https://app.acme.com/account/login": {"status": 200, "tech": ["nginx"]}},
                "secrets": ["stripe@beta"]}
        self.report = surface_diff.build_report(base, curr, generated="2026-01-01T00:00:00Z")

    def test_auth_gate_opened_routes_the_endpoint(self):
        sigs, _ = ci.signals_from_surface_diff(self.report)
        self.assertIn("endpoint:api", sigs)  # the 403->200 /api/orders flip

    def test_tech_drift_routes_the_framework(self):
        sigs, _ = ci.signals_from_surface_diff(self.report)
        self.assertIn("tech:nextjs", sigs)

    def test_new_node_routes_its_shape(self):
        sigs, _ = ci.signals_from_surface_diff(self.report)
        self.assertIn("flow:login-form", sigs)  # the new /account/login node

    def test_new_secret_recorded_as_evidence(self):
        _, ev = ci.signals_from_surface_diff(self.report)
        self.assertEqual(ev.get("_new_secrets"), ["stripe@beta"])


class ChangedFilesToSignals(unittest.TestCase):
    def test_path_heuristic(self):
        sigs, _ = ci.signals_from_changed_files(
            ["src/routes/orders.js", ".github/workflows/deploy.yml", "templates/profile.html",
             "package.json", "src/auth/login.ts"])
        self.assertIn("source:available", sigs)
        self.assertIn("endpoint:api", sigs)
        self.assertIn("param:any", sigs)
        self.assertIn("tech:js-node", sigs)
        self.assertIn("artifact:ci-pipeline", sigs)
        self.assertIn("sink:html-reflect", sigs)
        self.assertIn("artifact:dependency-manifest", sigs)
        self.assertIn("flow:auth", sigs)

    def test_empty_files_empty_signals(self):
        self.assertEqual(ci.signals_from_changed_files([]), (set(), {}))

    def test_source_context_candidate_routing_precise(self):
        # a source-audit candidate carries route (executor) + category (class) + file -> white-box precise
        ctx = {"candidates": [
            {"file": "src/search.py", "category": "sqli", "route": "sqli-inband"},
            {"file": "src/fetch.py", "category": "ssrf"}]}
        s1, _ = ci.signals_from_changed_files(["src/search.py"], ctx)
        self.assertIn("param:injectable", s1)   # sqli's own routing-map trigger
        s2, _ = ci.signals_from_changed_files(["src/fetch.py"], ctx)
        self.assertIn("param:url-fetching", s2)  # ssrf's trigger

    def test_source_context_chain_route_sequence(self):
        ctx = {"chain_candidates": [
            {"id": "scc-001", "file": "src/upload.py", "route_sequence": ["upload-rce", "path-traversal-lfi"]}]}
        s, _ = ci.signals_from_changed_files(["src/upload.py"], ctx)
        # file class triggers: upload-rce/path-traversal-lfi live in the `file` category
        self.assertTrue({"param:file-path", "endpoint:upload"} & s, s)


class ComputeScopeInvariants(unittest.TestCase):
    """The core composition: a restricted signal set -> coverage.plan -> invariant-safe narrowing."""

    def setUp(self):
        self.plan = ci.compute_scope({"endpoint:api", "tech:nextjs", "flow:auth"})
        self.by = {c["id"]: c for c in self.plan["categories"]}

    def test_implicated_class_is_pending(self):
        self.assertEqual(self.by["api"]["status"], "pending")
        self.assertEqual(self.by["framework-nextjs"]["status"], "pending")
        self.assertEqual(self.by["auth"]["status"], "pending")

    def test_untouched_class_skipped_with_a_reason(self):
        # a class the change does NOT implicate is skipped, and the skip ALWAYS carries a reason
        self.assertEqual(self.by["xxe"]["status"], "skipped")
        self.assertTrue(self.by["xxe"]["reason"], "an out-of-scope skip must record a reason")

    def test_universal_baselines_always_run(self):
        for cid in ("security-headers", "secrets", "exposed-surface", "cve-intelligence", "cors"):
            self.assertEqual(self.by[cid]["status"], "pending",
                             f"{cid} is a universal baseline and must run regardless of the diff-scope")

    def test_floor_not_lowered_no_odd_states(self):
        # every class is in a legitimate coverage state; an implicated class is `pending` (owes its full
        # ladder), never a weaker/below-floor state invented by the diff-scope.
        for c in self.plan["categories"]:
            self.assertIn(c["status"], ("pending", "skipped", "n/a", "pipeline"))

    def test_empty_diff_runs_only_baselines_not_attempt_all(self):
        # an EMPTY signal set must mean "nothing observable changed" -> baselines only, NOT attempt-all
        # (attempt-all is coverage.plan's signals=None semantic, which the diff-scope must never trigger).
        empty = ci.compute_scope(set())
        eb = {c["id"]: c for c in empty["categories"]}
        self.assertEqual(eb["security-headers"]["status"], "pending")  # baseline runs
        self.assertEqual(eb["sqli"]["status"], "skipped")              # nothing implicated it

    def test_signals_round_trip_through_coverage_plan(self):
        # the emitted signals.json list feeds coverage.plan directly -> the SAME decision (composition proof)
        sigs = ci.scope_signals_doc(["endpoint:api", "tech:nextjs", "flow:auth"])
        direct = coverage.plan(coverage.load_map(), set(sigs), set())
        dby = {c["id"]: c for c in direct["categories"]}
        self.assertEqual(dby["api"]["status"], self.by["api"]["status"])
        self.assertEqual(dby["framework-nextjs"]["status"], self.by["framework-nextjs"]["status"])


class OrderClasses(unittest.TestCase):
    def setUp(self):
        self.plan = ci.compute_scope({"endpoint:api", "flow:auth", "objref:enumerable", "identities:multi"})
        self.ordered = ci.order_classes(self.plan)

    def test_drops_no_runnable_class(self):
        runnable = {c["id"] for c in self.plan["categories"] if c["status"] in ("pending", "pipeline")}
        self.assertEqual({e["id"] for e in self.ordered}, runnable)

    def test_independent_before_dependent_within_pending(self):
        pend = [e for e in self.ordered if e["status"] == "pending"]
        indep = [e["rank"] for e in pend if e["session_dependence"] == "independent"]
        dep = [e["rank"] for e in pend if e["session_dependence"] == "dependent"]
        if indep and dep:
            self.assertLess(max(indep), min(dep))

    def test_pipeline_runs_last(self):
        pend = [e["rank"] for e in self.ordered if e["status"] == "pending"]
        pipe = [e["rank"] for e in self.ordered if e["status"] == "pipeline"]
        if pend and pipe:
            self.assertGreater(min(pipe), max(pend))


class BuildCiScope(unittest.TestCase):
    def setUp(self):
        base = {"subdomains": ["app.acme.com"],
                "nodes": {"https://app.acme.com/api/orders": {"status": 403, "tech": ["nginx"]}}, "secrets": []}
        curr = {"subdomains": ["app.acme.com", "beta.acme.com"],
                "nodes": {"https://app.acme.com/api/orders": {"status": 200, "tech": ["nginx", "next.js"]}},
                "secrets": []}
        self.sd = surface_diff.build_report(base, curr, generated="2026-01-01T00:00:00Z")
        self.scope = ci.build_ci_scope(surface_report=self.sd, changed_files=["src/routes/orders.js"],
                                       base="v1.0.0", head="v1.1.0", generated="2026-01-01T00:00:00Z")

    def test_mode_and_explicit_scope_recorded(self):
        self.assertEqual(self.scope["mode"], "combined")
        self.assertIs(self.scope["explicit_operator_scope"], True)
        self.assertEqual((self.scope["base"], self.scope["head"]), ("v1.0.0", "v1.1.0"))

    def test_changed_surface_and_signals(self):
        self.assertEqual(self.scope["changed_surface"]["new_subdomains"], ["beta.acme.com"])
        self.assertIn("endpoint:api", self.scope["diff_scope_signals"])
        self.assertIn("tech:nextjs", self.scope["diff_scope_signals"])

    def test_implicated_and_out_of_scope_recorded(self):
        self.assertTrue(any(c["class"] == "api" for c in self.scope["implicated_classes"]))
        self.assertTrue(self.scope["out_of_scope_classes"], "unchanged classes must be recorded, not dropped")
        self.assertTrue(all(c["reason"] for c in self.scope["out_of_scope_classes"]))

    def test_hunt_order_present(self):
        self.assertTrue(self.scope["hunt_order"])
        self.assertEqual(self.scope["hunt_order"][0]["rank"], 1)


class CiGate(unittest.TestCase):
    def test_new_finding_fails(self):
        d = scan_diff.build_report([], [F("RS-1")], generated="2026-01-01T00:00:00Z")
        g = ci.ci_gate(d)
        self.assertEqual((g["status"], g["exit_code"]), ("fail", 1))
        self.assertEqual(len(g["failing"]), 1)

    def test_min_severity_gates(self):
        d = scan_diff.build_report([], [F("RS-2", sev="low")])
        self.assertEqual(ci.ci_gate(d, min_severity="high")["exit_code"], 0)  # low < high -> pass
        self.assertEqual(ci.ci_gate(d)["exit_code"], 1)                       # any new -> fail

    def test_only_fixed_passes(self):
        d = scan_diff.build_report([F("RS-3")], [])
        g = ci.ci_gate(d)
        self.assertEqual((g["status"], g["exit_code"]), ("pass", 0))
        self.assertEqual(g["counts"]["fixed"], 1)

    def test_severity_raise_is_a_regression(self):
        base = [F("RS-4", asset="https://app.acme.com/d?id=1", sev="low")]
        curr = [F("RS-5", asset="https://app.acme.com/d?id=2", sev="critical")]
        d = scan_diff.build_report(base, curr)
        self.assertEqual(ci.ci_gate(d, min_severity="high")["exit_code"], 1)

    def test_unchanged_passes(self):
        base = [F("RS-6", asset="https://app.acme.com/e?id=1")]
        curr = [F("RS-7", asset="https://app.acme.com/e?id=2")]  # same canonical key -> unchanged
        d = scan_diff.build_report(base, curr)
        g = ci.ci_gate(d)
        self.assertEqual(g["exit_code"], 0)
        self.assertEqual(g["counts"]["unchanged"], 1)


class Renders(unittest.TestCase):
    def test_markdown_and_summary(self):
        scope = ci.build_ci_scope(changed_files=["src/routes/orders.js"], base="a", head="b")
        gate = ci.ci_gate(scan_diff.build_report([], [F("RS-1")]))
        md = ci.render_markdown(scope, gate)
        self.assertIn("CI diff-scope", md)
        self.assertIn("CI gate", md)
        self.assertIn("diff-scope", ci.summary_line(scope, gate))


class CliSubprocess(unittest.TestCase):
    def test_selftest_exit_zero(self):
        p = subprocess.run([sys.executable, str(SCRIPTS / "ci_scope.py"), "--selftest"],
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("ci_scope selftest: OK", p.stdout)

    def test_cli_end_to_end_gate_and_artifacts(self):
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            baseline = td / "baseline.json"
            current = td / "current.json"
            out = td / "ci_scope.json"
            sigs = td / "signals.json"
            # baseline has nothing; current has one new finding -> the gate must FAIL (exit 1)
            baseline.write_text(json.dumps({"findings": []}), encoding="utf-8")
            current.write_text(json.dumps({"findings": [F("RS-1")]}), encoding="utf-8")
            p = subprocess.run(
                [sys.executable, str(SCRIPTS / "ci_scope.py"),
                 "--changed-file", "src/routes/orders.js",
                 "--baseline-findings", str(baseline), "--current-findings", str(current),
                 "--out", str(out), "--emit-signals", str(sigs), "--exports-dir", str(td / "exports")],
                capture_output=True, text=True)
            self.assertEqual(p.returncode, 1, p.stdout + p.stderr)  # new finding -> gate fail
            # artifacts written + well-formed
            scope = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(scope["mode"], "source-git-diff")
            self.assertIn("source:available", scope["diff_scope_signals"])
            sig_list = json.loads(sigs.read_text(encoding="utf-8"))
            self.assertIsInstance(sig_list, list)
            self.assertIn("source:available", sig_list)
            # the existing SARIF/JUnit exports of the current findings were emitted
            self.assertTrue((td / "exports" / "findings.sarif").is_file())
            self.assertTrue((td / "exports" / "junit.xml").is_file())

    def test_cli_passes_when_no_new_findings(self):
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            baseline = td / "baseline.json"
            current = td / "current.json"
            # identical finding set -> unchanged -> gate PASS (exit 0)
            payload = json.dumps({"findings": [F("RS-1")]})
            baseline.write_text(payload, encoding="utf-8")
            current.write_text(payload, encoding="utf-8")
            p = subprocess.run(
                [sys.executable, str(SCRIPTS / "ci_scope.py"),
                 "--changed-file", "src/routes/orders.js",
                 "--baseline-findings", str(baseline), "--current-findings", str(current),
                 "--out", str(td / "s.json")],
                capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)


if __name__ == "__main__":
    unittest.main()
