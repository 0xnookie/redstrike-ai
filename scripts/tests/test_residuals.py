#!/usr/bin/env python3
"""
Unit tests for scripts/residuals.py -- the engagement-close ARTIFACT-RESIDUAL REAPER + background-process
reaper (T2.5).

Guarantees:
  * a residual appended to runtime/residuals.jsonl is reconciled CLEANED when a matching cleanup record
    exists (a finding `cleanup{removed:true}` block, a `cleanup.md` ref, or a later removed:true update);
  * an un-cleaned residual is SURFACED (runtime/residuals_summary.json + error.log + a report appendix) and a
    NON-reversible one is FLAGGED loudly (the un-deletable-comment case);
  * the reaper targets ONLY engagement-spawned pids — pure logic over a recorded pid/pgid list with a stubbed
    predicate/kill, so NO process is ever spawned or killed in the test;
  * reconcile is PURE + DETERMINISTIC (same input -> same output, order-independent).

Exercised against TEMP engagement fixtures only (never engagements/). Stdlib only, runnable as
`python test_residuals.py` (the CI convention).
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

import residuals  # noqa: E402


def _eng(case):
    tmp = tempfile.TemporaryDirectory()
    case.addCleanup(tmp.cleanup)
    p = pathlib.Path(tmp.name)
    (p / "runtime").mkdir(parents=True, exist_ok=True)
    return p


def _finding_with_cleanup(fid="RS-2026-001", ref="cleanup.md", removed=True):
    return {"id": fid, "title": "t", "asset": "https://app.acme.com/x", "category": {"cwe": "CWE-434"},
            "severity": "high", "confidence": "confirmed", "status": "verified",
            "evidence": [{"type": "tool_output", "ref": "x"}], "reproduction": ["a"],
            "cleanup": {"mechanism": "uploaded webshell", "removed": removed,
                        "verified_by": "re-request returns 404", "ref": ref}}


# --------------------------------------------------------------------------------------------------------
class TestReconcileCleaned(unittest.TestCase):
    """A residual with a matching cleanup confirmation reconciles as CLEANED."""

    def test_finding_cleanup_block_cleans_matching_residual(self):
        resid = [{"kind": "uploaded-file", "ref": "/up/rs.php", "finding_id": "RS-2026-001",
                  "reversible": True, "removed": False}]
        rec = residuals.reconcile(resid, [_finding_with_cleanup("RS-2026-001")])
        self.assertEqual(rec["total"], 1)
        self.assertTrue(rec["clean"])
        self.assertEqual([r["ref"] for r in rec["cleaned"]], ["/up/rs.php"])
        self.assertEqual(rec["uncleaned"], [])

    def test_cleanup_md_ref_cleans_residual(self):
        rec = residuals.reconcile(
            [{"kind": "uploaded-file", "ref": "/up/x.jsp", "reversible": True}], [],
            cleanup_md_text="Removed uploaded artifact /up/x.jsp (re-request 404).")
        self.assertTrue(rec["clean"])

    def test_cleanup_ref_match_on_removed_refs(self):
        # finding cleanup.ref points at the artifact path itself (not cleanup.md)
        rec = residuals.reconcile(
            [{"kind": "created-record", "ref": "order:9001"}],
            [_finding_with_cleanup("RS-2026-002", ref="order:9001")])
        self.assertTrue(rec["clean"])

    def test_later_removed_update_folds_clean(self):
        # append-only ledger: a store then a removed:true update for the same ref is cleaned
        resid = [{"kind": "planted-marker", "ref": "m1", "removed": False},
                 {"kind": "planted-marker", "ref": "m1", "removed": True}]
        rec = residuals.reconcile(resid, [])
        self.assertEqual(rec["total"], 1)  # folded to one artifact
        self.assertTrue(rec["clean"])

    def test_append_then_reconcile_roundtrip(self):
        """append_residual writes the ledger; reconcile_engagement reads it back + a finding cleanup block."""
        eng = _eng(self)
        residuals.append_residual(eng, kind="uploaded-file", ref="/up/rs.php", finding_id="RS-2026-001",
                                  reversible=True)
        (eng / "findings.json").write_text(json.dumps([_finding_with_cleanup("RS-2026-001")]), encoding="utf-8")
        rec = residuals.reconcile_engagement(eng)
        self.assertTrue(rec["clean"])
        self.assertEqual(rec["total"], 1)


# --------------------------------------------------------------------------------------------------------
class TestUncleanedSurfacedAndFlagged(unittest.TestCase):
    """An un-cleaned residual is surfaced; a NON-reversible one is FLAGGED (the un-deletable-comment case)."""

    def test_uncleaned_nonreversible_is_flagged(self):
        resid = [{"kind": "external-comment", "ref": "comment:42", "finding_id": "RS-2026-009",
                  "reversible": False}]
        rec = residuals.reconcile(resid, [])
        self.assertFalse(rec["clean"])
        self.assertEqual([r["ref"] for r in rec["uncleaned"]], ["comment:42"])
        self.assertEqual([r["ref"] for r in rec["flagged"]], ["comment:42"])

    def test_uncleaned_reversible_is_not_flagged(self):
        rec = residuals.reconcile([{"kind": "created-record", "ref": "rec:1", "reversible": True}], [])
        self.assertFalse(rec["clean"])
        self.assertEqual(rec["flagged"], [])

    def test_markdown_section_surfaces_flagged_residual(self):
        rec = residuals.reconcile(
            [{"kind": "external-comment", "ref": "comment:42", "reversible": False, "note": "benign marker"}], [])
        md = residuals.markdown_section({"reconciliation": rec, "reaper": {}})
        self.assertIn("Test Residuals & Cleanup", md)
        self.assertIn("comment:42", md)
        self.assertIn("NON-reversible", md)

    def test_surface_writes_summary_and_appendix_and_errorlog(self):
        """The close-time surface: un-cleaned residual lands in runtime/residuals_summary.json + error.log +
        the report appendix, flagged. No real process is reaped (empty bg ledger)."""
        eng = _eng(self)
        residuals.append_residual(eng, kind="external-comment", ref="comment:42", finding_id="RS-2026-009",
                                  reversible=False, note="benign marker comment")
        emitted = []
        summary = residuals.surface(eng, emit=emitted.append)
        # machine summary
        self.assertTrue((eng / "runtime" / "residuals_summary.json").is_file())
        on_disk = json.loads((eng / "runtime" / "residuals_summary.json").read_text(encoding="utf-8"))
        self.assertEqual(len(on_disk["reconciliation"]["flagged"]), 1)
        # report appendix
        self.assertTrue((eng / "residuals_appendix.md").is_file())
        self.assertIn("comment:42", (eng / "residuals_appendix.md").read_text(encoding="utf-8"))
        # diagnostics human log
        self.assertTrue((eng / "runtime" / "error.log").is_file())
        self.assertIn("FLAGGED", (eng / "runtime" / "error.log").read_text(encoding="utf-8"))
        # loud stderr emit
        self.assertTrue(any("FLAGGED" in line for line in emitted))
        self.assertFalse(summary["reconciliation"]["clean"])

    def test_surface_clean_engagement_is_quiet_but_recorded(self):
        eng = _eng(self)
        residuals.append_residual(eng, kind="uploaded-file", ref="/up/rs.php", finding_id="RS-2026-001")
        (eng / "findings.json").write_text(json.dumps([_finding_with_cleanup("RS-2026-001")]), encoding="utf-8")
        summary = residuals.surface(eng)
        self.assertTrue(summary["reconciliation"]["clean"])
        self.assertEqual(summary["reconciliation"]["uncleaned"], [])


# --------------------------------------------------------------------------------------------------------
class TestReaperTargetsOnlyEngagementPids(unittest.TestCase):
    """The reaper targets ONLY engagement-spawned pids — pure plan + orchestration over a recorded pid list
    with a STUBBED predicate/kill. No process is spawned or killed."""

    def test_reap_plan_selects_only_engagement_pids(self):
        jobs = [
            {"pid": 1001, "cmd": "nuclei -u https://t"},   # ours
            {"pid": 2002, "cmd": "ffuf -u https://t"},     # foreign / stale -> predicate says no
            {"pid": 1001, "cmd": "dup"},                   # duplicate pid -> skipped
            {"pid": None, "cmd": "no pid"},                # no valid pid -> skipped
            {"pid": -5, "cmd": "neg"},                     # invalid pid -> skipped
        ]
        ours = {1001}
        plan = residuals.reap_plan(jobs, is_engagement_pid=lambda j: j.get("pid") in ours)
        self.assertEqual([j["pid"] for j in plan["reap"]], [1001])
        self.assertEqual(len(plan["skip"]), 4)

    def test_reap_calls_kill_only_for_engagement_pids(self):
        jobs = [{"pid": 1001, "cmd": "nuclei"}, {"pid": 2002, "cmd": "ffuf"}]
        ours = {1001}
        killed = []

        def _stub_kill(j):
            killed.append(j["pid"])  # record, never touch a real process
            return True
        log = residuals.reap(jobs, kill=_stub_kill, is_engagement_pid=lambda j: j.get("pid") in ours)
        self.assertEqual(killed, [1001])                       # ONLY the engagement pid
        self.assertEqual([r["pid"] for r in log["reaped"]], [1001])
        self.assertEqual(log["failed"], [])
        self.assertEqual(log["considered"], 2)

    def test_reap_failure_is_recorded_not_raised(self):
        log = residuals.reap([{"pid": 7, "cmd": "x"}], kill=lambda j: False,
                             is_engagement_pid=lambda j: True)
        self.assertEqual(log["reaped"], [])
        self.assertEqual([f["pid"] for f in log["failed"]], [7])

    def test_reap_kill_that_raises_is_swallowed(self):
        def _boom(j):
            raise RuntimeError("kill blew up")
        log = residuals.reap([{"pid": 9, "cmd": "x"}], kill=_boom, is_engagement_pid=lambda j: True)
        self.assertEqual(log["reaped"], [])
        self.assertEqual([f["pid"] for f in log["failed"]], [9])

    def test_record_bg_job_roundtrip(self):
        eng = _eng(self)
        residuals.record_bg_job(eng, pid=4242, pgid=4240, cmd="sqlmap -u https://t")
        jobs = residuals.load_bg_jobs(eng)
        self.assertEqual(len(jobs), 1)
        self.assertEqual(jobs[0]["pid"], 4242)
        self.assertEqual(jobs[0]["pgid"], 4240)

    def test_kill_process_tree_is_injectable_without_a_real_process(self):
        """The local cross-platform killer is injectable so no real process is signalled on EITHER platform
        (Windows uses the `run`/taskkill seam, POSIX uses `killpg`); a bad pid returns False without raising."""
        calls = {}
        ok = residuals._local_kill_process_tree(
            55, 55, run=lambda *a, **k: calls.setdefault("run", a),
            killpg=lambda grp, sig: calls.setdefault("killpg", (grp, sig)), getpgid=lambda p: p, signum=15)
        self.assertTrue(ok)
        self.assertTrue(("run" in calls) or (calls.get("killpg") == (55, 15)), calls)
        self.assertFalse(residuals._local_kill_process_tree(0))
        self.assertFalse(residuals._local_kill_process_tree("not-a-pid"))

    def test_surface_reaps_recorded_jobs_with_injected_kill(self):
        """End-to-end surface with an injected predicate + kill: the recorded bg job is reaped, logged in the
        summary — still no real process touched."""
        eng = _eng(self)
        residuals.record_bg_job(eng, pid=1001, cmd="nuclei -u https://t")
        residuals.record_bg_job(eng, pid=2002, cmd="foreign")
        killed = []
        summary = residuals.surface(
            eng, kill=lambda j: (killed.append(j["pid"]) or True),
            is_engagement_pid=lambda j: j.get("pid") == 1001)
        self.assertEqual(killed, [1001])
        self.assertEqual([r["pid"] for r in summary["reaper"]["reaped"]], [1001])


# --------------------------------------------------------------------------------------------------------
class TestReconcileIsPureDeterministic(unittest.TestCase):
    """reconcile is PURE and DETERMINISTIC: same input -> identical output, order-independent, and it does
    not mutate its inputs."""

    def test_order_independent(self):
        resid = [
            {"kind": "uploaded-file", "ref": "/up/a.php", "reversible": True},
            {"kind": "external-comment", "ref": "comment:42", "reversible": False},
            {"kind": "created-record", "ref": "rec:1", "reversible": True},
        ]
        a = residuals.reconcile(resid, [])
        b = residuals.reconcile(list(reversed(resid)), [])
        self.assertEqual(json.dumps(a, sort_keys=True), json.dumps(b, sort_keys=True))

    def test_repeatable(self):
        resid = [{"kind": "uploaded-file", "ref": "/up/a.php", "finding_id": "RS-2026-001", "reversible": True}]
        findings = [_finding_with_cleanup("RS-2026-001")]
        self.assertEqual(json.dumps(residuals.reconcile(resid, findings), sort_keys=True),
                         json.dumps(residuals.reconcile(resid, findings), sort_keys=True))

    def test_does_not_mutate_inputs(self):
        resid = [{"kind": "uploaded-file", "ref": "/up/a.php", "reversible": True}]
        before = json.dumps(resid, sort_keys=True)
        residuals.reconcile(resid, [])
        self.assertEqual(json.dumps(resid, sort_keys=True), before)

    def test_empty_is_clean(self):
        rec = residuals.reconcile([], [])
        self.assertEqual(rec["total"], 0)
        self.assertTrue(rec["clean"])

    def test_cleanup_index_only_counts_removed_true(self):
        idx = residuals.cleanup_index([
            _finding_with_cleanup("RS-2026-001", removed=True),
            _finding_with_cleanup("RS-2026-002", removed=False)])
        self.assertIn("RS-2026-001", idx["by_finding"])
        self.assertNotIn("RS-2026-002", idx["by_finding"])


# --------------------------------------------------------------------------------------------------------
class TestCloseIntegration(unittest.TestCase):
    """close.py runs the residual reaper at close: a close over an engagement with an un-cleaned non-reversible
    residual writes runtime/residuals_summary.json (flagged) and nudges the operator."""

    def test_close_surfaces_residual_summary(self):
        import close  # noqa: E402  (close imports residuals internally)
        eng = _eng(self)
        (eng / "findings.json").write_text(json.dumps([]), encoding="utf-8")  # zero findings
        residuals.append_residual(eng, kind="external-comment", ref="comment:777", reversible=False,
                                  note="un-deletable test comment")
        close.close(eng)
        self.assertTrue((eng / "runtime" / "residuals_summary.json").is_file())
        on_disk = json.loads((eng / "runtime" / "residuals_summary.json").read_text(encoding="utf-8"))
        self.assertEqual(len(on_disk["reconciliation"]["flagged"]), 1)

    def test_close_cli_nudges_about_flagged_residual(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            (eng / "runtime").mkdir(parents=True, exist_ok=True)
            (eng / "findings.json").write_text(json.dumps([]), encoding="utf-8")
            residuals.append_residual(eng, kind="external-comment", ref="comment:777", reversible=False)
            r = subprocess.run([sys.executable, str(SCRIPTS / "close.py"), "--engagement", str(eng)],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            out = r.stdout + r.stderr
            self.assertIn("residuals", out)
            self.assertIn("FLAGGED", out)


if __name__ == "__main__":
    unittest.main()
