#!/usr/bin/env python3
"""
Unit tests for scripts/close.py -- the interactive-Skill-path diagnostics close-writer.

Guarantee: an engagement driven through the Skill path (which never reaches the launcher's post-run
diagnostics writer) can still append ONE honest run record to runtime/diagnostics.json, so the completion
gate and the console banner read THIS engagement's outcome instead of a stale CLI-init / blocked `runs[-1]`.
The record agrees with the report regardless of the findings layout — including the per-skill executor
layout (findings under `<eng>/<skill>/findings.json`, no root file) that diagnostics.assemble under-counts.

Exercised against TEMP engagement fixtures only (never engagements/). Stdlib only, runnable as
`python test_close.py` (the CI convention).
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

import close  # noqa: E402


def _finding(fid="RS-2026-001", verdict="accepted"):
    """A finding with an explicit review verdict (what makes it reportable, mirroring the gate)."""
    return {"id": fid, "title": "t", "asset": "https://app.acme.com/x", "category": {"cwe": "CWE-79"},
            "severity": "high", "confidence": "confirmed",
            "status": "verified" if verdict == "accepted" else "rejected",
            "evidence": [{"type": "note", "ref": "x"}], "reproduction": ["a"],
            "review": {"verdict": verdict, "reviewer": "xss-reflected-verify"}}


def _write_verdict(eng, fid="RS-2026-001", *, verdict="accepted", reviewer="xss-reflected-verify", subdir=None):
    """Stage the reviewer's authoritative id-keyed verdict FILE `reviews/<id>.verdict.json` (root vault, or
    under `<subdir>/reviews/` for the per-skill layout). Option A requires this canonical artifact for a
    report-bound inline-accepted finding, so close.py's reconciliation passes for an honest engagement."""
    rd = (eng / subdir / "reviews") if subdir else (eng / "reviews")
    rd.mkdir(parents=True, exist_ok=True)
    (rd / f"{fid}.verdict.json").write_text(
        json.dumps({"verdict": verdict, "reviewer": reviewer}), encoding="utf-8")


def _runs(eng):
    doc = json.loads((eng / "runtime" / "diagnostics.json").read_text(encoding="utf-8"))
    return doc["runs"]


class TestCloseAssemblePath(unittest.TestCase):
    """The primary path: close() reuses the engine's diagnostics.assemble() for the transport + empty-vs-
    clean classification, then overlays the layout-aware reportable-finding count."""

    def _eng(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        return pathlib.Path(self._tmp.name)

    def test_root_findings_records_produced(self):
        eng = self._eng()
        (eng / "findings.json").write_text(json.dumps([_finding()]), encoding="utf-8")
        rec = close.close(eng)
        self.assertEqual(rec["outcome"], "produced-findings")
        self.assertEqual(rec["findings_count"], 1)
        self.assertEqual(_runs(eng)[-1]["outcome"], "produced-findings")

    def test_per_skill_layout_records_produced(self):
        """The real noxsframe layout: findings under <eng>/<skill>/findings.json, no root file. assemble
        (root-only) would under-count to 0 → close() must re-count across layouts and record produced."""
        eng = self._eng()
        (eng / "security-headers").mkdir()
        (eng / "security-headers" / "findings.json").write_text(
            json.dumps([_finding("RS-2026-001"), _finding("RS-2026-002", verdict="rejected")]), encoding="utf-8")
        rec = close.close(eng)
        self.assertEqual(rec["outcome"], "produced-findings")
        self.assertEqual(rec["findings_count"], 1)   # the rejected one is not reportable

    def test_zero_finding_engagement_records_explained_empty(self):
        eng = self._eng()
        (eng / "findings.json").write_text(json.dumps([]), encoding="utf-8")
        rec = close.close(eng)
        # no findings + no ledgers/transport => an explained degraded-empty (never silently 'clean')
        self.assertEqual(rec["outcome"], "degraded-empty")
        self.assertEqual(rec["findings_count"], 0)
        self.assertTrue((rec.get("degraded_reason") or "").strip())

    def test_close_appends_not_overwrites(self):
        eng = self._eng()
        (eng / "findings.json").write_text(json.dumps([_finding()]), encoding="utf-8")
        close.close(eng)
        close.close(eng)
        self.assertEqual(len(_runs(eng)), 2)   # append-only runs[]

    def test_record_shape_is_the_pinned_contract(self):
        eng = self._eng()
        (eng / "findings.json").write_text(json.dumps([_finding()]), encoding="utf-8")
        rec = close.close(eng)
        for k in ("session", "mode", "outcome", "findings_count", "transport_health",
                  "degraded_reason", "gate_summary", "phase_tally"):
            self.assertIn(k, rec)
        self.assertEqual(rec["mode"], "interactive")
        self.assertIn("hosts", rec["transport_health"])


class TestReportableCount(unittest.TestCase):
    """The layout-aware reportable-finding counter (the gate's quantity, across every layout)."""

    def _eng(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        return pathlib.Path(self._tmp.name)

    def test_counts_root_report_object_shape(self):
        eng = self._eng()
        (eng / "findings.json").write_text(
            json.dumps({"findings": [_finding("RS-2026-001"), _finding("RS-2026-002", verdict="rejected")]}),
            encoding="utf-8")
        self.assertEqual(close.reportable_count(eng), 1)

    def test_counts_verdict_file_fallback(self):
        eng = self._eng()
        f = _finding("RS-2026-010")
        del f["review"]           # no inline verdict -> read it from the verdict file
        f["status"] = "candidate"  # and no status-derived verdict either
        (eng / "security-headers").mkdir()
        (eng / "security-headers" / "findings.json").write_text(json.dumps([f]), encoding="utf-8")
        (eng / "security-headers" / "reviews").mkdir()
        (eng / "security-headers" / "reviews" / "RS-2026-010.verdict.json").write_text(
            json.dumps({"verdict": "accepted", "reviewer": "security-headers-verify"}), encoding="utf-8")
        self.assertEqual(close.reportable_count(eng), 1)

    def test_empty_engagement_counts_zero(self):
        self.assertEqual(close.reportable_count(self._eng()), 0)


class TestFallbackRecord(unittest.TestCase):
    """The import-less fallback (a stripped deployment where the cli package can't be imported): an honest
    record built the same layout-aware way, with an empty transport and an explicitly-explained empty."""

    def _eng(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        return pathlib.Path(self._tmp.name)

    def test_fallback_produced(self):
        eng = self._eng()
        (eng / "findings.json").write_text(json.dumps([_finding()]), encoding="utf-8")
        rec = close._fallback_record(eng, session="s", now="2026-01-01T00:00:00Z")
        self.assertEqual(rec["outcome"], "produced-findings")
        self.assertEqual(rec["findings_count"], 1)
        self.assertIsNone(rec["degraded_reason"])
        self.assertEqual(rec["transport_health"]["hosts"], [])

    def test_fallback_empty_is_explained(self):
        eng = self._eng()
        (eng / "findings.json").write_text(json.dumps([]), encoding="utf-8")
        rec = close._fallback_record(eng, session="", now="2026-01-01T00:00:00Z")
        self.assertEqual(rec["outcome"], "degraded-empty")
        self.assertIn("fallback", (rec["degraded_reason"] or "").lower())

    def test_fallback_write_appends(self):
        eng = self._eng()
        (eng / "findings.json").write_text(json.dumps([]), encoding="utf-8")
        rec = close._fallback_record(eng, session="", now="2026-01-01T00:00:00Z")
        close._fallback_write(eng, rec)
        close._fallback_write(eng, rec)
        self.assertEqual(len(_runs(eng)), 2)

    def test_fallback_write_uses_shared_atomic_helper(self):
        """The robustness fix: _fallback_write goes through the shared atomicio.atomic_write (temp
        file + os.replace) so a crash mid-write never leaves a torn diagnostics.json."""
        self.assertEqual(close.atomic_write.__name__, "atomic_write")
        self.assertIn("atomicio", close.atomic_write.__module__)

    def test_fallback_write_is_atomic_no_tmp_residue(self):
        eng = self._eng()
        (eng / "findings.json").write_text(json.dumps([]), encoding="utf-8")
        rec = close._fallback_record(eng, session="", now="2026-01-01T00:00:00Z")
        close._fallback_write(eng, rec)
        runtime = eng / "runtime"
        # atomic_write replaces via a temp file in the SAME dir and cleans it up on success
        leftovers = sorted(p.name for p in runtime.iterdir() if p.name != "diagnostics.json")
        self.assertEqual(leftovers, [])
        # and the file is complete/valid JSON (never torn)
        doc = json.loads((runtime / "diagnostics.json").read_text(encoding="utf-8"))
        self.assertEqual(len(doc["runs"]), 1)


class TestOrphanFindingsWarn(unittest.TestCase):
    """QW-3: a stray non-canonical findings file (the bola-bfla/findings_authed_bfla.json incident) is NOT
    scanned by the pipeline — close.py must WARN loudly so it is never silently missed (it does NOT widen the
    discovery glob, which would risk double-counting partials/backups)."""

    def _eng(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        return pathlib.Path(self._tmp.name)

    def test_orphan_detected_beside_canonical(self):
        eng = self._eng()
        (eng / "bola-bfla").mkdir()
        (eng / "bola-bfla" / "findings.json").write_text(json.dumps([_finding("RS-2026-001")]), encoding="utf-8")
        (eng / "bola-bfla" / "findings_authed_bfla.json").write_text(
            json.dumps([_finding("RS-2026-002")]), encoding="utf-8")
        orphans = close.orphan_findings_files(eng)
        self.assertEqual([p.name for p in orphans], ["findings_authed_bfla.json"])

    def test_canonical_only_is_not_an_orphan(self):
        eng = self._eng()
        (eng / "idor").mkdir()
        (eng / "idor" / "findings.json").write_text(json.dumps([_finding()]), encoding="utf-8")
        (eng / "findings.json").write_text(json.dumps([]), encoding="utf-8")
        self.assertEqual(close.orphan_findings_files(eng), [])

    def test_warn_emits_and_returns_orphans(self):
        eng = self._eng()
        (eng / "x").mkdir()
        (eng / "x" / "findings.partial.json").write_text(json.dumps([_finding()]), encoding="utf-8")
        orphans = close.warn_orphan_findings(eng)
        self.assertEqual(len(orphans), 1)

    def test_cli_warns_on_stderr(self):
        eng = self._eng()
        (eng / "bola-bfla").mkdir()
        (eng / "bola-bfla" / "findings.json").write_text(json.dumps([_finding()]), encoding="utf-8")
        _write_verdict(eng, "RS-2026-001", subdir="bola-bfla")  # the canonical finding is reviewer-reconciled
        (eng / "bola-bfla" / "findings_authed_bfla.json").write_text(
            json.dumps([_finding("RS-2026-050")]), encoding="utf-8")
        r = subprocess.run([sys.executable, str(SCRIPTS / "close.py"), "--engagement", str(eng)],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("findings_authed_bfla.json", r.stderr)
        self.assertIn("NOT scanned", r.stderr)


class TestCoverageFloorClose(unittest.TestCase):
    """Close-time COVERAGE-FLOOR gate: a `clean-tested` record must have every routed category driven off
    `pending` and meet the attempted-ratio floor, else it is DOWNGRADED to degraded-empty with a concrete
    reason (empty ≠ complete). The diagnostics classifier reads `clean-tested` off a single attempted
    category, so without this a 1/50-attempted run would record a false clean."""

    def _eng(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        return pathlib.Path(self._tmp.name)

    def _ledger(self, eng, cats):
        (eng / "coverage_ledger.json").write_text(json.dumps({"categories": cats}), encoding="utf-8")

    def test_clean_tested_with_pending_is_downgraded(self):
        eng = self._eng()
        (eng / "findings.json").write_text(json.dumps([]), encoding="utf-8")  # zero findings
        # positive evidence of testing (1 attempted) -> assemble would record clean-tested; but 3 pending +
        # a 0.25 attempted-ratio is below the floor, so close() must DOWNGRADE to degraded-empty.
        self._ledger(eng, [{"id": "xss", "status": "attempted"},
                           {"id": "sqli", "status": "pending"},
                           {"id": "idor", "status": "pending"},
                           {"id": "ssrf", "status": "pending"}])
        rec = close.close(eng)
        self.assertEqual(rec["outcome"], "degraded-empty")
        self.assertIn("coverage floor", (rec["degraded_reason"] or "").lower())
        self.assertIn("pending", (rec["degraded_reason"] or "").lower())

    def test_clean_tested_with_full_coverage_stays_clean(self):
        eng = self._eng()
        (eng / "findings.json").write_text(json.dumps([]), encoding="utf-8")
        self._ledger(eng, [{"id": "xss", "status": "attempted"},
                           {"id": "sqli", "status": "attempted"},
                           {"id": "ssti", "status": "skipped", "reason": "no sink surfaced"}])
        rec = close.close(eng)
        self.assertEqual(rec["outcome"], "clean-tested")
        self.assertIsNone(rec["degraded_reason"])

    def test_findings_outcome_is_unaffected_by_floor(self):
        """A run that PRODUCED findings is produced-findings regardless of pending categories (the floor only
        gates the clean/empty outcome — findings are real output)."""
        eng = self._eng()
        (eng / "findings.json").write_text(json.dumps([_finding()]), encoding="utf-8")
        self._ledger(eng, [{"id": "xss", "status": "attempted"}, {"id": "sqli", "status": "pending"}])
        rec = close.close(eng)
        self.assertEqual(rec["outcome"], "produced-findings")

    def test_shortfall_helper(self):
        eng = self._eng()
        self._ledger(eng, [{"id": "a", "status": "attempted"}, {"id": "b", "status": "pending"}])
        ok, pend, ratio = close._coverage_floor_shortfall(eng)
        self.assertFalse(ok)
        self.assertEqual(pend, ["b"])
        self.assertAlmostEqual(ratio, 0.5)
        # no ledger -> nothing to assert (ok, empty, 1.0)
        self.assertEqual(close._coverage_floor_shortfall(self._eng()), (True, [], 1.0))

    def test_warn_incomplete_coverage_returns_pending(self):
        eng = self._eng()
        self._ledger(eng, [{"id": "a", "status": "attempted"}, {"id": "b", "status": "pending"}])
        self.assertEqual(close.warn_incomplete_coverage(eng), ["b"])

    def test_cli_surfaces_incomplete_loudly(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            (eng / "findings.json").write_text(json.dumps([]), encoding="utf-8")
            self._ledger(eng, [{"id": "a", "status": "attempted"}, {"id": "b", "status": "pending"}])
            r = subprocess.run([sys.executable, str(SCRIPTS / "close.py"), "--engagement", str(eng)],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("coverage INCOMPLETE", r.stdout + r.stderr)
            # the recorded outcome is the downgraded degraded-empty, not a false clean
            self.assertEqual(_runs(eng)[-1]["outcome"], "degraded-empty")


class TestCloseCli(unittest.TestCase):
    def test_cli_runs_and_records(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            (eng / "findings.json").write_text(json.dumps([_finding()]), encoding="utf-8")
            _write_verdict(eng, "RS-2026-001")  # the accepted finding carries its id-keyed verdict file
            r = subprocess.run([sys.executable, str(SCRIPTS / "close.py"), "--engagement", str(eng)],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("produced-findings", r.stdout)
            self.assertTrue((eng / "runtime" / "diagnostics.json").is_file())

    def test_cli_missing_engagement_errors(self):
        r = subprocess.run([sys.executable, str(SCRIPTS / "close.py"),
                            "--engagement", str(SCRIPTS / "no-such-eng-dir")],
                           capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)


class TestCloseIndependentReviewReconciliation(unittest.TestCase):
    """Option A (close-time enforcement): a report-bound inline-accepted finding must carry a matching
    id-keyed reviews/<id>.verdict.json (the authoritative reviewer record) — an inline review{} block alone
    is self-declarable. close FAILS (exit 2) with the remedy until the reviewer writes the verdict file, so
    an honest pipeline always emits the canonically-keyed artifact the strict read-gate needs. The
    diagnostics record is still written (close.py's other behavior is undisturbed)."""

    def _eng(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        return pathlib.Path(self._tmp.name)

    def test_inline_accepted_without_verdict_file_is_unreconciled(self):
        eng = self._eng()
        (eng / "findings.json").write_text(json.dumps([_finding("RS-2026-001")]), encoding="utf-8")
        self.assertEqual(close.unreconciled_inline_accepts(eng), ["RS-2026-001"])

    def test_inline_accepted_with_verdict_file_is_reconciled(self):
        eng = self._eng()
        (eng / "findings.json").write_text(json.dumps([_finding("RS-2026-001")]), encoding="utf-8")
        _write_verdict(eng, "RS-2026-001")
        self.assertEqual(close.unreconciled_inline_accepts(eng), [])

    def test_per_skill_verdict_file_reconciles(self):
        eng = self._eng()
        (eng / "security-headers").mkdir()
        (eng / "security-headers" / "findings.json").write_text(
            json.dumps([_finding("RS-2026-010")]), encoding="utf-8")
        _write_verdict(eng, "RS-2026-010", subdir="security-headers")
        self.assertEqual(close.unreconciled_inline_accepts(eng), [])

    def test_rejected_finding_needs_no_verdict_file(self):
        eng = self._eng()
        (eng / "findings.json").write_text(json.dumps([_finding("RS-2026-002", verdict="rejected")]),
                                           encoding="utf-8")
        self.assertEqual(close.unreconciled_inline_accepts(eng), [])

    def test_cli_fails_with_remedy_when_verdict_file_missing(self):
        """The headline: a reportable accepted finding with no id-keyed verdict file → close FAILS (exit 2)
        and names the offending id + the remedy. The diagnostics record is still written (other behavior
        undisturbed)."""
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            (eng / "findings.json").write_text(json.dumps([_finding("RS-2026-001")]), encoding="utf-8")
            r = subprocess.run([sys.executable, str(SCRIPTS / "close.py"), "--engagement", str(eng)],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
            out = r.stdout + r.stderr
            self.assertIn("RS-2026-001", out)
            self.assertIn("reviews/<id>.verdict.json keyed to the finding id", out)
            self.assertTrue((eng / "runtime" / "diagnostics.json").is_file())  # record still written

    def test_cli_passes_when_verdict_file_present(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            (eng / "findings.json").write_text(json.dumps([_finding("RS-2026-001")]), encoding="utf-8")
            _write_verdict(eng, "RS-2026-001")
            r = subprocess.run([sys.executable, str(SCRIPTS / "close.py"), "--engagement", str(eng)],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


class TestCloseBenchmarkScoring(unittest.TestCase):
    """The close-time MEASUREMENT hook: a BENCHMARKED engagement (resolvable target) scores itself at close
    and appends a dated row to the committed score time-series; a real engagement (no target) is a no-op."""

    def _eng(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        return pathlib.Path(self._tmp.name)

    def test_resolve_target_explicit_wins(self):
        eng = self._eng()
        self.assertEqual(close.resolve_benchmark_target(eng, "juice-shop"), "juice-shop")

    def test_resolve_target_from_marker_file(self):
        eng = self._eng()
        (eng / "runtime").mkdir()
        (eng / "runtime" / "benchmark_target").write_text("# the lab this run scores\ngeneric-web\n",
                                                           encoding="utf-8")
        self.assertEqual(close.resolve_benchmark_target(eng), "generic-web")

    def test_resolve_target_absent_is_empty(self):
        eng = self._eng()
        self.assertEqual(close.resolve_benchmark_target(eng), "")

    def test_no_target_skips_scoring(self):
        # close() on a plain engagement names no target → the hook is a silent no-op (no series written).
        eng = self._eng()
        (eng / "findings.json").write_text(json.dumps([_finding()]), encoding="utf-8")
        _write_verdict(eng)
        self.assertIsNone(close.score_time_series(eng, ""))

    def test_scores_against_findings_match_target_and_appends_series(self):
        """A findings-match target scores this run's reported findings and appends ONE dated row to the series
        file. Uses a temp target spec + series path so nothing touches the committed benchmark/ tree."""
        bench = close._load_benchmark()
        if bench is None:
            self.skipTest("benchmark.py not importable")
        eng = self._eng()
        # a CWE-89 accepted finding (reportable) so the expected matcher below hits
        f = _finding("RS-2026-010")
        f["category"] = {"cwe": "CWE-89", "owasp": "A03:2021-Injection"}
        (eng / "findings.json").write_text(json.dumps([f]), encoding="utf-8")
        with tempfile.TemporaryDirectory() as td:
            tdir = pathlib.Path(td)
            series = tdir / "score_series.jsonl"
            # a minimal findings-match target spec, loaded via a patched TARGETS dir
            target = {"target": "unit-fm", "answer_key": {"type": "findings-match"},
                      "expected": [{"id": "sqli", "name": "SQLi", "match": {"cwe": "CWE-89"}},
                                   {"id": "xss", "name": "XSS", "match": {"cwe": "CWE-79"}}]}
            orig_targets, orig_series = bench.TARGETS, bench.SERIES
            try:
                bench.TARGETS = tdir
                bench.SERIES = series
                (tdir / "unit-fm.json").write_text(json.dumps(target), encoding="utf-8")
                out = bench.score_series("unit-fm", eng, series_path=series)
            finally:
                bench.TARGETS, bench.SERIES = orig_targets, orig_series
            self.assertEqual(out["row"]["recall"], 0.5)      # 1 of 2 expected found (sqli yes, xss no)
            lines = [json.loads(ln) for ln in series.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual(len(lines), 1)
            self.assertEqual(lines[0]["target"], "unit-fm")
            self.assertEqual(lines[0]["solved"], 1)

    def test_scoring_failure_never_raises(self):
        # an unknown target makes benchmark.score_series sys.exit; the hook catches it and returns None.
        eng = self._eng()
        (eng / "findings.json").write_text(json.dumps([_finding()]), encoding="utf-8")
        self.assertIsNone(close.score_time_series(eng, "no-such-target-xyz"))


class TestRecordReviewModels(unittest.TestCase):
    """A3 (manual close path): record reviewer/adversary models from the REAL agent frontmatter pins."""

    def _eng(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        return pathlib.Path(self._tmp.name)

    def test_records_reviewer_from_real_agent_pin(self):
        # uses the REAL repo .claude/agents pins (xss-reflected-verify is pinned sonnet)
        eng = self._eng()
        (eng / "reviews").mkdir()
        (eng / "reviews" / "RS-2026-001.verdict.json").write_text(
            json.dumps({"verdict": "accepted", "reviewer": "xss-reflected-verify"}), encoding="utf-8")
        wrote = close.record_review_models(eng)
        self.assertTrue(any(w["role"] == "reviewer" for w in wrote), wrote)
        self.assertTrue(all(w["source"] == "agent-frontmatter-pin" for w in wrote), wrote)
        led = json.loads((eng / "runtime" / "model_ledger.json").read_text(encoding="utf-8"))
        self.assertEqual(led["entries"][0]["model_family"], "sonnet")

    def test_noop_when_no_artifacts(self):
        self.assertEqual(close.record_review_models(self._eng()), [])


class _FakeAttest:
    """A stand-in for scripts/attest.py (P2's module) built to the LOCKED §2.4 signatures, so these tests
    stay independent of whether attest.py exists yet during the P4 build. Records write/demote calls so the
    re-attestation close hook's effect can be asserted on fixtures."""

    def __init__(self, attestations, *, cur="cursha", rescore=None, rescore_raises=False,
                 load_raises=False):
        self._profiles = {"version": 1, "generated_at": "2026-12-08T00:00:00Z",
                          "attestations": list(attestations)}
        self._cur = cur
        self._rescore = rescore            # the <record> attest() returns, or None (= no re-score)
        self._rescore_raises = rescore_raises
        self._load_raises = load_raises
        self.written = []
        self.demoted = []
        self.attest_calls = []

    def current_sha(self, repo_root=None):
        return self._cur

    def load_profiles(self, repo_root=None):
        if self._load_raises:
            raise RuntimeError("corrupt model_profiles.json")
        return self._profiles

    def attest(self, model, provider, role, engagement, target, *, repo_root=None, sha=None):
        self.attest_calls.append((model, provider, role, str(engagement), target))
        if self._rescore_raises:
            raise RuntimeError(f"no valid re-score of {engagement} for {model}")
        if self._rescore is None:
            return None
        rec = dict(self._rescore)
        rec.setdefault("model", model)
        rec.setdefault("provider", provider)
        rec.setdefault("role", role)
        rec.setdefault("redstrike_sha", self._cur)
        return rec

    def write_attestation(self, record, repo_root=None):
        self.written.append(record)
        return pathlib.Path("benchmark/model_profiles.json")

    def demote(self, model, provider, role, reason, *, repo_root=None):
        self.demoted.append((model, provider, role, reason))
        return True


def _attn(model="deepseek/deepseek-chat", provider="openrouter", role="executor",
          sha="oldsha", status="pass"):
    """A §2.3 attestation record (minimal, enough fields for drift detection + re-attestation)."""
    return {"model": model, "provider": provider, "vendor": "deepseek", "role": role,
            "redstrike_sha": sha, "date": "2026-12-01T00:00:00Z", "status": status,
            "metrics": {"recall": 0.34}, "bars": {"recall_not_regressed": True}, "notes": ""}


class TestCloseReattest(unittest.TestCase):
    """P4 close-time CONTINUOUS RE-ATTESTATION hook: refresh attestations whose redstrike_sha has DRIFTED
    from the current sha by re-scoring this benchmarked engagement, and auto-demote a regression so
    providers.live_eligible drops the model from live. Best-effort: no target / no instrument / no
    attestations is a clean no-op, never an exception."""

    def _eng(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        return pathlib.Path(self._tmp.name)

    def test_no_target_is_noop(self):
        # no benchmark target => clean no-op (not a benchmarked run), attest never consulted
        fake = _FakeAttest([_attn()])
        self.assertIsNone(close.reattest_on_drift(self._eng(), "", attest=fake))
        self.assertEqual(fake.attest_calls, [])

    def test_no_attest_module_is_noop(self):
        # attest.py not built (real _load_attest returns None here) => clean no-op, never raises
        self.assertIsNone(close.reattest_on_drift(self._eng(), "juice-shop", attest=None))

    def test_no_attestations_is_noop(self):
        fake = _FakeAttest([])   # empty/absent model_profiles.json
        self.assertIsNone(close.reattest_on_drift(self._eng(), "juice-shop", attest=fake))
        self.assertEqual(fake.attest_calls, [])

    def test_load_profiles_failure_is_noop(self):
        fake = _FakeAttest([_attn()], load_raises=True)
        self.assertIsNone(close.reattest_on_drift(self._eng(), "juice-shop", attest=fake))

    def test_current_attestation_is_untouched(self):
        # an attestation already at the current sha is NOT drifted => not re-scored, not demoted
        fake = _FakeAttest([_attn(sha="cursha")], cur="cursha")
        out = close.reattest_on_drift(self._eng(), "juice-shop", attest=fake)
        self.assertEqual(out["drifted"], [])
        self.assertEqual(fake.attest_calls, [])
        self.assertEqual(fake.demoted, [])

    def test_drift_regression_demotes(self):
        """(a) a DRIFTED attestation whose re-score REGRESSES (a role bar now fails) => re-attested then
        demoted (status flipped to fail) so providers.live_eligible auto-drops it from live."""
        regress = {"status": "fail", "bars": {"recall_not_regressed": False, "confirmed_fpr": True},
                   "metrics": {"recall": 0.10}}
        fake = _FakeAttest([_attn(sha="oldsha")], cur="cursha", rescore=regress)
        out = close.reattest_on_drift(self._eng(), "juice-shop", attest=fake)
        self.assertEqual(len(out["drifted"]), 1)
        self.assertEqual(len(out["reattested"]), 1)
        self.assertEqual(out["reattested"][0]["new_status"], "fail")
        # the fresh record was persisted AND demote() was invoked for the regressing (model,provider,role)
        self.assertEqual(len(fake.written), 1)
        self.assertEqual(len(fake.demoted), 1)
        self.assertEqual(fake.demoted[0][0], "deepseek/deepseek-chat")
        self.assertEqual(fake.demoted[0][2], "executor")
        self.assertEqual(len(out["demoted"]), 1)

    def test_drift_pass_reattests_without_demote(self):
        # a DRIFTED attestation whose re-score still PASSES => refreshed (written) to the current sha, NOT demoted
        ok = {"status": "pass", "bars": {"recall_not_regressed": True}, "metrics": {"recall": 0.40}}
        fake = _FakeAttest([_attn(sha="oldsha")], cur="cursha", rescore=ok)
        out = close.reattest_on_drift(self._eng(), "juice-shop", attest=fake)
        self.assertEqual(len(out["reattested"]), 1)
        self.assertEqual(out["reattested"][0]["new_status"], "pass")
        self.assertEqual(len(fake.written), 1)      # refreshed to current sha
        self.assertEqual(fake.demoted, [])          # a pass is never demoted
        self.assertEqual(out["demoted"], [])

    def test_drift_without_rescore_stays_stale(self):
        # DRIFTED but NO valid re-score of this engagement for that model (attest raises) => left
        # re-attestation-due (stale): not refreshed, not demoted.
        fake = _FakeAttest([_attn(sha="oldsha")], cur="cursha", rescore_raises=True)
        out = close.reattest_on_drift(self._eng(), "juice-shop", attest=fake)
        self.assertEqual(len(out["drifted"]), 1)
        self.assertEqual(len(out["stale"]), 1)
        self.assertEqual(out["reattested"], [])
        self.assertEqual(fake.written, [])
        self.assertEqual(fake.demoted, [])

    def test_mixed_current_and_drifted(self):
        regress = {"status": "fail", "bars": {"recall_not_regressed": False}}
        fake = _FakeAttest([_attn(model="claude-opus", provider="anthropic", role="executor",
                                  sha="cursha", status="pass"),          # current -> untouched
                            _attn(model="deepseek/deepseek-chat", sha="oldsha")],  # drifted -> re-scored
                           cur="cursha", rescore=regress)
        out = close.reattest_on_drift(self._eng(), "juice-shop", attest=fake)
        self.assertEqual(len(out["drifted"]), 1)                 # only the stale one
        self.assertEqual(fake.attest_calls[0][0], "deepseek/deepseek-chat")
        self.assertEqual(len(fake.demoted), 1)

    def test_never_raises_on_broken_attest_methods(self):
        # even if attest's methods misbehave the hook must never propagate an exception that breaks close
        class _Broken(_FakeAttest):
            def write_attestation(self, record, repo_root=None):
                raise RuntimeError("disk full")

            def demote(self, model, provider, role, reason, *, repo_root=None):
                raise RuntimeError("boom")
        regress = {"status": "fail", "bars": {"recall_not_regressed": False}}
        fake = _Broken([_attn(sha="oldsha")], cur="cursha", rescore=regress)
        out = close.reattest_on_drift(self._eng(), "juice-shop", attest=fake)  # must not raise
        self.assertEqual(len(out["drifted"]), 1)
        self.assertEqual(out["demoted"], [])   # demote raised -> not recorded, but no crash


class TestCloseReattestWiring(unittest.TestCase):
    """The --reattest flag wiring in main(): the hook runs ONLY under --reattest, so the DEFAULT close path
    (no flag) never reaches it and its behavior is byte-unchanged."""

    def _eng_with_finding(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        eng = pathlib.Path(self._tmp.name)
        (eng / "findings.json").write_text(json.dumps([_finding("RS-2026-001")]), encoding="utf-8")
        _write_verdict(eng, "RS-2026-001")   # reconciled so Option A passes (exit 0)
        return eng

    def test_default_close_does_not_invoke_reattest(self):
        """(c) WITHOUT --reattest the re-attestation hook is NEVER called -> default close is unchanged."""
        eng = self._eng_with_finding()
        called = []
        orig = close.reattest_on_drift
        close.reattest_on_drift = lambda *a, **k: called.append((a, k))
        try:
            rc = close.main(["--engagement", str(eng)])
        finally:
            close.reattest_on_drift = orig
        self.assertEqual(rc, 0)
        self.assertEqual(called, [])   # hook not reached on the default path

    def test_reattest_flag_invokes_hook(self):
        eng = self._eng_with_finding()
        called = []
        orig = close.reattest_on_drift
        close.reattest_on_drift = lambda *a, **k: called.append((a, k)) or None
        try:
            rc = close.main(["--engagement", str(eng), "--reattest"])
        finally:
            close.reattest_on_drift = orig
        self.assertEqual(rc, 0)
        self.assertEqual(len(called), 1)   # hook reached exactly once under the flag

    def test_cli_reattest_is_clean_noop_without_instrument(self):
        """(b)/(c) end-to-end: --reattest on a benchmarked engagement with NO attest.py built yet is a clean
        no-op (honest printed line) and the close otherwise behaves exactly as before (exit 0, record written)."""
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            (eng / "findings.json").write_text(json.dumps([_finding("RS-2026-001")]), encoding="utf-8")
            _write_verdict(eng, "RS-2026-001")
            (eng / "runtime").mkdir()
            (eng / "runtime" / "benchmark_target").write_text("juice-shop\n", encoding="utf-8")
            r = subprocess.run([sys.executable, str(SCRIPTS / "close.py"),
                                "--engagement", str(eng), "--reattest"],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            out = r.stdout + r.stderr
            # attest.py is not built on this branch -> an honest "unavailable -- no-op" line, never a crash
            self.assertIn("re-attestation", out.lower())
            self.assertIn("no-op", out.lower())
            self.assertTrue((eng / "runtime" / "diagnostics.json").is_file())

    def test_cli_without_reattest_prints_no_reattestation_line(self):
        """(c) the default CLI path emits NO re-attestation output (proves the flag gates it)."""
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            (eng / "findings.json").write_text(json.dumps([_finding("RS-2026-001")]), encoding="utf-8")
            _write_verdict(eng, "RS-2026-001")
            (eng / "runtime").mkdir()
            (eng / "runtime" / "benchmark_target").write_text("juice-shop\n", encoding="utf-8")
            r = subprocess.run([sys.executable, str(SCRIPTS / "close.py"), "--engagement", str(eng)],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertNotIn("re-attestation", (r.stdout + r.stderr).lower())


if __name__ == "__main__":
    unittest.main()
