#!/usr/bin/env python3
"""
Unit tests for the Round-2 Wave-A measurement INSTRUMENTATION wired into runloop.py:

  * A4 — _resolve_leg_model returns (model, provenance), and record_leg_model records the KNOWN opus
         executor convention (source='executor-convention-pin') on the no-flag/no-env default path, an
         explicit --model/env string (source='dispatch-explicit') otherwise.
  * A5 — resume_outcome_from_runs (pure) + write_resume_outcome derive a per-engagement auto-resume outcome
         (trigger reason, #resumes, final reason, reached_done) from the diagnostics runs[].
  * A2 — close_artifacts fires close-time benchmark scoring (resolve_benchmark_target + score_time_series)
         ONLY when a runtime/benchmark_target marker is present.
  * A3 — close_artifacts records reviewer/adversary model families from the agent frontmatter pins.

Stdlib only, runnable as `python test_runloop_measurement.py` (the CI convention).
"""
import json
import os
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))  # cli/
REPO = pathlib.Path(__file__).resolve().parents[2]

from redstrike_cli import runloop  # noqa: E402


def _clear_model_env():
    for ev in ("ANTHROPIC_MODEL", "REDSTRIKE_MODEL", "CLAUDE_MODEL"):
        os.environ.pop(ev, None)


# --- A4: effective model + provenance ----------------------------------------
class ResolveLegModel(unittest.TestCase):
    def setUp(self):
        self._saved = {ev: os.environ.get(ev) for ev in ("ANTHROPIC_MODEL", "REDSTRIKE_MODEL", "CLAUDE_MODEL")}
        _clear_model_env()

    def tearDown(self):
        for ev, v in self._saved.items():
            if v is None:
                os.environ.pop(ev, None)
            else:
                os.environ[ev] = v

    def test_explicit_model_is_dispatch_explicit(self):
        self.assertEqual(runloop._resolve_leg_model("claude-opus-4-8"), ("claude-opus-4-8", "dispatch-explicit"))

    def test_env_model_is_dispatch_explicit(self):
        os.environ["ANTHROPIC_MODEL"] = "sonnet"
        self.assertEqual(runloop._resolve_leg_model(None), ("sonnet", "dispatch-explicit"))

    def test_default_path_records_the_opus_convention_pin(self):
        # the no-flag / no-env default: the executor FAMILY is known by convention (opus), tagged honestly
        self.assertEqual(runloop._resolve_leg_model(None),
                         (runloop.EXECUTOR_CONVENTION_MODEL, "executor-convention-pin"))
        self.assertEqual(runloop.EXECUTOR_CONVENTION_MODEL, "opus")

    def test_record_leg_model_default_path_populates_ledger(self):
        # the WHOLE point of A4: a vanilla run (no --model, no env) still captures the executor axis
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            ent = runloop.record_leg_model(REPO, eng, None, role="executor", agent_id="leg-1")
            self.assertIsNotNone(ent, "default-path executor leg must now record (A4)")
            self.assertEqual(ent["model_family"], "opus")
            self.assertEqual(ent["source"], "executor-convention-pin")
            led = json.loads((eng / "runtime" / "model_ledger.json").read_text(encoding="utf-8"))
            self.assertEqual(led["entries"][0]["role"], "executor")


# --- A5: auto-resume outcome -------------------------------------------------
class ResumeOutcome(unittest.TestCase):
    def test_from_runs_pure(self):
        runs = [
            {"mode": "interactive", "loop_reason": None},                 # ignored (not autonomous)
            {"mode": "autonomous", "loop_reason": "max-invocations"},     # trigger
            {"mode": "autonomous", "loop_reason": "done"},                # final
        ]
        rec = runloop.resume_outcome_from_runs(runs)
        self.assertEqual(rec["trigger_reason"], "max-invocations")
        self.assertEqual(rec["final_reason"], "done")
        self.assertEqual(rec["resumes"], 1)
        self.assertEqual(rec["total_runs"], 2)
        self.assertTrue(rec["reached_done"])

    def test_from_runs_single_run_zero_resumes(self):
        rec = runloop.resume_outcome_from_runs([{"mode": "autonomous", "loop_reason": "no-progress"}])
        self.assertEqual(rec["resumes"], 0)
        self.assertFalse(rec["reached_done"])

    def test_from_runs_none_when_no_autonomous(self):
        self.assertIsNone(runloop.resume_outcome_from_runs([{"mode": "interactive", "loop_reason": None}]))
        self.assertIsNone(runloop.resume_outcome_from_runs([]))
        self.assertIsNone(runloop.resume_outcome_from_runs("not-a-list"))

    def test_write_resume_outcome(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            (eng / "runtime").mkdir()
            (eng / "runtime" / "diagnostics.json").write_text(json.dumps({"runs": [
                {"mode": "autonomous", "loop_reason": "wall-clock"},
                {"mode": "autonomous", "loop_reason": "done"},
            ]}), encoding="utf-8")
            out = runloop.write_resume_outcome(eng)
            self.assertIsNotNone(out)
            rec = json.loads(pathlib.Path(out).read_text(encoding="utf-8"))
            self.assertEqual(rec["trigger_reason"], "wall-clock")
            self.assertTrue(rec["reached_done"])
            self.assertEqual(rec["resumes"], 1)
            self.assertIn("generated_at", rec)

    def test_write_resume_outcome_noop_without_autonomous(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            (eng / "runtime").mkdir()
            (eng / "runtime" / "diagnostics.json").write_text(json.dumps(
                {"runs": [{"mode": "interactive"}]}), encoding="utf-8")
            self.assertIsNone(runloop.write_resume_outcome(eng))
            self.assertFalse((eng / "runtime" / "resume_outcome.json").exists())


# --- A2 + A3: close_artifacts wiring via stub repo modules -------------------
_STUB_CLOSE = '''
from pathlib import Path
def resolve_benchmark_target(eng, explicit=""):
    p = Path(eng) / "runtime" / "benchmark_target"
    if p.is_file():
        for ln in p.read_text(encoding="utf-8").splitlines():
            ln = ln.strip()
            if ln and not ln.startswith("#"):
                return ln
    return ""
def score_time_series(eng, target, tolerance=0.0):
    (Path(eng) / "runtime" / "_a2_scored").write_text(target, encoding="utf-8")
    return {"row": {"recall": 0.5}, "series_path": "stub-series"}
'''

_STUB_ML = '''
from pathlib import Path
def record_review_models_from_pins(eng, repo, *, source="agent-frontmatter-pin"):
    (Path(eng) / "runtime" / "_a3_recorded").write_text(str(repo), encoding="utf-8")
    return [{"role": "reviewer", "source": source}]
'''


def _make_stub_repo(base: pathlib.Path) -> pathlib.Path:
    repo = base / "_repo"
    (repo / "scripts").mkdir(parents=True)
    (repo / "scripts" / "close.py").write_text(_STUB_CLOSE, encoding="utf-8")
    (repo / "scripts" / "model_ledger.py").write_text(_STUB_ML, encoding="utf-8")
    return repo


class CloseArtifactsWiring(unittest.TestCase):
    def _make_eng(self, base: pathlib.Path, *, marker: bool) -> pathlib.Path:
        eng = base / "eng"
        (eng / "runtime").mkdir(parents=True)
        if marker:
            (eng / "runtime" / "benchmark_target").write_text("demo-target\n", encoding="utf-8")
        return eng

    def test_a2_scores_only_with_marker(self):
        with tempfile.TemporaryDirectory() as d:
            base = pathlib.Path(d)
            repo = _make_stub_repo(base)
            eng = self._make_eng(base, marker=True)
            runloop.close_artifacts(repo, eng)
            scored = eng / "runtime" / "_a2_scored"
            self.assertTrue(scored.is_file(), "A2 must score when a benchmark_target marker exists")
            self.assertEqual(scored.read_text(encoding="utf-8"), "demo-target")

    def test_a2_noop_without_marker(self):
        with tempfile.TemporaryDirectory() as d:
            base = pathlib.Path(d)
            repo = _make_stub_repo(base)
            eng = self._make_eng(base, marker=False)
            runloop.close_artifacts(repo, eng)
            self.assertFalse((eng / "runtime" / "_a2_scored").exists(),
                             "A2 must be a no-op for a non-benchmarked engagement")

    def test_a3_records_review_models(self):
        with tempfile.TemporaryDirectory() as d:
            base = pathlib.Path(d)
            repo = _make_stub_repo(base)
            eng = self._make_eng(base, marker=False)
            runloop.close_artifacts(repo, eng)
            self.assertTrue((eng / "runtime" / "_a3_recorded").is_file(),
                            "A3 must record reviewer/adversary models from the frontmatter pins at close")


if __name__ == "__main__":
    unittest.main()
