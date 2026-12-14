#!/usr/bin/env python3
"""
Gate coverage for the INTRA-RECON cross-pollination (feeder->feeder seeding) fixpoint in
verify_completion.py: `_recon_converge_errors`.

The gate reuses the deterministic engine in scripts/recon_converge.py, HARD-fails only once the gates ARM (a
report present, or findings + a terminal run), fires ONLY on a demonstrable unpropagated seed (never on a
missing artifact — a feeder that never ran contributes nothing to compare), and folds into
validate_engagement's pass verdict + JSON payload.

Stdlib only, runnable as `python test_recon_converge_gate.py` (the CI convention).
"""
import contextlib
import io
import json
import pathlib
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve()
CONTRACT = HERE.parents[1]                 # skills/_contract
REPO = HERE.parents[3]                     # repo root
sys.path.insert(0, str(CONTRACT))
sys.path.insert(0, str(REPO / "scripts"))

import verify_completion as vc  # noqa: E402


def _report(eng):
    (eng / "report").mkdir(parents=True, exist_ok=True)
    (eng / "report" / "findings_consolidated.json").write_text(
        json.dumps({"engagement": "acme-2026", "findings": []}), encoding="utf-8")


def _js_findings(eng, endpoints=(), params=()):
    fnd = eng / "js-analysis" / "out" / "site" / "findings"
    fnd.mkdir(parents=True, exist_ok=True)
    if endpoints:
        (fnd / "endpoints.jsonl").write_text("".join(json.dumps(e) + "\n" for e in endpoints), encoding="utf-8")
    if params:
        (fnd / "params.jsonl").write_text("".join(json.dumps(p) + "\n" for p in params), encoding="utf-8")


def _content_discovery(eng, endpoints_txt):
    cd = eng / "content-discovery"
    cd.mkdir(parents=True, exist_ok=True)
    (cd / "endpoints.txt").write_text(endpoints_txt, encoding="utf-8")


class ReconConvergeGate(unittest.TestCase):
    def test_silent_before_gates_arm(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            _js_findings(eng, endpoints=[{"url": "/api/secret"}])
            _content_discovery(eng, "/public\n")            # a real js->cd gap, but NO report -> not armed
            self.assertEqual(vc._recon_converge_errors(eng), [])

    def test_unpropagated_js_endpoint_fails_once_armed(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            _js_findings(eng, endpoints=[{"url": "/api/secret"}],
                         params=[{"name": "token", "endpoint": "/api/secret"}])
            _content_discovery(eng, "/public\n")
            _report(eng)
            errs = vc._recon_converge_errors(eng)
            self.assertTrue(errs)
            self.assertIn("recon-converge gate", errs[0])
            self.assertIn("js-analysis", errs[0])
            self.assertIn("content-discovery", errs[0])

    def test_converged_engagement_is_silent(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            _js_findings(eng, endpoints=[{"url": "/api/secret"}],
                         params=[{"name": "token", "endpoint": "/api/secret"}])
            _content_discovery(eng, "/public\n/api/secret?token=x\n")   # content-discovery reflects them
            _report(eng)
            self.assertEqual(vc._recon_converge_errors(eng), [])

    def test_no_feeders_is_silent_no_false_fire(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            _report(eng)                                    # armed, but recon ran nothing to compare
            self.assertEqual(vc._recon_converge_errors(eng), [])


class FoldsIntoEngagementGate(unittest.TestCase):
    def test_payload_carries_the_new_gate_key_and_fails(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            (eng / "scope.yaml").write_text("scope:\n  in:\n    - app.acme.com\n", encoding="utf-8")
            _js_findings(eng, endpoints=[{"url": "/api/secret"}],
                         params=[{"name": "token", "endpoint": "/api/secret"}])
            _content_discovery(eng, "/public\n")            # a demonstrable js->content-discovery gap
            _report(eng)
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                ok = vc.validate_engagement(eng, as_json=True)
            payload = json.loads(buf.getvalue())
            self.assertIn("recon_converge_errors", payload)
            self.assertTrue(payload["recon_converge_errors"])
            self.assertFalse(payload["pass"])
            self.assertFalse(ok)


if __name__ == "__main__":
    unittest.main()
