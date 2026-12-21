#!/usr/bin/env python3
"""P2 workflow pin tests: engagement-start SHA snapshot, changed/missing/added drift, explicit re-pin,
completion-gate escalation (warn -> hard), and launch.prepare_runtime integration. Stdlib only."""
import importlib.util
import json
import pathlib
import shutil
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
REPO = HERE.parents[2]
CLI = REPO / "cli"
sys.path.insert(0, str(SCRIPTS))
sys.path.insert(0, str(CLI))

import workflow_pin as wp  # noqa: E402
from redstrike_cli import engagement, launch  # noqa: E402


def _load_vc():
    p = REPO / "skills" / "_contract" / "verify_completion.py"
    spec = importlib.util.spec_from_file_location("rs_test_vc_wp", str(p))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _make_repo(root: pathlib.Path) -> pathlib.Path:
    repo = root / "repo"
    (repo / "skills" / "_contract").mkdir(parents=True)
    (repo / "skills" / "_contract" / "tests").mkdir(parents=True)
    (repo / "skills" / "xss-reflected" / "refs").mkdir(parents=True)
    (repo / ".claude" / "agents").mkdir(parents=True)
    (repo / "scripts").mkdir(parents=True)
    (repo / "skills" / "_contract" / "verify-base.md").write_text("base v1\n", encoding="utf-8")
    (repo / "skills" / "_contract" / "tests" / "test_x.py").write_text("ignored\n", encoding="utf-8")
    (repo / "skills" / "xss-reflected" / "SKILL.md").write_text("skill v1\n", encoding="utf-8")
    (repo / "skills" / "xss-reflected" / "refs" / "payloads.md").write_text("payload v1\n", encoding="utf-8")
    (repo / ".claude" / "agents" / "xss-reflected-verify.md").write_text("agent v1\n", encoding="utf-8")
    (repo / "scripts" / "coverage.py").write_text("# coverage v1\n", encoding="utf-8")
    shutil.copy(SCRIPTS / "workflow_pin.py", repo / "scripts" / "workflow_pin.py")
    return repo


class TestWorkflowPinModule(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = pathlib.Path(self._tmp.name)
        self.repo = _make_repo(self.root)
        self.eng = self.root / "eng"
        (self.eng / "runtime").mkdir(parents=True)

    def test_start_pin_snapshot_and_verify(self):
        res = wp.ensure_at_start(self.eng, self.repo)
        self.assertTrue(res["created"])
        self.assertTrue(res["ok"])
        pin = wp.load_pin(self.eng)
        self.assertEqual(pin["version"], wp.SCHEMA_VERSION)
        files = pin["files"]
        self.assertIn("skills/xss-reflected/SKILL.md", files)
        self.assertIn(".claude/agents/xss-reflected-verify.md", files)
        self.assertIn("skills/_contract/verify-base.md", files)
        self.assertIn("scripts/coverage.py", files)
        self.assertNotIn("skills/_contract/tests/test_x.py", files)
        self.assertEqual(files["skills/xss-reflected/SKILL.md"]["category"], "skill")
        self.assertEqual(files["skills/_contract/verify-base.md"]["category"], "policy")
        self.assertTrue(wp.verify_pin(self.eng, self.repo)["ok"])

    def test_drift_changed_missing_added_and_no_auto_repin(self):
        wp.ensure_at_start(self.eng, self.repo)
        (self.repo / "skills" / "xss-reflected" / "SKILL.md").write_text("skill v2\n", encoding="utf-8")
        (self.repo / ".claude" / "agents" / "xss-reflected-verify.md").unlink()
        (self.repo / "skills" / "new-skill").mkdir()
        (self.repo / "skills" / "new-skill" / "SKILL.md").write_text("new\n", encoding="utf-8")
        res = wp.verify_pin(self.eng, self.repo)
        self.assertFalse(res["ok"])
        self.assertEqual([r["path"] for r in res["changed"]], ["skills/xss-reflected/SKILL.md"])
        self.assertEqual([r["path"] for r in res["missing"]],
                         [".claude/agents/xss-reflected-verify.md"])
        self.assertEqual([r["path"] for r in res["added"]], ["skills/new-skill/SKILL.md"])
        self.assertIn("DRIFT", wp.format_drift(res))
        again = wp.ensure_at_start(self.eng, self.repo)
        self.assertFalse(again["created"])
        self.assertFalse(again["ok"])
        self.assertIn("DRIFT", again["warning"])
        # explicit force re-pin updates the baseline
        doc, created = wp.write_pin(self.eng, self.repo, force=True)
        self.assertTrue(created)
        self.assertIn("skills/new-skill/SKILL.md", doc["files"])
        self.assertTrue(wp.verify_pin(self.eng, self.repo)["ok"])

    def test_record_verification_writes_check_artifact(self):
        wp.ensure_at_start(self.eng, self.repo)
        res = wp.record_verification(self.eng, self.repo)
        self.assertTrue(res["ok"])
        cp = wp.check_path(self.eng)
        self.assertTrue(cp.is_file())
        doc = json.loads(cp.read_text(encoding="utf-8"))
        self.assertTrue(doc["ok"])
        self.assertTrue(doc["checked_at"])

    def test_absent_pin_is_not_present_and_ok(self):
        res = wp.verify_pin(self.eng, self.repo)
        self.assertFalse(res["present"])
        self.assertTrue(res["ok"])
        self.assertIn("no workflow pin", res["reason"])

    def test_gate_warns_midhunt_and_hards_at_close(self):
        vc = _load_vc()
        # legacy (no pin) -> warning only, never hard
        hard, warns, summary = vc._workflow_pin_check(self.eng, [])
        self.assertEqual(hard, [])
        self.assertTrue(any("no runtime/workflow_pin.json" in w for w in warns), warns)
        self.assertFalse(summary["present"])
        # pin with content that drifts from the REAL repo the gate verifies against
        (self.eng / "runtime" / "workflow_pin.json").write_text(json.dumps({
            "version": 1, "engagement": self.eng.name, "created_at": "2026-01-01T00:00:00Z",
            "hash_alg": "sha256", "file_count": 1,
            "files": {"skills/_contract/verify-base.md": {
                "sha256": "0" * 64, "bytes": 1, "category": "policy"}},
        }), encoding="utf-8")
        hard, warns, summary = vc._workflow_pin_check(self.eng, [])
        self.assertEqual(hard, [])
        self.assertTrue(any("drifted" in w or "DRIFT" in w for w in warns), warns)
        (self.eng / "report").mkdir()
        (self.eng / "report" / "findings_consolidated.json").write_text(
            json.dumps({"findings": [], "attack_chains": []}), encoding="utf-8")
        hard2, _warns2, _summary2 = vc._workflow_pin_check(self.eng, [])
        self.assertTrue(hard2, "workflow drift must HARD-fail once the gates arm")
        self.assertTrue(any("workflow-pin gate" in h for h in hard2), hard2)

    def test_gate_clean_with_real_repo_pin(self):
        vc = _load_vc()
        wp.write_pin(self.eng, REPO)
        hard, warns, summary = vc._workflow_pin_check(self.eng, [])
        self.assertEqual(hard, [])
        self.assertEqual(warns, [])
        self.assertTrue(summary["present"] and summary["ok"])

    def test_launch_prepare_runtime_pins_and_warns_on_resume(self):
        repo = _make_repo(self.root / "launch")
        fields = engagement.build_fields(client="Acme", authorized_by="sec", domains=["*.acme.test"])
        engagement.scaffold(repo, fields, operator="t")
        eng = repo / "engagements" / fields["engagement"]
        prep = launch.prepare_runtime(eng, repo, sys.executable)
        self.assertTrue((eng / "runtime" / "workflow_pin.json").is_file())
        self.assertEqual(prep.workflow_pin_warning, "")
        # drift the skill then simulate a resume prepare -> warning surfaced on Prepared
        (repo / "skills" / "xss-reflected" / "SKILL.md").write_text("tampered\n", encoding="utf-8")
        prep2 = launch.prepare_runtime(eng, repo, sys.executable, resume=True)
        self.assertIn("DRIFT", prep2.workflow_pin_warning)


if __name__ == "__main__":
    unittest.main()
