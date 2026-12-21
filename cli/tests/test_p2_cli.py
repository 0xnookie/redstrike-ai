#!/usr/bin/env python3
"""P2 CLI surface tests: `redstrike dag` (objective DAG) and `redstrike workflow` (SHA pin) + doctor."""
import io
import json
import pathlib
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

HERE = pathlib.Path(__file__).resolve()
CLI = HERE.parents[1]
REPO = HERE.parents[2]
sys.path.insert(0, str(CLI))

from redstrike_cli.__main__ import (  # noqa: E402
    build_parser, cmd_dag, cmd_workflow, _doctor_workflow_pin_block, _load_repo_script,
)


class TestP2Parser(unittest.TestCase):
    def test_dag_and_workflow_parse(self):
        p = build_parser()
        a = p.parse_args(["dag", "add", "eng", "--id", "OBJ-1", "--kind", "objective",
                          "--claim", "find auth bypass", "--requires", "FACT-1,FACT-2",
                          "--requires-any", "FACT-3", "--evidence-ref", "evidence/a.txt",
                          "--outcome", '{"result":"confirmed"}', "--expected-revision", "0",
                          "--actor", "tester", "--json"])
        self.assertEqual((a.command, a.action, a.node_id, a.kind, a.claim, a.requires,
                          a.requires_any, a.evidence_refs, a.outcome, a.expected_revision, a.as_json),
                         ("dag", "add", "OBJ-1", "objective", "find auth bypass", "FACT-1,FACT-2",
                          "FACT-3", ["evidence/a.txt"], '{"result":"confirmed"}', 0, True))
        b = p.parse_args(["dag", "revoke", "eng", "--id", "FACT-1", "--reason", "refuted"])
        self.assertEqual((b.action, b.node_id, b.reason), ("revoke", "FACT-1", "refuted"))
        c = p.parse_args(["workflow", "verify", "eng", "--json"])
        self.assertEqual((c.command, c.action, c.engagement, c.as_json),
                         ("workflow", "verify", "eng", True))


class TestP2DagCli(unittest.TestCase):
    def test_add_link_update_revoke_check(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            (eng / "evidence").mkdir()
            (eng / "evidence" / "e.txt").write_text("proof\n", encoding="utf-8")
            p = build_parser()

            def run(argv):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = cmd_dag(p.parse_args(argv), REPO)
                return rc, buf.getvalue()

            rc, out = run(["dag", "add", str(eng), "--id", "FACT-1", "--kind", "fact",
                           "--claim", "reachable", "--evidence-ref", "evidence/e.txt",
                           "--status", "supported"])
            self.assertEqual(rc, 0, out)
            self.assertEqual(json.loads(out)["revision"], 1)
            rc, out = run(["dag", "add", str(eng), "--id", "OBJ-1", "--kind", "objective",
                           "--claim", "answer client question", "--requires", "FACT-1",
                           "--status", "achieved"])
            self.assertEqual(rc, 0, out)
            rc, out = run(["dag", "check", str(eng), "--json"])
            self.assertEqual(rc, 0, out)
            self.assertTrue(json.loads(out)["ok"])
            # duplicate add -> CAS conflict rc 2
            rc, out = run(["dag", "add", str(eng), "--id", "FACT-1", "--kind", "fact", "--claim", "dup"])
            self.assertEqual(rc, 2, out)
            # update with stale revision -> conflict rc 2
            rc, out = run(["dag", "update", str(eng), "--id", "OBJ-1", "--claim", "changed",
                           "--expected-revision", "99"])
            self.assertEqual(rc, 2, out)
            # revoke the fact -> OBJ-1 blocks transitively; check reports rc 2
            rc, out = run(["dag", "revoke", str(eng), "--id", "FACT-1", "--reason", "refuted"])
            self.assertEqual(rc, 0, out)
            res = json.loads(out)
            self.assertIn("OBJ-1", res["blocked"])
            rc, out = run(["dag", "check", str(eng), "--json"])
            self.assertEqual(rc, 2, out)
            self.assertFalse(json.loads(out)["ok"])
            # show renders the summary
            rc, out = run(["dag", "show", str(eng)])
            self.assertEqual(rc, 0, out)
            self.assertIn("objective DAG", out)


class TestP2WorkflowCli(unittest.TestCase):
    def test_pin_verify_drift_force_repin(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            repo = root / "repo"
            (repo / "scripts").mkdir(parents=True)
            (repo / "skills" / "demo").mkdir(parents=True)
            shutil.copy(REPO / "scripts" / "workflow_pin.py", repo / "scripts" / "workflow_pin.py")
            (repo / "skills" / "demo" / "SKILL.md").write_text("v1\n", encoding="utf-8")
            eng = root / "eng"
            (eng / "runtime").mkdir(parents=True)
            p = build_parser()

            def run(argv):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = cmd_workflow(p.parse_args(argv), repo)
                return rc, buf.getvalue()

            rc, out = run(["workflow", "pin", str(eng), "--json"])
            self.assertEqual(rc, 0, out)
            self.assertTrue(json.loads(out)["created"])
            rc, out = run(["workflow", "verify", str(eng), "--json"])
            self.assertEqual(rc, 0, out)
            self.assertTrue(json.loads(out)["ok"])
            # drift the skill -> verify rc 3, check artifact recorded
            (repo / "skills" / "demo" / "SKILL.md").write_text("v2\n", encoding="utf-8")
            rc, out = run(["workflow", "verify", str(eng), "--json"])
            self.assertEqual(rc, 3, out)
            doc = json.loads(out)
            self.assertFalse(doc["ok"])
            self.assertEqual([r["path"] for r in doc["changed"]], ["skills/demo/SKILL.md"])
            self.assertTrue((eng / "runtime" / "workflow_pin_check.json").is_file())
            # plain pin without --force refuses to overwrite
            rc, out = run(["workflow", "pin", str(eng)])
            self.assertEqual(rc, 0, out)
            self.assertIn("already exists", out)
            # explicit --force re-pins
            rc, out = run(["workflow", "pin", str(eng), "--force", "--json"])
            self.assertEqual(rc, 0, out)
            rc, out = run(["workflow", "verify", str(eng), "--json"])
            self.assertEqual(rc, 0, out)

    def test_doctor_workflow_pin_block(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            buf = io.StringIO()
            with redirect_stdout(buf):
                _doctor_workflow_pin_block(REPO, str(eng))
            self.assertIn("workflow pin", buf.getvalue())        # absent pin -> visible warning
            wp = _load_repo_script(REPO, "scripts/workflow_pin.py", "rs_test_cli_wp")
            wp.write_pin(eng, REPO)
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                _doctor_workflow_pin_block(REPO, str(eng))
            self.assertIn("verified", buf2.getvalue())


if __name__ == "__main__":
    unittest.main()
