#!/usr/bin/env python3
"""Tests for `redstrike skill list|lint|test|add` contract validation and Agent Skill packaging."""
import io
import json
import pathlib
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

HERE = pathlib.Path(__file__).resolve()
CLI = HERE.parents[1]
REPO = HERE.parents[2]
sys.path.insert(0, str(CLI))

from redstrike_cli import skills  # noqa: E402
from redstrike_cli.__main__ import build_parser, main, _DISPATCH  # noqa: E402


def _run(argv):
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = main(argv)
    return rc, buf.getvalue()


def _mk_skill(root: pathlib.Path, name: str = "mini", *, artifacts=None, fm: bool = True,
              verify: bool = False, review: bool = True, checklist: bool = True) -> pathlib.Path:
    d = root / name
    d.mkdir(parents=True, exist_ok=True)
    front = f"---\nname: {name}\ndescription: Mini test skill for contract linting.\n---\n\n" if fm else ""
    text = front + "# Mini Skill\n\nReads skills/_contract/roe-gate.md before acting.\n"
    if verify:
        text += "\nUses verify-base.md and the gauntlet.\n"
    (d / "SKILL.md").write_text(text, encoding="utf-8")
    if checklist:
        (d / "checklist.md").write_text("# Checklist\n- [ ] A.1 artifact\n", encoding="utf-8")
    if review:
        arts = artifacts if artifacts is not None else [{"id": "A.1", "path": "out.txt", "type": "text"}]
        manifest = {"manifest_version": 1, "skill": name, "artifacts": arts}
        (d / "review.md").write_text(
            "# Completion review\n\n- [ ] A.1\n\n```json\n" + json.dumps(manifest, indent=2) + "\n```\n",
            encoding="utf-8")
    if verify:
        (d / "verify.md").write_text(
            "# Mini VERIFY\n\nRun the 7 checks from verify-base.md, then the gauntlet below.\n\n"
            "## False-positive gauntlet\n\nVerdicts: accepted | blocked | rejected | needs-evidence.\n",
            encoding="utf-8")
    return d


class TestSkillParserAndList(unittest.TestCase):
    def test_registered_and_parses(self):
        self.assertIn("skill", _DISPATCH)
        p = build_parser()
        a = p.parse_args(["skill", "add", "xss-reflected", "--name", "redstrike-x", "--dir", "d", "--force", "--json"])
        self.assertEqual((a.command, a.action, a.target, a.name, a.skills_dir, a.force, a.as_json),
                         ("skill", "add", "xss-reflected", "redstrike-x", "d", True, True))
        t = p.parse_args(["skill", "test", "xss-reflected", "--out", "o"])
        self.assertEqual((t.action, t.target, t.out), ("test", "xss-reflected", "o"))

    def test_list_repo_skills_json(self):
        with tempfile.TemporaryDirectory() as d:
            rc, out = _run(["--repo", str(REPO), "--no-banner", "--no-color", "skill", "list",
                            "--dir", d, "--json"])
        self.assertEqual(rc, 0, out)
        doc = json.loads(out)
        self.assertGreaterEqual(doc["count"], 130)
        by = {s["name"]: s for s in doc["skills"]}
        xr = by["xss-reflected"]
        self.assertEqual(xr["source"], "repo")
        self.assertTrue(xr["has_verify"])
        self.assertTrue(xr["description"])
        self.assertTrue(xr["ok"])
        self.assertTrue(by["js-analysis"]["has_review"])

    def test_list_not_found_target_returns_empty(self):
        with tempfile.TemporaryDirectory() as d:
            rc, out = _run(["--repo", str(REPO), "--no-banner", "--no-color", "skill", "list",
                            "no-such-skill", "--dir", d, "--json"])
        self.assertEqual(rc, 0, out)
        self.assertEqual(json.loads(out)["count"], 0)


class TestSkillLint(unittest.TestCase):
    def test_all_repo_skills_lint_clean(self):
        with tempfile.TemporaryDirectory() as d:
            rc, out = _run(["--repo", str(REPO), "--no-banner", "--no-color", "skill", "lint",
                            "--dir", d, "--json"])
        self.assertEqual(rc, 0, out[:2000])
        doc = json.loads(out)
        self.assertTrue(doc["ok"])
        self.assertEqual(doc["failed"], 0)
        self.assertGreaterEqual(doc["checked"], 130)
        self.assertTrue(all(r["kind"] == "canonical" for r in doc["results"]))

    def test_missing_review_fails(self):
        with tempfile.TemporaryDirectory() as d:
            sk = _mk_skill(pathlib.Path(d), "broken", review=False)
            rc, out = _run(["--repo", str(REPO), "--no-banner", "--no-color", "skill", "lint",
                            str(sk), "--dir", str(pathlib.Path(d) / "inst"), "--json"])
            self.assertEqual(rc, 1, out)
            doc = json.loads(out)
            self.assertFalse(doc["ok"])
            self.assertTrue(any("review.md" in e for e in doc["results"][0]["errors"]))

    def test_artifact_traversal_and_bad_types_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            sk = _mk_skill(pathlib.Path(d), "evil", artifacts=[
                {"id": "A.1", "path": "../escape.txt", "type": "text"},
                {"id": "A.2", "path": "out.exe", "type": "wormhole"},
                {"id": "A.1", "path": "/abs.txt", "type": "json"},
            ])
            rc, out = _run(["--repo", str(REPO), "--no-banner", "--no-color", "skill", "lint",
                            str(sk), "--dir", str(pathlib.Path(d) / "inst"), "--json"])
            self.assertEqual(rc, 1, out)
            errs = " ".join(json.loads(out)["results"][0]["errors"])
            self.assertIn("escapes", errs)
            self.assertIn("unknown type", errs)
            self.assertIn("duplicate artifact id", errs)
            self.assertIn("must be relative", errs)

    def test_findings_artifact_requires_schema_and_verify(self):
        with tempfile.TemporaryDirectory() as d:
            sk = _mk_skill(pathlib.Path(d), "finder", artifacts=[
                {"id": "E.1", "path": "findings.json", "type": "json", "allow_empty_array": True}])
            rc, out = _run(["--repo", str(REPO), "--no-banner", "--no-color", "skill", "lint",
                            str(sk), "--dir", str(pathlib.Path(d) / "inst"), "--json"])
            self.assertEqual(rc, 1, out)
            errs = " ".join(json.loads(out)["results"][0]["errors"])
            self.assertIn("verify.md", errs)
            self.assertIn("finding.schema.json", errs)

    def test_missing_schema_ref_and_bad_frontmatter(self):
        with tempfile.TemporaryDirectory() as d:
            sk = _mk_skill(pathlib.Path(d), "nocase", fm=False, artifacts=[
                {"id": "A.1", "path": "out.json", "type": "json", "schema": "skills/_contract/nope.schema.json"}])
            rc, out = _run(["--repo", str(REPO), "--no-banner", "--no-color", "skill", "lint",
                            str(sk), "--dir", str(pathlib.Path(d) / "inst"), "--json"])
            self.assertEqual(rc, 1, out)
            errs = " ".join(json.loads(out)["results"][0]["errors"])
            self.assertIn("frontmatter", errs)
            self.assertIn("missing schema", errs)

    def test_portable_minimal_agent_skill_passes(self):
        with tempfile.TemporaryDirectory() as d:
            sk = _mk_skill(pathlib.Path(d), "hello", review=False, checklist=False)
            rc, out = _run(["--repo", str(REPO), "--no-banner", "--no-color", "skill", "lint",
                            str(sk), "--dir", str(pathlib.Path(d) / "inst"), "--json"])
        self.assertEqual(rc, 0, out)
        self.assertTrue(json.loads(out)["ok"])


class TestSkillTestAndAdd(unittest.TestCase):
    def test_contract_test_canonical_skill(self):
        with tempfile.TemporaryDirectory() as d:
            rc, out = _run(["--repo", str(REPO), "--no-banner", "--no-color", "skill", "test",
                            "xss-reflected", "--dir", d, "--json"])
        self.assertEqual(rc, 0, out)
        doc = json.loads(out)
        self.assertTrue(doc["ok"])
        self.assertEqual(doc["mode"], "contract")
        self.assertEqual(doc["artifacts"], 9)

    def test_gate_mode_runs_real_completion_gate(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = pathlib.Path(d).resolve()
            sk = _mk_skill(tmp, "mini")
            outdir = tmp / "out"
            outdir.mkdir()
            (outdir / "out.txt").write_text("artifact present\n", encoding="utf-8")
            rc, out = _run(["--repo", str(REPO), "--no-banner", "--no-color", "skill", "test",
                            str(sk), "--dir", str(tmp / "inst"), "--out", str(outdir), "--json"])
            self.assertEqual(rc, 0, out)
            doc = json.loads(out)
            self.assertEqual(doc["mode"], "gate")
            self.assertTrue(doc["ok"])
            self.assertIn("verify_completion", doc["checked"])
            self.assertTrue(doc["gate"]["pass"])
            # missing required artifact -> the real gate fails with exit 2
            rc2, out2 = _run(["--repo", str(REPO), "--no-banner", "--no-color", "skill", "test",
                              str(sk), "--dir", str(tmp / "inst"), "--out", str(tmp / "empty"), "--json"])
            self.assertEqual(rc2, 2, out2)
            self.assertFalse(json.loads(out2)["ok"])

    def test_add_packages_valid_skill_as_agent_skill(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = pathlib.Path(d).resolve()
            inst = tmp / "installed"
            rc, out = _run(["--repo", str(REPO), "--no-banner", "--no-color", "skill", "add",
                            "xss-reflected", "--dir", str(inst), "--json"])
            self.assertEqual(rc, 0, out)
            res = json.loads(out)
            pkg = pathlib.Path(res["path"])
            self.assertEqual(pkg.name, "redstrike-xss-reflected")
            self.assertTrue((pkg / "SKILL.md").is_file())
            self.assertTrue((pkg / "checklist.md").is_file())
            self.assertTrue((pkg / "review.md").is_file())
            self.assertTrue((pkg / "verify.md").is_file())
            self.assertTrue((pkg / "refs" / "payloads_by_context.md").is_file())
            md = (pkg / "SKILL.md").read_text(encoding="utf-8")
            self.assertTrue(md.startswith("---\nname: redstrike-xss-reflected\ndescription: "))
            self.assertIn("# Reflected XSS Agent", md)
            self.assertNotIn("\n---\n\n---\n", md)  # frontmatter is not duplicated
            manifest = json.loads((pkg / "skill-package.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["schema"], "redstrike-skill-package/v1")
            self.assertEqual(manifest["name"], "redstrike-xss-reflected")
            self.assertIn("SKILL.md", manifest["files"])
            self.assertEqual(manifest["files"]["SKILL.md"], skills._sha256_file(pkg / "SKILL.md"))
            # the packaged skill must itself lint clean and appear in list
            rc2, out2 = _run(["--repo", str(REPO), "--no-banner", "--no-color", "skill", "lint",
                              str(pkg), "--dir", str(inst), "--json"])
            self.assertEqual(rc2, 0, out2)
            rc3, out3 = _run(["--repo", str(REPO), "--no-banner", "--no-color", "skill", "list",
                              "redstrike-xss-reflected", "--dir", str(inst), "--json"])
            self.assertEqual(rc3, 0, out3)
            listed = json.loads(out3)["skills"]
            self.assertEqual([(x["name"], x["source"]) for x in listed],
                             [("redstrike-xss-reflected", "installed")])
            # existing target requires --force
            rc4, out4 = _run(["--repo", str(REPO), "--no-banner", "--no-color", "skill", "add",
                              "xss-reflected", "--dir", str(inst), "--json"])
            self.assertEqual(rc4, 1, out4)
            self.assertIn("already installed", json.loads(out4)["error"])
            rc5, out5 = _run(["--repo", str(REPO), "--no-banner", "--no-color", "skill", "add",
                              "xss-reflected", "--dir", str(inst), "--force", "--json"])
            self.assertEqual(rc5, 0, out5)

    def test_add_rejects_broken_skill_and_explicit_name(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = pathlib.Path(d).resolve()
            inst = tmp / "installed"
            bad = _mk_skill(tmp, "badskill", review=False)
            rc, out = _run(["--repo", str(REPO), "--no-banner", "--no-color", "skill", "add",
                            str(bad), "--dir", str(inst), "--json"])
            self.assertEqual(rc, 1, out)
            self.assertIn("failed contract lint", json.loads(out)["error"])
            self.assertFalse((inst / "badskill").exists())
            # a portable full-contract skill can be added under an explicit name
            good = _mk_skill(tmp, "portable-source", verify=True)
            rc2, out2 = _run(["--repo", str(REPO), "--no-banner", "--no-color", "skill", "add",
                              str(good), "--name", "redstrike-portable", "--dir", str(inst), "--json"])
            self.assertEqual(rc2, 0, out2)
            self.assertEqual(pathlib.Path(json.loads(out2)["path"]).name, "redstrike-portable")
            md = (inst / "redstrike-portable" / "SKILL.md").read_text(encoding="utf-8")
            self.assertIn("name: redstrike-portable", md)


if __name__ == "__main__":
    unittest.main()
