#!/usr/bin/env python3
"""Tests for scripts/release.py: SemVer check, changelog/git notes, CycloneDX SBOM, checksums."""
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
REPO = HERE.parents[2]
sys.path.insert(0, str(SCRIPTS))

import release as R  # noqa: E402


class TestSemver(unittest.TestCase):
    def test_parse_valid(self):
        a = R.parse_semver("v1.2.3")
        self.assertEqual((a["major"], a["minor"], a["patch"], a["version"], a["is_prerelease"]),
                         (1, 2, 3, "1.2.3", False))
        b = R.parse_semver("v2.0.0-rc.1+build.7")
        self.assertEqual((b["version"], b["prerelease"], b["build"], b["is_prerelease"]),
                         ("2.0.0-rc.1", "rc.1", "build.7", True))
        c = R.parse_semver("v0.0.0-alpha")
        self.assertTrue(c["is_prerelease"])

    def test_reject_invalid(self):
        for bad in ("1.2.3", "v1.2", "v01.2.3", "v1.02.3", "v1.2.3-01", "v1.2.3-", "v1.2.3+", "latest",
                    "v1.2.3.4", "", "V1.2.3"):
            with self.assertRaises(R.ReleaseError, msg=bad):
                R.parse_semver(bad)

    def test_check_tag_against_repo_version(self):
        # Read the REAL package version so this never breaks on a version bump.
        ver = R.read_version(REPO / "cli" / "redstrike_cli" / "__init__.py")
        ok = R.check_tag(REPO, f"v{ver}")
        self.assertTrue(ok["ok"], ok)
        self.assertEqual(ok["version"], ver)
        # a well-formed tag that does NOT match the package version is rejected
        major, minor, patch = ver.split(".")[:3]
        mismatch = f"v{major}.{minor}.{int(patch) + 1}"
        bad = R.check_tag(REPO, mismatch)
        self.assertFalse(bad["ok"])
        self.assertTrue(any("does not match" in e for e in bad["errors"]))
        # a bare version with no leading 'v' is not a valid release tag
        invalid = R.check_tag(REPO, ver)
        self.assertFalse(invalid["ok"])

    def test_check_tag_with_custom_version_file(self):
        with tempfile.TemporaryDirectory() as d:
            vf = pathlib.Path(d) / "__init__.py"
            vf.write_text('__version__ = "1.4.0"\n', encoding="utf-8")
            self.assertTrue(R.check_tag(REPO, "v1.4.0", version_file=vf)["ok"])
            self.assertFalse(R.check_tag(REPO, "v1.4.1", version_file=vf)["ok"])
            vf.write_text("no version here\n", encoding="utf-8")
            self.assertFalse(R.check_tag(REPO, "v1.4.0", version_file=vf)["ok"])


class TestChangelogNotes(unittest.TestCase):
    SAMPLE = ("# Changelog\n\n## [Unreleased]\n\n## [1.2.0] - 2026-05-01\n\n### Added\n- shiny thing\n\n"
              "### Fixed\n- a bug\n\n## [1.1.0] - 2026-01-01\n\n- old\n")

    def test_extract_section(self):
        sec = R.extract_changelog_section(self.SAMPLE, "1.2.0")
        self.assertIn("shiny thing", sec)
        self.assertIn("a bug", sec)
        self.assertNotIn("old", sec)
        self.assertNotIn("Unreleased", sec)
        self.assertIsNone(R.extract_changelog_section(self.SAMPLE, "0.9.0"))
        self.assertIsNone(R.extract_changelog_section("", "1.2.0"))
        # bare version heading + optional leading v
        self.assertEqual(R.extract_changelog_section("## 2.0.0\n- x\n", "2.0.0"), "- x")
        self.assertEqual(R.extract_changelog_section("## [v2.0.0] - x\n- y\n", "2.0.0"), "- y")

    def test_notes_prefers_changelog(self):
        notes = R.build_notes(REPO, "v1.2.0", changelog_text=self.SAMPLE, commits=["ignored"])
        self.assertEqual(notes["source"], "changelog")
        self.assertIn("shiny thing", notes["markdown"])
        self.assertNotIn("ignored", notes["markdown"])
        self.assertTrue(notes["markdown"].endswith("\n"))

    def test_notes_falls_back_to_commits(self):
        notes = R.build_notes(REPO, "v1.5.0", changelog_text="# Changelog\n", prev_tag="v1.4.0",
                              commits=["feat: add scan", "Merge branch 'x'", "fix: handle empty",
                                       "feat: add scan", "  ", "Merge: y"])
        self.assertEqual(notes["source"], "git")
        self.assertEqual(notes["commits"], ["feat: add scan", "fix: handle empty"])
        self.assertIn("- feat: add scan", notes["markdown"])
        self.assertNotIn("Merge", notes["markdown"])
        self.assertIn("compare/v1.4.0...v1.5.0", notes["markdown"])
        self.assertEqual(notes["markdown"].count("feat: add scan"), 1)

    def test_notes_requires_section_or_commits(self):
        with self.assertRaises(R.ReleaseError):
            R.build_notes(REPO, "v9.9.9", changelog_text="# Changelog\n\n## [1.0.0]\n- x\n", commits=[])

    def test_notes_from_real_changelog_for_package_version(self):
        version = R.read_version(REPO / "cli" / "redstrike_cli" / "__init__.py")
        notes = R.build_notes(REPO, "v" + version)
        # The current package version has a real, non-empty CHANGELOG section (don't pin
        # release-specific prose — that couples the test to one version's notes).
        self.assertEqual(notes["source"], "changelog")
        self.assertTrue(notes["markdown"].strip())
        self.assertNotIn("Unreleased", notes["markdown"])

    def test_git_commits_reads_local_history(self):
        if not shutil.which("git"):
            self.skipTest("git not installed")
        with tempfile.TemporaryDirectory() as d:
            repo = pathlib.Path(d)
            def git(*args):
                subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True,
                               check=True)
            git("init", "-q")
            git("config", "user.email", "tester@example.test")
            git("config", "user.name", "Tester")
            (repo / "a.txt").write_text("1\n", encoding="utf-8")
            git("add", "a.txt")
            git("commit", "-q", "-m", "feat: first commit")
            (repo / "a.txt").write_text("2\n", encoding="utf-8")
            git("commit", "-q", "-am", "fix: second commit")
            commits = R.git_commits(repo, "HEAD")
            self.assertEqual(commits, ["fix: second commit", "feat: first commit"])
            self.assertEqual(R.previous_tag(repo, "HEAD"), "")


class TestSbom(unittest.TestCase):
    def test_build_validate_and_determinism(self):
        a = R.build_sbom(REPO, "0.1.0", "v0.1.0", now="2026-01-01T00:00:00Z")
        b = R.build_sbom(REPO, "0.1.0", "v0.1.0", now="2026-01-01T00:00:00Z")
        self.assertEqual(a, b)
        self.assertEqual(R.validate_sbom(a), [])
        self.assertEqual(a["bomFormat"], "CycloneDX")
        self.assertEqual(a["specVersion"], "1.5")
        self.assertTrue(a["serialNumber"].startswith("urn:uuid:"))
        self.assertEqual(a["metadata"]["component"]["name"], "redstrike-ai")
        self.assertEqual(a["metadata"]["component"]["version"], "0.1.0")
        self.assertEqual(a["metadata"]["component"]["purl"], "pkg:github/0xnookie/redstrike-ai@v0.1.0")
        names = [c["name"] for c in a["components"]]
        self.assertIn("redstrike-cli", names)
        self.assertIn("redstrike-skill-xss-reflected", names)
        self.assertGreater(len(a["components"]), 100)
        # the root dependency graph covers the CLI + every skill component
        root_dep = next(d for d in a["dependencies"] if d["ref"].endswith("@0.1.0"))
        self.assertIn("redstrike-cli", root_dep["dependsOn"])
        self.assertIn("skill:xss-reflected", root_dep["dependsOn"])
        self.assertEqual(len(root_dep["dependsOn"]), len(a["components"]))

    def test_serial_and_validation_errors(self):
        skel = {"bomFormat": "CycloneDX", "specVersion": "1.5", "serialNumber": "bad",
                "metadata": {"component": {}}, "components": []}
        errs = R.validate_sbom(skel)
        self.assertTrue(any("serialNumber" in e or "urn:uuid" in e for e in errs))
        self.assertTrue(any("components" in e for e in errs))
        self.assertTrue(any("metadata.component" in e or "missing" in e for e in errs))
        one = R.build_sbom(REPO, "1.0.0", "v1.0.0", include_skills=False)
        self.assertEqual(len(one["components"]), 1)
        two = R.build_sbom(REPO, "1.0.1", "v1.0.1", include_skills=False)
        self.assertNotEqual(one["serialNumber"], two["serialNumber"])

    def test_cli_writes_valid_sbom_file(self):
        with tempfile.TemporaryDirectory() as d:
            out = pathlib.Path(d) / "sbom.cdx.json"
            rc = R.main(["sbom", "--repo", str(REPO), "--tag", "v0.1.0", "--out", str(out)])
            self.assertEqual(rc, 0)
            doc = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(R.validate_sbom(doc), [])
            self.assertEqual(doc["metadata"]["component"]["version"], "0.1.0")


class TestChecksums(unittest.TestCase):
    def test_write_and_verify_roundtrip_and_tamper(self):
        with tempfile.TemporaryDirectory() as d:
            dist = pathlib.Path(d) / "dist"
            (dist / "nested").mkdir(parents=True)
            (dist / "a.whl").write_bytes(b"wheel-bytes")
            (dist / "nested" / "b.tar.gz").write_bytes(b"tar-bytes")
            rows = R.write_checksums(dist)
            self.assertEqual([r["file"] for r in rows], ["a.whl", "nested/b.tar.gz"])
            sums = dist / "SHA256SUMS"
            text = sums.read_text(encoding="utf-8")
            self.assertIn(f"{R.sha256_file(dist / 'a.whl')}  a.whl", text)
            self.assertNotIn("SHA256SUMS", text)
            self.assertEqual(R.verify_checksums(sums, dist), [])
            # tampered file detected
            (dist / "a.whl").write_bytes(b"evil")
            errs = R.verify_checksums(sums, dist)
            self.assertTrue(any("a.whl" in e and "mismatch" in e for e in errs), errs)
            # missing file detected
            (dist / "nested" / "b.tar.gz").unlink()
            errs2 = R.verify_checksums(sums, dist)
            self.assertTrue(any("b.tar.gz" in e and "missing" in e for e in errs2), errs2)
            # path traversal / malformed lines rejected
            sums.write_text("0" * 64 + "  ../escape\nnot a checksum line\n", encoding="utf-8")
            errs3 = R.verify_checksums(sums, dist)
            self.assertTrue(any("unsafe path" in e for e in errs3), errs3)
            self.assertTrue(any("malformed" in e for e in errs3), errs3)
            # empty checksum file rejected
            sums.write_text("", encoding="utf-8")
            self.assertTrue(any("lists no artifacts" in e for e in R.verify_checksums(sums, dist)))

    def test_cli_checksums_commands(self):
        with tempfile.TemporaryDirectory() as d:
            dist = pathlib.Path(d) / "dist"
            dist.mkdir()
            (dist / "x.bin").write_bytes(b"x")
            self.assertEqual(R.main(["checksums", "--dir", str(dist)]), 0)
            self.assertTrue((dist / "SHA256SUMS").is_file())
            self.assertEqual(R.main(["verify-checksums", "--file", str(dist / "SHA256SUMS"),
                                     "--dir", str(dist)]), 0)
            (dist / "x.bin").write_bytes(b"y")
            self.assertEqual(R.main(["verify-checksums", "--file", str(dist / "SHA256SUMS"),
                                     "--dir", str(dist)]), 1)
            self.assertEqual(R.main(["checksums", "--dir", str(pathlib.Path(d) / "missing")]), 2)

    def test_selftest(self):
        self.assertEqual(R.selftest(), 0)
        self.assertEqual(R.main(["selftest"]), 0)
        self.assertEqual(R.main(["--selftest"]), 0)


if __name__ == "__main__":
    unittest.main()
