"""Tests for the `redstrike program-intel` CLI subcommand.

These drive the REAL repo (so scripts/program_intel.py loads) but every fetch is a LOCAL `--source`
file — no network. They assert the read-only public-scope ingestion wires end-to-end: exact hosts are
auto-admitted + merged into scope.yaml (operator-owned keys preserved), wildcards/ambiguous assets land
in the manual-review bucket, a failed/empty fetch fails closed (exit 3, scope.yaml untouched), and the
precedent de-dup oracle artifact is written. Stdlib only, runnable as `python test_program_intel_cli.py`.
"""
import io
import json
import pathlib
import sys
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))  # cli/

from redstrike_cli.__main__ import main  # noqa: E402

REPO = pathlib.Path(__file__).resolve().parents[2]

_H1_DOC = {"name": "Acme", "relationships": {"structured_scopes": {"data": [
    {"attributes": {"asset_type": "URL", "asset_identifier": "api.acme.com",
                    "eligible_for_submission": True, "eligible_for_bounty": True}},
    {"attributes": {"asset_type": "WILDCARD", "asset_identifier": "*.acme.com",
                    "eligible_for_submission": True}},
    {"attributes": {"asset_type": "SOURCE_CODE", "asset_identifier": "github.com/acme/app",
                    "eligible_for_submission": True}},
    {"attributes": {"asset_type": "DOMAIN", "asset_identifier": "legacy.acme.com",
                    "eligible_for_submission": False}}]}},
    "policy": "No DoS. Automated scanning forbidden. Rate limit to 5 requests per second."}

_BASE_SCOPE_YAML = (
    'engagement: "acme-2026"\n'
    'authorized_by: "ACME security team, written-auth ref #42"\n'
    "window:\n  start: 2026-01-01T00:00:00Z\n  end:   2026-02-01T00:00:00Z\n\n"
    "in_scope:\n  domains:\n    - \"existing.acme.com\"\n  cidrs: []\n  urls: []\n\n"
    "out_of_scope:\n  domains: []\n  cidrs: []\n")


def _run(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = main(argv)
    return rc, out.getvalue() + err.getvalue()


class ProgramIntelCLI(unittest.TestCase):
    def _src(self, d, doc=None):
        p = pathlib.Path(d) / "h1.json"
        p.write_text(json.dumps(doc if doc is not None else _H1_DOC), encoding="utf-8")
        return p

    def test_merges_exact_into_existing_scope_preserving_authorized_by(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d) / "eng"
            eng.mkdir()
            (eng / "scope.yaml").write_text(_BASE_SCOPE_YAML, encoding="utf-8")
            src = self._src(d)
            rc, out = _run(["--no-banner", "--no-color", "--repo", str(REPO),
                            "program-intel", "hackerone", "acme", str(eng), "--source", str(src)])
            self.assertEqual(rc, 0, out)
            sy = (eng / "scope.yaml").read_text(encoding="utf-8")
            # operator key preserved + exact host admitted; out-of-scope merged
            self.assertIn("written-auth ref #42", sy)
            self.assertIn("existing.acme.com", sy)
            self.assertIn("api.acme.com", sy)
            self.assertIn("legacy.acme.com", sy)
            # the wildcard + the source repo are NOT auto-admitted into scope.yaml
            self.assertNotIn("*.acme.com", sy)
            self.assertNotIn("github.com/acme/app", sy)
            # artifacts
            self.assertTrue((eng / "program_scope.json").is_file())
            self.assertTrue((eng / "precedent.json").is_file())
            review = (eng / "program_review.md").read_text(encoding="utf-8")
            self.assertIn("*.acme.com", review)      # wildcard surfaced for manual review
            self.assertIn("no_dos", review)          # conduct rules extracted

    def test_program_scope_records_review_bucket_and_conduct_rules(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d) / "eng"
            eng.mkdir()
            src = self._src(d)
            rc, _ = _run(["--no-banner", "--no-color", "--repo", str(REPO),
                          "program-intel", "hackerone", "acme", str(eng), "--source", str(src)])
            self.assertEqual(rc, 0)
            ps = json.loads((eng / "program_scope.json").read_text(encoding="utf-8"))
            self.assertEqual([t["identifier"] for t in ps["in_scope"]], ["api.acme.com"])
            self.assertEqual({t["identifier"] for t in ps["needs_review"]},
                             {"*.acme.com", "github.com/acme/app"})
            self.assertEqual(ps["policy"]["rate_limit_rps"], 5)
            self.assertIn("no_automated_scanning", ps["policy"]["conduct_rules"])

    def test_fail_closed_on_unparsable_source_leaves_scope_untouched(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d) / "eng"
            eng.mkdir()
            (eng / "scope.yaml").write_text(_BASE_SCOPE_YAML, encoding="utf-8")
            bad = pathlib.Path(d) / "bad.json"
            bad.write_text("<html>not json</html>", encoding="utf-8")
            rc, out = _run(["--no-banner", "--no-color", "--repo", str(REPO),
                            "program-intel", "hackerone", "acme", str(eng), "--source", str(bad)])
            self.assertEqual(rc, 3, out)                # placeholder sentinel
            # scope.yaml byte-for-byte untouched (fail-closed)
            self.assertEqual((eng / "scope.yaml").read_text(encoding="utf-8"), _BASE_SCOPE_YAML)
            ps = json.loads((eng / "program_scope.json").read_text(encoding="utf-8"))
            self.assertEqual(ps["scope_mode"], "placeholder")

    def test_dry_run_writes_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d) / "eng"
            eng.mkdir()
            src = self._src(d)
            rc, out = _run(["--no-banner", "--no-color", "--repo", str(REPO),
                            "program-intel", "hackerone", "acme", str(eng),
                            "--source", str(src), "--dry-run"])
            self.assertEqual(rc, 0, out)
            self.assertIn("api.acme.com", out)
            self.assertFalse((eng / "program_scope.json").exists())
            self.assertFalse((eng / "scope.yaml").exists())

    def test_unknown_platform_exits_two(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d) / "eng"
            eng.mkdir()
            rc, _ = _run(["--no-banner", "--no-color", "--repo", str(REPO),
                          "program-intel", "nope", "acme", str(eng)])
            self.assertEqual(rc, 2)


if __name__ == "__main__":
    unittest.main()
