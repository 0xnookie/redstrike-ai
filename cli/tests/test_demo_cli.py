#!/usr/bin/env python3
"""Tests for `redstrike demo`: offline fixture staging, scoped engagement, sample report + console link."""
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

from redstrike_cli import demo, scope  # noqa: E402
from redstrike_cli.__main__ import build_parser, main, _DISPATCH  # noqa: E402


def _run(argv):
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = main(argv)
    return rc, buf.getvalue()


class TestDemoParser(unittest.TestCase):
    def test_registered_and_parses(self):
        self.assertIn("demo", _DISPATCH)
        a = build_parser().parse_args([
            "demo", "--offline", "--fixture", "flag-oracle", "--out", "tmp", "--name", "my-demo",
            "--console-port", "9000", "--json",
        ])
        self.assertEqual(a.command, "demo")
        self.assertEqual(a.fixture, "flag-oracle")
        self.assertTrue(a.offline)
        self.assertEqual((a.out, a.name, a.console_port, a.as_json), ("tmp", "my-demo", 9000, True))


class TestDemoFixtures(unittest.TestCase):
    def test_fp_trap_offline_stages_full_sample(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = pathlib.Path(d).resolve()
            rc, out = _run(["--repo", str(REPO), "--no-banner", "--no-color", "demo", "--offline",
                            "--fixture", "fp-trap", "--out", str(tmp), "--json"])
            self.assertEqual(rc, 0, out)
            res = json.loads(out)
            self.assertTrue(res["ok"])
            self.assertTrue(res["offline"])
            self.assertFalse(res["live"])
            self.assertEqual(res["fixture"], "fp-trap")
            self.assertEqual(res["findings"], 5)
            eng = pathlib.Path(res["engagement_dir"])
            self.assertEqual(eng.name, "redstrike-demo-fp-trap")
            for rel in ("scope.yaml", "runtime/authorization.json", "runtime/scope.json",
                        "runtime/demo.json", "report/findings_consolidated.json", "report/report.md",
                        "report/exports/findings.sarif", "report/exports/junit.xml",
                        "report/exports/issues.json", "report/package/report.html"):
                self.assertTrue((eng / rel).is_file(), rel)
            proj = json.loads((eng / "runtime" / "scope.json").read_text(encoding="utf-8"))
            self.assertIn("http://127.0.0.1:8099", proj["in_scope"]["urls"])
            self.assertIn("127.0.0.1", proj["in_scope"]["domains"])
            ok, why = scope.window_open(proj)
            self.assertTrue(ok, why)
            cons = json.loads((eng / "report" / "findings_consolidated.json").read_text(encoding="utf-8"))
            self.assertEqual(len(cons["findings"]), 5)
            md = (eng / "report" / "report.md").read_text(encoding="utf-8")
            self.assertIn("Offline fixture", md)
            self.assertIn("RS-2026-001", md)
            # fixture evidence placeholders exist and are clearly labelled (no live-capture claim)
            ev = (eng / "findings" / "evidence" / "raw-reflect-exec.html").read_text(encoding="utf-8")
            self.assertIn("Fixture evidence placeholder", ev)
            self.assertEqual(res["console_cmd"], "redstrike console redstrike-demo-fp-trap")
            self.assertIn("http://127.0.0.1:8787/", res["console_url"])
            self.assertIn("mcp serve", res["mcp_cmd"])
            # deterministic + repeatable refresh (no --force needed)
            rc2, out2 = _run(["--repo", str(REPO), "--no-banner", "--no-color", "demo",
                              "--offline", "--out", str(tmp), "--json"])
            self.assertEqual(rc2, 0, out2)
            self.assertEqual(json.loads(out2)["engagement"], res["engagement"])

    def test_fp_trap_text_output_prints_console_link(self):
        with tempfile.TemporaryDirectory() as d:
            rc, out = _run(["--repo", str(REPO), "--no-banner", "--no-color", "demo",
                            "--offline", "--out", d])
            self.assertEqual(rc, 0, out)
            self.assertIn("redstrike-demo-fp-trap", out)
            self.assertIn("redstrike console redstrike-demo-fp-trap", out)
            self.assertIn("no engine ran", out.lower())

    def test_flag_oracle_scaffold_fabricates_no_findings(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = pathlib.Path(d).resolve()
            rc, out = _run(["--repo", str(REPO), "--no-banner", "--no-color", "demo",
                            "--offline", "--fixture", "flag-oracle", "--name", "Lab Demo",
                            "--out", str(tmp), "--json"])
            self.assertEqual(rc, 0, out)
            res = json.loads(out)
            self.assertEqual(res["engagement"], "lab-demo")
            self.assertEqual(res["findings"], 0)
            eng = pathlib.Path(res["engagement_dir"])
            proj = json.loads((eng / "runtime" / "scope.json").read_text(encoding="utf-8"))
            self.assertEqual(len(proj["in_scope"]["urls"]), 9)
            self.assertIn("http://127.0.0.1:8001", proj["in_scope"]["urls"])
            self.assertIn("http://127.0.0.1:8009", proj["in_scope"]["urls"])
            cons = json.loads((eng / "report" / "findings_consolidated.json").read_text(encoding="utf-8"))
            self.assertEqual(cons["findings"], [])
            md = (eng / "report" / "report.md").read_text(encoding="utf-8")
            self.assertIn("No findings are staged", md)
            self.assertIn("flag_oracle.py mint", md)
            self.assertTrue(res.get("next_commands"))
            # no minted flags or results were written into the repo by the demo
            self.assertFalse((REPO / "benchmark" / "fixtures" / "fp-trap" / ".env").exists())

    def test_unknown_fixture_is_usage_error(self):
        with self.assertRaises(ValueError):
            demo.build_demo(REPO, fixture="nope")
        with self.assertRaises(SystemExit) as cm:
            with redirect_stdout(io.StringIO()):
                _run(["--repo", str(REPO), "--no-banner", "--no-color", "demo", "--fixture", "nope"])
        self.assertEqual(cm.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
