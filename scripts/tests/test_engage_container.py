#!/usr/bin/env python3
"""Hardened per-engagement container runner tests (pure argv + CLI dry-run)."""
import json
import pathlib
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
sys.path.insert(0, str(SCRIPTS))

import engage_container as ec  # noqa: E402


class TestEngageContainerArgv(unittest.TestCase):
    def _eng(self, d):
        eng = pathlib.Path(d) / "acme-2026-12"
        eng.mkdir()
        (eng / "scope.yaml").write_text("engagement: acme\n", encoding="utf-8")
        return eng

    def test_hardened_flags(self):
        with tempfile.TemporaryDirectory() as d:
            eng = self._eng(d)
            argv = ec.build_run_argv(eng, env_file=None)
            s = " ".join(argv)
            self.assertEqual(argv[:3], ["docker", "run", "--rm"])
            self.assertIn("--user 1000:1000", s)
            self.assertIn("--cap-drop ALL", s)
            self.assertIn("--cap-add NET_RAW", s)
            self.assertIn("--security-opt no-new-privileges:true", s)
            self.assertIn("--read-only", s)
            self.assertIn("--tmpfs /tmp:rw,noexec,nosuid,size=512m", s)
            self.assertIn("--tmpfs /home/redstrike:rw,noexec,nosuid,size=128m", s)
            self.assertIn("--pids-limit 512", s)
            self.assertIn("--memory 4g", s)
            self.assertIn("-e HOME=/home/redstrike", s)
            # only this engagement dir is mounted, and no auth/home/docker-socket volume
            mounts = [argv[i + 1] for i, a in enumerate(argv) if a == "-v"]
            self.assertEqual(len(mounts), 1)
            self.assertTrue(mounts[0].startswith(str(eng.resolve()) + ":"))
            self.assertIn("/opt/redstrike/engagements/acme-2026-12:rw", mounts[0])
            self.assertNotIn("docker.sock", s)
            self.assertNotIn("claude-auth", s)
            # command targets the one engagement
            self.assertEqual(argv[-6:], ["redstrike", "--no-banner", "--no-color", "run",
                                         "acme-2026-12", "--autonomous"])

    def test_env_file_is_reference_not_inline_secret(self):
        with tempfile.TemporaryDirectory() as d:
            eng = self._eng(d)
            envf = pathlib.Path(d) / ".env"
            envf.write_text("ANTHROPIC_API_KEY=secret\n", encoding="utf-8")
            argv = ec.build_run_argv(eng, env_file=envf)
            s = " ".join(argv)
            self.assertIn("--env-file", argv)
            self.assertNotIn("ANTHROPIC_API_KEY=secret", s)
            self.assertIn(str(envf.resolve()), s)

    def test_extra_env_and_extra_command(self):
        # extra_env adds -e K=V flags (the in-container marker); extra_command is appended after --autonomous.
        with tempfile.TemporaryDirectory() as d:
            eng = self._eng(d)
            argv = ec.build_run_argv(
                eng, env_file=None, extra_env={"REDSTRIKE_IN_CONTAINER": "1"},
                extra_command=["--resume", "--max-turns", "20"])
            s = " ".join(argv)
            self.assertIn("-e REDSTRIKE_IN_CONTAINER=1", s)
            self.assertEqual(argv[-9:], ["redstrike", "--no-banner", "--no-color", "run",
                                         "acme-2026-12", "--autonomous", "--resume", "--max-turns", "20"])

    def test_passthrough_env_is_name_only_no_value(self):
        # passthrough_env forwards host vars by NAME (`-e NAME`), so Docker inherits the VALUE at runtime
        # and the secret never lands in the argv / printed plan.
        with tempfile.TemporaryDirectory() as d:
            eng = self._eng(d)
            argv = ec.build_run_argv(eng, env_file=None,
                                     passthrough_env=["CLAUDE_CODE_OAUTH_TOKEN", "ANTHROPIC_API_KEY"])
            s = " ".join(argv)
            self.assertIn("-e CLAUDE_CODE_OAUTH_TOKEN", s)
            self.assertIn("-e ANTHROPIC_API_KEY", s)
            # name-only: no `=` form, so no value can be inlined here
            self.assertNotIn("CLAUDE_CODE_OAUTH_TOKEN=", s)
            # the flag + bare name are adjacent entries
            i = argv.index("CLAUDE_CODE_OAUTH_TOKEN")
            self.assertEqual(argv[i - 1], "-e")

    def test_cli_dry_run_json_and_extra_args(self):
        with tempfile.TemporaryDirectory() as d:
            eng = self._eng(d)
            rc = ec.main(["--engagement", str(eng), "--json", "--", "--max-turns", "20"])
            self.assertEqual(rc, 0)
            rc2 = ec.main(["--engagement", str(eng), "--json"])
            self.assertEqual(rc2, 0)

    def test_missing_scope_refused(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d) / "empty"
            eng.mkdir()
            self.assertEqual(ec.main(["--engagement", str(eng), "--json"]), 2)


if __name__ == "__main__":
    unittest.main()
