#!/usr/bin/env python3
"""Host-driven container shell-broker launcher tests (pure argv + CLI dry-run + teardown).

Mirrors scripts/tests/test_engage_container.py's style: no Docker needed -- these assert the argv
the launcher WOULD run (hardening reused unchanged, loopback-only publish, token by env-name not
value, single engagement mount, --rm, dry-run output) and the teardown argv."""
import json
import pathlib
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
sys.path.insert(0, str(SCRIPTS))

import toolbox_sandbox as tb  # noqa: E402
import engage_container as ec  # noqa: E402


class TestToolboxSandboxArgv(unittest.TestCase):
    def _eng(self, d):
        eng = pathlib.Path(d) / "acme-2026-12"
        (eng / "runtime").mkdir(parents=True)
        (eng / "runtime" / "scope.json").write_text('{"in_scope": {}}', encoding="utf-8")
        return eng

    def test_reuses_hardened_flags_unchanged(self):
        with tempfile.TemporaryDirectory() as d:
            eng = self._eng(d)
            argv = tb.build_broker_argv(eng, host_port=54321, session_id="csh-abc",
                                        name="redstrike-shell-fixed")
            s = " ".join(argv)
            # every hardened flag engage_container emits must be present here too (not weakened)
            for chunk in ("--user 1000:1000", "--cap-drop ALL", "--cap-add NET_RAW",
                          "--security-opt no-new-privileges:true", "--read-only",
                          "--tmpfs /tmp:rw,noexec,nosuid,size=512m",
                          "--tmpfs /home/redstrike:rw,noexec,nosuid,size=128m",
                          "--tmpfs /run:rw,noexec,nosuid,size=64m",
                          "--pids-limit 512", "--memory 4g", "--cpus 2", "-e HOME=/home/redstrike"):
                self.assertIn(chunk, s, chunk)
            self.assertEqual(argv[:3], ["docker", "run", "--rm"])
            # the hardened flag list is literally the shared helper's output (cannot drift)
            hf = ec.hardened_flags()
            self.assertTrue(any(argv[i:i + len(hf)] == hf for i in range(len(argv))),
                            "engage_container.hardened_flags() must appear verbatim")
            self.assertNotIn("docker.sock", s)

    def test_loopback_only_publish(self):
        with tempfile.TemporaryDirectory() as d:
            eng = self._eng(d)
            argv = tb.build_broker_argv(eng, host_port=54321, container_port=8799,
                                        session_id="csh-abc")
            pubs = [argv[i + 1] for i, a in enumerate(argv) if a == "-p"]
            self.assertEqual(pubs, ["127.0.0.1:54321:8799"])
            # never a bare container port on the network
            self.assertNotIn("-p 8799", " ".join(argv))
            self.assertNotIn("0.0.0.0:54321", " ".join(argv))

    def test_token_passed_by_env_name_not_value(self):
        with tempfile.TemporaryDirectory() as d:
            eng = self._eng(d)
            argv = tb.build_broker_argv(eng, host_port=1, session_id="csh-abc")
            s = " ".join(argv)
            # the token env var is referenced by NAME (-e VAR), with NO "=value" assignment
            self.assertIn("-e " + tb.BROKER_ENV_TOKEN, s)
            self.assertNotIn(tb.BROKER_ENV_TOKEN + "=", s)
            # broker reads the token from that env var (not from argv)
            self.assertIn("--token-env", argv)
            self.assertEqual(argv[argv.index("--token-env") + 1], tb.BROKER_ENV_TOKEN)

    def test_single_engagement_mount_rw_and_no_extra_volumes(self):
        with tempfile.TemporaryDirectory() as d:
            eng = self._eng(d)
            argv = tb.build_broker_argv(eng, host_port=1, session_id="csh-abc")
            mounts = [argv[i + 1] for i, a in enumerate(argv) if a == "-v"]
            self.assertEqual(len(mounts), 1)
            self.assertTrue(mounts[0].startswith(str(eng.resolve()) + ":"))
            self.assertIn("/opt/redstrike/engagements/acme-2026-12:rw", mounts[0])
            self.assertNotIn("claude-auth", " ".join(argv))

    def test_broker_command_fail_closed_and_bind_discipline(self):
        with tempfile.TemporaryDirectory() as d:
            eng = self._eng(d)
            argv = tb.build_broker_argv(eng, host_port=1, session_id="csh-abc", interactive=True,
                                        buf_cap=99000)
            # the container command starts the Phase-1 broker, bound 0.0.0.0 + allow-non-loopback
            self.assertIn("redstrike_cli.shell_session", argv)
            self.assertIn("--broker", argv)
            self.assertEqual(argv[argv.index("--bind") + 1], "0.0.0.0")
            self.assertIn("--allow-non-loopback", argv)
            # interactive pty passthrough + buf cap
            self.assertIn("--interactive", argv)
            self.assertEqual(argv[argv.index("--buf-cap") + 1], "99000")
            # the broker's own state file lives on the container tmpfs home, NOT the mounted eng dir
            state = argv[argv.index("--state-path") + 1]
            self.assertTrue(state.startswith("/home/redstrike/"))
            self.assertNotIn("/opt/redstrike/engagements/", state)
            # redstrike_cli importable via PYTHONPATH (COPY . /opt/redstrike ships cli/)
            self.assertIn("-e", argv)
            self.assertIn("PYTHONPATH=/opt/redstrike/cli", argv)

    def test_pipe_marker_mode_has_no_interactive_flag(self):
        with tempfile.TemporaryDirectory() as d:
            eng = self._eng(d)
            argv = tb.build_broker_argv(eng, host_port=1, session_id="csh-abc", interactive=False)
            self.assertNotIn("--interactive", argv)

    def test_env_file_is_reference_not_inline_secret(self):
        with tempfile.TemporaryDirectory() as d:
            eng = self._eng(d)
            envf = pathlib.Path(d) / ".env"
            envf.write_text("ANTHROPIC_API_KEY=secret\n", encoding="utf-8")
            argv = tb.build_broker_argv(eng, host_port=1, session_id="csh-abc", env_file=envf)
            s = " ".join(argv)
            self.assertIn("--env-file", argv)
            self.assertNotIn("ANTHROPIC_API_KEY=secret", s)
            self.assertIn(str(envf.resolve()), s)

    def test_phase3_egress_seam_is_noop_and_rejects_rules(self):
        with tempfile.TemporaryDirectory() as d:
            eng = self._eng(d)
            # None today -> builds fine (no-op hook)
            tb.build_broker_argv(eng, host_port=1, session_id="csh-abc", egress_rules=None)
            self.assertIsNone(tb.apply_egress("c", None))
            # a non-None ruleset is rejected (can't masquerade as enforcement yet)
            with self.assertRaises(NotImplementedError):
                tb.apply_egress("c", {"allow": ["1.2.3.4"]})
            with self.assertRaises(NotImplementedError):
                tb.build_broker_argv(eng, host_port=1, session_id="csh-abc",
                                     egress_rules={"allow": []})

    def test_teardown_argv(self):
        self.assertEqual(tb.build_teardown_argv("redstrike-shell-x"),
                         ["docker", "rm", "-f", "redstrike-shell-x"])
        self.assertEqual(tb.teardown_container("redstrike-shell-x", run=False),
                         ["docker", "rm", "-f", "redstrike-shell-x"])

    def test_cli_dry_run_json_and_default(self):
        with tempfile.TemporaryDirectory() as d:
            eng = self._eng(d)
            # JSON dry-run exits 0 and never executes docker; token value is absent from the argv
            import io
            import contextlib
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = tb.main(["--engagement", str(eng), "--json", "--host-port", "55555"])
            self.assertEqual(rc, 0)
            doc = json.loads(buf.getvalue())
            self.assertTrue(doc["dry_run"])
            self.assertEqual(doc["host_port"], 55555)
            self.assertIn("127.0.0.1:55555:8799", " ".join(doc["argv"]))
            # plain dry-run too
            self.assertEqual(tb.main(["--engagement", str(eng)]), 0)

    def test_cli_missing_scope_refused(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d) / "empty"
            (eng / "runtime").mkdir(parents=True)
            self.assertEqual(tb.main(["--engagement", str(eng), "--json"]), 2)


if __name__ == "__main__":
    unittest.main()
