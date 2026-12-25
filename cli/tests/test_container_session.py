#!/usr/bin/env python3
"""Phase-2 container shell-session tests (host side), WITHOUT a Docker daemon.

The real driver launches the broker inside a container via `docker run`; these tests inject a
stand-in launcher that starts the SAME broker as a local subprocess bound to the published loopback
port with the same env-injected token -- so open_container_session's readiness ping, the transparent
run_command path, the recorded state file, and the close/teardown path are all exercised with no
Docker. A separate Docker-gated test runs the real container round trip and SKIPS when no daemon is
reachable (it is skipped in this environment, by design)."""
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))  # cli/

from redstrike_cli import engagement, launch, shell_session as ss  # noqa: E402

_POSIX = os.name != "nt"


def _docker_reachable() -> bool:
    try:
        r = subprocess.run(["docker", "info"], stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=15)
        return r.returncode == 0
    except Exception:
        return False


def _image_present() -> bool:
    try:
        r = subprocess.run(["docker", "image", "inspect", "redstrike-ai:latest"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
        return r.returncode == 0
    except Exception:
        return False


def _eng(td):
    repo = pathlib.Path(td) / "repo"
    (repo / "engagements").mkdir(parents=True)
    fields = engagement.build_fields(client="Acme", authorized_by="sec", domains=["*.acme.test"])
    engagement.scaffold(repo, fields, operator="t")
    eng = repo / "engagements" / fields["engagement"]
    launch.prepare_runtime(eng, repo, sys.executable)
    return eng


class TestContainerSessionNoDocker(unittest.TestCase):
    def test_refuses_without_scope(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d) / "eng"
            (eng / "runtime").mkdir(parents=True)
            with self.assertRaises(FileNotFoundError):
                ss.open_container_session(eng)

    def test_open_records_state_and_drives_transparently_then_tears_down(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d)
            sid = "cst1"
            tb = ss._load_toolbox()
            host_port = tb.free_loopback_port()
            broker_state = pathlib.Path(d) / "broker-own-state.json"  # stands in for container tmpfs
            cli_dir = ss._cli_dir()

            def stand_in_launch(argv, eng_dir, env):
                # Launch the SAME Phase-1 broker locally, bound to the published loopback port, with
                # the token open_container_session injected via env (BROKER_ENV_TOKEN). Pipe/marker
                # mode so run_command works transparently.
                cmd = [sys.executable, "-m", "redstrike_cli.shell_session", "--broker",
                       "--engagement", str(eng_dir), "--session-id", sid,
                       "--state-path", str(broker_state), "--bind", "127.0.0.1",
                       "--port", str(host_port), "--token-env", tb.BROKER_ENV_TOKEN]
                e2 = dict(env)
                e2["PYTHONPATH"] = cli_dir + (os.pathsep + e2["PYTHONPATH"] if e2.get("PYTHONPATH") else "")
                return subprocess.Popen(cmd, env=e2, stdin=subprocess.DEVNULL,
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

            # Phase-3 egress: inject a stand-in provisioner (no real docker/nft) so the drive path is
            # exercised cross-platform. On an un-enforceable host (native Windows here) the override
            # branch runs instead; allow it so the test is platform-independent.
            def stand_in_egress(engagement_dir, *, network_name, provider_hosts, subnet):
                return {"enforced": True, "network": network_name, "subnet": "10.244.9.0/24",
                        "table": tb.egress_table_name(network_name), "allowed_count": 1}

            res = ss.open_container_session(eng, session_id=sid, host_port=host_port,
                                            interactive=False, wait_seconds=20.0,
                                            launcher=stand_in_launch, operator="t",
                                            allow_unrestricted_egress=True,
                                            egress_provisioner=stand_in_egress)
            torn = {}
            try:
                self.assertTrue(res["ok"], res)
                # state file is the canonical host-side session record, marked container
                sp = eng / "runtime" / "shells" / f"{sid}.json"
                self.assertTrue(sp.is_file())
                doc = json.loads(sp.read_text(encoding="utf-8"))
                self.assertEqual(doc["mode"], "container")
                self.assertEqual(doc["host"], "127.0.0.1")
                self.assertEqual(doc["port"], host_port)
                self.assertTrue(doc["token"])
                self.assertTrue(doc["container"]["name"].startswith("redstrike-shell-"))
                # Phase-3: an egress posture block is always recorded on the session (enforced on a
                # capable host via the stand-in provisioner; audited override on an un-enforceable one)
                egr = doc["container"].get("egress")
                self.assertIsInstance(egr, dict)
                self.assertTrue(egr.get("enforced") or egr.get("override"))
                # the EXISTING run_command drives it transparently (gated client-side), and a denial
                # still never reaches the shell
                r = ss.run_command(eng, sid, "echo p2hello", timeout=20)
                self.assertTrue(r["ok"], r)
                self.assertIn("p2hello", r["output"])
                denied = ss.run_command(eng, sid, "curl https://evil.com/x", timeout=10)
                self.assertEqual(denied["status"], "denied")
                # list_sessions sees the live container session
                alive = [x for x in ss.list_sessions(eng) if x["session_id"] == sid and x["alive"]]
                self.assertEqual(len(alive), 1)
            finally:
                # close_session on a container session must issue a teardown (stub it -- no daemon);
                # the stand-in broker itself is stopped via the close action + _BROKERS reap.
                orig = ss._container_teardown

                def rec(state):
                    torn["name"] = (state.get("container") or {}).get("name")
                    return 0
                ss._container_teardown = rec
                try:
                    out = ss.close_session(eng, sid)
                finally:
                    ss._container_teardown = orig
            self.assertEqual(out["status"], "torn_down")
            self.assertEqual(torn.get("name"), doc["container"]["name"])
            self.assertFalse((eng / "runtime" / "shells" / f"{sid}.json").exists())

    def test_close_local_session_is_unaffected(self):
        # the local (non-container) close path must stay exactly as before
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d)
            st = ss.open_session(eng, session_id="loc1")
            self.assertNotIn("mode", st)
            out = ss.close_session(eng, "loc1")
            self.assertEqual(out["status"], "closed")
            self.assertFalse((eng / "runtime" / "shells" / "loc1.json").exists())


class TestContainerEgressGate(unittest.TestCase):
    """Phase-3 fail-closed egress gate + audited override (host side, no Docker daemon)."""

    def test_refuses_when_egress_unenforceable_without_override(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d)
            tb = ss._load_toolbox()

            # force "un-enforceable host" regardless of the real platform
            orig = tb.egress_enforceable
            tb.egress_enforceable = lambda: (False, "test: no controllable forward chain")
            try:
                with self.assertRaises(RuntimeError) as ctx:
                    ss.open_container_session(eng, session_id="eg1", wait_seconds=3.0)
                self.assertIn("fail-closed", str(ctx.exception))
            finally:
                tb.egress_enforceable = orig
            # NO override recorded, NO session state written (refused before launch)
            self.assertFalse((eng / "runtime" / "egress_override.json").exists())
            self.assertFalse((eng / "runtime" / "shells" / "eg1.json").exists())

    def test_unenforceable_override_records_and_proceeds_to_launch(self):
        # with the audited override, an un-enforceable host records egress_override.json and proceeds
        # (we stop at the launch boundary by injecting a launcher that fails fast, so no real docker).
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d)
            tb = ss._load_toolbox()
            orig = tb.egress_enforceable
            tb.egress_enforceable = lambda: (False, "test: no controllable forward chain")

            class _Dead:
                def poll(self):
                    return 1   # "exited early" -> open_container_session raises RuntimeError cleanly

                def kill(self):
                    pass

            try:
                with self.assertRaises(RuntimeError):
                    ss.open_container_session(
                        eng, session_id="eg2", wait_seconds=2.0,
                        allow_unrestricted_egress=True, operator="tester",
                        launcher=lambda argv, e, env: _Dead())
            finally:
                tb.egress_enforceable = orig
            # the audited override WAS recorded even though the (stubbed) launch then failed
            ovr = eng / "runtime" / "egress_override.json"
            self.assertTrue(ovr.exists())
            hist = json.loads(ovr.read_text(encoding="utf-8"))
            self.assertEqual(hist[-1]["operator"], "tester")
            self.assertEqual(hist[-1]["egress_enforcement"], "OFF")

    def test_provisioner_failure_is_fail_closed_without_override(self):
        # a provisioner that raises EgressError on a "capable" host must refuse (no override)
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d)
            tb = ss._load_toolbox()
            orig = tb.egress_enforceable
            tb.egress_enforceable = lambda: (True, "test: capable")

            def boom(engagement_dir, *, network_name, provider_hosts, subnet):
                raise tb.EgressError("test: nft apply failed")
            try:
                with self.assertRaises(RuntimeError) as ctx:
                    ss.open_container_session(eng, session_id="eg3", wait_seconds=3.0,
                                              egress_provisioner=boom)
                self.assertIn("fail-closed", str(ctx.exception))
            finally:
                tb.egress_enforceable = orig
            self.assertFalse((eng / "runtime" / "egress_override.json").exists())


class TestBrokerBindGuard(unittest.TestCase):
    """The broker's new bind discipline: loopback always ok; non-loopback needs the explicit flag."""

    def test_bind_is_loopback(self):
        self.assertTrue(ss._bind_is_loopback("127.0.0.1"))
        self.assertTrue(ss._bind_is_loopback("localhost"))
        self.assertTrue(ss._bind_is_loopback("::1"))
        self.assertFalse(ss._bind_is_loopback("0.0.0.0"))
        self.assertFalse(ss._bind_is_loopback("10.0.0.5"))

    def test_broker_refuses_non_loopback_without_flag(self):
        # serve() must fail closed (rc=3) on a non-loopback bind unless allow_non_loopback is set,
        # and must NOT have spawned a shell. No socket is opened on the refusal path.
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d)
            b = ss._ShellBroker(eng, "bg1", pathlib.Path(d) / "s.json",
                                bind_host="0.0.0.0", bind_port=0, allow_non_loopback=False)
            self.assertEqual(b.serve(), 3)
            self.assertIsNone(b.proc)


@unittest.skipUnless(_docker_reachable() and _image_present(),
                     "integration: requires a reachable Docker daemon AND the redstrike-ai:latest "
                     "image (skipped here -- the daemon is stopped / image unbuilt)")
class TestContainerSessionDockerIntegration(unittest.TestCase):
    """Real container round trip -- only runs when Docker is reachable and the image exists."""

    def test_real_open_run_close(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d)
            sid = "cint1"
            res = ss.open_container_session(eng, session_id=sid, interactive=False, wait_seconds=90.0)
            try:
                self.assertTrue(res["ok"], res)
                r = ss.run_command(eng, sid, "echo integ-ok", timeout=30)
                self.assertTrue(r["ok"], r)
                self.assertIn("integ-ok", r["output"])
            finally:
                out = ss.close_session(eng, sid)
            self.assertEqual(out["status"], "torn_down")


if __name__ == "__main__":
    unittest.main()
