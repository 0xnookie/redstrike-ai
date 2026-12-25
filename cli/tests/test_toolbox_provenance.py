#!/usr/bin/env python3
"""Phase-4 tests: launcher-signed provenance for container-toolbox executions + the egress lifecycle.

These exercise the emission paths added to cli/redstrike_cli/shell_session.py WITHOUT a Docker daemon:
the toolbox-exec receipt is emitted directly (the task-sanctioned alternative to a stand-in broker)
AND through one real stand-in-broker round trip, the egress provision/teardown/override events are
driven through `_establish_egress` / `_container_teardown`, every receipt is shown to VERIFY OFFLINE
through `provenance --attest`/`--verify`, no raw secret lands in a receipt, and a forced provenance
failure is shown NOT to break command execution or teardown (best-effort / fail-safe).

Stdlib only; runnable as `python test_toolbox_provenance.py` (the CI convention)."""
import contextlib
import hashlib
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve()
CLI = HERE.parents[1]
REPO = HERE.parents[2]
SCRIPTS = REPO / "scripts"
sys.path.insert(0, str(CLI))
sys.path.insert(0, str(SCRIPTS))

from redstrike_cli import engagement, launch, shell_session as ss  # noqa: E402
import provenance as prov  # noqa: E402

_POSIX = os.name != "nt"


@contextlib.contextmanager
def _temp_key(tmp: pathlib.Path):
    """Point the provenance signer at a throwaway key so a test never touches the operator's home."""
    old = os.environ.get(prov.KEY_ENV)
    os.environ[prov.KEY_ENV] = str(tmp / "ed25519.key")
    try:
        yield
    finally:
        if old is None:
            os.environ.pop(prov.KEY_ENV, None)
        else:
            os.environ[prov.KEY_ENV] = old


def _min_eng(d, name="acme-2026-12"):
    eng = pathlib.Path(d) / name
    (eng / "runtime").mkdir(parents=True)
    (eng / "runtime" / "scope.json").write_text('{"in_scope": {"domains": ["app.acme.test"]}}',
                                                 encoding="utf-8")
    return eng


def _container_state(sid="csh-test", name="redstrike-shell-acme-2026-12-aabbccdd", interactive=False):
    return {"session_id": sid, "engagement": "acme-2026-12", "host": "127.0.0.1", "port": 1,
            "mode": "container", "container": {"name": name, "image": "img",
                                               "interactive": interactive}}


def _receipts(eng, kind_glob):
    d = eng / "runtime" / "provenance" / "receipts"
    return [json.loads(p.read_text(encoding="utf-8")) for p in sorted(d.glob(kind_glob))]


class TestToolboxExecReceipt(unittest.TestCase):
    def test_container_exec_emits_receipt_binds_fields_and_verifies_offline(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = pathlib.Path(d)
            with _temp_key(tmp):
                eng = _min_eng(d)
                cmd = "curl https://app.acme.test/health"
                ss._emit_toolbox_exec(eng, _container_state(), cmd, action="run_command",
                                      decision="pass", status="ok", exit_code=0)
                recs = _receipts(eng, "toolbox-exec-*.json")
                self.assertEqual(len(recs), 1)
                env = recs[0]
                self.assertEqual(env["kind"], "toolbox-exec")
                p = env["payload"]
                self.assertEqual(p["engagement"], "acme-2026-12")
                self.assertEqual(p["session_id"], "csh-test")
                self.assertEqual(p["mode"], "container")
                self.assertEqual(p["action"], "run_command")
                self.assertTrue(p["container"].startswith("redstrike-shell-"))
                self.assertEqual(p["command_sha256"], hashlib.sha256(cmd.encode()).hexdigest())
                self.assertIn("app.acme.test", p["targets"])
                self.assertEqual(p["gate_decision"], "pass")
                self.assertEqual(p["status"], "ok")
                self.assertEqual(p["exit_code"], 0)
                self.assertTrue(p["host"] is not None)
                # custody line for the same exec (schema: skills/_contract/audit.schema.json)
                audit = (eng / "runtime" / "audit.jsonl").read_text(encoding="utf-8").strip().splitlines()
                self.assertEqual(len(audit), 1)
                a = json.loads(audit[0])
                self.assertEqual(a["actor"], "toolbox")
                self.assertEqual(a["action"], "exec")
                self.assertEqual(a["sha256"], p["command_sha256"])
                # the receipt VERIFIES OFFLINE via attest + verify
                self.assertNotIn("error", prov.attest_engagement(eng))
                res = prov.verify_engagement(eng)
                self.assertTrue(res["present"])
                self.assertTrue(res["ok"], res["errors"])
                self.assertEqual(res["toolbox_exec_count"], 1)
                self.assertTrue(res["manifest_ok"])

    def test_no_raw_secret_in_receipt_only_hash_and_redacted(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = pathlib.Path(d)
            with _temp_key(tmp):
                eng = _min_eng(d)
                secret = "SuperSecretValue123456"
                cmd = f"mysql -h app.acme.test --password={secret}"
                ss._emit_toolbox_exec(eng, _container_state(), cmd, action="run_command",
                                      decision="pass", status="ok", exit_code=0)
                env = _receipts(eng, "toolbox-exec-*.json")[0]
                p = env["payload"]
                # the raw secret value appears NOWHERE in the serialized receipt
                self.assertNotIn(secret, json.dumps(env))
                self.assertNotIn(secret, p["command_redacted"])
                self.assertIn("[REDACTED", p["command_redacted"])
                # the command hash still binds the (full) command
                self.assertEqual(p["command_sha256"], hashlib.sha256(cmd.encode()).hexdigest())
                # custody line also carries no raw secret
                audit = (eng / "runtime" / "audit.jsonl").read_text(encoding="utf-8")
                self.assertNotIn(secret, audit)

    def test_long_command_is_truncated(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = pathlib.Path(d)
            with _temp_key(tmp):
                eng = _min_eng(d)
                cmd = "echo " + ("A" * 5000)
                ss._emit_toolbox_exec(eng, _container_state(), cmd, action="run_command",
                                      decision="pass", status="ok", exit_code=0)
                p = _receipts(eng, "toolbox-exec-*.json")[0]["payload"]
                self.assertLessEqual(len(p["command_redacted"]), 2000)
                self.assertEqual(p["command_sha256"], hashlib.sha256(cmd.encode()).hexdigest())

    def test_local_session_does_not_emit(self):
        # a non-container state (no mode/container) must produce NO receipt and NO custody line
        with tempfile.TemporaryDirectory() as d:
            tmp = pathlib.Path(d)
            with _temp_key(tmp):
                eng = _min_eng(d)
                ss._emit_toolbox_exec(eng, {"session_id": "loc1", "shell": "cmd.exe"},
                                      "echo hi", action="run_command", decision="pass",
                                      status="ok", exit_code=0)
                self.assertFalse((eng / "runtime" / "provenance" / "receipts").exists())
                self.assertFalse((eng / "runtime" / "audit.jsonl").exists())


class TestEgressLifecycleReceipts(unittest.TestCase):
    def _tb_with_enforceable(self, value):
        tb = ss._load_toolbox()
        orig = tb.egress_enforceable
        tb.egress_enforceable = lambda: value
        self.addCleanup(lambda: setattr(tb, "egress_enforceable", orig))
        return tb

    def test_provision_override_disabled_teardown_each_emit_and_verify(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = pathlib.Path(d)
            with _temp_key(tmp):
                eng = _min_eng(d)

                # provision: force an enforceable host + a stand-in provisioner (no docker/nft)
                tb = self._tb_with_enforceable((True, "test: capable"))

                def fake_provision(engagement_dir, *, network_name, provider_hosts, subnet):
                    return {"enforced": True, "network": network_name, "subnet": "10.244.9.0/24",
                            "table": tb.egress_table_name(network_name), "allowed_count": 3,
                            "unresolved": []}
                st = ss._establish_egress(eng, tb, enforce_egress=True,
                                          allow_unrestricted_egress=False, provider_hosts=(),
                                          operator="t", egress_subnet=None,
                                          provisioner=fake_provision, base_network="bridge")
                self.assertTrue(st["enforced"])

                # disabled: enforce_egress=False
                ss._establish_egress(eng, tb, enforce_egress=False, allow_unrestricted_egress=False,
                                     provider_hosts=(), operator="t", egress_subnet=None,
                                     provisioner=None, base_network="bridge")

                # override: un-enforceable host + audited override (records egress_override.json)
                tb.egress_enforceable = lambda: (False, "test: no controllable forward chain")
                ov = ss._establish_egress(eng, tb, enforce_egress=True,
                                          allow_unrestricted_egress=True, provider_hosts=(),
                                          operator="t", egress_subnet=None, provisioner=None,
                                          base_network="bridge")
                self.assertTrue(ov["override"])

                # teardown: drive _container_teardown with a full session state (recover eng via cwd);
                # stub the docker/nft teardown so no daemon is touched.
                orig_tc, orig_te = tb.teardown_container, tb.teardown_egress_network
                tb.teardown_container = lambda *a, **k: 0
                tb.teardown_egress_network = lambda *a, **k: None
                try:
                    ss._container_teardown({
                        "cwd": str(eng),
                        "container": {"name": "redstrike-shell-x",
                                      "egress": {"enforced": True, "network": "net-x",
                                                 "table": "redstrike_egress_x",
                                                 "subnet": "10.244.9.0/24", "allowed_count": 3}}})
                finally:
                    tb.teardown_container, tb.teardown_egress_network = orig_tc, orig_te

                events = {e["payload"]["event"] for e in _receipts(eng, "egress-event-*.json")}
                self.assertEqual(events, {"provision", "disabled", "override", "teardown"})
                prov_rec = [e for e in _receipts(eng, "egress-event-*.json")
                            if e["payload"]["event"] == "provision"][0]["payload"]
                self.assertTrue(prov_rec["enforced"])
                self.assertFalse(prov_rec["override"])
                self.assertEqual(prov_rec["allowed_count"], 3)
                self.assertRegex(prov_rec["allowlist_digest"], r"^[0-9a-f]{64}$")
                ovr_rec = [e for e in _receipts(eng, "egress-event-*.json")
                           if e["payload"]["event"] == "override"][0]["payload"]
                self.assertTrue(ovr_rec["override"])
                self.assertFalse(ovr_rec["enforced"])

                # all four egress-event receipts VERIFY OFFLINE
                self.assertNotIn("error", prov.attest_engagement(eng))
                res = prov.verify_engagement(eng)
                self.assertTrue(res["ok"], res["errors"])
                self.assertEqual(res["egress_event_count"], 4)


class TestBestEffortFailSafe(unittest.TestCase):
    """A broken signer must never break command execution or teardown (the emit_dispatch_safe rule)."""

    class _BoomProv:
        def emit_toolbox_exec_safe(self, *a, **k):
            raise RuntimeError("signer exploded")

        def emit_egress_event_safe(self, *a, **k):
            raise RuntimeError("signer exploded")

    def _force_boom(self):
        orig = ss._PROVENANCE
        ss._PROVENANCE = self._BoomProv()
        self.addCleanup(lambda: setattr(ss, "_PROVENANCE", orig))

    def test_toolbox_exec_failure_is_swallowed_but_custody_survives(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = pathlib.Path(d)
            with _temp_key(tmp):
                eng = _min_eng(d)
                self._force_boom()
                # must NOT raise even though the signer blows up
                ss._emit_toolbox_exec(eng, _container_state(), "echo hi", action="run_command",
                                      decision="pass", status="ok", exit_code=0)
                # no signed receipt was written (signer failed) ...
                rdir = eng / "runtime" / "provenance" / "receipts"
                self.assertFalse(rdir.exists() and any(rdir.glob("toolbox-exec-*.json")))
                # ... but the INDEPENDENT custody line still landed (provenance isolated from it)
                self.assertTrue((eng / "runtime" / "audit.jsonl").is_file())

    def test_teardown_with_broken_signer_does_not_raise(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = pathlib.Path(d)
            with _temp_key(tmp):
                eng = _min_eng(d)
                tb = ss._load_toolbox()
                orig_tc, orig_te = tb.teardown_container, tb.teardown_egress_network
                tb.teardown_container = lambda *a, **k: 0
                tb.teardown_egress_network = lambda *a, **k: None
                self._force_boom()
                try:
                    # best-effort: no exception escapes even with a broken signer
                    ss._container_teardown({"cwd": str(eng), "container": {
                        "name": "c1", "egress": {"enforced": True, "network": "n",
                                                 "table": "t", "subnet": "10.0.0.0/24"}}})
                finally:
                    tb.teardown_container, tb.teardown_egress_network = orig_tc, orig_te


def _eng_prepared(td):
    repo = pathlib.Path(td) / "repo"
    (repo / "engagements").mkdir(parents=True)
    fields = engagement.build_fields(client="Acme", authorized_by="sec", domains=["*.acme.test"])
    engagement.scaffold(repo, fields, operator="t")
    eng = repo / "engagements" / fields["engagement"]
    launch.prepare_runtime(eng, repo, sys.executable)
    return eng


class TestStandInBrokerRoundTrip(unittest.TestCase):
    """One real (no-Docker) stand-in-broker round trip: the actual run_command path emits a signed
    toolbox-exec receipt, and a forced signer failure does not break the command."""

    def _drive(self, d, *, boom=False):
        eng = _eng_prepared(d)
        sid = "cstp1"
        tb = ss._load_toolbox()
        host_port = tb.free_loopback_port()
        broker_state = pathlib.Path(d) / "broker-own-state.json"
        cli_dir = ss._cli_dir()

        def stand_in_launch(argv, eng_dir, env):
            cmd = [sys.executable, "-m", "redstrike_cli.shell_session", "--broker",
                   "--engagement", str(eng_dir), "--session-id", sid,
                   "--state-path", str(broker_state), "--bind", "127.0.0.1",
                   "--port", str(host_port), "--token-env", tb.BROKER_ENV_TOKEN]
            e2 = dict(env)
            e2["PYTHONPATH"] = cli_dir + (os.pathsep + e2["PYTHONPATH"] if e2.get("PYTHONPATH") else "")
            return subprocess.Popen(cmd, env=e2, stdin=subprocess.DEVNULL,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        def stand_in_egress(engagement_dir, *, network_name, provider_hosts, subnet):
            return {"enforced": True, "network": network_name, "subnet": "10.244.9.0/24",
                    "table": tb.egress_table_name(network_name), "allowed_count": 1, "unresolved": []}

        res = ss.open_container_session(eng, session_id=sid, host_port=host_port,
                                        interactive=False, wait_seconds=20.0,
                                        launcher=stand_in_launch, operator="t",
                                        allow_unrestricted_egress=True,
                                        egress_provisioner=stand_in_egress)
        # avoid any real docker on teardown while keeping the real teardown (egress event) path
        orig_tc, orig_te = tb.teardown_container, tb.teardown_egress_network
        tb.teardown_container = lambda *a, **k: 0
        tb.teardown_egress_network = lambda *a, **k: None
        try:
            self.assertTrue(res["ok"], res)
            if boom:
                ss._PROVENANCE = TestBestEffortFailSafe._BoomProv()
            r = ss.run_command(eng, sid, "echo p4hello", timeout=20)
            self.assertTrue(r["ok"], r)
            self.assertIn("p4hello", r["output"])
        finally:
            ss._PROVENANCE = None
            ss.close_session(eng, sid)
            tb.teardown_container, tb.teardown_egress_network = orig_tc, orig_te
        return eng

    def test_run_command_emits_toolbox_exec_and_verifies(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = pathlib.Path(d)
            with _temp_key(tmp):
                eng = self._drive(d, boom=False)
                recs = _receipts(eng, "toolbox-exec-*.json")
                self.assertTrue(recs, "run_command on a container session must emit a toolbox-exec receipt")
                self.assertTrue(any("p4hello" in r["payload"]["command_redacted"] for r in recs))
                # an egress event (provision on a capable host, else override) + a teardown landed
                egr = {e["payload"]["event"] for e in _receipts(eng, "egress-event-*.json")}
                self.assertIn("teardown", egr)
                self.assertTrue({"provision", "override"} & egr)
                self.assertNotIn("error", prov.attest_engagement(eng))
                res = prov.verify_engagement(eng)
                self.assertTrue(res["ok"], res["errors"])
                self.assertGreaterEqual(res["toolbox_exec_count"], 1)

    def test_run_command_unaffected_by_broken_signer(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = pathlib.Path(d)
            with _temp_key(tmp):
                # the command still runs and returns its output even though the signer raises
                self._drive(d, boom=True)


if __name__ == "__main__":
    unittest.main()
