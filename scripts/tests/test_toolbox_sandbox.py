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

    def test_apply_egress_none_noop_accepts_valid_rejects_malformed(self):
        with tempfile.TemporaryDirectory() as d:
            eng = self._eng(d)
            # None -> no-op (pure argv building never touches the firewall)
            tb.build_broker_argv(eng, host_port=1, session_id="csh-abc", egress_rules=None)
            self.assertIsNone(tb.apply_egress("c", None))
            # a malformed "ruleset" (not a build_egress_ruleset dict) is REJECTED (ValueError now,
            # not the Phase-2 NotImplementedError) so a half-built allowlist can't masquerade
            for bad in ({"allow": ["1.2.3.4"]}, {"nft": "x"}, {"table": "t"}, "nope", 123):
                with self.assertRaises(ValueError):
                    tb.apply_egress("c", bad)
            with self.assertRaises(ValueError):
                tb.build_broker_argv(eng, host_port=1, session_id="csh-abc",
                                     egress_rules={"allow": []})
            # a VALID ruleset is ACCEPTED: run=False renders the nft text (no firewall change),
            # and the pure builder now builds with it present
            rs = {"table": "redstrike_egress_x", "nft": "table inet redstrike_egress_x {}\n"}
            self.assertEqual(tb.apply_egress("redstrike_egress_x", rs, run=False), rs["nft"])
            argv = tb.build_broker_argv(eng, host_port=1, session_id="csh-abc", egress_rules=rs)
            self.assertIn("redstrike_cli.shell_session", argv)
            # run=True goes through the injected nft runner (no real nft needed)
            seen = {}
            rc = tb.apply_egress("redstrike_egress_x", rs, run=True,
                                 nft_runner=lambda text: seen.update(text=text) or 0)
            self.assertEqual(rc, 0)
            self.assertEqual(seen["text"], rs["nft"])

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


# A realistic scope projection (runtime/scope.json shape): one concrete domain + an in-scope CIDR,
# with an out_of_scope CIDR that must be subtracted. DNS is injected (no network).
_SCOPE = {
    "in_scope": {"domains": ["app.acme.test"], "cidrs": ["203.0.113.0/24"],
                 "urls": ["https://portal.acme.test/login"]},
    "out_of_scope": {"domains": [], "cidrs": ["198.51.100.12/32"]},
}
_ANSWERS = {"app.acme.test": ["198.51.100.10", "198.51.100.12"],   # .12 is in out_of_scope -> dropped
            "portal.acme.test": ["198.51.100.20"]}


def _scope_eng(d, scope=_SCOPE):
    eng = pathlib.Path(d) / "acme-2026-12"
    (eng / "runtime").mkdir(parents=True)
    (eng / "runtime" / "scope.json").write_text(json.dumps(scope), encoding="utf-8")
    return eng


class TestEgressRuleset(unittest.TestCase):
    def _resolver(self, h, _p):
        return _ANSWERS.get(h, [])

    def test_table_name_unique_and_nft_safe(self):
        # derived from the docker network name (which has '-' + uuid); nft table names allow only
        # [A-Za-z0-9_], and two engagements get distinct tables
        t1 = tb.egress_table_name("redstrike-egrnet-acme-2026-12-aabbccdd")
        t2 = tb.egress_table_name("redstrike-egrnet-other-eng-11223344")
        self.assertTrue(t1.startswith(tb.EGRESS_TABLE_PREFIX + "_"))
        self.assertNotIn("-", t1)
        self.assertRegex(t1, r"^[A-Za-z0-9_]+$")
        self.assertNotEqual(t1, t2)

    def test_build_ruleset_wires_egress_allowlist_and_renders_table(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _scope_eng(d)
            rs = tb.build_egress_ruleset(eng, tag="redstrike-egrnet-acme-x",
                                         subnet="10.244.0.0/24", resolver=self._resolver)
            # in-scope CIDR + resolved concrete hosts present; out-of-scope IP subtracted
            self.assertIn("203.0.113.0/24", rs["allowed"])
            self.assertIn("198.51.100.10/32", rs["allowed"])
            self.assertIn("198.51.100.20/32", rs["allowed"])
            self.assertNotIn("198.51.100.12/32", rs["allowed"])
            # full nft table: idempotent preamble + default-drop + allow set + v6 untouched
            nft = rs["nft"]
            self.assertIn(f"add table inet {rs['table']}", nft)
            self.assertIn(f"delete table inet {rs['table']}", nft)
            self.assertIn("meta nfproto ipv6 return", nft)
            self.assertIn("ip saddr != 10.244.0.0/24 return", nft)
            self.assertIn("ip daddr @allowed_v4 accept", nft)
            self.assertIn("counter drop", nft)
            self.assertIn("203.0.113.0/24", nft)

    def test_build_ruleset_fail_closed_on_empty_or_unresolvable(self):
        with tempfile.TemporaryDirectory() as d:
            # empty in_scope -> nothing resolves -> refuse
            eng = _scope_eng(d, {"in_scope": {}, "out_of_scope": {}})
            with self.assertRaises(tb.EgressError):
                tb.build_egress_ruleset(eng, tag="t", subnet="10.0.0.0/24",
                                        resolver=lambda h, p: [])
        with tempfile.TemporaryDirectory() as d:
            # a domain that does not resolve, no CIDR -> unresolvable -> refuse
            eng = _scope_eng(d, {"in_scope": {"domains": ["nope.acme.test"]}, "out_of_scope": {}})
            with self.assertRaises(tb.EgressError):
                tb.build_egress_ruleset(eng, tag="t", subnet="10.0.0.0/24",
                                        resolver=lambda h, p: [])
        with tempfile.TemporaryDirectory() as d:
            # no scope file at all -> refuse
            eng = pathlib.Path(d) / "noscope"
            eng.mkdir()
            with self.assertRaises(tb.EgressError):
                tb.build_egress_ruleset(eng, tag="t", subnet="10.0.0.0/24",
                                        resolver=self._resolver)

    def test_build_ruleset_fail_closed_when_v4less_or_bad_subnet(self):
        with tempfile.TemporaryDirectory() as d:
            # only a v6 CIDR in scope, but the container network is v4-only -> refuse
            eng = _scope_eng(d, {"in_scope": {"cidrs": ["2001:db8::/48"]}, "out_of_scope": {}})
            with self.assertRaises(tb.EgressError):
                tb.build_egress_ruleset(eng, tag="t", subnet="10.0.0.0/24",
                                        resolver=lambda h, p: [])
        with tempfile.TemporaryDirectory() as d:
            eng = _scope_eng(d)
            with self.assertRaises(tb.EgressError):
                tb.build_egress_ruleset(eng, tag="t", subnet="not-a-subnet",
                                        resolver=self._resolver)


class TestEgressEnforceabilityAndDocker(unittest.TestCase):
    def test_egress_enforceable_detects_platform(self):
        ok, detail = tb.egress_enforceable()
        self.assertIsInstance(ok, bool)
        self.assertTrue(detail)
        if tb.os.name == "nt":
            self.assertFalse(ok)
            self.assertIn("Windows", detail)

    def test_network_argv_and_teardown_argv(self):
        self.assertEqual(tb.build_network_create_argv("net1", subnet="10.9.0.0/24"),
                         ["docker", "network", "create", "--driver", "bridge",
                          "--subnet", "10.9.0.0/24", "net1"])
        self.assertEqual(tb.build_network_create_argv("net1")[:5],
                         ["docker", "network", "create", "--driver", "bridge"])
        self.assertEqual(tb.build_network_rm_argv("net1"), ["docker", "network", "rm", "net1"])
        self.assertEqual(tb.build_egress_teardown_argv("redstrike_egress_t"),
                         ["nft", "delete", "table", "inet", "redstrike_egress_t"])
        # a bare tag is prefixed into a full table name
        self.assertEqual(tb.build_egress_teardown_argv("acme")[-1], tb.egress_table_name("acme"))

    def test_inspect_network_subnet_parses_first_v4(self):
        calls = []

        def runner(argv):
            calls.append(argv)
            return 0, "2001:db8::/64 10.244.3.0/24 \n"
        self.assertEqual(tb.inspect_network_subnet("net1", runner=runner), "10.244.3.0/24")
        self.assertIn("inspect", calls[0])
        # failure -> '' (caller fails closed)
        self.assertEqual(tb.inspect_network_subnet("net1", runner=lambda a: (1, "")), "")


class TestProvisionAndTeardown(unittest.TestCase):
    def _resolver(self, h, _p):
        return _ANSWERS.get(h, [])

    def _runner_factory(self, log, *, subnet="10.244.7.0/24", create_rc=0):
        def runner(argv):
            log.append(argv)
            if argv[:3] == ["docker", "network", "create"]:
                return create_rc, ""
            if argv[:3] == ["docker", "network", "inspect"]:
                return 0, subnet + " "
            if argv[:3] == ["docker", "network", "rm"]:
                return 0, ""
            return 0, ""
        return runner

    def test_provision_success_applies_nft_and_returns_state(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _scope_eng(d)
            dlog, nlog = [], []
            if not tb.egress_enforceable()[0]:
                self.skipTest("host cannot enforce egress (native Windows / no nft) -- provision() fails at the gate")
            state = tb.provision_egress_network(
                eng, network_name="redstrike-egrnet-acme-xy",
                runner=self._runner_factory(dlog),
                nft_runner=lambda text: nlog.append(text) or 0, resolver=self._resolver)
            self.assertTrue(state["enforced"])
            self.assertEqual(state["subnet"], "10.244.7.0/24")
            self.assertEqual(state["table"], tb.egress_table_name("redstrike-egrnet-acme-xy"))
            self.assertGreaterEqual(state["allowed_count"], 1)
            # the nft ruleset was applied, targeting the inspected subnet
            self.assertTrue(nlog and "10.244.7.0/24" in nlog[0])
            # network was created (not removed on the success path)
            self.assertTrue(any(a[:3] == ["docker", "network", "create"] for a in dlog))
            self.assertFalse(any(a[:3] == ["docker", "network", "rm"] for a in dlog))

    def test_provision_fail_closed_removes_half_created_network(self):
        with tempfile.TemporaryDirectory() as d:
            # empty scope -> build_egress_ruleset raises -> network must be torn down + EgressError
            eng = _scope_eng(d, {"in_scope": {}, "out_of_scope": {}})
            if not tb.egress_enforceable()[0]:
                self.skipTest("host cannot enforce egress -- provision() refuses before the tested step")
            dlog = []
            with self.assertRaises(tb.EgressError):
                tb.provision_egress_network(
                    eng, network_name="redstrike-egrnet-empty",
                    runner=self._runner_factory(dlog),
                    nft_runner=lambda text: 0, resolver=lambda h, p: [])
            self.assertTrue(any(a[:3] == ["docker", "network", "rm"] for a in dlog))

    def test_provision_fail_closed_when_nft_apply_fails(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _scope_eng(d)
            if not tb.egress_enforceable()[0]:
                self.skipTest("host cannot enforce egress -- provision() refuses before the tested step")
            dlog = []
            with self.assertRaises(tb.EgressError):
                tb.provision_egress_network(
                    eng, network_name="redstrike-egrnet-nftfail",
                    runner=self._runner_factory(dlog),
                    nft_runner=lambda text: 1, resolver=self._resolver)   # nft -f - returns nonzero
            self.assertTrue(any(a[:3] == ["docker", "network", "rm"] for a in dlog))

    def test_teardown_removes_table_then_network_best_effort(self):
        nlog, dlog = [], []
        tb.teardown_egress_network(
            {"table": "redstrike_egress_t", "network": "redstrike-egrnet-t"},
            runner=lambda a: dlog.append(a) or (0, ""),
            nft_runner=lambda text: nlog.append(text) or 0)
        self.assertTrue(nlog and "delete table inet redstrike_egress_t" in nlog[0])
        self.assertEqual(dlog[-1], ["docker", "network", "rm", "redstrike-egrnet-t"])
        # never raises on junk
        tb.teardown_egress_network(None)
        tb.teardown_egress_network({})


class TestEgressOverrideRecord(unittest.TestCase):
    def test_record_override_is_append_only_history(self):
        with tempfile.TemporaryDirectory() as d:
            rt = pathlib.Path(d) / "runtime"
            p1 = tb.record_egress_override(rt, operator="alice", detail="no nft here",
                                           reason="egress-unenforceable")
            p2 = tb.record_egress_override(rt, operator="bob", detail="apply failed",
                                           reason="egress-apply-failed")
            self.assertEqual(p1, p2)
            hist = json.loads(p1.read_text(encoding="utf-8"))
            self.assertEqual(len(hist), 2)
            self.assertEqual(hist[0]["operator"], "alice")
            self.assertEqual(hist[0]["flag"], "--allow-unrestricted-egress")
            self.assertEqual(hist[1]["reason"], "egress-apply-failed")
            self.assertEqual(hist[0]["egress_enforcement"], "OFF")


class TestCliEgressRunGates(unittest.TestCase):
    def _eng(self, d):
        return _scope_eng(d)

    def test_run_refused_fail_closed_without_override(self):
        # --run on a host where egress is NOT enforceable (native Windows in this env, or no nft)
        # must refuse with rc 2 UNLESS --allow-unrestricted-egress. We only assert the refusal when
        # the host is genuinely un-enforceable (otherwise --run would try real docker).
        ok, _ = tb.egress_enforceable()
        if ok:
            self.skipTest("host CAN enforce egress -- --run would attempt a real docker launch")
        with tempfile.TemporaryDirectory() as d:
            eng = self._eng(d)
            import io
            import contextlib
            buf = io.StringIO()
            with contextlib.redirect_stderr(buf):
                rc = tb.main(["--engagement", str(eng), "--run"])
            self.assertEqual(rc, 2)
            self.assertIn("fail-closed", buf.getvalue())
            self.assertFalse((eng / "runtime" / "egress_override.json").exists())

    def test_dry_run_is_advisory_never_fail_closed(self):
        # dry-run must succeed (rc 0) even with an EMPTY allowlist, and surface the plan + warning
        with tempfile.TemporaryDirectory() as d:
            eng = _scope_eng(d, {"in_scope": {}, "out_of_scope": {}})
            import io
            import contextlib
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = tb.main(["--engagement", str(eng), "--json"])
            self.assertEqual(rc, 0)
            doc = json.loads(buf.getvalue())
            self.assertTrue(doc["dry_run"])
            self.assertIn("egress", doc)
            self.assertIn("network_create_argv", doc["egress"])
            self.assertIn("warning", doc["egress"])   # empty allowlist -> advisory warning


if __name__ == "__main__":
    unittest.main()
