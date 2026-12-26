import datetime as dt
import json
import pathlib
import sys
import unittest
import unittest.mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))  # cli/

from redstrike_cli import roe, scope, settings  # noqa: E402


class TestScope(unittest.TestCase):
    def test_build_projection_normalizes_datetime(self):
        raw = {
            "engagement": "acme-2026-10-19",
            "authorized_by": "sec@acme",
            "window": {
                "start": dt.datetime(2026, 10, 16, tzinfo=dt.timezone.utc),
                "end": dt.datetime(2026, 10, 30, 23, 59, 59, tzinfo=dt.timezone.utc),
            },
            "in_scope": {"domains": ["*.acme.com"], "cidrs": [], "urls": []},
            "out_of_scope": {"domains": [], "cidrs": []},
            "rules": {"rate_limit_rps": 20, "approval_required_phases": ["exploitation"]},
        }
        proj = scope.build_projection(raw)
        self.assertEqual(proj["window"]["start"], "2026-10-16T00:00:00Z")
        self.assertEqual(proj["in_scope"]["domains"], ["*.acme.com"])
        json.dumps(proj)  # must be serializable

    def test_window_open(self):
        now = dt.datetime(2026, 10, 20, tzinfo=dt.timezone.utc)
        s = {"window": {"start": "2026-10-16T00:00:00Z", "end": "2026-10-30T23:59:59Z"}}
        self.assertTrue(scope.window_open(s, now=now)[0])
        closed = {"window": {"start": "2026-10-16T00:00:00Z", "end": "2026-10-18T00:00:00Z"}}
        self.assertFalse(scope.window_open(closed, now=now)[0])

    def test_is_complete(self):
        bad = {"authorized_by": "<fill me>", "in_scope": {}, "window": {}}
        self.assertFalse(scope.is_complete(bad)[0])
        good = {
            "authorized_by": "sec@acme",
            "in_scope": {"domains": ["*.acme.com"]},
            "window": {"start": "2026-10-16T00:00:00Z", "end": "2026-10-30T23:59:59Z"},
        }
        self.assertTrue(scope.is_complete(good)[0])

    def test_scope_config_problems_clean_when_wellformed(self):
        # bare hosts, *.-wildcards and host:port are all valid host-only `domains` entries.
        good = {"in_scope": {"domains": ["acme.com", "*.acme.com", "app.acme.com:8443"], "urls": []}}
        self.assertEqual(scope.scope_config_problems(good), [])

    def test_scope_config_problems_flags_path_in_domains(self):
        # a PATH in the host-only `domains` field is the $8-wasted misconfig: the gate matches `domains` by
        # host only, so the entry matches NOTHING and every request is denied (degraded-empty).
        bad = {"in_scope": {"domains": ["acme.com/app/login"], "urls": []}}
        probs = scope.scope_config_problems(bad)
        self.assertEqual(len(probs), 1)
        self.assertIn("in_scope.domains", probs[0])
        self.assertIn("in_scope.urls", probs[0])      # names the exact fix
        self.assertIn("acme.com", probs[0])           # keeps the bare host

    def test_scope_config_problems_flags_scheme_and_userinfo(self):
        self.assertIn("SCHEME", scope._host_field_problem("https://acme.com"))
        self.assertIn("userinfo", scope._host_field_problem("user@acme.com"))
        self.assertIn("query", scope._host_field_problem("acme.com?x=1"))
        self.assertEqual(scope._host_field_problem("acme.com:8443"), "")   # host:port is fine

    def test_scope_config_problems_checks_out_of_scope_too(self):
        bad = {"in_scope": {"domains": ["acme.com"]}, "out_of_scope": {"domains": ["acme.com/admin"]}}
        probs = scope.scope_config_problems(bad)
        self.assertEqual(len(probs), 1)
        self.assertIn("out_of_scope.domains", probs[0])

    def test_enablements_absent_not_projected(self):
        # No enablements block => the projection carries none (gate stays OFF, byte-identical to before).
        proj = scope.build_projection({"engagement": "x", "oob": {"collaborator": "abc.oast.me"}})
        self.assertNotIn("enablements", proj)

    def test_enablements_projected_when_declared(self):
        proj = scope.build_projection({"engagement": "x", "enablements": {"identity_b": True, "browser": 1}})
        self.assertEqual(proj["enablements"],
                         {"identity_b": True, "oob": False, "browser": True, "held_probe": False})
        json.dumps(proj)  # still serializable


class TestEnablementSeam(unittest.TestCase):
    """The opt-in enablement auto-pass seam: scope declaration -> coverage.py --plan --enablements."""

    def test_scope_enablements_none_when_undeclared(self):
        from redstrike_cli import launch
        # Undeclared (even with an oob host) => None => the gate stays OFF (recall-safe).
        self.assertIsNone(launch._scope_enablements({}))
        self.assertIsNone(launch._scope_enablements({"oob": {"collaborator": "abc.oast.me"}}))

    def test_scope_enablements_csv_and_oob_implied(self):
        from redstrike_cli import launch
        # Declared identity_b only -> "identity-B".
        self.assertEqual(launch._scope_enablements({"enablements": {"identity_b": True}}), "identity-B")
        # oob implied from a configured collaborator even if not restated in the block.
        self.assertEqual(
            launch._scope_enablements({"enablements": {"browser": True},
                                       "oob": {"collaborator": "abc.oast.me"}}),
            "oob,browser")
        # Declared-but-nothing-available -> "" (gate ON, every enablement-gated class honestly blocked).
        self.assertEqual(launch._scope_enablements({"enablements": {"identity_b": False}}), "")

    def test_seed_threads_enablements_flag(self):
        import tempfile
        from redstrike_cli import launch
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        captured = {}

        def fake_run(cmd, **kw):
            captured["cmd"] = cmd
            return None

        orig = launch.subprocess.run
        launch.subprocess.run = fake_run
        try:
            with tempfile.TemporaryDirectory() as d:
                eng = pathlib.Path(d)
                # gate OFF: no --enablements in argv (byte-identical to before)
                launch._seed_coverage_ledger(eng, repo_root, sys.executable, enablements=None)
                self.assertNotIn("--enablements", captured["cmd"])
                # gate ON: the flag + value are threaded through
                launch._seed_coverage_ledger(eng, repo_root, sys.executable, enablements="identity-B,oob")
                self.assertIn("--enablements", captured["cmd"])
                i = captured["cmd"].index("--enablements")
                self.assertEqual(captured["cmd"][i + 1], "identity-B,oob")
                # an empty (declared-but-none) value still turns the gate ON (flag present, empty arg)
                launch._seed_coverage_ledger(eng, repo_root, sys.executable, enablements="")
                self.assertIn("--enablements", captured["cmd"])
                # D4: a waive list is threaded as --waive-enablements
                launch._seed_coverage_ledger(eng, repo_root, sys.executable, enablements="",
                                             waive="identity-B")
                self.assertIn("--waive-enablements", captured["cmd"])
                j = captured["cmd"].index("--waive-enablements")
                self.assertEqual(captured["cmd"][j + 1], "identity-B")
        finally:
            launch.subprocess.run = orig


class TestEnablementDefaultOn(unittest.TestCase):
    """D4: the autonomous launcher DEFAULTS the honest-coverage gate ON, DETECTS the needed enablements, and
    surfaces ONE consolidated up-front ask — while a WAIVED enablement still ROUTES the class (recall floor)."""

    def test_resolve_for_mode_declared_wins_either_mode(self):
        from redstrike_cli import launch
        scope = {"enablements": {"identity_b": True}}
        self.assertEqual(launch._resolve_enablements_for_mode(scope, "autonomous"), "identity-B")
        self.assertEqual(launch._resolve_enablements_for_mode(scope, "interactive"), "identity-B")

    def test_resolve_for_mode_autonomous_defaults_on_when_undeclared(self):
        from redstrike_cli import launch
        # autonomous + no declaration -> "" (gate ON): honest blocked:needs-enablement up front
        self.assertEqual(launch._resolve_enablements_for_mode({}, "autonomous"), "")
        # interactive + no declaration -> None (gate OFF, unchanged — human is in the loop)
        self.assertIsNone(launch._resolve_enablements_for_mode({}, "interactive"))

    def test_scope_waived_enablements(self):
        from redstrike_cli import launch
        self.assertIsNone(launch._scope_waived_enablements({}))
        self.assertIsNone(launch._scope_waived_enablements({"enablements": {"identity_b": True}}))
        self.assertEqual(
            launch._scope_waived_enablements({"enablements": {"waive": ["identity-B", "oob"]}}),
            "identity-B,oob")

    def test_enablement_asks_from_ledger_and_render(self):
        from redstrike_cli import launch
        led = {"categories": [
            {"id": "authz", "blocked_kind": "needs-enablement", "needs_enablement": ["identity-B"]},
            {"id": "xss", "status": "pending"},
        ]}
        asks = launch._enablement_asks_from_ledger(led)
        self.assertEqual(asks, {"identity-B": ["authz"]})
        md = launch._render_enablement_ask(asks, "acme-eng")
        self.assertIn("identity-B", md)
        self.assertIn("authz", md)
        self.assertIn("enablements.waive", md)   # names the waive escape hatch

    def test_surface_writes_file_and_note_then_clears_when_resolved(self):
        import tempfile
        from redstrike_cli import launch
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            (eng / "runtime").mkdir()
            # a blocked:needs-enablement ledger -> the ask file + a one-line note
            (eng / "coverage_ledger.json").write_text(json.dumps({"categories": [
                {"id": "authz", "blocked_kind": "needs-enablement", "needs_enablement": ["identity-B"]}]}),
                encoding="utf-8")
            note = launch._surface_enablement_ask(eng, "acme-eng")
            self.assertTrue(note)
            self.assertIn("identity-B", note)
            self.assertTrue((eng / "runtime" / "enablement_ask.md").is_file())
            # re-plan with the enablement satisfied -> no ask -> the stale file is removed + empty note
            (eng / "coverage_ledger.json").write_text(json.dumps({"categories": [
                {"id": "authz", "status": "pending"}]}), encoding="utf-8")
            note2 = launch._surface_enablement_ask(eng, "acme-eng")
            self.assertEqual(note2, "")
            self.assertFalse((eng / "runtime" / "enablement_ask.md").is_file())

    def test_projection_carries_waive_and_backend_only_when_present(self):
        # byte-identical projection when neither is declared; carried when present.
        bare = scope.build_projection({"engagement": "x", "enablements": {"identity_b": True}})
        self.assertNotIn("waive", bare["enablements"])
        self.assertNotIn("browser_backend", bare["enablements"])
        rich = scope.build_projection({"engagement": "x", "enablements": {
            "identity_b": True, "waive": ["identity-B"], "browser_backend": "playwright"}})
        self.assertEqual(rich["enablements"]["waive"], ["identity-B"])
        self.assertEqual(rich["enablements"]["browser_backend"], "playwright")


class TestSettings(unittest.TestCase):
    def test_render_settings(self):
        s = settings.render_settings(
            python_exe="/usr/bin/python3",
            hook_script=pathlib.Path("/repo/cli/redstrike_cli/hooks/scope_gate.py"),
            scope_json=pathlib.Path("/eng/runtime/scope.json"),
        )
        json.dumps(s)  # valid
        hook = s["hooks"]["PreToolUse"][0]
        self.assertIn("Bash", hook["matcher"])
        cmd = hook["hooks"][0]["command"]
        self.assertIn("scope_gate.py", cmd)
        self.assertIn("--scope", cmd)
        self.assertTrue(any("runtime/**" in r for r in s["permissions"]["deny"]))
        self.assertEqual(
            s["env"]["REDSTRIKE_SCOPE_FILE"], str(pathlib.Path("/eng/runtime/scope.json"))
        )
        self.assertNotIn("Bash", s["permissions"]["allow"])  # offensive stays interactive

    def test_rate_gate_wired(self):
        s = settings.render_settings(
            python_exe="/usr/bin/python3",
            hook_script=pathlib.Path("/repo/cli/redstrike_cli/hooks/scope_gate.py"),
            scope_json=pathlib.Path("/eng/runtime/scope.json"),
        )
        pre = s["hooks"]["PreToolUse"][0]["hooks"]
        # scope gate first (fails closed), rate gate second (fails open)
        self.assertIn("scope_gate.py", pre[0]["command"])
        self.assertIn("rate_gate.py", pre[1]["command"])
        self.assertIn("--state", pre[1]["command"])
        self.assertNotIn("--observe", pre[1]["command"])
        # PostToolUse runs the rate gate in observe mode to feed the breaker
        post = s["hooks"]["PostToolUse"][0]["hooks"][0]["command"]
        self.assertIn("rate_gate.py", post)
        self.assertIn("--observe", post)
        self.assertEqual(
            s["env"]["REDSTRIKE_RATE_STATE"], str(pathlib.Path("/eng/runtime/rate_state.json"))
        )

    def test_max_rps_clamp_rendered(self):
        s = settings.render_settings(
            python_exe="/usr/bin/python3",
            hook_script=pathlib.Path("/repo/cli/redstrike_cli/hooks/scope_gate.py"),
            scope_json=pathlib.Path("/eng/runtime/scope.json"),
            max_rps=3,
        )
        self.assertIn("--max-rps", s["hooks"]["PreToolUse"][0]["hooks"][1]["command"])

    def test_tier3_guards_registered(self):
        s = settings.render_settings(
            python_exe="/usr/bin/python3",
            hook_script=pathlib.Path("/repo/cli/redstrike_cli/hooks/scope_gate.py"),
            scope_json=pathlib.Path("/eng/runtime/scope.json"),
        )
        json.dumps(s)  # serializable
        pre = s["hooks"]["PreToolUse"]
        # the scope/rate gates stay FIRST and untouched (first entry, scope then rate)
        self.assertIn("scope_gate.py", pre[0]["hooks"][0]["command"])
        self.assertIn("rate_gate.py", pre[0]["hooks"][1]["command"])
        # a SECOND PreToolUse entry carries the write-tool report-integrity guards (A + C)
        self.assertGreaterEqual(len(pre), 2)
        guard_entry = pre[1]
        self.assertIn("Write", guard_entry["matcher"])
        self.assertIn("Edit", guard_entry["matcher"])
        guard_cmds = " ".join(h["command"] for h in guard_entry["hooks"])
        self.assertIn("evidence_ref_gate.py", guard_cmds)
        self.assertIn("never_submit_gate.py", guard_cmds)
        self.assertIn("--scope", guard_cmds)
        # the new SubagentStop array carries the chain-pressure guard (B)
        self.assertIn("SubagentStop", s["hooks"])
        stop_cmd = s["hooks"]["SubagentStop"][0]["hooks"][0]["command"]
        self.assertIn("chain_pressure.py", stop_cmd)
        self.assertIn("--scope", stop_cmd)

    def test_guards_present_in_autonomous_mode_too(self):
        s = settings.render_settings(
            python_exe="/usr/bin/python3",
            hook_script=pathlib.Path("/repo/cli/redstrike_cli/hooks/scope_gate.py"),
            scope_json=pathlib.Path("/eng/runtime/scope.json"),
            mode="autonomous",
        )
        pre = s["hooks"]["PreToolUse"]
        self.assertTrue(any("evidence_ref_gate.py" in h["command"]
                            for e in pre for h in e["hooks"]))
        self.assertIn("SubagentStop", s["hooks"])

    def test_no_sandbox_block_without_scope(self):
        # the existing callers pass no scope → no sandbox key (nothing to derive it from)
        s = settings.render_settings(
            python_exe="/usr/bin/python3",
            hook_script=pathlib.Path("/repo/cli/redstrike_cli/hooks/scope_gate.py"),
            scope_json=pathlib.Path("/eng/runtime/scope.json"),
        )
        self.assertNotIn("sandbox", s)


class TestSandbox(unittest.TestCase):
    SCOPE = {
        "in_scope": {
            "domains": ["*.acme.com", "API.acme.com"],
            "cidrs": ["203.0.113.0/24"],
            "urls": ["https://portal.acme.com/login"],
        },
        "out_of_scope": {"domains": ["admin.acme.com"], "cidrs": ["203.0.113.200/29"]},
    }

    def test_build_sandbox_from_scope(self):
        with unittest.mock.patch.object(settings, "_bwrap_works", return_value=True):
            sb = settings.build_sandbox(self.SCOPE)
        self.assertIsNotNone(sb)
        # the sandbox must actually be turned on — without `enabled` the whole block is inert
        self.assertIs(sb["enabled"], True)
        net = sb["network"]
        # a host outside the allowlist must be a hard DENY, not just a prompt
        self.assertIs(net["strictAllowlist"], True)
        # correct schema key is allowedDomains (NOT allowedHosts, which Claude Code drops)
        self.assertNotIn("allowedHosts", net)
        domains = net["allowedDomains"]
        # domains + cidrs + the host extracted from in_scope.urls, lowercased + deduped
        self.assertIn("*.acme.com", domains)
        self.assertIn("api.acme.com", domains)        # normalized to lowercase
        self.assertIn("203.0.113.0/24", domains)
        self.assertIn("portal.acme.com", domains)     # from the url entry
        self.assertIn("allowUnixSockets", net)

    def test_engine_hosts_always_allowlisted(self):
        # the engine's own control-plane host is present regardless of (even minimal) scope
        minimal = {"in_scope": {"domains": ["acme.com"]}, "out_of_scope": {}}
        domains = settings.build_sandbox(minimal)["network"]["allowedDomains"]
        self.assertIn("api.anthropic.com", domains)
        self.assertIn("acme.com", domains)
        # engine hosts come first, ahead of the scope-derived entries
        self.assertLess(domains.index("api.anthropic.com"), domains.index("acme.com"))

    def test_explicit_out_of_scope_entries_excluded(self):
        # an entry that is itself explicitly out-of-scope never lands on the allowlist
        scope = {
            "in_scope": {"domains": ["acme.com", "admin.acme.com"], "cidrs": [], "urls": []},
            "out_of_scope": {"domains": ["admin.acme.com"], "cidrs": []},
        }
        domains = settings.build_sandbox(scope)["network"]["allowedDomains"]
        self.assertIn("acme.com", domains)
        self.assertNotIn("admin.acme.com", domains)

    def test_build_sandbox_none_without_scope(self):
        self.assertIsNone(settings.build_sandbox(None))
        self.assertIsNone(settings.build_sandbox({}))

    def test_render_settings_emits_sandbox_from_scope(self):
        s = settings.render_settings(
            python_exe="/usr/bin/python3",
            hook_script=pathlib.Path("/repo/cli/redstrike_cli/hooks/scope_gate.py"),
            scope_json=pathlib.Path("/eng/runtime/scope.json"),
            scope=self.SCOPE,
        )
        json.dumps(s)  # serializable
        self.assertIn("sandbox", s)
        self.assertIn(s["sandbox"]["enabled"], (True, False))  # host-dependent (bwrap preflight)
        net = s["sandbox"]["network"]
        self.assertIn("*.acme.com", net["allowedDomains"])
        self.assertIn("api.anthropic.com", net["allowedDomains"])
        self.assertNotIn("admin.acme.com", net["allowedDomains"])


class TestRoe(unittest.TestCase):
    def test_roe_contains_key_directives(self):
        proj = {
            "authorized_by": "sec@acme",
            "window": {"start": "2026-10-16T00:00:00Z", "end": "2026-10-30T23:59:59Z"},
            "in_scope": {"domains": ["*.acme.com"], "cidrs": [], "urls": []},
            "out_of_scope": {"domains": ["admin.acme.com"], "cidrs": []},
            "rules": {"no_dos": True, "rate_limit_rps": 20, "approval_required_phases": ["exploitation"]},
        }
        text = roe.render_roe(proj, "acme-2026-10-19")
        self.assertIn("SATISFIED", text)
        self.assertIn("HARD STOP", text)
        self.assertIn("scope gate", text)
        self.assertIn("*.acme.com", text)
        self.assertIn("admin.acme.com", text)


if __name__ == "__main__":
    unittest.main()
