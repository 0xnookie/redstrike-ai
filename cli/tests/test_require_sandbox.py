"""T1.5 — fail-closed containment preflight.

Covers: require OFF -> warn-only, run proceeds (no behavior change); require ON + sandbox absent +
autonomous + no override -> hard refusal (non-zero); require ON + --allow-no-sandbox -> proceeds + a
timestamped override record is written; INTERACTIVE mode stays warn-only. `sandbox_status()` is stubbed
to simulate absent/present, so the suite is deterministic on any host.

Run as a script (`python cli/tests/test_require_sandbox.py`), matching the CLI test convention.
"""
import io
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest
import unittest.mock as mock
from contextlib import redirect_stdout

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))  # cli/

from redstrike_cli import containment, engagement, scope  # noqa: E402
from redstrike_cli.__main__ import main  # noqa: E402

_SB = "redstrike_cli.preflight.sandbox_status"       # the detection seam both warn + gate consult
_ABSENT = (False, "OS sandbox deps missing (bwrap, socat) — network confinement is LIMITED")
_PRESENT = (True, "OS sandbox network confinement available")


def _no_env():
    """Context manager: REDSTRIKE_REQUIRE_SANDBOX forced empty (so require is driven only by scope)."""
    return mock.patch.dict(os.environ, {containment.REQUIRE_SANDBOX_ENV: ""}, clear=False)


def _env_require():
    return mock.patch.dict(os.environ, {containment.REQUIRE_SANDBOX_ENV: "1"}, clear=False)


# --- pure units -------------------------------------------------------------
class TestRequireConfinement(unittest.TestCase):
    def test_off_by_default(self):
        with _no_env():
            self.assertFalse(containment.require_confinement({}))
            self.assertFalse(containment.require_confinement({"rules": {"no_dos": True}}))

    def test_on_via_scope_rule(self):
        with _no_env():
            self.assertTrue(containment.require_confinement({"rules": {"require_confinement": True}}))

    def test_on_via_top_level_projection(self):
        with _no_env():
            self.assertTrue(containment.require_confinement({"require_confinement": True}))

    def test_on_via_env_override(self):
        with _env_require():
            self.assertTrue(containment.require_confinement({}))       # env turns it on with no scope rule
        # require_source reflects which opt-in fired
        with _env_require():
            self.assertIn(containment.REQUIRE_SANDBOX_ENV, containment.require_source({}))
        with _no_env():
            self.assertEqual(containment.require_source({"rules": {"require_confinement": True}}),
                             "scope.rules.require_confinement")


class TestPlanLaunchRequire(unittest.TestCase):
    """The require_confinement (strong opt-in) path of the 3-tier launch policy — unchanged behavior:
    a require engagement with no live OS sandbox REFUSES unless --allow-no-sandbox records an override.
    Docker does NOT substitute for the required OS network boundary, so a require engagement never routes."""
    REQ = {"rules": {"require_confinement": True}}

    def _plan(self, scope, **kw):
        base = dict(autonomous=True, sandbox_ok=False, on_linux=True, docker_ok=False,
                    in_container=False, allow_no_sandbox=False, sandbox_detail="x")
        base.update(kw)
        return containment.plan_launch(scope, **base)

    def test_interactive_always_proceeds(self):
        with _no_env():
            d = self._plan(self.REQ, autonomous=False)
        self.assertEqual(d.action, containment.PROCEED)

    def test_require_off_proceeds(self):
        with _no_env():
            d = self._plan({})
        self.assertEqual(d.action, containment.PROCEED)

    def test_sandbox_live_proceeds(self):
        with _no_env():
            d = self._plan(self.REQ, sandbox_ok=True)
        self.assertEqual(d.action, containment.PROCEED)

    def test_require_on_absent_no_override_refuses(self):
        with _no_env():
            d = self._plan(self.REQ, sandbox_detail="bwrap, socat missing")
        self.assertEqual(d.action, containment.REFUSE)
        self.assertIn("bwrap, socat missing", d.message)   # names what's missing

    def test_require_on_absent_with_override(self):
        with _no_env():
            d = self._plan(self.REQ, allow_no_sandbox=True)
        self.assertEqual(d.action, containment.OVERRIDE)

    def test_require_on_absent_with_docker_still_refuses(self):
        # Docker availability does NOT satisfy the required OS network boundary — still refuse, not route.
        with _no_env():
            d = self._plan(self.REQ, on_linux=False, docker_ok=True)
        self.assertEqual(d.action, containment.REFUSE)

    def test_override_never_granted_without_flag(self):
        # The safety invariant: the gate NEVER auto-approves — "override" requires the explicit flag.
        with _no_env():
            d = self._plan(self.REQ)
        self.assertNotEqual(d.action, containment.OVERRIDE)


class TestRecordOverride(unittest.TestCase):
    def test_writes_timestamped_record_append_only(self):
        with tempfile.TemporaryDirectory() as d:
            runtime = pathlib.Path(d) / "runtime"
            p1 = containment.record_override(runtime, operator="tester",
                                             sandbox_detail="no bwrap", source="scope.rules.require_confinement")
            self.assertTrue(p1.is_file())
            rec = json.loads(p1.read_text(encoding="utf-8"))
            self.assertIsInstance(rec, list)
            self.assertEqual(len(rec), 1)
            self.assertEqual(rec[0]["flag"], "--allow-no-sandbox")
            self.assertEqual(rec[0]["operator"], "tester")
            self.assertIn("overridden_at", rec[0])
            self.assertEqual(rec[0]["confinement"], "OFF")
            # a second override appends (history, never clobbered)
            containment.record_override(runtime, operator="tester2", sandbox_detail="no socat")
            rec2 = json.loads(p1.read_text(encoding="utf-8"))
            self.assertEqual(len(rec2), 2)


class TestProjectionThreading(unittest.TestCase):
    def test_absent_not_projected(self):
        proj = scope.build_projection({"engagement": "x", "rules": {"no_dos": True}})
        self.assertNotIn("require_confinement", proj)

    def test_projected_when_declared(self):
        proj = scope.build_projection({"engagement": "x", "rules": {"require_confinement": True}})
        self.assertIs(proj["require_confinement"], True)
        # the rule also rides along in the carried rules dict
        self.assertIs(proj["rules"]["require_confinement"], True)
        json.dumps(proj)  # serializable


# --- end-to-end through main() ---------------------------------------------
class _E2EBase(unittest.TestCase):
    def _init(self, repo: pathlib.Path) -> str:
        (repo / "engagements").mkdir()
        main(["--repo", str(repo), "--no-color", "--no-banner",
              "init", "Acme", "--authorized-by", "x", "--domain", "*.acme.com",
              "--i-confirm-authorization"])
        return engagement.engagement_id("Acme")

    def _override_path(self, repo: pathlib.Path, eid: str) -> pathlib.Path:
        return repo / "engagements" / eid / "runtime" / containment.OVERRIDE_REL

    def _run(self, argv):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(argv)
        return rc, buf.getvalue()


class TestRequireSandboxE2E(_E2EBase):
    def test_require_off_autonomous_proceeds_unchanged(self):
        # DEFAULT (no require flag) + sandbox absent + autonomous dry-run -> proceeds, NO refusal, NO record.
        with tempfile.TemporaryDirectory() as d, _no_env(), \
                mock.patch(_SB, return_value=_ABSENT):
            repo = pathlib.Path(d)
            eid = self._init(repo)
            rc, out = self._run(["--repo", str(repo), "--no-color", "--no-banner",
                                 "run", eid, "--autonomous", "--dry-run"])
            self.assertEqual(rc, 0, out)
            self.assertNotIn("REFUSED", out)
            self.assertNotIn("containment preflight", out)
            self.assertFalse(self._override_path(repo, eid).exists())

    def test_require_on_env_absent_autonomous_refuses(self):
        # require ON (env) + sandbox absent + autonomous + NO override -> HARD REFUSAL (non-zero), no record.
        with tempfile.TemporaryDirectory() as d, _env_require(), \
                mock.patch(_SB, return_value=_ABSENT):
            repo = pathlib.Path(d)
            eid = self._init(repo)
            rc, out = self._run(["--repo", str(repo), "--no-color", "--no-banner",
                                 "run", eid, "--autonomous", "--dry-run"])
            self.assertNotEqual(rc, 0, out)
            self.assertIn("REFUSED", out)
            self.assertIn("--allow-no-sandbox", out)       # the message names the override escape
            self.assertFalse(self._override_path(repo, eid).exists())

    def test_require_on_scope_rule_absent_autonomous_refuses(self):
        # require ON via scope.yaml rule (proves scope threading) + sandbox absent + autonomous -> REFUSAL.
        with tempfile.TemporaryDirectory() as d, _no_env(), \
                mock.patch(_SB, return_value=_ABSENT):
            repo = pathlib.Path(d)
            eid = self._init(repo)
            scope_yaml = repo / "engagements" / eid / "scope.yaml"
            txt = scope_yaml.read_text(encoding="utf-8")
            scope_yaml.write_text(txt.replace("rules:\n", "rules:\n  require_confinement: true\n", 1),
                                  encoding="utf-8")
            rc, out = self._run(["--repo", str(repo), "--no-color", "--no-banner",
                                 "run", eid, "--autonomous", "--dry-run"])
            self.assertNotEqual(rc, 0, out)
            self.assertIn("REFUSED", out)
            self.assertFalse(self._override_path(repo, eid).exists())

    def test_require_on_with_override_proceeds_and_records(self):
        # require ON (env) + sandbox absent + autonomous + --allow-no-sandbox -> proceeds + record written.
        with tempfile.TemporaryDirectory() as d, _env_require(), \
                mock.patch(_SB, return_value=_ABSENT):
            repo = pathlib.Path(d)
            eid = self._init(repo)
            rc, out = self._run(["--repo", str(repo), "--no-color", "--no-banner",
                                 "run", eid, "--autonomous", "--dry-run", "--allow-no-sandbox"])
            self.assertEqual(rc, 0, out)
            self.assertNotIn("REFUSED", out)
            self.assertIn("override recorded", out)
            p = self._override_path(repo, eid)
            self.assertTrue(p.is_file(), out)
            rec = json.loads(p.read_text(encoding="utf-8"))
            self.assertEqual(rec[0]["flag"], "--allow-no-sandbox")
            self.assertIn(containment.REQUIRE_SANDBOX_ENV, rec[0]["require_source"])

    def test_require_on_sandbox_present_proceeds_no_record(self):
        # require ON (env) but confinement LIVE -> nothing to enforce; proceeds, no refusal, no record.
        with tempfile.TemporaryDirectory() as d, _env_require(), \
                mock.patch(_SB, return_value=_PRESENT):
            repo = pathlib.Path(d)
            eid = self._init(repo)
            rc, out = self._run(["--repo", str(repo), "--no-color", "--no-banner",
                                 "run", eid, "--autonomous", "--dry-run"])
            self.assertEqual(rc, 0, out)
            self.assertNotIn("REFUSED", out)
            self.assertFalse(self._override_path(repo, eid).exists())

    def test_interactive_stays_warn_only(self):
        # require ON (env) + sandbox absent + INTERACTIVE dry-run -> warn-only: proceeds, NO refusal/record.
        with tempfile.TemporaryDirectory() as d, _env_require(), \
                mock.patch(_SB, return_value=_ABSENT):
            repo = pathlib.Path(d)
            eid = self._init(repo)
            rc, out = self._run(["--repo", str(repo), "--no-color", "--no-banner",
                                 "run", eid, "--dry-run"])
            self.assertEqual(rc, 0, out)
            self.assertNotIn("REFUSED", out)
            self.assertNotIn("containment preflight", out)
            self.assertFalse(self._override_path(repo, eid).exists())


# --- 3-tier policy: no OS sandbox on a non-Linux host (e.g. native Windows) ------------------
class TestPlanLaunchThreeTier(unittest.TestCase):
    """The DEFAULT (no require_confinement) path when the OS sandbox is NOT live: live sandbox → Docker →
    warn+run. On a non-Linux host (native Windows / macOS) with Docker, the run ROUTES into the container;
    without Docker it proceeds unconfined (warn); on a Linux host it proceeds locally (install bwrap)."""

    def _plan(self, **kw):
        base = dict(autonomous=True, sandbox_ok=False, on_linux=False, docker_ok=False,
                    in_container=False, allow_no_sandbox=False, dry_run=False, sandbox_detail="x")
        base.update(kw)
        return containment.plan_launch({}, **base)

    def test_windows_with_docker_routes_to_container(self):
        with _no_env():
            d = self._plan(docker_ok=True)
        self.assertEqual(d.action, containment.ROUTE_CONTAINER)
        self.assertEqual(d.source, "no-os-sandbox:route-docker")

    def test_windows_no_docker_proceeds_unconfined(self):
        with _no_env():
            d = self._plan(docker_ok=False)
        self.assertEqual(d.action, containment.PROCEED)
        self.assertEqual(d.source, "no-os-sandbox:unconfined")

    def test_linux_without_sandbox_runs_locally_not_container(self):
        # On a Linux host the fix is bwrap+socat, not a nested container — proceed locally even if Docker.
        with _no_env():
            d = self._plan(on_linux=True, docker_ok=True)
        self.assertEqual(d.action, containment.PROCEED)
        self.assertEqual(d.source, "linux:no-os-sandbox")

    def test_already_in_container_never_nests(self):
        with _no_env():
            d = self._plan(on_linux=False, docker_ok=True, in_container=True)
        self.assertEqual(d.action, containment.PROCEED)
        self.assertEqual(d.source, "in-container")

    def test_dry_run_never_routes(self):
        with _no_env():
            d = self._plan(docker_ok=True, dry_run=True)
        self.assertEqual(d.action, containment.PROCEED)

    def test_windows_sandbox_live_proceeds(self):
        with _no_env():
            d = self._plan(sandbox_ok=True, docker_ok=True)
        self.assertEqual(d.action, containment.PROCEED)

    def test_windows_interactive_stays_warn_only(self):
        with _no_env():
            d = self._plan(autonomous=False, docker_ok=True)
        self.assertEqual(d.action, containment.PROCEED)


class TestNativeWindowsE2E(_E2EBase):
    def test_windows_real_autonomous_no_docker_runs_unconfined_not_refused(self):
        # New policy: native Windows + no OS sandbox + no Docker -> proceeds UNCONFINED (loud warning),
        # NOT a fail-closed refusal. The engine isn't on PATH in the test env, so the launch prints the
        # plan and exits 127 — the assertion is that containment did NOT refuse.
        with tempfile.TemporaryDirectory() as d, _no_env(), mock.patch(_SB, return_value=_ABSENT), \
                mock.patch("redstrike_cli.preflight.is_windows", return_value=True), \
                mock.patch("redstrike_cli.preflight.on_linux", return_value=False), \
                mock.patch("redstrike_cli.preflight.docker_available", return_value=False), \
                mock.patch("redstrike_cli.engines.ClaudeCodeEngine.is_available", return_value=False):
            repo = pathlib.Path(d)
            eid = self._init(repo)
            rc, out = self._run(["--repo", str(repo), "--no-color", "--no-banner",
                                 "run", eid, "--autonomous"])
            self.assertNotIn("REFUSED", out)
            self.assertNotEqual(rc, 2, out)                 # not the fail-closed refusal code
            self.assertFalse(self._override_path(repo, eid).exists())

    def test_windows_real_autonomous_with_docker_routes_to_container(self):
        # native Windows + no OS sandbox + Docker available -> AUTO-route into redstrike-ai:latest.
        # The docker run is faked so no container actually launches.
        captured = {}
        _real_run = subprocess.run

        def _fake_run(argv, *a, **kw):
            # Capture + fake ONLY the container launch; let the real pre-launch subprocess calls run.
            if isinstance(argv, (list, tuple)) and list(argv[:2]) == ["docker", "run"]:
                captured["argv"] = list(argv)
                return subprocess.CompletedProcess(list(argv), 0)
            return _real_run(argv, *a, **kw)

        with tempfile.TemporaryDirectory() as d, _no_env(), mock.patch(_SB, return_value=_ABSENT), \
                mock.patch.dict(os.environ, {"CLAUDE_CODE_OAUTH_TOKEN": "sk-secret-xyz"}, clear=False), \
                mock.patch("redstrike_cli.preflight.is_windows", return_value=True), \
                mock.patch("redstrike_cli.preflight.on_linux", return_value=False), \
                mock.patch("redstrike_cli.preflight.in_container", return_value=False), \
                mock.patch("redstrike_cli.preflight.docker_available", return_value=True), \
                mock.patch("redstrike_cli.preflight.docker_image_present", return_value=True), \
                mock.patch("redstrike_cli.engines.ClaudeCodeEngine.is_available", return_value=False), \
                mock.patch("redstrike_cli.__main__.subprocess.run", side_effect=_fake_run):
            repo = pathlib.Path(d)
            eid = self._init(repo)
            # the auto-route loads scripts/engage_container.py from the repo — provide the real one
            (repo / "scripts").mkdir(exist_ok=True)
            src = pathlib.Path(__file__).resolve().parents[2] / "scripts" / "engage_container.py"
            shutil.copy(src, repo / "scripts" / "engage_container.py")
            rc, out = self._run(["--repo", str(repo), "--no-color", "--no-banner",
                                 "run", eid, "--autonomous"])
            self.assertEqual(rc, 0, out)
            self.assertIn("routing into the hardened Kali container", out)
            argv = captured.get("argv", [])
            self.assertEqual(argv[:2], ["docker", "run"])
            self.assertIn("redstrike-ai:latest", argv)
            self.assertIn("REDSTRIKE_IN_CONTAINER=1", argv)
            # the inner command re-runs this engagement autonomously
            self.assertIn(eid, argv)
            self.assertIn("--autonomous", argv)
            # auth passthrough: the token is forwarded by NAME only (value never in argv or output)
            self.assertIn("CLAUDE_CODE_OAUTH_TOKEN", argv)
            self.assertNotIn("CLAUDE_CODE_OAUTH_TOKEN=sk-secret-xyz", argv)
            self.assertNotIn("sk-secret-xyz", " ".join(argv))
            self.assertNotIn("sk-secret-xyz", out)
            self.assertIn("forwarding host", out)

    def test_windows_no_container_flag_forces_local_run(self):
        # --no-container opts out of the auto-route even with Docker present -> local unconfined run.
        with tempfile.TemporaryDirectory() as d, _no_env(), mock.patch(_SB, return_value=_ABSENT), \
                mock.patch("redstrike_cli.preflight.is_windows", return_value=True), \
                mock.patch("redstrike_cli.preflight.on_linux", return_value=False), \
                mock.patch("redstrike_cli.engines.ClaudeCodeEngine.is_available", return_value=False), \
                mock.patch("redstrike_cli.preflight.docker_available", return_value=True) as dav:
            repo = pathlib.Path(d)
            eid = self._init(repo)
            rc, out = self._run(["--repo", str(repo), "--no-color", "--no-banner",
                                 "run", eid, "--autonomous", "--no-container"])
            self.assertNotIn("routing into the hardened Kali container", out)
            self.assertNotIn("REFUSED", out)
            dav.assert_not_called()                          # --no-container skips the docker probe

    def test_windows_image_missing_headless_aborts_with_build_hint(self):
        # Image not built + no TTY (headless) -> don't block on a prompt, don't docker-run; print the
        # one-line build command and stop (rc 2). No container is launched.
        ran = {"docker_run": False}
        _real_run = subprocess.run

        def _fake_run(argv, *a, **kw):
            if isinstance(argv, (list, tuple)) and list(argv[:2]) == ["docker", "run"]:
                ran["docker_run"] = True
                return subprocess.CompletedProcess(list(argv), 0)
            return _real_run(argv, *a, **kw)

        with tempfile.TemporaryDirectory() as d, _no_env(), mock.patch(_SB, return_value=_ABSENT), \
                mock.patch("redstrike_cli.preflight.is_windows", return_value=True), \
                mock.patch("redstrike_cli.preflight.on_linux", return_value=False), \
                mock.patch("redstrike_cli.preflight.in_container", return_value=False), \
                mock.patch("redstrike_cli.preflight.docker_available", return_value=True), \
                mock.patch("redstrike_cli.preflight.docker_image_present", return_value=False), \
                mock.patch("redstrike_cli.engines.ClaudeCodeEngine.is_available", return_value=False), \
                mock.patch("redstrike_cli.__main__.subprocess.run", side_effect=_fake_run):
            repo = pathlib.Path(d)
            eid = self._init(repo)
            (repo / "scripts").mkdir(exist_ok=True)
            src = pathlib.Path(__file__).resolve().parents[2] / "scripts" / "engage_container.py"
            shutil.copy(src, repo / "scripts" / "engage_container.py")
            rc, out = self._run(["--repo", str(repo), "--no-color", "--no-banner",
                                 "run", eid, "--autonomous"])
            self.assertEqual(rc, 2, out)
            self.assertIn("redstrike container build", out)
            self.assertFalse(ran["docker_run"])              # never launched without an image


class TestContainerBuildCommand(_E2EBase):
    def test_container_build_invokes_docker_compose(self):
        captured = {}

        def _fake_exec(cmd, cwd=None):
            captured["cmd"] = cmd
            captured["cwd"] = cwd
            return 0

        with tempfile.TemporaryDirectory() as d:
            repo = pathlib.Path(d)
            (repo / "docker").mkdir()
            (repo / "docker" / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
            with mock.patch("redstrike_cli.preflight.exec_live", side_effect=_fake_exec), \
                    mock.patch("redstrike_cli.__main__.shutil.which", return_value="/usr/bin/docker"):
                rc, out = self._run(["--repo", str(repo), "--no-color", "--no-banner",
                                     "container", "build"])
            self.assertEqual(rc, 0, out)
            self.assertEqual(captured["cmd"][:3], ["docker", "compose", "-f"])
            self.assertEqual(captured["cmd"][-1], "build")

    def test_container_build_no_docker_returns_127(self):
        with tempfile.TemporaryDirectory() as d:
            repo = pathlib.Path(d)
            (repo / "docker").mkdir()
            (repo / "docker" / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
            with mock.patch("redstrike_cli.__main__.shutil.which", return_value=None):
                rc, out = self._run(["--repo", str(repo), "--no-color", "--no-banner",
                                     "container", "--build"])
            self.assertEqual(rc, 127, out)
            self.assertIn("Docker Desktop", out)


# --- platform probes feeding the 3-tier policy ----------------------------------------------
class TestPreflightProbes(unittest.TestCase):
    def test_on_linux_matches_platform(self):
        from redstrike_cli import preflight
        self.assertEqual(preflight.on_linux(), sys.platform == "linux")

    def test_in_container_env_marker(self):
        from redstrike_cli import preflight
        with mock.patch.dict(os.environ, {"REDSTRIKE_IN_CONTAINER": "1"}, clear=False):
            self.assertTrue(preflight.in_container())
        # cleared marker -> falls back to /.dockerenv; just assert it returns a bool without raising
        with mock.patch.dict(os.environ, {"REDSTRIKE_IN_CONTAINER": ""}, clear=False):
            self.assertIsInstance(preflight.in_container(), bool)

    def test_docker_available_no_binary(self):
        from redstrike_cli import preflight
        with mock.patch("redstrike_cli.preflight.shutil.which", return_value=None):
            self.assertFalse(preflight.docker_available())

    def test_docker_available_daemon_down(self):
        from redstrike_cli import preflight
        with mock.patch("redstrike_cli.preflight.shutil.which", return_value="/usr/bin/docker"), \
                mock.patch("redstrike_cli.preflight.subprocess.run",
                           return_value=subprocess.CompletedProcess([], 1)):
            self.assertFalse(preflight.docker_available())

    def test_docker_available_ok(self):
        from redstrike_cli import preflight
        with mock.patch("redstrike_cli.preflight.shutil.which", return_value="/usr/bin/docker"), \
                mock.patch("redstrike_cli.preflight.subprocess.run",
                           return_value=subprocess.CompletedProcess([], 0, stdout="27.0.0\n")):
            self.assertTrue(preflight.docker_available())

    def test_docker_available_fail_safe_on_timeout(self):
        from redstrike_cli import preflight
        with mock.patch("redstrike_cli.preflight.shutil.which", return_value="/usr/bin/docker"), \
                mock.patch("redstrike_cli.preflight.subprocess.run",
                           side_effect=subprocess.TimeoutExpired(cmd="docker", timeout=6)):
            self.assertFalse(preflight.docker_available())


if __name__ == "__main__":
    unittest.main()
