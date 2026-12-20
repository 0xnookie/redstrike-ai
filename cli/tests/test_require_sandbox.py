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


class TestEvaluate(unittest.TestCase):
    REQ = {"rules": {"require_confinement": True}}

    def test_interactive_always_proceeds(self):
        with _no_env():
            d = containment.evaluate(self.REQ, autonomous=False, sandbox_ok=False,
                                     sandbox_detail="x", allow_no_sandbox=False)
        self.assertEqual(d.action, "proceed")

    def test_require_off_proceeds(self):
        with _no_env():
            d = containment.evaluate({}, autonomous=True, sandbox_ok=False,
                                     sandbox_detail="x", allow_no_sandbox=False)
        self.assertEqual(d.action, "proceed")

    def test_sandbox_live_proceeds(self):
        with _no_env():
            d = containment.evaluate(self.REQ, autonomous=True, sandbox_ok=True,
                                     sandbox_detail="ok", allow_no_sandbox=False)
        self.assertEqual(d.action, "proceed")

    def test_require_on_absent_no_override_refuses(self):
        with _no_env():
            d = containment.evaluate(self.REQ, autonomous=True, sandbox_ok=False,
                                     sandbox_detail="bwrap, socat missing", allow_no_sandbox=False)
        self.assertEqual(d.action, "refuse")
        self.assertIn("bwrap, socat missing", d.message)   # names what's missing

    def test_require_on_absent_with_override(self):
        with _no_env():
            d = containment.evaluate(self.REQ, autonomous=True, sandbox_ok=False,
                                     sandbox_detail="x", allow_no_sandbox=True)
        self.assertEqual(d.action, "override")

    def test_override_never_granted_without_flag(self):
        # The safety invariant: the gate NEVER auto-approves — "override" requires the explicit flag.
        with _no_env():
            d = containment.evaluate(self.REQ, autonomous=True, sandbox_ok=False,
                                     sandbox_detail="x", allow_no_sandbox=False)
        self.assertNotEqual(d.action, "override")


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


# --- P1.1 native-Windows default fail-closed (no OS sandbox) --------------------------------------
class TestNativeWindowsDefault(unittest.TestCase):
    """Native Windows has no OS sandbox; a real (non-dry-run) autonomous launch fails closed unless the
    operator records an explicit --allow-no-sandbox override. Dry-run and sandboxed hosts are unchanged."""

    def test_windows_absent_without_override_refuses(self):
        with _no_env():
            d = containment.evaluate({}, autonomous=True, sandbox_ok=False, sandbox_detail="native Windows",
                                     allow_no_sandbox=False, native_windows=True, dry_run=False)
        self.assertEqual(d.action, "refuse")
        self.assertIn("native Windows", d.message)
        self.assertIn("--allow-no-sandbox", d.message)
        self.assertEqual(d.source, "native-windows:no-os-sandbox")

    def test_windows_absent_with_override_proceeds_and_names_source(self):
        with _no_env():
            d = containment.evaluate({}, autonomous=True, sandbox_ok=False, sandbox_detail="native Windows",
                                     allow_no_sandbox=True, native_windows=True, dry_run=False)
        self.assertEqual(d.action, "override")
        self.assertEqual(d.source, "native-windows:no-os-sandbox")

    def test_windows_dry_run_is_exempt(self):
        with _no_env():
            d = containment.evaluate({}, autonomous=True, sandbox_ok=False, sandbox_detail="native Windows",
                                     allow_no_sandbox=False, native_windows=True, dry_run=True)
        self.assertEqual(d.action, "proceed")

    def test_windows_with_sandbox_live_proceeds(self):
        with _no_env():
            d = containment.evaluate({}, autonomous=True, sandbox_ok=True, sandbox_detail="ok",
                                     allow_no_sandbox=False, native_windows=True, dry_run=False)
        self.assertEqual(d.action, "proceed")

    def test_windows_interactive_stays_warn_only(self):
        with _no_env():
            d = containment.evaluate({}, autonomous=False, sandbox_ok=False, sandbox_detail="native Windows",
                                     allow_no_sandbox=False, native_windows=True, dry_run=False)
        self.assertEqual(d.action, "proceed")


class TestNativeWindowsE2E(_E2EBase):
    def test_windows_real_autonomous_launch_refused_without_override(self):
        with tempfile.TemporaryDirectory() as d, _no_env(), mock.patch(_SB, return_value=_ABSENT), \
                mock.patch("redstrike_cli.preflight.is_windows", return_value=True):
            repo = pathlib.Path(d)
            eid = self._init(repo)
            rc, out = self._run(["--repo", str(repo), "--no-color", "--no-banner",
                                 "run", eid, "--autonomous"])
            self.assertNotEqual(rc, 0, out)
            self.assertIn("REFUSED", out)
            self.assertIn("native Windows", out)
            self.assertIn("--allow-no-sandbox", out)
            self.assertFalse(self._override_path(repo, eid).exists())


if __name__ == "__main__":
    unittest.main()
