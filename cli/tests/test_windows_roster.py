"""Native-Windows tool-roster fallback.

On native Windows `shutil.which("bash")` usually resolves the WSL relay shim; with no WSL Linux distro
it fails with `execvpe(/bin/bash)` instead of running a shell. `doctor` (roster section) and `install`
must detect that unusable bash and point the operator at the hardened Kali Docker image, NOT leak the
raw WSL error. When a WORKING bash exists (git-bash / WSL distro / Linux) the roster path still runs.

Run as a script: `python cli/tests/test_windows_roster.py`.
"""
import io
import pathlib
import subprocess
import sys
import tempfile
import unittest
import unittest.mock as mock
from contextlib import redirect_stdout

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))  # cli/

import redstrike_cli.preflight as pf  # noqa: E402
from redstrike_cli.__main__ import main  # noqa: E402


def _repo_with_scripts():
    d = tempfile.mkdtemp()
    repo = pathlib.Path(d)
    (repo / "scripts").mkdir()
    (repo / "scripts" / "doctor.sh").write_text("#!/usr/bin/env bash\necho roster\n", encoding="utf-8")
    (repo / "scripts" / "install.sh").write_text("#!/usr/bin/env bash\necho install\n", encoding="utf-8")
    return repo


class TestBashUsable(unittest.TestCase):
    def test_no_bash_is_unusable(self):
        with mock.patch.object(pf, "find_bash", return_value=None):
            self.assertFalse(pf.bash_usable())

    def test_dead_relay_is_unusable(self):
        # bash resolves but running it fails / prints nothing useful (the WSL-no-distro case)
        with mock.patch.object(pf.subprocess, "run",
                               return_value=subprocess.CompletedProcess([], 1, stdout="", stderr="execvpe")):
            self.assertFalse(pf.bash_usable("C:/Windows/System32/bash.exe"))

    def test_working_bash_is_usable(self):
        with mock.patch.object(pf.subprocess, "run",
                               return_value=subprocess.CompletedProcess([], 0, stdout="RS_BASH_OK\n")):
            self.assertTrue(pf.bash_usable("/usr/bin/bash"))

    def test_fail_safe_on_timeout(self):
        with mock.patch.object(pf.subprocess, "run",
                               side_effect=subprocess.TimeoutExpired(cmd="bash", timeout=8)):
            self.assertFalse(pf.bash_usable("/usr/bin/bash"))


class TestRunDoctorRoster(unittest.TestCase):
    def test_windows_unusable_bash_returns_kali_hint(self):
        repo = _repo_with_scripts()
        with mock.patch.object(pf, "is_windows", return_value=True), \
                mock.patch.object(pf, "find_bash", return_value="C:/Windows/System32/bash.exe"), \
                mock.patch.object(pf, "bash_usable", return_value=False), \
                mock.patch.object(pf, "docker_available", return_value=True):
            rc, out = pf.run_doctor(repo)
        self.assertEqual(rc, 127)
        self.assertNotIn("execvpe", out)                      # raw WSL error never surfaces
        self.assertIn("redstrike-ai:latest", out)
        self.assertIn("docker compose -f docker/docker-compose.yml build", out)

    def test_windows_no_docker_hint_says_install_docker(self):
        repo = _repo_with_scripts()
        with mock.patch.object(pf, "is_windows", return_value=True), \
                mock.patch.object(pf, "find_bash", return_value="C:/Windows/System32/bash.exe"), \
                mock.patch.object(pf, "bash_usable", return_value=False), \
                mock.patch.object(pf, "docker_available", return_value=False):
            rc, out = pf.run_doctor(repo)
        self.assertIn("Docker Desktop", out)

    def test_linux_no_bash_keeps_linux_message(self):
        repo = _repo_with_scripts()
        with mock.patch.object(pf, "is_windows", return_value=False), \
                mock.patch.object(pf, "find_bash", return_value=None):
            rc, out = pf.run_doctor(repo)
        self.assertEqual(rc, 127)
        self.assertIn("Linux/WSL2 host", out)

    def test_working_bash_runs_the_script(self):
        # a usable bash (git-bash / Linux) still runs doctor.sh — the roster path is not disabled
        repo = _repo_with_scripts()
        with mock.patch.object(pf, "is_windows", return_value=True), \
                mock.patch.object(pf, "find_bash", return_value="/usr/bin/bash"), \
                mock.patch.object(pf, "bash_usable", return_value=True), \
                mock.patch.object(pf, "_run", return_value=(0, "roster\n", "")) as runner:
            rc, out = pf.run_doctor(repo)
        self.assertEqual(rc, 0)
        self.assertIn("roster", out)
        runner.assert_called_once()


class TestInstallWindowsFallback(unittest.TestCase):
    def test_windows_unusable_bash_prints_docker_guidance_no_exec(self):
        repo = _repo_with_scripts()
        with mock.patch.object(pf, "is_windows", return_value=True), \
                mock.patch.object(pf, "find_bash", return_value="C:/Windows/System32/bash.exe"), \
                mock.patch.object(pf, "bash_usable", return_value=False), \
                mock.patch.object(pf, "docker_available", return_value=True), \
                mock.patch.object(pf, "exec_live") as ex:
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main(["--repo", str(repo), "--no-color", "--no-banner", "install"])
            out = buf.getvalue()
        self.assertEqual(rc, 0)
        ex.assert_not_called()                                # never shells into the broken WSL relay
        self.assertNotIn("execvpe", out)
        self.assertIn("docker compose -f docker/docker-compose.yml build", out)
        self.assertIn("auto-route", out)


if __name__ == "__main__":
    unittest.main()
