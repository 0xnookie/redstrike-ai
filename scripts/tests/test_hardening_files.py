#!/usr/bin/env python3
"""Static hardening checks: non-root Docker image, hardened compose, threat-model/deployment docs."""
import pathlib
import unittest

HERE = pathlib.Path(__file__).resolve()
REPO = HERE.parents[2]


class TestContainerHardeningFiles(unittest.TestCase):
    def test_dockerfile_runs_non_root_and_uses_non_root_home(self):
        t = (REPO / "docker" / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("USER redstrike", t)
        self.assertIn("useradd -m -u ${REDSTRIKE_UID}", t)
        self.assertIn("HOME=/home/redstrike", t)
        # Ownership is set in the layers that WRITE the files (not one final recursive chown, which
        # copies the whole roster into a new layer and ~doubles the image on disk — see issue #245):
        #   - the repo via COPY --chown, the roster via a chown folded into the install RUN.
        self.assertIn("COPY --chown=redstrike:redstrike . /opt/redstrike", t)
        self.assertIn("chown -R redstrike:redstrike /home/redstrike", t)
        # Guard against the image-doubling regression: no separate recursive chown of the repo tree.
        self.assertNotIn("chown -R redstrike:redstrike /opt/redstrike /home/redstrike", t)
        self.assertNotIn("GOPATH=/root/go", t)

    def test_compose_hardened_no_root_auth_paths(self):
        t = (REPO / "docker" / "docker-compose.yml").read_text(encoding="utf-8")
        self.assertNotIn("/root/.claude", t)
        self.assertIn("/home/redstrike/.claude", t)
        for needle in ("cap_drop:", "NET_RAW", "no-new-privileges:true", "tmpfs:",
                       "pids_limit:", "REDSTRIKE_UID"):
            self.assertIn(needle, t, needle)

    def test_entrypoint_uses_home_not_root(self):
        t = (REPO / "docker" / "entrypoint.sh").read_text(encoding="utf-8")
        self.assertNotIn("/root/.claude", t)
        self.assertIn("${HOME:-/home/redstrike}/.claude", t)

    def test_threat_model_and_secure_deployment_published(self):
        tm = (REPO / "THREAT-MODEL.md").read_text(encoding="utf-8")
        sd = (REPO / "SECURE-DEPLOYMENT.md").read_text(encoding="utf-8")
        for needle in ("lure", "DNS", "Windows", "provenance", "MCP", "residual"):
            self.assertIn(needle.lower(), tm.lower(), needle)
        for needle in ("engage_container.py", "egress_allowlist.py", "lure_suite.py",
                       "--allow-no-sandbox", "provenance.py"):
            self.assertIn(needle, sd, needle)


if __name__ == "__main__":
    unittest.main()
