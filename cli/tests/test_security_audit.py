#!/usr/bin/env python3
"""P3 `doctor --security` / security_audit tests (offline; no sockets or docker)."""
import json
import pathlib
import sys
import tempfile
import unittest
import unittest.mock as mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))  # cli/
REPO = pathlib.Path(__file__).resolve().parents[2]

from redstrike_cli import security_audit as sa  # noqa: E402


class TestSecurityAuditRealRepo(unittest.TestCase):
    def test_real_repo_has_no_failures(self):
        res = sa.audit(REPO)
        self.assertIn(res["status"], ("ok", "warn"))
        by_id = {c["id"]: c for c in res["checks"]}
        for cid in ("host_sandbox", "container_image", "docker_compose", "container_runner",
                    "console_bind_compose", "console_bind_guard", "secret_exposure"):
            self.assertIn(cid, by_id)
            self.assertNotEqual(by_id[cid]["status"], "fail", by_id[cid])
        self.assertEqual(res["status"] == "fail", False)

    def test_text_render_mentions_counts(self):
        res = sa.audit(REPO)
        txt = sa.render_text(res)
        self.assertIn("security audit:", txt)
        self.assertIn("container_runner", txt)


class TestSecurityAuditBadRepo(unittest.TestCase):
    def _bad_repo(self, root: pathlib.Path) -> pathlib.Path:
        repo = root / "repo"
        (repo / "docker").mkdir(parents=True)
        (repo / "scripts").mkdir(parents=True)
        (repo / "docker" / "Dockerfile").write_text("FROM scratch\nUSER root\n", encoding="utf-8")
        (repo / "docker" / "docker-compose.yml").write_text(
            "services:\n  app:\n    ports:\n      - \"8788:8788\"\n", encoding="utf-8")
        (repo / "scripts" / "console_control.py").write_text(
            "ap.add_argument('--host', default=os.environ.get('REDSTRIKE_CONSOLE_HOST', '0.0.0.0'))\n",
            encoding="utf-8")
        return repo

    def test_bad_container_and_bind_posture_fails(self):
        with tempfile.TemporaryDirectory() as d:
            repo = self._bad_repo(pathlib.Path(d))
            res = sa.audit(repo, env={"REDSTRIKE_CONSOLE_HOST": "0.0.0.0"})
            self.assertEqual(res["status"], "fail")
            by_id = {c["id"]: c for c in res["checks"]}
            self.assertEqual(by_id["container_image"]["status"], "fail")
            self.assertEqual(by_id["docker_compose"]["status"], "fail")
            self.assertEqual(by_id["console_bind_compose"]["status"], "fail")
            self.assertEqual(by_id["console_bind_guard"]["status"], "fail")
            self.assertEqual(by_id["console_bind_env"]["status"], "warn")

    def test_tracked_secret_files_flagged_and_examples_allowed(self):
        with tempfile.TemporaryDirectory() as d:
            repo = pathlib.Path(d)
            with mock.patch.object(sa, "_git_tracked_files",
                                   return_value=["docker/.env", "certs/server.pem", "docker/.env.example"]):
                c = sa._check_secret_exposure(repo, None, {})
            self.assertEqual(c["status"], "fail")
            self.assertIn("docker/.env", c["detail"])
            self.assertIn("certs/server.pem", c["detail"])
            self.assertNotIn(".env.example", c["detail"])

    def test_engagement_confinement_and_pins(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            (eng / "runtime").mkdir(parents=True)
            (eng / "scope.yaml").write_text(
                "engagement: audit-eng\n"
                "in_scope:\n  domains: ['*.acme.test']\n"
                "rules:\n  require_confinement: true\n", encoding="utf-8")
            chk = sa._engagement_checks(REPO, eng, {}, sandbox_ok=False)
            by_id = {c["id"]: c for c in chk}
            self.assertEqual(by_id["confinement_policy"]["status"], "fail")
            # an audited override downgrades the refusal to a warning
            (eng / "runtime" / "sandbox_override.json").write_text(
                json.dumps([{"overridden_at": "2026-01-01T00:00:00Z"}]), encoding="utf-8")
            chk2 = sa._engagement_checks(REPO, eng, {}, sandbox_ok=False)
            by_id2 = {c["id"]: c for c in chk2}
            self.assertEqual(by_id2["confinement_policy"]["status"], "warn")
            # no pin / no provenance / no governed MCP -> mcp_pin ok, others warn
            self.assertEqual(by_id2["mcp_pin"]["status"], "ok")
            self.assertEqual(by_id2["workflow_pin"]["status"], "warn")
            self.assertEqual(by_id2["provenance"]["status"], "warn")

    def test_engagement_clean_pins_pass(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d) / "eng"
            (eng / "runtime").mkdir(parents=True)
            (eng / "scope.yaml").write_text("engagement: audit-eng\nin_scope:\n  domains: ['*.acme.test']\n",
                                            encoding="utf-8")
            (eng / "runtime" / "scope.json").write_text(json.dumps({
                "engagement": "audit-eng", "mcp_servers": {"caido": {"command": "caido-mcp"}}}),
                encoding="utf-8")
            wp = sa._load_script(REPO, "scripts/workflow_pin.py", "rs_test_wp")
            wp.write_pin(eng, REPO)
            mp = sa._load_script(REPO, "scripts/mcp_pin.py", "rs_test_mp")
            mp.write_pin(eng, {"mcp_servers": {"caido": {"command": "caido-mcp"}}})
            chk = sa._engagement_checks(REPO, eng, {}, sandbox_ok=True)
            by_id = {c["id"]: c for c in chk}
            self.assertEqual(by_id["workflow_pin"]["status"], "ok")
            self.assertEqual(by_id["mcp_pin"]["status"], "ok")
            self.assertEqual(by_id["confinement_policy"]["status"], "warn")  # not opted in


if __name__ == "__main__":
    unittest.main()
