#!/usr/bin/env python3
"""Live-tooling CLI surface tests: proxy serve/backfill, browser status/drive, shell, mcp status."""
import io
import json
import pathlib
import sys
import tempfile
import unittest
import unittest.mock as mock
from contextlib import redirect_stdout

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))  # cli/

from redstrike_cli import engagement, launch  # noqa: E402
from redstrike_cli.__main__ import build_parser, cmd_browser, cmd_proxy, cmd_shell, cmd_mcp  # noqa: E402


class TestP15Parser(unittest.TestCase):
    def test_new_subcommands_parse(self):
        p = build_parser()
        a = p.parse_args(["proxy", "serve", "--engagement", "eng", "--port", "0", "--json"])
        self.assertEqual((a.action, a.engagement, a.port, a.as_json), ("serve", "eng", 0, True))
        b = p.parse_args(["proxy", "backfill", "--engagement", "eng", "--exchange", "px-1",
                          "--finding", "RS-1"])
        self.assertEqual((b.action, b.exchange, b.finding), ("backfill", "px-1", "RS-1"))
        c = p.parse_args(["proxy", "import", "cap.xml", "--engagement", "eng"])
        self.assertEqual((c.action, c.file), ("import", "cap.xml"))
        d = p.parse_args(["browser", "drive", "eng", "--plan", "p.json", "--finding-id", "RS-1",
                          "--approve-state-change", "--takeover", "--json"])
        self.assertEqual((d.action, d.plan, d.finding_id, d.approve_state_change, d.takeover),
                         ("drive", "p.json", "RS-1", True, True))
        e = p.parse_args(["shell", "run", "eng", "--session", "s1", "--command", "echo hi",
                          "--allow-defer", "--json"])
        # `shell --command` uses dest `shell_command` so it does NOT clobber the subcommand name
        # (`command` == "shell"); the top-level dispatch keys on args.command.
        self.assertEqual((e.command, e.action, e.session_id, e.shell_command, e.allow_defer),
                         ("shell", "run", "s1", "echo hi", True))
        g = p.parse_args(["shell", "open", "eng", "--interactive", "--command", "sqlmap -u x",
                          "--session", "s2", "--json"])
        self.assertEqual((g.command, g.action, g.interactive, g.shell_command),
                         ("shell", "open", True, "sqlmap -u x"))
        h = p.parse_args(["shell", "expect", "eng", "--session", "s2", "--pattern", "msf6 > ",
                          "--idle-timeout", "1.5", "--json"])
        self.assertEqual((h.action, h.session_id, h.pattern, h.idle_timeout), ("expect", "s2", "msf6 > ", 1.5))
        f = p.parse_args(["mcp", "status", "eng", "--json"])
        self.assertEqual((f.action, f.engagement, f.as_json), ("status", "eng", True))


class TestP15CliHandlers(unittest.TestCase):
    def _eng(self, repo: pathlib.Path):
        (repo / "engagements").mkdir(exist_ok=True)
        fields = engagement.build_fields(client="Acme", authorized_by="sec",
                                         domains=["*.acme.test"])
        engagement.scaffold(repo, fields, operator="t")
        eng = repo / "engagements" / fields["engagement"]
        launch.prepare_runtime(eng, repo, sys.executable)
        return fields["engagement"], eng

    def test_browser_status_json_and_drive_missing_plan(self):
        with tempfile.TemporaryDirectory() as d:
            repo = pathlib.Path(d)
            eid, _eng = self._eng(repo)
            a = build_parser().parse_args(["browser", "status", eid, "--json"])
            buf = io.StringIO()
            with mock.patch("redstrike_cli.browser_backend.driver_status",
                            return_value={"backend": "playwright", "configured": True,
                                          "available": True, "driver": True, "status": "ready",
                                          "detail": "ok"}):
                with redirect_stdout(buf):
                    rc = cmd_browser(a, repo)
            self.assertEqual(rc, 0)
            doc = json.loads(buf.getvalue())
            self.assertEqual(doc["status"], "ready")
            # drive without --plan is a usage error (rc 2), never launches
            b = build_parser().parse_args(["browser", "drive", eid])
            err = io.StringIO()
            with redirect_stdout(err):
                self.assertEqual(cmd_browser(b, repo), 2)

    def test_proxy_backfill_requires_args_and_shell_list_empty(self):
        with tempfile.TemporaryDirectory() as d:
            repo = pathlib.Path(d)
            eid, _eng = self._eng(repo)
            a = build_parser().parse_args(["proxy", "backfill", "--engagement", eid])
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(cmd_proxy(a, repo), 2)
            s = build_parser().parse_args(["shell", "list", eid, "--json"])
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                self.assertEqual(cmd_shell(s, repo), 0)
            self.assertEqual(json.loads(buf2.getvalue()), [])


if __name__ == "__main__":
    unittest.main()
