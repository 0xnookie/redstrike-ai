"""Traffic-identity feature (bug-bounty / pentest research marker), CLI side.

Guarantees under test:
  * yamlio.render_scope_yaml emits a `traffic_identity:` block ONLY when declared, and it round-trips
    back through yamlio.load (and survives a colon in the header value);
  * __main__._parse_id_header_flag accepts 'Name: Value' and rejects malformed / injection shapes;
  * __main__._apply_traffic_identity resolves flag > env > scope.yaml and EXPORTS $RS_USER_AGENT /
    $RS_ID_HEADER, fails closed on a malformed --id-header, and is idempotent;
  * console.scope_yaml_to_json surfaces the marker in the projection when declared.

Stdlib only, runnable as `python test_traffic_identity.py` (the CI convention).
"""
import argparse
import contextlib
import io
import os
import pathlib
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve()
CLI = HERE.parents[1]
sys.path.insert(0, str(CLI))

from redstrike_cli import yamlio  # noqa: E402
import redstrike_cli.__main__ as M  # noqa: E402

REPO = CLI.parent
sys.path.insert(0, str(REPO / "scripts"))
import console as console_mod  # noqa: E402


def _base_fields(**extra):
    f = {
        "engagement": "acme-2026-12-17",
        "authorized_by": "sec@acme / SOW-1",
        "window": {"start": "2026-12-17T00:00:00Z", "end": "2026-12-31T23:59:59Z"},
        "in_scope": {"domains": ["*.acme.com"], "cidrs": [], "urls": []},
        "out_of_scope": {"domains": [], "cidrs": []},
        "rules": {},
    }
    f.update(extra)
    return f


class TestYamlEmission(unittest.TestCase):
    def test_absent_when_undeclared(self):
        text = yamlio.render_scope_yaml(_base_fields())
        self.assertNotIn("traffic_identity", text)

    def test_round_trips_with_colon_in_header(self):
        fields = _base_fields(traffic_identity={"user_agent": "redstrike-h1-x/1",
                                                "header": "X-Bug-Bounty: handle:v2"})
        text = yamlio.render_scope_yaml(fields)
        self.assertIn("traffic_identity:", text)
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d) / "scope.yaml"
            p.write_text(text, encoding="utf-8")
            doc = yamlio.load(p)
        self.assertEqual(doc["traffic_identity"]["user_agent"], "redstrike-h1-x/1")
        self.assertEqual(doc["traffic_identity"]["header"], "X-Bug-Bounty: handle:v2")

    def test_emits_only_the_declared_field(self):
        text = yamlio.render_scope_yaml(_base_fields(traffic_identity={"user_agent": "ua/1"}))
        self.assertIn("user_agent: \"ua/1\"", text)
        self.assertNotIn("header:", text.split("traffic_identity:")[1])


class TestHeaderFlagParse(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(M._parse_id_header_flag("X-Bug-Bounty: nookie"), ("X-Bug-Bounty", "nookie"))
        self.assertEqual(M._parse_id_header_flag("X-H1: a:b:c"), ("X-H1", "a:b:c"))

    def test_rejects_malformed(self):
        for bad in ("no-colon", ": empty", "Bad Name: v", "X-A: ", "X: a\r\nEvil: 1", "X\tY: v"):
            self.assertIsNone(M._parse_id_header_flag(bad), bad)


class TestApplyTrafficIdentity(unittest.TestCase):
    def setUp(self):
        for k in ("RS_USER_AGENT", "RS_ID_HEADER"):
            prev = os.environ.pop(k, None)
            self.addCleanup(lambda k=k, prev=prev: os.environ.__setitem__(k, prev)
                            if prev is not None else os.environ.pop(k, None))
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.eng = pathlib.Path(self._tmp.name)

    def _write_scope(self, ua=None, header=None):
        ti = {}
        if ua:
            ti["user_agent"] = ua
        if header:
            ti["header"] = header
        (self.eng / "scope.yaml").write_text(
            yamlio.render_scope_yaml(_base_fields(traffic_identity=ti)), encoding="utf-8")

    def _args(self, user_agent=None, id_header=None):
        return argparse.Namespace(user_agent=user_agent, id_header=id_header)

    def _apply(self, args):
        with contextlib.redirect_stdout(io.StringIO()):
            return M._apply_traffic_identity(args, self.eng)

    def test_scope_populates_env(self):
        self._write_scope(ua="redstrike-scope/1", header="X-Scope: s")
        self.assertIsNone(self._apply(self._args()))
        self.assertEqual(os.environ["RS_USER_AGENT"], "redstrike-scope/1")
        self.assertEqual(os.environ["RS_ID_HEADER"], "X-Scope: s")

    def test_flag_overrides_scope(self):
        self._write_scope(ua="redstrike-scope/1", header="X-Scope: s")
        self.assertIsNone(self._apply(self._args(user_agent="flag/9", id_header="X-Flag: f")))
        self.assertEqual(os.environ["RS_USER_AGENT"], "flag/9")
        self.assertEqual(os.environ["RS_ID_HEADER"], "X-Flag: f")

    def test_env_preserved_over_scope(self):
        os.environ["RS_USER_AGENT"] = "env/2"
        self._write_scope(ua="redstrike-scope/1")
        self.assertIsNone(self._apply(self._args()))
        self.assertEqual(os.environ["RS_USER_AGENT"], "env/2")  # already-exported env wins over scope

    def test_malformed_flag_aborts(self):
        self._write_scope()
        rc = self._apply(self._args(id_header="no-colon-here"))
        self.assertEqual(rc, 2)
        self.assertNotIn("RS_ID_HEADER", os.environ)

    def test_flag_header_is_normalized(self):
        self._write_scope()
        self._apply(self._args(id_header="X-H1:value"))   # no space after colon
        self.assertEqual(os.environ["RS_ID_HEADER"], "X-H1: value")

    def test_noop_when_nothing_declared(self):
        self._write_scope()
        self.assertIsNone(self._apply(self._args()))
        self.assertNotIn("RS_USER_AGENT", os.environ)
        self.assertNotIn("RS_ID_HEADER", os.environ)

    def test_idempotent_second_pass(self):
        self._write_scope(ua="redstrike-scope/1", header="X-Scope: s")
        self._apply(self._args())
        self._apply(self._args())   # a resumed leg re-reads the same scope
        self.assertEqual(os.environ["RS_USER_AGENT"], "redstrike-scope/1")
        self.assertEqual(os.environ["RS_ID_HEADER"], "X-Scope: s")


class TestInitScaffoldAsksAndPersists(unittest.TestCase):
    """`redstrike init` resolves the research marker at scaffold time: flags persist into scope.yaml,
    a malformed --id-header aborts fail-closed, and a non-interactive scaffold with neither flag is
    byte-identical (no traffic_identity block). Interactive prompting is covered by home.py's tests;
    here stdin is non-interactive so only the flag/absent paths run."""

    def _init(self, repo, *extra):
        with contextlib.redirect_stdout(io.StringIO()):
            return M.main(["--repo", str(repo), "--no-color", "--no-banner",
                           "init", "Acme", "--authorized-by", "sec@acme / SOW-1",
                           "--domain", "*.acme.com", "--i-confirm-authorization", *extra])

    def _scope_text(self, repo):
        eid = M.engagement.engagement_id("Acme")
        return (repo / "engagements" / eid / "scope.yaml").read_text(encoding="utf-8")

    def test_flags_persist_into_scope(self):
        with tempfile.TemporaryDirectory() as d:
            repo = pathlib.Path(d)
            (repo / "engagements").mkdir()
            rc = self._init(repo, "--user-agent", "redstrike-h1-nookie/1",
                            "--id-header", "X-Bug-Bounty: nookie")
            self.assertEqual(rc, 0)
            doc = yamlio.load(pathlib.Path(d) / "engagements"
                              / M.engagement.engagement_id("Acme") / "scope.yaml")
            self.assertEqual(doc["traffic_identity"]["user_agent"], "redstrike-h1-nookie/1")
            self.assertEqual(doc["traffic_identity"]["header"], "X-Bug-Bounty: nookie")

    def test_malformed_id_header_aborts_scaffold(self):
        with tempfile.TemporaryDirectory() as d:
            repo = pathlib.Path(d)
            (repo / "engagements").mkdir()
            with self.assertRaises(SystemExit):
                self._init(repo, "--id-header", "no-colon-here")
            # fail-closed: nothing scaffolded
            self.assertFalse((repo / "engagements" / M.engagement.engagement_id("Acme")
                              / "scope.yaml").exists())

    def test_absent_marker_is_byte_identical(self):
        with tempfile.TemporaryDirectory() as d:
            repo = pathlib.Path(d)
            (repo / "engagements").mkdir()
            self.assertEqual(self._init(repo), 0)
            self.assertNotIn("traffic_identity", self._scope_text(repo))


class TestConsoleProjection(unittest.TestCase):
    def test_projection_carries_marker(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d) / "scope.yaml"
            p.write_text(yamlio.render_scope_yaml(
                _base_fields(traffic_identity={"user_agent": "ua/1", "header": "X-Bug-Bounty: h"})),
                encoding="utf-8")
            out = console_mod.scope_yaml_to_json(p)
        self.assertEqual(out["traffic_identity"]["user_agent"], "ua/1")
        self.assertEqual(out["traffic_identity"]["header"], "X-Bug-Bounty: h")

    def test_projection_omits_when_undeclared(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d) / "scope.yaml"
            p.write_text(yamlio.render_scope_yaml(_base_fields()), encoding="utf-8")
            out = console_mod.scope_yaml_to_json(p)
        self.assertNotIn("traffic_identity", out)


if __name__ == "__main__":
    unittest.main()
