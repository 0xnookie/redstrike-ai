#!/usr/bin/env python3
"""Focused tests for the control plane's /api/engagements/<id>/report route (scripts/console_control.py).

Exercises `_report` directly (no socket): the doc-type allowlist gate, the argv it builds to shell the
standalone report renderer (scripts/render_report.py --format pdf, invoked with sys.executable — a LIST,
no shell), that a successful render returns the fresh deliverables manifest, and that a render failure
surfaces as a non-2xx. A separate test drives `do_POST` to confirm the route is bearer-token-guarded
(401 without a valid token) and never shells the renderer in that case. The subprocess and the manifest
are stubbed so nothing is actually rendered; we assert the plane's own wiring. Mirrors
test_console_control_steer.py's harness."""
import pathlib
import sys
import tempfile
import unittest
from http import HTTPStatus

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
sys.path.insert(0, str(SCRIPTS))

import console_control as cc  # noqa: E402


class _FakeCompleted:
    """A stand-in for subprocess.CompletedProcess."""
    def __init__(self, rc=0, stdout="", stderr=""):
        self.returncode = rc
        self.stdout = stdout
        self.stderr = stderr


def _instance(target, token="tok"):
    """A Control handler instance without a socket (bypass __init__), with _json captured."""
    cls = cc.make_control_handler(pathlib.Path(target), token)
    inst = cls.__new__(cls)
    inst._captured = []
    inst._json = lambda status, obj: inst._captured.append((status, obj))  # type: ignore[attr-defined]
    return inst


class _PatchRender:
    """Patch subprocess.run (the renderer shell) + console.deliverables_manifest for a block, and
    record the argv the renderer was invoked with. Restores both on exit."""
    def __init__(self, *, rc=0, stdout="rendered", stderr="", manifest=None):
        self.rc, self.stdout, self.stderr = rc, stdout, stderr
        self.manifest = manifest if manifest is not None else {"pdf": True, "paths": {"pdf": "report/package/report.pdf"}}
        self.calls = []

    def __enter__(self):
        def fake_run(argv, **kw):
            self.calls.append((list(argv), kw))
            return _FakeCompleted(rc=self.rc, stdout=self.stdout, stderr=self.stderr)

        self._orig_run = cc.subprocess.run
        self._orig_manifest = cc.console.deliverables_manifest
        cc.subprocess.run = fake_run
        cc.console.deliverables_manifest = lambda eng: dict(self.manifest)
        return self

    def __exit__(self, *exc):
        cc.subprocess.run = self._orig_run
        cc.console.deliverables_manifest = self._orig_manifest
        return False


class TestReportRoute(unittest.TestCase):
    def tearDown(self):
        cc._RUNS.clear()
        cc._ENDED.clear()

    def test_default_doc_type_shells_pdf_render_and_returns_deliverables(self):
        with tempfile.TemporaryDirectory() as d:
            target = pathlib.Path(d)
            eng = target / "acme"
            with _PatchRender() as pr:
                inst = _instance(target)
                inst._report("acme", eng, {})
            status, body = inst._captured[-1]
            self.assertEqual(status, HTTPStatus.OK)
            self.assertTrue(body["ok"])
            self.assertEqual(body["rc"], 0)
            # the fresh manifest rides along so the client reveals the download without guessing
            self.assertEqual(body["deliverables"], {"pdf": True, "paths": {"pdf": "report/package/report.pdf"}})
            # argv: <python> <.../render_report.py> --engagement <eng> --format pdf --doc-type report
            argv = pr.calls[0][0]
            self.assertEqual(argv[0], sys.executable)
            self.assertTrue(argv[1].endswith("render_report.py"))
            self.assertEqual(argv[argv.index("--engagement") + 1], str(eng))
            self.assertEqual(argv[argv.index("--format") + 1], "pdf")
            self.assertEqual(argv[argv.index("--doc-type") + 1], "report")

    def test_doc_type_override_is_passed_through(self):
        with tempfile.TemporaryDirectory() as d:
            target = pathlib.Path(d)
            eng = target / "acme"
            with _PatchRender() as pr:
                inst = _instance(target)
                inst._report("acme", eng, {"doc_type": "all"})
            argv = pr.calls[0][0]
            self.assertEqual(argv[argv.index("--doc-type") + 1], "all")

    def test_unknown_doc_type_is_400_without_shelling(self):
        with tempfile.TemporaryDirectory() as d:
            target = pathlib.Path(d)
            eng = target / "acme"
            with _PatchRender() as pr:
                inst = _instance(target)
                inst._report("acme", eng, {"doc_type": "../etc/passwd"})
            status, body = inst._captured[-1]
            self.assertEqual(status, HTTPStatus.BAD_REQUEST)
            self.assertFalse(body["ok"])
            self.assertIn("doc_type", body["error"])
            self.assertEqual(pr.calls, [])  # renderer never shelled on a bad doc-type

    def test_render_failure_surfaces_non_2xx_without_deliverables(self):
        with tempfile.TemporaryDirectory() as d:
            target = pathlib.Path(d)
            eng = target / "acme"
            with _PatchRender(rc=2, stderr="no markdown found"):
                inst = _instance(target)
                inst._report("acme", eng, {})
            status, body = inst._captured[-1]
            self.assertEqual(status, HTTPStatus.BAD_REQUEST)
            self.assertFalse(body["ok"])
            self.assertEqual(body["rc"], 2)
            self.assertIn("no markdown found", body["stderr"])
            self.assertNotIn("deliverables", body)  # only added on a successful render

    def test_reportlab_absent_renders_html_manifest_without_pdf(self):
        # render_report.py exits 0 (degraded to print-ready HTML); the manifest simply lacks `pdf`.
        with tempfile.TemporaryDirectory() as d:
            target = pathlib.Path(d)
            eng = target / "acme"
            with _PatchRender(manifest={"pdf": False, "paths": {"pdf": "report/package/report.pdf"}}):
                inst = _instance(target)
                inst._report("acme", eng, {})
            status, body = inst._captured[-1]
            self.assertEqual(status, HTTPStatus.OK)
            self.assertTrue(body["ok"])
            self.assertFalse(body["deliverables"]["pdf"])  # honest: no PDF, not claimed


class TestReportRouteGuard(unittest.TestCase):
    """The report route sits under the SAME bearer-token + localhost guard as every other /api/* POST:
    a request without a valid token is rejected 401 and never shells the renderer."""

    def tearDown(self):
        cc._RUNS.clear()
        cc._ENDED.clear()

    def _guard_instance(self, target, token="tok", *, authorization=None):
        cls = cc.make_control_handler(pathlib.Path(target), token)
        inst = cls.__new__(cls)
        headers = {"Host": "localhost"}
        if authorization is not None:
            headers["Authorization"] = authorization
        inst.headers = headers
        inst._sent = []
        inst.send_response = lambda code, *a: inst._sent.append(int(code))
        inst.send_header = lambda *a, **k: None
        inst.end_headers = lambda: None
        inst._captured = []
        inst._json = lambda status, obj: inst._captured.append((status, obj))  # type: ignore[attr-defined]
        return inst

    def test_missing_token_is_401_and_never_shells(self):
        with tempfile.TemporaryDirectory() as d:
            target = pathlib.Path(d)
            (target / "acme").mkdir()
            inst = self._guard_instance(target, token="tok", authorization="Bearer wrong")
            inst.path = "/api/engagements/acme/report"
            with _PatchRender() as pr:
                inst.do_POST()
            self.assertIn(int(HTTPStatus.UNAUTHORIZED), inst._sent)
            self.assertEqual(pr.calls, [])            # renderer never shelled without a valid token
            self.assertEqual(inst._captured, [])      # no JSON body emitted — just the 401


if __name__ == "__main__":
    unittest.main()
