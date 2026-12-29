#!/usr/bin/env python3
"""Browser-driver executor tests (offline, injected fake backend)."""
import json
import os
import pathlib
import sys
import tempfile
import unittest
import unittest.mock as mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))  # cli/

from redstrike_cli import browser_backend as bb, browser_driver as bd  # noqa: E402


def _eng(root, *, scope=None):
    eng = pathlib.Path(root) / "eng"
    (eng / "runtime").mkdir(parents=True)
    scope = scope or {"in_scope": {"domains": ["*.acme.test"], "urls": [], "cidrs": []},
                      "out_of_scope": {"domains": ["evil.com"], "cidrs": []},
                      "enablements": {"browser_backend": "playwright"}}
    (eng / "runtime" / "scope.json").write_text(json.dumps(scope), encoding="utf-8")
    return eng


class FakeBackend:
    instances = []

    def __init__(self, cfg):
        self.cfg = cfg
        self.calls = []
        self.url = ""
        self.html = "<html><body>page</body></html>"
        self.saved = []
        FakeBackend.instances.append(self)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    @property
    def current_url(self):
        return self.url

    def goto(self, url):
        self.calls.append(("goto", url))
        self.url = url

    def fill(self, sel, val):
        self.calls.append(("fill", sel, val))

    def click(self, sel):
        self.calls.append(("click", sel))

    def wait(self, ms):
        self.calls.append(("wait", ms))

    def expect_text(self, sel, text):
        self.calls.append(("expect_text", sel, text))
        return text in self.html

    def evaluate(self, script):
        self.calls.append(("evaluate", script))
        return {"ok": True}

    def screenshot(self, path):
        self.calls.append(("screenshot", str(path)))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"PNGDATA")
        return path

    def content(self):
        return self.html

    def save_storage_state(self, path):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"cookies": [{"name": "sid", "value": "x"}]}), encoding="utf-8")
        self.saved.append(str(path))
        return path

    def reload(self):
        self.calls.append(("reload",))


class FakeVideoBackend(FakeBackend):
    """A fake that, like real Playwright, flushes a .webm screencast into cfg['record_video_dir'] on close."""

    def __exit__(self, *exc):
        vd = self.cfg.get("record_video_dir")
        if vd:
            p = pathlib.Path(vd)
            p.mkdir(parents=True, exist_ok=True)
            (p / "rec-abc.webm").write_bytes(b"WEBMDATA")
        return False


class TestBrowserDriver(unittest.TestCase):
    def setUp(self):
        FakeBackend.instances = []

    def test_scope_denied_before_backend_launch(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d)
            plan = {"actions": [{"op": "navigate", "url": "https://evil.com/x"}]}
            res = bd.execute_plan(eng, plan, backend_factory=FakeBackend, env={})
            self.assertFalse(res["ok"])
            self.assertEqual(res["status"], "scope-denied")
            self.assertEqual(FakeBackend.instances, [])
            # non-http scheme also refused
            res2 = bd.execute_plan(eng, {"actions": [{"op": "navigate", "url": "file:///etc/passwd"}]},
                                   backend_factory=FakeBackend, env={})
            self.assertEqual(res2["status"], "scope-denied")

    def test_missing_scope_and_no_backend_floor(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d) / "eng"
            (eng / "runtime").mkdir(parents=True)
            res = bd.execute_plan(eng, {"actions": []}, backend_factory=FakeBackend, env={})
            self.assertEqual(res["status"], "scope-missing")
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d, scope={"in_scope": {"domains": ["*.acme.test"]},
                                 "out_of_scope": {}, "enablements": {}})
            res2 = bd.execute_plan(eng, {"actions": []}, backend_factory=FakeBackend, env={})
            self.assertFalse(res2["ok"])
            self.assertEqual(res2["status"], "needs-browser")
            self.assertEqual(FakeBackend.instances, [])

    def test_approval_required_for_state_change(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d)
            plan = {"start_url": "https://app.acme.test/login",
                    "actions": [{"op": "click", "selector": "#submit", "state_change": True}]}
            res = bd.execute_plan(eng, plan, backend_factory=FakeBackend, env={})
            self.assertEqual(res["status"], "approval-required")
            self.assertEqual(FakeBackend.instances, [])

    def test_operator_takeover_required_and_declined(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d)
            plan = {"start_url": "https://app.acme.test/login",
                    "takeover_before": "Complete MFA", "actions": []}
            res = bd.execute_plan(eng, plan, backend_factory=FakeBackend, env={},
                                  operator_takeover=lambda reason: False)
            self.assertEqual(res["status"], "operator-declined")
            # browser context opened, but no action was driven before the operator declined
            self.assertEqual(FakeBackend.instances[0].calls, [])
            seen = []
            res2 = bd.execute_plan(eng, plan, backend_factory=FakeBackend, env={},
                                   operator_takeover=lambda reason: seen.append(reason) or True)
            self.assertTrue(res2["ok"], res2)
            self.assertEqual(seen, ["Complete MFA"])
            m = json.loads(pathlib.Path(res2["manifest"]).read_text(encoding="utf-8"))
            self.assertTrue(any(s["op"] == "operator_takeover" for s in m["steps"]))

    def test_full_plan_captures_dom_screenshot_cookie_and_evidence(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d)
            plan = {
                "start_url": "https://app.acme.test/login",
                "state_change": True,
                "actions": [
                    {"op": "fill", "selector": "#user", "value": "tester"},
                    {"op": "click", "selector": "#login", "state_change": True},
                    {"op": "dom_capture", "name": "after.html"},
                    {"op": "screenshot", "name": "after.png"},
                    {"op": "expect_text", "selector": "body", "text": "page"},
                    {"op": "evaluate", "script": "document.title"},
                    {"op": "wait", "ms": 10},
                    {"op": "save_cookie_jar", "path": "auth/storage_state.json"},
                ],
            }
            res = bd.execute_plan(eng, plan, finding_id="RS-2026-001",
                                  approve_state_change=True, backend_factory=FakeBackend, env={})
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["status"], "success")
            fb = FakeBackend.instances[0]
            self.assertEqual(fb.calls[0], ("goto", "https://app.acme.test/login"))
            self.assertIn(("fill", "#user", "tester"), fb.calls)
            self.assertIn(("click", "#login"), fb.calls)
            manifest_path = pathlib.Path(res["manifest"])
            self.assertTrue(manifest_path.is_file())
            m = json.loads(manifest_path.read_text(encoding="utf-8"))
            self.assertEqual(m["status"], "success")
            self.assertEqual(m["finding"], "RS-2026-001")
            self.assertTrue(m["scope_checked"])
            arts = m["artifacts"]
            self.assertTrue(any(a.endswith("after.html") for a in arts), arts)
            self.assertTrue(any(a.endswith("after.png") for a in arts), arts)
            self.assertTrue((eng / "auth" / "storage_state.json").is_file())
            ev = res["evidence"]
            types = [e["type"] for e in ev]
            self.assertIn("dom_capture", types)
            self.assertIn("screenshot", types)  # screenshots are now deposited as sealed evidence
            dom_ev = next(e for e in ev if e["type"] == "dom_capture")
            self.assertTrue(dom_ev.get("receipt_id"))  # dynamic artifact carries an execution receipt
            self.assertTrue((eng / dom_ev["ref"]).is_file())
            shot_ev = next(e for e in ev if e["type"] == "screenshot")
            self.assertNotIn("receipt_id", shot_ev)  # a screenshot is non-dynamic: no wire receipt
            self.assertTrue((eng / shot_ev["ref"]).is_file())
            audit = (eng / "runtime" / "audit.jsonl").read_text(encoding="utf-8")
            self.assertIn("browser-drive", audit)

    def test_failed_expect_text_records_failed_manifest(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d)
            plan = {"start_url": "https://app.acme.test/login",
                    "actions": [{"op": "expect_text", "selector": "body", "text": "NOT PRESENT"}]}
            res = bd.execute_plan(eng, plan, backend_factory=FakeBackend, env={})
            self.assertFalse(res["ok"])
            self.assertEqual(res["status"], "failed")
            m = json.loads(pathlib.Path(res["manifest"]).read_text(encoding="utf-8"))
            self.assertEqual(m["status"], "failed")
            self.assertIn("expect_text failed", m["error"])

    def test_invalid_plan_and_traffic_identity_proxy_config(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d)
            self.assertEqual(bd.execute_plan(eng, {"actions": [{"op": "bogus"}]},
                                             backend_factory=FakeBackend, env={})["status"],
                             "invalid-plan")
            plan = {"start_url": "https://app.acme.test/", "actions": []}
            res = bd.execute_plan(eng, plan, backend_factory=FakeBackend,
                                  env={"RS_PROXY": "http://127.0.0.1:8899",
                                       "RS_USER_AGENT": "redstrike-scope/1",
                                       "RS_ID_HEADER": "X-Scope: test"})
            self.assertTrue(res["ok"], res)
            cfg = FakeBackend.instances[-1].cfg
            self.assertEqual(cfg["proxy"], "http://127.0.0.1:8899")
            self.assertEqual(cfg["user_agent"], "redstrike-scope/1")
            self.assertEqual(cfg["extra_headers"], {"X-Scope": "test"})

    def test_other_backend_fails_closed_without_factory(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d, scope={"in_scope": {"domains": ["*.acme.test"]}, "out_of_scope": {},
                                 "enablements": {"browser_backend": "chrome-devtools-mcp"}})
            res = bd.execute_plan(eng, {"actions": []}, env={})
            self.assertFalse(res["ok"])
            self.assertEqual(res["status"], "backend-unavailable")
            self.assertIn("chrome-devtools-mcp", res["detail"])

    def test_record_video_transcoded_to_mp4_and_deposited(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d)
            plan = {"start_url": "https://app.acme.test/xss?q=%3Cscript%3Ealert(1)%3C/script%3E",
                    "record_video": True,
                    "actions": [{"op": "screenshot", "name": "alert.png"}]}

            def fake_transcode(webm):  # stand-in for ffmpeg — no real binary invoked
                mp4 = pathlib.Path(webm).with_suffix(".mp4")
                mp4.write_bytes(b"MP4DATA")
                return mp4

            res = bd.execute_plan(eng, plan, finding_id="RS-2026-009",
                                  backend_factory=FakeVideoBackend, env={}, transcode_fn=fake_transcode)
            self.assertTrue(res["ok"], res)
            types = [e["type"] for e in res["evidence"]]
            self.assertIn("screenshot", types)
            self.assertIn("video", types)
            vid = next(e for e in res["evidence"] if e["type"] == "video")
            self.assertTrue(vid["ref"].endswith(".mp4"), vid)
            self.assertTrue((eng / vid["ref"]).is_file())
            m = json.loads(pathlib.Path(res["manifest"]).read_text(encoding="utf-8"))
            self.assertTrue(m["record_video"])
            self.assertEqual(m["video"]["format"], "mp4")
            self.assertTrue(m["video"]["transcoded"])

    def test_record_video_falls_back_to_webm_without_ffmpeg(self):
        with tempfile.TemporaryDirectory() as d:
            eng = _eng(d)
            plan = {"start_url": "https://app.acme.test/x", "record_video": True, "actions": []}
            res = bd.execute_plan(eng, plan, finding_id="RS-2026-010",
                                  backend_factory=FakeVideoBackend, env={},
                                  transcode_fn=lambda webm: None)  # ffmpeg unavailable -> keep .webm
            self.assertTrue(res["ok"], res)
            vid = next(e for e in res["evidence"] if e["type"] == "video")
            self.assertTrue(vid["ref"].endswith(".webm"), vid)
            self.assertTrue((eng / vid["ref"]).is_file())
            m = json.loads(pathlib.Path(res["manifest"]).read_text(encoding="utf-8"))
            self.assertEqual(m["video"]["format"], "webm")
            self.assertFalse(m["video"]["transcoded"])

    def test_transcode_helper_feature_detects_and_degrades(self):
        with tempfile.TemporaryDirectory() as d:
            webm = pathlib.Path(d) / "rec.webm"
            webm.write_bytes(b"WEBMDATA")
            # ffmpeg absent -> None (degrade, caller keeps the .webm); never raises, never installs
            self.assertIsNone(bd.transcode_webm_to_mp4(webm, which=lambda n: None))
            self.assertFalse(bd.ffmpeg_available(which=lambda n: None))
            self.assertTrue(bd.ffmpeg_available(which=lambda n: "/usr/bin/ffmpeg"))

            def ok_runner(cmd, timeout=180):  # fake ffmpeg: write the out file, succeed
                pathlib.Path(cmd[-1]).write_bytes(b"MP4")
                return 0

            mp4 = bd.transcode_webm_to_mp4(webm, which=lambda n: "/usr/bin/ffmpeg", runner=ok_runner)
            self.assertIsNotNone(mp4)
            self.assertTrue(str(mp4).endswith(".mp4"))
            # ffmpeg present but the transcode fails -> None (degrade)
            self.assertIsNone(bd.transcode_webm_to_mp4(
                webm, which=lambda n: "/usr/bin/ffmpeg", runner=lambda cmd, timeout=180: 1))

    def test_driver_status_surfaces(self):
        st = bb.driver_status(scope={"enablements": {}}, env={})
        self.assertEqual(st["status"], "needs-browser")
        self.assertFalse(st["available"])
        op = bb.driver_status("claude-in-chrome", env={})
        self.assertEqual(op["status"], "operator-managed")
        self.assertFalse(op["driver"])
        with mock.patch("importlib.util.find_spec", return_value=None):
            pw = bb.driver_status("playwright", env={})
        self.assertFalse(pw["available"])
        self.assertEqual(pw["status"], "backend-unavailable")
        with mock.patch("importlib.util.find_spec", return_value=object()):
            pw2 = bb.driver_status("playwright", env={})
        self.assertTrue(pw2["available"])
        self.assertTrue(pw2["driver"])
        self.assertEqual(pw2["status"], "ready")


if __name__ == "__main__":
    unittest.main()
