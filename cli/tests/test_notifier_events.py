"""Tests for mid-run EVENT notifications (notify_event) — pending-approval + finding-landed.

`notify_run` fires once on completion; these fire WHILE a (fleet) run is live so a parked run pings the
operator and a landed finding is surfaced. They reuse the SAME config + the ONE redaction choke point, so
the guarantee is identical: nothing secret-shaped can leave, and the event is off by default.
"""
import json
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))  # cli/

from redstrike_cli import notifier  # noqa: E402


def _eng(tmp, *, findings=None, pending=None):
    eng = pathlib.Path(tmp) / "eng"
    (eng / "runtime").mkdir(parents=True)
    if findings is not None:
        (eng / "findings.json").write_text(json.dumps(findings), encoding="utf-8")
    if pending is not None:
        (eng / "runtime" / "approvals_pending.json").write_text(json.dumps(pending), encoding="utf-8")
    return eng


def _capture_post():
    sent = {}

    def post(url, payload):
        sent["url"] = url
        sent["payload"] = payload
        return True, "HTTP 200"
    return post, sent


CFG = {"webhook_url": "https://hook.example.com/x", "timeout": 5}


class TestEventNotifications(unittest.TestCase):
    def test_pending_approval_event_fires_with_count(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng = _eng(tmp, pending=[{"fingerprint": "f1"}, {"fingerprint": "f2"}])
            post, sent = _capture_post()
            r = notifier.notify_event(eng, "pending-approval", detail="2 action(s) await approval",
                                      config=CFG, post=post)
            self.assertTrue(r.sent)
            self.assertEqual(sent["payload"]["event"], "pending-approval")
            self.assertEqual(sent["payload"]["pending_approvals"], 2)

    def test_finding_landed_event_includes_redacted_titles_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng = _eng(tmp, findings=[{
                "status": "verified", "severity": "high", "class": "idor",
                "title": "account B reachable",
                # evidence-shaped secret smuggled into the title must NOT leave
                "evidence": "Authorization: Bearer sk-liveSECRETTOKEN0000000000",
            }])
            post, sent = _capture_post()
            r = notifier.notify_event(eng, "finding-landed", detail="1 new finding", config=CFG, post=post)
            self.assertTrue(r.sent)
            flat = json.dumps(sent["payload"])
            self.assertNotIn("sk-liveSECRETTOKEN0000000000", flat)   # redaction held
            self.assertEqual(sent["payload"]["findings_count"], 1)
            self.assertEqual(sent["payload"]["critical_high_count"], 1)
            # the one-liner carries class + title, never the evidence/request
            self.assertTrue(any("idor" in line for line in sent["payload"]["critical_high"]))

    def test_unknown_event_is_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng = _eng(tmp)
            r = notifier.notify_event(eng, "not-a-real-event", config=CFG)
            self.assertTrue(r.skipped)

    def test_off_by_default_without_webhook(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng = _eng(tmp, pending=[{"fingerprint": "f1"}])
            r = notifier.notify_event(eng, "pending-approval", env={})  # no webhook configured
            self.assertTrue(r.skipped)

    def test_notify_events_filter_excludes(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng = _eng(tmp, findings=[{"status": "verified", "severity": "high", "class": "x"}])
            cfg = dict(CFG, notify_events=["pending-approval"])  # only pending-approval enabled
            post, sent = _capture_post()
            r = notifier.notify_event(eng, "finding-landed", config=cfg, post=post)
            self.assertTrue(r.skipped)
            self.assertFalse(sent)  # nothing posted

    def test_events_filter_from_env_loads(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng = _eng(tmp)
            cfg = notifier.load_config(eng, env={
                "REDSTRIKE_NOTIFY_WEBHOOK": "https://hook.example.com/x",
                "REDSTRIKE_NOTIFY_EVENTS": "pending-approval, finding-landed",
            })
            self.assertEqual(cfg["notify_events"], ["pending-approval", "finding-landed"])


if __name__ == "__main__":
    unittest.main()
