"""T1.4 — mid-run operator steering inbox.

`redstrike steer` appends a {ts, kind, text, consumed:false} record to runtime/steering_inbox.jsonl; the
resume loop CONSUMES the unconsumed records at the LEG BOUNDARY (runloop.consume_steering, wired into
run_plan_steps) and the PURE `runloop._steering_clause` renders the staged batch into the continue-prompt as
an ORDER + CONTEXT directive. SACRED: a steer flows ONLY through the strategist / continue-prompt — it can
never skip a class, lower the recall floor, or pre-approve a gated exploit (approvals stay the sole gate).

Run-as-script, unittest style (mirrors cli/tests/test_runloop.py).
"""
import io
import json
import pathlib
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))  # cli/

from redstrike_cli import engagement, runloop  # noqa: E402
from redstrike_cli.__main__ import main  # noqa: E402


class _Eng:
    """A temp engagement dir with runtime/ ready (matches test_runloop._Eng)."""

    def __enter__(self):
        self._td = tempfile.TemporaryDirectory()
        self.dir = pathlib.Path(self._td.name)
        (self.dir / "runtime").mkdir()
        return self.dir

    def __exit__(self, *a):
        self._td.cleanup()


def _write_ledger(eng_dir, cats):
    (pathlib.Path(eng_dir) / "coverage_ledger.json").write_text(
        json.dumps({"categories": cats}), encoding="utf-8")


class TestSteerAppend(unittest.TestCase):
    def test_append_steering_writes_wellformed_record(self):
        with _Eng() as eng:
            rec = runloop.append_steering(eng, "focus", "  api.* is the crown jewel  ")
            # a well-formed record: ts (nonempty), the chosen kind, stripped text, consumed False
            self.assertEqual(rec["kind"], "focus")
            self.assertEqual(rec["text"], "api.* is the crown jewel")
            self.assertFalse(rec["consumed"])
            self.assertTrue(rec["ts"])
            # and it is persisted as one JSONL line in the inbox
            path = eng / runloop.STEERING_INBOX_REL
            self.assertTrue(path.is_file())
            lines = [l for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]
            self.assertEqual(len(lines), 1)
            on_disk = json.loads(lines[0])
            self.assertEqual(on_disk, rec)

    def test_append_is_append_only_and_normalizes_unknown_kind(self):
        with _Eng() as eng:
            runloop.append_steering(eng, "focus", "one")
            runloop.append_steering(eng, "bogus-kind", "two")   # unknown kind -> note
            recs = runloop.read_steering_inbox(eng)
            self.assertEqual(len(recs), 2)
            self.assertEqual(recs[0]["kind"], "focus")
            self.assertEqual(recs[1]["kind"], "note")

    def test_read_inbox_failsafe(self):
        with _Eng() as eng:
            # absent file -> [] ; malformed line is skipped, not raised
            self.assertEqual(runloop.read_steering_inbox(eng), [])
            path = eng / runloop.STEERING_INBOX_REL
            path.write_text('{"kind":"focus","text":"ok","consumed":false}\nNOT JSON\n', encoding="utf-8")
            recs = runloop.read_steering_inbox(eng)
            self.assertEqual(len(recs), 1)
            self.assertEqual(recs[0]["text"], "ok")


class TestSteeringClauseRender(unittest.TestCase):
    """`_steering_clause` is PURE (renders the staged runtime/steering_active.json) — renders each kind and
    RESTATES the invariant so the engine can't read a steer as license."""

    def test_renders_kinds_and_restates_invariant(self):
        with _Eng() as eng:
            runloop.append_steering(eng, "focus", "api.* is the crown jewel — hunt it deepest")
            runloop.append_steering(eng, "deprioritize", "marketing.example.com is a CDN")
            runloop.append_steering(eng, "note", "staging host resets nightly")
            runloop.consume_steering(eng)   # stage the batch for the pure clause
            clause = runloop._steering_clause(eng)
            self.assertIn("OPERATOR STEERING", clause)
            # each steer's text + kind is rendered
            self.assertIn("api.* is the crown jewel", clause)
            self.assertIn("marketing.example.com is a CDN", clause)
            self.assertIn("staging host resets nightly", clause)
            self.assertIn("focus", clause)
            self.assertIn("deprioritize", clause)
            self.assertIn("note", clause)
            # focus/deprioritize framed as ORDER, note as CONTEXT
            self.assertIn("ORDER", clause)
            self.assertIn("CONTEXT", clause)
            # the invariant is restated verbatim enough that the engine can't read it as license
            low = clause.lower()
            self.assertIn("never", low)
            self.assertIn("skip", low)
            self.assertIn("recall floor", low)
            self.assertIn("approv", low)          # approvals stay the sole gate

    def test_empty_inbox_yields_empty_clause(self):
        with _Eng() as eng:
            # no steering ever -> no clause, no behavior change, no artifact written by a consume
            self.assertEqual(runloop._steering_clause(eng), "")
            self.assertEqual(runloop.consume_steering(eng), [])
            self.assertEqual(runloop._steering_clause(eng), "")
            self.assertFalse((eng / runloop.STEERING_ACTIVE_REL).is_file())


class TestConsumeSteering(unittest.TestCase):
    def test_consume_marks_and_is_not_reemitted(self):
        with _Eng() as eng:
            runloop.append_steering(eng, "focus", "hunt api deepest")
            # leg boundary 1: the fresh steer is consumed + staged, clause renders it
            batch1 = runloop.consume_steering(eng)
            self.assertEqual(len(batch1), 1)
            self.assertEqual(batch1[0]["text"], "hunt api deepest")
            self.assertIn("hunt api deepest", runloop._steering_clause(eng))
            # the inbox record is now marked consumed (durable history, not deleted)
            recs = runloop.read_steering_inbox(eng)
            self.assertEqual(len(recs), 1)
            self.assertTrue(recs[0]["consumed"])
            self.assertTrue(recs[0].get("consumed_at"))
            # leg boundary 2: nothing new -> the consumed steer is NOT re-emitted (active cleared)
            batch2 = runloop.consume_steering(eng)
            self.assertEqual(batch2, [])
            self.assertEqual(runloop._steering_clause(eng), "")
            # history still present in the inbox
            self.assertEqual(len(runloop.read_steering_inbox(eng)), 1)

    def test_only_fresh_records_consumed(self):
        with _Eng() as eng:
            runloop.append_steering(eng, "focus", "first")
            runloop.consume_steering(eng)                      # consumes "first"
            runloop.append_steering(eng, "note", "second")     # a NEW steer after leg 1
            batch = runloop.consume_steering(eng)
            self.assertEqual([r["text"] for r in batch], ["second"])   # only the fresh one
            self.assertIn("second", runloop._steering_clause(eng))
            self.assertNotIn("first", runloop._steering_clause(eng))   # the old one is not re-emitted


class TestContinuePromptAndPlanSteps(unittest.TestCase):
    """End-to-end wiring: run_plan_steps consumes the inbox and continue_prompt renders the staged steer."""

    def test_run_plan_steps_consumes_and_continue_prompt_renders(self):
        with _Eng() as eng:
            _write_ledger(eng, [{"id": "xss", "status": "pending"}])
            runloop.append_steering(eng, "focus", "crown jewel is the api")
            # run_plan_steps against a repo with no scripts/ -> script steps no-op, but the steering consume
            # (step 6) still runs (best-effort, independent of the repo).
            runloop.run_plan_steps(pathlib.Path(eng) / "no-such-repo", eng)
            self.assertTrue(runloop.read_steering_inbox(eng)[0]["consumed"])   # consumed at the boundary
            p = runloop.continue_prompt("acme-eng", eng)
            self.assertIn("OPERATOR STEERING", p)
            self.assertIn("crown jewel is the api", p)

    def test_continue_prompt_no_steering_is_unchanged(self):
        with _Eng() as eng:
            _write_ledger(eng, [{"id": "xss", "status": "pending"}])
            p = runloop.continue_prompt("acme-eng", eng)
            self.assertNotIn("OPERATOR STEERING", p)   # no behavior change when the inbox is empty

    def test_steering_rendered_in_no_outstanding_branch(self):
        with _Eng() as eng:
            # a fully-covered ledger -> the no-outstanding continue-prompt branch; steering still renders
            _write_ledger(eng, [{"id": "xss", "status": "attempted", "findings_count": 1}])
            runloop.append_steering(eng, "note", "deployed a WAF rule change at 14:00")
            runloop.consume_steering(eng)
            p = runloop.continue_prompt("acme-eng", eng)
            self.assertIn("OPERATOR STEERING", p)
            self.assertIn("deployed a WAF rule change", p)


class TestSteerCLI(unittest.TestCase):
    def test_steer_command_appends_record(self):
        with tempfile.TemporaryDirectory() as d:
            repo = pathlib.Path(d)
            (repo / "engagements").mkdir()
            main(["--repo", str(repo), "--no-color", "--no-banner",
                  "init", "Acme", "--authorized-by", "x", "--domain", "*.acme.com",
                  "--i-confirm-authorization"])
            eid = engagement.engagement_id("Acme")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main(["--repo", str(repo), "--no-color", "--no-banner",
                           "steer", eid, "api.* is the crown jewel", "--kind", "focus"])
            out = buf.getvalue()
            self.assertEqual(rc, 0, out)
            inbox = repo / "engagements" / eid / runloop.STEERING_INBOX_REL
            self.assertTrue(inbox.is_file(), out)
            recs = [json.loads(l) for l in inbox.read_text(encoding="utf-8").splitlines() if l.strip()]
            self.assertEqual(len(recs), 1)
            self.assertEqual(recs[0]["kind"], "focus")
            self.assertEqual(recs[0]["text"], "api.* is the crown jewel")
            self.assertFalse(recs[0]["consumed"])
            self.assertTrue(recs[0]["ts"])

    def test_steer_unknown_engagement_fails(self):
        with tempfile.TemporaryDirectory() as d:
            repo = pathlib.Path(d)
            (repo / "engagements").mkdir()
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main(["--repo", str(repo), "--no-color", "--no-banner",
                           "steer", "no-such-eng", "hi", "--kind", "note"])
            self.assertEqual(rc, 1)

    def test_steer_default_kind_is_note(self):
        with tempfile.TemporaryDirectory() as d:
            repo = pathlib.Path(d)
            (repo / "engagements").mkdir()
            main(["--repo", str(repo), "--no-color", "--no-banner",
                  "init", "Beta", "--authorized-by", "x", "--domain", "*.beta.com",
                  "--i-confirm-authorization"])
            eid = engagement.engagement_id("Beta")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main(["--repo", str(repo), "--no-color", "--no-banner",
                           "steer", eid, "just a context note"])
            self.assertEqual(rc, 0, buf.getvalue())
            inbox = repo / "engagements" / eid / runloop.STEERING_INBOX_REL
            recs = [json.loads(l) for l in inbox.read_text(encoding="utf-8").splitlines() if l.strip()]
            self.assertEqual(recs[0]["kind"], "note")


if __name__ == "__main__":
    unittest.main()
