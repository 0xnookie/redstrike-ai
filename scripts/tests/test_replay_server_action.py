#!/usr/bin/env python3
"""
Unit tests for scripts/replay_server_action.py -- capture->replay of a non-replayable
Next.js / RSC server-action write.

Regression focus: a server-action POST carries a `Next-Action` header + a multipart body whose
first part is the bound `prevState`/closure arg, which CANNOT be synthesized (a hand-built POST
500s). The executors must source such a write from `proxy-context/http_history.json` and replay
it, tampering ONLY an editable field while the bound-state part stays byte-for-byte intact.
These tests pin: server-action detection, exact round-trip, id-swap/payload-inject on editable
fields only, and refusal to touch the bound-state part.

Stdlib only, runnable as `python test_replay_server_action.py` (the CI convention).
"""
import pathlib
import sys
import unittest

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
sys.path.insert(0, str(SCRIPTS))

import replay_server_action as rsa  # noqa: E402

CRLF = "\r\n"


def sample_history():
    return rsa._sample_history()


class Detection(unittest.TestCase):
    def test_only_next_action_entries_are_server_actions(self):
        acts = rsa.find_server_actions(sample_history())
        self.assertEqual([e["id"] for e in acts], ["h7"])

    def test_header_get_is_case_insensitive(self):
        headers = [["Content-Type", "x"], ["Next-Action", "abc"]]
        self.assertEqual(rsa.header_get(headers, "next-action"), "abc")
        self.assertEqual(rsa.header_get(headers, "NEXT-ACTION"), "abc")
        self.assertIsNone(rsa.header_get(headers, "missing"))

    def test_parse_boundary(self):
        self.assertEqual(
            rsa.parse_boundary("multipart/form-data; boundary=----X"), "----X"
        )
        self.assertEqual(
            rsa.parse_boundary('multipart/form-data; boundary="----Y"'), "----Y"
        )
        self.assertIsNone(rsa.parse_boundary("application/json"))


class TemplateSlots(unittest.TestCase):
    def setUp(self):
        self.ex = rsa.find_server_actions(sample_history())[0]
        self.tpl = rsa.build_replay_template(self.ex)

    def test_action_id_and_boundary(self):
        self.assertEqual(self.tpl.action_id, "7f3c1a9b20")
        self.assertTrue(self.tpl.is_multipart)
        self.assertEqual(self.tpl.boundary, "----WebKitFormBoundaryABC123")

    def test_bound_state_excluded_from_tamperable(self):
        self.assertEqual(self.tpl.tamperable_fields(), ["displayName", "userId"])
        self.assertIn("1_$ACTION_ID_abcdef", self.tpl.bound_state_fields())


class RoundTrip(unittest.TestCase):
    def test_untouched_render_is_byte_exact(self):
        ex = rsa.find_server_actions(sample_history())[0]
        tpl = rsa.build_replay_template(ex)
        self.assertEqual(rsa.render_body(tpl), ex["req"]["body"])


class Tamper(unittest.TestCase):
    def setUp(self):
        self.ex = rsa.find_server_actions(sample_history())[0]
        self.tpl = rsa.build_replay_template(self.ex)

    def test_id_swap_changes_only_that_field(self):
        swapped = rsa.apply_id_swap(self.tpl, "userId", "1002")
        body = rsa.render_body(swapped)
        self.assertIn("$ACTION_REF_0_bound_state_blob", body)  # bound state survives
        self.assertIn('name="userId"' + CRLF + CRLF + "1002" + CRLF, body)
        self.assertNotIn("1001", body.split('name="userId"')[1])
        self.assertIn("Alice", body)  # sibling field untouched

    def test_original_template_is_not_mutated(self):
        rsa.apply_id_swap(self.tpl, "userId", "9999")
        self.assertEqual(rsa.render_body(self.tpl), self.ex["req"]["body"])

    def test_payload_inject_replace(self):
        xss = '"><img src=x onerror=alert(1)>'
        body = rsa.render_body(rsa.apply_payload_inject(self.tpl, "displayName", xss))
        self.assertIn(xss, body)
        self.assertIn("$ACTION_REF_0_bound_state_blob", body)

    def test_payload_inject_append_prepend(self):
        self.assertIn("AliceX", rsa.render_body(
            rsa.apply_payload_inject(self.tpl, "displayName", "X", mode="append")))
        self.assertIn("XAlice", rsa.render_body(
            rsa.apply_payload_inject(self.tpl, "displayName", "X", mode="prepend")))

    def test_tampering_bound_state_is_refused(self):
        with self.assertRaises(ValueError):
            rsa.apply_id_swap(self.tpl, "1_$ACTION_ID_abcdef", "nope")

    def test_unknown_field_is_refused(self):
        with self.assertRaises(KeyError):
            rsa.apply_id_swap(self.tpl, "doesNotExist", "x")


class Selection(unittest.TestCase):
    def test_select_by_id_and_sole(self):
        hist = sample_history()
        self.assertEqual(rsa.select_exchange(hist, "h7")["id"], "h7")
        self.assertEqual(rsa.select_exchange(hist)["id"], "h7")

    def test_select_bad_id_raises(self):
        with self.assertRaises(KeyError):
            rsa.select_exchange(sample_history(), "nope")


class ReplayBeforeBlocked(unittest.TestCase):
    """The REPLAY-BEFORE-BLOCKED entry point: a write/state-confirmation-gated class MUST auto-attempt
    a benign captured-session replay before it may mark a finding `blocked: needs-browser/server-action/
    OOB`. Pins the trichotomy (unavailable=licenses blocked / not-confirmed=stays a candidate /
    confirmed=emit), the benign marker-landing + false-positive guard, and the exactly-one-tamper rule."""

    MK = "rs-canary-7a1f"

    def setUp(self):
        self.hist = sample_history()

    def test_unavailable_when_no_captured_session(self):
        # None, empty history, empty exchanges, and a GET-only history all => UNAVAILABLE (the ONLY
        # state that licenses `blocked`), with the specific missing item named.
        get_only = {"exchanges": [self.hist["exchanges"][1]]}
        for empty in (None, {}, {"exchanges": []}, get_only):
            r = rsa.confirm_via_captured_session(
                empty, inject=("displayName", self.MK), readback={"before": "", "after": ""})
            self.assertEqual(r.verdict, rsa.UNAVAILABLE)
            self.assertFalse(r.confirmed)
            self.assertEqual(r.missing, "captured-session")

    def test_confirmed_when_benign_marker_lands(self):
        r = rsa.confirm_via_captured_session(
            self.hist, inject=("displayName", self.MK),
            readback={"before": "<p>profile</p>", "after": f"<p>profile {self.MK}</p>"})
        self.assertEqual(r.verdict, rsa.CONFIRMED)
        self.assertTrue(r.confirmed)
        # the benign replay carried the marker AND left the bound-state part byte-intact
        self.assertIn(self.MK, r.replay_body)
        self.assertIn("$ACTION_REF_0_bound_state_blob", r.replay_body)

    def test_not_confirmed_marker_absent_stays_candidate(self):
        r = rsa.confirm_via_captured_session(
            self.hist, inject=("displayName", self.MK),
            readback={"before": "<p>x</p>", "after": "<p>x</p>"})
        self.assertEqual(r.verdict, rsa.NOT_CONFIRMED)
        self.assertFalse(r.confirmed)

    def test_false_positive_guard_preexisting_marker(self):
        # a marker already present BEFORE the replay is NOT a confirmation
        r = rsa.confirm_via_captured_session(
            self.hist, inject=("displayName", self.MK),
            readback={"before": f"old {self.MK}", "after": f"old {self.MK}"})
        self.assertEqual(r.verdict, rsa.NOT_CONFIRMED)

    def test_id_swap_confirmed_by_state_differential(self):
        r = rsa.confirm_via_captured_session(
            self.hist, id_swap=("userId", "1002"),
            readback={"before": "owner=A total=10", "after": "owner=B total=99"})
        self.assertEqual(r.verdict, rsa.CONFIRMED)
        self.assertIn('name="userId"' + CRLF + CRLF + "1002" + CRLF, r.replay_body)

    def test_end_to_end_via_fake_transport(self):
        # a benign in-memory transport that stores the injected marker and echoes it on readback
        mk = self.MK

        def storing(action, payload):
            storing.state = f"<render>{mk}</render>" if (
                action == "replay" and mk in (payload or "")) else getattr(storing, "state", "<empty>")
            return storing.state

        r = rsa.confirm_via_captured_session(
            self.hist, inject=("displayName", mk), transport=storing, readback_probe="/profile")
        self.assertEqual(r.verdict, rsa.CONFIRMED)

        def dropping(action, payload):
            return "<empty>"  # output-sanitized: marker never lands

        r = rsa.confirm_via_captured_session(
            self.hist, inject=("displayName", mk), transport=dropping, readback_probe="/profile")
        self.assertEqual(r.verdict, rsa.NOT_CONFIRMED)

    def test_misuse_guards_raise(self):
        with self.assertRaises(ValueError):  # both tampers
            rsa.confirm_via_captured_session(
                self.hist, inject=("displayName", self.MK), id_swap=("userId", "1"),
                readback={"before": "", "after": ""})
        with self.assertRaises(ValueError):  # neither tamper
            rsa.confirm_via_captured_session(self.hist, readback={"before": "", "after": ""})
        with self.assertRaises(ValueError):  # empty benign marker
            rsa.confirm_via_captured_session(
                self.hist, inject=("displayName", ""), readback={"before": "", "after": ""})
        with self.assertRaises(ValueError):  # no observation channel
            rsa.confirm_via_captured_session(self.hist, inject=("displayName", self.MK))

    def test_verdict_is_json_serializable(self):
        import json
        r = rsa.confirm_via_captured_session(
            self.hist, inject=("displayName", self.MK), readback={"before": "", "after": self.MK})
        self.assertTrue(json.dumps(r.to_dict()))


class ConfirmCLI(unittest.TestCase):
    """The `--confirm` CLI gate returns the documented exit codes (0=confirmed, 3=not-confirmed,
    4=unavailable) so an executor's bash step can branch on the replay verdict."""

    def _run(self, argv):
        import contextlib, io
        with contextlib.redirect_stdout(io.StringIO()):
            return rsa._main(argv)

    def _hist_file(self, payload=None):
        import json, tempfile
        fd = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8")
        json.dump(sample_history() if payload is None else payload, fd)
        fd.close()
        return fd.name

    def test_confirm_exit_codes(self):
        import os
        path = self._hist_file()
        try:
            self.assertEqual(0, self._run(
                [path, "--confirm", "--inject", "displayName=mk", "--before", "p", "--after", "p mk"]))
            self.assertEqual(3, self._run(
                [path, "--confirm", "--inject", "displayName=mk", "--before", "p", "--after", "p"]))
            self.assertEqual(0, self._run(
                [path, "--confirm", "--swap", "userId=1002", "--before", "A", "--after", "B"]))
        finally:
            os.unlink(path)

    def test_confirm_unavailable_exit_code(self):
        import os
        path = self._hist_file({"exchanges": []})
        try:
            self.assertEqual(4, self._run(
                [path, "--confirm", "--swap", "userId=1", "--before", "A", "--after", "B"]))
        finally:
            os.unlink(path)


class SelfTest(unittest.TestCase):
    def test_module_selftest_passes(self):
        rsa.selftest()  # raises on failure


if __name__ == "__main__":
    unittest.main()
