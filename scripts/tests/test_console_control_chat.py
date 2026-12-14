#!/usr/bin/env python3
"""Tests for the governed operator<->engine CHAT backend (scripts/console_control.py + scripts/console.py).

A chat message is a conversational wrapper over a steer: the control plane persists the operator row to
runtime/chat.jsonl, then issues the SAME governed steer `_steer` does (it adds NO execution authority —
approvals stay the sole gate). These exercise, with no socket:
  * `_chat`           — the operator row is appended to chat.jsonl (persist-before-return, no optimistic
                        echo) AND the `redstrike steer` CLI is shelled with the free text AFTER `--`;
                        empty text is 400 with no persist/no shell; an unknown kind clamps to "note".
  * `_api_get` wiring — the chat_stream verb calls `_stream_jsonl` on chat.jsonl with from_marker=False +
                        close_when_idle=False, while the run-stream verb keeps today's defaults.
  * `_stream_jsonl`   — from_marker gates the marker-vs-whole-tail replay; close_when_idle gates the
                        run-liveness auto-close (off => follow to the deadline even with no live run).
  * console.py        — runtime/chat.jsonl is served as a raw contained-file passthrough (like error.log),
                        so the read-only viewer can render a static transcript.
The redstrike CLI is stubbed so nothing is actually dispatched; we assert the plane's own wiring.
"""
import io
import json
import pathlib
import sys
import tempfile
import unittest
from http import HTTPStatus

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
sys.path.insert(0, str(SCRIPTS))

import console  # noqa: E402
import console_control as cc  # noqa: E402


class _FakeProc:
    def __init__(self, rc=0, stdout="", stderr=""):
        self.returncode = rc
        self.stdout = stdout
        self.stderr = stderr
        self.pid = 4242

    def poll(self):
        return None


def _instance(target, token="tok"):
    cls = cc.make_control_handler(pathlib.Path(target), token)
    inst = cls.__new__(cls)
    inst._captured = []
    inst._json = lambda status, obj: inst._captured.append((status, obj))  # type: ignore[attr-defined]
    return inst


def _chat_rows(eng: pathlib.Path):
    path = eng / "runtime" / "chat.jsonl"
    if not path.is_file():
        return []
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]


class TestChatRoute(unittest.TestCase):
    def tearDown(self):
        cc._RUNS.clear()
        cc._ENDED.clear()

    def _patch_cli(self, rc=0):
        calls = []

        def fake(args, *, capture=True, background=False):
            calls.append(list(args))
            return _FakeProc(rc=rc, stdout="steering recorded")

        return fake, calls

    def test_chat_persists_operator_row_and_shells_steer(self):
        with tempfile.TemporaryDirectory() as d:
            target = pathlib.Path(d)
            eng = target / "acme"
            fake, calls = self._patch_cli()
            orig, cc._run_cli = cc._run_cli, fake
            try:
                inst = _instance(target)
                inst._chat("acme", eng, {"text": "focus the admin API", "kind": "focus"})
            finally:
                cc._run_cli = orig
            # (a) the operator row is persisted to runtime/chat.jsonl in the exact contract shape
            rows = _chat_rows(eng)
            self.assertEqual(len(rows), 1)
            row = rows[0]
            self.assertEqual(row["role"], "operator")
            self.assertEqual(row["kind"], "message")
            self.assertEqual(row["text"], "focus the admin API")
            self.assertEqual(row["meta"], {"steer_kind": "focus"})
            self.assertTrue(row["ts"].endswith("Z"))   # ISO8601 Z per the chat.jsonl contract
            # (b) the governed steer is shelled identically to _steer (text AFTER `--`, no shell)
            self.assertEqual(len(calls), 1)
            argv = calls[0]
            self.assertEqual(argv[0], "steer")
            self.assertEqual(argv[1], str(eng))
            self.assertEqual(argv[argv.index("--kind") + 1], "focus")
            self.assertIn("--", argv)
            self.assertEqual(argv[-1], "focus the admin API")
            self.assertGreater(argv.index("--"), argv.index("--kind"))
            # the CliResult-shaped response mirrors _steer
            status, body = inst._captured[-1]
            self.assertEqual(status, HTTPStatus.OK)
            self.assertTrue(body["ok"])
            self.assertEqual(body["kind"], "focus")

    def test_empty_text_is_400_without_persist_or_shell(self):
        with tempfile.TemporaryDirectory() as d:
            target = pathlib.Path(d)
            eng = target / "acme"
            fake, calls = self._patch_cli()
            orig, cc._run_cli = cc._run_cli, fake
            try:
                inst = _instance(target)
                inst._chat("acme", eng, {"text": "   ", "kind": "focus"})
            finally:
                cc._run_cli = orig
            status, body = inst._captured[-1]
            self.assertEqual(status, HTTPStatus.BAD_REQUEST)
            self.assertFalse(body["ok"])
            self.assertEqual(calls, [])                 # never shelled
            self.assertEqual(_chat_rows(eng), [])       # never persisted (no optimistic echo)
            self.assertFalse((eng / "runtime" / "chat.jsonl").exists())

    def test_unknown_kind_clamped_to_note_in_row_and_steer(self):
        with tempfile.TemporaryDirectory() as d:
            target = pathlib.Path(d)
            eng = target / "acme"
            fake, calls = self._patch_cli()
            orig, cc._run_cli = cc._run_cli, fake
            try:
                inst = _instance(target)
                inst._chat("acme", eng, {"text": "hi", "kind": "bogus"})
            finally:
                cc._run_cli = orig
            self.assertEqual(_chat_rows(eng)[0]["meta"]["steer_kind"], "note")
            self.assertEqual(calls[0][calls[0].index("--kind") + 1], "note")
            self.assertEqual(inst._captured[-1][1]["kind"], "note")

    def test_default_kind_is_note(self):
        with tempfile.TemporaryDirectory() as d:
            target = pathlib.Path(d)
            eng = target / "acme"
            fake, calls = self._patch_cli()
            orig, cc._run_cli = cc._run_cli, fake
            try:
                inst = _instance(target)
                inst._chat("acme", eng, {"text": "a plain note"})   # no kind
            finally:
                cc._run_cli = orig
            self.assertEqual(_chat_rows(eng)[0]["meta"]["steer_kind"], "note")

    def test_operator_row_persists_even_when_steer_fails(self):
        # persist-before-return: a non-zero steer still leaves the operator message on the transcript
        with tempfile.TemporaryDirectory() as d:
            target = pathlib.Path(d)
            eng = target / "acme"
            fake, calls = self._patch_cli(rc=1)
            orig, cc._run_cli = cc._run_cli, fake
            try:
                inst = _instance(target)
                inst._chat("acme", eng, {"text": "still recorded", "kind": "note"})
            finally:
                cc._run_cli = orig
            status, body = inst._captured[-1]
            self.assertEqual(status, HTTPStatus.BAD_REQUEST)
            self.assertFalse(body["ok"])
            self.assertEqual(len(_chat_rows(eng)), 1)   # the operator row was persisted first


def _make_engagement(target: pathlib.Path, eid: str) -> pathlib.Path:
    eng = target / eid
    (eng / "runtime").mkdir(parents=True)
    (eng / "scope.yaml").write_text("x\n", encoding="utf-8")   # makes it discoverable
    return eng


class TestChatStreamWiring(unittest.TestCase):
    def tearDown(self):
        cc._RUNS.clear()
        cc._ENDED.clear()

    def _capture_stream(self, inst):
        seen = {}

        def fake_stream(path, **kw):
            seen["path"] = path
            seen["kw"] = kw
        inst._stream_jsonl = fake_stream  # type: ignore[attr-defined]
        return seen

    def test_chat_stream_verb_replays_whole_tail_and_follows_to_deadline(self):
        with tempfile.TemporaryDirectory() as d:
            target = pathlib.Path(d)
            eng = _make_engagement(target, "acme")
            inst = _instance(target)
            seen = self._capture_stream(inst)
            inst._api_get("/api/engagements/acme/chat_stream")
            self.assertEqual(seen["path"], eng / "runtime" / "chat.jsonl")
            self.assertFalse(seen["kw"]["from_marker"])       # transcript has no run-boundary markers
            self.assertFalse(seen["kw"]["close_when_idle"])   # follow before a launch / after a run ends
            self.assertEqual(seen["kw"].get("eid"), "acme")

    def test_run_stream_verb_keeps_defaults(self):
        with tempfile.TemporaryDirectory() as d:
            target = pathlib.Path(d)
            eng = _make_engagement(target, "acme")
            inst = _instance(target)
            seen = self._capture_stream(inst)
            inst._api_get("/api/engagements/acme/stream")
            self.assertEqual(seen["path"], eng / "runtime" / "autorun.jsonl")
            # the run stream preserves today's behavior — the new params are left at their defaults
            self.assertNotIn("from_marker", seen["kw"])
            self.assertNotIn("close_when_idle", seen["kw"])


class _Clock:
    """A virtual clock so the SSE follow-loop is deterministic + instant (no real sleeping)."""
    def __init__(self, start=1000.0):
        self.t = start
        self.sleeps = 0

    def time(self):
        return self.t

    def sleep(self, s):
        self.sleeps += 1
        self.t += s


def _stream_to_buffer(inst, path, **kw):
    """Drive `_stream_jsonl` with a capturing wfile + no-op header methods; return the raw bytes."""
    buf = io.BytesIO()
    inst.wfile = buf
    inst.send_response = lambda *a, **k: None
    inst.send_header = lambda *a, **k: None
    inst.end_headers = lambda *a, **k: None
    inst._stream_jsonl(path, **kw)
    return buf.getvalue()


class TestStreamJsonlParams(unittest.TestCase):
    def tearDown(self):
        cc._RUNS.clear()
        cc._ENDED.clear()

    def _write(self, d, body):
        p = pathlib.Path(d) / "log.jsonl"
        p.write_text(body, encoding="utf-8")
        return p

    def test_from_marker_true_replays_only_current_run(self):
        with tempfile.TemporaryDirectory() as d:
            p = self._write(d, "# boundary one\nalpha\n# boundary two\nbravo\ncharlie\n")
            inst = _instance(d)
            out = _stream_to_buffer(inst, p, max_seconds=0, from_marker=True).decode("utf-8")
            self.assertIn("bravo", out)
            self.assertIn("charlie", out)
            self.assertIn("# boundary two", out)
            self.assertNotIn("alpha", out)            # before the last marker — not replayed
            self.assertNotIn("# boundary one", out)

    def test_from_marker_false_replays_whole_tail(self):
        with tempfile.TemporaryDirectory() as d:
            p = self._write(d, "# boundary one\nalpha\n# boundary two\nbravo\ncharlie\n")
            inst = _instance(d)
            out = _stream_to_buffer(inst, p, max_seconds=0, from_marker=False).decode("utf-8")
            # a transcript has no run boundaries — every line (incl. pre-marker ones) is replayed
            self.assertIn("alpha", out)
            self.assertIn("# boundary one", out)
            self.assertIn("bravo", out)
            self.assertIn("charlie", out)

    def test_close_when_idle_true_closes_early_when_run_not_live(self):
        with tempfile.TemporaryDirectory() as d:
            p = self._write(d, "line\n")
            inst = _instance(d)
            clock = _Clock()
            orig, cc.time = cc.time, clock
            try:
                # eid set but absent from _RUNS => _run_live() False => the auto-close fires
                _stream_to_buffer(inst, p, eid="ghost", max_seconds=50,
                                  from_marker=False, close_when_idle=True)
            finally:
                cc.time = orig
            elapsed = clock.t - 1000.0
            self.assertGreaterEqual(elapsed, 2.0)     # waited the short grace
            self.assertLess(elapsed, 10.0)            # then closed, well before the 50s deadline

    def test_close_when_idle_false_follows_until_deadline(self):
        with tempfile.TemporaryDirectory() as d:
            p = self._write(d, "line\n")
            inst = _instance(d)
            clock = _Clock()
            orig, cc.time = cc.time, clock
            try:
                # same not-live run, but close_when_idle=False => it never checks liveness; it tails
                # to the deadline (operators chat before a launch / after a run ends, with no live pid)
                _stream_to_buffer(inst, p, eid="ghost", max_seconds=5,
                                  from_marker=False, close_when_idle=False)
            finally:
                cc.time = orig
            self.assertGreaterEqual(clock.t - 1000.0, 5.0)   # reached the full deadline, no early close


class TestConsoleChatPassthrough(unittest.TestCase):
    def _resolve_fn(self, target):
        """Pull the dynamic-route `resolve` closure out of the read-only console handler."""
        Handler = console.make_handler(pathlib.Path(target))
        freevars = Handler._serve_dynamic.__code__.co_freevars
        idx = freevars.index("resolve")
        return Handler._serve_dynamic.__closure__[idx].cell_contents

    def test_chat_jsonl_served_as_contained_file(self):
        with tempfile.TemporaryDirectory() as d:
            target = pathlib.Path(d)
            eng = _make_engagement(target, "acme")
            chat = eng / "runtime" / "chat.jsonl"
            chat.write_text('{"ts":"t","role":"operator","kind":"message","text":"hi","meta":{}}\n',
                            encoding="utf-8")
            resolve = self._resolve_fn(target)
            r = resolve("/e/acme/runtime/chat.jsonl")
            self.assertIsNotNone(r)
            self.assertEqual(r[0], "file")
            self.assertEqual(r[1], chat.resolve())
            self.assertEqual(r[2], "text/plain; charset=utf-8")

    def test_absent_chat_jsonl_is_none(self):
        with tempfile.TemporaryDirectory() as d:
            target = pathlib.Path(d)
            _make_engagement(target, "acme")   # no chat.jsonl written
            resolve = self._resolve_fn(target)
            self.assertIsNone(resolve("/e/acme/runtime/chat.jsonl"))

    def test_contained_file_refuses_traversal_for_chat(self):
        with tempfile.TemporaryDirectory() as d:
            parent = pathlib.Path(d)
            eng = parent / "eng"
            (eng / "runtime").mkdir(parents=True)
            (parent / "secret.txt").write_text("top secret", encoding="utf-8")
            # the containment check the passthrough relies on refuses an escape
            self.assertIsNone(console._contained_file(eng, "../secret.txt"))


if __name__ == "__main__":
    unittest.main()
