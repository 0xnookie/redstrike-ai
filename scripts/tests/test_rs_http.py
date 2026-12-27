#!/usr/bin/env python3
"""
Unit tests for scripts/rs_http.py -- the engagement-aware HTTP primitive.

Guarantees under test (the three the task pins, plus the scope.yaml loader + matcher):
  * the rate cap really throttles (a full 1s window forces a positive sleep);
  * an out-of-scope / unknown host is REFUSED (ScopeError, nothing hits the wire);
  * Authorization / Cookie / token secrets are REDACTED in runtime/http_log.jsonl.

No test makes a real network call: `request()` is driven with a STUB opener (and, where it
matters, an injected clock/sleeper), so the wire is never touched. Exercised against TEMP
engagement fixtures only. Stdlib only, runnable as `python test_rs_http.py` (the CI convention).
"""
import http.server
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import threading
import time
import unittest

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
sys.path.insert(0, str(SCRIPTS))

import rs_http  # noqa: E402


SCOPE = {
    "in_scope": {"domains": ["*.example.com", "api.example.com"], "cidrs": ["203.0.113.0/24"],
                 "urls": ["https://portal.acme.io/login"]},
    "out_of_scope": {"domains": ["admin.example.com"], "cidrs": ["203.0.113.200/29"]},
    "rules": {"rate_limit_rps": 5},
}


class _FakeHeaders:
    def __init__(self, d):
        self._d = d

    def items(self):
        return self._d.items()


class _FakeResp:
    """Stands in for a urllib response object (status / headers / read)."""
    def __init__(self, status=200, headers=None, body=b"ok"):
        self.status = status
        self.headers = _FakeHeaders(headers or {"Content-Type": "text/plain"})
        self._body = body

    def getcode(self):
        return self.status

    def read(self):
        return self._body


class _FakeOpener:
    """Records the requests it is handed; never touches the network."""
    def __init__(self, resp=None):
        self.resp = resp or _FakeResp()
        self.calls = []

    def open(self, req, timeout=None):
        self.calls.append(req)
        return self.resp


def _eng():
    tmp = tempfile.TemporaryDirectory()
    return tmp, pathlib.Path(tmp.name)


class TestThrottle(unittest.TestCase):
    """The rate cap is a real client-side throttle (pure function, proven with no clock/network)."""

    def test_full_window_forces_positive_sleep(self):
        # 5 requests already inside the 1s window at rps=5 -> the 6th must WAIT for the oldest to age out.
        sleep, ts = rs_http._throttle_sleep([0.1, 0.3, 0.5, 0.7, 0.9], 5, 1.0)
        self.assertGreater(sleep, 0.0)
        self.assertTrue(ts)

    def test_empty_window_no_sleep(self):
        sleep, ts = rs_http._throttle_sleep([], 5, 1.0)
        self.assertEqual(sleep, 0.0)
        self.assertIn(1.0, ts)

    def test_request_throttles_via_injected_sleeper(self):
        """request() must actually CALL the throttle: a pre-seeded full window makes it sleep."""
        tmp, eng = _eng()
        self.addCleanup(tmp.cleanup)
        (eng / "runtime").mkdir()
        (eng / "runtime" / rs_http.RATE_STATE_NAME).write_text(
            json.dumps({"ts": [9.5, 9.6, 9.7, 9.8, 9.9]}), encoding="utf-8")
        slept = []
        rs_http.request("GET", "https://app.example.com/x", engagement=eng, scope=SCOPE,
                        opener=_FakeOpener(), clock=lambda: 10.0, sleeper=slept.append)
        self.assertTrue(slept and slept[0] > 0, "a full window at request time must sleep")

    def test_resolve_rps_default_and_clamp(self):
        self.assertEqual(rs_http.resolve_rps({"rules": {}}), rs_http.DEFAULT_RPS)
        self.assertEqual(rs_http.resolve_rps(SCOPE), 5.0)
        self.assertEqual(rs_http.resolve_rps(SCOPE, max_rps=2), 2.0)   # clamp below scope


class TestGlobalSlotReservation(unittest.TestCase):
    """The throttle is a GLOBAL slot reserver: chaining reservations the way K concurrent processes
    would (each reserving under the lock, then persisting its slot BEFORE sleeping) keeps the SUM of
    all processes' rate <= the cap — at most `rps` sends in any window (pure, no clock/network)."""

    def _chain(self, rps, arrivals, window=None):
        window = rs_http.RATE_WINDOW_SEC if window is None else window
        state, sends = [], []
        for now in arrivals:
            sl, state = rs_http._throttle_sleep(list(state), rps, now, window)
            sends.append(now + sl)           # the reserved send time this "process" will sleep until
        return sorted(sends)

    def test_concurrent_arrivals_never_exceed_cap(self):
        rps, window = 3, rs_http.RATE_WINDOW_SEC
        sends = self._chain(rps, [0.0] * 9)  # 9 processes all arriving at once, cap 3/s
        # any rps+1 consecutive reserved sends must span at least one window
        for i in range(len(sends) - rps):
            self.assertGreaterEqual(sends[i + rps] - sends[i], window - 1e-9)
        # an initial burst of exactly `rps` is allowed, then the rest is spaced out
        self.assertEqual(sends[:rps], [0.0] * rps)
        self.assertGreaterEqual(sends[-1], 2 * window - 1e-9)

    def test_future_reservations_constrain_later_processes(self):
        # a process arriving mid-window must schedule AFTER the slots already reserved by its peers,
        # not fire immediately off its own empty view — that is the per-process blind spot the fix closes.
        rps = 2
        sl, state = rs_http._throttle_sleep([], rps, 0.0)
        self.assertEqual(sl, 0.0)
        sl, state = rs_http._throttle_sleep(list(state), rps, 0.0)   # 2nd — still inside the burst
        self.assertEqual(sl, 0.0)
        sl, state = rs_http._throttle_sleep(list(state), rps, 0.0)   # 3rd — burst spent, must wait
        self.assertGreater(sl, 0.0)

    def test_unlimited_when_rps_zero(self):
        sl, state = rs_http._throttle_sleep([1.0, 2.0], 0, 3.0)
        self.assertEqual(sl, 0.0)

    def test_state_is_bounded(self):
        state = []
        for i in range(rs_http.RATE_MAX_KEEP * 2):
            _, state = rs_http._throttle_sleep(list(state), 1000, float(i) / 1000.0)
        self.assertLessEqual(len(state), rs_http.RATE_MAX_KEEP)


class TestRateLock(unittest.TestCase):
    """The cross-process file lock serialises the shared-window read-modify-write (POSIX + Windows)."""

    def test_acquire_release_and_mutual_exclusion(self):
        tmp, eng = _eng()
        self.addCleanup(tmp.cleanup)
        a = rs_http._RateLock(eng)
        self.assertTrue(a.acquire())
        self.assertTrue(a.path.is_file(), "the lock file is held")
        b = rs_http._RateLock(eng, timeout=0.2)
        self.assertFalse(b.acquire(), "a second holder cannot acquire while the first holds it")
        a.release()
        self.assertFalse(a.path.exists(), "release removes the lock file")
        self.assertTrue(b.acquire(), "the lock is acquirable once freed")
        b.release()

    def test_stale_lock_is_stolen(self):
        tmp, eng = _eng()
        self.addCleanup(tmp.cleanup)
        a = rs_http._RateLock(eng)
        self.assertTrue(a.acquire())      # leave it "held" but make it look stale
        import os
        old = time.time() - 60
        os.utime(a.path, (old, old))
        b = rs_http._RateLock(eng, timeout=0.5, stale=1.0)
        self.assertTrue(b.acquire(), "a lock older than `stale` must be stealable (crashed holder)")
        b.release()


class _RecordingHandler(http.server.BaseHTTPRequestHandler):
    arrivals: list = []
    _lock = threading.Lock()

    def do_GET(self):               # noqa: N802
        with _RecordingHandler._lock:
            _RecordingHandler.arrivals.append(time.monotonic())
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *a):      # silence the server log
        return


class TestConcurrentProcessesRespectGlobalCap(unittest.TestCase):
    """The fix, end-to-end: spawn K CONCURRENT rs_http CLI invocations sharing one engagement and
    assert the COMBINED request rate they land on a loopback server stays <= the scope cap. A broken
    per-process throttle lets all K fire at once (K x the cap) — the estate-wide WAF-ban risk."""

    def test_six_concurrent_invocations_stay_under_cap(self):
        rps, K, window = 2, 6, rs_http.RATE_WINDOW_SEC
        _RecordingHandler.arrivals = []
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RecordingHandler)
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            tmp, eng = _eng()
            self.addCleanup(tmp.cleanup)
            (eng / "runtime").mkdir()
            (eng / "runtime" / "scope.json").write_text(
                json.dumps({"in_scope": {}, "out_of_scope": {}, "rules": {"rate_limit_rps": rps}}),
                encoding="utf-8")
            url = f"http://127.0.0.1:{port}/"
            # launch all K at once (non-blocking) so they genuinely contend for the shared window
            procs = [subprocess.Popen(
                [sys.executable, str(SCRIPTS / "rs_http.py"), "--engagement", str(eng), "GET", url],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) for _ in range(K)]
            for p in procs:
                self.assertEqual(p.wait(timeout=90), 0)
        finally:
            srv.shutdown()
            srv.server_close()
            th.join(timeout=5)

        arrivals = sorted(_RecordingHandler.arrivals)
        self.assertEqual(len(arrivals), K, "every invocation should have reached the server once")
        span = arrivals[-1] - arrivals[0]
        # K=6 single-request processes at 2 rps must spread across ~3 windows (~2s). An unlocked /
        # per-process throttle would fire all 6 together (span ~0). 1.0s is well clear of that floor.
        self.assertGreaterEqual(
            span, 1.0, f"concurrent invocations were not throttled globally (span={span:.3f}s)")
        # The reserver schedules up to `rps` sends per ALIGNED window (an initial burst of `rps`, then one
        # slot per window). The test counts a SLIDING window over real ARRIVALS: a reservation can only fire
        # at-or-after its slot (it sleeps until send_at), so under scheduling jitter on a loaded runner a late
        # slot bunches toward the NEXT group — never earlier — and a sliding window can straddle at most two
        # adjacent groups, i.e. 2*rps. More than that would mean the per-process throttle isn't sharing the
        # global budget — a case the span>=1.0s assertion above already fails hard (a broken throttle fires
        # all K at once: span~0 AND worst==K).
        worst = max(sum(1 for b in arrivals if a <= b < a + window) for a in arrivals)
        self.assertLessEqual(
            worst, 2 * rps, f"a {window}s window held {worst} requests (cap {rps}) — aggregate over 2x cap")


class TestScopeRefusal(unittest.TestCase):
    """An out-of-scope / unknown host is a hard stop — ScopeError, and the opener is never called."""

    def test_out_of_scope_domain_refused(self):
        tmp, eng = _eng()
        self.addCleanup(tmp.cleanup)
        op = _FakeOpener()
        with self.assertRaises(rs_http.ScopeError):
            rs_http.request("GET", "https://admin.example.com/secret", engagement=eng, scope=SCOPE, opener=op)
        self.assertEqual(op.calls, [], "refused request must not reach the opener")

    def test_unknown_host_refused(self):
        tmp, eng = _eng()
        self.addCleanup(tmp.cleanup)
        with self.assertRaises(rs_http.ScopeError):
            rs_http.request("GET", "https://evil.com/", engagement=eng, scope=SCOPE, opener=_FakeOpener())

    def test_out_of_scope_cidr_refused(self):
        tmp, eng = _eng()
        self.addCleanup(tmp.cleanup)
        with self.assertRaises(rs_http.ScopeError):
            rs_http.request("GET", "http://203.0.113.201/", engagement=eng, scope=SCOPE, opener=_FakeOpener())

    def test_in_scope_allowed(self):
        tmp, eng = _eng()
        self.addCleanup(tmp.cleanup)
        op = _FakeOpener(_FakeResp(status=200, body=b"hello"))
        r = rs_http.request("GET", "https://app.example.com/x", engagement=eng, scope=SCOPE, opener=op)
        self.assertEqual(r.status, 200)
        self.assertEqual(r.body, b"hello")
        self.assertEqual(len(op.calls), 1)

    def test_url_host_counts_as_in_scope(self):
        tmp, eng = _eng()
        self.addCleanup(tmp.cleanup)
        r = rs_http.request("GET", "https://portal.acme.io/login", engagement=eng, scope=SCOPE,
                            opener=_FakeOpener())
        self.assertEqual(r.status, 200)


class TestRedaction(unittest.TestCase):
    """Authorization / Cookie / token secrets are redacted in the JSONL log (never written raw)."""

    def test_secrets_redacted_in_log(self):
        tmp, eng = _eng()
        self.addCleanup(tmp.cleanup)
        rs_http.request(
            "GET", "https://app.example.com/me?token=SUPERSECRET&page=2", engagement=eng, scope=SCOPE,
            headers={"Authorization": "Bearer AAABBBCCC", "Cookie": "session=DEADBEEF", "Accept": "*/*"},
            opener=_FakeOpener())
        log = (eng / "runtime" / rs_http.LOG_NAME).read_text(encoding="utf-8")
        # the raw secrets must NOT appear anywhere in the log
        for secret in ("AAABBBCCC", "DEADBEEF", "SUPERSECRET"):
            self.assertNotIn(secret, log)
        self.assertIn(rs_http.REDACTED, log)
        rec = json.loads(log.splitlines()[-1])
        self.assertEqual(rec["request_headers"]["Authorization"], rs_http.REDACTED)
        self.assertEqual(rec["request_headers"]["Cookie"], rs_http.REDACTED)
        self.assertEqual(rec["request_headers"]["Accept"], "*/*")   # a non-secret header is preserved
        self.assertIn("token=" + rs_http.REDACTED, rec["url"])
        self.assertIn("page=2", rec["url"])                          # a non-secret param is preserved
        # the record carries the pinned shape
        for k in ("ts", "method", "url", "host", "status", "elapsed_ms", "resp_bytes", "rung"):
            self.assertIn(k, rec)

    def test_redact_helpers(self):
        self.assertEqual(rs_http.redact_headers({"authorization": "x"})["authorization"], rs_http.REDACTED)
        self.assertNotIn("SECR3T", rs_http.redact_url("https://app.example.com/c?api_key=SECR3T&q=1"))
        self.assertIn("q=1", rs_http.redact_url("https://app.example.com/c?api_key=SECR3T&q=1"))


class TestWriteGate(unittest.TestCase):
    """The mechanical write-gate (RoE §2 / write-vs-probe.md): a MUTATING method needs a covering
    approval grant in runtime/approvals.json, OR a declared probe that cannot persist state. Reads are
    never gated; with no engagement context the gate is not applied; RS_WRITE_GATE=0 disables it."""

    URL = "https://app.example.com/api/comments"

    def _ctx_eng(self, grants=None):
        """A tempdir engagement WITH a runtime/ dir (so write-gate context is 'present'), optionally
        seeding runtime/approvals.json with a grants ledger."""
        tmp, eng = _eng()
        self.addCleanup(tmp.cleanup)
        (eng / "runtime").mkdir()
        if grants is not None:
            (eng / "runtime" / rs_http.APPROVALS_NAME).write_text(
                json.dumps({"grants": grants}), encoding="utf-8")
        return eng

    def test_mutating_no_approval_refused(self):
        eng = self._ctx_eng(grants=[])          # context present, empty ledger
        op = _FakeOpener()
        with self.assertRaises(rs_http.WriteGateError):
            rs_http.request("POST", self.URL, engagement=eng, scope=SCOPE, opener=op)
        self.assertEqual(op.calls, [], "a refused mutating request must not reach the opener")

    def test_mutating_no_approvals_file_refused(self):
        # context present (runtime/ exists) but NO approvals.json at all → still refused (fail-closed
        # inside an engagement: a write with no recorded grant is refused).
        eng = self._ctx_eng(grants=None)
        with self.assertRaises(rs_http.WriteGateError):
            rs_http.request("DELETE", self.URL, engagement=eng, scope=SCOPE, opener=_FakeOpener())

    def test_covering_grant_allows(self):
        # D5(a): a covering production-write grant allows the write when it records a revert route
        # (cleanup_method) — the preferred, confirmable discipline.
        eng = self._ctx_eng(grants=[{
            "scope_granted": "POST a benign marker to app.example.com/api/comments",
            "granted_by": "Op <op@x>", "granted_at": "2026-01-01T00:00:00Z",
            "write_class": "production-write",
            "cleanup_method": "operator deletes the test comment via the admin UI"}])
        op = _FakeOpener(_FakeResp(status=201, body=b"created"))
        r = rs_http.request("POST", self.URL, engagement=eng, scope=SCOPE, opener=op)
        self.assertEqual(r.status, 201)
        self.assertEqual(len(op.calls), 1)
        rec = json.loads((eng / "runtime" / rs_http.LOG_NAME).read_text(encoding="utf-8").splitlines()[-1])
        self.assertEqual(rec["write_gate"], "approved")

    def test_production_write_without_revert_route_refused(self):
        # D5(a) HARD pre-write step: a covering production-write grant with NO delete_path/cleanup_method
        # and NO irreversible_ack is REFUSED (probe for a delete route first; prefer a readback).
        eng = self._ctx_eng(grants=[{
            "scope_granted": "POST a benign marker to app.example.com/api/comments",
            "granted_by": "Op", "granted_at": "2026-01-01T00:00:00Z",
            "write_class": "production-write"}])     # no revert route, no ack
        op = _FakeOpener()
        with self.assertRaises(rs_http.WriteGateError):
            rs_http.request("POST", self.URL, engagement=eng, scope=SCOPE, opener=op)
        self.assertEqual(op.calls, [], "a write-safety refusal must not reach the opener")

    def test_production_write_with_irreversible_ack_allows(self):
        # D5(a): explicit operator confirmation of the irreversibility unblocks the non-reversible write.
        eng = self._ctx_eng(grants=[{
            "scope_granted": "POST a benign marker to app.example.com/api/comments",
            "granted_by": "Op", "granted_at": "2026-01-01T00:00:00Z",
            "write_class": "production-write", "irreversible_ack": True}])
        r = rs_http.request("POST", self.URL, engagement=eng, scope=SCOPE, opener=_FakeOpener())
        self.assertEqual(r.status, 200)

    def test_write_safety_helper(self):
        ok, why = rs_http._grant_write_safety_ok({"write_class": "production-write"})
        self.assertFalse(ok)
        self.assertIn("delete route", why)
        self.assertTrue(rs_http._grant_write_safety_ok(
            {"write_class": "production-write", "cleanup_method": "admin UI"})[0])
        self.assertTrue(rs_http._grant_write_safety_ok(
            {"write_class": "production-write", "irreversible_ack": True})[0])

    def test_grant_for_other_endpoint_does_not_cover(self):
        # incident #1: a grant must not be stretched to an endpoint it never names.
        eng = self._ctx_eng(grants=[{
            "scope_granted": "POST to app.example.com/api/profile",
            "granted_by": "Op", "granted_at": "2026-01-01T00:00:00Z",
            "write_class": "production-write"}])
        with self.assertRaises(rs_http.WriteGateError):
            rs_http.request("POST", self.URL, engagement=eng, scope=SCOPE, opener=_FakeOpener())

    def test_parent_grant_covers_subresource(self):
        # a grant for the collection endpoint covers a dynamic sub-resource; a sibling tree does not.
        # (irreversible_ack keeps this test focused on PATH coverage, past the D5(a) write-safety check.)
        eng = self._ctx_eng(grants=[{
            "scope_granted": "DELETE a test record under app.example.com/api/comments",
            "granted_by": "Op", "granted_at": "2026-01-01T00:00:00Z", "write_class": "production-write",
            "irreversible_ack": True}])
        r = rs_http.request("DELETE", "https://app.example.com/api/comments/42",
                            engagement=eng, scope=SCOPE, opener=_FakeOpener())
        self.assertEqual(r.status, 200)
        with self.assertRaises(rs_http.WriteGateError):
            rs_http.request("DELETE", "https://app.example.com/api/profiles/42",
                            engagement=eng, scope=SCOPE, opener=_FakeOpener())

    def test_reversible_grant_without_delete_path_refused(self):
        eng = self._ctx_eng(grants=[{
            "scope_granted": "POST to app.example.com/api/comments",
            "granted_by": "Op", "granted_at": "2026-01-01T00:00:00Z",
            "write_class": "reversible-self-write"}])     # no delete_path
        with self.assertRaises(rs_http.WriteGateError):
            rs_http.request("POST", self.URL, engagement=eng, scope=SCOPE, opener=_FakeOpener())

    def test_reversible_grant_with_delete_path_allows(self):
        eng = self._ctx_eng(grants=[{
            "scope_granted": "POST to app.example.com/api/comments",
            "granted_by": "Op", "granted_at": "2026-01-01T00:00:00Z",
            "write_class": "reversible-self-write",
            "delete_path": "DELETE /api/comments/{id}"}])
        r = rs_http.request("POST", self.URL, engagement=eng, scope=SCOPE, opener=_FakeOpener())
        self.assertEqual(r.status, 200)

    def test_probe_with_basis_allowed_and_logged(self):
        eng = self._ctx_eng(grants=[])
        op = _FakeOpener()
        r = rs_http.request("POST", self.URL, engagement=eng, scope=SCOPE, opener=op,
                            probe=True, probe_basis="validation-failing-body")
        self.assertEqual(r.status, 200)
        self.assertEqual(len(op.calls), 1, "a declared probe reaches the wire")
        rec = json.loads((eng / "runtime" / rs_http.LOG_NAME).read_text(encoding="utf-8").splitlines()[-1])
        self.assertEqual(rec["write_gate"], "probe")
        self.assertTrue(rec["probe"])
        self.assertEqual(rec["probe_basis"], "validation-failing-body")

    def test_probe_without_valid_basis_refused(self):
        eng = self._ctx_eng(grants=[])
        with self.assertRaises(rs_http.WriteGateError):
            rs_http.request("POST", self.URL, engagement=eng, scope=SCOPE, opener=_FakeOpener(),
                            probe=True, probe_basis="not-a-real-basis")

    def test_get_never_gated_in_engagement_context(self):
        eng = self._ctx_eng(grants=[])          # context present, no grants — a GET still passes
        r = rs_http.request("GET", self.URL, engagement=eng, scope=SCOPE, opener=_FakeOpener())
        self.assertEqual(r.status, 200)

    def test_no_context_mutating_not_gated(self):
        # bare tempdir, NO runtime/ dir → no engagement/approvals context → mutating not gated
        # (never break the read-heavy existing call sites / unit tests that carry no grant ledger).
        tmp, eng = _eng()
        self.addCleanup(tmp.cleanup)
        r = rs_http.request("POST", self.URL, engagement=eng, scope=SCOPE, opener=_FakeOpener())
        self.assertEqual(r.status, 200)

    def test_env_switch_disables_gate(self):
        import os
        eng = self._ctx_eng(grants=[])
        os.environ[rs_http.WRITE_GATE_ENV] = "0"
        try:
            r = rs_http.request("POST", self.URL, engagement=eng, scope=SCOPE, opener=_FakeOpener())
            self.assertEqual(r.status, 200)
        finally:
            os.environ.pop(rs_http.WRITE_GATE_ENV, None)

    def _seed_scope(self, eng):
        (eng / "runtime" / "scope.json").write_text(json.dumps(SCOPE), encoding="utf-8")

    def test_cli_mutating_refused_exit_2(self):
        # end-to-end via the CLI: a POST with no covering grant exits 2 (refusal), opener untouched.
        eng = self._ctx_eng(grants=[])
        self._seed_scope(eng)
        r = subprocess.run(
            [sys.executable, str(SCRIPTS / "rs_http.py"), "--engagement", str(eng),
             "POST", self.URL, "--data", "x=1"],
            capture_output=True, text=True)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("no covering approval", r.stderr)

    def test_cli_probe_requires_basis(self):
        eng = self._ctx_eng(grants=[])
        self._seed_scope(eng)
        r = subprocess.run(
            [sys.executable, str(SCRIPTS / "rs_http.py"), "--engagement", str(eng),
             "POST", self.URL, "--probe"],
            capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("--probe-basis", r.stderr)


class TestEvidenceCapture(unittest.TestCase):
    """A self-captured HTTP exchange seals into the vault as a `request_response` artifact (NEVER a
    `tool_output`), with secrets redacted so a bespoke probe's capture counts as an INDEPENDENT artifact."""

    def _resp(self):
        return rs_http.Response(
            200, {"Set-Cookie": "sess=C00KIESECRET", "Content-Type": "text/plain"}, b"hello world",
            "https://app.example.com/me?token=T0PSECRET&p=1", 12.0,
            method="GET", request_headers={"Authorization": "Bearer AAABBBCCC", "Accept": "*/*"},
            request_body=None)

    def test_evidence_type_constant_is_request_response(self):
        self.assertEqual(rs_http.HTTP_EVIDENCE_TYPE, "request_response")

    def test_http_text_renders_redacted_exchange(self):
        txt = self._resp().http_text()
        for secret in ("T0PSECRET", "C00KIESECRET", "AAABBBCCC"):
            self.assertNotIn(secret, txt)
        self.assertIn(rs_http.REDACTED, txt)
        self.assertIn("GET /me", txt)
        self.assertIn("p=1", txt)                       # non-secret param preserved
        self.assertIn("Accept: */*", txt)               # non-secret header preserved
        self.assertIn("<<< RESPONSE >>>", txt)
        self.assertIn("hello world", txt)

    def test_capture_evidence_writes_request_response_artifact(self):
        tmp, eng = _eng()
        self.addCleanup(tmp.cleanup)
        ev = self._resp().capture_evidence(engagement=eng, finding_id="RS-2026-001")
        self.assertEqual(ev["type"], "request_response")  # the WHOLE point: not tool_output
        self.assertTrue(ev["ref"].startswith("evidence/"))
        self.assertEqual(len(ev["sha256"]), 64)
        saved = (eng / ev["ref"]).read_text(encoding="utf-8")
        self.assertNotIn("T0PSECRET", saved)              # secrets never reach disk
        self.assertIn(rs_http.REDACTED, saved)
        # the sha256 fingerprints the saved bytes
        import hashlib
        self.assertEqual(hashlib.sha256(saved.encode("utf-8")).hexdigest(), ev["sha256"])

    def test_capture_is_independent_evidence_type(self):
        # the captured artifact's type is one evidence_score counts as INDEPENDENT (not circular).
        sys.path.insert(0, str(SCRIPTS))
        import evidence_score as es
        self.assertIn(rs_http.HTTP_EVIDENCE_TYPE, es.INDEPENDENT_EVIDENCE_TYPES)

    def test_request_populates_capture_context(self):
        # request() records method/headers/body on the Response so http_text/capture_evidence work e2e.
        tmp, eng = _eng()
        self.addCleanup(tmp.cleanup)
        r = rs_http.request("GET", "https://app.example.com/x", engagement=eng, scope=SCOPE,
                            headers={"Authorization": "Bearer ZZZ"}, opener=_FakeOpener())
        self.assertEqual(r.method, "GET")
        self.assertIn("Authorization", r.request_headers)
        ev = r.capture_evidence(engagement=eng, finding_id="RS-2026-002")
        self.assertEqual(ev["type"], "request_response")
        self.assertNotIn("ZZZ", (eng / ev["ref"]).read_text(encoding="utf-8"))


class TestScopeLoading(unittest.TestCase):
    """load_scope reads the engagement's scope.yaml (stdlib mini-reader) and runtime/scope.json."""

    def test_loads_scope_yaml(self):
        tmp, eng = _eng()
        self.addCleanup(tmp.cleanup)
        (eng / "scope.yaml").write_text(
            "engagement: acme\n"
            "in_scope:\n"
            "  domains:\n"
            "    - \"*.example.com\"\n"
            "    - api.example.com\n"
            "  cidrs: []\n"
            "  urls: []\n"
            "out_of_scope:\n"
            "  domains:\n"
            "    - admin.example.com\n"
            "rules:\n"
            "  rate_limit_rps: 7\n", encoding="utf-8")
        scope = rs_http.load_scope(eng)
        self.assertIn("*.example.com", scope["in_scope"]["domains"])
        self.assertEqual(rs_http.resolve_rps(scope), 7.0)
        self.assertEqual(rs_http.classify("admin.example.com", scope), "out")
        self.assertEqual(rs_http.classify("app.example.com", scope), "in")

    def test_exact_in_scope_survives_covering_wildcard_exclude(self):
        # REGRESSION: a brief that lists exact in-scope hosts AND excludes the parent wildcard
        # (the "only these subdomains" idiom) must keep the listed hosts in scope — the old
        # blanket "excludes win" refused every explicitly in-scope target.
        scope = {
            "in_scope": {"domains": ["www.example.com", "api.example.com"], "cidrs": [], "urls": []},
            "out_of_scope": {"domains": ["*.example.com", "admin.example.com"], "cidrs": []},
            "rules": {"rate_limit_rps": 5},
        }
        self.assertEqual(rs_http.classify("www.example.com", scope), "in")
        self.assertEqual(rs_http.classify("api.example.com", scope), "in")
        self.assertEqual(rs_http.classify("admin.example.com", scope), "out")   # exact exclude wins
        self.assertEqual(rs_http.classify("tracker.example.com", scope), "out")  # unlisted -> wildcard
        self.assertTrue(rs_http.scope_verdict("https://www.example.com/x", scope)[0])

    def test_falls_back_to_scope_json(self):
        tmp, eng = _eng()
        self.addCleanup(tmp.cleanup)
        (eng / "runtime").mkdir()
        (eng / "runtime" / "scope.json").write_text(json.dumps(SCOPE), encoding="utf-8")
        scope = rs_http.load_scope(eng)
        self.assertEqual(rs_http.resolve_rps(scope), 5.0)

    def test_missing_scope_raises(self):
        tmp, eng = _eng()
        self.addCleanup(tmp.cleanup)
        with self.assertRaises(rs_http.ScopeError):
            rs_http.load_scope(eng)


class TestEgressBreaker(unittest.TestCase):
    """D3: the WAF-egress circuit breaker baselines a benign known-good path per host and HALTS all active
    sends estate-wide when a recon-200 path flips to 403/429 across >= N hosts — detection only, fail-safe,
    with a 2-host default (no single-path false trip), an env kill switch, and a cool-off auto-clear."""

    def _eng(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = pathlib.Path(tmp.name)
        (eng / "runtime").mkdir()
        return eng

    def test_pure_two_host_flip_trips(self):
        st = {"baseline": {}, "flips": [], "tripped": False}
        st, _ = rs_http.record_observation(st, "a.example.com", "/robots.txt", 200, 0.0, threshold=2)
        st, n1 = rs_http.record_observation(st, "a.example.com", "/robots.txt", 403, 1.0, threshold=2)
        self.assertFalse(n1)
        self.assertFalse(st["tripped"])
        st, _ = rs_http.record_observation(st, "b.example.com", "/", 200, 1.0, threshold=2)
        st, n2 = rs_http.record_observation(st, "b.example.com", "/", 429, 2.0, threshold=2)
        self.assertTrue(n2)
        self.assertTrue(st["tripped"])
        self.assertIn("egress likely banned", st["reason"])

    def test_single_host_does_not_trip(self):
        st = {"baseline": {}, "flips": [], "tripped": False}
        st, _ = rs_http.record_observation(st, "only.example.com", "/p", 200, 0.0, threshold=2)
        st, n1 = rs_http.record_observation(st, "only.example.com", "/p", 403, 1.0, threshold=2)
        st, n2 = rs_http.record_observation(st, "only.example.com", "/p", 403, 2.0, threshold=2)
        self.assertFalse(n1 or n2 or st["tripped"])

    def test_non_baselined_403_is_not_a_flip(self):
        st = {"baseline": {}, "flips": [], "tripped": False}
        st, n = rs_http.record_observation(st, "a", "/x", 403, 0.0, threshold=1)
        self.assertFalse(n)
        self.assertEqual(st["flips"], [])

    def test_breaker_active_cooloff_autoclear(self):
        tripped = {"tripped": True, "tripped_at": 100.0, "reason": "banned"}
        self.assertTrue(rs_http.breaker_active(tripped, 101.0, cooloff=900.0)[0])
        self.assertFalse(rs_http.breaker_active(tripped, 100.0 + 901.0, cooloff=900.0)[0])
        self.assertFalse(rs_http.breaker_active({"tripped": False}, 0.0)[0])

    def test_request_halts_when_tripped(self):
        eng = self._eng()
        rs_http._save_egress_state(eng, {"tripped": True, "tripped_at": 1000.0, "reason": "egress likely banned"})
        with self.assertRaises(rs_http.EgressBannedError):
            rs_http.request("GET", "https://app.example.com/x", engagement=eng, scope=SCOPE,
                            opener=_FakeOpener(), clock=lambda: 1001.0, sleeper=lambda _s: None)

    def test_request_observes_200_then_flip_trips_and_halts(self):
        """End-to-end via the stub opener: two hosts whose recon-200 path flips to 403 trips the breaker, and
        the NEXT send is halted — no network touched."""
        eng = self._eng()
        clock = {"t": 0.0}

        def _req(host, status):
            op = _FakeOpener(_FakeResp(status=status))
            return rs_http.request("GET", f"https://{host}/robots.txt", engagement=eng, scope=SCOPE,
                                   opener=op, clock=lambda: clock["t"], sleeper=lambda _s: None)

        _req("a.example.com", 200); clock["t"] = 1.0
        _req("a.example.com", 403); clock["t"] = 1.0
        _req("b.example.com", 200); clock["t"] = 2.0
        _req("b.example.com", 403)  # second host flips -> trip
        st = rs_http._load_egress_state(eng)
        self.assertTrue(st["tripped"])
        clock["t"] = 3.0
        with self.assertRaises(rs_http.EgressBannedError):
            _req("api.example.com", 200)

    def test_env_kill_switch_disables(self):
        import os
        eng = self._eng()
        rs_http._save_egress_state(eng, {"tripped": True, "tripped_at": 1.0, "reason": "x"})
        prev = os.environ.get(rs_http.EGRESS_BREAKER_ENV)
        os.environ[rs_http.EGRESS_BREAKER_ENV] = "0"
        try:
            # disabled -> egress_check is a no-op even with a tripped state
            rs_http.request("GET", "https://app.example.com/x", engagement=eng, scope=SCOPE,
                            opener=_FakeOpener(), clock=lambda: 2.0, sleeper=lambda _s: None)
        finally:
            if prev is None:
                os.environ.pop(rs_http.EGRESS_BREAKER_ENV, None)
            else:
                os.environ[rs_http.EGRESS_BREAKER_ENV] = prev

    def test_reset_clears_trip(self):
        eng = self._eng()
        rs_http._save_egress_state(eng, {"tripped": True, "tripped_at": 1.0, "reason": "x"})
        rs_http.reset_egress_breaker(eng)
        self.assertFalse(rs_http._load_egress_state(eng)["tripped"])

    def test_cli_egress_status_and_reset(self):
        eng = self._eng()
        rs_http._save_egress_state(eng, {"tripped": True, "tripped_at": time.time(), "reason": "banned"})
        r = subprocess.run([sys.executable, str(SCRIPTS / "rs_http.py"), "--engagement", str(eng),
                            "--egress-status"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("\"tripped\": true", r.stdout)
        r2 = subprocess.run([sys.executable, str(SCRIPTS / "rs_http.py"), "--engagement", str(eng),
                             "--reset-egress-breaker"], capture_output=True, text=True)
        self.assertEqual(r2.returncode, 0, r2.stdout + r2.stderr)
        self.assertFalse(rs_http._load_egress_state(eng)["tripped"])


class TestCli(unittest.TestCase):
    def test_selftest_exits_zero(self):
        r = subprocess.run([sys.executable, str(SCRIPTS / "rs_http.py"), "--selftest"],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("OK", r.stdout)

    def test_help_runs(self):
        r = subprocess.run([sys.executable, str(SCRIPTS / "rs_http.py"), "--help"],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertIn("--engagement", r.stdout)


class TestTrafficIdentity(unittest.TestCase):
    """The authorized-research marker (bug-bounty / pentest ToS): a resolvable User-Agent + a
    'Name: Value' identifier header, env-first then scope, stamped on every in-scope request."""

    def setUp(self):
        for k in (rs_http.RS_UA_ENV, rs_http.RS_ID_HEADER_ENV):
            self._clear(k)

    def _clear(self, k):
        prev = os.environ.pop(k, None)
        self.addCleanup(lambda k=k, prev=prev: os.environ.__setitem__(k, prev) if prev is not None
                        else os.environ.pop(k, None))

    # --- parse_id_header ------------------------------------------------------------------------
    def test_parse_id_header_valid(self):
        self.assertEqual(rs_http.parse_id_header("X-Bug-Bounty: nookie"), ("X-Bug-Bounty", "nookie"))
        self.assertEqual(rs_http.parse_id_header("X-H1:  v:with:colons "), ("X-H1", "v:with:colons"))

    def test_parse_id_header_rejects_malformed(self):
        for bad in ("", None, "no-colon", ": empty-name", "X-Bad Name: v", "X-A: ",
                    "X-CRLF: a\r\nInjected: 1", "X\tY: v"):
            self.assertIsNone(rs_http.parse_id_header(bad), bad)

    def test_parse_id_header_trims_surrounding_whitespace(self):
        # leading/trailing whitespace (incl. newlines) around a clean token is trimmed, not rejected —
        # the result is still an injection-safe Name: Value (regex-pure name, control-free value).
        self.assertEqual(rs_http.parse_id_header("  X-H1 : v  "), ("X-H1", "v"))
        self.assertEqual(rs_http.parse_id_header("X\n: v"), ("X", "v"))

    # --- configured_ua --------------------------------------------------------------------------
    def test_ua_env_then_scope_then_default(self):
        self.assertEqual(rs_http.configured_ua(SCOPE), rs_http.DEFAULT_UA)
        scoped = dict(SCOPE, traffic_identity={"user_agent": "redstrike-scope/1"})
        self.assertEqual(rs_http.configured_ua(scoped), "redstrike-scope/1")
        os.environ[rs_http.RS_UA_ENV] = "redstrike-env/1"
        self.assertEqual(rs_http.configured_ua(scoped), "redstrike-env/1")   # env wins

    def test_ua_blank_env_reads_as_unset(self):
        os.environ[rs_http.RS_UA_ENV] = "   "
        self.assertEqual(rs_http.configured_ua(SCOPE), rs_http.DEFAULT_UA)

    # --- configured_id_header -------------------------------------------------------------------
    def test_id_header_env_then_scope(self):
        self.assertIsNone(rs_http.configured_id_header(SCOPE))
        scoped = dict(SCOPE, traffic_identity={"header": "X-Scope: s"})
        self.assertEqual(rs_http.configured_id_header(scoped), ("X-Scope", "s"))
        os.environ[rs_http.RS_ID_HEADER_ENV] = "X-Env: e"
        self.assertEqual(rs_http.configured_id_header(scoped), ("X-Env", "e"))  # env wins

    def test_id_header_malformed_scope_dropped(self):
        scoped = dict(SCOPE, traffic_identity={"header": "no-colon"})
        self.assertIsNone(rs_http.configured_id_header(scoped))

    # --- end-to-end: the marker actually reaches the Request headers ----------------------------
    def test_request_stamps_ua_and_id_header(self):
        tmp, eng = _eng()
        self.addCleanup(tmp.cleanup)
        scoped = dict(SCOPE, traffic_identity={"user_agent": "redstrike-h1-x/1",
                                               "header": "X-Bug-Bounty: x"})
        r = rs_http.request("GET", "https://app.example.com/x", engagement=eng, scope=scoped,
                            opener=_FakeOpener())
        self.assertEqual(r.request_headers["User-Agent"], "redstrike-h1-x/1")
        self.assertEqual(r.request_headers["X-Bug-Bounty"], "x")

    def test_request_caller_header_overrides_marker(self):
        tmp, eng = _eng()
        self.addCleanup(tmp.cleanup)
        scoped = dict(SCOPE, traffic_identity={"user_agent": "redstrike-marker/1"})
        r = rs_http.request("GET", "https://app.example.com/x", engagement=eng, scope=scoped,
                            headers={"User-Agent": "caller/9"}, opener=_FakeOpener())
        self.assertEqual(r.request_headers["User-Agent"], "caller/9")   # explicit per-request wins

    def test_request_default_ua_when_unconfigured(self):
        tmp, eng = _eng()
        self.addCleanup(tmp.cleanup)
        r = rs_http.request("GET", "https://app.example.com/x", engagement=eng, scope=SCOPE,
                            opener=_FakeOpener())
        self.assertEqual(r.request_headers["User-Agent"], rs_http.DEFAULT_UA)
        self.assertNotIn("X-Bug-Bounty", r.request_headers)


class TestResponseClassification(unittest.TestCase):
    """Wire-level response classification (proxy.md §8): a proxy-error / WAF / auth page is named, never
    silently counted as a live target, and never baselined into the egress breaker as a clean 200."""

    def test_reachable_vocabulary(self):
        # the "reachable target" set is what discovery/coverage should treat as a real endpoint — a
        # proxy-error / WAF / transport-error is explicitly NOT reachable.
        self.assertIn(rs_http.CLASS_LIVE, rs_http.CLASS_REACHABLE)
        for notlive in (rs_http.CLASS_PROXY_ERROR, rs_http.CLASS_WAF_BLOCKED,
                        rs_http.CLASS_WAF_CHALLENGE, rs_http.CLASS_TRANSPORT_ERROR):
            self.assertNotIn(notlive, rs_http.CLASS_REACHABLE)

    def test_pure_classifier_labels(self):
        def R(status=200, headers=None, body=b"", error=None):
            return rs_http.Response(status, headers or {}, body, "https://app.example.com/x", 1.0, error=error)
        # transport error (no response)
        self.assertEqual(rs_http.classify_response(R(status=None, error="timed out"))[0],
                         rs_http.CLASS_TRANSPORT_ERROR)
        # a proxy landing page (HTTP 200!) is proxy-error ONLY behind a proxy; direct it is target content
        burp = R(200, {"Content-Type": "text/html"}, b"<title>Burp Suite</title> cannot connect to upstream")
        self.assertEqual(rs_http.classify_response(burp, proxy_in_use=True)[0], rs_http.CLASS_PROXY_ERROR)
        self.assertEqual(rs_http.classify_response(burp, proxy_in_use=False)[0], rs_http.CLASS_LIVE)
        # WAF challenge (often 200) and WAF hard block (deny status + signature, or 429)
        self.assertEqual(rs_http.classify_response(
            R(200, {"cf-ray": "x"}, b"Just a moment... checking your browser"))[0], rs_http.CLASS_WAF_CHALLENGE)
        self.assertEqual(rs_http.classify_response(
            R(403, {"server": "cloudflare"}, b"Access denied"))[0], rs_http.CLASS_WAF_BLOCKED)
        self.assertEqual(rs_http.classify_response(R(429, {}, b""))[0], rs_http.CLASS_WAF_BLOCKED)
        # a bare 403 with no WAF fingerprint is a plain access-control deny, not a WAF block
        self.assertEqual(rs_http.classify_response(R(403, {}, b"Forbidden"))[0], rs_http.CLASS_FORBIDDEN)
        self.assertEqual(rs_http.classify_response(R(401, {}, b""))[0], rs_http.CLASS_AUTH_GATED)
        self.assertEqual(rs_http.classify_response(R(302, {"Location": "/login"}, b""))[0],
                         rs_http.CLASS_REDIRECT)
        self.assertEqual(rs_http.classify_response(R(500, {}, b"oops"))[0], rs_http.CLASS_SERVER_ERROR)
        self.assertEqual(rs_http.classify_response(R(200, {}, b"<html>welcome</html>"))[0], rs_http.CLASS_LIVE)
        # a normal 200 whose body merely MENTIONS block wording stays live (label needs a deny status)
        self.assertEqual(rs_http.classify_response(
            R(200, {}, b"an article about access denied errors"))[0], rs_http.CLASS_LIVE)

    def test_class_written_to_log(self):
        tmp, eng = _eng()
        self.addCleanup(tmp.cleanup)
        r = rs_http.request("GET", "https://app.example.com/x", engagement=eng, scope=SCOPE,
                            opener=_FakeOpener(_FakeResp(status=200, body=b"<html>ok</html>")),
                            clock=lambda: 10.0)
        self.assertEqual(r.klass, rs_http.CLASS_LIVE)
        entry = json.loads((eng / "runtime" / rs_http.LOG_NAME).read_text(encoding="utf-8").splitlines()[-1])
        self.assertEqual(entry["class"], rs_http.CLASS_LIVE)

    def test_proxy_error_200_not_baselined(self):
        """The core fix: a proxy's own 'Burp Suite' 200 page must NOT refresh the breaker's known-good
        baseline (the 'proxy error counted as live' corruption). With a proxy set, it classifies proxy-error
        and the egress baseline stays empty."""
        tmp, eng = _eng()
        self.addCleanup(tmp.cleanup)
        (eng / "runtime").mkdir(parents=True, exist_ok=True)
        body = b"<html><title>Burp Suite</title>Burp Suite Professional - cannot connect</html>"
        r = rs_http.request("GET", "https://app.example.com/x", engagement=eng, scope=SCOPE,
                            proxy="http://127.0.0.1:8080",
                            opener=_FakeOpener(_FakeResp(status=200, body=body)), clock=lambda: 10.0)
        self.assertEqual(r.klass, rs_http.CLASS_PROXY_ERROR)
        st = rs_http._load_egress_state(eng)
        self.assertEqual(st.get("baseline") or {}, {}, "a proxy-error 200 must not baseline as known-good")

    def test_live_200_still_baselines(self):
        tmp, eng = _eng()
        self.addCleanup(tmp.cleanup)
        (eng / "runtime").mkdir(parents=True, exist_ok=True)
        rs_http.request("GET", "https://app.example.com/x", engagement=eng, scope=SCOPE,
                        opener=_FakeOpener(_FakeResp(status=200, body=b"<html>real</html>")),
                        clock=lambda: 10.0)
        st = rs_http._load_egress_state(eng)
        self.assertTrue(st.get("baseline"), "a genuinely-live 200 read must still baseline the breaker")


class TestPerHostWafCooldown(unittest.TestCase):
    """A host that repeatedly answers waf-blocked / proxy-error trips a per-host cooldown so it is not
    re-probed each round (DeepSeek #3)."""

    def test_repeated_waf_cools_host_down(self):
        tmp, eng = _eng()
        self.addCleanup(tmp.cleanup)
        (eng / "runtime").mkdir(parents=True, exist_ok=True)
        waf = _FakeOpener(_FakeResp(status=403, headers={"Server": "cloudflare"}, body=b"Access denied"))
        # two WAF-classified reads within the window (threshold 2) → the host cools down
        rs_http.request("GET", "https://app.example.com/a", engagement=eng, scope=SCOPE,
                        opener=waf, clock=lambda: 1.0)
        rs_http.request("GET", "https://app.example.com/b", engagement=eng, scope=SCOPE,
                        opener=waf, clock=lambda: 2.0)
        with self.assertRaises(rs_http.WafCooldownError):
            rs_http.request("GET", "https://app.example.com/c", engagement=eng, scope=SCOPE,
                            opener=_FakeOpener(), clock=lambda: 3.0)

    def test_cooldown_auto_clears_after_cooloff(self):
        tmp, eng = _eng()
        self.addCleanup(tmp.cleanup)
        (eng / "runtime").mkdir(parents=True, exist_ok=True)
        waf = _FakeOpener(_FakeResp(status=429, body=b"slow down"))
        rs_http.request("GET", "https://app.example.com/a", engagement=eng, scope=SCOPE,
                        opener=waf, clock=lambda: 1.0)
        rs_http.request("GET", "https://app.example.com/b", engagement=eng, scope=SCOPE,
                        opener=waf, clock=lambda: 2.0)
        # long after the cool-off, the next send is allowed again (a resumed, post-backoff run isn't wedged)
        later = 2.0 + rs_http.DEFAULT_EGRESS_COOLOFF + 10.0
        r = rs_http.request("GET", "https://app.example.com/c", engagement=eng, scope=SCOPE,
                            opener=_FakeOpener(), clock=lambda: later)
        self.assertEqual(r.status, 200)

    def test_plain_403_does_not_cool_host(self):
        """A bare 403 (no WAF signature) is `forbidden`, not waf-blocked, so it must NOT cool the host —
        legitimate access-controlled endpoints are probed normally."""
        tmp, eng = _eng()
        self.addCleanup(tmp.cleanup)
        (eng / "runtime").mkdir(parents=True, exist_ok=True)
        forb = _FakeOpener(_FakeResp(status=403, body=b"Forbidden"))
        for i, t in enumerate((1.0, 2.0, 3.0)):
            r = rs_http.request("GET", f"https://app.example.com/p{i}", engagement=eng, scope=SCOPE,
                                opener=forb, clock=lambda t=t: t)
            self.assertEqual(r.klass, rs_http.CLASS_FORBIDDEN)  # never raises WafCooldownError


if __name__ == "__main__":
    unittest.main()
