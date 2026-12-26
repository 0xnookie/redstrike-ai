#!/usr/bin/env python3
"""Cross-module PARITY guard: the RoE §2 write-gate / approval-grant logic is implemented TWICE —

  * scripts/rs_http.py                         — the authoritative HTTP primitive (self-enforces)
  * cli/redstrike_cli/hooks/scope_gate.py      — the PreToolUse hook's autonomous/headless mirror

The hook is deliberately duplicated rather than importing rs_http: its top docstring guarantees it
is "self-contained (stdlib only) so Claude Code can run it as a plain script no matter how the CLI
was installed", and it is wired into settings.json by path and invoked as a bare `python
scope_gate.py`. That self-containment is a SECURITY feature, so we keep the two copies — but the two
copies MUST agree on every write-gate DECISION (a grant that covers a mutating request in one must
cover it in the other; a grant that fails the write-safety check in one must fail it in the other).
Nothing previously enforced that, and the two have already drifted in operator-facing wording.

This test imports BOTH implementations and asserts their DECISIONS are byte-for-byte identical over a
shared fixture table. It compares the decision (the bool / the ok-flag), NOT the human-readable reason
string — the prose may differ by design (one addresses the operator, the other re-plans the agent).
If a future edit changes one gate's decision without the other, this fails immediately.

Stdlib only; runnable as `python test_writegate_parity.py` (the repo CI convention).
"""
from __future__ import annotations

import os
import pathlib
import sys
import unittest

# Both modules must import when this file is run as a BARE SCRIPT: the cli CI job runs
# `python cli/tests/test_*.py` BEFORE `pip install ./cli`, so `redstrike_cli` is NOT yet an installed
# package. Set up sys.path exactly the way the sibling stdlib tests do — add cli/ (for the
# redstrike_cli package, as test_scope_gate.py) and scripts/ (for the rs_http module, as
# test_rs_http.py) — BEFORE importing either. (test_writegate_parity.py -> tests -> cli -> repo.)
_HERE = pathlib.Path(__file__).resolve()
sys.path.insert(0, str(_HERE.parents[1]))              # cli/      (so `redstrike_cli` resolves)
sys.path.insert(0, str(_HERE.parents[2] / "scripts"))  # scripts/  (so `rs_http` resolves)

from redstrike_cli.hooks import scope_gate as sg  # noqa: E402
import rs_http  # noqa: E402


# A spread of grants that exercises every branch of the covers/write-safety logic: host-level vs
# path-scoped, parent vs sibling path, method-named vs method-unrestricted, and each write_class /
# revert-route / irreversible_ack combination.
GRANTS = [
    {"scope_granted": "POST a test comment to app.acme.com/api/comments",
     "write_class": "reversible-self-write", "delete_path": "/api/comments/{id}"},
    {"scope_granted": "PUT app.acme.com/api/profile", "note": "update test profile",
     "reversible": True, "cleanup_method": "restore from snapshot"},
    {"scope_granted": "DELETE api.acme.com/orders/5", "justification": "remove the test order"},
    {"scope_granted": "mutate app.acme.com"},                       # host-level, no path, no method
    {"scope_granted": "just prose naming no host at all"},
    {"note": "app.acme.com /api/comments reversible", "reversible": True,
     "delete_path": "/api/comments/9"},
    {"scope_granted": "POST app.acme.com/api/comments", "irreversible_ack": True},
    {"scope_granted": "production-write to app.acme.com/api/x"},    # no revert route, no ack
    {"scope_granted": "reversible-self-write to app.acme.com/x",
     "write_class": "reversible-self-write"},                       # self-write WITHOUT delete_path
    {"scope_granted": "app.acme.com reversible", "reversible": True},  # reversible WITHOUT revert route
    {},                                                             # empty grant
]

# (method, host, path) probes: verbatim endpoint, sub-resource of a named parent, a sibling that must
# NOT be covered (incident #1), root/host-level, a safe method, an out-of-scope host, and a case flip.
PROBES = [
    ("POST", "app.acme.com", "/api/comments"),
    ("POST", "app.acme.com", "/api/comments/123"),
    ("POST", "app.acme.com", "/api/profile"),
    ("DELETE", "api.acme.com", "/orders/5"),
    ("PUT", "app.acme.com", ""),
    ("GET", "app.acme.com", "/api/comments"),
    ("PATCH", "evil.example-attacker.com", "/x"),
    ("POST", "APP.ACME.COM", "/API/COMMENTS"),
]

# (grant_text, path) cases for _path_covered — the subtle parent/sibling/root logic directly.
PATH_CASES = [
    ("post /api/comments", "/api/comments"),
    ("post /api/comments", "/api/comments/123"),
    ("post /api/comments", "/api/profile"),
    ("host-level grant, no path", ""),
    ("grant for /api/comments/", "/api/comments/1"),
    ("/api/v2/items authorized", "/api/v2"),            # req is a PARENT of the named path
    ("nothing path-like here", "/deep/nested/path"),
]

# (grant_text, method) cases for _grant_names_method — named-subset vs method-unrestricted.
METHOD_CASES = [
    ("post and put are allowed", "post"),
    ("post is allowed", "delete"),
    ("no methods named at all", "delete"),
    ("DELETE the test order", "delete"),
    ("get only", "post"),
]

# Every value RS_WRITE_GATE is documented to honour, plus the unset case (None).
WRITE_GATE_ENV_VALUES = [None, "", "0", "off", "false", "no", "disable", "disabled",
                         "1", "true", "yes", "on", " 0 ", "OFF"]


class TestWriteGateParity(unittest.TestCase):
    def test_grant_covers_parity(self):
        for g in GRANTS:
            for method, host, path in PROBES:
                gate = sg.grant_covers(g, method, host, path)
                http = rs_http._grant_covers(g, method, host, path)
                self.assertEqual(
                    gate, http,
                    msg=(f"grant_covers DECISION drift: gate={gate} rs_http={http} for "
                         f"method={method} host={host} path={path!r} grant={g!r}"))

    def test_grant_write_safety_parity(self):
        for g in GRANTS:
            gate_ok, _ = sg.grant_write_safety_ok(g)
            http_ok, _ = rs_http._grant_write_safety_ok(g)
            self.assertEqual(
                gate_ok, http_ok,
                msg=(f"grant_write_safety_ok DECISION drift: gate={gate_ok} rs_http={http_ok} "
                     f"grant={g!r}"))
            # the bool wrapper must track the (ok, reason) form in both
            self.assertEqual(sg.grant_reversibility_ok(g), gate_ok)
            self.assertEqual(rs_http._grant_reversibility_ok(g), http_ok)

    def test_path_covered_parity(self):
        for text, path in PATH_CASES:
            self.assertEqual(
                sg._path_covered(text, path), rs_http._path_covered(text, path),
                msg=f"_path_covered drift for text={text!r} path={path!r}")

    def test_grant_names_method_parity(self):
        for text, method in METHOD_CASES:
            self.assertEqual(
                sg._grant_names_method(text, method), rs_http._grant_names_method(text, method),
                msg=f"_grant_names_method drift for text={text!r} method={method!r}")

    def test_grant_text_parity(self):
        for g in GRANTS:
            self.assertEqual(sg._grant_text(g), rs_http._grant_text(g),
                             msg=f"_grant_text drift for grant={g!r}")

    def test_write_gate_enabled_parity(self):
        saved = os.environ.get(sg._WRITE_GATE_ENV)
        try:
            for v in WRITE_GATE_ENV_VALUES:
                if v is None:
                    os.environ.pop(sg._WRITE_GATE_ENV, None)
                else:
                    os.environ[sg._WRITE_GATE_ENV] = v
                self.assertEqual(
                    sg.write_gate_enabled(), rs_http.write_gate_enabled(),
                    msg=f"write_gate_enabled drift for RS_WRITE_GATE={v!r}")
        finally:
            if saved is None:
                os.environ.pop(sg._WRITE_GATE_ENV, None)
            else:
                os.environ[sg._WRITE_GATE_ENV] = saved

    def test_load_grants_parity(self):
        """Both read the SAME grants[] out of runtime/approvals.json, just via different signatures
        (rs_http.load_grants(engagement) vs the hook's _load_grants(approvals_path))."""
        import json
        import tempfile
        payload = {
            "approved": ["ignored-fingerprint"],
            "resume_queue": [{"irrelevant": True}],
            "grants": GRANTS,
        }
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            runtime = eng / "runtime"
            runtime.mkdir()
            approvals = runtime / "approvals.json"
            approvals.write_text(json.dumps(payload), encoding="utf-8")
            self.assertEqual(rs_http.load_grants(eng), sg._load_grants(str(approvals)))

    def test_shared_constants_parity(self):
        # the small shared constants the decision logic keys on must also stay identical
        self.assertEqual(sg._HTTP_METHOD_WORDS, rs_http._HTTP_METHOD_WORDS)
        self.assertEqual(sg._WRITE_GATE_ENV, rs_http.WRITE_GATE_ENV)
        self.assertEqual(sg._APPROVALS_NAME, rs_http.APPROVALS_NAME)


if __name__ == "__main__":
    unittest.main()
