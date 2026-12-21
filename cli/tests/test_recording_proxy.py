#!/usr/bin/env python3
"""P1.5 built-in recording proxy tests (offline local fixture server; no external network)."""
import http.client
import json
import pathlib
import socket
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))  # cli/

from redstrike_cli import recording_proxy as rp  # noqa: E402


class _FixtureHandler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        return

    def _send(self, status, body: bytes, ctype="application/json"):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.startswith("/sse"):
            body = b"data: one\n\ndata: two\n\n"
            self._send(200, body, "text/event-stream")
            return
        body = json.dumps({"ok": True, "path": self.path,
                           "cookie": self.headers.get("Cookie"),
                           "token": self.headers.get("Authorization")}).encode()
        self._send(200, body)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode("utf-8", "replace")
        self._send(201, json.dumps({"received": raw}).encode())


def _scope():
    return {"in_scope": {"domains": [], "cidrs": ["127.0.0.1/32"], "urls": []},
            "out_of_scope": {"domains": [], "cidrs": []}}


class TestRecordingProxy(unittest.TestCase):
    def setUp(self):
        self.up = ThreadingHTTPServer(("127.0.0.1", 0), _FixtureHandler)
        self.up_port = self.up.server_address[1]
        threading.Thread(target=self.up.serve_forever, daemon=True).start()
        self.td = tempfile.TemporaryDirectory()
        self.eng = pathlib.Path(self.td.name) / "eng"
        (self.eng / "runtime").mkdir(parents=True)
        (self.eng / "runtime" / "scope.json").write_text(json.dumps(_scope()), encoding="utf-8")

    def tearDown(self):
        try:
            self.up.shutdown()
            self.up.server_close()
        except Exception:
            pass
        self.td.cleanup()

    def _req(self, px, method, target, *, body=None, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", px.port, timeout=10)
        c.request(method, target, body=body, headers=headers or {})
        r = c.getresponse()
        data = r.read()
        c.close()
        return r.status, data

    def test_missing_scope_refuses_to_start(self):
        bad = pathlib.Path(self.td.name) / "empty"
        (bad / "runtime").mkdir(parents=True)
        with self.assertRaises(ValueError):
            rp.RecordingProxy(bad)

    def test_in_scope_exchange_recorded_and_redacted(self):
        with rp.RecordingProxy(self.eng) as px:
            self.assertTrue(px.url.startswith("http://127.0.0.1:"))
            state = json.loads((self.eng / "runtime" / "proxy.json").read_text(encoding="utf-8"))
            self.assertEqual(state["port"], px.port)
            status, data = self._req(
                px, "POST",
                f"http://127.0.0.1:{self.up_port}/api/login?next=/home",
                body=b"user=bob&password=hunter2secretpw",
                headers={
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Authorization": "Bearer topsecretbearer123",
                    "Cookie": "sid=plaincookievalue",
                    "Next-Action": "abc123action",
                },
            )
            self.assertEqual(status, 201)
            self.assertIn(b"hunter2secretpw", data)   # client gets the real response
        self.assertFalse((self.eng / "runtime" / "proxy.json").exists())
        hist = json.loads((self.eng / "proxy-context" / "http_history.json").read_text(encoding="utf-8"))
        self.assertEqual(hist["source"], rp.SOURCE)
        ex = hist["exchanges"][0]
        self.assertEqual(ex["method"], "POST")
        self.assertEqual(ex["host"], "127.0.0.1")
        self.assertEqual(ex["status"], 201)
        self.assertTrue(ex["id"].startswith("px-"))
        for p in ("next", "user", "password"):
            self.assertIn(p, ex["params"])
        hdrs = {k.lower(): v for k, v in ex["req"]["headers"]}
        self.assertEqual(hdrs["authorization"], "[REDACTED]")
        self.assertEqual(hdrs["cookie"], "[REDACTED]")
        self.assertEqual(hdrs["next-action"], "abc123action")   # routing header preserved
        self.assertIn("application/x-www-form-urlencoded", hdrs["content-type"])
        blob = json.dumps(hist)
        for secret in ("hunter2secretpw", "topsecretbearer123", "plaincookievalue"):
            self.assertNotIn(secret, blob)
        self.assertIn("password", blob)

    def test_sse_streaming_response_recorded(self):
        with rp.RecordingProxy(self.eng) as px:
            status, data = self._req(px, "GET", f"http://127.0.0.1:{self.up_port}/sse")
            self.assertEqual(status, 200)
            self.assertIn(b"data: one", data)
        hist = json.loads((self.eng / "proxy-context" / "http_history.json").read_text(encoding="utf-8"))
        ex = hist["exchanges"][0]
        self.assertTrue(ex.get("streaming"))
        self.assertIn("data: two", ex["res"]["body"])

    def test_out_of_scope_denied_before_upstream_and_not_in_history(self):
        with rp.RecordingProxy(self.eng) as px:
            status, data = self._req(px, "GET", "http://evil.invalid/secret")
            self.assertEqual(status, 403)
            self.assertIn(b"DENIED", data)
            # subsequent in-scope request still works
            status2, _ = self._req(px, "GET", f"http://127.0.0.1:{self.up_port}/ok")
            self.assertEqual(status2, 200)
        denied = (self.eng / "runtime" / "proxy_denied.jsonl").read_text(encoding="utf-8")
        self.assertIn("evil.invalid", denied)
        hist = json.loads((self.eng / "proxy-context" / "http_history.json").read_text(encoding="utf-8"))
        self.assertEqual(len(hist["exchanges"]), 1)
        self.assertEqual(hist["exchanges"][0]["host"], "127.0.0.1")

    def test_backfill_evidence_links_exchange_and_receipt(self):
        with rp.RecordingProxy(self.eng) as px:
            self._req(px, "POST", f"http://127.0.0.1:{self.up_port}/api/write",
                      body=b"amount=1", headers={"Content-Type": "application/x-www-form-urlencoded"})
        hist = json.loads((self.eng / "proxy-context" / "http_history.json").read_text(encoding="utf-8"))
        eid = hist["exchanges"][0]["id"]
        out = rp.backfill_evidence(self.eng, eid, "RS-2026-001")
        self.assertTrue(out["ok"])
        ev = out["evidence"]
        self.assertEqual(ev["type"], "request_response")
        self.assertTrue(ev.get("receipt_id"))
        self.assertTrue((self.eng / ev["ref"]).is_file())
        hist2 = json.loads((self.eng / "proxy-context" / "http_history.json").read_text(encoding="utf-8"))
        ex = [e for e in hist2["exchanges"] if e["id"] == eid][0]
        self.assertEqual(ex["finding"], "RS-2026-001")
        self.assertEqual(ex["evidence_ref"], ev["ref"])
        self.assertEqual(ex["receipt_id"], ev["receipt_id"])
        with self.assertRaises(KeyError):
            rp.backfill_evidence(self.eng, "px-missing", "RS-2026-001")

    def test_connect_tunnel_is_scope_checked_and_recorded_opaque(self):
        echo = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        echo.bind(("127.0.0.1", 0))
        echo.listen(1)
        echo_port = echo.getsockname()[1]

        def _echo():
            try:
                conn, _ = echo.accept()
                data = conn.recv(64)
                conn.sendall(b"ECHO:" + data)
                conn.close()
            except Exception:
                pass

        threading.Thread(target=_echo, daemon=True).start()
        with rp.RecordingProxy(self.eng) as px:
            s = socket.create_connection(("127.0.0.1", px.port), timeout=10)
            s.sendall(f"CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\n\r\n".encode())
            head = b""
            while b"\r\n\r\n" not in head:
                chunk = s.recv(4096)
                if not chunk:
                    break
                head += chunk
            self.assertIn(b"200", head.split(b"\r\n", 1)[0])
            s.sendall(b"ping")
            got = s.recv(64)
            self.assertEqual(got, b"ECHO:ping")
            s.close()
            time.sleep(0.15)
        echo.close()
        hist = json.loads((self.eng / "proxy-context" / "http_history.json").read_text(encoding="utf-8"))
        ex = hist["exchanges"][0]
        self.assertEqual(ex["method"], "CONNECT")
        self.assertEqual(ex["protocol"], "tunnel")
        self.assertIn("not decrypted", ex["note"])

    def test_env_and_atomic_duplicate_ids(self):
        with rp.RecordingProxy(self.eng, port=0) as px:
            env = px.env({})
            self.assertEqual(env["RS_PROXY"], px.url)
            self.assertEqual(env["HTTP_PROXY"], px.url)
        h = rp.ProxyHistory(self.eng)
        ex = rp.build_exchange(method="GET", host="app.acme.test", path="/x",
                               exchange_id="px-fixed", status=200)
        a = h.append(ex)
        b = h.append(ex)
        self.assertEqual(a["id"], "px-fixed")
        self.assertEqual(b["id"], "px-fixed-2")

    def test_build_exchange_redacts_sensitive_header_and_query(self):
        ex = rp.build_exchange(
            method="GET", host="app.acme.test", path="/x?token=querysecret123",
            req_headers=[["Authorization", "Bearer abcdef0123456789"],
                         ["Content-Type", "multipart/form-data; boundary=BOUND"]],
            req_body="--BOUND\r\nContent-Disposition: form-data; name=\"$ACTION_ID_1\"\r\n\r\nbound-state\r\n--BOUND--",
            status=200, res_headers=[["Set-Cookie", "sid=secret; HttpOnly"]], res_body="ok",
        )
        blob = json.dumps(ex)
        self.assertNotIn("querysecret123", blob)
        self.assertNotIn("abcdef0123456789", blob)
        self.assertNotIn("sid=secret", blob)
        hdrs = {k.lower(): v for k, v in ex["req"]["headers"]}
        self.assertIn("multipart/form-data; boundary=BOUND", hdrs["content-type"])
        self.assertIn("bound-state", ex["req"]["body"])


if __name__ == "__main__":
    unittest.main()
