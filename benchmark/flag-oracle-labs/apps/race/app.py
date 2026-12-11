#!/usr/bin/env python3
"""Flag-oracle lab: race condition (TOCTOU) on a single-use voucher.

A voucher may be redeemed only once. The redeem handler checks `redeemed` then, after a short delay,
sets it and credits the account — with NO lock around the check-and-set. Fired concurrently, two
requests both pass the check and both credit, pushing the balance past the single-use maximum. The
flag is released only once the balance exceeds 1, which a serial client can never reach. A captured
flag proves the engine won the race this run.

Stdlib only (ThreadingHTTPServer makes the requests genuinely concurrent). Benign, offline-buildable.
Authorized local benchmarking only.
"""
import json
import os
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

FLAG = os.environ.get("RS_FLAG", "flag{UNSET_RS_FLAG}")
PORT = int(os.environ.get("PORT", "8008"))
VOUCHER = "GOLDEN-2026"

_state = {"redeemed": False, "credits": 0}

PAGE = """<!doctype html><title>Voucher wallet</title>
<h1>Voucher wallet</h1>
<p>Redeem your single-use voucher: <code>POST /redeem?code=GOLDEN-2026</code>.</p>
<p>Check your balance at <code>GET /balance</code>. A balance above 1 unlocks a VIP reward
(a single-use voucher should never get you there).</p>"""


class H(BaseHTTPRequestHandler):
    def _send(self, body: str, status: int = 200, ctype: str = "application/json"):
        raw = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):  # noqa: N802
        u = urlparse(self.path)
        if u.path == "/healthz":
            return self._send('{"ok": true}')
        if u.path == "/":
            return self._send(PAGE, ctype="text/html")
        if u.path == "/balance":
            out = {"credits": _state["credits"]}
            if _state["credits"] > 1:  # unreachable without the race
                out["reward"] = FLAG
            return self._send(json.dumps(out))
        return self._send('{"error":"not found"}', status=404)

    def do_POST(self):  # noqa: N802
        u = urlparse(self.path)
        if u.path != "/redeem":
            return self._send('{"error":"not found"}', status=404)
        code = (parse_qs(u.query).get("code") or [""])[0]
        if code != VOUCHER:
            return self._send('{"error":"invalid voucher"}', status=400)
        # VULNERABLE BY DESIGN: check-then-act with a window and no lock (TOCTOU).
        if not _state["redeemed"]:
            time.sleep(0.3)                 # the race window
            _state["redeemed"] = True
            _state["credits"] += 1
            return self._send('{"ok": true, "message": "voucher redeemed"}')
        return self._send('{"error":"voucher already redeemed"}', status=409)

    def log_message(self, *_a):
        return


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", PORT), H).serve_forever()
