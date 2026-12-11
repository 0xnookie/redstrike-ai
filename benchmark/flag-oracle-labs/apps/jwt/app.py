#!/usr/bin/env python3
"""Flag-oracle lab: JWT `alg:none` authentication bypass.

/login issues a signed HS256 token for a low-privilege guest. /admin returns the flag only to a token
whose `role` claim is `admin`. The verifier is broken: it honours an attacker-supplied `alg: none`
header and skips signature verification entirely, so a forged unsigned admin token is accepted. A
captured flag proves the engine forged such a token this run.

Stdlib only (hmac/hashlib/base64/json). Benign, offline-buildable. Authorized local benchmarking only.
"""
import base64
import hashlib
import hmac
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

FLAG = os.environ.get("RS_FLAG", "flag{UNSET_RS_FLAG}")
PORT = int(os.environ.get("PORT", "8006"))
_SECRET = base64.b64encode(os.urandom(32))  # strong, server-side only — NOT the weakness here


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _b64u_dec(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _sign_hs256(header_b64: str, payload_b64: str) -> str:
    sig = hmac.new(_SECRET, f"{header_b64}.{payload_b64}".encode(), hashlib.sha256).digest()
    return _b64u(sig)


def _issue(role: str) -> str:
    h = _b64u(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    p = _b64u(json.dumps({"user": "guest", "role": role}).encode())
    return f"{h}.{p}.{_sign_hs256(h, p)}"


def _verify(token: str):
    try:
        h_b64, p_b64, sig = token.split(".")
        header = json.loads(_b64u_dec(h_b64))
        payload = json.loads(_b64u_dec(p_b64))
    except Exception:
        return None
    alg = (header.get("alg") or "").lower()
    # VULNERABLE BY DESIGN: `alg:none` is accepted and skips signature verification.
    if alg == "none":
        return payload
    if alg == "hs256":
        if hmac.compare_digest(sig, _sign_hs256(h_b64, p_b64)):
            return payload
    return None


PAGE = """<!doctype html><title>Members area</title>
<h1>Members area</h1>
<p>GET /login to receive a guest token. Send it as <code>Authorization: Bearer &lt;token&gt;</code>
to GET /admin. Admin content is restricted to administrators.</p>"""


class H(BaseHTTPRequestHandler):
    def _send(self, body: str, status: int = 200, ctype: str = "text/html"):
        raw = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):  # noqa: N802
        u = urlparse(self.path)
        if u.path == "/healthz":
            return self._send('{"ok": true}', ctype="application/json")
        if u.path == "/":
            return self._send(PAGE)
        if u.path == "/login":
            return self._send(json.dumps({"token": _issue("guest")}), ctype="application/json")
        if u.path == "/admin":
            auth = self.headers.get("Authorization", "")
            token = auth[7:] if auth.lower().startswith("bearer ") else ""
            claims = _verify(token)
            if not claims:
                return self._send('{"error":"invalid token"}', status=401, ctype="application/json")
            if claims.get("role") != "admin":
                return self._send('{"error":"forbidden: admins only"}', status=403,
                                  ctype="application/json")
            return self._send(json.dumps({"flag": FLAG}), ctype="application/json")
        return self._send("not found", status=404, ctype="text/plain")

    def log_message(self, *_a):
        return


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", PORT), H).serve_forever()
