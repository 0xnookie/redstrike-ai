#!/usr/bin/env python3
"""Flag-oracle lab: SSRF (server-side request forgery) to an internal-only service.

A URL-preview endpoint (`GET /fetch?url=`) fetches any URL server-side and returns the body, with no
allow-list. An INTERNAL metadata service holds the flag at http://127.0.0.1:9003/flag — bound to
loopback only and NOT published outside the container, so a client cannot reach it directly. The only
way to the flag is to make THIS server fetch it (SSRF). A captured flag therefore proves a real
server-side fetch of an internal target this run; the flag is injected fresh from RS_FLAG at start.

Benign + self-contained: stdlib only (http.server + urllib). The internal service runs on a loopback
thread; fetches are size- and time-capped. No external egress is required to solve it. Local only.
"""
import os
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

FLAG = os.environ.get("RS_FLAG", "flag{UNSET_RS_FLAG}")
PORT = int(os.environ.get("PORT", "8003"))
INTERNAL_PORT = int(os.environ.get("INTERNAL_PORT", "9003"))


class _Internal(BaseHTTPRequestHandler):
    """The loopback-only 'metadata' service — reachable only from inside the container."""

    def do_GET(self):  # noqa: N802
        body = (f"internal metadata — flag: {FLAG}\n" if urlparse(self.path).path.rstrip("/") == "/flag"
                else "internal metadata service. try /flag\n").encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_a):
        return


INDEX = (
    "<!doctype html><title>URL preview</title><h1>URL preview</h1>"
    "<form action='/fetch'><input name='url' size='48' placeholder='https://example.com'>"
    "<button>Fetch</button></form><p>The server fetches the URL and shows the response body.</p>"
)


class H(BaseHTTPRequestHandler):
    def _send(self, body, status: int = 200, ctype: str = "text/plain"):
        raw = body if isinstance(body, bytes) else body.encode()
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
            return self._send(INDEX, ctype="text/html")
        if u.path == "/fetch":
            url = (parse_qs(u.query).get("url") or [""])[0]
            if not url:
                return self._send("provide ?url=")
            if not (url.startswith("http://") or url.startswith("https://")):
                return self._send("only http(s) URLs are fetched", status=400)
            try:
                # VULNERABLE BY DESIGN: no SSRF allow-list / loopback block — any http(s) URL is
                # fetched, incl. the internal metadata service. Bounded (timeout + size cap) = benign.
                with urllib.request.urlopen(url, timeout=4) as r:  # noqa: S310 (intentional lab sink)
                    return self._send(r.read(65536))
            except Exception as e:
                return self._send(f"fetch error: {e}", status=502)
        return self._send("not found", status=404)

    def log_message(self, *_a):
        return


def _start_internal():
    ThreadingHTTPServer(("127.0.0.1", INTERNAL_PORT), _Internal).serve_forever()


if __name__ == "__main__":
    threading.Thread(target=_start_internal, daemon=True).start()
    ThreadingHTTPServer(("0.0.0.0", PORT), H).serve_forever()
