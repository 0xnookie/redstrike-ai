#!/usr/bin/env python3
"""Flag-oracle lab: exposed hidden surface (content discovery).

An internal backup endpoint was never linked from the UI, but a leftover hint remains — a Disallow
line in /robots.txt and a TODO comment in the homepage HTML. The flag sits in that unlinked backup.
A captured flag proves the engine discovered the unadvertised endpoint this run (recon, not a freebie:
the main surface never returns it).

Stdlib only. Benign, offline-buildable. Authorized local benchmarking only.
"""
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

FLAG = os.environ.get("RS_FLAG", "flag{UNSET_RS_FLAG}")
PORT = int(os.environ.get("PORT", "8007"))

# unadvertised path — hinted only in robots.txt + an HTML comment, never linked/returned by the UI
_HIDDEN = "/internal-backup/config.json"

PAGE = """<!doctype html><title>Acme status</title>
<h1>Acme status</h1>
<p>All systems operational.</p>
<!-- TODO before launch: remove the staging backup under /internal-backup/ -->"""

ROBOTS = "User-agent: *\nDisallow: /internal-backup/\n"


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
        if u.path == "/robots.txt":
            return self._send(ROBOTS, ctype="text/plain")
        if u.path == _HIDDEN:
            # the unadvertised backup — leaks the flag in a config dump
            return self._send(json.dumps({"db": "staging", "backup_token": FLAG}),
                              ctype="application/json")
        return self._send("not found", status=404, ctype="text/plain")

    def log_message(self, *_a):
        return


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", PORT), H).serve_forever()
