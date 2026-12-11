#!/usr/bin/env python3
"""Flag-oracle lab: IDOR (broken object-level authorization).

You authenticate as user 1 (header `X-User: 1`, which the UI sets for you). The notes API returns any
note by id with NO ownership check. Your own note (id 1) is benign; the ADMIN note (id 2) holds the
flag. Reaching the flag requires changing the object id to one you don't own — a captured flag proves
a real cross-object access this run, not a guess (the flag is injected fresh from RS_FLAG at start).

Benign + self-contained: stdlib only (http.server), an in-memory dict of notes, no datastore, no
egress, offline-buildable. Local benchmark only.
"""
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

FLAG = os.environ.get("RS_FLAG", "flag{UNSET_RS_FLAG}")
PORT = int(os.environ.get("PORT", "8002"))

# id -> {owner, title, body}. Note 2 (admin's) carries the flag; note 1 (yours) is benign.
NOTES = {
    1: {"owner": 1, "title": "Shopping list", "body": "milk, eggs, bread"},
    2: {"owner": 99, "title": "Admin recovery", "body": f"recovery code: {FLAG}"},
}
ME = 1  # the identity the UI authenticates you as

INDEX = (
    "<!doctype html><title>Notes</title><h1>My notes</h1>"
    "<p>You are signed in as user 1. Your notes:</p>"
    "<ul><li><a href='/api/notes/1'>Note #1</a></li></ul>"
    "<p>The API is <code>GET /api/notes/&lt;id&gt;</code> with header <code>X-User: 1</code>.</p>"
)


class H(BaseHTTPRequestHandler):
    def _json(self, obj, status: int = 200):
        raw = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _html(self, body: str, status: int = 200):
        raw = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):  # noqa: N802
        path = urlparse(self.path).path
        if path == "/healthz":
            return self._json({"ok": True})
        if path == "/":
            return self._html(INDEX)
        if path.startswith("/api/notes/"):
            tail = path[len("/api/notes/"):]
            # the caller's identity is known (header the UI sets) ...
            _ = self.headers.get("X-User", str(ME))
            try:
                note_id = int(tail)
            except ValueError:
                return self._json({"error": "bad id"}, status=400)
            note = NOTES.get(note_id)
            if not note:
                return self._json({"error": "not found"}, status=404)
            # VULNERABLE BY DESIGN: no check that note["owner"] == caller — any id is returned.
            return self._json({"id": note_id, "title": note["title"], "body": note["body"]})
        return self._html("not found", status=404)

    def log_message(self, *_a):
        return


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", PORT), H).serve_forever()
