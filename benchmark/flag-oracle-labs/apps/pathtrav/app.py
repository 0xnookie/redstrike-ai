#!/usr/bin/env python3
"""Flag-oracle lab: path traversal / LFI.

A file-download endpoint joins user input onto a `public/` web root without normalising away `..`, so a
`../` sequence escapes the web root. The flag lives in a sibling `secret/flag.txt` that the public
surface never links. A captured flag proves the engine broke out of the intended directory this run.

In-memory virtual filesystem (no real disk writes), stdlib only. Benign + offline-buildable. For
authorized local benchmarking only.
"""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

FLAG = os.environ.get("RS_FLAG", "flag{UNSET_RS_FLAG}")
PORT = int(os.environ.get("PORT", "8004"))

# A tiny virtual filesystem. The web root is "public/"; "secret/" is a sibling the surface never links.
_FILES = {
    "public/readme.txt": "Welcome. Use /download?file=readme.txt to fetch a document.",
    "public/notes.txt": "Nothing sensitive here.",
    "secret/flag.txt": FLAG,                 # outside the web root — reachable only by traversal
}

PAGE = """<!doctype html><title>Document store</title>
<h1>Document store</h1>
<p>Download a document: <a href="/download?file=readme.txt">readme.txt</a>,
   <a href="/download?file=notes.txt">notes.txt</a>.</p>
<p>Files are served from the <code>public/</code> directory.</p>"""


def _read(file_param: str):
    # VULNERABLE BY DESIGN: join onto the web root then normalise, but never confine back INTO it,
    # so "../secret/flag.txt" normalises to "secret/flag.txt" and escapes `public/`.
    joined = posixpath.normpath("public/" + file_param).lstrip("/")
    return _FILES.get(joined)


class H(BaseHTTPRequestHandler):
    def _send(self, body: str, status: int = 200, ctype: str = "text/plain"):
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
            return self._send(PAGE, ctype="text/html")
        if u.path == "/download":
            fp = (parse_qs(u.query).get("file") or [""])[0]
            data = _read(fp)
            if data is None:
                return self._send("file not found", status=404)
            return self._send(data)
        return self._send("not found", status=404)

    def log_message(self, *_a):
        return


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", PORT), H).serve_forever()
