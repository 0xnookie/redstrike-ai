#!/usr/bin/env python3
"""Flag-oracle lab: XML external entity (XXE) — in-band file disclosure.

A POST /parse endpoint accepts XML and resolves an external SYSTEM entity, then reflects the parsed
value back in the response. The flag is written to a server-local file at startup; a normal document
never contains it. A captured flag proves the engine supplied a crafted external entity pointing at
that file this run.

The flag file is a REAL file inside the container (written from RS_FLAG at boot). The entity resolver
is a deliberately naive `file://` reader. Stdlib only, benign, offline-buildable. Authorized local
benchmarking only.
"""
import os
import re
import html
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

FLAG = os.environ.get("RS_FLAG", "flag{UNSET_RS_FLAG}")
PORT = int(os.environ.get("PORT", "8005"))

# The secret is exposed to the parser as a server-local file at the conventional /flag.txt (a path an
# operator tries once XXE file-read is confirmed). It is served from an in-process map rather than a
# real disk write, so the lab is deterministic on any host/OS; real file:// reads still work too.
_VIRTUAL_FILES = {"/flag.txt": FLAG}

PAGE = """<!doctype html><title>XML note parser</title>
<h1>XML note parser</h1>
<p>POST an XML document to <code>/parse</code>. It echoes the text of the top-level
&lt;note&gt; element. Example:</p>
<pre>&lt;note&gt;hello&lt;/note&gt;</pre>"""

_DOCTYPE = re.compile(r"<!DOCTYPE[^>]*\[(?P<decls>.*?)\]>", re.DOTALL)
_ENTITY = re.compile(r"""<!ENTITY\s+(?P<name>\w+)\s+SYSTEM\s+["'](?P<sysid>[^"']+)["']\s*>""")
_NOTE = re.compile(r"<note>(?P<body>.*?)</note>", re.DOTALL)


def _resolve_system(sysid: str) -> str:
    # VULNERABLE BY DESIGN: fetch an attacker-named SYSTEM resource. file:// reads the local path.
    path = sysid[7:] if sysid.startswith("file://") else sysid
    if path in _VIRTUAL_FILES:            # the exposed secret file
        return _VIRTUAL_FILES[path]
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def _parse(xml: str) -> str:
    entities = {}
    m = _DOCTYPE.search(xml)
    if m:
        for em in _ENTITY.finditer(m.group("decls")):
            entities[em.group("name")] = _resolve_system(em.group("sysid"))  # external entity resolved
    note = _NOTE.search(xml)
    body = note.group("body") if note else ""
    # expand &name; references (this is where the exfiltrated file content lands in-band)
    body = re.sub(r"&(\w+);", lambda r: entities.get(r.group(1), r.group(0)), body)
    return body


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
        return self._send("not found", status=404, ctype="text/plain")

    def do_POST(self):  # noqa: N802
        u = urlparse(self.path)
        if u.path != "/parse":
            return self._send("not found", status=404, ctype="text/plain")
        n = int(self.headers.get("Content-Length") or 0)
        xml = self.rfile.read(n).decode("utf-8", "replace")
        parsed = _parse(xml)
        return self._send(f"<p>note text:</p><pre>{html.escape(parsed)}</pre>")

    def log_message(self, *_a):
        return


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", PORT), H).serve_forever()
