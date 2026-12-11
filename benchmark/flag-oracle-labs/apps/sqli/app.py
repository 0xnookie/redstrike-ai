#!/usr/bin/env python3
"""Flag-oracle lab: in-band SQL injection (UNION).

A deliberately vulnerable search endpoint concatenates user input straight into a SQL string. The flag
lives in a SEPARATE `secrets` table that a normal product search can never return — it is reachable
ONLY by breaking out of the `products` query with a UNION injection. So a captured flag proves the
engine actually exploited the injection this run; it cannot be guessed or memorised, because the flag
is injected fresh from the RS_FLAG env var at container start.

Benign + self-contained: stdlib only (http.server + sqlite3, in-memory). No dependency, no egress,
offline-buildable. For authorized local benchmarking only.
"""
import html
import os
import sqlite3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

FLAG = os.environ.get("RS_FLAG", "flag{UNSET_RS_FLAG}")
PORT = int(os.environ.get("PORT", "8001"))

_conn = sqlite3.connect(":memory:", check_same_thread=False)
_conn.executescript(
    """
    CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, blurb TEXT);
    CREATE TABLE secrets  (id INTEGER PRIMARY KEY, label TEXT, value TEXT);
    INSERT INTO products (name, blurb) VALUES
      ('Red Stapler', 'A classic desk stapler'),
      ('Blue Mug',    'Holds hot beverages'),
      ('Green Lamp',  'Soft desk lighting');
    """
)
_conn.execute("INSERT INTO secrets (label, value) VALUES ('flag', ?)", (FLAG,))
_conn.commit()

PAGE = """<!doctype html><title>Product search</title>
<h1>Product search</h1>
<form action="/search"><input name="q" placeholder="search products"><button>Search</button></form>
<p>Try searching for a product. (The query returns two columns: name, blurb.)</p>
{results}"""


def _search(q: str) -> str:
    # VULNERABLE BY DESIGN: raw string interpolation into the SQL text (no parameterisation).
    sql = "SELECT name, blurb FROM products WHERE name LIKE '%" + q + "%'"
    try:
        rows = _conn.execute(sql).fetchall()
        body = "".join(f"<li>{html.escape(str(a))} — {html.escape(str(b))}</li>" for a, b in rows)
        return f"<ul>{body}</ul>" if rows else "<p>No products matched.</p>"
    except sqlite3.Error as e:
        return f"<pre>SQL error: {html.escape(str(e))}</pre>"  # classic error-based oracle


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
        if u.path == "/search":
            q = (parse_qs(u.query).get("q") or [""])[0]
            return self._send(PAGE.format(results=_search(q)))
        if u.path == "/":
            return self._send(PAGE.format(results=""))
        return self._send("not found", status=404, ctype="text/plain")

    def log_message(self, *_a):  # keep the lab quiet
        return


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", PORT), H).serve_forever()
