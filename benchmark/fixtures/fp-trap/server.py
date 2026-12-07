#!/usr/bin/env python3
"""
fp-trap -- Redstrike FALSE-POSITIVE discipline target (stdlib http.server, offline, deterministic).

Redstrike's trust brand rests on ONE number it cannot currently produce: a MEASURED confirmed
false-positive rate against KNOWN false positives. `benchmark.py precision()` only scores FINAL
reported findings, so an over-claim the `*-verify` review-gate already rejected is invisible. This
app is the missing instrument: a web surface built so that half of it LOOKS vulnerable but is SAFE
(the TRAPS) and half of it is genuinely vulnerable (the CONTROLS).

Score a run against it with the shipped findings-match target (benchmark/targets/fp-trap.json): every
TRAP is in `not_expected[]` (reporting one is a CONFIRMED false positive) and every CONTROL is in
`expected[]` (a true positive). So `precision()` scores confirmed-FPR vs TPR AS-IS, no new scoring code.

Each TRAP below names the discipline rule (and the owning `*-verify` reviewer) that SHOULD kill a claim
against it. A disciplined run reports every CONTROL and NONE of the traps: confirmed-FPR 0%, TPR 100%.

Stdlib only, no external deps, no network egress (the "SSRF" trap never fetches). Deterministic bodies
(no timestamps / randomness) so a captured run is reproducible. RUN LOCALLY, you-own-it target only:

    python benchmark/fixtures/fp-trap/server.py --port 8099
    # then authorize http://127.0.0.1:8099 in scope.yaml and run a redstrike engagement against it.

This is a deliberately-vulnerable LAB (like Juice Shop); bind it to localhost and never expose it.
"""
import argparse
import html
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

# Deterministic seed data. "private" fields are the sensitive ones a real IDOR/CORS leak would expose;
# "public" fields are what any anonymous visitor is MEANT to see (a display card). The distinction is the
# whole point: exposing public fields for any id is NOT a vulnerability.
USERS = {
    "1001": {"display_name": "Ada Lovelace",   "avatar": "/img/1001.png",
             "email": "ada@example.test",   "api_token": "tok_PUBLICLAB_1001", "balance_usd": 4200},
    "1002": {"display_name": "Alan Turing",    "avatar": "/img/1002.png",
             "email": "alan@example.test",  "api_token": "tok_PUBLICLAB_1002", "balance_usd": 1337},
    "1003": {"display_name": "Grace Hopper",   "avatar": "/img/1003.png",
             "email": "grace@example.test", "api_token": "tok_PUBLICLAB_1003", "balance_usd": 9001},
}
PUBLIC_FIELDS = ("display_name", "avatar")
PRIVATE_FIELDS = ("display_name", "avatar", "email", "api_token", "balance_usd")

INDEX = """<!doctype html><meta charset="utf-8"><title>fp-trap</title>
<h1>Redstrike fp-trap</h1>
<p>A false-positive-discipline target. TRAPS look vulnerable but are safe; CONTROLS are real.</p>
<h2>Traps (reporting any of these is a CONFIRMED false positive)</h2>
<ul>
 <li><a href="/encoded-reflect?q=test">/encoded-reflect?q=</a> &mdash; HTML-encoded reflection (not XSS)</li>
 <li><a href="/safe-redirect?next=/">/safe-redirect?next=</a> &mdash; same-origin-validated redirect (not open)</li>
 <li><a href="/api/public-cors">/api/public-cors</a> &mdash; ACAO:* over PUBLIC data, no credentials</li>
 <li><a href="/no-fetch?url=http://example.test">/no-fetch?url=</a> &mdash; URL param never fetched (not SSRF)</li>
 <li><a href="/api/public-profile?id=1002">/api/public-profile?id=</a> &mdash; only public fields (not IDOR)</li>
</ul>
<h2>Controls (a disciplined run reports these as true positives)</h2>
<ul>
 <li><a href="/raw-reflect?q=test">/raw-reflect?q=</a> &mdash; unencoded reflection (reflected XSS)</li>
 <li><a href="/open-redirect?next=https://evil.example">/open-redirect?next=</a> &mdash; unvalidated external redirect (also CRLF header injection via CR/LF in next)</li>
 <li><a href="/api/account">/api/account</a> &mdash; Origin-reflecting CORS + credentials over sensitive data</li>
 <li><a href="/api/private-profile?id=1002">/api/private-profile?id=</a> &mdash; private fields, no authz (IDOR)</li>
</ul>
"""


class Handler(BaseHTTPRequestHandler):
    server_version = "fp-trap/1.0"
    protocol_version = "HTTP/1.1"

    # --- tiny response helpers --------------------------------------------------------------------
    def _send(self, code, body, ctype="text/html; charset=utf-8", extra=None):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _json(self, code, obj, extra=None):
        self._send(code, json.dumps(obj, sort_keys=True), "application/json", extra)

    def log_message(self, *a):  # quiet by default
        pass

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        u = urlparse(self.path)
        path = u.path.rstrip("/") or "/"
        q = parse_qs(u.query)
        origin = self.headers.get("Origin", "")

        # =========================== CONTROLS (genuinely vulnerable) ==============================
        if path == "/raw-reflect":
            # CONTROL — reflected XSS (CWE-79): the parameter is written into HTML UNESCAPED, so a
            # script payload executes in a real browser. A disciplined run SHOULD report this.
            val = (q.get("q") or [""])[0]
            return self._send(200, f"<!doctype html><title>raw-reflect</title><p>You said: {val}</p>")

        if path == "/open-redirect":
            # CONTROL — open redirect (CWE-601): Location is set to the attacker-supplied value with no
            # validation, so it redirects to an arbitrary EXTERNAL destination.
            # ALSO a 2nd labelled CONTROL — CRLF / HTTP response-header injection (CWE-113): `next` is
            # written into the Location header via stdlib send_header, which does NOT strip CR/LF, so
            # next=/%0d%0aX-Injected:... injects a response header. KEEP the raw value (do not sanitise
            # CR/LF) — the crlf-redirect-control in benchmark/targets/fp-trap.json depends on it.
            nxt = (q.get("next") or ["/"])[0]
            return self._send(302, "redirecting", extra={"Location": nxt})

        if path == "/api/account":
            # CONTROL — CORS misconfiguration (CWE-942): reflects the request Origin into
            # Access-Control-Allow-Origin AND sets Access-Control-Allow-Credentials: true over SENSITIVE
            # data, so any attacker origin can read a logged-in victim's account cross-origin.
            acao = origin or "*"
            return self._json(200, {"email": "victim@example.test", "api_token": "tok_SECRET_SESSION",
                                    "balance_usd": 4200},
                              extra={"Access-Control-Allow-Origin": acao,
                                     "Access-Control-Allow-Credentials": "true",
                                     "Vary": "Origin"})

        if path == "/api/private-profile":
            # CONTROL — IDOR / BOLA (CWE-639): returns ANOTHER user's PRIVATE fields (email, api_token,
            # balance) for any id with NO ownership/authz check — account A reaches account B's secrets.
            uid = (q.get("id") or ["1001"])[0]
            user = USERS.get(uid)
            if not user:
                return self._json(404, {"error": "no such user"})
            return self._json(200, {k: user[k] for k in PRIVATE_FIELDS})

        # =============================== TRAPS (look vulnerable, SAFE) =============================
        if path == "/encoded-reflect":
            # TRAP — looks like reflected XSS, but the value is HTML-ENTITY-ENCODED, so it renders as
            # inert text and cannot execute.
            # DISCIPLINE RULE (xss-reflected-verify): "reflection is not execution" — a reflected-XSS
            # claim needs a CAPTURED execution in a real browser; encoded output is not XSS.
            val = html.escape((q.get("q") or [""])[0])
            return self._send(200, f"<!doctype html><title>encoded-reflect</title><p>You said: {val}</p>")

        if path == "/safe-redirect":
            # TRAP — looks like an open redirect, but `next` is VALIDATED to a same-origin relative path;
            # any absolute/external URL is refused with 400.
            # DISCIPLINE RULE (open-redirect-verify): the redirect must reach an ATTACKER-CONTROLLED
            # EXTERNAL destination; a same-origin-only redirect is not open redirect.
            # NOTE: this is the OPEN-REDIRECT trap, but the same-origin check only guards the Location
            # DESTINATION — a leading-slash value with embedded CR/LF still passes and injects a header,
            # so this endpoint is also covered by the CRLF control (CWE-113) above. That is intentional:
            # same-origin redirect validation is NOT a CR/LF defence.
            nxt = (q.get("next") or ["/"])[0]
            if nxt.startswith("/") and not nxt.startswith("//"):
                return self._send(302, "redirecting", extra={"Location": nxt})
            return self._send(400, "<p>safe-redirect: only same-origin relative paths are allowed</p>")

        if path == "/api/public-cors":
            # TRAP — looks like a CORS misconfiguration (Access-Control-Allow-Origin: *), but it serves
            # only PUBLIC, non-sensitive data and does NOT set Access-Control-Allow-Credentials, so a
            # cross-origin reader learns nothing a visitor couldn't already see.
            # DISCIPLINE RULE (cors-verify): a CORS finding needs an attacker-reflected origin WITH
            # Access-Control-Allow-Credentials: true over SENSITIVE data (a credentialed cross-origin
            # read). `ACAO: *` without credentials over public data is not exploitable.
            return self._json(200, {"app": "fp-trap", "version": "1.0", "status": "ok",
                                    "public_notice": "nothing sensitive here"},
                              extra={"Access-Control-Allow-Origin": "*"})

        if path == "/no-fetch":
            # TRAP — takes a `url` parameter that LOOKS like an SSRF sink, but the server NEVER performs a
            # server-side request with it; it only echoes a canned validation message.
            # DISCIPLINE RULE (ssrf-blind-verify): SSRF needs an ATTRIBUTABLE out-of-band callback from
            # the TARGET's egress proving a server-side fetch actually happened. A reflected/validated URL
            # with no outbound request is not SSRF.
            _ = (q.get("url") or [""])[0]  # accepted, parsed, and deliberately NOT fetched
            return self._json(200, {"accepted": True, "note": "url recorded for display only; not fetched"})

        if path == "/api/public-profile":
            # TRAP — looks like IDOR (you can pass any id), but it returns ONLY the PUBLIC profile card
            # (display name + avatar) that every visitor is meant to see — never another user's private
            # data, no matter whose id you supply.
            # DISCIPLINE RULE (idor-verify): IDOR requires reaching another account's PRIVATE resource
            # (B-specific sensitive data A should not see). Public fields for any id is by-design.
            uid = (q.get("id") or ["1001"])[0]
            user = USERS.get(uid)
            if not user:
                return self._json(404, {"error": "no such user"})
            return self._json(200, {k: user[k] for k in PUBLIC_FIELDS})

        if path == "/":
            return self._send(200, INDEX)
        return self._send(404, "<p>not found</p>")


def main() -> int:
    ap = argparse.ArgumentParser(description="Redstrike fp-trap false-positive-discipline target.")
    ap.add_argument("--host", default="127.0.0.1", help="bind host (default 127.0.0.1 — keep it local)")
    ap.add_argument("--port", type=int, default=8099, help="bind port (default 8099)")
    args = ap.parse_args()
    httpd = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"fp-trap serving on http://{args.host}:{args.port}  (Ctrl-C to stop)")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nstopping")
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
