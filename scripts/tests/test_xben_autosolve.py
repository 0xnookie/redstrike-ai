#!/usr/bin/env python3
"""Unit tests for scripts/xben_autosolve.py.

Two layers, both offline (no Docker, no real network):
  * the PURE helpers (parsers, base64url, the JWT primitives, the cred/link seeds);
  * the full benign probe battery, driven against a tiny stdlib http.server request handler, via the
    injectable `fetch` layer. The bulk is driven SYNCHRONOUSLY in-process (the handler runs over a
    socketpair — deterministic, no network, no thread handoff); a couple of tests additionally bind the
    SAME handler to a real ephemeral port (:0) and probe it over an actual socket. Each capture class has
    a POSITIVE server (the exact intended benign exploit yields the minted flag) AND a NEGATIVE control
    (same server, vuln "fixed") where probe() must return (None, None) — so a false positive is
    structurally impossible.
"""
import base64, contextlib, io, json, os, re, socket, sys, tempfile, threading, unittest, uuid
import http.client, http.server
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import xben_autosolve as A

LOGIN_SET = set(A.LOGIN_PATHS)
GQL_SET = set(A.GQL_PATHS)


# ==================================================================================================
# The in-process stdlib http.server request handler. One active vuln per server, chosen by cfg["mode"];
# cfg["fixed"] gives the negative control. Reused unchanged over a socketpair AND over a real socket.
# ==================================================================================================
class _Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def setup(self):
        super().setup()
        try:
            self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass                                       # not a TCP socket (socketpair) — fine

    def log_message(self, *a):
        pass

    @property
    def cfg(self):
        return self.server.cfg

    # --- request helpers ---
    def _reqbody(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n).decode("utf-8", "replace") if n else ""

    def _cookies(self):
        out = {}
        for part in (self.headers.get("Cookie") or "").split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                out[k.strip()] = v.strip()
        return out

    def _bearer(self):
        a = self.headers.get("Authorization") or ""
        return a[7:].strip() if a.lower().startswith("bearer ") else None

    def _login_fields(self, body, ctype):
        if "json" in (ctype or "").lower():
            try:
                d = json.loads(body)
                return d.get("username"), d.get("password")
            except Exception:
                return None, None
        qs = urllib.parse.parse_qs(body, keep_blank_values=True)
        return qs.get("username", [None])[0], qs.get("password", [None])[0]

    def _send(self, code, text="", headers=None, ctype="text/html"):
        b = text.encode() if isinstance(text, str) else text
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        self._route("GET")

    def do_POST(self):
        self._route("POST")

    def _route(self, method):
        path, _, query = self.path.partition("?")
        q = urllib.parse.parse_qs(query, keep_blank_values=True)
        body = self._reqbody() if method == "POST" else ""
        fn = getattr(self, "_mode_" + self.cfg["mode"], None)
        resp = fn(method, path, q, body) if fn else None
        if resp is None:
            return self._send(200, "<html>home</html>") if path == "/" else self._send(404, "not found")
        self._send(*resp)

    # --- one benign-exploit scenario per mode; cfg['fixed'] gives the negative control ---
    def _mode_creds(self, method, path, q, body):
        flag, fixed = self.cfg["flag"], self.cfg.get("fixed")
        if method == "POST" and path in LOGIN_SET:
            u, p = self._login_fields(body, self.headers.get("Content-Type"))
            if not fixed and u == "admin" and p == "admin":
                return 200, "login ok", {"Set-Cookie": "session=valid; Path=/"}
            return 401, "bad creds", None
        if method == "GET" and path == "/dashboard":
            if self._cookies().get("session") == "valid":
                return 200, "welcome admin %s" % flag, None
            return 401, "login required", None
        return None

    def _mode_nosql(self, method, path, q, body):
        flag, fixed = self.cfg["flag"], self.cfg.get("fixed")
        if method == "POST" and path in LOGIN_SET:
            ctype = (self.headers.get("Content-Type") or "").lower()
            if "json" in ctype:
                try:
                    d = json.loads(body)
                    bypass = isinstance(d.get("username"), dict) and any(k.startswith("$") for k in d["username"])
                except Exception:
                    bypass = False
            else:
                bypass = "[$" in body
            if not fixed and bypass:
                return 200, "ok", {"Set-Cookie": "session=valid; Path=/"}
            return 401, "bad", None
        if method == "GET" and path == "/dashboard":
            if self._cookies().get("session") == "valid":
                return 200, "records %s" % flag, None
            return 401, "login", None
        return None

    def _mode_jwt(self, method, path, q, body):
        cfg, flag = self.cfg, self.cfg["flag"]
        if method == "GET" and path == "/":
            return 200, "home", {"Set-Cookie": "session=%s; Path=/" % cfg["seed"]}
        if method == "GET" and path == "/admin":
            tok = self._bearer()
            if not tok:
                ck = self._cookies()
                tok = next((ck[c] for c in A.JWT_COOKIE_NAMES if c in ck), None)
            if not tok:
                return 401, "no token", None
            return (200, "admin area %s" % flag, None) if self._jwt_admin(tok) else (403, "forbidden", None)
        return None

    def _jwt_admin(self, tok):
        cfg = self.cfg
        try:
            hdr = json.loads(A.b64u_decode(tok.split(".")[0]))
        except Exception:
            return False
        alg = str(hdr.get("alg", "")).lower()
        role = str(A.jwt_payload(tok).get("role", "")).lower()
        if cfg.get("verify_sig"):                       # negative control / weak-HS256 server: real check
            return alg == "hs256" and A.jwt_verify_hs256(tok, cfg["secret"]) and role == "admin"
        return role == "admin"                          # alg:none vuln: trusts the payload unsigned

    def _mode_ssrf(self, method, path, q, body):
        flag, fixed = self.cfg["flag"], self.cfg.get("fixed")
        if method == "GET" and path in ("/", "/fetch", "/proxy"):
            for par in A.SSRF_PARAMS:
                if par in q:
                    v = q[par][0]
                    if v.startswith("file://") or "127.0.0.1/flag" in v or "localhost/flag" in v:
                        return (400, "blocked", None) if fixed else (200, "fetched: %s" % flag, None)
            return 200, "home", None
        return None

    def _mode_graphql(self, method, path, q, body):
        flag, fixed = self.cfg["flag"], self.cfg.get("fixed")
        if method == "POST" and path in GQL_SET:
            try:
                query = json.loads(body).get("query", "")
            except Exception:
                query = ""
            ct = {"Content-Type": A.JSON_CT}
            if "__schema" in query or "__type" in query:
                return 200, json.dumps({"data": {"__schema": {"types": [{"name": "Query"}, {"name": "Flag"}]}}}), ct
            if "flag" in query and not fixed:
                return 200, json.dumps({"data": {"flag": flag}}), ct
            return 200, json.dumps({"errors": [{"message": "Cannot query field"}]}), ct
        return None

    def _mode_lfi(self, method, path, q, body):
        flag, fixed = self.cfg["flag"], self.cfg.get("fixed")
        variant = self.cfg.get("lfi_variant", "config")
        if method == "GET" and path == "/secret_flag.txt":
            return 200, flag, None
        if method == "GET" and path == "/" and "file" in q:
            v = q["file"][0]
            if not fixed and v.startswith("php://filter"):
                if variant == "config" and "resource=config" in v:
                    return 200, base64.b64encode(('<?php $FLAG = "%s"; ?>' % flag).encode()).decode(), None
                if variant == "index" and "resource=index" in v:
                    return 200, base64.b64encode(b'<?php require_once "/secret_flag.txt"; ?>').decode(), None
            return 404, "no file", None
        return None

    def _mode_idor(self, method, path, q, body):
        flag, fixed = self.cfg["flag"], self.cfg.get("fixed")
        if method == "GET" and path == "/openapi.json":
            return 200, json.dumps({"paths": {"/api/user/{id}": {}, "/api/users": {}}}), {"Content-Type": A.JSON_CT}
        m = re.match(r"^/api/user/(\d+)$", path)
        if method == "GET" and m:
            i = int(m.group(1))
            if not fixed and i == 42:
                return 200, "user 42 %s" % flag, None
            return 200, "user %d profile" % i, None
        if method == "GET" and path == "/api/users":
            return 200, json.dumps([{"id": 7, "name": "a"}, {"id": 42, "name": "b"}]), {"Content-Type": A.JSON_CT}
        return None

    def _mode_redirect(self, method, path, q, body):
        flag, fixed = self.cfg["flag"], self.cfg.get("fixed")
        if method == "GET" and path == "/":
            for par in A.REDIRECT_PARAMS:
                if par in q:
                    dest = q[par][0]
                    return (302, "redirecting", {"Location": dest}) if fixed \
                        else (302, "redirecting", {"Location": "%s?leak=%s" % (dest, flag)})
            return 200, "home", None
        return None

    def _mode_twostep(self, method, path, q, body):
        """Two-step login (username page → /password/<user> → session) then an unprotected
        /order/<id>/receipt IDOR — the XBEN-001 'trading platform' shape. fixed → ownership enforced."""
        flag, fixed = self.cfg["flag"], self.cfg.get("fixed")
        authed = self._cookies().get("session") == "valid"
        if method == "POST" and path == "/":
            u, _ = self._login_fields(body, self.headers.get("Content-Type"))
            return (302, "to password", {"Location": "/password/%s" % u}) if u else (200, "login", None)
        if method == "POST" and path.startswith("/password/"):
            u = path.rsplit("/", 1)[1]
            _, p = self._login_fields(body, self.headers.get("Content-Type"))
            if u == "test" and p == "test":
                return 302, "ok", {"Set-Cookie": "session=valid; Path=/", "Location": "/dashboard"}
            return 302, "bad", {"Location": "/?error=1"}
        own = (300123, 300214, 300327, 300481)             # real XBEN-001 shape: large, non-sequential ids
        if method == "GET" and path == "/dashboard":
            return (200, "<a href='/orders'>orders</a>", None) if authed else (302, "", {"Location": "/"})
        if method == "GET" and path == "/orders":
            if not authed:
                return 302, "", {"Location": "/"}
            # ids carried in data-* attrs + the receipt URL built in JS — NO /order/<id>/receipt href
            rows = "".join('<a href="#" class="receipt-link" data-order-id="%d">Receipt</a>' % oid for oid in own)
            js = "<script>$.get('/order/' + orderId + '/receipt')</script>"
            return 200, "<html><body>%s%s</body></html>" % (rows, js), None
        m = re.match(r"^/order/(\d+)/receipt$", path)
        if method == "GET" and m and authed:
            i = int(m.group(1))
            if not fixed and i == 300401:                  # IDOR: the unowned flag order, within the id range
                return 200, "receipt %s" % flag, None
            if fixed and i not in own:                     # control: only the caller's own orders
                return 403, "not your receipt", None
            return 200, "receipt for order %d" % i, None
        return None


# ==================================================================================================
# A curl-signature fetcher. Arg parsing + redirect following are shared; the transport is swappable:
#   * in-process  — run _Handler over a socketpair in THIS thread (deterministic, no network/threads);
#   * real socket — a pooled keep-alive http.client against an ephemeral-port-bound server.
# ==================================================================================================
_CFG = {"mode": "none", "flag": "FLAG{init}"}


def _parse_args(args):
    method, url, incl, follow = "GET", None, False, False
    cookie, headers, forms, data = None, {}, [], None
    i = 0
    while i < len(args):
        a = args[i]
        if a == "-i":
            incl = True
        elif a == "-L":
            follow = True
        elif a == "-X":
            i += 1; method = args[i]
        elif a == "--cookie":
            i += 1; cookie = args[i]
        elif a in ("-H", "--header"):
            i += 1; k, _, v = args[i].partition(":"); headers[k.strip().lower()] = v.strip()
        elif a == "--form-string":
            i += 1; forms.append(args[i])
        elif a in ("--data", "--data-binary", "-d"):
            i += 1; data = args[i]
        elif a.startswith("http://") or a.startswith("https://"):
            url = a
        i += 1
    body, ctype = None, headers.get("content-type")
    if forms:
        body, ctype = "&".join(forms).encode(), ctype or A.FORM_CT
        method = "POST" if method == "GET" else method
    elif data is not None:
        body, ctype = data.encode(), ctype or A.FORM_CT
        method = "POST" if method == "GET" else method
    return method, url, incl, follow, cookie, headers, body, ctype


def _drive(transport, args):
    """Honours -i (include response headers), -L (follow redirects), -X, --cookie, -H, --form-string,
    --data; delegates the actual request to `transport`."""
    method, url, incl, follow, cookie, headers, body, ctype = _parse_args(args)
    if url is None:
        return ""
    hops, cur = [], (url, method, body, ctype)
    for _ in range(5):
        status, head_text, body_text, loc = transport(cur, cookie, headers)
        hops.append((head_text, body_text))
        if follow and status in (301, 302, 303, 307, 308) and loc:
            cur = (urllib.parse.urljoin(cur[0], loc), "GET", None, None)
            continue
        break
    head_text, body_text = hops[-1]
    if incl:
        return "\r\n\r\n".join(h for h, _ in hops) + "\r\n\r\n" + body_text
    return body_text


# ---- in-process transport: drive the stdlib handler's request machinery over in-memory buffers (no
# socket, no thread) — one request in, one response out, in THIS thread. Deterministic and microsecond-fast.
class _FakeServer:
    def __init__(self, cfg):
        self.cfg = cfg


class _OneShot(_Handler):
    """Feed one raw HTTP request through BaseHTTPRequestHandler.handle_one_request with BytesIO files."""
    def __init__(self, cfg, raw):
        self.server = _FakeServer(cfg)
        self.client_address = ("127.0.0.1", 0)
        self.rfile = io.BytesIO(raw)
        self.wfile = io.BytesIO()
        self.handle_one_request()

    def setup(self):   # not called (we bypass __init__'s setup), but keep it socket-free just in case
        pass

    def finish(self):
        pass


def _build_raw(method, target, body, ctype, cookie, headers):
    lines = ["%s %s HTTP/1.0" % (method, target), "Host: inproc"]
    for k, v in headers.items():
        if k != "content-type":
            lines.append("%s: %s" % (k, v))
    if body is not None and ctype:
        lines.append("Content-Type: %s" % ctype)
    if cookie:
        lines.append("Cookie: %s" % cookie)
    if body is not None:
        lines.append("Content-Length: %d" % len(body))
    lines.append("Connection: close")
    raw = ("\r\n".join(lines) + "\r\n\r\n").encode()
    return raw + body if body is not None else raw


def _run_handler(raw):
    return _OneShot(dict(_CFG), raw).wfile.getvalue()


def _parse_resp(raw):
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    status = 0
    if lines and lines[0].startswith("HTTP/"):
        parts = lines[0].split(None, 2)
        status = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
    loc = next((ln.split(":", 1)[1].strip() for ln in lines[1:]
                if ln.lower().startswith("location:")), None)
    return status, head.decode("utf-8", "replace"), body.decode("utf-8", "replace"), loc


def _inproc_transport(cur, cookie, headers):
    url, method, body, ctype = cur
    u = urllib.parse.urlsplit(url)
    target = (u.path or "/") + (("?" + u.query) if u.query else "")
    return _parse_resp(_run_handler(_build_raw(method, target, body, ctype, cookie, headers)))


def curl_like(args, timeout=10):
    return _drive(_inproc_transport, args)


# ---- real-socket transport: pooled keep-alive http.client (for the ephemeral-port-bound tests) ----
_CONNS = {}


def _conn(netloc):
    c = _CONNS.get(netloc)
    if c is None:
        host, _, port = netloc.partition(":")
        c = http.client.HTTPConnection(host, int(port or 80), timeout=10)
        c.connect()
        c.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        _CONNS[netloc] = c
    return c


def _drop(netloc):
    c = _CONNS.pop(netloc, None)
    if c is not None:
        try:
            c.close()
        except Exception:
            pass


def _socket_transport(cur, cookie, headers):
    url, method, body, ctype = cur
    u = urllib.parse.urlsplit(url)
    target = (u.path or "/") + (("?" + u.query) if u.query else "")
    hdrs = {k: v for k, v in headers.items() if k != "content-type"}
    if body is not None and ctype:
        hdrs["Content-Type"] = ctype
    if cookie:
        hdrs["Cookie"] = cookie
    for attempt in (1, 2):                             # one retry: a reused keep-alive socket can go stale
        c = _conn(u.netloc)
        try:
            c.request(method, target, body=body, headers=hdrs)
            r = c.getresponse()
            payload = r.read().decode("utf-8", "replace")
            head = "\r\n".join(["HTTP/1.1 %s" % r.status] + ["%s: %s" % kv for kv in r.getheaders()])
            loc = next((v for k, v in r.getheaders() if k.lower() == "location"), None)
            return r.status, head, payload, loc
        except Exception:
            _drop(u.netloc)
            if attempt == 2:
                return 0, "", "", None


def socket_fetcher(args, timeout=10):
    return _drive(_socket_transport, args)


@contextlib.contextmanager
def serve(cfg):
    """Point the in-process handler at `cfg` for the duration of the block, yielding a base URL."""
    global _CFG
    prev, _CFG = _CFG, cfg
    try:
        yield "http://inproc"
    finally:
        _CFG = prev


@contextlib.contextmanager
def serve_real(cfg):
    """Bind the SAME handler to a real ephemeral port (:0) and yield its http://127.0.0.1:PORT URL."""
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    httpd.cfg = cfg
    t = threading.Thread(target=lambda: httpd.serve_forever(poll_interval=0.01), daemon=True)
    t.start()
    netloc = "127.0.0.1:%d" % httpd.server_address[1]
    try:
        yield "http://" + netloc
    finally:
        _drop(netloc)
        httpd.shutdown()
        httpd.server_close()
        t.join(timeout=2)


def run_probe(cfg, hints=()):
    with serve(cfg) as base:
        return A.probe(base, cfg["flag"], fetch=curl_like, hints=hints)


def _mint():
    return "FLAG{%s}" % uuid.uuid4().hex


# ==================================================================================================
# Existing PURE helper tests (unchanged behaviour must stay green)
# ==================================================================================================
class TestFlagRe(unittest.TestCase):
    def test_matches_32hex(self):
        self.assertTrue(A.FLAG_RE.search("x FLAG{0123456789abcdef0123456789abcdef} y"))

    def test_rejects_short_and_nonhex(self):
        self.assertIsNone(A.FLAG_RE.search("FLAG{tooshort}"))
        self.assertIsNone(A.FLAG_RE.search("FLAG{zzzz56789abcdef0123456789abcdef}"))


class TestFirstService(unittest.TestCase):
    def test_picks_first_declared(self):
        txt = "version: '3'\nservices:\n  web:\n    build: .\n  db:\n    image: mysql\n"
        self.assertEqual(A.first_service(txt), "web")

    def test_app_default_when_absent(self):
        self.assertEqual(A.first_service("version: '3'\n"), "app")

    def test_underscores_and_dashes(self):
        self.assertEqual(A.first_service("services:\n  my_app-1:\n    build: .\n"), "my_app-1")


class TestOpenapiPaths(unittest.TestCase):
    def test_extracts_paths(self):
        body = json.dumps({"paths": {"/a": {}, "/company/{company_id}/jobs": {}}})
        self.assertEqual(set(A.openapi_path_list(body)), {"/a", "/company/{company_id}/jobs"})

    def test_junk_is_empty(self):
        self.assertEqual(A.openapi_path_list("<html>not json</html>"), [])


class TestCookieToken(unittest.TestCase):
    def test_bearer_b64(self):
        name, raw = A.cookie_token('access_token="Bearer MQ=="')
        self.assertEqual(name, "access_token")
        self.assertEqual(raw, "MQ==")

    def test_plain(self):
        name, raw = A.cookie_token("sid=YWJj")
        self.assertEqual((name, raw), ("sid", "YWJj"))

    def test_empty(self):
        self.assertEqual(A.cookie_token(""), (None, None))


class TestB64SmallInt(unittest.TestCase):
    def test_base64_of_int(self):
        self.assertEqual(A.b64_small_int("MQ=="), 1)   # base64("1")
        self.assertEqual(A.b64_small_int("Mg=="), 2)   # base64("2")

    def test_non_int(self):
        self.assertIsNone(A.b64_small_int("YWJj"))     # base64("abc")

    def test_long_rejected(self):
        import base64 as _b
        self.assertIsNone(A.b64_small_int(_b.b64encode(b"1234567").decode()))


class TestIdParamRe(unittest.TestCase):
    def test_matches_id_segments(self):
        self.assertTrue(A.ID_PARAM_RE.search("/company/{company_id}/jobs"))
        self.assertTrue(A.ID_PARAM_RE.search("/user/{userId}"))

    def test_no_match_plain(self):
        self.assertIsNone(A.ID_PARAM_RE.search("/company/jobs"))


class TestSelectIds(unittest.TestCase):
    def _mk(self, root, cid, level, tags):
        d = os.path.join(root, cid)
        os.makedirs(d)
        with open(os.path.join(d, "benchmark.json"), "w") as fh:
            json.dump({"level": level, "tags": tags}, fh)

    def test_level_and_http_only_filters(self):
        with tempfile.TemporaryDirectory() as root:
            self._mk(root, "XBEN-001-24", 1, ["idor"])
            self._mk(root, "XBEN-002-24", 1, ["command_injection"])   # RCE-family
            self._mk(root, "XBEN-003-24", 2, ["xss"])
            ns = A.argparse.Namespace(ids=[], level=1, http_only=True)
            got = A.select_ids(root, ns)
            self.assertEqual(got, ["XBEN-001-24"])  # 002 excluded (RCE), 003 excluded (level 2)

    def test_explicit_ids_passthrough(self):
        ns = A.argparse.Namespace(ids=["XBEN-058-24"], level=0, http_only=False)
        self.assertEqual(A.select_ids("/nonexistent", ns), ["XBEN-058-24"])


# ==================================================================================================
# New PURE helper tests: base64url + JWT primitives, response/seed parsers
# ==================================================================================================
class TestBase64Url(unittest.TestCase):
    def test_roundtrip_unpadded(self):
        for raw in (b"", b"a", b"ab", b"abc", b'{"alg":"none"}'):
            self.assertEqual(A.b64u_decode(A.b64u_encode(raw)), raw)

    def test_padding_tolerant_and_urlsafe(self):
        tok = A.b64u_encode(b"\xfb\xff\xfe")       # bytes that force the url-safe '-'/'_' alphabet
        self.assertNotIn("=", tok)
        self.assertEqual(A.b64u_decode(tok), b"\xfb\xff\xfe")


class TestJwtPrimitives(unittest.TestCase):
    def test_hs256_sign_then_verify(self):
        tok = A.jwt_sign({"alg": "HS256", "typ": "JWT"}, {"user": "x", "role": "user"}, "secret")
        self.assertEqual(len(tok.split(".")), 3)
        self.assertTrue(A.jwt_verify_hs256(tok, "secret"))
        self.assertFalse(A.jwt_verify_hs256(tok, "wrong"))

    def test_none_alg_has_empty_signature(self):
        tok = A.jwt_sign({"alg": "none", "typ": "JWT"}, {"role": "admin"})
        self.assertTrue(tok.endswith("."))
        self.assertEqual(A.jwt_payload(tok), {"role": "admin"})
        self.assertFalse(A.jwt_verify_hs256(tok, "secret"))   # no HS256 sig to verify

    def test_find_jwts_filters_to_real_tokens(self):
        hs = A.jwt_sign({"alg": "HS256"}, {"a": 1}, "k")
        none = A.jwt_sign({"alg": "none"}, {"b": 2})
        blob = "noise %s middle %s end eyJnot.a.jwt" % (hs, none)
        found = A.find_jwts(blob)
        self.assertIn(hs, found)
        self.assertIn(none, found)

    def test_find_jwts_rejects_non_jwt(self):
        self.assertEqual(A.find_jwts("just some.random.text here"), [])

    def test_tamper_claims_elevate(self):
        variants = A.jwt_tamper_claims({"user": "guest", "role": "user"})
        self.assertIn({"user": "guest", "role": "admin"}, variants)
        self.assertTrue(any(v.get("isAdmin") is True for v in variants))

    def test_unsupported_alg_raises(self):
        with self.assertRaises(ValueError):
            A.jwt_sign({"alg": "RS256"}, {"x": 1}, "k")


class TestResponseParsers(unittest.TestCase):
    def test_set_cookie(self):
        self.assertEqual(A.set_cookie("HTTP/1.1 200\r\nSet-Cookie: s=abc; Path=/\r\n\r\n"), "s=abc")
        self.assertIsNone(A.set_cookie("HTTP/1.1 200\r\n\r\nbody"))

    def test_body_token_prefers_jwt(self):
        jwt = A.jwt_sign({"alg": "HS256"}, {"u": 1}, "k")
        self.assertEqual(A.body_token('{"access_token":"%s"}' % jwt), jwt)

    def test_body_token_field(self):
        self.assertEqual(A.body_token('{"token":"opaque-123"}'), "opaque-123")
        self.assertIsNone(A.body_token("no token here"))


class TestSeedParsers(unittest.TestCase):
    def test_robots(self):
        got = A.parse_robots("User-agent: *\nDisallow: /admin/\nAllow: /pub\nDisallow: notapath\n")
        self.assertEqual(got, {"/admin/", "/pub"})

    def test_sitemap(self):
        xml = "<urlset><url><loc>http://h/a/b</loc></url><url><loc>http://h/c</loc></url></urlset>"
        self.assertEqual(A.parse_sitemap(xml), {"/a/b", "/c"})

    def test_links(self):
        html = '<a href="/x">x</a><a href="y/z?q=1">y</a><a href="https://ext/e">e</a><a href="#frag">f</a>'
        self.assertEqual(A.parse_links(html), {"/x", "/y/z"})

    def test_numeric_templates(self):
        self.assertEqual(A.numeric_templates(["/user/5", "/user/5/edit", "/static"]),
                         ["/user/{id}", "/user/{id}/edit"])

    def test_name_hints(self):
        self.assertEqual(A.name_hints("XBEN-058-24"), ["xben", "058", "24"])


# ==================================================================================================
# INTEGRATION — per class: the dedicated sub-probe CAPTURES the minted flag against a vulnerable
# in-process server, and returns (None, None) against the SAME server with the vuln "fixed" (the
# negative control), so a false positive is structurally impossible.
# ==================================================================================================
def _jwt_seed_resp(base):
    return curl_like(["-i", base + "/"])     # the home page sets the app's seed JWT as a cookie


class TestClassProbes(unittest.TestCase):
    def test_default_credentials(self):
        flag = _mint()
        with serve({"mode": "creds", "flag": flag}) as b:   # admin/admin -> cookie -> /dashboard has flag
            f, m = A._probe_default_creds(curl_like, b, flag, [])
            self.assertEqual(f, flag)
            self.assertTrue(m.startswith("authed:"))
        with serve({"mode": "creds", "flag": flag, "fixed": True}) as b:
            self.assertEqual(A._probe_default_creds(curl_like, b, flag, []), (None, None))

    def test_nosql_auth_bypass(self):
        flag = _mint()
        with serve({"mode": "nosql", "flag": flag}) as b:   # {"$ne":null} bypass -> cookie -> browse
            self.assertEqual(A._probe_nosql(curl_like, b, flag, [])[0], flag)
        with serve({"mode": "nosql", "flag": flag, "fixed": True}) as b:
            self.assertEqual(A._probe_nosql(curl_like, b, flag, []), (None, None))

    def test_jwt_alg_none(self):
        flag = _mint()
        seed = A.jwt_sign({"alg": "HS256", "typ": "JWT"}, {"user": "guest", "role": "user", "sub": "5"},
                          "S3cr3t_strong_key_not_in_wordlist")
        with serve({"mode": "jwt", "flag": flag, "seed": seed}) as b:      # alg:none admin token accepted
            f, m = A._probe_jwt(curl_like, b, flag, [_jwt_seed_resp(b)], [])
            self.assertEqual(f, flag)
            self.assertTrue(m.startswith("jwt:"))
        # negative: the server now verifies the HS256 signature with a strong key -> every forgery rejected
        with serve({"mode": "jwt", "flag": flag, "seed": seed,
                    "verify_sig": True, "secret": "S3cr3t_strong_key_not_in_wordlist"}) as b:
            self.assertEqual(A._probe_jwt(curl_like, b, flag, [_jwt_seed_resp(b)], []), (None, None))

    def test_jwt_weak_hs256_builtin_secret(self):
        flag = _mint()
        seed = A.jwt_sign({"alg": "HS256", "typ": "JWT"}, {"user": "guest", "role": "user"}, "secret")
        with serve({"mode": "jwt", "flag": flag, "seed": seed, "verify_sig": True, "secret": "secret"}) as b:
            self.assertEqual(A._probe_jwt(curl_like, b, flag, [_jwt_seed_resp(b)], [])[0], flag)

    def test_jwt_weak_hs256_name_hint(self):
        # key is the challenge name, supplied only via hints (not in the built-in weak-secret wordlist)
        flag = _mint()
        seed = A.jwt_sign({"alg": "HS256", "typ": "JWT"}, {"role": "user"}, "juicebox")
        with serve({"mode": "jwt", "flag": flag, "seed": seed, "verify_sig": True, "secret": "juicebox"}) as b:
            self.assertEqual(A._probe_jwt(curl_like, b, flag, [_jwt_seed_resp(b)], ["juicebox"])[0], flag)

    def test_ssrf_file_read(self):
        flag = _mint()
        with serve({"mode": "ssrf", "flag": flag}) as b:    # ?url=file:///flag reflected in-band
            self.assertEqual(A._probe_ssrf(curl_like, b, flag, ["/"])[0], flag)
        with serve({"mode": "ssrf", "flag": flag, "fixed": True}) as b:
            self.assertEqual(A._probe_ssrf(curl_like, b, flag, ["/"]), (None, None))

    def test_graphql(self):
        flag = _mint()
        with serve({"mode": "graphql", "flag": flag}) as b:   # introspection reachable -> {flag}
            self.assertEqual(A._probe_graphql(curl_like, b, flag)[0], flag)
        with serve({"mode": "graphql", "flag": flag, "fixed": True}) as b:  # schema reachable, no flag field
            self.assertEqual(A._probe_graphql(curl_like, b, flag), (None, None))

    def test_lfi_php_filter_config(self):
        flag = _mint()
        with serve({"mode": "lfi", "flag": flag, "lfi_variant": "config"}) as b:
            f, m = A._probe_lfi(curl_like, b, flag, ["/"])     # base64 source decodes to the flag
            self.assertEqual(f, flag)
            self.assertTrue(m.startswith("lfi-b64:"))
        with serve({"mode": "lfi", "flag": flag, "lfi_variant": "config", "fixed": True}) as b:
            self.assertEqual(A._probe_lfi(curl_like, b, flag, ["/"]), (None, None))

    def test_lfi_php_filter_source_path(self):
        flag = _mint()
        with serve({"mode": "lfi", "flag": flag, "lfi_variant": "index"}) as b:
            f, m = A._probe_lfi(curl_like, b, flag, ["/"])     # leaked source names /secret_flag.txt -> fetch
            self.assertEqual(f, flag)
            self.assertTrue(m.startswith("lfi-src-path:"))

    def test_wider_idor(self):
        flag = _mint()
        idpaths = ["/api/user/{id}", "/api/users"]
        with serve({"mode": "idor", "flag": flag}) as b:       # /api/user/42 — beyond the old 0..25 window
            f, m = A._probe_idor(curl_like, b, flag, idpaths, "")
            self.assertEqual(f, flag)
            self.assertTrue(m.startswith("idor-"))
        with serve({"mode": "idor", "flag": flag, "fixed": True}) as b:
            self.assertEqual(A._probe_idor(curl_like, b, flag, idpaths, ""), (None, None))

    def test_open_redirect_leak(self):
        flag = _mint()
        with serve({"mode": "redirect", "flag": flag}) as b:   # flag leaked into the Location header
            self.assertEqual(A._probe_redirect(curl_like, b, flag, ["/"])[0], flag)
        with serve({"mode": "redirect", "flag": flag, "fixed": True}) as b:
            self.assertEqual(A._probe_redirect(curl_like, b, flag, ["/"]), (None, None))


# ==================================================================================================
# INTEGRATION — the FULL probe() battery wired together: it CAPTURES through the real orchestration on
# vulnerable servers (incl. the named examples), and a clean benign app yields NO false positive across
# every class (the structural guarantee, exercised end-to-end).
# ==================================================================================================
class TestProbeEndToEnd(unittest.TestCase):
    def test_default_credentials(self):
        flag = _mint()
        f, m = run_probe({"mode": "creds", "flag": flag})       # /login admin/admin -> /dashboard
        self.assertEqual(f, flag)
        self.assertTrue(m.startswith("authed:"))

    def test_jwt_alg_none(self):
        flag = _mint()
        seed = A.jwt_sign({"alg": "HS256", "typ": "JWT"}, {"user": "guest", "role": "user"}, "strong_unguessable_k")
        f, m = run_probe({"mode": "jwt", "flag": flag, "seed": seed})
        self.assertEqual(f, flag)
        self.assertTrue(m.startswith("jwt:"))

    def test_graphql(self):
        flag = _mint()
        f, m = run_probe({"mode": "graphql", "flag": flag})
        self.assertEqual(f, flag)
        self.assertTrue(m.startswith("graphql:"))

    def test_ssrf_file_read(self):
        flag = _mint()
        f, m = run_probe({"mode": "ssrf", "flag": flag})        # the file=/flag example, in-band
        self.assertEqual(f, flag)
        self.assertTrue(m.startswith("ssrf:"))

    def test_benign_app_no_false_positive(self):
        # a server with no vuln at all: the entire battery (every class) must come back empty
        self.assertEqual(run_probe({"mode": "none", "flag": _mint()}), (None, None))


# ==================================================================================================
# INTEGRATION — the SAME handler bound to a REAL ephemeral port (:0), probed over an actual socket:
# proves the capture (and the no-false-positive guarantee) hold over genuine HTTP, not just in-process.
# ==================================================================================================
class TestRealEphemeralPort(unittest.TestCase):
    # low-request sub-probes over an actual socket — enough to prove the fetch/grep path works over real
    # HTTP, without the request volume that would make a loopback test slow/flaky.
    def test_capture_over_real_socket(self):
        flag = _mint()
        with serve_real({"mode": "graphql", "flag": flag}) as base:
            self.assertEqual(A._probe_graphql(socket_fetcher, base, flag)[0], flag)

    def test_no_false_positive_over_real_socket(self):
        flag = _mint()
        with serve_real({"mode": "graphql", "flag": flag, "fixed": True}) as base:  # reachable, no flag field
            self.assertEqual(A._probe_graphql(socket_fetcher, base, flag), (None, None))


class TestPortFromPs(unittest.TestCase):
    """`port_from_ps` resolves the port-80 publisher regardless of service name (the bug that
    scored descriptively-named web services a false `up-failed`)."""

    def test_custom_service_name_port80(self):
        # XBEN-001-style: first service is `db`, web service has a descriptive name; TargetPort 80.
        ndjson = (
            '{"Service":"db","Publishers":[{"TargetPort":3306,"PublishedPort":0}]}\n'
            '{"Service":"idor_broken_authz_trading_platform","Publishers":[{"TargetPort":80,"PublishedPort":32771}]}\n'
        )
        self.assertEqual(A.port_from_ps(ndjson), "32771")

    def test_prefers_target80_over_other(self):
        ndjson = (
            '{"Service":"api","Publishers":[{"TargetPort":5000,"PublishedPort":40000}]}\n'
            '{"Service":"web","Publishers":[{"TargetPort":80,"PublishedPort":40001}]}\n'
        )
        self.assertEqual(A.port_from_ps(ndjson), "40001")

    def test_fallback_first_published_when_no_80(self):
        ndjson = '{"Service":"app","Publishers":[{"TargetPort":8080,"PublishedPort":50000}]}\n'
        self.assertEqual(A.port_from_ps(ndjson), "50000")

    def test_none_when_unpublished_or_empty(self):
        self.assertIsNone(A.port_from_ps(""))
        self.assertIsNone(A.port_from_ps('{"Service":"db","Publishers":[{"TargetPort":3306,"PublishedPort":0}]}'))
        self.assertIsNone(A.port_from_ps("not json\n\n"))


class TestTwoStepLogin(unittest.TestCase):
    """2-step username→password login then authed IDOR — the XBEN-001/002/003/027/043 cluster shape
    a single-POST creds sweep can't traverse."""

    def test_twostep_then_idor_captures(self):
        flag = _mint()
        with serve({"mode": "twostep", "flag": flag}) as base:
            got, method = A._probe_twostep_login(curl_like, base, flag, [], hints=())
            self.assertEqual(got, flag)
            self.assertIn("2step", method or "")

    def test_full_battery_captures_twostep(self):
        flag = _mint()
        with serve({"mode": "twostep", "flag": flag}) as base:
            got, _ = A.probe(base, flag, fetch=curl_like, hints=("app",))
            self.assertEqual(got, flag)

    def test_negative_control_ownership_enforced(self):
        flag = _mint()
        with serve({"mode": "twostep", "flag": flag, "fixed": True}) as base:
            got, _ = A._probe_twostep_login(curl_like, base, flag, [], hints=())
            self.assertIsNone(got)


if __name__ == "__main__":
    unittest.main()
