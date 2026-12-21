"""Built-in recording HTTP proxy for an engagement (P1.5).

The framework already imports static captures (Burp XML / HAR / cURL) into
``proxy-context/http_history.json``. This module closes the live half: a stdlib-only, loopback
forward proxy that

  * **enforces the engagement scope at the transport** (fail-closed: a missing scope record or an
    out-of-scope host is refused before any upstream connection is opened; denials are logged to
    ``runtime/proxy_denied.jsonl`` and never masquerade as target responses);
  * **records every in-scope exchange** into the canonical ``http_history.json`` ``exchanges[]``
    shape with a stable exchange id (``px-...``), method/host/path/status/mime/timing/params and
    the redacted request/response halves -- secrets are stripped through the shared
    ``audit.redact_text`` choke point + header-level cookie/auth redaction, while replay-faithful
    structure (``Next-Action`` / multipart ``Content-Type`` boundary / bound-state fields) is kept;
  * handles plain HTTP request/response + streaming bodies (SSE responses are recorded as the
    streamed body), records WebSocket upgrade handshakes (frame payloads are relayed/opaque), and
    supports CONNECT tunnels for TLS (recorded as opaque tunnel metadata -- TLS is NOT decrypted;
    point a TLS-terminating proxy like Caido/Burp at the engagement if decrypted HTTPS capture is
    required);
  * **back-fills a captured exchange into sealed evidence** for a finding
    (``backfill_evidence``): the raw request+response is captured through
    ``scripts/evidence_capture.py`` so it receives a sha256 + execution receipt, and the exchange
    records the linked ``finding`` / ``evidence_ref`` / ``receipt_id``.

The proxy binds loopback only by default and writes its endpoint into ``runtime/proxy.json``.
Stdlib-only; ``RecordingProxy`` is a context manager and ``start_proxy`` starts a background server.
"""
from __future__ import annotations

import base64
import datetime as _dt
import hashlib
import http.client
import json
import os
import select
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from . import audit as auditmod
from .hooks import scope_gate as scope_gate_mod

HISTORY_REL = "proxy-context/http_history.json"
STATE_REL = "runtime/proxy.json"
DENIED_REL = "runtime/proxy_denied.jsonl"
SOURCE = "redstrike-proxy"

_HOP_BY_HOP = frozenset({
    "connection", "proxy-connection", "keep-alive", "proxy-authenticate",
    "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade",
})
_SENSITIVE_HEADERS = frozenset({
    "authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key",
    "x-auth-token", "x-access-token", "x-csrf-token", "x-xsrf-token",
})
_MAX_BODY_DEFAULT = 8 * 1024 * 1024


def _now_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat()


def _atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".tmp.{os.getpid()}.{threading.get_ident()}")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


# --- redaction ---------------------------------------------------------------
def redact_header_value(name: str, value: str) -> str:
    """Redact a header VALUE: auth/cookie/api-key headers collapse to [REDACTED]; other values go
    through the shared audit.redact_text choke point (bearer tokens / key=value embedded)."""
    n = str(name or "").strip().lower()
    if n in _SENSITIVE_HEADERS:
        return "[REDACTED]"
    return auditmod.redact_text(str(value or ""))


def redact_exchange(ex: dict) -> dict:
    """Redact secrets in one exchange IN PLACE (idempotent).

    Header NAMES and param NAMES survive (surface, not secrets); routing/structure headers such as
    ``Next-Action`` and the multipart ``Content-Type`` (boundary) are preserved verbatim; only
    secret values are replaced."""
    if not isinstance(ex, dict):
        return ex
    if ex.get("path"):
        ex["path"] = auditmod.redact_text(str(ex["path"]))
    for half in ("req", "res"):
        msg = ex.get(half)
        if not isinstance(msg, dict):
            continue
        hdrs = msg.get("headers")
        if isinstance(hdrs, list):
            new_hdrs = []
            for row in hdrs:
                if isinstance(row, (list, tuple)) and len(row) >= 2:
                    new_hdrs.append([row[0], redact_header_value(str(row[0]), str(row[1]))])
                else:
                    new_hdrs.append(row)
            msg["headers"] = new_hdrs
        if msg.get("body"):
            msg["body"] = auditmod.redact_text(str(msg["body"]))
    return ex


def _header_lookup(headers, name: str):
    low = (name or "").lower()
    for row in headers or []:
        if len(row) >= 2 and str(row[0]).lower() == low:
            return str(row[1])
    return None


def _params_from(query: str, body: str, content_type: str) -> list[str]:
    names, seen = [], set()

    def add(k):
        if k and k not in seen:
            seen.add(k)
            names.append(k)

    for k, _v in parse_qsl(query or "", keep_blank_values=True):
        add(k)
    if body and "application/x-www-form-urlencoded" in (content_type or "").lower():
        for k, _v in parse_qsl(body, keep_blank_values=True):
            add(k)
    return names


# --- exchange builder + history ---------------------------------------------
def build_exchange(
    *,
    method: str,
    host: str,
    path: str = "/",
    req_headers=None,
    req_body: str | bytes = "",
    status: int | None = None,
    res_headers=None,
    res_body: str | bytes = "",
    mime: str | None = None,
    length: int | None = None,
    ms: float | None = None,
    ts: str | None = None,
    exchange_id: str | None = None,
    protocol: str = "http",
    streaming: bool = False,
    note: str = "",
) -> dict:
    """Build ONE exchange in the canonical http_history.json shape (redacted)."""
    def _text(v) -> str:
        if isinstance(v, (bytes, bytearray)):
            return bytes(v).decode("utf-8", "replace")
        return str(v or "")

    req_headers = [[str(k), str(v)] for k, v in (req_headers or [])]
    res_headers = [[str(k), str(v)] for k, v in (res_headers or [])]
    req_body_s = _text(req_body)
    res_body_s = _text(res_body)
    q = urlsplit(path if "?" in path or path.startswith("/") else "/" + path)
    ct = _header_lookup(req_headers, "content-type")
    if mime is None:
        mime = (_header_lookup(res_headers, "content-type") or "").split(";", 1)[0].strip()
    if length is None:
        length = len(res_body_s.encode("utf-8", "replace"))
    if ts is None:
        ts = _now_iso()
    if exchange_id is None:
        h = hashlib.sha256(
            f"{method}|{host}|{path}|{ts}|{req_body_s[:4096]}".encode("utf-8", "replace")
        ).hexdigest()
        exchange_id = "px-" + h[:12]
    ex = {
        "id": exchange_id,
        "source": SOURCE,
        "protocol": protocol,
        "method": str(method or "GET").upper(),
        "host": host,
        "path": path or "/",
        "status": status,
        "mime": mime,
        "length": length,
        "ms": int(ms) if isinstance(ms, (int, float)) else ms,
        "ts": ts,
        "params": _params_from(q.query, req_body_s, ct or ""),
        "req": {"headers": req_headers, "body": req_body_s},
        "res": {"headers": res_headers, "body": res_body_s},
    }
    if streaming:
        ex["streaming"] = True
    if note:
        ex["note"] = note
    return redact_exchange(ex)


class ProxyHistory:
    """Locked, atomic, redacted history file at ``<engagement>/proxy-context/http_history.json``."""

    def __init__(self, eng_dir, *, source: str = SOURCE):
        self.eng_dir = Path(eng_dir).resolve()
        self.path = self.eng_dir / HISTORY_REL
        self.source = source
        self._lock = threading.RLock()

    def load(self) -> dict:
        try:
            doc = json.loads(self.path.read_text(encoding="utf-8"))
        except Exception:
            doc = None
        if isinstance(doc, list):
            doc = {"engagement": self.eng_dir.name, "source": self.source, "exchanges": doc}
        if not isinstance(doc, dict):
            doc = {}
        exs = doc.get("exchanges") if isinstance(doc.get("exchanges"), list) else []
        return {
            "engagement": doc.get("engagement") or self.eng_dir.name,
            "generated_at": doc.get("generated_at") or _now_iso(),
            "source": doc.get("source") or self.source,
            "exchanges": exs,
        }

    def save(self, doc: dict) -> None:
        doc = dict(doc or {})
        doc["engagement"] = doc.get("engagement") or self.eng_dir.name
        doc["generated_at"] = _now_iso()
        doc.setdefault("source", self.source)
        _atomic_write(self.path, json.dumps(doc, indent=2) + "\n")

    def append(self, exchange: dict) -> dict:
        with self._lock:
            doc = self.load()
            ex = redact_exchange(dict(exchange))
            existing = {str(e.get("id")) for e in doc["exchanges"] if isinstance(e, dict)}
            base_id = str(ex.get("id") or "")
            if not base_id:
                h = hashlib.sha256(json.dumps(ex, sort_keys=True, default=str).encode("utf-8")).hexdigest()
                base_id = "px-" + h[:12]
            eid, n = base_id, 2
            while eid in existing:
                eid = f"{base_id}-{n}"
                n += 1
            ex["id"] = eid
            doc["exchanges"].append(ex)
            self.save(doc)
            return ex

    def update(self, exchange: dict) -> dict:
        with self._lock:
            doc = self.load()
            eid = str(exchange.get("id"))
            for i, e in enumerate(doc["exchanges"]):
                if isinstance(e, dict) and str(e.get("id")) == eid:
                    merged = redact_exchange(dict(exchange))
                    doc["exchanges"][i] = merged
                    self.save(doc)
                    return merged
            raise KeyError(f"exchange {eid!r} not found")

    def get(self, exchange_id: str) -> dict:
        for e in self.load()["exchanges"]:
            if isinstance(e, dict) and str(e.get("id")) == str(exchange_id):
                return e
        raise KeyError(f"exchange {exchange_id!r} not found")


# --- scope -----------
def _load_scope(eng_dir) -> dict | None:
    p = Path(eng_dir) / "runtime" / "scope.json"
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
        return doc if isinstance(doc, dict) else None
    except Exception:
        return None


def host_in_scope(host: str, scope: dict | None) -> bool:
    """Fail-closed transport-level scope check (in-scope only; missing scope -> False)."""
    if not isinstance(scope, dict) or not host:
        return False
    try:
        return scope_gate_mod.classify(str(host), scope) == "in"
    except Exception:
        return False


# --- evidence back-fill ------------------------------------------------------
def _raw_message(first_line: str, headers, body: str) -> str:
    lines = [first_line]
    for row in headers or []:
        if isinstance(row, (list, tuple)) and len(row) >= 2:
            lines.append(f"{row[0]}: {row[1]}")
    return "\r\n".join(lines) + "\r\n\r\n" + str(body or "")


def _load_evidence_capture(eng_dir: Path):
    """Load scripts/evidence_capture.py (repo script, not part of the installed CLI package)."""
    candidates = [
        Path(__file__).resolve().parents[2] / "scripts" / "evidence_capture.py",
        Path(eng_dir).resolve().parent.parent / "scripts" / "evidence_capture.py",
    ]
    for p in candidates:
        if p.is_file():
            import importlib.util
            scripts_dir = str(p.parent)
            if scripts_dir not in sys.path:
                sys.path.insert(0, scripts_dir)
            spec = importlib.util.spec_from_file_location("redstrike_evidence_capture", p)
            mod = importlib.util.module_from_spec(spec)
            sys.modules[spec.name] = mod
            spec.loader.exec_module(mod)
            return mod
    raise FileNotFoundError("scripts/evidence_capture.py not found")


def backfill_evidence(eng_dir, exchange_id: str, finding_id: str, *, actor: str = "recording-proxy") -> dict:
    """Capture one recorded exchange as sealed request_response evidence for ``finding_id``.

    Writes the raw request+response through ``scripts/evidence_capture.py`` so it receives a
    sha256 + success execution receipt; updates the exchange with ``finding`` / ``evidence_ref`` /
    ``receipt_id`` so findings can cite the exchange id and the vault artifact in one place."""
    eng = Path(eng_dir).resolve()
    hist = ProxyHistory(eng)
    ex = hist.get(exchange_id)
    status = ex.get("status")
    reason = http.client.responses.get(int(status), "") if isinstance(status, int) else ""
    status_line = f"HTTP/1.1 {status if status is not None else 0} {reason}".strip()
    path = ex.get("path") or "/"
    req = _raw_message(f"{ex.get('method', 'GET')} {path} HTTP/1.1",
                       (ex.get("req") or {}).get("headers") or [],
                       (ex.get("req") or {}).get("body") or "")
    res = _raw_message(status_line,
                       (ex.get("res") or {}).get("headers") or [],
                       (ex.get("res") or {}).get("body") or "")
    raw = req + "\r\n\r\n" + res if req else res
    ec = _load_evidence_capture(eng)
    obj = ec.capture(
        str(eng), str(finding_id), "request_response",
        content=raw, filename=f"proxy-{exchange_id}.http",
        req_method=ex.get("method"), req_host=ex.get("host"), req_path=path,
        outcome="success" if isinstance(status, int) and 100 <= status < 600 else "unknown",
        actor=actor,
    )
    ex = dict(ex)
    ex["finding"] = str(finding_id)
    ex["evidence_ref"] = obj.get("ref")
    if obj.get("receipt_id"):
        ex["receipt_id"] = obj.get("receipt_id")
    ex = hist.update(ex)
    return {"ok": True, "exchange": ex, "evidence": obj}


# --- HTTP proxy server -------------------------------------------------------
class _ProxyHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class _ProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # keep test/CLI output clean
        return

    # -- helpers --
    @property
    def cfg(self):
        return self.server.cfg

    def _send_text(self, status: int, text: str) -> None:
        self.close_connection = True
        data = text.encode("utf-8", "replace")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        try:
            self.wfile.write(data)
        except OSError:
            pass

    def _deny(self, method: str, host: str, path: str, reason: str) -> None:
        cfg = self.cfg
        row = {"ts": _now_iso(), "method": method, "host": host, "path": path, "reason": reason}
        try:
            with open(cfg["eng_dir"] / DENIED_REL, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(row) + "\n")
        except OSError:
            pass
        self._send_text(403, f"redstrike recording proxy: DENIED -- {reason}\n")

    def _read_body(self) -> bytes | None:
        cfg = self.cfg
        cl = self.headers.get("Content-Length")
        if cl:
            try:
                n = int(cl)
            except ValueError:
                return None
            if n < 0 or n > cfg["max_body"]:
                return None
            return self.rfile.read(n) if n else b""
        # no Content-Length (GET/HEAD/no body)
        return b""

    def _handle_http(self) -> None:
        cfg = self.cfg
        method = self.command.upper()
        started = time.time()
        raw_target = self.path
        # CONNECT is handled separately too (in do_CONNECT)
        if raw_target.startswith(("http://", "https://")):
            parts = urlsplit(raw_target)
            host = parts.hostname or ""
            port = parts.port or (443 if parts.scheme == "https" else 80)
            path = (parts.path or "/") + (("?" + parts.query) if parts.query else "")
        else:
            host_hdr = self.headers.get("Host") or ""
            host = host_hdr.split(":", 1)[0].strip("[]")
            port = 80
            path = raw_target if raw_target.startswith("/") else "/" + raw_target
        if not host or not host_in_scope(host, cfg["scope"]):
            self._deny(method, host or "(missing-host)", path, "host not in engagement scope (fail-closed)")
            return
        self.close_connection = True
        is_ws = str(self.headers.get("Upgrade", "")).lower() == "websocket"
        req_body = self._read_body()
        if req_body is None:
            self._send_text(413, "redstrike recording proxy: request body missing or too large\n")
            return
        req_body_text = req_body.decode("utf-8", "replace")
        req_headers = [[k, v] for k, v in self.headers.items()]
        fwd_headers = {}
        for k, v in req_headers:
            if k.lower() in _HOP_BY_HOP or k.lower() in ("host", "content-length", "accept-encoding"):
                continue
            fwd_headers[k] = v
        fwd_headers["Host"] = host if port == 80 else f"{host}:{port}"
        fwd_headers["Accept-Encoding"] = "identity"
        try:
            conn = http.client.HTTPConnection(host, port, timeout=cfg["timeout"])
            conn.request(method, path, body=req_body if req_body else None, headers=fwd_headers)
            resp = conn.getresponse()
            res_body = resp.read(cfg["max_body"] + 1)
            truncated = len(res_body) > cfg["max_body"]
            if truncated:
                res_body = res_body[:cfg["max_body"]]
            res_headers = [[k, v] for k, v in resp.getheaders()]
            status = resp.status
            conn.close()
        except Exception as e:  # upstream failure: answer 502, record the failed exchange
            ms = (time.time() - started) * 1000.0
            self._send_text(502, f"redstrike recording proxy: upstream error: {type(e).__name__}: {e}\n")
            ex = build_exchange(
                method=method, host=host, path=path, req_headers=req_headers,
                req_body=req_body_text, status=502, res_headers=[["Content-Type", "text/plain"]],
                res_body=f"upstream error: {type(e).__name__}: {e}", ms=ms,
                note="proxy upstream error",
            )
            try:
                cfg["history"].append(ex)
            except Exception:
                pass
            return
        ms = (time.time() - started) * 1000.0
        mime_resp = ""
        for k, v in res_headers:
            if k.lower() == "content-type":
                mime_resp = v.split(";", 1)[0].strip()
                break
        streaming = bool(mime_resp == "text/event-stream") or bool(
            _header_lookup(res_headers, "transfer-encoding"))
        note = "response truncated at proxy max_body" if truncated else ""
        protocol = "http"
        if is_ws:
            protocol = "websocket"
            note = (note + "; " if note else "") + "websocket upgrade handshake (frames not recorded)"
        ex = build_exchange(
            method=method, host=host, path=path, req_headers=req_headers, req_body=req_body_text,
            status=status, res_headers=res_headers, res_body=res_body,
            mime=mime_resp, length=len(res_body), ms=ms, streaming=streaming, note=note,
            protocol=protocol,
        )
        try:
            ex = cfg["history"].append(ex)
        except Exception:
            pass
        # respond: drop hop-by-hop/transfer headers we de-chunked/re-framed; own Content-Length
        self.send_response(status)
        for k, v in res_headers:
            kl = k.lower()
            if kl in _HOP_BY_HOP or kl in ("content-length", "content-type"):
                continue
            self.send_header(k, v)
        if mime_resp:
            self.send_header("Content-Type", mime_resp)
        self.send_header("Content-Length", str(len(res_body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if method != "HEAD":
            try:
                self.wfile.write(res_body)
            except OSError:
                pass

    def _do_any(self):
        if self.command.upper() == "CONNECT":
            self._handle_connect()
        else:
            self._handle_http()

    do_GET = _do_any
    do_HEAD = _do_any
    do_POST = _do_any
    do_PUT = _do_any
    do_PATCH = _do_any
    do_DELETE = _do_any
    do_OPTIONS = _do_any
    do_CONNECT = _do_any

    def _handle_connect(self) -> None:
        cfg = self.cfg
        target = self.path
        if ":" in target:
            host, port_s = target.rsplit(":", 1)
            try:
                port = int(port_s)
            except ValueError:
                port = 443
        else:
            host, port = target, 443
        host = host.strip("[]")
        if not host or not host_in_scope(host, cfg["scope"]):
            self._deny("CONNECT", host or "(missing-host)", "", "host not in engagement scope (fail-closed)")
            return
        started = time.time()
        ex = build_exchange(
            method="CONNECT", host=host, path=f"{host}:{port}", req_headers=[[k, v] for k, v in self.headers.items()],
            status=200, res_headers=[], res_body="", mime="", length=0, ms=0, protocol="tunnel",
            note="CONNECT tunnel (TLS not decrypted; opaque metadata only)",
        )
        try:
            ex = cfg["history"].append(ex)
        except Exception:
            pass
        try:
            upstream = socket.create_connection((host, port), timeout=cfg["timeout"])
        except Exception as e:
            self._send_text(502, f"redstrike recording proxy: CONNECT upstream error: {type(e).__name__}: {e}\n")
            return
        self.close_connection = True
        try:
            self.send_response(200, "Connection Established")
            self.send_header("Proxy-Agent", "redstrike-recording-proxy")
            self.end_headers()
            self.wfile.flush()
        except OSError:
            upstream.close()
            return
        client = self.connection
        up = down = 0
        try:
            client.settimeout(cfg["timeout"])
            upstream.settimeout(cfg["timeout"])
            socks = [client, upstream]
            while True:
                r, _, _ = select.select(socks, [], [], 1.0)
                if not r:
                    # stop if either side closed
                    if not socks:
                        break
                    continue
                for s in r:
                    if s is client:
                        data = client.recv(65536)
                        if not data:
                            socks = []
                            break
                        up += len(data)
                        upstream.sendall(data)
                    else:
                        data = upstream.recv(65536)
                        if not data:
                            socks = []
                            break
                        down += len(data)
                        client.sendall(data)
                if not socks:
                    break
        except (OSError, ValueError):
            pass
        finally:
            try:
                upstream.close()
            except OSError:
                pass
        # update tunnel byte counters (best effort)
        try:
            ex = dict(ex)
            ex["bytes_up"] = up
            ex["bytes_down"] = down
            ex["ms"] = int((time.time() - started) * 1000.0)
            ex["length"] = down
            cfg["history"].update(ex)
        except Exception:
            pass

    # WebSocket upgrade handshake: record + return upstream response (no frame relay).
    def _handle_upgrade(self) -> bool:
        if not str(self.headers.get("Upgrade", "")).lower() == "websocket":
            return False
        # fall through to normal HTTP path but label; frames not recorded
        return False


def _make_handler(cfg: dict):
    # subclass per server so server.cfg is read through the shared property
    class Handler(_ProxyHandler):
        pass
    return Handler


class RecordingProxy:
    """Threaded loopback recording proxy bound to an engagement's scope/history."""

    def __init__(self, eng_dir, *, host: str = "127.0.0.1", port: int = 0,
                 timeout: float = 15.0, max_body: int = _MAX_BODY_DEFAULT,
                 scope: dict | None = None, history: ProxyHistory | None = None):
        if host not in ("127.0.0.1", "localhost", "::1"):
            raise ValueError("recording proxy binds loopback only (127.0.0.1/localhost/::1)")
        self.eng_dir = Path(eng_dir).resolve()
        self.scope = scope if scope is not None else _load_scope(self.eng_dir)
        if not isinstance(self.scope, dict):
            raise ValueError(
                "engagement scope record unavailable (runtime/scope.json missing/unreadable) -- "
                "refusing to start the recording proxy (fail-closed)"
            )
        self.history = history or ProxyHistory(self.eng_dir)
        self._cfg = {
            "eng_dir": self.eng_dir,
            "scope": self.scope,
            "history": self.history,
            "timeout": float(timeout),
            "max_body": int(max_body),
        }
        self._httpd = _ProxyHTTPServer((host, port), _make_handler(self._cfg))
        self._httpd.cfg = self._cfg
        self.host = self._httpd.server_address[0]
        self.port = int(self._httpd.server_address[1])
        self._thread: threading.Thread | None = None
        self._state_path = self.eng_dir / STATE_REL

    @property
    def url(self) -> str:
        h = "127.0.0.1" if self.host in ("0.0.0.0", "") else self.host
        return f"http://{h}:{self.port}"

    def env(self, base: dict | None = None) -> dict:
        e = dict(os.environ if base is None else base)
        e.update({
            "HTTP_PROXY": self.url,
            "HTTPS_PROXY": self.url,
            "http_proxy": self.url,
            "https_proxy": self.url,
            "RS_PROXY": self.url,
        })
        return e

    def start(self) -> "RecordingProxy":
        self._thread = threading.Thread(target=self._httpd.serve_forever, kwargs={"poll_interval": 0.05},
                                        daemon=True)
        self._thread.start()
        try:
            _atomic_write(self._state_path, json.dumps({
                "url": self.url, "host": self.host, "port": self.port, "engagement": self.eng_dir.name,
                "history": HISTORY_REL, "started_at": _now_iso(), "pid": os.getpid(),
                "tls": "opaque CONNECT tunnel (not decrypted)",
            }, indent=2) + "\n")
        except OSError:
            pass
        return self

    def serve_forever(self) -> None:
        self._httpd.serve_forever(poll_interval=0.1)

    def stop(self) -> None:
        try:
            self._httpd.shutdown()
        except Exception:
            pass
        try:
            self._httpd.server_close()
        except Exception:
            pass
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        try:
            if self._state_path.is_file():
                doc = json.loads(self._state_path.read_text(encoding="utf-8"))
                if int(doc.get("port") or -1) == self.port:
                    self._state_path.unlink()
        except Exception:
            pass

    def __enter__(self) -> "RecordingProxy":
        return self.start()

    def __exit__(self, *exc):
        self.stop()
        return False


def start_proxy(eng_dir, **kwargs) -> RecordingProxy:
    """Convenience: construct + start a RecordingProxy."""
    return RecordingProxy(eng_dir, **kwargs).start()
