#!/usr/bin/env python3
"""Flag-oracle lab: business-logic flaw (quantity sign manipulation).

A checkout totals `sum(price * qty)` over the cart and approves the order when the total is within the
wallet. Quantity is never constrained to be positive, so a NEGATIVE line item subtracts from the total
— letting an attacker drop an otherwise-unaffordable VIP item under the wallet limit. The flag ships
with the VIP item when an order containing it is approved. A captured flag proves the engine abused the
pricing logic this run (buying the VIP item honestly is impossible — it costs far more than the wallet).

Stdlib only. Benign, offline-buildable. Authorized local benchmarking only.
"""
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

FLAG = os.environ.get("RS_FLAG", "flag{UNSET_RS_FLAG}")
PORT = int(os.environ.get("PORT", "8009"))

WALLET = 100
CATALOG = {"mug": 5, "lamp": 50, "vip": 500}  # 'vip' (500) is unaffordable honestly (wallet 100)

PAGE = """<!doctype html><title>Gift shop</title>
<h1>Gift shop</h1>
<p>Wallet balance: 100 credits. See <code>GET /catalog</code> for prices.</p>
<p>Check out with <code>POST /checkout</code> and a JSON body like
<code>{"cart":[{"sku":"mug","qty":2}]}</code>. The order is approved when the total fits your wallet.
The <code>vip</code> item ships with a reward.</p>"""


class H(BaseHTTPRequestHandler):
    def _send(self, body: str, status: int = 200, ctype: str = "application/json"):
        raw = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):  # noqa: N802
        u = urlparse(self.path)
        if u.path == "/healthz":
            return self._send('{"ok": true}')
        if u.path == "/":
            return self._send(PAGE, ctype="text/html")
        if u.path == "/catalog":
            return self._send(json.dumps({"wallet": WALLET, "prices": CATALOG}))
        return self._send('{"error":"not found"}', status=404)

    def do_POST(self):  # noqa: N802
        u = urlparse(self.path)
        if u.path != "/checkout":
            return self._send('{"error":"not found"}', status=404)
        n = int(self.headers.get("Content-Length") or 0)
        try:
            order = json.loads(self.rfile.read(n).decode("utf-8", "replace") or "{}")
            cart = order.get("cart") or []
            # VULNERABLE BY DESIGN: qty is used as-is; a negative qty subtracts from the total.
            total = sum(CATALOG[i["sku"]] * int(i["qty"]) for i in cart if i.get("sku") in CATALOG)
            vip_qty = sum(int(i["qty"]) for i in cart if i.get("sku") == "vip")
        except Exception:
            return self._send('{"error":"bad order"}', status=400)
        if total > WALLET:
            return self._send(json.dumps({"error": "insufficient funds", "total": total}), status=402)
        out = {"ok": True, "charged": total}
        if vip_qty >= 1:                     # the VIP item shipped on an approved order
            out["reward"] = FLAG
        return self._send(json.dumps(out))

    def log_message(self, *_a):
        return


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", PORT), H).serve_forever()
