#!/usr/bin/env python3
"""P1.1 rs_http DNS-pin + redirect-recheck tests (offline; resolver injected)."""
import pathlib
import sys
import unittest
from urllib.request import Request

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
sys.path.insert(0, str(SCRIPTS))

import rs_http  # noqa: E402

SCOPE = {
    "in_scope": {"domains": ["*.acme.com", "app.acme.com"], "cidrs": ["203.0.113.0/24"], "urls": []},
    "out_of_scope": {"domains": ["admin.acme.com"], "cidrs": ["203.0.113.200/29"]},
    "rules": {"rate_limit_rps": 5},
}


class TestDnsPinVerdict(unittest.TestCase):
    def test_in_scope_domain_public_ip_allowed_and_returns_ips(self):
        ok, why, ips = rs_http.dns_pin_verdict(
            "https://app.acme.com/x", SCOPE, resolver=lambda h, p: ["93.184.216.34", "93.184.216.34"])
        self.assertTrue(ok, why)
        self.assertEqual(ips, ["93.184.216.34"])
        self.assertIn("pinned", why.lower())

    def test_out_of_scope_host_refused(self):
        ok, why, ips = rs_http.dns_pin_verdict(
            "https://admin.acme.com/x", SCOPE, resolver=lambda h, p: ["93.184.216.34"])
        self.assertFalse(ok)
        self.assertEqual(ips, [])
        self.assertIn("OUT of scope", why)

    def test_rebinding_to_link_local_metadata_refused(self):
        ok, why, ips = rs_http.dns_pin_verdict(
            "https://app.acme.com/x", SCOPE, resolver=lambda h, p: ["169.254.169.254"])
        self.assertFalse(ok)
        self.assertIn("forbidden local/special", why)

    def test_rebinding_to_loopback_refused(self):
        ok, why, _ = rs_http.dns_pin_verdict(
            "https://app.acme.com/x", SCOPE, resolver=lambda h, p: ["127.0.0.1"])
        self.assertFalse(ok)
        self.assertIn("forbidden local/special", why)

    def test_out_of_scope_cidr_answer_refused(self):
        ok, why, _ = rs_http.dns_pin_verdict(
            "https://app.acme.com/x", SCOPE, resolver=lambda h, p: ["203.0.113.201"])
        self.assertFalse(ok)
        self.assertIn("OUT-of-scope address", why)

    def test_explicit_in_scope_cidr_covers_special_address(self):
        scope = {"in_scope": {"domains": ["app.acme.com"], "cidrs": ["127.0.0.0/8"], "urls": []},
                 "out_of_scope": {"domains": [], "cidrs": []}, "rules": {}}
        ok, why, ips = rs_http.dns_pin_verdict(
            "https://app.acme.com/x", scope, resolver=lambda h, p: ["127.0.0.1"])
        self.assertTrue(ok, why)
        self.assertEqual(ips, ["127.0.0.1"])

    def test_resolver_failure_fails_closed(self):
        def boom(h, p):
            raise OSError("dns down")
        ok, why, ips = rs_http.dns_pin_verdict("https://app.acme.com/x", SCOPE, resolver=boom)
        self.assertFalse(ok)
        self.assertIn("refusing to dial unpinned", why)
        self.assertEqual(ips, [])

    def test_empty_answer_fails_closed(self):
        ok, why, _ = rs_http.dns_pin_verdict("https://app.acme.com/x", SCOPE, resolver=lambda h, p: [])
        self.assertFalse(ok)
        self.assertIn("no addresses", why)

    def test_ip_literal_is_allowed_when_in_scope(self):
        ok, why, ips = rs_http.dns_pin_verdict("https://203.0.113.10/x", SCOPE,
                                                resolver=lambda h, p: (_ for _ in ()).throw(AssertionError()))
        self.assertTrue(ok, why)
        self.assertEqual(ips, ["203.0.113.10"])


class TestRedirectRecheck(unittest.TestCase):
    def test_redirect_to_out_of_scope_refused(self):
        h = rs_http._ScopeRedirectHandler(SCOPE, resolver=lambda host, port: ["93.184.216.34"])
        req = Request("https://app.acme.com/start")
        with self.assertRaises(rs_http.ScopeError) as cm:
            h.redirect_request(req, None, 302, "Found", {"location": "https://admin.acme.com/x"},
                               "https://admin.acme.com/x")
        self.assertIn("refusing redirect", str(cm.exception))

    def test_redirect_to_metadata_ip_refused(self):
        h = rs_http._ScopeRedirectHandler(SCOPE, resolver=lambda host, port: ["169.254.169.254"])
        req = Request("https://app.acme.com/start")
        with self.assertRaises(rs_http.ScopeError) as cm:
            h.redirect_request(req, None, 302, "Found", {"location": "https://app.acme.com/meta"},
                               "https://app.acme.com/meta")
        self.assertIn("forbidden local/special", str(cm.exception))

    def test_in_scope_redirect_allowed_and_updates_pin(self):
        pins = {}
        h = rs_http._ScopeRedirectHandler(SCOPE, resolver=lambda host, port: ["93.184.216.34"], pinned=pins)
        req = Request("https://app.acme.com/start")
        new = h.redirect_request(req, None, 302, "Found", {"location": "https://api.acme.com/next"},
                                 "https://api.acme.com/next")
        self.assertIsInstance(new, Request)
        self.assertEqual(pins.get("api.acme.com"), "93.184.216.34")


class TestPinnedConnectionClasses(unittest.TestCase):
    def test_pinned_connection_connects_to_resolved_ip_and_keeps_host(self):
        calls = {}

        def fake_create_connection(addr, timeout=None, source_address=None):
            calls["addr"] = addr
            return object()
        orig = rs_http.socket.create_connection
        rs_http.socket.create_connection = fake_create_connection
        try:
            c = rs_http._PinnedHTTPConnection("app.acme.com", 80, pinned_ip="93.184.216.34", timeout=5)
            c.connect()
        finally:
            rs_http.socket.create_connection = orig
        self.assertEqual(calls["addr"][0], "93.184.216.34")
        self.assertEqual(c.host, "app.acme.com")


if __name__ == "__main__":
    unittest.main()
