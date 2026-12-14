#!/usr/bin/env python3
"""
Unit tests for recon_norm.py — the ONE canonical recon-normalization module (T2.1).

recon_norm is the single source of truth the four gate-spine normalizers route through, so the host /
URL-path / param keying can no longer DIVERGE across modules (the H-F recall bug). These tests pin the
canonical rules AND the cross-module reconciliation: that the refactored call sites in surface.py /
surface_diff.py / recall_audit.py all agree with recon_norm.

Stdlib only, runnable as `python test_recon_norm.py` (the CI convention).
"""
import pathlib
import sys
import unittest

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
sys.path.insert(0, str(SCRIPTS))

import recon_norm as rn  # noqa: E402
import surface as sf  # noqa: E402
import surface_diff as sd  # noqa: E402
import recall_audit as ra  # noqa: E402


class HostKey(unittest.TestCase):
    def test_strips_default_port_keeps_nondefault(self):
        # the canonical rule: h, h:80, http://h/x all key to h; a non-default port stays distinct.
        self.assertEqual(rn.host_key("h"), "h")
        self.assertEqual(rn.host_key("h:80"), "h")                      # :80 default (unknown scheme)
        self.assertEqual(rn.host_key("http://h:80/x?q=1"), "h")
        self.assertEqual(rn.host_key("https://h:443/x"), "h")           # :443 default under https
        self.assertEqual(rn.host_key("h:8443"), "h:8443")              # non-default = distinct service
        self.assertEqual(rn.host_key("http://h:443/x"), "h:443")       # :443 NON-default under http

    def test_scheme_unknown_is_plain_so_443_kept(self):
        # an unschemed string is treated as plain http -> default :80, so a bare h:443 KEEPS :443.
        self.assertEqual(rn.host_key("h:443"), "h:443")

    def test_strips_scheme_userinfo_path_query_and_lowercases(self):
        self.assertEqual(rn.host_key("HTTPS://User:Pw@H.ACME.com/a/b?x=1#f"), "h.acme.com")
        self.assertEqual(rn.host_key("//h/x"), "h")                    # protocol-relative

    def test_trailing_dot_and_empty_and_bare_path(self):
        self.assertEqual(rn.host_key("h."), "h")
        self.assertEqual(rn.host_key("/just/a/path"), "")             # a bare path carries no host
        self.assertEqual(rn.host_key(""), "")
        self.assertEqual(rn.host_key(None), "")

    def test_ipv6_literal(self):
        self.assertEqual(rn.host_key("http://[::1]:80/"), "[::1]")     # :80 default dropped
        self.assertEqual(rn.host_key("[::1]:8080"), "[::1]:8080")      # non-default kept


class HostName(unittest.TestCase):
    def test_strips_every_port_for_name_reconciliation(self):
        self.assertEqual(rn.host_name("h:8443"), "h")
        self.assertEqual(rn.host_name("b.acme.com:443"), "b.acme.com")
        self.assertEqual(rn.host_name("https://app.example.com:443/app"), "app.example.com")
        self.assertEqual(rn.host_name("app.acme.com"), "app.acme.com")
        self.assertEqual(rn.host_name("[::1]:8080"), "[::1]")
        self.assertEqual(rn.host_name("/path"), "")


class NodeKey(unittest.TestCase):
    def test_keeps_scheme_and_path_normalizes_slash_and_default_port(self):
        self.assertEqual(rn.node_key("https://app.acme.com/"), "https://app.acme.com")
        self.assertEqual(rn.node_key("https://app.acme.com:443/x"), "https://app.acme.com/x")
        self.assertEqual(rn.node_key("http://h:80"), "http://h")
        # a pathed endpoint is a DISTINCT node from its root (not collapsed to the host).
        self.assertNotEqual(rn.node_key("https://h/a"), rn.node_key("https://h/b"))
        self.assertNotEqual(rn.node_key("https://h/a"), rn.host_key("https://h/a"))


class UrlPathAndParam(unittest.TestCase):
    def test_url_path_strips_host_query_collapses_slashes(self):
        self.assertEqual(rn.url_path("/_next/image?url=x&w=64"), "/_next/image")
        self.assertEqual(rn.url_path("https://h/a?x=1"), "/a")
        self.assertEqual(rn.url_path("/a//b/"), "/a/b/")              # collapse //, keep trailing /
        self.assertEqual(rn.url_path(""), "")

    def test_param_key_trims_preserves_case(self):
        self.assertEqual(rn.param_key("  Id "), "Id")                  # case preserved (case-sensitive)
        self.assertEqual(rn.param_key("q"), "q")
        self.assertEqual(rn.param_key(""), "")


class PurityAndDeterminism(unittest.TestCase):
    def test_deterministic_and_idempotent(self):
        for v in ("https://User@H:8443/a//b?x=1", "h", "h:80", "app.acme.com:443", "/p"):
            self.assertEqual(rn.host_key(v), rn.host_key(v))
            self.assertEqual(rn.host_key(rn.host_key(v)), rn.host_key(v))  # idempotent
            self.assertEqual(rn.host_name(rn.host_name(v)), rn.host_name(v))


class CallSitesRouteThroughReconNorm(unittest.TestCase):
    """The refactored gate-spine call sites must AGREE with recon_norm — no residual divergence."""

    def test_surface_host_only_is_host_key(self):
        for v in ("h", "h:80", "h:8443", "https://user@h/x?q=1", "/path", "HOST.com"):
            self.assertEqual(sf._host_only(v), rn.host_key(v))

    def test_surface_path_and_params_uses_url_path(self):
        p, names = sf._path_and_params("/_next/image?url=x&w=64")
        self.assertEqual(p, "/_next/image")
        self.assertEqual(names, ["url", "w"])
        self.assertEqual(sf._attr_param("url", "https://h/a?x=1"), "url@/a")

    def test_surface_diff_norm_host_is_node_key(self):
        for v in ("https://app.acme.com/", "https://app.acme.com:443/x", "http://h:80", "h"):
            self.assertEqual(sd._norm_host(v), rn.node_key(v))

    def test_recall_audit_recon_host_norm_is_host_name(self):
        for v in ("app.acme.com", "b.acme.com:443", "https://app.example.com:443/app", "h:8443"):
            self.assertEqual(ra._recon_host_norm(v), rn.host_name(v))


if __name__ == "__main__":
    unittest.main(verbosity=2)
