#!/usr/bin/env python3
"""P1.1 egress-allowlist helper tests (resolver injected, no network)."""
import pathlib
import sys
import unittest

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
sys.path.insert(0, str(SCRIPTS))

import egress_allowlist as ea  # noqa: E402

SCOPE = {
    "in_scope": {"domains": ["app.acme.com", "*.acme.com"], "cidrs": ["203.0.113.0/24"],
                 "urls": ["https://portal.acme.com/login"]},
    "out_of_scope": {"domains": [], "cidrs": ["203.0.113.200/29"]},
}


class TestEgressAllowlist(unittest.TestCase):
    def test_resolves_scope_and_provider_hosts_excludes_out_of_scope(self):
        answers = {
            "app.acme.com": ["93.184.216.34", "203.0.113.201"],   # second is in out_of_scope cidr -> drop
            "portal.acme.com": ["93.184.216.35"],
            "api.anthropic.com": ["160.79.104.10"],
        }
        res = ea.allowed_entries(SCOPE, ["api.anthropic.com", "api.anthropic.com"],
                                 resolver=lambda h, p: answers.get(h, []))
        self.assertEqual(res["allowed"], sorted(res["allowed"], key=lambda s: (':' in s, s)))
        self.assertIn("203.0.113.0/24", res["allowed"])
        self.assertIn("93.184.216.34/32", res["allowed"])
        self.assertIn("93.184.216.35/32", res["allowed"])
        self.assertIn("160.79.104.10/32", res["allowed"])
        self.assertNotIn("203.0.113.201/32", res["allowed"])
        self.assertEqual(res["skipped_wildcards"], ["*.acme.com"])

    def test_unresolved_hosts_reported(self):
        res = ea.allowed_entries({"in_scope": {"domains": ["nope.acme.com"], "cidrs": [], "urls": []}},
                                 resolver=lambda h, p: [])
        self.assertEqual(res["unresolved"], ["nope.acme.com"])

    def test_nft_render_splits_v4_v6(self):
        res = {"allowed": ["203.0.113.0/24", "2001:db8::1/128"], "unresolved": [], "skipped_wildcards": []}
        out = ea.render_nft(res)
        self.assertIn("define RS_EGRESS_ALLOWED_V4 = { 203.0.113.0/24 }", out)
        self.assertIn("define RS_EGRESS_ALLOWED_V6 = { 2001:db8::1/128 }", out)
        self.assertIn("203.0.113.0/24", ea.render_list(res))


if __name__ == "__main__":
    unittest.main()
