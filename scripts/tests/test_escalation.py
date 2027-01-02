#!/usr/bin/env python3
"""
Unit tests for scripts/escalation.py -- the empty-class escalation ladder (recall fix #3).

Core guarantee: a class that returns 0 findings on a HIGH-prior surface must not be accepted as
clean until its escalation ladder is exhausted; the ladders encode the exact escalations that
unblocked findings in the juice-shop recall run (SQLi column-derive, XSS browser-render, JWT
cookie+header). Low-prior empties stay acceptable; unknown prior is conservative (recall-safe).

Stdlib only, runnable as `python test_escalation.py` (the CI convention).
"""
import pathlib
import sys
import unittest

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
sys.path.insert(0, str(SCRIPTS))

import escalation as esc  # noqa: E402


class Assess(unittest.TestCase):
    def test_found_short_circuits(self):
        self.assertEqual(esc.assess("sqli", 3, "high")["verdict"], "found")

    def test_high_prior_empty_must_escalate(self):
        a = esc.assess("sqli", 0, "high")
        self.assertEqual(a["verdict"], "escalate")
        self.assertTrue(a["remaining"])

    def test_sqli_leads_with_derive_not_assume(self):
        # The 10-column lesson: never accept a capped UNION guess as clean.
        self.assertEqual(esc.assess("sqli", 0, "high")["remaining"][0], "derive-not-assume")

    def test_xss_leads_with_browser_render(self):
        self.assertEqual(esc.assess("xss-dom", 0, "high")["remaining"][0], "browser-render")

    def test_jwt_leads_with_cookie_and_header(self):
        self.assertEqual(esc.assess("jwt", 0, "high")["remaining"][0], "token-cookie-and-header")

    def test_low_prior_empty_is_clear(self):
        self.assertEqual(esc.assess("open-redirect", 0, "low")["verdict"], "clear-ok")

    def test_unknown_prior_is_conservative(self):
        self.assertEqual(esc.assess("sqli", 0, "unknown")["verdict"], "escalate")

    def test_exhausted_ladder_is_honest_clear(self):
        full = esc.ladder_for("sqli")
        self.assertEqual(esc.assess("sqli", 0, "high", escalations_done=full)["verdict"],
                         "clear-after-escalation")

    def test_partial_progress_still_escalates_the_rest(self):
        a = esc.assess("sqli", 0, "high", escalations_done=["derive-not-assume"])
        self.assertEqual(a["verdict"], "escalate")
        self.assertNotIn("derive-not-assume", a["remaining"])


class BlockerPromotion(unittest.TestCase):
    def test_waf_blocker_promotes_waf_bypass(self):
        self.assertEqual(esc.assess("sqli", 0, "high", blockers=["waf"])["remaining"][0], "waf-bypass")

    def test_client_sanitizer_promotes_api_bypass(self):
        self.assertEqual(esc.assess("xss", 0, "high", blockers=["client-sanitizer"])["remaining"][0],
                         "api-inject-bypass-client")

    def test_header_only_token_promotes_cookie_and_header(self):
        self.assertEqual(esc.ladder_for("jwt", blockers=["header-only-token"])[0],
                         "token-cookie-and-header")


class FamilyResolution(unittest.TestCase):
    def test_exact_and_keyword_and_default(self):
        self.assertEqual(esc.family_for("nosql-injection"), "nosql")
        self.assertEqual(esc.family_for("something-xss-weird"), "xss")
        self.assertEqual(esc.family_for("bola-bfla"), "authz")
        self.assertEqual(esc.family_for("brand-new-class"), "generic")

    def test_injection_subclasses_have_own_ladders(self):
        # Regression: command-injection / ssti / deserialization / xxe* / prototype-pollution /
        # nosql / ldap / lfi were ALL mis-routed to the "sqli" family and handed SQL-UNION advice.
        self.assertEqual(esc.family_for("command-injection"), "command")
        self.assertEqual(esc.ladder_for("command-injection")[0], "command-separators")
        self.assertNotIn("derive-not-assume", esc.ladder_for("command-injection"))
        for cid, fam in (("ssti", "ssti"), ("deserialization", "deser"), ("xxe-blind", "xxe"),
                         ("prototype-pollution", "proto"), ("ldap-injection", "ldap"),
                         ("path-traversal-lfi", "lfi")):
            self.assertEqual(esc.family_for(cid), fam)

    def test_generic_fallthrough_classes_now_have_ladders(self):
        # Previously fell through to the vacuous 3-step "generic" ladder.
        self.assertEqual(esc.family_for("ssrf"), "ssrf")
        self.assertEqual(esc.ladder_for("ssrf")[0], "protocol-smuggling")
        self.assertEqual(esc.ladder_for("ssrf", blockers=["ip-filter"])[0], "ip-encoding")
        for cid, fam in (("request-smuggling", "smuggling"), ("cache-poisoning", "cache"),
                         ("open-redirect", "redirect"), ("race-condition", "race")):
            self.assertEqual(esc.family_for(cid), fam)

    def test_crlf_esi_hosthdr_hpp_no_longer_misrouted(self):
        # Regression (PortSwigger audit): crlf/esi contained the "injection" substring -> sqli ladder;
        # host-header matched nothing -> vacuous generic; parameter-pollution -> wrong authz ladder.
        self.assertEqual(esc.family_for("crlf-injection"), "crlf")
        self.assertEqual(esc.family_for("esi-injection"), "esi")
        self.assertEqual(esc.family_for("host-header"), "host-header")
        self.assertEqual(esc.family_for("parameter-pollution"), "hpp")
        self.assertNotIn("derive-not-assume", esc.ladder_for("crlf-injection"))
        self.assertNotIn("derive-not-assume", esc.ladder_for("esi-injection"))
        self.assertEqual(esc.ladder_for("host-header")[0], "override-header-sweep")
        self.assertNotIn("second-identity", esc.ladder_for("parameter-pollution"))

    def test_thickened_ladders_carry_missing_techniques(self):
        # Ladders were thinner than their own refs; each now carries the PortSwigger technique it lacked.
        self.assertIn("output-redirection", esc.ladder_for("command-injection"))
        self.assertTrue({"xinclude", "local-dtd-reuse"}.issubset(esc.ladder_for("xxe")))
        self.assertTrue({"syntax-injection", "field-name-enum"}.issubset(esc.ladder_for("nosql-injection")))
        self.assertIn("cl0-0cl", esc.ladder_for("request-smuggling"))
        self.assertIn("unkeyed-cookie", esc.ladder_for("cache-poisoning"))
        self.assertTrue({"partial-construction", "session-token-per-request", "connection-warming"}
                        .issubset(esc.ladder_for("race-condition")))
        self.assertIn("browser-api-gadget", esc.ladder_for("prototype-pollution"))
        self.assertEqual(esc.ladder_for("xxe", blockers=["external-fetch-blocked"])[0], "local-dtd-reuse")

    def test_auth_ladder_has_hardening_bypasses(self):
        # PortSwigger auth-hardening techniques reachable via the auth escalation ladder.
        self.assertTrue({"mfa-logic-swap", "brute-force-protection-bypass", "remember-me-crack"}
                        .issubset(esc.ladder_for("auth")))
        self.assertEqual(esc.ladder_for("auth", blockers=["rate-limited"])[0], "brute-force-protection-bypass")

    def test_needs_escalation_helper(self):
        self.assertTrue(esc.needs_escalation("sqli", 0, "high"))
        self.assertFalse(esc.needs_escalation("sqli", 2, "high"))
        self.assertFalse(esc.needs_escalation("open-redirect", 0, "low"))


class SelfTest(unittest.TestCase):
    def test_module_selftest(self):
        esc.selftest()


if __name__ == "__main__":
    unittest.main()
