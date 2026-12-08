#!/usr/bin/env python3
"""
Unit tests for scripts/stack_priors.py + skills/_contract/stack_priors.{json,schema.json} -- the SAFE
cross-run, stack-GENERIC first-probe ORDER-prior pack (V10).

Guarantees under test (the whole safety story of the feature):
  * ORDER-ONLY / orders-never-drops: first_probe_order REORDERS already-routed pending classes and never
    adds or drops one -- every pending class comes back exactly once (mirror value_rank.rank's contract);
  * UNKNOWN/ABSENT/EMPTY stack => NEUTRAL (the queue is returned unchanged);
  * a first-probe class not pending is never ADDED; a pending class not hinted is never DROPPED;
  * STRUCTURALLY LEAK-PROOF: assert_leak_free REJECTS a host/url/id/secret/email/IP/long-digit value or an
    out-of-schema key in ANY field, and PASSES the shipped pack;
  * the committed pack VALIDATES against stack_priors.schema.json using the repo's own stdlib structural
    validator (scripts/structvalidate.py) -- the same checker console.py / validate.py use;
  * the schema is CLOSED + leak-proof by construction (additionalProperties:false, a generic stack-token
    enum, a tight class-id pattern, ledger_owner pinned to coverage.py), and its enum mirrors the code's
    STACK_TOKENS (no vocabulary drift);
  * every first-probe class id in the shipped pack is a REAL routing-map.json category id (ORDER over a
    routed class, never a new route).

Stdlib only, runnable as `python test_stack_priors.py` (the CI convention) and under pytest.
"""
import io
import json
import pathlib
import sys
import unittest
from collections import Counter
from contextlib import redirect_stdout

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
ROOT = HERE.parents[2]
CONTRACT = ROOT / "skills" / "_contract"
sys.path.insert(0, str(SCRIPTS))

import stack_priors as sp  # noqa: E402

try:
    import structvalidate as sv  # noqa: E402  (the repo's stdlib JSON-schema checker)
except Exception:  # noqa: BLE001
    sv = None

PACK_FILE = CONTRACT / "stack_priors.json"
SCHEMA_FILE = CONTRACT / "stack_priors.schema.json"


class TestShippedPack(unittest.TestCase):
    def setUp(self):
        self.pack = sp.load_pack()

    def test_pack_loads_and_is_shaped(self):
        self.assertEqual(self.pack.get("version"), 1)
        self.assertEqual(self.pack.get("ledger_owner"), "coverage.py")
        self.assertTrue(self.pack.get("priors"), "pack must carry priors")

    def test_shipped_pack_is_leak_free(self):
        ok, viol = sp.assert_leak_free(self.pack)
        self.assertTrue(ok, f"shipped pack must be leak-free, got: {viol}")
        self.assertEqual(viol, [])

    def test_shipped_class_ids_are_real_routing_map_ids(self):
        unknown = sp.unknown_class_ids(self.pack)
        self.assertEqual(unknown, set(), f"pack references non-routing-map class ids: {sorted(unknown)}")

    def test_shipped_stacks_within_vocabulary(self):
        shipped = {pr["stack"] for pr in self.pack["priors"]}
        self.assertTrue(shipped <= set(sp.STACK_TOKENS),
                        f"pack has a stack outside STACK_TOKENS: {shipped - set(sp.STACK_TOKENS)}")


class TestSchema(unittest.TestCase):
    def setUp(self):
        self.schema = json.loads(SCHEMA_FILE.read_text(encoding="utf-8"))
        self.pack = sp.load_pack()

    def test_schema_is_closed_and_pins_ledger_owner(self):
        self.assertIs(self.schema.get("additionalProperties"), False)
        lo = (self.schema.get("properties") or {}).get("ledger_owner") or {}
        self.assertEqual(lo.get("const"), "coverage.py")
        prior = (self.schema.get("$defs") or {}).get("prior") or {}
        self.assertIs(prior.get("additionalProperties"), False)

    def test_schema_enum_mirrors_code_stack_tokens(self):
        enum = (self.schema.get("$defs") or {}).get("stack_token", {}).get("enum") or []
        self.assertEqual(set(enum), set(sp.STACK_TOKENS), "schema stack_token enum must mirror STACK_TOKENS")

    def test_class_id_is_a_tight_pattern(self):
        cid = (self.schema.get("$defs") or {}).get("class_id") or {}
        self.assertTrue(cid.get("pattern"), "class_id must carry a tight leak-proof pattern")

    @unittest.skipIf(sv is None, "structvalidate not importable")
    def test_committed_pack_validates_against_schema(self):
        self.assertEqual(sv.validate(self.pack, self.schema), [],
                         "the committed pack must validate against its schema (strict)")

    @unittest.skipIf(sv is None, "structvalidate not importable")
    def test_schema_catches_leak_shaped_and_out_of_schema(self):
        # a bad class id (pattern), a non-generic stack (enum), and an extra root key (closed) all violate.
        for mutate in (
            lambda p: p["priors"][0]["first_probe"].__setitem__(0, "http://evil"),
            lambda p: p["priors"][0].__setitem__("stack", "wordpress"),
            lambda p: p.__setitem__("host", "victim.example.com"),
        ):
            p = json.loads(json.dumps(self.pack))
            mutate(p)
            self.assertTrue(sv.validate(p, self.schema), f"schema must catch {mutate}")


class TestFirstProbeOrder(unittest.TestCase):
    def test_orders_never_drops_multiset_preserved(self):
        pend = ["auth", "cors", "xss", "clickjacking", "sqli", "injection", "csrf", "secrets"]
        out = sp.first_probe_order("server-rendered", pend)
        self.assertEqual(Counter(out), Counter(pend), "must preserve the exact multiset (orders never drops)")
        self.assertEqual(len(out), len(pend))

    def test_hinted_classes_lead_in_hint_order(self):
        pend = ["auth", "cors", "xss", "clickjacking", "sqli", "injection", "csrf", "secrets"]
        out = sp.first_probe_order("server-rendered", pend)  # hint = xss,sqli,injection,csrf,auth
        self.assertEqual(out[:5], ["xss", "sqli", "injection", "csrf", "auth"])
        # non-hinted classes keep their original relative order after the hinted ones.
        self.assertEqual(out[5:], ["cors", "clickjacking", "secrets"])

    def test_never_adds_a_non_pending_hint(self):
        out = sp.first_probe_order("api-rest", ["xss", "api", "secrets"])  # hint has authz/auth/injection/ssrf
        self.assertEqual(set(out), {"xss", "api", "secrets"}, "must not add hint classes that aren't pending")
        self.assertEqual(out[0], "api", "the one hinted+pending class leads")

    def test_never_drops_a_non_hinted_pending(self):
        pend = ["cors", "secrets", "clickjacking"]  # none hinted by php-cms
        self.assertEqual(sp.first_probe_order("php-cms", pend), pend, "unhinted pending kept, unchanged order")

    def test_unknown_absent_empty_stack_is_neutral(self):
        neutral = ["auth", "xss", "sqli"]
        self.assertEqual(sp.first_probe_order("totally-unknown", neutral), neutral)
        self.assertEqual(sp.first_probe_order("", neutral), neutral)
        self.assertEqual(sp.first_probe_order(None, neutral), neutral)
        self.assertEqual(sp.first_probe_order([], neutral), neutral)
        self.assertEqual(sp.first_probe_order("server-rendered", []), [])

    def test_deterministic_and_stable(self):
        pend = ["auth", "cors", "xss", "sqli", "injection", "csrf"]
        self.assertEqual(sp.first_probe_order("server-rendered", pend),
                         sp.first_probe_order("server-rendered", list(pend)))

    def test_multi_token_stack_hint(self):
        out = sp.first_probe_order(["api-graphql", "server-rendered"], ["csrf", "api", "xss", "authz"])
        self.assertEqual(Counter(out), Counter(["csrf", "api", "xss", "authz"]))
        self.assertEqual(out[0], "api")          # api-graphql's leading hint
        self.assertEqual(out[1], "authz")        # ...then authz
        self.assertLess(out.index("xss"), out.index("csrf"))  # xss hinted earlier than csrf

    def test_a_bad_pack_is_neutral_not_fatal(self):
        # an explicit malformed pack must never break ordering (neutral fallback).
        self.assertEqual(sp.first_probe_order("server-rendered", ["xss", "auth"], pack={}), ["xss", "auth"])
        self.assertEqual(sp.first_probe_order("server-rendered", ["xss", "auth"], pack={"priors": "nope"}),
                         ["xss", "auth"])


class TestLeakGuard(unittest.TestCase):
    def setUp(self):
        self.pack = sp.load_pack()

    def _mutate_fails(self, mutate, label):
        p = json.loads(json.dumps(self.pack))
        mutate(p)
        ok, viol = sp.assert_leak_free(p)
        self.assertFalse(ok, f"{label}: a leak must be rejected")
        self.assertTrue(viol, f"{label}: must report a violation")

    def test_rejects_url(self):
        self._mutate_fails(lambda p: p["priors"][0].__setitem__("rationale",
                           "see https://evil.example.com/x for details"), "url")

    def test_rejects_host(self):
        self._mutate_fails(lambda p: p["priors"][0].__setitem__("rationale",
                           "ping host target.internal.corp for the probe"), "host")

    def test_rejects_email(self):
        self._mutate_fails(lambda p: p["priors"][0].__setitem__("rationale",
                           "mail admin@victim.example to coordinate"), "email")

    def test_rejects_ipv4(self):
        self._mutate_fails(lambda p: p["priors"][0].__setitem__("rationale",
                           "callback to 203.0.113.9 on probe"), "ipv4")

    def test_rejects_secret_token(self):
        self._mutate_fails(lambda p: p["priors"][0].__setitem__("rationale",
                           "token AKIA1234567890ABCDEFGHIJ560987 leaked"), "secret")

    def test_rejects_long_digit_id(self):
        self._mutate_fails(lambda p: p["priors"][0].__setitem__("rationale",
                           "user id 7781234 is the target"), "digit-id")

    def test_rejects_out_of_schema_key(self):
        self._mutate_fails(lambda p: p.__setitem__("endpoint", "x"), "out-of-schema key")

    def test_rejects_leak_in_a_key(self):
        self._mutate_fails(lambda p: p["priors"][0].__setitem__("http://leak", "x"), "leak-in-key")

    def test_rejects_non_generic_stack_token(self):
        self._mutate_fails(lambda p: p["priors"][0].__setitem__("stack", "wordpress"), "non-generic stack")

    def test_rejects_bad_class_id_shape(self):
        self._mutate_fails(lambda p: p["priors"][0]["first_probe"].append("http://x"), "bad class-id")

    def test_rejects_ledger_owner_tamper(self):
        self._mutate_fails(lambda p: p.__setitem__("ledger_owner", "attacker.py"), "ledger_owner tamper")

    def test_non_dict_pack_is_rejected_not_crash(self):
        ok, viol = sp.assert_leak_free(["not", "a", "dict"])
        self.assertFalse(ok)
        self.assertTrue(viol)


class TestSelftest(unittest.TestCase):
    def test_module_selftest_passes(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = sp.selftest()
        self.assertEqual(rc, 0)
        self.assertIn("OK", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
