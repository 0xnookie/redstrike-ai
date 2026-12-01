#!/usr/bin/env python3
"""
Unit tests for element-level precondition staleness (T1.3) across scripts/surface.py,
scripts/surface_diff.py and cli/redstrike_cli/accounts.py.

Guarantee: a surface element is marked `tested` UNDER a recorded set of preconditions (tested_under:
identity / tech_fingerprint / entry_point / auth_state). When a precondition changes mid-engagement — a
SECOND identity is captured, or a component version drifts — the negatives recorded under the OLD
precondition are STALE and must re-open. `restale` re-opens EXACTLY those elements (tested -> discovered).

HARD INVARIANT under test: restale is RECALL-POSITIVE — it ONLY ever moves `tested` -> `discovered`
(adds work). It NEVER marks anything covered, never skips, never lowers the recall floor. It is additive
to reconverge's whole-CLASS re-open (an element with no recorded precondition is left to that).

Stdlib only, runnable as `python test_surface_staleness.py` (the CI convention).
"""
import json
import pathlib
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
REPO = HERE.parents[2]
sys.path.insert(0, str(SCRIPTS))
sys.path.insert(0, str(REPO / "cli" / "redstrike_cli"))

import surface as sf            # noqa: E402
import surface_diff as sdf      # noqa: E402
import accounts                 # noqa: E402  (cli/redstrike_cli/accounts.py)
try:
    import structvalidate       # noqa: E402
except Exception:               # pragma: no cover
    structvalidate = None


def _tested(value, kind="param", **under):
    s = {"id": sf._sid(kind, value), "kind": kind, "value": value, "routed_to": sf.route_surface(kind),
         "status": "tested"}
    if under:
        s["tested_under"] = dict(under)
    return s


def _ledger(*surfaces):
    return {"engagement": "demo", "generated_at": "t", "surfaces": list(surfaces)}


class ParseUnder(unittest.TestCase):
    def test_short_aliases_map_to_canonical_axes(self):
        self.assertEqual(
            sf.parse_under("identity=A,tech=nextjs@14.1,entry=/api,auth=cookie"),
            {"identity": "A", "tech_fingerprint": "nextjs@14.1", "entry_point": "/api", "auth_state": "cookie"})

    def test_blank_and_unknown_and_empty_values_dropped(self):
        self.assertEqual(sf.parse_under(""), {})
        self.assertEqual(sf.parse_under("bogus=x,identity="), {})
        self.assertEqual(sf.parse_under("tech_fingerprint=wp@6.4"), {"tech_fingerprint": "wp@6.4"})


class MarkRecordsTestedUnder(unittest.TestCase):
    def test_mark_under_records_tested_under(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            led = sf.plan_from_items("demo", [{"kind": "param", "value": "id@/a"}])
            (eng / sf.LEDGER_NAME).write_text(json.dumps(led), encoding="utf-8")
            sid = led["surfaces"][0]["id"]
            sf.mark(eng, sid, "tested", "idor", "",
                    under=sf.parse_under("identity=userA,tech=nextjs@14.1,entry=/a,auth=cookie"))
            back = json.loads((eng / sf.LEDGER_NAME).read_text(encoding="utf-8"))
            el = back["surfaces"][0]
            self.assertEqual(el["status"], "tested")
            self.assertEqual(el["tested_under"], {"identity": "userA", "tech_fingerprint": "nextjs@14.1",
                                                  "entry_point": "/a", "auth_state": "cookie"})
            self.assertIn("idor", el.get("consumed_by", []))

    def test_tested_under_only_holds_canonical_axes(self):
        # parse_under drops unknown keys, so a stored tested_under never violates the schema's closed axis set.
        self.assertEqual(set(sf.parse_under("identity=A,garbage=z")), {"identity"})

    @unittest.skipIf(structvalidate is None, "structvalidate unavailable")
    def test_ledger_with_tested_under_validates_against_schema(self):
        schema = json.loads((REPO / "skills" / "_contract" / "surface_ledger.schema.json")
                            .read_text(encoding="utf-8"))
        led = _ledger(_tested("id@/a", identity="userA", tech_fingerprint="nextjs@14.1"))
        self.assertEqual(structvalidate.validate(led, schema), [])
        # a legacy element with NO tested_under still validates (additive / optional)
        led2 = sf.plan_from_items("demo", [{"kind": "param", "value": "q"}])
        self.assertEqual(structvalidate.validate(led2, schema), [])


class RestaleFlipsExactly(unittest.TestCase):
    def test_restale_identity_A_to_AB_flips_only_single_identity(self):
        a = _tested("id@/a", identity="A")        # single-identity negative -> MUST re-open
        b = _tested("id@/b", identity="A+B")       # already tested with both -> keep
        c = _tested("id@/c", tech_fingerprint="x")  # tested, but no identity axis -> keep (left to class re-open)
        d = _tested("id@/d")                        # tested, no tested_under at all -> keep
        e = {"id": "x", "kind": "param", "value": "id@/e", "status": "discovered",
             "tested_under": {"identity": "A"}}     # not tested -> never touched
        led = _ledger(a, b, c, d, e)
        _out, changed = sf.restale(led, "identity", "A+B")
        self.assertEqual(changed, [a["id"]])
        self.assertEqual(a["status"], "discovered")
        self.assertEqual(a["reason"], "stale: identity A→A+B")
        for other in (b, c, d):
            self.assertEqual(other["status"], "tested")
        self.assertEqual(e["status"], "discovered")  # was already discovered, unchanged

    def test_matching_value_is_left_alone(self):
        a = _tested("id@/a", identity="A+B")
        led = _ledger(a)
        _out, changed = sf.restale(led, "identity", "A+B")
        self.assertEqual(changed, [])
        self.assertEqual(a["status"], "tested")

    def test_axis_alias_resolves_and_flips_tech(self):
        a = _tested("/x", kind="endpoint", tech_fingerprint="nextjs@14.1")
        led = _ledger(a)
        _out, changed = sf.restale(led, "tech", "nextjs@14.2")  # alias tech -> tech_fingerprint
        self.assertEqual(changed, [a["id"]])
        self.assertEqual(a["status"], "discovered")


class RecallPositiveInvariant(unittest.TestCase):
    def test_restale_never_marks_anything_covered(self):
        # every status present; restale must NEVER produce a `tested`/skipped/n-a from a non-tested element,
        # and the ONLY transition it may cause is tested -> discovered.
        rows = [
            _tested("id@/a", identity="A"),                                           # tested  -> discovered
            {"id": "d1", "kind": "param", "value": "d", "status": "discovered",
             "tested_under": {"identity": "A"}},                                      # discovered -> unchanged
            {"id": "s1", "kind": "param", "value": "s", "status": "skipped",
             "reason": "r", "tested_under": {"identity": "A"}},                       # skipped -> unchanged
            {"id": "n1", "kind": "sink", "value": "n", "status": "n/a",
             "tested_under": {"identity": "A"}},                                      # n/a -> unchanged
        ]
        led = _ledger(*rows)
        before = {r["id"]: r["status"] for r in rows}
        _out, changed = sf.restale(led, "identity", "A+B")
        self.assertEqual(changed, [rows[0]["id"]])  # only the tested element re-opened
        # no element ever became `tested` (or any other "covered" status) as a result of restale
        for r in rows:
            if r["id"] == rows[0]["id"]:
                self.assertEqual(r["status"], "discovered")      # the only allowed transition
            else:
                self.assertEqual(r["status"], before[r["id"]])   # untouched
        # and the whole ledger has no NEW tested element vs. before
        tested_after = {r["id"] for r in rows if r["status"] == "tested"}
        self.assertEqual(tested_after, set())  # the one tested became discovered; none were created

    def test_restale_is_monotone_adds_work_not_removes(self):
        # the count of discovered (open) elements can only grow; tested can only shrink.
        led = _ledger(_tested("a", identity="A"), _tested("b", identity="A"), _tested("c", identity="A+B"))
        open_before = sum(1 for s in led["surfaces"] if s["status"] == "discovered")
        tested_before = sum(1 for s in led["surfaces"] if s["status"] == "tested")
        sf.restale(led, "identity", "A+B")
        open_after = sum(1 for s in led["surfaces"] if s["status"] == "discovered")
        tested_after = sum(1 for s in led["surfaces"] if s["status"] == "tested")
        self.assertGreater(open_after, open_before)
        self.assertLess(tested_after, tested_before)


class AccountsTriggerPath(unittest.TestCase):
    def test_second_identity_reopens_single_identity_negatives(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            # a surface ledger with an element tested under ONLY identity userA
            led = _ledger(_tested("id@/orders", identity="userA"),
                          _tested("id@/profile", identity="userA+userB"),  # already both
                          _tested("/x", kind="endpoint", tech_fingerprint="t"))  # not identity-scoped
            (eng / sf.LEDGER_NAME).write_text(json.dumps(led), encoding="utf-8")
            # first identity present
            accounts.save_creds(eng, {"engagement": eng.name,
                                      "accounts": [accounts.build_account(id="userA", password="pw-123456")]})
            # add the SECOND identity through the real mutation entry point -> trigger fires
            accounts.upsert(eng, accounts.build_account(id="userB", password="pw-abcdef0"))
            back = {s["value"]: s for s in
                    json.loads((eng / sf.LEDGER_NAME).read_text(encoding="utf-8"))["surfaces"]}
            self.assertEqual(back["id@/orders"]["status"], "discovered")            # single-identity -> re-opened
            self.assertIn("stale: identity userA", back["id@/orders"]["reason"])
            self.assertEqual(back["id@/profile"]["status"], "tested")               # already both -> kept
            self.assertEqual(back["/x"]["status"], "tested")                        # no identity axis -> kept

    def test_identity_signature_is_sorted_join(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            accounts.save_creds(eng, {"engagement": eng.name, "accounts": [
                accounts.build_account(id="userB", password="pw-123456"),
                accounts.build_account(id="userA", password="pw-123456")]})
            self.assertEqual(accounts.identity_signature(eng), "userA+userB")

    def test_trigger_is_noop_without_a_surface_ledger(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            accounts.save_creds(eng, {"engagement": eng.name,
                                      "accounts": [accounts.build_account(id="userA", password="pw-123456")]})
            # no surface_ledger.json -> best-effort no-op (returns None), never raises
            self.assertIsNone(accounts.restale_on_identity_change(eng))


class SurfaceDiffTriggerPath(unittest.TestCase):
    def test_tech_drift_emits_restale_directive_only(self):
        rep = sdf.build_report(
            {"nodes": {"https://a.x": {"status": 200, "tech": ["nginx", "nextjs"]},
                       "https://b.x": {"status": 200}}},
            {"nodes": {"https://a.x": {"status": 200, "tech": ["nginx", "nextjs", "redis"]},  # tech drift
                       "https://b.x": {"status": 403}}},                                       # status flip only
            generated="t")
        directives = sdf.to_restale_directives(rep)
        self.assertEqual(len(directives), 1)
        self.assertEqual(directives[0]["axis"], "tech_fingerprint")
        self.assertEqual(directives[0]["host"], "https://a.x")
        self.assertEqual(directives[0]["added"], ["redis"])

    def test_apply_restale_directives_reopens_tech_negatives(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            led = _ledger(_tested("/orders", kind="endpoint", tech_fingerprint="https://a.x:nginx,nextjs"),
                          _tested("/other", kind="endpoint", identity="userA"))  # no tech axis -> kept
            (eng / sf.LEDGER_NAME).write_text(json.dumps(led), encoding="utf-8")
            rep = sdf.build_report(
                {"nodes": {"https://a.x": {"status": 200, "tech": ["nginx", "nextjs"]}}},
                {"nodes": {"https://a.x": {"status": 200, "tech": ["nginx", "nextjs", "redis"]}}},
                generated="t")
            res = sdf.apply_restale_directives(eng, sdf.to_restale_directives(rep))
            self.assertEqual(res["total_restaled"], 1)
            back = {s["value"]: s for s in
                    json.loads((eng / sf.LEDGER_NAME).read_text(encoding="utf-8"))["surfaces"]}
            self.assertEqual(back["/orders"]["status"], "discovered")   # tech-recorded negative -> re-opened
            self.assertEqual(back["/other"]["status"], "tested")        # no tech axis -> kept

    def test_apply_restale_is_noop_without_ledger(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            res = sdf.apply_restale_directives(eng, [{"axis": "tech_fingerprint", "new_value": "z"}])
            self.assertEqual(res["total_restaled"], 0)


if __name__ == "__main__":
    unittest.main()
