#!/usr/bin/env python3
"""
Unit tests for scripts/coverage.py signal loading + deterministic routing.

Regression focus: `_load_signals` must accept the NESTED document the Redstrike
signals feeder emits — {"signals": [...], "signal_evidence": {...}, ...} — and use
its inner `signals` list, NOT the top-level keys. The old code took the top-level
keys of any dict as the signal set, so the feeder's documented shape silently
collapsed routing to baseline-only with no error.

Stdlib only, runnable as `python test_coverage.py` (the CI convention).
"""
import io
import json
import pathlib
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stdout

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
sys.path.insert(0, str(SCRIPTS))

import coverage as c  # noqa: E402


def _write(tmp, obj):
    p = pathlib.Path(tmp) / "signals.json"
    p.write_text(json.dumps(obj), encoding="utf-8")
    return str(p)


class LoadSignals(unittest.TestCase):
    def test_bare_list(self):
        with tempfile.TemporaryDirectory() as t:
            self.assertEqual(
                c._load_signals(_write(t, ["tech:wordpress", "param:injectable"])),
                {"tech:wordpress", "param:injectable"},
            )

    def test_flat_object_truthy(self):
        with tempfile.TemporaryDirectory() as t:
            got = c._load_signals(_write(t, {"tech:wordpress": True, "param:any": False}))
            self.assertEqual(got, {"tech:wordpress"})

    def test_nested_feeder_document(self):
        """THE regression: a feeder-shaped doc must yield its inner signals,
        never the wrapper keys ('signals', 'signal_evidence', ...)."""
        doc = {
            "_comment": "recon signals",
            "signals": ["tech:wordpress", "endpoint:api", "param:injectable"],
            "signal_evidence": {"tech:wordpress": "generator meta"},
            "surfaces_ruled_out": {"endpoint:https": "plain http"},
            "phases": ["web"],
        }
        with tempfile.TemporaryDirectory() as t:
            got = c._load_signals(_write(t, doc))
        self.assertEqual(got, {"tech:wordpress", "endpoint:api", "param:injectable"})
        # the wrapper keys must NOT leak in as signals
        for junk in ("signals", "signal_evidence", "surfaces_ruled_out", "phases", "_comment"):
            self.assertNotIn(junk, got)

    def test_nested_signals_as_object(self):
        doc = {"signals": {"tech:wordpress": True, "flow:auth": True, "x": False}}
        with tempfile.TemporaryDirectory() as t:
            self.assertEqual(
                c._load_signals(_write(t, doc)), {"tech:wordpress", "flow:auth"}
            )

    def test_flat_object_drops_meta_keys(self):
        """A mistakenly-flat feeder doc can't smuggle metadata keys in as signals."""
        doc = {"_comment": "x", "signal_evidence": {"a": 1}, "tech:wordpress": True}
        with tempfile.TemporaryDirectory() as t:
            self.assertEqual(c._load_signals(_write(t, doc)), {"tech:wordpress"})

    def test_none_is_recall_safe(self):
        self.assertIsNone(c._load_signals(None))


class RoutingFromNestedDoc(unittest.TestCase):
    """End-to-end: the nested doc must route exactly like the equivalent bare list,
    and must NOT collapse to baseline-only (the symptom of the bug)."""

    @classmethod
    def setUpClass(cls):
        cls.m = c.load_map()

    def _plan_ids(self, signals):
        led = c.plan(self.m, signals, {"web"})
        return {x["id"]: x["status"] for x in led["categories"]}

    def test_nested_equals_bare_list(self):
        sigs = ["tech:wordpress", "param:injectable", "endpoint:api",
                "objref:enumerable", "identities:multi"]
        doc = {"signals": sigs, "signal_evidence": {}, "phases": ["web"]}
        with tempfile.TemporaryDirectory() as t:
            from_doc = c._load_signals(_write(t, doc))
            from_list = c._load_signals(_write(t, sigs))
        self.assertEqual(from_doc, from_list)
        self.assertEqual(self._plan_ids(from_doc), self._plan_ids(from_list))

    def test_nested_doc_does_not_collapse_to_baseline(self):
        # With real signals, triggered non-baseline categories must be pending,
        # and untriggered ones skipped — NOT the all-skipped-but-baseline collapse.
        doc = {"signals": ["tech:wordpress", "param:injectable", "param:search"]}
        with tempfile.TemporaryDirectory() as t:
            sigs = c._load_signals(_write(t, doc))
        ids = self._plan_ids(sigs)
        self.assertEqual(ids.get("framework-wordpress"), "pending")  # tech:wordpress
        self.assertEqual(ids.get("sqli"), "pending")                 # param:injectable/search
        self.assertEqual(ids.get("ssrf"), "skipped")                 # no url-fetching signal
        # baseline still pending regardless
        self.assertEqual(ids.get("secrets"), "pending")

    def test_buggy_behaviour_would_have_collapsed(self):
        """Guard: feeding the wrapper KEYS (the old bug) routes nothing but baseline —
        proving the fix (using the inner list) is what prevents the collapse."""
        wrapper_keys = {"signals", "signal_evidence", "surfaces_ruled_out", "phases"}
        ids = self._plan_ids(wrapper_keys)
        self.assertEqual(ids.get("framework-wordpress"), "skipped")  # tech:wordpress NOT seen
        self.assertEqual(ids.get("sqli"), "skipped")


class FindingsCrossCheck(unittest.TestCase):
    """P2-5: the soft cross-check must fire on the REAL per-skill layout (<eng>/*/findings.json), not only
    a root findings.json (which almost never exists), so 'findings but no attempted category' is caught."""

    def _ledger_no_attempted(self, eng):
        m = c.load_map()
        led = c.plan(m, set(), {"web"})  # empty signals -> non-baseline web categories skip, nothing attempted
        for cat in led["categories"]:
            if cat["status"] == "attempted":
                cat["status"] = "pending"
        (eng / "coverage_ledger.json").write_text(json.dumps(led), encoding="utf-8")
        return m

    def test_per_skill_findings_trigger_the_cross_check(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            m = self._ledger_no_attempted(eng)
            (eng / "idor").mkdir()
            (eng / "idor" / "findings.json").write_text(
                json.dumps([{"id": "RS-2026-001", "title": "x"}]), encoding="utf-8")
            _ok, _lines, msgs = c.validate(eng, m, strict=False)
            self.assertTrue(any("no category is marked 'attempted'" in str(x) for x in msgs), msgs)

    def test_no_findings_no_crosscheck_warning(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            m = self._ledger_no_attempted(eng)
            _ok, _lines, msgs = c.validate(eng, m, strict=False)
            self.assertFalse(any("no category is marked 'attempted'" in str(x) for x in msgs), msgs)


class MarkEscalations(unittest.TestCase):
    """fix #3: persist escalation-ladder progress on the ledger entry so the recall-audit shallow-clear
    gate can tell an exhausted, honest clear from an untrustworthy first-payload clear."""

    def _plan(self, eng):
        m = c.load_map()
        led = c.plan(m, {"param:injectable"}, {"web"}, eng.name)
        (eng / "coverage_ledger.json").write_text(json.dumps(led), encoding="utf-8")
        return m

    def test_escalations_merge_and_dedupe(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            self._plan(eng)
            c.mark(eng, "sqli", "attempted", count=0, escalations=["derive-not-assume", "encoding-ladder"])
            c.mark(eng, "sqli", "attempted", count=0, escalations=["encoding-ladder", "waf-bypass"])
            led = json.loads((eng / "coverage_ledger.json").read_text())
            sqli = next(x for x in led["categories"] if x["id"] == "sqli")
            self.assertEqual(sqli["escalations"], ["derive-not-assume", "encoding-ladder", "waf-bypass"])

    def test_full_ladder_clears_the_shallow_clear_gap(self):
        # end-to-end: an empty-but-signalled sqli is a shallow-clear gap UNTIL the ladder is recorded.
        import escalation as esc
        import recall_audit as ra
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            self._plan(eng)
            c.mark(eng, "sqli", "attempted", count=0)
            gaps_before = ra.load_and_audit(eng)["gaps"]
            self.assertTrue(any(g["type"] == "shallow-clear" and g["category"] == "sqli" for g in gaps_before))
            c.mark(eng, "sqli", "attempted", count=0, escalations=esc.ladder_for("sqli"))
            gaps_after = ra.load_and_audit(eng)["gaps"]
            self.assertFalse(any(g["type"] == "shallow-clear" and g["category"] == "sqli" for g in gaps_after))


class DepthSubstanceBar(unittest.TestCase):
    """Trust / no rubber-stamped recall: a zero-finding `attempted` clear may only count as COVERED when
    the mark PROVES depth (enough probe attempts + technique variants + a differential note / evidence
    pointer). A shallow 'attempted' is REJECTED by the completion gate and is re-drivable, not covered."""

    @classmethod
    def setUpClass(cls):
        cls.m = c.load_map()

    # --- pure substance check ------------------------------------------------
    def test_thresholds_default_and_per_class(self):
        # per-class override (sqli) layered over the map default; an unlisted class falls to default.
        self.assertEqual(c.depth_thresholds(self.m, "sqli"), {"min_attempts": 5, "min_variants": 3})
        self.assertEqual(c.depth_thresholds(self.m, "open-redirect"),
                         c.depth_thresholds({}, "open-redirect"))  # falls back to the built-in default
        self.assertEqual(c.depth_thresholds({}, "anything"), c._DEFAULT_DEPTH)

    def test_finding_is_self_evident_substance(self):
        # >=1 finding short-circuits the bar regardless of depth fields.
        self.assertIsNone(c.attempted_substance_gap({"id": "sqli", "findings_count": 1}, {"min_attempts": 99,
                                                                                          "min_variants": 99}))

    def test_zero_finding_bare_clear_is_a_gap(self):
        gap = c.attempted_substance_gap({"id": "sqli", "findings_count": 0}, {"min_attempts": 5,
                                                                              "min_variants": 2})
        self.assertIsNotNone(gap)
        self.assertIn("attempts 0/5", gap)
        self.assertIn("variants 0/2", gap)

    def test_zero_finding_full_depth_clears(self):
        entry = {"id": "sqli", "findings_count": 0, "attempts": 6,
                 "variants_tried": ["derive-not-assume", "encoding-ladder"],
                 "depth_note": "boolean/time/union differential all negative on id,q,search"}
        self.assertIsNone(c.attempted_substance_gap(entry, {"min_attempts": 5, "min_variants": 2}))

    def test_variants_union_with_escalations(self):
        # escalation-ladder ids count toward min_variants (union), and each is >=1 attempt.
        entry = {"id": "xss", "findings_count": 0,
                 "escalations": ["browser-render", "context-variants"],
                 "evidence": "nb://xss/2026-001"}
        self.assertIsNone(c.attempted_substance_gap(entry, {"min_attempts": 2, "min_variants": 2}))

    def test_note_or_evidence_required(self):
        # enough attempts + variants but NO note and NO evidence -> still a gap.
        entry = {"id": "xss", "findings_count": 0, "attempts": 9,
                 "variants_tried": ["a", "b", "c"]}
        gap = c.attempted_substance_gap(entry, {"min_attempts": 3, "min_variants": 2})
        self.assertIsNotNone(gap)
        self.assertIn("evidence pointer", gap)
        # ...adding an evidence pointer clears it.
        entry["evidence"] = "burp://sitemap/item/42"
        self.assertIsNone(c.attempted_substance_gap(entry, {"min_attempts": 3, "min_variants": 2}))

    def test_evidence_must_be_a_pointer_not_prose(self):
        # the evidence branch requires a real POINTER (path/URI/ref id), not a self-attested prose string:
        # a bare "ran."/"done"/"n/a" is the shallow clear this bar exists to catch (prose -> the note branch).
        for junk in ("ran.", "done", "n/a", "cleared", "ran the brute-force", "ok!"):
            self.assertFalse(c._is_evidence_pointer(junk), junk)
        for ptr in ("burp://sitemap/item/42", "nb://xss/2026-001", "/admin/panel",
                    "recon/scan.json", "receipt:abc123"):
            self.assertTrue(c._is_evidence_pointer(ptr), ptr)
        # end to end: enough attempts+variants but a PROSE "evidence" string no longer clears the depth bar...
        entry = {"id": "xss", "findings_count": 0, "attempts": 9, "variants_tried": ["a", "b", "c"],
                 "evidence": "ran the checks"}
        gap = c.attempted_substance_gap(entry, {"min_attempts": 3, "min_variants": 2})
        self.assertIsNotNone(gap)
        self.assertIn("evidence pointer", gap)
        # ...while a real artifact pointer (or a real-length note) still clears it.
        entry["evidence"] = "content-discovery/out/app/findings.json"
        self.assertIsNone(c.attempted_substance_gap(entry, {"min_attempts": 3, "min_variants": 2}))

    def test_class_exempt_via_zero_thresholds(self):
        # a deterministic, config-level carve-out (not a per-mark bypass): {0,0} exempts the class.
        self.assertIsNone(c.attempted_substance_gap({"id": "x", "findings_count": 0},
                                                    {"min_attempts": 0, "min_variants": 0}))

    # --- the completion gate (validate) rejects + re-routes -------------------
    def _terminal_ledger(self, eng):
        """A full, GATE-PASSING ledger: every category in a terminal state (plan's skipped/n-a/pipeline,
        and any remaining pending downgraded to skipped-with-reason). Nothing attempted => validate passes,
        so a single flipped category isolates the depth-substance behaviour."""
        led = c.plan(self.m, set(), {"web"}, eng.name)
        for cat in led["categories"]:
            if cat["status"] == "pending":
                cat["status"] = "skipped"
                cat["reason"] = "test: forced terminal (not under test)"
        (eng / "coverage_ledger.json").write_text(json.dumps(led), encoding="utf-8")
        return led

    def _flip(self, eng, cid, **fields):
        led = json.loads((eng / "coverage_ledger.json").read_text())
        hit = next(x for x in led["categories"] if x["id"] == cid)
        hit.update(fields)
        (eng / "coverage_ledger.json").write_text(json.dumps(led), encoding="utf-8")
        return led

    def test_gate_passes_clean_terminal_ledger(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            self._terminal_ledger(eng)
            ok, _lines, _msgs = c.validate(eng, self.m, strict=False)
            self.assertTrue(ok, _msgs)

    def test_gate_rejects_hand_edited_shallow_attempted(self):
        # un-gameable: a hand-edited "status":"attempted" with no depth is RECOMPUTED and rejected.
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            self._terminal_ledger(eng)
            led = self._flip(eng, "cors", status="attempted", findings_count=0)
            ok, _lines, msgs = c.validate(eng, self.m, strict=False)
            self.assertFalse(ok)
            self.assertTrue(any("'cors' is 'attempted'" in str(x) and "re-drivable" in str(x) for x in msgs), msgs)
            # it shows up as shallow + re-drivable
            self.assertIn("cors", c.shallow_attempted_ids(led, self.m))
            self.assertIn("cors", c.redrivable_ids(led, self.m))

    def test_gate_accepts_substantiated_clear(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            self._terminal_ledger(eng)
            led = self._flip(eng, "cors", status="attempted", findings_count=0, attempts=4,
                             variants_tried=["null-origin", "evil-origin", "wildcard-subdomain"],
                             depth_note="ACAO not reflected for arbitrary origins; ACAC never true")
            ok, _lines, _msgs = c.validate(eng, self.m, strict=False)
            self.assertTrue(ok, _msgs)
            self.assertNotIn("cors", c.shallow_attempted_ids(led, self.m))
            self.assertNotIn("cors", c.redrivable_ids(led, self.m))

    def _surface(self, eng, surfaces):
        (eng / "surface_ledger.json").write_text(
            json.dumps({"engagement": eng.name, "generated_at": "x", "surfaces": surfaces}), encoding="utf-8")

    def test_breadth_gap_rejects_depth_substantiated_clear_with_untested_element(self):
        # DELIVER #3: a class cleared with full DEPTH but a routed surface param still DISCOVERED (untested)
        # is a BREADTH gap — re-drivable, not covered. coverage.validate reads the surface ledger.
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            self._terminal_ledger(eng)
            led = self._flip(eng, "sqli", status="attempted", findings_count=0, attempts=6,
                             variants_tried=["derive-not-assume", "encoding-ladder", "waf-bypass"],
                             depth_note="boolean/time/union differential all negative on id")
            # R2: p1 was tested BY sqli (consumed_by records who), so it is no longer owed to sqli; p2 is
            # still discovered -> the lone per-(element x class) breadth gap for sqli.
            self._surface(eng, [
                {"id": "p1", "kind": "param", "value": "id@/users", "routed_to": ["sqli"],
                 "status": "tested", "consumed_by": ["sqli"]},
                {"id": "p2", "kind": "param", "value": "q@/search", "routed_to": ["sqli"], "status": "discovered"}])
            ok, _lines, msgs = c.validate(eng, self.m, strict=False)
            self.assertFalse(ok)
            self.assertTrue(any("'sqli'" in str(x) and "breadth gap" in str(x) for x in msgs), msgs)
            self.assertIn("sqli", c.shallow_attempted_ids(led, self.m, c._untested_by_category(eng)))
            self.assertIn("sqli", c.redrivable_ids(led, self.m, c._untested_by_category(eng)))

    def test_breadth_all_elements_tested_passes(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            self._terminal_ledger(eng)
            self._flip(eng, "sqli", status="attempted", findings_count=0, attempts=6,
                       variants_tried=["derive-not-assume", "encoding-ladder", "waf-bypass"],
                       depth_note="boolean/time/union differential all negative on id,q")
            # R2: p1 tested+consumed by sqli (not owed), p2 element-level skipped-with-reason (closed) -> no
            # per-class breadth gap remains for sqli.
            self._surface(eng, [
                {"id": "p1", "kind": "param", "value": "id@/users", "routed_to": ["sqli"],
                 "status": "tested", "consumed_by": ["sqli"]},
                {"id": "p2", "kind": "param", "value": "q@/search", "routed_to": ["sqli"], "status": "skipped",
                 "reason": "same handler as id@/users, covered"}])
            ok, _lines, _msgs = c.validate(eng, self.m, strict=False)
            self.assertTrue(ok, _msgs)

    def test_breadth_without_surface_ledger_is_depth_only(self):
        # no surface ledger -> breadth not asserted (backward compatible; depth-substantiated clear passes).
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            self._terminal_ledger(eng)
            led = self._flip(eng, "sqli", status="attempted", findings_count=0, attempts=6,
                             variants_tried=["derive-not-assume", "encoding-ladder", "waf-bypass"],
                             depth_note="boolean/time/union differential all negative on id,q")
            ok, _lines, _msgs = c.validate(eng, self.m, strict=False)
            self.assertTrue(ok, _msgs)
            self.assertNotIn("sqli", c.shallow_attempted_ids(led, self.m))   # depth-only, no breadth input
            self.assertNotIn("sqli", c.redrivable_ids(led, self.m))

    def test_gate_accepts_attempted_with_findings(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            self._terminal_ledger(eng)
            self._flip(eng, "cors", status="attempted", findings_count=2)
            ok, _lines, _msgs = c.validate(eng, self.m, strict=False)
            self.assertTrue(ok, _msgs)

    def test_redrivable_includes_pending_blocked_and_shallow(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            self._terminal_ledger(eng)
            self._flip(eng, "cors", status="attempted", findings_count=0)      # shallow
            self._flip(eng, "clickjacking", status="pending")                   # pending
            led = self._flip(eng, "secrets", status="blocked", reason="needs approval")  # blocked
            red = set(c.redrivable_ids(led, self.m))
            self.assertTrue({"cors", "clickjacking", "secrets"} <= red, red)

    # --- mark(): record payload + the --require-depth refusal -----------------
    def _plan_pending(self, eng):
        led = c.plan(self.m, None, {"web"}, eng.name)
        (eng / "coverage_ledger.json").write_text(json.dumps(led), encoding="utf-8")

    def test_mark_shallow_records_weaker_and_is_redrivable(self):
        # default mark (no --require-depth): records attempted but VISIBLY weaker, and the gate re-drives it.
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            self._plan_pending(eng)
            with redirect_stdout(io.StringIO()):
                rc = c.mark(eng, "sqli", "attempted", count=0)
            self.assertEqual(rc, 0)
            led = json.loads((eng / "coverage_ledger.json").read_text())
            sqli = next(x for x in led["categories"] if x["id"] == "sqli")
            self.assertEqual(sqli["status"], "attempted")
            self.assertFalse(sqli["depth_substantiated"])
            self.assertIn("sqli", c.shallow_attempted_ids(led, self.m))

    def test_mark_require_depth_refuses_and_leaves_redrivable(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            self._plan_pending(eng)
            with redirect_stdout(io.StringIO()):
                rc = c.mark(eng, "sqli", "attempted", count=0, require_depth=True)
            self.assertEqual(rc, 2)  # refused
            led = json.loads((eng / "coverage_ledger.json").read_text())
            sqli = next(x for x in led["categories"] if x["id"] == "sqli")
            # the flip NEVER landed — the category stays at its prior re-drivable status, not a shallow clear.
            self.assertEqual(sqli["status"], "pending")
            self.assertIn("sqli", c.redrivable_ids(led, self.m))

    def test_mark_require_depth_accepts_full_payload(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            self._plan_pending(eng)
            with redirect_stdout(io.StringIO()):
                rc = c.mark(eng, "sqli", "attempted", count=0, require_depth=True, attempts=6,
                            variants=["derive-not-assume", "encoding-ladder", "waf-bypass"],
                            depth_note="boolean+time+union differential all negative on id,q,search params")
            self.assertEqual(rc, 0)
            led = json.loads((eng / "coverage_ledger.json").read_text())
            sqli = next(x for x in led["categories"] if x["id"] == "sqli")
            self.assertEqual(sqli["status"], "attempted")
            self.assertTrue(sqli["depth_substantiated"])
            self.assertEqual(sqli["variants_tried"], ["derive-not-assume", "encoding-ladder", "waf-bypass"])
            self.assertNotIn("sqli", c.shallow_attempted_ids(led, self.m))

    def test_mark_with_findings_is_substantiated(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            self._plan_pending(eng)
            with redirect_stdout(io.StringIO()):
                rc = c.mark(eng, "sqli", "attempted", count=3, require_depth=True)  # findings => no payload needed
            self.assertEqual(rc, 0)
            led = json.loads((eng / "coverage_ledger.json").read_text())
            sqli = next(x for x in led["categories"] if x["id"] == "sqli")
            self.assertTrue(sqli["depth_substantiated"])


class ReconcileSubstance(unittest.TestCase):
    """close-write reconcile stamps a finding-backed flip as depth_substantiated (the finding is the proof),
    so the completion gate never re-drives a category that actually produced findings."""

    def test_reconcile_stamps_depth_substantiated(self):
        led = {"categories": [{"id": "code-audit", "status": "pending", "findings_count": 0}]}
        c.reconcile_counts(led, [{"id": "RS-1", "_rs_source_skill": "code-audit"}])
        ca = led["categories"][0]
        self.assertEqual(ca["status"], "attempted")
        self.assertTrue(ca["depth_substantiated"])
        self.assertEqual(c.shallow_attempted_ids(led, c.load_map()), [])


class FamilyBlockGranularity(unittest.TestCase):
    """QW2: a `blocked` row on a `pattern: family` category (auth/sqli/…, >1 sub-agents) must NAME which
    sub-agent(s)/host(s) are blocked. Un-named siblings stay pending (re-drivable), not silently covered —
    the near-missed-P1 where `auth` blocked on its OAuth leg masked the untested in-scope `jwt` surface.
    `mark()` refuses an un-named family block; `validate()` fails a hand-edited one."""

    @classmethod
    def setUpClass(cls):
        cls.m = c.load_map()

    def _plan_auth_pending(self, eng):
        # a ledger where auth is routed pending (flow:auth signal), ready to be blocked.
        led = c.plan(self.m, {"flow:auth"}, {"web"}, eng.name)
        (eng / "coverage_ledger.json").write_text(json.dumps(led), encoding="utf-8")
        return led

    def test_family_agents_lookup(self):
        self.assertEqual(c.family_agents(self.m, "auth"), ["auth-bypass", "jwt", "oauth"])
        self.assertEqual(c.family_agents(self.m, "secrets"), [])        # single-agent -> not a family
        self.assertEqual(c.family_agents(self.m, "nonexistent"), [])

    def test_mark_family_blocked_without_naming_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            self._plan_auth_pending(eng)
            with redirect_stdout(io.StringIO()):
                rc = c.mark(eng, "auth", "blocked", note="session expired")   # names no sub-surface
            self.assertEqual(rc, 2)                                           # refused
            led = json.loads((eng / "coverage_ledger.json").read_text())
            auth = next(x for x in led["categories"] if x["id"] == "auth")
            # the flip never landed — auth stays at its prior (re-drivable) status, not silently blocked.
            self.assertEqual(auth["status"], "pending")
            self.assertNotIn("blocked_subsurfaces", auth)

    def test_mark_family_blocked_names_leg_and_siblings_stay_pending(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            self._plan_auth_pending(eng)
            with redirect_stdout(io.StringIO()):
                rc = c.mark(eng, "auth", "blocked", note="oauth leg host is out of scope",
                            blocked_subsurfaces=["oauth"])
            self.assertEqual(rc, 0)
            led = json.loads((eng / "coverage_ledger.json").read_text())
            auth = next(x for x in led["categories"] if x["id"] == "auth")
            self.assertEqual(auth["status"], "blocked")
            self.assertEqual(auth["blocked_subsurfaces"], ["oauth"])
            # the un-named siblings stay pending (still owed, NOT folded under the block).
            self.assertEqual(sorted(auth["pending_subsurfaces"]), ["auth-bypass", "jwt"])

    def test_mark_family_blocked_reason_naming_counts(self):
        # naming the leg in the prose reason (no --blocked-subsurfaces) also satisfies enumeration.
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            self._plan_auth_pending(eng)
            with redirect_stdout(io.StringIO()):
                rc = c.mark(eng, "auth", "blocked", note="blocked on the oauth delivery leg only")
            self.assertEqual(rc, 0)
            led = json.loads((eng / "coverage_ledger.json").read_text())
            auth = next(x for x in led["categories"] if x["id"] == "auth")
            self.assertEqual(auth["blocked_subsurfaces"], ["oauth"])
            self.assertEqual(sorted(auth["pending_subsurfaces"]), ["auth-bypass", "jwt"])

    def test_single_agent_blocked_is_unaffected(self):
        # a single-agent class (secrets) blocked needs only a reason — no sub-surface enumeration.
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            led = c.plan(self.m, None, {"web"}, eng.name)
            (eng / "coverage_ledger.json").write_text(json.dumps(led), encoding="utf-8")
            with redirect_stdout(io.StringIO()):
                rc = c.mark(eng, "secrets", "blocked", note="needs operator approval to validate")
            self.assertEqual(rc, 0)
            auth = next(x for x in json.loads((eng / "coverage_ledger.json").read_text())["categories"]
                        if x["id"] == "secrets")
            self.assertEqual(auth["status"], "blocked")
            self.assertNotIn("blocked_subsurfaces", auth)

    def _terminal_ledger(self, eng):
        led = c.plan(self.m, set(), {"web"}, eng.name)
        for cat in led["categories"]:
            if cat["status"] == "pending":
                cat["status"] = "skipped"
                cat["reason"] = "test: forced terminal (not under test)"
        (eng / "coverage_ledger.json").write_text(json.dumps(led), encoding="utf-8")
        return led

    def _flip(self, eng, cid, **fields):
        led = json.loads((eng / "coverage_ledger.json").read_text())
        hit = next(x for x in led["categories"] if x["id"] == cid)
        hit.update(fields)
        (eng / "coverage_ledger.json").write_text(json.dumps(led), encoding="utf-8")
        return led

    def test_validate_rejects_hand_edited_unenumerated_family_block(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            self._terminal_ledger(eng)
            self._flip(eng, "auth", status="blocked", reason="session expired")   # no leg named
            ok, _lines, msgs = c.validate(eng, self.m, strict=False)
            self.assertFalse(ok)
            self.assertTrue(any("family" in str(x) and "'auth'" in str(x) and "naming" in str(x)
                                for x in msgs), msgs)

    def test_validate_accepts_enumerated_family_block(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            self._terminal_ledger(eng)
            self._flip(eng, "auth", status="blocked", reason="oauth leg OOS",
                       blocked_subsurfaces=["oauth"], pending_subsurfaces=["auth-bypass", "jwt"])
            ok, _lines, _msgs = c.validate(eng, self.m, strict=False)
            self.assertTrue(ok, _msgs)

    def test_validate_accepts_reason_named_family_block(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            self._terminal_ledger(eng)
            self._flip(eng, "auth", status="blocked", reason="blocked on the oauth delivery leg")
            ok, _lines, _msgs = c.validate(eng, self.m, strict=False)
            self.assertTrue(ok, _msgs)

    def test_whole_surface_transport_block_is_exempt(self):
        # a disclosed WHOLE-surface block (diagnostics transport auto-populate: reason "transport: ...")
        # means nothing was reachable, so a family block there can't mask a sibling — no enumeration owed.
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            self._terminal_ledger(eng)
            self._flip(eng, "auth", status="blocked",
                       reason="transport: WAF block_rate 95% on app.acme.com (cloudflare)")
            ok, _lines, _msgs = c.validate(eng, self.m, strict=False)
            self.assertTrue(ok, _msgs)


class SubSurfaceGranularity(unittest.TestCase):
    """roadmap L-A: per-sub-surface (per-leg) status is first-class for a `pattern: family` category under
    ALL statuses, not just `blocked`. The family top-level status is a worst-case / least-covered ROLL-UP
    over the legs, so no family status can mask an untested leg (an `attempted` family with an untested leg
    is a GAP). Additive + backward-compatible: a family with no sub-surface detail behaves exactly as today,
    single-agent categories reject --subsurface."""

    @classmethod
    def setUpClass(cls):
        cls.m = c.load_map()

    def _plan_auth_pending(self, eng):
        led = c.plan(self.m, {"flow:auth"}, {"web"}, eng.name)
        (eng / "coverage_ledger.json").write_text(json.dumps(led), encoding="utf-8")
        return led

    def _auth_open_rest_terminal(self, eng):
        """A full ledger where ONLY `auth` stays open (pending); every other pending category is forced to a
        terminal skipped-with-reason. This isolates the auth family so a full `validate()` PASS reflects the
        auth entry alone (the rest are not under test)."""
        led = c.plan(self.m, {"flow:auth"}, {"web"}, eng.name)
        for cat in led["categories"]:
            if cat["id"] != "auth" and cat["status"] == "pending":
                cat["status"] = "skipped"
                cat["reason"] = "test: forced terminal (not under test)"
        (eng / "coverage_ledger.json").write_text(json.dumps(led), encoding="utf-8")
        return led

    def _terminal_ledger(self, eng):
        led = c.plan(self.m, set(), {"web"}, eng.name)
        for cat in led["categories"]:
            if cat["status"] == "pending":
                cat["status"] = "skipped"
                cat["reason"] = "test: forced terminal (not under test)"
        (eng / "coverage_ledger.json").write_text(json.dumps(led), encoding="utf-8")
        return led

    def _flip(self, eng, cid, **fields):
        led = json.loads((eng / "coverage_ledger.json").read_text())
        hit = next(x for x in led["categories"] if x["id"] == cid)
        hit.update(fields)
        (eng / "coverage_ledger.json").write_text(json.dumps(led), encoding="utf-8")
        return led

    # --- pure helpers --------------------------------------------------------
    def test_rollup_precedence_least_covered_wins(self):
        self.assertEqual(c.rollup_status(["attempted", "attempted", "attempted"]), "attempted")
        self.assertEqual(c.rollup_status(["attempted", "pending"]), "pending")   # un-run leg dominates
        self.assertEqual(c.rollup_status(["blocked", "attempted"]), "blocked")
        self.assertEqual(c.rollup_status(["attempted", "skipped", "n/a"]), "attempted")
        self.assertEqual(c.rollup_status(["skipped", "n/a"]), "skipped")
        self.assertIsNone(c.rollup_status([]))

    def test_subsurface_map_merges_authority_and_compat(self):
        fam = ["auth-bypass", "jwt", "oauth"]
        entry = {"subsurfaces": [{"agent": "jwt", "status": "attempted"}],
                 "blocked_subsurfaces": ["oauth"], "pending_subsurfaces": ["auth-bypass"]}
        self.assertEqual(c.subsurface_map(entry, fam),
                         {"jwt": "attempted", "oauth": "blocked", "auth-bypass": "pending"})
        self.assertEqual(c.subsurface_map({}, fam), {})   # no detail -> empty (uniform/backward-compatible)

    # --- mark --subsurface ---------------------------------------------------
    def test_mark_subsurface_derives_rollup_and_leaves_siblings_pending(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            self._plan_auth_pending(eng)
            with redirect_stdout(io.StringIO()):
                rc = c.mark(eng, "auth", "attempted", subsurface="jwt",
                            note="jwt forge battery ran, all rejected", count=0)
            self.assertEqual(rc, 0)
            auth = next(x for x in json.loads((eng / "coverage_ledger.json").read_text())["categories"]
                        if x["id"] == "auth")
            # auth-bypass + oauth still un-run -> the family rolls up to PENDING (no mask).
            self.assertEqual(auth["status"], "pending")
            byleg = {s["agent"]: s["status"] for s in auth["subsurfaces"]}
            self.assertEqual(byleg["jwt"], "attempted")
            self.assertEqual(sorted(auth["pending_subsurfaces"]), ["auth-bypass", "oauth"])

    def test_mark_all_legs_attempted_rolls_up_attempted(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            self._auth_open_rest_terminal(eng)
            # R4: each zero-finding leg must now prove its OWN depth (a rubber-stamped leg can't ride a deep
            # sibling). jwt carries a finding; auth-bypass/oauth carry per-leg attempts+variants+note.
            _d3 = ["default-creds", "lockout-bypass", "session-fixation"]
            with redirect_stdout(io.StringIO()):
                c.mark(eng, "auth", "attempted", subsurface="jwt", count=1, note="jwt forgery confirmed")
                c.mark(eng, "auth", "attempted", subsurface="auth-bypass", count=0, note="battery ran",
                       attempts=5, variants=_d3, depth_note="all auth-bypass variants rejected across 5 tries")
                rc = c.mark(eng, "auth", "attempted", subsurface="oauth", count=0, note="pkce+state ok",
                            attempts=5, variants=["redirect-uri", "state-csrf", "pkce-downgrade"],
                            depth_note="oauth redirect/state/pkce battery all rejected across 5 tries")
            self.assertEqual(rc, 0)
            auth = next(x for x in json.loads((eng / "coverage_ledger.json").read_text())["categories"]
                        if x["id"] == "auth")
            self.assertEqual(auth["status"], "attempted")
            self.assertFalse(auth.get("pending_subsurfaces"))
            self.assertEqual(auth["findings_count"], 1)                 # summed from the legs
            self.assertTrue(auth["depth_substantiated"])               # every leg substantiated (finding or depth)
            ok, _l, _m = c.validate(eng, self.m, strict=False)
            self.assertTrue(ok, _m)

    def test_mark_subsurface_blocked_leg_then_covered_siblings_is_clean(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            self._auth_open_rest_terminal(eng)
            with redirect_stdout(io.StringIO()):
                c.mark(eng, "auth", "attempted", subsurface="auth-bypass", count=0, note="battery ran")
                c.mark(eng, "auth", "attempted", subsurface="jwt", count=1, note="jwt forgery confirmed")
                c.mark(eng, "auth", "blocked", subsurface="oauth",
                       note="oauth IdP host auth.example.com is out of scope")
            auth = next(x for x in json.loads((eng / "coverage_ledger.json").read_text())["categories"]
                        if x["id"] == "auth")
            self.assertEqual(auth["status"], "blocked")                # blocked leg, rest attempted -> blocked
            self.assertEqual(auth["blocked_subsurfaces"], ["oauth"])
            ok, _l, _m = c.validate(eng, self.m, strict=False)         # enumerated block + all legs accounted
            self.assertTrue(ok, _m)

    def test_mark_subsurface_on_nonfamily_refused(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            c.plan(self.m, None, {"web"}, eng.name)
            led = c.plan(self.m, None, {"web"}, eng.name)
            (eng / "coverage_ledger.json").write_text(json.dumps(led), encoding="utf-8")
            with redirect_stdout(io.StringIO()):
                rc = c.mark(eng, "secrets", "attempted", subsurface="x", count=0)
            self.assertEqual(rc, 2)

    def test_mark_subsurface_unknown_leg_refused(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            self._plan_auth_pending(eng)
            with redirect_stdout(io.StringIO()):
                rc = c.mark(eng, "auth", "attempted", subsurface="not-a-leg", count=0)
            self.assertEqual(rc, 2)

    def test_mark_subsurface_blocked_without_reason_refused(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            self._plan_auth_pending(eng)
            with redirect_stdout(io.StringIO()):
                rc = c.mark(eng, "auth", "blocked", subsurface="oauth")   # no --note
            self.assertEqual(rc, 2)

    # --- validate leg-accounting ---------------------------------------------
    def test_validate_attempted_family_with_pending_leg_fails(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            self._terminal_ledger(eng)
            self._flip(eng, "auth", status="attempted", findings_count=1,
                       subsurfaces=[{"agent": "auth-bypass", "status": "attempted"},
                                    {"agent": "jwt", "status": "attempted"},
                                    {"agent": "oauth", "status": "pending"}])
            ok, _l, msgs = c.validate(eng, self.m, strict=False)
            self.assertFalse(ok)
            self.assertTrue(any("'auth' is 'attempted'" in str(x) and "oauth" in str(x) for x in msgs), msgs)

    def test_validate_partial_detail_unaccounted_leg_fails(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            self._terminal_ledger(eng)
            self._flip(eng, "auth", status="attempted", findings_count=1,
                       subsurfaces=[{"agent": "jwt", "status": "attempted"}])  # auth-bypass + oauth missing
            ok, _l, msgs = c.validate(eng, self.m, strict=False)
            self.assertFalse(ok)
            self.assertTrue(any("un-accounted leg" in str(x) and "auth" in str(x) for x in msgs), msgs)

    def test_validate_full_attempted_subsurfaces_passes(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            self._terminal_ledger(eng)
            # R4: each attempted leg must substantiate its OWN depth (a per-leg finding OR min_attempts/
            # min_variants+note) — a bare `attempted` leg with 0 depth is now a per-leg gap. Give each leg a
            # finding so the family rolls up substantiated with every leg individually substantiated.
            self._flip(eng, "auth", status="attempted", findings_count=3, depth_substantiated=True,
                       subsurfaces=[{"agent": a, "status": "attempted", "findings_count": 1}
                                    for a in ("auth-bypass", "jwt", "oauth")])
            ok, _l, _m = c.validate(eng, self.m, strict=False)
            self.assertTrue(ok, _m)

    def test_single_agent_category_unaffected_by_leg_accounting(self):
        # a single-agent class (secrets) attempted with findings has no legs and no new requirement.
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            self._terminal_ledger(eng)
            self._flip(eng, "secrets", status="attempted", findings_count=2)
            ok, _l, _m = c.validate(eng, self.m, strict=False)
            self.assertTrue(ok, _m)


class CoverageLedgerSchema(unittest.TestCase):
    """The coverage_ledger schema must VALIDATE the new subsurfaces[] (+ the #128 compat fields) and REJECT
    a malformed sub-surface. Validated with the repo's own stdlib JSON-Schema subset checker (stdlib only,
    no jsonschema dependency), loaded by path read-only (not edited)."""

    @classmethod
    def setUpClass(cls):
        import importlib.util
        root = pathlib.Path(__file__).resolve().parents[2]
        cls.schema = json.loads((root / "skills" / "_contract" / "coverage_ledger.schema.json")
                                .read_text(encoding="utf-8"))
        vp = root / "skills" / "_contract" / "verify_completion.py"
        spec = importlib.util.spec_from_file_location("vc_for_schema_test", vp)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        cls.vc = mod   # store the MODULE (a plain function stored as a class attr would bind `self`)

    def _sub_errors(self, obj):
        return self.vc._stdlib_schema_errors(obj, self.schema["$defs"]["subsurface"], root=self.schema)

    def _entry_errors(self, obj):
        return self.vc._stdlib_schema_errors(obj, self.schema["$defs"]["entry"], root=self.schema)

    def test_valid_subsurface_passes(self):
        self.assertEqual(self._sub_errors({"agent": "jwt", "status": "attempted", "findings_count": 1}), [])
        self.assertEqual(self._sub_errors({"id": "oauth", "status": "blocked", "reason": "IdP OOS"}), [])

    def test_malformed_subsurface_rejected(self):
        self.assertTrue(self._sub_errors({"agent": "jwt", "status": "bogus"}))        # bad enum
        self.assertTrue(self._sub_errors({"agent": "jwt"}))                           # missing status
        self.assertTrue(self._sub_errors({"agent": "jwt", "status": "attempted", "x": 1}))  # extra prop
        self.assertTrue(self._sub_errors({"agent": "jwt", "status": "attempted",
                                          "findings_count": -1}))                      # below minimum

    def test_family_entry_with_subsurfaces_validates(self):
        entry = {"id": "auth", "phase": "web", "status": "blocked",
                 "reason": "family roll-up over sub-surfaces [attempted: jwt; blocked: oauth]",
                 "subsurfaces": [{"agent": "auth-bypass", "status": "attempted"},
                                 {"agent": "jwt", "status": "attempted"},
                                 {"agent": "oauth", "status": "blocked", "reason": "IdP OOS"}],
                 "blocked_subsurfaces": ["oauth"], "pending_subsurfaces": []}
        self.assertEqual(self._entry_errors(entry), [])

    def test_entry_with_malformed_subsurface_rejected(self):
        entry = {"id": "auth", "phase": "web", "status": "attempted", "reason": "x",
                 "subsurfaces": [{"agent": "jwt", "status": "attempted", "unexpected": True}]}
        self.assertTrue(self._entry_errors(entry))


class SelfTest(unittest.TestCase):
    def test_coverage_selftest_passes(self):
        self.assertEqual(c.selftest(), 0)


class ConcurrentWriters(unittest.TestCase):
    """Wave-2: the hunt fans out as concurrent subagents that --mark the ledger simultaneously. Atomic +
    locked writes mean every concurrent mark survives (no last-write-wins clobber) and the file never
    tears into invalid JSON."""

    def _seed(self, eng):
        m = c.load_map()
        led = c.plan(m, None, {"web"}, eng.name)   # no signals -> many 'pending' web categories
        (eng / "coverage_ledger.json").write_text(json.dumps(led), encoding="utf-8")
        return [cat["id"] for cat in led["categories"] if cat["status"] == "pending"]

    def test_concurrent_marks_do_not_clobber(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            ids = self._seed(eng)[:8]
            self.assertGreaterEqual(len(ids), 4, "need several pending categories to race")
            barrier = threading.Barrier(len(ids))
            errors = []

            def worker(cid):
                try:
                    barrier.wait(timeout=15)       # release all threads together -> maximal contention
                    c.mark(eng, cid, "attempted", count=1)
                except Exception as e:             # noqa: BLE001
                    errors.append((cid, repr(e)))

            threads = [threading.Thread(target=worker, args=(cid,)) for cid in ids]
            with redirect_stdout(io.StringIO()):   # mute the per-mark 'ok:' chatter
                for t in threads:
                    t.start()
                for t in threads:
                    t.join(timeout=30)
            self.assertEqual(errors, [], errors)
            final = json.loads((eng / "coverage_ledger.json").read_text(encoding="utf-8"))  # valid JSON
            by = {cat["id"]: cat for cat in final["categories"]}
            for cid in ids:
                self.assertEqual(by[cid]["status"], "attempted", f"{cid} mark was clobbered")
                self.assertEqual(by[cid]["findings_count"], 1, f"{cid} count was clobbered")

    def test_update_ledger_merge_safe_path(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            self._seed(eng)

            def bump(led):
                led["categories"][0]["findings_count"] = 42
                return led

            out = c.update_ledger(eng, bump)
            self.assertIsNotNone(out)
            on_disk = json.loads((eng / "coverage_ledger.json").read_text(encoding="utf-8"))
            self.assertEqual(on_disk["categories"][0]["findings_count"], 42)
            self.assertIn("generated_at", on_disk)

    def test_update_ledger_absent_is_noop(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertIsNone(c.update_ledger(pathlib.Path(d), lambda led: led))


class EnablementGate(unittest.TestCase):
    """DELIVER 2: a class whose faithful coverage REQUIRES an operator enablement (identity-B / oob /
    browser) that is NOT provided is represented as blocked:needs-enablement — surface preserved,
    re-drivable, never a false 'attempted'/clean — and build_plan never counts it as covered. The gate is
    opt-in (provided_enablements=None => off => byte-identical legacy routing)."""

    def setUp(self):
        self.m = c.load_map()

    def _authz(self, led):
        return next(x for x in led["categories"] if x["id"] == "authz")

    def test_gate_off_by_default_is_legacy_routing(self):
        led = c.plan(self.m, {"objref:enumerable"}, {"web"})          # provided_enablements=None
        self.assertEqual(self._authz(led)["status"], "pending")

    def test_missing_identity_b_blocks_authz_needs_enablement(self):
        led = c.plan(self.m, {"objref:enumerable"}, {"web"}, provided_enablements=set())
        a = self._authz(led)
        self.assertEqual(a["status"], "blocked")
        self.assertEqual(a["blocked_kind"], "needs-enablement")
        self.assertEqual(a["needs_enablement"], ["identity-B"])
        self.assertTrue(a["reason"].startswith("needs-enablement:"))
        self.assertEqual(sorted(a["blocked_subsurfaces"]), ["idor", "privesc"])  # whole family blocked
        self.assertEqual(c.needs_enablement_ids(led), ["authz"])

    def test_identity_b_provided_routes_pending(self):
        led = c.plan(self.m, {"objref:enumerable"}, {"web"}, provided_enablements={"identity-B"})
        self.assertEqual(self._authz(led)["status"], "pending")

    def test_identity_b_implied_by_identities_multi_signal(self):
        prov = c.resolve_enablements("", {"objref:enumerable", "identities:multi"})
        self.assertEqual(prov, {"identity-B"})
        led = c.plan(self.m, {"objref:enumerable", "identities:multi"}, {"web"}, provided_enablements=prov)
        self.assertEqual(self._authz(led)["status"], "pending")

    def test_resolve_none_is_gate_off(self):
        self.assertIsNone(c.resolve_enablements(None, {"identities:multi"}))

    def test_blocked_needs_enablement_is_not_counted_covered(self):
        led = c.plan(self.m, {"objref:enumerable"}, {"web"}, provided_enablements=set())
        self.assertIn("authz", c.redrivable_ids(led, self.m))        # re-drivable, i.e. NOT covered
        self.assertNotEqual(self._authz(led)["status"], "attempted")

    def test_family_block_passes_validation_cleanly(self):
        # a fresh plan still errors on OTHER pending categories, but the authz family needs-enablement block
        # itself (reason + enumerated legs) must raise NO validation complaint — it is accounted, not a mask.
        led = c.plan(self.m, {"objref:enumerable"}, {"web"}, provided_enablements=set())
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            (eng / "coverage_ledger.json").write_text(json.dumps(led), encoding="utf-8")
            _ok, _lines, msgs = c.validate(eng, self.m)
            self.assertFalse(any("authz" in msg for msg in msgs), msgs)

    def test_requires_enablement_field_overrides_default_table(self):
        self.assertEqual(c.category_enablements({"id": "x", "requires_enablement": ["oob"]}), ["oob"])
        self.assertEqual(c.category_enablements({"id": "authz"}), ["identity-B"])   # built-in default
        self.assertEqual(c.category_enablements({"id": "xss"}), [])                 # no requirement

    def test_cli_enablements_flag_blocks_authz(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            (eng / "signals.json").write_text(json.dumps(["objref:enumerable"]), encoding="utf-8")
            argv = ["coverage.py", "--plan", "--engagement", str(eng),
                    "--signals", str(eng / "signals.json"), "--enablements", "", "--json"]
            old = sys.argv
            sys.argv = argv
            try:
                with redirect_stdout(io.StringIO()):
                    rc = c.main()
            finally:
                sys.argv = old
            self.assertEqual(rc, 0)
            led = json.loads((eng / "coverage_ledger.json").read_text(encoding="utf-8"))
            self.assertEqual(self._authz(led)["blocked_kind"], "needs-enablement")


class HostPlanWriter(unittest.TestCase):
    """DELIVER 1 (writer side): coverage.py --host-plan builds a tiered host_plan.json from the recon
    artifacts — rich hosts `deep`, long-tail/zero-surface hosts `sample` — ORDER/budget only, writing NO
    coverage ledger and never dropping a host."""

    def test_writes_tiered_host_plan_without_a_ledger(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            (eng / "host-discovery").mkdir()
            (eng / "host-discovery" / "host_discovery.json").write_text(json.dumps({
                "live_hosts": [{"host": "app.x.com"}, {"host": "cdn.x.com"}],
                "subdomains": ["lonely.x.com"]}), encoding="utf-8")
            (eng / "surface_ledger.json").write_text(json.dumps({"surfaces": [
                {"id": "a", "kind": "endpoint", "value": "https://app.x.com/a"},
                {"id": "b", "kind": "endpoint", "value": "https://app.x.com/b"}]}), encoding="utf-8")
            with redirect_stdout(io.StringIO()):
                rc = c.host_plan_cmd(eng)
            self.assertEqual(rc, 0)
            doc = json.loads((eng / "host_plan.json").read_text(encoding="utf-8"))
            by = {h["host"]: h for h in doc["hosts"]}
            self.assertEqual(set(by), {"app.x.com", "cdn.x.com", "lonely.x.com"})   # never drops a host
            self.assertEqual(by["app.x.com"]["tier"], "deep")                       # richest -> deep
            self.assertEqual(by["lonely.x.com"]["tier"], "sample")                  # zero-surface -> sampled
            self.assertNotIn("coverage_ledger.json", [p.name for p in eng.iterdir()])  # writes NO ledger


class FindingWeightedHostOrdering(unittest.TestCase):
    """T2.4: a host that already yielded an ACCEPTED finding is the best place to spend the next wave, so it
    ranks ABOVE an equal-surface never-productive host and is bumped standard->deep. STRICTLY ORDER + depth
    tier: never drops a host, never lifts a `sample` (blocked/zero-surface) host off its floor, and with no
    findings it is byte-identical to the surface-only ranking."""

    HD = {"live_hosts": [{"host": "a.acme.com"}, {"host": "b.acme.com"}]}
    SURF = {"surfaces": [{"kind": "endpoint", "value": "https://a.acme.com/1"},
                         {"kind": "endpoint", "value": "https://b.acme.com/1"}]}   # equal surface, 1 each

    def test_confirmed_finding_ranks_first_and_bumps_tier(self):
        base = c.host_ranking(self.HD, self.SURF)                                   # no findings -> tie
        self.assertEqual([h["host"] for h in base], ["a.acme.com", "b.acme.com"])   # lexical tie-break
        find = [{"id": "RS-2026-001", "asset": "https://b.acme.com/1", "status": "verified"}]
        wtd = c.host_ranking(self.HD, self.SURF, findings=find)
        self.assertEqual(wtd[0]["host"], "b.acme.com")                              # finding host ranks first
        self.assertEqual(wtd[0]["confirmed_findings"], 1)
        self.assertEqual(wtd[0]["tier"], "deep")                                    # bumped a tier
        self.assertEqual(len(wtd), 2)                                               # never drops a host

    def test_findings_absent_is_byte_identical_ordering(self):
        base = c.host_ranking(self.HD, self.SURF)
        # None / [] / omitted are all strict no-ops: identical lists (same order, same fields, zero counts).
        self.assertEqual(c.host_ranking(self.HD, self.SURF, findings=None), base)
        self.assertEqual(c.host_ranking(self.HD, self.SURF, findings=[]), base)
        self.assertTrue(all(h["confirmed_findings"] == 0 for h in base))
        # and the host ORDER + per-host (surface_count, blocked, tier) match the surface-only expectation.
        self.assertEqual([(h["host"], h["surface_count"], h["blocked"], h["tier"]) for h in base],
                         [("a.acme.com", 1, False, "deep"), ("b.acme.com", 1, False, "standard")])

    def test_only_accepted_findings_count(self):
        # rejected verdict, un-reviewed (status open/no verdict), duplicate, and composite do NOT count.
        noncount = [
            {"asset": "https://b.acme.com/1", "review": {"verdict": "rejected"}},
            {"asset": "https://b.acme.com/1", "status": "open"},
            {"asset": "https://b.acme.com/1", "status": "duplicate"},
            {"asset": "https://b.acme.com/1", "status": "verified", "composite": True},
        ]
        wtd = c.host_ranking(self.HD, self.SURF, findings=noncount)
        self.assertEqual([h["host"] for h in wtd], ["a.acme.com", "b.acme.com"])    # order unchanged
        self.assertTrue(all(h["confirmed_findings"] == 0 for h in wtd))
        # an accepted / blocked verdict DOES count.
        for verdict in ("accepted", "blocked"):
            f = [{"asset": "https://b.acme.com/1", "review": {"verdict": verdict}}]
            by = {h["host"]: h for h in c.host_ranking(self.HD, self.SURF, findings=f)}
            self.assertEqual(by["b.acme.com"]["confirmed_findings"], 1, verdict)

    def test_tier_bump_is_standard_to_deep_only(self):
        # finding_weight=0 isolates the TIER-BUMP from the ORDER lever: order stays pure-surface, yet a
        # productive `standard` host is still lifted to `deep`, while a zero-surface `sample` host is NOT.
        hd = {"live_hosts": [{"host": "big1.x"}, {"host": "big2.x"}, {"host": "mid.x"},
                             {"host": "zero.x"}]}
        surf = {"surfaces": (
            [{"kind": "e", "value": f"https://big1.x/{i}"} for i in range(10)]
            + [{"kind": "e", "value": f"https://big2.x/{i}"} for i in range(9)]
            + [{"kind": "e", "value": f"https://mid.x/{i}"} for i in range(3)])}    # zero.x: no surface
        # a finding on the mid (standard) host AND on the zero-surface host.
        find = [{"asset": "https://mid.x/0", "status": "verified"},
                {"asset": "https://zero.x/0", "status": "verified"}]
        ranked = c.host_ranking(hd, surf, findings=find, finding_weight=0)
        by = {h["host"]: h for h in ranked}
        self.assertEqual([h["host"] for h in ranked], ["big1.x", "big2.x", "mid.x", "zero.x"])  # order intact
        self.assertEqual(by["mid.x"]["tier"], "deep")       # standard productive host bumped to deep
        self.assertEqual(by["zero.x"]["tier"], "sample")    # zero-surface host STAYS on its floor tier
        self.assertEqual(by["zero.x"]["confirmed_findings"], 1)
        self.assertEqual(len(ranked), 4)                    # never drops a host

    def test_blocked_host_stays_sample_floor(self):
        th = {"hosts": [{"host": "b.acme.com", "classification": "blocked"}]}
        find = [{"asset": "https://b.acme.com/1", "status": "verified"}]            # finding on the blocked host
        ranked = c.host_ranking(self.HD, self.SURF, th, findings=find)
        by = {h["host"]: h for h in ranked}
        self.assertTrue(by["b.acme.com"]["blocked"])
        self.assertEqual(by["b.acme.com"]["tier"], "sample")   # blocked -> stays sampled even with a finding
        self.assertEqual(len(ranked), 2)                       # never drops a host

    def test_host_plan_cmd_weights_findings_and_writes_no_ledger(self):
        with tempfile.TemporaryDirectory() as d:
            eng = pathlib.Path(d)
            (eng / "host-discovery").mkdir()
            (eng / "host-discovery" / "host_discovery.json").write_text(json.dumps({
                "live_hosts": [{"host": "a.acme.com"}, {"host": "b.acme.com"}]}), encoding="utf-8")
            (eng / "surface_ledger.json").write_text(json.dumps({"surfaces": [
                {"id": "a", "kind": "endpoint", "value": "https://a.acme.com/1"},
                {"id": "b", "kind": "endpoint", "value": "https://b.acme.com/1"}]}), encoding="utf-8")
            # a confirmed finding on b.acme.com, in the single-vault findings.json layout.
            (eng / "findings.json").write_text(json.dumps([
                {"id": "RS-2026-001", "asset": "https://b.acme.com/1", "status": "verified"}]),
                encoding="utf-8")
            with redirect_stdout(io.StringIO()):
                rc = c.host_plan_cmd(eng)
            self.assertEqual(rc, 0)
            doc = json.loads((eng / "host_plan.json").read_text(encoding="utf-8"))
            self.assertEqual(doc["hosts"][0]["host"], "b.acme.com")                 # finding host ranks first
            self.assertEqual(doc["hosts"][0]["confirmed_findings"], 1)
            self.assertEqual(doc["hosts"][0]["tier"], "deep")
            self.assertEqual({h["host"] for h in doc["hosts"]}, {"a.acme.com", "b.acme.com"})  # never drops
            self.assertNotIn("coverage_ledger.json", [p.name for p in eng.iterdir()])  # writes NO ledger


if __name__ == "__main__":
    unittest.main(verbosity=2)
