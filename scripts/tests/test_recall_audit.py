#!/usr/bin/env python3
"""
Unit tests for scripts/recall_audit.py -- the "what did we miss?" altitude (recall fix #4).

Guarantee: recall gaps no existing gate catches are surfaced — a class that ran but found nothing on
a recon-signalled surface with the escalation ladder unexhausted (shallow-clear), and a class skipped
despite a matching signal (skipped-but-signalled) — while legitimate clears stay silent.

Stdlib only, runnable as `python test_recall_audit.py` (the CI convention).
"""
import json
import pathlib
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve()
SCRIPTS = HERE.parents[1]
sys.path.insert(0, str(SCRIPTS))

import escalation as esc  # noqa: E402
import recall_audit as ra  # noqa: E402

MAPC = [
    {"id": "xss", "triggers": ["sink:html-reflect", "sink:dom", "param:any"]},
    {"id": "sqli", "triggers": ["param:injectable"]},
    {"id": "ssrf", "triggers": ["param:url-fetching"]},
    {"id": "injection", "triggers": ["sink:template", "sink:command", "param:injectable"]},
    {"id": "secrets", "triggers": []},
    # `auth` is a pattern:family with >1 sub-agents — the near-missed-P1 shape (one leg blocked masks a
    # sibling). `race-condition` is a single-agent class used to check the non-family blocked path.
    {"id": "auth", "triggers": ["flow:auth"], "pattern": "family",
     "agents": ["auth-bypass", "jwt", "oauth"]},
    {"id": "race-condition", "triggers": ["flow:state-change"], "pattern": "single",
     "agents": ["race-condition"]},
]


class ShallowClear(unittest.TestCase):
    def test_empty_on_signalled_surface_is_a_gap(self):
        led = [{"id": "sqli", "status": "attempted", "findings_count": 0,
                "triggers_matched": ["param:injectable"]}]
        r = ra.audit(led, {"param:injectable"}, MAPC)
        self.assertEqual(r["gaps"][0]["type"], "shallow-clear")
        self.assertEqual(r["gaps"][0]["severity"], "high")
        self.assertIn("derive-not-assume", r["gaps"][0]["suggested_action"])

    def test_exhausted_ladder_is_not_a_gap(self):
        led = [{"id": "sqli", "status": "attempted", "findings_count": 0,
                "triggers_matched": ["param:injectable"]}]
        r = ra.audit(led, {"param:injectable"}, MAPC, escalations={"sqli": esc.ladder_for("sqli")})
        self.assertEqual(r["summary"]["total"], 0)

    def test_low_prior_empty_is_not_a_gap(self):
        led = [{"id": "ssrf", "status": "attempted", "findings_count": 0, "triggers_matched": []}]
        self.assertEqual(ra.audit(led, set(), MAPC)["summary"]["total"], 0)

    def test_signal_fallback_when_ledger_omits_triggers_matched(self):
        # no triggers_matched recorded, but the available signal matches the map -> still high-prior
        led = [{"id": "sqli", "status": "attempted", "findings_count": 0}]
        r = ra.audit(led, {"param:injectable"}, MAPC)
        self.assertEqual(r["gaps"][0]["type"], "shallow-clear")

    def test_found_class_is_never_a_gap(self):
        led = [{"id": "sqli", "status": "attempted", "findings_count": 2,
                "triggers_matched": ["param:injectable"]}]
        self.assertEqual(ra.audit(led, {"param:injectable"}, MAPC)["summary"]["total"], 0)


class SkipsAndPending(unittest.TestCase):
    def test_skipped_but_signalled_is_high_gap(self):
        led = [{"id": "xss", "status": "skipped", "reason": "no reflection seen"}]
        r = ra.audit(led, {"sink:dom"}, MAPC)
        self.assertEqual(r["gaps"][0]["type"], "skipped-but-signalled")
        self.assertEqual(r["gaps"][0]["severity"], "high")

    def test_explicit_operator_scope_downgrades_narrowed_skip(self):
        # C2 recall-safety: under an EXPLICIT operator CI diff-scope the full recon signals still match a
        # narrowed-out class's triggers, but that skip is an advisory (info, operator_narrowed), NOT a HIGH gap.
        led = [{"id": "xss", "status": "skipped", "reason": "no routing trigger matched (diff-scope)"}]
        r = ra.audit(led, {"sink:dom"}, MAPC, explicit_operator_scope=True,
                     baseline_engagement_ref="acme-2026-10")
        g = next(x for x in r["gaps"] if x["type"] == "skipped-but-signalled")
        self.assertEqual(g["severity"], "info")
        self.assertTrue(g["operator_narrowed"])
        self.assertIn("acme-2026-10", g["detail"])
        self.assertEqual(r["summary"]["high"], 0)  # no false HIGH recall gap for the operator-narrowed skip

    def test_legit_skip_no_signal_is_silent(self):
        led = [{"id": "xss", "status": "skipped", "reason": "no reflection, DOM sink, or injectable param"}]
        self.assertEqual(ra.audit(led, set(), MAPC)["summary"]["total"], 0)

    def test_weak_skip_reason_is_medium(self):
        led = [{"id": "xss", "status": "skipped", "reason": "n/a"}]
        r = ra.audit(led, set(), MAPC)
        self.assertEqual(r["gaps"][0]["type"], "weak-skip-reason")
        self.assertEqual(r["gaps"][0]["severity"], "medium")

    def test_pending_at_close_is_high_gap(self):
        led = [{"id": "sqli", "status": "pending"}]
        r = ra.audit(led, set(), MAPC)
        self.assertEqual(r["gaps"][0]["type"], "pending-at-close")

    def test_ranking_high_before_medium(self):
        led = [{"id": "xss", "status": "skipped", "reason": "x"},          # medium (weak reason)
               {"id": "sqli", "status": "pending"}]                         # high
        r = ra.audit(led, set(), MAPC)
        self.assertEqual(r["gaps"][0]["severity"], "high")


class SinkClassBlackBox(unittest.TestCase):
    """fix #4: a server-side-sink class (ssti/command-injection/deserialization, under `injection`) gated by
    sink:template/sink:command can't be SEEN black-box, so a no-signal skip is recon blindness — a MEDIUM gap."""

    def test_blackbox_sink_skip_is_medium_gap(self):
        led = [{"id": "injection", "status": "skipped",
                "reason": "no template/command/deserialization sink surfaced"}]
        r = ra.audit(led, set(), MAPC)
        g = next(x for x in r["gaps"] if x["category"] == "injection")
        self.assertEqual(g["type"], "sink-class-skipped-blackbox")
        self.assertEqual(g["severity"], "medium")

    def test_whitebox_skip_is_trustworthy(self):
        led = [{"id": "injection", "status": "skipped", "reason": "source reviewed; no sink reaches input"}]
        self.assertEqual(ra.audit(led, {"source:available"}, MAPC)["summary"]["total"], 0)

    def test_sink_signal_present_is_skipped_but_signalled_not_this(self):
        # if a sink signal IS available but the class was skipped, that's the HIGH skipped-but-signalled gap.
        led = [{"id": "injection", "status": "skipped", "reason": "x"}]
        r = ra.audit(led, {"sink:template"}, MAPC)
        self.assertTrue(any(g["type"] == "skipped-but-signalled" for g in r["gaps"]))
        self.assertFalse(any(g["type"] == "sink-class-skipped-blackbox" for g in r["gaps"]))

    def test_non_sink_class_skip_stays_silent(self):
        led = [{"id": "ssrf", "status": "skipped", "reason": "no URL-fetching parameter surfaced"}]
        self.assertEqual(ra.audit(led, set(), MAPC)["summary"]["total"], 0)


class BlockedBranch(unittest.TestCase):
    """QW1: a `blocked` row was a double blind spot — coverage.py treats only `pending` as open, and this
    engine had no `blocked` branch, so a family block on an out-of-scope leg masked an untested in-scope
    sibling (the near-missed-P1). A recon-signalled `blocked` class is a `blocked-unverified` HIGH gap
    UNLESS it both enumerates the blocked sub-surface(s) AND records that non-destructive detection ran."""

    def test_signalled_blocked_family_unenumerated_is_high_gap(self):
        led = [{"id": "auth", "status": "blocked", "reason": "session expired",
                "triggers_matched": ["flow:auth"]}]
        r = ra.audit(led, {"flow:auth"}, MAPC)
        g = next(x for x in r["gaps"] if x["category"] == "auth")
        self.assertEqual(g["type"], "blocked-unverified")
        self.assertEqual(g["severity"], "high")

    def test_honest_block_named_leg_plus_detection_is_not_a_gap(self):
        # names the blocked leg (oauth) AND records detection ran (32 forge attempts) -> trustworthy clear.
        led = [{"id": "auth", "status": "blocked", "triggers_matched": ["flow:auth"],
                "blocked_subsurfaces": ["oauth"], "attempts": 32,
                "reason": "oauth leg OOS; jwt + auth-bypass forge battery ran, all 32 rejected"}]
        self.assertEqual(ra.audit(led, {"flow:auth"}, MAPC)["summary"]["total"], 0)

    def test_named_leg_but_no_detection_is_still_a_gap(self):
        # enumerates oauth as blocked but shows NO detection on the siblings -> still a gap (the mask).
        led = [{"id": "auth", "status": "blocked", "triggers_matched": ["flow:auth"],
                "blocked_subsurfaces": ["oauth"], "reason": "oauth leg OOS"}]
        r = ra.audit(led, {"flow:auth"}, MAPC)
        g = next(x for x in r["gaps"] if x["category"] == "auth")
        self.assertEqual(g["type"], "blocked-unverified")
        self.assertIn("detection", g["detail"])

    def test_still_owed_siblings_surface_in_detail(self):
        led = [{"id": "auth", "status": "blocked", "triggers_matched": ["flow:auth"],
                "blocked_subsurfaces": ["oauth"], "pending_subsurfaces": ["auth-bypass", "jwt"],
                "reason": "oauth leg OOS"}]
        r = ra.audit(led, {"flow:auth"}, MAPC)
        g = next(x for x in r["gaps"] if x["category"] == "auth")
        self.assertIn("jwt", g["detail"])

    def test_low_prior_blocked_is_silent(self):
        # no recorded trigger and no matching signal -> recon never flagged it; no false positive.
        led = [{"id": "auth", "status": "blocked", "reason": "x"}]
        self.assertEqual(ra.audit(led, set(), MAPC)["summary"]["total"], 0)

    def test_whole_surface_transport_block_is_exempt(self):
        # a disclosed whole-surface transport block (host/WAF down) can't mask a reachable sibling.
        led = [{"id": "auth", "status": "blocked", "triggers_matched": ["flow:auth"],
                "reason": "transport: WAF block_rate 95% on app.acme.com (cloudflare)"}]
        self.assertEqual(ra.audit(led, {"flow:auth"}, MAPC)["summary"]["total"], 0)

    def test_nonfamily_blocked_with_detection_is_not_a_gap(self):
        # a single-agent class: a substantive reason enumerates the one surface; detection recorded -> ok.
        led = [{"id": "race-condition", "status": "blocked", "triggers_matched": ["flow:state-change"],
                "attempts": 4, "reason": "single-use endpoint; 4 parallel bursts, no over-issue observed"}]
        self.assertEqual(ra.audit(led, {"flow:state-change"}, MAPC)["summary"]["total"], 0)


class LegUncovered(unittest.TestCase):
    """roadmap L-A: the GENERALIZATION of blocked-unverified to ALL statuses. A high-prior `pattern: family`
    class whose per-leg sub-surface marks (or the surface ledger) show a routing-map leg that was NEVER
    tested is a `leg-uncovered` HIGH gap — so an `attempted` family can no longer silently mask an untested
    in-scope leg (the near-missed-P1). A family with no per-leg detail (uniform) stays silent."""

    def test_attempted_family_with_pending_leg_is_a_gap(self):
        led = [{"id": "auth", "status": "attempted", "findings_count": 1, "triggers_matched": ["flow:auth"],
                "subsurfaces": [{"agent": "auth-bypass", "status": "attempted"},
                                {"agent": "jwt", "status": "attempted"},
                                {"agent": "oauth", "status": "pending"}]}]
        r = ra.audit(led, {"flow:auth"}, MAPC)
        g = next(x for x in r["gaps"] if x["type"] == "leg-uncovered")
        self.assertEqual(g["category"], "auth")
        self.assertEqual(g["severity"], "high")
        self.assertIn("oauth", g["detail"])

    def test_partial_detail_missing_leg_is_a_gap(self):
        # only jwt detailed; auth-bypass + oauth have no status -> uncovered legs.
        led = [{"id": "auth", "status": "attempted", "findings_count": 1, "triggers_matched": ["flow:auth"],
                "subsurfaces": [{"agent": "jwt", "status": "attempted"}]}]
        r = ra.audit(led, {"flow:auth"}, MAPC)
        g = next(x for x in r["gaps"] if x["type"] == "leg-uncovered")
        self.assertIn("auth-bypass", g["detail"])
        self.assertIn("oauth", g["detail"])

    def test_all_legs_tested_clears_it(self):
        led = [{"id": "auth", "status": "attempted", "findings_count": 1, "triggers_matched": ["flow:auth"],
                "subsurfaces": [{"agent": a, "status": "attempted"} for a in ("auth-bypass", "jwt", "oauth")]}]
        self.assertFalse(any(x["type"] == "leg-uncovered" for x in ra.audit(led, {"flow:auth"}, MAPC)["gaps"]))

    def test_surface_ledger_crosscheck_clears_a_lagging_leg(self):
        led = [{"id": "auth", "status": "attempted", "findings_count": 1, "triggers_matched": ["flow:auth"],
                "subsurfaces": [{"agent": "auth-bypass", "status": "attempted"},
                                {"agent": "jwt", "status": "attempted"},
                                {"agent": "oauth", "status": "pending"}]}]
        # oauth was consumed per the surface ledger -> no leg-uncovered gap even though the per-leg mark lags.
        r = ra.audit(led, {"flow:auth"}, MAPC, tested_subsurfaces={"oauth"})
        self.assertFalse(any(x["type"] == "leg-uncovered" for x in r["gaps"]))

    def test_uniform_family_no_detail_is_silent(self):
        led = [{"id": "auth", "status": "attempted", "findings_count": 2, "triggers_matched": ["flow:auth"]}]
        self.assertFalse(any(x["type"] == "leg-uncovered" for x in ra.audit(led, {"flow:auth"}, MAPC)["gaps"]))

    def test_low_prior_family_is_silent(self):
        led = [{"id": "auth", "status": "attempted", "findings_count": 0,
                "subsurfaces": [{"agent": "oauth", "status": "pending"}]}]
        self.assertEqual(ra.audit(led, set(), MAPC)["summary"]["total"], 0)   # no signal -> low prior

    def test_blocked_top_level_uses_blocked_unverified_not_leg_uncovered(self):
        # a blocked family keeps its dedicated blocked-unverified gap (which already names owed siblings);
        # it is NOT double-reported as leg-uncovered.
        led = [{"id": "auth", "status": "blocked", "reason": "session expired",
                "triggers_matched": ["flow:auth"]}]
        r = ra.audit(led, {"flow:auth"}, MAPC)
        types = {g["type"] for g in r["gaps"] if g["category"] == "auth"}
        self.assertIn("blocked-unverified", types)
        self.assertNotIn("leg-uncovered", types)

    def test_leg_uncovered_accept_via_write_accept(self):
        import json as _json
        import tempfile
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = pathlib.Path(tmp.name)
        # load_and_audit uses the REAL routing map (auth is a family there).
        (eng / "coverage_ledger.json").write_text(_json.dumps({"categories": [
            {"id": "auth", "status": "attempted", "findings_count": 1, "triggers_matched": ["flow:auth"],
             "subsurfaces": [{"agent": "auth-bypass", "status": "attempted"},
                             {"agent": "jwt", "status": "attempted"},
                             {"agent": "oauth", "status": "pending"}]}]}), encoding="utf-8")
        res = ra.load_and_audit(eng)
        self.assertTrue(any(g["type"] == "leg-uncovered" and g["category"] == "auth" for g in res["gaps"]))
        # an honest accept routes through the SAME mechanism as every other gap (named blocker, no ladder).
        ok, msg = ra.write_accept(eng, "leg-uncovered:auth", blockers=["oauth-leg-oos"], ladder_run=[],
                                  reason="oauth IdP host auth.example.com is out of scope")
        self.assertTrue(ok, msg)
        data = json.loads((eng / "reviews" / "recall_audit_accepts.json").read_text(encoding="utf-8"))
        self.assertEqual(data[0]["id"], "leg-uncovered:auth")
        self.assertEqual(data[0]["blocker"], ["oauth-leg-oos"])


class BlockedAccept(unittest.TestCase):
    """An honest block that genuinely can't be closed in-scope is routed through the SAME accept mechanism
    as a shallow-clear (write_accept + a named _BLOCKER_VOCAB blocker) — no new escape hatch. The new
    `oauth-leg-oos` / `session-expired` blockers name why a family leg is unclosable."""

    def _blocked_eng(self):
        import json as _json
        import tempfile
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        eng = pathlib.Path(self._tmp.name)
        # load_and_audit uses the REAL routing map (auth is a family there); triggers_matched makes it
        # high-prior, so the blocked branch flags blocked-unverified:auth.
        (eng / "coverage_ledger.json").write_text(_json.dumps(
            {"categories": [{"id": "auth", "status": "blocked", "reason": "session expired",
                             "triggers_matched": ["flow:auth"]}]}), encoding="utf-8")
        return eng

    def test_engine_flags_blocked_unverified_for_real_map(self):
        eng = self._blocked_eng()
        res = ra.load_and_audit(eng)
        self.assertTrue(any(g["type"] == "blocked-unverified" and g["category"] == "auth"
                            for g in res["gaps"]), res["gaps"])

    def test_accept_blocked_gap_with_named_blocker(self):
        eng = self._blocked_eng()
        ok, msg = ra.write_accept(eng, "blocked-unverified:auth", blockers=["oauth-leg-oos"],
                                  ladder_run=[], reason="oauth delivery host auth.example.com is out of scope")
        self.assertTrue(ok, msg)
        data = json.loads((eng / "reviews" / "recall_audit_accepts.json").read_text(encoding="utf-8"))
        self.assertEqual(data[0]["id"], "blocked-unverified:auth")
        self.assertEqual(data[0]["blocker"], ["oauth-leg-oos"])
        # a blocked accept needs NO ladder-run (that's a shallow-clear-only requirement).
        self.assertNotIn("ladder_run", data[0])

    def test_accept_requires_named_blocker(self):
        eng = self._blocked_eng()
        ok, msg = ra.write_accept(eng, "blocked-unverified:auth", blockers=[], ladder_run=[], reason="x")
        self.assertFalse(ok)
        self.assertIn("--blocker is required", msg)


class AcceptWriter(unittest.TestCase):
    """The honest-accept writer (`--accept`): records an accept ONLY for a gap the deterministic engine
    actually flags, ONLY with a named environmental blocker from the closed vocab, and (for a shallow-clear)
    ONLY alongside the real escalation techniques that ran — writing the LIST shape the gate already reads."""

    def _shallow_eng(self, *, found=0):
        import tempfile
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        eng = pathlib.Path(self._tmp.name)
        import json as _json
        (eng / "coverage_ledger.json").write_text(_json.dumps(
            {"categories": [{"id": "sqli", "status": "attempted", "findings_count": found,
                             "triggers_matched": ["param:injectable"]}]}), encoding="utf-8")
        return eng

    def _accepts(self, eng):
        import json as _json
        return _json.loads((eng / "reviews" / "recall_audit_accepts.json").read_text(encoding="utf-8"))

    def test_writes_accept_in_list_shape(self):
        eng = self._shallow_eng()
        ladder = esc.ladder_for("sqli")[:2]
        ok, msg = ra.write_accept(eng, "shallow-clear:sqli", blockers=["opaque-session"],
                                  ladder_run=ladder, reason="unseeded test DB, no rows to extract")
        self.assertTrue(ok, msg)
        data = self._accepts(eng)
        self.assertIsInstance(data, list)
        e = data[0]
        self.assertEqual(e["id"], "shallow-clear:sqli")
        self.assertTrue(e["reason"].strip())           # reader keys on id + non-empty reason
        self.assertEqual(e["blocker"], ["opaque-session"])
        self.assertEqual(e["ladder_run"], ladder)

    def test_refuse_non_gap(self):
        eng = self._shallow_eng(found=2)               # sqli HAS findings -> not a gap
        ok, msg = ra.write_accept(eng, "shallow-clear:sqli", blockers=["opaque-session"],
                                  ladder_run=esc.ladder_for("sqli"), reason="x")
        self.assertFalse(ok)
        self.assertIn("does not currently flag", msg)
        self.assertFalse((eng / "reviews" / "recall_audit_accepts.json").exists())

    def test_refuse_missing_blocker(self):
        eng = self._shallow_eng()
        ok, msg = ra.write_accept(eng, "shallow-clear:sqli", blockers=[],
                                  ladder_run=esc.ladder_for("sqli"), reason="x")
        self.assertFalse(ok)
        self.assertIn("--blocker is required", msg)

    def test_refuse_blocker_off_vocab(self):
        eng = self._shallow_eng()
        ok, msg = ra.write_accept(eng, "shallow-clear:sqli", blockers=["made-up-reason"],
                                  ladder_run=esc.ladder_for("sqli"), reason="x")
        self.assertFalse(ok)
        self.assertIn("unknown --blocker", msg)

    def test_refuse_shallow_clear_without_ladder_run(self):
        eng = self._shallow_eng()
        ok, msg = ra.write_accept(eng, "shallow-clear:sqli", blockers=["opaque-session"],
                                  ladder_run=[], reason="x")
        self.assertFalse(ok)
        self.assertIn("--ladder-run is required", msg)

    def test_refuse_ladder_technique_off_ladder(self):
        eng = self._shallow_eng()
        ok, msg = ra.write_accept(eng, "shallow-clear:sqli", blockers=["opaque-session"],
                                  ladder_run=["not-a-real-technique"], reason="x")
        self.assertFalse(ok)
        self.assertIn("not in", msg)

    def test_refuse_blank_reason(self):
        eng = self._shallow_eng()
        ok, msg = ra.write_accept(eng, "shallow-clear:sqli", blockers=["opaque-session"],
                                  ladder_run=esc.ladder_for("sqli"), reason="   ")
        self.assertFalse(ok)
        self.assertIn("--reason is required", msg)

    def test_idempotent_replace_same_id(self):
        eng = self._shallow_eng()
        ladder = esc.ladder_for("sqli")
        ra.write_accept(eng, "shallow-clear:sqli", blockers=["opaque-session"],
                        ladder_run=ladder, reason="first")
        ra.write_accept(eng, "shallow-clear:sqli", blockers=["single-identity"],
                        ladder_run=ladder, reason="second")
        data = self._accepts(eng)
        self.assertEqual(len(data), 1)                 # replaced, not duplicated
        self.assertEqual(data[0]["reason"], "second")


class ReconDepthFold(unittest.TestCase):
    """The black-box recon-depth floor folds into load_and_audit: a live host with no / shallow
    content-discovery recon_depth declaration surfaces as a `recon-depth-incomplete` recall gap."""

    RUNGS = ("dir_file_bruteforce", "build_artifact_probe", "historical_urls",
             "param_mining", "recursive_mount", "method_matrix")

    def _eng(self):
        import tempfile
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        eng = pathlib.Path(self._tmp.name)
        # a minimal (valid) coverage ledger so load_and_audit runs its full pipeline
        (eng / "coverage_ledger.json").write_text(
            json.dumps({"categories": [{"id": "sqli", "status": "attempted", "findings_count": 1}]}),
            encoding="utf-8")
        return eng

    def _hosts(self, eng, names):
        (eng / "host-discovery").mkdir(parents=True, exist_ok=True)
        (eng / "host-discovery" / "host_discovery.json").write_text(
            json.dumps({"live_hosts": [{"host": h} for h in names]}), encoding="utf-8")

    def test_live_host_no_depth_decl_surfaces_gap(self):
        eng = self._eng()
        self._hosts(eng, ["app.acme.com"])  # no recon_depth.json -> incomplete recon
        res = ra.load_and_audit(eng)
        self.assertTrue(any(g["type"] == "recon-depth-incomplete" and "app.acme.com" in g["detail"]
                            for g in res["gaps"]), res["gaps"])
        self.assertEqual(res["summary"]["by_type"].get("recon-depth-incomplete"), 1)

    def test_fully_mapped_host_no_gap(self):
        eng = self._eng()
        self._hosts(eng, ["app.acme.com"])
        (eng / "content-discovery").mkdir(parents=True, exist_ok=True)
        # R3: load_and_audit now passes eng, so a `ran:true` rung must carry a numeric result count or a
        # resolving artifact — a free-text "evidence" string is no longer a mapped rung. Counts here.
        (eng / "content-discovery" / "recon_depth.json").write_text(json.dumps({"hosts": [
            {"host": "app.acme.com",
             "rungs": {r: {"ran": True, "count": 9} for r in self.RUNGS}}]}), encoding="utf-8")
        res = ra.load_and_audit(eng)
        self.assertFalse(any(g["type"] == "recon-depth-incomplete" for g in res["gaps"]), res["gaps"])

    def test_no_live_host_no_recon_gap(self):
        eng = self._eng()  # no host_discovery.json at all
        res = ra.load_and_audit(eng)
        self.assertFalse(any(g["type"] == "recon-depth-incomplete" for g in res["gaps"]), res["gaps"])


class NeedsEnablementBlocker(unittest.TestCase):
    """The up-front enablement preflight's honest-close path: an authz class genuinely blocked on a missing
    enablement closes through the SAME accept writer with the new `needs-enablement` blocker."""

    def _blocked_eng(self):
        import tempfile
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        eng = pathlib.Path(self._tmp.name)
        (eng / "coverage_ledger.json").write_text(json.dumps(
            {"categories": [{"id": "auth", "status": "blocked", "reason": "needs-enablement: 2nd identity",
                             "triggers_matched": ["flow:auth"]}]}), encoding="utf-8")
        return eng

    def test_needs_enablement_is_in_closed_vocab(self):
        self.assertIn("needs-enablement", ra._BLOCKER_VOCAB)

    def test_accept_blocked_gap_with_needs_enablement(self):
        eng = self._blocked_eng()
        ok, msg = ra.write_accept(eng, "blocked-unverified:auth", blockers=["needs-enablement"],
                                  ladder_run=[], reason="no 2nd identity provided; operator ask WAIVED")
        self.assertTrue(ok, msg)
        data = json.loads((eng / "reviews" / "recall_audit_accepts.json").read_text(encoding="utf-8"))
        self.assertEqual(data[0]["blocker"], ["needs-enablement"])


class AuthedSurfaceGate(unittest.TestCase):
    """DELIVER #2: when test identities exist, each live host must also prove its AUTHED surface was mapped
    (authenticated_crawl + state_flow_map), each ran-with-evidence or recorded an explicit blocker — the
    post-login surface is where most access-control/BOLA/logic bugs live. With no identity it is not required."""

    def _base(self, host="app.example.com"):
        # R3: a rung is satisfied by a numeric result count (a hard metric) — a free-text evidence string no
        # longer suffices on the pure path. Counts keep the BASE rungs satisfied so these tests isolate the
        # AUTHED-rung gate.
        return {"hosts": [{"host": host, "rungs":
                {r: {"ran": True, "count": 7} for r in ra.RECON_RUNGS}}]}

    def test_identities_require_authed_rungs(self):
        gaps = ra.recon_depth_gaps(["app.example.com"], self._base(), identities=["low", "admin"])
        self.assertEqual(len(gaps), 1)
        self.assertEqual(gaps[0]["type"], "authed-surface-unmapped")
        self.assertEqual(gaps[0]["severity"], "high")
        self.assertIn("authenticated_crawl", gaps[0]["detail"])
        self.assertIn("state_flow_map", gaps[0]["detail"])

    def test_no_identity_is_not_required(self):
        self.assertEqual(ra.recon_depth_gaps(["app.example.com"], self._base(), identities=[]), [])
        self.assertEqual(ra.recon_depth_gaps(["app.example.com"], self._base()), [])  # back-compat

    def test_authed_rung_ran_or_blocked_satisfies(self):
        doc = self._base()
        doc["hosts"][0]["rungs"]["authenticated_crawl"] = {"ran": True, "count": 42}  # R3: a result count
        doc["hosts"][0]["rungs"]["state_flow_map"] = {"blocked": "checkout needs a card not provisionable in-scope"}
        self.assertEqual(ra.recon_depth_gaps(["app.example.com"], doc, identities=["low"]), [])

    def test_no_declaration_names_authed_rungs_when_identities_exist(self):
        gaps = ra.recon_depth_gaps(["app.example.com"], {"hosts": []}, identities=["low"])
        self.assertEqual(len(gaps), 1)
        self.assertEqual(gaps[0]["type"], "recon-depth-incomplete")
        self.assertIn("authenticated_crawl", gaps[0]["suggested_action"])

    def test_identities_reader_from_authz_context(self):
        with tempfile.TemporaryDirectory() as t:
            eng = pathlib.Path(t)
            (eng / "authz-context").mkdir()
            (eng / "authz-context" / "authz_context.json").write_text(
                json.dumps({"identities": [{"label": "low", "role": "user"}, {"role": "admin"}]}),
                encoding="utf-8")
            self.assertEqual(set(ra._identities(eng)), {"low", "admin"})
            self.assertEqual(ra._identities(pathlib.Path(t) / "nope"), [])

    def test_load_and_audit_folds_authed_gap(self):
        with tempfile.TemporaryDirectory() as t:
            eng = pathlib.Path(t)
            (eng / "coverage_ledger.json").write_text(json.dumps({"categories": []}), encoding="utf-8")
            (eng / "host-discovery").mkdir()
            (eng / "host-discovery" / "host_discovery.json").write_text(
                json.dumps({"live_hosts": [{"host": "app.example.com"}]}), encoding="utf-8")
            (eng / "content-discovery").mkdir()
            (eng / "content-discovery" / "recon_depth.json").write_text(json.dumps(self._base()), encoding="utf-8")
            (eng / "authz-context").mkdir()
            (eng / "authz-context" / "authz_context.json").write_text(
                json.dumps({"identities": [{"label": "low"}]}), encoding="utf-8")
            res = ra.load_and_audit(eng)
            self.assertTrue(any(g["type"] == "authed-surface-unmapped" for g in res["gaps"]), res["gaps"])
            self.assertIn("authed-surface-unmapped", res["summary"]["by_type"])


class RefusalNotRun(unittest.TestCase):
    """A class the orchestrator DISPATCHED but the model REFUSED / a safeguard terminated never ran — a HIGH
    RECOVERABLE `refused-not-run` gap (re-dispatch on a backup provider profile), reported as itself and
    distinct from the `transport:` (whole-surface block) / `needs-enablement:` conventions. The one failure
    mode a model safeguard introduces that must not masquerade as a clean clear."""

    def test_refused_reason_is_high_recoverable_gap(self):
        led = [{"id": "sqli", "status": "attempted", "findings_count": 0,
                "triggers_matched": ["param:injectable"],
                "reason": "refused: opus safeguard terminated the subagent"}]
        r = ra.audit(led, {"param:injectable"}, MAPC)
        self.assertEqual(r["gaps"][0]["type"], "refused-not-run")
        self.assertEqual(r["gaps"][0]["severity"], "high")
        self.assertIn("re-dispatch", r["gaps"][0]["suggested_action"])

    def test_truthy_refused_field_fires(self):
        led = [{"id": "sqli", "status": "attempted", "findings_count": 0,
                "triggers_matched": ["param:injectable"], "refused": True}]
        self.assertEqual(ra.audit(led, {"param:injectable"}, MAPC)["gaps"][0]["type"], "refused-not-run")

    def test_refusal_reported_as_itself_not_shallow_clear(self):
        # the same empty-on-signalled-surface shape that is normally a shallow-clear, but marked refused ->
        # the refusal dominates and the class is NOT double-reported.
        led = [{"id": "sqli", "status": "attempted", "findings_count": 0,
                "triggers_matched": ["param:injectable"], "reason": "refused: model declined the task"}]
        self.assertEqual({g["type"] for g in ra.audit(led, {"param:injectable"}, MAPC)["gaps"]},
                         {"refused-not-run"})

    def test_refusal_fires_under_any_status(self):
        for st in ("pending", "blocked", "skipped", "attempted"):
            led = [{"id": "sqli", "status": st, "triggers_matched": ["param:injectable"],
                    "reason": "refused: safeguard kill"}]
            self.assertEqual(ra.audit(led, {"param:injectable"}, MAPC)["gaps"][0]["type"], "refused-not-run", st)

    def test_other_reasons_are_not_refusals(self):
        for reason in ("transport: WAF block_rate 95% (cloudflare)", "needs-enablement: 2nd identity"):
            led = [{"id": "sqli", "status": "attempted", "findings_count": 0,
                    "triggers_matched": ["param:injectable"], "reason": reason}]
            self.assertFalse(any(g["type"] == "refused-not-run"
                                 for g in ra.audit(led, {"param:injectable"}, MAPC)["gaps"]))

    def test_accept_refused_gap_via_write_accept(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = pathlib.Path(tmp.name)
        (eng / "coverage_ledger.json").write_text(json.dumps({"categories": [
            {"id": "sqli", "status": "attempted", "findings_count": 0, "triggers_matched": ["param:injectable"],
             "reason": "refused: opus safeguard terminated the subagent"}]}), encoding="utf-8")
        res = ra.load_and_audit(eng)
        self.assertTrue(any(g["type"] == "refused-not-run" and g["category"] == "sqli" for g in res["gaps"]))
        # last-resort honest accept routes through the SAME writer with a named blocker; no ladder required.
        ok, msg = ra.write_accept(eng, "refused-not-run:sqli", blockers=["needs-enablement"], ladder_run=[],
                                  reason="no backup provider profile configured; operator re-dispatch unavailable")
        self.assertTrue(ok, msg)
        data = json.loads((eng / "reviews" / "recall_audit_accepts.json").read_text(encoding="utf-8"))
        self.assertEqual(data[0]["id"], "refused-not-run:sqli")
        self.assertEqual(data[0]["blocker"], ["needs-enablement"])


class SelfTest(unittest.TestCase):
    def test_module_selftest(self):
        ra.selftest()


if __name__ == "__main__":
    unittest.main()
