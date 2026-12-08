#!/usr/bin/env python3
"""
chain_candidates.py -- value-targeted attack-chain CANDIDATE backbone (Redstrike V6, chain-first discovery).

attack-chain-discovery has always been REACTIVE: it composes ALREADY-ACCEPTED findings into kill chains
(chains.json, attack_chain.schema.json), gated by scripts/chain_validate.py (every step resolves to an
accepted/blocked finding). This module adds the PROACTIVE, value-targeted half: from flow_context.json
(states/transitions/invariants + value_tier) and target_model.json (crown_jewels / sensitive_flows /
trust_boundaries) it SEEDS candidate chains toward high-value END-STATES, ranks them by
(end-state value_tier x feasibility), and hands the skill a deterministic backbone for the artifact.

Everything here is a LEAD, never a finding and never a control plane:
  * a candidate names already-routed classes to PROBE sooner -- ORDER only; it writes NO ledger
    (coverage.py is the sole owner), never skips a class, never lowers the recall floor.
  * a leg is CONFIRMED only when its own approval-gated probe -> <class>-verify reviewer ACCEPTS it
    (then it carries a reviewer-accepted finding_id). That is the CONFIRMED-vs-CANDIDATE rule, mirroring
    estate_plan.schema.json: a `confirmed` leg MUST cite a finding_id; a `candidate`/`refuted` leg cites
    none. There is NO 'assumed'/'hypothesized' leg status to launder an unproven leg into a confirmed one.
  * a candidate PROMOTES into chains.json ONLY when EVERY leg is confirmed; that promotion is RE-VERIFIED
    independently by the UNCHANGED scripts/chain_validate.py gate. This artifact is never the authority.
  * a refuted leg DROPS the candidate (status dropped); it never ships.

Pure stdlib (value_rank is imported best-effort for a 0-100 end-state score, and the module runs without
it). `python scripts/chain_candidates.py --selftest`.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# --- ranking primitives (deterministic; "position over severity" -- value_tier is the primary axis) ----
TIER_WEIGHT = {"crown-jewel": 4, "sensitive": 3, "standard": 2, "low": 1}
FEAS_WEIGHT = {"high": 3, "medium": 2, "low": 1}
_FEAS_ORDER = {"low": 0, "medium": 1, "high": 2}

# flow/invariant guard-kind -> the routed class whose <class>-verify would CONFIRM that weak leg. A leg
# names an ALREADY-ROUTED class; this is ORDER, never a new route (value is never a routing signal).
GUARD_TO_CLASS = {
    "auth-required": "auth-bypass",
    "role-required": "privesc",
    "ownership": "idor",
    "state-precondition": "business-logic",
    "sequence": "business-logic",
    "quota": "business-logic",
    "payment-confirmed": "business-logic",
    "rate-limit": "race-condition",
    "csrf-token": "csrf",
    "none": "auth-bypass",
}
# sensitive-flow kind -> the class that abuses the high-value ACTION itself (the chain's payoff leg).
FLOW_KIND_TO_ABUSE = {
    "money-movement": "business-logic",
    "account-change": "business-logic",
    "data-export": "idor",
    "auth": "auth-bypass",
    "privilege-change": "privesc",
    "other": "business-logic",
}
# sensitive-flow kind -> the candidate end-state family.
FLOW_KIND_TO_END_STATE = {
    "money-movement": "money-movement",
    "account-change": "account-change",
    "data-export": "data-exfiltration",
    "auth": "auth-bypass",
    "privilege-change": "privilege-escalation",
    "other": "other",
}


def score_candidate(end_state_tier, feasibility) -> int:
    """Composite ordering score = tier weight x feasibility weight. Absent/unknown -> neutral (standard/medium)."""
    return TIER_WEIGHT.get(end_state_tier or "standard", 2) * FEAS_WEIGHT.get(feasibility or "medium", 2)


def _weakest(feasibilities) -> str:
    """Aggregate feasibility = the WEAKEST leg (a chain is only as provable as its hardest leg)."""
    vals = [f for f in feasibilities if f in _FEAS_ORDER]
    if not vals:
        return "medium"
    return min(vals, key=lambda f: _FEAS_ORDER[f])


def derive_status(legs: list) -> str:
    """The candidate lifecycle state machine -- never stronger than its weakest leg.
    refuted leg  => dropped (never ships) ; all legs confirmed => confirmed (promotable) ; else candidate."""
    statuses = [(l or {}).get("status") for l in (legs or [])]
    if any(s == "refuted" for s in statuses):
        return "dropped"
    if statuses and all(s == "confirmed" for s in statuses):
        return "confirmed"
    return "candidate"


def rank_candidates(candidates: list) -> list:
    """Order by (end-state value_tier x feasibility) descending -- ORDERS, NEVER DROPS (mirrors
    value_rank.rank). Returns NEW candidate dicts with `rank` (1-based) + `score` stamped. Stable tie-break
    on id so the order is deterministic."""
    scored = []
    for c in candidates or []:
        es = c.get("target_end_state") or {}
        tier = es.get("value_tier") or (c.get("value") or {}).get("tier")
        feas = c.get("feasibility") or _weakest([(l or {}).get("feasibility") for l in c.get("legs") or []])
        scored.append((score_candidate(tier, feas), str(c.get("id") or ""), c))
    scored.sort(key=lambda t: (-t[0], t[1]))
    out = []
    for i, (sc, _id, c) in enumerate(scored, 1):
        c2 = dict(c)
        c2["rank"] = i
        c2["score"] = sc
        out.append(c2)
    return out


# --- the CONFIRMED-vs-CANDIDATE invariant (reference rule; the contract the artifact must satisfy) ------
def _leg_has_finding(leg: dict) -> bool:
    return bool((leg or {}).get("finding_id"))


def invariant_errors(doc: dict) -> list:
    """Return error strings for a chain_candidates doc that violates the LEAD-only / confirmed-vs-candidate
    contract. [] => the doc honors it. Mirrors estate_plan_invariant_errors: a proven leg is `confirmed`
    with a finding_id, an unproven leg is a `candidate`, and a candidate's status is never stronger than its
    weakest leg. This is what keeps a candidate from EVER shipping as a finding."""
    out = []
    lo = doc.get("ledger_owner")
    if lo is not None and lo != "coverage.py":
        out.append(f"ledger_owner '{lo}' must be 'coverage.py' (a candidate artifact writes no ledger)")
    seen_ids = set()
    for c in doc.get("candidates") or []:
        cid = c.get("id", "<cand>")
        if cid in seen_ids:
            out.append(f"{cid}: duplicate candidate id")
        seen_ids.add(cid)
        legs = c.get("legs") or []
        if len(legs) < 2:
            out.append(f"{cid}: has {len(legs)} leg(s); a chain candidate needs >= 2")
        orders = [l.get("order") for l in legs]
        if orders != sorted(o for o in orders if isinstance(o, int)):
            out.append(f"{cid}: leg `order` is not ascending")
        for l in legs:
            o = l.get("order", "?")
            st = l.get("status")
            # THE RULE: a confirmed leg is PROVEN => it MUST cite a reviewer-accepted finding_id.
            if st == "confirmed" and not _leg_has_finding(l):
                out.append(f"{cid} leg {o}: confirmed leg cites NO finding_id -- an unproven leg must be "
                           f"'candidate' (it can never be laundered into a confirmed leg)")
            # THE RULE: a candidate/refuted leg is UNPROVEN => it carries no finding_id.
            if st in ("candidate", "refuted") and _leg_has_finding(l):
                out.append(f"{cid} leg {o}: {st} leg carries a finding_id -- a proven leg must be "
                           f"'confirmed', not laundered as a {st}")
            if not l.get("class"):
                out.append(f"{cid} leg {o}: must name a routed class to probe (order-only, never a skip)")
        # THE RULE: the candidate status is never stronger than its weakest leg.
        derived = derive_status(legs)
        if legs and c.get("status") != derived:
            out.append(f"{cid}: status '{c.get('status')}' != derived '{derived}' from its legs "
                       f"(a candidate is never stronger than its weakest leg)")
        # promotion is reserved for a FULLY-confirmed candidate (chain_validate re-verifies downstream).
        if c.get("promoted_to") and c.get("status") != "confirmed":
            out.append(f"{cid}: promoted_to is set but the candidate is not 'confirmed' -- only a candidate "
                       f"whose every leg is reviewer-accepted may promote into chains.json")
    return out


# --- feeder-driven seeding (deterministic; produces well-formed LEAD skeletons the skill then refines) --
def _value_score(record: dict):
    """Best-effort 0-100 end-state value score via scripts/value_rank.py; None if unavailable."""
    try:
        import importlib.util
        spec = importlib.util.spec_from_file_location("rs_value_rank_cc", ROOT / "scripts" / "value_rank.py")
        vr = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(vr)
        return vr.score(record).get("score")
    except Exception:  # noqa: BLE001 -- the seeder must never fail on an optional scoring helper
        return None


def _flow_context_entry_leg(flow, flow_ctx):
    """Find a weak ENTRY leg in flow_context toward `flow`: a client-only-enforced or auth/ownership/role
    guarded transition landing on one of the flow's surface_refs. Returns (class, anchor, feasibility,
    rationale) or None. Order-only: it names an already-routed class to probe sooner."""
    refs = set(flow.get("surface_refs") or [])
    if not isinstance(flow_ctx, dict):
        return None
    # index actions by their route/endpoint so we can tie a transition to the flow's surface
    action_route = {}
    for st in flow_ctx.get("states") or []:
        for ac in st.get("actions") or []:
            action_route[ac.get("id")] = ac.get("route")
    best = None
    for tr in flow_ctx.get("transitions") or []:
        guard_kind = tr.get("guard_kind")
        enforced = tr.get("enforced_by")
        route = action_route.get(tr.get("via"))
        on_flow = (route in refs) or (tr.get("to") in refs) or (tr.get("via") in refs)
        if not on_flow and refs:
            continue  # the transition doesn't touch this flow's surface
        weak = enforced == "client-only" or guard_kind in ("auth-required", "role-required", "ownership", "none")
        if not weak:
            continue
        cls = GUARD_TO_CLASS.get(guard_kind, "auth-bypass")
        feas = "high" if enforced == "client-only" else "medium"
        anchor = tr.get("id") or route or tr.get("to") or ""
        cand = (cls, anchor, feas,
                f"{guard_kind or 'guarded'} transition {tr.get('id')} enforced_by={enforced} -- "
                f"reach the high-value state")
        # prefer a client-only leg (highest feasibility)
        if best is None or (feas == "high" and best[2] != "high"):
            best = cand
    return best


def seed_candidates(flow_ctx: dict, target_model: dict) -> list:
    """Deterministically SEED candidate chains toward high-value end-states from the two feeders.

    For each crown-jewel/sensitive flow in target_model.sensitive_flows, builds a 2-leg candidate:
      leg 1 (entry/precondition) -- reach the flow (a flow_context weak-guard transition if present, else a
                                    trust-boundary-derived entry); routed to the guard's class.
      leg 2 (exfil/escalation)   -- abuse the high-value action itself; routed by the flow kind.
    Every leg is `status: candidate` with NO finding_id (nothing is proven yet). Returns UNRANKED
    candidates (call rank_candidates to stamp rank/score). A sparse/empty model yields few/no candidates --
    correct: candidates are leads, never mandatory, and the hunt floor is unaffected regardless."""
    flow_ctx = flow_ctx or {}
    target_model = target_model or {}
    # a trust boundary gives a fallback entry class when flow_context has no weak transition
    tb_entry = None
    for tb in target_model.get("trust_boundaries") or []:
        crosses = tb.get("crosses")
        if crosses in ("auth", "privilege", "tenant"):
            tb_entry = {"auth": "auth-bypass", "privilege": "privesc", "tenant": "idor"}[crosses]
            break
    cands = []
    n = 0
    for flow in target_model.get("sensitive_flows") or []:
        tier = flow.get("value_tier")
        if tier not in ("crown-jewel", "sensitive"):
            continue
        refs = flow.get("surface_refs") or []
        anchor0 = refs[0] if refs else (flow.get("id") or "")
        entry = _flow_context_entry_leg(flow, flow_ctx)
        if entry is None:
            if tb_entry is None:
                # no weak entry anywhere -> not a credible chain lead; skip (don't fabricate noise)
                continue
            entry = (tb_entry, anchor0, "medium",
                     f"cross the {tb_entry} trust boundary to reach the {flow.get('name', 'flow')}")
        entry_cls, entry_anchor, entry_feas, entry_rat = entry
        abuse_cls = FLOW_KIND_TO_ABUSE.get(flow.get("kind", "other"), "business-logic")
        abuse_feas = "medium"
        legs = [
            {"order": 1, "class": entry_cls, "role": "entry", "anchor": entry_anchor,
             "provides": "an authenticated / in-context position on the high-value flow",
             "status": "candidate", "feasibility": entry_feas, "rationale": entry_rat},
            {"order": 2, "class": abuse_cls, "role": "exfil", "anchor": anchor0,
             "precondition": "an authenticated / in-context position on the high-value flow",
             "provides": flow.get("break_impact") or "the high-value end-state",
             "status": "candidate", "feasibility": abuse_feas,
             "rationale": f"abuse the {flow.get('name', 'flow')} action to reach the end-state"},
        ]
        n += 1
        value = {"tier": tier}
        vs = _value_score({"data_sensitivity": _flow_data_classes(flow), "trust_boundary": "auth"})
        if isinstance(vs, int):
            value["score"] = vs
        if _flow_data_classes(flow):
            value["data_classes"] = _flow_data_classes(flow)
        cands.append({
            "id": f"cand-{n:03d}",
            "title": f"{flow.get('name', 'flow')} -> {flow.get('break_impact', 'high-value end-state')}",
            "target_end_state": {
                "kind": FLOW_KIND_TO_END_STATE.get(flow.get("kind", "other"), "other"),
                "label": flow.get("break_impact") or flow.get("name") or "high-value end-state",
                "node_ref": flow.get("id"),
                "value_tier": tier,
            },
            "legs": legs,
            "value": value,
            "feasibility": _weakest([entry_feas, abuse_feas]),
            "status": "candidate",
            "source_refs": [flow.get("id")] + [r for r in refs],
            "rationale": f"high-value {tier} flow '{flow.get('name')}' reached via a weak {entry_cls} "
                         f"entry then a {abuse_cls} abuse -- confirm each leg via its own <class>-verify",
        })
    return cands


def _flow_data_classes(flow) -> list:
    dc = flow.get("data_classes")
    return dc if isinstance(dc, list) else []


def build_document(target: str, candidates: list, *, engagement: str = "", inputs_seen=None) -> dict:
    """Assemble a schema-shaped chain_candidates document from (ranked) candidates."""
    from datetime import datetime, timezone
    doc = {
        "version": 1,
        "target": target,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "ledger_owner": "coverage.py",
        "inputs_seen": list(inputs_seen or []),
        "candidates": rank_candidates(candidates),
    }
    if engagement:
        doc["engagement"] = engagement
    return doc


# ------------------------------- engagement I/O (thin) ------------------------------- #
def _read_json(p: Path):
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return None


def generate_for_engagement(eng: Path) -> dict:
    """Read flow_context.json + target_model.json from an engagement dir and emit a candidate document.
    Missing feeders -> an empty candidate set (valid, additive, legacy byte-identical)."""
    fc = _read_json(eng / "flow_context.json") or _read_json(eng / "flow-context" / "flow_context.json") or {}
    tm = _read_json(eng / "target_model.json") or {}
    seen = []
    if fc:
        seen.append("flow_context.json")
    if tm:
        seen.append("target_model.json")
    target = (fc.get("target") if isinstance(fc, dict) else None) or (tm.get("engagement") if isinstance(tm, dict) else None) or eng.name
    return build_document(target, seed_candidates(fc, tm), engagement=eng.name, inputs_seen=seen)


# ------------------------------- selftest ------------------------------- #
def selftest() -> None:
    # 1. ranking: crown-jewel/high out-ranks sensitive/low; orders-never-drops
    cands = [
        {"id": "cand-002", "target_end_state": {"value_tier": "sensitive"}, "feasibility": "low",
         "legs": [{"order": 1, "class": "a", "status": "candidate"}, {"order": 2, "class": "b", "status": "candidate"}]},
        {"id": "cand-001", "target_end_state": {"value_tier": "crown-jewel"}, "feasibility": "high",
         "legs": [{"order": 1, "class": "a", "status": "candidate"}, {"order": 2, "class": "b", "status": "candidate"}]},
    ]
    ranked = rank_candidates(cands)
    assert len(ranked) == 2, "orders never drops"
    assert ranked[0]["id"] == "cand-001" and ranked[0]["rank"] == 1, ranked
    assert ranked[0]["score"] == TIER_WEIGHT["crown-jewel"] * FEAS_WEIGHT["high"], ranked[0]["score"]
    assert ranked[1]["rank"] == 2

    # 2. status state machine
    assert derive_status([{"status": "candidate"}, {"status": "confirmed"}]) == "candidate"
    assert derive_status([{"status": "confirmed"}, {"status": "confirmed"}]) == "confirmed"
    assert derive_status([{"status": "confirmed"}, {"status": "refuted"}]) == "dropped"

    # 3. invariant: a clean 2-leg candidate passes
    good = {"ledger_owner": "coverage.py", "candidates": [{
        "id": "cand-001", "title": "t",
        "target_end_state": {"label": "move funds", "value_tier": "crown-jewel"},
        "status": "candidate",
        "legs": [{"order": 1, "class": "auth-bypass", "status": "candidate"},
                 {"order": 2, "class": "business-logic", "status": "candidate"}]}]}
    assert invariant_errors(good) == [], invariant_errors(good)

    # 4. anti-laundering: a confirmed leg with NO finding_id fails
    bad = json.loads(json.dumps(good))
    bad["candidates"][0]["legs"][0]["status"] = "confirmed"  # no finding_id
    # status is now inconsistent too, but the finding_id rule must fire
    e = invariant_errors(bad)
    assert any("cites NO finding_id" in x for x in e), e

    # 5. anti-laundering: a candidate leg carrying a finding_id fails
    bad2 = json.loads(json.dumps(good))
    bad2["candidates"][0]["legs"][0]["finding_id"] = "RS-2026-001"
    assert any("carries a finding_id" in x for x in invariant_errors(bad2)), invariant_errors(bad2)

    # 6. status-consistency: all legs confirmed (with finding_ids) but status still 'candidate' fails
    bad3 = json.loads(json.dumps(good))
    for i, l in enumerate(bad3["candidates"][0]["legs"], 1):
        l["status"] = "confirmed"
        l["finding_id"] = f"RS-2026-00{i}"
    e3 = invariant_errors(bad3)
    assert any("never stronger than its weakest leg" in x for x in e3), e3
    # fixing the status => clean, AND it becomes promotable
    bad3["candidates"][0]["status"] = "confirmed"
    assert invariant_errors(bad3) == [], invariant_errors(bad3)

    # 7. promoted_to only on a confirmed candidate
    bad4 = json.loads(json.dumps(good))
    bad4["candidates"][0]["promoted_to"] = "chain-001"  # but status is candidate
    assert any("only a candidate whose every leg" in x for x in invariant_errors(bad4)), invariant_errors(bad4)

    # 8. ledger_owner guard
    bad5 = json.loads(json.dumps(good))
    bad5["ledger_owner"] = "chain_candidates.py"
    assert any("coverage.py" in x for x in invariant_errors(bad5)), invariant_errors(bad5)

    # 9. seeding: a crown-jewel money-movement flow with a client-only guard yields a 2-leg candidate
    tm = {"sensitive_flows": [{"id": "sf-1", "name": "wire transfer", "kind": "money-movement",
                               "value_tier": "crown-jewel", "break_impact": "move victim funds",
                               "surface_refs": ["/api/transfer"], "data_classes": ["financial"]}],
          "trust_boundaries": [{"id": "tb-1", "crosses": "auth"}]}
    fc = {"states": [{"id": "st-001", "name": "transfer", "actions": [
              {"id": "ac-001", "name": "submit", "method": "POST", "route": "/api/transfer"}]}],
          "transitions": [{"id": "tr-001", "from": "st-001", "to": "st-001", "via": "ac-001",
                           "guard_kind": "ownership", "enforced_by": "client-only"}]}
    seeded = seed_candidates(fc, tm)
    assert len(seeded) == 1, seeded
    c0 = seeded[0]
    assert len(c0["legs"]) == 2 and c0["status"] == "candidate"
    assert c0["target_end_state"]["kind"] == "money-movement"
    assert c0["legs"][0]["class"] == "idor"  # ownership guard -> idor entry
    assert all(l["status"] == "candidate" and "finding_id" not in l for l in c0["legs"])
    # the seeded doc honors the invariant + validates clean
    doc = build_document("bank.example", seeded, inputs_seen=["flow_context.json", "target_model.json"])
    assert invariant_errors(doc) == [], invariant_errors(doc)
    assert doc["candidates"][0]["rank"] == 1

    # 10. a standard-tier flow is NOT seeded (only crown-jewel/sensitive end-states lead a candidate)
    assert seed_candidates({}, {"sensitive_flows": [{"id": "sf-2", "name": "x", "kind": "other",
                                                      "value_tier": "standard"}]}) == []
    # 11. no feeders -> empty, valid, additive
    empty = build_document("t", seed_candidates({}, {}))
    assert empty["candidates"] == [] and invariant_errors(empty) == []

    print("chain_candidates selftest: OK")


def main() -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:  # noqa: BLE001
        pass
    ap = argparse.ArgumentParser(description="Redstrike value-targeted attack-chain candidate backbone.")
    ap.add_argument("--engagement", help="engagement dir: read flow_context.json + target_model.json, emit candidates")
    ap.add_argument("--validate", help="a chain_candidates.json to check against the confirmed-vs-candidate invariant")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--out", help="write the generated document here (default: stdout)")
    args = ap.parse_args()

    if args.selftest:
        selftest()
        return 0
    if args.validate:
        doc = _read_json(Path(args.validate)) or {}
        errs = invariant_errors(doc)
        for e in errs:
            print(f"  - {e}")
        print(f"\n{'PASS' if not errs else 'FAIL'}: {len(errs)} invariant error(s).")
        return 0 if not errs else 2
    if args.engagement:
        doc = generate_for_engagement(Path(args.engagement))
        text = json.dumps(doc, indent=2)
        if args.out:
            Path(args.out).write_text(text, encoding="utf-8")
            print(f"wrote {args.out}: {len(doc['candidates'])} candidate(s)")
        else:
            print(text)
        return 0
    ap.error("choose --engagement <dir> / --validate <file> / --selftest")


if __name__ == "__main__":
    sys.exit(main())
