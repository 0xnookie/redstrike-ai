#!/usr/bin/env python3
"""
recall_audit.py -- the "what did we miss?" altitude (recall fix #4).

Redstrike has two review altitudes and they both face the SAME way — toward precision:
  - review.md  (mechanical): did each step run and emit well-formed output?
  - verify.md  (semantic, the ~60 `*-verify` agents): is each REPORTED finding real/in-scope/rated?
Both only ever look at findings that WERE produced. Nothing systematically asks the recall question:
**what SHOULD have been found but wasn't?** This module is the deterministic backbone of that third,
false-NEGATIVE altitude (adjudicated by the `recall-audit` reviewer agent).

It flags gaps NO existing gate catches:
  - shallow-clear      : a class ran, found nothing, BUT recon signalled the surface applies and the
                         escalation ladder (scripts/escalation.py) was not exhausted -> a likely miss.
  - skipped-but-signalled: a class was skipped/n-a although an available recon signal matches its
                         routing triggers -> a route wrongly dropped.
  - pending-at-close   : a routed class never ran (also caught by the coverage gate; repeated here so the
                         recall report is self-contained).
  - blocked-unverified : a recon-signalled family marked `blocked` that neither enumerates the blocked
                         sub-surface(s) nor shows non-destructive detection ran before the block.
  - leg-uncovered      : the SUB-SURFACE generalization (roadmap L-A) — a high-prior `pattern: family`
                         class whose per-leg sub-surface marks (or the surface ledger's consumed_by)
                         show a routing-map leg that was NEVER tested, under ANY top-level status. A
                         family marked `attempted` can still hide an untested leg (the near-missed-P1).

coverage.py proves categories are ACCOUNTED FOR; this asks whether an ACCOUNTED-FOR-as-clear result is
actually trustworthy. Pure logic (inputs injected) so it is unit-testable with no network; a thin
`load_and_audit(eng)` reads the engagement artifacts. Stdlib only. `python scripts/recall_audit.py --selftest`.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Iterable

try:
    import escalation as _esc  # when scripts/ is on sys.path
except ImportError:  # pragma: no cover - path fallback
    import importlib.util as _ilu
    _spec = _ilu.spec_from_file_location("escalation", str(Path(__file__).resolve().parent / "escalation.py"))
    _esc = _ilu.module_from_spec(_spec)
    _spec.loader.exec_module(_esc)

# recon_norm: the ONE canonical recon normalizer. The host-name keying that recon-depth + subdomain
# reconciliation do routes through it, not a local copy, so it can no longer drift from the other three
# gate-spine normalizers (H-F).
try:
    import recon_norm
except ImportError:  # pragma: no cover - path fallback
    import importlib.util as _ilu
    _rnspec = _ilu.spec_from_file_location("recon_norm", str(Path(__file__).resolve().parent / "recon_norm.py"))
    recon_norm = _ilu.module_from_spec(_rnspec)
    _rnspec.loader.exec_module(recon_norm)

# Shared tier/data-class constants live in value_rank.py — import, never redefine (the crown-jewel lens
# reuses CROWN_JEWEL / SENSITIVE for its "is this a high-value asset?" test). Value is a TAG here, never a
# routing signal and never a recall-floor input; the lens only ADDS a gap.
try:
    import value_rank as _vr  # when scripts/ is on sys.path
except ImportError:  # pragma: no cover - path fallback
    import importlib.util as _ilu2
    _vspec = _ilu2.spec_from_file_location("value_rank", str(Path(__file__).resolve().parent / "value_rank.py"))
    _vr = _ilu2.module_from_spec(_vspec)
    _vspec.loader.exec_module(_vr)


def _triggers_by_cat(map_categories) -> dict:
    return {c["id"]: set(c.get("triggers", []) or []) for c in map_categories}


def _family_agents_by_cat(map_categories) -> dict:
    """{category_id: [sub-agent ids]} for every routing-map category that is a ``pattern: family`` with
    MORE THAN ONE sub-agent — i.e. a category whose SINGLE `blocked` row can silently absorb an untested
    in-scope sibling sub-surface (the near-missed-P1 pattern: `auth` blocked on its out-of-scope OAuth leg
    masked the in-scope `jwt` surface). A single-agent category can't mask a sibling, so it's excluded."""
    out = {}
    for c in map_categories or ():
        if c.get("pattern") == "family":
            agents = [str(a) for a in (c.get("agents") or []) if str(a).strip()]
            if len(agents) > 1:
                out[c.get("id")] = agents
    return out


def _subsurface_status_map(entry, family_agents) -> dict:
    """{leg_agent_id: status} for a family entry, from the AUTHORITATIVE ``subsurfaces[]`` first, then the
    compat fields (``blocked_subsurfaces`` -> 'blocked', ``pending_subsurfaces`` -> 'pending') for any leg
    not already covered, restricted to the family's routing-map sub-agents. {} when no per-leg detail (the
    uniform, backward-compatible case). Mirror of coverage.subsurface_map — kept local so the two modules
    stay decoupled. Pure."""
    fam_set = set(family_agents or ())
    out = {}
    for ss in (entry.get("subsurfaces") or []):
        if not isinstance(ss, dict):
            continue
        leg = str(ss.get("agent") or ss.get("id") or "").strip()
        st = str(ss.get("status") or "").strip()
        if leg and st and (not fam_set or leg in fam_set):
            out.setdefault(leg, st)
    for leg in (entry.get("blocked_subsurfaces") or []):
        leg = str(leg).strip()
        if leg and leg not in out and (not fam_set or leg in fam_set):
            out[leg] = "blocked"
    for leg in (entry.get("pending_subsurfaces") or []):
        leg = str(leg).strip()
        if leg and leg not in out and (not fam_set or leg in fam_set):
            out[leg] = "pending"
    return out


def _blocked_enumerates_subsurfaces(entry, family_agents) -> bool:
    """A `blocked` entry ENUMERATES its blocked sub-surface(s) when it carries an explicit
    ``blocked_subsurfaces`` list (coverage.py records this when it marks a family blocked), OR a
    ``subsurfaces[]`` leg recorded 'blocked' (the authoritative form), OR, for a family, its reason names at
    least one of the family's sub-agents. Without an enumeration a family-level block covers the WHOLE
    family — silently absorbing an untested in-scope sibling. For a non-family class (``family_agents``
    empty) a substantive, specific reason enumerates the single blocked surface."""
    named = [str(x).strip() for x in (entry.get("blocked_subsurfaces") or []) if str(x).strip()]
    if named:
        return True
    if any(v == "blocked" for v in _subsurface_status_map(entry, family_agents).values()):
        return True
    reason = entry.get("reason") or ""
    if family_agents:
        rl = reason.lower()
        return any(a.lower() in rl for a in family_agents)
    return len(reason.strip()) >= 12


def _detection_ran(entry) -> bool:
    """True when a `blocked` entry records that NON-DESTRUCTIVE detection actually ran on the class before
    it was called blocked — not just an asserted block. Reuses the depth/escalation evidence an executor
    already records (the recall shallow-clear fix + the depth-substance bar): an explicit ``detection_ran``
    flag, any recorded escalation-ladder step or technique variant, a non-zero ``attempts``, or a
    differential/blocker note of real length. Pure."""
    if entry.get("detection_ran") is True:
        return True
    for key in ("escalations", "variants_tried"):
        v = entry.get(key)
        if isinstance(v, list) and any(str(x).strip() for x in v):
            return True
    try:
        if int(entry.get("attempts") or 0) >= 1:
            return True
    except (TypeError, ValueError):
        pass
    for key in ("depth_note", "differential"):
        v = entry.get(key)
        if isinstance(v, str) and len(v.strip()) >= 12:
            return True
    return False


# Server-side interpreter-sink signals. A category gated by one of these (the `injection` family:
# ssti / command-injection / deserialization) can only be ROUTED when a white-box source-audit (or a
# limited js-analysis pass) emits the signal — black-box recon cannot SEE a template/command/deserializer
# sink. So a no-signal skip of such a class in a black-box run is recon BLINDNESS, not a proven absence.
_SINK_SIGNALS = frozenset({"sink:template", "sink:command"})


def _is_whole_surface_block(entry) -> bool:
    """A `blocked` row sourced from a disclosed WHOLE-surface environmental block (diagnostics transport
    auto-populate writes reason `"transport: ..."`): the host/WAF was down, so NO sibling was reachable and
    the block can't mask an untested-but-reachable sibling. Exempt from the sub-surface requirements."""
    return str((entry or {}).get("reason") or "").strip().lower().startswith("transport:")


# REFUSAL / safeguard-kill convention: the one failure mode a model safeguard introduces. Redstrike pins
# executors to one model precisely because a safeguard can refuse an authorized-pentest subagent; model_ledger
# records the dispatched model and WARNS when a safeguard silently collapses cross-model to same-model. But a
# refusal that makes a class NEVER RUN is distinct: it must not masquerade as a clean clear. The orchestrator
# records it on the coverage-ledger entry as reason `refused: <model> <what happened>` (mirrors the
# `transport:` convention) or a truthy `refused` field. See skills/_contract/refusal-recovery.md.
_REFUSED_REASON_PREFIX = "refused:"


def _is_refused(entry) -> bool:
    """True when a coverage-ledger entry records that the MODEL refused / a safeguard terminated the subagent
    for this class, so it never ran — marked by a `reason` beginning `refused:` or an explicit truthy
    `refused` field. A refusal is a RECOVERABLE gap (re-dispatch on a backup provider profile), NEVER a
    trustworthy clear. Distinct from the `transport:` (whole-surface block) and `needs-enablement:` (missing
    enablement) conventions, which start with their own prefixes. Pure."""
    if (entry or {}).get("refused") is True:
        return True
    return str((entry or {}).get("reason") or "").strip().lower().startswith(_REFUSED_REASON_PREFIX)


def audit(categories, signals, map_categories, escalations=None, tested_subsurfaces=None,
          *, explicit_operator_scope=False, baseline_engagement_ref=None) -> dict:
    """Compute recall gaps from already-parsed inputs.

    categories:   ledger entries [{id,status,reason?,triggers_matched?,findings_count?,subsurfaces?}, ...]
    signals:      iterable of recon signal tokens actually available for this engagement
    map_categories: routing-map categories [{id,triggers,...}, ...]
    escalations:  {category_id: [escalation-technique-ids already tried]} (optional)
    tested_subsurfaces: set of sub-agent / leg ids the SURFACE ledger shows were actually consumed (any
                  surface element's consumed_by) — the cross-check that CLEARS a leg's `leg-uncovered` gap
                  (a leg tested there is covered even if the coverage ledger's per-leg mark lags). Optional.
    explicit_operator_scope: True when the ledger was planned from an EXPLICIT operator CI diff-scope (the
                  coverage ledger carries `explicit_operator_scope`). The recall signals here are the FULL recon
                  set, so a class the operator deliberately narrowed OUT (unchanged surface) would otherwise
                  read as a HIGH `skipped-but-signalled` gap. When set, those skip-of-an-operator-narrowed-class
                  gaps are DOWN-GRADED to an `info` advisory (flagged `operator_narrowed`, with the
                  `baseline_engagement_ref` when named) — honest + transparent (nothing hidden), NOT a blocking
                  recall gap. This NEVER suppresses a quality/depth gap for a class that DID run (shallow-clear /
                  blocked-unverified / leg-uncovered still fire); it only honors the operator's recorded scope.

    Returns {gaps: [...], summary: {...}} with gaps ranked (high before medium).
    """
    sig = set(signals or ())
    narrowed = bool(explicit_operator_scope)

    def _skip_gap(gap: dict) -> dict:
        """Under an explicit operator diff-scope, a skip-of-an-operator-narrowed-class is DOWN-graded to an
        honest `info` advisory (recorded, never hidden) instead of a blocking recall gap."""
        if not narrowed:
            return gap
        g = dict(gap)
        g["severity"] = "info"
        g["operator_narrowed"] = True
        base = f" (baseline: {baseline_engagement_ref})" if baseline_engagement_ref else ""
        g["detail"] = (g.get("detail", "") + " — but this run is an EXPLICIT operator CI diff-scope"
                       + base + "; the UNCHANGED surface is deliberately out of scope (advisory, not a gap). "
                       "Run a normal (non-diff-scoped) engagement for whole-estate depth.")
        return g
    esc_done = escalations or {}
    trig = _triggers_by_cat(map_categories)
    fam_agents = _family_agents_by_cat(map_categories)
    tested_legs = {str(x).strip() for x in (tested_subsurfaces or ()) if str(x).strip()}
    gaps = []

    for c in categories:
        cid = c.get("id")
        st = c.get("status")
        matched = set(c.get("triggers_matched") or [])
        # if the ledger didn't record which signals routed it, fall back to map-triggers ∩ available signals
        high_prior = bool(matched) or bool(trig.get(cid, set()) & sig)
        n = c.get("findings_count") or 0

        # REFUSAL / safeguard-kill (fire FIRST, status- and prior-agnostic): a class the orchestrator
        # DISPATCHED but the model REFUSED / a safeguard terminated never ran to completion. It is a
        # RECOVERABLE gap — re-dispatch THAT class on a backup provider profile (operator-driven; NEVER a
        # silent auto-swap, which would break the operator-chosen model pin + the swapped executor's loss of
        # the layer-1/OS safeguard) — not a trustworthy clear. `continue` so a refusal is reported as itself,
        # never double-reported as a shallow-clear/blocked-unverified of the same class. Always HIGH (a refusal
        # is a tooling failure, not an operator-narrowed skip, so it is never down-graded).
        if _is_refused(c):
            gaps.append({"category": cid, "type": "refused-not-run", "severity": "high",
                         "detail": ("the model REFUSED or a safeguard terminated the subagent for this class, "
                                    "so it never ran to completion — a refusal is a RECOVERABLE gap "
                                    "(re-dispatch on a backup provider profile), not a trustworthy clear"),
                         "suggested_action": ("re-dispatch this class on a backup provider profile (operator-"
                                    "driven; never a silent auto-swap — see _contract/refusal-recovery.md), then "
                                    "re-run the recall audit; or, ONLY if re-dispatch is genuinely unavailable, "
                                    "record an honest accept (recall_audit.py --accept refused-not-run:"
                                    + str(cid) + " --blocker needs-enablement --reason ...)")})
            continue

        if st == "pending":
            gaps.append({"category": cid, "type": "pending-at-close", "severity": "high",
                         "detail": "routed category never ran",
                         "suggested_action": "run it, or record an explicit skip reason"})

        elif st == "attempted" and n == 0:
            prior = "high" if high_prior else "low"
            a = _esc.assess(cid, 0, prior, escalations_done=esc_done.get(cid, []))
            if a["verdict"] == "escalate":
                gaps.append({"category": cid, "type": "shallow-clear", "severity": "high",
                             "detail": ("empty on a recon-signalled surface with the escalation ladder "
                                        "unexhausted — a clear here is not yet trustworthy"),
                             "suggested_action": "escalate: " + ", ".join(a["remaining"][:4])})

        elif st == "blocked":
            # A `blocked` row was a DOUBLE blind spot: coverage.py treats only `pending` as open (so a
            # `blocked` with any non-empty reason passes the coverage gate), and this engine had NO `blocked`
            # branch — so a blocked class produced ZERO deterministic recall gaps. One family-level block on
            # an OUT-OF-SCOPE leg could then silently absorb an untested IN-SCOPE sibling surface (the
            # near-missed-P1: `auth` blocked on its OAuth leg masked the in-scope `jwt` surface, caught only
            # by the LLM adversary). Make it deterministic: a recon-signalled `blocked` class is a
            # `blocked-unverified` gap UNLESS it both ENUMERATES the blocked sub-surface(s) AND records that
            # NON-DESTRUCTIVE detection actually ran before the block. The honest-close path is the same
            # accept mechanism as the shallow-clear gap (write_accept + a named _BLOCKER_VOCAB blocker).
            # A WHOLE-SURFACE environmental block (the diagnostics transport auto-populate writes
            # `reason="transport: ..."`) means the host/WAF was down — NO sibling was reachable, so the block
            # can't mask an untested-but-reachable sibling. It's disclosed via diagnostics, so exempt it here.
            whole_surface = str(c.get("reason") or "").strip().lower().startswith("transport:")
            if high_prior and not whole_surface:
                fam = fam_agents.get(cid, [])
                enumerated = _blocked_enumerates_subsurfaces(c, fam)
                detected = _detection_ran(c)
                owed = [str(a) for a in (c.get("pending_subsurfaces") or []) if str(a).strip()]
                if not (enumerated and detected):
                    miss = []
                    if not enumerated:
                        miss.append("does not enumerate the blocked sub-surface(s)"
                                    + (f" of family [{', '.join(fam)}]" if fam else ""))
                    if not detected:
                        miss.append("records no non-destructive detection run before the block")
                    gaps.append({"category": cid, "type": "blocked-unverified", "severity": "high",
                                 "detail": ("recon-signalled class marked 'blocked' but it "
                                            + ", and ".join(miss)
                                            + " — a family-level block can mask an untested in-scope sibling "
                                            "surface, so a block here is not yet a trustworthy clear"
                                            + (f"; still-owed sibling(s): {', '.join(owed)}" if owed else "")),
                                 "suggested_action": ("name the blocked sub-surface(s) and run non-destructive "
                                            "detection on the un-blocked siblings (coverage.py --mark "
                                            + str(cid) + " --status blocked --blocked-subsurfaces <agent/host> "
                                            "--note ...), or record an honest accept with a named blocker "
                                            "(recall_audit.py --accept blocked-unverified:" + str(cid)
                                            + " --blocker <named-blocker> --reason ...)")})

        elif st in ("skipped", "n/a"):
            if trig.get(cid, set()) & sig:
                gaps.append(_skip_gap({"category": cid, "type": "skipped-but-signalled", "severity": "high",
                             "detail": ("skipped although an available recon signal matches its triggers: "
                                        + ", ".join(sorted(trig[cid] & sig))),
                             "suggested_action": "un-skip and run the class"}))
            elif st == "skipped" and len((c.get("reason") or "").strip()) < 12:
                gaps.append({"category": cid, "type": "weak-skip-reason", "severity": "medium",
                             "detail": "skipped with a missing/too-terse reason",
                             "suggested_action": "state a concrete, signal-based reason or run the class"})
            # Black-box sink blindness (fix #4): a server-side-sink class skipped with NO black-box producer
            # for its sink signal is recon blindness, not a proven negative — a MEDIUM gap to probe behaviorally.
            sink_trigs = trig.get(cid, set()) & _SINK_SIGNALS
            if sink_trigs and "source:available" not in sig and not (sink_trigs & sig):
                gaps.append(_skip_gap({"category": cid, "type": "sink-class-skipped-blackbox", "severity": "medium",
                             "detail": ("server-side-sink class skipped with no black-box producer for its "
                                        "sink signal(s) " + ", ".join(sorted(sink_trigs))
                                        + " — black-box recon cannot see a template/command/deserializer sink, "
                                        "so this skip is recon blindness, not a proven absence"),
                             "suggested_action": ("probe it black-box on injectable params (behavioural / timing "
                                                  "/ OOB), or run source-audit (white-box) to emit the sink signal")}))

        # SUB-SURFACE / PER-LEG COVERAGE (roadmap L-A): the GENERALIZATION of `blocked-unverified` beyond
        # the blocked case. A high-prior `pattern: family` class whose per-leg sub-surface marks (or the
        # surface ledger) show a routing-map leg that was NEVER tested is a `leg-uncovered` gap under ANY
        # top-level status — so an `attempted` family can no longer silently absorb an untested in-scope leg
        # (the near-missed-P1 root cause: `auth` looked covered while its `jwt` leg was never touched). The
        # `blocked` top-level keeps its dedicated blocked-unverified gap above (which already names owed
        # siblings), so it is skipped here to avoid double-reporting. A family with NO per-leg detail is the
        # uniform case (handled by the existing branches). The surface-ledger `tested_subsurfaces` cross-check
        # CLEARS a leg the coverage ledger's per-leg mark may lag on.
        fam = fam_agents.get(cid, [])
        if fam and high_prior and st != "blocked" and not _is_whole_surface_block(c):
            declared = _subsurface_status_map(c, fam)
            if declared:
                uncovered = {leg for leg, ls in declared.items()
                             if ls in ("pending", "blocked") and leg not in tested_legs}
                uncovered |= {leg for leg in fam if leg not in declared and leg not in tested_legs}
                if uncovered:
                    legs = ", ".join(sorted(uncovered))
                    gaps.append({"category": cid, "type": "leg-uncovered", "severity": "high",
                                 "detail": (f"family '{cid}' is '{st}' but sub-surface leg(s) {legs} were "
                                            "never tested — a family-level status can mask an untested in-scope "
                                            "leg, so this is not yet a trustworthy clear"),
                                 "suggested_action": ("test the leg(s) and mark each (coverage.py --mark "
                                            + str(cid) + " --subsurface <agent> --status attempted ...), or "
                                            "record an honest accept with a named blocker "
                                            "(recall_audit.py --accept leg-uncovered:" + str(cid)
                                            + " --blocker <named-blocker> --reason ...)")})

    order = {"high": 0, "medium": 1, "low": 2}
    gaps.sort(key=lambda g: (order.get(g["severity"], 9), g["type"], g["category"] or ""))
    from collections import Counter
    by_type = Counter(g["type"] for g in gaps)
    return {"gaps": gaps, "summary": {"total": len(gaps),
                                      "high": sum(1 for g in gaps if g["severity"] == "high"),
                                      "by_type": dict(by_type)}}


# --- BLACK-BOX recon-depth floor (discovery completeness) ------------------------------------------- #
# The symmetric partner to the white-box shape gate (verify_completion._whitebox_shape_errors): where that
# proves a SOURCE-granted audit modelled the app, this proves a BLACK-BOX recon actually MAPPED each live
# host instead of stopping at the linked/crawled surface. Recon discovery-completeness was never gated, so a
# shallow crawl-only pass read 100% green while most of the surface went undiscovered (juice-shop: recall
# 34.5%, 65% missed). A live host is only "mapped" when content-discovery ran EACH discovery RUNG — with
# evidence — or recorded an explicit blocker/skip per rung. A rung that neither ran nor blocked is INCOMPLETE
# recon, not a mapped host. This is the deterministic engine; verify_completion._recon_depth_errors is the
# HARD close-gate over it, and content-discovery/recon_depth.json is the declaration it reads.
RECON_RUNGS = {
    "dir_file_bruteforce": "directory/file brute-force (ffuf/feroxbuster/gobuster/dirsearch) or an explicit blocker",
    "build_artifact_probe": "build/deploy-artifact probe (asset-manifest / source-maps / robots / sitemap / .well-known / dir-listing)",
    "historical_urls": "historical-URL pull (gau/waymore/wayback)",
    "param_mining": "parameter discovery/mining (arjun/x8/paramspider)",
    "recursive_mount": "recursion into each discovered mount / sub-app / embedded widget",
    "method_matrix": "per-route HTTP method enumeration (GET/POST/PUT/PATCH/DELETE/OPTIONS) across the "
                     "discovered endpoints — a route that 404s on GET can expose data or an action on "
                     "another verb (the classic BFLA / missing method-level-authz / shadow-write surface); "
                     "satisfied by a count/evidence of the methods probed, or an explicit blocker/skip",
}

# AUTHED-SURFACE rungs — REQUIRED (per host) only WHEN test identities exist. Most access-control /
# BOLA/BFLA / workflow / business-logic bugs live BEHIND auth and ACROSS steps, so an unauth-only map leaves
# the richest surface undiscovered and reading "mapped". When identities are available each host must prove
# its POST-LOGIN surface was mapped: an authenticated crawl (per identity) + a state-flow / authed-vs-unauth
# diff — each RAN with evidence, or recorded an explicit blocker (a login that failed, a step that can't be
# reached in-scope) so a gap is an HONEST "couldn't, because X", never a silent skip. With NO identity
# available there is no authed surface to map, so these rungs are not required (that is the honest default,
# not a hidden pass).
AUTHED_RUNGS = {
    "authenticated_crawl": "authenticated crawl of the post-login surface (per identity), or an explicit blocker",
    "state_flow_map": "multi-step/state-flow map (checkout/reset/upload/admin) + authed-vs-unauth surface diff, or an explicit blocker",
}


def _recon_host_norm(h) -> str:
    """A tolerant host NAME key — strip scheme/userinfo/EVERY port/path, lower-case — so an enumerated
    subdomain NAME (which carries no port) matches its recon_depth declaration / a live host regardless
    of host vs host:port vs full URL. Thin alias to recon_norm.host_name: name reconciliation is
    port-INSENSITIVE, and the rule lives in the ONE canonical normalizer so it can no longer drift from
    the other three gate-spine normalizers (H-F)."""
    return recon_norm.host_name(h)


def _rung_result_count(entry: dict):
    """The numeric result count a rung recorded, or None. A count is a hard metric the tool produced (urls
    found, params mined, dirs hit), far harder to fabricate than a free-text evidence string — a count of 0
    is an honest "ran, found nothing". Accepts a count field that is an int/float (>= 0) or a list (its
    length). Pure."""
    for k in ("count", "result_count", "results", "num_results", "n", "hits", "found"):
        if k not in entry:
            continue
        v = entry.get(k)
        if isinstance(v, bool):
            continue
        if isinstance(v, (int, float)) and v >= 0:
            return int(v)
        if isinstance(v, list):
            return len(v)
    return None


def _rung_artifact_backed(entry: dict, eng) -> bool:
    """True iff a rung's evidence resolves to a REAL non-empty artifact under the engagement: an audit
    receipt id / ``evidence_ref`` / ``ref`` (reusing the objective receipt resolver), OR an ``evidence``
    value that is itself a path to a real non-empty file under ``eng``. None eng -> cannot resolve (False)."""
    if eng is None:
        return False
    if _answer_receipt_backed(entry, eng):
        return True
    ev = str(entry.get("evidence") or "").strip()
    if ev:
        try:
            p = Path(eng) / ev
            if p.is_file() and p.stat().st_size > 0:
                return True
        except Exception:  # noqa: BLE001
            pass
    return False


def _rung_satisfied(entry, eng=None) -> bool:
    """A discovery rung is SATISFIED when it RAN with ARTIFACT-BOUND proof, OR it carries an explicit
    blocker/skip reason (a non-empty string).

    A bare ``ran: true`` with a FREE-TEXT evidence string (``evidence: "ran the brute-force"``) is NOT enough — that is
    the exact self-attested shallow clear this floor exists to catch. A `ran: true` rung is only satisfied
    when it carries (a) a numeric RESULT COUNT (a hard metric the tool produced; 0 is an honest no-hit), OR
    (b) evidence that RESOLVES to a real non-empty artifact under the engagement (a receipt id / evidence_ref
    / a file path). ``eng`` is the engagement dir used to resolve (b); when it is None (the pure unit path)
    only (a) and the blocker/skip reason are available."""
    if not isinstance(entry, dict):
        return False
    if entry.get("ran") is True:
        return _rung_result_count(entry) is not None or _rung_artifact_backed(entry, eng)
    for k in ("blocked", "skipped", "blocker", "waived", "na", "reason"):
        v = entry.get(k)
        if isinstance(v, str) and v.strip():
            return True
    return False


def recon_depth_gaps(hosts_live, recon_depth, identities=None, eng=None) -> list:
    """Discovery-completeness recall gaps (near-pure — only reads files to RESOLVE a rung's evidence artifact
    when ``eng`` is given; otherwise unit-testable with injected inputs).

    hosts_live:  iterable of live-host names (from host_discovery.json).
    recon_depth: the parsed content-discovery recon_depth.json
                 ({"hosts":[{"host":<name>,"rungs":{<rung>:{ran|result_count|blocked|skipped,...}}}]}), or None.
    identities:  iterable of available test-identity labels (from authz-context/api-context). When NON-EMPTY,
                 the AUTHED-SURFACE rungs (authenticated_crawl / state_flow_map) ALSO become required per host
                 — the post-login surface is where most access-control/BOLA/logic bugs live, so an unauth-only
                 map is incomplete. With no identity there is no authed surface to map (not required).
    eng:         the engagement dir. When given, a `ran:true` rung's evidence must RESOLVE to a real non-empty
                 artifact under it (or carry a numeric result count) — a free-text "evidence" string no longer
                 satisfies the floor. Omitted (pure path): only a numeric count / explicit blocker satisfies.

    A live host with NO declaration, or with a rung that neither ran-with-evidence nor recorded a blocker, is
    a `recon-depth-incomplete` gap (high); when identities exist, an un-mapped authed rung is a distinct
    `authed-surface-unmapped` gap (high) — a shallow crawl is not a mapped host, and neither is an unauth-only
    one when accounts are in hand. [] when there are no live hosts (nothing to map — a pure source audit /
    empty recon is handled by the diagnostics empty-recon gate).
    """
    hosts = [str(h).strip() for h in (hosts_live or ()) if str(h).strip()]
    if not hosts:
        return []
    has_ids = bool([str(i).strip() for i in (identities or ()) if str(i).strip()])
    declared = {}
    for h in ((recon_depth or {}).get("hosts") or []):
        if isinstance(h, dict) and (h.get("host") or h.get("name")):
            declared[_recon_host_norm(h.get("host") or h.get("name"))] = (
                h.get("rungs") if isinstance(h.get("rungs"), dict) else {})
    gaps, seen = [], set()
    for host in hosts:
        key = _recon_host_norm(host)
        if key in seen:
            continue
        seen.add(key)
        rungs = declared.get(key)
        if rungs is None:
            want = list(RECON_RUNGS) + (list(AUTHED_RUNGS) if has_ids else [])
            gaps.append({"category": "content-discovery", "type": "recon-depth-incomplete", "severity": "high",
                         "detail": (f"live host '{host}' has NO content-discovery recon-depth declaration — a "
                                    "crawl-only pass is INCOMPLETE recon, not a mapped host"
                                    + (" (test identities exist — the post-login surface must be mapped too)"
                                       if has_ids else "")),
                         "suggested_action": ("declare each discovery rung (" + ", ".join(want)
                                    + ") for this host in content-discovery/recon_depth.json — each rung ran "
                                    "(with evidence) or an explicit blocker/skip reason")})
            continue
        missing = [r for r in RECON_RUNGS if not _rung_satisfied(rungs.get(r), eng)]
        if missing:
            gaps.append({"category": "content-discovery", "type": "recon-depth-incomplete", "severity": "high",
                         "detail": (f"live host '{host}' recon is INCOMPLETE — discovery rung(s) "
                                    f"{', '.join(missing)} neither ran (with evidence) nor recorded a blocker "
                                    "— a shallow crawl is not a mapped host"),
                         "suggested_action": ("run the rung(s) and record evidence, or record an explicit "
                                    "blocker/skip reason, for this host in content-discovery/recon_depth.json")})
        if has_ids:
            authed_missing = [r for r in AUTHED_RUNGS if not _rung_satisfied(rungs.get(r), eng)]
            if authed_missing:
                gaps.append({"category": "content-discovery", "type": "authed-surface-unmapped",
                             "severity": "high",
                             "detail": (f"live host '{host}' has test identities but its AUTHED surface is "
                                        f"UNMAPPED — rung(s) {', '.join(authed_missing)} neither ran (with "
                                        "evidence) nor recorded a blocker. Most access-control/BOLA/workflow/"
                                        "business-logic bugs live behind auth; an unauth-only map misses that "
                                        "surface entirely"),
                             "suggested_action": ("log in per identity and crawl the post-login surface + map "
                                        "state flows (authed-vs-unauth diff), recording evidence; or record an "
                                        "explicit blocker (e.g. 'login failed', 'no identity provisioned') per "
                                        "rung in content-discovery/recon_depth.json")})
    return gaps


# --- PER-SOURCE execution-provenance floor (OSINT + host-discovery) — the false-green PARTIAL-failure fix - #
# recon_depth_gaps proves content-discovery MAPPED each host; this proves the UPSTREAM feeders (OSINT +
# host-discovery) actually RAN each source. A feeder that PARTIALLY failed — a subdomain enumerator that
# found 1 of 40, or a CT-log pull that returned nothing on a registered domain — read 100% green: the
# engagement ran on a thin surface and produced few/0 findings, narrated "clean". This generalizes the
# proven recon-depth model UPSTREAM to the per-SOURCE granularity, reusing `_rung_satisfied` VERBATIM
# (a `ran:true` source is satisfied only by a numeric result_count OR a resolving artifact — never free
# text; a non-empty blocker/skip reason also satisfies). verify_completion._recon_source_errors is the HARD
# close-gate over it; the source_provenance block of recon_depth.schema.json is the declaration it reads.
OSINT_SOURCES = {
    "ct_transparency": "certificate-transparency / crt.sh log pull, or an explicit blocker/skip",
    "passive_dns": "passive-DNS / historical-DNS source, or an explicit blocker/skip",
    "people_enum": "people / role / email enumeration, or an explicit blocker/skip",
    "leaks_dork": "breach / leak + search-dork pass, or an explicit blocker/skip",
    "cloud_enum": "cloud-asset enumeration (buckets / registries / SaaS tenants), or an explicit blocker/skip",
    "tech_dork": "technology-fingerprint / dork pass, or an explicit blocker/skip",
}
HOSTDISC_SOURCES = {
    "subdomain_enum": "subdomain enumeration (passive + brute-force), or an explicit blocker/skip",
    "dns_resolve": "DNS resolution of the enumerated names, or an explicit blocker/skip",
    "http_probe": "HTTP/HTTPS liveness probe of the resolved hosts, or an explicit blocker/skip",
    "port_scan": "port / service scan of the live hosts, or an explicit blocker/skip",
}

# the subdomain DISCOVERY / RESOLUTION sources: a suspiciously-empty one (0 results) on a REGISTERED apex,
# with no blocker and a non-degraded tool, is a false-green PARTIAL recon failure (the subfinder-found-1-of-40
# shape), NOT a trustworthy clear — a registered domain almost always has CT-log / passive-DNS history.
_SUBDOMAIN_DISCOVERY_SOURCES = frozenset({
    "ct_transparency", "passive_dns", "subdomain_enum", "dns_resolve", "http_probe"})

# brute-force sources: a `ran:true` brute source must carry its args fingerprint — a wordlist AND the resolver
# (DNS) / request (dir/HTTP) fan-out — else "ran" is unfalsifiable (a 1-entry wordlist "ran" too). Maps the
# source -> the SECOND required args_fingerprint key beyond wordlist_size.
_BRUTE_FINGERPRINT = {"subdomain_enum": "resolver_count"}


def _pos(v) -> bool:
    """True iff v is a real positive number (a 0 / None / bool / non-number is not a positive fan-out)."""
    return isinstance(v, (int, float)) and not isinstance(v, bool) and v > 0


def _source_blocked(entry) -> bool:
    """True when a source entry records an explicit blocker/skip reason — the honest 'couldn't, because X'
    that satisfies the floor without a result. Mirrors the blocker keys `_rung_satisfied` accepts."""
    for k in ("blocked", "skipped", "blocker", "waived", "na", "reason"):
        v = (entry or {}).get(k)
        if isinstance(v, str) and v.strip():
            return True
    return False


def _source_fallback_evidence(entry, eng=None) -> bool:
    """POSITIVE fallback evidence for a degraded-tool source: a non-zero numeric result count OR a resolving
    artifact. A degraded primary that fell back and still FOUND something is fine; one that found nothing is
    a tooling gap, not a clean source. (A result count of exactly 0 is NOT positive fallback evidence.)"""
    c = _rung_result_count(entry)
    return (c is not None and c > 0) or _rung_artifact_backed(entry, eng)


def source_provenance_gaps(osint, host_discovery, *, apex_registered=True, degraded_tools=None, eng=None) -> list:
    """Per-source execution-provenance recall gaps for the OSINT + host-discovery recon feeders (G1) — the
    partner to `recon_depth_gaps` (content-discovery depth), one granularity DOWN (per source, not per host).

    osint / host_discovery: {<source>: {ran, tool, result_count, args_fingerprint:{wordlist_size,
      resolver_count, request_count}, blocker?, ...}} (the source_provenance block of recon_depth.schema.json).
    apex_registered: the target apex resolves (SOA/NS) — when True a subdomain-discovery source that found
      NOTHING is suspicious. degraded_tools: the tool / capability names runtime/tooling.json reports degraded
      (primary unavailable) — a source whose tool is degraded must carry POSITIVE fallback evidence or a
      blocker, else it is a tooling gap, not a clean source. eng: the engagement dir to RESOLVE a `ran:true`
      source's evidence artifact (reuses `_rung_satisfied`'s artifact resolution); omitted = numeric-only.

    Reuses `_rung_satisfied` VERBATIM (`ran:true` ⇒ a numeric result_count OR a resolving artifact; never free
    text). Gap types (all HIGH):
      recon-source-incomplete   : the source is undeclared, or declared but neither ran-with-evidence nor blocked.
      suspicious-empty-source   : a subdomain-discovery source ran with 0 results on a REGISTERED apex, no
                                  blocker, tool not degraded — the false-green PARTIAL recon failure.
      brute-force-unverified    : a brute-force source ran with no wordlist / no resolver|request fan-out
                                  (an unfalsifiable "ran").
      source-tool-degraded      : the source's primary tool is degraded (per tooling.json) with no positive
                                  fallback evidence and no blocker (tool-missing ≠ source-clean).
    Pure except for the optional `eng` artifact-resolution. [] when neither feeder is declared (no recon ran).
    """
    osint = osint if isinstance(osint, dict) else {}
    host_discovery = host_discovery if isinstance(host_discovery, dict) else {}
    degraded = {str(t).strip().lower() for t in (degraded_tools or ()) if str(t).strip()}
    gaps = []

    def _check(feeder, source_set, sources):
        for src in sorted(source_set):
            entry = sources.get(src)
            desc = source_set[src]
            if not isinstance(entry, dict):
                gaps.append({"category": src, "type": "recon-source-incomplete", "severity": "high",
                             "feeder": feeder, "source": src,
                             "detail": (f"{feeder} source '{src}' has NO execution-provenance declaration — an "
                                        "undeclared source is a silent 'maybe it ran', not a mapped source"),
                             "suggested_action": (f"declare it ({desc}) in {feeder}'s source_provenance "
                                        "(ran + result_count/evidence, or an explicit blocker/skip reason)")})
                continue
            tool = str(entry.get("tool") or "").strip().lower()
            is_degraded = bool(tool and tool in degraded)
            blocked = _source_blocked(entry)
            # (c) tool-missing ≠ source-clean: a degraded primary must carry positive fallback evidence or a
            #     blocker — else the empty result may be the tool gap, not the target. This is the ROOT cause,
            #     so it is reported alone (no suspicious-empty double-report on the same degraded source).
            if is_degraded and not blocked and not _source_fallback_evidence(entry, eng):
                gaps.append({"category": src, "type": "source-tool-degraded", "severity": "high",
                             "feeder": feeder, "source": src,
                             "detail": (f"{feeder} source '{src}' ran on a DEGRADED tool ('{tool}' primary "
                                        "unavailable per runtime/tooling.json) with no positive fallback result "
                                        "and no blocker — tool-missing is not source-clean, the empty result may "
                                        "be the tooling gap"),
                             "suggested_action": ("restore the primary tool and re-run, record the fallback's "
                                        "positive result, or record an explicit blocker for this source")})
                continue
            if not _rung_satisfied(entry, eng):
                gaps.append({"category": src, "type": "recon-source-incomplete", "severity": "high",
                             "feeder": feeder, "source": src,
                             "detail": (f"{feeder} source '{src}' is declared but neither ran (with a numeric "
                                        "result count / resolving artifact) nor recorded a blocker — a bare "
                                        "`ran:true` with free-text evidence is the self-attested shallow clear "
                                        "this floor catches"),
                             "suggested_action": (f"run it and record result_count / a resolving evidence "
                                        "artifact, or record an explicit blocker/skip reason")})
                continue
            # (b) brute-force fingerprint: a ran brute source needs a wordlist AND the resolver/request fan-out.
            if src in _BRUTE_FINGERPRINT and entry.get("ran") is True and not blocked:
                af = entry.get("args_fingerprint") if isinstance(entry.get("args_fingerprint"), dict) else {}
                need2 = _BRUTE_FINGERPRINT[src]
                if not (_pos(af.get("wordlist_size")) and _pos(af.get(need2))):
                    gaps.append({"category": src, "type": "brute-force-unverified", "severity": "high",
                                 "feeder": feeder, "source": src,
                                 "detail": (f"{feeder} brute-force source '{src}' ran but its args_fingerprint "
                                            f"is missing a positive wordlist_size and/or {need2} — an "
                                            "unfalsifiable 'ran' (a 1-entry wordlist 'ran' too)"),
                                 "suggested_action": (f"record args_fingerprint.wordlist_size (>0) and "
                                            f"args_fingerprint.{need2} (>0) for this brute-force source")})
            # (a) suspicious-empty-source: a subdomain-discovery source found NOTHING on a registered apex.
            if (src in _SUBDOMAIN_DISCOVERY_SOURCES and apex_registered and not blocked and not is_degraded
                    and entry.get("ran") is True and _rung_result_count(entry) == 0):
                gaps.append({"category": src, "type": "suspicious-empty-source", "severity": "high",
                             "feeder": feeder, "source": src,
                             "detail": (f"{feeder} source '{src}' ran and found 0 results on a REGISTERED apex "
                                        "with no blocker and a non-degraded tool — a registered domain almost "
                                        "always has history, so an empty source here is a PARTIAL recon failure "
                                        "(the false green), not a trustworthy clear"),
                             "suggested_action": ("re-run the source (check its config / a silent rate-limit), "
                                        "corroborate against a sibling source, or record an explicit blocker if "
                                        "the empty is genuine and attributable")})

    _check("osint", OSINT_SOURCES, osint)
    _check("host-discovery", HOSTDISC_SOURCES, host_discovery)
    gaps.sort(key=lambda g: (g["type"], g.get("feeder", ""), g["category"] or ""))
    return gaps


# --- CROSS-FEEDER SUBDOMAIN reconciliation (the ledger leak) --------------------------------------------- #
# load_recon_surfaces reads host_discovery live_hosts but NOT osint.json subdomains nor host_discovery
# subdomains/out_of_scope, so an enumerated subdomain that is not yet live silently vanished from the ledger.
# This proves every enumerated subdomain (OSINT ∪ host-discovery) lands in EXACTLY ONE bucket — live (in the
# host ledger), out_of_scope (ownership-accounted), or non-live WITH an explicit reason/disposition — so a
# non-live subdomain routes back as a host-discovery follow-up instead of disappearing.
def _sub_name(x) -> str:
    """A subdomain name from a bare string or a {host|name|subdomain|value} dict; '' when none."""
    if isinstance(x, dict):
        for k in ("host", "name", "subdomain", "hostname", "value"):
            v = x.get(k)
            if v and str(v).strip():
                return str(v).strip()
        return ""
    return str(x or "").strip()


def subdomain_reconciliation_gaps(enumerated, live_hosts, out_of_scope, *, non_live_reasons=None) -> list:
    """Cross-feeder subdomain reconciliation recall gaps (G2) — PURE, unit-testable with injected inputs.

    enumerated: subdomain names (str or {host|name|...} dict) from OSINT ∪ host-discovery. live_hosts /
      out_of_scope: host names (URLs / host:port tolerated — normalized). non_live_reasons: {name: reason} for
      a non-live subdomain the feeder explicitly dispositioned (a recorded reason, or a routed-back follow-up)
      — such a name is accounted-for, not an orphan.

    Every enumerated subdomain must land in exactly one bucket: live→ledger, out_of_scope→ownership, or
    non-live→explicit reason. A subdomain that is NONE of those is a `subdomain-unaccounted` gap (high) — it
    silently vanished from the surface ledger (the cross-feeder leak). [] when nothing is enumerated."""
    live = {_recon_host_norm(_sub_name(h)) for h in (live_hosts or ()) if _sub_name(h)}
    oos = {_recon_host_norm(_sub_name(h)) for h in (out_of_scope or ()) if _sub_name(h)}
    reasons = {_recon_host_norm(k): str(v).strip()
               for k, v in (non_live_reasons or {}).items() if _recon_host_norm(k) and str(v).strip()}
    gaps, seen = [], set()
    for raw in (enumerated or ()):
        name = _sub_name(raw)
        key = _recon_host_norm(name)
        if not key or key in seen:
            continue
        seen.add(key)
        if key in live or key in oos or reasons.get(key):
            continue
        gaps.append({"category": "host-discovery", "type": "subdomain-unaccounted", "severity": "high",
                     "detail": (f"enumerated subdomain '{name}' is UNACCOUNTED — it is neither live (in the "
                                "host ledger), nor out_of_scope (ownership), nor carried with a non-live "
                                "reason, so it silently vanished from the surface ledger (the cross-feeder "
                                "subdomain leak)"),
                     "suggested_action": ("resolve/probe it so a live host enters the ledger, mark it "
                                "out_of_scope with a reason (ownership), or record an explicit non-live "
                                "disposition (route it back to host-discovery for a follow-up probe)")})
    gaps.sort(key=lambda g: g["detail"])
    return gaps


# --- OBJECTIVES / acceptance-criteria AXIS (T2.1) — the completion axis ORTHOGONAL to class-coverage ----- #
# coverage.py proves every vuln CLASS was accounted for; the recall gaps above prove an accounted-for clear is
# trustworthy. NEITHER answers the question the client actually asked ("is customer PII reachable?", "can an
# unauth user take over an account?"): redstrike can run every class, clear coverage, and still never answer
# it. scope.yaml's OPTIONAL `objectives:` list declares those stated questions; these PURE helpers decide
# whether each is ANSWERED (a mapped accepted finding or a receipt-backed reviewer answer) and emit an
# `objective-unresolved` recall gap for each that is not. This is the deterministic engine; the HARD gate is
# verify_completion._objectives_check (which reuses these helpers, exactly as the recon-depth gate reuses
# recon_depth_gaps). ADDITIVE ONLY: an objective can only ADD a gap — never remove a class or lower the floor.
def objective_match_tokens(finding) -> set:
    """Lower-cased match tokens for a finding: its id, its category owasp/cwe/wstg/class, and its producing
    skill — the set a declared objective's `maps_to` is compared against. Pure."""
    toks = set()
    if not isinstance(finding, dict):
        return toks
    for v in (finding.get("id"), finding.get("_rs_source_skill")):
        if v and str(v).strip():
            toks.add(str(v).strip().lower())
    cat = finding.get("category")
    if isinstance(cat, dict):
        for key in ("owasp", "cwe", "wstg", "class", "category"):
            v = cat.get(key)
            if v and str(v).strip():
                toks.add(str(v).strip().lower())
    elif cat and str(cat).strip():
        toks.add(str(cat).strip().lower())
    return toks


def objective_refs(finding) -> set:
    """The objective id(s) a finding explicitly cites via `objective_ref` (a str or a list), lower-cased. Pure."""
    if not isinstance(finding, dict):
        return set()
    raw = finding.get("objective_ref")
    if raw is None:
        return set()
    items = raw if isinstance(raw, (list, tuple)) else [raw]
    return {str(r).strip().lower() for r in items if str(r).strip()}


def objective_resolved_by_findings(objective, accepted_findings) -> bool:
    """True iff a declared objective is ANSWERED by one of the ACCEPTED (reportable) findings — the finding
    cites it via `objective_ref`, OR the objective's `maps_to` matches the finding's id/class/category tokens.
    Pure (the caller decides which findings are accepted). `accepted_findings` must already be filtered to
    reportable findings."""
    if not isinstance(objective, dict):
        return False
    oid = str(objective.get("id") or "").strip().lower()
    maps_to = {str(t).strip().lower() for t in (objective.get("maps_to") or []) if str(t).strip()}
    if not oid and not maps_to:
        return False
    for f in (accepted_findings or []):
        if oid and oid in objective_refs(f):
            return True
        if maps_to and (maps_to & objective_match_tokens(f)):
            return True
    return False


def objective_gaps(objectives, resolved_ids) -> list:
    """PURE emitter: a declared engagement objective whose id is NOT in `resolved_ids` is an
    `objective-unresolved` recall gap (high) — the client's stated question was never answered. `resolved_ids`
    = objective ids answered by a mapped accepted finding OR a receipt-backed reviewer answer (the caller
    computes it). Unit-testable with no I/O."""
    resolved = {str(x).strip() for x in (resolved_ids or ()) if str(x).strip()}
    out = []
    for o in (objectives or []):
        if not isinstance(o, dict):
            continue
        oid = str(o.get("id") or "").strip()
        if not oid or oid in resolved:
            continue
        q = str(o.get("question") or "").strip()
        out.append({"category": "objectives", "type": "objective-unresolved", "severity": "high",
                    "detail": (f"engagement objective {oid}" + (f" ({q})" if q else "")
                               + " is UNRESOLVED — no accepted finding is mapped to it and no receipt-backed "
                               "reviewer answer was recorded; the client's stated question was never answered"),
                    "suggested_action": ("answer it with a mapped accepted finding (a finding `objective_ref`, "
                               "or this objective's `maps_to`), or record a receipt-backed answer "
                               "(reviews/objective_answers.json)")})
    return out


# --- CROWN-JEWEL DEPTH LENS (V9) — the recall altitude asks "were the crown jewels hunted the DEEPEST?" ---
# coverage.py proves every class was accounted for; audit() proves an accounted-for clear is trustworthy;
# this ADDS one more recall lens: a class whose routed surface TOUCHES a crown-jewel / sensitive asset (per
# target_model.json crown_jewels, or a surface element tagged asset_value crown-jewel/sensitive) but which
# cleared WITHOUT being hunted to full depth. Value is a TAG, never a routing signal: this lens is PURELY
# ADDITIVE — it only ADDS a `crown-jewel-shallow` gap, NEVER removes an existing gap, lowers the recall
# floor, or changes a verdict. A bad/empty value model only wastes ordering budget — never a silent miss.
# UNKNOWN = NEUTRAL: an absent depth budget / absent value model fires NOTHING (byte-identical to before).
_DEEP_DEPTH_TOKENS = frozenset({"deep", "full", "exhaustive", "max", "maximum", "thorough"})


def _depth_token(entry) -> str:
    """The depth-budget token a ledger entry recorded (lower-cased), or '' when none is recorded. An ABSENT
    budget is NEUTRAL — it never fires the depth branch (UNKNOWN = NEUTRAL, never auto-high). Pure."""
    for k in ("depth_budget", "depth", "budget"):
        v = (entry or {}).get(k)
        if isinstance(v, str) and v.strip():
            return v.strip().lower()
    return ""


def crown_jewel_gaps(categories, crown_jewel_classes, signals, map_categories, escalations=None) -> list:
    """Emit `crown-jewel-shallow` recall gaps (PURE — inputs injected, unit-testable, no I/O).

    A class whose routed surface reaches a crown-jewel / sensitive asset but which cleared without full-depth
    hunting is a HIGH recall gap — the highest-value assets must be hunted the DEEPEST. Two triggers:
      (a) EMPTY on the crown-jewel surface with the escalation ladder UNEXHAUSTED — reuses `escalation.assess`
          EXACTLY as the `shallow-clear` branch in `audit()` does (same prior derivation, same verdict test).
      (b) a CROWN-JEWEL class run at a recorded depth-budget BELOW `deep` (an under-budgeted crown jewel).

    crown_jewel_classes: {class_id: tier} where tier ∈ {value_rank.CROWN_JEWEL, value_rank.SENSITIVE} — the
      coverage-ledger classes a crown-jewel/sensitive asset is reached through (load_and_audit computes this
      from target_model.json crown_jewels surface_refs/asset_ref + surface asset_value tags; injected here so
      the function is pure). Empty/missing ⇒ [] (no new gaps — byte-identical).

    ADDITIVE ONLY: this NEVER removes a gap, lowers the floor, or changes a verdict; it coexists with the
    ordinary `shallow-clear` gap for the same class (a crown-jewel surface deserves the elevated signal too).
    """
    cj = {}
    for k, v in (crown_jewel_classes or {}).items():
        key = str(k).strip()
        tier = str(v or "").strip().lower()
        if key and tier in (_vr.CROWN_JEWEL, _vr.SENSITIVE):
            cj[key] = tier
    if not cj:
        return []
    sig = set(signals or ())
    esc_done = escalations or {}
    trig = _triggers_by_cat(map_categories)
    out = []
    for c in categories or ():
        cid = c.get("id")
        if cid not in cj:
            continue
        tier = cj[cid]
        st = c.get("status")
        matched = set(c.get("triggers_matched") or [])
        high_prior = bool(matched) or bool(trig.get(cid, set()) & sig)
        n = c.get("findings_count") or 0
        reasons = []
        # (a) empty + ladder unexhausted — mirror the shallow-clear branch (same assess() call).
        if st == "attempted" and n == 0:
            prior = "high" if high_prior else "low"
            a = _esc.assess(cid, 0, prior, escalations_done=esc_done.get(cid, []))
            if a["verdict"] == "escalate":
                reasons.append("it is EMPTY on this surface with the escalation ladder unexhausted ("
                               + ", ".join(a["remaining"][:4]) + ")")
        # (b) crown-jewel class hunted at a recorded depth-budget below `deep`.
        if tier == _vr.CROWN_JEWEL and st in ("attempted", "blocked"):
            depth = _depth_token(c)
            if depth and depth not in _DEEP_DEPTH_TOKENS:
                reasons.append(f"it was hunted at depth-budget '{depth}' (below 'deep') on a crown-jewel asset")
        if reasons:
            out.append({"category": cid, "type": "crown-jewel-shallow", "severity": "high",
                        "detail": (f"class '{cid}' reaches a {tier} asset but " + "; and ".join(reasons)
                                   + " — the highest-value assets must be hunted the DEEPEST, so a clear "
                                   "here is not yet trustworthy for a crown-jewel surface"),
                        "suggested_action": ("hunt this class to FULL depth on the crown-jewel surface "
                                   "(exhaust its escalation ladder / raise its depth budget to 'deep'), or "
                                   "record an honest accept with a named blocker (recall_audit.py --accept "
                                   "crown-jewel-shallow:" + str(cid) + " --blocker <named-blocker> --reason ...)")})
    out.sort(key=lambda g: g["category"] or "")
    return out


def _load_objectives(eng: Path) -> list:
    """The engagement's declared objectives [{id, question?, maps_to?}, ...] from the generated
    runtime/scope.json (written by scope.build_projection). [] when none are declared / the file is absent —
    the objectives axis then no-ops (byte-identical to before). Best-effort + stdlib-only."""
    sj = eng / "runtime" / "scope.json"
    if not sj.is_file():
        return []
    try:
        d = json.loads(sj.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return []
    objs = d.get("objectives") if isinstance(d, dict) else None
    if not isinstance(objs, list):
        return []
    return [o for o in objs if isinstance(o, dict) and str(o.get("id") or "").strip()]


def _objective_answered_ids(eng: Path) -> set:
    """Objective ids with a RECEIPT-BACKED reviewer answer in reviews/objective_answers.json (the honest
    NEGATIVE close). Dict `{"<id>": {...}}` or list `[{"id":...}]` shape. Receipt-backed = a non-empty
    `receipt` string OR an `evidence_ref`/`ref` resolving to a real non-empty file under the engagement. A
    bare assertion (no receipt, no resolving evidence) is NOT an answer. Best-effort."""
    p = eng / "reviews" / "objective_answers.json"
    if not p.is_file():
        return set()
    try:
        d = json.loads(p.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return set()
    entries = []
    if isinstance(d, dict):
        for k, v in d.items():
            if isinstance(v, dict):
                entries.append({**v, "id": v.get("id", k)})
    elif isinstance(d, list):
        entries.extend(e for e in d if isinstance(e, dict))
    out = set()
    for e in entries:
        oid = str(e.get("id") or "").strip()
        if oid and _answer_receipt_backed(e, eng):
            out.add(oid)
    return out


def _answer_receipt_backed(entry: dict, eng: Path) -> bool:
    """True iff an objective answer is RECEIPT-BACKED: a non-empty `receipt` string (an audit receipt id /
    operator-captured attestation), OR an `evidence_ref`/`ref` resolving to a real non-empty file under the
    engagement dir. Never a bare assertion."""
    if not isinstance(entry, dict):
        return False
    if str(entry.get("receipt") or "").strip():
        return True
    ref = str(entry.get("evidence_ref") or entry.get("ref") or "").strip()
    if not ref:
        return False
    try:
        p = eng / ref
        return p.is_file() and p.stat().st_size > 0
    except Exception:  # noqa: BLE001
        return False


def _accepted_findings(eng: Path) -> list:
    """Reportable (effective verdict accepted/blocked) findings across the layouts, best-effort — the set a
    mapped objective is answered by. Reads the id-keyed reviewer verdict FILE `reviews/<id>.verdict.json`
    (authoritative), else the inline `review.verdict`, else derives from `status` (verified->accepted).
    Stdlib-only; a missing/unreadable finding set yields []."""
    out = []
    for f in _load_all_findings(eng):
        if not isinstance(f, dict):
            continue
        if _effective_verdict(eng, f) in ("accepted", "blocked"):
            out.append(f)
    return out


def _load_all_findings(eng: Path) -> list:
    """Findings across the layouts the framework produces (root findings.json, else the union of per-skill
    */findings.json, else report/findings_consolidated.json). Best-effort; [] on absence/parse failure."""
    def _arr(path):
        try:
            data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        except Exception:  # noqa: BLE001
            return None
        if isinstance(data, list):
            return data
        if isinstance(data, dict):
            return list(data.get("findings") or []) + list(data.get("attack_chains") or [])
        return None
    root = eng / "findings.json"
    if root.is_file():
        return _arr(root) or []
    per = sorted(eng.glob("*/findings.json"))
    if per:
        out = []
        for p in per:
            arr = _arr(p) or []
            for f in arr:
                if isinstance(f, dict):
                    f.setdefault("_rs_source_skill", p.parent.name)
            out.extend(arr)
        return out
    cons = eng / "report" / "findings_consolidated.json"
    if cons.is_file():
        return _arr(cons) or []
    return []


def _effective_verdict(eng: Path, f: dict) -> str:
    """The finding's effective reviewer verdict, best-effort: the id-keyed verdict FILE wins over the inline
    `review{}` block; `status` derives one when neither carries it (verified->accepted, rejected->rejected)."""
    fid = f.get("id")
    if fid:
        for vp in [eng / "reviews" / f"{fid}.verdict.json"] + sorted(eng.glob(f"*/reviews/{fid}.verdict.json")):
            if vp.is_file():
                try:
                    vd = json.loads(vp.read_text(encoding="utf-8")) or {}
                except Exception:  # noqa: BLE001
                    continue
                if vd.get("verdict"):
                    return str(vd.get("verdict"))
    inline = f.get("review") or {}
    if isinstance(inline, dict) and inline.get("verdict"):
        return str(inline.get("verdict"))
    st = f.get("status")
    return "accepted" if st == "verified" else "rejected" if st == "rejected" else ""


def _objective_gaps_for_engagement(eng: Path) -> list:
    """Read the engagement's objectives + receipt-backed answers + accepted findings, compute the resolved
    ids, and emit the `objective-unresolved` gaps. Best-effort — a read hiccup yields [] (the fold is additive
    and must never take the recall audit down)."""
    objectives = _load_objectives(eng)
    if not objectives:
        return []
    answered = _objective_answered_ids(eng)
    accepted = _accepted_findings(eng)
    resolved = set(answered)
    for o in objectives:
        oid = str(o.get("id") or "").strip()
        if oid and oid not in resolved and objective_resolved_by_findings(o, accepted):
            resolved.add(oid)
    return objective_gaps(objectives, resolved)


def _identities(eng: Path) -> list:
    """Available test-identity labels for this engagement (best-effort; missing = []). Non-empty => the
    authed-surface rungs become required per host in recon_depth_gaps. Reads the authz-context / api-context
    identity declarations the orchestrator provisions (the same source surface.py reads for `identity`
    surfaces)."""
    out = []
    for rel in ("authz-context/authz_context.json", "api-context/api_context.json"):
        p = eng / rel
        if not p.is_file():
            continue
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            continue
        for ident in ((d or {}).get("identities") or []):
            if isinstance(ident, dict):
                lbl = ident.get("label") or ident.get("role") or ident.get("email") or ident.get("id")
            else:
                lbl = ident
            if lbl and str(lbl).strip():
                out.append(str(lbl).strip())
    return out


def _live_host_names(eng: Path) -> list:
    """Live-host NAMES from host_discovery.json (root OR any subdir — host-discovery/ in the real layout),
    tolerant of the ``live_hosts``/``hosts`` key and dict/str entries; a host with ``live: false`` is
    excluded. Each name is canonicalized to its port-insensitive host NAME via recon_norm.host_name (the
    ONE canonical normalizer) and de-duped, so the same host recorded two ways (bare / URL / host:port)
    yields ONE entry. Best-effort — a missing/unreadable file yields []."""
    out, seen_files, seen_names = [], set(), set()
    cands = [eng / "host_discovery.json"] + sorted(eng.glob("*/host_discovery.json")) \
        + sorted(eng.glob("**/host_discovery.json"))
    for p in cands:
        if not p.is_file():
            continue
        rp = str(p.resolve())
        if rp in seen_files:
            continue
        seen_files.add(rp)
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            continue
        if not isinstance(d, dict):
            continue
        arr = d.get("live_hosts")
        if not isinstance(arr, list):
            arr = d.get("hosts")
        for h in (arr or []):
            if isinstance(h, dict):
                if h.get("live") is False:
                    continue
                name = h.get("host") or h.get("hostname") or h.get("url") or h.get("address")
            else:
                name = h
            if not name or not str(name).strip():
                continue
            canon = recon_norm.host_name(name) or str(name).strip()
            if canon not in seen_names:
                seen_names.add(canon)
                out.append(canon)
    return out


def _load_recon_depth(eng: Path):
    """Parse content-discovery/recon_depth.json (root OR a subdir), or None when absent/unreadable."""
    for p in [eng / "content-discovery" / "recon_depth.json", eng / "recon_depth.json"] \
            + sorted(eng.glob("*/recon_depth.json")):
        if p.is_file():
            try:
                return json.loads(p.read_text(encoding="utf-8"))
            except Exception:  # noqa: BLE001
                return None
    return None


def _load_target_model(eng: Path):
    """Parse target_model.json (root OR a subdir — strategist/, runtime/, …), or None when absent/unreadable.
    Best-effort + stdlib-only: a missing value model no-ops the crown-jewel lens (byte-identical to before)."""
    for p in [eng / "target_model.json"] + sorted(eng.glob("*/target_model.json")):
        if p.is_file():
            try:
                return json.loads(p.read_text(encoding="utf-8"))
            except Exception:  # noqa: BLE001
                return None
    return None


def _load_surface_ledger(eng: Path):
    """Parse surface_ledger.json (root OR a subdir), or None when absent/unreadable. Best-effort."""
    for p in [eng / "surface_ledger.json"] + sorted(eng.glob("*/surface_ledger.json")):
        if p.is_file():
            try:
                return json.loads(p.read_text(encoding="utf-8"))
            except Exception:  # noqa: BLE001
                return None
    return None


def _tier_rank(t) -> int:
    """crown-jewel outranks sensitive outranks everything else (so a class reached by both keeps the higher)."""
    return {_vr.CROWN_JEWEL: 2, _vr.SENSITIVE: 1}.get(str(t or "").strip().lower(), 0)


def _agent_to_cat(map_categories) -> dict:
    """{agent-or-category-id: owning category id} from the routing map — so a surface `consumed_by` a family
    leg (e.g. 'jwt') resolves to its coverage-ledger category ('auth'). Unknown ids map to themselves."""
    out = {}
    for c in (map_categories or ()):
        cid = str(c.get("id") or "").strip()
        if not cid:
            continue
        out.setdefault(cid, cid)
        for a in (c.get("agents") or []):
            a = str(a).strip()
            if a:
                out[a] = cid
    return out


def _crown_jewel_classes(eng: Path, map_categories) -> dict:
    """Best-effort {class_id: tier(crown-jewel|sensitive)} of coverage-ledger classes whose ROUTED surface
    TOUCHES a crown-jewel/sensitive asset. Two sources, both read-only (value is a TAG, never a routing
    signal):
      1. a surface_ledger element tagged `asset_value.tier` ∈ {crown-jewel, sensitive} — its `consumed_by`
         classes touch that asset.
      2. a target_model.json crown jewel (value.tier ∈ {crown-jewel, sensitive}) whose `asset_ref` /
         `surface_refs` resolve to a surface element — that element's `consumed_by` classes touch it.
    Each consumed_by id is recorded under BOTH its raw id and its owning routing-map category, so the lens
    matches whether the ledger keys classes by family or by leg. Missing target_model/surface_ledger ⇒ {}
    (the lens then no-ops — byte-identical). Imports the tier constants from value_rank; never redefines them."""
    tm = _load_target_model(eng)
    surf = _load_surface_ledger(eng)
    surfaces = (surf or {}).get("surfaces") if isinstance(surf, dict) else None
    surfaces = surfaces if isinstance(surfaces, list) else []
    a2c = _agent_to_cat(map_categories)
    out = {}

    def _touch(agents, tier):
        tier = str(tier or "").strip().lower()
        if tier not in (_vr.CROWN_JEWEL, _vr.SENSITIVE):
            return
        for a in (agents or []):
            a = str(a).strip()
            if not a:
                continue
            for key in {a, a2c.get(a, a)}:
                if _tier_rank(tier) > _tier_rank(out.get(key, "")):
                    out[key] = tier

    by_id = {}
    for s in surfaces:
        if not isinstance(s, dict):
            continue
        sid = str(s.get("id") or "").strip()
        if sid:
            by_id[sid] = s
        av = s.get("asset_value") if isinstance(s.get("asset_value"), dict) else {}
        _touch(s.get("consumed_by"), av.get("tier"))

    for cj in ((tm or {}).get("crown_jewels") or []):
        if not isinstance(cj, dict):
            continue
        val = cj.get("value") if isinstance(cj.get("value"), dict) else {}
        tier = str(val.get("tier") or "").strip().lower()
        if tier not in (_vr.CROWN_JEWEL, _vr.SENSITIVE):
            continue
        refs = []
        if str(cj.get("asset_ref") or "").strip():
            refs.append(str(cj.get("asset_ref")).strip())
        for r in (cj.get("surface_refs") or []):
            if str(r).strip():
                refs.append(str(r).strip())
        for ref in refs:
            el = by_id.get(ref)
            if el is not None:
                _touch(el.get("consumed_by"), tier)
                continue
            rl = ref.lower()
            if len(rl) < 4:
                continue
            for s in surfaces:
                if not isinstance(s, dict):
                    continue
                sid = str(s.get("id") or "").strip().lower()
                sval = str(s.get("value") or "").strip().lower()
                if rl == sid or rl == sval or rl in sid or rl in sval:
                    _touch(s.get("consumed_by"), tier)
    return out


def _repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def _load_signals(eng: Path) -> set:
    """Union recon signals from the usual feeder artifacts (best-effort; missing = empty)."""
    out = set()
    for p in list(eng.glob("*/signals.json")) + [eng / "signals.json"]:
        if p.is_file():
            try:
                d = json.loads(p.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                continue
            sigs = d.get("signals") if isinstance(d, dict) else d
            if isinstance(sigs, list):
                out |= {str(s) for s in sigs}
    return out


def _load_osint(eng: Path):
    """Parse osint.json (root OR a subdir — osint/ in the real layout), or None when absent/unreadable."""
    for p in [eng / "osint" / "osint.json", eng / "osint.json"] + sorted(eng.glob("*/osint.json")):
        if p.is_file():
            try:
                return json.loads(p.read_text(encoding="utf-8"))
            except Exception:  # noqa: BLE001
                return None
    return None


def _load_host_discovery_doc(eng: Path):
    """Parse host_discovery.json (root OR any subdir — host-discovery/ in the real layout), or None when
    absent/unreadable. The consolidated host map that carries live_hosts / subdomains / out_of_scope."""
    for p in [eng / "host-discovery" / "host_discovery.json", eng / "host_discovery.json"] \
            + sorted(eng.glob("**/host_discovery.json")):
        if p.is_file():
            try:
                return json.loads(p.read_text(encoding="utf-8"))
            except Exception:  # noqa: BLE001
                return None
    return None


def _degraded_tools(eng: Path) -> set:
    """Tool + capability names runtime/tooling.json reports DEGRADED (primary unavailable). A recon source
    whose `tool` matches one of these must carry positive fallback evidence or a blocker (tool-missing ≠
    source-clean). Best-effort; missing/healthy tooling.json => empty set."""
    out = set()
    for p in (eng / "runtime" / "tooling.json", eng / "tooling.json"):
        if not p.is_file():
            continue
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            continue
        for c in ((d or {}).get("capabilities") or []):
            if not isinstance(c, dict):
                continue
            status = str(c.get("status", "")).lower()
            degraded = status == "degraded" or (status not in ("ok",) and c.get("present") is False)
            if degraded:
                for k in ("primary", "capability"):
                    v = c.get(k)
                    if v and str(v).strip():
                        out.add(str(v).strip().lower())
        break
    return out


def _source_provenance(doc) -> dict:
    """The source_provenance block from a feeder doc — either a top-level `source_provenance` object, or the
    doc itself carrying `osint` / `host_discovery` / `apex_registered` keys. {} when none."""
    if not isinstance(doc, dict):
        return {}
    sp = doc.get("source_provenance")
    if isinstance(sp, dict):
        return sp
    if any(k in doc for k in ("osint", "host_discovery", "apex_registered")):
        return doc
    return {}


def _load_provenance_file(eng: Path, subdir: str):
    """Parse a feeder's DEDICATED source-provenance declaration (<subdir>/source_provenance.json, validated by
    recon_depth.schema.json), or None when absent/unreadable. The primary provenance location; an inline
    `source_provenance` block in the feeder's main artifact is the fallback."""
    for p in (eng / subdir / "source_provenance.json", eng / f"{subdir}_source_provenance.json"):
        if p.is_file():
            try:
                return json.loads(p.read_text(encoding="utf-8"))
            except Exception:  # noqa: BLE001
                return None
    return None


def _source_provenance_for_engagement(eng: Path) -> list:
    """Read the OSINT + host-discovery source-provenance declarations + the degraded-tool set, and emit the
    per-source provenance recall gaps (G1). Prefers each feeder's DEDICATED source_provenance.json (referenced
    by the review manifest), falling back to an inline `source_provenance` block in osint.json /
    host_discovery.json. Best-effort — a read hiccup yields [] (the fold is additive and must never take the
    recall audit down). [] when NEITHER feeder declares provenance AND no host is live (pure source audit)."""
    osint_doc = _load_osint(eng)
    hd_doc = _load_host_discovery_doc(eng)
    osp = _source_provenance(_load_provenance_file(eng, "osint")) or _source_provenance(osint_doc)
    hsp = _source_provenance(_load_provenance_file(eng, "host-discovery")) or _source_provenance(hd_doc)
    osint_sources = osp.get("osint") if isinstance(osp.get("osint"), dict) else osp
    hd_sources = hsp.get("host_discovery") if isinstance(hsp.get("host_discovery"), dict) else hsp
    osint_sources = osint_sources if isinstance(osint_sources, dict) else {}
    hd_sources = hd_sources if isinstance(hd_sources, dict) else {}
    # only arm when recon actually ran: a declared source_provenance block in EITHER feeder, OR live hosts
    # (host-discovery ran). A pure source audit / empty recon declares nothing and is silent here.
    has_block = bool(osint_sources) or bool(hd_sources)
    if not has_block and not _live_host_names(eng):
        return []
    apex = True
    for d in (osp, hsp, osint_doc, hd_doc):
        if isinstance(d, dict) and isinstance(d.get("apex_registered"), bool):
            apex = d.get("apex_registered")
            break
    return source_provenance_gaps(osint_sources, hd_sources, apex_registered=apex,
                                  degraded_tools=_degraded_tools(eng), eng=eng)


def _subdomain_names(doc) -> list:
    """Subdomain names a feeder doc enumerates: its `subdomains` list (str or {host|name|...} dict)."""
    if not isinstance(doc, dict):
        return []
    return [_sub_name(x) for x in (doc.get("subdomains") or []) if _sub_name(x)]


def _live_host_values(hd_doc) -> list:
    """Host names/urls from host_discovery live_hosts/hosts (a host that is explicitly `live:false` excluded)."""
    out = []
    if not isinstance(hd_doc, dict):
        return out
    arr = hd_doc.get("live_hosts")
    if not isinstance(arr, list):
        arr = hd_doc.get("hosts")
    for h in (arr or []):
        if isinstance(h, dict):
            if h.get("live") is False:
                continue
            out.append(h.get("host") or h.get("url") or h.get("hostname") or h.get("address"))
        elif h:
            out.append(h)
    return [str(x) for x in out if x]


def _non_live_reasons(osint_doc, hd_doc) -> dict:
    """{subdomain: reason} for every non-live subdomain a feeder explicitly dispositioned — a `subdomains`
    entry that is a {host|name, reason|disposition|note|live:false+reason} dict, or a dedicated
    `non_live_subdomains` / `non_live` list of such entries. Such a name is accounted-for, not an orphan."""
    out = {}
    for doc in (osint_doc, hd_doc):
        if not isinstance(doc, dict):
            continue
        rows = list(doc.get("subdomains") or []) + list(doc.get("non_live_subdomains") or []) \
            + list(doc.get("non_live") or [])
        for r in rows:
            if not isinstance(r, dict):
                continue
            name = _sub_name(r)
            reason = r.get("reason") or r.get("disposition") or r.get("note") or r.get("followup")
            if name and reason and str(reason).strip():
                out[name] = str(reason).strip()
    return out


def _subdomain_reconciliation_for_engagement(eng: Path) -> list:
    """Read osint.json + host_discovery.json and emit the cross-feeder subdomain-reconciliation gaps (G2).
    Best-effort + additive (a read hiccup yields []). [] when no subdomain was enumerated by either feeder."""
    osint_doc = _load_osint(eng)
    hd_doc = _load_host_discovery_doc(eng)
    enumerated = _subdomain_names(osint_doc) + _subdomain_names(hd_doc)
    if not enumerated:
        return []
    live = _live_host_values(hd_doc)
    oos = [_sub_name(x) for x in ((hd_doc or {}).get("out_of_scope") or []) if _sub_name(x)]
    return subdomain_reconciliation_gaps(enumerated, live, oos,
                                         non_live_reasons=_non_live_reasons(osint_doc, hd_doc))


def load_and_audit(eng: Path) -> dict:
    """Read an engagement's ledger + signals + routing map and run audit()."""
    led_p = eng / "coverage_ledger.json"
    if not led_p.is_file():
        return {"gaps": [{"category": None, "type": "no-ledger", "severity": "high",
                          "detail": "no coverage_ledger.json — recall cannot be audited",
                          "suggested_action": "scripts/coverage.py --plan --engagement <dir>"}],
                "summary": {"total": 1, "high": 1, "by_type": {"no-ledger": 1}}}
    led = json.loads(led_p.read_text(encoding="utf-8"))
    mp = json.loads((_repo_root() / "skills" / "_contract" / "routing-map.json").read_text(encoding="utf-8"))
    escalations = {c["id"]: c.get("escalations", []) for c in led.get("categories", []) if c.get("escalations")}
    # SUB-SURFACE cross-check (roadmap L-A): any sub-agent / leg id the surface ledger records as consumed
    # (consumed_by) counts as TESTED, so a leg exercised there clears its `leg-uncovered` gap even if the
    # coverage ledger's per-leg mark lags. Best-effort (missing/unreadable ledger -> empty set).
    surf_p = eng / "surface_ledger.json"
    tested_subsurfaces = set()
    if surf_p.is_file():
        try:
            _surf = json.loads(surf_p.read_text(encoding="utf-8"))
            for s in _surf.get("surfaces", []) or []:
                for by in (s.get("consumed_by") or []):
                    b = str(by).strip()
                    if b:
                        tested_subsurfaces.add(b)
        except Exception:  # noqa: BLE001
            tested_subsurfaces = set()
    res = audit(led.get("categories", []), _load_signals(eng), mp.get("categories", []), escalations,
                tested_subsurfaces=tested_subsurfaces,
                # EXPLICIT OPERATOR CI DIFF-SCOPE (C2): honor a recorded operator narrowing so a deliberately
                # out-of-scope (unchanged-surface) class is an advisory, not a false HIGH recall gap. The FULL
                # recon signals here would otherwise flag every narrowed class as skipped-but-signalled.
                explicit_operator_scope=bool(led.get("explicit_operator_scope")),
                baseline_engagement_ref=led.get("baseline_engagement_ref"))
    # fold in surface-coverage gaps (fix #5): discovered-but-untested surface elements are concrete misses
    if surf_p.is_file():
        try:
            import surface as _sf  # scripts/ on sys.path
        except ImportError:  # pragma: no cover
            import importlib.util as _ilu
            _sp = _ilu.spec_from_file_location("surface", str(_repo_root() / "scripts" / "surface.py"))
            _sf = _ilu.module_from_spec(_sp); _sp.loader.exec_module(_sf)
        try:
            sgaps = _sf.surface_gaps(json.loads(surf_p.read_text(encoding="utf-8")))
        except Exception:  # noqa: BLE001
            sgaps = []
        if sgaps:
            res["gaps"] = sgaps + res["gaps"]
            res["summary"]["total"] += len(sgaps)
            res["summary"]["high"] += sum(1 for g in sgaps if g["severity"] == "high")
            res["summary"].setdefault("by_type", {})["untested-surface"] = len(sgaps)
    # fold in RECON-DEPTH gaps (the black-box discovery-completeness floor): a live host with no / shallow
    # content-discovery recon_depth declaration is INCOMPLETE recon — the shallow-crawl-reads-green miss.
    # Best-effort + additive, exactly like the surface-coverage fold above.
    try:
        rdg = recon_depth_gaps(_live_host_names(eng), _load_recon_depth(eng), _identities(eng), eng)
    except Exception:  # noqa: BLE001 - a recon-depth read must never take the recall audit down
        rdg = []
    if rdg:
        res["gaps"] = rdg + res["gaps"]
        res["summary"]["total"] += len(rdg)
        res["summary"]["high"] += sum(1 for g in rdg if g["severity"] == "high")
        from collections import Counter as _C
        for _t, _n in _C(g["type"] for g in rdg).items():
            res["summary"].setdefault("by_type", {})[_t] = _n
    # fold in the per-SOURCE recon provenance gaps (G1 — the false-green PARTIAL-failure floor): an OSINT /
    # host-discovery source that partially failed (a subdomain enumerator that found 1 of 40, a CT-log pull
    # empty on a registered apex, a degraded-tool source with no fallback) read 100% green. Best-effort +
    # additive, exactly like the recon-depth fold above; the HARD gate lives in
    # verify_completion._recon_source_errors (one implementation, like recon_depth).
    try:
        spg = _source_provenance_for_engagement(eng)
    except Exception:  # noqa: BLE001 - a provenance read must never take the recall audit down
        spg = []
    if spg:
        res["gaps"] = spg + res["gaps"]
        res["summary"]["total"] += len(spg)
        res["summary"]["high"] += sum(1 for g in spg if g["severity"] == "high")
        from collections import Counter as _Cs
        for _t, _n in _Cs(g["type"] for g in spg).items():
            res["summary"].setdefault("by_type", {})[_t] = _n
    # fold in the cross-feeder SUBDOMAIN reconciliation gaps (G2 — the ledger leak): an enumerated subdomain
    # (OSINT ∪ host-discovery) that is neither live, nor out_of_scope, nor carried with a non-live reason
    # silently vanished from the ledger. Best-effort + additive; the HARD gate lives in
    # verify_completion._subdomain_reconciliation_errors.
    try:
        sbg = _subdomain_reconciliation_for_engagement(eng)
    except Exception:  # noqa: BLE001 - a subdomain read must never take the recall audit down
        sbg = []
    if sbg:
        res["gaps"] = sbg + res["gaps"]
        res["summary"]["total"] += len(sbg)
        res["summary"]["high"] += sum(1 for g in sbg if g["severity"] == "high")
        from collections import Counter as _Cb
        for _t, _n in _Cb(g["type"] for g in sbg).items():
            res["summary"].setdefault("by_type", {})[_t] = _n
    # fold in the OBJECTIVES axis (T2.1 — the completion axis orthogonal to class-coverage): a declared
    # engagement objective (the client's stated question) answered by no accepted finding and no receipt-backed
    # reviewer answer is a high recall gap. Best-effort + additive, exactly like the recon-depth fold above;
    # the HARD gate lives in verify_completion._objectives_check, so these stay the recall ALTITUDE surface.
    try:
        ogaps = _objective_gaps_for_engagement(eng)
    except Exception:  # noqa: BLE001 — an objectives read must never take the recall audit down
        ogaps = []
    if ogaps:
        res["gaps"] = ogaps + res["gaps"]
        res["summary"]["total"] += len(ogaps)
        res["summary"]["high"] += sum(1 for g in ogaps if g["severity"] == "high")
        from collections import Counter as _C2
        for _t, _n in _C2(g["type"] for g in ogaps).items():
            res["summary"].setdefault("by_type", {})[_t] = _n
    # fold in the CROWN-JEWEL depth lens (V9 — the recall altitude asks "were the crown jewels hunted the
    # DEEPEST?"): a class whose routed surface TOUCHES a crown-jewel/sensitive asset (target_model.json
    # crown_jewels surface_refs/asset_ref, or a surface element tagged asset_value crown-jewel/sensitive) but
    # which cleared without full-depth hunting is a `crown-jewel-shallow` recall gap. Best-effort + ADDITIVE,
    # exactly like the folds above: value is a TAG, never a routing signal — this ONLY adds a gap, never
    # removes one, lowers the floor, or changes a verdict. Missing target_model/surface_ledger ⇒ no new gaps,
    # byte-identical recall report.
    try:
        _cj_classes = _crown_jewel_classes(eng, mp.get("categories", []))
        cjgaps = (crown_jewel_gaps(led.get("categories", []), _cj_classes, _load_signals(eng),
                                   mp.get("categories", []), escalations) if _cj_classes else [])
    except Exception:  # noqa: BLE001 — a value-model read must never take the recall audit down
        cjgaps = []
    if cjgaps:
        res["gaps"] = cjgaps + res["gaps"]
        res["summary"]["total"] += len(cjgaps)
        res["summary"]["high"] += sum(1 for g in cjgaps if g["severity"] == "high")
        from collections import Counter as _C3
        for _t, _n in _C3(g["type"] for g in cjgaps).items():
            res["summary"].setdefault("by_type", {})[_t] = _n
    # fold in the MEASURED evidence-sufficiency numbers (the "no measured numbers" roadmap gap): aggregate
    # every finding's evidence_score so the recall dump emits how well the findings are actually proven, not
    # only what was missed. Best-effort + additive (a new `evidence_score` key) — never breaks the gaps contract.
    try:
        import evidence_score as _evs  # scripts/ on sys.path
    except ImportError:  # pragma: no cover - path fallback
        import importlib.util as _ilu
        _esp = _ilu.spec_from_file_location("evidence_score", str(_repo_root() / "scripts" / "evidence_score.py"))
        _evs = _ilu.module_from_spec(_esp); _esp.loader.exec_module(_evs)
    try:
        res["evidence_score"] = _evs.aggregate_engagement(eng)
    except Exception:  # noqa: BLE001 - a scoring hiccup must never take the recall audit down
        pass
    return res


# --- honest-accept writer (recall fix: close the gameable-vs-honest asymmetry) ----------------------- #
# Clearing a shallow-clear by HAND (coverage.py --mark attempted --count 0 --escalations <full ladder>)
# is deterministic, reason-free, and the fabrication the safety classifier blocks — so the honest path was
# the higher-friction one. This writer makes the HONEST close first-class and un-gameable: it records an
# accept ONLY for a gap the deterministic engine actually flags, ONLY with a named environmental blocker
# from a CLOSED vocabulary, and (for a shallow-clear) ONLY alongside the escalation techniques that
# genuinely ran — so an accept auditably states "couldn't, because X", never "tried, trust us".
#
# CLOSED blocker vocabulary: the named environmental reasons a gap can be genuinely unclosable in-scope.
_BLOCKER_VOCAB = {
    "no-oob-collaborator",   # no out-of-band collaborator/canary in scope — blind/OOB proof impossible
    "single-identity",       # only one test identity — a cross-user authz miss can't be demonstrated
    "browser-declined",      # no real-browser render available — client-side (DOM/reflected) detection blocked
    "captcha-gated",         # the surface sits behind a CAPTCHA that can't be solved in-scope
    "opaque-session",        # the session/token is opaque/unforgeable with the access available
    "no-sink-surface",       # black-box: no reachable template/command/deserializer sink to probe
    "destructive-withheld",  # the only remaining escalation is destructive and withheld by the RoE
    "no-mailbox",            # no mailbox/inbox to receive a reset/confirmation and complete the flow
    "oauth-leg-oos",         # a family's OAuth/delivery sub-surface (e.g. the IdP host) is out of scope
    "session-expired",       # the session/token the surface needs expired + can't be renewed in-scope
    "needs-enablement",      # an up-front enablement ask (2nd/elevated identity, OOB collaborator, real
                             # browser for write-confirmation, held-probe authorization) was not provided/authorized
}


def _parse_csv(val) -> list:
    return [t.strip() for t in str(val or "").split(",") if t.strip()]


def write_accept(eng: Path, accept_id: str, *, blockers, ladder_run, reason) -> tuple:
    """Record an honest recall-audit accept into ``<eng>/reviews/recall_audit_accepts.json`` in the LIST
    shape ``verify_completion._recall_accepts`` reads (``[{"id","reason","blocker","ladder_run"}]``) — the
    reader keys on ``id``+``reason`` and tolerates the extra fields, so this ENRICHES the record without a
    reader change. Returns ``(ok, message)``. Un-gameable guard rails (checked in cost order — cheap
    validations before the disk read):

      1. ``accept_id`` must be ``<type>:<category>``.
      2. ``reason`` must be non-empty (a blank reason is not an accept — the reader drops it anyway).
      3. ``--blocker`` is REQUIRED, from the CLOSED ``_BLOCKER_VOCAB`` — an accept must NAME why the gap is
         unclosable; "we just didn't" is rejected.
      4. the gap must ACTUALLY be flagged by the deterministic engine for THIS engagement (no pre-stamping
         a non-gap).
      5. a ``shallow-clear`` accept REQUIRES ``--ladder-run`` validated against ``escalation.ladder_for`` —
         real technique ids that genuinely ran, recorded separately from the residual blocker.
    """
    if ":" not in accept_id:
        return False, (f"--accept must be '<type>:<category>' (e.g. shallow-clear:sqli); got {accept_id!r}")
    gtype, cat = (p.strip() for p in accept_id.split(":", 1))
    if not gtype or not cat:
        return False, (f"--accept must be '<type>:<category>' (e.g. shallow-clear:sqli); got {accept_id!r}")

    if not (reason and str(reason).strip()):
        return False, "--reason is required and must be non-empty (state why this gap is genuinely unclosable here)"

    if not blockers:
        return False, ("--blocker is required: an accept must name the environmental blocker that made the gap "
                       f"unclosable (closed vocab: {', '.join(sorted(_BLOCKER_VOCAB))}). An accept states "
                       "'couldn't, because X' — never 'tried, trust us'.")
    bad = [b for b in blockers if b not in _BLOCKER_VOCAB]
    if bad:
        return False, (f"unknown --blocker value(s) {bad}; choose from the closed vocab: "
                       f"{', '.join(sorted(_BLOCKER_VOCAB))}")

    res = load_and_audit(eng)
    gaps = res.get("gaps", [])
    match = next((g for g in gaps if g.get("category") == cat and g.get("type") == gtype), None)
    if match is None:
        flagged = sorted({f"{g.get('type')}:{g.get('category')}" for g in gaps})
        return False, (f"the deterministic recall engine does not currently flag {accept_id!r} for this "
                       f"engagement — nothing to accept (currently flagged: {flagged or ['none']}). Re-run the "
                       "class or correct the type:category; an accept cannot pre-stamp a non-gap.")

    if gtype == "shallow-clear":
        valid = _esc.ladder_for(cat)
        if not ladder_run:
            return False, ("--ladder-run is required for a shallow-clear accept: record the escalation "
                           f"technique ids that genuinely ran (from {cat}'s ladder: {', '.join(valid)}). "
                           "An honest clear separates what ran from the residual blocker.")
        bad_l = [t for t in ladder_run if t not in set(valid)]
        if bad_l:
            return False, (f"--ladder-run technique(s) {bad_l} are not in {cat}'s escalation ladder "
                           f"({', '.join(valid)}) — record the REAL technique ids that ran.")

    entry = {"id": accept_id, "reason": str(reason).strip(), "blocker": list(blockers)}
    if ladder_run:
        entry["ladder_run"] = list(ladder_run)

    p = eng / "reviews" / "recall_audit_accepts.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    existing = []
    if p.is_file():
        try:
            cur = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            cur = None
        if isinstance(cur, list):
            existing = [e for e in cur if isinstance(e, dict)]
        elif isinstance(cur, dict):  # migrate the legacy dict shape to the list shape (enrich, don't break)
            for k, v in cur.items():
                r = v if isinstance(v, str) else (v.get("reason") if isinstance(v, dict) else "")
                existing.append({"id": str(k), "reason": r})
    existing = [e for e in existing if e.get("id") != accept_id]  # idempotent: replace a prior accept
    existing.append(entry)
    p.write_text(json.dumps(existing, indent=2) + "\n", encoding="utf-8")
    return True, f"recorded accept {accept_id} (blocker={','.join(blockers)}) -> {p}"


def selftest() -> None:
    mapc = [
        {"id": "xss", "triggers": ["sink:html-reflect", "sink:dom", "param:any"]},
        {"id": "sqli", "triggers": ["param:injectable"]},
        {"id": "ssrf", "triggers": ["param:url-fetching"]},
        {"id": "injection", "triggers": ["sink:template", "sink:command", "param:injectable"]},
        {"id": "secrets", "triggers": []},
    ]

    # 1) shallow-clear: sqli ran, 0 findings, but the ledger says an injectable param routed it,
    #    and the ladder wasn't exhausted -> a HIGH recall gap.
    led = [{"id": "sqli", "status": "attempted", "findings_count": 0,
            "triggers_matched": ["param:injectable"]}]
    r = audit(led, {"param:injectable"}, mapc)
    assert r["summary"]["total"] == 1 and r["gaps"][0]["type"] == "shallow-clear", r
    assert "derive-not-assume" in r["gaps"][0]["suggested_action"]

    # 2) escalation exhausted -> NOT a gap (honest clear-after-escalation).
    full = _esc.ladder_for("sqli")
    r = audit(led, {"param:injectable"}, mapc, escalations={"sqli": full})
    assert r["summary"]["total"] == 0, r

    # 3) low-prior empty (no matching signal) -> NOT a gap.
    led2 = [{"id": "ssrf", "status": "attempted", "findings_count": 0, "triggers_matched": []}]
    assert audit(led2, set(), mapc)["summary"]["total"] == 0

    # 4) skipped-but-signalled: xss skipped, but a DOM sink signal is present -> HIGH gap.
    led3 = [{"id": "xss", "status": "skipped", "reason": "no reflection seen", "findings_count": 0}]
    r = audit(led3, {"sink:dom"}, mapc)
    assert r["gaps"][0]["type"] == "skipped-but-signalled", r

    # 4b) EXPLICIT OPERATOR CI DIFF-SCOPE (C2): the SAME skipped-but-signalled class is DOWN-graded to an
    #     `info` advisory (operator_narrowed) — honest + recorded, NOT a blocking recall gap — when the ledger
    #     was planned from an operator diff-scope. The full recon signal still matches its triggers.
    rn = audit(led3, {"sink:dom"}, mapc, explicit_operator_scope=True,
               baseline_engagement_ref="acme-2026-10")
    g = next(x for x in rn["gaps"] if x["type"] == "skipped-but-signalled")
    assert g["severity"] == "info" and g["operator_narrowed"] is True, rn
    assert "acme-2026-10" in g["detail"] and rn["summary"]["high"] == 0, rn

    # 5) legitimately skipped (no matching signal) with a real reason -> NOT a gap.
    assert audit(led3, set(), mapc)["summary"]["total"] == 0

    # 6) weak skip reason (no signal, terse reason) -> MEDIUM gap.
    led4 = [{"id": "xss", "status": "skipped", "reason": "n/a", "findings_count": 0}]
    r = audit(led4, set(), mapc)
    assert r["gaps"][0]["type"] == "weak-skip-reason" and r["gaps"][0]["severity"] == "medium"

    # 6b) sink-class black-box blindness (fix #4): a server-side-sink class (injection) skipped in a
    #     BLACK-BOX run (no source:available) with no sink signal -> MEDIUM gap (recon can't see the sink).
    led_sink = [{"id": "injection", "status": "skipped",
                 "reason": "no template/command/deserialization sink surfaced", "findings_count": 0}]
    r = audit(led_sink, set(), mapc)
    assert r["gaps"][0]["type"] == "sink-class-skipped-blackbox" and r["gaps"][0]["severity"] == "medium", r
    # WHITE-BOX (source:available present): source-audit could emit the sink signal, so a skip is trustworthy.
    assert audit(led_sink, {"source:available"}, mapc)["summary"]["total"] == 0
    # a non-sink class skipped with a good reason and no signal stays silent (no false positive).
    assert audit([{"id": "ssrf", "status": "skipped", "reason": "no URL-fetching parameter surfaced"}],
                 set(), mapc)["summary"]["total"] == 0

    # 7) pending at close -> HIGH gap; a found class -> no gap; ranking puts high first.
    led5 = [{"id": "sqli", "status": "pending"},
            {"id": "xss", "status": "attempted", "findings_count": 3, "triggers_matched": ["sink:dom"]},
            {"id": "secrets", "status": "skipped", "reason": "x"}]
    r = audit(led5, set(), mapc)
    types = {g["type"] for g in r["gaps"]}
    assert "pending-at-close" in types
    assert all(g["category"] != "xss" for g in r["gaps"]), "a class with findings is not a gap"
    assert r["gaps"][0]["severity"] == "high"

    # 7c) REFUSAL / safeguard-kill: a class the orchestrator dispatched but the model refused (reason
    #     `refused: ...`, or a truthy `refused` field) never ran -> a HIGH RECOVERABLE `refused-not-run` gap,
    #     reported as ITSELF (same empty-on-signalled shape that would otherwise be a shallow-clear), and
    #     distinct from the `transport:` / `needs-enablement:` reasons.
    led_ref = [{"id": "sqli", "status": "attempted", "findings_count": 0,
                "triggers_matched": ["param:injectable"], "reason": "refused: opus safeguard killed the subagent"}]
    r = audit(led_ref, {"param:injectable"}, mapc)
    assert r["summary"]["total"] == 1 and r["gaps"][0]["type"] == "refused-not-run", r
    assert r["gaps"][0]["severity"] == "high" and "re-dispatch" in r["gaps"][0]["suggested_action"], r
    assert audit([{"id": "sqli", "status": "attempted", "findings_count": 0,
                   "triggers_matched": ["param:injectable"], "refused": True}],
                 {"param:injectable"}, mapc)["gaps"][0]["type"] == "refused-not-run"
    # a `needs-enablement:` reason is NOT a refusal (distinct convention) -> stays a shallow-clear, not this.
    assert not any(g["type"] == "refused-not-run" for g in
                   audit([{"id": "sqli", "status": "attempted", "findings_count": 0,
                           "triggers_matched": ["param:injectable"], "reason": "needs-enablement: 2nd identity"}],
                         {"param:injectable"}, mapc)["gaps"])

    # 7b) blocked branch (QW1): a recon-signalled `blocked` FAMILY is a blocked-unverified HIGH gap when it
    #     neither enumerates the blocked legs nor shows detection ran — the near-missed-P1 `auth` mask.
    mapc_fam = mapc + [{"id": "auth", "triggers": ["flow:auth"], "pattern": "family",
                        "agents": ["auth-bypass", "jwt", "oauth"]}]
    led_b = [{"id": "auth", "status": "blocked", "reason": "session expired",
              "triggers_matched": ["flow:auth"]}]
    r = audit(led_b, {"flow:auth"}, mapc_fam)
    assert r["gaps"][0]["type"] == "blocked-unverified" and r["gaps"][0]["severity"] == "high", r
    # an HONEST block — names the blocked leg (oauth) AND records detection ran on the rest — is NOT a gap.
    led_ok = [{"id": "auth", "status": "blocked", "triggers_matched": ["flow:auth"],
               "blocked_subsurfaces": ["oauth"], "attempts": 32,
               "reason": "oauth leg OOS; jwt + auth-bypass forge-battery ran, all rejected"}]
    assert audit(led_ok, {"flow:auth"}, mapc_fam)["summary"]["total"] == 0, audit(led_ok, {"flow:auth"}, mapc_fam)
    # a blocked class with NO recorded trigger and NO matching signal (low-prior) is silent
    # (conservative — a block that recon never flagged as a real surface is no false positive).
    led_lp = [{"id": "auth", "status": "blocked", "reason": "x"}]
    assert audit(led_lp, set(), mapc_fam)["summary"]["total"] == 0

    # 7c) leg-uncovered (roadmap L-A): a high-prior family marked `attempted` with an UNTESTED leg is a
    #     recall gap — a family status can't mask an untested in-scope leg (the near-missed-P1 generalized
    #     past the blocked case).
    led_lu = [{"id": "auth", "status": "attempted", "findings_count": 1, "triggers_matched": ["flow:auth"],
               "subsurfaces": [{"agent": "auth-bypass", "status": "attempted"},
                               {"agent": "jwt", "status": "attempted"},
                               {"agent": "oauth", "status": "pending"}]}]
    r = audit(led_lu, {"flow:auth"}, mapc_fam)
    g = next(x for x in r["gaps"] if x["type"] == "leg-uncovered")
    assert g["category"] == "auth" and g["severity"] == "high" and "oauth" in g["detail"], r
    # every leg tested -> cleared.
    led_ok2 = [{"id": "auth", "status": "attempted", "findings_count": 1, "triggers_matched": ["flow:auth"],
                "subsurfaces": [{"agent": a, "status": "attempted"} for a in ("auth-bypass", "jwt", "oauth")]}]
    assert not any(x["type"] == "leg-uncovered" for x in audit(led_ok2, {"flow:auth"}, mapc_fam)["gaps"])
    # the surface-ledger cross-check CLEARS a lagging leg: oauth tested there -> no leg-uncovered gap.
    assert not any(x["type"] == "leg-uncovered"
                   for x in audit(led_lu, {"flow:auth"}, mapc_fam, tested_subsurfaces={"oauth"})["gaps"])
    # a family with NO per-leg detail (uniform) stays silent — backward compatible.
    led_uni = [{"id": "auth", "status": "attempted", "findings_count": 2, "triggers_matched": ["flow:auth"]}]
    assert not any(x["type"] == "leg-uncovered" for x in audit(led_uni, {"flow:auth"}, mapc_fam)["gaps"])

    # 8) honest-accept writer refusals that fire BEFORE any disk read (un-gameable guard rails):
    ok, msg = write_accept(Path("."), "sqli", blockers=["opaque-session"], ladder_run=[], reason="r")
    assert not ok and "<type>:<category>" in msg, msg                 # bad id shape
    ok, msg = write_accept(Path("."), "shallow-clear:sqli", blockers=[], ladder_run=[], reason="r")
    assert not ok and "--blocker is required" in msg, msg             # no named blocker
    ok, msg = write_accept(Path("."), "shallow-clear:sqli", blockers=["totally-made-up"],
                           ladder_run=[], reason="r")
    assert not ok and "unknown --blocker" in msg, msg                 # blocker off the closed vocab
    ok, msg = write_accept(Path("."), "shallow-clear:sqli", blockers=["opaque-session"],
                           ladder_run=[], reason="   ")
    assert not ok and "--reason is required" in msg, msg              # blank reason

    # 9) RECON-DEPTH floor (black-box discovery-completeness): a live host with every rung run (ARTIFACT-bound
    #    — a numeric result count or a resolving evidence file) or explicitly blocked/skipped is MAPPED; a
    #    shallow/absent declaration, or a rung that merely self-asserts in free text, is INCOMPLETE recon.
    #    R3: a bare `ran:true` + free-text `evidence` no longer satisfies — only a numeric result count or a
    #    resolving artifact does. The PURE path (no eng) proves it via the numeric-count channel.
    full_rungs = {r: {"ran": True, "count": 12} for r in RECON_RUNGS}
    rd_ok = {"hosts": [{"host": "app.example.com", "rungs": full_rungs}]}
    assert recon_depth_gaps(["app.example.com"], rd_ok) == [], recon_depth_gaps(["app.example.com"], rd_ok)
    # a result count of 0 is an honest "ran, found nothing" and still satisfies.
    rd_zero = {"hosts": [{"host": "app.example.com", "rungs": {r: {"ran": True, "count": 0} for r in RECON_RUNGS}}]}
    assert recon_depth_gaps(["app.example.com"], rd_zero) == [], recon_depth_gaps(["app.example.com"], rd_zero)
    # R3 CORE: `ran:true` with a FREE-TEXT evidence string and NO count / NO resolving file is NOT enough
    # (the self-attested free-text "evidence: ran the brute-force" shallow clear this floor now catches).
    free_text = {"hosts": [{"host": "ft.example.com", "rungs": {r: {"ran": True, "evidence": "ran the brute-force"}
                                                                for r in RECON_RUNGS}}]}
    gft = recon_depth_gaps(["ft.example.com"], free_text)
    assert gft and gft[0]["type"] == "recon-depth-incomplete", gft
    # R3: evidence that RESOLVES to a real non-empty artifact under eng DOES satisfy (the artifact-bound path).
    import tempfile as _tf
    with _tf.TemporaryDirectory() as _rd:
        _reng = Path(_rd)
        (_reng / "content-discovery").mkdir(parents=True)
        for _r in RECON_RUNGS:
            (_reng / "content-discovery" / f"{_r}.txt").write_text("hit1\nhit2\n", encoding="utf-8")
        art_ok = {"hosts": [{"host": "art.example.com", "rungs": {
            _r: {"ran": True, "evidence": f"content-discovery/{_r}.txt"} for _r in RECON_RUNGS}}]}
        assert recon_depth_gaps(["art.example.com"], art_ok, eng=_reng) == [], \
            recon_depth_gaps(["art.example.com"], art_ok, eng=_reng)
        # the SAME free-text declaration still fails even with eng (the string is not a resolvable path).
        assert recon_depth_gaps(["ft.example.com"], free_text, eng=_reng), "free-text evidence must not resolve"
    # no live hosts -> nothing to map (silent).
    assert recon_depth_gaps([], rd_ok) == []
    # a live host with NO declaration -> an incomplete-recon gap.
    g = recon_depth_gaps(["app.example.com"], {"hosts": []})
    assert len(g) == 1 and g[0]["type"] == "recon-depth-incomplete" and g[0]["severity"] == "high", g
    assert "NO content-discovery recon-depth declaration" in g[0]["detail"]
    # a crawl-only pass (dir-brute never ran, no blocker) -> incomplete, names the missing rung.
    shallow = {"hosts": [{"host": "app.example.com", "rungs": {
        **{r: {"ran": True, "count": 3} for r in RECON_RUNGS if r != "dir_file_bruteforce"},
        "dir_file_bruteforce": {"ran": False}}}]}
    g2 = recon_depth_gaps(["app.example.com"], shallow)
    assert g2 and g2[0]["type"] == "recon-depth-incomplete" and "dir_file_bruteforce" in g2[0]["detail"], g2
    # `ran:true` with NO count and NO resolving evidence is NOT enough (the shallow assertion this floor catches).
    no_ev = {"hosts": [{"host": "h", "rungs": {**{r: {"ran": True, "count": 3} for r in RECON_RUNGS},
                                               "param_mining": {"ran": True}}}]}
    assert any("param_mining" in x["detail"] for x in recon_depth_gaps(["h"], no_ev)), recon_depth_gaps(["h"], no_ev)
    # an explicit per-rung blocker/skip SATISFIES it (an honest "couldn't, because X").
    blocked = {"hosts": [{"host": "h", "rungs": {
        **{r: {"ran": True, "count": 3} for r in RECON_RUNGS},
        "dir_file_bruteforce": {"blocked": "WAF blocked 100% of brute-force requests"}}}]}
    assert recon_depth_gaps(["h"], blocked) == [], recon_depth_gaps(["h"], blocked)
    # method-matrix rung: a full map that never enumerated HTTP methods is INCOMPLETE recon (a GET-only
    # map misses POST/PUT/DELETE handlers that feed BOLA/BFLA/forbidden-bypass) -> names method_matrix.
    no_method = {"hosts": [{"host": "h", "rungs": {
        r: {"ran": True, "count": 3} for r in RECON_RUNGS if r != "method_matrix"}}]}
    gm = recon_depth_gaps(["h"], no_method)
    assert gm and gm[0]["type"] == "recon-depth-incomplete" and "method_matrix" in gm[0]["detail"], gm
    # a declared method enumeration (or an explicit blocker) SATISFIES the method rung.
    with_method = {"hosts": [{"host": "h", "rungs": {
        **{r: {"ran": True, "count": 3} for r in RECON_RUNGS},
        "method_matrix": {"ran": True, "count": 6}}}]}
    assert recon_depth_gaps(["h"], with_method) == [], recon_depth_gaps(["h"], with_method)
    # host-name normalization: a URL / host:port in the live list matches a bare-host declaration.
    assert recon_depth_gaps(["https://app.example.com:443/app"], rd_ok) == []
    # None declaration with a live host -> gap (the no-recon_depth-file case).
    assert len(recon_depth_gaps(["app.example.com"], None)) == 1

    # 10) AUTHED-SURFACE gate (deliver #2): with identities, the authed rungs become required per host.
    #     base 5 rungs all satisfied but NO authed rungs -> an authed-surface-unmapped gap (high).
    g_auth = recon_depth_gaps(["app.example.com"], rd_ok, identities=["low-user", "admin"])
    assert len(g_auth) == 1 and g_auth[0]["type"] == "authed-surface-unmapped", g_auth
    assert g_auth[0]["severity"] == "high" and "AUTHED surface is UNMAPPED" in g_auth[0]["detail"]
    assert "authenticated_crawl" in g_auth[0]["detail"] and "state_flow_map" in g_auth[0]["detail"]
    # with NO identity the authed rungs are not required -> the same base-complete declaration is clean.
    assert recon_depth_gaps(["app.example.com"], rd_ok, identities=[]) == []
    assert recon_depth_gaps(["app.example.com"], rd_ok) == []          # back-compat: no identities arg
    # an authed rung that RAN (with a result count), or recorded an explicit blocker, satisfies it.
    full_authed = {"hosts": [{"host": "app.example.com", "rungs": {
        **{r: {"ran": True, "count": 5} for r in RECON_RUNGS},
        "authenticated_crawl": {"ran": True, "count": 42},
        "state_flow_map": {"blocked": "checkout needs a payment method not provisionable in-scope"}}}]}
    assert recon_depth_gaps(["app.example.com"], full_authed, identities=["low-user"]) == [], \
        recon_depth_gaps(["app.example.com"], full_authed, identities=["low-user"])
    # identities + NO declaration at all -> one recon-depth-incomplete gap whose want-list names the authed rungs.
    g_none = recon_depth_gaps(["app.example.com"], {"hosts": []}, identities=["low-user"])
    assert len(g_none) == 1 and g_none[0]["type"] == "recon-depth-incomplete"
    assert "authenticated_crawl" in g_none[0]["suggested_action"], g_none

    # 11) OBJECTIVES axis (T2.1): a declared objective answered by no mapped accepted finding and no
    #     receipt-backed answer is an objective-unresolved gap; a mapped accepted finding / a receipt-backed
    #     id in resolved_ids clears it. PURE (resolution inputs injected).
    objs = [{"id": "OBJ-1", "question": "unauth account takeover?", "maps_to": ["idor", "auth-bypass"]},
            {"id": "OBJ-2", "question": "PII reachable?"}]
    # nothing resolved -> both unresolved, high.
    g = objective_gaps(objs, set())
    assert len(g) == 2 and all(x["type"] == "objective-unresolved" and x["severity"] == "high" for x in g), g
    assert g[0]["category"] == "objectives"
    # a resolved id is cleared -> only OBJ-2 remains.
    g1 = objective_gaps(objs, {"OBJ-1"})
    assert len(g1) == 1 and "OBJ-2" in g1[0]["detail"], g1
    assert len(objective_gaps(objs, {"OBJ-1", "OBJ-2"})) == 0
    # maps_to matches an accepted finding's class token (producing skill) -> resolved-by-finding.
    acc = [{"id": "RS-2026-010", "_rs_source_skill": "idor",
            "category": {"cwe": "CWE-639"}}]
    assert objective_resolved_by_findings(objs[0], acc) is True
    # a finding objective_ref cites the objective directly -> resolved (even without maps_to).
    acc2 = [{"id": "RS-2026-011", "objective_ref": ["OBJ-2"], "category": {"owasp": "A01"}}]
    assert objective_resolved_by_findings(objs[1], acc2) is True
    # no maps_to and no objective_ref match -> not resolved.
    assert objective_resolved_by_findings(objs[1], acc) is False
    # objective_ref accepts a bare string too.
    assert objective_resolved_by_findings({"id": "OBJ-9"}, [{"objective_ref": "OBJ-9"}]) is True
    # maps_to matches a category CWE token.
    assert objective_resolved_by_findings({"id": "O", "maps_to": ["CWE-639"]}, acc) is True
    # no objectives -> no gaps (byte-identical to before).
    assert objective_gaps([], set()) == []

    # 12) CROWN-JEWEL depth lens (V9): a class reaching a crown-jewel/sensitive asset that cleared without
    #     full-depth hunting is a `crown-jewel-shallow` HIGH gap. PURE (crown-jewel classes injected).
    cj_led = [{"id": "sqli", "status": "attempted", "findings_count": 0,
               "triggers_matched": ["param:injectable"]}]
    # (a) empty + ladder unexhausted on a crown-jewel class -> one crown-jewel-shallow gap.
    g = crown_jewel_gaps(cj_led, {"sqli": _vr.CROWN_JEWEL}, {"param:injectable"}, mapc)
    assert len(g) == 1 and g[0]["type"] == "crown-jewel-shallow" and g[0]["severity"] == "high", g
    assert g[0]["category"] == "sqli" and "crown-jewel" in g[0]["detail"], g
    # a SENSITIVE-tier class fires the same empty+unexhausted branch.
    gs = crown_jewel_gaps(cj_led, {"sqli": _vr.SENSITIVE}, {"param:injectable"}, mapc)
    assert len(gs) == 1 and gs[0]["type"] == "crown-jewel-shallow" and "sensitive" in gs[0]["detail"], gs
    # exhausted ladder on the crown-jewel class -> NOT a gap (deeply-hunted).
    assert crown_jewel_gaps(cj_led, {"sqli": _vr.CROWN_JEWEL}, {"param:injectable"}, mapc,
                            escalations={"sqli": _esc.ladder_for("sqli")}) == []
    # a class NOT reaching a crown jewel -> no crown-jewel gap (the ordinary shallow-clear still fires in audit).
    assert crown_jewel_gaps(cj_led, {}, {"param:injectable"}, mapc) == []
    assert crown_jewel_gaps(cj_led, {"xss": _vr.CROWN_JEWEL}, {"param:injectable"}, mapc) == []
    assert audit(cj_led, {"param:injectable"}, mapc)["gaps"][0]["type"] == "shallow-clear"  # unchanged
    # (b) a crown-jewel class hunted at a recorded depth-budget BELOW `deep` is a gap (even with findings);
    #     a `deep` budget, or an ABSENT budget (UNKNOWN = NEUTRAL), fires nothing on the depth branch.
    depth_led = [{"id": "idor", "status": "attempted", "findings_count": 2,
                  "triggers_matched": ["flow:auth"], "depth_budget": "standard"}]
    gd = crown_jewel_gaps(depth_led, {"idor": _vr.CROWN_JEWEL}, {"flow:auth"}, mapc)
    assert len(gd) == 1 and gd[0]["type"] == "crown-jewel-shallow" and "below 'deep'" in gd[0]["detail"], gd
    assert crown_jewel_gaps([{"id": "idor", "status": "attempted", "findings_count": 2,
                              "depth_budget": "deep"}], {"idor": _vr.CROWN_JEWEL}, set(), mapc) == []
    assert crown_jewel_gaps([{"id": "idor", "status": "attempted", "findings_count": 2}],
                            {"idor": _vr.CROWN_JEWEL}, set(), mapc) == []  # absent depth = neutral
    # the depth branch is crown-jewel-only (a SENSITIVE class at a shallow budget with findings is not flagged).
    assert crown_jewel_gaps(depth_led, {"idor": _vr.SENSITIVE}, set(), mapc) == []

    # 13) crown-jewel fold in load_and_audit: a surface element tagged asset_value crown-jewel, consumed by a
    #     ledger class that cleared shallow -> a folded crown-jewel-shallow gap; no target_model ⇒ byte-identical.
    import tempfile as _tf2
    with _tf2.TemporaryDirectory() as _cjd:
        _eng = Path(_cjd)
        (_eng / "coverage_ledger.json").write_text(json.dumps({"categories": [
            {"id": "sqli", "status": "attempted", "findings_count": 0,
             "triggers_matched": ["param:injectable"]}]}), encoding="utf-8")
        base = load_and_audit(_eng)
        assert not any(x["type"] == "crown-jewel-shallow" for x in base["gaps"]), base  # no value model yet
        (_eng / "surface_ledger.json").write_text(json.dumps({"surfaces": [
            {"id": "param:q", "kind": "param", "value": "id@/account", "status": "tested",
             "consumed_by": ["sqli"], "asset_value": {"tier": "crown-jewel", "score": 90}}]}), encoding="utf-8")
        folded = load_and_audit(_eng)
        assert any(x["type"] == "crown-jewel-shallow" and x["category"] == "sqli" for x in folded["gaps"]), folded
        assert folded["summary"]["by_type"].get("crown-jewel-shallow") == 1, folded["summary"]
        # an honest accept routes through the SAME writer as every other gap (a named blocker, no ladder).
        ok, _m = write_accept(_eng, "crown-jewel-shallow:sqli", blockers=["opaque-session"], ladder_run=[],
                              reason="unseeded test data on the crown-jewel store; nothing to extract")
        assert ok, _m

    # 14) SOURCE-PROVENANCE floor (G1): per-source OSINT + host-discovery execution provenance. Reuses the
    #     recon-depth `_rung_satisfied` semantics verbatim (a `ran:true` source satisfies only with a numeric
    #     result_count / resolving artifact; a blocker/skip reason also satisfies).
    full_osint = {s: {"ran": True, "result_count": 7} for s in OSINT_SOURCES}
    full_hd = {"subdomain_enum": {"ran": True, "result_count": 9,
                                  "args_fingerprint": {"wordlist_size": 100000, "resolver_count": 50}},
               "dns_resolve": {"ran": True, "result_count": 9},
               "http_probe": {"ran": True, "result_count": 6},
               "port_scan": {"ran": True, "result_count": 4}}
    assert source_provenance_gaps(full_osint, full_hd) == [], source_provenance_gaps(full_osint, full_hd)
    # (a) suspicious-empty-source: a subdomain-discovery source found 0 on a REGISTERED apex -> HIGH gap.
    empty_ct = {**full_osint, "ct_transparency": {"ran": True, "result_count": 0}}
    g = source_provenance_gaps(empty_ct, full_hd)
    assert len(g) == 1 and g[0]["type"] == "suspicious-empty-source" and g[0]["severity"] == "high", g
    assert g[0]["category"] == "ct_transparency" and g[0]["feeder"] == "osint", g
    # NOT suspicious when the apex is unregistered (nothing to find), or when a blocker is recorded.
    assert source_provenance_gaps(empty_ct, full_hd, apex_registered=False) == []
    blk_ct = {**full_osint, "ct_transparency": {"ran": True, "result_count": 0, "blocker": "crt.sh 502 all retries"}}
    assert source_provenance_gaps(blk_ct, full_hd) == []
    # (b) brute-force-unverified: subdomain_enum ran with no wordlist / no resolver fan-out -> HIGH gap.
    nofp = {**full_hd, "subdomain_enum": {"ran": True, "result_count": 3}}
    gb = source_provenance_gaps(full_osint, nofp)
    assert len(gb) == 1 and gb[0]["type"] == "brute-force-unverified" and gb[0]["category"] == "subdomain_enum", gb
    # a wordlist but no resolver fan-out still fails; both present passes.
    half = {**full_hd, "subdomain_enum": {"ran": True, "result_count": 3,
                                          "args_fingerprint": {"wordlist_size": 100000}}}
    assert any(x["type"] == "brute-force-unverified" for x in source_provenance_gaps(full_osint, half))
    # (c) source-tool-degraded: the source's tool is degraded (per tooling.json) with no fallback / no blocker.
    deg = {**full_hd, "http_probe": {"ran": True, "result_count": 0, "tool": "httpx"}}
    gd = source_provenance_gaps(full_osint, deg, degraded_tools={"httpx"})
    assert len(gd) == 1 and gd[0]["type"] == "source-tool-degraded" and gd[0]["category"] == "http_probe", gd
    # a degraded tool WITH a positive fallback result, or a blocker, is NOT a degraded gap.
    deg_ok = {**full_hd, "http_probe": {"ran": True, "result_count": 5, "tool": "httpx"}}
    assert not any(x["type"] == "source-tool-degraded" for x in
                   source_provenance_gaps(full_osint, deg_ok, degraded_tools={"httpx"}))
    # an UNDECLARED source -> recon-source-incomplete; a bare `ran:true` + free-text evidence does NOT satisfy.
    assert any(x["type"] == "recon-source-incomplete" and x["category"] == "passive_dns"
               for x in source_provenance_gaps({k: v for k, v in full_osint.items() if k != "passive_dns"}, full_hd))
    free = {**full_osint, "leaks_dork": {"ran": True, "evidence": "ran the dork search"}}
    assert any(x["type"] == "recon-source-incomplete" and x["category"] == "leaks_dork"
               for x in source_provenance_gaps(free, full_hd))
    # NO declaration at all -> every required source is `recon-source-incomplete` (symmetric to recon-depth's
    # "a live host with no declaration is incomplete"); the ENGAGEMENT loader decides WHEN to arm this.
    gall = source_provenance_gaps({}, {})
    assert len(gall) == len(OSINT_SOURCES) + len(HOSTDISC_SOURCES), gall
    assert all(x["type"] == "recon-source-incomplete" for x in gall), gall

    # 15) CROSS-FEEDER SUBDOMAIN reconciliation (G2): every enumerated subdomain lands in exactly one bucket.
    enum = ["a.acme.com", "b.acme.com", "c.acme.com", "legacy.acme.com"]
    live = ["https://a.acme.com", "b.acme.com:443"]
    oos = ["c.acme.com"]
    gs = subdomain_reconciliation_gaps(enum, live, oos)
    assert len(gs) == 1 and gs[0]["type"] == "subdomain-unaccounted", gs
    assert "legacy.acme.com" in gs[0]["detail"] and gs[0]["severity"] == "high", gs
    # a recorded non-live reason (routed back as a follow-up) accounts for it -> cleared.
    assert subdomain_reconciliation_gaps(enum, live, oos,
            non_live_reasons={"legacy.acme.com": "non-resolving; routed back to host-discovery for a probe"}) == []
    # every enumerated subdomain bucketed (live/oos) -> no gap; nothing enumerated -> no gap.
    assert subdomain_reconciliation_gaps(["a.acme.com", "c.acme.com"], live, oos) == []
    assert subdomain_reconciliation_gaps([], live, oos) == []
    # tolerant of dict-shaped enumerated / out_of_scope entries.
    assert subdomain_reconciliation_gaps([{"host": "x.acme.com"}], [], [{"host": "x.acme.com", "reason": "3rd-party"}]) == []

    print("recall_audit selftest: OK")


def main(argv=None) -> int:
    import argparse
    ap = argparse.ArgumentParser(
        description="Redstrike recall-audit — the 'what did we miss?' altitude, and the honest-accept writer.")
    ap.add_argument("engagement", nargs="?", help="engagement dir to audit (dump ranked recall gaps as JSON)")
    ap.add_argument("--selftest", action="store_true", help="run the module selftest")
    ap.add_argument("--accept", metavar="TYPE:CATEGORY",
                    help="record an honest accept for a genuinely-unclosable recall gap (the first-choice "
                         "honest close); requires --engagement, --blocker and --reason")
    ap.add_argument("--engagement", dest="engagement_opt", help="engagement dir (used with --accept)")
    ap.add_argument("--blocker", help="comma-separated environmental blocker(s) from the closed vocab "
                                      "(REQUIRED with --accept)")
    ap.add_argument("--ladder-run", dest="ladder_run",
                    help="comma-separated escalation technique ids that genuinely ran "
                         "(REQUIRED for a shallow-clear accept)")
    ap.add_argument("--reason", help="why this gap is genuinely unclosable here (REQUIRED with --accept)")
    args = ap.parse_args(argv)

    if args.selftest:
        selftest()
        return 0
    if args.accept:
        eng = Path(args.engagement_opt or args.engagement or ".")
        if not eng.is_dir():
            ap.error(f"engagement dir not found: {eng}")
        ok, msg = write_accept(eng, args.accept.strip(), blockers=_parse_csv(args.blocker),
                               ladder_run=_parse_csv(args.ladder_run), reason=args.reason or "")
        print(msg)
        return 0 if ok else 2
    if args.engagement:
        print(json.dumps(load_and_audit(Path(args.engagement)), indent=2))
        return 0
    print(__doc__)
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main())
