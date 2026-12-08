#!/usr/bin/env python3
"""value_rank.py -- the deterministic per-ASSET VALUE scorer (the target-value / HVT axis).

WHY THIS EXISTS:
  Redstrike ranks the hunt by STRUCTURE — surface breadth, version-matched CVEs, a per-CLASS severity
  ceiling — but has no notion of per-ASSET VALUE: does this element move money, return PII, or guard the
  admin boundary? The crown-jewel concept has consumers (estate-plan objectives, the strategist `focus`
  steer, host-plan, reporting) but no PRODUCER derived from recon. This module is that producer's scoring
  core: a 0-100 value score from four INDEPENDENT components, each with a NAMED, documented weight that
  sums to 100, mapped to an ordinal tier band. scripts/target_model.py calls `score()` to tag each
  crown-jewel; the strategist reads the resulting scores as a ranking input.

  IRON INVARIANT — VALUE IS ORDER + DEPTH ONLY. A value score may make the strategist hunt a class SOONER
  and justify a DEEPER depth-budget. It can NEVER mark a class skipped, write any ledger (coverage.py is
  the sole ledger owner), or lower the deterministic recall floor. A low-value asset keeps its rank but
  stays ROUTED and owes the FULL escalation ladder. A bad/empty value model only wastes ordering budget —
  it can never cause a silent miss. Recall-safety comes from the FLOOR, not from this score. Consequently
  `rank()` ORDERS, it never DROPS: every input record comes back, just reordered.

  UNKNOWN IS NEUTRAL, NOT HIGH. An absent/unknown data-sensitivity contributes the NEUTRAL (0) amount, not
  the maximum — an unknown asset lands in the `standard` band, never auto-promoted to crown-jewel. Value
  recall-safety is the floor's job, so there is no incentive to treat an unknown as high here.

COMPONENTS (each independent; the weights are NAMED constants, summing to 100):

  data_sensitivity     (40)  what CLASS of data the asset holds/returns. none=0 · low=10 ·
                             {pii,financial,health,proprietary}=30 · {pci,phi,credential,secret,gov-id}=40.
                             A list of data-classes scores as the MAX over the list. Unknown/absent = 0
                             (NEUTRAL — never auto-high).
  trust_boundary       (25)  which boundary the asset sits on. {payment,privilege,tenant,auth}=25 ·
                             network=15 · none/unknown=0.
  reachability         (20)  who can reach it. internet-unauth=20 · authed=12 · unknown=10 (recall-safe
                             mid) · internal-only=5. Absent = unknown = 10.
  exploitability_prior (15)  a coarse prior on how exercisable the surface is. high=15 · unknown=12
                             (recall-safe mid-high) · low=5. Absent = unknown = 12. `program_prior()`
                             derives an ORDER-only default for this component from the neutral program_tier
                             band (flagship->high, else neutral) — it adds NO weight; the sum stays 100.

  Total 0-100. Tier bands: crown-jewel >=70 · sensitive 45-69 · standard 20-44 · low <20.

Stdlib only. Pure + deterministic (no network, no I/O in the scoring path) so it is unit-testable and the
band decision is reproducible. References no external source/tool/dataset. Mirrors the shape/CLI of
scripts/cve_prioritize.py (argparse, `--rank`, `--selftest`, pure "orders never drops") and
scripts/evidence_score.py (NAMED weights->100, bands, `--aggregate`, derived-vs-asserted provenance).

CLI:
    python scripts/value_rank.py --rank assets.json          # rank a JSON list of asset records
    python scripts/value_rank.py --rank assets.json --json   # emit the ranked list as JSON
    python scripts/value_rank.py --aggregate assets.json      # measured value numbers over the set
    python scripts/value_rank.py --selftest

`assets.json` = a JSON list of records: {id, data_sensitivity?, reachability?, exploitability_prior?,
trust_boundary?, data_classes?, provenance?}. Every field is OPTIONAL (absent => neutral/unknown).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# --- NAMED weights (the per-component caps; sum to 100) ----------------------
W_DATA_SENSITIVITY = 40
W_TRUST_BOUNDARY = 25
W_REACHABILITY = 20
W_EXPLOITABILITY_PRIOR = 15
_WEIGHT_TOTAL = (W_DATA_SENSITIVITY + W_TRUST_BOUNDARY + W_REACHABILITY + W_EXPLOITABILITY_PRIOR)
assert _WEIGHT_TOTAL == 100, f"value-rank weights must sum to 100, got {_WEIGHT_TOTAL}"

# --- NAMED tier bands (ordinal value) ----------------------------------------
TIER_CROWN = 70     # score >= TIER_CROWN      -> crown-jewel
TIER_SENSITIVE = 45  # TIER_SENSITIVE..69       -> sensitive
TIER_STANDARD = 20   # TIER_STANDARD..44        -> standard  (also the NEUTRAL/unknown landing band)
# score < TIER_STANDARD -> low
CROWN_JEWEL = "crown-jewel"
SENSITIVE = "sensitive"
STANDARD = "standard"
LOW = "low"
TIERS = (CROWN_JEWEL, SENSITIVE, STANDARD, LOW)

# --- data-sensitivity lexicon (the 9 neutral data-class tokens + none/low) ----
# none/low are abstract levels; the rest are the shared data_classes vocabulary. gov-id (government id:
# SSN/passport-grade) scores with the top band; proprietary (business-confidential) with the mid band.
# An UNKNOWN token (or absent) resolves to 0 — NEUTRAL, deliberately NOT the maximum.
_SENSITIVITY_POINTS = {
    "none": 0,
    "low": 10,
    "pii": 30, "financial": 30, "health": 30, "proprietary": 30,
    "pci": 40, "phi": 40, "credential": 40, "secret": 40, "gov-id": 40,
}
_DATA_CLASS_TOKENS = ("pii", "pci", "phi", "credential", "secret", "financial", "health", "gov-id", "proprietary")

# --- trust-boundary lexicon --------------------------------------------------
_TRUST_BOUNDARY_POINTS = {
    "payment": 25, "privilege": 25, "tenant": 25, "auth": 25,
    "network": 15,
    "none": 0, "unknown": 0, "": 0,
}

# --- reachability lexicon (absent/unknown => recall-safe mid) -----------------
_REACHABILITY_POINTS = {
    "internet-unauth": 20, "internet": 20, "unauth": 20, "public": 20,
    "authed": 12, "authenticated": 12,
    "unknown": 10, "": 10,
    "internal-only": 5, "internal": 5,
}
_REACHABILITY_DEFAULT = 10  # absent/unrecognized -> unknown (recall-safe mid)

# --- exploitability-prior lexicon (absent/unknown => recall-safe mid-high) ----
_EXPLOITABILITY_POINTS = {
    "high": 15,
    "unknown": 12, "": 12,
    "low": 5,
}
_EXPLOITABILITY_DEFAULT = 12  # absent/unrecognized -> unknown (recall-safe mid-high)

# --- program-tier ordinal band (a NEUTRAL reward/maturity ordinal — NOT a weight component) ----------
# program_tier is a coarse, SOURCE-AGNOSTIC ordinal reward/maturity band: a flagship program (mature,
# high reward posture) warrants hunting its assets harder/sooner; standard/emerging/unknown are neutral.
# It is derived WITHOUT any dollar figure or platform name (the bug-bounty skill derives it from the
# program's own stated reward/maturity posture). It is ORDER-ONLY: it maps to a coarse exploitability_prior
# DEFAULT that flows through the EXISTING 15-pt `exploitability_prior` component — it is NOT its own weight
# and does NOT touch the weights-sum-to-100 invariant. UNKNOWN/absent/garbage => NEUTRAL (never auto-high).
PROGRAM_FLAGSHIP = "flagship"
PROGRAM_STANDARD = "standard"
PROGRAM_EMERGING = "emerging"
PROGRAM_UNKNOWN = "unknown"
PROGRAM_TIERS = (PROGRAM_FLAGSHIP, PROGRAM_STANDARD, PROGRAM_EMERGING, PROGRAM_UNKNOWN)

_PROVENANCE = ("derived", "operator-asserted")


def _norm(v) -> str:
    return str(v).strip().lower() if v is not None else ""


def _sensitivity(v) -> tuple:
    """(points<=cap, label). Accepts None, a single token, or a LIST of data-class tokens (scores as the
    MAX over the list). Unknown/absent => 0 (NEUTRAL — never auto-high)."""
    if v is None:
        return 0, "unknown"
    if isinstance(v, (list, tuple, set)):
        best, label = 0, "none"
        for x in v:
            p, lbl = _sensitivity(x)
            if p > best:
                best, label = p, lbl
        return min(best, W_DATA_SENSITIVITY), label
    key = _norm(v)
    if key in _SENSITIVITY_POINTS:
        return min(_SENSITIVITY_POINTS[key], W_DATA_SENSITIVITY), key
    return 0, "unknown"  # unrecognized token -> neutral, NOT high


def _trust_boundary(v) -> tuple:
    """(points<=cap, label). A list scores as the MAX over its boundaries. Unknown/absent => 0."""
    if v is None:
        return 0, "none"
    if isinstance(v, (list, tuple, set)):
        best, label = 0, "none"
        for x in v:
            p, lbl = _trust_boundary(x)
            if p > best:
                best, label = p, lbl
        return min(best, W_TRUST_BOUNDARY), label
    key = _norm(v)
    pts = _TRUST_BOUNDARY_POINTS.get(key)
    if pts is None:
        return 0, "none"
    return min(pts, W_TRUST_BOUNDARY), (key or "none")


def _reachability(v) -> tuple:
    """(points<=cap, label). Absent/unrecognized => unknown (10, recall-safe mid)."""
    key = _norm(v)
    pts = _REACHABILITY_POINTS.get(key, _REACHABILITY_DEFAULT)
    return min(pts, W_REACHABILITY), (key or "unknown")


def _exploitability(v) -> tuple:
    """(points<=cap, label). Absent/unrecognized => unknown (12, recall-safe mid-high)."""
    key = _norm(v)
    pts = _EXPLOITABILITY_POINTS.get(key, _EXPLOITABILITY_DEFAULT)
    return min(pts, W_EXPLOITABILITY_PRIOR), (key or "unknown")


def program_prior(program_tier) -> str:
    """Coarse ORDER-ONLY exploitability prior derived from the neutral `program_tier` ordinal band.

    Returns an `exploitability_prior` token:
        flagship                                   -> "high"     (the ONE band that RAISES order)
        standard / emerging / unknown / absent /   -> "unknown"  (the NEUTRAL path, 12 pts — identical in
          any unrecognized value                                  effect to an absent prior)

    This is a PRIOR, not a weight: the returned token feeds the EXISTING `exploitability_prior` component
    (15-pt cap) via score()/rank() — it adds NO new component and never changes the weights-sum-to-100
    invariant. UNKNOWN = NEUTRAL, never auto-high: only a flagship band lifts the prior above the neutral
    mid-high, so a missing/unknown program tier can never promote an asset on its own. Pure + deterministic
    (no I/O); callers (scripts/target_model.py) thread the result into a crown-jewel candidate record only
    when a program-tier hint is actually present, so an absent hint leaves scoring byte-identical."""
    return "high" if _norm(program_tier) == PROGRAM_FLAGSHIP else "unknown"


def tier_for(score) -> str:
    """Map a 0-100 value score to its ordinal tier band."""
    s = float(score)
    if s >= TIER_CROWN:
        return CROWN_JEWEL
    if s >= TIER_SENSITIVE:
        return SENSITIVE
    if s >= TIER_STANDARD:
        return STANDARD
    return LOW


def score(record: dict) -> dict:
    """Score ONE asset/element record -> {id, score, tier, components, provenance, rationale}.

    Pure — no I/O. Every input field is optional; an absent field resolves to its NEUTRAL/unknown amount
    (so an empty record scores in the `standard` band, never crown-jewel). `data_sensitivity` may be a
    single token OR a list of data-class tokens (scored as the max). `provenance` ('derived' | operator-
    asserted') is carried through for aggregation; anything else normalizes to 'derived'."""
    if not isinstance(record, dict):
        record = {}
    ds_pts, ds_lbl = _sensitivity(record.get("data_sensitivity", record.get("data_classes")))
    tb_pts, tb_lbl = _trust_boundary(record.get("trust_boundary"))
    rc_pts, rc_lbl = _reachability(record.get("reachability"))
    ep_pts, ep_lbl = _exploitability(record.get("exploitability_prior"))

    components = {
        "data_sensitivity": ds_pts,
        "trust_boundary": tb_pts,
        "reachability": rc_pts,
        "exploitability_prior": ep_pts,
    }
    total = ds_pts + tb_pts + rc_pts + ep_pts
    total = max(0, min(100, total))
    tier = tier_for(total)
    prov = _norm(record.get("provenance"))
    prov = prov if prov in _PROVENANCE else "derived"

    rationale = (f"{tier} ({total}): "
                 f"data_sensitivity {ds_pts} [{ds_lbl}] | trust_boundary {tb_pts} [{tb_lbl}] | "
                 f"reachability {rc_pts} [{rc_lbl}] | exploitability_prior {ep_pts} [{ep_lbl}]")

    out = {
        "id": record.get("id", ""),
        "score": total,
        "tier": tier,
        "components": components,
        "provenance": prov,
        "rationale": rationale,
    }
    return out


def rank(records: list) -> list:
    """Stable, deterministic VALUE order over a list of asset records. ORDERS, never DROPS: every input
    record is returned exactly once, enriched with its score fields, highest value first. Ties break by a
    stable secondary key (the record id) so the order is reproducible run-to-run."""
    records = list(records or [])
    enriched = []
    for i, r in enumerate(records):
        src = dict(r) if isinstance(r, dict) else {}
        s = score(src)
        src["score"] = s["score"]
        src["tier"] = s["tier"]
        src["components"] = s["components"]
        src["provenance"] = s["provenance"]
        src["rationale"] = s["rationale"]
        enriched.append((i, s["score"], str(s["id"]), src))
    enriched.sort(key=lambda t: (-t[1], t[2], t[0]))  # score desc, then id, then original index (stable)
    out = [t[3] for t in enriched]
    assert len(out) == len(records), "rank() must never drop a record (orders only)"
    return out


def aggregate(records: list) -> dict:
    """Measured value numbers over a set of asset records — the aggregate the engagement emits:

        {n, mean, min, max, by_tier:{crown-jewel,sensitive,standard,low}, provenance:{derived,operator-asserted}}

    Empty input yields an all-zero summary (n == 0) rather than raising."""
    records = [r for r in (records or []) if isinstance(r, dict)]
    base = {"n": 0, "mean": 0.0, "min": 0, "max": 0,
            "by_tier": {CROWN_JEWEL: 0, SENSITIVE: 0, STANDARD: 0, LOW: 0},
            "provenance": {"derived": 0, "operator-asserted": 0}}
    if not records:
        return base
    scores, by_tier = [], {CROWN_JEWEL: 0, SENSITIVE: 0, STANDARD: 0, LOW: 0}
    prov = {"derived": 0, "operator-asserted": 0}
    for r in records:
        s = score(r)
        scores.append(s["score"])
        by_tier[s["tier"]] = by_tier.get(s["tier"], 0) + 1
        prov[s["provenance"]] = prov.get(s["provenance"], 0) + 1
    return {
        "n": len(scores),
        "mean": round(sum(scores) / len(scores), 1),
        "min": min(scores),
        "max": max(scores),
        "by_tier": by_tier,
        "provenance": prov,
    }


# --- CLI --------------------------------------------------------------------
def _load_records(path: str) -> list:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(data, dict):
        # tolerate a {assets:[...]} or {crown_jewels:[...]} wrapper
        for key in ("assets", "records", "crown_jewels"):
            if isinstance(data.get(key), list):
                return data[key]
        return [data]
    if not isinstance(data, list):
        sys.exit("[!] input must be a JSON list of asset records (or an {assets:[...]} wrapper)")
    return data


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description="Deterministic per-asset VALUE scorer (the target-value / HVT ordering axis).")
    ap.add_argument("--rank", metavar="ASSETS_JSON", help="a JSON list of asset records to value-rank")
    ap.add_argument("--aggregate", metavar="ASSETS_JSON",
                    help="emit the aggregate value numbers over a JSON list of asset records")
    ap.add_argument("--json", action="store_true", dest="as_json", help="emit the ranked list as JSON")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args(argv)

    if args.selftest:
        return selftest()
    if args.aggregate:
        print(json.dumps(aggregate(_load_records(args.aggregate)), indent=2))
        return 0
    if not args.rank:
        ap.error("need --rank <assets.json> (or --aggregate / --selftest)")
    ranked = rank(_load_records(args.rank))
    if args.as_json:
        print(json.dumps(ranked, indent=2))
    else:
        print(f"# value rank ({len(ranked)} assets)")
        print(f"{'#':>2}  {'SCORE':>5} {'TIER':<12} {'ID':<28} rationale")
        for i, r in enumerate(ranked, 1):
            print(f"{i:>2}  {r.get('score', 0):>5} {str(r.get('tier', '')):<12} "
                  f"{str(r.get('id', '')):<28} {r.get('rationale', '')}")
    return 0


def selftest() -> int:
    # 0) weights sum to 100 and the bands are ordered.
    assert _WEIGHT_TOTAL == 100
    assert 0 < TIER_STANDARD < TIER_SENSITIVE < TIER_CROWN <= 100

    # 1) a maxed crown-jewel: top-band data + privileged boundary + internet-unauth + high prior = 100.
    r = score({"id": "cj", "data_sensitivity": "credential", "trust_boundary": "auth",
               "reachability": "internet-unauth", "exploitability_prior": "high"})
    assert r["components"] == {"data_sensitivity": 40, "trust_boundary": 25,
                               "reachability": 20, "exploitability_prior": 15}, r
    assert r["score"] == 100 and r["tier"] == CROWN_JEWEL, r

    # 2) the exact component weights per spec.
    assert _sensitivity("none")[0] == 0 and _sensitivity("low")[0] == 10
    assert _sensitivity("pii")[0] == 30 and _sensitivity("financial")[0] == 30 and _sensitivity("health")[0] == 30
    assert _sensitivity("pci")[0] == 40 and _sensitivity("phi")[0] == 40
    assert _sensitivity("credential")[0] == 40 and _sensitivity("secret")[0] == 40
    assert _trust_boundary("payment")[0] == 25 and _trust_boundary("network")[0] == 15
    assert _trust_boundary("none")[0] == 0 and _trust_boundary("unknown")[0] == 0
    assert _reachability("internet-unauth")[0] == 20 and _reachability("authed")[0] == 12
    assert _reachability("unknown")[0] == 10 and _reachability("internal-only")[0] == 5
    assert _exploitability("high")[0] == 15 and _exploitability("unknown")[0] == 12 and _exploitability("low")[0] == 5

    # 3) tier bands at the exact boundaries.
    assert tier_for(70) == CROWN_JEWEL and tier_for(69) == SENSITIVE
    assert tier_for(45) == SENSITIVE and tier_for(44) == STANDARD
    assert tier_for(20) == STANDARD and tier_for(19) == LOW and tier_for(0) == LOW

    # 4) UNKNOWN = NEUTRAL, not high: an empty record lands in `standard` (22), never crown-jewel.
    empty = score({"id": "e"})
    assert empty["components"]["data_sensitivity"] == 0, empty  # unknown sensitivity is NEUTRAL (0)
    assert empty["components"]["reachability"] == 10 and empty["components"]["exploitability_prior"] == 12
    assert empty["score"] == 22 and empty["tier"] == STANDARD, empty
    # explicit "unknown" sensitivity resolves identically to absent (both NEUTRAL).
    assert score({"data_sensitivity": "unknown"})["components"]["data_sensitivity"] == 0
    # a garbage/unrecognized token is also neutral (never auto-high).
    assert score({"data_sensitivity": "mystery-class"})["components"]["data_sensitivity"] == 0

    # 5) data_sensitivity as a LIST scores as the MAX over the classes.
    assert _sensitivity(["pii", "pci"])[0] == 40
    assert _sensitivity(["pii", "low"])[0] == 30
    assert score({"data_classes": ["pii", "credential"]})["components"]["data_sensitivity"] == 40
    # gov-id scores top band; proprietary scores mid band (documented resolution of the 2 extra tokens).
    assert _sensitivity("gov-id")[0] == 40 and _sensitivity("proprietary")[0] == 30

    # 6) caps hold: no component can exceed its weight.
    for rec in ({"data_sensitivity": "credential"}, {"trust_boundary": "payment"},
                {"reachability": "internet-unauth"}, {"exploitability_prior": "high"}):
        comp = score(rec)["components"]
        assert comp["data_sensitivity"] <= W_DATA_SENSITIVITY
        assert comp["trust_boundary"] <= W_TRUST_BOUNDARY
        assert comp["reachability"] <= W_REACHABILITY
        assert comp["exploitability_prior"] <= W_EXPLOITABILITY_PRIOR

    # 7) determinism: the same record scores identically every time.
    rec = {"id": "d", "data_sensitivity": "pii", "trust_boundary": "tenant", "reachability": "authed"}
    assert score(rec) == score(dict(rec)), "scoring must be pure/deterministic"

    # 8) rank ORDERS but never DROPS, and is stable at ties.
    recs = [
        {"id": "low-x", "data_sensitivity": "none", "reachability": "internal-only",
         "exploitability_prior": "low"},                                   # 0+5+5 = 10 -> low
        {"id": "crown", "data_sensitivity": "pci", "trust_boundary": "payment",
         "reachability": "internet-unauth", "exploitability_prior": "high"},  # 100 -> crown-jewel
        {"id": "mid", "data_sensitivity": "pii", "reachability": "authed"},    # ~42 -> standard/sensitive
    ]
    ranked = rank(recs)
    assert len(ranked) == len(recs), "rank must keep every record (orders never drops)"
    order = [r["id"] for r in ranked]
    assert order[0] == "crown", f"highest value must rank first: {order}"
    assert order.index("crown") < order.index("mid") < order.index("low-x"), order
    # stable tie-break: two equal-value records keep id order.
    tied = rank([{"id": "b", "data_sensitivity": "pii"}, {"id": "a", "data_sensitivity": "pii"}])
    assert [r["id"] for r in tied] == ["a", "b"], f"ties must break by id (stable): {tied}"

    # 9) provenance carried through + aggregated.
    assert score({"provenance": "operator-asserted"})["provenance"] == "operator-asserted"
    assert score({"provenance": "garbage"})["provenance"] == "derived"
    agg = aggregate([
        {"id": "a", "data_sensitivity": "pci", "trust_boundary": "payment",
         "reachability": "internet-unauth", "exploitability_prior": "high"},       # 100 crown-jewel
        {"id": "b", "data_sensitivity": "none", "reachability": "internal-only",
         "exploitability_prior": "low", "provenance": "operator-asserted"},        # 0+5+5 = 10 -> low
    ])
    assert agg["n"] == 2 and agg["max"] == 100 and agg["min"] == 10, agg
    assert agg["by_tier"][CROWN_JEWEL] == 1 and agg["by_tier"][LOW] == 1, agg
    assert agg["provenance"]["operator-asserted"] == 1 and agg["provenance"]["derived"] == 1, agg
    assert aggregate([])["n"] == 0

    # 10) the returned shape is exactly the documented public contract.
    keys = set(score({"id": "k"}).keys())
    assert keys == {"id", "score", "tier", "components", "provenance", "rationale"}, keys

    # 11) program-tier prior: ORDER-only, flows through the EXISTING exploitability_prior component.
    #     flagship -> high; standard/emerging/unknown/absent/garbage -> neutral path. Weights untouched.
    assert _WEIGHT_TOTAL == 100, "program prior must not disturb the weights-sum-to-100 invariant"
    assert program_prior("flagship") == "high"
    for t in (PROGRAM_STANDARD, PROGRAM_EMERGING, PROGRAM_UNKNOWN, "", None, "mystery-tier"):
        assert program_prior(t) == "unknown", t  # everything non-flagship resolves to the NEUTRAL path
    # an empty record is STILL 22/standard — the prior adds no component and changes nothing on its own.
    assert score({"id": "e2"})["score"] == 22 and score({"id": "e2"})["tier"] == STANDARD
    # a flagship prior lifts exploitability_prior from the neutral 12 to the high 15 (+3), nothing else.
    base = score({"id": "pp"})
    flag = score({"id": "pp", "exploitability_prior": program_prior("flagship")})
    assert base["components"]["exploitability_prior"] == 12, base
    assert flag["components"]["exploitability_prior"] == 15, flag
    assert flag["score"] == base["score"] + 3, (flag, base)
    # a NON-flagship prior is byte-identical to an absent prior (both land on the neutral 12).
    neutral = score({"id": "pp", "exploitability_prior": program_prior("standard")})
    assert neutral == base, (neutral, base)

    print("value_rank.py selftest: OK (weights->100; bands crown>=70/sensitive45-69/standard20-44/low<20; "
          "unknown=neutral; program-prior flagship->high/else neutral; orders-never-drops)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
