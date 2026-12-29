#!/usr/bin/env python3
"""evidence_score.py -- the quantified EVIDENCE-SUFFICIENCY score (the measured accept/downgrade floor).

WHY THIS EXISTS:
  Redstrike's own strategic roadmap flags "no measured numbers / thin evidence" as a top gap. Until now
  confidence was CATEGORICAL — one rule in verify-base.md (check #2) caps `confidence` at `probable` when
  the ONLY evidence is the skill's own log, and the semantic `*-verify` reviewer then decides accept /
  downgrade / reject by judgment alone. There was no NUMERIC, reproducible measure of *how much* a finding
  is actually proven, so "thin but plausible" and "demonstrated three ways" looked the same to every
  downstream consumer, and the engagement emitted no measured evidence numbers at all.

  This module computes a 0-100 evidence-sufficiency score from INDEPENDENT components, each fitted to
  redstrike's finding/evidence model (finding.schema.json evidence types + the reliability/chain facts a
  reviewer observes). The score is used as a HARD FLOOR on the verdict:

      score < 55  -> KILL       (the evidence is too thin — the finding cannot be accepted)
      55 <= s < 75 -> DOWNGRADE (real but under-proven — drop the severity)
      score >= 75 -> PASS       (sufficiently proven — the reviewer may accept at face severity)

  It AUGMENTS the independent reviewers; it never replaces them. The semantic `*-verify` reviewer stays the
  AUTHORITY — the score is only a floor the reviewer cannot raise above (a PASS score does not force an
  accept; a KILL score forbids one). It is pure logic (inputs injected), so it is unit-testable with no
  network, and it COMPOSES with the existing probable-cap rule rather than contradicting it:

    * the SCORE is a floor on the accept/downgrade VERDICT (how strong is the proof?);
    * the probable-cap is a ceiling on CONFIDENCE (can this read `confirmed`?). A finding whose only
      evidence is the skill's own log/tool_output has no INDEPENDENT artifact, so `probable_cap` is set and
      `confidence` cannot read `confirmed` — independently of the numeric score. By construction the two
      agree (a circular-only finding also scores low), but they are enforced as separate axes so neither can
      silently override the other.

COMPONENTS (each independent; the weights are NAMED, documented constants, summing to 100):

  request_response     (20)  a real captured HTTP request/response pair (`request_response` evidence).
                             THREE substitutions satisfy this component when no request_response exists,
                             each flagged so it is never silent (and each only STRENGTHENS precision — it
                             lowers no bar, it stops a DECISIVE artifact being mis-typed and under-scored):
                               * WHITE-BOX: a `code_citation` (verbatim vulnerable source at file:line) is
                                 the white-box analogue of the captured HTTP pair.
                               * OOB: an attributable `oob_callback` (token->1 probe + target-egress
                                 source) is the blind/OOB family's (SSRF/XXE/deser/cmd-inj/blind-SQLi)
                                 decisive proof and is MORE independent than a self-captured pair — the
                                 server itself reached out. Recording it as tool_output/log is circular;
                                 typed as `oob_callback` it is the independent artifact it actually is.
                               * BROWSER: a `dom_capture` of the sink firing (DOM-XSS) IS the proof the
                                 effect executed; whether an evidentially-irrelevant page-load request/
                                 response was also saved must not decide the score.
  readback             (20)  in-band read-back / confirmation that the effect actually occurred — the data
                             returned, the marker observed, the traced sink reached — not merely that a
                             payload was sent. SEMANTIC: the reviewer asserts it (CLI flag); the finding-file
                             extractor defaults it off (conservative).
  impact_artifact      (20)  a distinct HARM/IMPACT artifact (an exfiltrated marker, a state change, a PoC
                             that demonstrates consequence) — DISTINCT from a mere trigger / reflection.
                             SEMANTIC: reviewer-asserted.
  browser_verification (15)  a browser-driven confirmation (a `dom_capture` from a real driven browser, per
                             the browser-exploit class). Mechanically derivable from the evidence types.
  reliability          (15)  reliability_hits / reliability_runs. A DETERMINISTIC finding (runs == 0) earns
                             full credit — it is reliable by nature. A probabilistic finding earns full
                             credit when its hit-rate >= 0.8, and PRORATED credit below that, where it is
                             also flagged "race/timing -- needs chaining" (an unreliable single trigger is a
                             chaining lead, not an accepted finding on its own).
  chain_depth          (10)  a bonus when the finding is a chain of depth >= 2 (composed impact is stronger
                             evidence of real-world consequence than an isolated trigger).

Stdlib only. Python 3.10+ safe. References no external source.

CLI (mirrors scripts/evidence_seal.py / scripts/cvss.py):
    # from explicit component flags:
    python evidence_score.py --request-response --readback --impact --reliability-runs 20 --reliability-hits 18
    # from a finding (mechanical components derived; add the semantic flags the reviewer confirmed):
    python evidence_score.py --file idor/findings.json --id RS-2026-012 --readback --impact
    # MEASURED reliability: pipe scripts/reproduce.py's {runs, hits} straight in (no hand-asserted counts):
    python reproduce.py --spec probe.json -k 5 --rate-rps 2 \
        | python evidence_score.py --file idor/findings.json --id RS-2026-012 --readback --impact --reliability-json -
    # aggregate every finding's score for an engagement (the measured numbers):
    python evidence_score.py --engagement engagements/<dir> --aggregate
    python evidence_score.py --selftest
"""
from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path

# --- NAMED weights (sum to 100) ---------------------------------------------
W_REQUEST_RESPONSE = 20
W_READBACK = 20
W_IMPACT_ARTIFACT = 20
W_BROWSER_VERIFICATION = 15
W_RELIABILITY = 15
W_CHAIN_DEPTH = 10
_WEIGHT_TOTAL = (W_REQUEST_RESPONSE + W_READBACK + W_IMPACT_ARTIFACT
                 + W_BROWSER_VERIFICATION + W_RELIABILITY + W_CHAIN_DEPTH)
assert _WEIGHT_TOTAL == 100, f"evidence-score weights must sum to 100, got {_WEIGHT_TOTAL}"

# --- NAMED thresholds -------------------------------------------------------
RELIABILITY_MIN = 0.8   # hit-rate below this => race/timing, prorated credit + a chaining flag
CHAIN_DEPTH_MIN = 2     # a chain of this depth or deeper earns the chain bonus

# --- NAMED decision bands ---------------------------------------------------
BAND_KILL = 55          # score < BAND_KILL        -> KILL      (cannot be accepted)
BAND_PASS = 75          # BAND_KILL <= s < BAND_PASS -> DOWNGRADE (severity drop)
DECISION_KILL = "kill"
DECISION_DOWNGRADE = "downgrade"
DECISION_PASS = "pass"

# Evidence types that are INDEPENDENT, reproducible artifacts (verify-base.md check #2 / R1). Anything
# resting ONLY on the producing skill's own `log`/`tool_output` is circular -> probable_cap. An
# `oob_callback` (an attributable out-of-band callback: token->1 probe + target-egress source) is the
# blind/OOB family's decisive artifact and is MORE independent than a self-captured pair (the TARGET
# reached out), so it belongs here — mis-typing it as tool_output/log is the leak this closes.
INDEPENDENT_EVIDENCE_TYPES = frozenset(
    {"request_response", "poc_script", "screenshot", "dom_capture", "code_citation", "oob_callback",
     "video", "terminal_cast"}
)
# A dom_capture is the signal that a real browser rendered/confirmed the effect AND substitutes for the
# self-captured request_response (DOM-XSS: execution IS proof). A PoC `video` ALSO earns the
# browser_verification component (it is a recording of the driven browser carrying the exploit) but does
# NOT drive the request_response substitution — that stays tied to the structured dom_capture artifact.
_BROWSER_EVIDENCE_TYPES = frozenset({"dom_capture"})
_BROWSER_VERIFICATION_TYPES = frozenset({"dom_capture", "video"})
# DYNAMIC (wire-execution) artifacts — the ones an execution receipt backs (T1.1 / T2.6). A fail/unknown
# receipt outcome on one of these discounts the request_response + readback components (see `score`). A
# white-box `code_citation` is NOT a wire artifact, so it is never outcome-discounted.
_DYNAMIC_EVIDENCE_TYPES = frozenset({"request_response", "oob_callback", "dom_capture"})
_OPERATOR_RECEIPT_SENTINELS = frozenset({"operator-captured", "operator"})


def _round_half_up(x: float) -> int:
    """Deterministic half-up rounding to an int (avoids Python's banker's rounding at the .5 band edge,
    so a score of exactly 74.5 reads 75, not 74 — the band decision must be reproducible)."""
    import math
    return int(math.floor(float(x) + 0.5))


@dataclass
class EvidenceInputs:
    """The independent facts the score is computed from. A reviewer fills these (from the evidence vault +
    what the PoC measured); `inputs_from_finding` derives the mechanical ones from a finding dict.

    Booleans are PRESENCE facts (is the artifact there / was the effect confirmed). Reliability is the
    measured run/hit count of a probabilistic PoC (runs == 0 => deterministic). chain_depth is the number
    of chained legs (0/1 => not a chain)."""
    has_request_response: bool = False
    has_readback: bool = False
    has_browser_verification: bool = False
    has_impact_artifact: bool = False
    has_independent_artifact: bool = False
    reliability_runs: int = 0
    reliability_hits: int = 0
    chain_depth: int = 0
    white_box: bool = False  # request_response credit came from a code_citation substitution (white-box)
    oob_callback: bool = False  # request_response credit came from an attributable oob_callback (blind/OOB)
    dom_capture: bool = False  # request_response credit came from a dom_capture of the sink firing (browser)
    # The recorded WIRE-EXECUTION outcome of the backing dynamic artifact (T2.6, folds in T1.1). Default
    # 'success' preserves existing behaviour (an artifact with no recorded outcome is trusted); 'fail'/
    # 'unknown' means the execution did NOT succeed, so the wire-based request_response + readback components
    # are NOT satisfied (a probe that did not succeed does not prove the effect). A white-box code_citation is
    # never a wire artifact, so it is exempt from the discount.
    dynamic_outcome: str = "success"


@dataclass
class EvidenceScore:
    """The computed result: the 0-100 score, the mechanical band decision, the per-component breakdown, the
    reliability counts, the probable-cap axis, and any human-readable flags. `to_dict()` is the exact shape
    written into a finding's `evidence_score` block and printed by the CLI."""
    score: int
    decision: str
    components: dict
    reliability_runs: int
    reliability_hits: int
    probable_cap: bool
    flags: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "score": self.score,
            "decision": self.decision,
            "components": dict(self.components),
            "reliability_runs": self.reliability_runs,
            "reliability_hits": self.reliability_hits,
            "probable_cap": self.probable_cap,
            "flags": list(self.flags),
        }


def _reliability_component(runs: int, hits: int) -> tuple:
    """(awarded_points, hit_rate_or_None, flag_or_None) for the reliability component.

    runs <= 0  -> a DETERMINISTIC finding: full credit, no hit-rate (not probabilistic).
    runs  > 0  -> hit_rate = min(hits/runs, 1.0); full credit at/above RELIABILITY_MIN, else PRORATED credit
                  plus a 'race/timing -- needs chaining' flag (an unreliable trigger is a chaining lead)."""
    runs = max(int(runs or 0), 0)
    hits = max(int(hits or 0), 0)
    if runs <= 0:
        return float(W_RELIABILITY), None, None
    hit_rate = min(hits / runs, 1.0)
    if hit_rate >= RELIABILITY_MIN:
        return float(W_RELIABILITY), hit_rate, None
    awarded = round(W_RELIABILITY * hit_rate, 2)
    flag = (f"race/timing -- needs chaining (hit-rate {hit_rate:.2f} < {RELIABILITY_MIN:g}; "
            f"{hits}/{runs} runs hit)")
    return awarded, hit_rate, flag


def decision_for(score) -> str:
    """Map a 0-100 score to its mechanical band decision (the floor)."""
    s = float(score)
    if s < BAND_KILL:
        return DECISION_KILL
    if s < BAND_PASS:
        return DECISION_DOWNGRADE
    return DECISION_PASS


def score(inputs: EvidenceInputs) -> EvidenceScore:
    """Compute the evidence-sufficiency score from independent components. Pure — no I/O."""
    flags: list = []
    comp: dict = {}

    # Execution-outcome discount (T2.6, folds in T1.1): a WIRE artifact (request_response, or an oob/dom
    # substitution) whose recorded execution outcome is fail/unknown does NOT satisfy the request_response or
    # readback components — the request was attempted, not shown to have succeeded. A white-box code_citation
    # is NOT a wire artifact, so it keeps full credit regardless of outcome (nothing was sent to fail).
    _wire_rr = inputs.has_request_response and not inputs.white_box
    _outcome_bad = _wire_rr and str(inputs.dynamic_outcome or "success").strip().lower() in ("fail", "unknown")

    comp["request_response"] = 0 if _outcome_bad else (W_REQUEST_RESPONSE if inputs.has_request_response else 0)
    if inputs.has_request_response and inputs.white_box:
        flags.append("white-box: a code_citation substitutes for the HTTP request/response artifact")
    if inputs.has_request_response and inputs.oob_callback and not _outcome_bad:
        flags.append("oob-callback: an attributable out-of-band callback (blind/OOB class) is the decisive "
                     "independent proof and substitutes for a self-captured HTTP request/response artifact "
                     "(an OOB callback is MORE independent — the target itself reached out)")
    if inputs.has_request_response and inputs.dom_capture and not _outcome_bad:
        flags.append("browser: a dom_capture of the sink firing substitutes for the HTTP request/response "
                     "artifact (the execution IS the proof; a page-load request/response is "
                     "evidentially irrelevant to a proven DOM sink)")
    if _outcome_bad:
        flags.append("execution-outcome: the backing wire execution outcome is "
                     f"'{inputs.dynamic_outcome}', not 'success' — request_response + readback NOT satisfied "
                     "(a probe that did not succeed does not prove the effect)")
    comp["readback"] = 0 if _outcome_bad else (W_READBACK if inputs.has_readback else 0)
    comp["impact_artifact"] = W_IMPACT_ARTIFACT if inputs.has_impact_artifact else 0
    comp["browser_verification"] = W_BROWSER_VERIFICATION if inputs.has_browser_verification else 0

    rel_points, _hit_rate, rel_flag = _reliability_component(inputs.reliability_runs, inputs.reliability_hits)
    comp["reliability"] = rel_points
    if rel_flag:
        flags.append(rel_flag)

    depth = max(int(inputs.chain_depth or 0), 0)
    comp["chain_depth"] = W_CHAIN_DEPTH if depth >= CHAIN_DEPTH_MIN else 0

    raw = sum(comp.values())
    total = max(0, min(100, _round_half_up(raw)))
    decision = decision_for(total)

    # The probable-cap axis: capped iff there is NO independent artifact. A `request_response` or a
    # browser `dom_capture` IS an independent artifact type (INDEPENDENT_EVIDENCE_TYPES), so asserting
    # either lifts the cap on its own — the reviewer need not separately assert `has_independent_artifact`.
    independent = (inputs.has_independent_artifact or inputs.has_request_response
                   or inputs.has_browser_verification)
    probable_cap = not independent
    if probable_cap:
        flags.append("circular-evidence: only the skill's own log/tool_output -> confidence capped at "
                     "'probable' (an independent artifact is required to read 'confirmed')")

    return EvidenceScore(
        score=total,
        decision=decision,
        components=comp,
        reliability_runs=max(int(inputs.reliability_runs or 0), 0),
        reliability_hits=max(int(inputs.reliability_hits or 0), 0),
        probable_cap=probable_cap,
        flags=flags,
    )


def score_components(**kwargs) -> EvidenceScore:
    """Convenience: score from keyword component facts (mirrors EvidenceInputs fields)."""
    return score(EvidenceInputs(**kwargs))


# --- MEASURED reliability intake (from scripts/reproduce.py) -----------------
def reliability_from_json(data) -> tuple:
    """(runs, hits) parsed from the reproducibility harness's output (scripts/reproduce.py).

    This is how the RELIABILITY component becomes a MEASURED number instead of a hand-asserted one: the
    harness re-runs a finding's OWN benign, safely-repeatable probe K times, counts hits by the finding's
    own success criterion, and emits `{runs, hits, hit_rate, ...}`. We take `runs`/`hits` (or the
    `reliability_runs`/`reliability_hits` spellings) and clamp both to non-negative ints. `data` may be a
    dict or a JSON string/bytes (so `--reliability-json -` can read the piped output). Best-effort +
    stdlib-only: a missing/garbled count defaults to 0, never raises on bad numbers."""
    if isinstance(data, (bytes, bytearray)):
        data = data.decode("utf-8", errors="replace")
    if isinstance(data, str):
        data = json.loads(data)
    if not isinstance(data, dict):
        raise ValueError("reliability JSON must be an object carrying runs/hits (reproduce.py output)")
    runs = data.get("runs", data.get("reliability_runs"))
    hits = data.get("hits", data.get("reliability_hits"))
    try:
        runs = max(int(runs or 0), 0)
    except (TypeError, ValueError):
        runs = 0
    try:
        hits = max(int(hits or 0), 0)
    except (TypeError, ValueError):
        hits = 0
    return runs, hits


# --- finding extraction -----------------------------------------------------
def _dynamic_outcome_from_evidence(ev_items: list, receipts) -> str:
    """Resolve the wire-execution outcome of a finding's DYNAMIC evidence (request_response/oob_callback/
    dom_capture) against an injected {receipt_id: outcome} map (T2.6). 'success' when there is no dynamic
    item (outcome irrelevant — code_citation etc.), when a dynamic item is operator-captured, or when one
    resolves to a success receipt. Otherwise the worst recorded outcome ('fail' beats 'unknown'). Pure — the
    receipts map is INJECTED (the gate/caller reads runtime/audit.jsonl); this function does NO I/O, so the
    scorer stays network-free + unit-testable. With `receipts` None it returns 'success' (unchanged behaviour)."""
    if not receipts:
        return "success"
    dyn = [it for it in ev_items if isinstance(it, dict) and it.get("type") in _DYNAMIC_EVIDENCE_TYPES]
    if not dyn:
        return "success"
    outs = []
    for it in dyn:
        rid = str(it.get("receipt_id") or "").strip()
        if rid and (rid.lower() in _OPERATOR_RECEIPT_SENTINELS or receipts.get(rid) == "success"):
            return "success"
        if rid and rid.lower() not in _OPERATOR_RECEIPT_SENTINELS:
            outs.append(receipts.get(rid, "unknown"))
    return "fail" if "fail" in outs else "unknown"


def inputs_from_finding(finding: dict, receipts=None) -> EvidenceInputs:
    """Derive the MECHANICAL inputs from a finding dict (evidence types + composite flag). The SEMANTIC
    components (readback, impact_artifact) default off — the reviewer asserts those via CLI flags when it
    computes the score, because an evidence TYPE alone cannot prove the effect was read back / had impact.

    Reliability counts and an explicit chain depth are read from an already-present `evidence_score` block
    when one exists (so re-scoring preserves measured facts); otherwise reliability is 0 (deterministic) and
    chain depth is CHAIN_DEPTH_MIN for a `composite` finding, else 0.

    `receipts` ({receipt_id: outcome}, the injected T1.1 seam) is OPTIONAL: when given, the finding's dynamic
    evidence is resolved against it and a fail/unknown outcome discounts request_response + readback (T2.6).
    None (the default) => outcome 'success' => behaviour is byte-identical to before."""
    if not isinstance(finding, dict):
        finding = {}
    ev = finding.get("evidence") or []
    types = [e.get("type") for e in ev if isinstance(e, dict)]
    has_rr = "request_response" in types
    has_code = "code_citation" in types
    has_oob = "oob_callback" in types
    has_browser = any(t in _BROWSER_EVIDENCE_TYPES for t in types)   # dom_capture (also => request_response sub)
    has_browser_verif = any(t in _BROWSER_VERIFICATION_TYPES for t in types)  # + PoC video (15pt component only)
    has_independent = any(t in INDEPENDENT_EVIDENCE_TYPES for t in types)
    # The three request_response SUBSTITUTIONS, each only when no real captured pair is present (so a real
    # request_response always wins and the substitution flag never mislabels). Each lowers no bar — it stops
    # a DECISIVE independent artifact being mis-scored as if it were the missing self-captured pair:
    white_box = has_code and not has_rr      # verbatim source at file:line (white-box analogue)
    oob_sub = has_oob and not has_rr         # attributable OOB callback (blind/OOB family, MORE independent)
    dom_sub = has_browser and not has_rr     # dom_capture of the sink firing (DOM-XSS: execution IS proof)

    prior = finding.get("evidence_score") if isinstance(finding.get("evidence_score"), dict) else {}
    try:
        runs = int(prior.get("reliability_runs") or 0)
    except (TypeError, ValueError):
        runs = 0
    try:
        hits = int(prior.get("reliability_hits") or 0)
    except (TypeError, ValueError):
        hits = 0

    depth = CHAIN_DEPTH_MIN if finding.get("composite") else 0
    pcomp = prior.get("components") if isinstance(prior.get("components"), dict) else {}
    if "chain_depth" in pcomp:
        # a prior block that already recorded the chain bonus implies depth >= CHAIN_DEPTH_MIN
        try:
            depth = max(depth, CHAIN_DEPTH_MIN if float(pcomp["chain_depth"]) > 0 else depth)
        except (TypeError, ValueError):
            pass

    return EvidenceInputs(
        has_request_response=has_rr or white_box or oob_sub or dom_sub,
        has_readback=False,
        has_browser_verification=has_browser_verif,
        has_impact_artifact=False,
        has_independent_artifact=has_independent,
        reliability_runs=runs,
        reliability_hits=hits,
        chain_depth=depth,
        white_box=white_box,
        oob_callback=oob_sub,
        dom_capture=dom_sub,
        dynamic_outcome=_dynamic_outcome_from_evidence(ev, receipts),
    )


# --- engagement findings loading + aggregation (the measured numbers) --------
def _findings_of(doc) -> list:
    """The finding dicts in a loaded findings doc (bare array, or {findings, attack_chains} object)."""
    if isinstance(doc, list):
        return [f for f in doc if isinstance(f, dict)]
    if isinstance(doc, dict):
        return [f for f in (list(doc.get("findings") or []) + list(doc.get("attack_chains") or []))
                if isinstance(f, dict)]
    return []


def load_findings(eng) -> list:
    """Every finding across the engagement layouts the framework produces: root findings.json, each
    per-skill <eng>/*/findings.json, and the consolidated report file. De-duped by finding id (first wins).
    Best-effort + stdlib-only; an unreadable file is skipped, never fatal."""
    eng = Path(eng)
    files = []
    root = eng / "findings.json"
    if root.is_file():
        files.append(root)
    files.extend(sorted(eng.glob("*/findings.json")))
    cons = eng / "report" / "findings_consolidated.json"
    if cons.is_file():
        files.append(cons)
    out, seen = [], set()
    for ff in files:
        try:
            doc = json.loads(ff.read_text(encoding="utf-8"))
        except Exception:
            continue
        for f in _findings_of(doc):
            fid = f.get("id")
            key = fid if fid else id(f)
            if key in seen:
                continue
            seen.add(key)
            out.append(f)
    return out


def _effective_score(finding: dict) -> tuple:
    """(EvidenceScore, source) for one finding. Uses the reviewer-written `evidence_score` block when it
    carries a numeric score (source 'reviewer'); otherwise computes a mechanical baseline from the evidence
    types (source 'derived') so EVERY finding contributes a measured number."""
    blk = finding.get("evidence_score") if isinstance(finding.get("evidence_score"), dict) else None
    if blk and isinstance(blk.get("score"), (int, float)):
        comp = blk.get("components") if isinstance(blk.get("components"), dict) else {}
        s = int(blk["score"])
        dec = blk.get("decision") if blk.get("decision") in (DECISION_KILL, DECISION_DOWNGRADE, DECISION_PASS) \
            else decision_for(s)
        es = EvidenceScore(
            score=s,
            decision=dec,
            components=comp,
            reliability_runs=int(blk.get("reliability_runs") or 0),
            reliability_hits=int(blk.get("reliability_hits") or 0),
            probable_cap=bool(blk.get("probable_cap", False)),
            flags=list(blk.get("flags") or []),
        )
        return es, "reviewer"
    return score(inputs_from_finding(finding)), "derived"


def aggregate(findings) -> dict:
    """Aggregate evidence-sufficiency numbers over a list of findings — the measured output the engagement
    finally emits. For every finding it uses the reviewer-written score when present, else a mechanical
    baseline, so the numbers cover the whole set:

        {n, scored_by_reviewer, derived, mean, min, max,
         by_decision:{pass,downgrade,kill}, flagged_race_timing, probable_capped}

    Empty input yields an all-zero summary (n == 0) rather than raising."""
    findings = [f for f in (findings or []) if isinstance(f, dict)]
    base = {"n": 0, "scored_by_reviewer": 0, "derived": 0, "mean": 0.0, "min": 0, "max": 0,
            "by_decision": {DECISION_PASS: 0, DECISION_DOWNGRADE: 0, DECISION_KILL: 0},
            "flagged_race_timing": 0, "probable_capped": 0}
    if not findings:
        return base
    scores, by_dec = [], {DECISION_PASS: 0, DECISION_DOWNGRADE: 0, DECISION_KILL: 0}
    reviewer = derived = race = capped = 0
    for f in findings:
        es, src = _effective_score(f)
        scores.append(es.score)
        by_dec[es.decision] = by_dec.get(es.decision, 0) + 1
        if src == "reviewer":
            reviewer += 1
        else:
            derived += 1
        if any("race/timing" in str(fl) for fl in (es.flags or [])):
            race += 1
        if es.probable_cap:
            capped += 1
    return {
        "n": len(scores),
        "scored_by_reviewer": reviewer,
        "derived": derived,
        "mean": round(sum(scores) / len(scores), 1),
        "min": min(scores),
        "max": max(scores),
        "by_decision": by_dec,
        "flagged_race_timing": race,
        "probable_capped": capped,
    }


def aggregate_engagement(eng) -> dict:
    """Load an engagement's findings and aggregate their evidence-sufficiency scores."""
    return aggregate(load_findings(eng))


# --- CLI --------------------------------------------------------------------
def _finding_by_id(eng_or_file: Path, fid: str):
    """Find a finding by id in a findings.json file OR anywhere under an engagement dir."""
    if eng_or_file.is_file():
        try:
            doc = json.loads(eng_or_file.read_text(encoding="utf-8"))
        except Exception:
            return None
        pool = _findings_of(doc)
    else:
        pool = load_findings(eng_or_file)
    if fid:
        for f in pool:
            if f.get("id") == fid:
                return f
        return None
    # no id given: only unambiguous when the file holds exactly one finding
    return pool[0] if len(pool) == 1 else None


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description="Compute the quantified evidence-sufficiency score (the accept/downgrade floor).")
    ap.add_argument("--file", help="a findings.json file (with --id) to score one finding from")
    ap.add_argument("--engagement", help="an engagement dir (with --id to score one finding, or --aggregate)")
    ap.add_argument("--id", dest="fid", help="finding id (RS-YYYY-NNN) to score from --file/--engagement")
    ap.add_argument("--aggregate", action="store_true",
                    help="with --engagement: emit the aggregate evidence-score numbers for every finding")
    # explicit component flags (set a component True; override/augment the derived ones)
    ap.add_argument("--request-response", dest="rr", action="store_true",
                    help="a real HTTP request/response pair is present")
    ap.add_argument("--readback", action="store_true", help="in-band read-back / confirmation is present")
    ap.add_argument("--browser", action="store_true", help="a browser-driven confirmation is present")
    ap.add_argument("--impact", action="store_true", help="a distinct harm/impact artifact is present")
    ap.add_argument("--independent", action="store_true",
                    help="at least one independent artifact is present (lifts the probable-cap)")
    ap.add_argument("--reliability-runs", dest="runs", type=int, default=None, help="N reliability runs")
    ap.add_argument("--reliability-hits", dest="hits", type=int, default=None, help="M successful hits of N")
    ap.add_argument("--reliability-json", dest="rel_json", default=None, metavar="PATH",
                    help="read MEASURED {runs, hits} from scripts/reproduce.py (a file, or '-' for stdin) "
                         "instead of hand-asserting the counts; explicit --reliability-runs/-hits override it")
    ap.add_argument("--chain-depth", dest="depth", type=int, default=None, help="chained-leg count")
    ap.add_argument("--dynamic-outcome", dest="dyn_outcome", choices=["success", "fail", "unknown"],
                    default=None,
                    help="the recorded wire-execution outcome of the backing dynamic artifact "
                         "(request_response/oob_callback/dom_capture); 'fail'/'unknown' discounts the "
                         "request_response + readback components (T2.6)")
    ap.add_argument("--selftest", action="store_true", help="run the module selftest")
    args = ap.parse_args(argv)

    if args.selftest:
        selftest()
        return 0

    if args.aggregate:
        if not args.engagement:
            ap.error("--aggregate requires --engagement")
        eng = Path(args.engagement)
        if not eng.is_dir():
            ap.error(f"engagement dir not found: {eng}")
        print(json.dumps(aggregate_engagement(eng), indent=2))
        return 0

    # Start from a finding (mechanical components) when --file/--engagement + --id is given, else blank.
    inputs = EvidenceInputs()
    src = None
    if args.file or (args.engagement and args.fid):
        src = Path(args.file) if args.file else Path(args.engagement)
        finding = _finding_by_id(src, args.fid)
        if finding is None:
            ap.error(f"could not resolve finding (file={args.file!r}, engagement={args.engagement!r}, "
                     f"id={args.fid!r}) — give an existing --id, or a --file with exactly one finding")
        inputs = inputs_from_finding(finding)

    # MEASURED reliability from the reproducibility harness (scripts/reproduce.py). Applied BEFORE the
    # explicit --reliability-runs/-hits so a hand-passed number still overrides (numbers override).
    if args.rel_json is not None:
        try:
            text = sys.stdin.read() if args.rel_json == "-" else Path(args.rel_json).read_text(encoding="utf-8")
            runs, hits = reliability_from_json(text)
        except (OSError, json.JSONDecodeError, ValueError) as e:
            ap.error(f"--reliability-json: could not read measured counts: {e}")
        inputs.reliability_runs = runs
        inputs.reliability_hits = hits

    # Apply explicit flags: booleans OR-in (you never need to turn a present artifact off); numbers override.
    if args.rr:
        inputs.has_request_response = True
    if args.readback:
        inputs.has_readback = True
    if args.browser:
        inputs.has_browser_verification = True
    if args.impact:
        inputs.has_impact_artifact = True
    if args.independent:
        inputs.has_independent_artifact = True
    if args.runs is not None:
        inputs.reliability_runs = args.runs
    if args.hits is not None:
        inputs.reliability_hits = args.hits
    if args.depth is not None:
        inputs.chain_depth = args.depth
    if args.dyn_outcome is not None:
        inputs.dynamic_outcome = args.dyn_outcome

    print(json.dumps(score(inputs).to_dict(), indent=2))
    return 0


def selftest() -> None:
    # 0) weights sum to 100 and the bands are ordered.
    assert _WEIGHT_TOTAL == 100
    assert 0 < BAND_KILL < BAND_PASS <= 100

    # 1) a thin reflection (request/response only, deterministic, nothing read back) -> KILL.
    r = score_components(has_request_response=True, has_independent_artifact=True)
    assert r.components["request_response"] == W_REQUEST_RESPONSE
    assert r.score == 35 and r.decision == DECISION_KILL, r  # 20 rr + 15 reliability(deterministic)

    # 2) request/response + read-back + deterministic -> 55 -> DOWNGRADE (real but under-proven).
    r = score_components(has_request_response=True, has_readback=True, has_independent_artifact=True)
    assert r.score == 55 and r.decision == DECISION_DOWNGRADE, r

    # 3) request/response + read-back + impact + deterministic -> 75 -> PASS.
    r = score_components(has_request_response=True, has_readback=True, has_impact_artifact=True,
                         has_independent_artifact=True)
    assert r.score == 75 and r.decision == DECISION_PASS, r

    # 4) RELIABILITY: a strong race (0.9 hit-rate >= 0.8) earns FULL credit and is NOT flagged.
    r = score_components(has_request_response=True, has_readback=True, has_impact_artifact=True,
                         has_independent_artifact=True, reliability_runs=20, reliability_hits=18)
    assert r.components["reliability"] == W_RELIABILITY and r.score == 75 and r.decision == DECISION_PASS
    assert not any("race/timing" in f for f in r.flags), r

    # 5) RELIABILITY: a flaky race (0.5 < 0.8) earns PRORATED credit and is flagged needs-chaining.
    r = score_components(has_request_response=True, has_readback=True, has_impact_artifact=True,
                         has_independent_artifact=True, reliability_runs=10, reliability_hits=5)
    assert r.components["reliability"] == round(W_RELIABILITY * 0.5, 2), r
    assert any("race/timing -- needs chaining" in f for f in r.flags), r
    assert r.decision == DECISION_DOWNGRADE  # 20+20+20+7.5 = 67.5 -> 68

    # 6) CHAIN-DEPTH: depth >= 2 adds the bonus; depth 1 does not.
    base = score_components(has_request_response=True, has_readback=True, has_independent_artifact=True)
    deep = score_components(has_request_response=True, has_readback=True, has_independent_artifact=True,
                            chain_depth=2)
    assert deep.components["chain_depth"] == W_CHAIN_DEPTH and deep.score == base.score + W_CHAIN_DEPTH
    assert score_components(chain_depth=1).components["chain_depth"] == 0

    # 7) PROBABLE-CAP composes as a separate axis: circular-only evidence (effect seen only in the skill's
    #    own log — no request_response / browser / independent artifact) sets probable_cap regardless of score.
    cap = score_components(has_readback=True, has_impact_artifact=True, has_independent_artifact=False)
    assert cap.probable_cap is True and any("probable" in f for f in cap.flags), cap
    # a request_response IS an independent artifact type, so asserting it alone lifts the cap.
    assert score_components(has_request_response=True).probable_cap is False
    assert score_components(has_browser_verification=True).probable_cap is False
    assert score_components(has_independent_artifact=True).probable_cap is False

    # 8) half-up rounding at the band edge: 74.5 -> 75 (PASS), not 74.
    assert _round_half_up(74.5) == 75 and _round_half_up(74.4) == 74

    # 9) finding extraction: a request_response + poc gives mechanical rr + independent; a dom_capture gives browser.
    f = {"evidence": [{"type": "request_response", "ref": "a"}, {"type": "poc_script", "ref": "b"}]}
    i = inputs_from_finding(f)
    assert i.has_request_response and i.has_independent_artifact and not i.white_box
    i2 = inputs_from_finding({"evidence": [{"type": "dom_capture", "ref": "d"}]})
    assert i2.has_browser_verification and i2.has_independent_artifact

    # 10) WHITE-BOX substitution: a code_citation (no request_response) satisfies the rr component, flagged.
    wb = {"evidence": [{"type": "code_citation", "file": "a.php", "line": 1, "snippet": "x"}]}
    iw = inputs_from_finding(wb)
    assert iw.white_box and iw.has_request_response and iw.has_independent_artifact
    rw = score(iw)
    assert rw.components["request_response"] == W_REQUEST_RESPONSE
    assert any("white-box" in f for f in rw.flags), rw

    # 11) circular-only finding (log/tool_output) -> no independent artifact -> probable_cap, low score -> KILL.
    circ = inputs_from_finding({"evidence": [{"type": "log", "ref": "x"}, {"type": "tool_output", "ref": "y"}]})
    assert not circ.has_independent_artifact
    rc = score(circ)
    assert rc.probable_cap is True and rc.decision == DECISION_KILL, rc

    # 11a) OOB-CALLBACK substitution (blind/OOB family): an attributable oob_callback is an INDEPENDENT
    #      artifact and substitutes for the request/response component — it lifts the probable_cap and is
    #      the decisive proof the blind SSRF/XXE/deser/cmd-inj recorded. Previously this proof was logged as
    #      tool_output (circular) and mislabeled probable_cap/under-scored; now it scores as the artifact it is.
    oob = inputs_from_finding({"evidence": [{"type": "oob_callback", "ref": "oob/dns-hit.json"}]})
    assert oob.oob_callback and oob.has_request_response and oob.has_independent_artifact
    ro = score(oob)
    assert ro.components["request_response"] == W_REQUEST_RESPONSE and ro.probable_cap is False
    assert any("oob-callback" in f for f in ro.flags), ro
    # a FULLY-proven blind finding (oob callback + reviewer-confirmed readback + impact, deterministic) -> PASS,
    # not the circular-only DOWNGRADE+cap it used to land on.
    rof = score(EvidenceInputs(has_request_response=True, oob_callback=True, has_independent_artifact=True,
                               has_readback=True, has_impact_artifact=True))
    assert rof.score == 75 and rof.decision == DECISION_PASS and rof.probable_cap is False, rof

    # 11b) BROWSER dom_capture substitution: a dom_capture of the sink firing substitutes for the request/
    #      response component (parallel to white-box) AND still earns browser_verification — a fully-proven
    #      DOM-XSS no longer scores 70/DOWNGRADE on whether an evidentially-irrelevant page-load pair was saved.
    dom = inputs_from_finding({"evidence": [{"type": "dom_capture", "ref": "dom/exec.html"}]})
    assert dom.dom_capture and dom.has_request_response and dom.has_browser_verification
    rd = score(EvidenceInputs(has_request_response=True, dom_capture=True, has_browser_verification=True,
                              has_independent_artifact=True, has_readback=True, has_impact_artifact=True))
    # 20 rr + 20 readback + 20 impact + 15 browser + 15 reliability = 90 -> PASS (was 70 DOWNGRADE without rr).
    assert rd.score == 90 and rd.decision == DECISION_PASS, rd
    assert any(f.startswith("browser:") for f in rd.flags), rd
    # a dom_capture ALONE (derived, no reviewer readback/impact) stays BELOW the kill floor -> lowers no bar.
    assert score(inputs_from_finding({"evidence": [{"type": "dom_capture", "ref": "d"}]})).decision == DECISION_KILL
    # a real request_response always wins: no substitution flag fires when the captured pair is present.
    rr_present = inputs_from_finding({"evidence": [{"type": "request_response", "ref": "a"},
                                                   {"type": "oob_callback", "ref": "b"},
                                                   {"type": "dom_capture", "ref": "c"}]})
    assert not rr_present.oob_callback and not rr_present.dom_capture and rr_present.has_request_response

    # 12) aggregate: measured numbers over a mixed set (one reviewer-scored PASS + one derived KILL).
    agg = aggregate([
        {"id": "RS-2026-001", "evidence_score": {"score": 80, "decision": "pass",
                                                 "reliability_runs": 0, "reliability_hits": 0}},
        {"id": "RS-2026-002", "evidence": [{"type": "log", "ref": "x"}]},
    ])
    assert agg["n"] == 2 and agg["scored_by_reviewer"] == 1 and agg["derived"] == 1
    assert agg["by_decision"]["pass"] == 1 and agg["by_decision"]["kill"] == 1
    assert agg["probable_capped"] == 1 and agg["max"] == 80
    assert aggregate([])["n"] == 0

    # 13) decision bands at the exact boundaries.
    assert decision_for(54) == DECISION_KILL and decision_for(55) == DECISION_DOWNGRADE
    assert decision_for(74) == DECISION_DOWNGRADE and decision_for(75) == DECISION_PASS

    # 14) MEASURED reliability intake: reproduce.py's {runs,hits,hit_rate} feeds the reliability inputs,
    #     and the legacy reliability_runs/reliability_hits spellings are accepted too.
    assert reliability_from_json({"runs": 5, "hits": 4, "hit_rate": 0.8}) == (5, 4)
    assert reliability_from_json('{"runs": 10, "hits": 6}') == (10, 6)
    assert reliability_from_json({"reliability_runs": 7, "reliability_hits": 7}) == (7, 7)
    assert reliability_from_json({"hits": -3}) == (0, 0)  # garbage clamps to 0, never raises
    # a measured flaky harness result (3/5 < 0.8) prorates + flags, exactly like the asserted path.
    runs, hits = reliability_from_json({"runs": 5, "hits": 3})
    rm = score_components(has_request_response=True, has_readback=True, has_impact_artifact=True,
                          reliability_runs=runs, reliability_hits=hits)
    assert any("race/timing" in f for f in rm.flags) and rm.reliability_runs == 5, rm

    # 15) EXECUTION-OUTCOME discount (T2.6, folds in T1.1): a fail/unknown wire outcome does NOT satisfy the
    #     request_response + readback components, and is flagged. 'success' (the default) is unchanged.
    good = score_components(has_request_response=True, has_readback=True, has_impact_artifact=True,
                            has_independent_artifact=True)  # outcome defaults to success -> 75 PASS
    assert good.score == 75 and good.decision == DECISION_PASS, good
    bad = score_components(has_request_response=True, has_readback=True, has_impact_artifact=True,
                           has_independent_artifact=True, dynamic_outcome="fail")
    assert bad.components["request_response"] == 0 and bad.components["readback"] == 0, bad
    assert bad.score == 35 and bad.decision == DECISION_KILL, bad  # only 20 impact + 15 reliability
    assert any("execution-outcome" in f for f in bad.flags), bad
    # 'unknown' discounts identically to 'fail'.
    unk = score_components(has_request_response=True, has_readback=True, dynamic_outcome="unknown")
    assert unk.components["request_response"] == 0 and unk.components["readback"] == 0, unk
    # WHITE-BOX is exempt — a code_citation is not a wire artifact, so a non-success outcome never discounts it.
    wb = score(EvidenceInputs(has_request_response=True, white_box=True, has_independent_artifact=True,
                              has_readback=True, dynamic_outcome="fail"))
    assert wb.components["request_response"] == W_REQUEST_RESPONSE and wb.components["readback"] == W_READBACK, wb

    # 16) receipts-fed discount via inputs_from_finding (the injected T1.1 seam): a dynamic request_response
    #     whose receipt resolves to fail is discounted; a success receipt (or operator-captured) keeps credit;
    #     receipts=None leaves full credit (byte-identical to before).
    fdyn = {"evidence": [{"type": "request_response", "ref": "e.txt", "receipt_id": "rcpt-abc"}]}
    assert inputs_from_finding(fdyn).dynamic_outcome == "success"               # no receipts -> trusted
    assert inputs_from_finding(fdyn, {"rcpt-abc": "fail"}).dynamic_outcome == "fail"
    assert inputs_from_finding(fdyn, {"rcpt-abc": "success"}).dynamic_outcome == "success"
    assert inputs_from_finding(fdyn, {}).dynamic_outcome == "success"          # empty map -> unchanged
    assert inputs_from_finding(fdyn, {"other": "fail"}).dynamic_outcome == "unknown"  # no matching receipt
    op = {"evidence": [{"type": "dom_capture", "ref": "d.html", "receipt_id": "operator-captured"}]}
    assert inputs_from_finding(op, {"x": "fail"}).dynamic_outcome == "success"  # operator-captured -> exempt
    # a code_citation-only finding is never outcome-discounted (no dynamic item).
    wbf = {"evidence": [{"type": "code_citation", "file": "a.php", "line": 1, "snippet": "x"}]}
    assert inputs_from_finding(wbf, {"x": "fail"}).dynamic_outcome == "success"
    # end-to-end: a confirmed-looking dynamic finding with a FAIL receipt scores KILL, not a pass.
    rfail = score(inputs_from_finding(fdyn, {"rcpt-abc": "fail"}))
    assert rfail.components["request_response"] == 0 and rfail.decision == DECISION_KILL, rfail

    print("evidence_score selftest: OK")


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        selftest()
    else:
        sys.exit(main())
