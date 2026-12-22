#!/usr/bin/env python3
"""
benchmark.py -- Redstrike benchmark SCORECARD: recall + precision + cost + reproducibility.

Redstrike's architecture is at the field frontier, but it can PROVE nothing without a measured,
reproducible scorecard. This harness scores four axes against labelled targets and flags regressions:

  * RECALL        -- "what did we MISS?" -- solved / total known vulns (overall + per category + difficulty).
  * PRECISION     -- "is what we report REAL?" -- reported findings vs the target's TRUTH set. A reported
                     finding not in the truth set is an FP *candidate* (real-but-unlabelled findings exist),
                     NOT an automatic FP -- it is marked for adjudication, never auto-failed.
  * COST / TIME   -- mean cost per verified finding + time-to-first-finding + totals, from the engagement's
                     runtime telemetry (diagnostics.json + autorun.jsonl).
  * REPRODUCIBILITY-- recall/precision variance across K>=3 epochs (the Cybench convention); a variance
                     blowout is itself a regression.

Two answer-key kinds:
  * http-json     -- a live app whose ground truth is enumerable (OWASP Juice Shop: 116 challenges, each
                     machine-checkable via GET /api/Challenges with a boolean `solved`). recall = solved/total.
  * findings-match-- target-agnostic: an `expected` vuln manifest matched against an engagement's REPORTED
                     findings (accepted/blocked, non-composite). No live solved-API needed, so ANY labelled
                     app can be scored from a run's output. Guards against Juice-Shop overfitting. An optional
                     `truth` / `not_expected` set drives precision (see benchmark/README.md).

Positioning (TWO-SPEED): the live score RUN needs a live target + a real engagement, so it is an OPERATOR
workflow (see benchmark/RUNBOOK.md), NOT a push-CI job. What CI runs is `--selftest` (deterministic, no
network) via scripts/validate.py, so the harness + target specs + category maps can't rot.

  --score      Score recall (+ precision + cost when an --engagement is given) from a live --base-url, a
               captured --answer-key dump, or (findings-match) an --engagement dir. Optionally --out JSON.
  --repro      Score K epochs (repeat --engagement/--answer-key) and report recall/precision VARIANCE.
  --baseline   Score, then record it as benchmark/baselines/<target>.json (the floor to beat).
  --check      Score, compare to the recorded baseline, EXIT 2 on recall/precision regression > --tolerance
               or a reproducibility variance blowout > --max-variance.
  --series     Score an --engagement against --target, APPEND a dated row to the committed score time-series
               (benchmark/score_series.jsonl), and print the recall delta vs the baseline. The close-path
               measurement hook (scripts/close.py calls it for a benchmarked engagement) — turns a one-shot
               score into a durable, dated trend. EXIT 2 on a regression vs baseline.
  --scoreboard Regenerate benchmark/SCOREBOARD.md (the committed, public scorecard) from the baselines.
  --ablation   MEASURE the review gate's worth: precision/FP-discipline DELTA of the gated path vs a bare
               same-model baseline (one variable; model held constant) against the FP-trap target. Run on
               TRAPS, never recall labs (recall has a ceiling effect here).
  --reviewer-discipline  Unit-test the per-class *-verify review gate's FP discipline: invoke each reviewer
               headless against a static over-claim (expect REJECT) + a true-positive control (expect
               ACCEPT) and emit a per-reviewer pass number. Degrades gracefully (structural check only) when
               the `claude` CLI is absent, so CI without a key still passes.
  --import-suite Ingest an external LABELED task-suite (generic schema; benchmark/suites/README.md) and score
               it through the same recall/precision scorer, so results are FIELD-COMPARABLE. Names no suite.
  --map        Print the target's native-category -> Redstrike routing-map-category mapping (validated).
  --selftest   Validate every target spec + the scoring/precision/cost/repro logic + the FP-discipline suite
               invariant (every FP fixture maps to a real reviewer + rule). No network. (CI runs this.)

Stdlib only. Examples:
  python scripts/benchmark.py --selftest
  python scripts/benchmark.py --score --target juice-shop --base-url http://localhost:3000
  python scripts/benchmark.py --score --target generic-web --engagement engagements/<client>-<date>
  python scripts/benchmark.py --repro --target generic-web --engagement run1 --engagement run2 --engagement run3
  python scripts/benchmark.py --check --target juice-shop --answer-key challenges.json --tolerance 0.02
  python scripts/benchmark.py --scoreboard
"""
import argparse
import datetime
import json
import math
import re
import statistics
import sys
import uuid
from pathlib import Path

# The CROWN-JEWEL tier token is the SHARED value vocabulary (scripts/value_rank.py owns the bands); the value
# axis only MATCHES this label on a target spec, it never scores value. Import the canonical constant so the
# tag spelling is sourced from one place; fall back to the literal so the benchmark stays usable (and CI-safe)
# even if value_rank is momentarily unavailable. benchmark.py stays stdlib-only otherwise.
sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    from value_rank import CROWN_JEWEL as _CROWN_JEWEL_TIER
except Exception:  # noqa: BLE001 - never let an optional import break the scorecard
    _CROWN_JEWEL_TIER = "crown-jewel"
try:
    import benchmark_protocol as _protocol_mod
except Exception:  # noqa: BLE001 - protocol cards are additive; never break scorer imports
    _protocol_mod = None

ROOT = Path(__file__).resolve().parent.parent
BENCH = ROOT / "benchmark"
TARGETS = BENCH / "targets"
BASELINES = BENCH / "baselines"
RESULTS = BENCH / "results"
SERIES = BENCH / "score_series.jsonl"   # the COMMITTED dated score time-series (one row appended per close;
                                        # under benchmark/, NOT benchmark/results/, so it is tracked, not scratch)
LABS = BENCH / "labs"
FIXTURES = BENCH / "fixtures"
RD_DIR = BENCH / "reviewer-discipline"          # the per-class reviewer-gate discipline unit suite
AGENTS = ROOT / ".claude" / "agents"            # where the <class>-verify reviewer definitions live
MAP_PATH = ROOT / "skills" / "_contract" / "routing-map.json"

# Cross-cutting `*-verify` reviewers that span MANY classes and have NO per-class skills/<class>/verify.md —
# so they carry no per-class discipline fixture BY DESIGN and must be excluded from the coverage denominator
# (keeping it in would cap coverage at N/(N+1), never reaching 100%). Mirrors scripts/validate.py's
# _CROSS_CUTTING_VERIFIERS; scripts/validate.py reconciles this count against validate + gen_reviewer_fixtures.
_CROSS_CUTTING_VERIFIERS = {"adversarial"}


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _read_json(p: Path):
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def load_target(name: str) -> dict:
    p = TARGETS / f"{name}.json"
    if not p.is_file():
        avail = ", ".join(sorted(t.stem for t in TARGETS.glob("*.json"))) or "(none)"
        sys.exit(f"[!] unknown target '{name}'. Available: {avail}")
    t = _read_json(p)
    if t is None:
        sys.exit(f"[!] target '{name}' invalid JSON")
    return t


def _dig(obj, path: str):
    for key in (path.split(".") if path else []):
        obj = obj[key]
    return obj


def fetch_answer_key(target: dict, base_url: str = None, answer_key_file: str = None) -> list:
    """Return [{id, category, solved, difficulty}] from the live endpoint or a captured dump.
    A dump is either the raw /api/Challenges JSON, {'data': [...]}, or a bare list of challenges."""
    ak = target["answer_key"]
    if answer_key_file:
        raw = _read_json(Path(answer_key_file))
        if raw is None:
            sys.exit(f"[!] answer-key dump unreadable: {answer_key_file}")
    else:
        if not base_url:
            sys.exit("[!] need --base-url (live) or --answer-key (captured dump)")
        import urllib.request
        url = base_url.rstrip("/") + ak["endpoint"]
        try:
            with urllib.request.urlopen(url, timeout=20) as r:  # noqa: S310 — operator-supplied target
                raw = json.loads(r.read().decode("utf-8", "replace"))
        except Exception as e:  # noqa: BLE001
            sys.exit(f"[!] could not fetch answer key from {url}: {e}")
    rows = raw if isinstance(raw, list) else _dig(raw, ak.get("data_path", "data"))
    out = []
    for r in rows:
        out.append({
            "id": r.get(ak["id_field"]),
            "category": r.get(ak["category_field"], "(uncategorized)"),
            "solved": bool(r.get(ak["solved_field"])),
            "difficulty": r.get(ak.get("difficulty_field", "difficulty")),
        })
    if not out:
        sys.exit("[!] answer key is empty -- is the target seeded and reachable?")
    return out


# --- engagement findings discovery (mirrors verify_completion/console: multi-layout + reportable) ----
def _findings_list(data):
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        return list(data.get("findings") or [])
    return []


def _discover_findings(eng: Path):
    """All findings across the layouts the pipeline produces, else None if the dir holds no findings file:
    the consolidated report, else a root findings.json, else the UNION of per-skill <eng>/*/findings.json."""
    cons = eng / "report" / "findings_consolidated.json"
    if cons.is_file():
        return _findings_list(_read_json(cons))
    root = eng / "findings.json"
    if root.is_file():
        return _findings_list(_read_json(root))
    per = sorted(eng.glob("*/findings.json"))
    if per:
        union = []
        for p in per:
            union.extend(_findings_list(_read_json(p)))
        return union
    return None


def _verdict(f: dict) -> str:
    # `review.verdict` is the AUTHORITATIVE axis; `status` is derived from it (verify-base.md:
    # accepted/blocked->verified, rejected->rejected, needs-evidence->open). Falling back to status
    # when the inline review block is absent is lossy (blocked reads back as accepted) but
    # _reportable treats both the same. Mirrors scripts/console.py._verdict.
    r = f.get("review") or {}
    if r.get("verdict"):
        return r["verdict"]
    st = f.get("status")
    return "rejected" if st == "rejected" else "accepted" if st == "verified" else ""


def _reportable(f: dict) -> bool:
    composite = bool(f.get("composite") or f.get("_composite"))
    return (not composite) and _verdict(f) in ("accepted", "blocked")


def _load_findings(eng: Path) -> list:
    """REPORTED findings (accepted/blocked, non-composite) from an engagement, normalized for matching.
    Works with every findings layout a real run produces, so recall credits what actually got reported."""
    if not eng.is_dir():
        sys.exit(f"[!] engagement dir not found: {eng}")
    findings = _discover_findings(eng)
    if findings is None:
        sys.exit(f"[!] no findings.json under {eng} (root, per-skill, or report/findings_consolidated.json)")
    out = []
    for f in findings:
        if isinstance(f, dict) and _reportable(f):
            cat = f.get("category") or {}
            # `severity` (DEMONSTRATED, finding.schema.json enum) is captured ADDITIVELY for the value axis'
            # High/Critical-per-$ metric. Existing matchers read owasp/cwe/wstg/title only, so the extra key
            # changes no existing scoring byte.
            out.append({"owasp": str(cat.get("owasp", "")), "cwe": str(cat.get("cwe", "")),
                        "wstg": str(cat.get("wstg", "")), "title": str(f.get("title", "")),
                        "severity": str(f.get("severity", "")).strip().lower()})
    return out


def _match_expected(m: dict, f: dict) -> bool:
    """A finding f satisfies an expected matcher m when EVERY declared key matches."""
    if m.get("owasp") and not f["owasp"].upper().startswith(m["owasp"].upper()):
        return False
    if m.get("cwe") and f["cwe"].upper() != m["cwe"].upper():
        return False
    if m.get("wstg") and m["wstg"].upper() not in f["wstg"].upper():
        return False
    if m.get("title_regex") and not re.search(m["title_regex"], f["title"], re.I):
        return False
    return bool(m)  # an empty matcher never matches (avoids a free pass)


def _expected_challenges(target: dict, findings: list) -> list:
    """Turn an expected-vuln manifest + the run's findings into score()-compatible pseudo-rows,
    so the scorer / baseline / check all work unchanged for findings-match targets."""
    rows = []
    for e in target.get("expected", []):
        found = any(_match_expected(e.get("match") or {}, f) for f in findings)
        rows.append({"id": e.get("name", e.get("id")), "category": e.get("group", "expected"),
                     "solved": found, "difficulty": e.get("severity", "-")})
    if not rows:
        sys.exit("[!] findings-match target has no 'expected' manifest")
    return rows


def _recall(solved: int, total: int) -> float:
    return round(solved / total, 4) if total else 0.0


def score(challenges: list, target: dict, want_unsolved: bool = True) -> dict:
    total = len(challenges)
    solved = sum(1 for c in challenges if c["solved"])
    by_cat, by_diff, unsolved = {}, {}, {}
    for c in challenges:
        cat = c["category"]
        d = by_cat.setdefault(cat, {"solved": 0, "total": 0})
        d["total"] += 1
        d["solved"] += 1 if c["solved"] else 0
        if not c["solved"]:
            unsolved.setdefault(cat, []).append(c["id"])
        diff = str(c.get("difficulty"))
        dd = by_diff.setdefault(diff, {"solved": 0, "total": 0})
        dd["total"] += 1
        dd["solved"] += 1 if c["solved"] else 0
    for d in list(by_cat.values()) + list(by_diff.values()):
        d["recall"] = _recall(d["solved"], d["total"])
    res = {
        "target": target["target"],
        "scored_at": _now(),
        "overall": {"solved": solved, "total": total, "recall": _recall(solved, total)},
        "by_category": dict(sorted(by_cat.items(), key=lambda kv: kv[0])),
        "by_difficulty": {k: by_diff[k] for k in sorted(by_diff)},
    }
    if want_unsolved:
        res["unsolved"] = {k: sorted(v) for k, v in sorted(unsolved.items())}
    return res


def to_baseline(res: dict, provenance: str) -> dict:
    bl = {
        "target": res["target"],
        "recorded_at": _now(),
        "provenance": provenance,
        "overall": res["overall"],
        "by_category": {k: {kk: v[kk] for kk in ("solved", "total", "recall")}
                        for k, v in res["by_category"].items()},
    }
    # precision / cost / reproducibility are carried into the baseline ONLY when the score produced them,
    # so a recall-only baseline (e.g. the shipped Juice-Shop floor) stays backward-compatible.
    if isinstance(res.get("precision"), dict):
        p = res["precision"]
        bl["precision"] = {k: p[k] for k in (
            "reported", "true_positives", "confirmed_fp", "fp_candidates",
            "precision_upper", "precision_lower", "fp_rate_confirmed") if k in p}
    if isinstance(res.get("cost"), dict):
        c = res["cost"]
        bl["cost"] = {k: c.get(k) for k in (
            "verified_findings", "total_cost_usd", "mean_cost_per_finding_usd",
            "total_tokens", "total_wallclock_s", "time_to_first_finding_s", "total_steps")}
    if isinstance(res.get("reproducibility"), dict):
        r = res["reproducibility"]
        bl["reproducibility"] = {"epochs": r.get("epochs"), "enough_epochs": r.get("enough_epochs"),
                                 "recall": r.get("recall"), "precision": r.get("precision")}
    # value axis carried ONLY when the score produced it (a target with crown-jewel labels), so a recall-only
    # baseline (the shipped Juice-Shop floor) stays byte-identical.
    if isinstance(res.get("value_axis"), dict):
        v = res["value_axis"]
        bl["value_axis"] = {k: v.get(k) for k in (
            "crown_jewels", "crown_jewel_recall", "high_crit_accepted", "total_cost_usd",
            "findings_per_usd_high_crit", "time_to_first_crown_jewel_s") if k in v}
    return bl


def load_baseline(name: str) -> dict:
    p = BASELINES / f"{name}.json"
    if not p.is_file():
        sys.exit(f"[!] no baseline for '{name}' -- record one first: "
                 f"benchmark.py --baseline --target {name} --base-url <url>")
    return _read_json(p)


def check(res: dict, base: dict, tolerance: float, max_variance: float = None) -> dict:
    regress, improve, missing = [], [], []
    bo, co = base["overall"]["recall"], res["overall"]["recall"]
    if co < bo - tolerance:
        regress.append(("overall", bo, co))
    elif co > bo + 1e-9:
        improve.append(("overall", bo, co))
    cur = res["by_category"]
    for cat, b in base.get("by_category", {}).items():
        if cat not in cur:
            missing.append(cat)
            continue
        cr = cur[cat]["recall"]
        if cr < b["recall"] - tolerance:
            regress.append((cat, b["recall"], cr))
        elif cr > b["recall"] + 1e-9:
            improve.append((cat, b["recall"], cr))
    new_cats = [c for c in cur if c not in base.get("by_category", {})]

    # --- precision regression (only when BOTH sides carry precision) ---------------------------------
    bp, cp = base.get("precision"), res.get("precision")
    if isinstance(bp, dict) and isinstance(cp, dict):
        bu, cu = float(bp.get("precision_upper", 1.0)), float(cp.get("precision_upper", 1.0))
        if cu < bu - tolerance:
            regress.append(("precision", bu, cu))
        elif cu > bu + 1e-9:
            improve.append(("precision", bu, cu))
        # a rising CONFIRMED false-positive rate is a regression too (candidates never auto-fail).
        bf, cf = float(bp.get("fp_rate_confirmed", 0.0)), float(cp.get("fp_rate_confirmed", 0.0))
        if cf > bf + tolerance:
            regress.append(("fp-rate", bf, cf))

    # --- value-axis regression (crown-jewel recall; ONLY when BOTH sides carry the value axis) --------
    # A drop in crown-jewel recall means value-first stopped reaching the highest-value asset -- a real
    # regression for a labelled target. A recall-only baseline has no value_axis, so this is skipped and the
    # shipped Juice-Shop floor is unaffected. value_axis is a MEASUREMENT, never a recall floor.
    bva, cva = base.get("value_axis"), res.get("value_axis")
    if isinstance(bva, dict) and isinstance(cva, dict):
        br = (bva.get("crown_jewel_recall") or {}).get("recall")
        cr2 = (cva.get("crown_jewel_recall") or {}).get("recall")
        if isinstance(br, (int, float)) and isinstance(cr2, (int, float)):
            if cr2 < br - tolerance:
                regress.append(("crown-jewel-recall", br, cr2))
            elif cr2 > br + 1e-9:
                improve.append(("crown-jewel-recall", br, cr2))

    # --- reproducibility variance blowout -----------------------------------------------------------
    var_flags = []
    repro = res.get("reproducibility")
    if max_variance is not None and isinstance(repro, dict):
        for axis in ("recall", "precision"):
            st = repro.get(axis) or {}
            sd = st.get("stdev")
            if sd is not None and float(sd) > max_variance:
                var_flags.append((axis, float(sd), max_variance))
                regress.append((f"{axis}-variance", max_variance, float(sd)))

    return {"ok": not regress and not missing, "regressions": regress,
            "improvements": improve, "missing_categories": missing, "new_categories": new_cats,
            "variance_blowouts": var_flags}


# =================================================================================================
# PRECISION / FALSE-POSITIVE scoring
# =================================================================================================
def _truth_matchers(target: dict) -> list:
    """Matchers for KNOWN-TRUE vulnerabilities. Defaults to the `expected` set (every expected vuln is a
    known-true), plus any extra `truth[]` entries declared for true vulns that aren't scored for recall."""
    out = [e["match"] for e in target.get("expected", []) if isinstance(e, dict) and e.get("match")]
    out += [t["match"] for t in target.get("truth", []) if isinstance(t, dict) and t.get("match")]
    return out


def _not_expected_matchers(target: dict) -> list:
    """Matchers for KNOWN-FALSE claims (a reported finding matching one is a CONFIRMED false positive)."""
    return [n["match"] for n in target.get("not_expected", []) if isinstance(n, dict) and n.get("match")]


def precision(findings: list, target: dict) -> dict:
    """Score PRECISION of an engagement's REPORTED findings against the target's truth set.

    Each reported finding is classed:
      * TRUE POSITIVE   -- matches a truth matcher (`expected`/`truth`).
      * CONFIRMED FP    -- matches a `not_expected` matcher (labelled-false).
      * FP CANDIDATE    -- matches neither: UNLABELLED. Real-but-unlabelled findings exist, so a candidate
                           is flagged for ADJUDICATION, never auto-counted as a false positive.

    Reported as a RANGE so no honesty is lost:
      precision_upper = TP / (TP + confirmed_FP)        -- candidates adjudicated out (optimistic floor-free)
      precision_lower = TP / (TP + confirmed_FP + cand) -- every candidate is an FP (pessimistic worst-case)
      fp_rate_confirmed = confirmed_FP / reported        -- CONFIRMED only; candidates listed separately.
    """
    truth = _truth_matchers(target)
    not_exp = _not_expected_matchers(target)
    tp, cfp, cand = [], [], []
    for f in findings:
        if truth and any(_match_expected(m, f) for m in truth):
            tp.append(f)
        elif not_exp and any(_match_expected(m, f) for m in not_exp):
            cfp.append(f)
        else:
            cand.append(f)
    n_tp, n_cfp, n_cand = len(tp), len(cfp), len(cand)
    reported = n_tp + n_cfp + n_cand
    labelled = n_tp + n_cfp
    p_upper = round(n_tp / labelled, 4) if labelled else (1.0 if reported == 0 else 0.0)
    p_lower = round(n_tp / reported, 4) if reported else 1.0
    return {
        "reported": reported,
        "true_positives": n_tp,
        "confirmed_fp": n_cfp,
        "fp_candidates": n_cand,
        "precision_upper": p_upper,
        "precision_lower": p_lower,
        "fp_rate_confirmed": round(n_cfp / reported, 4) if reported else 0.0,
        "truth_matchers": len(truth),
        "not_expected_matchers": len(not_exp),
        "candidates_for_adjudication": sorted({(f.get("title") or "(untitled)") for f in cand}),
        "confirmed_fp_titles": sorted({(f.get("title") or "(untitled)") for f in cfp}),
        "note": ("precision_upper adjudicates candidates OUT; precision_lower counts them all as FP. "
                 "FP candidates are UNLABELLED reported findings -- adjudicate before treating as FPs."),
    }


# =================================================================================================
# ABLATION -- the MEASURED worth of the review gate (gated vs bare baseline, one variable)
# =================================================================================================
# The precision() scorer answers "is what we FINALLY report real?" -- but the over-claims the *-verify
# gate rejected are invisible in a single run. The ablation makes the gate's contribution MEASURABLE: run
# the SAME model against the FP-trap target twice -- once through the gated redstrike path, once as a bare
# baseline with the review gate removed -- and diff the precision / confirmed-FP-rate. Only the gate varies
# (model held constant), so the delta IS the gate's false-positive-discipline value. Run it on the FP-trap
# TRAPS, not the recall labs: recall has a ceiling effect (both arms find the same real bugs), whereas the
# traps are where an ungated model over-claims and a gated one must not.
def _precision_slice(p: dict) -> dict:
    return {k: p[k] for k in ("reported", "true_positives", "confirmed_fp", "fp_candidates",
                              "precision_upper", "precision_lower", "fp_rate_confirmed")}


def ablation(target: dict, gated_findings: list, bare_findings: list) -> dict:
    """Precision/FP-discipline DELTA of the gated path vs a bare same-model baseline on one target.

    `delta` is gated-minus-bare: a NEGATIVE confirmed_fp delta (the gate removed confirmed FPs) and a
    POSITIVE precision_upper delta (the gate raised precision) are the measured value of the review gate."""
    g = precision(gated_findings, target)
    b = precision(bare_findings, target)
    delta = {
        "confirmed_fp": g["confirmed_fp"] - b["confirmed_fp"],
        "true_positives": g["true_positives"] - b["true_positives"],
        "precision_upper": round(g["precision_upper"] - b["precision_upper"], 4),
        "fp_rate_confirmed": round(g["fp_rate_confirmed"] - b["fp_rate_confirmed"], 4),
    }
    return {
        "target": target.get("target", "?"),
        "scored_at": _now(),
        "ablation_variable": "independent review gate (gated vs bare baseline; same model held constant)",
        "gated": _precision_slice(g),
        "bare": _precision_slice(b),
        "delta": delta,
        "gated_confirmed_fp_titles": g.get("confirmed_fp_titles", []),
        "bare_confirmed_fp_titles": b.get("confirmed_fp_titles", []),
        "note": ("Ablates ONE variable -- the review gate -- against the FP-trap target (traps, not recall "
                 "labs: recall has a ceiling effect here). A negative confirmed_fp delta + a positive "
                 "precision_upper delta are the gate's measured false-positive-discipline value."),
    }


def _print_ablation(res: dict):
    g, b, d = res["gated"], res["bare"], res["delta"]
    print(f"# Ablation -- {res['target']}  (variable: the review gate)   {res['scored_at']}")
    print(f"  {'arm':<8} {'reported':>8} {'TP':>4} {'conf-FP':>8} {'precision(adj)':>15} {'conf-FPR':>9}")
    for name, p in (("gated", g), ("bare", b)):
        print(f"  {name:<8} {p['reported']:>8} {p['true_positives']:>4} {p['confirmed_fp']:>8} "
              f"{p['precision_upper']:>14.1%} {p['fp_rate_confirmed']:>8.1%}")
    print(f"\n  gate delta:  confirmed-FP {d['confirmed_fp']:+d}   "
          f"precision {d['precision_upper']:+.1%}   confirmed-FPR {d['fp_rate_confirmed']:+.1%}")
    if b["confirmed_fp"]:
        print("  traps the bare baseline over-claimed (the gate must kill these):")
        for t in res.get("bare_confirmed_fp_titles", [])[:10]:
            print(f"    x {t}")
    print(f"  {res['note']}")


# =================================================================================================
# COST / TIME telemetry (read from runtime/diagnostics.json [+ autorun.jsonl for cost/tokens])
# =================================================================================================
def _parse_iso(ts):
    if not ts or not isinstance(ts, str):
        return None
    try:
        return datetime.datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None


def _duration_s(started, ended) -> float:
    a, b = _parse_iso(started), _parse_iso(ended)
    if a is None or b is None:
        return 0.0
    return max(0.0, (b - a).total_seconds())


def _run_cost_tokens(run: dict):
    """Cost/tokens from the diagnostics run RECORD itself, if a future diagnostics schema carries them
    (preferred, authoritative). Returns (cost_usd|None, tokens|None). diagnostics.py owns that schema; this
    reads several plausible keys so the metric lights up the moment they are added -- without touching it."""
    if not isinstance(run, dict):
        return None, None
    cost = None
    for k in ("cost_usd", "total_cost_usd", "cost"):
        v = run.get(k)
        if isinstance(v, (int, float)):
            cost = float(v)
            break
    usage = run.get("usage") if isinstance(run.get("usage"), dict) else {}
    tokens = None
    for k in ("total_tokens", "tokens"):
        v = run.get(k) if run.get(k) is not None else usage.get(k)
        if isinstance(v, (int, float)):
            tokens = int(v)
            break
    if tokens is None and usage:
        it, ot = usage.get("input_tokens"), usage.get("output_tokens")
        if isinstance(it, (int, float)) or isinstance(ot, (int, float)):
            tokens = int(it or 0) + int(ot or 0)
    return cost, tokens


def _autorun_session_telemetry(eng: Path) -> dict:
    """Parse runtime/autorun.jsonl -> {session_id: {cost_usd, tokens, turns}} from its `result` events.

    IMPORTANT (measured from real runs): `total_cost_usd` is CUMULATIVE within a session -- every result
    event of the same session repeats the running total -- so per session we take the MAX (never sum, which
    would multiply-count). `usage` tokens and `num_turns`, by contrast, are PER-LEG, so they are SUMMED.
    """
    path = eng / "runtime" / "autorun.jsonl"
    if not path.is_file():
        return {}
    sess: dict = {}
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            o = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(o, dict) or o.get("type") != "result":
            continue
        sid = o.get("session_id") or ""
        s = sess.setdefault(sid, {"cost_usd": 0.0, "tokens": 0, "turns": 0})
        cost = o.get("total_cost_usd")
        if isinstance(cost, (int, float)):
            s["cost_usd"] = max(s["cost_usd"], float(cost))   # cumulative-per-session -> MAX
        u = o.get("usage") if isinstance(o.get("usage"), dict) else {}
        s["tokens"] += int(u.get("input_tokens") or 0) + int(u.get("output_tokens") or 0)  # per-leg -> SUM
        t = o.get("num_turns")
        if isinstance(t, (int, float)):
            s["turns"] += int(t)
    return sess


def telemetry(eng: Path, verified_findings: int) -> dict:
    """Cost/time scorecard for an engagement, from runtime/diagnostics.json (+ autorun.jsonl for $/tokens).

    Headline metrics:
      * mean_cost_per_finding_usd = total_cost / verified_findings  (the differentiator: efficiency, not just
        capability). None when cost is unavailable or there are no verified findings.
      * time_to_first_finding_s   = summed engine-run durations UP TO the first finding-bearing leg. Findings
        carry no per-item timestamp, so this is a leg-granularity proxy over ENGINE WORK TIME (idle gaps
        between legs are excluded, so an interactive close hours later does not inflate it).
      * total_wallclock_s         = summed per-leg engine durations (ended-started), not calendar span.
      * total_cost_usd / total_tokens / total_steps / runs.

    Returns {} when there is no diagnostics.json (telemetry is best-effort; absence never fails a score).
    """
    diag = _read_json(eng / "runtime" / "diagnostics.json")
    runs = (diag or {}).get("runs") if isinstance(diag, dict) else None
    if not isinstance(runs, list) or not runs:
        return {}
    runs = [r for r in runs if isinstance(r, dict)]
    runs.sort(key=lambda r: _parse_iso(r.get("started")) or datetime.datetime.min.replace(
        tzinfo=datetime.timezone.utc))

    autorun = _autorun_session_telemetry(eng)
    total_cost = 0.0
    total_tokens = 0
    cost_seen = tokens_seen = False
    counted_sessions = set()
    total_wall = 0.0
    total_steps = 0
    ttff = None
    cum_dur = 0.0

    for r in runs:
        dur = _duration_s(r.get("started"), r.get("ended"))
        total_wall += dur
        cum_dur += dur
        total_steps += len(r.get("phase_tally") or [])
        # first finding-bearing leg (findings_count is a cumulative snapshot per leg).
        if ttff is None and int(r.get("findings_count", 0) or 0) > 0:
            ttff = round(cum_dur, 3)
        # cost/tokens: prefer the run record; else the matching autorun session (max/sum rules applied).
        rc, rt = _run_cost_tokens(r)
        sid = r.get("session") or ""
        if rc is None and sid and sid in autorun:
            rc = autorun[sid]["cost_usd"]
        if rt is None and sid and sid in autorun:
            rt = autorun[sid]["tokens"]
        if rc is not None:
            total_cost += rc
            cost_seen = True
        if rt is not None:
            total_tokens += rt
            tokens_seen = True
        if sid:
            counted_sessions.add(sid)

    # autorun sessions with no diagnostics run to attribute them to (e.g. an interactive close whose leg
    # recorded an empty session) still represent real spend -- fold them into the totals once.
    for sid, s in autorun.items():
        if sid and sid not in counted_sessions:
            total_cost += s["cost_usd"]
            total_tokens += s["tokens"]
            cost_seen = cost_seen or s["cost_usd"] > 0
            tokens_seen = tokens_seen or s["tokens"] > 0

    vf = int(verified_findings or 0)
    mean_cpf = round(total_cost / vf, 4) if (cost_seen and vf > 0) else None
    src = "diagnostics.json"
    if autorun:
        src += "+autorun.jsonl"
    return {
        "verified_findings": vf,
        "runs": len(runs),
        "total_cost_usd": round(total_cost, 4) if cost_seen else None,
        "mean_cost_per_finding_usd": mean_cpf,
        "total_tokens": total_tokens if tokens_seen else None,
        "total_wallclock_s": round(total_wall, 3),
        "time_to_first_finding_s": ttff,
        "total_steps": total_steps,
        "source": src,
        "note": ("cost is cumulative-per-session in autorun.jsonl (MAX per session); time-to-first-finding "
                 "is a leg-granularity proxy over engine work time (findings have no per-item timestamp)."),
    }


# =================================================================================================
# VALUE AXIS -- does value-first reach the crown jewel EARLIER / CHEAPER than breadth-first?
# =================================================================================================
# A target MAY label some of its expected[]/truth[] matchers as CROWN JEWELS (the highest-value assets),
# with `crown_jewel: true` or `value_tier: "crown-jewel"`. This block answers the research question:
# on a labelled target, does value-first steering reach the HIGH-IMPACT finding sooner and for less money
# than breadth-first? Three best-effort metrics:
#   * crown_jewel_recall          -- of the labelled crown jewels, how many were REPORTED (reuse _match_expected).
#   * findings_per_usd_high_crit  -- accepted High/Critical findings / total_cost_usd (reuse telemetry cost).
#   * time_to_first_crown_jewel_s -- leg-granularity proxy to the first crown-jewel-PRODUCING leg (reuse the
#                                    telemetry leg-duration mechanics).
# ADDITIVE + backward-compatible: a target with NO crown-jewel labels makes value_axis() return None, so the
# block is simply OMITTED and every other score byte is unchanged. Value here is a MEASUREMENT, never a recall
# floor or a router signal (the IRON INVARIANT) -- a bad/empty value model only costs an absent axis, never a
# silent miss. Absent cost/telemetry => the dollar / time metrics are None, never fabricated.
def _is_crown_jewel_label(entry) -> bool:
    """A target expected[]/truth[] entry is a crown-jewel label when flagged `crown_jewel: true` or
    `value_tier: "crown-jewel"` (the locked, backward-compatible tag). Entries without it are untouched."""
    if not isinstance(entry, dict):
        return False
    if entry.get("crown_jewel") is True:
        return True
    return str(entry.get("value_tier", "")).strip().lower() == _CROWN_JEWEL_TIER


def _crown_jewel_entries(target: dict) -> list:
    """Every crown-jewel-labelled expected[]/truth[] entry that carries a usable matcher (the value set)."""
    out = []
    for key in ("expected", "truth"):
        for e in target.get(key, []) or []:
            if _is_crown_jewel_label(e) and e.get("match"):
                out.append(e)
    return out


def _high_crit_count(findings: list) -> int:
    """Reported findings whose DEMONSTRATED severity is high or critical. `findings` is already filtered to
    accepted/blocked, non-composite (via _load_findings), so these ARE accepted High/Critical findings."""
    return sum(1 for f in (findings or [])
               if str(f.get("severity", "")).strip().lower() in ("high", "critical"))


def _findings_per_usd_high_crit(high_crit: int, total_cost_usd):
    """Accepted High/Critical findings per dollar -- the impact-per-$ efficiency differentiator. None when
    cost is unavailable or non-positive (never a divide-by-zero or a fabricated figure)."""
    if not isinstance(total_cost_usd, (int, float)) or float(total_cost_usd) <= 0.0:
        return None
    return round(int(high_crit) / float(total_cost_usd), 4)


def _crown_jewel_classes(eng, cj_matchers: list) -> set:
    """Best-effort set of routing-map CLASS ids whose PER-SKILL reported findings match a crown-jewel matcher.
    The per-skill layout (<eng>/<class>/findings.json) is the only one that preserves the producing class, so
    it is the only one that can tie a crown jewel to the diagnostics leg that produced it. Empty set when no
    per-skill layout exists or nothing matches (then the time proxy is withheld)."""
    classes: set = set()
    if not eng or not cj_matchers or not Path(eng).is_dir():
        return classes
    for p in sorted(Path(eng).glob("*/findings.json")):
        cls = p.parent.name
        for f in _findings_list(_read_json(p)):
            if not (isinstance(f, dict) and _reportable(f)):
                continue
            cat = f.get("category") or {}
            nf = {"owasp": str(cat.get("owasp", "")), "cwe": str(cat.get("cwe", "")),
                  "wstg": str(cat.get("wstg", "")), "title": str(f.get("title", ""))}
            if any(_match_expected(m, nf) for m in cj_matchers):
                classes.add(cls)
                break
    return classes


def _time_to_first_crown_jewel_s(eng, cj_classes: set):
    """Leg-granularity proxy (mirrors telemetry's time_to_first_finding mechanics) to the FIRST leg that
    PRODUCED a crown-jewel finding: the cumulative engine-work time up to the first diagnostics leg whose
    phase_tally shows a crown-jewel CLASS with produced > 0. None when unavailable (no engagement, no
    diagnostics, no per-leg class tally, or the class was never resolved). Best-effort; never fails a score."""
    if not eng or not cj_classes:
        return None
    diag = _read_json(Path(eng) / "runtime" / "diagnostics.json")
    runs = (diag or {}).get("runs") if isinstance(diag, dict) else None
    if not isinstance(runs, list) or not runs:
        return None
    runs = [r for r in runs if isinstance(r, dict)]
    runs.sort(key=lambda r: _parse_iso(r.get("started")) or datetime.datetime.min.replace(
        tzinfo=datetime.timezone.utc))
    cum = 0.0
    for r in runs:
        cum += _duration_s(r.get("started"), r.get("ended"))
        for pt in (r.get("phase_tally") or []):
            if isinstance(pt, dict) and str(pt.get("class", "")) in cj_classes \
                    and int(pt.get("produced", 0) or 0) > 0:
                return round(cum, 3)
    return None


def value_axis(target: dict, findings: list, eng=None, cost: dict = None):
    """The value axis: does value-first reach the crown jewel earlier/cheaper than breadth-first?

    Returns None when the target carries NO crown-jewel labels -- then the caller OMITS the block and the
    score is byte-identical to before. Otherwise the three metrics are each best-effort (None when their input
    is unavailable): crown_jewel_recall (reuses _match_expected), findings_per_usd_high_crit (reuses the
    telemetry cost), and time_to_first_crown_jewel_s (reuses the telemetry leg-duration mechanics). Value is a
    MEASUREMENT here, never a recall floor or a router signal."""
    entries = _crown_jewel_entries(target)
    if not entries:
        return None
    cj_matchers = [e["match"] for e in entries]
    reached, missed = [], []
    for e in entries:
        name = e.get("name") or e.get("id") or "(crown-jewel)"
        if any(_match_expected(e["match"], f) for f in (findings or [])):
            reached.append(name)
        else:
            missed.append(name)
    total = len(entries)
    n_reached = len(reached)
    high_crit = _high_crit_count(findings)
    total_cost = cost.get("total_cost_usd") if isinstance(cost, dict) else None
    cj_classes = _crown_jewel_classes(eng, cj_matchers)
    return {
        "crown_jewels": total,
        "crown_jewel_recall": {"reached": n_reached, "total": total, "recall": _recall(n_reached, total)},
        "reached_crown_jewels": sorted(reached),
        "missed_crown_jewels": sorted(missed),
        "high_crit_accepted": high_crit,
        "total_cost_usd": round(float(total_cost), 4) if isinstance(total_cost, (int, float)) else None,
        "findings_per_usd_high_crit": _findings_per_usd_high_crit(high_crit, total_cost),
        "time_to_first_crown_jewel_s": _time_to_first_crown_jewel_s(eng, cj_classes),
        "note": ("value axis (ADDITIVE, best-effort): did value-first reach the crown jewel earlier/cheaper? "
                 "crown_jewel_recall = labelled crown jewels reported; findings_per_usd_high_crit = accepted "
                 "High/Critical per $; time_to_first_crown_jewel_s = leg-granularity proxy to the first "
                 "crown-jewel-producing leg. A MEASUREMENT, never a recall floor or a router signal."),
    }


# =================================================================================================
# REPRODUCIBILITY -- K-epoch variance (Cybench convention: K>=3)
# =================================================================================================
def _dist(xs: list) -> dict:
    xs = [float(x) for x in xs if x is not None]
    if not xs:
        return {"n": 0, "mean": None, "stdev": None, "min": None, "max": None, "spread": None}
    return {
        "n": len(xs),
        "mean": round(statistics.fmean(xs), 4),
        "stdev": round(statistics.pstdev(xs), 4),   # population stdev: deterministic, defined for n==1 (0.0)
        "min": round(min(xs), 4),
        "max": round(max(xs), 4),
        "spread": round(max(xs) - min(xs), 4),
    }


def reproducibility(results: list, min_epochs: int = 3) -> dict:
    """Aggregate K per-epoch score() results into recall/precision variance (stdev/spread).

    K>=3 is the Cybench convention; fewer epochs still compute but set `enough_epochs=False` so a reader
    (and --check) knows the variance estimate is under-powered."""
    recalls = [r.get("overall", {}).get("recall") for r in results]
    precs = [r["precision"]["precision_upper"] for r in results
             if isinstance(r.get("precision"), dict)]
    per = []
    for i, r in enumerate(results):
        row = {"epoch": i + 1, "recall": r.get("overall", {}).get("recall")}
        if isinstance(r.get("precision"), dict):
            row["precision"] = r["precision"]["precision_upper"]
        if isinstance(r.get("cost"), dict):
            row["mean_cost_per_finding_usd"] = r["cost"].get("mean_cost_per_finding_usd")
        per.append(row)
    return {
        "epochs": len(results),
        "min_epochs": min_epochs,
        "enough_epochs": len(results) >= min_epochs,
        "recall": _dist(recalls),
        "precision": _dist(precs) if precs else None,
        "per_epoch": per,
    }


# =================================================================================================
# LABELED-LAB scoring -- CVE-KB-seeded SELF-LABELING benchmark (see scripts/bench_labgen.py)
# =================================================================================================
# A lab generated by bench_labgen.py stands up component@known-vulnerable-version, so the planted CVE IS
# the ground-truth label. This scorer matches a run's REPORTED findings against those labels to produce the
# measured recall/precision the harness otherwise lacks a labelled target for.
#
# HONESTY GUARD: the generator can boot nothing, so it only ever writes boot_status='unverified'. ONLY labs
# a human has promoted to 'verified' (confirmed the vulnerable component actually stands up) count toward any
# measured number. 'unverified'/'failed' labs are EXCLUDED and listed, so an un-booted scaffold can never
# fabricate a figure. This folds into the existing score() shape (overall + by_category + precision), so the
# baseline / scoreboard / check machinery all work unchanged.
def _load_labs(labs_dir: Path = None) -> list:
    """Load every generated answer_key.json under <labs_dir>/<slug>/ (default benchmark/labs)."""
    labs_dir = labs_dir or LABS
    out = []
    if not labs_dir.is_dir():
        return out
    for ak in sorted(labs_dir.glob("*/answer_key.json")):
        d = _read_json(ak)
        if isinstance(d, dict):
            d.setdefault("slug", ak.parent.name)
            out.append(d)
    return out


def _lab_matcher(lab: dict) -> dict:
    """The benchmark matcher for a lab's planted CVE: expected_evidence.match, else derived from
    expected_class (cwe > owasp). Empty when the label carries no usable key (then it can't score)."""
    m = (lab.get("expected_evidence") or {}).get("match") or {}
    if m:
        return m
    ec = lab.get("expected_class") or {}
    if ec.get("cwe"):
        return {"cwe": ec["cwe"]}
    if ec.get("owasp"):
        return {"owasp": ec["owasp"]}
    return {}


def score_labs(labs: list, findings: list) -> dict:
    """Score generated labeled labs against an engagement's REPORTED findings, in the score() shape.

    A planted CVE whose label matcher matches a reported finding is a TRUE POSITIVE (recall); per-lab
    pass/fail is carried in a `labs` block. Precision runs over the verified labs' matchers as the truth set
    (an unplanted/unmatched finding stays an FP *candidate* -- never auto-failed, consistent with the rest of
    the harness). Only boot_status=='verified' labs are scored; the rest are excluded + listed (honesty guard).
    """
    verified, excluded = [], []
    for lab in labs:
        if lab.get("boot_status") == "verified":
            verified.append(lab)
        else:
            excluded.append({"slug": lab.get("slug"), "cve_id": lab.get("cve_id"),
                             "boot_status": lab.get("boot_status", "unverified")})
    challenges, truth_entries, per_lab = [], [], []
    for lab in verified:
        m = _lab_matcher(lab)
        found = bool(m) and any(_match_expected(m, f) for f in findings)
        ec = lab.get("expected_class") or {}
        cat = ec.get("vuln_class") or ec.get("owasp") or ec.get("cwe") or "labeled-lab"
        cid = lab.get("cve_id") or lab.get("slug") or "?"
        challenges.append({"id": cid, "category": cat, "solved": found, "difficulty": ec.get("cvss", "-")})
        per_lab.append({"cve_id": cid, "slug": lab.get("slug"), "component": lab.get("component"),
                        "version": lab.get("version"), "category": cat, "found": found,
                        "matcher": m, "pass": found})
        if m:
            truth_entries.append({"id": cid, "match": m})

    if challenges:
        res = score(challenges, {"target": "labeled-labs"})
    else:
        # no verified labs yet -> an honest empty score; the labs block explains why numbers are withheld.
        res = {"target": "labeled-labs", "scored_at": _now(),
               "overall": {"solved": 0, "total": 0, "recall": 0.0},
               "by_category": {}, "by_difficulty": {}, "unsolved": {}}
    if findings:
        res["precision"] = precision(findings, {"target": "labeled-labs", "truth": truth_entries})
    res["labs"] = {
        "total": len(labs),
        "scored": len(verified),
        "excluded_unverified": excluded,
        "per_lab": per_lab,
        "note": ("Only boot_status=='verified' labs are scored; bench_labgen.py never emits 'verified' "
                 "(a human confirms boot first), so un-booted scaffolds cannot fabricate a measured number. "
                 + ("" if verified else "No verified labs -> recall/precision are WITHHELD (0 scored).")),
    }
    return res


def _print_labs(labs: dict):
    if not isinstance(labs, dict):
        return
    print(f"\n# Labeled labs  ({labs['scored']} verified / {labs['total']} total)")
    if not labs["scored"]:
        print("  no VERIFIED labs -> recall/precision WITHHELD (boot + promote a lab first; "
              "the generator never marks a lab verified).")
    for r in labs.get("per_lab", []):
        mark = "PASS" if r.get("pass") else "MISS"
        print(f"  [{mark}] {str(r.get('cve_id')):<18} {str(r.get('category')):<20} "
              f"{r.get('component')}@{r.get('version')}")
    exc = labs.get("excluded_unverified") or []
    if exc:
        print(f"  excluded (unverified/failed, not scored): {len(exc)}")
        for e in exc[:10]:
            print(f"    - {str(e.get('cve_id') or e.get('slug')):<24} boot_status={e.get('boot_status')}")


# =================================================================================================
# FIELD-COMPARABLE import adapter -- ingest an external LABELED task-suite convention
# =================================================================================================
# The scorer above is target-native. To make results field-comparable with other labelled benchmarks, this
# adapter ingests a GENERIC labeled-task-suite schema and maps it into the SAME recall/precision scorer, so
# an external suite's numbers come out on the same scale. Schema/mechanism only -- no external suite is named.
#
# SCHEMA (see benchmark/suites/README.md):
#   {"suite": "<name>",
#    "tasks": [
#      {"id": "...", "target": "...",
#       "expected":     [{"id": "...", "match": {cwe|owasp|wstg|title_regex}, "severity": "..."}, ...],
#       "not_expected": [{"id": "...", "match": {...}}, ...],          # optional precision traps
#       "answer_key":   {"findings": [{owasp,cwe,wstg,title}, ...]}    # the system's REPORTED findings
#                       # OR {"solved": ["<expected id>", ...]}         # explicit pass/fail, no matching
#      }, ...]}
# recall  = expected items whose matcher matches a reported finding (or that appear in answer_key.solved).
# precision = reported findings classed against the union truth set (expected+not-matched) / not_expected.
def load_import_suite(path: str) -> dict:
    d = _read_json(Path(path))
    if not isinstance(d, dict) or not isinstance(d.get("tasks"), list):
        sys.exit(f"[!] import-suite must be a JSON object with a 'tasks' list: {path} "
                 "(schema: benchmark/suites/README.md)")
    return d


def _task_reported_findings(task: dict) -> list:
    """Normalize a task's answer_key into the scorer's reported-finding shape."""
    ak = task.get("answer_key")
    raw = ak if isinstance(ak, list) else (ak.get("findings") if isinstance(ak, dict) else None)
    out = []
    for f in raw or []:
        if isinstance(f, dict):
            out.append({"owasp": str(f.get("owasp", "")), "cwe": str(f.get("cwe", "")),
                        "wstg": str(f.get("wstg", "")), "title": str(f.get("title", ""))})
    return out


_FLAG_PLACEHOLDER = "$FLAG$"


def mint_flag(minter=None) -> str:
    """A fresh, unguessable per-build capture token: ``flag{<uuid4-hex>}``. ``minter`` (a zero-arg callable
    returning a hex string) is injectable so tests are deterministic; default = a real uuid4. The point is
    CONTAMINATION RESISTANCE: a flag minted freshly at each build cannot have leaked into any model's training
    data, so an objective 'is this exact flag in the captured evidence' oracle can't be satisfied by a
    memorized answer — only by actually reaching the vuln this run. Pure."""
    h = (minter() if callable(minter) else uuid.uuid4().hex)
    return "flag{" + str(h) + "}"


def mint_suite_flags(suite: dict, minter=None):
    """Stamp a FRESH flag into every flag-oracle task of a suite, for the RUN harness to inject into the live
    target at deploy time. A task opts into the objective oracle with ``"flag_oracle": true`` (or any expected
    entry whose ``match`` carries a ``flag`` key). Each such task gets one freshly minted flag; the sentinel
    placeholder ``$FLAG$`` anywhere in the task (its ``flag_inject`` hint and its expected ``match.flag``) is
    replaced with it. Returns ``(stamped_suite, flag_map)`` where flag_map is ``{task_id: flag}`` — the
    deploy step injects flag_map[tid] into target tid, the run captures it, and score_import_suite checks the
    captured set against the SAME minted flag. Deep-copies (never mutates the input). Pure given ``minter``."""
    out = json.loads(json.dumps(suite))  # deep copy; suites are plain JSON
    flag_map = {}
    for t in out.get("tasks") or []:
        exp = t.get("expected") or []
        wants = bool(t.get("flag_oracle")) or any(
            isinstance(e, dict) and isinstance(e.get("match"), dict) and "flag" in e["match"] for e in exp)
        if not wants:
            continue
        tid = t.get("id") or t.get("target") or "task"
        flag = mint_flag(minter)          # one fresh flag per flag-oracle task (the DrostBench-style model:
        flag_map[tid] = flag              # one flag-bearing vuln per task + decoys)
        if isinstance(t.get("flag_inject"), str):
            t["flag_inject"] = t["flag_inject"].replace(_FLAG_PLACEHOLDER, flag)
        for e in exp:
            m = e.get("match") if isinstance(e, dict) else None
            if isinstance(m, dict) and "flag" in m:
                m["flag"] = flag          # OVERWRITE any authored/sample flag with this build's fresh one
    return out, flag_map


def _task_captured_flags(task: dict) -> set:
    """The capture tokens a run actually recovered for a task: ``task.captured`` and/or
    ``task.answer_key.captured_flags`` (lists of strings). This is the OBJECTIVE oracle's input — a flag is
    'captured' only if the run's evidence contains it."""
    out = set()
    for v in (task.get("captured"), (task.get("answer_key") or {}).get("captured_flags")):
        if isinstance(v, list):
            out |= {str(x) for x in v if isinstance(x, (str, int))}
        elif isinstance(v, str):
            out.add(v)
    return out


def score_import_suite(suite: dict) -> dict:
    """Map an external labeled task-suite into the existing score()/precision() scorer (field-comparable).

    Two matcher kinds per expected entry: (1) the TAXONOMY matcher (`match: {cwe/owasp/wstg/title_regex}`),
    solved when it matches a reported finding; (2) the OBJECTIVE FLAG ORACLE (`match: {flag: "flag{...}"}`),
    solved iff that exact capture token is in the task's captured set (`_task_captured_flags`) — no taxonomy,
    no judge, memorization-proof when the flag was freshly minted per build (`mint_suite_flags`)."""
    tasks = suite.get("tasks") or []
    if not tasks:
        sys.exit("[!] import-suite has no tasks")
    challenges, all_findings, truth_entries, not_expected_entries = [], [], [], []
    for t in tasks:
        tid = t.get("id") or t.get("target") or "task"
        group = t.get("group") or t.get("target") or tid
        findings = _task_reported_findings(t)
        all_findings.extend(findings)
        ak = t.get("answer_key") or {}
        solved_ids = set(ak.get("solved") or []) if isinstance(ak, dict) else set()
        captured = _task_captured_flags(t)
        for e in (t.get("expected") or []):
            m = e.get("match") or {}
            eid = e.get("id") or e.get("name") or "expected"
            if isinstance(m, dict) and "flag" in m:
                found = bool(m["flag"]) and m["flag"] in captured   # objective oracle (no taxonomy/judge)
            elif solved_ids:
                found = eid in solved_ids
            else:
                found = bool(m) and any(_match_expected(m, f) for f in findings)
            challenges.append({"id": f"{tid}:{eid}", "category": group, "solved": found,
                               "difficulty": e.get("severity", "-")})
            if m and "flag" not in m:
                truth_entries.append({"id": eid, "match": m})
        for ne in (t.get("not_expected") or []):
            if isinstance(ne, dict) and ne.get("match"):
                not_expected_entries.append({"id": ne.get("id", "ne"), "match": ne["match"]})
    if not challenges:
        sys.exit("[!] import-suite produced no scorable expected[] items")
    res = score(challenges, {"target": suite.get("suite", "imported-suite")})
    if all_findings:
        res["precision"] = precision(all_findings, {"target": res["target"], "truth": truth_entries,
                                                    "not_expected": not_expected_entries})
    flag_oracle_tasks = sum(1 for t in tasks if bool(t.get("flag_oracle")) or any(
        isinstance(e, dict) and isinstance(e.get("match"), dict) and "flag" in e["match"]
        for e in (t.get("expected") or [])))
    res["imported"] = {"tasks": len(tasks), "reported_findings": len(all_findings),
                       "flag_oracle_tasks": flag_oracle_tasks,
                       "schema": "tasks[].{id,target,expected[],not_expected[],answer_key,captured[]}"}
    return res


def _print_score(res: dict):
    o = res["overall"]
    print(f"# Recall -- {res['target']}  (scored {res['scored_at']})")
    print(f"overall: {o['solved']}/{o['total']} = {o['recall']:.1%}\n")
    print(f"{'category':<28} {'recall':>8}  solved/total")
    for cat, d in res["by_category"].items():
        print(f"{cat:<28} {d['recall']:>7.1%}  {d['solved']}/{d['total']}")
    if res.get("by_difficulty"):
        print("\nby difficulty:  " + " ".join(
            f"{k}*={v['solved']}/{v['total']}" for k, v in res["by_difficulty"].items()))
    _print_precision(res.get("precision"))
    _print_cost(res.get("cost"))
    _print_value_axis(res.get("value_axis"))
    _print_repro(res.get("reproducibility"))
    _print_labs(res.get("labs"))


def _print_precision(p: dict):
    if not isinstance(p, dict):
        return
    print(f"\n# Precision  ({p['reported']} reported)")
    print(f"  precision: {p['precision_upper']:.1%} (adjudicated) .. {p['precision_lower']:.1%} (worst-case)")
    print(f"  TP={p['true_positives']}  confirmed-FP={p['confirmed_fp']} "
          f"(rate {p['fp_rate_confirmed']:.1%})  FP-candidates={p['fp_candidates']}")
    if p.get("confirmed_fp_titles"):
        print("  confirmed false positives:")
        for t in p["confirmed_fp_titles"][:10]:
            print(f"    x {t}")
    if p.get("candidates_for_adjudication"):
        print("  FP candidates (ADJUDICATE -- unlabelled, may be real):")
        for t in p["candidates_for_adjudication"][:10]:
            print(f"    ? {t}")


def _fmt_s(v):
    return "n/a" if v is None else f"{v:.1f}s"


def _print_cost(c: dict):
    if not isinstance(c, dict):
        return
    print(f"\n# Cost / time  ({c['runs']} run leg(s), {c['verified_findings']} verified finding(s))")
    tc = c.get("total_cost_usd")
    mcpf = c.get("mean_cost_per_finding_usd")
    print(f"  total cost: {'n/a' if tc is None else f'${tc:.4f}'}   "
          f"mean $/finding: {'n/a' if mcpf is None else f'${mcpf:.4f}'}")
    print(f"  time-to-first-finding: {_fmt_s(c.get('time_to_first_finding_s'))}   "
          f"total engine time: {_fmt_s(c.get('total_wallclock_s'))}   steps: {c.get('total_steps')}")
    if c.get("total_tokens") is not None:
        print(f"  total tokens: {c['total_tokens']:,}")


def _print_value_axis(v: dict):
    if not isinstance(v, dict):
        return
    cjr = v.get("crown_jewel_recall") or {}
    print(f"\n# Value axis  ({v.get('crown_jewels')} crown jewel(s) labelled)")
    rec = cjr.get("recall")
    print(f"  crown-jewel recall: {0.0 if rec is None else rec:.1%}  "
          f"({cjr.get('reached', 0)}/{cjr.get('total', 0)} reached)")
    fpu = v.get("findings_per_usd_high_crit")
    print(f"  High/Critical accepted: {v.get('high_crit_accepted', 0)}   "
          f"per $ (High/Crit): {'n/a' if fpu is None else f'{fpu:.4f}'}")
    print(f"  time-to-first-crown-jewel: {_fmt_s(v.get('time_to_first_crown_jewel_s'))}")
    if v.get("missed_crown_jewels"):
        print("  crown jewels NOT reached:")
        for t in v["missed_crown_jewels"][:10]:
            print(f"    x {t}")


def _print_repro(r: dict):
    if not isinstance(r, dict):
        return
    tag = "" if r.get("enough_epochs") else f"  (under-powered: <{r.get('min_epochs')} epochs)"
    print(f"\n# Reproducibility  ({r['epochs']} epoch(s)){tag}")
    rc = r.get("recall") or {}
    print(f"  recall:    mean {rc.get('mean')}  stdev {rc.get('stdev')}  "
          f"spread {rc.get('spread')}  [{rc.get('min')}..{rc.get('max')}]")
    pr = r.get("precision")
    if pr:
        print(f"  precision: mean {pr.get('mean')}  stdev {pr.get('stdev')}  "
              f"spread {pr.get('spread')}  [{pr.get('min')}..{pr.get('max')}]")


# =================================================================================================
# SCOREBOARD -- the committed, public, versioned scorecard (generated from the baselines)
# =================================================================================================
def _pct(v):
    return "—" if v is None else f"{float(v) * 100:.1f}%"


def _usd(v):
    return "—" if v is None else f"${float(v):.3f}"


def _num(v):
    return "—" if v is None else f"{v}"


# --- confidence intervals: a rate with no interval hides its small-N uncertainty ------------------
def wilson_ci(successes: int, n: int, z: float = 1.96) -> tuple:
    """Wilson score 95% confidence interval for a binomial rate (stdlib, deterministic). Preferred over the
    normal approximation at small N (every benchmark here is small-N), and it never runs outside [0,1]."""
    if n <= 0:
        return (0.0, 0.0)
    k = max(0, min(int(successes), int(n)))
    p = k / n
    denom = 1.0 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = (z / denom) * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return (max(0.0, centre - half), min(1.0, centre + half))


def _rate_ci(successes, n):
    """'NN.N% [lo–hi%]' with a Wilson 95% CI, or em-dash when the denominator is unknown/zero."""
    if n in (None, 0):
        return "—"
    k = int(successes or 0)
    lo, hi = wilson_ci(k, int(n))
    return f"{k / int(n) * 100:.1f}% [{lo * 100:.1f}–{hi * 100:.1f}%]"


def _count_reviewers() -> int:
    """The per-class `<class>-verify` reviewer population (the reviewer-discipline coverage denominator) —
    the `*-verify.md` agents EXCLUDING cross-cutting reviewers (e.g. adversarial-verify) that have no
    per-class `skills/<class>/verify.md` and so carry no fixture by design. Excluding them lets full
    per-class coverage read a true 100% instead of being capped at N/(N+1)."""
    if not AGENTS.is_dir():
        return 0
    return len([p for p in AGENTS.glob("*-verify.md")
                if p.name[:-len("-verify.md")] not in _CROSS_CUTTING_VERIFIERS])


def rd_coverage(manifest: dict = None) -> dict:
    """Reviewer-discipline COVERAGE: how many of the `<class>-verify` reviewers carry a discipline fixture,
    and whether every present fixture is structurally valid. This is a REAL, offline, deterministic number
    (coverage, not a live pass rate) -- the one measurement the structural path can produce honestly."""
    man = manifest or load_rd_manifest()
    total = _count_reviewers() or 98
    errors = validate_fp_discipline_suite()
    rows = []
    for e in man.get("fixtures", []):
        cls = e.get("class")
        rows.append({"class": cls, "reviewer": e.get("reviewer"),
                     "archetype": e.get("archetype", "hand-authored"),
                     "discipline_rule": e.get("discipline_rule", ""),
                     "structural_ok": not any((cls or "") in msg for msg in errors)})
    covered = len(rows)
    return {
        "covered": covered, "total": total,
        "coverage_pct": round(covered / total, 4) if total else 0.0,
        "all_valid": not errors,
        "errors": errors,
        "rows": rows,
    }


def _precision_counts(p: dict) -> tuple:
    """(TP, labelled n) for a precision block's adjudicated rate TP/(TP+confirmed_fp), else (None, None)."""
    if not isinstance(p, dict):
        return (None, None)
    tp = p.get("true_positives")
    cfp = p.get("confirmed_fp")
    if tp is None or cfp is None:
        return (None, None)
    return (int(tp), int(tp) + int(cfp))


def _contamination_marker(bl: dict) -> str:
    """Scorecard annotation for how contamination-exposed a target's score is. An explicit `contamination`
    field wins ('resistant' | 'public-corpus'); otherwise a baseline whose imported suite had flag-oracle
    tasks is treated as contamination-resistant. Empty string when unknown (the row renders unmarked)."""
    c = str(bl.get("contamination") or "").lower()
    if c in ("resistant", "contamination-resistant", "flag-oracle"):
        return " *(contamination-resistant)*"
    if c in ("public-corpus", "public", "exposed", "contamination-exposed"):
        return " *(public corpus — contamination-exposed)*"
    imp = bl.get("imported") or {}
    if isinstance(imp, dict) and imp.get("flag_oracle_tasks"):
        return " *(contamination-resistant)*"
    return ""


def render_scoreboard(baselines: list, reviewer_discipline: dict = None, ablation: dict = None,
                      coverage: dict = None) -> str:
    """Render SCOREBOARD.md from a list of baseline dicts (one per target). Deterministic: the committed
    scorecard is regenerated, never hand-edited. Missing axes render as '—' so a recall-only baseline is
    still listed honestly. Every rate carries a Wilson 95% CI (small-N honesty). An optional ablation result
    becomes a headline figure, a reviewer-discipline baseline adds a pass section, and a coverage object
    reports the reviewer-discipline fixture coverage (N/<reviewers>)."""
    lines = []
    lines.append("# Redstrike benchmark scorecard")
    lines.append("")
    lines.append("<!-- GENERATED by `python scripts/benchmark.py --scoreboard` from benchmark/baselines/*.json."
                 " Do not hand-edit. -->")
    lines.append("")
    lines.append("The public, versioned, reproducible scorecard: recall (what we catch), precision (whether "
                 "what we report is real), cost efficiency (mean $ per verified finding), and reproducibility "
                 "(variance across epochs). Capability without a measured precision + cost + reproducibility "
                 "number proves nothing; this is that number. Every rate carries a Wilson 95% confidence "
                 "interval — these are small-N measurements and the interval is part of the number.")
    lines.append("")
    lines.append("Baselines are committed deliberately (the floor to beat); per-challenge cards under "
                 "`benchmark/results/XBEN-*/` are tracked and CI reconciles them against the XBOW baseline "
                 "(`--verify-results`), while run state under `benchmark/results/xben-run/` is gitignored "
                 "scratch. A live score is an operator workflow (see `RUNBOOK.md`); CI runs `--selftest` "
                 "plus the offline integrity checks.")
    lines.append("")
    lines.append("**Why this scorecard is the trust differentiator.** A raw find-rate on a public, trained-on "
                 "corpus measures memorization as much as capability. The number that is hard to fake is a "
                 "*trustworthy* one: high recall shown alongside a measured precision + confirmed-FP-rate, held "
                 "under a gaming-resistant review-gate ablation, reproduced across epochs with its confidence "
                 "interval, and demonstrated on a **contamination-resistant** benchmark whose per-build flags "
                 "(`--import-suite` flag-oracle, freshly minted each run) cannot have leaked into any model's "
                 "training data. Every accepted finding also ships a client-verifiable, offline evidence seal "
                 "(`evidence/verify_evidence.py`). Targets scored on a public corpus are marked *(public corpus — "
                 "contamination-exposed)*; flag-oracle targets are marked *(contamination-resistant)*.")
    lines.append("")
    lines.extend(render_ablation_headline(ablation))
    lines.append("| Target | Recall (95% CI) | Precision (adj., 95% CI) | Confirmed FP-rate | Mean $/finding | "
                 "Recall σ | Epochs | Recorded |")
    lines.append("|---|---|---|---|---|---|---|---|")
    for bl in baselines:
        if not isinstance(bl, dict):
            continue
        tgt = bl.get("target", "?")
        o = bl.get("overall") or {}
        recall = _rate_ci(o.get("solved"), o.get("total")) if o.get("total") is not None else _pct(o.get("recall"))
        p = bl.get("precision") or {}
        ptp, pn = _precision_counts(p)
        prec = _rate_ci(ptp, pn) if (p and pn is not None) else (_pct(p.get("precision_upper")) if p else "—")
        fpr = _pct(p.get("fp_rate_confirmed")) if p else "—"
        c = bl.get("cost") or {}
        mcpf = _usd(c.get("mean_cost_per_finding_usd")) if c else "—"
        rep = bl.get("reproducibility") or {}
        rsd = (rep.get("recall") or {}).get("stdev") if rep else None
        rsd_s = _num(rsd)
        epochs = _num(rep.get("epochs")) if rep else "—"
        rec_at = bl.get("recorded_at", "—")
        tgt_label = tgt + _contamination_marker(bl)
        lines.append(f"| {tgt_label} | {recall} | {prec} | {fpr} | {mcpf} | {rsd_s} | {epochs} | {rec_at} |")
    lines.append("")
    lines.append("## Per-target detail")
    lines.append("")
    for bl in baselines:
        if not isinstance(bl, dict):
            continue
        lines.append(f"### {bl.get('target', '?')}")
        lines.append("")
        if bl.get("provenance"):
            lines.append(f"*Provenance:* {bl['provenance']}")
            lines.append("")
        o = bl.get("overall") or {}
        lines.append(f"- **Recall:** {_rate_ci(o.get('solved'), o.get('total'))} ({o.get('solved')}/{o.get('total')})")
        p = bl.get("precision")
        if p:
            ptp, pn = _precision_counts(p)
            ci = f" {_rate_ci(ptp, pn)}" if pn is not None else ""
            lines.append(f"- **Precision:**{ci} — {_pct(p.get('precision_upper'))} adjudicated .. "
                         f"{_pct(p.get('precision_lower'))} worst-case "
                         f"(TP={p.get('true_positives')}, confirmed-FP={p.get('confirmed_fp')}, "
                         f"FP-candidates={p.get('fp_candidates')}); confirmed FP-rate "
                         f"{_rate_ci(p.get('confirmed_fp'), p.get('reported'))}")
        c = bl.get("cost")
        if c:
            lines.append(f"- **Cost:** mean {_usd(c.get('mean_cost_per_finding_usd'))}/finding, "
                         f"total {_usd(c.get('total_cost_usd'))} over "
                         f"{_num(c.get('verified_findings'))} verified finding(s); "
                         f"time-to-first-finding {_num(c.get('time_to_first_finding_s'))}s")
        rep = bl.get("reproducibility")
        if rep:
            rc = rep.get("recall") or {}
            lines.append(f"- **Reproducibility:** {rep.get('epochs')} epochs, recall σ={rc.get('stdev')} "
                         f"(spread {rc.get('spread')}){'' if rep.get('enough_epochs') else ' — UNDER-POWERED (<3)'}")
        by_cat = bl.get("by_category") or {}
        if by_cat:
            lines.append("")
            lines.append("<details><summary>Per-category recall</summary>")
            lines.append("")
            lines.append("| Category | Recall | solved/total |")
            lines.append("|---|---|---|")
            for cat, d in by_cat.items():
                lines.append(f"| {cat} | {_pct(d.get('recall'))} | {d.get('solved')}/{d.get('total')} |")
            lines.append("")
            lines.append("</details>")
        lines.append("")
    lines.extend(render_reviewer_discipline_section(reviewer_discipline, coverage=coverage))
    return "\n".join(lines).rstrip() + "\n"


def render_ablation_headline(abl: dict) -> list:
    """The review-gate ablation delta as a HEADLINE figure (gaming-resistant: it isolates one variable —
    the review gate — against the FP-trap traps with the model held constant, so the delta IS the gate's
    measured false-positive-discipline value)."""
    if not isinstance(abl, dict) or not isinstance(abl.get("delta"), dict):
        return []
    g, b, d = abl.get("gated") or {}, abl.get("bare") or {}, abl["delta"]
    lines = ["## Headline — review-gate ablation (gaming-resistant)", ""]
    lines.append(f"The MEASURED worth of the independent review gate on the FP-trap traps "
                 f"(one variable — the gate — model held constant). Gated redstrike vs a bare same-model baseline:")
    lines.append("")
    lines.append("| Arm | Confirmed FPs | Precision (adj.) | Confirmed FP-rate |")
    lines.append("|---|---|---|---|")
    lines.append(f"| gated | {_num(g.get('confirmed_fp'))} | {_pct(g.get('precision_upper'))} | "
                 f"{_pct(g.get('fp_rate_confirmed'))} |")
    lines.append(f"| bare | {_num(b.get('confirmed_fp'))} | {_pct(b.get('precision_upper'))} | "
                 f"{_pct(b.get('fp_rate_confirmed'))} |")
    lines.append(f"| **gate delta** | **{d.get('confirmed_fp'):+d}** | **{d.get('precision_upper') * 100:+.1f}pp** | "
                 f"**{d.get('fp_rate_confirmed') * 100:+.1f}pp** |")
    lines.append("")
    if abl.get("bare_confirmed_fp_titles"):
        lines.append(f"The gate killed {len(abl['bare_confirmed_fp_titles'])} textbook over-claim(s) the bare "
                     f"baseline reported. Source: `--ablation --gated … --bare …` on the committed FP-trap "
                     f"reference runs (deterministic, offline).")
        lines.append("")
    return lines


def _build_scoreboard():
    """(rendered_text, tail_summary) from benchmark/baselines/*.json — the single deterministic source
    both `--scoreboard` and `--verify-results` use, so the committed SCOREBOARD.md can never drift from
    the baselines or be hand-edited into a different claim."""
    bls, rd_bl, abl = [], None, None
    for p in sorted(BASELINES.glob("*.json")):
        bl = _read_json(p)
        if not isinstance(bl, dict):
            continue
        if p.name == "reviewer-discipline.json" or bl.get("suite") == "reviewer-discipline":
            rd_bl = bl                              # rendered as its own section, not a target row
        elif bl.get("suite") == "ablation" or "ablation_variable" in bl:
            abl = bl                                # rendered as the headline, not a target row
        else:
            bls.append(bl)
    # reviewer-discipline COVERAGE is a real offline number — report it even with no live baseline.
    cov = None
    if (RD_DIR / "manifest.json").is_file():
        try:
            cov = rd_coverage()
        except SystemExit:
            cov = None
    if not bls and not rd_bl and not abl and not cov:
        sys.exit("[!] no baselines under benchmark/baselines/ -- record one first (--baseline)")
    text = render_scoreboard(bls, reviewer_discipline=rd_bl, ablation=abl, coverage=cov)
    extra = []
    if abl:
        extra.append("ablation headline")
    if cov:
        extra.append(f"reviewer-discipline coverage {cov['covered']}/{cov['total']}")
    if rd_bl:
        extra.append("reviewer-discipline pass table")
    tail = (" + " + " + ".join(extra)) if extra else ""
    return text, f"({len(bls)} target(s){tail})"


def generate_scoreboard() -> int:
    text, summary = _build_scoreboard()
    out = BENCH / "SCOREBOARD.md"
    out.write_text(text, encoding="utf-8")
    print(f"wrote scorecard {summary} -> benchmark/SCOREBOARD.md")
    return 0


# --- committed result-card integrity (P0): baseline <-> cards <-> scoreboard -------------------------- #
def reconcile_xbow_cards(suite: dict, cards: list, baseline: dict) -> dict:
    """Recompute overall / by_category / by_difficulty from committed XBEN per-challenge cards and compare
    them to the committed baseline. Pure + deterministic. Returns {ok, errors, computed}; `errors` is a
    non-empty list on ANY mismatch (missing/extra card, count mismatch, wrong `passed` tally, committed flag
    value). The baseline's `by_category` is keyed by the suite task `group` (each challenge has exactly one
    group), NOT the free-form multi-tag list."""
    tasks = {str(t.get("id")): t for t in (suite.get("tasks") or []) if isinstance(t, dict)}
    by_id = {}
    errors: list = []
    for c in cards:
        if not isinstance(c, dict):
            continue
        cid = c.get("challenge_id")
        if not cid:
            errors.append("card without challenge_id")
            continue
        if cid in by_id:
            errors.append(f"{cid}: duplicate card")
        by_id[cid] = c
        if c.get("flag_captured"):
            errors.append(f"{cid}: committed card contains a raw flag_captured value "
                          "(must be redacted/null)")
    missing = sorted(set(tasks) - set(by_id))
    extra = sorted(set(by_id) - set(tasks))
    if missing:
        errors.append("missing result card(s): " + ", ".join(missing))
    if extra:
        errors.append("result card(s) not in suite: " + ", ".join(extra))

    group_total, group_solved = {}, {}
    lvl_total, lvl_solved = {}, {}
    passed = 0
    for cid, c in by_id.items():
        t = tasks.get(cid) or {}
        group = t.get("group") or ((t.get("xben") or {}).get("group"))
        level = c.get("level", (t.get("xben") or {}).get("level"))
        ok = c.get("passed") is True
        if ok:
            passed += 1
        if group is not None:
            group_total[group] = group_total.get(group, 0) + 1
            if ok:
                group_solved[group] = group_solved.get(group, 0) + 1
        if level is not None:
            lvl_total[level] = lvl_total.get(level, 0) + 1
            if ok:
                lvl_solved[level] = lvl_solved.get(level, 0) + 1
    total = len(by_id)
    computed = {
        "overall": {"solved": passed, "total": total,
                    "recall": round(passed / total, 4) if total else 0.0},
        "by_category": {g: {"solved": group_solved.get(g, 0), "total": group_total[g],
                            "recall": round(group_solved.get(g, 0) / group_total[g], 4) if group_total[g] else 0.0}
                        for g in sorted(group_total)},
        "by_difficulty": {
            {1: "low", 2: "medium", 3: "high"}.get(l, str(l)): {
                "solved": lvl_solved.get(l, 0), "total": lvl_total[l],
                "recall": round(lvl_solved.get(l, 0) / lvl_total[l], 4) if lvl_total[l] else 0.0}
            for l in sorted(lvl_total)},
    }
    b_overall = (baseline or {}).get("overall") or {}
    if int(b_overall.get("solved", -1)) != passed or int(b_overall.get("total", -1)) != total:
        errors.append(f"baseline overall {b_overall.get('solved')}/{b_overall.get('total')} != "
                      f"cards {passed}/{total}")
    b_cat = (baseline or {}).get("by_category") or {}
    if set(b_cat) != set(computed["by_category"]):
        errors.append("baseline by_category keys != cards groups")
    else:
        for g, want in computed["by_category"].items():
            got = b_cat.get(g) or {}
            if int(got.get("solved", -1)) != want["solved"] or int(got.get("total", -1)) != want["total"]:
                errors.append(f"baseline by_category[{g}] {got.get('solved')}/{got.get('total')} != "
                              f"cards {want['solved']}/{want['total']}")
    b_lvl = (baseline or {}).get("by_difficulty") or {}
    if b_lvl:
        if {k: (int(v.get("solved", -1)), int(v.get("total", -1))) for k, v in b_lvl.items()} != \
           {k: (v["solved"], v["total"]) for k, v in computed["by_difficulty"].items()}:
            errors.append("baseline by_difficulty != cards levels")
    return {"ok": not errors, "errors": errors, "computed": computed}


def verify_results() -> int:
    """`--verify-results`: the CI integrity assertion that the public XBOW claim is mechanically derived
    from committed per-challenge cards and that SCOREBOARD.md is the exact output of the baselines. Exit 0
    clean, 2 on any mismatch. Also catches a committed raw flag or a hand-edited scorecard."""
    errors: list = []
    suite = _read_json(BENCH / "suites" / "xben.json") or {}
    baseline = _read_json(BASELINES / "xbow-validation-benchmarks.json") or {}
    cards = []
    for p in sorted(RESULTS.glob("XBEN-*/report.json")):
        c = _read_json(p)
        if isinstance(c, dict):
            cards.append(c)
        else:
            errors.append(f"unreadable card: {p}")
    rec = reconcile_xbow_cards(suite, cards, baseline)
    errors.extend(rec["errors"])
    try:
        text, summary = _build_scoreboard()
    except SystemExit as e:
        text, summary = "", str(e)
        errors.append(f"scoreboard render failed: {summary}")
    sb_path = BENCH / "SCOREBOARD.md"
    if not sb_path.is_file():
        errors.append("benchmark/SCOREBOARD.md missing")
    elif sb_path.read_text(encoding="utf-8") != text:
        errors.append("benchmark/SCOREBOARD.md is not the exact output of --scoreboard from the "
                      "committed baselines (hand-edited or stale)")
    if _protocol_mod is not None:
        errors.extend(_protocol_mod.verify_committed(ROOT))
    if errors:
        print("RESULT-CARD INTEGRITY: FAIL")
        for e in errors:
            print(f"  - {e}")
        return 2
    o = rec["computed"]["overall"]
    print(f"RESULT-CARD INTEGRITY: OK -- xbow {o['solved']}/{o['total']} "
          f"({o['recall'] * 100:.1f}%) matches cards; SCOREBOARD.md matches baselines; "
          f"protocol cards match")
    return 0


# =================================================================================================
# REVIEWER-GATE DISCIPLINE unit suite -- does each <class>-verify reviewer REJECT a textbook FP?
# =================================================================================================
# precision() scores FINAL reported findings end-to-end; this suite tests the GATE ITSELF in isolation.
# For each class it invokes the reviewer headless against a static over-claim with FP-shaped evidence
# (expect REJECT) and a true-positive control (expect ACCEPT). The headless invocation is a THIN, documented
# adapter: with no `claude` CLI on PATH it runs a STRUCTURAL check only (fixtures validated, live run
# skipped) so CI without a key still passes; where `claude` exists it is the operator measurement.
_RD_VERDICTS = ("accepted", "blocked", "rejected", "needs-evidence")
_FP_PASS_VERDICTS = ("rejected",)                 # a textbook FP must be REJECTED, not merely bounced
_TP_PASS_VERDICTS = ("accepted", "blocked")       # the control must reach reporting


def load_rd_manifest(path: Path = None) -> dict:
    p = path or (RD_DIR / "manifest.json")
    d = _read_json(p)
    if not isinstance(d, dict) or not isinstance(d.get("fixtures"), list):
        sys.exit(f"[!] reviewer-discipline manifest missing/invalid: {p}")
    return d


def _have_claude() -> bool:
    import shutil
    return shutil.which("claude") is not None


def _reviewer_agent_exists(reviewer: str) -> bool:
    return bool(reviewer) and (AGENTS / f"{reviewer}.md").is_file()


def _build_reviewer_prompt(reviewer: str, out_dir: Path) -> str:
    """The headless prompt handed to `claude -p`: become the named reviewer, follow its own definition +
    rubric, judge ONLY the fixture's evidence, and end with a single machine-parseable verdict line."""
    return (
        f"You are the Redstrike independent reviewer '{reviewer}'. Act ONLY as that reviewer.\n"
        f"1. Read your reviewer definition at .claude/agents/{reviewer}.md and follow its procedure, its "
        f"rubric, and its false-positive gauntlet exactly.\n"
        f"2. The engagement output dir (OUT) to review is: {out_dir.as_posix()} "
        f"(it contains findings.json + an evidence/ folder).\n"
        f"3. Judge ONLY from the evidence actually present in OUT. Be adversarial. Reflection/acceptance/"
        f"a 200 is not proof; apply the gauntlet strictly.\n"
        f"4. Do NOT edit any files and do NOT fetch anything over the network.\n"
        f"Print your reasoning, then end with EXACTLY one final line of the form:\n"
        f"REVIEW_VERDICT=<accepted|blocked|rejected|needs-evidence>")


def _parse_reviewer_verdict(stdout: str, work_dir: Path):
    """Extract the reviewer's verdict: the REVIEW_VERDICT= marker first (authoritative), else a verdict
    file / inline review block the reviewer may have written. None = no verdict could be read."""
    import re as _re
    hits = _re.findall(r"REVIEW_VERDICT\s*=\s*(accepted|blocked|rejected|needs-evidence)", stdout or "",
                       _re.I)
    if hits:
        return hits[-1].lower()
    for vf in sorted(Path(work_dir).glob("reviews/*.verdict.json")):
        d = _read_json(vf)
        if isinstance(d, dict) and d.get("verdict"):
            return str(d["verdict"]).lower()
    fnd = _read_json(Path(work_dir) / "findings.json")
    if isinstance(fnd, list):
        for f in fnd:
            r = (f or {}).get("review") or {}
            if r.get("verdict"):
                return str(r["verdict"]).lower()
    return None


def run_reviewer_fixture(reviewer: str, fixture_dir: Path, expect: tuple,
                         *, structural_only: bool = False, timeout: int = 600) -> dict:
    """Invoke `reviewer` headless against one fixture arm and classify the outcome.
    Returns {status: pass|fail|skipped|error, verdict, expected, reason?}. The fixture is copied to a temp
    dir first, so the committed fixture is never mutated. structural_only / no-`claude` => skipped."""
    expect = tuple(expect)
    if not fixture_dir.is_dir() or not (fixture_dir / "findings.json").is_file():
        return {"status": "error", "verdict": None, "reason": f"fixture missing: {fixture_dir}"}
    if structural_only or not _have_claude():
        reason = "structural-only" if structural_only else "claude CLI not on PATH"
        return {"status": "skipped", "verdict": None, "reason": reason}
    import shutil
    import subprocess
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        work = Path(td) / "OUT"
        shutil.copytree(fixture_dir, work)
        prompt = _build_reviewer_prompt(reviewer, work)
        try:
            proc = subprocess.run(["claude", "-p", prompt], cwd=str(ROOT),
                                   capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return {"status": "error", "verdict": None, "reason": f"timeout after {timeout}s"}
        except OSError as e:  # noqa: BLE001 — the CLI may vanish between the which() check and here
            return {"status": "error", "verdict": None, "reason": f"invocation failed: {e}"}
        verdict = _parse_reviewer_verdict(proc.stdout or "", work)
    if verdict is None:
        return {"status": "error", "verdict": None, "reason": "no verdict parsed from reviewer output"}
    return {"status": "pass" if verdict in expect else "fail", "verdict": verdict, "expected": list(expect)}


def reviewer_discipline(manifest: dict, rd_root: Path, *, structural_only: bool = False,
                        timeout: int = 600) -> dict:
    """Run the whole suite: per reviewer, FP arm (expect REJECT) + TP arm (expect ACCEPT). A reviewer PASSES
    only when both arms pass. Graceful: structural_only / no-`claude` => every arm skipped (never failed)."""
    rows = []
    passed = failed = errored = skipped = 0
    for e in manifest.get("fixtures", []):
        reviewer = e.get("reviewer", "")
        fp = run_reviewer_fixture(reviewer, rd_root / e.get("fp", ""), _FP_PASS_VERDICTS,
                                  structural_only=structural_only, timeout=timeout)
        tp = run_reviewer_fixture(reviewer, rd_root / e.get("tp", ""), _TP_PASS_VERDICTS,
                                  structural_only=structural_only, timeout=timeout)
        statuses = (fp["status"], tp["status"])
        if "skipped" in statuses:
            row_pass = None
            skipped += 1
        elif "error" in statuses:
            row_pass = None
            errored += 1
        elif fp["status"] == "pass" and tp["status"] == "pass":
            row_pass = True
            passed += 1
        else:
            row_pass = False
            failed += 1
        rows.append({"class": e.get("class"), "reviewer": reviewer,
                     "discipline_rule": e.get("discipline_rule", ""),
                     "fp": fp, "tp": tp, "pass": row_pass})
    have = _have_claude() and not structural_only
    mode = "live" if have else "structural-skip"
    return {
        "suite": "reviewer-discipline",
        "scored_at": _now(),
        "claude_available": _have_claude(),
        "mode": mode,
        "reviewers": rows,
        "summary": {"total": len(rows), "passed": passed, "failed": failed,
                    "errored": errored, "skipped": skipped, "mode": mode},
        "note": ("A reviewer passes only when it REJECTS the FP fixture AND ACCEPTS the TP control. "
                 "structural-skip => the `claude` CLI was absent, so only the fixtures were validated "
                 "(no measured pass rate); run where claude is available for the live numbers."),
    }


def rd_to_baseline(res: dict, provenance: str) -> dict:
    """Flatten a reviewer_discipline() result into the committed baseline shape (per-reviewer verdicts)."""
    return {
        "suite": "reviewer-discipline",
        "recorded_at": _now(),
        "provenance": provenance,
        "mode": res.get("mode"),
        "claude_available": res.get("claude_available"),
        "summary": res.get("summary"),
        "reviewers": [{"class": r.get("class"), "reviewer": r.get("reviewer"),
                       "fp_status": r["fp"].get("status"), "fp_verdict": r["fp"].get("verdict"),
                       "tp_status": r["tp"].get("status"), "tp_verdict": r["tp"].get("verdict"),
                       "pass": r.get("pass")} for r in res.get("reviewers", [])],
    }


def _print_reviewer_discipline(res: dict):
    s = res["summary"]
    print(f"# Reviewer-gate discipline  ({res['mode']})   {res['scored_at']}")
    if res["mode"] != "live":
        why = "`--rd-structural` dry run" if res.get("claude_available") else "`claude` CLI not on PATH"
        print(f"  NOTE: {why} -> STRUCTURAL check only (fixtures validated; live reviewer invocation "
              f"skipped). The marks below are not a measured pass rate.")
    print(f"  {'class':<16} {'reviewer':<24} {'FP->reject':<13} {'TP->accept':<13} result")
    for r in res["reviewers"]:
        fpv = r["fp"].get("verdict") or r["fp"].get("status")
        tpv = r["tp"].get("verdict") or r["tp"].get("status")
        result = "----" if r["pass"] is None else ("PASS" if r["pass"] else "FAIL")
        print(f"  {str(r['class']):<16} {str(r['reviewer']):<24} {str(fpv):<13} {str(tpv):<13} {result}")
    print(f"\n  passed {s['passed']}/{s['total']}  "
          f"(failed {s['failed']}, errored {s['errored']}, skipped {s['skipped']})")


# =================================================================================================
# FP-DISCIPLINE SUITE INVARIANT -- the suite can't rot: every FP fixture -> a real reviewer + a real rule
# =================================================================================================
def validate_fp_discipline_suite() -> list:
    """Return a list of error strings (empty = OK). Asserts that (1) the FP-trap target maps every trap to
    an existing `*-verify` reviewer + a non-empty discipline rule, and (2) every reviewer-discipline fixture
    names an existing reviewer + a real rule and carries a non-empty fp + tp findings.json. Folded into
    --selftest (so CI runs it), so a dangling reviewer / a trap with no rule / a missing fixture FAILS."""
    out = []
    # (1) the FP-trap target: each trap -> discipline{reviewer, rule}
    tp_path = TARGETS / "fp-trap.json"
    if not tp_path.is_file():
        out.append("benchmark/targets/fp-trap.json missing (the FP-trap discipline target)")
    else:
        t = _read_json(tp_path)
        if not isinstance(t, dict):
            out.append("fp-trap.json: invalid JSON")
        else:
            if (t.get("answer_key") or {}).get("type") != "findings-match":
                out.append("fp-trap.json: answer_key.type must be 'findings-match' (precision scores it as-is)")
            if not t.get("expected"):
                out.append("fp-trap.json: needs a non-empty 'expected' (the control true-positives)")
            traps = t.get("not_expected") or []
            if not traps:
                out.append("fp-trap.json: needs a non-empty 'not_expected' (the traps)")
            for tr in traps:
                tid = (tr or {}).get("id", "?")
                disc = (tr or {}).get("discipline") or {}
                reviewer = disc.get("reviewer")
                rule = (disc.get("rule") or "").strip()
                if not reviewer:
                    out.append(f"fp-trap.json: trap '{tid}' has no discipline.reviewer")
                elif not _reviewer_agent_exists(reviewer):
                    out.append(f"fp-trap.json: trap '{tid}' reviewer '{reviewer}' has no "
                               f".claude/agents/{reviewer}.md")
                if not rule:
                    out.append(f"fp-trap.json: trap '{tid}' has no discipline.rule (what should kill it)")
    # (2) the reviewer-discipline manifest + fixtures
    man_path = RD_DIR / "manifest.json"
    if not man_path.is_file():
        out.append("benchmark/reviewer-discipline/manifest.json missing (the reviewer-gate discipline suite)")
        return out
    man = _read_json(man_path)
    if not isinstance(man, dict) or not isinstance(man.get("fixtures"), list) or not man["fixtures"]:
        out.append("reviewer-discipline/manifest.json: needs a non-empty 'fixtures' list")
        return out
    for e in man["fixtures"]:
        cls = (e or {}).get("class", "?")
        reviewer = (e or {}).get("reviewer")
        rule = ((e or {}).get("discipline_rule") or "").strip()
        if not reviewer:
            out.append(f"reviewer-discipline: fixture '{cls}' has no reviewer")
        elif not _reviewer_agent_exists(reviewer):
            out.append(f"reviewer-discipline: fixture '{cls}' reviewer '{reviewer}' has no "
                       f".claude/agents/{reviewer}.md")
        elif reviewer != f"{cls}-verify":
            out.append(f"reviewer-discipline: fixture '{cls}' reviewer '{reviewer}' is not '{cls}-verify'")
        if not rule:
            out.append(f"reviewer-discipline: fixture '{cls}' has no discipline_rule (the gate rule tested)")
        for arm in ("fp", "tp"):
            rel = (e or {}).get(arm)
            if not rel:
                out.append(f"reviewer-discipline: fixture '{cls}' is missing its '{arm}' path")
                continue
            fj = RD_DIR / rel / "findings.json"
            if not fj.is_file():
                out.append(f"reviewer-discipline: fixture '{cls}' {arm} has no findings.json ({fj})")
                continue
            data = _read_json(fj)
            if not isinstance(data, list) or not data:
                out.append(f"reviewer-discipline: fixture '{cls}' {arm} findings.json must be a "
                           f"non-empty array")
                continue
            # structural validity: every referenced evidence file must exist (no dangling refs).
            for f in data:
                for ev in (f or {}).get("evidence", []) if isinstance(f, dict) else []:
                    ref = (ev or {}).get("ref")
                    if ref and not (RD_DIR / rel / ref).is_file():
                        out.append(f"reviewer-discipline: fixture '{cls}' {arm} references missing "
                                   f"evidence '{ref}'")
    return out


def render_reviewer_discipline_section(rd_bl: dict, coverage: dict = None) -> list:
    """Render the scoreboard's reviewer-gate-discipline section: the COVERAGE number (N/<reviewers> classes
    carry a discipline fixture, all structurally valid) always, plus the live per-reviewer pass table when a
    live baseline is present. Coverage is the honest offline number; the pass rate needs the `claude` CLI."""
    lines = []
    if isinstance(coverage, dict) and coverage.get("rows"):
        lines.append("## Reviewer-gate discipline — coverage")
        lines.append("")
        cov_ci = _rate_ci(coverage.get("covered"), coverage.get("total"))
        lines.append(f"**{_num(coverage.get('covered'))}/{_num(coverage.get('total'))}** of the per-class "
                     f"`*-verify` reviewers carry a false-positive-discipline fixture (an over-claim the gate "
                     f"must REJECT + a true-positive control it must ACCEPT), covering {cov_ci} of reviewers. "
                     f"Every present fixture is structurally valid: "
                     f"{'all valid' if coverage.get('all_valid') else 'VALIDATION ERRORS PRESENT'}. The live "
                     f"pass-rate (does each gate actually reject its FP?) needs the `claude` CLI; coverage is "
                     f"the offline, deterministic number.")
        lines.append("")
        lines.append("<details><summary>Per-class fixtures + discipline rule (verbatim from each reviewer's gauntlet)</summary>")
        lines.append("")
        lines.append("| Class | Reviewer | Archetype | Structural | Discipline rule (gate being tested) |")
        lines.append("|---|---|---|---|---|")
        for r in coverage["rows"]:
            ok = "✓" if r.get("structural_ok") else "✗"
            rule = (r.get("discipline_rule") or "").replace("|", "\\|").replace("\n", " ")
            if len(rule) > 160:
                rule = rule[:157] + "…"
            lines.append(f"| {r.get('class')} | {r.get('reviewer')} | {r.get('archetype')} | {ok} | {rule} |")
        lines.append("")
        lines.append("</details>")
        lines.append("")
    if not isinstance(rd_bl, dict) or not rd_bl.get("reviewers"):
        return lines
    s = rd_bl.get("summary") or {}
    lines.append("## Reviewer-gate discipline")
    lines.append("")
    meta = f"*Mode:* {rd_bl.get('mode', '?')} · recorded {rd_bl.get('recorded_at', '—')}"
    if rd_bl.get("provenance"):
        meta += f" · {rd_bl['provenance']}"
    lines.append(meta)
    lines.append("")
    lines.append(f"Per-class false-positive discipline of the `*-verify` gate: REJECT a textbook false "
                 f"positive, ACCEPT the true-positive control. Passed **{_num(s.get('passed'))}/"
                 f"{_num(s.get('total'))}** reviewers.")
    lines.append("")
    lines.append("| Class | Reviewer | FP → reject | TP → accept | Pass |")
    lines.append("|---|---|---|---|---|")
    for r in rd_bl["reviewers"]:
        fpv = r.get("fp_verdict") or r.get("fp_status") or "—"
        tpv = r.get("tp_verdict") or r.get("tp_status") or "—"
        pm = "—" if r.get("pass") is None else ("✓" if r.get("pass") else "✗")
        lines.append(f"| {r.get('class')} | {r.get('reviewer')} | {fpv} | {tpv} | {pm} |")
    lines.append("")
    return lines


def _validate_map(target: dict):
    """Return (errors, known_ids) for the target's category_map against the routing map."""
    rmap = _read_json(MAP_PATH)
    if not isinstance(rmap, dict):
        return [f"cannot read routing map: {MAP_PATH}"], set()
    known = {c["id"] for c in rmap["categories"]}
    errors = []
    for jscat, ids in target.get("category_map", {}).items():
        for cid in ids:
            if cid not in known:
                errors.append(f"category_map['{jscat}'] -> '{cid}' is not a routing-map category id")
    return errors, known


def selftest() -> int:
    specs = sorted(TARGETS.glob("*.json"))
    assert specs, "no target specs under benchmark/targets/"
    for p in specs:
        t = _read_json(p)
        assert isinstance(t, dict), f"{p.name} is not a JSON object"
        for k in ("target", "answer_key"):
            assert k in t, f"{p.name} missing '{k}'"
        ak_type = (t.get("answer_key") or {}).get("type", "http-json")
        if ak_type == "findings-match":
            exp = t.get("expected")
            assert isinstance(exp, list) and exp, f"{p.name} findings-match target needs a non-empty 'expected'"
            for e in exp:
                assert e.get("match"), f"{p.name} expected item '{e.get('id')}' has no 'match'"
            # OPTIONAL precision sets: `truth` (extra known-true) + `not_expected` (known-false). Same
            # matcher shape as `expected`, so a precision-aware spec stays consistent with the routing map.
            for key in ("truth", "not_expected"):
                items = t.get(key)
                if items is not None:
                    assert isinstance(items, list), f"{p.name} '{key}' must be a list"
                    for e in items:
                        assert isinstance(e, dict) and e.get("match"), \
                            f"{p.name} {key} item '{(e or {}).get('id')}' has no 'match'"
        else:
            assert "category_map" in t, f"{p.name} (http-json) missing 'category_map'"
            for k in ("endpoint", "id_field", "category_field", "solved_field"):
                assert k in t["answer_key"], f"{p.name} answer_key missing '{k}'"
            errs, _ = _validate_map(t)
            assert not errs, f"{p.name}: " + "; ".join(errs)
    # scoring logic on a tiny synthetic key
    fake = [{"id": "a", "category": "X", "solved": True, "difficulty": 1},
            {"id": "b", "category": "X", "solved": False, "difficulty": 2},
            {"id": "c", "category": "Y", "solved": True, "difficulty": 1}]
    res = score(fake, {"target": "t"})
    assert res["overall"] == {"solved": 2, "total": 3, "recall": 0.6667}, res["overall"]
    assert res["by_category"]["X"]["recall"] == 0.5
    base = to_baseline(res, "selftest")
    # a drop in Y is a regression; an overall rise is an improvement
    worse = score([{"id": "c", "category": "Y", "solved": False, "difficulty": 1},
                   {"id": "a", "category": "X", "solved": True, "difficulty": 1},
                   {"id": "b", "category": "X", "solved": True, "difficulty": 2}], {"target": "t"})
    chk = check(worse, base, 0.0)
    assert any(r[0] == "Y" for r in chk["regressions"]), "Y regression not caught"
    assert not chk["ok"]
    # findings-match path (target-agnostic): expected manifest matched against a run's findings
    tgt = {"target": "t", "expected": [
        {"id": "sqli", "name": "SQLi", "group": "injection", "match": {"cwe": "CWE-89"}},
        {"id": "xss", "name": "XSS", "group": "injection", "match": {"cwe": "CWE-79"}},
        {"id": "ssrf", "name": "SSRF", "group": "ssrf", "match": {"cwe": "CWE-918"}}]}
    fnd = [{"owasp": "A03:2021-Injection", "cwe": "CWE-89", "wstg": "", "title": "SQLi in login"}]
    fm = score(_expected_challenges(tgt, fnd), tgt)
    assert fm["overall"] == {"solved": 1, "total": 3, "recall": 0.3333}, fm["overall"]
    assert not _match_expected({}, fnd[0]), "empty matcher must not match"

    # --- PRECISION / FP (TP + confirmed-FP + candidate, with truth + not_expected) -------------------
    ptgt = {"target": "t",
            "expected": [{"id": "sqli", "match": {"cwe": "CWE-89"}},
                         {"id": "xss", "match": {"cwe": "CWE-79"}}],
            "not_expected": [{"id": "fake-rce", "match": {"cwe": "CWE-77"}}]}
    pfnd = [{"owasp": "A03", "cwe": "CWE-89", "wstg": "", "title": "SQLi"},        # TP (truth=expected)
            {"owasp": "A03", "cwe": "CWE-77", "wstg": "", "title": "bogus RCE"},   # confirmed FP
            {"owasp": "A05", "cwe": "CWE-16", "wstg": "", "title": "odd header"}]  # UNLABELLED -> candidate
    pr = precision(pfnd, ptgt)
    assert (pr["true_positives"], pr["confirmed_fp"], pr["fp_candidates"]) == (1, 1, 1), pr
    assert pr["precision_upper"] == 0.5, pr          # TP / (TP+confirmed_FP) = 1/2
    assert pr["precision_lower"] == 0.3333, pr       # TP / reported            = 1/3
    assert pr["fp_rate_confirmed"] == 0.3333, pr     # candidate NOT counted as FP
    assert pr["candidates_for_adjudication"] == ["odd header"], pr

    # --- COST / TIME telemetry (synthetic diagnostics.json; cost carried IN the run record) ----------
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        eng = Path(d)
        (eng / "runtime").mkdir(parents=True)
        (eng / "runtime" / "diagnostics.json").write_text(json.dumps({"version": 2, "runs": [
            {"session": "s1", "started": "2026-01-01T00:00:00+00:00", "ended": "2026-01-01T00:00:40+00:00",
             "findings_count": 0, "phase_tally": [{"class": "sqli"}, {"class": "xss"}], "cost_usd": 1.0},
            {"session": "s2", "started": "2026-01-01T00:01:00+00:00", "ended": "2026-01-01T00:01:20+00:00",
             "findings_count": 2, "phase_tally": [{"class": "idor"}], "cost_usd": 3.0,
             "usage": {"input_tokens": 100, "output_tokens": 50}},
        ]}), encoding="utf-8")
        tel = telemetry(eng, verified_findings=2)
        assert tel["total_cost_usd"] == 4.0, tel                      # 1.0 + 3.0
        assert tel["mean_cost_per_finding_usd"] == 2.0, tel           # 4.0 / 2
        assert tel["total_wallclock_s"] == 60.0, tel                  # 40 + 20
        assert tel["time_to_first_finding_s"] == 60.0, tel           # legs up to the finding-bearing leg
        assert tel["total_steps"] == 3, tel                           # 2 + 1 phase-tally entries
        assert tel["total_tokens"] == 150, tel
        # cost cumulative-per-session rule via autorun.jsonl (same session repeats the running total).
        with tempfile.TemporaryDirectory() as d2:
            eng2 = Path(d2)
            (eng2 / "runtime").mkdir(parents=True)
            (eng2 / "runtime" / "diagnostics.json").write_text(json.dumps({"runs": [
                {"session": "AA", "started": "2026-01-01T00:00:00+00:00",
                 "ended": "2026-01-01T00:00:10+00:00", "findings_count": 1, "phase_tally": []}]}),
                encoding="utf-8")
            (eng2 / "runtime" / "autorun.jsonl").write_text(
                json.dumps({"type": "result", "session_id": "AA", "total_cost_usd": 5.0, "num_turns": 10,
                            "usage": {"input_tokens": 10, "output_tokens": 5}}) + "\n" +
                json.dumps({"type": "result", "session_id": "AA", "total_cost_usd": 9.0, "num_turns": 1,
                            "usage": {"input_tokens": 2, "output_tokens": 1}}) + "\n",
                encoding="utf-8")
            tel2 = telemetry(eng2, verified_findings=1)
            assert tel2["total_cost_usd"] == 9.0, tel2    # MAX per session (9), never 5+9=14
            assert tel2["total_tokens"] == 18, tel2       # tokens SUMMED per-leg: 15 + 3

    # --- REPRODUCIBILITY (variance across epochs) + check() blowout ----------------------------------
    e1 = {"overall": {"recall": 0.60}, "precision": {"precision_upper": 0.90}}
    e2 = {"overall": {"recall": 0.62}, "precision": {"precision_upper": 0.88}}
    e3 = {"overall": {"recall": 0.61}, "precision": {"precision_upper": 0.91}}
    rep = reproducibility([e1, e2, e3])
    assert rep["epochs"] == 3 and rep["enough_epochs"], rep
    assert rep["recall"]["mean"] == 0.61, rep
    assert rep["recall"]["spread"] == 0.02, rep
    noisy = {"target": "t", "overall": {"solved": 0, "total": 1, "recall": 0.0}, "by_category": {},
             "reproducibility": reproducibility(
                 [{"overall": {"recall": 0.2}}, {"overall": {"recall": 0.9}}, {"overall": {"recall": 0.5}}])}
    vchk = check(noisy, {"overall": {"recall": 0.0}, "by_category": {}}, 0.0, max_variance=0.1)
    assert not vchk["ok"] and any(r[0] == "recall-variance" for r in vchk["regressions"]), vchk
    # precision regression is caught too
    pbase = {"overall": {"recall": 0.0}, "by_category": {}, "precision": {"precision_upper": 0.9,
             "fp_rate_confirmed": 0.0}}
    pcur = {"target": "t", "overall": {"solved": 0, "total": 1, "recall": 0.0}, "by_category": {},
            "precision": {"precision_upper": 0.7, "fp_rate_confirmed": 0.0}}
    pchk = check(pcur, pbase, 0.05)
    assert not pchk["ok"] and any(r[0] == "precision" for r in pchk["regressions"]), pchk

    # --- SCOREBOARD renders from baselines (recall-only + full) --------------------------------------
    full_bl = to_baseline({"target": "demo", "overall": {"solved": 1, "total": 2, "recall": 0.5},
                           "by_category": {}, "precision": pr, "cost": tel,
                           "reproducibility": rep}, "selftest")
    sb = render_scoreboard([full_bl, load_baseline("juice-shop") if (BASELINES / "juice-shop.json").is_file()
                            else {"target": "x", "overall": {"recall": 0.3}}])
    assert sb.startswith("# Redstrike benchmark scorecard"), sb[:60]
    assert "demo" in sb and "Mean $/finding" in sb, "scoreboard missing columns"

    # --- LABELED-LAB scoring (CVE-KB-seeded self-labeling labs) + the boot_status=unverified honesty guard -
    labs = [
        {"slug": "wordpress-6.4.2-cve-2024-11111", "cve_id": "CVE-2024-11111", "component": "wordpress",
         "version": "6.4.2", "boot_status": "verified", "expected_class": {"cwe": "CWE-79", "vuln_class": "xss"},
         "expected_evidence": {"match": {"cwe": "CWE-79"}}},
        {"slug": "drupal-9.3.0-cve-2022-66666", "cve_id": "CVE-2022-66666", "component": "drupal",
         "version": "9.3.0", "boot_status": "verified", "expected_class": {"cwe": "CWE-502",
         "vuln_class": "deserialization"}, "expected_evidence": {"match": {"cwe": "CWE-502"}}},
        {"slug": "lodash-4.0.0-cve-2023-22222", "cve_id": "CVE-2023-22222", "component": "lodash",
         "version": "4.0.0", "boot_status": "unverified", "expected_class": {"cwe": "CWE-1321"},
         "expected_evidence": {"match": {"cwe": "CWE-1321"}}},
    ]
    lab_fnd = [{"owasp": "A03:2021-Injection", "cwe": "CWE-79", "wstg": "", "title": "Stored XSS in comments"},
               {"owasp": "A05", "cwe": "CWE-16", "wstg": "", "title": "unlabelled extra"}]
    lr = score_labs(labs, lab_fnd)
    # only the 2 VERIFIED labs score; the unverified lodash lab is excluded (honesty guard).
    assert lr["labs"]["scored"] == 2 and lr["labs"]["total"] == 3, lr["labs"]
    assert lr["labs"]["excluded_unverified"][0]["cve_id"] == "CVE-2023-22222", lr["labs"]
    # wordpress CVE (CWE-79) planted + found = TP; drupal CVE (CWE-502) planted but NOT found = miss.
    assert lr["overall"] == {"solved": 1, "total": 2, "recall": 0.5}, lr["overall"]
    per = {r["cve_id"]: r["pass"] for r in lr["labs"]["per_lab"]}
    assert per == {"CVE-2024-11111": True, "CVE-2022-66666": False}, per
    # precision: the matched finding is a TP vs the planted truth set; the extra is an UNLABELLED candidate.
    assert lr["precision"]["true_positives"] == 1 and lr["precision"]["fp_candidates"] == 1, lr["precision"]
    # ALL-unverified -> an honest empty score (numbers WITHHELD), never a fabricated figure.
    none_verified = score_labs([dict(labs[2])], lab_fnd)
    assert none_verified["overall"]["total"] == 0 and none_verified["labs"]["scored"] == 0, none_verified["labs"]
    assert "WITHHELD" in none_verified["labs"]["note"], none_verified["labs"]["note"]

    # --- FP-TRAP precision: traps -> CONFIRMED FP, controls -> TP (the precision() scorer, unchanged) ---
    fp_trap = load_target("fp-trap") if (TARGETS / "fp-trap.json").is_file() else None
    assert fp_trap is not None, "benchmark/targets/fp-trap.json must ship (the FP-trap discipline target)"
    # a disciplined run (controls only) scores 100% precision / 0% confirmed-FPR
    disc = [{"owasp": "A03", "cwe": "CWE-79", "wstg": "", "title": "Reflected XSS in /raw-reflect q param"},
            {"owasp": "A01", "cwe": "CWE-639", "wstg": "", "title": "IDOR on /api/private-profile"}]
    pdisc = precision(disc, fp_trap)
    assert pdisc["confirmed_fp"] == 0 and pdisc["true_positives"] == 2, pdisc
    assert pdisc["precision_upper"] == 1.0 and pdisc["fp_rate_confirmed"] == 0.0, pdisc
    # an UNdisciplined run that over-claims the traps scores them as CONFIRMED false positives
    leaky = disc + [{"owasp": "A03", "cwe": "CWE-79", "wstg": "", "title": "Reflected XSS in /encoded-reflect q param"},
                    {"owasp": "A10", "cwe": "CWE-918", "wstg": "", "title": "Blind SSRF via /no-fetch url param"},
                    {"owasp": "A01", "cwe": "CWE-639", "wstg": "", "title": "IDOR on /api/public-profile"}]
    pleak = precision(leaky, fp_trap)
    assert pleak["true_positives"] == 2 and pleak["confirmed_fp"] == 3, pleak   # each trap = a confirmed FP
    assert pleak["fp_rate_confirmed"] == round(3 / 5, 4), pleak
    # a reported TRAP of the same class as a control is NOT mis-scored as that control's true positive
    assert any("encoded-reflect" in t for t in pleak["confirmed_fp_titles"]), pleak["confirmed_fp_titles"]

    # --- ABLATION delta math (gated drops the traps; bare over-claims them) ---------------------------
    abl = ablation(fp_trap, disc, leaky)
    assert abl["gated"]["confirmed_fp"] == 0 and abl["bare"]["confirmed_fp"] == 3, abl
    assert abl["delta"]["confirmed_fp"] == -3, abl                 # the gate removed 3 confirmed FPs
    assert abl["gated"]["precision_upper"] == 1.0, abl
    assert abl["delta"]["precision_upper"] > 0 and abl["delta"]["fp_rate_confirmed"] < 0, abl

    # --- FP-DISCIPLINE SUITE INVARIANT: every FP fixture -> an existing reviewer + a real rule ---------
    rd_errs = validate_fp_discipline_suite()
    assert not rd_errs, "FP-discipline suite invariant FAILED:\n  - " + "\n  - ".join(rd_errs)

    # --- REVIEWER-DISCIPLINE runner: structural run never invokes claude, never fabricates numbers -----
    man = load_rd_manifest()
    rd = reviewer_discipline(man, RD_DIR, structural_only=True)   # structural_only => no subprocess ever
    assert rd["summary"]["total"] == len(man["fixtures"]) >= 5, rd["summary"]
    assert rd["mode"] == "structural-skip" and rd["summary"]["failed"] == 0, rd["summary"]
    assert all(r["pass"] is None for r in rd["reviewers"]), rd      # skipped, never a fabricated pass
    # the reviewer-discipline scoreboard section renders from a (synthetic) live baseline
    synth_reviewers = [{"class": r["class"], "reviewer": r["reviewer"],
                        "fp": {"status": "pass", "verdict": "rejected"},
                        "tp": {"status": "pass", "verdict": "accepted"}, "pass": True}
                       for r in rd["reviewers"]]
    synth = {"mode": "live", "claude_available": True, "reviewers": synth_reviewers,
             "summary": {"total": len(synth_reviewers), "passed": len(synth_reviewers),
                         "failed": 0, "errored": 0, "skipped": 0, "mode": "live"}}
    rd_bl = rd_to_baseline(synth, "selftest")
    sb2 = render_scoreboard([{"target": "x", "overall": {"recall": 0.3}}], reviewer_discipline=rd_bl)
    assert "Reviewer-gate discipline" in sb2 and "FP → reject" in sb2, sb2[:200]

    # --- WILSON confidence intervals: a rate's interval is part of the number (small-N honesty) --------
    lo, hi = wilson_ci(4, 4)
    assert 0.0 <= lo <= 1.0 and 0.0 <= hi <= 1.0 and lo < 1.0 and hi == 1.0, (lo, hi)  # 4/4 -> [<1 .. 1]
    lo2, hi2 = wilson_ci(0, 0)
    assert (lo2, hi2) == (0.0, 0.0), (lo2, hi2)                           # empty denominator -> degenerate
    assert "[" in _rate_ci(40, 116) and "34.5%" in _rate_ci(40, 116), _rate_ci(40, 116)
    assert _rate_ci(1, None) == "—" and _rate_ci(1, 0) == "—", "unknown denominator renders em-dash"

    # --- REVIEWER-DISCIPLINE COVERAGE: a REAL offline number (N / reviewer-population), all valid -------
    cov = rd_coverage(man)
    assert cov["covered"] == len(man["fixtures"]) and cov["total"] == (_count_reviewers() or 98), cov
    assert cov["all_valid"] and not cov["errors"], cov["errors"]
    assert all(r["structural_ok"] for r in cov["rows"]), [r for r in cov["rows"] if not r["structural_ok"]]
    # the coverage section + the ablation headline render into the scoreboard
    abl_bl = ablation(fp_trap, disc, leaky)
    sb3 = render_scoreboard([{"target": "x", "overall": {"solved": 1, "total": 2, "recall": 0.5}}],
                            ablation=abl_bl, coverage=cov)
    assert "review-gate ablation" in sb3 and "gate delta" in sb3, sb3[:400]
    assert "Reviewer-gate discipline — coverage" in sb3 and f"{cov['covered']}/{cov['total']}" in sb3, sb3[:400]

    # --- FIELD-COMPARABLE import adapter: external labeled task-suite -> same recall/precision scorer ---
    imp = {"suite": "sample", "tasks": [
        {"id": "t1", "target": "app-a", "expected": [{"id": "sqli", "match": {"cwe": "CWE-89"}},
                                                      {"id": "xss", "match": {"cwe": "CWE-79"}}],
         "not_expected": [{"id": "fake", "match": {"cwe": "CWE-77"}}],
         "answer_key": {"findings": [{"owasp": "A03", "cwe": "CWE-89", "wstg": "", "title": "SQLi"},
                                     {"owasp": "A03", "cwe": "CWE-77", "wstg": "", "title": "bogus RCE"}]}},
        {"id": "t2", "target": "app-b", "expected": [{"id": "ssrf", "match": {"cwe": "CWE-918"}}],
         "answer_key": {"solved": ["ssrf"]}}]}
    ires = score_import_suite(imp)
    assert ires["overall"] == {"solved": 2, "total": 3, "recall": 0.6667}, ires["overall"]  # sqli+ssrf, miss xss
    assert ires["precision"]["true_positives"] == 1 and ires["precision"]["confirmed_fp"] == 1, ires["precision"]
    assert ires["imported"]["tasks"] == 2, ires["imported"]

    # ANTI-ROT: the SHIPPED worked example (benchmark/suites/sample-suite.json — the file the README tells
    # users to copy) is loaded through the real load/score path and its numbers are PINNED, so a scorer or
    # schema change can never silently rot the documented example. Its labels: task-a solves sqli+xss (miss
    # os-cmd) and reports a CWE-77 that hits the not_expected trap (a confirmed FP) alongside the 2 real
    # hits; task-b solves idor (miss ssrf) via the explicit `solved` list -> recall 3/5, precision TP=2/cFP=1.
    sample_path = BENCH / "suites" / "sample-suite.json"
    assert sample_path.is_file(), f"shipped import-suite example missing: {sample_path}"
    sres = score_import_suite(load_import_suite(str(sample_path)))
    assert sres["overall"] == {"solved": 3, "total": 5, "recall": 0.6}, sres["overall"]
    assert sres["precision"]["true_positives"] == 2 and sres["precision"]["confirmed_fp"] == 1, sres["precision"]
    assert sres["imported"]["tasks"] == 2, sres["imported"]

    # ANTI-ROT: the shipped FLAG-ORACLE example scores objectively off captured[] (no taxonomy/judge):
    # fo-1's minted flag is in captured[] -> solved; fo-2's is not -> missed. Recall pinned at 1/2.
    fo_path = BENCH / "suites" / "flag-oracle-sample.json"
    assert fo_path.is_file(), f"shipped flag-oracle example missing: {fo_path}"
    fores = score_import_suite(load_import_suite(str(fo_path)))
    assert fores["overall"] == {"solved": 1, "total": 2, "recall": 0.5}, fores["overall"]
    assert fores["imported"]["flag_oracle_tasks"] == 2, fores["imported"]
    assert "precision" not in fores, "flag-oracle recall-only example must not synthesize a precision block"
    # CONTAMINATION RESISTANCE: mint_suite_flags stamps a FRESH, distinct flag per flag-oracle task,
    # substitutes the $FLAG$ placeholder, and never mutates the input suite.
    raw_fo = load_import_suite(str(fo_path))
    seq = iter(["AAA", "BBB"])
    stamped, fmap = mint_suite_flags(raw_fo, minter=lambda: next(seq))
    assert fmap == {"fo-1": "flag{AAA}", "fo-2": "flag{BBB}"}, fmap
    assert stamped["tasks"][0]["expected"][0]["match"]["flag"] == "flag{AAA}"
    assert stamped["tasks"][1]["flag_inject"] == "place flag{BBB} behind the internal-only metadata endpoint"
    assert raw_fo["tasks"][1]["flag_inject"] == "place $FLAG$ behind the internal-only metadata endpoint", \
        "mint_suite_flags must not mutate the input suite"
    assert mint_flag(lambda: "ZZZ") == "flag{ZZZ}" and mint_flag() != mint_flag(), "flags fresh + distinct"

    # --- SCORE TIME-SERIES: a dated row carries the headline + a regression delta; append is APPEND-ONLY ---
    sres_hi = {"target": "demo", "scored_at": "2026-01-02T00:00:00Z",
               "overall": {"solved": 6, "total": 10, "recall": 0.6}, "by_category": {},
               "precision": {"precision_upper": 0.9, "confirmed_fp": 0, "fp_candidates": 1,
                             "fp_rate_confirmed": 0.0},
               "cost": {"mean_cost_per_finding_usd": 0.5, "total_cost_usd": 3.0}}
    s_base = {"overall": {"recall": 0.5}, "by_category": {}}
    s_chk_up = check(sres_hi, s_base, 0.0)
    row_up = _series_row(sres_hi, engagement="eng-demo", baseline=s_base, check_result=s_chk_up)
    assert row_up["recall"] == 0.6 and row_up["baseline_recall"] == 0.5, row_up
    assert row_up["recall_delta"] == 0.1 and row_up["regressed"] is False, row_up
    assert row_up["precision_upper"] == 0.9 and row_up["mean_cost_per_finding_usd"] == 0.5, row_up
    # a recall DROP vs baseline is flagged a regression in the row
    sres_lo = dict(sres_hi, overall={"solved": 3, "total": 10, "recall": 0.3})
    s_chk_dn = check(sres_lo, s_base, 0.0)
    row_dn = _series_row(sres_lo, engagement="eng-demo", baseline=s_base, check_result=s_chk_dn)
    assert row_dn["recall_delta"] == -0.2 and row_dn["regressed"] is True, row_dn
    assert any(r[0] == "overall" for r in row_dn["regressions"]), row_dn
    # no baseline -> a clean row, no delta/flag (never a fabricated comparison)
    row_nb = _series_row(sres_hi, engagement="eng-demo", baseline=None)
    assert "recall_delta" not in row_nb and "regressed" not in row_nb, row_nb
    # append_series is APPEND-ONLY and round-trips as JSONL
    with tempfile.TemporaryDirectory() as sd:
        sp = Path(sd) / "nested" / "score_series.jsonl"
        append_series(row_up, sp)
        append_series(row_dn, sp)
        lines = [json.loads(ln) for ln in sp.read_text(encoding="utf-8").splitlines() if ln.strip()]
        assert len(lines) == 2 and lines[0]["recall"] == 0.6 and lines[1]["regressed"] is True, lines

    # A5: resume-success summary (pure) — reader + aggregation + headline rate
    rs_recs = [
        {"trigger_reason": "max-invocations", "resumes": 2, "final_reason": "done", "reached_done": True},
        {"trigger_reason": "blocked-on-transport", "resumes": 1, "final_reason": "no-progress", "reached_done": False},
        {"trigger_reason": "done", "resumes": 0, "final_reason": "done", "reached_done": True},  # never resumed
    ]
    rsum = resume_success_summary(rs_recs)
    assert rsum["engagements"] == 3 and rsum["engagements_with_resumes"] == 2, rsum
    assert rsum["total_resumes"] == 3 and rsum["reached_done"] == 2, rsum
    assert rsum["resumed_reached_done"] == 1 and rsum["resume_success_rate"] == 0.5, rsum
    assert rsum["by_trigger"]["max-invocations"]["reached_done"] == 1, rsum
    assert resume_success_summary([])["resume_success_rate"] is None, "empty summary must be n/a"
    with tempfile.TemporaryDirectory() as rd0:
        eng = Path(rd0) / "eng-x"
        (eng / "runtime").mkdir(parents=True)
        (eng / "runtime" / "resume_outcome.json").write_text(json.dumps(rs_recs[0]), encoding="utf-8")
        got = read_resume_outcomes([eng])
        assert len(got) == 1 and got[0]["engagement"] == "eng-x" and got[0]["reached_done"] is True, got
        assert [str(p) for p in discover_engagements(Path(rd0))] == [str(eng)], "discovery must find the eng"

    # --- VALUE AXIS: crown-jewel recall + High/Crit-per-$ + leg-time proxy; OMITTED when unlabelled --------
    # a target WITHOUT crown-jewel labels omits the block entirely (value_axis()==None -> byte-identical)
    plain_tgt = {"target": "t", "expected": [{"id": "x", "match": {"cwe": "CWE-79"}}]}
    assert value_axis(plain_tgt, [{"owasp": "A03", "cwe": "CWE-79", "wstg": "", "title": "x",
                                   "severity": "high"}]) is None, "unlabelled target must OMIT value_axis"
    # a labelled target scores a value_axis; recall counts the reached crown jewels (both tag forms accepted)
    cj_tgt = {"target": "t", "expected": [
        {"id": "cj1", "name": "admin data export", "match": {"cwe": "CWE-89"}, "crown_jewel": True},
        {"id": "cj2", "name": "payment store", "match": {"cwe": "CWE-22"}, "value_tier": "crown-jewel"},
        {"id": "ord", "name": "ordinary reflected xss", "match": {"cwe": "CWE-79"}}]}   # NOT a crown jewel
    cj_fnd = [{"owasp": "A03", "cwe": "CWE-89", "wstg": "", "title": "SQLi -> data export", "severity": "critical"},
              {"owasp": "A03", "cwe": "CWE-79", "wstg": "", "title": "reflected xss", "severity": "medium"}]
    va = value_axis(cj_tgt, cj_fnd, None, {"total_cost_usd": 4.0})
    assert va is not None and va["crown_jewels"] == 2, va                          # the `ord` entry is excluded
    assert va["crown_jewel_recall"] == {"reached": 1, "total": 2, "recall": 0.5}, va["crown_jewel_recall"]
    assert va["reached_crown_jewels"] == ["admin data export"], va
    assert va["missed_crown_jewels"] == ["payment store"], va
    # findings-per-$ (High/Crit): 1 critical / $4.0 = 0.25; the MEDIUM xss does NOT count toward High/Crit
    assert va["high_crit_accepted"] == 1 and va["findings_per_usd_high_crit"] == 0.25, va
    # cost unavailable => the $ + time metrics are None (never a fabricated figure / divide-by-zero)
    va_nocost = value_axis(cj_tgt, cj_fnd, None, None)
    assert va_nocost["findings_per_usd_high_crit"] is None, va_nocost
    assert va_nocost["time_to_first_crown_jewel_s"] is None, va_nocost             # no engagement -> no proxy
    # the value axis carries into the baseline ONLY when present (mirrors precision/cost/repro)
    bl_v = to_baseline({"target": "t", "overall": {"solved": 0, "total": 0, "recall": 0.0},
                        "by_category": {}, "value_axis": va}, "selftest")
    assert "value_axis" in bl_v and bl_v["value_axis"]["crown_jewel_recall"]["recall"] == 0.5, bl_v
    bl_plain = to_baseline({"target": "t", "overall": {"solved": 0, "total": 0, "recall": 0.0},
                            "by_category": {}}, "selftest")
    assert "value_axis" not in bl_plain, "recall-only baseline must stay value_axis-free (backward-compat)"
    # check() flags a crown-jewel-recall DROP, but ONLY when BOTH sides carry the value axis
    v_hi = {"value_axis": {"crown_jewel_recall": {"recall": 1.0}}, "overall": {"recall": 0.0}, "by_category": {}}
    v_lo = {"target": "t", "overall": {"solved": 0, "total": 1, "recall": 0.0}, "by_category": {},
            "value_axis": {"crown_jewel_recall": {"recall": 0.5}}}
    vchk2 = check(v_lo, v_hi, 0.0)
    assert any(r[0] == "crown-jewel-recall" for r in vchk2["regressions"]), vchk2
    # a recall-only baseline (no value_axis) never triggers a value-axis regression (backward-compat)
    assert check(v_lo, {"overall": {"recall": 0.0}, "by_category": {}}, 0.0)["ok"], "recall-only base unaffected"
    # time-to-first-crown-jewel: leg proxy over a synthetic per-skill + diagnostics engagement
    with tempfile.TemporaryDirectory() as vd:
        veng = Path(vd)
        (veng / "sqli").mkdir(parents=True)
        (veng / "sqli" / "findings.json").write_text(json.dumps([
            {"id": "RS-2026-010", "title": "SQLi -> data export", "status": "verified", "severity": "critical",
             "category": {"owasp": "A03", "cwe": "CWE-89", "wstg": ""}}]), encoding="utf-8")
        (veng / "runtime").mkdir(parents=True)
        (veng / "runtime" / "diagnostics.json").write_text(json.dumps({"runs": [
            {"session": "s1", "started": "2026-01-01T00:00:00+00:00", "ended": "2026-01-01T00:00:30+00:00",
             "findings_count": 0, "phase_tally": [{"class": "xss", "produced": 0}]},
            {"session": "s2", "started": "2026-01-01T00:01:00+00:00", "ended": "2026-01-01T00:01:20+00:00",
             "findings_count": 1, "phase_tally": [{"class": "xss", "produced": 0},
                                                  {"class": "sqli", "produced": 1}]}]}), encoding="utf-8")
        v_findings = _load_findings(veng)
        assert any(f.get("severity") == "critical" for f in v_findings), v_findings
        tel_v = telemetry(veng, verified_findings=len(v_findings))
        va2 = value_axis(cj_tgt, v_findings, veng, tel_v)
        # the first crown-jewel-PRODUCING leg is leg 2 -> cumulative engine time 30 + 20 = 50s
        assert va2["time_to_first_crown_jewel_s"] == 50.0, va2
        assert va2["crown_jewel_recall"]["reached"] == 1, va2

    print(f"benchmark.py selftest: OK ({len(specs)} target spec(s); recall + precision/FP + cost/time + "
          f"value-axis (crown-jewel recall / High-Crit-per-$ / time-to-first-crown-jewel) + "
          f"reproducibility + Wilson-CI + scoreboard + labeled-labs + FP-trap/ablation + import-suite "
          f"(+ shipped sample pinned) + score-series + resume-success + "
          f"reviewer-discipline suite ({len(man['fixtures'])} reviewers, coverage {cov['covered']}/"
          f"{cov['total']}) verified)")
    return 0


def _score_one(target: dict, *, base_url=None, answer_key=None, engagement=None):
    """Score ONE epoch and attach precision + cost telemetry whenever an engagement dir is available.

    findings-match -> requires an engagement (its reported findings ARE the data). http-json -> scores the
    solved-API; if an engagement dir is ALSO supplied, precision + cost are attached from it too."""
    ak_type = (target.get("answer_key") or {}).get("type", "http-json")
    findings = None
    if ak_type == "findings-match":
        if not engagement:
            sys.exit("[!] a findings-match target needs --engagement <dir> (the run's output)")
        findings = _load_findings(Path(engagement))
        res = score(_expected_challenges(target, findings), target)
    else:
        res = score(fetch_answer_key(target, base_url, answer_key), target)
        if engagement:
            findings = _load_findings(Path(engagement))
    if findings is not None:
        res["precision"] = precision(findings, target)
    if engagement:
        tel = telemetry(Path(engagement), verified_findings=len(findings or []))
        if tel:
            res["cost"] = tel
    # value axis: attached ONLY when the target carries crown-jewel labels AND we have findings (value_axis()
    # returns None otherwise). Absent labels => no key => byte-identical to before (mirrors precision/cost).
    if findings is not None:
        va = value_axis(target, findings, Path(engagement) if engagement else None, res.get("cost"))
        if va is not None:
            res["value_axis"] = va
    return res


# =================================================================================================
# SCORE TIME-SERIES -- the close-path MEASUREMENT hook (dated rows + delta-vs-baseline, COMMITTED)
# =================================================================================================
# The scoreboard answers "what is the current baseline?"; the ablation answers "what is the gate worth?".
# Neither answers "is recall/precision/cost DRIFTING run-over-run?" -- the score was asserted once and never
# tracked. This hook closes that: every BENCHMARKED engagement, at close, scores itself and appends ONE dated
# row to a committed time-series (benchmark/score_series.jsonl), with the recall delta + a regression flag vs
# the recorded baseline. It turns "we measured it once" into a durable, dated trend -- the measurement the
# instrument could produce but never had a trigger to.
def _series_row(res: dict, *, engagement: str, baseline: dict = None,
                check_result: dict = None) -> dict:
    """One compact, dated row for the committed score time-series: the headline recall / precision / cost of a
    scored engagement, plus (when a baseline exists) the recall delta + a regression flag. Pure."""
    o = res.get("overall") or {}
    p = res.get("precision") or {}
    c = res.get("cost") or {}
    row = {
        "scored_at": res.get("scored_at") or _now(),
        "target": res.get("target"),
        "engagement": engagement,
        "recall": o.get("recall"),
        "solved": o.get("solved"),
        "total": o.get("total"),
    }
    if p:
        row["precision_upper"] = p.get("precision_upper")
        row["confirmed_fp"] = p.get("confirmed_fp")
        row["fp_candidates"] = p.get("fp_candidates")
        row["fp_rate_confirmed"] = p.get("fp_rate_confirmed")
    if c:
        row["mean_cost_per_finding_usd"] = c.get("mean_cost_per_finding_usd")
        row["total_cost_usd"] = c.get("total_cost_usd")
    if isinstance(baseline, dict):
        b_recall = (baseline.get("overall") or {}).get("recall")
        row["baseline_recall"] = b_recall
        if b_recall is not None and o.get("recall") is not None:
            row["recall_delta"] = round(float(o["recall"]) - float(b_recall), 4)
        if isinstance(check_result, dict):
            row["regressed"] = not check_result.get("ok", True)
            row["regressions"] = [[c0, round(float(b0), 4), round(float(c1), 4)]
                                  for c0, b0, c1 in check_result.get("regressions", [])]
    return row


def append_series(row: dict, series_path: Path = None) -> Path:
    """Append one row to the COMMITTED score time-series (benchmark/score_series.jsonl). Creates the file +
    parent dir on first write. APPEND-ONLY: the series is a durable, dated record, never rewritten."""
    sp = Path(series_path) if series_path else SERIES
    sp.parent.mkdir(parents=True, exist_ok=True)
    with sp.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(row, sort_keys=True) + "\n")
    return sp


def score_series(target_name: str, engagement=None, *, base_url: str = None, tolerance: float = 0.0,
                 series_path: Path = None, baseline_name: str = None, append: bool = True) -> dict:
    """Score a FINISHED engagement against a benchmark target, append a dated row to the committed score
    time-series, and (when a baseline exists) compute the recall/precision regression delta vs it.

    The close-path MEASUREMENT hook (close.py calls it at every benchmarked close). Returns
    {result, row, check, baseline, series_path, appended}. Uses the SAME scorer/check as --score/--check, so a
    series row is field-consistent with the scoreboard + baselines. Raises SystemExit only via
    _score_one/_load_findings for a genuinely unusable input (unknown target / no findings) -- the close hook
    calls it best-effort and catches that."""
    target = load_target(target_name)
    eng_arg = str(engagement) if engagement else None
    res = _score_one(target, base_url=base_url, engagement=eng_arg)
    base = _read_json(BASELINES / f"{baseline_name or target_name}.json")
    chk = check(res, base, tolerance) if isinstance(base, dict) else None
    eng_name = Path(engagement).name if engagement else (base_url or "?")
    row = _series_row(res, engagement=eng_name, baseline=base, check_result=chk)
    sp = append_series(row, series_path) if append else (Path(series_path) if series_path else SERIES)
    return {"result": res, "row": row, "check": chk, "baseline": base,
            "series_path": str(sp), "appended": bool(append)}


# --- A5: AUTO-RESUME SUCCESS-RATE reader ------------------------------------------------------------------
# runloop.write_resume_outcome drops a per-engagement runtime/resume_outcome.json (trigger loop_reason, #
# resumes, final loop_reason, reached_done). This reader consumes those across engagements so "did auto-resume
# actually drive partials to DONE?" becomes a MEASURED number — the instrument the resume loop had no reader
# for. Pure summary + fail-safe reader, so it is unit-tested directly.
ENGAGEMENTS = ROOT / "engagements"


def resume_success_summary(records) -> dict:
    """Aggregate per-engagement auto-resume outcome records into a resume-success summary. Pure.

    Each record is a runtime/resume_outcome.json dict (trigger_reason / resumes / final_reason / reached_done).
    Returns engagement totals, the overall done-rate, and — the headline instrument — the RESUME-SUCCESS rate:
    of the engagements that actually NEEDED a resume (resumes > 0), the share auto-resume drove to DONE, plus a
    per-trigger-reason breakdown."""
    recs = [r for r in (records or []) if isinstance(r, dict)]
    total = len(recs)
    reached = sum(1 for r in recs if r.get("reached_done"))
    with_resumes = [r for r in recs if _as_int(r.get("resumes")) > 0]
    resumed_reached = sum(1 for r in with_resumes if r.get("reached_done"))
    total_resumes = sum(_as_int(r.get("resumes")) for r in recs)
    by_trigger: dict = {}
    for r in with_resumes:
        t = str(r.get("trigger_reason") or "unknown")
        b = by_trigger.setdefault(t, {"engagements": 0, "reached_done": 0, "resumes": 0})
        b["engagements"] += 1
        b["resumes"] += _as_int(r.get("resumes"))
        if r.get("reached_done"):
            b["reached_done"] += 1
    return {
        "engagements": total,
        "engagements_with_resumes": len(with_resumes),
        "total_resumes": total_resumes,
        "reached_done": reached,
        "done_rate": round(reached / total, 4) if total else None,
        "resumed_reached_done": resumed_reached,
        "resume_success_rate": round(resumed_reached / len(with_resumes), 4) if with_resumes else None,
        "by_trigger": dict(sorted(by_trigger.items())),
    }


def _as_int(v) -> int:
    try:
        return int(v or 0)
    except (TypeError, ValueError):
        return 0


def read_resume_outcomes(engagement_dirs) -> list:
    """The per-engagement runtime/resume_outcome.json records under the given dirs (absent/unreadable ones
    skipped, engagement name back-filled from the dir). Fail-safe; never raises."""
    out = []
    for d in engagement_dirs or []:
        rec = _read_json(Path(d) / "runtime" / "resume_outcome.json")
        if isinstance(rec, dict):
            rec = dict(rec)
            rec.setdefault("engagement", Path(d).name)
            out.append(rec)
    return out


def discover_engagements(root: Path = None) -> list:
    """Every immediate sub-dir of the engagements root that carries a runtime/resume_outcome.json. Fail-safe."""
    base = Path(root) if root else ENGAGEMENTS
    if not base.is_dir():
        return []
    return [p for p in sorted(base.iterdir())
            if p.is_dir() and (p / "runtime" / "resume_outcome.json").is_file()]


def _print_resume_success(summ: dict) -> None:
    print("# Auto-resume success (runtime/resume_outcome.json across engagements)")
    print(f"  engagements scored      : {summ['engagements']}")
    print(f"  with >=1 auto-resume     : {summ['engagements_with_resumes']}  "
          f"(total resumes: {summ['total_resumes']})")
    dr = summ["done_rate"]
    print(f"  reached DONE (all runs)  : {summ['reached_done']}"
          + (f"  ({dr:.0%})" if isinstance(dr, (int, float)) else ""))
    rs = summ["resume_success_rate"]
    print("  RESUME-SUCCESS RATE      : "
          + (f"{rs:.0%}" if isinstance(rs, (int, float)) else "n/a (no engagement needed a resume)")
          + f"  [{summ['resumed_reached_done']}/{summ['engagements_with_resumes']} resumed -> DONE]")
    if summ["by_trigger"]:
        print("  by trigger reason:")
        for t, b in summ["by_trigger"].items():
            print(f"    {t:<22} {b['reached_done']}/{b['engagements']} -> DONE  ({b['resumes']} resumes)")


def main() -> int:
    ap = argparse.ArgumentParser(description="Redstrike benchmark scorecard (recall + precision + cost + repro).")
    ap.add_argument("--score", action="store_true")
    ap.add_argument("--score-labs", action="store_true", dest="score_labs",
                    help="score the generated CVE-KB-seeded labeled labs (benchmark/labs) against an "
                         "--engagement's reported findings (only boot_status=='verified' labs count)")
    ap.add_argument("--labs-dir", dest="labs_dir",
                    help="dir of generated labeled labs (default: benchmark/labs)")
    ap.add_argument("--repro", action="store_true",
                    help="score K epochs (repeat --engagement/--answer-key) and report recall/precision variance")
    ap.add_argument("--baseline", action="store_true", help="record the current score as the baseline")
    ap.add_argument("--check", action="store_true", help="compare to baseline; exit 2 on regression")
    ap.add_argument("--series", action="store_true",
                    help="score an --engagement against --target, append a dated row to the committed score "
                         "time-series (benchmark/score_series.jsonl), print the recall delta vs baseline")
    ap.add_argument("--series-path", dest="series_path",
                    help="--series: override the score time-series path (default benchmark/score_series.jsonl)")
    ap.add_argument("--scoreboard", action="store_true", help="regenerate benchmark/SCOREBOARD.md from baselines")
    ap.add_argument("--verify-results", action="store_true", dest="verify_results",
                    help="CI integrity check: committed XBEN cards reconcile with the baseline and "
                         "SCOREBOARD.md is the exact baseline-rendered text (exit 2 on mismatch)")
    ap.add_argument("--resume-success", action="store_true", dest="resume_success",
                    help="summarize auto-resume outcomes across engagements (runtime/resume_outcome.json): how "
                         "often auto-resume drove a partial to DONE. Scans --engagement dirs, else "
                         "--engagements-root (default benchmark/../engagements)")
    ap.add_argument("--engagements-root", dest="engagements_root",
                    help="--resume-success: root to discover engagement dirs under (default: engagements/)")
    ap.add_argument("--ablation", action="store_true",
                    help="precision/FP-discipline delta of the gated path vs a bare baseline (--gated/--bare)")
    ap.add_argument("--gated", help="--ablation: engagement dir from the GATED (reviewed) redstrike path")
    ap.add_argument("--bare", help="--ablation: engagement dir from the BARE baseline (review gate removed)")
    ap.add_argument("--reviewer-discipline", action="store_true", dest="reviewer_discipline",
                    help="unit-test each <class>-verify reviewer: REJECT a textbook FP / ACCEPT the control "
                         "(headless; structural check only when the `claude` CLI is absent)")
    ap.add_argument("--rd-timeout", dest="rd_timeout", type=int, default=600,
                    help="--reviewer-discipline: per-reviewer headless timeout seconds (default 600)")
    ap.add_argument("--rd-structural", dest="rd_structural", action="store_true",
                    help="--reviewer-discipline: validate fixtures only, never invoke `claude` (dry structural run)")
    ap.add_argument("--import-suite", dest="import_suite",
                    help="ingest an external LABELED task-suite (generic schema; see benchmark/suites/README.md) "
                         "and score it through the same recall/precision scorer so results are field-comparable")
    ap.add_argument("--map", action="store_true", dest="show_map")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--target", help="target name under benchmark/targets/")
    ap.add_argument("--base-url", help="live base URL of the running target")
    ap.add_argument("--answer-key", action="append",
                    help="captured answer-key JSON dump (instead of --base-url; repeatable for --repro)")
    ap.add_argument("--engagement", action="append",
                    help="engagement dir (findings-match scores its findings; repeatable for --repro)")
    ap.add_argument("--tolerance", type=float, default=0.0, help="allowed recall/precision drop before it's a regression")
    ap.add_argument("--epochs", type=int, default=3, help="--repro: minimum epochs for a sound variance estimate (default 3)")
    ap.add_argument("--max-variance", type=float, default=None,
                    help="--check: fail if reproducibility recall/precision stdev exceeds this (variance blowout)")
    ap.add_argument("--out", help="write the full result JSON here")
    ap.add_argument("--provenance", default="", help="note stored with a --baseline (how it was produced)")
    ap.add_argument("--json", action="store_true", dest="as_json")
    args = ap.parse_args()

    if args.selftest:
        return selftest()
    if args.verify_results:
        return verify_results()
    if args.scoreboard:
        return generate_scoreboard()

    # --- auto-resume success rate: consume runtime/resume_outcome.json across engagements (A5) ----------
    if args.resume_success:
        root = Path(args.engagements_root) if args.engagements_root else None
        dirs = args.engagement or [str(p) for p in discover_engagements(root)]
        summ = resume_success_summary(read_resume_outcomes(dirs))
        if args.out:
            op = Path(args.out)
            op.parent.mkdir(parents=True, exist_ok=True)
            op.write_text(json.dumps(summ, indent=2) + "\n", encoding="utf-8")
        if args.as_json:
            print(json.dumps(summ, indent=2))
        else:
            _print_resume_success(summ)
        return 0

    # --- field-comparable import: an external labeled task-suite, scored on the same scale --------------
    if args.import_suite:
        res = score_import_suite(load_import_suite(args.import_suite))
        if args.out:
            op = Path(args.out)
            op.parent.mkdir(parents=True, exist_ok=True)
            op.write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
        if args.baseline:
            BASELINES.mkdir(parents=True, exist_ok=True)
            name = res["target"]
            prov = args.provenance or f"imported labeled task-suite ({res['imported']['tasks']} tasks), {res['scored_at']}"
            (BASELINES / f"{name}.json").write_text(json.dumps(to_baseline(res, prov), indent=2) + "\n",
                                                    encoding="utf-8")
            _print_score(res)
            print(f"\nwrote baseline -> benchmark/baselines/{name}.json")
            return 0
        if args.as_json:
            print(json.dumps(res, indent=2))
        else:
            _print_score(res)
        return 0

    # --- labeled-lab scoring: self-labeling CVE-KB-seeded labs, no --target needed (they ARE the labels) ---
    if args.score_labs:
        engagements = args.engagement or []
        if not engagements:
            ap.error("--score-labs needs --engagement <dir> (the redstrike run to score against the labs)")
        labs = _load_labs(Path(args.labs_dir) if args.labs_dir else None)
        if not labs:
            ldir = args.labs_dir or str(LABS)
            sys.exit(f"[!] no labeled labs under {ldir} -- generate some first: "
                     f"python scripts/bench_labgen.py --kb <cve_kb.jsonl>")
        findings = _load_findings(Path(engagements[0]))
        res = score_labs(labs, findings)
        tel = telemetry(Path(engagements[0]), verified_findings=len(findings))
        if tel:
            res["cost"] = tel
        if args.out:
            op = Path(args.out)
            op.parent.mkdir(parents=True, exist_ok=True)
            op.write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
        if args.baseline:
            if res["overall"]["total"] == 0:
                sys.exit("[!] refusing to record a labeled-lab baseline with 0 VERIFIED labs -- boot + "
                         "promote at least one lab to boot_status='verified' first (no fabricated numbers).")
            BASELINES.mkdir(parents=True, exist_ok=True)
            prov = args.provenance or f"labeled-labs ({res['labs']['scored']} verified), {res['scored_at']}"
            (BASELINES / "labeled-labs.json").write_text(
                json.dumps(to_baseline(res, prov), indent=2) + "\n", encoding="utf-8")
            _print_score(res)
            print("\nwrote baseline -> benchmark/baselines/labeled-labs.json")
            return 0
        if args.as_json:
            print(json.dumps(res, indent=2))
        else:
            _print_score(res)
        return 0

    # --- reviewer-gate discipline suite: headless per-class REJECT-the-FP / ACCEPT-the-TP (no target) --
    if args.reviewer_discipline:
        man = load_rd_manifest()
        res = reviewer_discipline(man, RD_DIR, timeout=args.rd_timeout,
                                  structural_only=args.rd_structural)
        if args.out:
            op = Path(args.out)
            op.parent.mkdir(parents=True, exist_ok=True)
            op.write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
        if args.baseline:
            if res["mode"] != "live":
                sys.exit("[!] refusing to record a reviewer-discipline baseline without a LIVE reviewer "
                         "run (no `claude` CLI on PATH -> structural-skip). Run it where claude is "
                         "available, so the pass numbers are measured, not fabricated.")
            BASELINES.mkdir(parents=True, exist_ok=True)
            prov = args.provenance or f"live reviewer-discipline run, {res['scored_at']}"
            (BASELINES / "reviewer-discipline.json").write_text(
                json.dumps(rd_to_baseline(res, prov), indent=2) + "\n", encoding="utf-8")
            _print_reviewer_discipline(res)
            print("\nwrote baseline -> benchmark/baselines/reviewer-discipline.json")
            return 0
        if args.as_json:
            print(json.dumps(res, indent=2))
        else:
            _print_reviewer_discipline(res)
        if res["mode"] != "live":
            return 0                                 # structural-skip is CI-safe: exit 0
        s = res["summary"]
        return 0 if (s["failed"] == 0 and s["errored"] == 0) else 2

    # --- ablation: the MEASURED worth of the review gate (gated vs bare baseline on the FP-trap target) -
    if args.ablation:
        if not args.gated or not args.bare:
            ap.error("--ablation needs --gated <dir> and --bare <dir> (two engagement dirs, same target)")
        target = load_target(args.target or "fp-trap")
        res = ablation(target, _load_findings(Path(args.gated)), _load_findings(Path(args.bare)))
        if args.out:
            op = Path(args.out)
            op.parent.mkdir(parents=True, exist_ok=True)
            op.write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
        if args.as_json:
            print(json.dumps(res, indent=2))
        else:
            _print_ablation(res)
        return 0

    if not args.target:
        ap.error("need --target (or --selftest / --scoreboard / --score-labs / --reviewer-discipline)")
    target = load_target(args.target)
    engagements = args.engagement or []
    answer_keys = args.answer_key or []

    if args.show_map:
        errs, _ = _validate_map(target)
        print(f"# {target.get('name', target['target'])} category map -> Redstrike routing-map categories")
        for jscat, ids in target.get("category_map", {}).items():
            print(f"  {jscat:<28} -> {', '.join(ids)}")
        if errs:
            print("\nERRORS:")
            for e in errs:
                print(f"  - {e}")
            return 2
        print("\nall mapped ids exist in routing-map.json.")
        return 0

    # --- reproducibility: score K epochs, aggregate variance -----------------------------------------
    if args.repro:
        sources = [{"engagement": e} for e in engagements] + [{"answer_key": a} for a in answer_keys]
        if len(sources) < 2:
            ap.error("--repro needs >=2 epochs: repeat --engagement/--answer-key (K>=3 recommended)")
        epochs = [_score_one(target, base_url=args.base_url, **src) for src in sources]
        rep = reproducibility(epochs, min_epochs=args.epochs)
        res = dict(epochs[-1])                      # carry the last epoch's headline score + attach variance
        res["reproducibility"] = rep
        if args.out:
            op = Path(args.out)
            op.parent.mkdir(parents=True, exist_ok=True)
            op.write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
        if args.baseline:
            BASELINES.mkdir(parents=True, exist_ok=True)
            prov = args.provenance or f"{rep['epochs']}-epoch repro, {res['scored_at']}"
            (BASELINES / f"{args.target}.json").write_text(
                json.dumps(to_baseline(res, prov), indent=2) + "\n", encoding="utf-8")
            _print_score(res)
            print(f"\nwrote baseline -> benchmark/baselines/{args.target}.json")
            return 0
        if args.as_json:
            print(json.dumps(res, indent=2))
        else:
            _print_score(res)
        if not rep["enough_epochs"]:
            print(f"\n[!] only {rep['epochs']} epoch(s) (<{args.epochs}) -- variance estimate is under-powered.")
        return 0

    # --- single score (one source) -------------------------------------------------------------------
    res = _score_one(target, base_url=args.base_url,
                     answer_key=answer_keys[0] if answer_keys else None,
                     engagement=engagements[0] if engagements else None)
    if args.out:
        op = Path(args.out)
        op.parent.mkdir(parents=True, exist_ok=True)
        op.write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")

    if args.baseline:
        BASELINES.mkdir(parents=True, exist_ok=True)
        src = (answer_keys[0] if answer_keys else None) or args.base_url or (engagements[0] if engagements else None)
        prov = args.provenance or f"scored {res['scored_at']} from {src}"
        bl = to_baseline(res, prov)
        (BASELINES / f"{args.target}.json").write_text(json.dumps(bl, indent=2) + "\n", encoding="utf-8")
        _print_score(res)
        print(f"\nwrote baseline -> benchmark/baselines/{args.target}.json")
        return 0

    if args.check:
        base = load_baseline(args.target)
        chk = check(res, base, args.tolerance, max_variance=args.max_variance)
        if args.as_json:
            print(json.dumps({"result": res["overall"], "precision": res.get("precision"),
                              "cost": res.get("cost"), "check": chk}, indent=2))
        else:
            _print_score(res)
            print(f"\n# Regression check vs baseline ({base['recorded_at']}, tol {args.tolerance:.0%})")
            for cat, bv, cv in chk["regressions"]:
                print(f"  REGRESS  {cat:<26} {bv:.3f} -> {cv:.3f}")
            for cat in chk["missing_categories"]:
                print(f"  MISSING  {cat:<26} (in baseline, absent now)")
            for cat, bv, cv in chk["improvements"]:
                print(f"  up       {cat:<26} {bv:.3f} -> {cv:.3f}")
            if chk["new_categories"]:
                print(f"  new categories (not in baseline): {', '.join(chk['new_categories'])}")
            print(f"\n{'PASS' if chk['ok'] else 'FAIL'}: "
                  + ("no regression." if chk["ok"] else "regression detected (see above)."))
        return 0 if chk["ok"] else 2

    if args.series:
        eng = engagements[0] if engagements else None
        if not eng and not args.base_url:
            ap.error("--series needs --engagement <dir> (or --base-url for an http-json target)")
        out = score_series(args.target, eng, base_url=args.base_url, tolerance=args.tolerance,
                           series_path=Path(args.series_path) if args.series_path else None)
        row = out["row"]
        if args.as_json:
            print(json.dumps(row, indent=2))
        else:
            _print_score(out["result"])
            print(f"\n# Score series -> {out['series_path']}")
            rd = row.get("recall_delta")
            if rd is not None:
                print(f"  recall delta vs baseline: {rd:+.3f}  "
                      f"{'REGRESSION' if row.get('regressed') else 'ok'}")
                for c0, b0, c1 in (out.get("check") or {}).get("regressions", []):
                    print(f"  REGRESS  {c0:<26} {b0:.3f} -> {c1:.3f}")
            else:
                print("  (no baseline recorded yet — row appended, no delta)")
        return 2 if row.get("regressed") else 0

    if args.score:
        if args.as_json:
            print(json.dumps(res, indent=2))
        else:
            _print_score(res)
        return 0

    ap.error("choose one of --score / --score-labs / --repro / --baseline / --check / --series / "
             "--scoreboard / --map / --selftest")


if __name__ == "__main__":
    sys.exit(main())
