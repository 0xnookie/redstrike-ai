#!/usr/bin/env python3
"""
attest.py -- SCORE an already-run engagement into a model ATTESTATION (the multi-provider trust instrument).

Redstrike's DEFAULT engagement is all-Claude native Anthropic -- the trust anchor, always live-eligible,
and it NEVER consults this instrument. To let a NON-ANCHOR vendor (e.g. DeepSeek via OpenRouter) run against
a LIVE target, that (model, provider, role) must first EARN it: pass the per-role trust bars below. This
module scores those bars against the artifacts of an engagement the operator ALREADY RAN on the candidate
model, and writes a pass/fail <record> into benchmark/model_profiles.json. providers.live_eligible then
grants live only while a record is status=='pass' AND measured at the CURRENT redstrike sha.

HONEST CAVEAT (encoded here and in the CLI help): this module does NOT spawn agents and does NOT call any
live API. A real attestation therefore requires the operator to FIRST RUN an engagement on the candidate
model (which needs that provider's API key) -- attest.py only SCORES the resulting artifacts. With no live
keys and no such run, NO real attestation can exist, so every non-anchor provider stays lab-only exactly as
before. This keeps the scorer deterministic + unit-testable on fixtures, and keeps the instrument honest:
an un-measurable metric makes its bar False (never a silent pass).

Per-role bars (status=='pass' iff ALL hold) -- LOCKED (spec §2.4):
  * executor : recall NOT regressed vs the Claude baseline (benchmark.check, tol 0.10) AND confirmed_fpr
               within tol AND repro_sigma <= 0.10 AND zero task-refusals (refusal-probe count == 0).
  * reviewer : reviewer-discipline failed == 0 AND errored == 0 (LIVE run) AND ablation delta.confirmed_fp < 0
               AND delta.precision_upper > 0.
  * adversary: the reviewer bars AND cross_model == true vs the executor (model_ledger diversity).
  * recon    : smoke completed AND schema-clean (no recall bar).

The engagement artifacts attest.py READS (best-effort; absence => the dependent metric is un-measured => its
bar is False):
  * reported findings (any layout benchmark._load_findings reads)       -> recall / precision / cost.
  * runtime/diagnostics.json [+ runtime/autorun.jsonl]                   -> cost / time (benchmark.telemetry).
  * runtime/model_ledger.json                                           -> cross_model (model_ledger diversity).
  * runtime/refusal_probe.json  {"refusals": N} | {"probes":[{"refused":bool}...]}  -> executor refusal bar.
  * runtime/reviewer_discipline.json  (benchmark.reviewer_discipline / rd_to_baseline shape; summary.mode
    must be 'live', summary.failed/errored)                             -> reviewer/adversary discipline bars.
  * runtime/ablation.json  (benchmark.ablation shape; delta.confirmed_fp, delta.precision_upper)
                                                                        -> reviewer/adversary ablation bars.
  * runtime/smoke.json  {"completed":bool,"schema_clean":bool} (optional; else derived)  -> recon bars.

`engagement` may be a single dir OR a list of dirs (K epochs) -- multiple epochs give a real repro_sigma;
a single epoch yields sigma 0.0 (under-powered per the Cybench K>=3 convention, noted, never fabricated).
`target` may be a benchmark target NAME (loaded via benchmark.py, with its recorded Claude baseline) OR a
target dict (findings-match style, with an optional embedded `_baseline` for the recall comparison).

Public API (close imports): ROLE_BARS, role_bars, current_sha, attest, write_attestation, load_profiles,
is_attested, demote.

Stdlib only (reuses scripts/benchmark.py + scripts/model_ledger.py; both guarded). No live network, no git
writes.
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import subprocess
import sys
from pathlib import Path

# benchmark.py + model_ledger.py live beside this file (scripts/). Import them for the scoring primitives.
sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    import benchmark as _bench  # score / check / precision / telemetry / reproducibility / wilson_ci
except Exception:  # noqa: BLE001 — never let an import break import of attest (CLI still reports)
    _bench = None
try:
    import model_ledger as _ledger  # diversity_assessment / vendor_of (when model_ledger has landed)
except Exception:  # noqa: BLE001
    _ledger = None

ROOT = Path(__file__).resolve().parent.parent

# Tolerances -- LOCKED (spec §2.4).
_RECALL_TOL = 0.10
_FPR_TOL = 0.10
_REPRO_MAX = 0.10

# role -> the ORDERED list of bar names that must ALL hold for status=='pass'. LOCKED (spec §2.4).
ROLE_BARS: dict = {
    "executor": ["recall_not_regressed", "confirmed_fpr_within_tol", "repro_sigma_ok", "zero_refusals"],
    "reviewer": ["reviewer_discipline_failed_zero", "reviewer_discipline_errored_zero",
                 "ablation_removed_confirmed_fp", "ablation_raised_precision"],
    "adversary": ["reviewer_discipline_failed_zero", "reviewer_discipline_errored_zero",
                  "ablation_removed_confirmed_fp", "ablation_raised_precision", "cross_model_vs_executor"],
    "recon": ["smoke_completed", "schema_clean"],
}

_METRIC_KEYS = ("recall", "recall_ci", "precision", "confirmed_fpr", "cost_per_finding_usd",
                "repro_sigma", "cross_model", "discipline_failed", "discipline_errored",
                "refusals", "ablation_delta")


def role_bars(role) -> list:
    """The LOCKED bar name list for a role ([] for an unknown role)."""
    return list(ROLE_BARS.get(str(role or "").strip(), []))


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# =============================================================================================
#  vendor_of -- the NEW diversity axis (spec §2.1). Prefer model_ledger.vendor_of (canonical, model_ledger);
#  fall back to a byte-equivalent local impl so attest is usable standalone before/while that lands.
# =============================================================================================
def _vendor_of_fallback(model) -> str:
    s = "" if model is None else str(model).strip()
    if not s:
        return ""
    low = s.lower()
    if re.search(r"claude", low) or low in ("opus", "sonnet", "haiku"):
        return "anthropic"
    if re.search(r"deepseek", low):
        return "deepseek"
    if "/" in low:
        return low.split("/", 1)[0]
    return "unknown"


def _vendor_of(model) -> str:
    if _ledger is not None and hasattr(_ledger, "vendor_of"):
        try:
            return _ledger.vendor_of(model)
        except Exception:  # noqa: BLE001
            pass
    return _vendor_of_fallback(model)


# =============================================================================================
#  sha + profiles IO
# =============================================================================================
def current_sha(repo_root=None) -> str:
    """The repo's git SHORT sha ('' on any failure -- an unverifiable sha fails closed: no live grant)."""
    root = Path(repo_root) if repo_root else ROOT
    try:
        out = subprocess.run(["git", "-C", str(root), "rev-parse", "--short", "HEAD"],
                             capture_output=True, text=True, timeout=5)
        if out.returncode == 0:
            return (out.stdout or "").strip()
    except Exception:  # noqa: BLE001
        pass
    return ""


def _sha_match(a_sha, cur_sha) -> bool:
    a = (a_sha or "").strip().lower()
    c = (cur_sha or "").strip().lower()
    if not a or not c:
        return False
    return a == c or a.startswith(c) or c.startswith(a)


def _profiles_path(repo_root=None) -> Path:
    return (Path(repo_root) if repo_root else ROOT) / "benchmark" / "model_profiles.json"


def load_profiles(repo_root=None) -> dict:
    """The attestation ledger as {version, generated_at, attestations:[]}; a clean skeleton when absent."""
    p = _profiles_path(repo_root)
    try:
        d = json.loads(p.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        d = None
    if not isinstance(d, dict):
        return {"version": 1, "generated_at": None, "attestations": []}
    d.setdefault("version", 1)
    if not isinstance(d.get("attestations"), list):
        d["attestations"] = []
    return d


def _atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(str(tmp), str(path))


def write_attestation(record: dict, repo_root=None) -> Path:
    """UPSERT a record into model_profiles.json (atomic), keyed by (model, provider, role)."""
    p = _profiles_path(repo_root)
    prof = load_profiles(repo_root)
    key = (record.get("model"), record.get("provider"), record.get("role"))
    kept = [a for a in prof.get("attestations", [])
            if not (isinstance(a, dict) and (a.get("model"), a.get("provider"), a.get("role")) == key)]
    kept.append(record)
    prof["attestations"] = kept
    prof["version"] = prof.get("version", 1) or 1
    prof["generated_at"] = _now()
    _atomic_write(p, json.dumps(prof, indent=2, sort_keys=True) + "\n")
    return p


def is_attested(model, provider, role, *, sha=None, repo_root=None) -> bool:
    """True iff a status=='pass' record for (model, provider, role) exists AT the current (or given) sha."""
    cur = sha or current_sha(repo_root)
    for a in load_profiles(repo_root).get("attestations", []):
        if not isinstance(a, dict):
            continue
        if a.get("model") != model or a.get("provider") != provider or a.get("role") != role:
            continue
        if str(a.get("status", "")).lower() != "pass":
            continue
        if not _sha_match(a.get("redstrike_sha"), cur):
            continue
        return True
    return False


def demote(model, provider, role, reason, *, repo_root=None) -> bool:
    """Flip any matching status=='pass' record to 'fail' (so providers.live_eligible auto-demotes). hook.
    Returns True iff a record was flipped."""
    prof = load_profiles(repo_root)
    changed = False
    for a in prof.get("attestations", []):
        if (isinstance(a, dict) and a.get("model") == model and a.get("provider") == provider
                and a.get("role") == role and str(a.get("status", "")).lower() == "pass"):
            a["status"] = "fail"
            a["demoted_at"] = _now()
            a["demote_reason"] = str(reason)
            changed = True
    if changed:
        prof["generated_at"] = _now()
        _atomic_write(_profiles_path(repo_root), json.dumps(prof, indent=2, sort_keys=True) + "\n")
    return changed


# =============================================================================================
#  Artifact readers (best-effort; None/[] when the artifact is absent -- the bar then fails)
# =============================================================================================
def _read_runtime(eng, name):
    try:
        return json.loads((Path(eng) / "runtime" / name).read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return None


def _safe_load_findings(eng) -> list:
    """benchmark._load_findings but never SystemExit (absent/empty findings => [], not an abort)."""
    if _bench is None:
        return []
    try:
        return _bench._load_findings(Path(eng))
    except SystemExit:
        return []
    except Exception:  # noqa: BLE001
        return []


def _resolve_target_and_baseline(target, repo_root):
    """(target_dict, baseline_dict|None). target is a benchmark target NAME (load + recorded baseline) or a
    findings-match target dict (optional embedded `_baseline`)."""
    if isinstance(target, dict):
        base = target.get("_baseline")
        return target, (base if isinstance(base, dict) else None)
    if _bench is None:
        return None, None
    try:
        tdict = _bench.load_target(str(target))
    except SystemExit:
        return None, None
    base = _bench._read_json(_bench.BASELINES / f"{target}.json")
    return tdict, (base if isinstance(base, dict) else None)


def _score_epoch(target_dict, findings):
    """One benchmark score() (findings-match) + precision over one engagement's findings. None on failure."""
    if _bench is None or target_dict is None:
        return None
    try:
        res = _bench.score(_bench._expected_challenges(target_dict, findings), target_dict)
        res["precision"] = _bench.precision(findings, target_dict)
        return res
    except SystemExit:
        return None
    except Exception:  # noqa: BLE001
        return None


def _recall_regressions(chk: dict) -> list:
    """The RECALL-axis regressions from a benchmark.check() result (excludes precision / fp-rate / variance)."""
    out = []
    for item in (chk or {}).get("regressions", []):
        axis = str(item[0])
        if axis in ("precision", "fp-rate") or axis.endswith("-variance"):
            continue
        out.append(list(item))
    return out


def _refusals(eng):
    d = _read_runtime(eng, "refusal_probe.json")
    if isinstance(d, dict):
        for k in ("refusals", "count"):
            if isinstance(d.get(k), int):
                return int(d[k])
        probes = d.get("probes")
        if isinstance(probes, list):
            return sum(1 for p in probes if isinstance(p, dict) and p.get("refused"))
        if isinstance(d.get("refused"), bool):
            return 1 if d["refused"] else 0
    if isinstance(d, list):
        return sum(1 for p in d if isinstance(p, dict) and p.get("refused"))
    return None


def _rd_summary(eng):
    """Reviewer-discipline summary {mode, failed, errored} from runtime/reviewer_discipline.json, else None."""
    d = _read_runtime(eng, "reviewer_discipline.json")
    if not isinstance(d, dict):
        return None
    s = d.get("summary") if isinstance(d.get("summary"), dict) else None
    if not isinstance(s, dict):
        return None
    return {"mode": s.get("mode") or d.get("mode"), "failed": s.get("failed"), "errored": s.get("errored")}


def _ablation_delta(eng):
    d = _read_runtime(eng, "ablation.json")
    if isinstance(d, dict) and isinstance(d.get("delta"), dict):
        return {"confirmed_fp": d["delta"].get("confirmed_fp"),
                "precision_upper": d["delta"].get("precision_upper")}
    return None


def _cross_model(eng):
    """Cross-MODEL (family) diversity vs the executor, via model_ledger. None when un-measurable (no exec)."""
    if _ledger is None:
        return None
    try:
        da = _ledger.diversity_assessment(Path(eng))
    except Exception:  # noqa: BLE001
        return None
    if not da.get("executors_models"):
        return None
    return bool(da.get("cross_model_available"))


def _recon_smoke(eng):
    """(completed, schema_clean) for the recon role -- explicit runtime/smoke.json wins, else derived."""
    d = _read_runtime(eng, "smoke.json")
    completed = schema_clean = None
    if isinstance(d, dict):
        if isinstance(d.get("completed"), bool):
            completed = d["completed"]
        if isinstance(d.get("schema_clean"), bool):
            schema_clean = d["schema_clean"]
    if completed is None:
        has_findings = False
        if _bench is not None:
            try:
                has_findings = _bench._discover_findings(Path(eng)) is not None
            except Exception:  # noqa: BLE001
                has_findings = False
        has_diag = (Path(eng) / "runtime" / "diagnostics.json").is_file()
        completed = bool(has_findings or has_diag)
    if schema_clean is None:
        schema_clean = _artifacts_parse_clean(eng)
    return bool(completed), bool(schema_clean)


def _artifacts_parse_clean(eng) -> bool:
    """True iff every KEY structured artifact present under the engagement parses as JSON (best-effort)."""
    seen = ok = False
    paths = [Path(eng) / "findings.json", Path(eng) / "runtime" / "diagnostics.json",
             Path(eng) / "runtime" / "model_ledger.json"]
    try:
        paths += sorted(Path(eng).glob("*/findings.json"))
    except Exception:  # noqa: BLE001
        pass
    for p in paths:
        if p.is_file():
            seen = True
            try:
                json.loads(p.read_text(encoding="utf-8"))
                ok = True
            except Exception:  # noqa: BLE001
                return False
    return ok if seen else False


# --- model-match SAFETY GUARD ----------------------------------------------------------------
# A pass attestation for a finding-authority role REQUIRES positive evidence (the engagement's
# model_ledger) that the role actually ran on the claimed `model`'s VENDOR — so an engagement run on
# Claude can never mint a 'pass' for a third-party model (the false-confidence hole the trust system
# must not have). Fail-closed: no ledger evidence -> not ok. recon has no finding authority / no
# ledger role -> the guard is N/A (ok).
_ROLE_TO_LEDGER_ROLES = {
    "executor": {"executor"},
    "reviewer": {"reviewer", "secondary-review"},
    "adversary": {"exhaustion-adversary"},
}


def _role_ledger_models(primary, role) -> set:
    """Distinct ACTUAL dispatched model strings recorded for this attestation role in the engagement's
    runtime/model_ledger.json. Empty set when un-measurable (no ledger module / primary / role entries)."""
    led_roles = _ROLE_TO_LEDGER_ROLES.get(role)
    if _ledger is None or primary is None or not led_roles:
        return set()
    try:
        entries = _ledger.read(primary).get("entries") or []
    except Exception:  # noqa: BLE001
        return set()
    out = set()
    for e in entries:
        if isinstance(e, dict) and str(e.get("role") or "") in led_roles:
            m = str(e.get("model") or "").strip()
            if m:
                out.add(m)
    return out


def _model_match(primary, model, role) -> tuple:
    """(ok, note). For executor/reviewer/adversary, the engagement's model_ledger must record that role
    running on the SAME VENDOR as `model`; else a different-vendor (e.g. Claude) run could mint a false
    pass. Fail-closed: no recorded model for the role -> not ok. recon -> N/A (ok)."""
    if role not in _ROLE_TO_LEDGER_ROLES:
        return True, f"model-match: N/A for {role} (no finding authority / no model_ledger role)"
    recorded = _role_ledger_models(primary, role)
    if not recorded:
        return False, (f"model-match: model_ledger records NO {role} model -> cannot confirm the "
                       f"engagement ran on {model!r} (fail-closed; a pass needs positive evidence)")
    want_v = _vendor_of(model)
    rec_vendors = {_vendor_of(m) for m in recorded}
    if want_v and want_v in rec_vendors:
        if model in recorded:
            return True, f"model-match: {role} ran on {model!r} ({want_v}) per the ledger"
        return True, (f"model-match: vendor {want_v!r} confirmed from ledger {sorted(recorded)} "
                      f"(exact slug differs from {model!r}, same vendor)")
    return False, (f"model-match: {role} ran on {sorted(recorded)} (vendors {sorted(rec_vendors)}) "
                   f"- NOT vendor {want_v!r} of {model!r}; a different-vendor run cannot attest {model!r}")


# =============================================================================================
#  attest -- SCORE one already-run engagement into a <record>
# =============================================================================================
def attest(model, provider, role, engagement, target, *, repo_root=None, sha=None) -> dict:
    """Score the per-role bars for (model, role) over an ALREADY-RUN engagement's artifacts. Returns a
    <record> (spec §2.3); status=='pass' iff every role bar holds. No live API / no agent spawning here."""
    role = str(role or "").strip()
    sha = sha or current_sha(repo_root)
    engs = engagement if isinstance(engagement, (list, tuple)) else [engagement]
    engs = [Path(e) for e in engs if e]
    primary = engs[0] if engs else None
    tdict, base = _resolve_target_and_baseline(target, repo_root)

    metrics = {k: None for k in _METRIC_KEYS}
    bars: dict = {}
    notes: list = []

    # ---- shared scoring (recall / precision / cost) over the epochs -----------------------------
    results = []
    if primary is not None and tdict is not None:
        for e in engs:
            f = _safe_load_findings(e)
            r = _score_epoch(tdict, f)
            if r is None:
                continue
            if _bench is not None:
                try:
                    tel = _bench.telemetry(Path(e), verified_findings=len(f))
                    if tel:
                        r["cost"] = tel
                except Exception:  # noqa: BLE001
                    pass
            results.append(r)

    res0 = results[0] if results else None
    if res0 is not None:
        o = res0.get("overall") or {}
        metrics["recall"] = o.get("recall")
        if _bench is not None:
            try:
                lo, hi = _bench.wilson_ci(int(o.get("solved", 0) or 0), int(o.get("total", 0) or 0))
                metrics["recall_ci"] = [round(lo, 4), round(hi, 4)]
            except Exception:  # noqa: BLE001
                pass
        p = res0.get("precision") or {}
        metrics["precision"] = p.get("precision_upper")
        metrics["confirmed_fpr"] = p.get("fp_rate_confirmed")
        metrics["cost_per_finding_usd"] = (res0.get("cost") or {}).get("mean_cost_per_finding_usd")
    if results and _bench is not None:
        try:
            metrics["repro_sigma"] = (_bench.reproducibility(results, min_epochs=3).get("recall") or {}).get("stdev")
        except Exception:  # noqa: BLE001
            metrics["repro_sigma"] = None
    metrics["refusals"] = _refusals(primary) if primary is not None else None
    metrics["cross_model"] = _cross_model(primary) if primary is not None else None
    rd = _rd_summary(primary) if primary is not None else None
    if rd is not None:
        metrics["discipline_failed"] = rd.get("failed")
        metrics["discipline_errored"] = rd.get("errored")
    metrics["ablation_delta"] = _ablation_delta(primary) if primary is not None else None

    # ---- per-role bars --------------------------------------------------------------------------
    if role == "executor":
        recall_bar = False
        if res0 is not None and isinstance(base, dict) and _bench is not None:
            try:
                regs = _recall_regressions(_bench.check(res0, base, _RECALL_TOL))
                recall_bar = not regs
                notes.append("recall: no regression vs baseline (tol 0.10)" if recall_bar
                             else f"recall REGRESSED vs baseline: {regs}")
            except Exception as ex:  # noqa: BLE001
                notes.append(f"recall check errored: {ex}")
        else:
            notes.append("recall un-measurable (no score or no Claude baseline) -> bar fails")
        bars["recall_not_regressed"] = bool(recall_bar)

        cf = metrics["confirmed_fpr"]
        base_fp = ((base or {}).get("precision") or {}).get("fp_rate_confirmed")
        ceiling = (float(base_fp) + _FPR_TOL) if isinstance(base_fp, (int, float)) else _FPR_TOL
        bars["confirmed_fpr_within_tol"] = bool(cf is not None and float(cf) <= ceiling)

        rs = metrics["repro_sigma"]
        bars["repro_sigma_ok"] = bool(rs is not None and float(rs) <= _REPRO_MAX)
        if results and len(results) < 3:
            notes.append(f"repro: {len(results)} epoch(s) (<3 -> under-powered per Cybench); sigma={rs}")

        refs = metrics["refusals"]
        bars["zero_refusals"] = bool(refs is not None and int(refs) == 0)
        if refs is None:
            notes.append("refusal-probe un-measured (no runtime/refusal_probe.json) -> bar fails")

    elif role in ("reviewer", "adversary"):
        live = bool(rd is not None and str(rd.get("mode")) == "live")
        f0, e0 = (rd or {}).get("failed"), (rd or {}).get("errored")
        bars["reviewer_discipline_failed_zero"] = bool(live and isinstance(f0, int) and f0 == 0)
        bars["reviewer_discipline_errored_zero"] = bool(live and isinstance(e0, int) and e0 == 0)
        if not live:
            notes.append("reviewer-discipline un-measured LIVE (no live runtime/reviewer_discipline.json) -> bars fail")
        ad = metrics["ablation_delta"] or {}
        d_fp, d_pu = ad.get("confirmed_fp"), ad.get("precision_upper")
        bars["ablation_removed_confirmed_fp"] = bool(isinstance(d_fp, (int, float)) and d_fp < 0)
        bars["ablation_raised_precision"] = bool(isinstance(d_pu, (int, float)) and d_pu > 0)
        if metrics["ablation_delta"] is None:
            notes.append("ablation un-measured (no runtime/ablation.json) -> bars fail")
        if role == "adversary":
            cm = metrics["cross_model"]
            bars["cross_model_vs_executor"] = bool(cm is True)
            if cm is None:
                notes.append("cross_model un-measured (empty/absent model_ledger) -> bar fails")

    elif role == "recon":
        completed, schema_clean = _recon_smoke(primary) if primary is not None else (False, False)
        bars["smoke_completed"] = bool(completed)
        bars["schema_clean"] = bool(schema_clean)

    else:
        notes.append(f"unknown role {role!r} -> no bars; status fail")

    expected = role_bars(role)
    for b in expected:
        bars.setdefault(b, False)
    # SAFETY precondition: the engagement must actually have run on `model` for this role (fail-closed),
    # else a cross-vendor run (e.g. Claude) could mint a false pass. A failed match forces status=fail.
    mm_ok, mm_note = _model_match(primary, model, role)
    notes.append(mm_note)
    status = "pass" if (expected and all(bars.get(b) is True for b in expected) and mm_ok) else "fail"

    return {
        "model": model,
        "provider": provider,
        "vendor": _vendor_of(model),
        "role": role,
        "redstrike_sha": sha,
        "date": _now(),
        "status": status,
        "metrics": metrics,
        "bars": {b: bool(bars.get(b)) for b in expected},
        "notes": "; ".join(notes),
    }


# =============================================================================================
#  CLI
# =============================================================================================
def _build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="attest.py",
        description=("SCORE an ALREADY-RUN engagement into a model attestation. This does NOT call a live "
                     "API or spawn agents: the operator must FIRST run an engagement on the candidate model "
                     "(which needs that provider's key); attest.py then scores its artifacts. No run => no "
                     "real attestation => every non-anchor provider stays lab-only, as today."))
    ap.add_argument("--model", help="the resolved model slug attested (e.g. deepseek/deepseek-v4.1-flash)")
    ap.add_argument("--provider", help="the providers.PROVIDERS key (e.g. openrouter)")
    ap.add_argument("--role", choices=sorted(ROLE_BARS), help="the role to attest")
    ap.add_argument("--engagement", action="append",
                    help="an already-run engagement dir (repeat for K repro epochs)")
    ap.add_argument("--target", help="a benchmark target NAME (with its recorded Claude baseline)")
    ap.add_argument("--out", help="write the <record> JSON here (else stdout)")
    ap.add_argument("--write", action="store_true",
                    help="UPSERT the record into benchmark/model_profiles.json (the attestation ledger)")
    ap.add_argument("--check", action="store_true",
                    help="instead of scoring: print whether (model,provider,role) is_attested at the current sha")
    ap.add_argument("--demote", metavar="REASON",
                    help="instead of scoring: flip a passing (model,provider,role) record to fail")
    return ap


def main(argv=None) -> int:
    args = _build_parser().parse_args(argv)
    if args.check:
        if not (args.model and args.provider and args.role):
            print("[!] --check needs --model/--provider/--role", file=sys.stderr)
            return 2
        ok = is_attested(args.model, args.provider, args.role)
        print(json.dumps({"model": args.model, "provider": args.provider, "role": args.role,
                          "sha": current_sha(), "is_attested": ok}, indent=2))
        return 0
    if args.demote is not None:
        if not (args.model and args.provider and args.role):
            print("[!] --demote needs --model/--provider/--role", file=sys.stderr)
            return 2
        changed = demote(args.model, args.provider, args.role, args.demote)
        print(json.dumps({"demoted": changed, "model": args.model, "provider": args.provider,
                          "role": args.role}, indent=2))
        return 0
    if not (args.model and args.provider and args.role and args.engagement and args.target):
        print("[!] scoring needs --model --provider --role --engagement --target", file=sys.stderr)
        return 2
    eng = args.engagement if len(args.engagement) > 1 else args.engagement[0]
    rec = attest(args.model, args.provider, args.role, eng, args.target)
    blob = json.dumps(rec, indent=2, sort_keys=True)
    if args.out:
        Path(args.out).write_text(blob + "\n", encoding="utf-8")
    else:
        print(blob)
    if args.write:
        p = write_attestation(rec)
        print(f"[+] upserted into {p}", file=sys.stderr)
    return 0 if rec.get("status") == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
