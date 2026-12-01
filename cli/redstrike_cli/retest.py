"""True one-click retest — re-CONFIRM one accepted finding by re-running its owning class.

WHY THIS EXISTS
---------------
Redstrike's "retest" today is a DIFF of two already-completed engagements (``scripts/scan_diff.py``) plus a
fill-in TEMPLATE (``skills/engagement-docs`` + the ``retest`` doc type in ``scripts/render_report.py``).
Neither RE-RUNS anything: given one accepted finding, nothing re-proves it is still open (or now fixed) with
FRESH, gated evidence. This module closes that gap. ``redstrike retest <engagement> <finding-id>``:

  1. loads the finding + its recorded reproduction + evidence refs from the engagement;
  2. refreshes the auth session (``runtime/auth.env``) via ``login_replay.py`` — ONLY if it is stale;
  3. re-invokes ONLY the owning class's executor against that single locus with the recorded reproduction,
     through the SAME headless engine path the runloop uses (``engine.build_invocation`` + ``engine.run`` —
     the atomic unit ``runloop._execute_leg`` runs) with a narrow single-class prompt;
  4. gates the fresh result through the owning ``<class>-verify`` reviewer (the NON-SKIPPABLE gate);
  5. emits a per-finding retest verdict ``<engagement>/retest/<finding-id>.verdict.json``
     (schema: ``skills/_contract/retest_verdict.schema.json``) with a status in
     {``still-open-fresh-evidence``, ``fixed``, ``changed``} + fresh evidence refs — then feeds BOTH
     ``scan_diff.py`` (its one-finding baseline adapter) AND the engagement-docs ``retest`` document that
     ``render_report.py`` renders.

This is an ORCHESTRATION WRAPPER around the existing gated pipeline, NOT a new verifier. The RE-PROOF is
produced by the executor → ``<class>-verify`` reviewer, never asserted here.

THE HARD NO-FALSE-FIX RULE
--------------------------
A ``fixed`` verdict is emitted ONLY when the executor+reviewer gate actually RAN and accepted nothing at the
locus (re-proved absence). When the engine leg could not run in this environment (no ``claude`` on PATH), the
status is ``needs-engine`` — an honest partial, NEVER a silently-asserted fix. The LLM leg stays a REAL (but,
here, un-runnable) call behind a tested seam; the deterministic parts (verdict schema, classification,
staleness decision, finding/reproduction loading, the scan_diff adapter + render_report wiring) are fully
built and unit-tested. This mirrors how the benchmark reviewer-discipline runner degrades with
``--rd-structural``.

THE EXECUTOR-INVOCATION SEAM
----------------------------
``run_retest`` accepts an injectable ``runner`` callable (``runner(prompt) -> LegRun``). The DEFAULT runner
(``_engine_runner``) is the real headless engine path — identical plumbing to ``runloop._execute_leg``
(``build_invocation(mode="autonomous", …)`` → ``engine.run(mode="autonomous", audit=…)``) — and degrades to
``LegRun(ran=False)`` when the engine is unavailable. Tests inject a stub runner that writes the workspace the
executor+reviewer would write, so the whole wrapper is exercised with no engine. What the executor + reviewer
WROTE is then read back deterministically by ``read_retest_results`` and classified by ``classify``.

DESTRUCTIVE CARVE-OUT
---------------------
A destructive / irreversible finding (upload-RCE, command/SSTI/deserialization RCE, AD/credential post-ex,
persistence, …) is re-confirmed to CAPABILITY LEVEL only (benign marker / version+behaviour differential),
never re-detonated — the same safety carve-out the engagement uses.

Stdlib only. Engine/launch imports are lazy so the pure logic unit-tests without them.
"""
from __future__ import annotations

import datetime as _dt
import importlib.util
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path

from . import login_replay as loginmod

SCHEMA_VERSION = 1

# --- retest statuses ---------------------------------------------------------
STILL_OPEN = "still-open-fresh-evidence"   # re-confirmed at the same locus+class+severity (fresh gated proof)
FIXED = "fixed"                            # the gate RAN and accepted nothing at the locus (re-proved absence)
CHANGED = "changed"                        # re-confirmed at the same locus but a DIFFERENT severity
NEEDS_ENGINE = "needs-engine"              # the executor+reviewer leg could not run here (no engine) — NOT a fix

# reviewer verdicts that mean "the finding is STILL present" (mirrors close._effective_verdict / verify-base).
_PRESENT_VERDICTS = frozenset({"accepted", "blocked"})

# Destructive / irreversible owning classes — re-confirmed to CAPABILITY LEVEL only, never re-detonated. A
# finding carrying a `cleanup` reversion record is also treated as destructive (it planted/changed state).
_DESTRUCTIVE_CLASSES = frozenset({
    "upload-rce", "command-injection", "ssti", "deserialization", "exploit-dev", "exploit-generator",
    "container-escape", "linux-privesc", "windows-privesc", "persistence", "credential-access",
    "lateral-movement", "ad-acl-abuse", "ad-adcs", "ad-kerberos", "ad-initial-access", "ad-lateral-movement",
    "sccm-exploitation", "k8s-attacks", "request-smuggling",
})

# CWE / OWASP -> owning executor class slug, for findings that do not already name their producing class.
# Deliberately small + high-confidence (the common web classes); the operator can always pass `--class`.
_CWE_CLASS = {
    "cwe-79": "xss-reflected", "cwe-80": "xss-reflected", "cwe-89": "sqli-inband",
    "cwe-639": "idor", "cwe-284": "idor", "cwe-285": "privesc", "cwe-287": "auth-bypass",
    "cwe-918": "ssrf-inband", "cwe-611": "xxe-inband", "cwe-22": "path-traversal-lfi",
    "cwe-98": "path-traversal-lfi", "cwe-352": "csrf", "cwe-601": "open-redirect",
    "cwe-77": "command-injection", "cwe-78": "command-injection", "cwe-94": "ssti",
    "cwe-502": "deserialization", "cwe-1321": "prototype-pollution", "cwe-434": "upload-rce",
    "cwe-200": "sensitive-disclosure", "cwe-113": "crlf-injection", "cwe-93": "email-injection",
    "cwe-384": "jwt", "cwe-942": "cors",
}
_OWASP_CLASS = {
    "a01": "idor", "a03": "sqli-inband", "a07": "auth-bypass", "a10": "ssrf-inband",
}


# --- small fail-safe JSON reader ---------------------------------------------
def _read_json(path: Path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:
        return None


def _utc_now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# --- dedup.canonical_key loader (the cross-engagement finding identity) -------
def load_canonical_key(repo: Path):
    """Return ``dedup.canonical_key`` loaded from ``<repo>/scripts/dedup.py`` (the SAME identity the
    cross-agent de-dup + scan_diff use). Falls back to a conservative built-in when dedup.py is absent."""
    p = Path(repo) / "scripts" / "dedup.py"
    if p.is_file():
        try:
            scripts_dir = str(p.parent)
            if scripts_dir not in sys.path:
                sys.path.insert(0, scripts_dir)
            spec = importlib.util.spec_from_file_location("redstrike_dedup", p)
            mod = importlib.util.module_from_spec(spec)
            sys.modules.setdefault(spec.name, mod)
            spec.loader.exec_module(mod)
            return mod.canonical_key
        except Exception:
            pass
    return _fallback_canonical_key


def _fallback_canonical_key(finding: dict) -> tuple:
    """A conservative identity when dedup.py can't be loaded: (asset, class). Only used off-repo."""
    cat = finding.get("category") or {}
    cls = ""
    for k in ("cwe", "owasp", "wstg"):
        v = str(cat.get(k) or "").strip().lower()
        if v:
            cls = f"{k}:{v}"
            break
    return (str(finding.get("asset", "")).strip().lower(), cls)


# --- finding + reproduction loading ------------------------------------------
def _flatten_findings(doc) -> list:
    if isinstance(doc, list):
        return [f for f in doc if isinstance(f, dict)]
    if isinstance(doc, dict):
        return [f for f in (list(doc.get("findings") or []) + list(doc.get("attack_chains") or []))
                if isinstance(f, dict)]
    return []


def iter_engagement_findings(eng_dir: Path) -> list:
    """Every finding in the engagement, from the single source of truth: the consolidated report when
    present (``report/findings_consolidated.json``), else the root ``findings.json``, else the union of
    per-skill ``*/findings.json``. Mirrors the close/gate discovery so a retest sees what reporting saw."""
    eng = Path(eng_dir)
    for rel in ("report/findings_consolidated.json", "findings.json"):
        doc = _read_json(eng / rel)
        if doc is not None:
            found = _flatten_findings(doc)
            if found:
                return found
    acc: list = []
    for p in sorted(eng.glob("*/findings.json")):
        acc.extend(_flatten_findings(_read_json(p)))
    return acc


def load_finding(eng_dir: Path, finding_id: str) -> dict | None:
    """The accepted finding under retest, by id. None when absent."""
    fid = str(finding_id).strip()
    for f in iter_engagement_findings(eng_dir):
        if str(f.get("id", "")).strip() == fid:
            return f
    return None


def reproduction_of(finding: dict) -> list:
    """The recorded reproduction steps (the retest replays these). Always a list."""
    rep = (finding or {}).get("reproduction")
    return [str(s) for s in rep] if isinstance(rep, list) else []


def evidence_refs_of(finding: dict) -> list:
    """The recorded evidence refs from the original finding (carried for provenance)."""
    out = []
    for e in (finding or {}).get("evidence") or []:
        if isinstance(e, dict) and e.get("ref"):
            out.append(str(e["ref"]))
    return out


# --- owning class derivation -------------------------------------------------
def owning_class(finding: dict) -> str | None:
    """Derive the owning executor class slug for a finding, in priority order:
      1. an explicit ``class`` / ``skill`` field (future-proof);
      2. the reviewer name in ``review.reviewer`` stripped of its ``-verify`` suffix (e.g. ``idor-verify``
         -> ``idor``) — the strongest signal, since the gate that accepted it names the class;
      3. a small high-confidence CWE / OWASP -> class map.
    None when none resolve (the operator then passes ``--class``)."""
    for k in ("class", "skill", "owning_class"):
        v = finding.get(k)
        if isinstance(v, str) and v.strip():
            return v.strip()
    reviewer = str(((finding.get("review") or {}).get("reviewer") or "")).strip()
    if reviewer.endswith("-verify") and len(reviewer) > len("-verify"):
        return reviewer[: -len("-verify")]
    cat = finding.get("category") or {}
    cwe = str(cat.get("cwe") or "").strip().lower()
    if cwe in _CWE_CLASS:
        return _CWE_CLASS[cwe]
    owasp = str(cat.get("owasp") or "").strip().lower()
    for prefix, cls in _OWASP_CLASS.items():
        if owasp.startswith(prefix):
            return cls
    return None


def is_destructive(finding: dict, class_slug: str) -> bool:
    """True when re-confirmation must stop at CAPABILITY LEVEL — the owning class is destructive, OR the
    finding carries a ``cleanup`` reversion record (it planted/changed state last time)."""
    if str(class_slug or "").strip() in _DESTRUCTIVE_CLASSES:
        return True
    cu = finding.get("cleanup")
    return isinstance(cu, dict) and bool(cu)


# --- session staleness decision (login_replay liveness gate) -----------------
def session_staleness(accounts_list: list, *, now: float | None = None) -> dict:
    """Decide whether the stored test-account session(s) are stale, OFFLINE (the JWT-exp fast path —
    zero network). Pure over an accounts list so it unit-tests without a network/engine. Returns
    ``{"stale": bool, "reason": str, "identities": [{id, status, source}]}``. A session is stale when ANY
    identity's JWT is expired/expiring; a session with no decodable JWT exp is ``unknown`` (not stale by
    itself — a live authed probe would decide, which the real refresh does)."""
    ids = []
    stale = False
    for acct in accounts_list or []:
        if not isinstance(acct, dict) or not acct.get("id"):
            continue
        pre = loginmod.session_preflight(acct, now=now)
        ids.append({"id": str(acct["id"]), "status": pre.status, "source": pre.source})
        if pre.needs_recapture():
            stale = True
    if not ids:
        reason = "no stored test-account sessions — nothing to refresh"
    elif stale:
        expired = [i["id"] for i in ids if i["status"] in (loginmod.EXPIRED, loginmod.EXPIRING)]
        reason = f"session stale for {', '.join(expired)} — refresh before the retest leg"
    else:
        reason = "stored session(s) live (or opaque) — no offline refresh indicated"
    return {"stale": stale, "reason": reason, "identities": ids}


def refresh_session_if_stale(eng_dir: Path, *, refresher=None, now=None) -> dict:
    """Refresh ``runtime/auth.env`` via ``login_replay`` ONLY when the stored session is stale. Returns
    ``{"stale": bool, "reason": str, "refreshed": [ids]}``. ``refresher`` is injectable for tests
    (defaults to ``login_replay.refresh_all``, which itself re-gates each identity on liveness)."""
    eng = Path(eng_dir)
    try:
        from . import accounts as accountsmod
        accts = accountsmod.load_creds(eng).get("accounts", [])
    except Exception:
        accts = []
    decision = session_staleness(accts, now=now)
    refreshed: list = []
    if decision["stale"]:
        refresher = refresher or loginmod.refresh_all
        try:
            for r in refresher(eng):
                if getattr(r, "status", "") == loginmod.REFRESHED:
                    refreshed.append(str(getattr(r, "id", "?")))
        except Exception:
            pass
    return {"stale": bool(decision["stale"]), "reason": decision["reason"], "refreshed": refreshed}


# --- the retest prompt (narrow, single-class, single-locus) ------------------
def retest_prompt(finding: dict, class_slug: str, *, destructive: bool, workspace_rel: str) -> str:
    """The narrow continue-style prompt handed to the engine leg: re-run EXACTLY this one class against
    THIS one locus with the recorded reproduction, gate it through the owning ``<class>-verify`` reviewer,
    and write the fresh findings + verdict into the retest workspace. One class, one locus — not a hunt."""
    fid = str(finding.get("id", "?"))
    asset = str(finding.get("asset", ""))
    title = str(finding.get("title", ""))
    rep = reproduction_of(finding)
    rep_block = "\n".join(f"  {i}. {s}" for i, s in enumerate(rep, 1)) or "  (no recorded steps)"
    cap = (
        " This finding's class is DESTRUCTIVE/irreversible — re-confirm to CAPABILITY LEVEL ONLY (a benign "
        "marker / a version+behaviour differential that proves the primitive is still reachable); do NOT "
        "re-detonate the original gadget, and defer any destructive final step to the operator."
        if destructive else
        " Confirmation is benign (non-destructive detection + a benign PoC only)."
    )
    return (
        f"RETEST ONE FINDING — re-confirm whether finding {fid} is still open with FRESH, GATED evidence. "
        f"Authorization and scope are already recorded (RoE appended) — §0 is SATISFIED, do not re-ask. "
        f"Do NOT run a full hunt: run ONLY the `{class_slug}` executor against the SINGLE locus below, "
        f"replaying the recorded reproduction, then gate the result through its independent "
        f"`{class_slug}-verify` reviewer subagent (spawn it as its OWN Agent, subagent_type "
        f"'{class_slug}-verify') — the gate is NON-SKIPPABLE.\n\n"
        f"TARGET (one locus): {title}\n"
        f"  asset: {asset}\n"
        f"  class: {class_slug}\n"
        f"RECORDED REPRODUCTION (replay it):\n{rep_block}\n\n"
        f"WRITE the fresh pass into the retest workspace `{workspace_rel}`: the executor writes "
        f"`{workspace_rel}/findings.json`, and the reviewer writes `{workspace_rel}/reviews/<id>.verdict.json` "
        f"for each fresh finding (verdict accepted/blocked = still present, rejected/needs-evidence = not "
        f"reproduced). If the locus is now secure, that is a legitimate result: run the gate and let the "
        f"reviewer record the rejection — a fixed verdict is only trusted when the reviewer actually ran.{cap} "
        f"Keep any secrets redacted. Do not touch other findings or other classes."
    )


# --- engine-invocation seam --------------------------------------------------
@dataclass
class LegRun:
    """The outcome of the executor-invocation seam (mirrors a single ``runloop._execute_leg`` leg)."""
    ran: bool = False
    rc: int | None = None
    note: str = ""


def _engine_runner(engine, prep, repo: Path, eng_dir: Path, *, audit: Path, extra_allow: list,
                   max_turns: int, max_budget: float, model: str | None = None):
    """Build the DEFAULT runner: the real headless engine leg, identical plumbing to
    ``runloop._execute_leg`` (``build_invocation(mode='autonomous', …)`` → ``engine.run(mode='autonomous',
    audit=…)``). Degrades to ``LegRun(ran=False)`` when no engine is wired / it is unavailable, so the
    wrapper runs here without a live engine and NEVER fakes a verdict."""
    def runner(prompt: str) -> LegRun:
        if engine is None:
            return LegRun(ran=False, rc=None, note="no engine configured")
        try:
            if not engine.is_available():
                return LegRun(ran=False, rc=None, note="engine not available on PATH")
        except Exception as e:  # noqa: BLE001
            return LegRun(ran=False, rc=None, note=f"engine probe failed: {type(e).__name__}")
        kwargs = dict(mode="autonomous", allow=list(extra_allow or []), max_turns=max_turns,
                      max_budget=max_budget, resume=False)
        if model is not None:
            kwargs["model"] = model
        inv = engine.build_invocation(prep, repo, prompt, **kwargs)
        res = engine.run(prep, eng_dir, inv, mode="autonomous", audit=audit)
        rc = getattr(res, "rc", None)
        return LegRun(ran=(rc in (0, None)), rc=rc,
                      note="engine leg completed" if rc in (0, None) else f"engine leg rc={rc}")
    return runner


# --- reading back the gated retest results (deterministic) -------------------
@dataclass
class RetestLegResult:
    """What the executor + ``<class>-verify`` reviewer wrote for the retest pass, read from the workspace."""
    gate_ran: bool = False                 # the reviewer produced a verdict OR the executor wrote findings
    confirmed_present: bool = False        # a fresh ACCEPTED/BLOCKED finding at the SAME locus+class
    reviewer_verdict: str | None = None    # the strongest fresh verdict at the locus
    fresh_severity: str | None = None
    fresh_finding_id: str | None = None
    evidence_refs: list = field(default_factory=list)
    note: str = ""


_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _workspace(eng_dir: Path, finding_id: str) -> Path:
    return Path(eng_dir) / "retest" / str(finding_id)


def _effective_verdict(finding: dict, ws: Path) -> str | None:
    """A fresh finding's effective reviewer verdict — inline ``review.verdict``, else
    ``<ws>/reviews/<id>.verdict.json``. Mirrors close._effective_verdict (minus the status fallback, which
    we deliberately do NOT trust for a retest: only a reviewer that actually RAN counts)."""
    verdict = (finding.get("review") or {}).get("verdict")
    if verdict:
        return str(verdict)
    fid = str(finding.get("id", "")).strip()
    if fid:
        vp = ws / "reviews" / f"{fid}.verdict.json"
        d = _read_json(vp)
        if isinstance(d, dict) and d.get("verdict"):
            return str(d["verdict"])
    return None


def read_retest_results(eng_dir: Path, finding: dict, class_slug: str, *, canonical_key) -> RetestLegResult:
    """Read the fresh gated pass from ``<engagement>/retest/<finding-id>/``: the executor's
    ``findings.json`` + the reviewer's ``reviews/<id>.verdict.json`` files. Deterministic — no engine.

    ``gate_ran`` is True when the reviewer wrote ANY verdict OR the executor wrote fresh findings (the proof
    the gate re-ran). ``confirmed_present`` is True only when a fresh finding at the SAME canonical_key as
    the original was ACCEPTED/BLOCKED by the reviewer — the strongest such finding supplies the fresh
    severity / id / evidence refs."""
    ws = _workspace(eng_dir, finding.get("id", ""))
    fresh = _flatten_findings(_read_json(ws / "findings.json"))
    if not fresh:  # tolerate a per-class subdir the executor may have used
        for p in sorted(ws.glob("*/findings.json")):
            fresh.extend(_flatten_findings(_read_json(p)))
    verdict_files = list((ws / "reviews").glob("*.verdict.json")) if (ws / "reviews").is_dir() else []
    gate_ran = bool(fresh) or bool(verdict_files)
    if not gate_ran:
        return RetestLegResult(gate_ran=False, note="no fresh findings or reviewer verdicts in the workspace")

    target_key = canonical_key(finding)
    best = None  # (sev_rank, finding, verdict)
    for f in fresh:
        try:
            same_locus = canonical_key(f) == target_key
        except Exception:
            same_locus = False
        if not same_locus:
            continue
        v = _effective_verdict(f, ws)
        if v in _PRESENT_VERDICTS:
            rank = _SEV_RANK.get(str(f.get("severity", "")).lower(), -1)
            if best is None or rank > best[0]:
                best = (rank, f, v)
    if best is None:
        return RetestLegResult(gate_ran=True, confirmed_present=False,
                               note="gate ran; no fresh finding accepted at the locus")
    _, bf, bv = best
    refs = evidence_refs_of(bf)
    return RetestLegResult(
        gate_ran=True, confirmed_present=True, reviewer_verdict=bv,
        fresh_severity=str(bf.get("severity", "")).lower() or None,
        fresh_finding_id=str(bf.get("id", "")) or None,
        evidence_refs=refs,
        note=f"re-confirmed at the locus ({bv})")


# --- classification + verdict ------------------------------------------------
def classify(original_severity: str, leg_ran: bool, results: RetestLegResult) -> str:
    """Classify the retest outcome. The HARD no-false-fix rule: ``fixed`` requires BOTH ``leg_ran`` AND
    ``results.gate_ran`` (the executor+reviewer actually re-ran and accepted nothing at the locus); a leg
    that could not run (or ran but produced no gated evidence) is ``needs-engine``, never ``fixed``."""
    if not leg_ran or not results.gate_ran:
        return NEEDS_ENGINE
    if not results.confirmed_present:
        return FIXED
    orig = str(original_severity or "").lower()
    fresh = str(results.fresh_severity or "").lower()
    if fresh and orig and fresh != orig:
        return CHANGED
    return STILL_OPEN


def _key_dict(canonical_key, finding: dict) -> dict:
    try:
        k = canonical_key(finding)
    except Exception:
        return {}
    out: dict = {}
    if len(k) > 0:
        out["host"] = str(k[0])
    if len(k) > 1:
        out["path"] = str(k[1])
    if len(k) > 2:
        try:
            out["params"] = sorted(str(p) for p in k[2])
        except Exception:
            out["params"] = []
    if len(k) > 3:
        out["class"] = str(k[3])
    if len(k) > 4 and k[4]:
        out["method"] = str(k[4])
    return out


def build_verdict(finding: dict, class_slug: str, status: str, leg: LegRun, results: RetestLegResult,
                  session_info: dict, *, destructive: bool, canonical_key, engine_name: str = "",
                  generated: str | None = None) -> dict:
    """Assemble the per-finding retest verdict (schema: retest_verdict.schema.json). Deterministic."""
    note = {
        STILL_OPEN: "re-confirmed still open with fresh gated evidence at the same locus",
        FIXED: "the owning class re-ran and the gate accepted nothing at the locus — re-proved absence",
        CHANGED: "re-confirmed at the same locus but at a different demonstrated severity",
        NEEDS_ENGINE: ("the executor+reviewer leg could not run here (no engine) — retest deferred; "
                       "NO fix is asserted"),
    }.get(status, "")
    capability_only = bool(destructive and status in (STILL_OPEN, CHANGED))
    return {
        "version": SCHEMA_VERSION,
        "generated": generated or _utc_now(),
        "finding_id": str(finding.get("id", "")),
        "class": str(class_slug),
        "status": status,
        "baseline": {
            "severity": str(finding.get("severity", "")).lower(),
            "title": str(finding.get("title", "")),
            "asset": str(finding.get("asset", "")),
            "key": _key_dict(canonical_key, finding),
        },
        "retest": {
            "leg_ran": bool(leg.ran),
            "gate_ran": bool(results.gate_ran),
            "reviewer_verdict": results.reviewer_verdict,
            "fresh_severity": results.fresh_severity,
            "fresh_finding_id": results.fresh_finding_id,
            "evidence_refs": list(results.evidence_refs),
            "destructive": bool(destructive),
            "capability_only": capability_only,
        },
        "session": {
            "stale": bool(session_info.get("stale")),
            "reason": str(session_info.get("reason", "")),
            "refreshed": list(session_info.get("refreshed") or []),
        },
        "reproduction": reproduction_of(finding),
        "engine": str(engine_name or ""),
        "note": note,
    }


def write_verdict(eng_dir: Path, verdict: dict) -> Path:
    """Write ``<engagement>/retest/<finding-id>.verdict.json`` (atomic-ish via a temp + replace)."""
    out = Path(eng_dir) / "retest" / f"{verdict['finding_id']}.verdict.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_suffix(out.suffix + ".tmp")
    tmp.write_text(json.dumps(verdict, indent=2) + "\n", encoding="utf-8")
    tmp.replace(out)
    return out


# --- the retest deliverable markdown (feeds engagement-docs/retest.md) --------
_STATUS_LABEL = {
    STILL_OPEN: "STILL OPEN (fresh evidence)",
    FIXED: "FIXED (re-proved absent)",
    CHANGED: "CHANGED (severity moved)",
    NEEDS_ENGINE: "DEFERRED (no engine — not re-run here)",
}


def render_retest_markdown(verdict: dict, finding: dict, scan_diff_report: dict | None) -> str:
    """The ``engagement-docs/retest.md`` content for this finding: a retest-verdict row + the recorded
    reproduction + the machine-filled 'Changes since last assessment' table from the one-finding scan_diff.
    render_report.py renders this (doc-type ``retest``) into the client deliverable."""
    fid = str(verdict.get("finding_id", "?"))
    cls = str(verdict.get("class", "?"))
    status = str(verdict.get("status", "?"))
    base = verdict.get("baseline") or {}
    rt = verdict.get("retest") or {}
    sev = base.get("severity", "")
    title = base.get("title", "")
    label = _STATUS_LABEL.get(status, status)
    reviewer = rt.get("reviewer_verdict")
    reconfirmed = (f"yes ({cls}-verify {reviewer})" if reviewer in _PRESENT_VERDICTS
                   else ("no — gate accepted nothing at the locus" if status == FIXED
                         else ("n/a — leg not run" if status == NEEDS_ENGINE else "no")))
    lines = [
        "# Retest Report",
        "",
        f"**Finding:** {fid} · **Class:** {cls} · **Status:** {label}",
        "",
        "## Retest Verdict",
        "",
        "| Finding | Baseline severity | Retest status | Re-confirmed |",
        "|---|---|---|---|",
        f"| {fid} — {title} | {sev} | {status} | {reconfirmed} |",
        "",
        "## Reproduction replayed",
        "",
    ]
    rep = verdict.get("reproduction") or []
    if rep:
        lines += [f"{i}. {s}" for i, s in enumerate(rep, 1)]
    else:
        lines.append("_no recorded reproduction steps_")
    lines.append("")
    if rt.get("evidence_refs"):
        lines += ["## Fresh evidence", ""]
        lines += [f"- `{r}`" for r in rt["evidence_refs"]]
        lines.append("")
    if scan_diff_report:
        s = scan_diff_report.get("summary", {})
        lines += [
            "## Changes since last assessment",
            "",
            "| Change | Count |",
            "|---|---|",
            f"| New | {s.get('new', 0)} |",
            f"| Fixed | {s.get('fixed', 0)} |",
            f"| Unchanged (still open) | {s.get('unchanged', 0)} |",
            f"| Severity changed | {s.get('severity_changed', 0)} |",
            f"| **Net delta** | **{s.get('net_delta', 0):+d}** |",
            "",
        ]
    if status == NEEDS_ENGINE:
        lines += [
            "> This finding was NOT re-run in this environment (no engine available). No fix is asserted; "
            "re-run `redstrike retest` where the engine is available to obtain fresh gated evidence.",
            "",
        ]
    return "\n".join(lines) + "\n"


def write_retest_doc(eng_dir: Path, markdown: str) -> Path:
    """Write ``<engagement>/engagement-docs/retest.md`` — the source render_report.py packages as the
    ``retest`` doc-type (``report/package/retest.{pdf,docx,html}``)."""
    out = Path(eng_dir) / "engagement-docs" / "retest.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(markdown, encoding="utf-8")
    return out


# --- scan_diff adapter loader (feeds the existing fixed/open classifier) ------
def load_scan_diff(repo: Path):
    """Load ``scripts/scan_diff.py`` (its ``retest_report`` one-finding adapter). None when absent."""
    p = Path(repo) / "scripts" / "scan_diff.py"
    if not p.is_file():
        return None
    try:
        scripts_dir = str(p.parent)
        if scripts_dir not in sys.path:
            sys.path.insert(0, scripts_dir)
        spec = importlib.util.spec_from_file_location("redstrike_scan_diff", p)
        mod = importlib.util.module_from_spec(spec)
        sys.modules.setdefault(spec.name, mod)
        spec.loader.exec_module(mod)
        return mod
    except Exception:
        return None


# --- the orchestration wrapper -----------------------------------------------
@dataclass
class RetestOutcome:
    status: str
    finding_id: str = ""
    class_slug: str = ""
    verdict: dict | None = None
    verdict_path: str = ""
    scan_diff: dict | None = None
    retest_md: str = ""
    session: dict | None = None
    destructive: bool = False
    prompt: str = ""
    error: str = ""


def run_retest(repo: Path, eng_dir: Path, finding_id: str, *, engine=None, prep=None,
               class_override: str | None = None, runner=None, refresher=None,
               extra_allow: list | None = None, max_turns: int = 60, max_budget: float = 5.0,
               audit: Path | None = None, now=None, write_docs: bool = True,
               dry_run: bool = False, emit=None) -> RetestOutcome:
    """Re-confirm ONE finding end-to-end. Composes: load finding → derive class → refresh session if stale
    → (build the narrow prompt) → invoke the executor+reviewer leg (the seam) → read the gated results →
    classify → write the verdict + feed scan_diff + the retest doc.

    ``runner`` (``runner(prompt) -> LegRun``) is the injectable executor-invocation seam; the default is the
    real engine path (``_engine_runner``), which degrades to ``needs-engine`` when no engine is available —
    so no verdict is ever faked. ``dry_run`` builds the plan + prompt and returns without invoking."""
    repo, eng = Path(repo), Path(eng_dir)
    emit = emit or (lambda _l: None)
    canonical_key = load_canonical_key(repo)

    finding = load_finding(eng, finding_id)
    if finding is None:
        return RetestOutcome(status="error", finding_id=str(finding_id),
                             error=f"finding {finding_id} not found in {eng.name}")

    class_slug = (class_override or owning_class(finding) or "").strip()
    if not class_slug:
        return RetestOutcome(
            status="error", finding_id=str(finding.get("id", finding_id)),
            error=("could not derive the owning class for this finding (no class/skill field, no "
                   "review.reviewer, unmapped CWE/OWASP) — re-run with --class <slug>"))

    destructive = is_destructive(finding, class_slug)
    workspace_rel = f"retest/{finding.get('id', finding_id)}"
    prompt = retest_prompt(finding, class_slug, destructive=destructive, workspace_rel=workspace_rel)

    # Session refresh (only if stale). Skipped on a dry run (it would mutate auth.env).
    session_info = {"stale": False, "reason": "dry-run: session refresh skipped", "refreshed": []}
    if not dry_run:
        session_info = refresh_session_if_stale(eng, refresher=refresher, now=now)
        if session_info["stale"]:
            emit(f"session stale — {session_info['reason']}"
                 + (f" (refreshed: {', '.join(session_info['refreshed'])})" if session_info["refreshed"]
                    else ""))

    if dry_run:
        return RetestOutcome(status="dry-run", finding_id=str(finding.get("id", finding_id)),
                             class_slug=class_slug, destructive=destructive, prompt=prompt,
                             session=session_info)

    # Invoke the executor + reviewer leg (the seam). Default = the real headless engine path.
    if runner is None:
        runner = _engine_runner(
            engine, prep, repo, eng,
            audit=(audit or (eng / "runtime" / "autorun.jsonl")),
            extra_allow=extra_allow or [], max_turns=max_turns, max_budget=max_budget)
    leg = runner(prompt)
    if not leg.ran:
        emit(f"retest leg did not run ({leg.note or 'engine unavailable'}) — status needs-engine")

    results = read_retest_results(eng, finding, class_slug, canonical_key=canonical_key)
    status = classify(finding.get("severity", ""), leg.ran, results)

    engine_name = getattr(engine, "name", "") if engine is not None else ""
    verdict = build_verdict(finding, class_slug, status, leg, results, session_info,
                            destructive=destructive, canonical_key=canonical_key,
                            engine_name=engine_name)
    verdict_path = write_verdict(eng, verdict)

    # Feed the existing deliverables: the one-finding scan_diff + the engagement-docs retest doc. A
    # needs-engine verdict is NOT fed to scan_diff (it asserts no outcome — the adapter refuses it).
    scan_diff_report = None
    if status in (STILL_OPEN, FIXED, CHANGED):
        sd = load_scan_diff(repo)
        if sd is not None:
            try:
                scan_diff_report = sd.retest_report(verdict, finding)
                (eng / "retest" / f"{verdict['finding_id']}.scan_diff.json").write_text(
                    json.dumps(scan_diff_report, indent=2) + "\n", encoding="utf-8")
            except Exception as e:  # noqa: BLE001
                emit(f"scan_diff adapter skipped: {type(e).__name__}: {e}")

    md = render_retest_markdown(verdict, finding, scan_diff_report)
    if write_docs:
        try:
            write_retest_doc(eng, md)
        except Exception as e:  # noqa: BLE001
            emit(f"retest doc write skipped: {type(e).__name__}: {e}")

    return RetestOutcome(status=status, finding_id=str(finding.get("id", finding_id)),
                         class_slug=class_slug, verdict=verdict, verdict_path=str(verdict_path),
                         scan_diff=scan_diff_report, retest_md=md, session=session_info,
                         destructive=destructive, prompt=prompt)
