#!/usr/bin/env python3
"""
conversion_kit.py -- the OPERATOR CONVERSION KIT (Round-2 Wave D, D1).

The framework holds the line on false-positives but struggles to CONVERT recon->confirmed->SUBMITTED on
live, defended targets: the stateful-write / authed / blind classes honestly STOP at `blocked` /
`needs-enablement` / `open-proof-gap` instead of shallow-clearing — which is correct, but those honest stops
then sit unused and nothing turns them into recovered output. This module closes that gap WITHOUT adding any
attack capability: it is a pure, read-only AGGREGATOR that, at close (and refreshable mid-run), emits a
prioritized `report/CONVERSION_KIT.md` + `.json` listing every candidate that is exactly ONE operator action
from CONFIRMED, with:

  * the candidate + its locus (finding id / coverage class + the asset/endpoint),
  * the SINGLE operator action to take (capture THIS one request via Copy-as-cURL into proxy-context / post
    THIS benign marker comment / provision account B with role X / run THIS one-line `id`-style command on
    your own box and paste the output / connect a browser-drive backend / set an OOB collaborator),
  * the EXACT replay/readback that will THEN confirm it (the `confirm_via_captured_session` invocation or the
    readback request / the class re-drive), and
  * the expected VRT/severity if confirmed.

It SOURCES only from artifacts that already exist — the coverage ledger's `blocked:needs-enablement`
categories, the per-skill findings' `blocked` verdicts + `open-proof-gap` rejections, a captured
server-action session (`proxy-context/http_history.json`, the `replay_server_action` target), and the
close-time `runtime/residuals_summary.json`. It NEVER performs or proposes an attack; it only re-presents the
framework's own honest STOPS as a cheap, prioritized operator task list.

The pure pieces (`classify_blocker`, `operator_action`, `rank`, `candidates_from_*`, `render_markdown`) take
parsed data and are unit-tested directly; `surface` is the thin glue close.py calls. Stdlib only, runnable:

  python scripts/conversion_kit.py --engagement <dir>            # build + write the kit (what close.py runs)
  python scripts/conversion_kit.py --engagement <dir> --print    # print the kit JSON (no writes)
  python scripts/conversion_kit.py --selftest
"""
from __future__ import annotations

import argparse
import datetime as _dt
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# atomic_write: the one shared atomic file-write helper (same path-fallback dance as close.py / residuals.py)
# — a crash mid-write must never leave a torn CONVERSION_KIT.json behind.
try:
    from atomicio import atomic_write
except ImportError:  # pragma: no cover - only hit under path-based loading without scripts/ on sys.path
    import importlib.util as _ilu
    _aspec = _ilu.spec_from_file_location("atomicio", str(Path(__file__).resolve().parent / "atomicio.py"))
    _amod = _ilu.module_from_spec(_aspec)
    _aspec.loader.exec_module(_amod)
    atomic_write = _amod.atomic_write


# --- blocker taxonomy -> the SINGLE operator action + the EXACT confirm ----------------------------------
# A candidate is "one operator action from CONFIRMED" because ONE specific capability is missing. We map the
# missing capability to the one action that unlocks it and the exact readback/replay that then confirms it.
# These are the ONLY conversion kinds; `env` is the open fallback (a named target-state precondition).
KIND_CAPTURED_SESSION = "captured-session"   # browser / Next.js server-action / client-built request
KIND_IDENTITY_B = "identity-B"               # a 2nd test identity for a cross-account / cross-role proof
KIND_OOB = "oob"                             # an out-of-band callback endpoint for a blind-class proof
KIND_BROWSER = "browser"                     # a driven browser backend for a stateful-write proof
KIND_ENV = "env"                             # a named target-state precondition (unseeded DB / creds / WAF / time)
KIND_RESIDUAL = "residual"                   # an already-stored test artifact the operator reads back / removes

_SEV_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1, "": 0, None: 0}


def _now_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat()


def _load_json(path: Path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:
        return None


def classify_blocker(text: str, needs_enablement=None) -> str:
    """Map a blocker (a finding's review reason/notes/decisive text, or a coverage `needs_enablement` list)
    to ONE conversion kind. `needs_enablement` (the machine field) WINS when present — it is authoritative;
    otherwise we read the prose for the documented blocker phrases. Pure, deterministic.

    Order matters: the most specific capability wins (identity-B / oob / browser/captured-session) before the
    generic `env` fallback."""
    ne = {str(x).strip().lower() for x in (needs_enablement or [])}
    if "identity-b" in ne:
        return KIND_IDENTITY_B
    if "oob" in ne:
        return KIND_OOB
    if "browser" in ne:
        return KIND_BROWSER
    t = (text or "").lower()
    # captured-session family: a Next.js server action / client-built request / "needs browser" write.
    if any(k in t for k in ("server-action", "server action", "next-action", "next.js action",
                            "captured session", "captured-session", "replay", "useactionstate")):
        return KIND_CAPTURED_SESSION
    if "browser" in t:
        return KIND_BROWSER
    if any(k in t for k in ("identity-b", "identity b", "second identity", "2nd identity", "second account",
                            "two identities", "second test account", "account b")):
        return KIND_IDENTITY_B
    if any(k in t for k in ("oob", "out-of-band", "out of band", "collaborator", "callback", "beacon",
                            "interactsh")):
        return KIND_OOB
    return KIND_ENV


def operator_action(kind: str, *, locus: str = "", role_hint: str = "", detail: str = "") -> dict:
    """The SINGLE operator action + the EXACT confirm step for a conversion `kind`. Returns
    {action, confirm}. Pure — no I/O. `locus` is the candidate's asset/endpoint; `role_hint` names a role
    for identity-B; `detail` carries the finding's own blocker prose for the `env` fallback."""
    loc = (locus or "the candidate endpoint").strip()
    if kind == KIND_CAPTURED_SESSION:
        return {
            "action": (f"Drive the one state-changing request at {loc} ONCE in a real browser (a TEST "
                       "account) through the connected proxy, or Copy-as-cURL it into "
                       "proxy-context/http_history.json — the genuine Next-Action/multipart bound-state is "
                       "then captured replay-faithfully."),
            "confirm": ("python scripts/replay_server_action.py proxy-context/http_history.json --confirm "
                        "--inject <field>=<benign-marker> --before '<state>' --after '<state>'  "
                        "(the benign confirm_via_captured_session gate: exit 0 = CONFIRMED)"),
        }
    if kind == KIND_IDENTITY_B:
        role = f" with role '{role_hint}'" if role_hint else " with a distinct role"
        return {
            "action": (f"Provision a SECOND test account (identity B){role} and register it: "
                       "`redstrike accounts <eng> add ...` (writes creds.json -> materializes auth.env). "
                       "No elevated/real credentials — a benign test identity only."),
            "confirm": (f"re-drive the class against {loc} with BOTH identities — identity A reaching "
                        "identity B's object (or a low-role performing a high-role action) is the proof; "
                        "the class's own *-verify reviewer gates it."),
        }
    if kind == KIND_OOB:
        return {
            "action": ("Provision an out-of-band collaborator endpoint (your interactsh / Burp "
                       "Collaborator host) and set `oob.collaborator` in scope.yaml."),
            "confirm": (f"re-drive the blind class against {loc} — a token-tagged beacon received from the "
                        "TARGET's egress (an `oob_callback` artifact) is the decisive independent proof."),
        }
    if kind == KIND_BROWSER:
        return {
            "action": ("Connect a browser-drive backend for autonomous write-confirmation: set "
                       "`enablements.browser: true` in scope.yaml (or `RS_BROWSER_BACKEND=<backend>` / an "
                       "`enablements.browser_backend` name per skills/_contract/browser-session.md)."),
            "confirm": (f"the stateful-write class auto-fires browser-exploit against {loc} and proves the "
                        "write by a before/after state differential (benign marker, reverted)."),
        }
    if kind == KIND_RESIDUAL:
        return {
            "action": (f"A test artifact is already stored on the target ({loc}). Read it back through the "
                       "proxy (or, if it is a non-reversible residual, remove it manually) — no new write "
                       "is needed."),
            "confirm": ("re-request the artifact's locus; the owning finding is confirmed by the stored "
                        "marker rendering / the before-vs-after state, OR the residual is cleared."),
        }
    # KIND_ENV — a named target-state precondition the operator can satisfy on their own infrastructure.
    precond = detail.strip() if detail and detail.strip() else "the recorded missing precondition"
    return {
        "action": (f"Satisfy the one precondition that blocked full demonstration at {loc}: {precond}. "
                   "Where it is a capability proof (SSTI/upload/cmd-injection RCE), run the one benign "
                   "`id`-style command on your OWN box and paste the output — the tester confirms to "
                   "capability level, you run the final gadget."),
        "confirm": (f"re-run the finding's recorded reproduction against {loc} once the precondition holds; "
                    "the class's *-verify reviewer gates the recovered proof."),
    }


# --- source extractors (pure: parsed data in, candidate rows out) ----------------------------------------
def _sev_rank(sev) -> int:
    return _SEV_RANK.get(str(sev).lower() if sev is not None else sev, 0)


def _finding_locus(f: dict) -> str:
    """The candidate's locus for an operator to act on: the finding's asset (host/URL/endpoint)."""
    return str((f or {}).get("asset") or "").strip()


def _review_blocker_text(f: dict) -> str:
    """The blocker prose to classify, joined from the review verdict block (notes + decisive + method)."""
    r = (f or {}).get("review")
    if not isinstance(r, dict):
        return ""
    return " ".join(str(r.get(k) or "") for k in ("notes", "decisive", "method", "rejection_class"))


def _expected_severity(f: dict) -> str:
    """The severity if CONFIRMED — prefer `potential_severity` (the best-case a blocked precondition caps),
    else the demonstrated `severity`."""
    return str((f or {}).get("potential_severity") or (f or {}).get("severity") or "").lower()


def _vrt_path(f: dict):
    v = (f or {}).get("vrt")
    if isinstance(v, dict) and v.get("path"):
        return str(v.get("path"))
    return None


def candidates_from_findings(findings: list, *, has_captured_session: bool = False) -> list:
    """Convertible candidates from per-skill findings: a `blocked` verdict (confirmed real, demonstration
    blocked) OR a `rejected`/`open-proof-gap` (real-looking but undemonstrable here). A clean `accepted`
    finding is already output and is NOT a conversion candidate. Pure."""
    out = []
    for f in findings or []:
        if not isinstance(f, dict) or f.get("composite") or f.get("_composite"):
            continue
        review = f.get("review") if isinstance(f.get("review"), dict) else {}
        verdict = str(review.get("verdict") or "")
        rclass = str(review.get("rejection_class") or "")
        is_blocked = verdict == "blocked"
        is_gap = verdict == "rejected" and rclass == "open-proof-gap"
        if not (is_blocked or is_gap):
            continue
        blocker_text = _review_blocker_text(f)
        kind = classify_blocker(blocker_text)
        # A captured session already on disk makes a captured-session/browser candidate ONE replay away.
        if has_captured_session and kind in (KIND_BROWSER, KIND_CAPTURED_SESSION):
            kind = KIND_CAPTURED_SESSION
        act = operator_action(kind, locus=_finding_locus(f), detail=blocker_text)
        out.append({
            "source": "finding",
            "ref": str(f.get("id") or ""),
            "locus": _finding_locus(f),
            "category": (f.get("category") or {}),
            "title": str(f.get("title") or ""),
            "state": "blocked" if is_blocked else "open-proof-gap",
            "blocker_kind": kind,
            "operator_action": act["action"],
            "confirm_with": act["confirm"],
            "expected_severity": _expected_severity(f),
            "expected_vrt": _vrt_path(f),
        })
    return out


def candidates_from_coverage(ledger: dict) -> list:
    """Convertible candidates from the coverage ledger's `blocked:needs-enablement` categories — each is
    exactly ONE operator enablement away from being RUN (surface preserved, re-drivable). Pure."""
    out = []
    cats = (ledger or {}).get("categories") if isinstance(ledger, dict) else None
    for c in cats or []:
        if not isinstance(c, dict):
            continue
        if str(c.get("blocked_kind") or "") != "needs-enablement":
            continue
        needs = c.get("needs_enablement") or []
        kind = classify_blocker("", needs)
        cid = str(c.get("id") or c.get("name") or "?")
        act = operator_action(kind, locus=f"class '{cid}'")
        out.append({
            "source": "coverage",
            "ref": cid,
            "locus": f"class '{cid}' ({', '.join(str(s) for s in (c.get('skills') or []))})",
            "category": {"class": cid},
            "title": f"{c.get('name', cid)} — routed but blocked for a missing enablement",
            "state": "needs-enablement",
            "blocker_kind": kind,
            "operator_action": act["action"],
            "confirm_with": act["confirm"],
            "expected_severity": "",   # unknown until run — a class, not a scored finding
            "expected_vrt": None,
        })
    return out


def candidates_from_residuals(residuals_summary: dict) -> list:
    """Convertible / actionable rows from the close-time residual reconciliation: an un-cleaned test artifact
    already on the target can be READ BACK to confirm its owning finding (no new write), and a FLAGGED
    non-reversible residual needs manual operator removal. Pure."""
    out = []
    recon = (residuals_summary or {}).get("reconciliation") if isinstance(residuals_summary, dict) else None
    for row in (recon or {}).get("uncleaned", []) or []:
        if not isinstance(row, dict):
            continue
        ref = str(row.get("ref") or "(unnamed)")
        act = operator_action(KIND_RESIDUAL, locus=ref)
        out.append({
            "source": "residual",
            "ref": str(row.get("finding_id") or ref),
            "locus": ref,
            "category": {"kind": str(row.get("kind") or "")},
            "title": (f"stored {row.get('kind') or 'test artifact'} "
                      + ("(NON-reversible — needs manual removal)" if row.get("reversible") is False
                         else "(un-cleaned — read back to confirm)")),
            "state": "residual-flagged" if row.get("reversible") is False else "residual-uncleaned",
            "blocker_kind": KIND_RESIDUAL,
            "operator_action": act["action"],
            "confirm_with": act["confirm"],
            "expected_severity": "",
            "expected_vrt": None,
        })
    return out


def rank(candidates: list) -> list:
    """Deterministic priority ordering: highest expected severity first, then by source priority
    (finding > coverage > residual), then by ref — so the operator works the highest-value conversions
    first and the output is stable (same input -> same order). Pure."""
    src_rank = {"finding": 2, "coverage": 1, "residual": 0}
    return sorted(
        candidates,
        key=lambda c: (-_sev_rank(c.get("expected_severity")),
                       -src_rank.get(str(c.get("source")), 0),
                       str(c.get("ref") or ""), str(c.get("locus") or "")),
    )


def build_kit(findings: list, ledger: dict, residuals_summary: dict, *,
              has_captured_session: bool = False, engagement: str = "") -> dict:
    """Assemble the full conversion kit from the already-parsed sources. Pure (no I/O)."""
    cands = (candidates_from_findings(findings, has_captured_session=has_captured_session)
             + candidates_from_coverage(ledger)
             + candidates_from_residuals(residuals_summary))
    cands = rank(cands)
    by_kind: dict = {}
    for c in cands:
        by_kind[c["blocker_kind"]] = by_kind.get(c["blocker_kind"], 0) + 1
    return {
        "generated_at": _now_iso(),
        "engagement": engagement,
        "count": len(cands),
        "by_kind": dict(sorted(by_kind.items())),
        "candidates": cands,
    }


# --- markdown rendering (pure) ---------------------------------------------------------------------------
def render_markdown(kit: dict) -> str:
    """A report-ready markdown Conversion Kit (what the reporting skill folds in / the operator works from).
    Leads with the count + a plain statement of what the kit is; a kit with nothing convertible renders the
    explicit all-clear. Pure."""
    cands = (kit or {}).get("candidates") or []
    lines = ["# Operator Conversion Kit", ""]
    if not cands:
        lines.append("No convertible candidates: no `blocked` / `needs-enablement` / `open-proof-gap` "
                     "candidate is sitting one operator action from CONFIRMED (nothing to recover here).")
        lines.append("")
        return "\n".join(lines)
    lines.append(f"{len(cands)} candidate(s) are exactly ONE operator action from CONFIRMED. Each honest "
                 "STOP below can be converted into a confirmed (and submittable) finding with the single "
                 "action named — this is a prioritized task list, highest expected severity first. It adds "
                 "NO attack capability; it re-presents the framework's own honest stops.")
    lines.append("")
    lines.append("| # | Candidate | Locus | Expected severity | Operator action (ONE) | Then confirm with |")
    lines.append("| --- | --- | --- | --- | --- | --- |")
    for i, c in enumerate(cands, 1):
        sev = (c.get("expected_severity") or "?").upper()
        vrt = c.get("expected_vrt")
        sev_cell = sev + (f" · VRT {vrt}" if vrt else "")
        ref = c.get("ref") or "-"
        title = str(c.get("title") or "").replace("|", "\\|")
        locus = str(c.get("locus") or "-").replace("|", "\\|")
        action = str(c.get("operator_action") or "").replace("|", "\\|").replace("\n", " ")
        confirm = str(c.get("confirm_with") or "").replace("|", "\\|").replace("\n", " ")
        cand_cell = f"`{ref}` ({c.get('state')})<br>{title}" if title else f"`{ref}` ({c.get('state')})"
        lines.append(f"| {i} | {cand_cell} | {locus} | {sev_cell} | {action} | {confirm} |")
    lines.append("")
    bk = kit.get("by_kind") or {}
    if bk:
        lines.append("By blocker kind: " + ", ".join(f"{k}×{v}" for k, v in bk.items()) + ".")
        lines.append("")
    return "\n".join(lines)


# --- glue / I/O ------------------------------------------------------------------------------------------
def _discover_findings(eng: Path) -> list:
    """Findings across the layouts the framework produces (root findings.json, else the union of per-skill
    <eng>/*/findings.json). Mirrors close._discover_findings' flat-union for the blocked/open-proof-gap read."""
    def _items(doc):
        if isinstance(doc, list):
            return [f for f in doc if isinstance(f, dict)]
        if isinstance(doc, dict):
            return [f for f in (list(doc.get("findings") or []) + list(doc.get("attack_chains") or []))
                    if isinstance(f, dict)]
        return []
    root = _items(_load_json(eng / "findings.json"))
    if root:
        return root
    out: list = []
    for p in sorted(eng.glob("*/findings.json")):
        out.extend(_items(_load_json(p)))
    return out


def _has_captured_session(eng: Path) -> bool:
    """True iff proxy-context/http_history.json holds at least one replayable Next-Action server-action
    exchange (the replay_server_action target). Best-effort; false on any read/parse failure."""
    hist = _load_json(eng / "proxy-context" / "http_history.json")
    if not isinstance(hist, (dict, list)):
        return False
    try:
        mod = _load_replay_module()
        if mod is None:
            return False
        return bool(mod.find_server_actions(hist))
    except Exception:
        return False


def _load_replay_module():
    """Path-load scripts/replay_server_action.py. It MUST be registered in sys.modules BEFORE exec_module —
    the module defines @dataclass types, and dataclasses resolves `cls.__module__` via sys.modules during
    class creation (a module exec'd without being registered raises AttributeError). Cached. None on failure."""
    import sys as _sys
    cached = _sys.modules.get("rs_ck_replay")
    if cached is not None:
        return cached
    try:
        import importlib.util as _ilu
        p = Path(__file__).resolve().parent / "replay_server_action.py"
        if not p.is_file():
            return None
        spec = _ilu.spec_from_file_location("rs_ck_replay", str(p))
        mod = _ilu.module_from_spec(spec)
        _sys.modules["rs_ck_replay"] = mod   # register BEFORE exec so @dataclass can resolve __module__
        spec.loader.exec_module(mod)
        return mod
    except Exception:
        _sys.modules.pop("rs_ck_replay", None)
        return None


def kit_json_path(eng) -> Path:
    return Path(eng) / "report" / "CONVERSION_KIT.json"


def kit_md_path(eng) -> Path:
    return Path(eng) / "report" / "CONVERSION_KIT.md"


def build_for_engagement(eng) -> dict:
    """Load an engagement's sources and build the kit (no writes). The glue the CLI/tests exercise."""
    eng = Path(eng)
    return build_kit(
        _discover_findings(eng),
        _load_json(eng / "coverage_ledger.json") or {},
        _load_json(eng / "runtime" / "residuals_summary.json") or {},
        has_captured_session=_has_captured_session(eng),
        engagement=eng.name,
    )


def surface(eng, *, emit=None) -> dict:
    """The close-time step close.py runs: build the kit from the engagement's existing artifacts and WRITE
    report/CONVERSION_KIT.{json,md} — but ONLY when there is at least one convertible candidate (a kit with
    nothing to convert writes nothing, so a clean engagement's report dir stays empty). Best-effort end to
    end — never raises, never alters the caller's exit code. Returns the kit."""
    eng = Path(eng)
    emit = emit or (lambda line: print(line, file=sys.stderr))
    kit = build_for_engagement(eng)
    if kit.get("count", 0) <= 0:
        return kit
    try:
        (eng / "report").mkdir(parents=True, exist_ok=True)
        atomic_write(kit_json_path(eng), json.dumps(kit, indent=2) + "\n")
        atomic_write(kit_md_path(eng), render_markdown(kit))
    except Exception:
        return kit
    bk = ", ".join(f"{k}×{v}" for k, v in (kit.get("by_kind") or {}).items())
    emit(f"[conversion-kit] {kit['count']} candidate(s) are ONE operator action from CONFIRMED "
         f"({bk}) — see report/CONVERSION_KIT.md (prioritized operator task list).")
    return kit


# --- selftest (wired into scripts/validate.py) + CLI -----------------------------------------------------
def selftest() -> None:
    """Deterministic self-check of the pure logic (mirrors residuals.py / coverage.py selftests). Asserts;
    prints nothing on success."""
    # classify_blocker: needs_enablement WINS; then prose phrases; then the env fallback.
    assert classify_blocker("", ["identity-B"]) == KIND_IDENTITY_B
    assert classify_blocker("", ["oob"]) == KIND_OOB
    assert classify_blocker("", ["browser"]) == KIND_BROWSER
    assert classify_blocker("needs a Next-Action server-action replay") == KIND_CAPTURED_SESSION
    assert classify_blocker("needs browser to confirm the stateful write") == KIND_BROWSER
    assert classify_blocker("requires a second test identity (account B)") == KIND_IDENTITY_B
    assert classify_blocker("no OOB collaborator callback available") == KIND_OOB
    assert classify_blocker("blocked by an unseeded production DB") == KIND_ENV
    # operator_action gives a concrete action + confirm for every kind.
    for k in (KIND_CAPTURED_SESSION, KIND_IDENTITY_B, KIND_OOB, KIND_BROWSER, KIND_ENV, KIND_RESIDUAL):
        a = operator_action(k, locus="https://app.acme.io/profile", role_hint="admin")
        assert a["action"] and a["confirm"], (k, a)
    assert "replay_server_action" in operator_action(KIND_CAPTURED_SESSION)["confirm"]
    assert "admin" in operator_action(KIND_IDENTITY_B, role_hint="admin")["action"]

    # candidates_from_findings: a blocked verdict + an open-proof-gap are candidates; an accepted one is NOT.
    findings = [
        {"id": "RS-2026-001", "asset": "https://app.acme.io/profile", "severity": "medium",
         "potential_severity": "high", "vrt": {"path": "a > b > c"},
         "review": {"verdict": "blocked", "notes": "needs a real browser / server-action replay"}},
        {"id": "RS-2026-002", "asset": "https://app.acme.io/order", "severity": "high",
         "review": {"verdict": "rejected", "rejection_class": "open-proof-gap",
                    "notes": "requires a second identity to prove cross-account access"}},
        {"id": "RS-2026-003", "asset": "https://app.acme.io/x", "severity": "low",
         "review": {"verdict": "accepted", "notes": "clean"}},
        {"id": "RS-2026-004", "asset": "https://app.acme.io/y", "composite": True,
         "review": {"verdict": "blocked"}},
    ]
    fc = candidates_from_findings(findings)
    ids = {c["ref"] for c in fc}
    assert ids == {"RS-2026-001", "RS-2026-002"}, ids   # accepted + composite excluded
    c1 = next(c for c in fc if c["ref"] == "RS-2026-001")
    assert c1["blocker_kind"] == KIND_CAPTURED_SESSION and c1["expected_severity"] == "high"
    assert c1["expected_vrt"] == "a > b > c"
    c2 = next(c for c in fc if c["ref"] == "RS-2026-002")
    assert c2["blocker_kind"] == KIND_IDENTITY_B and c2["state"] == "open-proof-gap"
    # a captured session on disk flips a browser candidate to a one-replay-away captured-session action.
    fc2 = candidates_from_findings(
        [{"id": "RS-2026-010", "asset": "u", "severity": "high",
          "review": {"verdict": "blocked", "notes": "needs browser"}}], has_captured_session=True)
    assert fc2[0]["blocker_kind"] == KIND_CAPTURED_SESSION

    # candidates_from_coverage: only blocked:needs-enablement categories, mapped to the enablement action.
    led = {"categories": [
        {"id": "authz", "name": "Authorization", "blocked_kind": "needs-enablement",
         "needs_enablement": ["identity-B"], "skills": ["idor", "privesc"]},
        {"id": "ssrf-blind", "blocked_kind": "needs-enablement", "needs_enablement": ["oob"]},
        {"id": "xss", "status": "attempted"},            # not blocked -> not a candidate
        {"id": "rce", "status": "blocked"},              # blocked but NOT needs-enablement -> not here
    ]}
    cc = candidates_from_coverage(led)
    assert {c["ref"] for c in cc} == {"authz", "ssrf-blind"}, cc
    assert next(c for c in cc if c["ref"] == "authz")["blocker_kind"] == KIND_IDENTITY_B
    assert next(c for c in cc if c["ref"] == "ssrf-blind")["blocker_kind"] == KIND_OOB

    # candidates_from_residuals: un-cleaned -> readback; flagged non-reversible -> manual removal.
    rs = {"reconciliation": {"uncleaned": [
        {"kind": "external-comment", "ref": "comment:42", "finding_id": "RS-2026-009", "reversible": False},
        {"kind": "uploaded-file", "ref": "/up/x.jsp", "reversible": True},
    ]}}
    rc = candidates_from_residuals(rs)
    assert {c["ref"] for c in rc} == {"RS-2026-009", "/up/x.jsp"}, rc
    assert any(c["state"] == "residual-flagged" for c in rc)

    # rank: highest expected severity first, deterministic + order-independent.
    kit = build_kit(findings, led, rs, engagement="demo")
    assert kit["count"] == len(fc) + len(cc) + len(rc), kit["count"]
    sevs = [_sev_rank(c["expected_severity"]) for c in kit["candidates"]]
    assert sevs == sorted(sevs, reverse=True), sevs
    kit_b = build_kit(list(reversed(findings)), led, rs, engagement="demo")
    assert [c["ref"] for c in kit["candidates"]] == [c["ref"] for c in kit_b["candidates"]], "rank must be deterministic"

    # render_markdown surfaces the table + the all-clear.
    md = render_markdown(kit)
    assert "Operator Conversion Kit" in md and "ONE operator action" in md and "RS-2026-001" in md
    assert "No convertible candidates" in render_markdown({"candidates": []})

    # surface() writes NOTHING when there is nothing to convert, and writes both files when there is.
    import tempfile as _tf
    with _tf.TemporaryDirectory() as _td:
        eng = Path(_td)
        assert surface(eng, emit=lambda _l: None)["count"] == 0
        assert not kit_json_path(eng).exists(), "a clean engagement writes no kit"
        (eng / "findings.json").write_text(json.dumps(findings), encoding="utf-8")
        out = surface(eng, emit=lambda _l: None)
        assert out["count"] >= 2 and kit_json_path(eng).is_file() and kit_md_path(eng).is_file()
        reread = json.loads(kit_json_path(eng).read_text(encoding="utf-8"))
        assert reread["count"] == out["count"]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description="Operator Conversion Kit (D1): aggregate every candidate that is ONE operator action "
                    "from CONFIRMED into a prioritized report/CONVERSION_KIT.{md,json}. Read-only; adds no "
                    "attack capability.")
    ap.add_argument("--engagement", help="engagement directory")
    ap.add_argument("--print", dest="print_only", action="store_true",
                    help="print the kit JSON to stdout (no writes)")
    ap.add_argument("--selftest", action="store_true", help="run the deterministic self-check and exit")
    args = ap.parse_args(argv)

    if args.selftest:
        selftest()
        print("conversion_kit.py selftest PASS")
        return 0
    if not args.engagement:
        ap.error("--engagement is required (except for --selftest)")
    eng = Path(args.engagement)
    if not eng.is_dir():
        ap.error(f"engagement dir not found: {eng}")

    if args.print_only:
        print(json.dumps(build_for_engagement(eng), indent=2, ensure_ascii=False))
        return 0
    kit = surface(eng)
    print(f"conversion kit: {kit['count']} convertible candidate(s)"
          + (f" -> {kit_md_path(eng)}" if kit["count"] else " — nothing to convert (no kit written)"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
