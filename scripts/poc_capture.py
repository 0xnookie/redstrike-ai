#!/usr/bin/env python3
"""poc_capture.py -- the deliverable-PoC AUDIT + PACKAGER for confirmed findings.

When a finding is CONFIRMED, Redstrike should ship a human-readable proof: a browser-renderable finding
(XSS `alert()`, clickjacking redress, CSRF/open-redirect landing, a UI-visible authz bypass) wants a
SCREENSHOT + a full PoC VIDEO; a non-visual finding (SQLi/SSRF/XXE/headers/TLS…) wants a request/response
transcript or a recorded terminal session. The actual filming happens DURING the engagement — the
browser-exploit skill drives a real browser with ``record_video`` (see cli/redstrike_cli/browser_driver.py),
which deposits the screenshot + video as sealed `screenshot`/`video` evidence.

This module is the deterministic bookend to that — symmetric to recall_audit (audit) + evidence_seal
(package). It is READ-ONLY over the engagement (it deposits nothing, changes no verdict):

  * AUDIT   -- classify each confirmed finding's render mode (browser vs terminal) and report which ones
               already carry their deliverable PoC proof and which are still MISSING / PARTIAL, so the gap
               is visible and recoverable before reporting (never a silent "no video").
  * PLANS   -- emit a ready browser-driver capture-plan SKELETON for each browser-renderable finding that
               is missing its film, so an operator/agent can drive it (``record_video: true`` is preset).
  * PACKAGE -- write a delivery manifest listing every confirmed finding's deliverable PoC artifacts
               (screenshot / video / terminal_cast / poc_script refs), for `redstrike-reporting` to embed
               the screenshot still + reference the video in the evidence appendix.

Advisory by default (exit 0): a finding that could not be filmed — no browser backend, a dead session, a
target that moved — is a recoverable gap, not a build break. ``--strict`` turns the audit into a gate
(exit 2 when a browser-renderable confirmed finding still lacks its screenshot+video).

Stdlib only. Reuses engagement_digest's canonical findings loader (no duplicate precedence logic).

CLI:
    python poc_capture.py --engagement <dir>                 # audit (default), text
    python poc_capture.py --engagement <dir> --json          # audit, machine-readable
    python poc_capture.py --engagement <dir> --strict        # gate: non-zero when a film is missing
    python poc_capture.py --engagement <dir> --plans         # also write capture-plan skeletons
    python poc_capture.py --engagement <dir> --package       # also write the delivery manifest
    python poc_capture.py --selftest
"""
from __future__ import annotations

import argparse
import datetime as _dt
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve()
sys.path.insert(0, str(HERE.parent))  # scripts/

import engagement_digest as _ed   # noqa: E402 — canonical load_findings + _host_of (no duplicate precedence)

OUT_DIR_REL = "poc-capture"

# --- render-mode classification -------------------------------------------------------------------------
# A finding is BROWSER-renderable when its PoC proof is something a person SEES in a browser (the deliverable
# the user asked for: a screenshot of the alert() + a video). Keyed primarily on CWE (most reliable), with a
# WSTG / title fallback. Everything else is TERMINAL (a request/response transcript or a recorded shell cast
# is the meaningful proof — a "video of a curl" is not).
_BROWSER_CWES = frozenset({
    79,    # XSS (reflected / stored / DOM)
    80, 83, 87,   # XSS variants (basic / script-in-attribute / improper neutralization)
    1021,  # UI redress / clickjacking
    352,   # CSRF
    601,   # open redirect
    942,   # permissive CORS (cross-origin read demo in a browser)
    1333,  # (reserved) — client-side regex DoS is NOT visual; excluded below by default
})
# CWEs that look client-side but whose proof is NOT a browser screencast — keep them terminal.
_BROWSER_CWES = _BROWSER_CWES - frozenset({1333})
_BROWSER_TITLE_RE = re.compile(
    r"\b(?:xss|cross[-\s]?site\s+scripting|clickjack\w*|ui\s*redress|csrf|"
    r"cross[-\s]?site\s+request\s+forgery|open\s+redirect|cors|dom[-\s]?based)\b", re.I)


def _cwe_num(finding: dict) -> int | None:
    """The integer CWE id from finding.category.cwe (e.g. 'CWE-79' -> 79), or None."""
    cat = finding.get("category")
    if not isinstance(cat, dict):
        return None
    raw = str(cat.get("cwe") or "")
    m = re.search(r"(\d+)", raw)
    return int(m.group(1)) if m else None


def classify_render_mode(finding: dict) -> str:
    """'browser' when the PoC renders in a browser (screenshot + video are the deliverable), else 'terminal'
    (a request/response transcript or a terminal cast is the meaningful proof). Pure + deterministic."""
    if not isinstance(finding, dict):
        return "terminal"
    cwe = _cwe_num(finding)
    if cwe is not None and cwe in _BROWSER_CWES:
        return "browser"
    if _BROWSER_TITLE_RE.search(str(finding.get("title") or "")):
        return "browser"
    return "terminal"


# --- confirmed-finding selection ------------------------------------------------------------------------
_CONFIRMED_STATUSES = frozenset({"verified", "confirmed", "accepted"})


def is_confirmed(finding: dict) -> bool:
    """True for a reportable, reviewer-accepted finding (status verified/confirmed/accepted, or a
    review.verdict of accepted). Composite / kill-chain entries are excluded by the caller — they restate
    already-counted components, so filming them would double-count."""
    if not isinstance(finding, dict):
        return False
    st = str(finding.get("status") or "").strip().lower()
    if st in _CONFIRMED_STATUSES:
        return True
    rev = finding.get("review")
    if isinstance(rev, dict) and str(rev.get("verdict") or "").strip().lower() in ("accepted", "accept"):
        return True
    return False


def _evidence_types(finding: dict) -> set:
    ev = finding.get("evidence") if isinstance(finding.get("evidence"), list) else []
    return {str(e.get("type")) for e in ev if isinstance(e, dict) and e.get("type")}


def _evidence_refs(finding: dict, types: "set[str] | None" = None) -> list:
    """The {type, ref} evidence objects (optionally filtered to `types`) that carry a vault ref."""
    ev = finding.get("evidence") if isinstance(finding.get("evidence"), list) else []
    out = []
    for e in ev:
        if not isinstance(e, dict) or not e.get("ref"):
            continue
        if types is None or e.get("type") in types:
            out.append({"type": e.get("type"), "ref": e.get("ref")})
    return out


# Per render mode: what evidence makes the deliverable PoC "ready".
_BROWSER_DELIVERABLE = ("screenshot", "video")                      # both wanted: still + film
_TERMINAL_DELIVERABLE = ("request_response", "poc_script", "terminal_cast")   # any one suffices


def deliverable_status(finding: dict) -> dict:
    """Classify a confirmed finding and report whether its deliverable PoC proof is present.

    Returns {id, title, severity, render_mode, present:[types], missing:[types], status} where status is:
      browser  -> 'ready' (screenshot AND video), 'partial' (one of them, or a dom_capture), else 'missing'
      terminal -> 'ready' (a transcript / poc_script / cast present), else 'missing'
    """
    mode = classify_render_mode(finding)
    types = _evidence_types(finding)
    item = {
        "id": finding.get("id"),
        "title": finding.get("title"),
        "severity": str(finding.get("severity") or "").lower(),
        "render_mode": mode,
        "present": sorted(t for t in types if t),
    }
    if mode == "browser":
        have = [t for t in _BROWSER_DELIVERABLE if t in types]
        item["missing"] = [t for t in _BROWSER_DELIVERABLE if t not in types]
        if len(have) == len(_BROWSER_DELIVERABLE):
            item["status"] = "ready"
        elif have or "dom_capture" in types:
            item["status"] = "partial"
        else:
            item["status"] = "missing"
    else:
        have = [t for t in _TERMINAL_DELIVERABLE if t in types]
        item["missing"] = [] if have else ["request_response|poc_script|terminal_cast"]
        item["status"] = "ready" if have else "missing"
    return item


# --- capture-plan skeleton ------------------------------------------------------------------------------
def capture_plan_for(finding: dict) -> dict | None:
    """A browser-driver capture-plan SKELETON for a browser-renderable finding (``record_video`` preset to
    .mp4 + a screenshot action). ``None`` when no in-scope start URL can be derived (then the operator must
    supply the PoC URL). The exact PoC trigger (payload query, click) is finding-specific — this is a
    starting point an operator/agent refines, not an auto-exploit."""
    if classify_render_mode(finding) != "browser":
        return None
    asset = str(finding.get("asset") or "").strip()
    start_url = asset if asset.startswith(("http://", "https://")) else None
    if not start_url:
        return None
    fid = _ed._host_of(start_url) or str(finding.get("id") or "poc")
    shot = f"{(finding.get('id') or 'poc')}-poc.png"
    return {
        "start_url": start_url,
        "record_video": True,
        "video_format": "mp4",
        "actions": [
            {"op": "wait", "ms": 800},
            {"op": "screenshot", "name": shot},
        ],
        "_finding": finding.get("id"),
        "_note": ("auto-synthesized capture skeleton — refine the trigger (payload URL / click selector) "
                  "to make the PoC fire (e.g. the XSS alert()), then drive via browser-exploit / "
                  "`redstrike browser` so the screenshot + video are deposited as evidence"),
    }


# --- audit / package ------------------------------------------------------------------------------------
def _confirmed_findings(eng: Path) -> list:
    """Confirmed, non-composite findings (canonical precedence via engagement_digest.load_findings)."""
    out = []
    for f in _ed.load_findings(eng):
        if not isinstance(f, dict) or f.get("composite"):
            continue
        if is_confirmed(f):
            out.append(f)
    return out


def audit(eng) -> dict:
    """Per-finding deliverable-PoC status + totals. READ-ONLY."""
    eng = Path(eng)
    items = [deliverable_status(f) for f in _confirmed_findings(eng)]
    totals = {
        "confirmed": len(items),
        "browser": sum(1 for i in items if i["render_mode"] == "browser"),
        "terminal": sum(1 for i in items if i["render_mode"] == "terminal"),
        "ready": sum(1 for i in items if i["status"] == "ready"),
        "partial": sum(1 for i in items if i["status"] == "partial"),
        "missing": sum(1 for i in items if i["status"] == "missing"),
    }
    # the actionable gap: browser-renderable confirmed findings not yet fully filmed (screenshot + video).
    needs_capture = [i for i in items
                     if i["render_mode"] == "browser" and i["status"] in ("missing", "partial")]
    totals["needs_capture"] = len(needs_capture)
    return {"engagement": eng.name, "generated_at": _now(), "items": items,
            "needs_capture": [i["id"] for i in needs_capture], "totals": totals}


def delivery_manifest(eng) -> dict:
    """Every confirmed finding's deliverable PoC artifacts (screenshot/video/terminal_cast/poc_script refs)
    — what `redstrike-reporting` embeds (screenshot still) / references (video) in the evidence appendix."""
    eng = Path(eng)
    # every vault-ref'd deliverable proof: the new visual artifacts (screenshot/video) + the transcript
    # artifacts reporting already embeds (request_response/oob_callback/poc_script/dom_capture/cast).
    want = {"screenshot", "video", "terminal_cast", "poc_script", "dom_capture",
            "request_response", "oob_callback"}
    findings = []
    for f in _confirmed_findings(eng):
        arts = _evidence_refs(f, want)
        if not arts:
            continue
        findings.append({
            "id": f.get("id"), "title": f.get("title"),
            "severity": str(f.get("severity") or "").lower(),
            "render_mode": classify_render_mode(f),
            "artifacts": arts,
        })
    return {"engagement": eng.name, "generated_at": _now(), "findings": findings}


def write_plans(eng) -> list:
    """Write a capture-plan skeleton per browser-renderable finding missing its film. Returns written paths."""
    eng = Path(eng)
    pdir = eng / OUT_DIR_REL / "plans"
    written = []
    for f in _confirmed_findings(eng):
        st = deliverable_status(f)
        if st["render_mode"] != "browser" or st["status"] == "ready":
            continue
        plan = capture_plan_for(f)
        if plan is None:
            continue
        pdir.mkdir(parents=True, exist_ok=True)
        p = pdir / f"{_slug(str(f.get('id') or 'poc'))}.json"
        p.write_text(json.dumps(plan, indent=2) + "\n", encoding="utf-8")
        written.append(str(p))
    return written


def _slug(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "-", str(s or "x").strip()).strip("-.") or "x"


def _now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat()


# --- rendering ------------------------------------------------------------------------------------------
def render_text(a: dict) -> str:
    t = a["totals"]
    lines = [f"# Deliverable-PoC audit -- {a['engagement']}",
             f"  {t['confirmed']} confirmed finding(s): {t['browser']} browser-renderable, "
             f"{t['terminal']} terminal",
             f"  PoC proof: {t['ready']} ready, {t['partial']} partial, {t['missing']} missing "
             f"({t['needs_capture']} browser finding(s) still need a screenshot+video)"]
    if not a["items"]:
        lines.append("  (no confirmed findings yet)")
        return "\n".join(lines)
    mark = {"ready": "[x]", "partial": "[~]", "missing": "[ ]"}
    for i in a["items"]:
        miss = (" - needs " + ", ".join(i["missing"])) if i["missing"] else ""
        lines.append(f"  {mark.get(i['status'], '[ ]')} {i['id']} ({i['render_mode']}) "
                     f"{str(i['title'] or '')[:60]}{miss}")
    if a["needs_capture"]:
        lines.append("  -> film these (browser-exploit / `redstrike browser`, record_video): "
                     + ", ".join(a["needs_capture"]))
    return "\n".join(lines)


def _write_json(path: Path, obj) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8")
    return path


def _safe_print(s: str) -> None:
    """print() that never dies on a non-ASCII finding title under a cp1252 Windows console (the environment
    rule). Falls back to a byte-level write with 'replace' when the console encoding can't represent a char."""
    try:
        sys.stdout.write(s + "\n")
    except UnicodeEncodeError:
        enc = sys.stdout.encoding or "utf-8"
        data = (s + "\n").encode(enc, "replace")
        buf = getattr(sys.stdout, "buffer", None)
        if buf is not None:
            buf.write(data)
        else:
            sys.stdout.write(data.decode(enc, "replace"))


# --- CLI ------------------------------------------------------------------------------------------------
def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Audit + package the deliverable PoC proof (screenshot/video) "
                                             "for confirmed findings.")
    ap.add_argument("--engagement", help="engagement dir")
    ap.add_argument("--json", action="store_true", dest="as_json", help="machine-readable audit output")
    ap.add_argument("--strict", action="store_true",
                    help="gate: exit 2 when a browser-renderable confirmed finding lacks its screenshot+video")
    ap.add_argument("--plans", action="store_true",
                    help="also write capture-plan skeletons for browser findings missing their film")
    ap.add_argument("--package", action="store_true",
                    help="also write poc-capture/delivery_manifest.json (the artifacts reporting embeds)")
    ap.add_argument("--selftest", action="store_true", help="run the deterministic self-check and exit")
    args = ap.parse_args(argv)

    if args.selftest:
        return _selftest()
    if not args.engagement:
        ap.error("--engagement is required (or use --selftest)")
    eng = Path(args.engagement)
    if not eng.is_dir():
        sys.stderr.write(f"poc_capture: engagement dir not found: {eng}\n")
        return 1

    a = audit(eng)
    _write_json(eng / OUT_DIR_REL / "poc_audit.json", a)
    if args.plans:
        a["plans_written"] = write_plans(eng)
    if args.package:
        man = delivery_manifest(eng)
        _write_json(eng / OUT_DIR_REL / "delivery_manifest.json", man)
        a["delivery_manifest"] = {"findings": len(man["findings"])}

    if args.as_json:
        _safe_print(json.dumps(a, indent=2))
    else:
        _safe_print(render_text(a))
        if args.plans:
            _safe_print(f"  plans written: {len(a.get('plans_written', []))}")
        if args.package:
            _safe_print(f"  delivery manifest: {a['delivery_manifest']['findings']} finding(s) with PoC "
                        f"artifacts")

    if args.strict and a["totals"]["needs_capture"] > 0:
        sys.stderr.write(f"poc_capture: STRICT — {a['totals']['needs_capture']} browser finding(s) still "
                         f"need a screenshot+video: {', '.join(a['needs_capture'])}\n")
        return 2
    return 0


def _selftest() -> int:
    import tempfile
    # classification
    assert classify_render_mode({"category": {"cwe": "CWE-79"}}) == "browser"
    assert classify_render_mode({"category": {"cwe": "CWE-1021"}}) == "browser"
    assert classify_render_mode({"title": "Reflected XSS in search"}) == "browser"
    assert classify_render_mode({"title": "Clickjacking on transfer page"}) == "browser"
    assert classify_render_mode({"category": {"cwe": "CWE-89"}, "title": "SQL injection"}) == "terminal"
    assert classify_render_mode({"category": {"cwe": "CWE-918"}}) == "terminal"
    assert classify_render_mode({}) == "terminal"
    # confirmed selection
    assert is_confirmed({"status": "verified"})
    assert is_confirmed({"status": "x", "review": {"verdict": "accepted"}})
    assert not is_confirmed({"status": "rejected"})
    # deliverable status
    xss_missing = {"id": "RS-1", "status": "verified", "category": {"cwe": "CWE-79"},
                   "asset": "https://app.example.test/search?q=x",
                   "evidence": [{"type": "request_response", "ref": "a"}]}
    s = deliverable_status(xss_missing)
    assert s["render_mode"] == "browser" and s["status"] == "missing", s
    assert set(s["missing"]) == {"screenshot", "video"}, s
    xss_ready = {"id": "RS-2", "status": "verified", "category": {"cwe": "CWE-79"},
                 "evidence": [{"type": "screenshot", "ref": "s.png"}, {"type": "video", "ref": "v.mp4"}]}
    assert deliverable_status(xss_ready)["status"] == "ready"
    xss_partial = {"id": "RS-3", "status": "verified", "category": {"cwe": "CWE-79"},
                   "evidence": [{"type": "screenshot", "ref": "s.png"}]}
    assert deliverable_status(xss_partial)["status"] == "partial"
    sqli = {"id": "RS-4", "status": "verified", "category": {"cwe": "CWE-89"},
            "evidence": [{"type": "request_response", "ref": "r"}]}
    assert deliverable_status(sqli)["status"] == "ready"
    # capture plan skeleton
    plan = capture_plan_for({"id": "RS-5", "category": {"cwe": "CWE-79"},
                             "asset": "https://app.example.test/search?q=x"})
    assert plan and plan["record_video"] is True and plan["video_format"] == "mp4"
    assert any(x["op"] == "screenshot" for x in plan["actions"])
    assert capture_plan_for({"id": "RS-6", "category": {"cwe": "CWE-79"}, "asset": "not-a-url"}) is None
    assert capture_plan_for(sqli) is None   # terminal mode -> no browser plan
    # end-to-end audit + manifest over a temp engagement
    with tempfile.TemporaryDirectory() as d:
        eng = Path(d) / "eng"
        (eng / "report").mkdir(parents=True)
        (eng / "report" / "findings_consolidated.json").write_text(json.dumps({
            "findings": [xss_missing, xss_ready, sqli,
                         {"id": "RS-7", "status": "rejected", "category": {"cwe": "CWE-79"}},
                         {"id": "RS-8", "status": "verified", "composite": True,
                          "category": {"cwe": "CWE-79"}}]}), encoding="utf-8")
        a = audit(eng)
        assert a["totals"]["confirmed"] == 3, a["totals"]   # rejected + composite excluded
        assert a["totals"]["browser"] == 2 and a["totals"]["terminal"] == 1, a["totals"]
        assert a["totals"]["ready"] == 2 and a["totals"]["needs_capture"] == 1, a["totals"]
        assert a["needs_capture"] == ["RS-1"], a["needs_capture"]
        plans = write_plans(eng)
        assert len(plans) == 1 and Path(plans[0]).is_file(), plans   # RS-1 (RS-3 not confirmed here)
        man = delivery_manifest(eng)
        ids = {f["id"] for f in man["findings"]}
        assert ids == {"RS-1", "RS-2", "RS-4"}, ids    # all confirmed with a ref'd artifact
        rs2 = next(f for f in man["findings"] if f["id"] == "RS-2")
        assert {x["type"] for x in rs2["artifacts"]} == {"screenshot", "video"}, rs2
        assert render_text(a).startswith("# Deliverable-PoC audit")
    print("poc_capture selftest: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
