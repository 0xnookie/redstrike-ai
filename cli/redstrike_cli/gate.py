"""Wrap the repo's deterministic gate (verify_completion.py) + a findings status view."""
from __future__ import annotations

import json
import subprocess
import sys
from collections import Counter
from pathlib import Path

from . import scope as scopemod
from . import ui
from . import yamlio


def _verify_script(repo_root: Path) -> Path:
    return repo_root / "skills" / "_contract" / "verify_completion.py"


def _coverage_script(repo_root: Path) -> Path:
    return repo_root / "scripts" / "coverage.py"


def coverage_validate(repo_root: Path, eng_dir: Path, *, as_json: bool = False) -> int:
    """Validate the coverage ledger — every routing-map category accounted for, nothing left
    `pending`, every skip reasoned, and every `attempted` clear clearing the DEPTH-SUBSTANCE BAR (a
    zero-finding 'attempted' that doesn't prove depth is a rubber-stamped clear — rejected, re-drivable).
    Returns 0 when coverage.py is absent (nothing to enforce). In --json mode the output is suppressed so
    the completion-gate JSON stays the single document on stdout; only the exit code reflects the verdict."""
    script = _coverage_script(repo_root)
    if not script.is_file():
        return 0
    cmd = [sys.executable, str(script), "--validate", "--engagement", str(eng_dir)]
    kw = {"stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL} if as_json else {}
    return subprocess.run(cmd, cwd=str(repo_root), check=False, **kw).returncode


def coverage_redrivable(repo_root: Path, eng_dir: Path) -> list[str]:
    """The categories the coverage gate does NOT count as genuinely covered — status `pending`/`blocked`
    PLUS any depth-unsubstantiated ('shallow') `attempted` clear. These are RE-DRIVABLE: the completion
    gate rejects them so the resume loop re-runs them instead of counting a rubber-stamped clear as done.

    Reads coverage.py's machine-readable `--validate --json` output (coverage.py is the SOLE owner of what
    'genuinely covered' means). Fail-open: returns [] when coverage.py is absent or its output can't be
    parsed, so a reporting/diagnostics consumer never invents a gate failure from a plumbing hiccup — the
    authoritative pass/fail is still coverage_validate()'s exit code."""
    script = _coverage_script(repo_root)
    if not script.is_file():
        return []
    cmd = [sys.executable, str(script), "--validate", "--engagement", str(eng_dir), "--json"]
    try:
        out = subprocess.run(cmd, cwd=str(repo_root), check=False,
                             capture_output=True, text=True)
        data = json.loads(out.stdout or "{}")
    except Exception:
        return []
    red = data.get("redrivable")
    return [str(x) for x in red] if isinstance(red, list) else []


def verify(repo_root: Path, eng_dir: Path, *, skill: str | None = None, as_json: bool = False) -> int:
    script = _verify_script(repo_root)
    if not script.is_file():
        print(ui.err(f"verify_completion.py not found at {script}"))
        return 2
    if skill:
        cmd = [sys.executable, str(script), "--skill", f"skills/{skill}", "--out", str(eng_dir / skill)]
        if as_json:
            cmd.append("--json")
        return subprocess.run(cmd, cwd=str(repo_root), check=False).returncode

    # Engagement mode: the completion gate AND the coverage-ledger gate must both pass. The
    # coverage check (categories attempted vs skipped-with-reason) previously ran only if the
    # orchestrator model remembered to; here it's mechanical.
    cmd = [sys.executable, str(script), "--engagement", str(eng_dir)]
    if as_json:
        cmd.append("--json")
    rc_complete = subprocess.run(cmd, cwd=str(repo_root), check=False).returncode
    rc_coverage = coverage_validate(repo_root, eng_dir, as_json=as_json)
    return rc_complete or rc_coverage


_SEV_ORDER = ["critical", "high", "medium", "low", "info", "informational"]


def status(repo_root: Path, eng_dir: Path, *, as_json: bool = False) -> int:
    # ---- gather (shared by the human + JSON renderers) ----
    scope_json = eng_dir / "runtime" / "scope.json"
    scope_yaml = eng_dir / "scope.yaml"
    scope = None
    if scope_json.is_file():
        try:
            scope = json.loads(scope_json.read_text(encoding="utf-8"))
        except Exception:
            scope = None
    if scope is None and scope_yaml.is_file():
        try:
            scope = scopemod.build_projection(yamlio.load(scope_yaml))
        except Exception:
            scope = None
    scope_lines = scopemod.summary_lines(scope) if scope else []
    window_open, window_why = scopemod.window_open(scope) if scope else (None, None)

    fj = eng_dir / "findings.json"
    findings = None
    findings_error = None
    if fj.is_file():
        try:
            findings = json.loads(fj.read_text(encoding="utf-8"))
            assert isinstance(findings, list)
        except Exception as e:
            findings, findings_error = None, str(e)

    def _findings_stats(items: list) -> dict:
        reviews = eng_dir / "reviews"
        return {
            "total": len(items),
            "by_severity": dict(Counter(str(f.get("severity", "?")).lower() for f in items)),
            "by_status": dict(Counter(str(f.get("status", "?")).lower() for f in items)),
            "verdict_files": len(list(reviews.glob("*.verdict.json"))) if reviews.is_dir() else 0,
            "accepted": sum(1 for f in items
                            if str(f.get("status", "")).lower() in ("verified", "accepted", "remediated")),
        }

    if as_json:
        doc: dict = {
            "engagement": eng_dir.name,
            "scope": {
                "present": scope is not None,
                "window_open": window_open,
                "window_detail": window_why,
                "summary": scope_lines,
            },
        }
        if findings_error is not None:
            doc["findings"] = {"present": True, "error": findings_error}
            rc = 2
        elif findings is None:
            doc["findings"] = {"present": False}
            rc = 0
        else:
            doc["findings"] = {"present": True, **_findings_stats(findings)}
            rc = 0
        print(json.dumps(doc, indent=2))
        return rc

    # ---- human render (unchanged output) ----
    print(ui.rule(f"engagement {eng_dir.name}"))
    if scope:
        for line in scope_lines:
            print(ui.kv(*line.split(" : ", 1)) if " : " in line else f"  {line}")
        print(ui.ok(window_why) if window_open else ui.warn(window_why))
    else:
        print(ui.warn("no scope.yaml / scope.json yet — run `redstrike init`"))

    if findings_error is not None:
        print(ui.err(f"findings.json unreadable: {findings_error}"))
        return 2
    if findings is None:
        print(ui.info("no findings.json yet (no consolidated findings recorded)"))
        return 0

    by_sev = Counter(str(f.get("severity", "?")).lower() for f in findings)
    by_status = Counter(str(f.get("status", "?")).lower() for f in findings)
    print(ui.rule("findings"))
    print(ui.kv("total", str(len(findings))))
    sev_line = "  ".join(
        f"{s}={by_sev[s]}" for s in _SEV_ORDER if by_sev[s]
    ) or "none"
    print(ui.kv("by severity", sev_line))
    print(ui.kv("by status", "  ".join(f"{k}={v}" for k, v in sorted(by_status.items())) or "none"))

    reviews = eng_dir / "reviews"
    n_verdicts = len(list(reviews.glob("*.verdict.json"))) if reviews.is_dir() else 0
    print(ui.kv("verdicts", f"{n_verdicts} reviewer verdict file(s)"))
    accepted = sum(1 for f in findings if str(f.get("status", "")).lower() in ("verified", "accepted", "remediated"))
    print(ui.kv("accepted", str(accepted)))
    return 0
