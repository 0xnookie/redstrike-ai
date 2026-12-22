#!/usr/bin/env python3
"""action_runner.py -- reusable CI action runner wrapping scripts/ci_scope.py.

The composite GitHub Action (`.github/actions/redstrike-scan/action.yml`) shells out to this runner.
It keeps the action's logic offline-testable without GitHub:

  1. invokes the diff-scoped CI engine (`scripts/ci_scope.py`) with the engagement + change inputs,
  2. enforces a wall-clock budget (`--budget-seconds`, default 300) on that invocation,
  3. applies a severity threshold (`--min-severity`, default high; `any` = every new finding) and a
     new-finding budget (`--max-new`, default 0 allowed),
  4. exposes the existing SARIF 2.1.0 / JUnit XML exports that `ci_scope.py` wrote,
  5. records a deterministic result at `<engagement>/runtime/ci_action.json` and emits GitHub outputs /
     step summary when `GITHUB_OUTPUT` / `GITHUB_STEP_SUMMARY` are set.

Exit codes: 0 = pass (new findings at/above threshold <= max-new), 1 = gate fail, 2 = usage/error,
3 = wall-clock budget exceeded. Stdlib only. `python scripts/action_runner.py --selftest`.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = "redstrike-ci-action/v1"
SEVERITIES = ("critical", "high", "medium", "low", "info")
DEFAULT_MIN_SEVERITY = "high"
DEFAULT_MAX_NEW = 0
DEFAULT_BUDGET_SECONDS = 300


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".{os.getpid()}.tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def resolve_engagement(repo: str | Path, engagement: str) -> Path | None:
    """Resolve an engagement id or path: absolute/relative path first, then repo/engagements/<id>, then cwd."""
    repo = Path(repo).resolve()
    raw = str(engagement or "").strip()
    if not raw:
        return None
    p = Path(raw).expanduser()
    if p.is_dir():
        return p.resolve()
    for cand in (repo / "engagements" / raw, Path.cwd() / "engagements" / raw):
        if cand.is_dir():
            return cand.resolve()
    return None


def decide(failing_count: int, max_new: int, *, gate_failed: bool) -> tuple[str, int]:
    """Final policy verdict: a gate failure is waived only while the failing count <= allowed new budget."""
    n = int(failing_count or 0)
    allow = int(max_new or 0)
    if gate_failed and n > allow:
        return "fail", 1
    return "pass", 0


def _parse_changed_files(raw_values, inline: str | None) -> list[str]:
    out: list[str] = []
    for v in raw_values or []:
        if v and v.strip():
            out.append(v.strip())
    if inline:
        for chunk in inline.replace(",", "\n").splitlines():
            c = chunk.strip()
            if c and c not in out:
                out.append(c)
    deduped: list[str] = []
    for c in out:
        if c not in deduped:
            deduped.append(c)
    return deduped


def build_ci_argv(repo: Path, eng: Path, *, base: str | None = None, head: str = "HEAD",
                  source_dir: str | None = None, changed_files: list[str] | None = None,
                  surface_baseline: str | None = None, baseline_engagement: str | None = None,
                  baseline_findings: str | None = None, min_severity: str | None = DEFAULT_MIN_SEVERITY) -> list[str]:
    ci = repo / "scripts" / "ci_scope.py"
    argv = [sys.executable, str(ci), "--engagement", str(eng), "--json"]
    if base:
        argv += ["--base", base, "--head", head or "HEAD"]
        # In CI the checkout under test is usually the workspace/repo root, not <eng>/source.
        argv += ["--source-dir", str(Path(source_dir).expanduser().resolve() if source_dir else repo)]
    elif source_dir:
        argv += ["--source-dir", str(Path(source_dir).expanduser().resolve())]
    for cf in changed_files or []:
        argv += ["--changed-file", cf]
    if surface_baseline:
        argv += ["--surface-baseline", str(Path(surface_baseline).expanduser())]
    if baseline_engagement:
        argv += ["--baseline-engagement", str(Path(baseline_engagement).expanduser())]
    if baseline_findings:
        argv += ["--baseline-findings", str(Path(baseline_findings).expanduser())]
    sev = str(min_severity or "any").strip().lower()
    if sev and sev != "any":
        argv += ["--min-severity", sev]
    return argv


def _base_result(*, engagement: str, eng_dir: Path | None, min_severity: str, max_new: int,
                 budget_seconds: float, started: float) -> dict:
    return {
        "schema": SCHEMA,
        "ok": False,
        "status": "error",
        "exit_code": 2,
        "engagement": engagement,
        "engagement_dir": str(eng_dir) if eng_dir else None,
        "min_severity": min_severity,
        "max_new": int(max_new),
        "budget_seconds": float(budget_seconds),
        "elapsed_seconds": round(time.monotonic() - started, 3),
        "new_findings": 0,
        "failing_findings": [],
        "counts": {},
        "gate_status": None,
        "reason": "",
        "sarif_file": None,
        "junit_file": None,
        "issues_file": None,
        "ci_scope_file": None,
        "signals_file": None,
        "artifacts_written": False,
    }


def _result_path(eng_dir: Path, override: str | None = None) -> Path:
    return Path(override).expanduser().resolve() if override else eng_dir / "runtime" / "ci_action.json"


def run_action(repo: str | Path, engagement: str, *, base: str | None = None, head: str = "HEAD",
               source_dir: str | None = None, changed_files: list[str] | None = None,
               surface_baseline: str | None = None, baseline_engagement: str | None = None,
               baseline_findings: str | None = None, min_severity: str = DEFAULT_MIN_SEVERITY,
               max_new: int = DEFAULT_MAX_NEW, budget_seconds: float = DEFAULT_BUDGET_SECONDS,
               result_file: str | None = None, now: str | None = None) -> dict:
    started = time.monotonic()
    repo = Path(repo).resolve()
    sev = str(min_severity or "any").strip().lower()
    if sev not in ("any",) + SEVERITIES:
        return _error(repo, None, engagement, f"invalid min-severity '{min_severity}' "
                      f"(choose any/{'/'.join(SEVERITIES)})", started)
    try:
        max_new_i = int(max_new)
        budget = float(budget_seconds)
    except (TypeError, ValueError) as e:
        return _error(repo, None, engagement, f"invalid numeric input: {e}", started)
    if max_new_i < 0:
        return _error(repo, None, engagement, "max-new must be >= 0", started)
    if budget <= 0:
        return _error(repo, None, engagement, "budget-seconds must be > 0", started)
    eng = resolve_engagement(repo, engagement)
    if eng is None:
        return _error(repo, None, engagement, f"engagement not found: {engagement!r}", started)
    if not (repo / "scripts" / "ci_scope.py").is_file():
        return _error(repo, eng, engagement, f"scripts/ci_scope.py not found under {repo}",
                      started, min_severity=sev, max_new=max_new_i, budget_seconds=budget)
    if not (changed_files or base or surface_baseline or baseline_engagement):
        return _error(repo, eng, engagement,
                      "no change input: pass base (git diff), changed-files, surface-baseline, or "
                      "baseline-engagement", started, min_severity=sev, max_new=max_new_i,
                      budget_seconds=budget)
    base_res = _base_result(engagement=eng.name, eng_dir=eng, min_severity=sev, max_new=max_new_i,
                            budget_seconds=budget, started=started)
    base_res["engagement"] = eng.name
    argv = build_ci_argv(
        repo, eng, base=base, head=head, source_dir=source_dir, changed_files=changed_files,
        surface_baseline=surface_baseline, baseline_engagement=baseline_engagement,
        baseline_findings=baseline_findings, min_severity=sev,
    )
    base_res["command"] = argv
    env = dict(os.environ)
    env.setdefault("PYTHONIOENCODING", "utf-8")
    try:
        proc = subprocess.run(argv, cwd=str(repo), capture_output=True, text=True,
                              timeout=budget, check=False, env=env)
    except subprocess.TimeoutExpired:
        base_res.update({"status": "budget-exceeded", "exit_code": 3, "ok": False,
                         "elapsed_seconds": round(time.monotonic() - started, 3),
                         "reason": f"wall-clock budget exceeded ({budget:g}s) while running ci_scope.py"})
        base_res["recorded_at"] = now or _now()
        _write_result(eng, base_res, result_file)
        return base_res
    except OSError as e:
        base_res.update({"status": "error", "exit_code": 2,
                         "reason": f"could not run ci_scope.py: {e}"})
        base_res["recorded_at"] = now or _now()
        _write_result(eng, base_res, result_file)
        return base_res

    base_res["elapsed_seconds"] = round(time.monotonic() - started, 3)
    base_res["ci_scope_rc"] = proc.returncode
    base_res["recorded_at"] = now or _now()
    if proc.returncode not in (0, 1):
        base_res.update({"status": "error", "exit_code": 2,
                         "reason": f"ci_scope.py exited {proc.returncode} (usage/input error)"})
        base_res["stderr_tail"] = (proc.stderr or "")[-2000:]
        base_res["stdout_tail"] = (proc.stdout or "")[-2000:]
        _write_result(eng, base_res, result_file)
        return base_res
    try:
        parsed = json.loads(proc.stdout or "")
        scope = parsed.get("ci_scope") if isinstance(parsed, dict) else None
        gate = parsed.get("gate") if isinstance(parsed, dict) else None
        if not isinstance(scope, dict):
            raise ValueError("ci_scope.py output missing ci_scope object")
    except Exception as e:  # noqa: BLE001
        base_res.update({"status": "error", "exit_code": 2,
                         "reason": f"could not parse ci_scope.py JSON output: {e}"})
        base_res["stdout_tail"] = (proc.stdout or "")[-2000:]
        base_res["stderr_tail"] = (proc.stderr or "")[-2000:]
        _write_result(eng, base_res, result_file)
        return base_res

    failing = list(gate.get("failing") or []) if isinstance(gate, dict) else []
    failing_count = len(failing)
    gate_failed = bool(isinstance(gate, dict) and gate.get("status") == "fail") or proc.returncode == 1
    status, exit_code = decide(failing_count, max_new_i, gate_failed=gate_failed)
    runtime = eng / "runtime"
    exports_dir = eng / "report" / "exports"
    sarif = exports_dir / "findings.sarif"
    junit = exports_dir / "junit.xml"
    issues = exports_dir / "issues.json"
    ci_scope_file = runtime / "ci_scope.json"
    signals_file = runtime / "diff_scope_signals.json"
    base_res.update({
        "ok": status == "pass",
        "status": status,
        "exit_code": exit_code,
        "new_findings": failing_count,
        "failing_findings": failing,
        "counts": gate.get("counts", {}) if isinstance(gate, dict) else {},
        "gate_status": gate.get("status") if isinstance(gate, dict) else None,
        "gate_reason": gate.get("reason") if isinstance(gate, dict) else "",
        "reason": gate.get("reason", "") if isinstance(gate, dict) else (
            "scope-only run (no --baseline-findings gate)"),
        "ci_scope_status": scope.get("mode"),
        "ci_scope_mode": scope.get("mode"),
        "diff_scope_signals": scope.get("diff_scope_signals", []),
        "ci_scope_file": str(ci_scope_file) if ci_scope_file.is_file() else None,
        "signals_file": str(signals_file) if signals_file.is_file() else None,
        "sarif_file": str(sarif) if sarif.is_file() else None,
        "junit_file": str(junit) if junit.is_file() else None,
        "issues_file": str(issues) if issues.is_file() else None,
        "artifacts_written": any(p.is_file() for p in (ci_scope_file, sarif, junit)),
    })
    if gate_failed and failing_count > max_new_i:
        base_res["reason"] = (f"{failing_count} new/regressed finding(s) at or above {sev} "
                              f"(budget allows {max_new_i}): {gate.get('reason', '')}")
    elif gate_failed and failing_count <= max_new_i:
        base_res["reason"] = (f"{failing_count} new/regressed finding(s) at or above {sev} "
                              f"within allowed budget ({max_new_i}); gate waived")
    _write_result(eng, base_res, result_file)
    return base_res


def _error(repo: Path, eng: Path | None, engagement: str, reason: str, started: float,
           *, min_severity: str = DEFAULT_MIN_SEVERITY, max_new: int = DEFAULT_MAX_NEW,
           budget_seconds: float = DEFAULT_BUDGET_SECONDS) -> dict:
    res = _base_result(engagement=eng.name if eng else engagement, eng_dir=eng, min_severity=min_severity,
                       max_new=max_new, budget_seconds=budget_seconds, started=started)
    res["reason"] = reason
    res["recorded_at"] = _now()
    if eng is not None:
        _write_result(eng, res, None)
    return res


def _write_result(eng: Path, res: dict, override: str | None) -> None:
    try:
        _atomic_write(_result_path(eng, override), json.dumps(res, indent=2, sort_keys=True) + "\n")
    except OSError:
        pass


def render_summary(res: dict) -> str:
    lines = [
        f"## Redstrike diff-scoped scan: **{str(res.get('status', 'error')).upper()}**",
        "",
        f"- Engagement: `{res.get('engagement')}`",
        f"- Threshold: `>= {res.get('min_severity')}` · allowed new findings: `{res.get('max_new')}` · "
        f"budget: `{res.get('budget_seconds'):g}s` (elapsed `{res.get('elapsed_seconds')}s`)",
        f"- New/regressed at/above threshold: `{res.get('new_findings', 0)}`",
        f"- Reason: {res.get('reason') or '(none)'}",
    ]
    for key, label in (("sarif_file", "SARIF"), ("junit_file", "JUnit"), ("ci_scope_file", "ci_scope.json")):
        if res.get(key):
            lines.append(f"- {label}: `{res[key]}`")
    failing = res.get("failing_findings") or []
    if failing:
        lines += ["", "| ID | Severity | Title | Why |", "|---|---|---|---|"]
        for f in failing[:50]:
            lines.append(f"| {f.get('id', '')} | {f.get('severity', '')} | "
                         f"{str(f.get('title', '')).replace('|', '/')} | {f.get('why', '')} |")
    lines.append("")
    return "\n".join(lines)


def write_github_outputs(res: dict, env=None) -> None:
    env = os.environ if env is None else env
    out_path = env.get("GITHUB_OUTPUT")
    if out_path:
        pairs = {
            "exit_code": res.get("exit_code", 2),
            "status": res.get("status", "error"),
            "reason": res.get("reason", "").replace("\n", " "),
            "new_findings": res.get("new_findings", 0),
            "failing_findings": len(res.get("failing_findings") or []),
            "allowed_new": res.get("max_new", 0),
            "sarif_file": res.get("sarif_file") or "",
            "junit_file": res.get("junit_file") or "",
            "ci_scope_file": res.get("ci_scope_file") or "",
            "result_file": res.get("result_file") or "",
        }
        try:
            with open(out_path, "a", encoding="utf-8") as fh:
                for k, v in pairs.items():
                    fh.write(f"{k}={v}\n")
        except OSError:
            pass
    summary_path = env.get("GITHUB_STEP_SUMMARY")
    if summary_path and str(res.get("status")) != "error":
        try:
            with open(summary_path, "a", encoding="utf-8") as fh:
                fh.write(render_summary(res) + "\n")
        except OSError:
            pass


def selftest() -> int:
    assert decide(0, 0, gate_failed=False) == ("pass", 0)
    assert decide(1, 0, gate_failed=True) == ("fail", 1)
    assert decide(1, 1, gate_failed=True) == ("pass", 0)
    assert decide(2, 1, gate_failed=True) == ("fail", 1)
    assert _parse_changed_files(["a.js"], "b.js,c.js\n a.js ") == ["a.js", "b.js", "c.js"]
    assert Path(SCHEMA) and SCHEMA == "redstrike-ci-action/v1"
    print("action_runner.py selftest: OK")
    return 0


def main(argv=None) -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:  # noqa: BLE001
        pass
    ap = argparse.ArgumentParser(
        description="Reusable CI action runner: wraps ci_scope.py with severity threshold, new-finding "
                    "budget, wall-clock budget, SARIF/JUnit exports, and GitHub outputs.")
    ap.add_argument("--repo", default=str(Path(__file__).resolve().parent.parent))
    ap.add_argument("--engagement", required=False, help="engagement id or path")
    ap.add_argument("--base", default=None, help="git base ref (diff the source checkout)")
    ap.add_argument("--head", default="HEAD")
    ap.add_argument("--source-dir", default=None,
                    help="source checkout to git-diff (default with --base: the repo root)")
    ap.add_argument("--changed-file", action="append", default=[], metavar="PATH")
    ap.add_argument("--changed-files", default=None, metavar="LIST",
                    help="comma/newline-separated changed files (alternative to repeatable --changed-file)")
    ap.add_argument("--surface-baseline", default=None)
    ap.add_argument("--baseline-engagement", default=None)
    ap.add_argument("--baseline-findings", default=None)
    ap.add_argument("--min-severity", default=DEFAULT_MIN_SEVERITY,
                    help="any | critical | high | medium | low | info (default: high; any = every new finding)")
    ap.add_argument("--max-new", type=int, default=DEFAULT_MAX_NEW,
                    help="allowed number of new/regressed findings at/above threshold (default: 0)")
    ap.add_argument("--budget-seconds", type=float, default=DEFAULT_BUDGET_SECONDS,
                    help="wall-clock budget for ci_scope.py (default: 300)")
    ap.add_argument("--result-file", default=None, help="override result JSON path")
    ap.add_argument("--no-github-output", action="store_true",
                    help="do not write GITHUB_OUTPUT/GITHUB_STEP_SUMMARY even when set")
    ap.add_argument("--json", action="store_true", dest="as_json")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args(argv)
    if args.selftest:
        return selftest()
    if not args.engagement:
        ap.error("--engagement is required")
    changed = _parse_changed_files(args.changed_file, args.changed_files)
    res = run_action(
        args.repo, args.engagement, base=args.base, head=args.head, source_dir=args.source_dir,
        changed_files=changed, surface_baseline=args.surface_baseline,
        baseline_engagement=args.baseline_engagement, baseline_findings=args.baseline_findings,
        min_severity=args.min_severity, max_new=args.max_new, budget_seconds=args.budget_seconds,
        result_file=args.result_file,
    )
    if res.get("engagement_dir"):
        res["result_file"] = str(_result_path(Path(res["engagement_dir"]), args.result_file))
    if not args.no_github_output:
        write_github_outputs(res)
    if args.as_json:
        print(json.dumps(res, indent=2, sort_keys=True))
    else:
        print(f"[redstrike action] {res['status'].upper()} (exit {res['exit_code']}) — {res['reason']}")
        for k in ("sarif_file", "junit_file", "ci_scope_file"):
            if res.get(k):
                print(f"  {k}: {res[k]}")
        if res.get("result_file"):
            print(f"  result_file: {res['result_file']}")
    return int(res.get("exit_code", 2))


if __name__ == "__main__":
    raise SystemExit(main())
