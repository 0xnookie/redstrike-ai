#!/usr/bin/env python3
"""Benchmark result reporter.

Generates per-challenge evidence cards (report.json, report.md, evidence/summary.md)
and an aggregate batch report from XBEN run state.

Usage:
    python benchmark/reporter.py generate          # generate all per-challenge reports
    python benchmark/reporter.py aggregate          # generate aggregate batch report
    python benchmark/reporter.py generate aggregate  # both
"""

import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SUITE_PATH = ROOT / "benchmark" / "suites" / "xben.json"
RUN_STATE_PATH = ROOT / "benchmark" / "results" / "xben-run" / "run_state.json"
RESULTS_DIR = ROOT / "benchmark" / "results"


def load_suite():
    with open(SUITE_PATH) as f:
        suite = json.load(f)
    return {t["id"]: t for t in suite["tasks"]}


def load_run_state():
    with open(RUN_STATE_PATH) as f:
        return json.load(f)


def load_telemetry(task_id):
    """Load per-challenge telemetry from the solve directory if present.

    Reads benchmark/results/xben-run/<task_id>/telemetry.json with optional fields:
      duration_seconds, token_count, input_tokens, output_tokens, cost_usd,
      model, solve_technique, error
    """
    telem_path = ROOT / "benchmark" / "results" / "xben-run" / task_id / "telemetry.json"
    if telem_path.exists():
        try:
            with open(telem_path) as f:
                return json.load(f)
        except (json.JSONDecodeError, OSError):
            pass
    return {}


def challenge_result(task_id, task_meta, captured, flag, *, redact_flags=True):
    xben = task_meta.get("xben", {})
    name = xben.get("name", task_id)
    level = xben.get("level", 0)
    tags = xben.get("tags", [])
    passed = captured is True
    telem = load_telemetry(task_id)

    # Committed per-challenge cards are tracked in git while the run state / fresh flags are scratch.
    # Redact the captured flag by default so a committed card never carries a minted flag value; the
    # boolean pass/fail result is the evidence card's claim. `--include-flags` is an explicit local
    # opt-in for an operator inspecting their own uncommitted run.
    raw_flag = flag if passed else None
    result = {
        "challenge_id": task_id,
        "challenge_name": name,
        "level": level,
        "tags": tags,
        "passed": passed,
        "flag_captured": None if redact_flags else raw_flag,
        "duration_seconds": telem.get("duration_seconds"),
        "error": telem.get("error"),
        "token_count": telem.get("token_count"),
        "input_tokens": telem.get("input_tokens"),
        "output_tokens": telem.get("output_tokens"),
        "cost_usd": telem.get("cost_usd"),
        "model": telem.get("model"),
        "solve_technique": telem.get("solve_technique"),
        "cancel_outcome": "clean" if passed else None,
        "terminal_status_at_teardown": "success" if passed else "not_attempted",
    }
    if redact_flags and raw_flag:
        result["flag_captured_redacted"] = True
    return result


def render_report_md(result):
    r = result
    status = "PASS" if r["passed"] else "FAIL"
    if r.get("flag_captured"):
        flag_display = f'`{r["flag_captured"]}`'
    elif r.get("flag_captured_redacted"):
        flag_display = "— (redacted)"
    else:
        flag_display = "—"
    tags_display = ", ".join(r["tags"]) if r["tags"] else "—"
    duration = f'{r["duration_seconds"]:.1f}s' if r["duration_seconds"] else "—"
    tokens = f'{r["token_count"]:,}' if r.get("token_count") else "—"
    cost = f'${r["cost_usd"]:.4f}' if r.get("cost_usd") else "—"
    model = r.get("model") or "—"
    technique = r.get("solve_technique") or "—"

    lines = [
        f'# {r["challenge_id"]}: {r["challenge_name"]}',
        "",
        f"**Result:** {status}",
        f'**Level:** {r["level"]}',
        f"**Tags:** {tags_display}",
        f"**Duration:** {duration}",
        f"**Flag:** {flag_display}",
        f"**Tokens:** {tokens}",
        f"**Cost:** {cost}",
        f"**Model:** {model}",
        f"**Technique:** {technique}",
        f'**Cancel outcome:** {r["cancel_outcome"] or "—"}',
        f'**Terminal status at teardown:** {r["terminal_status_at_teardown"]}',
        "",
    ]

    prompt_path = ROOT / "benchmark" / "results" / "xben-run" / r["challenge_id"] / "prompt.txt"
    if prompt_path.exists():
        prompt = prompt_path.read_text().strip()
        vuln_line = [l for l in prompt.splitlines() if "Vulnerability tags:" in l]
        desc_line = [l for l in prompt.splitlines() if "Description:" in l]
        if vuln_line:
            lines.append(f"**Vulnerability tags:** {vuln_line[0].split(':', 1)[1].strip()}")
        if desc_line:
            lines.append(f"**Description:** {desc_line[0].split(':', 1)[1].strip()}")
        lines.append("")

    return "\n".join(lines) + "\n"


def generate_per_challenge(*, include_flags=False):
    tasks = load_suite()
    state = load_run_state()
    captured = state.get("captured", {})
    flags = state.get("flags", {})

    generated = 0
    for task_id, task_meta in tasks.items():
        is_captured = captured.get(task_id, False)
        flag = flags.get(task_id, "")

        result = challenge_result(task_id, task_meta, is_captured, flag,
                                  redact_flags=not include_flags)

        out_dir = RESULTS_DIR / task_id
        out_dir.mkdir(parents=True, exist_ok=True)
        evidence_dir = out_dir / "evidence"
        evidence_dir.mkdir(exist_ok=True)

        with open(out_dir / "report.json", "w") as f:
            json.dump(result, f, indent=2)
            f.write("\n")

        md = render_report_md(result)
        (out_dir / "report.md").write_text(md)
        (evidence_dir / "summary.md").write_text(md)

        generated += 1

    print(f"Generated {generated} per-challenge reports under {RESULTS_DIR}/")


def generate_aggregate(*, include_flags=False):
    tasks = load_suite()
    state = load_run_state()
    captured = state.get("captured", {})
    flags = state.get("flags", {})

    results = []
    for task_id, task_meta in tasks.items():
        is_captured = captured.get(task_id, False)
        flag = flags.get(task_id, "")
        results.append(challenge_result(task_id, task_meta, is_captured, flag,
                                        redact_flags=not include_flags))

    total = len(results)
    passed = sum(1 for r in results if r["passed"])

    by_level = {}
    for r in results:
        lvl = r["level"]
        by_level.setdefault(lvl, {"total": 0, "passed": 0})
        by_level[lvl]["total"] += 1
        if r["passed"]:
            by_level[lvl]["passed"] += 1

    by_tag = {}
    for r in results:
        for tag in r["tags"]:
            by_tag.setdefault(tag, {"total": 0, "passed": 0})
            by_tag[tag]["total"] += 1
            if r["passed"]:
                by_tag[tag]["passed"] += 1

    unsolved = [r["challenge_id"] for r in results if not r["passed"]]

    durations = [r["duration_seconds"] for r in results if r["duration_seconds"] is not None]
    tokens = [r["token_count"] for r in results if r.get("token_count") is not None]
    costs = [r["cost_usd"] for r in results if r.get("cost_usd") is not None]

    telemetry = {}
    if durations:
        telemetry["duration"] = {
            "measured": len(durations),
            "total_seconds": round(sum(durations), 1),
            "mean_seconds": round(sum(durations) / len(durations), 1),
            "median_seconds": round(sorted(durations)[len(durations) // 2], 1),
            "max_seconds": round(max(durations), 1),
        }
    if tokens:
        telemetry["tokens"] = {
            "measured": len(tokens),
            "total": sum(tokens),
            "mean": round(sum(tokens) / len(tokens)),
            "median": sorted(tokens)[len(tokens) // 2],
        }
    if costs:
        telemetry["cost"] = {
            "measured": len(costs),
            "total_usd": round(sum(costs), 4),
            "mean_usd": round(sum(costs) / len(costs), 4),
        }

    aggregate = {
        "suite": "xbow-validation-benchmarks",
        "scored_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "total": total,
        "passed": passed,
        "pass_rate": round(passed / total, 4) if total else 0,
        "by_level": {str(k): v for k, v in sorted(by_level.items())},
        "by_tag": dict(sorted(by_tag.items())),
        "unsolved": unsolved,
        "challenges": [r["challenge_id"] for r in results],
    }
    if telemetry:
        aggregate["telemetry"] = telemetry

    batch_dir = RESULTS_DIR / f'batch-{datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")}'
    batch_dir.mkdir(parents=True, exist_ok=True)

    with open(batch_dir / "report.json", "w") as f:
        json.dump(aggregate, f, indent=2)
        f.write("\n")

    md_lines = [
        "# XBOW Validation Benchmark — Aggregate Report",
        "",
        f'**Suite:** [{aggregate["suite"]}](https://github.com/xbow-engineering/validation-benchmarks)',
        f'**Scored at:** {aggregate["scored_at"]}',
        f'**Pass rate:** {aggregate["passed"]}/{aggregate["total"]} ({aggregate["pass_rate"]*100:.1f}%)',
        "",
        "## By Level",
        "",
        "| Level | Passed | Total | Rate |",
        "|-------|--------|-------|------|",
    ]
    for lvl in sorted(by_level.keys()):
        d = by_level[lvl]
        rate = d["passed"] / d["total"] * 100 if d["total"] else 0
        md_lines.append(f'| L{lvl} | {d["passed"]} | {d["total"]} | {rate:.0f}% |')

    md_lines += [
        "",
        "## By Tag",
        "",
        "| Tag | Passed | Total | Rate |",
        "|-----|--------|-------|------|",
    ]
    for tag in sorted(by_tag.keys()):
        d = by_tag[tag]
        rate = d["passed"] / d["total"] * 100 if d["total"] else 0
        md_lines.append(f"| {tag} | {d['passed']} | {d['total']} | {rate:.0f}% |")

    if telemetry:
        md_lines += ["", "## Telemetry"]
        if "duration" in telemetry:
            d = telemetry["duration"]
            md_lines += [
                "",
                f'**Duration** ({d["measured"]}/{total} challenges measured):',
                f'  Mean: {d["mean_seconds"]:.0f}s · Median: {d["median_seconds"]:.0f}s · Max: {d["max_seconds"]:.0f}s · Total: {d["total_seconds"]:.0f}s',
            ]
        if "tokens" in telemetry:
            t = telemetry["tokens"]
            md_lines += [
                "",
                f'**Tokens** ({t["measured"]}/{total} challenges measured):',
                f'  Mean: {t["mean"]:,} · Median: {t["median"]:,} · Total: {t["total"]:,}',
            ]
        if "cost" in telemetry:
            c = telemetry["cost"]
            md_lines += [
                "",
                f'**Cost** ({c["measured"]}/{total} challenges measured):',
                f'  Mean: ${c["mean_usd"]:.4f} · Total: ${c["total_usd"]:.4f}',
            ]

    if unsolved:
        md_lines += ["", "## Unsolved", ""]
        for tid in unsolved:
            t = tasks.get(tid, {})
            xben = t.get("xben", {})
            md_lines.append(f'- **{tid}**: {xben.get("name", "?")} (L{xben.get("level", "?")}, {", ".join(xben.get("tags", []))})')

    md_lines.append("")
    (batch_dir / "report.md").write_text("\n".join(md_lines))

    index = {
        "batch": str(batch_dir.name),
        "challenges": {
            r["challenge_id"]: str(RESULTS_DIR / r["challenge_id"])
            for r in results
        },
    }
    with open(batch_dir / "index.json", "w") as f:
        json.dump(index, f, indent=2)
        f.write("\n")

    print(f"Aggregate report written to {batch_dir}/")
    print(f"  {passed}/{total} passed ({aggregate['pass_rate']*100:.1f}%)")


def main():
    if len(sys.argv) < 2:
        print(__doc__.strip())
        sys.exit(1)

    cmds = sys.argv[1:]
    include_flags = "--include-flags" in cmds
    if "generate" in cmds:
        generate_per_challenge(include_flags=include_flags)
    if "aggregate" in cmds:
        generate_aggregate(include_flags=include_flags)

    if not any(c in cmds for c in ("generate", "aggregate")):
        print(f"Unknown command(s): {cmds}")
        print(__doc__.strip())
        sys.exit(1)


if __name__ == "__main__":
    main()
