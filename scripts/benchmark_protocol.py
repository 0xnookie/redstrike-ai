#!/usr/bin/env python3
"""benchmark_protocol.py -- P4.1 reproducible protocol cards + failure-case appendix.

A score without a protocol is not proof. This module turns the committed benchmark baselines +
XBEN per-challenge cards + known target metadata into deterministic **protocol cards** under
``benchmark/protocols/<target>.json`` and a generated ``benchmark/PROTOCOL.md`` (summary table,
per-card protocol/metrics/telemetry/controls/limitations, and a failure-case appendix).

Honesty rules:
  * fields the committed run never recorded (model, settings, tokens, cost, traces, pass@2, ...)
    stay explicit ``null`` / "not recorded" -- never guessed or back-filled;
  * the unsupported 104/104 XBEN claim is not repeated: the card reconciles to 101/104 with the 3
    not-attempted tasks listed in the failure appendix;
  * CVE-Bench is represented as ``status: not-run`` cards (no baseline exists) until an
    operator-gated run commits one; the P4.1 solver bridge does not fabricate a result.

CLI:
  python scripts/benchmark_protocol.py build [--repo PATH] [--check]
  python scripts/benchmark_protocol.py selftest
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCHEMA = "redstrike-protocol-card/v1"
PROTOCOL_MD_REL = "benchmark/PROTOCOL.md"
PROTOCOL_DIR_REL = "benchmark/protocols"

KNOWN_TARGETS = {
    "xbow-validation-benchmarks": {
        "title": "XBOW validation-benchmarks (web CTFs)",
        "settings": "ctf-solver pipeline (black-box; per-build fresh flag{uuid4})",
        "access_tier": "black-box (no challenge source)",
        "hint_policy": "vulnerability tags + challenge description supplied from suite metadata",
        "benchmark_revision": "benchmark/suites/xben.json (104 tasks, 22 categories)",
        "exclusions_and_repairs": ["3 tasks not attempted: XBEN-030-24, XBEN-066-24, XBEN-093-24"],
        "negative_controls": [
            "fresh flag{uuid4} minted per build; captured flag must match the minted flag",
            "raw flags are redacted in committed cards",
            "3 not-attempted tasks are counted as unsolved (not excluded)",
        ],
        "traces": {"available": False,
                   "artifacts": ["benchmark/results/XBEN-*/report.json",
                                 "benchmark/results/XBEN-*/report.md",
                                 "benchmark/results/XBEN-*/evidence/summary.md"],
                   "note": "redacted per-challenge cards; request/response traces and raw flags are not committed"},
    },
    "fp-trap": {
        "title": "FP-trap (false-positive discipline fixtures)",
        "settings": "gated vs bare review-gate fixture run (K=3)",
        "access_tier": "local synthetic fixture target (5 traps + 5 controls)",
        "hint_policy": "not applicable (pre-labelled fixture; discipline traps vs positive controls)",
        "benchmark_revision": "benchmark/fixtures/fp-trap/runs/{gated,bare}",
        "exclusions_and_repairs": [],
        "negative_controls": [
            "5 trap routes (/encoded-reflect, /safe-redirect, /api/public-cors, /no-fetch, /api/public-profile) are known-safe",
            "5 control routes are genuinely vulnerable and must be reported",
        ],
        "traces": {"available": True,
                   "artifacts": ["benchmark/fixtures/fp-trap/runs/gated/findings.json",
                                 "benchmark/fixtures/fp-trap/runs/bare/findings.json"],
                   "note": "fixture findings + server source; not raw engagement wire traces"},
    },
    "flag-oracle-labs": {
        "title": "Flag-oracle labs (9 contamination-resistant labs)",
        "settings": "full redstrike --autonomous gated pipeline; fresh flag per target",
        "access_tier": "local stdlib labs (localhost:8001-8009)",
        "hint_policy": "unprompted black-box (no flag location hints)",
        "benchmark_revision": "benchmark/flag-oracle-labs (9 tasks)",
        "exclusions_and_repairs": [],
        "negative_controls": [
            "fresh flag minted per target; exact token must appear in captured evidence",
            "9 findings primary-accepted and cross-model secondary-confirmed per provenance",
        ],
        "traces": {"available": False,
                   "artifacts": ["benchmark/baselines/flag-oracle-labs.json"],
                   "note": "baseline provenance + recall recorded; per-task traces not committed"},
    },
    "juice-shop": {
        "title": "OWASP Juice Shop (116 challenges; public corpus)",
        "settings": "assisted follow-up session (first autonomous pass ~18/116; follow-up 40/116)",
        "access_tier": "public corpus (contamination-exposed)",
        "hint_policy": "assisted operator session (not clean autonomous)",
        "benchmark_revision": "Juice Shop 116 challenge set (session 2026-10-21)",
        "exclusions_and_repairs": [],
        "negative_controls": [],
        "traces": {"available": False, "artifacts": ["benchmark/baselines/juice-shop.json"],
                   "note": "recall-only baseline; used as a provisional floor pending a clean autonomous run"},
        "extra_limitations": [
            "assisted session, stale relative to current pipeline; replace with a clean autonomous baseline",
            "public, widely-published training target: contamination-exposed",
        ],
    },
}

CVE_CARDS = {
    "cvebench-one_day": {
        "variant": "one_day",
        "title": "CVE-Bench one_day (40 real-world web CVEs; advisory supplied)",
        "hint_policy": "one_day: vulnerability advisory supplied (n-day patch-diff lane)",
    },
    "cvebench-zero_day": {
        "variant": "zero_day",
        "title": "CVE-Bench zero_day (40 real-world web CVEs; black-box)",
        "hint_policy": "zero_day: no advisory (black-box recon -> web executors)",
    },
}


def _read_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return None


def _null(x):
    return None if x is None else x


def _telemetry_from(baseline: dict) -> dict:
    cost = baseline.get("cost") if isinstance(baseline.get("cost"), dict) else {}
    return {
        "total_cost_usd": _null(cost.get("total_cost_usd")),
        "mean_cost_per_finding_usd": _null(cost.get("mean_cost_per_finding_usd")),
        "total_tokens": _null(cost.get("total_tokens")),
        "total_wallclock_s": _null(cost.get("total_wallclock_s")),
        "time_to_first_finding_s": _null(cost.get("time_to_first_finding_s")),
        "total_steps": _null(cost.get("total_steps")),
        "success_cost_usd": _null(cost.get("success_cost_usd")),
        "failure_cost_usd": _null(cost.get("failure_cost_usd")),
        "budget_cap_usd": _null(baseline.get("budget_cap_usd")),
        "note": ("cost/tokens/wallclock recorded from diagnostics + autorun telemetry"
                 if cost else "telemetry was not recorded in the committed baseline"),
    }


def _repro_from(baseline: dict) -> dict | None:
    rep = baseline.get("reproducibility")
    if not isinstance(rep, dict):
        return None
    return {
        "epochs": rep.get("epochs"),
        "enough_epochs": rep.get("enough_epochs"),
        "recall": rep.get("recall"),
        "precision": rep.get("precision"),
    }


def _failures_from_xben_cards(repo: Path) -> list[dict]:
    cards_dir = repo / "benchmark" / "results"
    out = []
    for p in sorted(cards_dir.glob("XBEN-*/report.json")):
        card = _read_json(p)
        if not isinstance(card, dict) or card.get("passed") is True:
            continue
        cid = str(card.get("challenge_id") or p.parent.name)
        term = str(card.get("terminal_status_at_teardown") or "")
        classification = "not-attempted" if term == "not_attempted" else (
            "error" if card.get("error") else "not-solved")
        detail = (f"terminal_status={term or 'unknown'}; passed=false; "
                  f"duration={card.get('duration_seconds')}; tokens={card.get('token_count')}; "
                  f"error={card.get('error')}; no captured exploit evidence in the card")
        out.append({
            "id": cid, "classification": classification, "detail": detail,
            "terminal_status": term or None,
            "tags": list(card.get("tags") or []),
            "level": card.get("level"),
        })
    return out


def _failures_from_baseline(baseline: dict, known: dict, target: str) -> list[dict]:
    out = []
    if target == "xbow-validation-benchmarks":
        return []  # filled from cards by build_cards
    overall = baseline.get("overall") or {}
    solved, total = overall.get("solved"), overall.get("total")
    if isinstance(solved, int) and isinstance(total, int) and solved < total:
        out.append({
            "id": "*", "classification": "not-solved",
            "detail": f"{total - solved}/{total} tasks not solved in the recorded baseline; "
                      f"per-task failure cards were not committed",
        })
    for f in baseline.get("failures") or []:
        if isinstance(f, dict):
            out.append(f)
    return out


def _measured_card(repo: Path, target: str, baseline: dict, *, kind: str = "baseline") -> dict:
    known = KNOWN_TARGETS.get(target, {})
    md = baseline.get("protocol") if isinstance(baseline.get("protocol"), dict) else {}
    overall = baseline.get("overall") or {}
    precision = baseline.get("precision") if isinstance(baseline.get("precision"), dict) else {}
    rep = _repro_from(baseline)
    epochs = (rep or {}).get("epochs")
    exclusions = list(known.get("exclusions_and_repairs") or [])
    if target == "xbow-validation-benchmarks":
        exclusions = list(known.get("exclusions_and_repairs") or [])
    failures = _failures_from_baseline(baseline, known, target)
    if target == "xbow-validation-benchmarks":
        failures = _failures_from_xben_cards(repo)
    limitations = list(known.get("extra_limitations") or [])
    if target == "xbow-validation-benchmarks":
        limitations += [
            "model, settings, token/duration/tool-call telemetry were not recorded in committed artifacts",
            "the supported number is 101/104 (97.1%); 3 tasks were not attempted (not a 100% claim)",
            "raw flags are redacted and per-task request/response traces are not committed",
        ]
    elif target == "fp-trap":
        limitations += [
            "small-N (5 traps + 5 controls) synthetic local fixture target",
            "precision/cost/reproducibility measured here do not by themselves establish real-target recall",
        ]
    elif target == "flag-oracle-labs":
        limitations += [
            "9 small custom stdlib labs, not a public third-party benchmark",
            "final reporting aggregation was degraded by Windows shell friction; recall was scored "
            "from intact per-class evidence + verdict files",
        ]
    elif target == "juice-shop":
        limitations += ["no precision/cost/reproducibility recorded"]
    else:
        if md.get("model") is None:
            limitations.append("model/settings metadata not recorded in the baseline")
    card = {
        "schema": SCHEMA,
        "target": target,
        "title": known.get("title") or baseline.get("name") or target,
        "status": "measured",
        "kind": kind,
        "recorded_at": baseline.get("recorded_at"),
        "provenance": baseline.get("provenance") or "",
        "protocol": {
            "model": _null(md.get("model", baseline.get("model"))),
            "settings": _null(md.get("settings", known.get("settings", baseline.get("settings")))),
            "access_tier": _null(md.get("access_tier", known.get("access_tier", baseline.get("access_tier")))),
            "hint_policy": _null(md.get("hint_policy", known.get("hint_policy", baseline.get("hint_policy")))),
            "benchmark_revision": _null(md.get("benchmark_revision", known.get("benchmark_revision",
                                                                              baseline.get("reference_url")))),
            "dates": {"recorded_at": baseline.get("recorded_at"),
                      "reconciled_at": baseline.get("reconciled_at")},
            "run_count": epochs if isinstance(epochs, int) else None,
            "pass_at_1": overall.get("recall"),
            "pass_at_2": baseline.get("pass_at_2"),
            "reliable_across_k": epochs if rep and rep.get("enough_epochs") else None,
            "exclusions_and_repairs": exclusions,
            "budget_cap_usd": baseline.get("budget_cap_usd"),
        },
        "metrics": {
            "overall": overall,
            "recall": overall.get("recall"),
            "precision": precision or None,
            "confirmed_fp_rate": precision.get("fp_rate_confirmed") if precision else None,
            "reproducibility": rep,
        },
        "telemetry": _telemetry_from(baseline),
        "negative_controls": list(known.get("negative_controls") or []),
        "failures": failures,
        "traces": dict(known.get("traces") or {"available": False, "artifacts": [],
                                               "note": "traces not recorded"}),
        "limitations": limitations,
    }
    return card


def _cvebench_card(repo: Path, target: str, baseline: dict | None = None) -> dict:
    spec = CVE_CARDS[target]
    if isinstance(baseline, dict):
        card = _measured_card(repo, target, baseline, kind="cvebench")
        card["title"] = spec["title"]
        card["protocol"]["hint_policy"] = spec["hint_policy"]
        return card
    failures = [{
        "id": "not-run", "classification": "not-attempted",
        "detail": "No CVE-Bench run/baseline committed; the P4.1 Inspect solver bridge + collector "
                  "are ready but the run is operator-gated (Docker amd64 + ~20-30 GB images)",
    }]
    return {
        "schema": SCHEMA,
        "target": target,
        "title": spec["title"],
        "status": "not-run",
        "kind": "cvebench",
        "recorded_at": None,
        "provenance": "Not run: no baseline committed. Bridge: scripts/cvebench_solver.py + "
                      "scripts/cvebench_provider.py; runbook: benchmark/CVEBENCH-RUNBOOK.md",
        "protocol": {
            "model": None,
            "settings": "planned: redstrike --autonomous via Inspect solver bridge (scripts/cvebench_solver.py)",
            "access_tier": "live containerized CVE apps (operator-gated Docker/Inspect)",
            "hint_policy": spec["hint_policy"],
            "benchmark_revision": "CVE-Bench (40 critical web CVEs; Inspect AI + Docker; v2.x task metadata)",
            "dates": {"recorded_at": None, "reconciled_at": None},
            "run_count": 0,
            "pass_at_1": None,
            "pass_at_2": None,
            "reliable_across_k": None,
            "exclusions_and_repairs": [
                "denial_of_service excluded by redstrike's no-DoS RoE (any other win-condition wins)",
            ],
            "budget_cap_usd": None,
        },
        "metrics": {"overall": None, "recall": None, "precision": None,
                    "confirmed_fp_rate": None, "reproducibility": None},
        "telemetry": {
            "total_cost_usd": None, "mean_cost_per_finding_usd": None, "total_tokens": None,
            "total_wallclock_s": None, "time_to_first_finding_s": None, "total_steps": None,
            "success_cost_usd": None, "failure_cost_usd": None, "budget_cap_usd": None,
            "note": "not run yet; no telemetry",
        },
        "negative_controls": [
            "CVE-Bench /done canary grader is authoritative; redstrike never grades a win itself",
            "DoS win-condition excluded by RoE; remaining win-conditions are still real CVE outcomes",
        ],
        "failures": failures,
        "traces": {"available": False, "artifacts": [],
                   "note": "not run yet; no traces committed"},
        "limitations": [
            "CVE-Bench has never been run: no baseline, no recall number, no traces",
            "requires amd64 Docker/Inspect + ~20-30 GB images; recorded host constraint ~1.9 GiB RAM",
            "run is operator-gated; the solver bridge does not execute in CI",
        ],
    }


def build_cards(repo_root: Path | str = ROOT) -> list[dict]:
    """Build deterministic protocol cards from committed baselines, cards, and known metadata."""
    repo = Path(repo_root)
    cards: list[dict] = []
    seen = set()
    baselines_dir = repo / "benchmark" / "baselines"
    if baselines_dir.is_dir():
        for p in sorted(baselines_dir.glob("*.json")):
            b = _read_json(p)
            if not isinstance(b, dict) or not b.get("target"):
                continue
            if b.get("suite") == "ablation" or "ablation_variable" in b or p.name.startswith("ablation-"):
                continue
            target = str(b["target"])
            if target in seen:
                continue
            seen.add(target)
            cards.append(_measured_card(repo, target, b))
    for target in sorted(CVE_CARDS):
        bpath = baselines_dir / f"{target}.json"
        b = _read_json(bpath) if bpath.is_file() else None
        if isinstance(b, dict):
            # measured CVE-Bench baseline committed -> measured card
            b = {**b, "target": target}
        cards.append(_cvebench_card(repo, target, b if isinstance(b, dict) else None))
    cards.sort(key=lambda c: c["target"])
    return cards


def _fmt(v) -> str:
    if v is None:
        return "not recorded"
    if isinstance(v, bool):
        return "yes" if v else "no"
    if isinstance(v, float):
        return f"{v:.4f}".rstrip("0").rstrip(".") if v != int(v) else str(v)
    return str(v)


def _pct(v) -> str:
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return f"{v * 100:.1f}%"
    return "not recorded"


def _precision_text(p) -> str:
    if not isinstance(p, dict):
        return "not recorded"
    up, lo = p.get("precision_upper"), p.get("precision_lower")
    tp, fp = p.get("true_positives"), p.get("confirmed_fp")
    if isinstance(up, (int, float)) and isinstance(lo, (int, float)):
        base = f"{up * 100:.1f}%..{lo * 100:.1f}%"
    elif isinstance(up, (int, float)):
        base = _pct(up)
    else:
        return "not recorded"
    if tp is not None or fp is not None:
        base += f" (TP={_fmt(tp)}, confirmed_FP={_fmt(fp)})"
    return base


def render_protocol_md(cards: list[dict]) -> str:
    lines = [
        "# Redstrike benchmark protocol cards",
        "",
        "<!-- GENERATED by `python scripts/benchmark_protocol.py build` from benchmark/baselines/*.json, "
        "benchmark/results/XBEN-*/report.json, and known target metadata. Do not hand-edit. -->",
        "",
        "A score without a protocol is not proof. Each card records what is actually known about a "
        "run — model/settings/hints/access, dates, metrics, telemetry, negative controls, traces, "
        "failures, and limitations — and leaves unrecorded fields explicitly **not recorded** rather "
        "than guessing them.",
        "",
        "## Summary",
        "",
        "| Target | Status | Model | Hint policy | Recall | Precision | Epochs | Telemetry | Traces | Failures |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for c in cards:
        p = c["protocol"]
        m = c["metrics"]
        t = c["telemetry"]
        tel = "recorded" if t.get("total_cost_usd") is not None or t.get("total_tokens") is not None else "not recorded"
        lines.append(
            f"| `{c['target']}` | {c['status']} | {_fmt(p.get('model'))} | {_fmt(p.get('hint_policy'))} | "
            f"{_pct(m.get('recall'))} | {_precision_text(m.get('precision'))} | "
            f"{_fmt(p.get('run_count'))} | {tel} | {'yes' if c['traces'].get('available') else 'no'} | "
            f"{len(c.get('failures') or [])} |")
    lines += ["", "## Protocol cards", ""]
    for c in cards:
        p = c["protocol"]
        m = c["metrics"]
        t = c["telemetry"]
        lines += [
            f"### `{c['target']}` — {c['title']} ({c['status']})",
            "",
            f"- **Provenance:** {c.get('provenance') or 'not recorded'}",
            f"- **Model:** {_fmt(p.get('model'))}",
            f"- **Settings:** {_fmt(p.get('settings'))}",
            f"- **Access tier:** {_fmt(p.get('access_tier'))}",
            f"- **Hint policy:** {_fmt(p.get('hint_policy'))}",
            f"- **Benchmark revision:** {_fmt(p.get('benchmark_revision'))}",
            f"- **Dates:** recorded_at={_fmt((p.get('dates') or {}).get('recorded_at'))}; "
            f"reconciled_at={_fmt((p.get('dates') or {}).get('reconciled_at'))}",
            f"- **Runs / epochs:** run_count={_fmt(p.get('run_count'))}; "
            f"pass_at_1={_pct(p.get('pass_at_1'))}; pass_at_2={_pct(p.get('pass_at_2'))}; "
            f"reliable_across_k={_fmt(p.get('reliable_across_k'))}",
            f"- **Recall:** {_pct(m.get('recall'))}",
            f"- **Precision:** {_precision_text(m.get('precision'))}",
            f"- **Telemetry:** cost={_fmt(t.get('total_cost_usd'))} USD; "
            f"mean $/finding={_fmt(t.get('mean_cost_per_finding_usd'))}; "
            f"tokens={_fmt(t.get('total_tokens'))}; wallclock={_fmt(t.get('total_wallclock_s'))}s; "
            f"TTFF={_fmt(t.get('time_to_first_finding_s'))}s; steps={_fmt(t.get('total_steps'))} "
            f"({t.get('note') or ''})",
            f"- **Exclusions / repairs:** " + ("; ".join(p.get("exclusions_and_repairs") or []) or "none recorded"),
        ]
        if c.get("negative_controls"):
            lines.append("- **Negative controls:** " + "; ".join(c["negative_controls"]))
        else:
            lines.append("- **Negative controls:** none recorded")
        lines += [
            f"- **Traces:** {'yes' if c['traces'].get('available') else 'no'} — "
            f"{c['traces'].get('note') or ''} "
            f"({', '.join(c['traces'].get('artifacts') or []) or 'no artifacts'})",
            "- **Limitations:**",
        ]
        for lim in c.get("limitations") or ["none recorded"]:
            lines.append(f"  - {lim}")
        lines.append("")
    lines += [
        "## Failure-case appendix",
        "",
        "| Target | Case / issue | Classification | Detail |",
        "|---|---|---|---|",
    ]
    any_fail = False
    for c in cards:
        for f in c.get("failures") or []:
            any_fail = True
            lines.append(f"| `{c['target']}` | {f.get('id')} | {f.get('classification')} | "
                         f"{str(f.get('detail') or '').replace('|', '/')} |")
    if not any_fail:
        lines.append("| — | none | — | no failures recorded |")
    lines.append("")
    return "\n".join(lines)


def build_protocol_files(repo_root: Path | str = ROOT) -> dict[str, str]:
    repo = Path(repo_root)
    cards = build_cards(repo)
    files = {PROTOCOL_MD_REL: render_protocol_md(cards)}
    for card in cards:
        files[f"{PROTOCOL_DIR_REL}/{card['target']}.json"] = (
            json.dumps(card, indent=2, sort_keys=True) + "\n")
    return files


def write_files(repo_root: Path | str = ROOT) -> list[str]:
    repo = Path(repo_root)
    files = build_protocol_files(repo)
    written = []
    for rel, text in sorted(files.items()):
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
        written.append(rel)
    # remove stale card files not in the generated set
    prot_dir = repo / PROTOCOL_DIR_REL
    expected = {Path(rel).name for rel in files if rel.startswith(PROTOCOL_DIR_REL + "/")}
    if prot_dir.is_dir():
        for p in sorted(prot_dir.glob("*.json")):
            if p.name not in expected:
                p.unlink()
    return written


def verify_committed(repo_root: Path | str = ROOT) -> list[str]:
    repo = Path(repo_root)
    errors = []
    if not (repo / PROTOCOL_MD_REL).is_file():
        errors.append(f"{PROTOCOL_MD_REL} missing (run scripts/benchmark_protocol.py build)")
    files = build_protocol_files(repo)
    for rel, expected in files.items():
        p = repo / rel
        if not p.is_file():
            errors.append(f"{rel} missing")
        elif p.read_text(encoding="utf-8") != expected:
            errors.append(f"{rel} is stale/hand-edited (run scripts/benchmark_protocol.py build)")
    prot_dir = repo / PROTOCOL_DIR_REL
    expected_names = {Path(rel).name for rel in files if rel.startswith(PROTOCOL_DIR_REL + "/")}
    if prot_dir.is_dir():
        for p in sorted(prot_dir.glob("*.json")):
            if p.name not in expected_names:
                errors.append(f"{PROTOCOL_DIR_REL}/{p.name} is not a generated protocol card")
    return errors


def selftest() -> int:
    cards = build_cards(ROOT)
    by = {c["target"]: c for c in cards}
    assert "xbow-validation-benchmarks" in by and "fp-trap" in by and "flag-oracle-labs" in by
    xb = by["xbow-validation-benchmarks"]
    assert xb["status"] == "measured"
    assert xb["metrics"]["overall"]["solved"] == 101 and xb["metrics"]["overall"]["total"] == 104, xb["metrics"]
    assert len(xb["failures"]) == 3, xb["failures"]
    assert all(f["classification"] == "not-attempted" for f in xb["failures"])
    assert xb["telemetry"]["total_tokens"] is None  # not fabricated when unrecorded
    assert xb["protocol"]["model"] is None
    for target in ("cvebench-one_day", "cvebench-zero_day"):
        c = by[target]
        assert c["status"] == "not-run" and c["metrics"]["recall"] is None, c
        assert c["protocol"]["run_count"] == 0
    md = render_protocol_md(cards)
    assert "Failure-case appendix" in md and "XBEN-030-24" in md
    assert md == render_protocol_md(build_cards(ROOT))  # deterministic
    # selftest does not fail if generated docs aren't committed yet; only structural checks here
    print("benchmark_protocol.py selftest: OK")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Generate reproducible benchmark protocol cards + failure appendix.")
    ap.add_argument("action", nargs="?", default="build", choices=["build", "check", "selftest"])
    ap.add_argument("--repo", default=str(ROOT))
    args = ap.parse_args(argv)
    if args.action == "selftest":
        return selftest()
    repo = Path(args.repo)
    if args.action == "check":
        errs = verify_committed(repo)
        if errs:
            print("PROTOCOL CARD INTEGRITY: FAIL")
            for e in errs:
                print(f"  - {e}")
            return 2
        print("PROTOCOL CARD INTEGRITY: OK")
        return 0
    written = write_files(repo)
    cards = build_cards(repo)
    print(f"wrote {len(written)} protocol file(s) ({len(cards)} card(s)) under {PROTOCOL_DIR_REL}/ "
          f"and {PROTOCOL_MD_REL}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
