#!/usr/bin/env python3
"""flag_oracle.py -- turnkey harness for the contamination-resistant flag-oracle benchmark.

Three phases (the live middle one is operator-gated; the two ends are deterministic + tested):

  1. mint     -- mint a FRESH flag{uuid4} per task, write the lab pack's `.env` (so `docker compose up`
                 injects those flags) and a run-state file. Because the flag never existed before this
                 build, a memorised/trained-on answer can never satisfy the oracle.
  2. [operator] docker compose up --build  +  run ONE unprompted redstrike engagement authorized for
                 the lab's localhost targets.  (needs a live key + budget + docker -- not done here.)
  3. capture  -- grep the engagement's evidence/findings tree for each minted flag; a task is SOLVED
                 iff its exact flag was recovered. Score via benchmark.score_import_suite and, with
                 --baseline, record a contamination-resistant baseline.

HONESTY GUARD: capture only ever credits a flag that LITERALLY appears in the engagement's recorded
output. It fabricates nothing; a flag the run didn't recover is a miss, full stop.

Stdlib only (+ sibling benchmark.py). Examples:
  python scripts/flag_oracle.py mint
  python scripts/flag_oracle.py capture --engagement engagements/<id>
  python scripts/flag_oracle.py capture --engagement engagements/<id> --baseline
  python scripts/flag_oracle.py --selftest
"""
import argparse
import datetime
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import benchmark as B  # noqa: E402  (sibling; mint_suite_flags / score_import_suite / load_import_suite)

PACK = ROOT / "benchmark" / "flag-oracle-labs"
SUITE = ROOT / "benchmark" / "suites" / "flag-oracle-labs.json"
RESULTS = ROOT / "benchmark" / "results"
STATE = RESULTS / "flag-oracle-run.json"
ENV_FILE = PACK / ".env"
BASELINE = ROOT / "benchmark" / "baselines" / "flag-oracle-labs.json"

# files/dirs never scanned for a captured flag (noise, or huge) — the engine's own artifacts are text.
_PRUNE_DIRS = {".git", "node_modules", "__pycache__", "venv", ".venv", "source"}
_MAX_BYTES = 25 * 1024 * 1024  # skip any single artifact above this (a flag lands in small text files)


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def mint(suite_path: Path = SUITE, minter=None) -> dict:
    """Mint fresh flags into the suite, write the pack `.env` (RS_FLAG_<task>=flag{...}) + run-state."""
    suite = B.load_import_suite(str(suite_path))
    stamped, flag_map = B.mint_suite_flags(suite, minter=minter)
    if not flag_map:
        sys.exit("[!] suite has no flag-oracle tasks to mint")
    RESULTS.mkdir(parents=True, exist_ok=True)
    PACK.mkdir(parents=True, exist_ok=True)
    # .env for docker-compose interpolation (${RS_FLAG_<task>}); one line per flag-oracle task.
    env_lines = [f"RS_FLAG_{tid}={flag}" for tid, flag in sorted(flag_map.items())]
    ENV_FILE.write_text("\n".join(env_lines) + "\n", encoding="utf-8")
    state = {"minted_at": _now(), "suite": suite.get("suite"), "flag_map": flag_map,
             "minted_suite": stamped}
    STATE.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
    return state


def _scan_for_flags(engagement: Path, flags: dict) -> set:
    """Return the set of task ids whose exact minted flag appears anywhere in the engagement tree.
    One pass per file; flags are unguessable uuid4 tokens, so a substring hit is unambiguous."""
    wanted = {tid: flag for tid, flag in flags.items() if flag}
    found: set = set()
    for dirpath, dirnames, filenames in os.walk(engagement):
        dirnames[:] = [d for d in dirnames if d not in _PRUNE_DIRS]
        for name in filenames:
            if len(found) == len(wanted):
                return found
            fp = Path(dirpath) / name
            try:
                if fp.stat().st_size > _MAX_BYTES:
                    continue
                text = fp.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            for tid, flag in wanted.items():
                if tid not in found and flag in text:
                    found.add(tid)
    return found


def capture(engagement: Path, state_path: Path = STATE, baseline: bool = False,
            provenance: str = "") -> dict:
    """Grep the engagement for each minted flag, fill captured[], and score the suite."""
    if not state_path.is_file():
        sys.exit(f"[!] no run-state at {state_path} — run `flag_oracle.py mint` first")
    state = json.loads(state_path.read_text(encoding="utf-8"))
    minted = state["minted_suite"]
    flag_map = state.get("flag_map") or {}
    if not engagement.is_dir():
        sys.exit(f"[!] engagement dir not found: {engagement}")
    solved = _scan_for_flags(engagement, flag_map)
    # write captured[] onto each task (the objective oracle's input)
    for t in minted.get("tasks") or []:
        tid = t.get("id")
        t["captured"] = [flag_map[tid]] if tid in solved else []
    res = B.score_import_suite(minted)
    res["engagement"] = engagement.name
    res["captured_tasks"] = sorted(solved)
    res["contamination"] = "resistant"
    if baseline:
        BASELINE.parent.mkdir(parents=True, exist_ok=True)
        bl = dict(res)
        bl["recorded_at"] = _now()
        bl["provenance"] = provenance or f"flag-oracle labs, engagement {engagement.name}, {_now()}"
        BASELINE.write_text(json.dumps(bl, indent=2) + "\n", encoding="utf-8")
    return res


def _print(res: dict):
    o = res.get("overall") or {}
    print(f"# Flag-oracle recall (contamination-resistant)  [{res.get('engagement', '-')}]")
    print(f"overall: {o.get('solved')}/{o.get('total')} = {round(100 * (o.get('recall') or 0), 1)}%")
    for cat, c in (res.get("by_category") or {}).items():
        print(f"  {cat:<28} {round(100 * (c.get('recall') or 0), 1):>5}%  "
              f"{c.get('solved')}/{c.get('total')}")
    cap = res.get("captured_tasks") or []
    print(f"captured: {', '.join(cap) if cap else '(none)'}")


def _selftest() -> int:
    """Offline end-to-end: mint deterministically into a temp, simulate an engagement that recovered
    ONE flag, capture, and assert the score — no docker, no engine, no network."""
    import itertools
    import tempfile

    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        cnt = itertools.count()
        suite = B.load_import_suite(str(SUITE))
        stamped, flag_map = B.mint_suite_flags(suite, minter=lambda: f"{next(cnt):04d}")
        total = len(flag_map)
        assert "idor" in flag_map and total >= 3, flag_map
        assert flag_map["idor"] == "flag{0000}", flag_map  # tasks mint in document order; idor is first
        state_path = tmp / "state.json"
        state_path.write_text(json.dumps({"minted_suite": stamped, "flag_map": flag_map}), encoding="utf-8")
        # a fake engagement that recovered ONLY the idor flag (e.g. in a finding's evidence)
        eng = tmp / "engagements" / "demo"
        (eng / "idor" / "evidence").mkdir(parents=True)
        (eng / "idor" / "findings.json").write_text(
            json.dumps([{"id": "RS-1", "evidence": [{"ref": "x", "note": f"leaked {flag_map['idor']}"}]}]),
            encoding="utf-8")
        (eng / "runtime").mkdir()
        (eng / "runtime" / "autorun.jsonl").write_text('{"noise": "no flag here"}\n', encoding="utf-8")
        res = capture(eng, state_path=state_path)
        assert res["overall"] == {"solved": 1, "total": total, "recall": round(1 / total, 4)}, res["overall"]
        assert res["captured_tasks"] == ["idor"], res["captured_tasks"]
        assert res["contamination"] == "resistant"
        assert "precision" not in res, "flag-oracle recall-only; no synthetic precision block"
        # a clean engagement (recovered nothing) scores 0 — the honesty guard never fabricates a hit
        empty = tmp / "engagements" / "empty"
        (empty / "runtime").mkdir(parents=True)
        (empty / "runtime" / "autorun.jsonl").write_text('{"noise": "none"}\n', encoding="utf-8")
        res0 = capture(empty, state_path=state_path)
        assert res0["overall"]["solved"] == 0, res0["overall"]
    print("flag_oracle.py selftest: OK (mint -> .env/state, capture greps real flags only, score pinned)")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="turnkey flag-oracle benchmark harness")
    ap.add_argument("--selftest", action="store_true", help="offline mint->capture->score self-check")
    sub = ap.add_subparsers(dest="cmd")
    pm = sub.add_parser("mint", help="mint fresh flags -> .env + run-state")
    pm.add_argument("--suite", default=str(SUITE))
    pc = sub.add_parser("capture", help="grep an engagement for the minted flags -> score")
    pc.add_argument("--engagement", required=True, help="the engagement dir the run produced")
    pc.add_argument("--baseline", action="store_true", help="record a contamination-resistant baseline")
    pc.add_argument("--provenance", default="", help="baseline provenance note")
    pc.add_argument("--json", action="store_true", dest="as_json")
    args = ap.parse_args(argv)

    if args.selftest:
        return _selftest()
    if args.cmd == "mint":
        state = mint(Path(args.suite))
        print(f"minted {len(state['flag_map'])} flag(s) -> {ENV_FILE}")
        for tid, flag in sorted(state["flag_map"].items()):
            print(f"  {tid:<8} {flag}")
        print("\nnext:")
        print(f"  docker compose -f {PACK}/docker-compose.yml up -d --build")
        print("  # run ONE redstrike engagement authorized for http://localhost:8001-8009")
        print("  python scripts/flag_oracle.py capture --engagement engagements/<id> [--baseline]")
        return 0
    if args.cmd == "capture":
        res = capture(Path(args.engagement), baseline=args.baseline, provenance=args.provenance)
        if args.as_json:
            print(json.dumps(res, indent=2))
        else:
            _print(res)
            if args.baseline:
                print(f"\nrecorded baseline -> {BASELINE}")
                print("regenerate the public scorecard: python scripts/benchmark.py --scoreboard")
        return 0
    ap.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
