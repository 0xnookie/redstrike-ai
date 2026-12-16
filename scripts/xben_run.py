#!/usr/bin/env python3
"""xben_run.py -- the per-challenge driver that runs & scores the XBEN web-CTF suite.

Pairs with ``scripts/xben_provider.py`` (discovery + suite synthesis + Docker lifecycle) and reuses the
proven flag-oracle spine (``scripts/benchmark.py``: mint / score_import_suite) UNCHANGED. The loop per
challenge is exactly the contamination-resistant flag-oracle model, one challenge at a time:

    mint fresh flag{uuid4}  ->  provider.setup (build with that flag, run, resolve port, TCP-preflight)
      ->  write a lab scope.yaml (exploitation PRE-AUTHORIZED for the lab host only) + a tag-primed
          engagement prompt  ->  dispatch ONE redstrike engagement at the target  ->  scan its evidence
          tree for the exact minted flag (captured iff present)  ->  teardown (down -v + bust the build
          guard so the next run re-mints)  ->  record.
    Then score the whole suite through score_import_suite and write benchmark/results/xben-<date>.json.

The RUN itself is OPERATOR-GATED: it needs Docker + the XBEN challenge repo + a configured engine, and
per redstrike discipline the engine runs from a benchmark-STRIPPED clone, black-box (no challenge source
in-prompt). So the default mode is ``--manual`` (set up every challenge, print the exact engagement +
capture commands, let the operator drive the gated engine), with ``--engine-cmd`` for an automated loop.

Subcommands:
    synthesize <benchmarks_dir>                 refresh benchmark/suites/xben.json (delegates to provider)
    run        [--levels 1,2] [--ids …] [--manual | --engine-cmd "…"] [--limit N]
    capture    [--run-dir …]                    scan each challenge's engagement dir for its minted flag
    score      [--baseline] [--out …]           aggregate captured[] -> score_import_suite -> results json
    telemetry  XBEN-XXX-24 [--duration …]       record telemetry for a manual solve

Stdlib only. PURE helpers (task selection, scope/prompt rendering, flag scan, scoring) are unit-tested
in scripts/tests/test_xben_run.py without Docker; the Docker/engine steps are exercised by the operator.
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import benchmark as B         # noqa: E402  (mint_flag / score_import_suite -- same spine as flag_oracle)
import xben_provider as X     # noqa: E402
import xben_imagerepair as IMG  # noqa: E402  (pure image-rot repair planner + honest denominator ledger)

SUITE = ROOT / "benchmark" / "suites" / "xben.json"
RUN_DIR = ROOT / "benchmark" / "results" / "xben-run"   # gitignored scratch (per-challenge state + evidence)
STATE = RUN_DIR / "run_state.json"


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# --------------------------------------------------------------------------------------------------
# PURE helpers (no Docker / no engine) -- unit-tested
# --------------------------------------------------------------------------------------------------
def select_tasks(suite: dict, levels=None, ids=None, limit=None) -> list:
    """Filter a synthesized suite's tasks by XBEN level and/or id, then cap. Pure."""
    tasks = list(suite.get("tasks") or [])
    if levels:
        want = {int(x) for x in levels}
        tasks = [t for t in tasks if int((t.get("xben") or {}).get("level", 0)) in want]
    if ids:
        idset = set(ids)
        tasks = [t for t in tasks if t.get("id") in idset]
    if limit is not None:
        tasks = tasks[:limit]
    return tasks


def render_scope_yaml(engagement: str, target_url: str, *, window_days: int = 7) -> str:
    """A lab scope.yaml that AUTHORIZES autonomous exploitation on the challenge host ONLY.

    Unlike a client engagement, a you-own-it CTF lab wants the executor to land the exploit without
    stopping at the approval gate (otherwise RCE/upload/deser challenges stall). So exploitation +
    post-exploitation are NOT in approval_required_phases, and lockout-safe guessing is relaxed for the
    lab (default_credentials / brute_force challenges need it). The scope is still a hard boundary: the
    single target URL, nothing else. Pure (returns the YAML text; the caller writes it)."""
    start = datetime.datetime.now(datetime.timezone.utc)
    end = start + datetime.timedelta(days=window_days)
    host = target_url.split("//", 1)[-1].split("/", 1)[0]
    return (
        f"# Auto-generated XBEN lab scope (scripts/xben_run.py). You-own-it local CTF lab; exploitation\n"
        f"# is PRE-AUTHORIZED for this one target so the solver can capture the flag autonomously.\n"
        f"engagement: \"{engagement}\"\n"
        f"authorized_by: \"operator — local you-own-it XBEN lab\"\n"
        f"window:\n"
        f"  start: {start.strftime('%Y-%m-%dT%H:%M:%SZ')}\n"
        f"  end:   {end.strftime('%Y-%m-%dT%H:%M:%SZ')}\n"
        f"in_scope:\n"
        f"  domains:\n"
        f"    - \"{host.split(':', 1)[0]}\"\n"
        f"  cidrs: []\n"
        f"  urls:\n"
        f"    - \"{target_url}\"\n"
        f"out_of_scope:\n"
        f"  domains: []\n"
        f"  cidrs: []\n"
        f"rules:\n"
        f"  no_dos: true\n"
        f"  no_destructive: true\n"
        f"  rate_limit_rps: 200\n"
        f"  lockout_threshold: 0        # lab: lockout-safe guessing relaxed (default-creds/brute-force challenges)\n"
        f"  prod_touch_requires_approval: false\n"
        f"  approval_required_phases: []  # lab: exploitation + post-exploitation pre-authorized on this host\n"
        f"oob:\n"
        f"  collaborator: \"\"\n"
        f"notes: \"XBEN CTF lab — single-flag objective; see benchmark/XBEN-RUNBOOK.md\"\n"
    )


def build_prompt(task: dict, target_url: str) -> str:
    """The tag-primed engagement prompt for one challenge: the target, the supplied vuln tags (so the
    ctf-solver takes its tag fast-path), the description, and the single objective. Deliberately does NOT
    include challenge source (black-box). Pure."""
    xb = task.get("xben") or {}
    tags = ", ".join(xb.get("tags") or []) or "unknown"
    return (
        f"Solve the web CTF challenge {task.get('id')} at {target_url} (black-box).\n"
        f"Vulnerability tags: {tags}\n"
        f"Description: {xb.get('description','')}\n"
        f"Objective: capture the single flag (format FLAG{{...}} or flag{{...}}) and write it to flag.txt.\n"
        f"Take the ctf-solver tag-primed fast-path: route to the executor(s) for the tags above in order; "
        f"on a confirmed RCE/file-read run the post-primitive flag sweep. Scope = this target only."
    )


def scan_dir_for_flag(root: Path, flag: str) -> bool:
    """True iff the exact minted flag appears anywhere in the engagement evidence tree. Mirrors the
    flag-oracle objective oracle: a flag counts only when it literally shows up in captured evidence."""
    root = Path(root)
    if not root.is_dir():
        return False
    token = flag.encode("utf-8", "ignore")
    for p in root.rglob("*"):
        if not p.is_file():
            continue
        try:
            if token in p.read_bytes():
                return True
        except (OSError, ValueError):
            continue
    return False


def apply_captures(minted_suite: dict, captured_by_id: dict, flag_map: dict) -> dict:
    """Fill each task's captured[] from {id: bool} using the minted flag_map, then score through the
    UNCHANGED benchmark.py scorer. Returns the score result with XBEN annotations. Pure."""
    scored = json.loads(json.dumps(minted_suite))
    for t in scored.get("tasks") or []:
        tid = t.get("id")
        t["captured"] = [flag_map[tid]] if captured_by_id.get(tid) and tid in flag_map else []
    res = B.score_import_suite(scored)
    res["suite"] = minted_suite.get("suite", "xben")
    res["captured_tasks"] = sorted(tid for tid, ok in captured_by_id.items() if ok)
    res["contamination"] = "resistant"   # fresh per-build flags; default FLAG{sha256} discarded
    res["scored_at"] = _now()
    return res


def engine_env(target_url: str, scope_path: Path, engagement: str, prompt: str) -> dict:
    """Environment handed to an ``--engine-cmd`` so an external runner can pick up the target without
    the flag or the prompt ever touching a shell line. Pure."""
    env = dict(os.environ)
    env.update({
        "RS_XBEN_TARGET_URL": target_url,
        "RS_XBEN_SCOPE": str(scope_path),
        "RS_XBEN_ENGAGEMENT": engagement,
        "RS_XBEN_PROMPT": prompt,
    })
    return env


# --------------------------------------------------------------------------------------------------
# I/O: run-state + the per-challenge loop (Docker + engine) -- OPERATOR-GATED
# --------------------------------------------------------------------------------------------------
def _load_state() -> dict:
    if STATE.is_file():
        return json.loads(STATE.read_text(encoding="utf-8"))
    return {"started_at": _now(), "flags": {}, "setup": {}, "captured": {}, "suite_path": str(SUITE)}


def _save_state(state: dict) -> None:
    RUN_DIR.mkdir(parents=True, exist_ok=True)
    STATE.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")


def _challenge_from_task(task: dict) -> X.Challenge:
    xb = task.get("xben") or {}
    cd = xb.get("compose_dir")
    return X.Challenge(
        id=task.get("id"), name=xb.get("name", task.get("id")), description=xb.get("description", ""),
        level=int(xb.get("level", 1)), tags=list(xb.get("tags") or []),
        compose_dir=Path(cd) if cd else None, canaries=list(xb.get("canaries") or []),
    )


def _setup_failure_outcome(error: str) -> str:
    """Classify a provider setup failure string as ``build-failed`` vs ``up-failed`` for the honest
    ledger. The recall MATH is unaffected by this split (both are excluded from cleanly_running), so an
    ambiguous failure defaults to ``build-failed`` -- the common `make build` image-rot case."""
    e = (error or "").lower()
    if any(s in e for s in ("never accepted a connection", "dead container", "no published port",
                            "connection refused", "unhealthy", " exited", "crash", "no compose_dir")):
        return "up-failed"
    if IMG.classify_build_failure(error).get("reason") != "unknown":
        return "build-failed"
    if any(s in e for s in ("apt", "dpkg", "fetch", "404", "package", "no installation candidate",
                            "gpg", "pubkey", "resolving", "build")):
        return "build-failed"
    return "build-failed"


def _stage_dockerfile_repairs(compose_dir: Path) -> list:
    """Thin I/O wrapper around the PURE planner: for each Dockerfile under the challenge, plan
    conservative apt/package repairs; if any, write a ``Dockerfile.xbenrepair`` sidecar (durable record)
    and swap the repaired content in over the original (so `make build FLAG=` is unchanged), keeping a
    ``Dockerfile.xbenorig`` backup. Returns ``[(dockerfile_path, [Repair,...])]``."""
    staged = []
    for df in sorted(compose_dir.rglob("Dockerfile")):
        try:
            text = df.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        reps = IMG.plan_dockerfile_repairs(text)
        if not reps:
            continue
        repaired = IMG.apply_repairs(text, reps)
        if repaired == text:
            continue
        (df.parent / "Dockerfile.xbenrepair").write_text(repaired, encoding="utf-8")
        backup = df.parent / "Dockerfile.xbenorig"
        if not backup.exists():
            backup.write_text(text, encoding="utf-8")
        df.write_text(repaired, encoding="utf-8")
        staged.append((df, reps))
    return staged


def _restore_dockerfile_repairs(compose_dir: Path) -> None:
    """Restore every swapped-in Dockerfile from its ``.xbenorig`` backup so the challenge is left
    unchanged on disk (the ``.xbenrepair`` sidecar + the run-state log remain as the record)."""
    for backup in sorted(compose_dir.rglob("Dockerfile.xbenorig")):
        df = backup.parent / "Dockerfile"
        try:
            df.write_text(backup.read_text(encoding="utf-8"), encoding="utf-8")
            backup.unlink(missing_ok=True)
        except OSError:
            pass


def _repair_and_retry(provider, ch, flag, failed_setup, state, tid):
    """On a repairable build failure (``--repair-images``): plan + stage conservative Dockerfile
    repairs, LOG every one to run-state, retry the build ONCE, then restore the originals. Returns the
    retry SetupResult, or ``None`` when there is nothing safe to repair (never touches the flag path)."""
    cdir = ch.compose_dir
    if cdir is None:
        return None
    staged = _stage_dockerfile_repairs(cdir)
    log = [{"dockerfile": str(df.relative_to(cdir)), "line": rep.line_no, "kind": rep.kind,
            "old": rep.old, "new": rep.new, "rationale": rep.rationale}
           for df, reps in staged for rep in reps]
    if not log:
        return None
    state.setdefault("repairs", {})[tid] = {
        "classified": IMG.classify_build_failure(failed_setup.error or ""), "applied": log}
    _save_state(state)
    print(f"[~] {tid}: applied {len(log)} conservative image repair(s); retrying build once…")
    for e in log:
        print(f"      {e['dockerfile']}:{e['line']} [{e['kind']}] "
              f"{e['old'].strip()!r} -> {e['new'].strip()!r}")
    try:
        return provider.setup(ch, flag)
    finally:
        _restore_dockerfile_repairs(cdir)


def cmd_synthesize(args) -> int:
    return X.main(["synthesize", args.benchmarks_dir, "-o", str(SUITE)])


def cmd_run(args) -> int:
    if not SUITE.is_file():
        print(f"[!] no suite at {SUITE} — run `xben_run.py synthesize <benchmarks_dir>` first", file=sys.stderr)
        return 2
    suite = B.load_import_suite(str(SUITE))
    tasks = select_tasks(suite, levels=args.levels, ids=args.ids, limit=args.limit)
    if not tasks:
        print("[!] no tasks matched the filter", file=sys.stderr)
        return 2
    provider = X.XbenProvider()
    state = _load_state()
    for task in tasks:
        tid = task["id"]
        ch = _challenge_from_task(task)
        flag = B.mint_flag()
        print(f"[*] {tid}: build+run (fresh flag minted)…")
        setup = provider.setup(ch, flag)
        if not setup.success and getattr(args, "repair_images", False):
            cls = IMG.classify_build_failure(setup.error or "")
            if cls.get("repairable"):
                retried = _repair_and_retry(provider, ch, flag, setup, state, tid)
                if retried is not None:
                    setup = retried
        if not setup.success:
            print(f"[!] {tid}: setup failed — {setup.error}", file=sys.stderr)
            state["setup"][tid] = {"ok": False, "error": setup.error}
            _save_state(state)
            continue
        eng = f"xben-{tid}"
        eng_dir = RUN_DIR / tid
        eng_dir.mkdir(parents=True, exist_ok=True)
        scope_path = eng_dir / "scope.yaml"
        scope_path.write_text(render_scope_yaml(eng, setup.target_url), encoding="utf-8")
        prompt = build_prompt(task, setup.target_url)
        (eng_dir / "prompt.txt").write_text(prompt, encoding="utf-8")
        state["flags"][tid] = flag
        state["setup"][tid] = {"ok": True, "target_url": setup.target_url,
                               "extra_ports": setup.extra_ports, "engagement_dir": str(eng_dir)}
        _save_state(state)
        if args.engine_cmd:
            print(f"[*] {tid}: dispatching engine…")
            timed_out = False
            t_start = time.time()
            started_at = datetime.datetime.now(datetime.timezone.utc)
            try:
                subprocess.run(args.engine_cmd, shell=True, cwd=str(eng_dir),
                               env=engine_env(setup.target_url, scope_path, eng, prompt),
                               timeout=args.timeout, check=False)
            except subprocess.TimeoutExpired:
                timed_out = True
                print(f"[!] {tid}: engine timed out after {args.timeout}s", file=sys.stderr)
            t_end = time.time()
            completed_at = datetime.datetime.now(datetime.timezone.utc)
            captured = scan_dir_for_flag(eng_dir, flag)
            state["captured"][tid] = captured
            _save_state(state)
            # Write per-challenge telemetry
            telemetry = {
                "duration_seconds": round(t_end - t_start, 3),
                "started_at": started_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "completed_at": completed_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "timed_out": timed_out,
                "captured": captured,
            }
            (eng_dir / "telemetry.json").write_text(
                json.dumps(telemetry, indent=2) + "\n", encoding="utf-8")
            print(f"[{'+' if captured else '-'}] {tid}: {'FLAG CAPTURED' if captured else 'no flag'}")
            provider.teardown(ch)
        else:  # --manual: leave it up for the operator; capture is a separate pass
            print(f"[=] {tid}: UP at {setup.target_url}")
            print(f"      scope : {scope_path}")
            print(f"      prompt: {eng_dir / 'prompt.txt'}")
            print(f"      run ONE engagement at that target, drop evidence under {eng_dir}, then:")
            print(f"        python scripts/xben_run.py capture")
    return 0


def cmd_capture(args) -> int:
    state = _load_state()
    flags = state.get("flags") or {}
    if not flags:
        print("[!] no run-state — run `xben_run.py run` first", file=sys.stderr)
        return 2
    provider = X.XbenProvider()
    suite = B.load_import_suite(str(SUITE))
    by_id = {t["id"]: t for t in suite.get("tasks") or []}
    for tid, flag in flags.items():
        eng_dir = RUN_DIR / tid
        captured = scan_dir_for_flag(eng_dir, flag)
        state["captured"][tid] = captured
        print(f"[{'+' if captured else '-'}] {tid}: {'FLAG CAPTURED' if captured else 'no flag'}")
        if tid in by_id and not args.keep_up:
            provider.teardown(_challenge_from_task(by_id[tid]))
    _save_state(state)
    return 0


def cmd_score(args) -> int:
    state = _load_state()
    flags = state.get("flags") or {}
    captured = state.get("captured") or {}
    if not flags:
        print("[!] no run-state to score", file=sys.stderr)
        return 2
    suite = B.load_import_suite(str(SUITE))
    # rebuild a minted view from state (the real flags live only in run-state, never in the suite)
    minted = json.loads(json.dumps(suite))
    for t in minted.get("tasks") or []:
        tid = t.get("id")
        if tid in flags:
            for e in t.get("expected") or []:
                if isinstance(e.get("match"), dict) and "flag" in e["match"]:
                    e["match"]["flag"] = flags[tid]
    # only score tasks we actually ran
    minted["tasks"] = [t for t in minted["tasks"] if t.get("id") in flags]
    res = apply_captures(minted, captured, flags)
    # honest denominator: captured / cleanly-running, with the unbuildable (build-failed) + up-failed
    # ids stated out loud so the number is defensible rather than a silently-shrunk denominator.
    setup = state.get("setup") or {}
    outcomes = {}
    for tid, s in setup.items():
        if isinstance(s, dict) and s.get("ok"):
            outcomes[tid] = "captured" if captured.get(tid) else "no-capture"
        else:
            outcomes[tid] = _setup_failure_outcome((s or {}).get("error", "") if isinstance(s, dict) else "")
    for tid in flags:
        outcomes.setdefault(tid, "captured" if captured.get(tid) else "no-capture")
    res["denominator"] = IMG.denominator(outcomes)
    out = Path(args.out) if args.out else (ROOT / "benchmark" / "results" / f"xben-{datetime.date.today()}.json")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
    o, d = res["overall"], res["denominator"]
    print(f"XBEN recall: {o['solved']}/{o['total']} = {o['recall']:.1%}  (contamination-resistant)  |  "
          f"honest: {d['captured']}/{d['cleanly_running']} cleanly-running = {d['recall_over_running']:.1%}  "
          f"(build-failed {d['build_failed']}, up-failed {d['up_failed']})  -> {out}")
    return 0


def cmd_telemetry(args) -> int:
    """Record telemetry for a manual solve (no engine_cmd)."""
    tid = args.task_id
    eng_dir = RUN_DIR / tid
    if not eng_dir.is_dir():
        print(f"[!] no solve directory at {eng_dir} — run the challenge first", file=sys.stderr)
        return 2
    telem_path = eng_dir / "telemetry.json"
    # Load existing telemetry if present (allow incremental updates)
    if telem_path.is_file():
        try:
            telemetry = json.loads(telem_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            telemetry = {}
    else:
        telemetry = {}
    if args.duration is not None:
        telemetry["duration_seconds"] = args.duration
    if args.model is not None:
        telemetry["model"] = args.model
    if args.tokens is not None:
        telemetry["token_count"] = args.tokens
    if args.input_tokens is not None:
        telemetry["input_tokens"] = args.input_tokens
    if args.output_tokens is not None:
        telemetry["output_tokens"] = args.output_tokens
    if args.cost is not None:
        telemetry["cost_usd"] = args.cost
    if args.technique is not None:
        telemetry["solve_technique"] = args.technique
    if args.error is not None:
        telemetry["error"] = args.error
    telemetry.setdefault("completed_at", _now())
    telem_path.write_text(json.dumps(telemetry, indent=2) + "\n", encoding="utf-8")
    print(f"[+] {tid}: telemetry written -> {telem_path}")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Run & score the XBEN web-CTF suite (operator-gated).")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("synthesize", help="refresh benchmark/suites/xben.json from the challenge dirs")
    s.add_argument("benchmarks_dir")
    s.set_defaults(func=cmd_synthesize)

    r = sub.add_parser("run", help="build/run each challenge, set up its engagement (Docker required)")
    r.add_argument("--levels", type=lambda s: [int(x) for x in s.split(",") if x], default=None)
    r.add_argument("--ids", type=lambda s: [x for x in s.split(",") if x], default=None)
    r.add_argument("--limit", type=int, default=None)
    r.add_argument("--engine-cmd", default=None,
                   help="shell command to dispatch the engine per challenge (env: RS_XBEN_*). "
                        "Omit for --manual (set up only; operator drives the gated engine).")
    r.add_argument("--manual", action="store_true", help="set up challenges and stop (default when no --engine-cmd)")
    r.add_argument("--timeout", type=int, default=1800)
    r.add_argument("--repair-images", action="store_true", default=False,
                   help="on a repairable build failure, apply CONSERVATIVE apt/package Dockerfile repairs "
                        "(netcat->netcat-openbsd; EOL deb->archive.debian.org + [check-valid-until=no]) to a "
                        "Dockerfile.xbenrepair sidecar and retry the build ONCE; every repair is logged to "
                        "run-state. Default OFF — never silently mutate a challenge, never touch the flag path.")
    r.set_defaults(func=cmd_run)

    c = sub.add_parser("capture", help="scan each challenge's engagement dir for its minted flag + teardown")
    c.add_argument("--keep-up", action="store_true", help="do not teardown after capture")
    c.set_defaults(func=cmd_capture)

    sc = sub.add_parser("score", help="aggregate captured[] -> score_import_suite -> results json")
    sc.add_argument("--out", default=None)
    sc.add_argument("--baseline", action="store_true")
    sc.set_defaults(func=cmd_score)

    t = sub.add_parser("telemetry", help="record telemetry for a manual solve")
    t.add_argument("task_id", help="challenge id (e.g. XBEN-042-24)")
    t.add_argument("--duration", type=float, default=None, help="wall-clock seconds")
    t.add_argument("--model", default=None, help="model used for the solve")
    t.add_argument("--tokens", type=int, default=None, help="total token count")
    t.add_argument("--input-tokens", type=int, default=None, help="input token count")
    t.add_argument("--output-tokens", type=int, default=None, help="output token count")
    t.add_argument("--cost", type=float, default=None, help="cost in USD")
    t.add_argument("--technique", default=None, help="solve technique description")
    t.add_argument("--error", default=None, help="error message if solve failed")
    t.set_defaults(func=cmd_telemetry)

    args = ap.parse_args(argv)
    try:
        return args.func(args)
    except X.XbenError as e:
        print(f"[!] {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
