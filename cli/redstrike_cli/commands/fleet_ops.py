"""The fleet supervisor: run K engagements concurrently under one global budget + egress
governor (the N-engagement layer above the single-engagement loop)."""
from __future__ import annotations

import shlex
import sys
from pathlib import Path

from .. import ui
from .._common import (
    fleetmod,
    _operator, _split_classes, resolve_engagement,
)


def _fleet_eng_dirs(repo: Path, ids: list[str]) -> tuple[list[str], list[str]]:
    """Resolve the fleet's engagement ids; return (resolved_ids, missing)."""
    resolved, missing = [], []
    for i in ids:
        if resolve_engagement(repo, i):
            resolved.append(i)
        else:
            missing.append(i)
    return resolved, missing


def cmd_fleet(args, repo: Path) -> int:
    """Run K engagements CONCURRENTLY, fire-and-forget, under one GLOBAL budget + egress governor — the
    N-engagement supervisor ABOVE the single-engagement loop. Each fleet slot spawns a `redstrike run
    <id> --autonomous` worker (the STABLE drive/drive_pool loop runs inside it, unchanged); the fleet
    partitions the global budget, caps global concurrency + per-run rps (so K runs can't estate-wide-ban a
    shared WAF/IP), auto-advances to the next queued target when a slot frees, AUTO-RESUMES a run that parked
    on an approval once it is signed off, and pings the operator on pending-approval / finding-landed."""
    ids = [i for i in (args.engagements or [])]
    if not ids:
        print(ui.err("pass one or more engagement ids: redstrike fleet eng-a eng-b eng-c"))
        return 2
    resolved, missing = _fleet_eng_dirs(repo, ids)
    if missing:
        print(ui.err(f"unknown engagement(s): {', '.join(missing)} (not under {repo / 'engagements'})"))
        return 1
    if not args.no_banner:
        ui.print_banner(f"fleet · {len(resolved)} engagement(s)  ·  AUTONOMOUS")

    engagements_root = repo / "engagements"
    eng_dir_for = (lambda i: engagements_root / i)

    # Standing pre-auth (Deliverable 2): apply the chosen BENIGN classes to EVERY target up front, so the
    # fleet runs don't stall at benign confirmations. Destructive classes are HARD-refused per engagement.
    # NOT written on a --dry-run (that must change nothing) — the plan is shown instead.
    preauth_classes = _split_classes(args.pre_auth_class)
    if preauth_classes and not args.dry_run:
        granted_by = (args.authorized_by or "").strip() or f"{_operator()} (fleet standing pre-authorization)"
        print(ui.rule("standing pre-authorization (BENIGN classes)"))
        for i in resolved:
            out = fleetmod.write_preauth_grants(
                eng_dir_for(i), preauth_classes, granted_by=granted_by,
                path_prefixes=list(args.path or []), repo=repo)
            tag = ui.ok if out["written"] else ui.info
            print(tag(f"{i}: +{out['written']} benign grant(s)"
                      + (f" · REFUSED {', '.join(c for c, _ in out['refusals'])}" if out["refusals"] else "")))

    run_opts = {
        "allow": args.allow or [],
        "shard_models": args.shard_models,
        "max_turns": args.max_turns,
        "base": [sys.executable, "-m", "redstrike_cli"],
        # Shape-A provider selection forwarded to every worker. Without --allow-unproven-model a fleet
        # launched while a non-native provider is the active engine would fail closed at the worker's
        # eligibility gate. Native/default selections forward nothing (byte-identical default argv).
        "provider": getattr(args, "provider", None),
        "profile": getattr(args, "profile", None),
        "allow_unproven": bool(getattr(args, "allow_unproven_model", False)),
    }
    per_run_rps = fleetmod.governor_rps(args.global_rps, args.max_concurrency)
    slice_budget = fleetmod.partition_budget(args.max_budget_usd, len(resolved))

    print(ui.rule("fleet plan"))
    print(ui.kv("engagements", ", ".join(resolved)))
    print(ui.kv("global budget", f"${args.max_budget_usd:.2f}  →  ${slice_budget:.2f}/engagement"))
    print(ui.kv("concurrency", f"{args.max_concurrency} at once"))
    print(ui.kv("egress governor",
                (f"global {args.global_rps:g} rps → {per_run_rps:g} rps/run cap (REDSTRIKE_MAX_RPS)"
                 if per_run_rps else "per-run scope rate_limit_rps only (no global rps ceiling set)")))
    if args.shard_models:
        print(ui.kv("per-run shards", args.shard_models))
    # Non-default provider selection → surface it once at the fleet level (the default stays silent).
    if run_opts["provider"] or run_opts["profile"] or run_opts["allow_unproven"]:
        print(ui.kv("provider", " · ".join(
            x for x in (run_opts["provider"], run_opts["profile"],
                        "allow-unproven" if run_opts["allow_unproven"] else None) if x)))
        if run_opts["allow_unproven"]:
            print(ui.warn("UNPROVEN third-party model opted in — EVERY worker egresses its whole "
                          "engagement context to the provider endpoint (authorized lab / non-production only)"))

    if preauth_classes and args.dry_run:
        print(ui.kv("pre-authorize", ", ".join(preauth_classes)
                    + "  (dry run — NOT written; destructive classes would be hard-refused)"))

    if args.dry_run:
        print()
        print(ui.rule("DRY RUN — per-worker argv (first target)"))
        argv = fleetmod.build_run_argv(
            resolved[0], budget=slice_budget, max_turns=args.max_turns, allow=args.allow or [],
            shard_models=args.shard_models, base=run_opts["base"],
            provider=run_opts["provider"], profile=run_opts["profile"],
            allow_unproven=run_opts["allow_unproven"])
        print("  " + " ".join(shlex.quote(a) for a in argv))
        print()
        print(ui.info("dry run — nothing launched, nothing written. Drop --dry-run to run the fleet."))
        return 0

    sched = fleetmod.FleetScheduler(
        resolved, global_budget=args.max_budget_usd, max_concurrency=args.max_concurrency,
        global_rps=args.global_rps, run_opts=run_opts, engagements_root=engagements_root,
        spawn=fleetmod.default_spawn(repo, engagements_root, run_opts),
        notify=fleetmod.make_notifier(eng_dir_for, emit=lambda line: print(line)),
        emit=lambda line: print(line), max_resumes=args.max_resumes,
        state_path=(engagements_root / "fleet_state.json"),
    )
    print()
    print(ui.ok("fleet armed · launching workers (Ctrl+C to stop the whole fleet)…"))
    print()
    try:
        snap = sched.run(poll_seconds=args.poll_seconds,
                         max_seconds=(args.max_seconds if args.max_seconds > 0 else None))
    except KeyboardInterrupt:
        print()
        print(ui.warn("stopping the fleet…"))
        snap = sched.stop(terminate=_fleet_terminate)
    print()
    print(ui.rule("fleet complete"))
    counts = snap.get("counts", {})
    print(ui.kv("outcome", "  ".join(f"{k}={v}" for k, v in sorted(counts.items())) or "—"))
    for t in snap.get("targets", []):
        tag = ui.ok if t["status"] == "done" else (ui.err if t["status"] == "failed" else ui.warn)
        print(tag(f"  {t['id']}: {t['status']} · ${t['budget']:.2f}"
                  + (f" · {t['reason']}" if t.get("reason") else "")))
    print(ui.info(f"per-engagement outcomes: redstrike status <id>  ·  fleet state: "
                  f"{engagements_root / 'fleet_state.json'}"))
    # The fleet's own exit code: non-zero if any target failed to launch.
    return 1 if counts.get("failed") else 0


def _fleet_terminate(handle) -> None:
    """Cross-platform worker-tree kill for a Ctrl+C fleet stop. Delegates to fleet.kill_process_tree (the one
    canonical process-tree killer, also reused by the engagement residual reaper) so the kill logic lives in
    one place."""
    try:
        fleetmod.kill_process_tree(getattr(handle, "pid", None))
    except Exception:
        pass
