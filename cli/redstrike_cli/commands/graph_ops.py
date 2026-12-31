"""Governance / infra commands delegating to repo scripts: objective DAG, kill-chain,
workflow pin, per-engagement container, egress allowlist, isolated network, range control,
resume digest, PoC capture, and the cross-engagement state store."""
from __future__ import annotations

import json
import shlex
import subprocess
import sys
from pathlib import Path

from .. import ui
from .._common import (
    resolve_engagement, _load_repo_script, _build_kali_image,
)


def cmd_dag(args, repo: Path) -> int:
    """`dag show|check|add|update|revoke|link <eng>` -- the versioned objective/evidence DAG."""
    eng_dir = resolve_engagement(repo, args.engagement)
    if not eng_dir:
        print(ui.err(f"engagement '{args.engagement}' not found under {repo / 'engagements'}"))
        return 1
    od = _load_repo_script(repo, "scripts/objective_dag.py", "rs_cli_objective_dag")
    if od is None:
        print(ui.err(f"objective_dag.py not found at {repo / 'scripts' / 'objective_dag.py'}"))
        return 2
    action = args.action
    try:
        if action == "show":
            doc = od.load_graph(eng_dir, strict=False)
            out = {"summary": od.summary(doc), "graph": doc}
            if getattr(args, "as_json", False):
                print(json.dumps(out, indent=2))
            else:
                sm = out["summary"]
                print(ui.rule(f"objective DAG -- {eng_dir.name}"))
                print(ui.kv("revision", str(sm.get("revision"))))
                print(ui.kv("nodes", str(sm.get("nodes"))))
                print(ui.kv("by kind", ", ".join(f"{k}={v}" for k, v in (sm.get("by_kind") or {}).items()) or "none"))
                print(ui.kv("by status", ", ".join(f"{k}={v}" for k, v in (sm.get("by_status") or {}).items()) or "none"))
                if sm.get("blocked_objectives"):
                    print(ui.warn("blocked objectives: " + ", ".join(sm["blocked_objectives"])))
            return 0
        if action == "check":
            errs, warns, sm = od.engagement_dag_check(eng_dir)
            out = {"ok": not errs, "errors": errs, "warnings": warns, "summary": sm}
            if getattr(args, "as_json", False):
                print(json.dumps(out, indent=2))
            else:
                if errs:
                    for e in errs:
                        print(ui.err(e))
                else:
                    print(ui.ok("objective DAG check: OK"))
            return 0 if not errs else 2
        if action == "add":
            if not args.node_id or not args.kind or not args.claim:
                print(ui.err("usage: redstrike dag add <eng> --id ID --kind KIND --claim TEXT"))
                return 2
            outcome = json.loads(args.outcome) if getattr(args, "outcome", None) else None
            node = od.add_node(
                eng_dir, args.node_id, args.kind, args.claim,
                requires=getattr(args, "requires", None),
                requires_any=getattr(args, "requires_any", None),
                evidence_refs=getattr(args, "evidence_refs", None),
                outcome=outcome, status=getattr(args, "status", None) or "open",
                expected_revision=(args.expected_revision if args.expected_revision is not None else 0),
                actor=getattr(args, "actor", None),
            )
            print(json.dumps(node, indent=2))
            return 0
        if action == "update":
            if not args.node_id:
                print(ui.err("--id is required for `dag update`"))
                return 2
            cur = od.get_node(eng_dir, args.node_id)
            if cur is None:
                print(ui.err(f"node {args.node_id!r} not found"))
                return 1
            rev = args.expected_revision if getattr(args, "expected_revision", None) is not None \
                else cur.get("revision")
            outcome = json.loads(args.outcome) if getattr(args, "outcome", None) else "__unset__"
            node = od.update_node(
                eng_dir, args.node_id, expected_revision=rev,
                status=getattr(args, "status", None), claim=getattr(args, "claim", None),
                outcome=outcome, evidence_refs=getattr(args, "evidence_refs", None),
                requires=getattr(args, "requires", None),
                requires_any=getattr(args, "requires_any", None),
                actor=getattr(args, "actor", None),
            )
            print(json.dumps(node, indent=2))
            return 0
        if action == "revoke":
            if not args.node_id:
                print(ui.err("--id is required for `dag revoke`"))
                return 2
            res = od.revoke_node(
                eng_dir, args.node_id,
                expected_revision=getattr(args, "expected_revision", None),
                reason=getattr(args, "reason", "") or "",
                actor=getattr(args, "actor", None),
            )
            print(json.dumps(res, indent=2))
            return 0
        if action == "link":
            refs = getattr(args, "evidence_refs", None) or []
            if not args.node_id or not refs:
                print(ui.err("usage: redstrike dag link <eng> --id ID --evidence-ref PATH"))
                return 2
            node = od.link_evidence(eng_dir, args.node_id, refs[0],
                                    expected_revision=getattr(args, "expected_revision", None),
                                    actor=getattr(args, "actor", None))
            print(json.dumps(node, indent=2))
            return 0
    except (od.DagError, KeyError, ValueError, json.JSONDecodeError) as e:
        print(ui.err(f"dag {action} failed: {e}"))
        return 2
    return 2


def cmd_kill_chain(args, repo: Path) -> int:
    """`kill-chain record|list|summary|project <eng>` -- governed, append-only kill-chain /
    attack-path recorder (secret-redacted); projects the chain onto the objective DAG."""
    eng_dir = resolve_engagement(repo, args.engagement)
    if not eng_dir:
        print(ui.err(f"engagement '{args.engagement}' not found under {repo / 'engagements'}"))
        return 1
    if not (eng_dir / "scope.yaml").is_file():
        print(ui.err(f"{eng_dir / 'scope.yaml'} missing -- initialize/sign the engagement first"))
        return 2
    kc = _load_repo_script(repo, "scripts/kill_chain.py", "rs_cli_kill_chain")
    if kc is None:
        print(ui.err(f"kill_chain.py not found at {repo / 'scripts' / 'kill_chain.py'}"))
        return 2
    action = args.action
    try:
        if action == "record":
            if not getattr(args, "phase", None):
                print(ui.err("usage: redstrike kill-chain record <eng> --phase PHASE "
                             "[--technique T --host H --status S --evidence-ref REF --finding-id ID]"))
                return 2
            res = kc.record_step(
                eng_dir, phase=args.phase, technique=getattr(args, "technique", "") or "",
                host=getattr(args, "host", "") or "",
                status=getattr(args, "status", "attempted") or "attempted",
                evidence_ref=getattr(args, "evidence_ref", None),
                finding_id=getattr(args, "finding_id", None),
                note=getattr(args, "note", "") or "", dag=not getattr(args, "no_dag", False),
            )
            if getattr(args, "as_json", False):
                print(json.dumps(res, indent=2, sort_keys=True))
            else:
                d = res.get("dag", {})
                dag_state = "skipped" if not d.get("enabled") else ("ok" if d.get("ok") else "failed")
                print(ui.ok(f"recorded [{res['phase']}] {res['technique'] or '-'} @ "
                            f"{res['host'] or '-'} ({res['status']}); dag={dag_state}"))
            return 0
        if action == "list":
            steps = kc.load_steps(eng_dir)
            if getattr(args, "as_json", False):
                print(json.dumps(steps, indent=2, sort_keys=True))
            elif not steps:
                print(ui.info("(no kill-chain steps recorded)"))
            else:
                print(ui.rule(f"kill chain -- {eng_dir.name}"))
                for i, s in enumerate(steps, 1):
                    print(f"{i:3d}. [{s.get('phase')}] {s.get('technique') or '-'} @ "
                          f"{s.get('host') or '-'} ({s.get('status')})")
            return 0
        if action == "summary":
            sm = kc.summary(eng_dir)
            if getattr(args, "as_json", False):
                print(json.dumps(sm, indent=2, sort_keys=True))
            else:
                print(ui.rule(f"kill chain -- {eng_dir.name}"))
                print(ui.kv("steps", str(sm.get("step_count"))))
                print(ui.kv("phases reached", ", ".join(sm.get("phases_reached") or []) or "none"))
                print(ui.kv("hosts", ", ".join(sm.get("hosts") or []) or "none"))
            return 0
        if action == "project":
            res = kc.to_dag(eng_dir)
            if getattr(args, "as_json", False):
                print(json.dumps(res, indent=2, sort_keys=True))
            else:
                print(ui.ok(f"projected onto DAG: created={res.get('created')} "
                            f"skipped={res.get('skipped')} errors={len(res.get('errors', []))}"
                            + ("" if res.get("enabled") else f" ({res.get('reason')})")))
            return 0 if not res.get("errors") else 2
    except (ValueError, KeyError, OSError) as e:
        print(ui.err(f"kill-chain {action} failed: {e}"))
        return 2
    return 2


def cmd_workflow(args, repo: Path) -> int:
    """`workflow pin|verify <eng>` -- engagement-start skills/agents/policy SHA pin."""
    eng_dir = resolve_engagement(repo, args.engagement)
    if not eng_dir:
        print(ui.err(f"engagement '{args.engagement}' not found under {repo / 'engagements'}"))
        return 1
    wp = _load_repo_script(repo, "scripts/workflow_pin.py", "rs_cli_workflow_pin")
    if wp is None:
        print(ui.err(f"workflow_pin.py not found at {repo / 'scripts' / 'workflow_pin.py'}"))
        return 2
    action = args.action
    if action == "pin":
        doc, created = wp.write_pin(eng_dir, repo, force=bool(getattr(args, "force", False)))
        out = {"created": created, "pin_path": str(wp.pin_path(eng_dir)),
               "file_count": int(doc.get("file_count") or 0),
               "pinned_at": doc.get("created_at")}
        if getattr(args, "as_json", False):
            print(json.dumps(out, indent=2))
        else:
            if created:
                print(ui.ok(f"workflow pin written: {out['file_count']} file(s) -> {out['pin_path']}"))
            else:
                print(ui.warn("workflow pin already exists (use --force to re-pin after reviewing drift)"))
                print(ui.kv("pin", out["pin_path"]))
                print(ui.kv("pinned", str(out.get("pinned_at") or "?")))
        return 0
    if action == "verify":
        res = wp.record_verification(eng_dir, repo)
        if getattr(args, "as_json", False):
            print(json.dumps(res, indent=2))
        else:
            if not res.get("present"):
                print(ui.warn(str(res.get("reason") or "no workflow pin")))
            elif res.get("ok"):
                print(ui.ok(wp.format_drift(res)))
            else:
                print(ui.warn(wp.format_drift(res)))
                for row in (res.get("drift") or [])[:12]:
                    print(ui.kv("  drift", str(row.get("path"))))
        return 0 if res.get("ok") else 3
    return 2


def cmd_container(args, repo: Path) -> int:
    """`container <eng>` -- plan/run the hardened disposable per-engagement container (CLI).
    `container build` (or `container --build`) builds the Kali image (redstrike-ai:latest)."""
    if getattr(args, "build", False) or args.engagement == "build":
        return _build_kali_image(repo)
    if not args.engagement:
        print(ui.err("usage: redstrike container <eng> [--run]   (or: redstrike container build)"))
        return 2
    eng_dir = resolve_engagement(repo, args.engagement)
    if not eng_dir:
        print(ui.err(f"engagement '{args.engagement}' not found under {repo / 'engagements'}"))
        return 1
    if not (eng_dir / "scope.yaml").is_file():
        print(ui.err(f"{eng_dir / 'scope.yaml'} missing -- initialize/sign the engagement first"))
        return 2
    ec = _load_repo_script(repo, "scripts/engage_container.py", "rs_cli_engage_container")
    if ec is None:
        print(ui.err(f"engage_container.py not found at {repo / 'scripts' / 'engage_container.py'}"))
        return 2
    env_file = getattr(args, "env_file", "") or ""
    if env_file and not Path(env_file).is_file():
        print(ui.err(f"env file not found: {env_file}"))
        return 2
    extra = list(getattr(args, "extra", None) or [])
    if extra and extra[0] == "--":
        extra = extra[1:]
    try:
        argv = ec.build_run_argv(
            eng_dir, image=getattr(args, "image", None) or ec.DEFAULT_IMAGE,
            uid=int(getattr(args, "uid", 1000)), gid=int(getattr(args, "gid", 1000)),
            env_file=env_file or None, network=getattr(args, "network", "bridge"),
            name=getattr(args, "name", None) or None, memory=getattr(args, "memory", "4g"),
            cpus=getattr(args, "cpus", "2"), pids_limit=int(getattr(args, "pids_limit", 512)),
            extra_command=extra,
        )
    except Exception as e:  # noqa: BLE001
        print(ui.err(f"could not build container argv: {e}"))
        return 2
    if getattr(args, "as_json", False):
        print(json.dumps({"argv": argv, "dry_run": not getattr(args, "run", False),
                          "egress_hint": "pair with `redstrike egress <eng>` + host firewall allowlist"},
                         indent=2))
    else:
        print(shlex.join(argv) if hasattr(shlex, "join") else " ".join(shlex.quote(a) for a in argv))
        if not getattr(args, "run", False):
            print(ui.info("dry-run: add --run to execute docker. Pair with `redstrike egress <eng>` "
                          "and apply the allowlist to the container network (see SECURE-DEPLOYMENT.md)."))
    if not getattr(args, "run", False):
        return 0
    try:
        return subprocess.run(argv, check=False).returncode
    except FileNotFoundError:
        print(ui.err("docker not found on PATH"))
        return 127


def cmd_egress(args, repo: Path) -> int:
    """`egress <eng>` -- derive the host-firewall egress allowlist from the engagement scope (CLI)."""
    eng_dir = resolve_engagement(repo, args.engagement)
    if not eng_dir:
        print(ui.err(f"engagement '{args.engagement}' not found under {repo / 'engagements'}"))
        return 1
    scope_file = eng_dir / "scope.yaml"
    if not scope_file.is_file():
        scope_file = eng_dir / "runtime" / "scope.json"
    if not scope_file.is_file():
        print(ui.err("no scope.yaml / runtime/scope.json for this engagement"))
        return 2
    ea = _load_repo_script(repo, "scripts/egress_allowlist.py", "rs_cli_egress_allowlist")
    if ea is None:
        print(ui.err(f"egress_allowlist.py not found at {repo / 'scripts' / 'egress_allowlist.py'}"))
        return 2
    scope = ea._load_scope(scope_file)
    if not scope:
        print(ui.err(f"could not parse scope file: {scope_file}"))
        return 2
    res = ea.allowed_entries(scope, getattr(args, "provider_host", None) or [])
    fmt = getattr(args, "format", "list") or "list"
    if fmt == "json":
        out = json.dumps(res, indent=2) + "\n"
    elif fmt == "nft":
        out = ea.render_nft(res)
    else:
        out = ea.render_list(res)
    output = getattr(args, "output", "") or ""
    if output:
        Path(output).write_text(out, encoding="utf-8")
        print(ui.ok(f"egress allowlist written: {output} ({len(res.get('allowed') or [])} entries, {fmt})"))
    else:
        sys.stdout.write(out)
    if res.get("unresolved"):
        print(ui.warn("unresolved hosts (add their CIDRs or check DNS): " +
                      ", ".join(str(x) for x in res["unresolved"])), file=sys.stderr)
    if res.get("skipped_wildcards"):
        print(ui.warn("wildcard domains are not expanded (list concrete hosts or CIDRs): " +
                      ", ".join(str(x) for x in res["skipped_wildcards"])), file=sys.stderr)
    return 0


def cmd_isolated_net(args, repo: Path) -> int:
    """`isolated-net create|rm|ls <eng>` -- an EGRESS-BLOCKED docker network for authorized lab
    targets (blast-radius containment). Delegates to scripts/isolated_net.py (dry-run unless --run)."""
    inet = _load_repo_script(repo, "scripts/isolated_net.py", "rs_cli_isolated_net")
    if inet is None:
        print(ui.err(f"isolated_net.py not found at {repo / 'scripts' / 'isolated_net.py'}"))
        return 2
    action = args.action
    sub_argv = [action]
    if action in ("create", "rm"):
        if not args.engagement:
            print(ui.err(f"usage: redstrike isolated-net {action} <eng> [--run]"))
            return 2
        eng_dir = resolve_engagement(repo, args.engagement)
        if not eng_dir:
            print(ui.err(f"engagement '{args.engagement}' not found under {repo / 'engagements'}"))
            return 1
        sub_argv += ["--engagement", str(eng_dir)]
        if action == "create" and getattr(args, "allow_egress", False):
            sub_argv.append("--allow-egress")
    if getattr(args, "as_json", False):
        sub_argv.append("--json")
    if getattr(args, "run", False):
        sub_argv.append("--run")
    return inet.main(sub_argv)


def cmd_range(args, repo: Path) -> int:
    """`range list|plan|up|down|status|teardown` -- governed workload/range lifecycle control plane
    (scope-bound, allowlisted, audited lab workloads on the isolated network; dry-run unless --run)."""
    rc = _load_repo_script(repo, "scripts/range_control.py", "rs_cli_range_control")
    if rc is None:
        print(ui.err(f"range_control.py not found at {repo / 'scripts' / 'range_control.py'}"))
        return 2
    action = args.action
    sub_argv = [action]
    if action != "list":
        if not getattr(args, "engagement", None):
            print(ui.err(f"usage: redstrike range {action} <eng> "
                         + ("--workload NAME [...] " if action in ("plan", "up", "down") else "")
                         + "[--run]"))
            return 2
        eng_dir = resolve_engagement(repo, args.engagement)
        if not eng_dir:
            print(ui.err(f"engagement '{args.engagement}' not found under {repo / 'engagements'}"))
            return 1
        sub_argv += ["--engagement", str(eng_dir)]
    for w in (getattr(args, "workloads", None) or []):
        sub_argv += ["--workload", w]
    if getattr(args, "run", False):
        sub_argv.append("--run")
    if getattr(args, "as_json", False):
        sub_argv.append("--json")
    return rc.main(sub_argv)


def cmd_digest(args, repo: Path) -> int:
    """`digest <eng> [--host H] [--json]` -- the engagement RESUME BRIEFING: a read-only per-host summary
    of what was already probed / observed / found (from the probe journal, rs_http log, proxy Site Map,
    findings, coverage), so a resumed/compacted session doesn't re-discover known negatives. Delegates to
    scripts/engagement_digest.py; sends nothing."""
    dig = _load_repo_script(repo, "scripts/engagement_digest.py", "rs_cli_engagement_digest")
    if dig is None:
        print(ui.err(f"engagement_digest.py not found at {repo / 'scripts' / 'engagement_digest.py'}"))
        return 2
    if not getattr(args, "engagement", None):
        print(ui.err("usage: redstrike digest <eng> [--host HOST] [--json]"))
        return 2
    eng_dir = resolve_engagement(repo, args.engagement)
    if not eng_dir:
        print(ui.err(f"engagement '{args.engagement}' not found under {repo / 'engagements'}"))
        return 1
    sub_argv = ["--engagement", str(eng_dir)]
    if getattr(args, "host", None):
        sub_argv += ["--host", args.host]
    if getattr(args, "as_json", False):
        sub_argv.append("--json")
    return dig.main(sub_argv)


def cmd_poc_capture(args, repo: Path) -> int:
    """`poc-capture <eng> [--strict] [--plans] [--package] [--json]` -- audit + package the DELIVERABLE PoC
    proof for confirmed findings: which browser-renderable findings (XSS/clickjacking/CSRF/open-redirect/
    CORS) still need a screenshot+video, which terminal findings have a transcript, emit capture-plan
    skeletons for the gaps (--plans) and a delivery manifest for reporting (--package). Read-only; delegates
    to scripts/poc_capture.py; sends nothing. Advisory unless --strict (exit 2 when a film is missing)."""
    pcm = _load_repo_script(repo, "scripts/poc_capture.py", "rs_cli_poc_capture")
    if pcm is None:
        print(ui.err(f"poc_capture.py not found at {repo / 'scripts' / 'poc_capture.py'}"))
        return 2
    if not getattr(args, "engagement", None):
        print(ui.err("usage: redstrike poc-capture <eng> [--strict] [--plans] [--package] [--json]"))
        return 2
    eng_dir = resolve_engagement(repo, args.engagement)
    if not eng_dir:
        print(ui.err(f"engagement '{args.engagement}' not found under {repo / 'engagements'}"))
        return 1
    sub_argv = ["--engagement", str(eng_dir)]
    for flag in ("strict", "plans", "package"):
        if getattr(args, flag, False):
            sub_argv.append("--" + flag)
    if getattr(args, "as_json", False):
        sub_argv.append("--json")
    return pcm.main(sub_argv)


def cmd_state(args, repo: Path) -> int:
    """Optional shared SQLite cross-engagement target-knowledge store (sync / lookup)."""
    from .. import state_store as ss
    db = args.db or None
    if args.action == "sync":
        eng = resolve_engagement(repo, args.target)
        if not eng:
            p = Path(args.target)
            if p.is_dir() and (p / "scope.yaml").is_file():
                eng = p.resolve()
        if not eng:
            print(ui.err(f"engagement '{args.target}' not found"))
            return 1
        try:
            out = ss.sync_engagement(eng, db_path=db)
        except Exception as e:
            print(ui.err(f"state store sync failed: {type(e).__name__}: {e}"))
            return 2
        if args.as_json:
            print(json.dumps(out, indent=2))
        else:
            print(ui.ok(f"state store synced: {out['engagement_id']} -> {out['targets']} target(s), "
                        f"{out['findings']} finding(s)"))
        return 0
    if args.action == "lookup":
        try:
            out = ss.lookup_target(args.target, db_path=db)
        except Exception as e:
            print(ui.err(f"state store lookup failed: {type(e).__name__}: {e}"))
            return 2
        if args.as_json:
            print(json.dumps(out, indent=2))
        else:
            print(f"host: {out['host']}  engagements={len(out['engagements'])} targets={len(out['targets'])} "
                  f"findings={len(out['findings'])}")
            for f in out["findings"]:
                print(f"  - [{f.get('severity') or '-'}] {f.get('finding_id')} {f.get('title') or ''} "
                      f"(engagement={f.get('engagement_id')}, status={f.get('status') or '-'})")
        return 0
    return 2
