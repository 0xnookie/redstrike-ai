"""Engagement shaping + lifecycle commands: NL scope draft, mid-run steering, one-click
retest, the offline demo, skill packaging, and CI diff-scoped mode."""
from __future__ import annotations

import json
import sys
from pathlib import Path

from .. import ui
from .._common import (
    nlscopemod, runloop, retestmod, enginesmod,
    resolve_engagement,
)


def cmd_scope(args, repo) -> int:
    """Seed a DRAFT scope.yaml from a natural-language description. The NL text is a convenience seed
    ONLY — it is NEVER the authorization-of-record. The draft's authorized_by is left as an UNSIGNED
    placeholder (so a launch is refused until a human fills + signs it); only the reviewed + signed
    scope.yaml feeds the PreToolUse scope gate."""
    if not args.from_nl:
        print(ui.err("scope needs --from-nl \"<text>\" — the natural language to seed a DRAFT scope.yaml"))
        return 2
    if not args.no_banner:
        ui.print_banner("scope draft (from natural language)")
    parsed = nlscopemod.parse_nl_scope(args.from_nl)
    draft = nlscopemod.render_draft(parsed, client=args.client, nl_text=args.from_nl)

    print(ui.warn("DRAFT ONLY — the natural-language text is NOT an authorization record."))
    print(ui.info("Review it, fill `authorized_by` with the authorizing contact + written-auth "
                  "reference, verify scope + window, and SIGN before any run."))
    print(ui.info("Only the reviewed + SIGNED scope.yaml feeds the PreToolUse scope gate; this draft "
                  "feeds nothing by itself."))
    if not (parsed["domains"] or parsed["urls"] or parsed["cidrs"]):
        print(ui.warn("no in-scope host/url/cidr was parsed from the text — add a target before signing "
                      "(the draft will not launch empty)."))
    print()
    print(ui.rule("parsed intent"))
    for line in nlscopemod.summary_lines(parsed):
        print(f"  {line}")
    print()

    if args.out:
        outp = Path(args.out)
        if outp.exists() and not args.force:
            print(ui.err(f"{outp} already exists — use --force to overwrite"))
            return 1
        outp.parent.mkdir(parents=True, exist_ok=True)
        outp.write_text(draft, encoding="utf-8")
        print(ui.ok(f"DRAFT written → {outp}"))
        print(ui.info("review + fill authorized_by + sign, then launch it (e.g. place as an "
                      "engagement's scope.yaml, or re-enter the targets via `redstrike init`)."))
        return 0

    print(ui.rule("DRAFT scope.yaml (review + sign before use)"))
    print(draft)
    return 0


def cmd_steer(args, repo: Path) -> int:
    """Append an operator STEERING record to the engagement's mid-run inbox so the autonomous loop reshapes
    its NEXT leg without a stop/relaunch. Writes {ts, kind, text, consumed:false} to
    runtime/steering_inbox.jsonl; the loop folds it at the leg boundary into the continue-prompt (ORDER +
    context for the strategist re-rank). It can NEVER skip a class, lower the recall floor, or pre-approve a
    gated exploit — approvals stay the sole approval path."""
    eng_dir = resolve_engagement(repo, args.engagement)
    if not eng_dir:
        print(ui.err(f"engagement '{args.engagement}' not found under {repo / 'engagements'}"))
        return 1
    text = (args.text or "").strip()
    if not text:
        print(ui.err("steer needs the guidance text: "
                     "redstrike steer <eng> \"api.* is the crown jewel — hunt it deepest\" --kind focus"))
        return 2
    rec = runloop.append_steering(eng_dir, args.kind, text)
    if not args.no_banner:
        ui.print_banner(f"operator steering · {eng_dir.name}")
    print(ui.ok(f"steering recorded [{rec['kind']}] — folds into the NEXT leg of the autonomous loop "
                "(no stop/relaunch needed)"))
    print(ui.kv("text", rec["text"]))
    print(ui.kv("inbox", str(eng_dir / runloop.STEERING_INBOX_REL)))
    print(ui.info("ORDER + context only (a strategist re-rank input) — never a class skip, a lowered recall "
                  "floor, or an exploit pre-approval; approvals stay operator-gated."))
    return 0


def cmd_retest(args, repo: Path) -> int:
    """`redstrike retest <engagement> <finding-id>` — re-CONFIRM one accepted finding by re-running ONLY
    its owning class's executor against the recorded locus and gating the fresh result through the owning
    `<class>-verify` reviewer, then emit a per-finding retest verdict (+ feed scan_diff + the retest doc).

    An ORCHESTRATION WRAPPER over the existing gated pipeline (retest.py) — it never asserts a fix without
    the reviewer gate re-running. When no engine is available (this worktree), the leg degrades to
    `needs-engine`: an honest partial, NEVER a false fix."""
    eng_dir = resolve_engagement(repo, args.engagement)
    if not eng_dir:
        print(ui.err(f"engagement '{args.engagement}' not found under {repo / 'engagements'}"))
        return 1
    if not args.no_banner:
        ui.print_banner(f"retest · {eng_dir.name} · {args.finding_id}")

    # Cheap pre-check (before spinning up the engine): the finding must exist and its owning class must be
    # resolvable, else fail fast with a clear message — don't prepare runtime for a doomed retest.
    _finding = retestmod.load_finding(eng_dir, args.finding_id)
    if _finding is None:
        print(ui.err(f"finding {args.finding_id} not found in {eng_dir.name}"))
        return 2
    if not (getattr(args, "retest_class", None) or retestmod.owning_class(_finding)):
        print(ui.err("could not derive the owning class for this finding — re-run with --class <slug>"))
        return 2

    engine = None
    if not args.dry_run:
        # Prepare the engine (autonomous) so the retest leg runs the SAME headless path the runloop uses.
        # Ungated engines are refused for live targets exactly like `run` (fail-closed).
        try:
            engine = enginesmod.get_engine(args.engine)
        except (KeyError, RuntimeError) as e:
            print(ui.err(str(e)))
            return 2

    prep = None
    if engine is not None and engine.is_available():
        try:
            prep = engine.prepare(eng_dir, repo, sys.executable, mode="autonomous")
        except FileNotFoundError as e:
            print(ui.err(str(e)))
            return 1
        problems = engine.gate(prep)
        if problems:
            for p in problems:
                print(ui.err(p))
            print(ui.err("retest blocked (fail-closed). Fix scope.yaml / window and re-run."))
            return 2

    outcome = retestmod.run_retest(
        repo, eng_dir, args.finding_id, engine=engine, prep=prep,
        class_override=getattr(args, "retest_class", None),
        max_turns=args.max_turns, max_budget=args.max_budget_usd,
        dry_run=args.dry_run, emit=lambda line: print(ui.info(line)))

    if outcome.status == "error":
        print(ui.err(outcome.error))
        return 2
    if outcome.status == "dry-run":
        print(ui.kv("finding", outcome.finding_id))
        print(ui.kv("owning class", outcome.class_slug
                    + ("  (destructive — capability-level only)" if outcome.destructive else "")))
        print(ui.kv("session", (outcome.session or {}).get("reason", "")))
        print(ui.rule("retest prompt (dry-run — nothing invoked)"))
        print(outcome.prompt)
        return 0

    label = {
        retestmod.STILL_OPEN: ui.warn, retestmod.CHANGED: ui.warn,
        retestmod.FIXED: ui.ok, retestmod.NEEDS_ENGINE: ui.info,
    }.get(outcome.status, ui.info)
    print(label(f"retest verdict: {outcome.status}  ({outcome.class_slug})"))
    print(ui.kv("verdict", outcome.verdict_path))
    if outcome.status == retestmod.NEEDS_ENGINE:
        print(ui.info("no engine available — the executor+reviewer leg did not run; NO fix asserted. "
                      "Re-run where `claude` is on PATH for fresh gated evidence."))
    return 0


def cmd_demo(args, repo: Path) -> int:
    """Turnkey offline demo: stage a scoped fixture engagement + sample report, print console link."""
    from .. import demo as demomod
    try:
        res = demomod.build_demo(
            repo, fixture=getattr(args, "fixture", "fp-trap") or "fp-trap",
            out_root=Path(args.out).expanduser() if getattr(args, "out", "") else None,
            name=getattr(args, "name", "") or "",
            console_port=int(getattr(args, "console_port", 8787) or 8787),
        )
    except Exception as e:  # noqa: BLE001
        print(ui.err(f"demo failed: {type(e).__name__}: {e}"))
        return 2
    if getattr(args, "as_json", False):
        print(json.dumps(res, indent=2))
    else:
        print(demomod.format_text(res))
    if getattr(args, "serve", False):
        if res.get("fixture") != "fp-trap":
            print(ui.err("--serve is only supported with --fixture fp-trap"))
            return 2
        port = int(getattr(args, "port", 0) or 0) or demomod.FP_TRAP_PORT
        return demomod.serve_fixture(repo, port=port)
    return 0


def cmd_skill(args, repo: Path) -> int:
    """list / lint / test / add skills via the shared contract rules."""
    from .. import skills as skillmod
    action = args.action
    installed = skillmod.installed_skills_dir(getattr(args, "skills_dir", "") or None)
    try:
        if action == "list":
            items = skillmod.list_skills(repo, installed_dir=installed)
            target = getattr(args, "target", None)
            if target:
                items = [i for i in items if target in (i["name"], i["path"])]
            if getattr(args, "as_json", False):
                print(json.dumps({"skills": items, "count": len(items)}, indent=2))
            else:
                for i in items:
                    flags = "verify" if i["has_verify"] else ("review" if i["has_review"] else "skill")
                    print(f"{i['name']:<42} {i['source']:<9} {flags:<6} artifacts={i['artifacts']:<3} "
                          f"{(i['description'] or '')[:90]}")
                print(f"\n{len(items)} skill(s)  (installed dir: {installed})")
            return 0

        if action == "lint":
            target = getattr(args, "target", None)
            if target:
                path = skillmod.resolve_skill(repo, target, installed_dir=installed)
                if path is None:
                    print(json.dumps({"ok": False, "error": f"skill not found: {target}"}) if getattr(args, "as_json", False)
                          else ui.err(f"skill '{target}' not found"))
                    return 2
                results = [skillmod.lint_skill(path, repo)]
            else:
                results = skillmod.lint_all(repo, installed_dir=installed)
            bad = [r for r in results if not r["ok"]]
            if getattr(args, "as_json", False):
                print(json.dumps({"ok": not bad, "checked": len(results), "failed": len(bad),
                                  "results": results}, indent=2))
            else:
                for r in results:
                    if r["ok"]:
                        print(ui.ok(f"{r['skill']} ({r['kind']}, {r['artifacts']} artifacts)"))
                    else:
                        print(ui.err(f"{r['skill']} ({r['kind']})"))
                        for e in r["errors"]:
                            print(f"    - {e}")
                print(f"\n{len(results) - len(bad)}/{len(results)} skill(s) pass")
            return 1 if bad else 0

        if action == "test":
            target = getattr(args, "target", None)
            if not target:
                print(ui.err("`redstrike skill test` needs a skill name or path"))
                return 2
            rc, res = skillmod.test_skill(repo, target, installed_dir=installed,
                                          out=(getattr(args, "out", "") or None))
            if getattr(args, "as_json", False):
                print(json.dumps(res, indent=2))
            else:
                tag = ui.ok("PASS") if res.get("ok") else ui.err("FAIL")
                print(f"{tag} {res.get('skill')}  mode={res.get('mode')} artifacts={res.get('artifacts', 0)}")
                for e in res.get("errors") or []:
                    print(f"  - {e}")
                if res.get("mode") == "gate":
                    print(ui.info(f"completion gate exit={res.get('exit_code')}"))
            return rc

        if action == "add":
            target = getattr(args, "target", None)
            if not target:
                print(ui.err("`redstrike skill add` needs a skill name or source directory"))
                return 2
            res = skillmod.add_skill(repo, target, installed_dir=installed,
                                     name=getattr(args, "name", "") or "",
                                     force=bool(getattr(args, "force", False)))
            if getattr(args, "as_json", False):
                print(json.dumps(res, indent=2))
            else:
                print(ui.ok(f"packaged Agent Skill '{res['name']}' -> {res['path']}  ({res['files']} files)"))
                print(ui.kv("manifest", res["manifest"]))
            return 0
    except skillmod.SkillError as e:
        if getattr(args, "as_json", False):
            print(json.dumps({"ok": False, "error": str(e)}, indent=2))
        else:
            print(ui.err(str(e)))
        return 1
    except Exception as e:  # noqa: BLE001
        print(ui.err(f"skill {action} failed: {type(e).__name__}: {e}"))
        return 2
    return 2


def _load_ci_scope(repo: Path):
    """Load scripts/ci_scope.py by path (a repo script, not part of the installed CLI package), with
    scripts/ on sys.path so its sibling imports (atomicio / surface_diff / scan_diff / coverage) resolve.
    Returns the module, or None when the repo doesn't carry it."""
    import importlib.util
    p = repo / "scripts" / "ci_scope.py"
    if not p.is_file():
        return None
    scripts_dir = str(p.parent)
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    spec = importlib.util.spec_from_file_location("redstrike_ci_scope", p)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def cmd_ci(args, repo: Path) -> int:
    """CI diff-scoped continuous mode: SCOPE the engagement to only the CHANGED attack surface, then return
    a CI-gating result. A SCOPING/orchestration wrapper over the existing pieces (surface_diff routing +
    coverage.plan + scan_diff + SARIF/JUnit exports) — it is NOT a new attack class, findings producer, or
    reviewer. The change is reduced to the routing SIGNALS it observably produces and fed through the SAME
    coverage.plan() the orchestrator uses, so an out-of-scope class is `skipped` WITH a reason (never
    silently dropped) and an in-scope class keeps its full escalation floor. It writes runtime/ci_scope.json
    + runtime/diff_scope_signals.json (the restricted signal set a subsequent `redstrike run` / `coverage.py
    --plan --signals` hunts within) and, when a baseline findings set is given, emits the SARIF/JUnit exports
    + a new/fixed/unchanged summary and exits non-zero on a new in-scope finding.

    Exit code: 0 = gate pass (or scope-only), 1 = gate FAIL (a new/raised in-scope finding), 2 = usage."""
    eng_dir = resolve_engagement(repo, args.engagement)
    if not eng_dir:
        print(ui.err(f"engagement '{args.engagement}' not found under {repo / 'engagements'}"))
        return 1
    ci = _load_ci_scope(repo)
    if ci is None:
        print(ui.err(f"ci_scope.py not found at {repo / 'scripts' / 'ci_scope.py'}"))
        return 2
    if not args.no_banner:
        ui.print_banner(f"CI diff-scope · {eng_dir.name}")

    # Build the argv for the single-source-of-truth script orchestration (ci_scope.main), forwarding the
    # engagement + the change inputs + the gate inputs. The source checkout defaults to <engagement>/source
    # (where `redstrike audit` clones it) when a --base ref is given and no explicit --source-dir.
    argv = ["--engagement", str(eng_dir)]
    if args.base:
        argv += ["--base", args.base, "--head", args.head]
        src = args.source_dir or str(eng_dir / "source")
        argv += ["--source-dir", src]
    for f in (args.changed_file or []):
        argv += ["--changed-file", f]
    if args.surface_baseline:
        argv += ["--surface-baseline", args.surface_baseline]
    if args.baseline_engagement:
        argv += ["--baseline-engagement", args.baseline_engagement]
    if args.baseline_findings:
        argv += ["--baseline-findings", args.baseline_findings]
    if args.min_severity:
        argv += ["--min-severity", args.min_severity]
    if args.md:
        argv += ["--md", args.md]
    if args.json:
        argv += ["--json"]
    if args.dry_run:
        argv += ["--dry-run"]

    try:
        rc = ci.main(argv)
    except SystemExit as e:  # argparse errors inside the script surface as a usage exit
        return int(e.code) if isinstance(e.code, int) else 2
    if not args.dry_run and not args.json:
        print(ui.info(f"diff-scope recorded: {eng_dir / 'runtime' / 'ci_scope.json'}  ·  restricted hunt: "
                      f"redstrike run {eng_dir.name} — the run AUTO-consumes runtime/diff_scope_signals.json "
                      f"and records it as an explicit operator scope (out-of-scope classes skipped-with-reason, "
                      f"never a silent recall cut)"))
    return rc
