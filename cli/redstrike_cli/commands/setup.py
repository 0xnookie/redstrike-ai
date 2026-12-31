"""Setup + scaffolding commands: version, doctor, install, init, and the white-box
`audit` (clone a repo -> source-granted engagement -> launch like `run`)."""
from __future__ import annotations

import json
import sys

from pathlib import Path

from .. import ui, preflight, __version__
from .._common import (
    engagement, source_audit, enginesmod,
    _operator, _ask, resolve_engagement, _load_repo_script, _parse_id_header_flag,
)
from .providers import _doctor_provider_block, _resolve_engine_name
from .run import cmd_run


def cmd_version(args, repo: Path) -> int:
    if not args.no_banner:
        ui.print_banner(f"authorized offensive security  ·  engine: Claude Code  ·  v{__version__}", hero=True)
    cb = preflight.find_claude()
    v = preflight.claude_version(cb) if cb else None
    print(ui.kv("redstrike", __version__))
    print(ui.kv("claude", (".".join(map(str, v)) if v else "not found")))
    print(ui.kv("repo", str(repo) if repo else "not located (pass --repo / set REDSTRIKE_REPO)"))
    return 0


def _doctor_workflow_pin_block(repo: Path, eng_arg: str) -> None:
    """Print the engagement's workflow-pin status in `doctor --engagement`."""
    eng = resolve_engagement(repo, eng_arg)
    if not eng:
        print(ui.warn(f"workflow pin: engagement '{eng_arg}' not found"))
        return
    wp = _load_repo_script(repo, "scripts/workflow_pin.py", "rs_cli_workflow_pin")
    if wp is None:
        print(ui.info("workflow pin: scripts/workflow_pin.py not present (skipped)"))
        return
    try:
        res = wp.verify_pin(eng, repo)
    except Exception as e:  # noqa: BLE001
        print(ui.warn(f"workflow pin: check error ({type(e).__name__})"))
        return
    print()
    print(ui.rule("workflow pin"))
    if res.get("present") and res.get("ok"):
        print(ui.ok(wp.format_drift(res)))
    else:
        print(ui.warn(wp.format_drift(res)))
        for row in (res.get("drift") or [])[:8]:
            print(ui.kv("  drift", str(row.get("path"))))


def cmd_doctor(args, repo: Path) -> int:
    # security-boundary posture audit (`doctor --security`): offline checks over host sandbox,
    # container posture, bind addresses, secret exposure, and optional engagement pins/provenance.
    if getattr(args, "security", False):
        eng_dir = None
        if getattr(args, "engagement", None):
            eng_dir = resolve_engagement(repo, args.engagement)
            if not eng_dir:
                print(ui.err(f"engagement '{args.engagement}' not found under {repo / 'engagements'}"))
                return 1
        from .. import security_audit
        res = security_audit.audit(repo, eng_dir)
        if getattr(args, "json", False):
            print(json.dumps(res, indent=2))
        else:
            if not args.no_banner:
                ui.print_banner("security-boundary audit", hero=True)
            print(ui.rule("security posture"))
            render = {"ok": ui.ok, "warn": ui.warn, "fail": ui.err}
            for c in res.get("checks") or []:
                print(render.get(c.get("status"), ui.info)(f"{c.get('id'):<24} {c.get('detail')}"))
            print()
            if res["status"] == "ok":
                print(ui.ok("security audit: OK"))
            elif res["status"] == "warn":
                print(ui.warn("security audit: warnings (see above)"))
            else:
                print(ui.err("security audit: FAILED (fix fail checks before a live run)"))
        return 0 if res.get("status") != "fail" else 1
    # Machine-readable toolchain capability snapshot. Probes the REAL execution environment (WSL on
    # Windows) for each recon/web capability's primary + fallbacks and reports ok|degraded. With
    # --engagement it ALSO writes that engagement's runtime/tooling.json (the per-engagement record
    # the launch path writes automatically). Exit non-zero when any capability is degraded.
    if args.json:
        snap = preflight.tooling_snapshot(repo)
        if args.engagement:
            eng = resolve_engagement(repo, args.engagement)
            if not eng:
                print(ui.err(f"engagement '{args.engagement}' not found under {repo / 'engagements'}"))
                return 1
            preflight.write_tooling(eng, snap)
            wp = _load_repo_script(repo, "scripts/workflow_pin.py", "rs_cli_workflow_pin")
            if wp is not None:
                try:
                    snap["workflow_pin"] = wp.verify_pin(eng, repo)
                except Exception:  # noqa: BLE001 - doctor JSON must still emit
                    pass
        print(json.dumps(snap, indent=2))
        return 0 if snap.get("overall", {}).get("status") == "ok" else 1

    if not args.no_banner:
        ui.print_banner("preflight — engine, auth, platform, tools", hero=True)
    print(ui.rule("launcher preflight"))
    try:
        engine = enginesmod.get_engine(_resolve_engine_name(args), allow_ungated=True)  # doctor reports any engine
    except KeyError as e:
        print(ui.err(str(e)))
        return 2
    gating = "" if engine.supports_tool_gating else "  (no fail-closed gating — lab/offline only)"
    print(ui.kv("engine", f"{engine.name}{gating}"))
    print(ui.kv("engines", "live-safe: " + (", ".join(enginesmod.available()) or "none")))
    try:
        checks = engine.preflight(repo)
    except NotImplementedError:
        print(ui.warn(f"engine '{engine.name}' preflight not implemented yet — skipping engine checks"))
        checks = []
    render = {"ok": ui.ok, "warn": ui.warn, "err": ui.err}
    for c in checks:
        print(render[c.level](f"{c.label:<12} {c.detail}"))
    blocking = preflight.blocking(checks)

    # Shape-A multi-provider: show the resolved provider/profile/base_url/model, base_url shape, masked
    # key presence, and the safety posture (native live-safe vs third-party lab-only/unproven). Native
    # default resolves to the trust anchor with no env mutation.
    _doctor_provider_block(engine.name)
    if getattr(args, "engagement", None):
        _doctor_workflow_pin_block(repo, args.engagement)

    forward: list[str] = []
    if args.env:
        forward.append("--env")
    if args.core:
        forward.append("--core")
    if args.all_cats:
        forward.append("--all")
    if args.missing:
        forward.append("--missing")
    forward += args.categories

    print()
    print(ui.rule("tool roster (scripts/doctor.sh)"))
    rc, out = preflight.run_doctor(repo, forward or None)
    print(out)

    if blocking:
        print(ui.err(f"{len(blocking)} blocking issue(s) — fix before `redstrike run`."))
        return 1
    return rc


def cmd_install(args, repo: Path) -> int:
    if not args.no_banner:
        ui.print_banner("install the offensive tool roster")
    script = repo / "scripts" / "install.sh"
    bash = preflight.find_bash()
    if not script.is_file():
        print(ui.err(f"scripts/install.sh not found at {script}"))
        return 2
    # On native Windows the found `bash` is usually the WSL relay shim; if it can't actually run a shell
    # (no WSL distro), don't shell into it — point the operator at the Kali Docker image instead of leaking
    # a raw `execvpe(/bin/bash)` error.
    if not bash or (preflight.is_windows() and not preflight.bash_usable(bash)):
        if preflight.is_windows():
            print(ui.warn("native Windows can't install the Linux tool roster locally."))
            for line in preflight.windows_roster_hint().splitlines():
                print(line)
            print(ui.info("then autonomous runs auto-route into it: redstrike run <eng> --autonomous"))
            return 0
        print(ui.err("bash not found — run scripts/install.sh on a Linux/WSL2 host"))
        return 127
    forward: list[str] = []
    if args.core:
        forward.append("--core")
    if args.all_cats:
        forward.append("--all")
    if args.dry_run:
        forward.append("--dry-run")
    if args.yes:
        forward.append("--yes")
    forward += args.categories
    print(ui.info("scripts/install.sh " + (" ".join(forward) or "(default: --core)")))
    print(ui.warn("installs via apt/pipx/go/… and may use sudo · Kali/Debian/Parrot (WSL2 on Windows)"))
    print()
    rc = preflight.exec_live([bash, str(script), *forward], cwd=str(repo))
    print()
    print(ui.info("re-check with: redstrike doctor"))
    return rc


def _collect_init_fields(args) -> dict:
    domains = list(args.domain or [])
    authorized_by = args.authorized_by
    confirmed = args.i_confirm_authorization

    interactive = sys.stdin.isatty() and sys.stdout.isatty()
    if interactive and (not authorized_by or not domains):
        print(ui.rule("authorization & scope intake"))
        authorized_by = authorized_by or _ask("  authorized_by (contact + written-auth reference): ")
        if not domains:
            raw = _ask("  in-scope domains (space/comma separated): ")
            domains = [d for d in raw.replace(",", " ").split() if d]
    if not authorized_by:
        raise SystemExit(ui.err("missing --authorized-by (who authorized this test)"))
    if not domains and not (args.cidr or args.url):
        raise SystemExit(ui.err("no in-scope target — pass --domain/--cidr/--url"))

    if not confirmed:
        if interactive:
            ans = _ask(
                "\n  Confirm: written authorization for this scope is on file and the window is valid? [y/N] "
            ).lower()
            confirmed = ans in ("y", "yes")
        if not confirmed:
            raise SystemExit(
                ui.err("authorization NOT confirmed — refusing to scaffold (pass --i-confirm-authorization).")
            )

    fields = engagement.build_fields(
        client=args.client,
        authorized_by=authorized_by,
        domains=domains,
        cidrs=args.cidr,
        urls=args.url,
        exclude_domains=args.exclude_domain,
        exclude_cidrs=args.exclude_cidr,
        rate_limit=args.rate_limit,
        oob=args.oob or "",
        window=engagement.default_window(args.window_days),
        notes=args.notes,
    )
    # Authorized-research traffic marker — ALWAYS resolved at scaffold time (bug-bounty/pentest ToS
    # routinely require tagging test traffic). Interactive => ask; either way --user-agent/--id-header
    # win. Persisted into scope.yaml so every run inherits it (home.py's intake does the same).
    ti = _collect_init_traffic_identity(args, interactive)
    if ti:
        fields["traffic_identity"] = ti
    return fields


def _collect_init_traffic_identity(args, interactive: bool) -> dict:
    """Resolve the authorized-research identity marker for `redstrike init`.

    Bug-bounty / pentest programs (HackerOne, Bugcrowd, Intigriti, YesWeHack) routinely REQUIRE
    testers to tag their traffic so a program's WAF/SOC attributes authorized research instead of
    blocking it. So `init` ALWAYS resolves the marker: the ``--user-agent`` / ``--id-header`` flags
    take precedence; otherwise, in an interactive session, it ASKS (mirroring the home-screen intake
    and `traffic-identity.md` §0). The marker is operator-chosen and the VALUE stays optional — a
    non-interactive scaffold with neither flag prints a one-line advisory and proceeds (byte-identical
    scope.yaml). A malformed ``--id-header`` flag ABORTS the scaffold (fail-closed, same guard as the
    run path); a malformed interactive entry is warned and ignored."""
    ua = (getattr(args, "user_agent", None) or "").strip()
    raw_hdr = getattr(args, "id_header", None)
    hdr = ""
    if raw_hdr is not None and str(raw_hdr).strip():
        parsed = _parse_id_header_flag(raw_hdr)
        if parsed is None:
            raise SystemExit(ui.err("--id-header must be 'Name: Value' — an HTTP token name and a value "
                                    "with no line breaks, e.g. --id-header 'X-Bug-Bounty: myhandle'"))
        hdr = f"{parsed[0]}: {parsed[1]}"

    if not ua and not hdr and interactive:
        print(ui.rule("traffic identity"))
        print(ui.info("Many bug-bounty programs require you to tag test traffic (check the program "
                      "policy). Enter skips each."))
        ua = (_ask("  Research User-Agent (e.g. redstrike-h1-<handle>/1) [skip]: ") or "").strip()
        raw2 = (_ask("  Identifier header 'Name: Value' (e.g. 'X-Bug-Bounty: <handle>') [skip]: ") or "").strip()
        if raw2:
            parsed = _parse_id_header_flag(raw2)
            if parsed is None:
                print(ui.warn("  ignoring header — expected 'Name: Value' with a colon and no line breaks."))
            else:
                hdr = f"{parsed[0]}: {parsed[1]}"

    ti: dict = {}
    if ua:
        ti["user_agent"] = ua
    if hdr:
        ti["header"] = hdr
    if not ti and not interactive:
        print(ui.info("no research identifier set — if the program requires one, pass "
                      "--user-agent/--id-header, or set $RS_USER_AGENT/$RS_ID_HEADER at run time."))
    return ti


def cmd_init(args, repo: Path) -> int:
    if not args.no_banner:
        ui.print_banner("new engagement")
    fields = _collect_init_fields(args)
    try:
        eng_dir = engagement.scaffold(repo, fields, operator=_operator(), force=args.force)
    except FileExistsError as e:
        print(ui.err(str(e)))
        return 1
    print(ui.ok(f"engagement scaffolded: {eng_dir.relative_to(repo)}"))
    print(ui.kv("scope", str((eng_dir / "scope.yaml").relative_to(repo))))
    print(ui.kv("authz", fields["authorized_by"]))
    print(ui.kv("in-scope", ", ".join(fields["in_scope"]["domains"]) or "—"))
    print(ui.kv("window", f"{fields['window']['start']} .. {fields['window']['end']}"))
    print()
    print(ui.info(f"review scope.yaml, then: redstrike run {eng_dir.name}"))
    return 0


def cmd_audit(args, repo: Path) -> int:
    """Paste a repo URL → a white-box source-audit engagement. Clone the repo (shallow, untrusted —
    no code executed) into engagements/<id>/source/, scaffold a source-granted scope.yaml carrying
    the shared `source:` block + the authorization record, then launch the run the SAME way
    `redstrike run` does (unless --no-launch). Mirrors `init`'s authorization gate."""
    if not args.no_banner:
        ui.print_banner("white-box source audit")

    # 1) Validate/normalize the URL up front — fail before any prompt or filesystem work.
    try:
        url = source_audit.normalize_url(args.repo_url)
    except ValueError as e:
        print(ui.err(f"invalid repository URL: {e}"))
        return 2

    # 2) Authorization gate (same assertion the init flow records).
    authorized_by = args.authorized_by
    confirmed = args.i_confirm_authorization
    interactive = sys.stdin.isatty() and sys.stdout.isatty()
    if interactive and not authorized_by:
        print(ui.rule("authorization & scope intake"))
        authorized_by = _ask("  authorized_by (contact + written-auth reference): ")
    if not authorized_by:
        print(ui.err("missing --authorized-by (who authorized this source audit)"))
        return 2
    if not confirmed:
        if interactive:
            ans = _ask(
                "\n  Confirm: written authorization to audit this source is on file and the window is valid? [y/N] "
            ).lower()
            confirmed = ans in ("y", "yes")
        if not confirmed:
            print(ui.err("authorization NOT confirmed — refusing to clone/scaffold (pass --i-confirm-authorization)."))
            return 2

    # 3) Resolve the engagement id + dir; refuse to clobber an existing one unless --force.
    client = args.client or source_audit.repo_name_from_url(url)
    eid = engagement.engagement_id(client)
    eng_dir = repo / "engagements" / eid
    source_dir = eng_dir / "source"
    if (eng_dir / "scope.yaml").exists() and not args.force:
        print(ui.err(f"engagement already exists: {eng_dir.relative_to(repo)} (use --force to overwrite)"))
        return 1

    # 4) Clone the (untrusted) repo. Only this invocation's fresh artifacts are cleaned up on failure.
    created_dir = not eng_dir.exists()
    if args.force and source_dir.exists():
        source_audit.rmtree_safe(source_dir)
    eng_dir.mkdir(parents=True, exist_ok=True)
    print(ui.info(f"cloning {url} → {source_dir.relative_to(repo)}  (shallow · untrusted · no code executed)…"))
    try:
        info = source_audit.clone(url, source_dir, branch=args.branch, timeout=args.clone_timeout)
    except source_audit.CloneError as e:
        # Surface the failure (never a silent no-op) and remove only what this run created.
        print(ui.err(f"clone failed: {e}"))
        source_audit.rmtree_safe(eng_dir if created_dir else source_dir)
        return 1
    print(ui.ok(f"cloned · commit {info['commit'][:12]} · branch {info['branch'] or '(detached)'}"))

    # 5) Scaffold the source-granted scope.yaml. The repo URL is recorded as the in-scope target so
    #    the shared launch gate (authorization + a target + a window) is satisfied unchanged.
    source_block = source_audit.build_source_block(url, "source/", info["commit"], info["branch"])
    fields = engagement.build_fields(
        client=client,
        authorized_by=authorized_by,
        domains=[],
        urls=[url],
        window=engagement.default_window(args.window_days),
        source=source_block,
        notes="White-box source audit of the cloned repository. Written authorization on file before the window opens.",
    )
    try:
        engagement.scaffold(repo, fields, operator=_operator(), force=args.force)
    except FileExistsError as e:
        print(ui.err(str(e)))
        # Don't leave this run's clone behind to wedge the next `redstrike audit` of the same repo.
        source_audit.rmtree_safe(eng_dir if created_dir else source_dir)
        return 1
    print(ui.ok(f"source-granted engagement scaffolded: {eng_dir.relative_to(repo)}"))
    print(ui.kv("scope", str((eng_dir / "scope.yaml").relative_to(repo))))
    print(ui.kv("authz", authorized_by))
    print(ui.kv("source", f"{url} @ {info['commit'][:12]} ({info['branch'] or 'detached'})"))
    print(ui.kv("local", str(source_dir.relative_to(repo))))
    print(f"engagement_id={eid}")   # machine-readable id for the control plane (plain, no ANSI)

    if args.no_launch:
        print()
        print(ui.info(f"review scope.yaml, then: redstrike run {eid}"))
        return 0

    # 6) Launch via the SAME mechanism as `redstrike run` (interactive gated, or --autonomous).
    print()
    args.engagement = eid
    return cmd_run(args, repo)
