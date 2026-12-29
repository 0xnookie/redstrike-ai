"""`redstrike` — launch Claude Code as a scoped, gated pentest engine.

Subcommands: doctor | init | run | verify | status | version.
v1 is interactive and human-gated; autonomous headless (-p) is a later milestone.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

# Hot-path import hygiene: the launcher is invoked constantly (version/status/--help, and the
# console/fleet shell out to it for liveness), so only the LIGHT, always-needed modules are imported
# eagerly here. Everything heavy or command-specific — above all the autonomous stack (`runloop` pulls
# `concurrent.futures`; `fleet` pulls `runloop`), the curl parser, and the source-audit cloner — is a
# `_LazyModule` that imports on first attribute access. This keeps a trivial command at ~stdlib import
# cost (~29 ms here) instead of loading the whole package (~70 ms). build_parser() runs on EVERY
# invocation, so it must NOT touch a lazy module (that would force the import every run): the
# fleet / source-audit arg defaults are inlined there as literals, guarded against drift by
# tests/test_lazy_imports.py. `accounts` stays eager because build_parser reads accounts.STATUSES for
# an argument's `choices` (and it is stdlib-light).
from . import __version__, accounts, gate, preflight, ui
from . import scope as scopemod


class _LazyModule:
    """A stand-in for a submodule that imports it on first attribute access and caches it, so every
    `alias.attr` call site works unchanged while the import itself is deferred off the hot path.
    Never reference one of these from build_parser() or at module scope — that defeats the deferral."""
    __slots__ = ("_modname", "_mod")

    def __init__(self, modname: str) -> None:
        self._modname = modname
        self._mod = None

    def __getattr__(self, attr):
        mod = self._mod
        if mod is None:
            import importlib
            mod = importlib.import_module(self._modname, __package__)
            self._mod = mod
        return getattr(mod, attr)


runloop = _LazyModule(".runloop")
launch = _LazyModule(".launch")
curlparse = _LazyModule(".curlparse")
session_sources = _LazyModule(".session_sources")
diagnostics = _LazyModule(".diagnostics")
engagement = _LazyModule(".engagement")
reasoning_trace = _LazyModule(".reasoning_trace")
source_audit = _LazyModule(".source_audit")
containment = _LazyModule(".containment")
browserbackendmod = _LazyModule(".browser_backend")
approvalsmod = _LazyModule(".approvals")
fleetmod = _LazyModule(".fleet")
homemod = _LazyModule(".home")
enginesmod = _LazyModule(".engines")
loginmod = _LazyModule(".login_replay")
retestmod = _LazyModule(".retest")
nlscopemod = _LazyModule(".nl_scope")
notifiermod = _LazyModule(".notifier")
settingsmod = _LazyModule(".settings")
completionmod = _LazyModule(".completion")


def _is_repo(p: Path) -> bool:
    return (p / "skills" / "_contract" / "verify_completion.py").is_file()


def bootstrap_cache() -> Path:
    """Where `redstrike bootstrap` clones the skills payload so a pipx-installed launcher (which ships
    no repo) can find it. Lives beside the existing global config (~/.redstrike/)."""
    return Path.home() / ".redstrike" / "repo"


def repo_root(override: str | None = None) -> Path | None:
    """Locate the redstrike-ai repo: explicit flag > env > cwd-walk > in-repo package > bootstrap cache.

    Returns None when installed out-of-tree and none of those resolve (the caller then
    asks for --repo / REDSTRIKE_REPO / `redstrike bootstrap`) — never a bogus venv/site-packages path.
    """
    if override:
        return Path(override).resolve()
    env = os.environ.get("REDSTRIKE_REPO")
    if env:
        return Path(env).resolve()
    here = Path.cwd().resolve()
    for p in [here, *here.parents]:
        if _is_repo(p):
            return p
    cand = Path(__file__).resolve().parents[2]  # editable / in-repo (PYTHONPATH=cli)
    if _is_repo(cand):
        return cand
    cache = bootstrap_cache()  # a `redstrike bootstrap` clone (pipx/PyPI install, no repo on disk)
    return cache.resolve() if _is_repo(cache) else None


def _operator() -> str:
    return os.environ.get("USER") or os.environ.get("USERNAME") or "unknown"


def _force_utf8() -> None:
    """Emit UTF-8 regardless of console codepage (prevents Windows mojibake/crashes)."""
    for s in (sys.stdout, sys.stderr):
        try:
            s.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        except Exception:
            pass


def _ask(prompt: str) -> str:
    try:
        return input(prompt).strip()
    except EOFError:
        return ""


def resolve_engagement(repo: Path, arg: str) -> Path | None:
    p = Path(arg)
    if p.is_dir():
        return p.resolve()
    cand = repo / "engagements" / arg
    if cand.is_dir():
        return cand.resolve()
    return None


# --- commands --------------------------------------------------------------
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
        from . import security_audit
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


_DEFAULT_REPO_URL = "https://github.com/0xnookie/redstrike-ai"


def cmd_bootstrap(args, repo: Path | None) -> int:
    """Fetch the skills payload a pipx/PyPI-installed launcher ships WITHOUT, cloning it to the cache
    `repo_root` resolves by default (~/.redstrike/repo). Clones on first run, fast-forwards after.

    `redstrike` is a thin launcher: the engine (Claude Code) runs the repo's skills/scripts, so an
    out-of-tree install needs the repo on disk. This is that one-time step — no secret, just a clone."""
    if not args.no_banner:
        ui.print_banner("bootstrap the redstrike skills payload")
    git = shutil.which("git")
    if not git:
        print(ui.err("git not found — install git, or clone the repo and pass --repo / set REDSTRIKE_REPO"))
        return 127
    url = args.repo_url or os.environ.get("REDSTRIKE_REPO_URL") or _DEFAULT_REPO_URL
    target = bootstrap_cache()
    already = _is_repo(target)
    if already and not args.force:
        print(ui.info(f"updating existing clone at {target}"))
        cmd = [git, "-C", str(target), "pull", "--ff-only"]
    else:
        if target.exists() and args.force:
            shutil.rmtree(target, ignore_errors=True)
        target.parent.mkdir(parents=True, exist_ok=True)
        cmd = [git, "clone", "--depth", "1"]
        if args.ref:
            cmd += ["--branch", args.ref]
        cmd += [url, str(target)]
        print(ui.info(f"cloning {url} -> {target}"))
    try:
        rc = subprocess.run(cmd).returncode
    except OSError as e:
        print(ui.err(f"git failed: {e}"))
        return 1
    if rc != 0:
        print(ui.err(f"git exited {rc}"))
        return rc
    if not _is_repo(target):
        print(ui.err(f"clone did not produce a redstrike-ai repo at {target} (missing skills/_contract)"))
        return 1
    print()
    print(ui.info(f"payload ready at {target} — `redstrike` now resolves it automatically"))
    print(ui.info("next: redstrike doctor"))
    return 0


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


def _console_requested(args) -> bool:
    if getattr(args, "console", False):
        return True
    return os.environ.get("REDSTRIKE_CONSOLE", "").strip().lower() in ("1", "true", "yes", "on")


def maybe_launch_console(args, repo: Path) -> None:
    """After a run, optionally bring up the console (idempotent — reuses a running one)."""
    if _console_requested(args):
        print()
        print(ui.ok("bringing up the web console over engagements/ …"))
        launch.launch_console(repo, port=getattr(args, "console_port", 8787))
    else:
        print("  tip: view results in the web console — `redstrike console`")


def _warn_scope_integrity(prep) -> None:
    """Surface a scope.yaml drift (vs the fingerprint acknowledged at init) before launch."""
    w = getattr(prep, "scope_integrity_warning", "")
    if w:
        print(ui.warn(w))


def _warn_enablement_ask(prep) -> None:
    """(D4) Surface the ONE consolidated up-front enablement ask before launch (gate-ON autonomous): names each
    enablement a faithful pass needs + the provide-or-waive one-step fixes. Silent when nothing is needed."""
    w = getattr(prep, "enablement_ask", "")
    if w:
        print(ui.warn(w))


def _warn_workflow_pin(prep) -> None:
    """ Surface skills/agents/policy drift vs the engagement-start workflow pin before launch."""
    w = getattr(prep, "workflow_pin_warning", "")
    if w:
        print(ui.warn(w))


def _warn_mcp_pin(prep) -> None:
    """ Surface governed-MCP config/tool-descriptor drift vs the approved pin before launch."""
    w = getattr(prep, "mcp_pin_warning", "")
    if w:
        print(ui.warn(w))


def _read_runtime_scope(eng_dir: Path) -> dict:
    """Best-effort read of the derived runtime/scope.json projection (D2 browser-backend resolution reads
    `enablements.browser_backend` from it). Returns {} on any error — never raises."""
    try:
        return json.loads((eng_dir / "runtime" / "scope.json").read_text(encoding="utf-8"))
    except Exception:
        return {}


def _warn_no_sandbox() -> None:
    """Promote the 'no OS sandbox / network confinement OFF' check to a visible banner on the run
    path (not just buried in `doctor`): without the OS sandbox, the scope gate is the only boundary.
    Platform-aware remediation — on a non-Linux host (e.g. native Windows) the fix is the hardened Kali
    Docker image (no WSL2/Linux setup needed); on a Linux host it is installing bwrap + socat."""
    ok, detail = preflight.sandbox_status()
    if not ok:
        print()
        print(ui.rule("network confinement"))
        print(ui.warn(detail))
        if not preflight.on_linux():
            print(ui.warn("fix: autonomous runs auto-route into the hardened Kali Docker image "
                          "(redstrike-ai:latest) when Docker Desktop is available — build it once with "
                          "`docker compose -f docker/docker-compose.yml build`. Pass --no-container to run "
                          "locally unconfined instead."))
        else:
            print(ui.warn("fix: install the OS sandbox deps (bwrap + socat) to confine the run."))
        print()


def _containment_preflight(args, repo: Path, eng_dir: Path, scope: dict) -> int | None:
    """3-tier launch containment for an AUTONOMOUS run: live OS sandbox → hardened Kali Docker container →
    warn+run (`containment.plan_launch`). Returns a terminal exit code to STOP `cmd_run` (a fail-closed
    refusal, or the routed container's exit code), or None to proceed with the LOCAL launch. INTERACTIVE
    runs and sandboxed Linux hosts are unchanged; a `require_confinement` engagement still fails closed
    unless `--allow-no-sandbox` records an audited override. On a non-Linux host with no OS sandbox the
    run AUTO-routes into the Docker image (so a Windows operator needs only Docker Desktop) unless
    `--no-container` forces a local unconfined run."""
    sandbox_ok, sandbox_detail = preflight.sandbox_status()
    # Only probe Docker when a route could actually happen: never on a dry run, with --no-container, on a
    # live sandbox, or on a Linux host — this keeps `docker info` off the common paths (and out of tests).
    probe = not (getattr(args, "no_container", False) or getattr(args, "dry_run", False)
                 or sandbox_ok or preflight.on_linux())
    docker_ok = preflight.docker_available() if probe else False
    decision = containment.plan_launch(
        scope, autonomous=True, sandbox_ok=sandbox_ok, sandbox_detail=sandbox_detail,
        on_linux=preflight.on_linux(), docker_ok=docker_ok, in_container=preflight.in_container(),
        allow_no_sandbox=getattr(args, "allow_no_sandbox", False),
        dry_run=bool(getattr(args, "dry_run", False)),
    )
    if decision.action == containment.REFUSE:
        print()
        print(ui.rule("containment preflight (fail-closed)"))
        print(ui.err(decision.message))
        print(ui.err("launch REFUSED — run the engagement on a WSL2/Linux host with the OS sandbox "
                     "(bwrap + socat) live, or record an explicit, audited override by re-running with "
                     "--allow-no-sandbox."))
        return 2
    if decision.action == containment.OVERRIDE:
        path = containment.record_override(
            eng_dir / "runtime", operator=_operator(), sandbox_detail=sandbox_detail,
            source=decision.source or containment.require_source(scope))
        print()
        print(ui.rule("containment preflight (fail-closed)"))
        print(ui.warn("OS network confinement is NOT live and this engagement REQUIRES it — proceeding "
                      "under an explicit operator override (--allow-no-sandbox); the scope gate is the "
                      "only boundary."))
        print(ui.warn(f"override recorded on the engagement record: {path}"))
        return None
    if decision.action == containment.ROUTE_CONTAINER:
        return _route_to_container(args, repo, eng_dir, sandbox_detail)
    return None


# Host env vars auto-forwarded (by NAME, never by value) into the auto-routed container, so it reuses
# whatever engine auth the operator already has — no hand-edited docker/.env needed.
_CONTAINER_AUTH_ENV = ("CLAUDE_CODE_OAUTH_TOKEN", "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN",
                       "ANTHROPIC_BASE_URL", "ANTHROPIC_MODEL")


def _build_kali_image(repo: Path) -> int:
    """`docker compose build` the hardened Kali image (redstrike-ai:latest). Returns the build's exit
    code (127 if docker/compose file is unavailable). This is a heavy, local operation — callers get the
    operator's consent (an explicit `container build`, or a y/N prompt on the auto-route) before calling."""
    compose = repo / "docker" / "docker-compose.yml"
    if not compose.is_file():
        print(ui.err(f"docker-compose.yml not found at {compose}"))
        return 2
    if not shutil.which("docker"):
        print(ui.err("docker not found on PATH — install Docker Desktop first."))
        return 127
    cmd = ["docker", "compose", "-f", str(compose), "build"]
    print(ui.info("building the hardened Kali image (redstrike-ai:latest) — first build takes minutes "
                  "(a few GB; the default --core tool roster)."))
    print("  " + shlex.join(cmd))
    return preflight.exec_live(cmd, cwd=str(repo))


def _route_to_container(args, repo: Path, eng_dir: Path, sandbox_detail: str) -> int | None:
    """No OS sandbox on a non-Linux host (e.g. native Windows): run the AUTONOMOUS engagement in the
    hardened Kali Docker container (redstrike-ai:latest) — the full tool roster + the engine are baked in,
    so the operator needs only Docker Desktop, not a WSL2/Linux install. Reuses the operator's existing
    engine auth (host env tokens forwarded by name) and offers to build the image when it is missing.
    Returns the container's exit code, or None to FALL BACK to a local (unconfined) run when the container
    can't be built/started."""
    ec = _load_repo_script(repo, "scripts/engage_container.py", "rs_cli_engage_container")
    if ec is None:
        print(ui.warn("engage_container.py not found — running locally UNCONFINED (scope gate only)."))
        return None
    image = getattr(args, "image", None) or ec.DEFAULT_IMAGE

    # Auth made easy: forward whatever engine auth the host already has, by NAME (value stays out of the
    # argv / printed plan). An explicit --container-env-file / docker/.env still works alongside it.
    passthrough = [k for k in _CONTAINER_AUTH_ENV if os.environ.get(k)]
    env_file = (getattr(args, "container_env_file", "") or
                os.environ.get("REDSTRIKE_CONTAINER_ENV_FILE", "") or "")
    if not env_file:
        cand = repo / "docker" / ".env"
        env_file = str(cand) if cand.is_file() else ""

    # Carry the operator's run flags through to the inner autonomous launch.
    inner: list[str] = []
    if getattr(args, "resume", False):
        inner.append("--resume")
    if getattr(args, "model", None):
        inner += ["--model", str(args.model)]
    if getattr(args, "max_turns", None):
        inner += ["--max-turns", str(args.max_turns)]
    if getattr(args, "max_budget_usd", None) is not None:
        inner += ["--max-budget-usd", str(args.max_budget_usd)]
    try:
        argv = ec.build_run_argv(
            eng_dir, image=image, env_file=env_file or None, extra_command=inner,
            extra_env={"REDSTRIKE_IN_CONTAINER": "1"}, passthrough_env=passthrough)
    except Exception as exc:  # noqa: BLE001
        print(ui.err(f"could not build the container launch ({exc}) — running locally UNCONFINED."))
        return None

    print()
    print(ui.rule("containment: routing into the hardened Kali container"))
    print(ui.info(f"no OS sandbox on this host; running the engagement in Docker ({image}). "
                  f"Pass --no-container to run locally (unconfined) instead."))

    # Easier: build the image here if it isn't present yet (with consent), instead of failing cryptically.
    if not preflight.docker_image_present(image):
        if _confirm_build(image):
            rc = _build_kali_image(repo)
            if rc != 0:
                print(ui.err(f"image build failed (exit {rc}); not launching the container."))
                return rc
        else:
            print(ui.warn(f"image {image} is not built. Build it, then re-run:"))
            print("  redstrike container build      # or: docker compose -f docker/docker-compose.yml build")
            return 2

    # Auth status line (after any build): reassure or guide, but never print a token.
    if passthrough:
        print(ui.ok(f"engine auth: forwarding host {', '.join(passthrough)} into the container."))
    elif env_file:
        print(ui.ok(f"engine auth: using env-file {env_file}."))
    else:
        print(ui.warn("engine auth: none detected for the container — set CLAUDE_CODE_OAUTH_TOKEN or "
                      "ANTHROPIC_API_KEY in this shell (auto-forwarded), or docker/.env; see docker/README.md."))

    print("  " + shlex.join(argv))
    try:
        rc = subprocess.run(argv, check=False).returncode
    except FileNotFoundError:
        print(ui.warn("docker not found at launch — running locally UNCONFINED (scope gate only)."))
        return None
    if rc != 0:
        print(ui.warn(f"container exited {rc}. Rebuild the image with `redstrike container build` if it is "
                      f"stale/missing, or check engine auth (docker/README.md)."))
    return rc


def _confirm_build(image: str) -> bool:
    """Ask (interactive TTY only) whether to build the missing container image now. Building is a heavy,
    long local operation, so never do it silently: on a non-interactive/headless run return False (the
    caller then prints the one-line build command and stops) rather than blocking on a prompt."""
    try:
        if not sys.stdin.isatty():
            return False
        ans = input(ui.warn(f"image {image} is not built. Build it now? (minutes) [y/N] "))
        return ans.strip().lower() in ("y", "yes")
    except (EOFError, KeyboardInterrupt):
        return False


def _prelaunch_artifacts(eng_dir: Path, repo: Path) -> None:
    """At hunt start, produce the derived launch artifacts the executors depend on but that nothing
    else writes. Called ONCE from `cmd_run` before the interactive/autonomous split, so it covers
    BOTH modes:
      • materialize `runtime/auth.env` from the stored test-account creds, so a registered 2nd
        identity actually reaches the executors (every skill reference to auth.env is a READER);
      • snapshot the REAL toolchain (WSL on Windows) into `runtime/tooling.json`, so a missing recon
        primary (httpx/dnsx/subfinder/naabu) that silently falls back to nmap/dig is a recorded
        health NOTE the diagnostics outcome can read, not an invisible degradation.
    Best-effort: a failure here never blocks a launch and never prints a secret."""
    try:
        n = accounts.account_count(eng_dir)
        p = accounts.materialize(eng_dir)
        if p is not None:
            print(ui.ok(f"auth.env materialized for the executors ({n} "
                        f"identit{'y' if n == 1 else 'ies'}) · {p}"))
    except Exception:
        pass
    try:
        snap = preflight.tooling_snapshot(repo)
        path = preflight.write_tooling(eng_dir, snap)
        ov = snap.get("overall", {})
        if ov.get("status") == "degraded":
            dc = ov.get("degraded_count", 0)
            print(ui.warn(f"toolchain degraded: {dc} recon capabilit{'y' if dc == 1 else 'ies'} "
                          f"missing their primary (fallback in use) — see {path}"))
        else:
            print(ui.ok(f"toolchain ok — recon primaries present · {path}"))
    except Exception:
        pass


def _post_run_gate(repo: Path, eng_dir: Path, res, *, prep=None, mode: str = "interactive",
                   loop=None, run_log=None) -> int:
    """Run the mechanical completion + coverage gate after an engine run, then write the per-run
    diagnostics record and surface the OUTCOME. The engine itself can't self-gate between phases,
    so this is where the gates become mechanical rather than model-discretion. If the engine exited
    clean (rc 0) but the gate flags gaps (malformed findings, missing evidence, a category left
    `pending`), surface it in the exit code so an unattended caller sees the failure; a non-zero
    engine rc is left as-is.

    For an autonomous looped run this runs ONCE after the whole loop: ``res`` reflects the whole run
    (last leg's summary + cumulative cost + first→last bounds) and ``loop`` carries the loop's stop
    reason so the diagnostics outcome is honest (completed vs budget-truncated vs blocked).

    ``res`` is the engine's ``RunResult`` (an int is still tolerated for back-compat)."""
    rc = getattr(res, "rc", res)
    print()
    print(ui.rule("post-run gate"))
    grc = gate.verify(repo, eng_dir)
    if grc == 0:
        print(ui.ok("gate clear — findings well-formed, category coverage accounted for"))
    elif rc == 0:
        print(ui.warn("engine exited clean, but the completion/coverage gate flagged gaps (above) — not report-ready"))
    # Diagnostics (reliability/observability): classify WHY this run produced what it did and record
    # it — for INTERACTIVE runs too (they captured nothing before). Must never alter the exit code.
    record = None
    try:
        record = _emit_diagnostics(eng_dir, res, prep=prep, mode=mode, gate_rc=grc, loop=loop)
    except Exception:
        pass
    # Run notification (long autonomous runs): POST a REDACTED run summary to a configured generic
    # outbound webhook. Default OFF (no webhook → no-op). Hooked to the diagnostics OUTCOME record, the
    # loop result, the accepted Critical/High findings, and the loop's emit lines (``run_log``). Never
    # alters the exit code; a send failure is one warning.
    if record is not None:
        try:
            notifiermod.notify_run(eng_dir, record, loop=loop, run_log=run_log,
                                   emit=lambda line: print(line))
        except Exception:
            pass
    # Reasoning-provenance trace (runtime/reasoning_trace.json): a persisted, entity-keyed lineage of
    # HOW findings came to be (goal -> intent/hypothesis -> fact/evidence -> finding), for the console's
    # exploration graph. Strictly additive + crash-safe; a failure degrades (one warning) but never
    # alters the exit code or aborts the run.
    _emit_reasoning_trace(eng_dir)
    if grc != 0 and rc == 0:
        return grc
    return rc


def _emit_reasoning_trace(eng_dir: Path) -> None:
    """Derive + persist the reasoning-provenance trace. Best-effort: a write error is SURFACED (a
    warning, never a silent no-op per the diagnostics discipline) but is non-fatal — the run and the
    graph work without it."""
    try:
        trace = reasoning_trace.assemble(eng_dir)
        path = reasoning_trace.write(eng_dir, trace)
        n_find = sum(1 for n in trace.get("nodes", []) if n.get("kind") == reasoning_trace.FINDING)
        print(ui.info(f"reasoning trace: {path}  ({len(trace.get('nodes', []))} nodes · {n_find} findings)"))
    except Exception as exc:  # noqa: BLE001 — surface, don't abort
        print(ui.warn(f"reasoning trace: could not write runtime/reasoning_trace.json ({exc}) — "
                      f"the exploration-graph provenance overlay will be absent this run"))


def _emit_diagnostics(eng_dir: Path, res, *, prep, mode: str, gate_rc: int, loop=None) -> None:
    summary = getattr(res, "summary", None)
    if isinstance(summary, str):  # the empty-string default == no captured summary (interactive)
        summary = None
    record = diagnostics.assemble(
        eng_dir,
        session=getattr(prep, "session_id", "") if prep else "",
        mode=mode,
        started=getattr(res, "started", ""),
        ended=getattr(res, "ended", ""),
        engine_rc=getattr(res, "rc", 0),
        gate_rc=gate_rc,
        summary=summary,
    ).to_record()
    # Overlay the whole-run loop outcome so a budget-truncated / stuck / blocked autonomous run is
    # recorded as degraded-with-a-reason (coverage partial), never silently "clean".
    if loop is not None:
        record = runloop.annotate_record(record, loop)
    diagnostics.write(eng_dir, record)
    # A5: for an AUTONOMOUS run, derive + persist the per-engagement auto-resume outcome (trigger reason, #
    # resumes, final reason, reached_done) from the now-written diagnostics runs[] — MEASURED from the real run
    # records, so `benchmark.py --resume-success` can later summarize how often auto-resume drove partials to
    # DONE. Best-effort; a no-op for an interactive run. Runs AFTER diagnostics.write so the current run counts.
    if loop is not None or mode == "autonomous":
        try:
            runloop.write_resume_outcome(eng_dir)
        except Exception:
            pass
    _print_outcome(eng_dir, record)
    return record


def _print_outcome(eng_dir: Path, record: dict) -> None:
    """Prominent CLI block: the OUTCOME, and — when not healthy — WHY it produced nothing plus the
    transport-health line, so an empty engagement is never silently indistinguishable from a clean one."""
    outcome = record.get("outcome", "")
    healthy = outcome in (diagnostics.PRODUCED, diagnostics.CLEAN)
    print()
    print(ui.rule("outcome diagnostics"))
    line = f"OUTCOME: {outcome}"
    print((ui.ok if healthy else ui.warn)(line))
    if not healthy and record.get("degraded_reason"):
        print(ui.warn(f"produced nothing because: {record['degraded_reason']}"))
    overall = (record.get("transport_health") or {}).get("overall") or {}
    if overall.get("status") in ("degraded", "blocked"):
        worst = overall.get("worst_host") or "the target"
        pct = round(float(overall.get("block_rate", 0.0) or 0.0) * 100)
        waf = diagnostics._worst_host_waf(record.get("transport_health") or {}, overall.get("worst_host"))
        tail = f" ({waf})" if waf else ""
        print(ui.warn(f"{pct}% of requests to {worst} blocked/challenged{tail} — coverage UNRELIABLE"))
    print(ui.info(f"diagnostics: {eng_dir / 'runtime' / 'diagnostics.json'}  (+ error.log)"))


def cmd_console(args, repo: Path) -> int:
    target = repo / "engagements"
    if args.engagement:
        eng = resolve_engagement(repo, args.engagement)
        if not eng:
            print(ui.err(f"engagement '{args.engagement}' not found"))
            return 1
        target = eng
    if not args.no_banner:
        ui.print_banner("console")
    argv = launch.launch_console(
        repo, target=target, port=args.port,
        background=args.background, open_browser=not args.no_open, dry_run=args.dry_run,
    )
    if args.dry_run:
        print("  " + " ".join(shlex.quote(a) for a in argv))
    return 0


def cmd_run(args, repo: Path) -> int:
    eng_dir = resolve_engagement(repo, args.engagement)
    if not eng_dir:
        print(ui.err(f"engagement '{args.engagement}' not found under {repo / 'engagements'}"))
        return 1
    model_for_engine = getattr(args, "model", None)
    engine_name = _resolve_engine_name(args, model=model_for_engine)
    try:
        engine = enginesmod.get_engine(engine_name)
    except (KeyError, RuntimeError) as e:
        print(ui.err(str(e)))
        return 2
    if engine.name == enginesmod.DEFAULT_ENGINE and model_for_engine:
        from . import local_models as _lm_check
        if _lm_check.looks_like_opencode_model(model_for_engine):
            print(ui.err(f"model '{model_for_engine}' is an opencode/local model id, but engine "
                         f"'{engine.name}' was explicitly selected -- drop --engine or use --engine opencode"))
            return 2
    if not args.no_banner:
        suffix = "  ·  AUTONOMOUS" if args.autonomous else ""
        if engine.name != enginesmod.DEFAULT_ENGINE:
            suffix += f"  ·  engine: {engine.name}"
        ui.print_banner(f"engagement {eng_dir.name}" + suffix, hero=True)

    _warn_no_sandbox()
    # Shape-A multi-provider: resolve + APPLY the active provider/profile env (default = native, a no-op)
    # and GATE a third-party (unproven) selection behind the explicit opt-in, BEFORE any engine spawn.
    # cmd_run is the single spawn chokepoint — interactive, autonomous, and the auto-resume supervisor all
    # funnel through here — so the one-time data-egress warning fires exactly once. Robust to a missing /
    # half-built providers module (falls back to today's native behavior; the default path is unchanged).
    if engine.name == "opencode":
        rc = _apply_opencode_model(args)
    else:
        rc = _apply_provider_env(args)
    if rc is not None:
        return rc
    # Authorized-research traffic marker (bug-bounty / pentest ToS): export the engagement's
    # User-Agent / identifier header to the env so rs_http, the worker tree, and the engine's curl +
    # browser all stamp the same marker on in-scope traffic. Fail-closed on a malformed --id-header.
    rc = _apply_traffic_identity(args, eng_dir)
    if rc is not None:
        return rc
    # Hunt-start artifacts (auth.env materialize + toolchain snapshot) for BOTH modes — runs here,
    # before the autonomous split, since _run_autonomous is reached only through this path.
    _prelaunch_artifacts(eng_dir, repo)

    # Autonomous on the native engine defaults to Opus 4.6 (see launch.AUTONOMOUS_DEFAULT_MODEL) when the
    # operator has pinned NO model by any means. Applied AFTER _apply_provider_env, which has already
    # written ANTHROPIC_MODEL into the env for a config/provider/profile selection (and for every
    # third-party gateway); the pure-native default leaves it unset. So the ANTHROPIC_MODEL check both
    # respects an operator's configured/exported model and avoids feeding a bare Anthropic slug to a
    # gateway that would reject it — the 4.6 default fills in only when nothing else chose a model.
    if (args.autonomous and not getattr(args, "model", None)
            and not _provider_selection_requested(args)
            and engine.name == enginesmod.DEFAULT_ENGINE
            and not os.environ.get("ANTHROPIC_MODEL")):
        args.model = launch.AUTONOMOUS_DEFAULT_MODEL

    if args.autonomous:
        # C3: --auto-resume is DEFAULT ON for --autonomous (so a bare `redstrike run <id> --autonomous` drives
        # to completion across resumed legs instead of stopping at the first ceiling/partial), bounded by
        # REDSTRIKE_MAX_RESUMES. `--no-auto-resume` opts out (const False); an explicit `--auto-resume` is True;
        # None (neither flag) resolves to the autonomous default. A --dry-run never enters the supervisor.
        auto_resume = getattr(args, "auto_resume", None)
        if auto_resume is None:
            auto_resume = True
        if auto_resume and not args.dry_run:
            return _run_autonomous_supervised(args, repo, eng_dir, engine)
        return _run_autonomous(args, repo, eng_dir, engine)

    try:
        prep = engine.prepare(eng_dir, repo, sys.executable)
    except (FileNotFoundError, ValueError) as e:
        print(ui.err(str(e)))
        return 1

    for line in scopemod.summary_lines(prep.scope):
        print(f"  {line}")
    _warn_scope_integrity(prep)
    _warn_enablement_ask(prep)
    _warn_workflow_pin(prep)
    _warn_mcp_pin(prep)
    try:
        launch.apply_coverage_profile(eng_dir, repo, sys.executable,
                                      _resolve_coverage_profile(args, prep))
    except Exception:
        pass

    problems = engine.gate(prep)
    if problems:
        print()
        for p in problems:
            print(ui.err(p))
        print(ui.err("launch blocked (fail-closed). Fix scope.yaml / window and re-run."))
        return 2

    prompt = args.prompt or launch.default_prompt(prep.engagement_id)
    # Per-run model override is passed only when given, so an engine adapter without the kwarg (e.g. a
    # test double) is unaffected when no --model is set — preserving the no-flag default behavior.
    inv_kwargs = {"mode": "interactive", "permission_mode": args.permission_mode}
    if getattr(args, "model", None):
        inv_kwargs["model"] = args.model
    inv = engine.build_invocation(prep, repo, prompt, **inv_kwargs)
    available = engine.is_available()

    if args.dry_run or not available:
        print()
        print(ui.rule("DRY RUN — generated runtime artifacts"))
        for label, val in engine.runtime_artifacts(prep, repo):
            print(ui.kv(label, val))
        print()
        print(ui.rule("would exec"))
        print("  " + " ".join(shlex.quote(a) for a in inv.argv))
        if not available and not args.dry_run:
            print()
            print(ui.err(f"`{engine.name}` engine not available on PATH — printed the plan instead of launching."))
            return 127
        return 0

    authed, detail = engine.auth_status()
    if authed is False:
        print(ui.err(f"{engine.name} not authenticated: {detail}"))
        return 1
    print()
    print(ui.ok(f"scope gate armed · launching {engine.name} engine (interactive, gated)…"))
    print()
    # KEYSTONE A: stamp the model this interactive run dispatches on into runtime/model_ledger.json (the
    # thin wrapper the interactive orchestrator path uses too), so even an interactive engagement gets a
    # populated ledger. Best-effort; skips when the model can't be resolved (honest 'not measured').
    runloop.record_leg_model(repo, eng_dir, getattr(args, "model", None), role="executor",
                             agent_id="interactive", engine=type(engine).__name__,
                             session_id=getattr(prep, "session_id", None), prompt=prompt)
    audit = eng_dir / "runtime" / "autorun.jsonl"  # audit the interactive run too (stamped head + footer)
    res = engine.run(prep, eng_dir, inv, mode="interactive", audit=audit)
    rc = _post_run_gate(repo, eng_dir, res, prep=prep, mode="interactive")
    maybe_launch_console(args, repo)
    return rc


def _run_autonomous(args, repo: Path, eng_dir: Path, engine) -> int:
    extra_allow = args.allow or []
    try:
        prep = engine.prepare(
            eng_dir, repo, sys.executable, mode="autonomous", extra_allow=extra_allow,
            resume=args.resume,
        )
    except (FileNotFoundError, ValueError) as e:
        print(ui.err(str(e)))
        return 1

    coverage_profile = _resolve_coverage_profile(args, prep)
    try:
        launch.apply_coverage_profile(eng_dir, repo, sys.executable, coverage_profile)
    except Exception:
        pass
    model_pool_entries, pool_rc = _parse_model_pool(getattr(args, "model_pool", None), args)
    if pool_rc != 0:
        return pool_rc
    shards_early = runloop.shard_model_list(getattr(args, "shard_models", None))
    if model_pool_entries and len(shards_early) > 1:
        print(ui.err("--model-pool is for the single-session loop; --shard-models >1 already runs the "
                     "parallel per-model pool -- pick one"))
        return 2

    # 3-tier containment preflight (live OS sandbox → hardened Kali Docker container → warn+run): a
    # require_confinement engagement still FAILS CLOSED without --allow-no-sandbox; a default autonomous
    # run with no OS sandbox on a non-Linux host AUTO-routes into the Docker image (unless --no-container).
    # Returns a terminal rc (refusal, or the routed container's exit code) to stop here, else None.
    gate_rc = _containment_preflight(args, repo, eng_dir, prep.scope)
    if gate_rc is not None:
        return gate_rc

    for line in scopemod.summary_lines(prep.scope):
        print(f"  {line}")
    _warn_scope_integrity(prep)
    _warn_enablement_ask(prep)
    _warn_workflow_pin(prep)
    _warn_mcp_pin(prep)
    # Flag --allow globs broad enough to run active-exploit commands with no per-command deferral,
    # i.e. that would bypass the autonomous approval gate for the highest-impact classes.
    for w in settingsmod.broad_allow_warnings(extra_allow):
        print(ui.warn(w))
    problems = engine.gate(prep)
    if problems:
        print()
        for p in problems:
            print(ui.err(p))
        print(ui.err("launch blocked (fail-closed). Fix scope.yaml / window and re-run."))
        return 2

    prompt = args.prompt
    if args.resume and not prompt:
        queue = approvalsmod.take_resume_queue(prep.approvals_path)
        if queue:
            cmds = "\n".join(f"- {e.get('command') or e.get('summary')}" for e in queue)
            prompt = (
                "The operator has APPROVED these previously-deferred actions. Re-issue each one now, "
                "exactly as written, using the appropriate tool, then continue the engagement:\n"
                f"{cmds}"
            )
        else:
            prompt = "Continue the engagement from where it was paused."
    if not prompt:
        prompt = launch.autonomous_prompt(prep.engagement_id, coverage_profile=coverage_profile)

    inv = engine.build_invocation(
        prep, repo, prompt, mode="autonomous", allow=extra_allow,
        max_turns=args.max_turns, max_budget=args.max_budget_usd, resume=args.resume,
        model=getattr(args, "model", None), shard_models=getattr(args, "shard_models", None),
    )
    available = engine.is_available()

    if args.dry_run or not available:
        print()
        print(ui.rule("DRY RUN — autonomous argv"))
        print(ui.kv("allowlist", " ".join(inv.allowed or [])))
        print(ui.kv("caps", f"max_turns={args.max_turns}  budget=${args.max_budget_usd}"))
        _sm = getattr(args, "shard_models", None)
        print(ui.kv("model", (getattr(args, "model", None) or "(global default / ANTHROPIC_MODEL)")
                             + (f"  ·  shards: {_sm}" if _sm else "")))
        print("  " + " ".join(shlex.quote(a) for a in inv.argv))
        if not available and not args.dry_run:
            print(ui.err(f"`{engine.name}` engine not available on PATH — printed the plan instead of launching."))
            return 127
        return 0

    authed, detail = engine.auth_status()
    if authed is False:
        print(ui.err(f"{engine.name} not authenticated: {detail}"))
        return 1
    print()
    print(ui.ok(
        f"scope gate armed · autonomous headless run (dontAsk, per-invocation max_turns="
        f"{args.max_turns}, total budget=${args.max_budget_usd})…"
    ))
    print()
    # The autonomous run is a LOOP: one process spawns many resumed engine invocations until the
    # engagement is report-ready or a ceiling trips. Running in THIS process keeps the console's
    # pid-liveness + autorun.jsonl boundary-marker contract intact. The post-run gate + diagnostics
    # run ONCE, after the loop, over the whole-run result.
    audit = eng_dir / "runtime" / "autorun.jsonl"
    # Wave-2 (2b) dispatch: >1 shard-model ⇒ the concurrent multi-process worker pool (one shard per model,
    # fanned out per wave); otherwise the single-session resumer, UNCHANGED (no / one shard-model is
    # byte-for-byte the legacy path). See runloop.shard_model_list / drive_pool.
    # Tee the loop's emit callback so the run-notifier can include the final status lines in its
    # summary while the console still sees them live (Collector forwards to print). Off-by-default
    # notifier reads collector.lines; nothing else changes if no webhook is configured.
    collector = notifiermod.Collector()
    loop_emit = collector.tee(lambda line: print(line))
    shards = runloop.shard_model_list(getattr(args, "shard_models", None))
    if len(shards) > 1:
        print(ui.ok(f"concurrent hunt pool · {len(shards)} shards: {', '.join(shards)}"))
        loop = runloop.drive_pool(
            engine, prep, repo, eng_dir,
            first_prompt=prompt,
            extra_allow=extra_allow,
            max_turns=args.max_turns,
            max_budget_usd=args.max_budget_usd,
            first_resume=bool(args.resume),
            audit=audit,
            engagement_id=prep.engagement_id,
            shard_models=shards,
            emit=loop_emit,
            task_budget_usd=getattr(args, "task_budget_usd", None),
            reserve_usd=getattr(args, "reserve_usd", None),
            context_mode=getattr(args, "context_mode", None),
            context_token_threshold=getattr(args, "context_token_threshold", None),
            context_reset_every=getattr(args, "context_reset_every", None),
            state_db=getattr(args, "state_db", None),
        )
    else:
        loop = runloop.drive(
            engine, prep, repo, eng_dir,
            first_prompt=prompt,
            extra_allow=extra_allow,
            max_turns=args.max_turns,
            max_budget_usd=args.max_budget_usd,
            first_resume=bool(args.resume),
            audit=audit,
            engagement_id=prep.engagement_id,
            emit=loop_emit,
            model=getattr(args, "model", None),
            task_budget_usd=getattr(args, "task_budget_usd", None),
            reserve_usd=getattr(args, "reserve_usd", None),
            model_pool=model_pool_entries,
            prefer_cheap=bool(getattr(args, "prefer_cheap_model", False)),
            context_mode=getattr(args, "context_mode", None),
            context_token_threshold=getattr(args, "context_token_threshold", None),
            context_reset_every=getattr(args, "context_reset_every", None),
            state_db=getattr(args, "state_db", None),
        )
    rc = _post_run_gate(repo, eng_dir, loop.result, prep=prep, mode="autonomous", loop=loop,
                        run_log=collector.lines)
    # C3: on EVERY non-DONE solo stop, surface the structured loop_reason + the exact relaunch command, so a
    # one-shot `--autonomous` (or a supervisor whose resume budget is spent) always tells the operator why it
    # stopped and how to continue. ORDER/visibility only — the relaunch re-runs the completion contract.
    hint = runloop.solo_stop_guidance(getattr(loop, "reason", None), prep.engagement_id,
                                      max_budget_usd=args.max_budget_usd)
    if hint:
        print(ui.info(hint))
    maybe_launch_console(args, repo)
    return rc


def _run_autonomous_supervised(args, repo: Path, eng_dir: Path, engine) -> int:
    """SOLO ``--auto-resume`` supervisor: run the autonomous loop, then auto-drain approvals + auto-resume
    resumable partials (max-invocations / wall-clock with work left, or a transport block after a cool-off)
    the SAME way the fleet does — bounded by REDSTRIKE_MAX_RESUMES — WITHOUT needing the fleet. Each resume is
    exactly an operator ``--resume`` relaunch (re-runs the completion contract from disk); it NEVER skips a
    class, lowers the recall floor, or pre-approves a gated action. The decision core is
    runloop.auto_resume_loop (unit-tested with fakes); this only supplies the real run_once + disk readers."""
    max_resumes = max(0, runloop._env_int("REDSTRIKE_MAX_RESUMES", fleetmod.DEFAULT_MAX_RESUMES))

    def _run_once(resume: bool) -> int:
        args.resume = bool(resume)
        return _run_autonomous(args, repo, eng_dir, engine)

    print(ui.info(f"auto-resume enabled (up to {max_resumes} resumes): resumable partials + drained "
                  f"approvals auto-continue without the fleet"))
    return runloop.auto_resume_loop(
        _run_once,
        lambda: runloop.read_loop_outcome(eng_dir),
        lambda: runloop.pending_approvals_count(eng_dir),
        max_resumes=max_resumes,
        emit=lambda line: print(ui.info(line)),
    )


def cmd_approve(args, repo: Path) -> int:
    eng_dir = resolve_engagement(repo, args.engagement)
    if not eng_dir:
        print(ui.err(f"engagement '{args.engagement}' not found"))
        return 1
    if not args.no_banner:
        ui.print_banner(f"approvals · {eng_dir.name}")
    pending_path = eng_dir / "runtime" / "approvals_pending.json"
    approvals_path = eng_dir / "runtime" / "approvals.json"
    pending = approvalsmod.list_pending(pending_path)
    if not pending:
        print(ui.info("no pending deferrals — nothing to approve"))
        return 0

    print(ui.rule("pending deferrals (autonomous)"))
    for p in pending:
        print(f"  {ui.style(p['fingerprint'][:12], ui.YELLOW)}  {p.get('summary', '')[:100]}")
        warn = approvalsmod.warning_line(p)
        if warn:
            print(ui.warn(warn))
    if args.list:
        return 0

    chosen: set[str] = set()
    if args.all:
        chosen = {p["fingerprint"] for p in pending}
    elif args.id:
        for want in args.id:
            chosen |= {p["fingerprint"] for p in pending if p["fingerprint"].startswith(want)}
    elif sys.stdin.isatty():
        print()
        for p in pending:
            warn = approvalsmod.warning_line(p)
            if warn:
                print(ui.warn(warn))
            ans = _ask(f"  approve [{p['fingerprint'][:12]}] {p.get('summary', '')[:70]} ? [y/N] ").lower()
            if ans in ("y", "yes"):
                chosen.add(p["fingerprint"])
    else:
        print(ui.err("non-interactive: pass --all, --id <fingerprint>, or --list"))
        return 2

    if not chosen:
        print(ui.warn("nothing approved"))
        return 0
    moved = approvalsmod.approve(approvals_path, pending_path, chosen)
    print(ui.ok(f"approved {len(moved)} action(s) — the scope gate will let them run on resume"))
    print(ui.info(f"continue: redstrike run {eng_dir.name} --autonomous --resume"))
    return 0


def _split_classes(raw_list) -> list[str]:
    """Flatten repeated/comma-joined class tokens into a clean, de-duped, order-preserving list."""
    out: list[str] = []
    seen: set[str] = set()
    for item in raw_list or []:
        for tok in str(item).replace(",", " ").split():
            t = tok.strip().lower()
            if t and t not in seen:
                seen.add(t)
                out.append(t)
    return out


def cmd_preauth(args, repo: Path) -> int:
    """Record a STANDING RoE-bounded pre-authorization for a set of BENIGN exploit classes, so an autonomous
    run doesn't stall at every benign confirmation. It writes well-formed grants into the engagement's
    runtime/approvals.json — the SAME ledger the scope gate reads — covering ONLY benign, reversible
    POST/PUT/PATCH to in-scope hosts under the named path prefixes. DESTRUCTIVE / irreversible classes are
    HARD-refused (approval stays operator-gated — the trust brand)."""
    eng_dir = resolve_engagement(repo, args.engagement)
    if not eng_dir:
        print(ui.err(f"engagement '{args.engagement}' not found under {repo / 'engagements'}"))
        return 1
    classes = _split_classes(args.pre_auth_class)
    if not classes:
        print(ui.err("pass at least one class: --class csrf --class open-redirect (or --class csrf,cors)"))
        return 2
    if not args.no_banner:
        ui.print_banner(f"standing pre-authorization · {eng_dir.name}")
    granted_by = (args.authorized_by or "").strip() or f"{_operator()} (standing pre-authorization)"
    prefixes = list(args.path or [])
    hosts = list(args.host or []) or None
    out = fleetmod.write_preauth_grants(
        eng_dir, classes, granted_by=granted_by, path_prefixes=prefixes, hosts=hosts, repo=repo)
    if out["hosts"]:
        print(ui.kv("in-scope hosts", ", ".join(out["hosts"])))
    else:
        print(ui.warn("no in-scope host resolved from scope — a host-named grant cannot be bound "
                      "(add targets to scope.yaml, or pass --host)"))
    print(ui.kv("path prefix(es)", ", ".join(prefixes) if prefixes else "/ (host-root only — pass --path /api to widen)"))
    if out["written"]:
        print(ui.ok(f"recorded {out['written']} standing BENIGN pre-authorization grant(s) → "
                    f"{eng_dir / 'runtime' / 'approvals.json'}"))
        print(ui.info("the autonomous loop may now prove these benign classes without deferring each one; "
                      "DELETE / destructive actions remain operator-gated"))
    else:
        print(ui.info("no new grants written (already present, or nothing admissible)"))
    for cls, reason in out["refusals"]:
        print(ui.warn(f"REFUSED '{cls}': {reason}"))
    return 0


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


def cmd_verify(args, repo: Path) -> int:
    eng_dir = resolve_engagement(repo, args.engagement)
    if not eng_dir:
        print(ui.err(f"engagement '{args.engagement}' not found"))
        return 1
    return gate.verify(repo, eng_dir, skill=args.skill, as_json=args.json)


def cmd_status(args, repo: Path) -> int:
    eng_dir = resolve_engagement(repo, args.engagement)
    if not eng_dir:
        print(ui.err(f"engagement '{args.engagement}' not found"))
        return 1
    return gate.status(repo, eng_dir, as_json=args.as_json)


def cmd_completion(args, repo: Path | None) -> int:
    body = completionmod.script(args.shell)
    if body is None:
        print(ui.err(f"unsupported shell '{args.shell}' — choose one of: "
                     + ", ".join(completionmod.SHELLS)))
        return 2
    sys.stdout.write(body)
    return 0


def cmd_complete(args, repo: Path | None) -> int:
    """Hidden resolver the shell stubs call on every keystroke. Prints newline-separated candidates and
    NEVER fails loudly — a completion that errors out would wedge the user's shell."""
    try:
        for cand in completionmod.candidates(build_parser(), repo, args.cword, list(args.words)):
            print(cand)
    except Exception:  # noqa: BLE001 - completion must stay silent on any internal hiccup
        pass
    return 0


def cmd_onboard(args, repo: Path) -> int:
    if not args.no_banner:
        ui.print_banner(f"authorized offensive security  ·  v{__version__}", hero=True)
    return homemod.onboard(repo, homemod._ask_stdin, run_cli=_home_run_cli(args, repo),
                           engine=args.engine)


def _parse_headers(raw_list) -> dict:
    out: dict = {}
    for h in raw_list or []:
        k, sep, v = h.partition(":")
        if sep and k.strip():
            out[k.strip()] = v.strip()
    return out


def cmd_accounts(args, repo: Path) -> int:
    """Register/list/remove test-account credentials. Secrets go to runtime/creds.json
    (gitignored, never console-served); a redacted projection is mirrored into the notebook."""
    eng_dir = resolve_engagement(repo, args.engagement)
    if not eng_dir:
        print(ui.err(f"engagement '{args.engagement}' not found under {repo / 'engagements'}"))
        return 1

    if args.action == "materialize":
        n = accounts.account_count(eng_dir)
        p = accounts.materialize(eng_dir)
        if p is None:
            print(ui.info("no test accounts to materialize (runtime/creds.json absent/empty)"))
            return 0
        print(ui.ok(f"materialized runtime/auth.env ({n} identit{'y' if n == 1 else 'ies'}) "
                    f"for the executors"))
        print(ui.kv("auth.env", str(eng_dir / accounts.AUTH_ENV_REL) + "  (gitignored · never served)"))
        return 0

    if args.action == "refresh":
        # Deterministic login-recipe replay with a liveness gate: refresh ONLY the identities whose
        # stored session has gone stale (per each recipe's auth_check probe) into runtime/auth.env +
        # the cookie-jar, without re-driving a browser. Recipes live in <engagement>/login_recipes.json.
        # D2: resolve the configured browser-drive backend (RS_BROWSER_BACKEND env > scope
        # enablements.browser_backend) so a recipe's `browser` step AUTO-FIRES that backend instead of
        # degrading to the human-capture floor. Absent -> None -> floor stands (unchanged).
        backend = browserbackendmod.resolve(_read_runtime_scope(eng_dir), os.environ)
        results = loginmod.refresh_all(eng_dir, browser_backend=backend)
        if not results:
            print(ui.info("no test accounts / login recipes to refresh "
                          f"(author {eng_dir.name}/{loginmod.RECIPES_NAME})"))
            return 0
        print(ui.rule(f"session refresh · {eng_dir.name}"))
        if backend:
            print(ui.info(f"browser-drive backend configured: {backend} — a browser step auto-fires it"))
        rc = 0
        render = {
            loginmod.FRESH: ui.ok, loginmod.REFRESHED: ui.ok,
            loginmod.SKIPPED: ui.info, loginmod.NEEDS_BROWSER: ui.warn, loginmod.FAILED: ui.err,
            loginmod.AUTO_FIRE_BROWSER: ui.warn,
        }
        for r in results:
            print(render.get(r.status, ui.warn)(f"{r.id}: {r.status} — {r.reason}"))
            if r.status == loginmod.FAILED:
                rc = 1
        if any(r.status == loginmod.REFRESHED for r in results):
            print(ui.info(f"auth.env + cookie-jar updated · {eng_dir / accounts.AUTH_ENV_REL}"))
        return rc

    if args.action == "list":
        rows = accounts.summaries(eng_dir)
        if not rows:
            print(ui.info("no test accounts registered"))
            return 0
        print(ui.rule(f"test accounts · {eng_dir.name}"))
        for r in rows:
            ident = f"  {r['identity']}" if r["identity"] else ""
            print(f"  {ui.style(r['id'], ui.YELLOW)}  {(r['role'] or '—'):<10} "
                  f"{(r['auth'] or '—'):<16} {(r['status'] or '—'):<8} {r['secret']}{ident}")
        print(ui.info(f"secrets: {eng_dir / accounts.CREDS_REL}  (gitignored · never served)"))
        return 0

    if args.action == "rm":
        if not args.id:
            print(ui.err("accounts rm needs --id"))
            return 2
        ok = accounts.remove(eng_dir, args.id)
        if ok:
            # Keep runtime/auth.env in sync with the store; drop it entirely if that was the last id.
            if accounts.materialize(eng_dir) is None:
                accounts.clear_auth_env(eng_dir)
        print(ui.ok(f"removed account '{args.id}'") if ok else ui.warn(f"no account '{args.id}'"))
        return 0 if ok else 1

    # add
    if not args.id:
        print(ui.err("accounts add needs --id"))
        return 2
    headers = _parse_headers(args.header)
    if not (args.password or args.token or args.cookie or headers):
        print(ui.err("accounts add needs a secret: --password / --token / --cookie / --header 'K: V'"))
        return 2
    acct = accounts.build_account(
        id=args.id, role=args.role or "", tenant=args.tenant or "",
        identity=args.identity or "", auth=args.auth or "", status=args.status,
        used_for=args.used_for or "", password=args.password or "", token=args.token or "",
        cookie=args.cookie or "", headers=headers,
    )
    accounts.upsert(eng_dir, acct)
    accounts.materialize(eng_dir)  # keep runtime/auth.env current so the new identity reaches executors
    print(ui.ok(f"account '{args.id}' stored"))
    print(ui.kv("creds", str((eng_dir / accounts.CREDS_REL)) + "  (gitignored · never served)"))
    print(ui.kv("auth.env", "materialized for the executors (gitignored · never served)"))
    print(ui.kv("notebook", "redacted projection written to test_accounts[]"))
    print(ui.kv("role", acct.get("role") or "—"))
    print(ui.kv("auth", acct.get("auth_method") or "—"))
    print(ui.kv("secret", accounts.mask_secret(acct)))
    return 0


def _fmt_duration(seconds) -> str:
    """Compact h/m/s rendering of a (possibly negative) second count: '1h 23m', '45s', '0s'."""
    if seconds is None:
        return "?"
    sec = abs(int(round(seconds)))
    h, rem = divmod(sec, 3600)
    m, s = divmod(rem, 60)
    parts = []
    if h:
        parts.append(f"{h}h")
    if m:
        parts.append(f"{m}m")
    if s and not h:
        parts.append(f"{s}s")
    return " ".join(parts) or "0s"


def _session_status(eng_dir: Path) -> int:
    """Print each stored identity's session liveness using the EXISTING offline JWT-exp preflight
    (login_replay.session_preflight — zero network: it decodes the session's own `exp` claim). Opaque
    (non-JWT) sessions report UNKNOWN (liveness can't be decided offline). Returns 1 if any identity
    needs re-capture (expired/expiring), else 0 — so a caller can gate a refresh on it."""
    accts = [a for a in accounts.load_creds(eng_dir).get("accounts", []) if isinstance(a, dict) and a.get("id")]
    if not accts:
        print(ui.info("no test accounts registered — nothing to check "
                      f"(add one: redstrike accounts add {eng_dir.name} --id … or session import)"))
        return 0
    print(ui.rule(f"session liveness · {eng_dir.name}"))
    render = {
        loginmod.LIVE: ui.ok, loginmod.EXPIRING: ui.warn,
        loginmod.EXPIRED: ui.err, loginmod.UNKNOWN: ui.info,
    }
    need = 0
    for a in accts:
        pre = loginmod.session_preflight(a)  # offline — no client passed
        label = {loginmod.LIVE: "LIVE", loginmod.EXPIRING: "EXPIRING",
                 loginmod.EXPIRED: "EXPIRED", loginmod.UNKNOWN: "UNKNOWN"}.get(pre.status, pre.status.upper())
        if pre.source == "jwt-exp" and pre.seconds_left is not None:
            when = ("expired " + _fmt_duration(pre.seconds_left) + " ago") if pre.seconds_left < 0 \
                else (_fmt_duration(pre.seconds_left) + " left")
            detail = f"{label} (JWT exp, {when})"
        elif pre.status == loginmod.UNKNOWN:
            detail = f"{label} — opaque session; liveness not decidable offline"
        else:
            detail = label
        print(render.get(pre.status, ui.info)(f"{a['id']}: {detail}"))
        if pre.needs_recapture():
            need += 1
    if need:
        print(ui.warn(f"{need} identit{'y' if need == 1 else 'ies'} need re-capture — "
                      f"re-import a fresh session: redstrike session import {eng_dir.name} \"<Copy as cURL>\""))
    return 1 if need else 0


def _mask_cookie(cookie: str) -> str:
    """A non-reversible display hint for a cookie value — never the cookie itself."""
    n = len((cookie or "").strip())
    return f"set ({n} chars)" if n else "—"


def _session_import(eng_dir: Path, args) -> int:
    """Import an operator-acquired session into runtime/creds.json and (re)materialize auth.env. The
    default source is a browser 'Copy as cURL' paste; --from-burp / --from-jar import a Burp/Caido items
    export or a Mozilla cookie-jar file instead. Secrets are redacted in every echo."""
    from_burp = getattr(args, "from_burp", None)
    from_jar = getattr(args, "from_jar", None)
    if from_burp or from_jar:
        src_path = Path(from_burp or from_jar)
        if not src_path.is_file():
            print(ui.err(f"source file not found: {src_path}"))
            return 2
        text = src_path.read_text(encoding="utf-8", errors="replace")
        try:
            if from_burp:
                fields, hosts = session_sources.fields_from_burp(text, host=getattr(args, "host", None))
                default_used = f"imported from Burp/Caido export ({', '.join(hosts) or 'items'})"
            else:
                fields, hosts, _earliest = session_sources.fields_from_jar(text)
                default_used = f"imported from cookie jar ({', '.join(hosts) or 'cookies'})"
        except session_sources.SourceError as e:
            print(ui.err(str(e)))
            return 2
    else:
        if not args.curl:
            print(ui.err("session import needs the cURL string (or --from-burp / --from-jar): "
                         f"redstrike session import {eng_dir.name} \"<paste Copy as cURL>\""))
            return 2
        parsed = curlparse.parse_curl(args.curl)
        if not parsed.url:
            print(ui.err("could not find a URL in the pasted cURL — is it a browser 'Copy as cURL' string?"))
            return 2
        fields = parsed.account_fields()
        default_used = "imported from browser session (Copy as cURL)"
    if not (fields.get("cookie") or fields.get("token") or fields.get("headers") or fields.get("password")):
        print(ui.err("no session material found (no Cookie, Authorization bearer, auth header or "
                     "basic-auth) — nothing to import"))
        return 2

    acct_id = args.id or "imported"
    acct = accounts.build_account(
        id=acct_id, role=args.role or "", tenant=args.tenant or "",
        identity=args.identity or fields.get("identity", ""), auth=args.auth or "",
        status="active", used_for=args.used_for or default_used,
        password=fields.get("password", ""), token=fields.get("token", ""),
        cookie=fields.get("cookie", ""), headers=fields.get("headers") or {},
    )
    if fields.get("base_url"):
        acct["base_url"] = fields["base_url"]
    accounts.upsert(eng_dir, acct)
    accounts.materialize(eng_dir)  # keep runtime/auth.env current so the imported identity reaches executors

    print(ui.ok(f"session imported → account '{acct_id}'"))
    print(ui.kv("base_url", acct.get("base_url") or "—"))
    print(ui.kv("auth", acct.get("auth_method") or "—"))
    print(ui.kv("secret", accounts.mask_secret(acct)))  # masked last-4 / 'set' — never the raw secret
    if fields.get("cookie"):
        print(ui.kv("cookie", _mask_cookie(fields["cookie"])))
    if fields.get("token"):
        tok = fields["token"]
        print(ui.kv("bearer", f"…{tok[-4:]}" if len(tok) >= 8 else "set"))
    stored_hdrs = (acct.get("session") or {}).get("headers") or {}
    extra = [h for h in stored_hdrs if h.lower() != "authorization"]
    if extra:
        print(ui.kv("headers", f"{len(extra)} kept: {', '.join(extra)} (values redacted)"))
    print(ui.kv("creds", str(eng_dir / accounts.CREDS_REL) + "  (gitignored · never served)"))
    print(ui.kv("auth.env", "materialized for the executors (gitignored · never served)"))
    print(ui.info("verify it: redstrike session status " + eng_dir.name))
    return 0


def cmd_session(args, repo: Path) -> int:
    """`session status` — offline JWT-exp liveness of the stored session(s); `session import` — pull a
    browser 'Copy as cURL' paste into the creds store + auth.env. Both are gitignored / never served."""
    eng_dir = resolve_engagement(repo, args.engagement)
    if not eng_dir:
        print(ui.err(f"engagement '{args.engagement}' not found under {repo / 'engagements'}"))
        return 1
    if args.action == "status":
        return _session_status(eng_dir)
    return _session_import(eng_dir, args)


# --- proxy capture import (self-contained; union-merge friendly) -----------------------------------
def _load_proxy_import(repo: Path):
    """Load scripts/proxy_import.py by path (it is a repo script, not part of the installed CLI
    package). Returns the module, or None when the repo doesn't carry it."""
    import importlib.util
    p = repo / "scripts" / "proxy_import.py"
    if not p.is_file():
        return None
    scripts_dir = str(p.parent)
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)  # so its `from atomicio import atomic_write` resolves
    spec = importlib.util.spec_from_file_location("redstrike_proxy_import", p)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def cmd_proxy(args, repo: Path) -> int:
    """`proxy import <file>` -- ingest a STATIC capture; `proxy serve` -- start the built-in
    loopback recording proxy; `proxy backfill` -- capture a recorded exchange as sealed evidence
    for a finding (receipt-backed)."""
    eng_dir = resolve_engagement(repo, args.engagement)
    if not eng_dir:
        print(ui.err(f"engagement '{args.engagement}' not found under {repo / 'engagements'}"))
        return 1
    action = getattr(args, "action", "import") or "import"
    if action == "serve":
        from . import recording_proxy
        port = int(getattr(args, "port", 0) or 0)
        try:
            px = recording_proxy.RecordingProxy(eng_dir, port=port)
        except ValueError as e:
            print(ui.err(str(e)))
            return 2
        if not args.no_banner:
            ui.print_banner(f"recording proxy -- {eng_dir.name}")
        try:
            px.start()
        except OSError as e:
            print(ui.err(f"could not bind proxy: {e}"))
            return 1
        url = px.url
        if getattr(args, "as_json", False):
            print(json.dumps({"url": url, "state": str(px._state_path),
                              "history": str(px.history.path)}, indent=2))
        else:
            print(ui.ok(f"recording proxy listening on {url} (loopback only, scope-enforced)"))
            print(ui.kv("history", str(px.history.path)))
            print(ui.kv("state", str(px._state_path)))
            print(ui.info("route tools through it: set HTTP_PROXY/HTTPS_PROXY/RS_PROXY=" + url))
            print(ui.info("HTTPS CONNECT tunnels are recorded as opaque metadata (TLS not decrypted); "
                          "DNS-rebinding/CONNECT are scope-checked fail-closed"))
        try:
            px.serve_forever()
        except KeyboardInterrupt:
            print(ui.info("stopping recording proxy"))
        finally:
            px.stop()
        return 0
    if action == "backfill":
        from . import recording_proxy
        eid = getattr(args, "exchange", None)
        fid = getattr(args, "finding", None)
        if not eid or not fid:
            print(ui.err("usage: redstrike proxy backfill --engagement ENG --exchange ID --finding FINDING_ID"))
            return 2
        try:
            res = recording_proxy.backfill_evidence(eng_dir, eid, fid)
        except (KeyError, ValueError, FileNotFoundError) as e:
            print(ui.err(f"backfill failed: {e}"))
            return 2
        if getattr(args, "as_json", False):
            print(json.dumps(res, indent=2))
        else:
            ev = res.get("evidence") or {}
            print(ui.ok(f"exchange {eid} captured as evidence for {fid}"))
            print(ui.kv("evidence", str(ev.get("ref"))))
            print(ui.kv("receipt", str(ev.get("receipt_id") or "(none)")))
            print(ui.kv("sha256", str(ev.get("sha256") or "")))
        return 0
    src = Path(args.file) if getattr(args, "file", None) else None
    if src is None or not src.is_file():
        print(ui.err(f"capture file not found: {src}"))
        return 2
    pim = _load_proxy_import(repo)
    if pim is None:
        print(ui.err(f"proxy_import.py not found at {repo / 'scripts' / 'proxy_import.py'}"))
        return 2
    if not args.no_banner:
        ui.print_banner(f"proxy capture import -- {eng_dir.name}")
    try:
        res = pim.import_capture(str(src), eng_dir, engagement_id=eng_dir.name)
    except ValueError as e:
        print(ui.err(f"could not import capture: {e}"))
        return 2
    except OSError as e:
        print(ui.err(f"could not read/write capture: {e}"))
        return 1
    print(ui.ok(f"imported {res['format'].upper()} capture -- {res['added']} new exchange(s) "
                f"(parsed {res['parsed']}, {res['total']} in history)"))
    print(ui.kv("http_history", str(Path(res['path'])) + "  (secrets redacted -- source=import)"))
    print(ui.info("captured loci are now coverage-tracked surface -- run/resume the engagement to hunt them "
                  "(imported requests flow through the normal gated executor + reviewer pipeline)"))
    return 0


# --- offline scanner-output import (self-contained; surface + unverified leads) ---------------------
def _load_scan_import(repo: Path):
    """Load scripts/scan_import.py by path (a repo script, not part of the installed CLI package).
    Returns the module, or None when the repo doesn't carry it."""
    import importlib.util
    p = repo / "scripts" / "scan_import.py"
    if not p.is_file():
        return None
    scripts_dir = str(p.parent)
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)  # so its `from atomicio import atomic_write` resolves
    spec = importlib.util.spec_from_file_location("redstrike_scan_import", p)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def cmd_scan(args, repo: Path) -> int:
    """`scan import <file> --engagement <dir>` — ingest a STATIC offline scanner run (nmap -oX / nuclei
    -jsonl / httpx -json / ffuf JSON) into the engagement's recon-import/. Discovered endpoints/hosts fold
    into the coverage ledger as tracked SURFACE (so the hunt must account for them); nuclei matches become
    UNVERIFIED leads the normal gated executor + reviewer re-confirm — never a finding. Only typed fields
    are read; target-authored free text is kept inert; URLs are redacted through the SAME choke point as
    the proxy-context export."""
    eng_dir = resolve_engagement(repo, args.engagement)
    if not eng_dir:
        print(ui.err(f"engagement '{args.engagement}' not found under {repo / 'engagements'}"))
        return 1
    src = Path(args.file)
    if not src.is_file():
        print(ui.err(f"scan file not found: {src}"))
        return 2
    sim = _load_scan_import(repo)
    if sim is None:
        print(ui.err(f"scan_import.py not found at {repo / 'scripts' / 'scan_import.py'}"))
        return 2
    if not args.no_banner:
        ui.print_banner(f"scan import · {eng_dir.name}")
    try:
        res = sim.import_scan(str(src), eng_dir, engagement_id=eng_dir.name)
    except ValueError as e:
        print(ui.err(f"could not import scan: {e}"))
        return 2
    except OSError as e:
        print(ui.err(f"could not read/write scan: {e}"))
        return 1
    print(ui.ok(f"imported {res['format'].upper()} scan · {res['endpoints']} endpoint(s), {res['hosts']} host(s), "
                f"{res['leads_added']} new lead(s) (of {res['leads_total']})"))
    print(ui.kv("scan_surface", str(Path(res['surface_path'])) + "  (redacted · source=scan-import)"))
    print(ui.kv("scan_leads", str(Path(res['leads_path'])) + "  (UNVERIFIED — re-confirmed by the gated pipeline)"))
    print(ui.info("discovered endpoints are now coverage-tracked surface — run/resume the engagement to hunt them; "
                  "scanner matches are leads to CONFIRM, never auto-promoted to findings"))
    return 0


def _load_program_intel(repo: Path):
    """Load scripts/program_intel.py by path (it is not part of the installed CLI package). Returns
    the module, or None when the repo doesn't carry it."""
    import importlib.util
    p = repo / "scripts" / "program_intel.py"
    if not p.is_file():
        return None
    scripts_dir = str(p.parent)
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)  # so its `from atomicio import atomic_write` resolves
    spec = importlib.util.spec_from_file_location("redstrike_program_intel", p)
    mod = importlib.util.module_from_spec(spec)
    # Register before exec: dataclass field resolution (3.10 _is_type) looks the module up in
    # sys.modules by __module__, and a module loaded purely by path would otherwise be absent.
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def cmd_program_intel(args, repo: Path) -> int:
    """Pull a bug-bounty program's PUBLIC scope/policy/disclosed-report intel into an engagement.

    READ-ONLY: the named-platform adapters only READ public program data (the operator-run fetch is a
    plain GET, or a `--source` local dump the operator downloaded). It writes program_scope.json,
    hacktivity.md, precedent.json (the read-only de-dup oracle) and program_review.md, and MERGES only
    the auto-admitted exact in-scope + out-of-scope into scope.yaml (wildcards/ambiguous assets land in
    the manual-review bucket, never auto-admitted). It NEVER submits a report or writes to a platform.
    """
    pi = _load_program_intel(repo)
    if pi is None:
        print(ui.err(f"program_intel.py not found at {repo / 'scripts' / 'program_intel.py'}"))
        return 2
    if not args.no_banner:
        ui.print_banner(f"program intel — {args.platform}:{args.handle}")

    eng_dir = resolve_engagement(repo, args.engagement)
    if eng_dir is None:
        # Allow seeding a fresh engagement (program_intel writes a minimal scope.yaml with an UNSIGNED
        # authorized_by placeholder — a launch stays refused until a human fills + signs it).
        cand = Path(args.engagement)
        eng_dir = cand if cand.is_absolute() else (repo / "engagements" / args.engagement)
        print(ui.info(f"new engagement dir: {eng_dir}"))

    try:
        provider = pi.get_provider(
            args.platform, args.handle, source=args.source,
            scope_url=args.scope_url, policy_url=args.policy_url, hacktivity_url=args.hacktivity_url)
    except ValueError as exc:
        print(ui.err(str(exc)))
        return 2

    if args.dry_run:
        # Read-only preview (surface view): collect + print, write nothing.
        try:
            scope, policy, hacktivity = pi.collect_program_intel(provider)
        except Exception as exc:  # noqa: BLE001 - never crash the operator; report it
            print(ui.err(f"program-intel fetch failed: {exc}"))
            return 1
        print(ui.rule("surface (dry-run — nothing written)"))
        print(ui.kv("scope_mode", scope.scope_mode))
        print(ui.kv("in_scope (auto-admit)", str(len(scope.in_scope))))
        for t in scope.in_scope:
            print(f"    + {t.identifier}  ({t.match})")
        print(ui.kv("out_of_scope", str(len(scope.out_of_scope))))
        print(ui.kv("needs review", str(len(scope.needs_review))))
        for t in scope.needs_review:
            print(ui.warn(f"    ? {t.identifier} — {t.review_reason}"))
        if policy and policy.conduct_rules:
            print(ui.kv("conduct rules", ", ".join(policy.conduct_rules)))
        print(ui.kv("disclosed reports", str(len(hacktivity))))
        return 0 if not scope.is_placeholder else 3

    result = pi.run(provider, eng_dir, do_merge=not args.no_merge)

    print(ui.kv("scope_mode", result["scope_mode"]))
    print(ui.kv("in_scope", f"{result['in_scope_count']} auto-admitted (exact / anchored)"))
    print(ui.kv("out_scope", str(result["out_of_scope_count"])))
    if result["needs_review_count"]:
        print(ui.warn(f"needs manual review: {result['needs_review_count']} wildcard/ambiguous asset(s) "
                      f"NOT auto-admitted — see {Path(result['program_review_md']).name}"))
    if result["conduct_rules"]:
        print(ui.kv("conduct", ", ".join(result["conduct_rules"])))
    print(ui.kv("precedent", f"{result['hacktivity_count']} disclosed report(s) → "
                             f"{Path(result['precedent_json']).name} (read-only de-dup oracle)"))

    if result["scope_mode"] == "placeholder":
        print(ui.err("FAIL-CLOSED: scope.yaml NOT merged (nothing auto-admissible / fetch failed)"))
        print(ui.err(f"  reason: {result['placeholder_reason']}"))
        print(ui.info(f"records written: {Path(result['program_scope_json']).name}, "
                      f"{Path(result['program_review_md']).name}"))
        return 3
    if result["merged_scope_yaml"]:
        print(ui.ok("scope.yaml merged (operator-owned keys preserved; review + SIGN before launch)"))
    else:
        print(ui.info("scope.yaml left unchanged (--no-merge)"))
    print(ui.info("READ-ONLY: no report was submitted and nothing was written to the platform."))
    return 0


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


# --- steer (mid-run operator steering inbox) -------------------------------
# SELF-CONTAINED block (T1.4): subparser registered in build_parser(), handler here, dispatch entry below.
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


# --- retest (T1.6: true one-click retest — re-run the owning class) --------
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


# --- demo + skill packaging ------------------------------------------------ #
def cmd_demo(args, repo: Path) -> int:
    """Turnkey offline demo: stage a scoped fixture engagement + sample report, print console link."""
    from . import demo as demomod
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
    from . import skills as skillmod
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


# --- ci (diff-scoped continuous mode) --------------------------------------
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


# --- multi-provider (Shape A: same ClaudeCodeEngine, model/base_url via env) ------------------
def _providers():
    """Import-safe handle to the providers module (A1 builds it concurrently). Returns None when it is
    absent or not importable, so the default (native) engine path NEVER breaks on its account."""
    try:
        from . import providers as providersmod
        return providersmod
    except Exception:
        return None


def _provider_selection_requested(args) -> bool:
    return bool(getattr(args, "provider", None) or getattr(args, "profile", None))


def _load_provider_config(providers=None) -> dict:
    """Read the global non-secret config ({} when unavailable)."""
    p = providers if providers is not None else _providers()
    if p is None:
        return {}
    try:
        cfg = p.load_config()
    except Exception:
        return {}
    return cfg if isinstance(cfg, dict) else {}


def _resolve_engine_name(args, model: str | None = None) -> str:
    """Resolve the engine for a CLI command: flag > $REDSTRIKE_ENGINE > saved config > model id > default."""
    try:
        from . import local_models
        return local_models.resolve_engine_name(
            getattr(args, "engine", None), config=_load_provider_config(),
            model=model if model is not None else getattr(args, "model", None),
        )
    except Exception:
        return getattr(args, "engine", None) or os.environ.get("REDSTRIKE_ENGINE") or "claude-code"


def _apply_opencode_model(args) -> int | None:
    """Resolve + export the opencode model before prepare/run (opencode ids never go through Shape-A env).

    Precedence: explicit --model > saved config model (only when config engine=opencode) > existing
    OPENCODE_MODEL / REDSTRIKE_MODEL env > opencode's own default (left unset so opencode chooses).
    Never touches ANTHROPIC_* vars; opencode manages its own provider auth."""
    from . import local_models
    cfg = _load_provider_config()
    if getattr(args, "provider", None) or getattr(args, "profile", None):
        print(ui.warn("--provider/--profile select a Claude Code gateway; opencode uses its own model "
                      "catalog (pass --model <opencode-model-id> instead)"))
    explicit = str(getattr(args, "model", None) or "").strip()
    cfg_model = ""
    if str(cfg.get("engine") or "").strip() == "opencode":
        cfg_model = str(cfg.get("model") or "").strip()
    env_model = str(os.environ.get("OPENCODE_MODEL") or "").strip()
    legacy_env = str(os.environ.get("REDSTRIKE_MODEL") or "").strip()
    chosen = explicit or cfg_model or env_model or legacy_env
    if chosen:
        os.environ["OPENCODE_MODEL"] = chosen
        if not explicit:
            args.model = chosen
        print(ui.info(f"opencode engine selected - model: {chosen}  "
                      f"(opencode manages provider auth; `opencode auth login` for paid providers)"))
    else:
        print(ui.info("opencode engine selected - model: opencode default  "
                      "(pick one with `--model <id>` or `redstrike models use opencode --model <id>`)"))
    return None


def _mask_secret_value(secret: str) -> str:
    """A non-reversible display hint for an api key — never the key itself (``…abcd``)."""
    s = (secret or "").strip()
    if len(s) <= 4:
        return "…" + ("*" * len(s))
    return "…" + s[-4:]


def _base_url_host(env_set: dict) -> str:
    url = (env_set or {}).get("ANTHROPIC_BASE_URL") or ""
    try:
        from urllib.parse import urlparse
        return urlparse(url).netloc or url
    except Exception:
        return url


def _masked_key_state(providers, provider_key: str, native: bool = False) -> str:
    """Masked presence of the stored api key for a provider — NEVER the secret itself."""
    secret = None
    try:
        secret = providers.load_secret(provider_key)
    except Exception:
        secret = None
    if secret:
        return f"stored ({_mask_secret_value(secret)})"
    if native:
        return "n/a — native auth (`claude login` / ANTHROPIC_API_KEY)"
    return f"not set — `redstrike models key {provider_key}`"


_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")  # RFC 7230 header-name token


def _parse_id_header_flag(raw: str):
    """Parse a ``Name: Value`` identifier header; returns ``(name, value)`` or None when malformed
    (no colon, empty/non-token name, empty value, or any control byte — a header-injection guard).
    Mirrors scripts/rs_http.parse_id_header so the flag and the wire agree on what is valid."""
    name, sep, value = str(raw).partition(":")
    if not sep:
        return None
    name, value = name.strip(), value.strip()
    if not name or not value or not _HEADER_NAME_RE.match(name):
        return None
    if any(ord(c) < 0x20 or ord(c) == 0x7f for c in value):
        return None
    return name, value


def _apply_traffic_identity(args, eng_dir: Path) -> int | None:
    """Resolve the authorized-research traffic marker (User-Agent + identifier header) and EXPORT it
    to the env BEFORE any engine spawn, so every outbound surface stamps the SAME marker on in-scope
    traffic: bespoke probes via scripts/rs_http.py (reads $RS_USER_AGENT / $RS_ID_HEADER), the
    autonomous worker tree (inherits os.environ through fleet.worker_env), and the engine's own
    curl / browser sessions (the _contract/traffic-identity.md directive, value in the env).

    Precedence per field: the ``--user-agent`` / ``--id-header`` flag, else an already-exported
    env var, else the engagement scope.yaml ``traffic_identity:`` block (the durable store the home
    intake writes). Idempotent across resumed legs (each re-reads the same scope / inherited env). A
    malformed ``--id-header`` flag ABORTS the run (fail-closed, rc 2); a malformed env/scope value is
    dropped by rs_http at send time. Never derives a marker from the operator's identity — it is
    operator-chosen and opt-in. Returns an int rc to abort, else None."""
    scope_ti: dict = {}
    try:
        from . import yamlio
        sy = eng_dir / "scope.yaml"
        if sy.is_file():
            ti = (yamlio.load(sy) or {}).get("traffic_identity")
            if isinstance(ti, dict):
                scope_ti = ti
    except Exception:
        scope_ti = {}

    # User-Agent: flag > exported env > scope.
    ua = (getattr(args, "user_agent", None) or "").strip()
    if ua:
        os.environ["RS_USER_AGENT"] = ua
    elif not (os.environ.get("RS_USER_AGENT") or "").strip():
        scope_ua = str(scope_ti.get("user_agent") or "").strip()
        if scope_ua:
            os.environ["RS_USER_AGENT"] = scope_ua

    # Identifier header: flag (validated, fail-closed) > exported env > scope.
    raw_hdr = getattr(args, "id_header", None)
    if raw_hdr is not None and raw_hdr.strip():
        parsed = _parse_id_header_flag(raw_hdr)
        if parsed is None:
            print(ui.err("--id-header must be 'Name: Value' — an HTTP token name and a value with no "
                         "line breaks, e.g. --id-header 'X-Bug-Bounty: myhandle'"))
            return 2
        os.environ["RS_ID_HEADER"] = f"{parsed[0]}: {parsed[1]}"
    elif not (os.environ.get("RS_ID_HEADER") or "").strip():
        scope_hdr = str(scope_ti.get("header") or "").strip()
        if scope_hdr:
            os.environ["RS_ID_HEADER"] = scope_hdr

    active_ua = (os.environ.get("RS_USER_AGENT") or "").strip()
    active_hdr = (os.environ.get("RS_ID_HEADER") or "").strip()
    if active_ua or active_hdr:
        marks = []
        if active_ua:
            marks.append(f"User-Agent: {active_ua}")
        if active_hdr:
            marks.append(active_hdr)
        print(ui.info("traffic identity active — stamped on every in-scope request · "
                      + "  ·  ".join(marks)))
    return None


def _apply_provider_env(args) -> int | None:
    """Resolve + APPLY the active provider/profile env BEFORE any engine spawn (Shape A).

    Returns an int exit code to ABORT a real run (an ineligible third-party selection without the
    explicit opt-in), or None to proceed. Mutates ``os.environ`` with the resolved NON-secret vars +
    the stored secret (loaded from the secret store; never argv/logs). When the selection suppresses
    bare alias models (third-party gateways reject ``opus``/``sonnet``), ``args.model`` is cleared so
    ``ANTHROPIC_MODEL`` (now in env) drives the child instead. Robust: any failure falls back to
    today's native behavior so the default path is never broken."""
    providers = _providers()
    if providers is None:
        if _provider_selection_requested(args):
            print(ui.warn("provider selection unavailable (multi-provider module not importable) — "
                          "using the default engine/model"))
        return None
    try:
        cfg = providers.load_config()
    except Exception:
        cfg = {}
    if str((cfg or {}).get("engine") or "").strip() == "opencode":
        # A saved opencode selection is not a Shape-A provider/profile selection: drop its engine +
        # opencode model when the operator explicitly overrides `--engine claude-code`.
        cfg = {k: v for k, v in cfg.items() if k not in ("engine", "profile", "provider", "model")}
    try:
        res = providers.resolve_env(
            profile=getattr(args, "profile", None),
            provider=getattr(args, "provider", None),
            model=getattr(args, "model", None),
            config=cfg,
        )
        warnings = providers.apply_resolution(res, os.environ)
    except Exception as e:
        if _provider_selection_requested(args):
            print(ui.warn(f"provider resolution failed ({type(e).__name__}) — using the default engine/model"))
        return None

    # Eligibility gate: third-party is UNPROVEN in P1 → needs an explicit opt-in (--allow-unproven-model).
    try:
        ok, why = providers.live_eligible(
            res, allow_unproven=bool(getattr(args, "allow_unproven_model", False)), is_lab=False)
    except Exception:
        ok, why = True, ""
    if not ok:
        if getattr(args, "dry_run", False):
            print(ui.warn(f"provider not live-eligible: {why}"))
            print(ui.info("dry-run — showing the plan anyway; a REAL run needs --allow-unproven-model "
                          "(authorized lab / non-production targets only)"))
        else:
            print(ui.err(f"provider not live-eligible: {why}"))
            print(ui.info("opt in with --allow-unproven-model (authorized lab / non-production only), "
                          "or switch back with `redstrike models use max-trust`"))
            return 2

    # Third-party: loud one-time DATA-EGRESS warning + the cross-model-verification caveats.
    if not getattr(res, "native", True):
        host = _base_url_host(getattr(res, "env_set", {}) or {})
        print(ui.warn(
            "DATA EGRESS: this run sends the WHOLE engagement context to a THIRD-PARTY endpoint"
            + (f" ({host})" if host else "") + " — authorized lab / non-production targets only."))
        for w in (warnings or []):
            print(ui.warn(w))
        try:
            for w in providers.routing_collapse_check(res):
                print(ui.warn(w))
        except Exception:
            pass

    # Gateways reject bare aliases (opus/sonnet); let ANTHROPIC_MODEL (in env) drive instead of --model.
    if getattr(res, "suppress_alias_model", False):
        args.model = None
    return None


def _resolve_coverage_profile(args, prep) -> str:
    """CLI --coverage-profile overrides scope.yaml coverage_profile; default 'full'. Validates the
    name (a bad scope value degrades to 'full' with a warning instead of crashing the run)."""
    from_scope = ""
    scope = getattr(prep, "scope", None)
    if isinstance(scope, dict):
        from_scope = str(scope.get("coverage_profile") or "").strip().lower()
    prof = str(getattr(args, "coverage_profile", None) or from_scope or "full").strip().lower()
    if prof not in ("full", "ctf"):
        print(ui.warn(f"unknown coverage_profile {prof!r} (known: full, ctf) -- using full"))
        prof = "full"
    return prof


def _parse_model_pool(spec, args):
    """Parse + gate a --model-pool spec. Returns (entries, rc): entries=list[dict] on success, rc=0;
    on an invalid/unknown provider or a non-live-eligible third-party entry returns (None, 2).
    Reuses the same live-eligibility / --allow-unproven-model rule as a single provider selection."""
    if not spec:
        return None, 0
    try:
        from . import llmpool as _llmpool
    except Exception:
        print(ui.warn("model pool unavailable (llmpool module not importable) -- ignoring --model-pool"))
        return None, 0
    providers = _providers()
    if providers is None:
        print(ui.err("model pool needs the multi-provider module (providers not importable)"))
        return None, 2
    try:
        entries = _llmpool.parse_pool_spec(spec)
    except ValueError as e:
        print(ui.err(f"invalid --model-pool: {e}"))
        return None, 2
    if not entries:
        print(ui.err("--model-pool parsed no entries; expected a comma-separated list of provider=model"))
        return None, 2
    warned_egress = False
    for entry in entries:
        prov = entry["provider"]
        if prov not in providers.PROVIDERS:
            print(ui.err(f"model pool entry {entry['key']}: unknown provider {prov!r} "
                         f"(known: {', '.join(sorted(providers.PROVIDERS))})"))
            return None, 2
        try:
            res = providers.resolve_env(profile=None, provider=prov, model=entry["model"],
                                        config={}, process_env={})
            ok, why = providers.live_eligible(
                res, allow_unproven=bool(getattr(args, "allow_unproven_model", False)), is_lab=False)
        except Exception as e:
            print(ui.err(f"model pool entry {entry['key']}: provider resolution failed ({type(e).__name__})"))
            return None, 2
        if not ok:
            if getattr(args, "dry_run", False):
                print(ui.warn(f"model pool entry {entry['key']} not live-eligible: {why}"))
            else:
                print(ui.err(f"model pool entry {entry['key']} not live-eligible: {why}"))
                print(ui.info("opt in with --allow-unproven-model (authorized lab / non-production only), "
                              "or use a native/attested provider in the pool"))
                return None, 2
        if not getattr(res, "native", True) and not warned_egress:
            warned_egress = True
            print(ui.warn("model pool includes a third-party provider -- the engagement context will egress to "
                          "that endpoint on failover (authorized lab / non-production only)"))
    return entries, 0


def _print_providers(providers) -> None:
    print(ui.rule("providers"))
    for p in providers.describe_providers():
        tag = "native · trust anchor" if p.get("native") else "third-party · lab-only / unproven"
        print(f"  {ui.style(str(p.get('key', '')), ui.YELLOW)}  {p.get('label', '')}  ({tag})")
        print(ui.kv("  vendor", str(p.get("vendor") or "—")))
        print(ui.kv("  base_url", str(p.get("base_url") or "(default endpoint)")))
        print(ui.kv("  default", str(p.get("default_model") or "—")))
        models = p.get("models") or []
        if models:
            print(ui.kv("  models", ", ".join(map(str, models))))
        print(ui.kv("  api key", _masked_key_state(providers, str(p.get("key", "")), bool(p.get("native")))))


def _print_profiles(providers) -> None:
    print(ui.rule("profiles"))
    for pr in providers.describe_profiles():
        live = "live-default" if pr.get("live_default") else "lab-only (opt-in)"
        xmv = "cross-vendor review" if pr.get("cross_vendor_review") else "single-vendor review"
        print(f"  {ui.style(str(pr.get('key', '')), ui.YELLOW)}  {pr.get('label', '')}  ({live} · {xmv})")
        if pr.get("provider"):
            print(ui.kv("  provider", str(pr.get("provider"))))
        if pr.get("description"):
            print(ui.kv("  note", str(pr.get("description"))))


def _print_opencode_block() -> None:
    """Show the opencode engine's model catalog (discovered from the local opencode CLI, seed fallback)."""
    try:
        from . import local_models
        oc = local_models.discover_opencode_models(timeout=2.0)
        models = [str(m) for m in (oc.get("models") or []) if str(m).strip()]
        source = str(oc.get("source") or "-")
        default = local_models.OPENCODE_DEFAULT_MODEL
    except Exception as e:  # noqa: BLE001
        print(ui.rule("opencode engine (live-safe)"))
        print(ui.warn(f"opencode catalog unavailable: {type(e).__name__}: {e}"))
        return
    print(ui.rule("opencode engine (live-safe)"))
    print(f"  {ui.style('opencode', ui.YELLOW)}  opencode engine  "
          f"(live-safe - bundled catalog + local Ollama/vLLM)")
    print(ui.kv("  default", default))
    print(ui.kv("  models", ", ".join(models) or "(none discovered)"))
    print(ui.kv("  source", source))
    print(ui.kv("  select", "`redstrike models use opencode --model <id>`  or  "
                           "`redstrike --engine opencode run <eng> --model <id>`"))


def _print_opencode_plan(cfg: dict) -> None:
    from . import local_models
    model = str(cfg.get("model") or "").strip() or local_models.OPENCODE_DEFAULT_MODEL
    print(ui.rule("resolved opencode plan"))
    print(ui.kv("engine", "opencode"))
    print(ui.kv("model", model))
    print(ui.kv("auth", "opencode manages its own provider auth (bundled opencode/* models need none)"))
    if model.startswith(("ollama/", "vllm/")):
        print(ui.info("local model id: loopback endpoint is validated at prepare time (fail-closed)"))
    print(ui.ok("safety posture: live-safe (opencode engine: fail-closed scope-gate plugin + bounded runner)"))
    print(ui.info("this only SAVED the selection - nothing was launched"))


def _print_active_selection(providers) -> None:
    print(ui.rule("active selection"))
    try:
        cfg = providers.load_config()
    except Exception:
        cfg = {}
    try:
        from . import local_models
        active_engine = local_models.resolve_engine_name(config=cfg)
    except Exception:
        active_engine = "claude-code"
    if active_engine == "opencode":
        model = (str(cfg.get("model") or "").strip()
                 if str(cfg.get("engine") or "").strip() == "opencode" else "")
        model = model or str(os.environ.get("OPENCODE_MODEL") or "").strip() \
            or str(os.environ.get("REDSTRIKE_MODEL") or "").strip() \
            or local_models.OPENCODE_DEFAULT_MODEL
        print(ui.kv("engine", "opencode  (live-safe: scope-gate plugin + bounded runner)"))
        print(ui.kv("model", model))
        print(ui.kv("auth", "opencode manages its own provider auth (bundled models need none)"))
        print(ui.ok("safety posture: live-safe (opencode engine)"))
        print(ui.info("saved config: " + (", ".join(f"{k}={v}" for k, v in sorted(cfg.items())) or "(none)")))
        return
    try:
        res = providers.resolve_env(config=cfg)
    except Exception as e:
        print(ui.warn(f"could not resolve the active selection ({type(e).__name__})"))
        return
    native = getattr(res, "native", True)
    print(ui.kv("engine", "claude-code"))
    print(ui.kv("profile", getattr(res, "profile", None) or "—"))
    print(ui.kv("provider", f"{getattr(res, 'provider', '—')}  ({getattr(res, 'vendor', '—')})"))
    print(ui.kv("model", getattr(res, "model", None) or "(global default / ANTHROPIC_MODEL)"))
    base = (getattr(res, "env_set", {}) or {}).get("ANTHROPIC_BASE_URL")
    print(ui.kv("base_url", base or "(default endpoint)"))
    print(ui.kv("api key", _masked_key_state(providers, getattr(res, "provider", ""), native)))
    posture = "live-safe (native Anthropic trust anchor)" if native \
        else "lab-only / UNPROVEN — a real run needs --allow-unproven-model"
    print((ui.ok if native else ui.warn)(f"safety posture: {posture}"))
    if cfg:
        print(ui.info("saved config: " + ", ".join(f"{k}={v}" for k, v in sorted(cfg.items()))))
    else:
        print(ui.info("no saved config — `redstrike models use <profile|provider>` to persist a selection"))


def _print_resolution_plan(providers, res) -> None:
    print(ui.rule("resolved env plan"))
    print(ui.kv("profile", getattr(res, "profile", None) or "—"))
    print(ui.kv("provider", f"{getattr(res, 'provider', '—')}  ({getattr(res, 'vendor', '—')})"))
    env_set = getattr(res, "env_set", {}) or {}
    if env_set:
        for k in sorted(env_set):
            print(ui.kv("  " + k, str(env_set[k]), key_width=34))
    else:
        print(ui.info("no env mutation (native default — byte-identical to today)"))
    for v in (getattr(res, "env_clear", []) or []):
        print(ui.kv("  " + v, '"" (cleared)', key_width=34))
    if getattr(res, "requires_secret", False):
        print(ui.kv("api key", _masked_key_state(providers, getattr(res, "provider", ""),
                                                  getattr(res, "native", False))))
    native = getattr(res, "native", True)
    posture = "live-safe (native Anthropic trust anchor)" if native \
        else "lab-only / UNPROVEN — a real run needs --allow-unproven-model"
    print((ui.ok if native else ui.warn)(f"safety posture: {posture}"))
    if not native:
        host = _base_url_host(env_set)
        print(ui.warn(f"DATA EGRESS: a run routes the whole engagement context to "
                      f"{host or 'a third party'} — authorized lab / non-production only"))
        try:
            for w in providers.routing_collapse_check(res):
                print(ui.warn(w))
        except Exception:
            pass
    print(ui.info("this only SAVED the selection — nothing was launched"))


def _models_use(args, providers) -> int:
    target = getattr(args, "target", None)
    if not target:
        print(ui.err("usage: redstrike models use <profile|provider|opencode|opencode-model-id> [--model SLUG]"))
        return 2
    try:
        cfg = providers.load_config()
        if not isinstance(cfg, dict):
            cfg = {}
    except Exception:
        cfg = {}
    known_profiles = set(providers.PROFILES.keys())
    known_providers = set(providers.PROVIDERS.keys())
    from . import local_models
    arg_model = getattr(args, "model", None)
    is_opencode_model_target = (
        target not in known_profiles and target not in known_providers
        and (local_models.looks_like_opencode_model(target) or "/" in target)
    )
    if target == "opencode" or is_opencode_model_target:
        if target == "opencode":
            if arg_model:
                chosen = str(arg_model).strip()
            elif (str(cfg.get("engine") or "").strip() == "opencode"
                  and str(cfg.get("model") or "").strip()):
                chosen = str(cfg["model"]).strip()
            else:
                chosen = local_models.OPENCODE_DEFAULT_MODEL
        else:
            if arg_model:
                print(ui.err("pass the opencode model as the target or with --model, not both"))
                return 2
            chosen = str(target).strip()
        if not chosen:
            print(ui.err("opencode selection needs a model id (e.g. opencode/deepseek-v4.1-flash-free)"))
            return 2
        cfg = {"engine": "opencode", "model": chosen}
        try:
            providers.save_config(cfg)
        except Exception as e:
            print(ui.err(f"could not save config: {e}"))
            return 1
        if not args.no_banner:
            ui.print_banner("opencode model selection")
        print(ui.ok(f"selection saved -> {providers.config_path()}"))
        _print_opencode_plan(cfg)
        return 0
    if target == "claude-code":
        cfg["engine"] = "claude-code"
        if local_models.looks_like_opencode_model(cfg.get("model")):
            cfg.pop("model", None)  # an opencode/local id is not a Claude slug
    elif target in known_profiles:
        cfg.pop("engine", None)
        if local_models.looks_like_opencode_model(cfg.get("model")):
            cfg.pop("model", None)
        cfg["profile"] = target
        cfg.pop("provider", None)  # a profile pins its own provider
    elif target in known_providers:
        cfg.pop("engine", None)
        if local_models.looks_like_opencode_model(cfg.get("model")):
            cfg.pop("model", None)
        cfg["provider"] = target
        cfg.pop("profile", None)
    else:
        print(ui.err(f"unknown profile/provider/engine '{target}'"))
        print(ui.info(f"profiles: {', '.join(sorted(known_profiles))}  -  "
                      f"providers: {', '.join(sorted(known_providers))}  -  "
                      f"engines: {local_models.ENGINE_CLAUDE}, {local_models.ENGINE_OPENCODE} "
                      f"(or opencode/<id>)"))
        return 2
    if arg_model:
        cfg["model"] = arg_model
    try:
        providers.save_config(cfg)
    except Exception as e:
        print(ui.err(f"could not save config: {e}"))
        return 1
    if not args.no_banner:
        ui.print_banner("provider selection")
    print(ui.ok(f"selection saved -> {providers.config_path()}"))
    try:
        res = providers.resolve_env(profile=cfg.get("profile"), provider=cfg.get("provider"),
                                    model=cfg.get("model"), config=cfg)
    except Exception as e:
        print(ui.warn(f"saved, but could not resolve a plan ({type(e).__name__})"))
        return 0
    _print_resolution_plan(providers, res)
    if getattr(res, "requires_secret", False):
        state = _masked_key_state(providers, getattr(res, "provider", ""), getattr(res, "native", False))
        if "not set" in state:
            print(ui.warn(f"no api key stored for '{res.provider}' - set it: "
                          f"redstrike models key {res.provider}"))
    return 0

def _models_key(args, providers) -> int:
    provider_key = getattr(args, "target", None)
    if not provider_key:
        print(ui.err("usage: redstrike models key <provider> [--clear]"))
        return 2
    if provider_key == "opencode":
        print(ui.ok("opencode manages its own provider auth - redstrike stores no key for it"))
        print(ui.info("bundled opencode/* models need no key; for configured providers run `opencode auth login`"))
        return 0
    try:
        providers.get_provider(provider_key)
    except Exception:
        print(ui.err(f"unknown provider '{provider_key}' "
                     f"(known: {', '.join(sorted(providers.PROVIDERS.keys()))})"))
        return 2
    if getattr(args, "clear", False):
        try:
            providers.clear_secret(provider_key)
        except Exception as e:
            print(ui.err(f"could not clear the key: {e}"))
            return 1
        print(ui.ok(f"cleared the stored api key for '{provider_key}'"))
        return 0
    import getpass
    try:
        secret = getpass.getpass(f"  api key for {provider_key} (hidden — not echoed): ").strip()
    except (EOFError, KeyboardInterrupt):
        print()
        print(ui.warn("aborted — no key stored"))
        return 1
    if not secret:
        print(ui.err("empty key — nothing stored"))
        return 2
    try:
        providers.save_secret(provider_key, secret)
    except Exception as e:
        print(ui.err(f"could not store the key: {e}"))
        return 1
    # NEVER echo the secret — only the non-reversible mask.
    print(ui.ok(f"stored the api key for '{provider_key}' ({_mask_secret_value(secret)}) — "
                f"kept in the secret store, never in argv/logs"))
    return 0


def _models_local(args) -> int:
    """`redstrike models local [--json]` -- local Ollama/vLLM endpoints + opencode catalog."""
    try:
        from . import local_models
    except Exception as e:  # pragma: no cover
        print(ui.err(f"local model helpers unavailable: {e}"))
        return 2
    rows = []
    for row in local_models.local_provider_summary():
        entry = dict(row)
        if row.get("allowed"):
            res = local_models.list_local_models(row["provider"], timeout=0.6)
            entry["models"] = res.get("models", [])
            entry["source"] = res.get("source", "")
            if res.get("error"):
                entry["error"] = res["error"]
        else:
            entry["models"] = []
            entry["source"] = "refused"
        rows.append(entry)
    oc = local_models.discover_opencode_models(timeout=2.0)
    doc = {"local": rows, "opencode": {"models": oc.get("models", []), "source": oc.get("source", ""),
                                       "default_model": local_models.OPENCODE_DEFAULT_MODEL}}
    if getattr(args, "as_json", False):
        print(json.dumps(doc, indent=2))
        return 0
    print(ui.rule("local model endpoints (governed loopback mode)"))
    for row in rows:
        print(f"  {ui.style(row['provider'], ui.YELLOW)}  {row['label']}  [{row['posture']}]")
        print(ui.kv("  base_url", row.get("base_url") or "(none)"))
        print(ui.kv("  models", ", ".join(row.get("models") or []) or "(none discovered)"))
        print(ui.kv("  source", row.get("source") or "-"))
        if row.get("error"):
            print(ui.kv("  note", str(row["error"])[:160]))
    print(ui.rule("opencode catalog"))
    print(ui.kv("  default", doc["opencode"]["default_model"]))
    print(ui.kv("  models", ", ".join(doc["opencode"]["models"]) or "(none)"))
    print(ui.kv("  source", doc["opencode"]["source"]))
    print(ui.info("use in the console (Connect opencode -> model dropdown) or CLI: "
                  "`redstrike --engine opencode run <eng> --autonomous --model <id>`"))
    return 0


def cmd_models(args, repo: Path) -> int:
    """List/select the engine provider + profile (Shape A: same engine, model/base_url via env).
    Default is the native Anthropic trust anchor; third-party selections are lab-only + opt-in."""
    action = getattr(args, "action", None) or "list"
    if action == "local":
        return _models_local(args)
    providers = _providers()
    if providers is None:
        print(ui.err("multi-provider support is unavailable (providers module not importable)"))
        return 2
    if action == "key":
        return _models_key(args, providers)
    if action == "use":
        return _models_use(args, providers)
    if not args.no_banner:
        ui.print_banner("engine providers + profiles")
    if action in ("list", "providers"):
        _print_providers(providers)
        _print_opencode_block()
    if action in ("list", "profiles"):
        _print_profiles(providers)
    if action == "list":
        _print_active_selection(providers)
    return 0


_CONFIG_KEYS = ("engine", "profile", "provider", "model")


def cmd_config(args, repo: Path) -> int:
    """Thin get/set/path wrapper over the global provider config (~/.redstrike/config.json)."""
    providers = _providers()
    if providers is None:
        print(ui.err("multi-provider support is unavailable (providers module not importable)"))
        return 2
    action = args.action
    if action == "path":
        print(str(providers.config_path()))
        return 0
    try:
        cfg = providers.load_config()
    except Exception as e:
        print(ui.err(f"could not read config: {e}"))
        return 1
    if action == "get":
        key = getattr(args, "key", None)
        if key:
            if key not in _CONFIG_KEYS:
                print(ui.err(f"unknown config key '{key}' (known: {', '.join(_CONFIG_KEYS)})"))
                return 2
            val = cfg.get(key)
            print(val if val is not None else "")
            return 0
        if not cfg:
            print(ui.info("empty config — `redstrike models use <profile|provider>` to set one"))
            return 0
        for k in sorted(cfg):
            print(ui.kv(k, str(cfg[k])))
        return 0
    # set
    key = getattr(args, "key", None)
    value = getattr(args, "value", None)
    if not key or value is None:
        print(ui.err("usage: redstrike config set <profile|provider|model> <value>"))
        return 2
    if key not in _CONFIG_KEYS:
        print(ui.err(f"unknown config key '{key}' (known: {', '.join(_CONFIG_KEYS)})"))
        return 2
    # Soft validation (thin wrapper — still saves): warn, don't block, on an unknown profile/provider.
    try:
        if key == "profile" and value not in providers.PROFILES:
            print(ui.warn(f"'{value}' is not a known profile ({', '.join(sorted(providers.PROFILES))})"))
        if key == "provider" and value not in providers.PROVIDERS:
            print(ui.warn(f"'{value}' is not a known provider ({', '.join(sorted(providers.PROVIDERS))})"))
        if key == "engine":
            try:
                known_engines = set(enginesmod.available()) | {"claude-code", "opencode"}
            except Exception:
                known_engines = {"claude-code", "opencode"}
            if value not in known_engines:
                print(ui.warn(f"'{value}' is not a known engine ({', '.join(sorted(known_engines))})"))
    except Exception:
        pass
    if key == "engine":
        from . import local_models
        if value == "opencode":
            if cfg.get("model") and not local_models.looks_like_opencode_model(cfg.get("model")):
                cfg.pop("model", None)  # an Anthropic alias is not an opencode model id
        elif local_models.looks_like_opencode_model(cfg.get("model")):
            cfg.pop("model", None)      # an opencode/local id is not a Claude slug
    cfg[key] = value
    try:
        providers.save_config(cfg)
    except Exception as e:
        print(ui.err(f"could not save config: {e}"))
        return 1
    print(ui.ok(f"{key} = {value} → {providers.config_path()}"))
    return 0


def _doctor_provider_block(active_engine: str = "claude-code") -> None:
    """`doctor` provider block: resolved engine/provider/model, base_url shape, masked key, posture."""
    print()
    if active_engine == "opencode":
        try:
            from . import local_models
        except Exception as e:  # noqa: BLE001
            print(ui.warn(f"opencode model helpers unavailable: {e}"))
            return
        cfg = _load_provider_config()
        model = ""
        if str(cfg.get("engine") or "").strip() == "opencode":
            model = str(cfg.get("model") or "").strip()
        model = model or str(os.environ.get("OPENCODE_MODEL") or "").strip() \
            or str(os.environ.get("REDSTRIKE_MODEL") or "").strip() \
            or local_models.OPENCODE_DEFAULT_MODEL
        print(ui.rule("engine model (opencode)"))
        print(ui.kv("engine", "opencode  (live-safe: fail-closed scope-gate plugin + bounded runner)"))
        print(ui.kv("model", model))
        try:
            oc = local_models.discover_opencode_models(timeout=2.0)
            print(ui.kv("catalog", f"{len(oc.get('models') or [])} model(s) via {oc.get('source') or '-'}"))
            print(ui.kv("models", ", ".join(oc.get("models") or []) or "(none discovered)"))
        except Exception as e:  # noqa: BLE001
            print(ui.kv("catalog", f"unavailable ({type(e).__name__})"))
        print(ui.kv("auth", "opencode manages its own provider auth (bundled opencode/* models need none)"))
        print(ui.ok("safety posture: live-safe (opencode engine scope gate + launcher-enforced caps)"))
        return
    print(ui.rule("engine provider (Shape A)"))
    providers = _providers()
    if providers is None:
        print(ui.info("multi-provider module not importable - native Anthropic only (default)"))
        return
    try:
        res = providers.resolve_env()
    except Exception as e:
        print(ui.warn(f"could not resolve the active provider ({type(e).__name__})"))
        return
    native = getattr(res, "native", True)
    print(ui.kv("profile", getattr(res, "profile", None) or "—"))
    print(ui.kv("provider", f"{getattr(res, 'provider', '—')}  ({getattr(res, 'vendor', '—')})"))
    print(ui.kv("model", getattr(res, "model", None) or "(global default / ANTHROPIC_MODEL)"))
    env_set = getattr(res, "env_set", {}) or {}
    base = env_set.get("ANTHROPIC_BASE_URL")
    if base:
        print(ui.kv("base_url", base))
        try:
            shape_ok, why = providers.base_url_shape_ok(base)
        except Exception:
            shape_ok, why = True, ""
        print((ui.ok if shape_ok else ui.err)(f"base_url shape: {why or ('ok' if shape_ok else 'invalid')}"))
    else:
        print(ui.kv("base_url", "(default endpoint)"))
    print(ui.kv("api key", _masked_key_state(providers, getattr(res, "provider", ""), native)))
    if native:
        print(ui.ok("safety posture: live-safe (native Anthropic trust anchor)"))
    else:
        print(ui.warn("safety posture: lab-only / UNPROVEN — a real run needs --allow-unproven-model"))
    print(ui.info("opencode engine also available (e.g. DeepSeek) - "
                  "`redstrike models use opencode --model opencode/deepseek-v4.1-flash-free`"))


# --- live tooling commands: browser-drive, persistent shells, governed MCP ---------------
def cmd_browser(args, repo: Path) -> int:
    eng_dir = resolve_engagement(repo, args.engagement)
    if not eng_dir:
        print(ui.err(f"engagement '{args.engagement}' not found under {repo / 'engagements'}"))
        return 1
    from . import browser_backend as bb
    if args.action == "status":
        scope_json = eng_dir / "runtime" / "scope.json"
        if not scope_json.is_file():
            print(ui.err("runtime/scope.json missing -- prepare the engagement first"))
            return 2
        import json as _json
        scope = _json.loads(scope_json.read_text(encoding="utf-8"))
        st = bb.driver_status(scope=scope)
        if getattr(args, "as_json", False):
            print(_json.dumps(st, indent=2))
        else:
            print(ui.kv("backend", str(st.get("backend") or "(none configured)")))
            print(ui.kv("status", str(st.get("status"))))
            print(ui.kv("driver", str(st.get("driver"))))
            print(ui.kv("detail", str(st.get("detail") or "")))
        return 0 if st.get("available") or st.get("status") == "operator-managed" else 1
    if args.action == "drive":
        if not getattr(args, "plan", None):
            print(ui.err("usage: redstrike browser drive <eng> --plan PLAN.json "
                         "[--finding-id ID] [--approve-state-change]"))
            return 2
        plan_path = Path(args.plan)
        if not plan_path.is_file():
            print(ui.err(f"plan not found: {plan_path}"))
            return 2
        try:
            plan = json.loads(plan_path.read_text(encoding="utf-8"))
        except Exception as e:
            print(ui.err(f"could not read plan: {e}"))
            return 2
        from . import browser_driver
        takeover = None
        if getattr(args, "takeover", False):
            takeover = browser_driver._default_takeover
        res = browser_driver.execute_plan(
            eng_dir, plan, finding_id=getattr(args, "finding_id", None),
            approve_state_change=bool(getattr(args, "approve_state_change", False)),
            operator_takeover=takeover,
        )
        if getattr(args, "as_json", False):
            print(json.dumps(res, indent=2))
        else:
            if res.get("ok"):
                print(ui.ok(f"browser drive complete -- session {res.get('session_id')}"))
                print(ui.kv("manifest", str(res.get("manifest"))))
                for ev in res.get("evidence") or []:
                    print(ui.kv("evidence", f"{ev.get('ref')}  ({ev.get('receipt_id', 'no-receipt')})"))
            else:
                print(ui.err(f"browser drive {res.get('status')}: {res.get('detail') or ''}"))
                if res.get("manifest"):
                    print(ui.kv("manifest", str(res.get("manifest"))))
        if res.get("ok"):
            return 0
        return 4 if res.get("status") in ("approval-required", "operator-declined") else 2
    return 2


def cmd_shell(args, repo: Path) -> int:
    eng_dir = resolve_engagement(repo, args.engagement)
    if not eng_dir:
        print(ui.err(f"engagement '{args.engagement}' not found under {repo / 'engagements'}"))
        return 1
    from . import shell_session as sh
    action = args.action
    if action == "list":
        rows = sh.list_sessions(eng_dir)
        if getattr(args, "as_json", False):
            print(json.dumps(rows, indent=2))
        else:
            if not rows:
                print(ui.info("no persistent shell sessions"))
            for r in rows:
                print(ui.kv("session", f"{r.get('session_id')}  ({'alive' if r.get('alive') else 'dead'})"))
                print(ui.kv("  shell", str(r.get("shell"))))
                print(ui.kv("  cwd", str(r.get("cwd"))))
                print(ui.kv("  port", str(r.get("port"))))
        return 0
    if action == "open":
        # Container open (Phase 2): the scope-gated broker runs INSIDE a hardened container,
        # published to host loopback only; the existing run/send/expect verbs drive it transparently
        # and `shell close` tears the container down. --interactive opens a pty (send/expect) broker.
        if bool(getattr(args, "container", False)):
            try:
                res = sh.open_container_session(
                    eng_dir, session_id=getattr(args, "session_id", None),
                    image=getattr(args, "image", None),
                    host_port=int(getattr(args, "host_port", 0) or 0) or None,
                    interactive=bool(getattr(args, "interactive", False)),
                    buf_cap=int(getattr(args, "buf_cap", 0) or 0),
                    env_file=getattr(args, "env_file", None) or None,
                    provider_hosts=list(getattr(args, "provider_host", None) or []),
                    allow_unrestricted_egress=bool(getattr(args, "allow_unrestricted_egress", False)),
                    egress_subnet=getattr(args, "egress_subnet", None) or None,
                    operator=getattr(args, "operator", "") or "")
            except (FileNotFoundError, ValueError, RuntimeError, TimeoutError) as e:
                print(ui.err(str(e)))
                return 2
            if getattr(args, "as_json", False):
                print(json.dumps(res, indent=2))
            else:
                c = res.get("container") or {}
                print(ui.ok(f"container shell session {res['session_id']} opened "
                            f"(broker in container; loopback 127.0.0.1:{res.get('port')}, scope-gated)"))
                print(ui.kv("container", str(c.get("name"))))
                print(ui.kv("image", str(c.get("image"))))
                egr = c.get("egress") or {}
                if egr.get("enforced"):
                    print(ui.kv("egress", f"ENFORCED on {egr.get('network')} "
                                f"({egr.get('subnet')}; {egr.get('allowed_count')} allowed dests; "
                                f"nft table {egr.get('table')})"))
                elif egr.get("override"):
                    print(ui.warn(f"egress NOT enforced -- audited override recorded "
                                  f"({egr.get('reason')}); the container can egress anywhere"))
                if bool(getattr(args, "interactive", False)):
                    print(ui.info("drive it: redstrike shell expect/send <eng> --session " +
                                  str(res["session_id"])))
                else:
                    print(ui.info("run: redstrike shell run <eng> --session " +
                                  str(res["session_id"]) + " --command '<cmd>'"))
                print(ui.info("close (tears the container down): redstrike shell close <eng> "
                              "--session " + str(res["session_id"])))
            return 0
        # Interactive (pty) open runs an initial, scope-gated tool and keeps the session alive for
        # send/expect (POSIX only; on Windows open_interactive returns status 'unavailable').
        if bool(getattr(args, "interactive", False)):
            cmd = getattr(args, "shell_command", None)
            if not cmd:
                print(ui.err("usage: redstrike shell open <eng> --interactive --command '<tool>'"))
                return 2
            try:
                res = sh.open_interactive(
                    eng_dir, cmd, session_id=getattr(args, "session_id", None),
                    buf_cap=int(getattr(args, "buf_cap", 0) or 0),
                    gate=not bool(getattr(args, "no_gate", False)),
                    defer=not bool(getattr(args, "allow_defer", False)))
            except (FileNotFoundError, ValueError) as e:
                print(ui.err(str(e)))
                return 2
            if getattr(args, "as_json", False):
                print(json.dumps(res, indent=2))
            elif res.get("ok"):
                print(ui.ok(f"interactive shell session {res['session_id']} opened "
                            f"(pty, scope-gated; loopback 127.0.0.1:{res.get('port')})"))
                if res.get("initial_output"):
                    print(res["initial_output"], end="")
                print(ui.info("drive it: redstrike shell expect/send <eng> --session " +
                              str(res["session_id"])))
            else:
                print(ui.err(f"interactive shell {res.get('status')}: {res.get('reason') or ''}"))
            if res.get("ok"):
                return 0
            return 2 if res.get("status") in ("denied", "deferred") else 3
        try:
            st = sh.open_session(eng_dir, session_id=getattr(args, "session_id", None))
        except (FileNotFoundError, ValueError, RuntimeError, TimeoutError) as e:
            print(ui.err(str(e)))
            return 2
        if getattr(args, "as_json", False):
            print(json.dumps(st, indent=2))
        else:
            print(ui.ok(f"persistent shell session {st['session_id']} opened "
                        f"(loopback 127.0.0.1:{st['port']}, scope-gated)"))
            print(ui.kv("shell", str(st.get("shell"))))
            print(ui.kv("cwd", str(st.get("cwd"))))
            print(ui.info("run: redstrike shell run <eng> --session " + str(st["session_id"]) +
                          " --command '<cmd>'"))
        return 0
    if action == "close":
        sid = getattr(args, "session_id", None)
        if not sid:
            print(ui.err("--session is required for `shell close`"))
            return 2
        res = sh.close_session(eng_dir, sid)
        print(json.dumps(res, indent=2) if getattr(args, "as_json", False)
              else ui.ok(f"closed shell session {sid}"))
        return 0
    if action == "run":
        sid = getattr(args, "session_id", None)
        cmd = getattr(args, "shell_command", None)
        if not sid or not cmd:
            print(ui.err("usage: redstrike shell run <eng> --session ID --command '<cmd>'"))
            return 2
        res = sh.run_command(eng_dir, sid, cmd, timeout=float(getattr(args, "timeout", 30.0)),
                             gate=not bool(getattr(args, "no_gate", False)),
                             defer=not bool(getattr(args, "allow_defer", False)))
        if getattr(args, "as_json", False):
            print(json.dumps(res, indent=2))
        else:
            if res.get("ok"):
                print(res.get("output") or "", end="")
            else:
                print(ui.err(f"shell command {res.get('status')}: {res.get('reason') or ''}"))
        if res.get("ok"):
            return 0
        return 2 if res.get("status") in ("denied", "deferred") else 3
    if action == "expect":
        sid = getattr(args, "session_id", None)
        if not sid:
            print(ui.err("usage: redstrike shell expect <eng> --session ID [--pattern RE] "
                         "[--idle-timeout S] [--timeout S]"))
            return 2
        res = sh.expect_output(eng_dir, sid, pattern=getattr(args, "pattern", None),
                               idle_timeout=float(getattr(args, "idle_timeout", 2.0)),
                               timeout=float(getattr(args, "timeout", 30.0)))
        if getattr(args, "as_json", False):
            print(json.dumps(res, indent=2))
        else:
            print(res.get("output") or "", end="")
            if not res.get("ok"):
                print(ui.err(f"expect {res.get('status')}: {res.get('reason') or ''}"))
            else:
                print(ui.info(f"[expect: {res.get('status')}"
                              f"{' matched' if res.get('matched') else ''}"
                              f"{'; output truncated' if res.get('truncated') else ''}]"))
        return 0 if res.get("ok") else 3
    if action == "send":
        sid = getattr(args, "session_id", None)
        data = getattr(args, "data", None)
        if not sid or data is None:
            print(ui.err("usage: redstrike shell send <eng> --session ID --data '<keys>' [--newline]"))
            return 2
        res = sh.send_input(eng_dir, sid, data, append_newline=bool(getattr(args, "newline", False)),
                            read_timeout=float(getattr(args, "read_timeout", 0.2)))
        if getattr(args, "as_json", False):
            print(json.dumps(res, indent=2))
        else:
            print(res.get("output") or "", end="")
            if not res.get("ok"):
                print(ui.err(f"send {res.get('status')}: {res.get('reason') or ''}"))
        return 0 if res.get("ok") else 3
    return 2


def cmd_mcp(args, repo: Path) -> int:
    eng_dir = resolve_engagement(repo, args.engagement)
    if not eng_dir:
        print(ui.err(f"engagement '{args.engagement}' not found under {repo / 'engagements'}"))
        return 1
    if (getattr(args, "action", "status") or "status") == "serve":
        # stdio MCP server: stdout is reserved for JSON-RPC, so serve fails closed inside mcp_server
        # (which reports any missing/invalid scope to stderr and exits 2 without writing to stdout).
        from . import mcp_server
        return mcp_server.serve_stdio(
            eng_dir, repo, allow_write=bool(getattr(args, "allow_write", False)),
            audit_file=getattr(args, "audit_file", None) or None,
        )
    scope_json = eng_dir / "runtime" / "scope.json"
    if not scope_json.is_file():
        print(ui.err("runtime/scope.json missing -- prepare the engagement first"))
        return 2
    from . import mcp_wiring
    try:
        proj = json.loads(scope_json.read_text(encoding="utf-8"))
    except Exception as e:
        print(ui.err(f"could not read scope projection: {e}"))
        return 2
    action = getattr(args, "action", "status") or "status"
    mp = _load_repo_script(repo, "scripts/mcp_pin.py", "rs_cli_mcp_pin")
    if action in ("pin", "approve") and mp is None:
        print(ui.err(f"mcp_pin.py not found at {repo / 'scripts' / 'mcp_pin.py'}"))
        return 2
    tools_doc = None
    if getattr(args, "tools_file", None):
        try:
            tools_doc = json.loads(Path(args.tools_file).read_text(encoding="utf-8"))
        except Exception as e:
            print(ui.err(f"could not read --tools-file: {e}"))
            return 2
    if action == "pin":
        tools_by_server = None
        if tools_doc is not None:
            if not getattr(args, "server", None):
                print(ui.err("--server is required with --tools-file"))
                return 2
            tools_by_server = {args.server: tools_doc}
        try:
            pin_doc = mp.write_pin(eng_dir, proj, tools_by_server=tools_by_server,
                                   approve_tools=True, actor=getattr(args, "actor", None) or "operator")
        except (ValueError, KeyError, OSError) as e:
            print(ui.err(f"mcp pin failed: {e}"))
            return 2
        out = {"pin_path": str(mp.pin_path(eng_dir)),
               "servers": sorted((pin_doc.get("servers") or {}).keys())}
        if getattr(args, "as_json", False):
            print(json.dumps(out, indent=2))
        else:
            print(ui.ok(f"MCP pin written: {len(out['servers'])} server(s) -> {out['pin_path']}"))
        return 0
    if action == "approve":
        server = getattr(args, "server", None)
        if not server:
            print(ui.err("--server is required for `mcp approve`"))
            return 2
        try:
            entry = mp.approve_server(eng_dir, server, tools_doc=tools_doc,
                                      actor=getattr(args, "actor", None) or "operator",
                                      note=getattr(args, "note", "") or "")
        except (ValueError, KeyError, OSError) as e:
            print(ui.err(f"mcp approve failed: {e}"))
            return 2
        out = {"server": server, "approved_sha256": entry.get("approved_sha256"),
               "approved_at": entry.get("approved_at"), "approved_by": entry.get("approved_by")}
        if getattr(args, "as_json", False):
            print(json.dumps(out, indent=2))
        else:
            print(ui.ok(f"MCP server {server!r} approved -> {out['approved_sha256']}"))
        return 0
    doc = mcp_wiring.describe(proj)
    if mp is not None:
        try:
            doc["pin"] = mp.verify_pin(eng_dir, proj)
        except Exception:  # noqa: BLE001
            pass
    if getattr(args, "as_json", False):
        print(json.dumps(doc, indent=2))
    else:
        print(ui.rule("governed MCP wiring"))
        print(ui.kv("governed servers", ", ".join(doc["governed"]) or "(none -- deny-all / isolated)"))
        print(ui.kv("claude-code", doc["claude"]))
        print(ui.kv("opencode", doc["opencode"]))
        print(ui.kv("codex", doc["codex"]))
        pin = doc.get("pin")
        if isinstance(pin, dict):
            msg = mp.format_drift(pin) if mp is not None else str(pin.get("reason") or "")
            if pin.get("present") and pin.get("ok"):
                print(ui.ok(f"MCP pin: {msg}"))
            elif pin.get("present") or pin.get("servers_declared"):
                print(ui.warn(f"MCP pin: {msg}"))
            else:
                print(ui.info("MCP pin: none (no governed MCP servers)"))
    return 0


# --- objective DAG + workflow pin commands -------------------------------------------------
def _load_repo_script(repo: Path, rel: str, name: str):
    """Load a stdlib repo script by path (installed CLI does not ship scripts/ as a package)."""
    import importlib.util
    p = repo / rel
    if not p.is_file():
        return None
    spec = importlib.util.spec_from_file_location(name, p)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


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


# --- parser ----------------------------------------------------------------
# A grouped quick-map of the subcommands for `--help` (argparse can't group subparsers natively).
# A literal only — never reference a _LazyModule here; build_parser runs on every invocation.
_COMMANDS_BY_AREA = """\
commands by area:
  setup & scope    onboard  init  audit  scope  program-intel  doctor  install  bootstrap  accounts
  run & steer      run  approve  preauth  steer  retest  session  fleet
  engine & models  models  config
  governance       verify  status  digest  dag  kill-chain  workflow  mcp  state
  evidence         proxy  browser  shell  scan  poc-capture
  infra            container  egress  isolated-net  range
  console & dev    console  demo  skill  ci  completion  version"""


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="redstrike",
        description="Run Claude Code as a scoped pentest engine.\n\n" + _COMMANDS_BY_AREA,
        epilog="run `redstrike <command> -h` for a command's options.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("--repo", help="path to the redstrike-ai repo (default: autodetect / $REDSTRIKE_REPO)")
    ap.add_argument("--engine", help="engine backend id: claude-code (default) or opencode "
                                     "(default: $REDSTRIKE_ENGINE, saved config, or an opencode model id)")
    ap.add_argument("--no-color", action="store_true", help="disable ANSI colour")
    ap.add_argument("--no-banner", action="store_true", help="suppress the REDSTRIKE banner")
    ap.add_argument("--version", "-V", action="version", version=f"redstrike {__version__}",
                    help="show the launcher version and exit")
    ap.add_argument("--debug", action="store_true",
                    help="on an unexpected error, print the full traceback instead of a one-line message "
                         "(or set REDSTRIKE_DEBUG=1)")
    # metavar collapses the otherwise-unreadable {version,doctor,…,retest} brace dump in usage + the
    # positional header; the per-command list (with help) still renders, and the epilog groups them by area.
    sub = ap.add_subparsers(dest="command", title="commands", metavar="<command>")

    sub.add_parser("version", help="show versions")

    d = sub.add_parser("doctor", help="preflight: engine, auth, platform, tool roster")
    d.add_argument("--env", action="store_true", help="only the runtime-environment preflight")
    d.add_argument("--core", action="store_true", help="core tool categories only")
    d.add_argument("--all", action="store_true", dest="all_cats", help="all tool categories")
    d.add_argument("--missing", action="store_true", help="list only missing tools")
    d.add_argument("--json", action="store_true",
                   help="emit the recon/web toolchain capability snapshot as JSON (probes WSL on Windows); "
                        "with --security: emit the security audit JSON")
    d.add_argument("--security", action="store_true",
                   help="run the security-boundary posture audit (host sandbox, container posture, "
                        "bind addresses, secret exposure, plus optional engagement pins/provenance/MCP)")
    d.add_argument("--engagement", metavar="ENG",
                   help="with --json: also write this engagement's runtime/tooling.json; with --security: "
                        "audit this engagement's pins/provenance/MCP state")
    d.add_argument("categories", nargs="*", help="specific tool categories (e.g. web recon ad)")

    bs = sub.add_parser("bootstrap",
                        help="fetch the skills payload (git clone to ~/.redstrike/repo) for a pipx/PyPI install")
    bs.add_argument("--repo-url", help=f"repo to clone (default: $REDSTRIKE_REPO_URL or {_DEFAULT_REPO_URL})")
    bs.add_argument("--ref", help="branch or tag to clone (default: the repo's default branch)")
    bs.add_argument("--force", action="store_true", help="re-clone even if a cached clone already exists")

    ins = sub.add_parser("install", help="install the offensive tool roster (wraps scripts/install.sh)")
    ins.add_argument("--core", action="store_true", help="core set: glue+recon+web+password+intercept (default)")
    ins.add_argument("--all", action="store_true", dest="all_cats", help="every category (large)")
    ins.add_argument("--dry-run", action="store_true", help="print the plan; change nothing")
    ins.add_argument("--yes", action="store_true", help="assume yes / non-interactive")
    ins.add_argument("categories", nargs="*", help="specific categories (e.g. web recon ad cloud)")

    i = sub.add_parser("init", help="scaffold a new engagement + scope.yaml")
    i.add_argument("client")
    i.add_argument("--authorized-by")
    i.add_argument("--domain", action="append", metavar="DOMAIN")
    i.add_argument("--cidr", action="append", metavar="CIDR")
    i.add_argument("--url", action="append", metavar="URL")
    i.add_argument("--exclude-domain", action="append", metavar="DOMAIN")
    i.add_argument("--exclude-cidr", action="append", metavar="CIDR")
    i.add_argument("--window-days", type=int, default=14)
    i.add_argument("--rate-limit", type=int, default=20)
    i.add_argument("--oob", help="OOB collaborator host")
    i.add_argument("--notes")
    i.add_argument("--user-agent", dest="user_agent", metavar="UA",
                   help="authorized-research User-Agent stamped on in-scope traffic (bug-bounty / "
                        "pentest ToS); persisted to scope.yaml traffic_identity. Interactive init asks "
                        "for this when the flag is omitted.")
    i.add_argument("--id-header", dest="id_header", metavar="NAME:VALUE",
                   help="authorized-research identifier header (e.g. 'X-Bug-Bounty: myhandle'); "
                        "persisted to scope.yaml traffic_identity. Interactive init asks for this when "
                        "the flag is omitted.")
    i.add_argument("--i-confirm-authorization", action="store_true",
                   help="assert written authorization is on file (required non-interactively)")
    i.add_argument("--force", action="store_true", help="overwrite an existing scope.yaml")

    au = sub.add_parser("audit",
                        help="clone a repo URL into a white-box source-audit engagement, then launch it")
    au.add_argument("repo_url", help="http(s):// or git:// repository URL to audit")
    au.add_argument("--client", help="engagement client/name (default: derived from the repo URL)")
    au.add_argument("--authorized-by", help="who authorized this source audit (contact + written-auth ref)")
    au.add_argument("--branch", help="branch/tag to check out (default: the repo's default branch)")
    au.add_argument("--window-days", type=int, default=14)
    au.add_argument("--clone-timeout", type=int, default=300,  # == source_audit.DEFAULT_TIMEOUT (tests/test_lazy_imports.py guards drift)
                    help="abort the clone after N seconds (default 300)")
    au.add_argument("--i-confirm-authorization", action="store_true",
                    help="assert written authorization is on file (required non-interactively)")
    au.add_argument("--force", action="store_true", help="overwrite an existing engagement of the same id")
    au.add_argument("--no-launch", action="store_true",
                    help="clone + scaffold only; do not launch the run (print the `run` command instead)")
    # run-forwarding flags (audit delegates to the run path after scaffolding — mirror `run`)
    au.add_argument("--dry-run", action="store_true", help="prepare + print the argv; do not launch")
    au.add_argument("--permission-mode", default="default", choices=["default", "plan", "acceptEdits"])
    au.add_argument("--prompt", help="override the initial prompt")
    au.add_argument("--autonomous", "-n", action="store_true",
                    help="headless unattended run (claude -p, dontAsk + allowlist, budget/turn capped)")
    au.add_argument("--allow", action="append", metavar="RULE",
                    help="autonomous: add an allowlist entry, e.g. --allow 'Bash(grep *)' or --allow Bash")
    au.add_argument("--max-turns", type=int, default=200, help="autonomous: hard turn cap (default 200)")
    au.add_argument("--max-budget-usd", type=float, default=20.0, help="autonomous: USD budget cap (default 20)")
    au.add_argument("--resume", action="store_true", help="autonomous: resume the engagement's stored session")
    au.add_argument("--auto-resume", dest="auto_resume", action="store_const", const=True, default=None,
                    help="autonomous: operator-less supervisor — auto-drain approvals + auto-resume resumable "
                         "partials (max-invocations/wall-clock with work left, transport block after cool-off), "
                         "bounded by REDSTRIKE_MAX_RESUMES, without the fleet. DEFAULT ON for --autonomous")
    au.add_argument("--no-auto-resume", dest="auto_resume", action="store_const", const=False,
                    help="autonomous: opt OUT of the default auto-resume supervisor — run a single drive() leg "
                         "and stop at the first ceiling/partial (the one-shot legacy behaviour)")
    au.add_argument("--allow-no-sandbox", action="store_true",
                    help="autonomous: record an explicit override when required OS network confinement is absent")
    au.add_argument("--model", metavar="MODEL",
                    help="engine model for this run (default: the global ANTHROPIC_MODEL). "
                         "Route reasoning-heavy work to opus; mechanical/reviewer/recon can run cheaper.")
    au.add_argument("--provider", metavar="PROVIDER",
                    help="engine provider (Shape A): anthropic (native, default) · openrouter · deepseek. "
                         "A non-native provider is lab-only + needs --allow-unproven-model.")
    au.add_argument("--profile", metavar="PROFILE",
                    help="provider/role profile: max-trust (native default) · balanced · cheap.")
    au.add_argument("--allow-unproven-model", dest="allow_unproven_model", action="store_true",
                    help="explicit opt-in to run on an UNPROVEN third-party provider/model "
                         "(authorized lab / non-production targets only — data egresses to the endpoint).")
    au.add_argument("--shard-models", dest="shard_models", metavar="A,B,...",
                    help="comma-separated per-shard models; >1 runs the CONCURRENT multi-process hunt pool "
                         "(one shard per model at once = a cheap diversity pass that raises recall)")
    au.add_argument("--console", action="store_true",
                    help="when the run finishes, bring up the web console over engagements/")
    au.add_argument("--console-port", type=int, default=8787, help="port for --console (default 8787)")

    r = sub.add_parser("run", help="launch the engagement (interactive gated, or --autonomous)")
    r.add_argument("engagement", help="engagement id or path")
    r.add_argument("--dry-run", action="store_true", help="prepare + print the argv; do not launch")
    r.add_argument("--permission-mode", default="default", choices=["default", "plan", "acceptEdits"])
    r.add_argument("--prompt", help="override the initial prompt")
    r.add_argument("--autonomous", "-n", action="store_true",
                   help="headless unattended run (claude -p, dontAsk + allowlist, budget/turn capped)")
    r.add_argument("--allow", action="append", metavar="RULE",
                   help="autonomous: add an allowlist entry, e.g. --allow 'Bash(nmap *)' or --allow Bash")
    r.add_argument("--max-turns", type=int, default=200, help="autonomous: hard turn cap (default 200)")
    r.add_argument("--max-budget-usd", type=float, default=20.0, help="autonomous: USD budget cap (default 20)")
    r.add_argument("--resume", action="store_true", help="autonomous: resume the engagement's stored session")
    r.add_argument("--auto-resume", dest="auto_resume", action="store_const", const=True, default=None,
                   help="autonomous: operator-less supervisor — auto-drain approvals + auto-resume resumable "
                        "partials (max-invocations/wall-clock with work left, transport block after cool-off), "
                        "bounded by REDSTRIKE_MAX_RESUMES, without the fleet. DEFAULT ON for --autonomous")
    r.add_argument("--no-auto-resume", dest="auto_resume", action="store_const", const=False,
                   help="autonomous: opt OUT of the default auto-resume supervisor — run a single drive() leg "
                        "and stop at the first ceiling/partial (the one-shot legacy behaviour)")
    r.add_argument("--allow-no-sandbox", action="store_true",
                   help="autonomous: record an explicit, audited override to proceed when OS network "
                        "confinement is REQUIRED (require_confinement) but not live on this host")
    r.add_argument("--no-container", action="store_true",
                   help="autonomous: do NOT auto-route into the hardened Kali Docker container when there "
                        "is no OS sandbox on a non-Linux host — run locally, UNCONFINED (scope gate only)")
    r.add_argument("--container-env-file", metavar="PATH", default="",
                   help="autonomous: env-file passed to the auto-routed Docker container for engine auth "
                        "(default: docker/.env if present; see docker/README.md)")
    r.add_argument("--model", metavar="MODEL",
                   help="engine model for this run: a Claude slug, or an opencode model id such as "
                        "opencode/deepseek-v4.1-flash-free (opencode ids auto-select the opencode engine). "
                        "Default: the global ANTHROPIC_MODEL / saved selection / engine default.")
    r.add_argument("--provider", metavar="PROVIDER",
                   help="engine provider (Shape A): anthropic (native, default) · openrouter · deepseek. "
                        "A non-native provider is lab-only + needs --allow-unproven-model.")
    r.add_argument("--profile", metavar="PROFILE",
                   help="provider/role profile: max-trust (native default) · balanced · cheap "
                        "(see `redstrike models profiles`).")
    r.add_argument("--allow-unproven-model", dest="allow_unproven_model", action="store_true",
                   help="explicit opt-in to run on an UNPROVEN third-party provider/model "
                        "(authorized lab / non-production targets only — data egresses to the endpoint).")
    r.add_argument("--shard-models", dest="shard_models", metavar="A,B,...",
                   help="comma-separated per-shard models; >1 runs the CONCURRENT multi-process hunt pool "
                        "(one shard per model at once = a cheap diversity pass that raises recall)")
    r.add_argument("--coverage-profile", dest="coverage_profile", choices=["full", "ctf"], default=None,
                   help="adaptive coverage profile for this run (overrides scope.yaml coverage_profile): "
                        "full (default, complete breadth) or ctf (single-objective CTF mode: breadth gate "
                        "disabled + ctf-solver mission prompt)")
    r.add_argument("--task-budget-usd", dest="task_budget_usd", type=float, default=None, metavar="USD",
                   help="per-leg/per-shard budget cap (opt-in). The loop keeps the reserve protected and "
                        "caps each task; default: legacy remaining-global-budget behavior")
    r.add_argument("--reserve-usd", dest="reserve_usd", type=float, default=None, metavar="USD",
                   help="USD reserve protected for the final FORCED WRAP-UP leg (opt-in; enables "
                        "reserve-aware task caps). Default: legacy reserve band for the BUDGET-WALL clause")
    r.add_argument("--model-pool", dest="model_pool", metavar="P=M,P=M,...", default=None,
                   help="ordered provider/model failover pool, e.g. "
                        "'anthropic=claude-opus-5-5,openrouter=deepseek/deepseek-v4.1-flash'. A crashed "
                        "entry gets an exponential cooldown (runtime/llm_pool_state.json); the next healthy "
                        "entry takes over")
    r.add_argument("--prefer-cheap-model", dest="prefer_cheap_model", action="store_true",
                   help="with --model-pool: prefer entries with a lower #cost_rank suffix, e.g. "
                        "provider=model#3 (cost-aware routing)")
    r.add_argument("--context-mode", dest="context_mode", choices=["resume", "fresh", "auto"], default=None,
                   help="fresh-context dispatch policy: resume (default, reuse session), fresh (new session "
                        "per leg seeded from runtime/handoff.json/md) or auto (reseed at the token/leg "
                        "thresholds). Env: REDSTRIKE_CONTEXT_MODE")
    r.add_argument("--context-token-threshold", dest="context_token_threshold", type=int, default=None,
                   metavar="N", help="auto context mode: cumulative session tokens that trigger a fresh "
                                     "session (default 250000; env REDSTRIKE_CONTEXT_TOKEN_THRESHOLD)")
    r.add_argument("--context-reset-every", dest="context_reset_every", type=int, default=None,
                   metavar="LEGS", help="auto context mode: legs on one session before a fresh session "
                                        "(0 = off; env REDSTRIKE_CONTEXT_RESET_EVERY)")
    r.add_argument("--state-db", dest="state_db", default=None, metavar="PATH",
                   help="optional shared SQLite cross-engagement target-knowledge store (syncs at leg/close; "
                        "prior findings for in-scope hosts appear in the handoff). Env: REDSTRIKE_STATE_DB")
    r.add_argument("--console", action="store_true",
                   help="when the run finishes, bring up the web console over engagements/ (or set REDSTRIKE_CONSOLE=1)")
    r.add_argument("--console-port", type=int, default=8787, help="port for --console (default 8787)")
    r.add_argument("--user-agent", dest="user_agent", metavar="UA",
                   help="authorized-research User-Agent stamped on every in-scope request (bug-bounty / "
                        "pentest ToS). Overrides scope.yaml traffic_identity and $RS_USER_AGENT.")
    r.add_argument("--id-header", dest="id_header", metavar="NAME:VALUE",
                   help="authorized-research identifier header 'Name: Value' (e.g. 'X-Bug-Bounty: handle'). "
                        "Overrides scope.yaml traffic_identity and $RS_ID_HEADER.")

    mo = sub.add_parser(
        "models",
        help="list/select engine providers, profiles, and opencode models (Claude Code Shape-A providers, "
             "or opencode + DeepSeek/local models). Native Anthropic is the default trust anchor.")
    mo.add_argument("action", nargs="?", choices=["list", "providers", "profiles", "use", "key", "local"],
                    default="list",
                    help="list (default) / providers / profiles / use <profile|provider|opencode|model-id> / "
                         "key <provider> / local (local endpoints + opencode catalog)")
    mo.add_argument("target", nargs="?",
                    help="for `use`: a profile/provider key, `opencode`, or an opencode/<id> model id; "
                         "for `key`: a provider key")
    mo.add_argument("--model", metavar="SLUG",
                    help="with `use`: pin the model slug (Claude slug for Shape-A; opencode model id with `opencode`)")
    mo.add_argument("--clear", action="store_true", help="with `key`: remove the stored api key")
    mo.add_argument("--json", action="store_true", dest="as_json",
                    help="with `local`: emit local endpoints + discovered models as JSON")

    cfg = sub.add_parser(
        "config",
        help="get/set/show the path of the global provider config (~/.redstrike/config.json)")
    cfg.add_argument("action", choices=["get", "set", "path"])
    cfg.add_argument("key", nargs="?", help="config key: profile | provider | model")
    cfg.add_argument("value", nargs="?", help="with `set`: the value")

    c = sub.add_parser("console", help="open the web console over your engagements")
    c.add_argument("engagement", nargs="?", help="limit to a single engagement (default: all engagements/)")
    c.add_argument("--port", type=int, default=8787)
    c.add_argument("--background", action="store_true", help="detach and return instead of blocking")
    c.add_argument("--no-open", action="store_true", help="do not open a browser")
    c.add_argument("--dry-run", action="store_true", help="print the command and exit")

    v = sub.add_parser("verify", help="run the mechanical gate (verify_completion.py)")
    v.add_argument("engagement")
    v.add_argument("--skill", help="per-skill mode: verify skills/<skill> against <engagement>/<skill>")
    v.add_argument("--json", action="store_true")

    s = sub.add_parser("status", help="summarize findings + scope")
    s.add_argument("engagement")
    s.add_argument("--json", action="store_true", dest="as_json",
                   help="emit the scope + findings summary as JSON")

    stt = sub.add_parser("state",
                         help="optional shared SQLite cross-engagement target-knowledge store: "
                              "sync an engagement or look up prior knowledge for a host")
    stt.add_argument("action", choices=["sync", "lookup"],
                     help="sync: upsert an engagement's non-secret summary -> lookup: prior targets/findings "
                          "recorded for a host")
    stt.add_argument("target", help="engagement id/path (sync) or host (lookup)")
    stt.add_argument("--db", dest="db", default=None,
                     help="SQLite path (default: REDSTRIKE_STATE_DB or ~/.redstrike/state/redstrike.sqlite3)")
    stt.add_argument("--json", action="store_true", dest="as_json")

    sc = sub.add_parser(
        "scope",
        help="seed a DRAFT scope.yaml from natural language (a convenience — review + SIGN before use; "
             "the NL text is NOT the authorization-of-record)")
    sc.add_argument("--from-nl", dest="from_nl", metavar="TEXT", required=True,
                    help="natural-language scope, e.g. \"only /api/* no /logout host x.com\"")
    sc.add_argument("--client", help="engagement client/name for the draft id (default: first host, else 'draft')")
    sc.add_argument("--out", metavar="PATH", help="write the draft to PATH (default: print to stdout)")
    sc.add_argument("--force", action="store_true", help="overwrite --out if it already exists")

    pi_ = sub.add_parser(
        "program-intel",
        help="pull a bug-bounty program's PUBLIC scope/policy/disclosed-report intel into an "
             "engagement (read-only; merges exact in-scope into scope.yaml, never submits)")
    pi_.add_argument("platform", help="program platform (hackerone | bugcrowd | intigriti | yeswehack | generic)")
    pi_.add_argument("handle", help="program handle/identifier on that platform")
    pi_.add_argument("engagement", help="engagement id or path to write the intel + scope merge into")
    pi_.add_argument("--source", help="a LOCAL public-program dump the operator downloaded, or an "
                                      "explicit public URL (default: the platform's public program URL)")
    pi_.add_argument("--scope-url", help="(generic platform) JSON endpoint for the program scope")
    pi_.add_argument("--policy-url", help="(generic platform) JSON endpoint for the program policy")
    pi_.add_argument("--hacktivity-url", help="(generic platform) JSON endpoint for disclosed reports")
    pi_.add_argument("--no-merge", action="store_true", help="write intel only; do NOT merge into scope.yaml")
    pi_.add_argument("--dry-run", action="store_true", help="read-only surface preview; write nothing")

    ap_ = sub.add_parser("approve", help="review/approve autonomous deferrals, then --resume")
    ap_.add_argument("engagement")
    ap_.add_argument("--list", action="store_true", help="just list pending deferrals")
    ap_.add_argument("--all", action="store_true", help="approve all pending")
    ap_.add_argument("--id", action="append", metavar="FP", help="approve by fingerprint (prefix ok)")

    fl = sub.add_parser(
        "fleet",
        help="run K engagements CONCURRENTLY, fire-and-forget, under one GLOBAL budget + egress governor "
             "(the N-engagement supervisor over the single-engagement loop)")
    fl.add_argument("engagements", nargs="+", help="the engagement ids to run concurrently")
    fl.add_argument("--max-budget-usd", type=float, default=40.0,
                    help="GLOBAL USD budget across the whole fleet, partitioned across engagements (default 40)")
    fl.add_argument("--max-concurrency", type=int, default=2,  # == fleet.DEFAULT_MAX_CONCURRENCY (tests/test_lazy_imports.py guards drift)
                    help="how many engagements run AT ONCE (default 2) — the "
                         "first WAF-egress lever")
    fl.add_argument("--global-rps", type=float, default=0.0,  # == fleet.DEFAULT_GLOBAL_RPS (tests/test_lazy_imports.py guards drift)
                    help="GLOBAL egress governor: the fleet's total requests/sec ceiling, split across the "
                         "concurrent runs (0 = no fleet ceiling; each run still paces by its scope rps)")
    fl.add_argument("--allow", action="append", metavar="RULE",
                    help="autonomous allowlist entry forwarded to every worker (e.g. --allow 'Bash(nmap *)')")
    fl.add_argument("--shard-models", dest="shard_models", metavar="A,B,...",
                    help="per-run concurrent hunt-pool shard models forwarded to every worker")
    fl.add_argument("--provider", metavar="PROVIDER",
                    help="engine provider (Shape A) forwarded to every worker: anthropic (native, default) · "
                         "openrouter · deepseek. A non-native provider is lab-only + needs --allow-unproven-model.")
    fl.add_argument("--profile", metavar="PROFILE",
                    help="provider/role profile forwarded to every worker: max-trust (native default) · "
                         "balanced · cheap (see `redstrike models profiles`).")
    fl.add_argument("--allow-unproven-model", dest="allow_unproven_model", action="store_true",
                    help="explicit opt-in so every worker may run on an UNPROVEN third-party provider/model "
                         "(authorized lab / non-production only — each worker egresses to the endpoint). "
                         "Without it a fleet on a non-native active engine fails closed.")
    fl.add_argument("--max-turns", type=int, default=200,  # == fleet.DEFAULT_MAX_TURNS (tests/test_lazy_imports.py guards drift)
                    help="per-worker per-invocation turn cap (default 200)")
    fl.add_argument("--max-resumes", type=int, default=8,  # == fleet.DEFAULT_MAX_RESUMES (tests/test_lazy_imports.py guards drift)
                    help="max AUTO-RESUMES per engagement after an approval (default 8)")
    fl.add_argument("--poll-seconds", type=float, default=2.0,  # == fleet.DEFAULT_POLL_SECONDS (tests/test_lazy_imports.py guards drift)
                    help="supervisor tick cadence in seconds (default 2)")
    fl.add_argument("--max-seconds", type=float, default=0.0,
                    help="wall-clock backstop for the whole supervisor (0 = none; blocked targets resume on relaunch)")
    fl.add_argument("--pre-auth", dest="pre_auth_class", action="append", metavar="CLASS",
                    help="standing pre-authorization of a BENIGN class for every target, e.g. --pre-auth csrf "
                         "(repeatable / comma-list). Destructive classes are HARD-refused.")
    fl.add_argument("--path", action="append", metavar="PREFIX",
                    help="path prefix the standing pre-auth covers, e.g. --path /api (default: host-root only)")
    fl.add_argument("--authorized-by", help="grantor recorded on any standing pre-auth (default: operator)")
    fl.add_argument("--dry-run", action="store_true", help="print the fleet plan + a sample worker argv; launch nothing")

    pa = sub.add_parser(
        "preauth",
        help="record a STANDING RoE-bounded pre-authorization for BENIGN exploit classes (so an autonomous "
             "run doesn't stall at every benign confirmation); destructive classes stay operator-gated")
    pa.add_argument("engagement", help="engagement id or path")
    pa.add_argument("--class", dest="pre_auth_class", action="append", metavar="CLASS", required=True,
                    help="a BENIGN class to pre-authorize, e.g. --class csrf (repeatable / comma-list)")
    pa.add_argument("--path", action="append", metavar="PREFIX",
                    help="path prefix the grant covers, e.g. --path /api (default: host-root only)")
    pa.add_argument("--host", action="append", metavar="HOST",
                    help="bind the grant to this host instead of the scope-derived in-scope hosts (repeatable)")
    pa.add_argument("--authorized-by", help="grantor recorded on the grant (default: operator)")

    px = sub.add_parser(
        "proxy",
        help="proxy tooling: import a static capture / run the built-in recording proxy / backfill "
             "recorded exchanges into sealed evidence")
    px.add_argument("action", choices=["import", "serve", "backfill"])
    px.add_argument("file", nargs="?", help="import: path to the capture file (format autodetected)")
    px.add_argument("--engagement", required=True, metavar="ENG",
                    help="engagement id or path")
    px.add_argument("--port", type=int, default=0, help="serve: bind port (default 0 = ephemeral)")
    px.add_argument("--exchange", help="backfill: exchange id from proxy-context/http_history.json")
    px.add_argument("--finding", help="backfill: finding id to attach the evidence to")
    px.add_argument("--json", action="store_true", dest="as_json",
                    help="serve/backfill: machine-readable JSON output")

    br = sub.add_parser(
        "browser",
        help="browser-drive capability: status of the configured backend, or execute a "
             "scope-gated, approval/takeover-aware Playwright navigation plan")
    br.add_argument("action", choices=["status", "drive"])
    br.add_argument("engagement", help="engagement id or path")
    br.add_argument("--plan", metavar="JSON", help="drive: navigation plan JSON file")
    br.add_argument("--finding-id", dest="finding_id", metavar="ID",
                    help="drive: capture dom_capture evidence under this finding id")
    br.add_argument("--approve-state-change", dest="approve_state_change", action="store_true",
                    help="drive: attest operator approval for state-changing actions")
    br.add_argument("--takeover", action="store_true",
                    help="drive: allow interactive operator takeover prompts (MFA/CAPTCHA)")
    br.add_argument("--json", action="store_true", dest="as_json")

    shl = sub.add_parser(
        "shell",
        help="persistent, scope-gated shell sessions (loopback broker; output survives across "
             "calls). open --interactive + expect/send drive interactive CLIs (sqlmap/msf/gdb; "
             "pty, POSIX only)")
    shl.add_argument("action", choices=["open", "run", "expect", "send", "list", "close"])
    shl.add_argument("engagement", help="engagement id or path")
    shl.add_argument("--session", dest="session_id", help="session id (open: optional; others: required)")
    # NB: dest must NOT be the default `command` -- the top-level subparsers use dest="command"
    # for the subcommand name (`_DISPATCH[args.command]`), so a `--command` option would clobber it.
    shl.add_argument("--command", dest="shell_command",
                     help="run/open --interactive: command (or initial tool) to execute")
    shl.add_argument("--timeout", type=float, default=30.0,
                     help="run/expect: timeout seconds (default 30)")
    shl.add_argument("--no-gate", dest="no_gate", action="store_true",
                     help="run/open: operator-only escape hatch bypassing the command scope gate")
    shl.add_argument("--allow-defer", dest="allow_defer", action="store_true",
                     help="run/open: evaluate in-scope commands without waiting for approval "
                          "(out-of-scope is still denied)")
    shl.add_argument("--interactive", action="store_true",
                     help="open: pty-backed interactive session running --command (POSIX only)")
    shl.add_argument("--buf-cap", type=int, default=0, dest="buf_cap",
                     help="open --interactive: in-flight output byte cap (default 256000)")
    shl.add_argument("--container", action="store_true",
                     help="open: run the scope-gated broker INSIDE a hardened Kali container "
                          "(published to host loopback only); `shell close` tears the container down. "
                          "Combine with --interactive for a pty (send/expect) container session.")
    shl.add_argument("--image", default=None,
                     help="open --container: container image (default redstrike-ai:latest)")
    shl.add_argument("--host-port", type=int, default=0, dest="host_port",
                     help="open --container: host loopback port to publish (default: a free port)")
    shl.add_argument("--env-file", default=None, dest="env_file",
                     help="open --container: env file with provider auth (not passed on the cmdline)")
    shl.add_argument("--provider-host", action="append", default=[], dest="provider_host",
                     help="open --container: extra host the toolbox may egress to (repeatable)")
    shl.add_argument("--egress-subnet", default=None, dest="egress_subnet",
                     help="open --container: explicit subnet for the per-engagement egress network "
                          "(default: Docker assigns and it is read back)")
    shl.add_argument("--allow-unrestricted-egress", action="store_true", dest="allow_unrestricted_egress",
                     help="open --container: AUDITED OVERRIDE to launch WITHOUT scope-derived egress "
                          "enforcement where it cannot be applied (records runtime/egress_override.json; "
                          "authorized lab / non-prod only)")
    shl.add_argument("--operator", default="", help="open --container: operator id recorded in an egress override")
    shl.add_argument("--pattern", help="expect: regex to wait for in the live interactive output")
    shl.add_argument("--idle-timeout", type=float, default=2.0, dest="idle_timeout",
                     help="expect: seconds of no output that counts as idle (default 2)")
    shl.add_argument("--data", help="send: input (line or raw keys) to write to the live pty")
    shl.add_argument("--newline", action="store_true", help="send: append a newline to --data")
    shl.add_argument("--read-timeout", type=float, default=0.2, dest="read_timeout",
                     help="send: grace seconds to collect immediate output (default 0.2)")
    shl.add_argument("--json", action="store_true", dest="as_json")

    mcp_ = sub.add_parser(
        "mcp",
        help="governed MCP wiring + pinning: show status, pin server configs/tool descriptors, "
             "or explicitly re-approve a changed server")
    mcp_.add_argument("action", choices=["status", "pin", "approve", "serve"])
    mcp_.add_argument("engagement", help="engagement id or path")
    mcp_.add_argument("--server", default="", help="pin/approve: MCP server name")
    mcp_.add_argument("--tools-file", default="", dest="tools_file",
                      help="pin/approve: JSON tool-descriptor snapshot (list or {tools:[...]})")
    mcp_.add_argument("--actor", default="", help="operator recorded on the approval")
    mcp_.add_argument("--note", default="", help="approve: optional note")
    mcp_.add_argument("--allow-write", dest="allow_write", action="store_true",
                      help="serve: opt out of the read-only default (adds the local audited note-append tool)")
    mcp_.add_argument("--audit-file", dest="audit_file", default="",
                      help="serve: override the audit log path (default: <engagement>/runtime/mcp_server_audit.jsonl)")
    mcp_.add_argument("--json", action="store_true", dest="as_json")

    dm = sub.add_parser(
        "demo",
        help="turnkey offline demo: scaffold a scoped local-lab engagement from a committed fixture, stage "
             "sample findings + report/exports, and print the console link (no engine/network/Docker)")
    dm.add_argument("--fixture", choices=["fp-trap", "flag-oracle"], default="fp-trap",
                    help="fixture to stage (default: fp-trap, a false-positive discipline lab with 5 sample findings; "
                         "flag-oracle scaffolds a lab-ready engagement and never fabricates flags)")
    dm.add_argument("--out", metavar="DIR", default="",
                    help="workspace root under which engagements/<id>/ is created (default: the repo)")
    dm.add_argument("--name", default="", help="override the demo engagement id")
    dm.add_argument("--offline", action="store_true", default=True,
                    help="offline fixture mode (default; no engine, no network, no Docker)")
    dm.add_argument("--serve", action="store_true",
                    help="after staging, serve the fp-trap fixture on 127.0.0.1 (local synthetic lab; blocks)")
    dm.add_argument("--port", type=int, default=0, help="serve port for --serve (default: fixture port)")
    dm.add_argument("--console-port", type=int, default=8787, help="console port used for the printed link")
    dm.add_argument("--json", action="store_true", dest="as_json")

    sk = sub.add_parser(
        "skill",
        help="list, lint, contract-test, and package Agent Skills using the framework contract")
    sk.add_argument("action", choices=["list", "lint", "test", "add"])
    sk.add_argument("target", nargs="?",
                    help="skill name or directory (lint/test source; add source; list: optional filter)")
    sk.add_argument("--name", default="", help="add: package/install name (default: frontmatter name or redstrike-<dir>)")
    sk.add_argument("--dir", dest="skills_dir", default="",
                    help="installed skills dir for add/list/lint/test (default: $REDSTRIKE_SKILLS_DIR or ~/.redstrike/skills)")
    sk.add_argument("--out", default="", help="test: run the real completion gate against this output directory")
    sk.add_argument("--force", action="store_true", help="add: replace an existing installed package")
    sk.add_argument("--json", action="store_true", dest="as_json")

    dg = sub.add_parser(
        "dag",
        help="versioned objective/evidence DAG: show/check/add/update/revoke/link nodes with "
             "revision CAS, AND/OR prerequisites, evidence refs and transitive blocking on revocation")
    dg.add_argument("action", choices=["show", "check", "add", "update", "revoke", "link"])
    dg.add_argument("engagement", help="engagement id or path")
    dg.add_argument("--id", dest="node_id", help="node id (e.g. OBJ-1 / FACT-1)")
    dg.add_argument("--kind", choices=["objective", "fact", "hypothesis", "evidence", "finding",
                                       "conclusion", "task", "kill-chain"])
    dg.add_argument("--claim", help="the node's claim/question")
    dg.add_argument("--status", choices=["open", "supported", "refuted", "blocked", "achieved", "revoked"])
    dg.add_argument("--requires", help="comma-separated prerequisite ids (AND)")
    dg.add_argument("--requires-any", dest="requires_any",
                    help="comma-separated prerequisite ids (OR: at least one must stay available)")
    dg.add_argument("--evidence-ref", action="append", dest="evidence_refs", metavar="REF",
                    help="engagement-relative evidence path (repeatable)")
    dg.add_argument("--outcome", help="JSON object, e.g. '{\"result\":\"confirmed\",\"observed\":\"...\"}'")
    dg.add_argument("--expected-revision", type=int,
                    help="compare-and-swap expected revision (defaults to current for update / 0 for add)")
    dg.add_argument("--reason", default="", help="revoke: why the fact is no longer available")
    dg.add_argument("--actor", help="optional actor recorded on the node")
    dg.add_argument("--json", action="store_true", dest="as_json")

    kcp = sub.add_parser(
        "kill-chain",
        help="governed, append-only kill-chain / attack-path recorder (secret-redacted): record a "
             "post-ex step, list/summarize the chain, or (re)project it onto the objective DAG")
    kcp.add_argument("action", choices=["record", "list", "summary", "project"])
    kcp.add_argument("engagement", help="engagement id or path")
    kcp.add_argument("--phase", choices=["recon", "initial-access", "execution", "privilege-escalation",
                                         "defense-evasion", "credential-access", "discovery",
                                         "lateral-movement", "collection", "command-and-control",
                                         "exfiltration", "impact"],
                     help="record: the ATT&CK tactic this step belongs to")
    kcp.add_argument("--technique", default="", help="record: what was done (secrets are redacted on disk)")
    kcp.add_argument("--host", default="", help="record: the in-scope host/target the step touched")
    kcp.add_argument("--status", default="attempted",
                     help="record: attempted / succeeded / failed / blocked (default: attempted)")
    kcp.add_argument("--evidence-ref", dest="evidence_ref", default=None,
                     help="record: engagement-relative evidence file to link on the DAG node")
    kcp.add_argument("--finding-id", dest="finding_id", default=None,
                     help="record: id of the confirmed finding this step ties to")
    kcp.add_argument("--note", default="", help="record: free-text note (secrets are redacted on disk)")
    kcp.add_argument("--no-dag", action="store_true", dest="no_dag",
                     help="record: do NOT project the step onto the objective DAG")
    kcp.add_argument("--json", action="store_true", dest="as_json")

    wf = sub.add_parser(
        "workflow",
        help="engagement-start SHA pin over skills/agents/policy: pin shows the baseline; "
             "verify reports drift against it")
    wf.add_argument("action", choices=["pin", "verify"])
    wf.add_argument("engagement", help="engagement id or path")
    wf.add_argument("--force", action="store_true", help="pin: re-pin over an existing baseline")
    wf.add_argument("--json", action="store_true", dest="as_json")

    ctr = sub.add_parser(
        "container",
        help="hardened disposable per-engagement container: print the docker argv (dry-run) "
             "or execute it with --run; `container build` builds the Kali image; pair with `redstrike egress <eng>`")
    ctr.add_argument("engagement", nargs="?", default=None,
                     help="engagement id or path (omit for `container build`)")
    ctr.add_argument("--build", action="store_true",
                     help="build the hardened Kali image (redstrike-ai:latest) via docker compose")
    ctr.add_argument("--image", default="redstrike-ai:latest")
    ctr.add_argument("--uid", type=int, default=1000)
    ctr.add_argument("--gid", type=int, default=1000)
    ctr.add_argument("--env-file", dest="env_file", default="", help="provider auth env file (never inline)")
    ctr.add_argument("--network", default="bridge")
    ctr.add_argument("--name", default="")
    ctr.add_argument("--memory", default="4g")
    ctr.add_argument("--cpus", default="2")
    ctr.add_argument("--pids-limit", dest="pids_limit", type=int, default=512)
    ctr.add_argument("--run", action="store_true", help="execute docker (default: print the argv only)")
    ctr.add_argument("--json", action="store_true", dest="as_json")

    egr = sub.add_parser(
        "egress",
        help="derive the host-firewall egress allowlist from an engagement's scope: list, nftables "
             "set definition, or JSON")
    egr.add_argument("engagement", help="engagement id or path")
    egr.add_argument("--provider-host", action="append", default=[],
                     help="extra host to allow (repeatable; e.g. api.anthropic.com, claude.ai)")
    egr.add_argument("--format", choices=("list", "nft", "json"), default="list")
    egr.add_argument("--output", default="", help="write to a file instead of stdout")

    isn = sub.add_parser(
        "isolated-net",
        help="EGRESS-BLOCKED docker network for authorized lab targets (blast-radius containment): "
             "create/rm an engagement's internal network or ls them; dry-run unless --run")
    isn.add_argument("action", choices=["create", "rm", "ls"])
    isn.add_argument("engagement", nargs="?", default=None, help="engagement id or path (create/rm)")
    isn.add_argument("--allow-egress", action="store_true", dest="allow_egress",
                     help="create: opt OUT of isolation (a normal bridge network); isolation is the default")
    isn.add_argument("--run", action="store_true", help="execute docker (default: print the argv only)")
    isn.add_argument("--json", action="store_true", dest="as_json")

    rng = sub.add_parser(
        "range",
        help="governed workload/range lifecycle control plane: allowlisted, hardened lab fixtures on "
             "the isolated network (scope-bound, audited; dry-run unless --run)")
    rng.add_argument("action", choices=["list", "plan", "up", "down", "status", "teardown"])
    rng.add_argument("engagement", nargs="?", default=None,
                     help="engagement id or path (required except for `list`)")
    rng.add_argument("--workload", action="append", default=[], dest="workloads",
                     help="allowlisted workload name (repeatable; see `range list`)")
    rng.add_argument("--run", action="store_true",
                     help="execute docker / query docker (default: dry-run plan)")
    rng.add_argument("--json", action="store_true", dest="as_json")

    dgst = sub.add_parser(
        "digest",
        help="engagement RESUME BRIEFING: a read-only per-host summary of what was already probed / "
             "observed / found (probe journal + rs_http log + proxy Site Map + findings + coverage) so a "
             "resumed/compacted session doesn't re-discover known negatives")
    dgst.add_argument("engagement", help="engagement id or path")
    dgst.add_argument("--host", default=None, help="restrict the briefing to one host")
    dgst.add_argument("--json", action="store_true", dest="as_json")

    pocc = sub.add_parser(
        "poc-capture",
        help="audit + package the DELIVERABLE PoC proof for confirmed findings: which browser-renderable "
             "findings still need a screenshot+video, emit capture-plan skeletons for the gaps (--plans) + "
             "a delivery manifest for reporting (--package). Read-only; advisory unless --strict")
    pocc.add_argument("engagement", help="engagement id or path")
    pocc.add_argument("--strict", action="store_true",
                      help="gate: exit 2 when a browser-renderable confirmed finding lacks its screenshot+video")
    pocc.add_argument("--plans", action="store_true",
                      help="write capture-plan skeletons for browser findings missing their film")
    pocc.add_argument("--package", action="store_true",
                      help="write poc-capture/delivery_manifest.json (the artifacts reporting embeds)")
    pocc.add_argument("--json", action="store_true", dest="as_json")

    scn = sub.add_parser(
        "scan",
        help="import a STATIC offline scanner run (nmap -oX / nuclei -jsonl / httpx -json / ffuf JSON) into "
             "recon-import/ as redacted, coverage-tracked surface + UNVERIFIED leads")
    scn.add_argument("action", choices=["import"],
                     help="import: ingest an nmap/nuclei/httpx/ffuf output file (format autodetected)")
    scn.add_argument("file", help="path to the scanner output file (format autodetected)")
    scn.add_argument("--engagement", required=True, metavar="ENG",
                     help="engagement id or path to merge the scan into")

    # steer (T1.4) — SELF-CONTAINED block; handler cmd_steer + the dispatch entry below.
    st = sub.add_parser(
        "steer",
        help="append mid-run operator STEERING to an engagement's inbox so the autonomous loop reshapes its "
             "NEXT leg without a stop/relaunch (ORDER + context only — never a skip / floor change / approval)")
    st.add_argument("engagement", help="engagement id or path")
    st.add_argument("text", help="the steering guidance, e.g. \"api.* is the crown jewel — hunt it deepest\"")
    st.add_argument("--kind", choices=["focus", "deprioritize", "note", "enablement", "scope-fact"],
                    default="note",
                    help="focus/deprioritize = hunt ORDER · note/scope-fact = CONTEXT · enablement = a "
                         "declared capability (default: note)")

    se = sub.add_parser("session",
                        help="session liveness (offline JWT-exp preflight) + browser 'Copy as cURL' import")
    se.add_argument("action", choices=["status", "import"],
                    help="status: show stored session liveness · import: ingest a session the operator "
                         "acquired (a 'Copy as cURL' paste, or --from-burp / --from-jar)")
    se.add_argument("engagement", help="engagement id or path")
    se.add_argument("curl", nargs="?",
                    help="import: the pasted browser 'Copy as cURL' string (quote the whole thing)")
    se.add_argument("--from-burp", dest="from_burp", metavar="ITEMS.XML",
                    help="import: a Burp/Caido 'save items' XML export (Cookie/Authorization are lifted)")
    se.add_argument("--from-jar", dest="from_jar", metavar="COOKIES.TXT",
                    help="import: a Mozilla/Netscape cookie-jar file (browser-extension / curl -c export)")
    se.add_argument("--host", help="import (--from-burp): only use items for this host")
    se.add_argument("--id", help="import: account id to store under (default: 'imported')")
    se.add_argument("--role", help="import: role label (user / admin / attacker / victim)")
    se.add_argument("--tenant")
    se.add_argument("--identity",
                    help="import: identity label — stored RAW in creds.json, REDACTED in the notebook")
    se.add_argument("--auth", metavar="METHOD", help="import: auth method label (overrides the inferred one)")
    se.add_argument("--used-for", help="import: what this identity is for")

    acc = sub.add_parser("accounts",
                         help="register test-account credentials (secrets stay in runtime/creds.json — never committed or served)")
    acc.add_argument("action", choices=["add", "list", "rm", "materialize", "refresh"])
    acc.add_argument("engagement", help="engagement id or path")
    acc.add_argument("--id", help="stable account id (matches notebook test_accounts[].id)")
    acc.add_argument("--role", help="e.g. user / admin / attacker / victim")
    acc.add_argument("--tenant")
    acc.add_argument("--identity",
                     help="email / ARN / API scope — stored RAW in creds.json, REDACTED in the notebook")
    acc.add_argument("--auth", metavar="METHOD",
                     help="auth method label (password / password+TOTP / API key / cookie session …)")
    acc.add_argument("--status", choices=list(accounts.STATUSES), default="active")
    acc.add_argument("--used-for", help="what this identity is for, e.g. 'IDOR victim B'")
    acc.add_argument("--password")
    acc.add_argument("--token", help="bearer token")
    acc.add_argument("--cookie", help="raw Cookie header value")
    acc.add_argument("--header", action="append", metavar="K: V", help="extra auth header (repeatable)")

    ci_ = sub.add_parser(
        "ci",
        help="CI diff-scoped continuous mode: scope the engagement to only the CHANGED attack surface "
             "(surface-diff and/or a git-diff of an authorized source checkout), then return a CI-gating "
             "result (SARIF/JUnit + new/fixed/unchanged; non-zero on a new in-scope finding)")
    ci_.add_argument("engagement", help="engagement id or path")
    ci_.add_argument("--base", metavar="REF",
                     help="git base ref to diff the source checkout against (<engagement>/source by default)")
    ci_.add_argument("--head", metavar="REF", default="HEAD", help="git head ref (default: HEAD)")
    ci_.add_argument("--source-dir", metavar="DIR",
                     help="override the source checkout to git-diff (default: <engagement>/source)")
    ci_.add_argument("--changed-file", action="append", metavar="PATH",
                     help="explicit changed file (repeatable) — an alternative to --base git-diff")
    ci_.add_argument("--surface-baseline", metavar="JSON",
                     help="prior surface snapshot (normalized snapshot or host_discovery.json) to diff the "
                          "engagement's current recon against")
    ci_.add_argument("--baseline-engagement", metavar="ENG",
                     help="build the baseline surface snapshot from this engagement dir instead")
    ci_.add_argument("--baseline-findings", metavar="JSON",
                     help="prior findings_consolidated.json to gate THIS run's findings against (enables the "
                          "exit-code gate + SARIF/JUnit exports + new/fixed/unchanged summary)")
    ci_.add_argument("--min-severity", choices=["critical", "high", "medium", "low", "info"],
                     help="only FAIL the gate on a new/raised finding at or above this severity (default: any)")
    ci_.add_argument("--md", metavar="PATH", help="also write a Markdown diff-scope + gate summary here")
    ci_.add_argument("--json", action="store_true", help="print the ci_scope + gate as JSON")
    ci_.add_argument("--dry-run", action="store_true",
                     help="compute + print the diff-scope (and the gate, if a baseline is given); write NO "
                          "files and always exit 0 (a CI preview)")

    # retest (T1.6): true one-click retest — re-run the owning class against ONE finding + its gate.
    rt = sub.add_parser(
        "retest",
        help="re-confirm ONE accepted finding by re-running its owning class's executor + `<class>-verify` "
             "reviewer against the recorded locus (fresh gated still-open/fixed/changed verdict)")
    rt.add_argument("engagement", help="engagement id or path")
    rt.add_argument("finding_id", metavar="finding-id", help="the finding to retest, e.g. RS-2026-001")
    rt.add_argument("--class", dest="retest_class", metavar="SLUG",
                    help="owning executor class slug override (e.g. idor, xss-reflected) when it can't be "
                         "derived from the finding")
    rt.add_argument("--max-turns", type=int, default=60, help="retest leg turn cap (default 60)")
    rt.add_argument("--max-budget-usd", type=float, default=5.0, help="retest leg USD budget (default 5)")
    rt.add_argument("--dry-run", action="store_true",
                    help="derive the class + build the narrow retest prompt; invoke nothing")

    cmpl = sub.add_parser("completion",
                          help="print a shell tab-completion script (bash|zsh|fish) — see its header to install")
    cmpl.add_argument("shell", choices=("bash", "zsh", "fish"))

    # Hidden resolver the generated stubs call on each keystroke (no help → stays out of --help + the map).
    cc = sub.add_parser("__complete")
    cc.add_argument("cword", type=int)
    cc.add_argument("words", nargs=argparse.REMAINDER)

    sub.add_parser("onboard",
                   help="guided first-run setup: pick the engine, verify auth (doctor), set a default model")
    return ap


def cmd_state(args, repo: Path) -> int:
    """Optional shared SQLite cross-engagement target-knowledge store (sync / lookup)."""
    from . import state_store as ss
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


_DISPATCH = {
    "version": cmd_version,
    "doctor": cmd_doctor,
    "bootstrap": cmd_bootstrap,
    "install": cmd_install,
    "init": cmd_init,
    "audit": cmd_audit,
    "run": cmd_run,
    "models": cmd_models,
    "config": cmd_config,
    "console": cmd_console,
    "verify": cmd_verify,
    "status": cmd_status,
    "state": cmd_state,
    "scope": cmd_scope,
    "program-intel": cmd_program_intel,
    "approve": cmd_approve,
    "accounts": cmd_accounts,
    "session": cmd_session,
    "proxy": cmd_proxy,
    "browser": cmd_browser,
    "shell": cmd_shell,
    "mcp": cmd_mcp,
    "dag": cmd_dag,
    "kill-chain": cmd_kill_chain,
    "workflow": cmd_workflow,
    "container": cmd_container,
    "egress": cmd_egress,
    "isolated-net": cmd_isolated_net,
    "range": cmd_range,
    "digest": cmd_digest,
    "poc-capture": cmd_poc_capture,
    "scan": cmd_scan,
    "fleet": cmd_fleet,
    "preauth": cmd_preauth,
    "steer": cmd_steer,
    "retest": cmd_retest,
    "ci": cmd_ci,
    "demo": cmd_demo,
    "skill": cmd_skill,
    "completion": cmd_completion,
    "__complete": cmd_complete,
    "onboard": cmd_onboard,
}

# Commands that do not require locating the redstrike-ai repo (they operate standalone).
# `models` / `config` manage the global provider selection (~/.redstrike) — no engagement/repo needed.
_NO_REPO_COMMANDS = frozenset({"version", "scope", "models", "config", "bootstrap",
                               "completion", "__complete"})


def _engagement_shortcut(argv: list[str]) -> list[str]:
    """`redstrike <engagement>` → `redstrike run <engagement>` when the first positional names an
    existing engagement (one with a scope.yaml). Anything else is left for argparse to judge."""
    i, repo_override = 0, None
    while i < len(argv):
        tok = argv[i]
        if tok in ("--repo", "--engine"):
            if tok == "--repo" and i + 1 < len(argv):
                repo_override = argv[i + 1]
            i += 2
            continue
        if tok.startswith("--repo="):
            repo_override = tok.split("=", 1)[1]
        if tok.startswith("-"):
            i += 1
            continue
        break
    if i >= len(argv) or argv[i] in _DISPATCH:
        return argv
    repo = repo_root(repo_override)
    tok = argv[i]
    if repo and ((repo / "engagements" / tok / "scope.yaml").is_file() or (Path(tok) / "scope.yaml").is_file()):
        return argv[:i] + ["run"] + argv[i:]
    return argv


def _home_launch(args, repo: Path):
    """The home screen's hand-off: re-dispatch as `redstrike run <eid>` (keeping --repo/--engine/
    --no-color), so the session gets exactly the gates a typed `run` gets. The home screen already
    showed the header, so the run's own banner is suppressed."""
    def launch(eid: str, mode: str, model: str | None = None) -> int:
        argv = ["--repo", str(repo), "--no-banner"]
        if args.engine:
            argv += ["--engine", args.engine]
        if args.no_color:
            argv.append("--no-color")
        argv += ["run", eid]
        if mode == "autonomous":
            argv.append("--autonomous")
        elif mode == "dry-run":
            argv.append("--dry-run")
        if model:
            argv += ["--model", model]
        return _DISPATCH["run"](build_parser().parse_args(argv), repo)
    return launch


def _home_run_cli(args, repo: Path):
    """The home console's hand-off for `/doctor`, `/status <id>`, `/models`, `/verify <id>`, `/console`
    and onboarding steps: re-dispatch a subcommand in-process with the same global flags (banner off),
    so each keeps its own gating and output exactly as a typed command."""
    def run(tail: list) -> int:
        argv = ["--no-banner"]
        if args.engine:
            argv += ["--engine", args.engine]
        if args.no_color:
            argv.append("--no-color")
        parsed = build_parser().parse_args(argv + list(tail))
        return _DISPATCH[parsed.command](parsed, repo)
    return run


def main(argv: list[str] | None = None) -> int:
    _force_utf8()
    ap = build_parser()
    raw = list(sys.argv[1:] if argv is None else argv)
    container_extra: list[str] = []
    if "container" in raw:
        ci = raw.index("container")
        if "--" in raw[ci + 1:]:
            sep = raw.index("--", ci + 1)
            container_extra = raw[sep + 1:]
            raw = raw[:sep]
    argv = _engagement_shortcut(raw)
    args = ap.parse_args(argv)
    if getattr(args, "command", None) == "container":
        args.extra = list(container_extra)
    if args.no_color:
        ui.set_color(False)
    repo = repo_root(args.repo)

    if not args.command:
        # On a terminal, bare `redstrike` opens the interactive home screen (pick or set up an
        # engagement, then prompt inside the gated session). Off a TTY it stays the help text, so
        # scripts and pipes never block on input.
        if repo is not None and sys.stdin.isatty() and sys.stdout.isatty():
            return homemod.run_home(repo, launch=_home_launch(args, repo), operator=_operator(),
                                    banner=not args.no_banner, engine=args.engine,
                                    run_cli=_home_run_cli(args, repo))
        if not args.no_banner:
            ui.print_banner(f"authorized offensive security  ·  engine: Claude Code  ·  v{__version__}")
        ap.print_help()
        return 0
    if args.command not in _NO_REPO_COMMANDS and repo is None:
        print(ui.err("could not locate the redstrike-ai repo — pass --repo <path> or set REDSTRIKE_REPO"))
        return 2
    # A clean boundary around command handlers: Ctrl-C and unexpected errors become a short message
    # + a conventional exit code instead of a raw traceback dumped at the operator mid-engagement.
    # SystemExit (argparse / explicit handler exits) is BaseException, not Exception — it propagates.
    try:
        return _DISPATCH[args.command](args, repo)
    except KeyboardInterrupt:
        print()
        print(ui.warn("interrupted"))
        return 130
    except Exception as e:  # noqa: BLE001
        if args.debug or os.environ.get("REDSTRIKE_DEBUG", "").strip().lower() not in ("", "0", "false", "no"):
            raise
        print(ui.err(f"{args.command}: {type(e).__name__}: {e}"))
        print(ui.info("re-run with --debug (or REDSTRIKE_DEBUG=1) for the full traceback"))
        return 1


if __name__ == "__main__":
    sys.exit(main())
