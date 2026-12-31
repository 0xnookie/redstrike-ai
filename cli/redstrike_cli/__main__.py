"""`redstrike` — launch Claude Code as a scoped, gated pentest engine.

Subcommands: doctor | init | run | verify | status | version.
v1 is interactive and human-gated; autonomous headless (-p) is a later milestone.

Entry point + dispatch layer. Argument parsing lives in `_parser`, the lazy-import
proxies + shared launcher helpers in `_common`, and each command group's handlers in the
`commands/` subpackage. Handlers are imported here to build `_DISPATCH` and to preserve
the historical `redstrike_cli.__main__.<name>` import surface the test-suite relies on.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

from . import __version__, accounts, gate, preflight, ui  # noqa: F401  (banner / historical surface)
from ._common import (
    _LazyModule,  # noqa: F401
    runloop, launch, curlparse, session_sources, diagnostics, engagement,
    reasoning_trace, source_audit, containment, browserbackendmod, approvalsmod,
    fleetmod, homemod, enginesmod, loginmod, retestmod, nlscopemod, notifiermod,
    settingsmod, completionmod, _DEFAULT_REPO_URL,
    _operator, _force_utf8, _ask, resolve_engagement, _load_repo_script,
    _split_classes, _parse_id_header_flag, _build_kali_image,  # noqa: F401
)
from ._parser import build_parser, _COMMANDS_BY_AREA  # noqa: F401

# Command handlers (imported for _DISPATCH + the historical import surface the tests use).
from .commands.setup import (  # noqa: F401
    cmd_version, cmd_doctor, cmd_install, cmd_init, cmd_audit, _doctor_workflow_pin_block,
)
from .commands.providers import (  # noqa: F401
    cmd_models, cmd_config, _doctor_provider_block, _resolve_engine_name, _apply_provider_env,
    _apply_opencode_model, _apply_traffic_identity, _provider_selection_requested,
    _resolve_coverage_profile, _parse_model_pool, _load_provider_config,
)
from .commands.run import (  # noqa: F401
    cmd_console, cmd_run, cmd_approve, cmd_preauth, _run_autonomous, _run_autonomous_supervised,
)
from .commands.fleet_ops import cmd_fleet  # noqa: F401
from .commands.data_sources import (  # noqa: F401
    cmd_accounts, cmd_session, cmd_proxy, cmd_scan, cmd_program_intel,
)
from .commands.engagement_ops import (  # noqa: F401
    cmd_scope, cmd_steer, cmd_retest, cmd_demo, cmd_skill, cmd_ci,
)
from .commands.integrations import cmd_browser, cmd_shell, cmd_mcp  # noqa: F401
from .commands.graph_ops import (  # noqa: F401
    cmd_dag, cmd_kill_chain, cmd_workflow, cmd_container, cmd_egress, cmd_isolated_net,
    cmd_range, cmd_digest, cmd_poc_capture, cmd_state,
)
from .commands.basic import cmd_verify, cmd_status, cmd_completion  # noqa: F401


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


def cmd_onboard(args, repo: Path) -> int:
    if not args.no_banner:
        ui.print_banner(f"authorized offensive security  ·  v{__version__}", hero=True)
    return homemod.onboard(repo, homemod._ask_stdin, run_cli=_home_run_cli(args, repo),
                           engine=args.engine)


def cmd_complete(args, repo: Path | None) -> int:
    """Hidden resolver the shell stubs call on every keystroke. Prints newline-separated candidates and
    NEVER fails loudly — a completion that errors out would wedge the user's shell."""
    try:
        for cand in completionmod.candidates(build_parser(), repo, args.cword, list(args.words)):
            print(cand)
    except Exception:  # noqa: BLE001 - completion must stay silent on any internal hiccup
        pass
    return 0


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
