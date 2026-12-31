"""The run pipeline: interactive + autonomous launch, the 3-tier containment preflight,
console, approvals, standing pre-authorization, and the post-run gate + diagnostics. The
single engine-spawn chokepoint."""
from __future__ import annotations

import json
import os
import shlex
import subprocess
import sys
from pathlib import Path

from .. import ui, preflight, gate, accounts
from .. import scope as scopemod
from .._common import (
    launch, runloop, enginesmod, containment, settingsmod, approvalsmod, notifiermod, diagnostics, reasoning_trace, fleetmod,
    _operator, _ask, resolve_engagement, _load_repo_script, _split_classes, _build_kali_image,
)
from .providers import (
    _resolve_engine_name, _apply_opencode_model, _apply_provider_env, _apply_traffic_identity,
    _provider_selection_requested, _resolve_coverage_profile, _parse_model_pool,
)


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


_CONTAINER_AUTH_ENV = ("CLAUDE_CODE_OAUTH_TOKEN", "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN",
                       "ANTHROPIC_BASE_URL", "ANTHROPIC_MODEL")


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
        from .. import local_models as _lm_check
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
