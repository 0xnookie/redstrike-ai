"""Assemble runtime artifacts and launch (or dry-run) the Claude Code engine."""
from __future__ import annotations

import datetime as _dt
import json
import os
import subprocess
import sys
import uuid
from dataclasses import dataclass
from pathlib import Path

from . import approvals as approvalsmod
from . import audit as auditmod
from . import roe as roemod
from . import scope as scopemod
from . import mcp_wiring
from . import settings as settingsmod

# Default model for an AUTONOMOUS run on the native Claude engine when the operator pins no --model
# and selects no provider/profile. Autonomous is long-horizon, reasoning-heavy headless work, so it
# defaults to Opus 4.6 rather than the interactive/global engine default. Interactive runs keep the
# engine default (ANTHROPIC_MODEL); a third-party provider/profile governs its own model instead.
AUTONOMOUS_DEFAULT_MODEL = "claude-opus-4-6"


@dataclass
class Prepared:
    engagement_id: str
    scope_json: Path
    settings_path: Path
    roe_path: Path
    mcp_config: Path
    approvals_path: Path
    pending_path: Path
    session_id: str
    scope: dict
    scope_sha256: str = ""           # fingerprint of the live scope.yaml at this launch
    scope_integrity_warning: str = ""  # set when the live scope.yaml drifted from the acknowledged one
    enablement_ask: str = ""         # (D4) one-line consolidated up-front enablement ask (gate-ON autonomous)
    workflow_pin_warning: str = ""   # set when the skills/agents/policy drifted from the start pin
    mcp_pin_warning: str = ""        # set when governed MCP server/tools drifted from the approved pin


def default_prompt(engagement_id: str) -> str:
    return (
        f"Begin Redstrike engagement '{engagement_id}'. Authorization and scope are already "
        f"recorded in scope.yaml and the appended RoE — the orchestrator's §0 authorization "
        f"intake is SATISFIED, do not re-ask for a go-ahead. Invoke the redstrike orchestrator "
        f"skill and proceed through recon → gated vuln hunting → chaining → reporting, honoring "
        f"the active scope gate and the approval-gated phases."
    )


def hook_script() -> Path:
    """Absolute path to the real (self-contained) scope-gate script, wherever installed."""
    from .hooks import scope_gate

    return Path(scope_gate.__file__).resolve()


def _scope_enablements(scope: dict) -> str | None:
    """Resolve the operator-declared enablement set for the coverage gate from the engagement scope.

    Returns the CSV to hand `coverage.py --plan --enablements` (which turns the gate ON), or None when the
    engagement declares NO enablement state — in which case the gate stays OFF (recall-safe: every class is
    still attempted, byte-identical to before). This is the OPT-IN seam for autonomous runs: declaring an
    `enablements:` block in scope.yaml makes the gate reflect reality (a class needing a capability not
    available here is honestly marked blocked:needs-enablement, surface preserved), while an engagement that
    doesn't opt in is unchanged. `oob` is also implied from a configured `oob.collaborator`, so the operator
    need not restate it. The return may be the empty string (declared, but nothing available yet) — that
    still turns the gate ON (every enablement-requiring class is honestly gated). Pure."""
    en = scope.get("enablements")
    if not isinstance(en, dict) or not en:
        return None  # not declared -> gate OFF (recall-safe, unchanged)
    oob_set = bool(str((scope.get("oob") or {}).get("collaborator", "")).strip())
    avail = []
    if en.get("identity_b"):
        avail.append("identity-B")
    if en.get("oob") or oob_set:
        avail.append("oob")
    if en.get("browser"):
        avail.append("browser")
    if en.get("held_probe"):
        avail.append("held-probe")
    return ",".join(avail)


def _scope_waived_enablements(scope: dict) -> str | None:
    """(D4) The CSV of enablements the operator explicitly WAIVED (scope.yaml `enablements.waive:`), or None
    when none are waived. A waived enablement keeps its class ROUTED (a shallow pass still runs — the recall-
    safe floor) instead of blocked:needs-enablement; the ledger annotates it `enablement_waived`. Pure."""
    en = scope.get("enablements")
    if not isinstance(en, dict):
        return None
    waive = en.get("waive")
    if isinstance(waive, (list, tuple)):
        out = [str(x).strip() for x in waive if str(x).strip()]
        if out:
            return ",".join(out)
    return None


def _resolve_enablements_for_mode(scope: dict, mode: str) -> str | None:
    """(D4) Resolve the enablement-gate CSV for THIS run's mode. An engagement that DECLARES an `enablements:`
    block uses it in either mode (unchanged). An AUTONOMOUS run that declares NOTHING now defaults the gate ON
    (returns "") so an enablement-requiring class is honestly marked blocked:needs-enablement up front rather
    than shallow-tested into a false clean — the recall floor is preserved by WAIVERS (a waived class still
    runs). An INTERACTIVE run that declares nothing keeps the gate OFF (None, recall-safe, byte-identical to
    before) — a human operator is in the loop to supply a second identity live. Pure."""
    declared = _scope_enablements(scope)
    if declared is not None:
        return declared
    if mode == "autonomous":
        return ""      # default-ON: gate fires against the empty known set (honest blocked:needs-enablement)
    return None        # interactive, undeclared -> gate OFF (unchanged)


def _enablement_asks_from_ledger(ledger: dict) -> dict:
    """(D4) Map each still-needed enablement -> sorted blocked class ids, read straight from a planned coverage
    ledger (mirrors coverage.enablement_asks without a cross-tree import). A WAIVED class is routed, not blocked,
    so it never appears. Pure, deterministic."""
    asks: dict = {}
    for c in (ledger or {}).get("categories", []) or []:
        if not isinstance(c, dict) or str(c.get("blocked_kind", "")) != "needs-enablement":
            continue
        cid = str(c.get("id") or c.get("name") or "")
        for en in (c.get("needs_enablement") or []):
            asks.setdefault(str(en), set()).add(cid)
    return {en: sorted(ids) for en, ids in sorted(asks.items())}


def _render_enablement_ask(asks: dict, engagement_id: str) -> str:
    """(D4) Render the ONE consolidated up-front operator ask from {enablement: [class ids]}. For each needed
    enablement it names the blocked classes and the TWO one-step resolutions: PROVIDE it (scope.yaml
    `enablements:`) or WAIVE it (`enablements.waive:`) to run the shallow pass anyway. Pure (no I/O)."""
    lines = [
        f"# Enablement ask — {engagement_id}",
        "",
        "This autonomous run's honest-coverage gate is ON. The classes below need an operator ENABLEMENT for a",
        "faithful pass. Each is currently `blocked:needs-enablement` (an honest, re-drivable gap — NOT a false",
        "clean, NOT a silent skip). Resolve each in ONE step, then relaunch:",
        "",
        "  - PROVIDE it  -> scope.yaml `enablements:` (e.g. `identity_b: true`, `oob: true`, `browser: true`)",
        "  - or WAIVE it -> scope.yaml `enablements.waive: [<name>]`  (the class then RUNS a shallow",
        "                   single-identity / in-band pass — the recall-safe floor — annotated limited-faithfulness)",
        "",
    ]
    for en, ids in asks.items():
        lines.append(f"- {en}: needed by {', '.join(ids)}")
    lines.append("")
    return "\n".join(lines)


def _surface_enablement_ask(engagement_dir: Path, engagement_id: str) -> str:
    """(D4) Read the just-seeded coverage ledger and, when any class is blocked:needs-enablement, write the ONE
    consolidated up-front ask to runtime/enablement_ask.md and return a one-line operator note. Returns "" when
    nothing is needed (or the ledger is absent/unreadable). Best-effort: never raises, never fatal."""
    ledger_path = engagement_dir / "coverage_ledger.json"
    try:
        ledger = json.loads(ledger_path.read_text(encoding="utf-8"))
    except Exception:
        return ""
    asks = _enablement_asks_from_ledger(ledger)
    ask_md = engagement_dir / "runtime" / "enablement_ask.md"
    if not asks:
        # nothing needed this run -> remove a stale ask from a prior plan so the console/operator isn't misled.
        try:
            ask_md.unlink()
        except (FileNotFoundError, OSError):
            pass
        return ""
    try:
        ask_md.parent.mkdir(parents=True, exist_ok=True)
        ask_md.write_text(_render_enablement_ask(asks, engagement_id), encoding="utf-8")
    except Exception:
        pass
    pairs = "; ".join(f"{en} (for {', '.join(ids)})" for en, ids in asks.items())
    return (f"enablement gate ON — {len(asks)} enablement(s) needed for a faithful pass: {pairs}. "
            f"Provide in scope.yaml `enablements:` OR waive with `enablements.waive:` to run the shallow "
            f"pass anyway — see runtime/enablement_ask.md")


def _seed_coverage_ledger(engagement_dir: Path, repo_root: Path, python_exe: str,
                          *, enablements: str | None = None, waive: str | None = None) -> None:
    """Create a baseline coverage_ledger.json if absent (best-effort, never fatal).

    `coverage.py --plan` with no recon signals attempts every in-scope category (the
    recall-safe default), so "which vuln categories were attempted vs skipped" is tracked
    from the start instead of depending on the orchestrator to remember to create a ledger.
    The orchestrator re-plans it with recon signals + the real phases and marks entries as it
    runs; `redstrike verify` validates it at close. Skipped when the ledger already exists
    (don't clobber a refined one) or coverage.py isn't present.

    `enablements` is the opt-in enablement declaration resolved from scope (`_scope_enablements`): when not
    None it is auto-passed as `--enablements`, turning the gate ON so an enablement-gated class is honestly
    blocked:needs-enablement rather than a shallow false-clean. None (the default / an engagement that did
    not declare one) omits the flag entirely → gate OFF, recall-safe, byte-identical to before."""
    ledger = engagement_dir / "coverage_ledger.json"
    script = repo_root / "scripts" / "coverage.py"
    if ledger.is_file() or not script.is_file():
        return
    cmd = [python_exe, str(script), "--plan", "--engagement", str(engagement_dir)]
    if enablements is not None:
        cmd += ["--enablements", enablements]
    if waive:
        cmd += ["--waive-enablements", waive]
    # EXPLICIT OPERATOR CI DIFF-SCOPE (C2): when ci_scope.py has written runtime/diff_scope_signals.json, the
    # operator has explicitly narrowed this run to the CHANGED attack surface — PREFER that restricted signal
    # set for planning (instead of the recall-safe attempt-all default) and record the scope provenance, so
    # the recall/exhaustion gates KNOW the out-of-scope classes were operator-narrowed (never a silent recall
    # cut). Absent → unchanged (attempt-all). coverage.py records every out-of-scope class skipped-with-reason.
    diff_sig = engagement_dir / "runtime" / "diff_scope_signals.json"
    ci_scope = engagement_dir / "runtime" / "ci_scope.json"
    if diff_sig.is_file():
        cmd += ["--signals", str(diff_sig), "--scope-provenance", str(ci_scope)]
    try:
        subprocess.run(
            cmd,
            cwd=str(repo_root), check=False,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30,
        )
    except Exception as e:
        # Not fatal, but no longer silent: a failed seed means coverage tracking starts blind, which
        # later shows up as a degraded-empty diagnosis — record WHY in the engagement's error.log.
        ts = _dt.datetime.now(_dt.timezone.utc).isoformat()
        auditmod.append_line(
            engagement_dir / "runtime" / "error.log",
            auditmod.redact_text(f"[{ts}] _seed_coverage_ledger failed: {type(e).__name__}: {e}"),
        )


def _seed_notebook(engagement_dir: Path, repo_root: Path, python_exe: str) -> None:
    """Create a baseline notebook.json if absent (best-effort, never fatal).

    Defense-in-depth so the console's Notebook view populates — RoE + test accounts (from scope) at
    minimum — even before recon, and so a run that stops early is never indistinguishable from one that
    never ran. `notebook.py --plan` is idempotent: it merges and never clobbers executor/human edits, so
    the orchestrator enriches this post-recon (recon_intel + seeded leads). Skipped when a notebook
    already exists (don't re-seed a refined one) or notebook.py isn't present. Mirrors
    `_seed_coverage_ledger` down to the error.log-on-failure pattern."""
    notebook = engagement_dir / "notebook.json"
    script = repo_root / "scripts" / "notebook.py"
    if notebook.is_file() or not script.is_file():
        return
    try:
        subprocess.run(
            [python_exe, str(script), "--plan", "--engagement", str(engagement_dir)],
            cwd=str(repo_root), check=False,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30,
        )
    except Exception as e:
        ts = _dt.datetime.now(_dt.timezone.utc).isoformat()
        auditmod.append_line(
            engagement_dir / "runtime" / "error.log",
            auditmod.redact_text(f"[{ts}] _seed_notebook failed: {type(e).__name__}: {e}"),
        )


def _load_workflow_pin(repo_root: Path):
    """Path-load scripts/workflow_pin.py (workflow SHA pin). None when absent/unimportable."""
    try:
        import importlib.util
        p = Path(repo_root) / "scripts" / "workflow_pin.py"
        if not p.is_file():
            return None
        spec = importlib.util.spec_from_file_location("rs_launch_workflow_pin", p)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    except Exception:  # noqa: BLE001 - pinning is best-effort at launch
        return None


def _load_mcp_pin(repo_root: Path):
    """Path-load scripts/mcp_pin.py (MCP definition/tool-descriptor pin). None when absent."""
    try:
        import importlib.util
        p = Path(repo_root) / "scripts" / "mcp_pin.py"
        if not p.is_file():
            return None
        spec = importlib.util.spec_from_file_location("rs_launch_mcp_pin", p)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    except Exception:  # noqa: BLE001
        return None


def _fix_claude_dir_permissions(*roots: Path) -> None:
    """Ensure every subdirectory under .claude/ in each root is world-traversable so bwrap can
    bind-mount it.  Claude Code creates .cc-writes/ with 0700 in the cwd's .claude/ — that blocks
    bwrap even when the repo root's copy is fine, because exec_claude runs with cwd=eng_dir."""
    import stat
    for root in roots:
        claude_dir = root / ".claude"
        if not claude_dir.is_dir():
            continue
        for dirpath, _dirnames, _filenames in os.walk(claude_dir):
            p = Path(dirpath)
            try:
                mode = p.stat().st_mode
                if not (mode & stat.S_IXOTH):
                    p.chmod(mode | stat.S_IROTH | stat.S_IXOTH | stat.S_IRGRP | stat.S_IXGRP)
            except OSError:
                pass


def prepare_runtime(
    engagement_dir: Path,
    repo_root: Path,
    python_exe: str,
    *,
    mode: str = "interactive",
    extra_allow: list[str] | None = None,
    resume: bool = False,
) -> Prepared:
    engagement_dir = engagement_dir.resolve()
    scope_yaml = engagement_dir / "scope.yaml"
    if not scope_yaml.is_file():
        raise FileNotFoundError(f"no scope.yaml in {engagement_dir} — run `redstrike init` first")

    runtime = engagement_dir / "runtime"
    runtime.mkdir(parents=True, exist_ok=True)

    # Preflight: Claude Code's bwrap sandbox bind-mounts .claude/ directories.  If a subdirectory
    # (e.g. .cc-writes) was created with 0700 by an earlier interactive session, bwrap fails with
    # "Can't find source path … Permission denied" and every Bash command dies.  Fix up both the
    # repo root AND the engagement dir — exec_claude runs with cwd=eng_dir, so bwrap mounts both.
    _fix_claude_dir_permissions(repo_root, engagement_dir)

    scope_json = runtime / "scope.json"
    proj = scopemod.derive_scope_json(scope_yaml, scope_json)  # re-derive from canonical YAML

    # scope.yaml integrity: verify the live canonical record against the fingerprint the operator
    # acknowledged at init. A drift is SURFACED (and bound into the audit head), not silent — this is
    # the first thing that checks the "signed canonical authorization record" it claims to be. It
    # warns rather than blocks: scope legitimately evolves between runs (e.g. a discovered subdomain).
    scope_sha256 = auditmod.scope_fingerprint(scope_yaml)
    scope_integrity_warning = _verify_scope_integrity(engagement_dir, scope_sha256)

    # workflow pin: snapshot skills/agents/policy once at engagement start; on resume verify drift and
    # surface it on the Prepared object (the CLI warns before launch; the completion gate enforces at close).
    workflow_pin_warning = ""
    wp_mod = _load_workflow_pin(repo_root)
    if wp_mod is not None and hasattr(wp_mod, "ensure_at_start"):
        try:
            pin_res = wp_mod.ensure_at_start(engagement_dir, repo_root)
            workflow_pin_warning = str((pin_res or {}).get("warning") or "")
        except Exception:  # noqa: BLE001 - a pin failure never blocks a launch
            workflow_pin_warning = ""

    # Track category coverage from the start (deterministic routing, not model discretion). The enablement
    # gate (D4): a declared `enablements:` block drives it in either mode; an AUTONOMOUS run defaults the gate
    # ON even when undeclared, so an enablement-requiring class is honestly blocked:needs-enablement up front
    # instead of shallow-tested into a false clean. The recall floor is preserved by WAIVERS (a waived class
    # still runs a shallow pass). Interactive + undeclared keeps the gate OFF (human is in the loop).
    _enablements = _resolve_enablements_for_mode(proj, mode)
    _waive = _scope_waived_enablements(proj)
    _seed_coverage_ledger(engagement_dir, repo_root, python_exe, enablements=_enablements, waive=_waive)
    # Surface the ONE consolidated up-front enablement ask (best-effort): read the seeded ledger and, when any
    # class is blocked:needs-enablement, write runtime/enablement_ask.md naming each needed enablement + its
    # classes + the provide-or-waive one-step fixes. Never fatal.
    enablement_ask_note = _surface_enablement_ask(engagement_dir, engagement_dir.name)
    # Seed the engagement notebook so the console's Notebook view (RoE + test accounts) populates even
    # before recon; the orchestrator enriches it post-recon. Idempotent — notebook.py merges, never clobbers.
    _seed_notebook(engagement_dir, repo_root, python_exe)

    gate_policy = runtime / "gate-policy.json"
    approvals_path = runtime / "approvals.json"
    pending_path = runtime / "approvals_pending.json"
    if mode == "autonomous":
        gate_policy.write_text(
            json.dumps(
                {
                    "mode": "autonomous",
                    "bash_allow": settingsmod.bash_allow_globs(extra_allow),
                    # Active-exploit tokens the scope gate defers even under a broad `Bash`/`*` allow,
                    # so unattended exploitation still reaches the operator (see scope_gate.evaluate).
                    "always_defer_tokens": sorted(settingsmod._ACTIVE_EXPLOIT_TOKENS),
                },
                indent=2,
            ) + "\n",
            encoding="utf-8",
        )
        approvalsmod.ensure_files(approvals_path, pending_path)  # keeps existing approvals

    settings_path = runtime / "settings.json"
    settings = settingsmod.render_settings(
        python_exe=python_exe, hook_script=hook_script(), scope_json=scope_json,
        mode=mode, extra_allow=extra_allow,
        gate_policy=(gate_policy if mode == "autonomous" else None),
        approvals=(approvals_path if mode == "autonomous" else None),
        scope=proj,  # populates the OS-sandbox network allowlist from the engagement scope
    )
    settingsmod.write_settings(settings_path, settings)

    engagement_id = engagement_dir.name
    roe_path = runtime / "roe.md"
    roe_path.write_text(
        roemod.render_roe(proj, engagement_id, autonomous=(mode == "autonomous")), encoding="utf-8"
    )

    # MCP isolation + an opt-in governed allowlist. By default an empty config + --strict-mcp-config
    # isolates the engagement from the operator's claude.ai connectors / plugin MCP servers (observed
    # leaking in without it). If scope.yaml declares `mcp_servers:` (sanitized into the projection by
    # scope.normalize_mcp_servers), ONLY those servers are written to runtime/mcp-governed.json and
    # loaded; --strict-mcp-config still blocks everything else, and the PreToolUse scope hook still
    # scans `mcp__.*` inputs. No declaration -> byte-identical empty mcp-none.json.
    mcp_servers = mcp_wiring.governed_servers(proj)
    if mcp_servers:
        mcp_config = runtime / "mcp-governed.json"
        mcp_config.write_text(json.dumps(mcp_wiring.claude_config(proj), indent=2) + "\n",
                              encoding="utf-8")
        try:
            (runtime / "mcp-none.json").unlink()
        except OSError:
            pass
    else:
        mcp_config = runtime / "mcp-none.json"
        mcp_config.write_text(json.dumps({"mcpServers": {}}, indent=2) + "\n", encoding="utf-8")
        try:
            (runtime / "mcp-governed.json").unlink()
        except OSError:
            pass

    # MCP pin: snapshot governed server configs + approve their tool descriptors at start; on
    # resume verify drift (config or tool description/schema change) and surface it for re-approval.
    mcp_pin_warning = ""
    mp_mod = _load_mcp_pin(repo_root)
    if mp_mod is not None and hasattr(mp_mod, "ensure_at_start"):
        try:
            mp_res = mp_mod.ensure_at_start(engagement_dir, proj)
            mcp_pin_warning = str((mp_res or {}).get("warning") or "")
        except Exception:  # noqa: BLE001 - a pin failure never blocks a launch
            mcp_pin_warning = ""

    # Session id: claude REJECTS a reused `--session-id` ("Session ID … is already in use"),
    # so a fresh (non-resume) launch must mint a NEW id every time — reusing the stored one only
    # works through `--resume`. The stored id is therefore the resume anchor: the last fresh run's
    # session. (Reusing it on a plain re-launch is what made every 2nd autonomous run die at the
    # boundary marker.)
    session_file = runtime / "session.json"
    stored = None
    if session_file.is_file():
        try:
            stored = json.loads(session_file.read_text(encoding="utf-8")).get("session_id")
        except Exception:
            stored = None
    if resume and stored:
        session_id = stored
    else:
        session_id = str(uuid.uuid4())
        session_file.write_text(
            json.dumps(
                {"session_id": session_id, "created": _dt.datetime.now(_dt.timezone.utc).isoformat()},
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
    return Prepared(
        engagement_id=engagement_id,
        scope_json=scope_json,
        settings_path=settings_path,
        roe_path=roe_path,
        mcp_config=mcp_config,
        approvals_path=approvals_path,
        pending_path=pending_path,
        session_id=session_id,
        scope=proj,
        scope_sha256=scope_sha256,
        scope_integrity_warning=scope_integrity_warning,
        enablement_ask=enablement_ask_note,
        workflow_pin_warning=workflow_pin_warning,
        mcp_pin_warning=mcp_pin_warning,
    )


def _verify_scope_integrity(engagement_dir: Path, current_sha: str) -> str:
    """Compare the live scope.yaml fingerprint to the one acknowledged at init (authorization.json).

    Returns a warning string on drift (or an unreadable record), else "". Returns "" when no baseline
    was ever recorded (pre-integrity engagements) so older engagements are not falsely flagged.
    """
    auth_path = engagement_dir / "runtime" / "authorization.json"
    try:
        acknowledged = json.loads(auth_path.read_text(encoding="utf-8")).get("scope_sha256", "")
    except Exception:
        acknowledged = ""
    if not acknowledged or not current_sha:
        return ""
    if acknowledged != current_sha:
        return (
            "scope.yaml has CHANGED since authorization was acknowledged at init "
            f"(acknowledged sha256 {acknowledged[:12]}…, now {current_sha[:12]}…) — "
            "confirm the change is authorized; the new fingerprint is recorded in the audit head."
        )
    return ""


def build_argv(
    claude_bin: str,
    repo_root: Path,
    prep: Prepared,
    prompt: str,
    permission_mode: str = "default",
    model: str | None = None,
) -> list[str]:
    argv = [
        claude_bin,
        prompt,
        "--add-dir",
        str(repo_root.resolve()),
        "--append-system-prompt-file",
        str(prep.roe_path),
        "--settings",
        str(prep.settings_path),
        "--setting-sources",
        "project,local",
        "--strict-mcp-config",
        "--mcp-config",
        str(prep.mcp_config),
        "--permission-mode",
        permission_mode,
    ]
    # Per-run model override. When None (the default), emit NO `--model` so `claude` keeps using the
    # single global default (its own config / the ANTHROPIC_MODEL env var) — no behavior change for
    # existing callers. See `build_autonomous_argv` for the model-routing policy.
    if model:
        argv += ["--model", str(model)]
    argv += [
        "--session-id",
        prep.session_id,
        "-n",
        prep.engagement_id,
    ]
    return argv


def apply_coverage_profile(engagement_dir: Path, repo_root: Path, python_exe: str,
                           profile: str = "full") -> None:
    """Best-effort apply a coverage profile to the engagement's already-seeded ledger (the launcher
    seeds the ledger in prepare_runtime; this delegates the pending->skipped transform to coverage.py,
    the sole ledger owner). No-op for the default 'full' profile or an absent script; never raises."""
    prof = str(profile or "full").strip().lower()
    if prof in ("", "full"):
        return
    script = Path(repo_root) / "scripts" / "coverage.py"
    ledger = Path(engagement_dir) / "coverage_ledger.json"
    if not script.is_file() or not ledger.is_file():
        return
    try:
        subprocess.run(
            [python_exe, str(script), "--set-profile", prof, "--engagement", str(engagement_dir)],
            cwd=str(repo_root), check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=30,
        )
    except Exception:
        pass


def autonomous_prompt(engagement_id: str, coverage_profile: str = "full") -> str:
    if str(coverage_profile or "").strip().lower() == "ctf":
        return (
            f"Run Redstrike engagement '{engagement_id}' as a single-objective CTF challenge within scope "
            f"(authorization + scope are already recorded; sect 0 is SATISFIED, do not re-ask). Invoke the "
            f"redstrike ctf-solver mission and drive it end-to-end: enumerate the target, identify and exploit "
            f"the intended vulnerability to capture the challenge flag/objective, persist the proof/evidence, "
            f"and report. This engagement uses the 'ctf' coverage profile -- do NOT burn budget on the full "
            f"48-category breadth pipeline; focus depth-first on the objective. Stay inside the scope gate/RoE "
            f"(exploitation/destructive commands still defer for operator approval; anything out of scope is a "
            f"HARD STOP)."
        )
    return (
        f"Autonomously run Redstrike engagement '{engagement_id}' END TO END within scope. Authorization "
        f"and scope are recorded (RoE appended) — §0 is SATISFIED, do not re-ask. Invoke the redstrike "
        f"orchestrator skill and drive the WHOLE pipeline, not just recon: run recon and build the "
        f"coverage, surface, and notebook ledgers; then hunt EVERY routed/pending vulnerability category "
        f"with non-destructive detection and a benign PoC (xss, sqli, idor, ssrf, and the rest), each via "
        f"its context feeder and gated by its independent *-verify reviewer subagent; re-converge and run "
        f"the recall-audit; then chain accepted findings and assemble the report. Do NOT stop after recon. "
        f"Only the genuinely approval-gated phases (exploitation / post-exploitation / RCE / destructive) "
        f"are gated: when such a step is not pre-allowed it DEFERS for operator approval — record it, skip "
        f"it for now, and CONTINUE other in-scope work; a deferral is the intended gate, never a reason to "
        f"halt the run. Anything out of scope or outside the window is a HARD STOP. This may be the first "
        f"pass or a resumed session — pick up from the current ledger / notebook state either way."
    )


def build_autonomous_argv(
    claude_bin: str,
    repo_root: Path,
    prep: Prepared,
    prompt: str,
    allowed_tools: list[str],
    *,
    max_turns: int,
    max_budget: float,
    resume: bool = False,
    model: str | None = None,
    shard_models: list[str] | str | None = None,
) -> list[str]:
    """Build the headless `claude -p` argv for an autonomous leg.

    MODEL ROUTING POLICY (``--model`` / ``--shard-models``)
    ------------------------------------------------------
    The engine model is selectable per run instead of being fixed to one global default:
      * ``model`` → ``--model <m>`` for THIS leg. Route reasoning-heavy work (the orchestrator driving
        the hunt, chaining, the white-box code-audit, the adversarial second reviewer) to a top model
        (opus); mechanical / reviewer / recon legs (coverage marking, de-dupe, host/content discovery,
        per-class ``*-verify`` reviewers) can run a cheaper model. When ``model`` is None the flag is
        omitted and ``claude`` keeps its single global default (its config / the ANTHROPIC_MODEL env
        var) — no behavior change for existing callers.
      * ``shard_models`` → ``--shard-models a,b,...`` feeds the concurrent multi-process hunt pool
        (``runloop.drive_pool``): with >1 entry the CLI runs one SHARD per model at once — a different model
        per shard = a cheap diversity pass that raises recall. This builder emits the flag verbatim onto the
        per-leg argv; the pool scheduler is what fans the shards out. Accepts a list or a pre-joined comma
        string; when empty/None the flag is omitted (no behavior change).
    """
    argv = [
        claude_bin,
        "-p",
        prompt,
        "--add-dir",
        str(repo_root.resolve()),
        "--append-system-prompt-file",
        str(prep.roe_path),
        "--settings",
        str(prep.settings_path),
        "--setting-sources",
        "project,local",
        "--strict-mcp-config",
        "--mcp-config",
        str(prep.mcp_config),
        "--permission-mode",
        "dontAsk",
        "--output-format",
        "stream-json",
        "--verbose",
        "--max-turns",
        str(max_turns),
        "--max-budget-usd",
        str(max_budget),
    ]
    # Model routing (before --allowedTools, which must stay last). Omitted when unset → global default.
    if model:
        argv += ["--model", str(model)]
    sm = _join_shard_models(shard_models)
    if sm:
        argv += ["--shard-models", sm]
    argv += ["--resume", prep.session_id] if resume else ["--session-id", prep.session_id, "-n", prep.engagement_id]
    # --allowedTools consumes the rest of the line, so it goes LAST.
    argv += ["--allowedTools", *allowed_tools]
    return argv


def _join_shard_models(shard_models: list[str] | str | None) -> str:
    """Normalize a shard-model spec (list or comma string) to a clean comma-joined string ('' when empty)."""
    if not shard_models:
        return ""
    if isinstance(shard_models, (list, tuple)):
        parts = [str(x).strip() for x in shard_models]
    else:
        parts = [p.strip() for p in str(shard_models).split(",")]
    return ",".join(p for p in parts if p)


def gate(prep: Prepared, *, now=None) -> list[str]:
    """Return a list of blocking reasons (empty == clear to launch)."""
    problems: list[str] = []
    ok, issues = scopemod.is_complete(prep.scope)
    if not ok:
        problems.extend(issues)
    open_, why = scopemod.window_open(prep.scope, now=now)
    if not open_:
        problems.append(why)
    return problems


def launch_console(repo: Path, target: Path | None = None, port: int = 8787,
                   background: bool = True, open_browser: bool = True,
                   dry_run: bool = False) -> list[str]:
    """Start scripts/console.py over the engagements (idempotent, won't stack).

    Returns the argv (handy for --dry-run / tests). Background mode detaches and
    returns immediately so callers like `run --console` don't block; dry_run only
    builds the argv.
    """
    script = repo / "scripts" / "console.py"
    tgt = str(target) if target else str(repo / "engagements")
    argv = [sys.executable, str(script), tgt, "--port", str(port)]
    if background:
        argv.append("--background")
    if open_browser:
        argv.append("--open")
    if dry_run:
        return argv
    try:
        subprocess.run(argv, check=False)
    except FileNotFoundError:
        print("note: could not launch the console (python / scripts/console.py missing).", file=sys.stderr)
    return argv


def exec_claude(argv: list[str], cwd: Path) -> int:
    try:
        return subprocess.run(argv, cwd=str(cwd), check=False).returncode
    except KeyboardInterrupt:
        return 130
    except FileNotFoundError:
        print("error: `claude` not found on PATH.", file=sys.stderr)
        return 127
