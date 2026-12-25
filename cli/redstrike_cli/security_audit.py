"""Security-boundary posture audit for ``redstrike doctor --security``.

Deterministic, offline checks over the shipped repo + optional engagement:

  * host sandbox / OS network-confinement availability;
  * container posture: non-root Dockerfile USER, compose cap_drop/no-new-privileges/tmpfs,
    hardened per-engagement container runner argv;
  * bind addresses: loopback-only console control-plane defaults, compose published port on
    127.0.0.1, and the non-loopback bind guard;
  * secret exposure: git-tracked secret files, POSIX permissions on .env / runtime creds /
    provenance signing key (no secret values are read or printed);
  * engagement posture: require_confinement policy + recorded sandbox override, workflow pin,
    Ed25519 provenance verification, governed-MCP pin / tool-descriptor approval state.
"""
from __future__ import annotations

import datetime as _dt
import json
import os
import re
import subprocess
import sys
from pathlib import Path

from . import preflight

_LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost"}
_SENSITIVE_TRACKED = re.compile(
    r"(^|/)(?:\.env|\.env\.local|\.env\.production|id_rsa|id_ed25519|id_ecdsa|id_dsa|"
    r"credentials\.json|creds\.json)$|\.(?:pem|key|p12|pfx)$", re.IGNORECASE)
_ALLOWED_TRACKED_EXAMPLES = (".env.example", ".env.sample", "example.env")


def _now_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat()


def _load_script(repo: Path, rel: str, name: str):
    try:
        import importlib.util
        p = Path(repo) / rel
        if not p.is_file():
            return None
        spec = importlib.util.spec_from_file_location(name, p)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    except Exception:  # noqa: BLE001
        return None


def _check(cid: str, status: str, detail: str, **extra) -> dict:
    out = {"id": cid, "status": status, "detail": detail}
    out.update(extra)
    return out


def _is_loopback(host) -> bool:
    return str(host or "").strip().lower() in _LOOPBACK_HOSTS


def _check_host_sandbox() -> dict:
    try:
        ok, detail = preflight.sandbox_status()
    except Exception as e:  # noqa: BLE001
        return _check("host_sandbox", "warn", f"could not determine OS sandbox status ({type(e).__name__})")
    if ok:
        return _check("host_sandbox", "ok", detail)
    return _check("host_sandbox", "warn", detail)


def _check_container_posture(repo: Path) -> list[dict]:
    checks: list[dict] = []
    dockerfile = repo / "docker" / "Dockerfile"
    if dockerfile.is_file():
        text = dockerfile.read_text(encoding="utf-8", errors="replace")
        users = re.findall(r"(?m)^\s*USER\s+(\S+)", text)
        if not users:
            checks.append(_check("container_image", "fail",
                                 "docker/Dockerfile has no USER directive (container would run as root)"))
        elif users[-1].strip().lower() in ("root", "0", "0:0"):
            checks.append(_check("container_image", "fail",
                                 f"docker/Dockerfile final USER is root ({users[-1]!r})"))
        else:
            checks.append(_check("container_image", "ok",
                                 f"docker/Dockerfile runs as non-root USER {users[-1]}"))
    else:
        checks.append(_check("container_image", "warn", "docker/Dockerfile not found (skipped)"))

    compose = repo / "docker" / "docker-compose.yml"
    if compose.is_file():
        text = compose.read_text(encoding="utf-8", errors="replace")
        missing = []
        if not re.search(r"(?ms)^\s*cap_drop:\s*\n(?:\s+-\s+\S+\n)*?\s+-\s+ALL\b", text):
            missing.append("cap_drop: [ALL]")
        if "no-new-privileges:true" not in text:
            missing.append("security_opt no-new-privileges:true")
        if not re.search(r"/tmp:.*noexec", text):
            missing.append("tmpfs /tmp noexec")
        if missing:
            checks.append(_check("docker_compose", "fail",
                                 "docker/docker-compose.yml missing hardening: " + ", ".join(missing)))
        else:
            checks.append(_check("docker_compose", "ok",
                                 "compose drops ALL caps, sets no-new-privileges, mounts /tmp noexec"))
    else:
        checks.append(_check("docker_compose", "warn", "docker/docker-compose.yml not found (skipped)"))

    ec = _load_script(repo, "scripts/engage_container.py", "rs_sec_engage_container")
    if ec is None:
        checks.append(_check("container_runner", "warn", "scripts/engage_container.py not present (skipped)"))
    else:
        try:
            argv = ec.build_run_argv(repo / "engagements" / "_security_audit_", env_file=None)
            s = " ".join(argv[1:] if argv and argv[0] == "docker" else argv)
            missing = []
            if "--read-only" not in argv:
                missing.append("--read-only")
            if "--cap-drop ALL" not in s:
                missing.append("--cap-drop ALL")
            if "--security-opt no-new-privileges:true" not in s:
                missing.append("no-new-privileges")
            if "--user 0:0" in s or "--user root" in s:
                missing.append("non-root --user")
            if "docker.sock" in s:
                missing.append("no docker.sock")
            if missing:
                checks.append(_check("container_runner", "fail",
                                     "engage_container argv missing: " + ", ".join(missing)))
            else:
                checks.append(_check("container_runner", "ok",
                                     "per-engagement container argv: non-root, read-only rootfs, "
                                     "caps dropped, no docker.sock"))
        except Exception as e:  # noqa: BLE001
            checks.append(_check("container_runner", "warn",
                                 f"could not inspect engage_container argv ({type(e).__name__})"))
    return checks


def _check_bind_addresses(repo: Path, env: dict) -> list[dict]:
    checks: list[dict] = []
    env_host = str(env.get("REDSTRIKE_CONSOLE_HOST") or "").strip()

    # Parse the compose port publish FIRST: a non-loopback *container* bind (compose sets
    # REDSTRIKE_CONSOLE_HOST=0.0.0.0 so Docker's published loopback port can reach it) is the
    # documented, safe pattern as long as the port is published to the host loopback only. Knowing
    # that lets the env check below downgrade instead of warning on every container run.
    compose = repo / "docker" / "docker-compose.yml"
    port_issue = None
    if compose.is_file():
        text = compose.read_text(encoding="utf-8", errors="replace")
        m = re.search(r"(?ms)^\s*ports:\s*\n((?:\s+-\s+.*\n)+)", text)
        if m:
            for line in m.group(1).splitlines():
                val = line.strip()
                if not val.startswith("-"):
                    continue
                val = val[1:].strip().strip('"').strip("'")
                if not val:
                    continue
                if val.startswith("127.0.0.1:") or val.startswith("[::1]:"):
                    continue
                # compose short-syntax with no host IP publishes on 0.0.0.0
                port_issue = val
                break
    compose_loopback_only = compose.is_file() and port_issue is None

    if env_host and not _is_loopback(env_host):
        if compose_loopback_only:
            checks.append(_check(
                "console_bind_env", "ok",
                f"REDSTRIKE_CONSOLE_HOST={env_host!r} is a non-loopback container bind, but "
                f"docker-compose publishes the port to host loopback only — the documented container "
                f"pattern (the bearer token + Host/Origin checks are the access control)"))
        else:
            checks.append(_check(
                "console_bind_env", "warn",
                f"REDSTRIKE_CONSOLE_HOST={env_host!r} is non-loopback; the control-plane guard refuses "
                f"that bind unless --allow-non-loopback is explicitly passed (or it is published to host "
                f"loopback in a container)"))
    else:
        checks.append(_check("console_bind_env", "ok",
                             f"REDSTRIKE_CONSOLE_HOST={(env_host or '127.0.0.1 (default)')}"))

    if port_issue:
        checks.append(_check("console_bind_compose", "fail",
                             f"docker/docker-compose.yml publishes port on a non-loopback host "
                             f"interface ({port_issue!r}); bind 127.0.0.1:PORT:PORT"))
    elif compose.is_file():
        checks.append(_check("console_bind_compose", "ok",
                             "docker/docker-compose.yml publishes the console on host loopback only"))
    else:
        checks.append(_check("console_bind_compose", "warn", "docker/docker-compose.yml not found (skipped)"))

    cc = repo / "scripts" / "console_control.py"
    if cc.is_file():
        text = cc.read_text(encoding="utf-8", errors="replace")
        default_loopback = bool(re.search(
            r'REDSTRIKE_CONSOLE_HOST["\']\s*,\s*["\']127\.0\.0\.1["\']', text))
        has_guard = ("--allow-non-loopback" in text and "def bind_guard" in text)
        if default_loopback and has_guard:
            checks.append(_check("console_bind_guard", "ok",
                                 "control plane defaults to 127.0.0.1 and fails closed on non-loopback "
                                 "bind without --allow-non-loopback"))
        elif default_loopback:
            checks.append(_check("console_bind_guard", "warn",
                                 "control plane defaults to loopback but has no explicit non-loopback bind guard"))
        else:
            checks.append(_check("console_bind_guard", "fail",
                                 "control plane does not default to a loopback bind address"))
    else:
        checks.append(_check("console_bind_guard", "warn", "scripts/console_control.py not found (skipped)"))
    return checks


def _git_tracked_files(repo: Path) -> list[str] | None:
    if not (repo / ".git").exists():
        return None
    try:
        out = subprocess.run(["git", "ls-files"], cwd=str(repo), capture_output=True, text=True,
                             timeout=20, check=False)
        if out.returncode != 0:
            return None
        return [ln.strip() for ln in out.stdout.splitlines() if ln.strip()]
    except Exception:  # noqa: BLE001
        return None


def _perm_too_open(path: Path) -> tuple[bool, str]:
    """True when POSIX group/other permission bits are set (world/group readable)."""
    if os.name != "posix":
        return False, "permission check skipped on non-POSIX platform"
    try:
        mode = path.stat().st_mode & 0o777
    except OSError:
        return False, "unreadable"
    if mode & 0o077:
        return True, f"mode {oct(mode)} allows group/other access (expected 0600)"
    return False, f"mode {oct(mode)}"


def _check_secret_exposure(repo: Path, engagement_dir: Path | None, env: dict) -> dict:
    problems: list[str] = []
    notes: list[str] = []
    tracked = _git_tracked_files(repo)
    if tracked is None:
        notes.append("git ls-files unavailable (not a git checkout?)")
    else:
        for rel in tracked:
            name = Path(rel).name.lower()
            if any(x in name for x in _ALLOWED_TRACKED_EXAMPLES):
                continue
            if rel.startswith(("tests/", "test/")) or "/tests/" in rel:
                continue
            if _SENSITIVE_TRACKED.search(rel):
                problems.append(f"secret-like file is git-tracked: {rel}")
    candidates: list[tuple[str, Path]] = []
    if (repo / "docker" / ".env").is_file():
        candidates.append(("docker/.env", repo / "docker" / ".env"))
    key_env = str(env.get("REDSTRIKE_PROVENANCE_KEY") or "").strip()
    key_path = Path(key_env).expanduser() if key_env else (
        Path.home() / ".redstrike" / "provenance" / "ed25519.key")
    if key_path.is_file():
        candidates.append(("provenance signing key", key_path))
    if engagement_dir is not None:
        for rel in ("runtime/creds.json", "runtime/authorization.json"):
            p = engagement_dir / rel
            if rel == "runtime/creds.json" and p.is_file():
                candidates.append((f"engagement {rel}", p))
    for label, p in candidates:
        too_open, detail = _perm_too_open(p)
        if too_open:
            problems.append(f"{label} is group/other accessible ({detail})")
        elif "skipped" in detail:
            notes.append(f"{label}: {detail}")
    if problems:
        return _check("secret_exposure", "fail", "; ".join(problems))
    detail = "no git-tracked secret files and secret files are not group/other readable"
    if notes:
        detail += f" ({'; '.join(notes)})"
    return _check("secret_exposure", "ok", detail)


def _engagement_checks(repo: Path, eng: Path, env: dict, sandbox_ok: bool) -> list[dict]:
    checks: list[dict] = []
    # --- read scope projection (or derive it from scope.yaml) ---
    proj = None
    sj = eng / "runtime" / "scope.json"
    if sj.is_file():
        try:
            proj = json.loads(sj.read_text(encoding="utf-8"))
        except Exception:
            proj = None
    if proj is None and (eng / "scope.yaml").is_file():
        try:
            cli = str(repo / "cli")
            if cli not in sys.path:
                sys.path.insert(0, cli)
            from redstrike_cli import scope as scopemod  # type: ignore
            from redstrike_cli import yamlio  # type: ignore
            proj = scopemod.build_projection(yamlio.load(eng / "scope.yaml"))
        except Exception:
            proj = None
    rules = (proj or {}).get("rules") or {}
    required = bool((proj or {}).get("require_confinement") or rules.get("require_confinement")
                    or str(env.get("REDSTRIKE_REQUIRE_SANDBOX") or "").strip().lower() in
                    ("1", "true", "yes", "on"))
    override = eng / "runtime" / "sandbox_override.json"
    if required and sandbox_ok:
        checks.append(_check("confinement_policy", "ok",
                             "scope requires OS network confinement and it is live on this host"))
    elif required and not sandbox_ok:
        if override.is_file():
            checks.append(_check("confinement_policy", "warn",
                                 "confinement is required but NOT live; an audited --allow-no-sandbox "
                                 "override is recorded in runtime/sandbox_override.json"))
        else:
            checks.append(_check("confinement_policy", "fail",
                                 "confinement is required but OS sandbox is NOT live; autonomous launch "
                                 "will be refused until WSL2/Linux sandbox or an audited override"))
    elif not required:
        checks.append(_check("confinement_policy", "warn",
                             "rules.require_confinement is not enabled; set it to make missing OS "
                             "confinement a fail-closed refusal"))
    if override.is_file() and not required:
        checks.append(_check("sandbox_override", "warn",
                             "runtime/sandbox_override.json exists (an unconfined autonomous run was "
                             "previously acknowledged)"))

    wp = _load_script(repo, "scripts/workflow_pin.py", "rs_sec_workflow_pin")
    if wp is None:
        checks.append(_check("workflow_pin", "warn", "scripts/workflow_pin.py not present (skipped)"))
    else:
        try:
            res = wp.verify_pin(eng, repo)
            if res.get("present") and res.get("ok"):
                checks.append(_check("workflow_pin", "ok", wp.format_drift(res)))
            elif res.get("present"):
                checks.append(_check("workflow_pin", "fail", wp.format_drift(res)))
            else:
                checks.append(_check("workflow_pin", "warn", "no workflow pin for this engagement"))
        except Exception as e:  # noqa: BLE001
            checks.append(_check("workflow_pin", "warn", f"workflow pin check error ({type(e).__name__})"))

    prov = _load_script(repo, "scripts/provenance.py", "rs_sec_provenance")
    if prov is None:
        checks.append(_check("provenance", "warn", "scripts/provenance.py not present (skipped)"))
    else:
        try:
            res = prov.verify_engagement(eng)
            if res.get("present") and res.get("ok"):
                checks.append(_check("provenance", "ok",
                                     f"Ed25519 provenance verified: {res.get('receipt_count', 0)} "
                                     f"receipt(s), {res.get('verdicts_covered', 0)} verdict(s) covered"))
            elif res.get("present"):
                checks.append(_check("provenance", "fail",
                                     "provenance verification failed: " +
                                     "; ".join(str(x) for x in (res.get("errors") or [])[:3])))
            else:
                checks.append(_check("provenance", "warn",
                                     "no launcher-signed provenance receipts (legacy/un-attested engagement)"))
        except Exception as e:  # noqa: BLE001
            checks.append(_check("provenance", "warn", f"provenance check error ({type(e).__name__})"))

    mp = _load_script(repo, "scripts/mcp_pin.py", "rs_sec_mcp_pin")
    if mp is None:
        checks.append(_check("mcp_pin", "warn", "scripts/mcp_pin.py not present (skipped)"))
    else:
        try:
            res = mp.verify_pin(eng, proj if proj is not None else None)
            if res.get("present") and res.get("ok"):
                checks.append(_check("mcp_pin", "ok", mp.format_drift(res)))
            elif res.get("present"):
                checks.append(_check("mcp_pin", "fail", mp.format_drift(res)))
            elif res.get("servers_declared"):
                checks.append(_check("mcp_pin", "warn",
                                     "governed MCP server(s) declared but not pinned: " +
                                     ", ".join(str(x) for x in res.get("servers_declared") or [])))
            else:
                checks.append(_check("mcp_pin", "ok", "no governed MCP servers (deny-all / isolated)"))
        except Exception as e:  # noqa: BLE001
            checks.append(_check("mcp_pin", "warn", f"MCP pin check error ({type(e).__name__})"))
    return checks


def audit(repo_root, engagement_dir=None, *, env=None, now: str | None = None) -> dict:
    """Run the security-boundary audit. Pure/offline (reads files + env); never raises."""
    env = dict(os.environ if env is None else env)
    repo = Path(repo_root).resolve()
    eng = Path(engagement_dir).resolve() if engagement_dir is not None else None
    checks: list[dict] = []
    try:
        sb = _check_host_sandbox()
    except Exception as e:  # noqa: BLE001
        sb = _check("host_sandbox", "warn", f"sandbox check error ({type(e).__name__})")
    checks.append(sb)
    sandbox_ok = sb.get("status") == "ok"
    checks.extend(_check_container_posture(repo))
    checks.extend(_check_bind_addresses(repo, env))
    try:
        checks.append(_check_secret_exposure(repo, eng, env))
    except Exception as e:  # noqa: BLE001
        checks.append(_check("secret_exposure", "warn", f"secret check error ({type(e).__name__})"))
    if eng is not None:
        checks.extend(_engagement_checks(repo, eng, env, sandbox_ok))
    counts = {"ok": 0, "warn": 0, "fail": 0}
    for c in checks:
        st = c.get("status") if c.get("status") in counts else "warn"
        counts[st] += 1
    status = "fail" if counts["fail"] else ("warn" if counts["warn"] else "ok")
    return {
        "suite": "redstrike-security-boundary",
        "version": 1,
        "checked_at": now or _now_iso(),
        "repo": str(repo),
        "engagement": str(eng) if eng is not None else None,
        "status": status,
        "counts": counts,
        "checks": checks,
    }


def render_text(res: dict) -> str:
    lines = [f"security audit: {res.get('status', '?')}  "
             f"(ok {res['counts']['ok']}, warn {res['counts']['warn']}, fail {res['counts']['fail']})"]
    for c in res.get("checks") or []:
        lines.append(f"  [{str(c.get('status')).upper():4}] {c.get('id'):24} {c.get('detail')}")
    return "\n".join(lines)


def main(argv=None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description="security-boundary posture audit.")
    ap.add_argument("--repo", default=str(Path(__file__).resolve().parents[2]))
    ap.add_argument("--engagement", default="")
    ap.add_argument("--json", action="store_true", dest="as_json")
    args = ap.parse_args(argv)
    res = audit(args.repo, args.engagement or None)
    print(json.dumps(res, indent=2) if args.as_json else render_text(res))
    return 1 if res.get("status") == "fail" else 0


if __name__ == "__main__":
    raise SystemExit(main())
