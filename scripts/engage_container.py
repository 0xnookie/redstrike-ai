#!/usr/bin/env python3
"""engage_container.py -- hardened, disposable per-engagement container runner.

Instead of running several engagements side by side in one shared control-plane container (shared
home, shared /tmp, shared PID namespace), this launches ONE disposable container scoped to ONE
engagement directory:

  * non-root user (uid/gid 1000 by default, override to match the host engagement owner);
  * `--cap-drop ALL` + only `NET_RAW` (raw sockets for the pentest tools), `no-new-privileges`;
  * read-only root filesystem, with private tmpfs `/tmp` (noexec,nosuid), an ephemeral tmpfs
    `/home/redstrike` (no shared home / no auth volume), and a small tmpfs `/run`;
  * its own PID/IPC/UTS namespaces (Docker default for a fresh container) + `--pids-limit`;
  * memory/CPU caps; `--rm` so it is disposed after the run;
  * ONLY this engagement directory mounted rw at `/opt/redstrike/engagements/<id>`.

Auth is supplied via `--env-file` (e.g. docker/.env) so no secret is passed on the command line.
Egress restriction is a host-firewall concern: pair this with an allowlist on the container network
(see SECURE-DEPLOYMENT.md) so only in-scope targets + provider endpoints are reachable.

Stdlib only. `--run` executes docker; default prints the argv (dry-run, no execution).
CLI:
  python scripts/engage_container.py --engagement engagements/acme-2026-10
  python scripts/engage_container.py --engagement engagements/acme-2026-10 --env-file docker/.env --run
"""
from __future__ import annotations

import argparse
import json
import re
import shlex
import subprocess
import sys
import uuid
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
DEFAULT_IMAGE = "redstrike-ai:latest"
CONTAINER_REPO = "/opt/redstrike"


def _safe_name(s: str) -> str:
    n = re.sub(r"[^a-zA-Z0-9_.-]+", "-", str(s or "")).strip("-.").lower()
    return n[:48] or "engagement"


def hardened_flags(
    *,
    uid: int = 1000,
    gid: int = 1000,
    memory: str = "4g",
    cpus: str = "2",
    pids_limit: int = 512,
    network: str = "bridge",
    workdir: str = CONTAINER_REPO,
) -> list[str]:
    """The hardened `docker run` flags every Redstrike container runner shares.

    Pure; returns ONLY the security/resource flags (no image, command, name, mount or port). Kept in
    ONE place so a second runner (``scripts/toolbox_sandbox.py``, Phase 2's host-driven container
    broker) reuses the exact same sandbox and cannot silently weaken it: `--cap-drop ALL` + only
    `NET_RAW`, `no-new-privileges`, read-only rootfs with noexec/nosuid tmpfs for `/tmp`,
    `/home/redstrike` and `/run`, pids/memory/cpu caps, non-root uid/gid."""
    return [
        "--user", f"{int(uid)}:{int(gid)}",
        "--cap-drop", "ALL",
        "--cap-add", "NET_RAW",
        "--security-opt", "no-new-privileges:true",
        "--pids-limit", str(int(pids_limit)),
        "--memory", str(memory),
        "--cpus", str(cpus),
        "--read-only",
        "--tmpfs", "/tmp:rw,noexec,nosuid,size=512m",
        "--tmpfs", "/home/redstrike:rw,noexec,nosuid,size=128m",
        "--tmpfs", "/run:rw,noexec,nosuid,size=64m",
        "--workdir", str(workdir),
        "--network", str(network),
        "-e", "PYTHONDONTWRITEBYTECODE=1",
        "-e", f"REDSTRIKE_REPO={CONTAINER_REPO}",
        "-e", "HOME=/home/redstrike",
    ]


def build_run_argv(
    engagement_dir,
    *,
    image: str = DEFAULT_IMAGE,
    uid: int = 1000,
    gid: int = 1000,
    env_file=None,
    network: str = "bridge",
    name: str | None = None,
    memory: str = "4g",
    cpus: str = "2",
    pids_limit: int = 512,
    extra_command: list[str] | None = None,
    extra_env: dict | None = None,
    passthrough_env: list[str] | None = None,
) -> list[str]:
    """Build the hardened `docker run` argv for ONE disposable per-engagement container. Pure.

    ``extra_env`` adds ``-e KEY=VALUE`` flags (e.g. ``REDSTRIKE_IN_CONTAINER=1`` so the inner launcher
    never tries to nest a second container).

    ``passthrough_env`` adds ``-e NAME`` flags (NAME only, no value) so Docker inherits each variable's
    VALUE from the launcher's own environment at run time — the secret (e.g. CLAUDE_CODE_OAUTH_TOKEN /
    ANTHROPIC_API_KEY) never appears in the argv, the process list, or a printed plan."""
    eng = Path(engagement_dir).resolve()
    eng_id = eng.name
    cname = name or f"redstrike-{_safe_name(eng_id)}-{uuid.uuid4().hex[:8]}"
    cmd = ["redstrike", "--no-banner", "--no-color", "run", eng_id, "--autonomous"]
    if extra_command:
        cmd.extend(str(x) for x in extra_command)
    argv = ["docker", "run", "--rm", "--name", cname]
    argv += hardened_flags(uid=uid, gid=gid, memory=memory, cpus=cpus,
                           pids_limit=pids_limit, network=network)
    for k, v in (extra_env or {}).items():
        argv += ["-e", f"{k}={v}"]
    for k in (passthrough_env or []):
        argv += ["-e", str(k)]          # NAME only -> value inherited from the launcher's env, never inlined
    if env_file:
        argv += ["--env-file", str(Path(env_file).resolve())]
    argv += [
        "-v", f"{eng}:{CONTAINER_REPO}/engagements/{eng_id}:rw",
        str(image),
        *cmd,
    ]
    return argv


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Hardened disposable per-engagement Redstrike container.")
    ap.add_argument("--engagement", required=True, help="engagement directory (must contain scope.yaml)")
    ap.add_argument("--image", default=DEFAULT_IMAGE)
    ap.add_argument("--uid", type=int, default=1000)
    ap.add_argument("--gid", type=int, default=1000)
    ap.add_argument("--env-file", default="", help="env file with provider auth (not passed on the cmdline)")
    ap.add_argument("--network", default="bridge", help="Docker network (pair with host egress allowlist)")
    ap.add_argument("--name", default="")
    ap.add_argument("--memory", default="4g")
    ap.add_argument("--cpus", default="2")
    ap.add_argument("--pids-limit", type=int, default=512)
    ap.add_argument("--run", action="store_true", help="execute docker (default: print the argv only)")
    ap.add_argument("--json", action="store_true", dest="as_json")
    ap.add_argument("extra", nargs=argparse.REMAINDER,
                    help="extra args after `--` appended to the container's redstrike command")
    args = ap.parse_args(argv)
    eng = Path(args.engagement)
    if not eng.is_dir():
        print(f"error: engagement dir not found: {eng}", file=sys.stderr)
        return 2
    if not (eng / "scope.yaml").is_file():
        print(f"error: {eng / 'scope.yaml'} missing -- initialize/sign the engagement first", file=sys.stderr)
        return 2
    extra = list(args.extra or [])
    if extra and extra[0] == "--":
        extra = extra[1:]
    env_file = args.env_file or ""
    if env_file and not Path(env_file).is_file():
        print(f"error: env file not found: {env_file}", file=sys.stderr)
        return 2
    run_argv = build_run_argv(
        eng, image=args.image, uid=args.uid, gid=args.gid, env_file=env_file or None,
        network=args.network, name=args.name or None, memory=args.memory, cpus=args.cpus,
        pids_limit=args.pids_limit, extra_command=extra,
    )
    if args.as_json:
        print(json.dumps({"argv": run_argv, "dry_run": not args.run}, indent=2))
    else:
        print(" ".join(shlex.quote(a) for a in run_argv))
    if not args.run:
        return 0
    try:
        return subprocess.run(run_argv, check=False).returncode
    except FileNotFoundError:
        print("error: docker not found on PATH", file=sys.stderr)
        return 127


if __name__ == "__main__":
    raise SystemExit(main())
