#!/usr/bin/env python3
"""toolbox_sandbox.py -- run the scope-gated shell broker INSIDE a hardened Kali container.

Phase 2 of the interactive toolbox. Topology (decided): the CONTROL PLANE stays on the host and
only the Phase-1 shell broker (cli/redstrike_cli/shell_session.py) runs in the container, where the
Linux toolchain lives. This gives a Windows host access to the tools while keeping the scope gate
client-side and fail-closed on the host (the host calls ``gate_command`` before forwarding every
command, exactly as for a local session).

This module is the pure ``docker run`` argv builder + teardown helper for that broker container. It
is a sibling of ``engage_container.py`` (NOT folded into it) because the two have different shapes:
``engage_container.py`` runs the whole autonomous control plane in the container
(``redstrike run <eng> --autonomous``); here the control plane is on the host and the container runs
ONLY the broker, with a published loopback port and a per-session bearer token injected by env. The
two share one thing that must never drift -- the hardened run flags -- so this module REUSES
``engage_container.hardened_flags`` rather than re-declaring them.

Hardening (reused from engage_container, unchanged): non-root uid/gid, ``--cap-drop ALL`` + only
``NET_RAW``, ``no-new-privileges``, read-only rootfs + noexec/nosuid tmpfs, pids/mem/cpu caps,
``--rm``, ONLY the one engagement dir mounted rw. Phase-2 additions:
  * the broker port is published to HOST LOOPBACK ONLY (``127.0.0.1:<host_port>:<container_port>``);
  * the per-session bearer token is passed by NAME only (``-e REDSTRIKE_SHELL_BROKER_TOKEN``) so
    Docker inherits the value from the launcher's environment -- the secret never lands on this argv
    (nothing to read in ``ps``);
  * the engagement dir is mounted rw so the broker reads ``runtime/scope.json`` (fail-closed) and
    writes evidence.

Phase-3 SEAM (NOT implemented here): a scope-derived egress allowlist
(``scripts/egress_allowlist.py``) will later be applied to the container network. ``egress_rules``
must be ``None`` today (``apply_egress`` is a no-op hook); passing a value is rejected so a
half-built allowlist cannot masquerade as enforcement.

Stdlib only. ``--run`` executes docker; default prints the argv (dry-run, no execution). CLI:
  python scripts/toolbox_sandbox.py --engagement engagements/acme-2026-10
  python scripts/toolbox_sandbox.py --engagement engagements/acme-2026-10 --interactive --run
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import secrets
import shlex
import socket
import subprocess
import sys
import uuid

# Make engage_container importable whether this module is run directly (scripts/ on sys.path via the
# test / CLI) or loaded by path from the CLI package (cli/redstrike_cli/shell_session.py). This
# mirrors scripts/tests/test_engage_container.py's own sys.path convention.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import engage_container as ec  # noqa: E402

DEFAULT_IMAGE = ec.DEFAULT_IMAGE
CONTAINER_REPO = ec.CONTAINER_REPO                # /opt/redstrike
CONTAINER_CLI = f"{CONTAINER_REPO}/cli"           # the source redstrike_cli package (COPY . ...)
DEFAULT_CONTAINER_PORT = 8799                     # distinct from the console control plane (8788)
# The broker reads its per-session bearer token from THIS env var when launched with
# `--token-env`. Passed to docker by NAME only (`-e VAR`), so the value is inherited from the
# launcher's environment and never appears on the command line.
BROKER_ENV_TOKEN = "REDSTRIKE_SHELL_BROKER_TOKEN"

# Reuse engage_container's name sanitizer (so container names derive identically).
_safe_name = ec._safe_name


def free_loopback_port() -> int:
    """Pick a currently-free TCP port on 127.0.0.1 (bind :0, read it back, release)."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def container_broker_command(
    container_eng: str,
    session_id: str,
    *,
    state_path: str,
    container_port: int,
    token_env: str = BROKER_ENV_TOKEN,
    interactive: bool = False,
    buf_cap: int = 0,
) -> list[str]:
    """The command the container runs (via docker/entrypoint.sh's ``exec "$@"`` passthrough): the
    Phase-1 broker, bound to the container interface, reading its token from ``token_env``.

    Binds ``0.0.0.0`` inside the container (so Docker's loopback-published port can reach it) with
    ``--allow-non-loopback`` -- the exact discipline console_control.py uses in the container. The
    broker still requires ``runtime/scope.json`` and fails closed without it."""
    cmd = [
        "python3", "-m", "redstrike_cli.shell_session", "--broker",
        "--engagement", container_eng,
        "--session-id", str(session_id),
        "--state-path", str(state_path),
        "--bind", "0.0.0.0",
        "--port", str(int(container_port)),
        "--token-env", str(token_env),
        "--allow-non-loopback",
    ]
    if interactive:
        cmd.append("--interactive")
        if buf_cap and int(buf_cap) > 0:
            cmd += ["--buf-cap", str(int(buf_cap))]
    return cmd


def build_broker_argv(
    engagement_dir,
    *,
    host_port: int,
    session_id: str,
    image: str = DEFAULT_IMAGE,
    container_port: int = DEFAULT_CONTAINER_PORT,
    token_env: str = BROKER_ENV_TOKEN,
    interactive: bool = False,
    buf_cap: int = 0,
    uid: int = 1000,
    gid: int = 1000,
    env_file=None,
    network: str = "bridge",
    name: str | None = None,
    memory: str = "4g",
    cpus: str = "2",
    pids_limit: int = 512,
    state_path_in_container: str | None = None,
    egress_rules=None,
) -> list[str]:
    """Build the hardened ``docker run`` argv for a host-driven container shell broker. Pure.

    Reuses ``engage_container.hardened_flags`` (so the sandbox cannot drift), publishes the broker to
    host loopback only, injects the bearer token by env-name (never a value on argv), and mounts ONLY
    the one engagement dir rw. ``egress_rules`` must be ``None`` (Phase-3 seam)."""
    apply_egress(name or "", egress_rules, run=False)  # Phase-3 seam: no-op; rejects a non-None value
    eng = pathlib.Path(engagement_dir).resolve()
    eng_id = eng.name
    cname = name or f"redstrike-shell-{ec._safe_name(eng_id)}-{uuid.uuid4().hex[:8]}"
    container_eng = f"{CONTAINER_REPO}/engagements/{eng_id}"
    # The broker's OWN state file goes to the container's ephemeral tmpfs home -- NOT into the mounted
    # engagement tree (where it would collide with the host-side session state file the host owns).
    state_in = state_path_in_container or f"/home/redstrike/shell-broker-{ec._safe_name(session_id)}.json"

    broker_cmd = container_broker_command(
        container_eng, session_id, state_path=state_in, container_port=container_port,
        token_env=token_env, interactive=interactive, buf_cap=buf_cap,
    )
    argv = ["docker", "run", "--rm", "--name", cname]
    argv += ec.hardened_flags(uid=uid, gid=gid, memory=memory, cpus=cpus,
                              pids_limit=pids_limit, network=network)
    # per-session bearer token: NAME only (Docker reads the value from the launcher env; the secret
    # is never written to this argv -- nothing for `ps` to show).
    argv += ["-e", str(token_env)]
    # make the source `redstrike_cli` package importable for `python3 -m ...` (COPY . /opt/redstrike
    # ships cli/ even though the installed CLI lives in a venv).
    argv += ["-e", f"PYTHONPATH={CONTAINER_CLI}"]
    if env_file:
        argv += ["--env-file", str(pathlib.Path(env_file).resolve())]
    # publish to HOST LOOPBACK ONLY -- never a bare container port on the network.
    argv += ["-p", f"127.0.0.1:{int(host_port)}:{int(container_port)}"]
    argv += ["-v", f"{eng}:{container_eng}:rw", str(image), *broker_cmd]
    return argv


def build_teardown_argv(name: str) -> list[str]:
    """``docker rm -f <name>`` -- stop+remove the broker container (teardown). Pure."""
    return ["docker", "rm", "-f", str(name)]


def teardown_container(name: str, *, run: bool = True):
    """Tear the broker container down. ``run=False`` returns the argv (dry-run / tests)."""
    argv = build_teardown_argv(name)
    if not run:
        return argv
    try:
        return subprocess.run(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              timeout=30).returncode
    except FileNotFoundError:
        return 127


def apply_egress(container_name: str, egress_rules, *, run: bool = False):
    """PHASE-3 SEAM -- a deliberate no-op today.

    Phase 3 will take a scope-derived egress allowlist from ``scripts/egress_allowlist.py``
    (``allowed_entries(scope, provider_hosts)`` -> ``render_nft(...)``) and apply it to THIS
    container's network so only in-scope targets + provider endpoints are reachable -- closing the
    ``send_input`` per-keystroke governance blind spot documented in shell_session. Until then this
    hook does nothing and ``egress_rules`` MUST be ``None``; a non-None value is rejected so a
    half-built allowlist cannot be mistaken for real enforcement.

    TODO(phase-3): build the ruleset with scripts/egress_allowlist.py and install it here (host
    nft/iptables on the container's bridge, or a per-container network), keyed to the engagement
    scope that the broker already reads from runtime/scope.json."""
    if egress_rules is None:
        return None
    raise NotImplementedError(
        "egress enforcement is Phase 3 -- pass egress_rules=None. See scripts/egress_allowlist.py "
        "(allowed_entries / render_nft) for the ruleset that will be applied at this seam.")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description="Run the scope-gated Redstrike shell broker inside a hardened Kali container "
                    "(control plane on host; broker in container; published to host loopback only).")
    ap.add_argument("--engagement", required=True, help="engagement directory (must contain runtime/scope.json)")
    ap.add_argument("--image", default=DEFAULT_IMAGE)
    ap.add_argument("--session-id", default="", help="session id (default: a fresh csh-XXXXXXXX)")
    ap.add_argument("--host-port", type=int, default=0, help="host loopback port to publish (default: a free port)")
    ap.add_argument("--container-port", type=int, default=DEFAULT_CONTAINER_PORT)
    ap.add_argument("--interactive", action="store_true", help="pty-backed interactive broker (send/expect)")
    ap.add_argument("--buf-cap", type=int, default=0, dest="buf_cap")
    ap.add_argument("--uid", type=int, default=1000)
    ap.add_argument("--gid", type=int, default=1000)
    ap.add_argument("--env-file", default="", help="env file with provider auth (not passed on the cmdline)")
    ap.add_argument("--network", default="bridge", help="Docker network (pair with the Phase-3 egress allowlist)")
    ap.add_argument("--name", default="")
    ap.add_argument("--memory", default="4g")
    ap.add_argument("--cpus", default="2")
    ap.add_argument("--pids-limit", type=int, default=512)
    ap.add_argument("--run", action="store_true", help="execute docker (default: print the argv only)")
    ap.add_argument("--json", action="store_true", dest="as_json")
    args = ap.parse_args(argv)

    eng = pathlib.Path(args.engagement)
    if not eng.is_dir():
        print(f"error: engagement dir not found: {eng}", file=sys.stderr)
        return 2
    if not (eng / "runtime" / "scope.json").is_file():
        print(f"error: {eng / 'runtime' / 'scope.json'} missing -- the broker fails closed without a "
              "scope record (prepare the engagement first)", file=sys.stderr)
        return 2
    env_file = args.env_file or ""
    if env_file and not pathlib.Path(env_file).is_file():
        print(f"error: env file not found: {env_file}", file=sys.stderr)
        return 2

    sid = args.session_id or ("csh-" + uuid.uuid4().hex[:8])
    host_port = int(args.host_port) or free_loopback_port()
    run_argv = build_broker_argv(
        eng, host_port=host_port, session_id=sid, image=args.image,
        container_port=int(args.container_port), interactive=bool(args.interactive),
        buf_cap=int(args.buf_cap or 0), uid=args.uid, gid=args.gid, env_file=env_file or None,
        network=args.network, name=args.name or None, memory=args.memory, cpus=args.cpus,
        pids_limit=args.pids_limit, egress_rules=None,
    )
    if args.as_json:
        print(json.dumps({"argv": run_argv, "dry_run": not args.run, "session_id": sid,
                          "host_port": host_port, "container_port": int(args.container_port),
                          "token_env": BROKER_ENV_TOKEN, "interactive": bool(args.interactive)},
                         indent=2))
    else:
        print(" ".join(shlex.quote(a) for a in run_argv))
    if not args.run:
        return 0
    # Live launch: generate the token and inject it by env (name-only on argv). Docker reads the
    # value from this process's environment; it never appears on the command line.
    token = secrets.token_urlsafe(24)
    launch_env = dict(os.environ)
    launch_env[BROKER_ENV_TOKEN] = token
    try:
        return subprocess.run(run_argv, env=launch_env, check=False).returncode
    except FileNotFoundError:
        print("error: docker not found on PATH", file=sys.stderr)
        return 127


if __name__ == "__main__":
    raise SystemExit(main())
