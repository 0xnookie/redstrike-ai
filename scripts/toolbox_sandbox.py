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

Phase-3 (IMPLEMENTED here): a scope-derived egress allowlist (``scripts/egress_allowlist.py``) is
enforced on the Docker HOST's nftables forward chain for a dedicated per-engagement bridge network.
This closes the container's outbound-egress blind spot (the host-side scope gate only sees the
INITIAL command; once a session is attached, follow-up keystrokes and whatever a tool does next are
NOT host-gated -- so the container's network egress itself must be constrained to scope). The
enforcement is HOST-side so the container stays ``--cap-drop ALL`` (no ``NET_ADMIN`` inside it):
neither the broker nor agent commands can alter the firewall. It is fail-closed -- an empty/
unresolvable allowlist, a host whose forward chain is not controllable (native Windows / Docker
Desktop-in-a-VM, or no ``nft``), or a failed nft/network apply REFUSES the launch -- unless the
operator records an explicit, audited ``--allow-unrestricted-egress`` override (mirrors
``cli/redstrike_cli/containment.py``). See ``egress_enforceable`` / ``build_egress_ruleset`` /
``provision_egress_network`` / ``apply_egress`` and SECURE-DEPLOYMENT.md §5.

Stdlib only. ``--run`` executes docker; default prints the argv (dry-run, no execution). CLI:
  python scripts/toolbox_sandbox.py --engagement engagements/acme-2026-10
  python scripts/toolbox_sandbox.py --engagement engagements/acme-2026-10 --interactive --run
"""
from __future__ import annotations

import argparse
import datetime as _dt
import ipaddress
import json
import os
import pathlib
import re
import secrets
import shlex
import shutil
import socket
import subprocess
import sys
import uuid

# Make engage_container / egress_allowlist importable whether this module is run directly (scripts/
# on sys.path via the test / CLI) or loaded by path from the CLI package
# (cli/redstrike_cli/shell_session.py). This mirrors scripts/tests/test_engage_container.py's own
# sys.path convention.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import engage_container as ec  # noqa: E402
import egress_allowlist as ea  # noqa: E402

DEFAULT_IMAGE = ec.DEFAULT_IMAGE
CONTAINER_REPO = ec.CONTAINER_REPO                # /opt/redstrike
CONTAINER_CLI = f"{CONTAINER_REPO}/cli"           # the source redstrike_cli package (COPY . ...)
DEFAULT_CONTAINER_PORT = 8799                     # distinct from the console control plane (8788)
# The broker reads its per-session bearer token from THIS env var when launched with
# `--token-env`. Passed to docker by NAME only (`-e VAR`), so the value is inherited from the
# launcher's environment and never appears on the command line.
BROKER_ENV_TOKEN = "REDSTRIKE_SHELL_BROKER_TOKEN"

# Phase-3 egress enforcement.
EGRESS_OVERRIDE_REL = "egress_override.json"     # under runtime/ (mirrors containment.OVERRIDE_REL)
EGRESS_TABLE_PREFIX = "redstrike_egress"         # nft table name prefix (uniquely tagged per eng)
EGRESS_NET_PREFIX = "redstrike-egrnet"           # docker network name prefix
# The toolbox broker runs the control plane on the HOST; only the shell broker + the tools it spawns
# run in the container, and those reach ENGAGEMENT targets. So the egress allowlist is the in-scope
# set -- no provider/model API host is needed by default (the broker makes no model calls); an
# operator may add provider hosts for a tool that genuinely needs one.
DEFAULT_PROVIDER_HOSTS: tuple[str, ...] = ()

# Reuse engage_container's name sanitizer (so container names derive identically).
_safe_name = ec._safe_name


class EgressError(RuntimeError):
    """Scope-derived egress enforcement cannot be established (empty/unresolvable allowlist, an
    un-enforceable host, or a failed nft/network apply). The launch path turns this into a
    fail-closed refusal unless an audited ``--allow-unrestricted-egress`` override is recorded."""


def _now_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat()


def _safe_table(s: str) -> str:
    """nft identifier sanitizer ([A-Za-z0-9_] only) -- so a per-engagement table name is valid and
    unique. Distinct from ``_safe_name`` (docker names allow ``.-``, nft does not)."""
    n = re.sub(r"[^A-Za-z0-9_]+", "_", str(s or "")).strip("_")
    return n[:60] or "engagement"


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
    the one engagement dir rw. ``network`` should be the per-engagement egress network for an
    enforced run (the launch path provisions it). ``egress_rules`` is validated here (run=False, no
    firewall change): ``None`` builds cleanly; a valid ``build_egress_ruleset`` dict is accepted; a
    malformed value is rejected so a half-built allowlist cannot masquerade as enforcement."""
    apply_egress(name or "", egress_rules, run=False)  # validate-only here; real apply is on launch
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


# --- Phase-3 egress enforcement --------------------------------------------------------------
# Enforcement is HOST-side (the Docker host's nftables forward chain), chosen over in-container
# enforcement so the container keeps ``--cap-drop ALL`` (no ``NET_ADMIN``): neither the broker nor
# agent commands can touch the firewall, and SECURE-DEPLOYMENT.md §5's intent ("Docker's default
# bridge is not an allowlist; apply it to the host forward chain") is honored. Each engagement gets
# its own bridge network so a firewall rule can target its subnet, and a uniquely tagged nft table
# (``redstrike_egress_<tag>``) so teardown removes exactly its own rules.

def egress_enforceable() -> tuple[bool, str]:
    """Can THIS host enforce container egress on the Docker host's nftables forward chain? Returns
    ``(ok, detail)``. Honest/fail-closed: native Windows (and Docker Desktop, which runs the daemon
    in a VM) has no controllable host forward chain; a host without ``nft`` cannot install the
    allowlist. Sufficient privilege is proven at apply time (a failing ``nft`` -> fail closed)."""
    if os.name == "nt":
        return (False, "native Windows has NO controllable Docker host forward chain (Docker Desktop "
                       "runs the daemon in a VM); enforced-egress toolbox runs require a Linux/WSL2 "
                       "Docker host with nftables")
    if not shutil.which("nft"):
        return (False, "nftables (nft) not found on PATH -- install nftables on the Docker host and "
                       "run as a user that can manage the forward chain for enforced-egress toolbox runs")
    return (True, "nftables present -- host forward-chain egress enforcement available")


def egress_table_name(tag: str) -> str:
    """The uniquely tagged nft table name for an engagement/network (so teardown is exact)."""
    return f"{EGRESS_TABLE_PREFIX}_{_safe_table(tag)}"


def egress_network_name(eng_id: str) -> str:
    """A fresh per-engagement docker bridge-network name (its subnet is what the firewall targets)."""
    return f"{EGRESS_NET_PREFIX}-{ec._safe_name(eng_id)}-{uuid.uuid4().hex[:8]}"


def _render_egress_nft(table: str, subnet: str, allowed_v4: list) -> str:
    """Render the uniquely tagged nft table that default-DROPs egress from the container subnet and
    allows ONLY the scope/provider destinations. Idempotent: the ``add table`` / ``delete table`` /
    recreate preamble replaces exactly THIS table on re-apply (atomic in one ``nft -f`` file). The
    container network is IPv4-only (Docker default), so IPv6 is left untouched (``meta nfproto ipv6
    return``) and only the v4 subnet's egress is governed -- the host's other forwarding is not."""
    elements = ", ".join(allowed_v4)
    return "\n".join([
        "#!/usr/sbin/nft -f",
        f"# Redstrike toolbox egress allowlist (table inet {table}) -- generated {_now_iso()}",
        "# Applied to the Docker HOST forward chain: default-DROP egress from the per-engagement",
        "# container subnet; allow ONLY the scope + provider destinations. The container stays",
        "# --cap-drop ALL (no NET_ADMIN) because enforcement is host-side; agent commands inside the",
        "# container cannot alter it. Teardown: `nft delete table inet " + table + "`.",
        f"add table inet {table}",
        f"delete table inet {table}",
        f"table inet {table} {{",
        "\tset allowed_v4 {",
        "\t\ttype ipv4_addr",
        "\t\tflags interval",
        f"\t\telements = {{ {elements} }}",
        "\t}",
        "\tchain forward {",
        "\t\ttype filter hook forward priority -5; policy accept;",
        "\t\tmeta nfproto ipv6 return",
        f"\t\tip saddr != {subnet} return",
        "\t\tct state established,related accept",
        f"\t\tip daddr {subnet} accept",
        "\t\tip daddr @allowed_v4 accept",
        "\t\tcounter drop",
        "\t}",
        "}",
    ]) + "\n"


def _load_engagement_scope(engagement_dir) -> dict:
    """Load the engagement scope (preferring the runtime projection the broker also reads) via
    egress_allowlist's loader. Returns {} when nothing parseable is found (caller fails closed)."""
    eng = pathlib.Path(engagement_dir)
    for cand in (eng / "runtime" / "scope.json", eng / "scope.yaml", eng / "scope.yml"):
        if cand.is_file():
            scope = ea._load_scope(cand)
            if scope:
                return scope
    return {}


def build_egress_ruleset(engagement_dir, *, tag: str, subnet: str,
                         provider_hosts=DEFAULT_PROVIDER_HOSTS, resolver=None) -> dict:
    """Derive the scope egress allowlist (via scripts/egress_allowlist.py's ``allowed_entries``) and
    render a uniquely tagged nft table for the given container subnet.

    FAIL-CLOSED -- raises :class:`EgressError` when the scope is unparseable, the allowlist resolves
    to nothing, or it yields no IPv4 destination the v4-only container could reach (an empty
    allowlist would silently drop EVERYTHING, so we refuse rather than pretend). Pure apart from DNS
    resolution, which is injectable via ``resolver`` (so the whole function is unit-testable)."""
    try:
        net = ipaddress.ip_network(str(subnet), strict=False)
    except ValueError as e:
        raise EgressError(f"invalid container subnet {subnet!r}: {e}")
    if net.version != 4:
        raise EgressError(f"the toolbox container network is IPv4-only; got subnet {subnet!r}")
    scope = _load_engagement_scope(engagement_dir)
    if not scope:
        raise EgressError("could not load an engagement scope (runtime/scope.json or scope.yaml) -- "
                          "refusing to build an egress allowlist with no scope (fail-closed)")
    res = ea.allowed_entries(scope, list(provider_hosts or ()), resolver=resolver)
    allowed = list(res.get("allowed") or [])
    if not allowed:
        raise EgressError(
            "scope-derived egress allowlist is EMPTY (no in-scope IP/CIDR resolved; unresolved="
            f"{res.get('unresolved')}) -- refusing to launch an unconstrained broker (fail-closed)")
    allowed_v4 = [e for e in allowed if ipaddress.ip_network(e, strict=False).version == 4]
    if not allowed_v4:
        raise EgressError("scope-derived allowlist has no IPv4 destinations, but the toolbox "
                          "container network is IPv4-only -- it could reach nothing (fail-closed)")
    table = egress_table_name(tag)
    return {"tag": str(tag), "table": table, "subnet": str(net), "allowed": allowed,
            "allowed_v4": allowed_v4, "unresolved": res.get("unresolved") or [],
            "skipped_wildcards": res.get("skipped_wildcards") or [],
            "nft": _render_egress_nft(table, str(net), allowed_v4)}


def build_egress_teardown_argv(table_or_tag: str) -> list[str]:
    """``nft delete table inet <table>`` argv (teardown). Accepts a full table name or a bare tag."""
    t = str(table_or_tag)
    table = t if t.startswith(EGRESS_TABLE_PREFIX) else egress_table_name(t)
    return ["nft", "delete", "table", "inet", table]


def _default_nft_apply(nft_text: str) -> int:
    """Feed an nft ruleset to ``nft -f -``; return its exit code (127 if nft is absent)."""
    try:
        return subprocess.run(["nft", "-f", "-"], input=nft_text, text=True,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              timeout=30).returncode
    except FileNotFoundError:
        return 127


def apply_egress(table, egress_rules, *, run: bool = False, nft_runner=None):
    """Apply (or, ``run=False``, render-only) the scope-derived egress nft ruleset.

    ``egress_rules=None`` -> no-op, returns ``None``: the pure argv builder calls it this way so a
    dry-run argv never touches the firewall (the launch path performs enforcement separately). A
    VALID ruleset (a :func:`build_egress_ruleset` dict with ``'nft'`` + ``'table'``) is ACCEPTED:
    ``run=False`` returns the rendered nft text (no firewall change); ``run=True`` feeds it to
    ``nft -f -`` and returns the exit code. A MALFORMED value raises ``ValueError`` so a half-built
    allowlist cannot masquerade as enforcement (the Phase-3 guard that replaced the Phase-2
    ``NotImplementedError`` seam). ``nft_runner`` is a test seam (``nft_text -> rc``)."""
    if egress_rules is None:
        return None
    if (not isinstance(egress_rules, dict) or not egress_rules.get("nft")
            or not egress_rules.get("table")):
        raise ValueError(
            "apply_egress: malformed egress ruleset -- expected a build_egress_ruleset() dict with "
            "'nft' and 'table'; refusing to treat a half-built allowlist as enforcement")
    nft_text = str(egress_rules["nft"])
    if not run:
        return nft_text
    runner = nft_runner or _default_nft_apply
    return runner(nft_text)


def build_network_create_argv(name: str, *, subnet: str | None = None,
                              driver: str = "bridge") -> list[str]:
    """``docker network create`` argv for the per-engagement bridge (so the host firewall can target
    its subnet). IPv6 is left OFF (Docker default) -- the allowlist governs the IPv4 subnet."""
    argv = ["docker", "network", "create", "--driver", str(driver)]
    if subnet:
        argv += ["--subnet", str(subnet)]
    argv.append(str(name))
    return argv


def build_network_rm_argv(name: str) -> list[str]:
    """``docker network rm <name>`` argv (teardown)."""
    return ["docker", "network", "rm", str(name)]


def _default_docker_runner(argv) -> tuple[int, str]:
    """Run a docker command, capturing stdout. Returns ``(returncode, stdout)``; (127, '') if docker
    is absent. The capturing shape lets the same seam drive ``network create`` and ``inspect``."""
    try:
        p = subprocess.run(list(argv), capture_output=True, text=True, timeout=60)
        return p.returncode, (p.stdout or "")
    except FileNotFoundError:
        return 127, ""


def inspect_network_subnet(name: str, *, runner=None) -> str:
    """Read the IPv4 subnet Docker assigned to ``name`` (``docker network inspect``). Returns '' on
    any failure so the caller fails closed."""
    runner = runner or _default_docker_runner
    rc, out = runner(["docker", "network", "inspect", "-f",
                      "{{range .IPAM.Config}}{{.Subnet}} {{end}}", str(name)])
    if rc != 0 or not out:
        return ""
    for tok in out.replace("\n", " ").split():
        try:
            n = ipaddress.ip_network(tok.strip(), strict=False)
        except ValueError:
            continue
        if n.version == 4:
            return str(n)
    return ""


def provision_egress_network(engagement_dir, *, network_name: str,
                             provider_hosts=DEFAULT_PROVIDER_HOSTS, subnet=None,
                             runner=None, nft_runner=None, resolver=None) -> dict:
    """Create the per-engagement bridge network, resolve its subnet, build the scope-derived egress
    ruleset, and apply the uniquely tagged nft table to the HOST forward chain.

    FAIL-CLOSED: raises :class:`EgressError` (after best-effort removing a half-created network) on
    any step that cannot be proven -- an un-enforceable host, a failed network create, an
    undeterminable subnet, an empty/unresolvable allowlist, or a failed nft apply. Returns the
    egress-state dict stored on the session (so teardown can remove exactly these). Test seams:
    ``runner`` (docker, ``argv -> (rc, stdout)``), ``nft_runner`` (``nft_text -> rc``), ``resolver``
    (DNS)."""
    runner = runner or _default_docker_runner
    ok, detail = egress_enforceable()
    if not ok:
        raise EgressError(detail)
    rc, _ = runner(build_network_create_argv(network_name, subnet=subnet))
    if rc != 0:
        raise EgressError(f"could not create docker egress network {network_name!r} (rc={rc})")
    resolved = subnet or inspect_network_subnet(network_name, runner=runner)
    if not resolved:
        runner(build_network_rm_argv(network_name))
        raise EgressError(f"could not determine the subnet for docker network {network_name!r}")
    try:
        ruleset = build_egress_ruleset(engagement_dir, tag=network_name, subnet=resolved,
                                       provider_hosts=provider_hosts, resolver=resolver)
    except EgressError:
        runner(build_network_rm_argv(network_name))
        raise
    rc = apply_egress(ruleset["table"], ruleset, run=True, nft_runner=nft_runner)
    if rc != 0:
        runner(build_network_rm_argv(network_name))
        raise EgressError(f"could not apply egress nft table {ruleset['table']!r} to the host "
                          f"forward chain (rc={rc}); is nft runnable with sufficient privilege?")
    return {"enforced": True, "network": network_name, "subnet": resolved,
            "table": ruleset["table"], "allowed_count": len(ruleset["allowed_v4"]),
            "unresolved": ruleset["unresolved"], "applied_at": _now_iso()}


def teardown_egress_network(egress, *, runner=None, nft_runner=None) -> None:
    """Remove the nft table and the per-engagement network for an egress-enforced session.
    Best-effort, never raises (teardown must not block a session close)."""
    if not isinstance(egress, dict):
        return None
    runner = runner or _default_docker_runner
    table = egress.get("table")
    if table:
        try:
            apply = nft_runner or _default_nft_apply
            apply(f"delete table inet {table}\n")   # same nft seam as apply_egress
        except Exception:
            pass
    network = egress.get("network")
    if network:
        try:
            runner(build_network_rm_argv(network))
        except Exception:
            pass
    return None


def record_egress_override(runtime_dir, *, operator: str = "", detail: str = "",
                           reason: str = "") -> pathlib.Path:
    """Record a timestamped operator override of the fail-closed egress gate into
    ``runtime/egress_override.json`` (append-only history -- mirrors
    ``containment.record_override``), so "this toolbox container ran WITHOUT scope-derived network
    egress enforcement, by explicit operator choice" is on the engagement record. Returns the path."""
    runtime_dir = pathlib.Path(runtime_dir)
    runtime_dir.mkdir(parents=True, exist_ok=True)
    path = runtime_dir / EGRESS_OVERRIDE_REL
    try:
        history = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(history, list):
            history = [history]
    except Exception:
        history = []
    history.append({
        "overridden_at": _now_iso(),
        "operator": operator,
        "flag": "--allow-unrestricted-egress",
        "reason": reason,
        "detail": detail,
        "egress_enforcement": "OFF",
        "note": ("toolbox container broker launched WITHOUT scope-derived network egress enforcement "
                 "by explicit operator override; the container could open arbitrary outbound "
                 "connections and the host-side command scope gate was the only boundary"),
    })
    path.write_text(json.dumps(history, indent=2) + "\n", encoding="utf-8")
    return path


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
    ap.add_argument("--network", default="", help="Docker network to join (default: a fresh "
                    "per-engagement egress network that the host firewall allowlist targets)")
    ap.add_argument("--name", default="")
    ap.add_argument("--memory", default="4g")
    ap.add_argument("--cpus", default="2")
    ap.add_argument("--pids-limit", type=int, default=512)
    ap.add_argument("--provider-host", action="append", default=[], dest="provider_host",
                    help="extra host the toolbox may egress to (repeatable; e.g. a tool's update server)")
    ap.add_argument("--egress-subnet", default="", dest="egress_subnet",
                    help="explicit /24 (etc.) for the per-engagement network (default: Docker assigns "
                         "and we read it back)")
    ap.add_argument("--allow-unrestricted-egress", action="store_true", dest="allow_unrestricted_egress",
                    help="AUDITED OVERRIDE: launch WITHOUT scope-derived egress enforcement where it "
                         "cannot be applied (records runtime/egress_override.json); the container can "
                         "then open arbitrary outbound connections -- authorized lab / non-prod only")
    ap.add_argument("--operator", default="", help="operator id recorded in an egress override")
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
    network = args.network or egress_network_name(eng.name)
    provider_hosts = list(args.provider_host or [])

    # --- dry-run (default): advisory only -- never fail closed; show the enforcement PLAN. --------
    if not args.run:
        run_argv = build_broker_argv(
            eng, host_port=host_port, session_id=sid, image=args.image,
            container_port=int(args.container_port), interactive=bool(args.interactive),
            buf_cap=int(args.buf_cap or 0), uid=args.uid, gid=args.gid, env_file=env_file or None,
            network=network, name=args.name or None, memory=args.memory, cpus=args.cpus,
            pids_limit=args.pids_limit, egress_rules=None,
        )
        enforceable, detail = egress_enforceable()
        # Resolve the allowlist for the preview (best-effort; the SUBNET is only known once the
        # network is created, so render against the requested/placeholder subnet).
        preview_subnet = args.egress_subnet or "<assigned-at-create>"
        egress_plan: dict = {"enforceable": enforceable, "detail": detail,
                             "network": network, "subnet": preview_subnet,
                             "table": egress_table_name(network),
                             "network_create_argv": build_network_create_argv(
                                 network, subnet=args.egress_subnet or None),
                             "teardown_argv": build_egress_teardown_argv(network)}
        try:
            res = ea.allowed_entries(_load_engagement_scope(eng), provider_hosts)
            egress_plan["allowed"] = res.get("allowed") or []
            egress_plan["unresolved"] = res.get("unresolved") or []
            if not egress_plan["allowed"]:
                egress_plan["warning"] = ("scope resolves to an EMPTY allowlist -- a --run launch "
                                          "will FAIL CLOSED (fix scope or add --provider-host)")
        except Exception as e:  # noqa: BLE001  advisory only
            egress_plan["warning"] = f"could not resolve allowlist: {type(e).__name__}: {e}"
        if args.as_json:
            print(json.dumps({"argv": run_argv, "dry_run": True, "session_id": sid,
                              "host_port": host_port, "container_port": int(args.container_port),
                              "token_env": BROKER_ENV_TOKEN, "interactive": bool(args.interactive),
                              "network": network, "egress": egress_plan}, indent=2))
        else:
            print(" ".join(shlex.quote(a) for a in run_argv))
            print(f"# egress: {'enforceable' if enforceable else 'NOT enforceable'} -- {detail}",
                  file=sys.stderr)
            print(f"# egress network: {' '.join(egress_plan['network_create_argv'])}", file=sys.stderr)
            if egress_plan.get("warning"):
                print(f"# egress WARNING: {egress_plan['warning']}", file=sys.stderr)
        return 0

    # --- live launch: enforce scope-derived egress, fail-closed, with an audited override. --------
    egress_state = None
    enforceable, detail = egress_enforceable()
    if enforceable:
        try:
            egress_state = provision_egress_network(
                eng, network_name=network, provider_hosts=provider_hosts,
                subnet=args.egress_subnet or None)
            network = egress_state["network"]
        except EgressError as e:
            if not args.allow_unrestricted_egress:
                print(f"error: egress enforcement failed -- refusing to launch (fail-closed): {e}\n"
                      "       fix the scope/allowlist, or pass --allow-unrestricted-egress to record "
                      "an audited override.", file=sys.stderr)
                return 2
            p = record_egress_override(eng / "runtime", operator=args.operator, detail=str(e),
                                       reason="egress-apply-failed")
            network = args.network or "bridge"
            print(f"warning: egress enforcement failed; proceeding UNRESTRICTED by audited override "
                  f"({p}): {e}", file=sys.stderr)
    else:
        if not args.allow_unrestricted_egress:
            print(f"error: egress cannot be enforced on this host -- refusing to launch an "
                  f"unconstrained toolbox broker (fail-closed): {detail}\n"
                  "       run on a Linux/WSL2 Docker host with nftables, or pass "
                  "--allow-unrestricted-egress to record an audited override.", file=sys.stderr)
            return 2
        p = record_egress_override(eng / "runtime", operator=args.operator, detail=detail,
                                   reason="egress-unenforceable")
        network = args.network or "bridge"
        print(f"warning: egress NOT enforceable here; proceeding UNRESTRICTED by audited override "
              f"({p}): {detail}", file=sys.stderr)

    run_argv = build_broker_argv(
        eng, host_port=host_port, session_id=sid, image=args.image,
        container_port=int(args.container_port), interactive=bool(args.interactive),
        buf_cap=int(args.buf_cap or 0), uid=args.uid, gid=args.gid, env_file=env_file or None,
        network=network, name=args.name or None, memory=args.memory, cpus=args.cpus,
        pids_limit=args.pids_limit, egress_rules=None,
    )
    if args.as_json:
        print(json.dumps({"argv": run_argv, "dry_run": False, "session_id": sid,
                          "host_port": host_port, "container_port": int(args.container_port),
                          "token_env": BROKER_ENV_TOKEN, "interactive": bool(args.interactive),
                          "network": network, "egress": egress_state}, indent=2))
    else:
        print(" ".join(shlex.quote(a) for a in run_argv))
    # Generate the token and inject it by env (name-only on argv). Docker reads the value from this
    # process's environment; it never appears on the command line.
    token = secrets.token_urlsafe(24)
    launch_env = dict(os.environ)
    launch_env[BROKER_ENV_TOKEN] = token
    try:
        return subprocess.run(run_argv, env=launch_env, check=False).returncode
    except FileNotFoundError:
        print("error: docker not found on PATH", file=sys.stderr)
        return 127
    finally:
        if egress_state is not None:
            teardown_egress_network(egress_state)


if __name__ == "__main__":
    raise SystemExit(main())
