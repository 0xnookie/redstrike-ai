#!/usr/bin/env python3
"""isolated_net.py -- containment helper: an EGRESS-BLOCKED docker network for lab targets.

A defensive blast-radius control for authorized lab engagements. It generates the `docker network`
argv (and, with --run, executes it) for a per-engagement **internal** network: Docker's `--internal`
flag removes the default gateway, so containers attached to it have NO route off the host -- a
compromised lab target cannot call out to the internet. The operator attaches their OWN authorized
target containers to it (`docker run --network <name> ...`); this module only creates/lists/removes
the network. It does NOT run, pull, build or configure any target, server or payload.

Pure argv generation + a `main()` CLI modelled on `scripts/engage_container.py`:
  * dry-run by DEFAULT -- it prints the argv; only `--run` executes `docker`;
  * create/rm refuse unless the engagement has a signed `scope.yaml`;
  * `--allow-egress` opts OUT of isolation (a normal bridge network) -- isolation is the default.

Stdlib only. CLI:
  python scripts/isolated_net.py create --engagement <dir> [--run]
  python scripts/isolated_net.py ls [--json]
  python scripts/isolated_net.py rm --engagement <dir> [--run]
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

LABEL = "redstrike.lab"
_NAME_RE = re.compile(r"[^a-zA-Z0-9_.-]+")


def _safe_name(s: str) -> str:
    """A docker-safe slug for a network name (mirrors engage_container._safe_name intent)."""
    s = _NAME_RE.sub("-", str(s or "")).strip("-._")
    return (s or "eng")[:48]


def network_name(eng_id) -> str:
    """The isolated network name for an engagement: ``redstrike-lab-<safe-id>``."""
    return f"redstrike-lab-{_safe_name(eng_id)}"


def create_argv(eng_id, *, internal: bool = True, driver: str = "bridge") -> list:
    """`docker network create` argv. ``internal=True`` (default) blocks all egress off the network."""
    name = network_name(eng_id)
    argv = ["docker", "network", "create", "--driver", str(driver)]
    if internal:
        argv.append("--internal")
    argv += ["--label", f"{LABEL}={name}", name]
    return argv


def rm_argv(eng_id) -> list:
    return ["docker", "network", "rm", network_name(eng_id)]


def ls_argv() -> list:
    """List only redstrike-lab networks (by label), names only."""
    return ["docker", "network", "ls", "--filter", f"label={LABEL}", "--format", "{{.Name}}"]


def plan(eng_id, *, internal: bool = True) -> dict:
    name = network_name(eng_id)
    warnings = []
    if not internal:
        warnings.append("--allow-egress: this network is NOT isolated; attached targets can reach "
                        "the internet. Pair with `redstrike egress` + a host firewall allowlist.")
    return {
        "network": name,
        "internal": bool(internal),
        "create_argv": create_argv(eng_id, internal=internal),
        "rm_argv": rm_argv(eng_id),
        "label": f"{LABEL}={name}",
        "warnings": warnings,
    }


def _run(argv, launch) -> int:
    try:
        return launch(argv)
    except FileNotFoundError:
        print("error: docker not found on PATH", file=sys.stderr)
        return 127


def _default_launch(argv) -> int:
    return subprocess.run(argv, check=False).returncode


def _needs_scope(eng: Path) -> int | None:
    if not eng.is_dir():
        print(f"error: engagement dir not found: {eng}", file=sys.stderr)
        return 2
    if not (eng / "scope.yaml").is_file():
        print(f"error: {eng / 'scope.yaml'} missing -- initialize/sign the engagement first",
              file=sys.stderr)
        return 2
    return None


def main(argv=None, *, launch=None) -> int:
    launch = launch or _default_launch
    ap = argparse.ArgumentParser(
        prog="isolated_net",
        description="Create/list/remove an EGRESS-BLOCKED docker network for authorized lab targets "
                    "(blast-radius containment). Dry-run by default; --run executes docker.")
    sub = ap.add_subparsers(dest="cmd")

    cr = sub.add_parser("create", help="create the isolated (internal) network for an engagement")
    cr.add_argument("--engagement", required=True, help="engagement directory (must contain scope.yaml)")
    cr.add_argument("--allow-egress", action="store_true", dest="allow_egress",
                    help="opt OUT of isolation (a normal bridge network); isolation is the default")
    cr.add_argument("--json", action="store_true", dest="as_json")
    cr.add_argument("--run", action="store_true", help="execute docker (default: print the argv only)")

    rm = sub.add_parser("rm", help="remove the engagement's isolated network")
    rm.add_argument("--engagement", required=True, help="engagement directory (must contain scope.yaml)")
    rm.add_argument("--json", action="store_true", dest="as_json")
    rm.add_argument("--run", action="store_true", help="execute docker (default: print the argv only)")

    lsp = sub.add_parser("ls", help="list redstrike-lab networks")
    lsp.add_argument("--json", action="store_true", dest="as_json")
    lsp.add_argument("--run", action="store_true", help="execute docker (default: print the argv only)")

    args = ap.parse_args(argv)
    if not args.cmd:
        ap.error("a subcommand is required (create/rm/ls)")

    if args.cmd in ("create", "rm"):
        eng = Path(args.engagement)
        rc = _needs_scope(eng)
        if rc is not None:
            return rc
        if args.cmd == "create":
            internal = not getattr(args, "allow_egress", False)
            pl = plan(eng.name, internal=internal)
            if getattr(args, "as_json", False):
                print(json.dumps({**pl, "dry_run": not args.run}, indent=2))
            else:
                print(" ".join(pl["create_argv"]))
                for w in pl["warnings"]:
                    print("warning: " + w, file=sys.stderr)
                if not args.run:
                    print("dry-run: add --run to execute docker.")
            return 0 if not args.run else _run(pl["create_argv"], launch)
        argv_rm = rm_argv(eng.name)
        if getattr(args, "as_json", False):
            print(json.dumps({"rm_argv": argv_rm, "dry_run": not args.run}, indent=2))
        else:
            print(" ".join(argv_rm))
            if not args.run:
                print("dry-run: add --run to execute docker.")
        return 0 if not args.run else _run(argv_rm, launch)

    # ls (global; no engagement/scope needed)
    argv_ls = ls_argv()
    if not args.run:
        if getattr(args, "as_json", False):
            print(json.dumps({"ls_argv": argv_ls, "dry_run": True}, indent=2))
        else:
            print(" ".join(argv_ls))
            print("dry-run: add --run to execute docker.")
        return 0
    return _run(argv_ls, launch)


if __name__ == "__main__":
    raise SystemExit(main())
