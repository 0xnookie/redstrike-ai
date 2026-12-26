#!/usr/bin/env python3
"""Live validation of the SECURE-DEPLOYMENT.md §5a toolbox egress enforcement.

Drives the REAL enforcement code path from ``scripts/toolbox_sandbox.py``
(``provision_egress_network`` -> uniquely-tagged nftables table on the Docker host's ``forward``
chain -> ``teardown_egress_network``) against a REAL ``redstrike-ai`` container, and proves the
allowlist actually bounds egress -- with a control run that rules out "the container simply has no
internet":

  control  (plain bridge):   out-of-scope IP -> CONNECT_OK    (containers DO have general egress)
  enforced (egress bridge):  in-scope IP     -> CONNECT_OK     (an allowlisted dest is reachable)
  enforced (egress bridge):  out-of-scope IP -> CONNECT_FAIL   (dropped by the nft forward rule)
  enforced:                  nft drop counter increments across the blocked attempt
  teardown:                  nft table removed + docker network removed

This is the automated form of the manual commands in SECURE-DEPLOYMENT.md §5a. It mirrors what the
live launch path (``toolbox_sandbox.main`` -> ``provision_egress_network``, the same function this
harness calls) does, so a PASS here is evidence the shipped enforcement works on this host.

REQUIREMENTS (see docker/EGRESS-VALIDATION.md):
  * Linux or Windows+WSL2 host with a NATIVE docker engine (NOT Docker Desktop -- its daemon runs
    in a VM, so the host forward chain is not controllable and §5a refuses to launch there).
  * nftables (``nft``) installed; run as root (the nft apply + docker both need privilege).
  * The image built:  docker compose -f docker/docker-compose.yml build   (or --all).

Usage:
  sudo python3 scripts/validate_egress_live.py
  sudo python3 scripts/validate_egress_live.py --image redstrike-ai:latest \
       --in-scope-domain example.com --out-of-scope-ip 1.1.1.1 \
       --provider-host api.anthropic.com --provider-host claude.ai

Exit code 0 on overall PASS, 1 on FAIL, 2/3 on setup problems.
Stdlib only.
"""
from __future__ import annotations
import argparse
import ipaddress
import json
import os
import pathlib
import re
import socket
import subprocess
import sys
import tempfile
import uuid

# Import the REAL enforcement code (this file lives in scripts/, next to toolbox_sandbox.py).
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import toolbox_sandbox as tb  # noqa: E402

# Raw TCP-connect probe run INSIDE the container (python3 is present in the redstrike image).
CONNPROBE = (
    "import socket,sys\n"
    "try:\n"
    "    s=socket.create_connection((sys.argv[1],int(sys.argv[2])),timeout=8); s.close(); print('CONNECT_OK')\n"
    "except Exception as e:\n"
    "    print('CONNECT_FAIL:'+type(e).__name__)\n"
)


def sh(argv, timeout=120):
    p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def nft_table_text(table):
    return sh(["nft", "list", "table", "inet", table])


def drop_count(table):
    rc, out = nft_table_text(table)
    if rc != 0:
        return None
    m = re.search(r"counter packets (\d+) bytes \d+ drop", out)
    return int(m.group(1)) if m else None


def launch_probe(name, network, image):
    sh(["docker", "rm", "-f", name])
    return sh(["docker", "run", "-d", "--name", name, "--network", network,
               "--user", "1000:1000", "--cap-drop", "ALL", "--cap-add", "NET_RAW",
               "--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid",
               "--entrypoint", "sleep", image, "600"])


def connect_test(name, host, port):
    rc, out = sh(["docker", "exec", name, "python3", "-c", CONNPROBE, host, str(port)], timeout=30)
    return (out.strip() or f"(exec rc={rc})")


def pick_in_scope_ip(allowed_v4, domain, port):
    try:
        addrs = {sa[0] for *_, sa in socket.getaddrinfo(domain, port, socket.AF_INET)}
    except Exception:
        addrs = set()
    allowed_hosts = set()
    for e in allowed_v4:
        try:
            n = ipaddress.ip_network(e, strict=False)
        except ValueError:
            continue
        if n.num_addresses == 1:
            allowed_hosts.add(str(n.network_address))
    inter = sorted(addrs & allowed_hosts)
    if inter:
        return inter[0], "in-scope domain IP (confirmed in allowlist)"
    if allowed_hosts:
        return sorted(allowed_hosts)[0], "first allowlisted IP (in-scope DNS drifted since ruleset build)"
    return None, "NO allowlisted /32 host available"


def main(argv=None):
    ap = argparse.ArgumentParser(description="Live-validate §5a toolbox egress enforcement.")
    ap.add_argument("--image", default="redstrike-ai:latest")
    ap.add_argument("--in-scope-domain", default="example.com",
                    help="a benign in-scope domain that serves TCP/<port> (default: example.com)")
    ap.add_argument("--out-of-scope-ip", default="1.1.1.1",
                    help="a benign out-of-scope IP that serves TCP/<port> so the control connects "
                         "(default: 1.1.1.1)")
    ap.add_argument("--port", type=int, default=443)
    ap.add_argument("--provider-host", action="append", default=[], dest="provider_host")
    ap.add_argument("--keep", action="store_true",
                    help="skip teardown (leave the network + nft table for manual inspection)")
    args = ap.parse_args(argv)

    providers = args.provider_host or ["api.anthropic.com", "claude.ai"]
    port = int(args.port)

    if os.name == "nt":
        print("ABORT: run this on a Linux/WSL2 host, not native Windows."); return 3
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        print("ABORT: must run as root (nft apply + docker need privilege). Re-run with sudo."); return 3
    ok, detail = tb.egress_enforceable()
    if not ok:
        print(f"ABORT: egress not enforceable on this host: {detail}"); return 3
    rc, _ = sh(["docker", "image", "inspect", args.image])
    if rc != 0:
        print(f"ABORT: image {args.image!r} not found -- build it first "
              "(docker compose -f docker/docker-compose.yml build)."); return 3

    R = {}
    probe = f"rs-egress-probe-{uuid.uuid4().hex[:6]}"
    ctrl_net = f"rs-ctrl-{uuid.uuid4().hex[:6]}"
    tmp = tempfile.mkdtemp(prefix="rs-egress-eng-")
    eng = pathlib.Path(tmp)
    (eng / "runtime").mkdir(parents=True, exist_ok=True)
    (eng / "runtime" / "scope.json").write_text(
        json.dumps({"in_scope": {"domains": [args.in_scope_domain]}}), encoding="utf-8")

    egress = None
    try:
        # ---- CONTROL: plain bridge; the out-of-scope IP should connect (general egress works) ----
        sh(["docker", "network", "create", ctrl_net])
        launch_probe(probe, ctrl_net, args.image)
        R["control_outofscope_plainbridge"] = connect_test(probe, args.out_of_scope_ip, port)
        sh(["docker", "rm", "-f", probe])
        sh(["docker", "network", "rm", ctrl_net])

        # ---- ENFORCED: provision via the REAL #247 code (network + nft -> forward chain) ----
        net = tb.egress_network_name("egressval")
        print(f"[provision] creating network + applying nft table for {net} ...")
        egress = tb.provision_egress_network(eng, network_name=net, provider_hosts=providers)
        R["egress_state"] = {k: egress[k] for k in
                             ("network", "subnet", "table", "allowed_count", "unresolved")}
        table = egress["table"]
        rc_t, nft_text = nft_table_text(table)
        R["nft_table_applied"] = (rc_t == 0)
        print("---- applied nft table (host forward chain) ----\n" + nft_text)

        ip, how = pick_in_scope_ip(egress["allowed_v4"], args.in_scope_domain, port)
        R["in_scope_target"] = {"ip": ip, "how": how}
        R["out_ip_in_allowlist"] = any(
            ipaddress.ip_address(args.out_of_scope_ip) in ipaddress.ip_network(e, strict=False)
            for e in egress["allowed_v4"])

        launch_probe(probe, egress["network"], args.image)
        if ip:
            R["enforced_in_scope"] = connect_test(probe, ip, port)
        c0 = drop_count(table)
        R["enforced_out_of_scope"] = connect_test(probe, args.out_of_scope_ip, port)
        c1 = drop_count(table)
        R["drop_counter_before"], R["drop_counter_after"] = c0, c1
        R["drop_counter_incremented"] = (c0 is not None and c1 is not None and c1 > c0)
        sh(["docker", "rm", "-f", probe])
    finally:
        if egress is not None and not args.keep:
            tb.teardown_egress_network(egress)
            rc_g, _ = nft_table_text(egress["table"])
            R["teardown_nft_gone"] = (rc_g != 0)
            rc_n, _ = sh(["docker", "network", "inspect", egress["network"]])
            R["teardown_network_gone"] = (rc_n != 0)
        if not args.keep:
            sh(["docker", "rm", "-f", probe])
            sh(["docker", "network", "rm", ctrl_net])

    checks = {
        "control: containers have general egress": R.get("control_outofscope_plainbridge") == "CONNECT_OK",
        "nft table applied to the host forward chain": R.get("nft_table_applied") is True,
        "out-of-scope target not in allowlist (sanity)": R.get("out_ip_in_allowlist") is False,
        "enforced: in-scope destination reachable": R.get("enforced_in_scope") == "CONNECT_OK",
        "enforced: out-of-scope destination DROPPED": str(R.get("enforced_out_of_scope", "")).startswith("CONNECT_FAIL"),
        "nft drop counter incremented on the block": R.get("drop_counter_incremented") is True,
    }
    if not args.keep:
        checks["teardown: nft table removed"] = R.get("teardown_nft_gone") is True
        checks["teardown: docker network removed"] = R.get("teardown_network_gone") is True

    print("\n==== RESULT DETAIL ====")
    print(json.dumps(R, indent=2, default=str))
    print("\n==== CHECKS ====")
    allok = True
    for name, passed in checks.items():
        allok = allok and passed
        print(f"  [{'PASS' if passed else 'FAIL'}] {name}")
    print(f"\n==== OVERALL: {'PASS' if allok else 'FAIL'} ====")
    if args.keep and egress is not None:
        print(f"(--keep) left network {egress['network']} + nft table inet {egress['table']}; "
              f"remove with: nft delete table inet {egress['table']}; docker network rm {egress['network']}")
    return 0 if allok else 1


if __name__ == "__main__":
    sys.exit(main())
