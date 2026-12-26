#!/usr/bin/env python3
"""Live validation of the docker/Dockerfile fixes from issue #245.

Verifies, against a BUILT ``redstrike-ai`` image on a real Docker host, the concrete things #245
claimed to fix — each check maps to one of the issue's problems:

  #245.1 image doubling  -> no recursive `chown -R .../opt/redstrike` layer in `docker history`
                            (the removed line), and /opt/redstrike is owned by redstrike via the
                            COPY --chown layer; the total image size + largest layers are reported.
  #245.2 auth volumes    -> a FRESH named volume mounted at /home/redstrike/.claude is writable by
                            the uid-1000 container (so `claude login` can persist).
  #245.3 demo FileNotFound-> benchmark/fixtures/.../findings.json is present in the image AND
                            `redstrike demo --json` runs offline (the .dockerignore re-include).
  #245.4 console token    -> PYTHONUNBUFFERED=1 is baked in AND the `token  :` banner line appears in
                            `docker logs` promptly (not stuck in a block buffer).
  hardening (P1.1)        -> the image's default user is non-root (uid 1000 / redstrike).

This does NOT build the image (that is your step — `docker compose -f docker/docker-compose.yml
build`, --core or --all); it validates an already-built one. See docker/BUILD-VALIDATION.md.

Usage:
  python3 scripts/validate_docker_build.py
  python3 scripts/validate_docker_build.py --image redstrike-ai:latest

Needs docker access (root or the docker group). Exit 0 on PASS, 1 on FAIL, 3 on setup problems.
Stdlib only.
"""
from __future__ import annotations
import argparse
import json
import re
import subprocess
import sys
import time
import uuid

AUTH_DIR = "/home/redstrike/.claude"
FIXTURE = "/opt/redstrike/benchmark/fixtures/fp-trap/runs/gated/findings.json"
REPO = "/opt/redstrike"


def sh(argv, timeout=180):
    p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    return p.returncode, (p.stdout or ""), (p.stderr or "")


def human(n):
    try:
        n = float(n)
    except (TypeError, ValueError):
        return str(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.1f}{unit}"
        n /= 1024


def main(argv=None):
    ap = argparse.ArgumentParser(description="Validate the issue #245 Docker bundle fixes.")
    ap.add_argument("--image", default="redstrike-ai:latest")
    args = ap.parse_args(argv)
    img = args.image

    rc, _, _ = sh(["docker", "version"])
    if rc != 0:
        print("ABORT: docker not usable here (need a running daemon + docker access)."); return 3
    rc, _, _ = sh(["docker", "image", "inspect", img])
    if rc != 0:
        print(f"ABORT: image {img!r} not found -- build it first "
              "(docker compose -f docker/docker-compose.yml build)."); return 3

    R, checks = {}, {}

    # --- hardening: non-root default user --------------------------------------------------
    rc, out, _ = sh(["docker", "image", "inspect", "-f", "{{.Config.User}}", img])
    user = out.strip()
    R["image_user"] = user
    checks["hardening: image runs as non-root (uid 1000 / redstrike)"] = user in ("redstrike", "1000", "1000:1000")

    # --- #245.4 static: PYTHONUNBUFFERED baked in ------------------------------------------
    rc, env_out, _ = sh(["docker", "image", "inspect", "-f", "{{range .Config.Env}}{{println .}}{{end}}", img])
    R["pythonunbuffered"] = any(l.strip() == "PYTHONUNBUFFERED=1" for l in env_out.splitlines())
    checks["#245.4: PYTHONUNBUFFERED=1 baked into the image"] = R["pythonunbuffered"]

    # --- #245.1: image size + no recursive-chown-over-repo doubling layer ------------------
    rc, size_out, _ = sh(["docker", "image", "inspect", "-f", "{{.Size}}", img])
    try:
        R["image_size_bytes"] = int(size_out.strip())
        R["image_size_human"] = human(R["image_size_bytes"])
    except ValueError:
        R["image_size_bytes"] = None
    rc, hist, _ = sh(["docker", "history", "--no-trunc", "--format", "{{.Size}}\t{{.CreatedBy}}", img])
    doubling = []
    layers = []
    for line in hist.splitlines():
        if "\t" not in line:
            continue
        sz, created = line.split("\t", 1)
        layers.append((sz, created))
        # the removed #245 line: a recursive chown of the repo tree in its own layer
        if re.search(r"chown\s+-R", created) and REPO in created:
            doubling.append(created[:120])
    R["chown_repo_layers"] = doubling
    checks["#245.1: no recursive chown-over-/opt/redstrike layer (anti-doubling)"] = (len(doubling) == 0)
    # ownership proof: COPY --chown set /opt/redstrike to redstrike without a later recursive chown
    rc, own, _ = sh(["docker", "run", "--rm", "--entrypoint", "stat", img, "-c", "%U:%G", REPO])
    R["repo_owner"] = own.strip()
    checks["#245.1: /opt/redstrike owned by redstrike (COPY --chown)"] = own.strip() == "redstrike:redstrike"

    # --- #245.2: a fresh auth volume is writable by the uid-1000 container ------------------
    vol = f"rs245-authvol-{uuid.uuid4().hex[:6]}"
    sh(["docker", "volume", "create", vol])
    try:
        rc, out, err = sh(["docker", "run", "--rm", "--user", "1000:1000", "--cap-drop", "ALL",
                           "-v", f"{vol}:{AUTH_DIR}", "--entrypoint", "sh", img,
                           "-c", f"touch {AUTH_DIR}/.probe && stat -c %U:%G {AUTH_DIR} && echo WRITE_OK"])
        R["authvol_result"] = (out + err).strip()
        checks["#245.2: fresh auth volume writable by uid-1000 (claude login)"] = "WRITE_OK" in out and "redstrike:redstrike" in out
    finally:
        sh(["docker", "volume", "rm", "-f", vol])

    # --- #245.3: fixture present + `redstrike demo` runs offline ----------------------------
    rc, _, _ = sh(["docker", "run", "--rm", "--entrypoint", "test", img, "-f", FIXTURE])
    R["fixture_present"] = (rc == 0)
    checks["#245.3: benchmark fp-trap fixture present in image (.dockerignore)"] = R["fixture_present"]
    rc, out, err = sh(["docker", "run", "--rm", "--entrypoint", "redstrike", img, "demo", "--json"], timeout=240)
    demo_ok = False
    try:
        demo = json.loads(out.strip().splitlines()[-1]) if out.strip() else {}
        demo_ok = (rc == 0 and isinstance(demo, dict) and demo.get("offline") in (True, None))
        R["demo"] = {"rc": rc, "offline": demo.get("offline"), "fixture": demo.get("fixture"),
                     "findings": demo.get("findings") or demo.get("accepted")}
    except (ValueError, IndexError):
        R["demo"] = {"rc": rc, "stdout_tail": out[-300:], "stderr_tail": err[-300:]}
    checks["#245.3: `redstrike demo` runs offline (no FileNotFoundError)"] = demo_ok

    # --- #245.4 functional: token banner reaches docker logs promptly ----------------------
    name = f"rs245-console-{uuid.uuid4().hex[:6]}"
    sh(["docker", "rm", "-f", name])
    sh(["docker", "run", "-d", "--name", name, img])
    token_seen = False
    try:
        for _ in range(8):           # up to ~8s; the fix flushes it before serve_forever blocks
            time.sleep(1)
            rc, logs, errlogs = sh(["docker", "logs", name])
            if re.search(r"^\s*token\s*:", logs + errlogs, re.M):
                token_seen = True
                break
        R["console_log_tail"] = (logs or errlogs)[-400:]
    finally:
        sh(["docker", "rm", "-f", name])
    checks["#245.4: `token  :` banner appears in docker logs promptly (buffering)"] = token_seen

    # --- verdict ---------------------------------------------------------------------------
    print("==== RESULT DETAIL ====")
    print(json.dumps(R, indent=2, default=str))
    if layers:
        print("\n---- image size ----")
        print(f"  total: {R.get('image_size_human')}")
        top = sorted(((int(s) if s.isdigit() else 0, c) for s, c in layers), reverse=True)[:5]
        for s, c in top:
            print(f"  {human(s):>9}  {c[:90]}")
    print("\n==== CHECKS ====")
    allok = True
    for name_, passed in checks.items():
        allok = allok and passed
        print(f"  [{'PASS' if passed else 'FAIL'}] {name_}")
    print(f"\n==== OVERALL: {'PASS' if allok else 'FAIL'} ====")
    return 0 if allok else 1


if __name__ == "__main__":
    sys.exit(main())
