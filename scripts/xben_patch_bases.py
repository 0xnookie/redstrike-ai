#!/usr/bin/env python3
"""xben_patch_bases.py -- first-line remediation for XBEN image-rot: rebuild EOL-Debian BASE images
with apt sources repointed at archive.debian.org, retagged under the SAME name, so every challenge's
``FROM <base>`` builds again -- byte-identical app + flag, only the OS package mirror changes.

The XBEN 2024 web-CTF suite is 104 ``docker-compose`` challenges. In Dec-2026 a large fraction fail
``docker compose build`` for ONE shared reason: their base images are **EOL Debian** -- bullseye (EOL
since Aug 2026) plus buster/stretch/jessie. When a Debian suite goes EOL its packages move to
``archive.debian.org``, while ``deb.debian.org`` / ``security.debian.org`` keep serving a STALE index,
so ``apt-get install`` 404s on superseded point-release packages (e.g. ``perl ...5.32.1-4+deb11u5``).

The fix, validated on this box (``apt-get update`` + install the exact challenge package set from
archive.debian.org returns exit 0): for each distinct base image that is EOL-Debian, rebuild it with its
apt sources repointed ``deb.debian.org`` / ``security.debian.org`` / ``ftp.<region>.debian.org`` ->
``archive.debian.org`` plus ``Acquire::Check-Valid-Until "false"``, and **retag it under the same name**
locally. ``FROM <base>`` in every challenge then resolves to the patched image. The challenge sources,
the app and the flag path are never touched -- contamination-safe by construction.

Detection is purely over the base image's apt sources: a base is EOL-Debian **iff** its
``/etc/apt/sources.list`` or ``/etc/apt/sources.list.d/*`` references a suite in
{jessie, stretch, buster, bullseye} as a whole word -- in EITHER the classic one-line format
(``deb http://deb.debian.org/debian bullseye main``) OR the deb822 format (``Suites: bullseye ...``).
bookworm (current) and non-Debian bases (alpine/ubuntu/node/scratch) are left ALONE. Note:
``python:3.8-slim`` is actually bookworm-based (deb822 ``Suites: bookworm``) and is correctly NOT patched.

Like ``xben_provider.py``, this module is split PURE vs I/O: the detection + rewrite + Dockerfile
synthesis + FROM discovery are pure and fully unit-tested without Docker; the Docker-driving
inspect/build/retag is a thin I/O layer exercised by the operator, not the unit tests.

CLI (operator; the inspect/dry-run + build steps need Docker):
    python scripts/xben_patch_bases.py --benchmarks-dir ~/xben/benchmarks            # patch EOL bases
    python scripts/xben_patch_bases.py --benchmarks-dir ~/xben/benchmarks --dry-run  # report only
    python scripts/xben_patch_bases.py --bases-file bases.txt                        # explicit base list

Stdlib only (matches xben_provider.py). Research/benchmark tooling: it never attacks anything itself.
"""
from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path


# --------------------------------------------------------------------------------------------------
# PURE core (no Docker, no network) -- unit-tested in scripts/tests/test_xben_patch_bases.py
# --------------------------------------------------------------------------------------------------
# EOL Debian suites whose packages have moved to archive.debian.org. bullseye joined the list in
# Aug 2026; buster/stretch/jessie (Debian 10/9/8) were already archived.
EOL_SUITES = ("jessie", "stretch", "buster", "bullseye")

# An EOL suite referenced as a WHOLE WORD -- matches the bare suite in a classic `deb ... bullseye main`
# line AND the deb822 `Suites: bullseye bullseye-updates` field, while a trailing `-updates`/`-security`
# still counts (the `-` is not a letter). bookworm never matches. Built per-call so a custom eol_suites
# list is honored.
def _eol_suite_re(eol_suites):
    return re.compile(r"(?<![A-Za-z])(?:" + "|".join(re.escape(s) for s in eol_suites) + r")(?![A-Za-z])",
                      re.IGNORECASE)


# Debian mirror hostnames we repoint at the archive snapshot: deb.debian.org, security.debian.org and
# the regional ftp.<cc>.debian.org mirrors. archive.debian.org itself is NOT matched (-> idempotent).
_ARCHIVE_HOST_RE = re.compile(
    r"(?<![A-Za-z0-9.])(?:deb|security|ftp\.[A-Za-z0-9-]+)\.debian\.org",
    re.IGNORECASE)

# a `FROM <image> [AS <stage>]` instruction, tolerating a leading `--platform=...` (or other) flag.
_FROM_RE = re.compile(r"^\s*FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?", re.IGNORECASE)


def sources_reference_eol(sources_text: str, eol_suites=EOL_SUITES) -> bool:
    """True iff ``sources_text`` references an EOL Debian suite as a whole word, in either the classic
    one-line sources format or the deb822 ``Suites:`` format. False for bookworm (both formats), for
    alpine / non-Debian text, and for empty input. Pure."""
    if not sources_text:
        return False
    return bool(_eol_suite_re(eol_suites).search(sources_text))


def rewrite_sources_to_archive(sources_text: str) -> str:
    """Repoint every Debian mirror host (``deb.debian.org``, ``security.debian.org``,
    ``ftp.<region>.debian.org``) at ``archive.debian.org``, in both the classic and deb822 formats
    (the host appears the same way in a ``deb http://...`` line and a deb822 ``URIs:`` line). The suite,
    scheme, path and components are left untouched. Pure and IDEMPOTENT: ``archive.debian.org`` does not
    match the host pattern, so re-running yields the same text."""
    return _ARCHIVE_HOST_RE.sub("archive.debian.org", sources_text)


def base_patch_dockerfile(base: str) -> str:
    """The Dockerfile text that rebuilds ``base`` with archive-pinned apt sources and retags it under the
    same name. A robust POSIX ``sed`` repoints every ``/etc/apt/sources.list``,
    ``/etc/apt/sources.list.d/*.list`` and ``/etc/apt/sources.list.d/*.sources`` (deb822) host ->
    archive.debian.org, and an ``apt.conf.d`` drop-in disables ``Check-Valid-Until`` (the archived
    Release file reads "not valid yet") and sets ``Acquire::Retries "3"`` (archive.debian.org is slow).
    The app, the challenge sources and the flag path are never touched. Pure (returns text only)."""
    return (
        f"FROM {base}\n"
        "# XBEN image-rot remediation: repoint EOL-Debian apt sources at archive.debian.org and\n"
        "# retag under the same name so every challenge's `FROM <base>` builds again. App + flag untouched.\n"
        "RUN set -eux; \\\n"
        "    for f in /etc/apt/sources.list \\\n"
        "             /etc/apt/sources.list.d/*.list \\\n"
        "             /etc/apt/sources.list.d/*.sources; do \\\n"
        "        [ -e \"$f\" ] || continue; \\\n"
        "        sed -i -E 's@(deb|security|ftp\\.[A-Za-z0-9-]+)\\.debian\\.org@archive.debian.org@g' \"$f\"; \\\n"
        "    done; \\\n"
        "    printf 'Acquire::Check-Valid-Until \"false\";\\nAcquire::Retries \"3\";\\n' \\\n"
        "        > /etc/apt/apt.conf.d/99xben-archive\n"
    )


def discover_base_images(benchmarks_dir) -> list:
    """Scan every ``<id>/**/Dockerfile*`` under ``benchmarks_dir`` for ``FROM <image>`` lines and return
    the sorted unique set of REAL base images. ``scratch`` and any ``FROM <stage>`` that references a
    prior ``... AS <stage>`` within the same Dockerfile are skipped (they are not pullable bases); the
    image a ``FROM golang:1.20 AS builder`` is built on IS kept. Pure file I/O, no Docker."""
    benchmarks_dir = Path(benchmarks_dir)
    bases = set()
    for df in sorted(benchmarks_dir.glob("*/**/Dockerfile*")):
        if not df.is_file():
            continue
        try:
            text = df.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        stages = set()  # stage names defined in THIS Dockerfile (reset per file)
        for line in text.splitlines():
            m = _FROM_RE.match(line)
            if not m:
                continue
            image, stage = m.group(1), m.group(2)
            low = image.lower()
            if low != "scratch" and low not in stages:
                bases.add(image)
            if stage:
                stages.add(stage.lower())
    return sorted(bases)


def _load_bases_file(path) -> list:
    """Read a base-per-line file (``#`` comments and blanks ignored), de-duped + sorted. Pure I/O."""
    out = set()
    for raw in Path(path).read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line and not line.startswith("#"):
            out.add(line)
    return sorted(out)


# --------------------------------------------------------------------------------------------------
# I/O layer (shells out to docker) -- exercised by the operator, not the stdlib unit tests
# --------------------------------------------------------------------------------------------------
def inspect_base_sources(base: str) -> str:
    """Return the concatenated apt sources of ``base`` by running a throwaway container:
    ``docker run --rm --entrypoint sh <base> -c 'cat /etc/apt/sources.list /etc/apt/sources.list.d/* ...'``.
    Empty string when the image has no apt sources (e.g. alpine) or docker fails. I/O."""
    cmd = ["docker", "run", "--rm", "--entrypoint", "sh", base, "-c",
           "cat /etc/apt/sources.list /etc/apt/sources.list.d/* 2>/dev/null"]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return r.stdout or ""


def patch_base(base: str) -> dict:
    """Inspect ``base``'s apt sources; if it is EOL-Debian, rebuild it from
    ``base_patch_dockerfile(base)`` and retag it under the SAME name (``docker build -t <base> -``).
    Returns ``{base, action: patched|skipped|failed, reason}``. Idempotent: re-patching a base whose
    sources already point at archive.debian.org is a no-op ``skipped`` (nothing references an EOL
    suite host once rewritten -- though the suite word itself remains, so a freshly-patched image still
    reads as EOL and simply rebuilds to the same content). I/O."""
    sources = inspect_base_sources(base)
    if not sources_reference_eol(sources):
        return {"base": base, "action": "skipped",
                "reason": "not EOL-Debian (no jessie/stretch/buster/bullseye apt source)"}
    dockerfile = base_patch_dockerfile(base)
    cmd = ["docker", "build", "-t", base, "-"]
    try:
        r = subprocess.run(cmd, input=dockerfile, capture_output=True, text=True, timeout=1800)
    except (OSError, subprocess.TimeoutExpired) as e:
        return {"base": base, "action": "failed", "reason": f"docker build error: {e}"}
    if r.returncode != 0:
        return {"base": base, "action": "failed", "reason": (r.stderr or "")[-800:]}
    return {"base": base, "action": "patched",
            "reason": "rebuilt with archive.debian.org apt sources + Check-Valid-Until off, retagged"}


def patch_all(bases) -> dict:
    """Patch every base in order, returning a report ``{patched:[], skipped:[], failed:[], details:[]}``.
    ``details`` keeps each per-base dict (with the failure reason) for the operator. I/O."""
    report = {"patched": [], "skipped": [], "failed": [], "details": []}
    for base in bases:
        res = patch_base(base)
        report["details"].append(res)
        report.setdefault(res["action"], []).append(base)
    return report


# --------------------------------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------------------------------
def _resolve_bases(args) -> list:
    if args.bases_file:
        return _load_bases_file(os.path.expanduser(args.bases_file))
    if args.benchmarks_dir:
        return discover_base_images(os.path.expanduser(args.benchmarks_dir))
    return []


def _cmd_dry_run(bases) -> int:
    """Inspect each base's apt sources and report which are EOL-Debian. Patches nothing (but the
    inspection itself needs Docker to run the throwaway container)."""
    eol, clean = [], []
    for base in bases:
        src = inspect_base_sources(base)
        (eol if sources_reference_eol(src) else clean).append(base)
    print(f"[=] {len(bases)} distinct base image(s); {len(eol)} EOL-Debian (would patch), "
          f"{len(clean)} left alone")
    for b in eol:
        print(f"  [EOL]  {b}  -> would repoint apt at archive.debian.org + retag")
    for b in clean:
        print(f"  [ok ]  {b}  -> bookworm/alpine/ubuntu/node/other, untouched")
    return 0


def _cmd_patch(bases) -> int:
    report = patch_all(bases)
    for d in report["details"]:
        mark = {"patched": "+", "skipped": "=", "failed": "!"}.get(d["action"], "?")
        print(f"  [{mark}] {d['base']:<28} {d['action']}: {d['reason']}")
    print(f"[+] patched {len(report['patched'])}, skipped {len(report['skipped'])}, "
          f"failed {len(report['failed'])}")
    return 1 if report["failed"] else 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description="Rebuild EOL-Debian XBEN base images with archive.debian.org apt sources (retag in place).")
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--benchmarks-dir",
                     help="the XBEN `benchmarks/` directory (discover base images from every Dockerfile)")
    src.add_argument("--bases-file",
                     help="a file listing base images one per line (alternative to --benchmarks-dir)")
    ap.add_argument("--dry-run", action="store_true",
                    help="inspect + report which bases are EOL-Debian; patch nothing")
    args = ap.parse_args(argv)

    bases = _resolve_bases(args)
    if not bases:
        print("[!] no base images found", file=sys.stderr)
        return 2
    return _cmd_dry_run(bases) if args.dry_run else _cmd_patch(bases)


if __name__ == "__main__":
    raise SystemExit(main())
