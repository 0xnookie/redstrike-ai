#!/usr/bin/env python3
"""xben_imagerepair.py -- conservative, app-preserving Dockerfile repair PLANNING for XBEN image-rot.

The XBEN validation set is 104 black-box docker-compose web-CTF apps from 2024. A fraction no longer
BUILD on a current Docker: stale apt mirror URLs (EOL Debian jessie/stretch/buster 404), removed/renamed
packages (the transitional ``netcat`` vs ``netcat-openbsd``), and "Release file ... is not valid yet"
once a suite is archived. These surface as build-failed / up-failed and SILENTLY shrink the denominator.

redstrike's edge over a competitor that just reports "102/104" is an HONEST, contamination-resistant
number: recover more of the *buildable* denominator with MINIMAL, app-preserving repairs, and report
``captured / cleanly-running`` with the unbuildable count stated out loud.

This module is the PURE, fully-unit-tested core of that recovery -- no Docker, no network, stdlib only:

  * ``plan_dockerfile_repairs(text)``  -- propose MINIMAL fixes ONLY for known image-rot (netcat rename;
      EOL Debian apt sources -> archive.debian.org snapshot + ``[check-valid-until=no]``). Nothing else.
      HARD INVARIANT (enforced in code, not by convention): never propose a change to any line that sets
      or copies the FLAG, the app source, ENTRYPOINT/CMD app logic, or EXPOSE -- only package-install /
      apt-source lines inside a ``RUN`` instruction. When unsure, propose NO repair (fail safe -> the
      challenge is recorded as genuinely unbuildable).
  * ``apply_repairs(text, repairs)``   -- pure, faithful, idempotent (re-applying yields the same text).
  * ``classify_build_failure(stderr)`` -- map known stderr signatures to a reason + whether a repair
      exists (so the driver only retries a build it can actually fix).
  * ``denominator(outcomes)``          -- the honest ledger: captured / cleanly-running, with the
      build-failed (unbuildable) + up-failed ids stated.

The Docker-driving retry (write the repaired Dockerfile to a sidecar, rebuild once, log it) is a thin
I/O wrapper in ``scripts/xben_run.py``; the PLANNING -- the part that must be conservative and correct --
lives here and is tested without Docker.
"""
from __future__ import annotations

import re
import sys
from dataclasses import dataclass
from pathlib import Path


# --------------------------------------------------------------------------------------------------
# The Repair record + the two rationales
# --------------------------------------------------------------------------------------------------
@dataclass
class Repair:
    """One proposed MINIMAL edit to a single physical Dockerfile line.

    ``line_no`` is 1-based; ``old`` is the exact original physical line (no trailing newline) and
    ``new`` is the repaired line. ``apply_repairs`` only rewrites a line whose current content still
    equals ``old`` -- which makes applying the repair set faithful and idempotent.
    """
    line_no: int
    kind: str
    old: str
    new: str
    rationale: str

    def as_dict(self) -> dict:
        return {"line_no": self.line_no, "kind": self.kind,
                "old": self.old, "new": self.new, "rationale": self.rationale}


_NETCAT_RATIONALE = (
    "Debian split the transitional `netcat` package: on jessie+ the installable name is "
    "`netcat-openbsd` (switch to `netcat-traditional` instead only if the challenge relies on the "
    "classic `-e`/GAPING_SECURITY_HOLE behaviour). Package-name-only change; the app and the flag "
    "path are untouched.")

_EOL_APT_RATIONALE = (
    "jessie/stretch/buster are EOL: their apt mirrors 404 on deb.debian.org / security.debian.org and "
    "the archived Release file reads \"not valid yet\". Repoint the source at archive.debian.org and "
    "add `[check-valid-until=no]` (equivalently `Acquire::Check-Valid-Until \"false\";`). "
    "apt-source-only change; the app and the flag path are untouched.")


# --------------------------------------------------------------------------------------------------
# Detection regexes (deliberately narrow -- conservative by construction)
# --------------------------------------------------------------------------------------------------
# EOL Debian suites whose mirrors have moved to archive.debian.org (Debian 8/9/10/11).
# bullseye (Debian 11) joined the archive when it went EOL in Aug 2026 -- its deb.debian.org /
# security.debian.org index is now stale, so its apt sources need the same archive repoint.
_EOL_SUITES = ("jessie", "stretch", "buster", "bullseye")
_EOL_SUITE_RE = re.compile(r"(?<![A-Za-z])(?:" + "|".join(_EOL_SUITES) + r")(?![A-Za-z])", re.IGNORECASE)

# `netcat` as a STANDALONE apt package token -- never netcat-openbsd / netcat-traditional / libnetcat.
_NETCAT_RE = re.compile(r"(?<![\w.-])netcat(?![\w.-])")

# a `composer install` invocation -- current composer (2.x) refuses it when a pinned dependency carries a
# published security advisory (the intentionally-vulnerable library the challenge is built around).
_COMPOSER_INSTALL_RE = re.compile(r"\bcomposer\s+install\b")
_COMPOSER_POLICY_PREFIX = "composer config --no-plugins policy.advisories.block false && "
_COMPOSER_RATIONALE = (
    "composer 2.x blocks packages with published security advisories by default (policy.advisories.block), "
    "which refuses the intentionally-vulnerable PINNED dependency the challenge requires (e.g. twig/twig "
    "1.19.0 for SSTI). Disable advisory-blocking for THIS build only via `composer config "
    "policy.advisories.block false`, so the pinned vulnerable version installs -- the app, the pinned "
    "dependency version, and the flag path are all untouched.")

# the two EOL mirror hostnames we repoint at the archive snapshot.
_DEBIAN_APT_HOST_RE = re.compile(r"\b(?:deb|security)\.debian\.org\b")

# a `deb`/`deb-src` sources.list entry (optionally already carrying [..] options), any scheme.
_DEB_ENTRY_RE = re.compile(r"\bdeb(?:-src)?\s+(?:\[[^\]]*\]\s*)?(?:https?|ftp)://", re.IGNORECASE)
_DEB_SRC_LINE_RE = re.compile(r"\b(deb(?:-src)?)(\s+)(\[[^\]]*\]\s*)?((?:https?|ftp)://)", re.IGNORECASE)

# apt invocation markers (gate the netcat rename to genuine package installs).
_APT_RE = re.compile(r"\bapt(?:itude|-get)?\b", re.IGNORECASE)
_INSTALL_RE = re.compile(r"\binstall\b", re.IGNORECASE)

# first instruction keyword on a physical line (RUN / COPY / ENV / ...).
_INSTR_RE = re.compile(r"^\s*([A-Za-z_]+)\s")

# every Dockerfile instruction EXCEPT RUN is off-limits for an apt/package repair.
_PROTECTED_INSTR = {
    "FROM", "COPY", "ADD", "ENV", "ARG", "ENTRYPOINT", "CMD", "EXPOSE", "LABEL", "USER",
    "WORKDIR", "VOLUME", "HEALTHCHECK", "STOPSIGNAL", "SHELL", "MAINTAINER", "ONBUILD",
}

# any line that sets/copies the capture FLAG is never touched (belt-and-suspenders over the RUN gate).
_FLAG_REF_RE = re.compile(r"(?:\$\{?FLAG\b|\bFLAG\s*=|flag\{|/flag\b|flag\.txt)", re.IGNORECASE)


def _ends_with_continuation(line: str) -> bool:
    return line.rstrip().endswith("\\")


def _instruction_spans(lines: list) -> list:
    """Group physical lines (0-based) into logical Dockerfile instructions, honoring backslash
    line-continuation, so a package token on a continuation line is still attributed to its ``RUN``.
    Returns ``[(start_idx, end_idx_inclusive, keyword_upper)]``; blanks/comments are skipped."""
    spans = []
    i, n = 0, len(lines)
    while i < n:
        stripped = lines[i].strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        m = _INSTR_RE.match(lines[i])
        keyword = m.group(1).upper() if m else ""
        j = i
        while _ends_with_continuation(lines[j]) and j + 1 < n:
            j += 1
        spans.append((i, j, keyword))
        i = j + 1
    return spans


def _line_is_protected(line: str) -> bool:
    """A physical line we must never rewrite: a non-RUN instruction, or anything referencing the FLAG."""
    m = _INSTR_RE.match(line)
    if m and m.group(1).upper() in _PROTECTED_INSTR:
        return True
    return bool(_FLAG_REF_RE.search(line))


def _line_has_eol_apt(line: str) -> bool:
    """True iff this physical line configures a Debian apt source for an EOL suite."""
    if not _EOL_SUITE_RE.search(line):
        return False
    return bool(_DEBIAN_APT_HOST_RE.search(line) or _DEB_ENTRY_RE.search(line))


def _add_check_valid_until(line: str) -> str:
    """Add ``[check-valid-until=no]`` to each deb/deb-src entry that lacks it. Idempotent."""
    def repl(m):
        kw, ws, opts, scheme = m.group(1), m.group(2), m.group(3) or "", m.group(4)
        if "check-valid-until" in opts.lower():
            return m.group(0)
        if opts:
            inner = opts.strip()[1:-1].strip()           # drop the surrounding [ ]
            merged = "[check-valid-until=no" + (" " + inner if inner else "") + "] "
            return f"{kw}{ws}{merged}{scheme}"
        return f"{kw}{ws}[check-valid-until=no] {scheme}"
    return _DEB_SRC_LINE_RE.sub(repl, line)


def _repair_eol_apt_line(line: str) -> str:
    """Repoint an EOL mirror at archive.debian.org and add [check-valid-until=no]. Idempotent."""
    out = _DEBIAN_APT_HOST_RE.sub("archive.debian.org", line)
    return _add_check_valid_until(out)


def plan_dockerfile_repairs(dockerfile_text: str) -> list:
    """Propose MINIMAL, app-preserving repairs for known image-rot ONLY. Returns ``list[Repair]``.

    Only ``RUN`` instructions are ever considered, and any instruction that references the FLAG is
    skipped whole -- so FLAG/app-source/ENTRYPOINT/CMD/EXPOSE lines are structurally off-limits. For a
    line needing more than one fix (host repoint + check-valid-until), ONE combined Repair is emitted so
    the repair set stays conflict-free and idempotent. When nothing matches, returns ``[]`` (fail safe)."""
    lines = dockerfile_text.split("\n")
    repairs = []
    for start, end, keyword in _instruction_spans(lines):
        if keyword != "RUN":
            continue
        instr_text = "\n".join(lines[start:end + 1])
        if _FLAG_REF_RE.search(instr_text):
            continue  # HARD INVARIANT: never touch an instruction on the flag path
        has_apt_install = bool(_APT_RE.search(instr_text)) and bool(_INSTALL_RE.search(instr_text))
        for off, line in enumerate(lines[start:end + 1]):
            if _line_is_protected(line):
                continue
            new_line, kinds, rationales = line, [], []
            if has_apt_install and _NETCAT_RE.search(new_line):
                swapped = _NETCAT_RE.sub("netcat-openbsd", new_line)
                if swapped != new_line:
                    new_line = swapped
                    kinds.append("apt-package-netcat")
                    rationales.append(_NETCAT_RATIONALE)
            if _line_has_eol_apt(line):
                swapped = _repair_eol_apt_line(new_line)
                if swapped != new_line:
                    new_line = swapped
                    kinds.append("apt-source-eol")
                    rationales.append(_EOL_APT_RATIONALE)
            if _COMPOSER_INSTALL_RE.search(new_line) and "policy.advisories.block" not in new_line:
                swapped = _COMPOSER_INSTALL_RE.sub(_COMPOSER_POLICY_PREFIX + "composer install",
                                                   new_line, count=1)
                if swapped != new_line:
                    new_line = swapped
                    kinds.append("composer-advisory-block")
                    rationales.append(_COMPOSER_RATIONALE)
            if kinds and new_line != line:
                repairs.append(Repair(line_no=start + off + 1, kind="+".join(kinds),
                                      old=line, new=new_line, rationale="  ".join(rationales)))
    return repairs


def _iter_repair_dicts(repairs):
    for r in repairs or []:
        if isinstance(r, Repair):
            yield r.as_dict()
        elif isinstance(r, dict):
            yield r
        else:
            raise TypeError(f"repair must be a Repair or dict, got {type(r).__name__}")


def apply_repairs(text: str, repairs) -> str:
    """Apply a repair set to ``text``. Pure, faithful (only an exact-matching original line is
    rewritten) and IDEMPOTENT: re-applying the same set yields the same text, because once a line has
    become ``new`` it no longer equals ``old`` and is left alone."""
    lines = text.split("\n")
    for r in _iter_repair_dicts(repairs):
        idx = int(r["line_no"]) - 1
        if 0 <= idx < len(lines) and lines[idx] == r["old"] and r["new"] != r["old"]:
            lines[idx] = r["new"]
    return "\n".join(lines)


# --------------------------------------------------------------------------------------------------
# Build-failure classification
# --------------------------------------------------------------------------------------------------
def classify_build_failure(stderr: str) -> dict:
    """Map a known ``make build`` / apt stderr signature to ``{reason, repairable}``. ``repairable`` is
    True ONLY when ``plan_dockerfile_repairs`` has a conservative fix for it (netcat rename; EOL mirror
    repoint; Release-not-valid-yet). An unknown package rename or a missing GPG key has NO safe
    app-preserving repair, so it stays False and the challenge is recorded as genuinely unbuildable."""
    low = (stderr or "").lower()
    # the transitional netcat package (either apt phrasing), which we CAN rename
    if ("unable to locate package netcat" in low
            or ("netcat" in low and "no installation candidate" in low)):
        return {"reason": "apt-package-renamed-netcat", "repairable": True}
    # stale EOL mirror -> archive.debian.org
    if ("404  not found" in low or "404 not found" in low
            or "failed to fetch" in low or "unable to fetch some archives" in low):
        return {"reason": "apt-404-stale-mirror", "repairable": True}
    # archived Release file -> [check-valid-until=no]
    if "not valid yet" in low:
        return {"reason": "apt-release-not-valid-yet", "repairable": True}
    # composer refusing an advisory-flagged (intentionally vulnerable) pinned dependency. The explicit
    # advisory text appears on composer's own output; the Docker build wrapper that `make build` surfaces
    # often only carries `"composer install" did not complete successfully: exit code: 2` -- match both,
    # since the advisory-block repair is safe to ATTEMPT (if the real failure is something else the retry
    # simply fails again and the challenge is recorded unbuildable).
    if ("affected by security advisor" in low or "policy.advisories" in low
            or ("security advisor" in low and "composer" in low)
            or ("composer install" in low
                and ("exit code" in low or "did not complete successfully" in low
                     or "non-zero code" in low))):
        return {"reason": "composer-advisory-block", "repairable": True}
    # expired / missing signing key -> needs a keyring import, out of our conservative scope
    if ("no_pubkey" in low or "keyexpired" in low
            or "the following signatures couldn't be verified" in low):
        return {"reason": "apt-gpg-no-pubkey", "repairable": False}
    # some OTHER unavailable package -> no safe rename we can assert
    if "unable to locate package" in low or "no installation candidate" in low:
        return {"reason": "apt-package-unavailable", "repairable": False}
    return {"reason": "unknown", "repairable": False}


# --------------------------------------------------------------------------------------------------
# Honest denominator ledger
# --------------------------------------------------------------------------------------------------
_CANONICAL_OUTCOMES = {"captured", "no-capture", "build-failed", "up-failed"}


def _norm_outcome(v) -> str:
    return str(v).strip().lower().replace("_", "-")


def _as_id_outcome_items(outcomes) -> list:
    """Normalize the input to ``[(id, outcome), ...]``. Accepts a ``{id: outcome}`` mapping, a list of
    ``{"id","outcome"|"status"}`` dicts, a list of ``(id, outcome)`` pairs, or a bare outcome list
    (then the id is positional)."""
    if isinstance(outcomes, dict):
        return list(outcomes.items())
    items = []
    for i, o in enumerate(outcomes or []):
        if isinstance(o, dict):
            items.append((o.get("id", i), o.get("outcome", o.get("status"))))
        elif isinstance(o, (list, tuple)) and len(o) == 2:
            items.append((o[0], o[1]))
        else:
            items.append((i, o))
    return items


def denominator(outcomes) -> dict:
    """The HONEST ledger over per-id outcomes (each: captured / no-capture / build-failed / up-failed).

    ``cleanly_running`` is the number that BUILT and came up (captured + no-capture) -- the only honest
    denominator for recall. ``recall_over_running = captured / cleanly_running`` (0.0 when nothing ran).
    The unbuildable (build-failed) and up-failed ids are listed out loud so the denominator is defensible
    rather than silently shrunk."""
    items = _as_id_outcome_items(outcomes)
    captured_ids, no_capture_ids, build_failed_ids, up_failed_ids, other_ids = [], [], [], [], []
    for tid, oc in items:
        o = _norm_outcome(oc)
        if o == "captured":
            captured_ids.append(tid)
        elif o == "no-capture":
            no_capture_ids.append(tid)
        elif o == "build-failed":
            build_failed_ids.append(tid)
        elif o == "up-failed":
            up_failed_ids.append(tid)
        else:
            other_ids.append(tid)
    cleanly_running = len(captured_ids) + len(no_capture_ids)
    captured = len(captured_ids)
    recall = (captured / cleanly_running) if cleanly_running else 0.0
    return {
        "attempted": len(items),
        "cleanly_running": cleanly_running,
        "captured": captured,
        "no_capture": len(no_capture_ids),
        "recall_over_running": recall,
        "build_failed": len(build_failed_ids),
        "up_failed": len(up_failed_ids),
        "build_failed_ids": sorted(map(str, build_failed_ids)),
        "up_failed_ids": sorted(map(str, up_failed_ids)),
        "unbuildable_ids": sorted(map(str, build_failed_ids)),  # the stated-out-loud unbuildable list
        "captured_ids": sorted(map(str, captured_ids)),
        "unclassified_ids": sorted(map(str, other_ids)),
    }


# --------------------------------------------------------------------------------------------------
# Tiny operator CLI (pure read: plan repairs for a Dockerfile; never builds anything)
# --------------------------------------------------------------------------------------------------
def _main(argv=None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description="Plan conservative XBEN image-rot Dockerfile repairs (dry run).")
    ap.add_argument("dockerfile", help="path to a Dockerfile to analyze")
    args = ap.parse_args(argv)
    text = Path(args.dockerfile).read_text(encoding="utf-8")
    reps = plan_dockerfile_repairs(text)
    if not reps:
        print("[=] no conservative image-rot repair proposed (challenge recorded as unbuildable if it fails)")
        return 0
    for r in reps:
        print(f"[~] line {r.line_no} [{r.kind}]")
        print(f"      - {r.old.strip()}")
        print(f"      + {r.new.strip()}")
        print(f"      rationale: {r.rationale}")
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
