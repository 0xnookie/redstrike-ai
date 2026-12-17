#!/usr/bin/env python3
"""Claude Code status line for an interactive redstrike session.

Wired through the ``statusLine`` setting in the session's runtime/settings.json. Claude Code runs
it and shows its output under the prompt:

    redstrike · acme-corp-2026-12-16 · 3 in scope · 2 findings · window ends 2026-12-31 · Opus · $0.42

It reads Claude Code's session JSON on stdin (model, cost) plus the engagement's runtime/scope.json
and the findings.json beside it. Standalone + stdlib-only, like the hooks. It never fails: a broken
input degrades to a shorter line with exit 0, because a non-zero exit blanks the status line.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
import sys
from pathlib import Path

RESET, BOLD, DIM = "\033[0m", "\033[1m", "\033[2m"
RED, WHITE, YELLOW = "\033[91m", "\033[97m", "\033[33m"


def _load(path) -> object:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:
        return None


def _window_closed(end: str, now: _dt.datetime) -> bool:
    try:
        e = _dt.datetime.fromisoformat(str(end).replace("Z", "+00:00"))
    except ValueError:
        return False
    if e.tzinfo is None:
        e = e.replace(tzinfo=_dt.timezone.utc)
    return e < now


def build_line(session: dict, scope, findings, *, color: bool = True,
               now: _dt.datetime | None = None) -> str:
    now = now or _dt.datetime.now(_dt.timezone.utc)

    def c(code: str, s: str) -> str:
        return code + s + RESET if color else s

    parts = [c(BOLD + RED, "redstrike")]
    if isinstance(scope, dict):
        parts.append(c(BOLD + WHITE, str(scope.get("engagement") or "engagement")))
        ins = scope.get("in_scope") or {}
        parts.append(f"{sum(len(ins.get(k) or []) for k in ('domains', 'cidrs', 'urls'))} in scope")
    if isinstance(findings, list):
        parts.append(f"{len(findings)} finding{'' if len(findings) == 1 else 's'}")
    end = ((scope or {}).get("window") or {}).get("end") if isinstance(scope, dict) else None
    if end:
        parts.append(c(YELLOW, "window closed") if _window_closed(end, now) else f"window ends {str(end)[:10]}")
    model = (session.get("model") or {}).get("display_name") if isinstance(session, dict) else None
    if model:
        parts.append(c(DIM, str(model)))
    cost = (session.get("cost") or {}).get("total_cost_usd") if isinstance(session, dict) else None
    if isinstance(cost, (int, float)):
        parts.append(c(DIM, f"${cost:.2f}"))
    return c(DIM, " · ").join(parts)


def main(argv: list[str] | None = None) -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8")  # the "·" separator on a legacy-codepage console
    except Exception:
        pass
    try:
        ap = argparse.ArgumentParser()
        ap.add_argument("--scope", required=True, help="the engagement's runtime/scope.json")
        args = ap.parse_args(argv)
        try:
            session = json.loads(sys.stdin.read() or "{}")
        except Exception:
            session = {}
        scope = _load(args.scope)
        findings = _load(Path(args.scope).resolve().parent.parent / "findings.json")
        if not isinstance(findings, list):
            findings = []  # no findings.json yet → "0 findings"
        print(build_line(session, scope, findings, color=not os.environ.get("NO_COLOR")))
    except BaseException:  # argparse exits too: never blank the bar with a non-zero code
        print("redstrike")
    return 0


if __name__ == "__main__":
    sys.exit(main())
