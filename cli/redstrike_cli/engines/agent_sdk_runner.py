#!/usr/bin/env python3
"""Agent SDK adapter runner -- FAIL-CLOSED stub (P1.4).

The Agent SDK engine adapter's safety model requires every tool call to pass through the
in-process ``ScopeInterceptor`` (``redstrike_cli.engines.agent_sdk.gate_tool_call``). This build
ships and tests that interceptor, but does NOT wire the upstream ``claude-agent-sdk`` tool loop
(optional dependency) and therefore must never run an ungated model loop. If invoked, this
runner verifies the scope record and fails closed with a clear nonzero exit code. Once the SDK
loop is wired through ``ScopeInterceptor`` and its parity tests pass, implement the loop here and
flip ``AgentSDKEngine.supports_tool_gating`` to True.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .agent_sdk import ScopeInterceptor


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(add_help=False)
    ap.add_argument("--scope", required=True)
    ap.add_argument("--roe", default="")
    ap.add_argument("--config", default="")
    ap.add_argument("--engagement", default="")
    ap.add_argument("--mode", default="interactive")
    ap.add_argument("--max-turns", type=int, default=200)
    ap.add_argument("--max-budget", type=float, default=20.0)
    ap.add_argument("--model", default=None)
    ap.add_argument("--prompt", default="")
    ap.add_argument("--resume", action="store_true")
    args, _ = ap.parse_known_args(argv)

    if not Path(args.scope).is_file():
        print("agent-sdk runner: scope record missing -- failing closed.", file=sys.stderr)
        return 2
    verdict = ScopeInterceptor(args.scope, defer=(args.mode == "autonomous")).evaluate(
        "UnregisteredTool", {})
    if verdict.get("decision") != "deny":
        print("agent-sdk runner: scope interceptor self-check failed -- failing closed.",
              file=sys.stderr)
        return 2
    print(
        "agent-sdk runner: FAIL-CLOSED -- the in-process ScopeInterceptor is implemented, but the "
        "claude-agent-sdk tool loop is not wired in this build. No model loop was started. Use "
        "`--engine claude-code` or `--engine opencode` for a gated run, or a lab caller may use "
        "the adapter's fail-closed artifacts for integration work.",
        file=sys.stderr,
    )
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
