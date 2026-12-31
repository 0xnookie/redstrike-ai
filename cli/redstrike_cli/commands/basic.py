"""Small stateless commands: verify, status, and shell-completion script emission."""
from __future__ import annotations

import sys
from pathlib import Path

from .. import ui, gate
from .._common import (
    completionmod,
    resolve_engagement,
)


def cmd_verify(args, repo: Path) -> int:
    eng_dir = resolve_engagement(repo, args.engagement)
    if not eng_dir:
        print(ui.err(f"engagement '{args.engagement}' not found"))
        return 1
    return gate.verify(repo, eng_dir, skill=args.skill, as_json=args.json)


def cmd_status(args, repo: Path) -> int:
    eng_dir = resolve_engagement(repo, args.engagement)
    if not eng_dir:
        print(ui.err(f"engagement '{args.engagement}' not found"))
        return 1
    return gate.status(repo, eng_dir, as_json=args.as_json)


def cmd_completion(args, repo: Path | None) -> int:
    body = completionmod.script(args.shell)
    if body is None:
        print(ui.err(f"unsupported shell '{args.shell}' — choose one of: "
                     + ", ".join(completionmod.SHELLS)))
        return 2
    sys.stdout.write(body)
    return 0
