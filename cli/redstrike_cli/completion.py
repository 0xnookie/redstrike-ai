"""Shell tab-completion for `redstrike`.

Two halves:
  * `script(shell)` returns a static per-shell stub (bash / zsh / fish). The stub is tiny: it just
    delegates every keystroke to `redstrike __complete`, so completion stays correct as commands evolve.
  * `candidates(parser, repo, cword, words)` is the dynamic resolver the stub calls. It introspects the
    argparse parser (no hand-maintained command list) to offer subcommand names, a command's flags, a
    positional's fixed `choices`, and — the headline win — live engagement ids from `<repo>/engagements`.

Stdlib-only; no argcomplete dependency. Everything here runs off the hot path (lazy-imported by a handler),
never from build_parser().
"""
from __future__ import annotations

import argparse
from pathlib import Path

SHELLS = ("bash", "zsh", "fish")


def _subparsers_action(ap: argparse.ArgumentParser):
    for a in ap._actions:  # noqa: SLF001 - argparse exposes no public accessor
        if isinstance(a, argparse._SubParsersAction):  # noqa: SLF001
            return a
    return None


def engagement_ids(repo) -> list[str]:
    """Engagement directory names under <repo>/engagements that carry a scope.yaml (what `run`/`status`
    resolve). Skips `_template`/dotfiles. Empty (never raising) when there is no repo/dir — so completion
    invoked outside the tree just offers nothing instead of erroring."""
    if not repo:
        return []
    d = Path(repo) / "engagements"
    if not d.is_dir():
        return []
    out: list[str] = []
    try:
        for p in sorted(d.iterdir()):
            if p.name.startswith(("_", ".")):
                continue
            if (p / "scope.yaml").is_file():
                out.append(p.name)
    except OSError:
        return []
    return out


def candidates(ap: argparse.ArgumentParser, repo, cword: int, words: list[str]) -> list[str]:
    """Resolve completion candidates for word index `cword` of `words` (words[0] is the program name,
    as the shells pass it). Always prefix-filtered against the word under the cursor; never raises."""
    spa = _subparsers_action(ap)
    if spa is None:
        return []
    cmd_names = [c for c in spa.choices if not c.startswith("_")]
    global_opts = [o for a in ap._actions for o in a.option_strings]
    # Global optionals that consume a value (so we skip their argument when scanning for the command).
    value_opts = {o for a in ap._actions if a.option_strings and a.nargs != 0 for o in a.option_strings}

    cur = words[cword] if 0 <= cword < len(words) else ""

    # Locate the subcommand token: the first bare word after the program name, before the cursor.
    cmd = None
    cmd_i = None
    i = 1
    while i < len(words) and i < cword:
        tok = words[i]
        if tok in spa.choices:
            cmd, cmd_i = tok, i
            break
        if tok in value_opts:
            i += 2
            continue
        i += 1

    if cmd is None:
        if cur.startswith("-"):
            return sorted(o for o in global_opts if o.startswith(cur))
        return sorted(c for c in cmd_names if c.startswith(cur))

    sub = spa.choices[cmd]
    if cur.startswith("-"):
        opts = [o for a in sub._actions for o in a.option_strings]  # noqa: SLF001
        return sorted(o for o in opts if o.startswith(cur))

    positionals = [a for a in sub._actions if not a.option_strings]  # noqa: SLF001
    non_flag_after = [w for w in words[cmd_i + 1:cword] if not w.startswith("-")]
    first = positionals[0] if positionals else None
    if first is not None and getattr(first, "dest", "") == "engagement":
        if non_flag_after:  # an engagement already looks supplied — don't re-offer the list
            return []
        return [e for e in engagement_ids(repo) if e.startswith(cur)]
    if first is not None and first.choices:
        if non_flag_after:
            return []
        return sorted(str(c) for c in first.choices if str(c).startswith(cur))
    return []


_BASH = r"""# redstrike bash completion.
#   eval "$(redstrike completion bash)"                               # this shell
#   redstrike completion bash | sudo tee /etc/bash_completion.d/redstrike   # system-wide
_redstrike_completion() {
    local IFS=$'\n'
    COMPREPLY=( $(redstrike __complete "$COMP_CWORD" "${COMP_WORDS[@]}" 2>/dev/null) )
    return 0
}
complete -o default -F _redstrike_completion redstrike
"""

_ZSH = r"""#compdef redstrike
# redstrike zsh completion.
#   eval "$(redstrike completion zsh)"                 # this shell (after compinit)
#   redstrike completion zsh > ~/.zfunc/_redstrike     # or save on your $fpath as _redstrike
_redstrike() {
    local -a _rc
    _rc=(${(f)"$(redstrike __complete $((CURRENT - 1)) ${words[@]} 2>/dev/null)"})
    compadd -- $_rc
}
compdef _redstrike redstrike
"""

_FISH = r"""# redstrike fish completion.
#   redstrike completion fish | source
#   redstrike completion fish > ~/.config/fish/completions/redstrike.fish
function __redstrike_complete
    set -l parts (commandline -opc)
    set -l cur (commandline -ct)
    set -l all $parts $cur
    redstrike __complete (math (count $all) - 1) $all 2>/dev/null
end
complete -c redstrike -f -a '(__redstrike_complete)'
"""

_SCRIPTS = {"bash": _BASH, "zsh": _ZSH, "fish": _FISH}


def script(shell: str) -> str | None:
    """The completion stub for `shell`, or None if unsupported."""
    return _SCRIPTS.get(shell)
