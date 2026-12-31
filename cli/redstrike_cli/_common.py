"""Shared launcher infrastructure for the redstrike CLI: the lazy-import proxy (so a
trivial command never pulls the heavy, command-specific submodules) + the small
cross-command helpers. Lives at the package root so `_LazyModule`'s relative import
anchor (`__package__` == "redstrike_cli") resolves the deferred submodules correctly.
"""
from __future__ import annotations

import os
import re
import shlex
import shutil
import sys
from pathlib import Path

from . import preflight, ui


class _LazyModule:
    """A stand-in for a submodule that imports it on first attribute access and caches it, so every
    `alias.attr` call site works unchanged while the import itself is deferred off the hot path.
    Never reference one of these from build_parser() or at module scope — that defeats the deferral."""
    __slots__ = ("_modname", "_mod")

    def __init__(self, modname: str) -> None:
        self._modname = modname
        self._mod = None

    def __getattr__(self, attr):
        mod = self._mod
        if mod is None:
            import importlib
            mod = importlib.import_module(self._modname, __package__)
            self._mod = mod
        return getattr(mod, attr)


runloop = _LazyModule(".runloop")


launch = _LazyModule(".launch")


curlparse = _LazyModule(".curlparse")


session_sources = _LazyModule(".session_sources")


diagnostics = _LazyModule(".diagnostics")


engagement = _LazyModule(".engagement")


reasoning_trace = _LazyModule(".reasoning_trace")


source_audit = _LazyModule(".source_audit")


containment = _LazyModule(".containment")


browserbackendmod = _LazyModule(".browser_backend")


approvalsmod = _LazyModule(".approvals")


fleetmod = _LazyModule(".fleet")


homemod = _LazyModule(".home")


enginesmod = _LazyModule(".engines")


loginmod = _LazyModule(".login_replay")


retestmod = _LazyModule(".retest")


nlscopemod = _LazyModule(".nl_scope")


notifiermod = _LazyModule(".notifier")


settingsmod = _LazyModule(".settings")


completionmod = _LazyModule(".completion")


_DEFAULT_REPO_URL = "https://github.com/0xnookie/redstrike-ai"


def _operator() -> str:
    return os.environ.get("USER") or os.environ.get("USERNAME") or "unknown"


def _force_utf8() -> None:
    """Emit UTF-8 regardless of console codepage (prevents Windows mojibake/crashes)."""
    for s in (sys.stdout, sys.stderr):
        try:
            s.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        except Exception:
            pass


def _ask(prompt: str) -> str:
    try:
        return input(prompt).strip()
    except EOFError:
        return ""


def resolve_engagement(repo: Path, arg: str) -> Path | None:
    p = Path(arg)
    if p.is_dir():
        return p.resolve()
    cand = repo / "engagements" / arg
    if cand.is_dir():
        return cand.resolve()
    return None


def _load_repo_script(repo: Path, rel: str, name: str):
    """Load a stdlib repo script by path (installed CLI does not ship scripts/ as a package)."""
    import importlib.util
    p = repo / rel
    if not p.is_file():
        return None
    spec = importlib.util.spec_from_file_location(name, p)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _split_classes(raw_list) -> list[str]:
    """Flatten repeated/comma-joined class tokens into a clean, de-duped, order-preserving list."""
    out: list[str] = []
    seen: set[str] = set()
    for item in raw_list or []:
        for tok in str(item).replace(",", " ").split():
            t = tok.strip().lower()
            if t and t not in seen:
                seen.add(t)
                out.append(t)
    return out


_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")


def _parse_id_header_flag(raw: str):
    """Parse a ``Name: Value`` identifier header; returns ``(name, value)`` or None when malformed
    (no colon, empty/non-token name, empty value, or any control byte — a header-injection guard).
    Mirrors scripts/rs_http.parse_id_header so the flag and the wire agree on what is valid."""
    name, sep, value = str(raw).partition(":")
    if not sep:
        return None
    name, value = name.strip(), value.strip()
    if not name or not value or not _HEADER_NAME_RE.match(name):
        return None
    if any(ord(c) < 0x20 or ord(c) == 0x7f for c in value):
        return None
    return name, value


def _build_kali_image(repo: Path) -> int:
    """`docker compose build` the hardened Kali image (redstrike-ai:latest). Returns the build's exit
    code (127 if docker/compose file is unavailable). This is a heavy, local operation — callers get the
    operator's consent (an explicit `container build`, or a y/N prompt on the auto-route) before calling."""
    compose = repo / "docker" / "docker-compose.yml"
    if not compose.is_file():
        print(ui.err(f"docker-compose.yml not found at {compose}"))
        return 2
    if not shutil.which("docker"):
        print(ui.err("docker not found on PATH — install Docker Desktop first."))
        return 127
    cmd = ["docker", "compose", "-f", str(compose), "build"]
    print(ui.info("building the hardened Kali image (redstrike-ai:latest) — first build takes minutes "
                  "(a few GB; the default --core tool roster)."))
    print("  " + shlex.join(cmd))
    return preflight.exec_live(cmd, cwd=str(repo))
