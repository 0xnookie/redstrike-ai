"""Approval store for autonomous deferrals.

Both files live in the engagement's `runtime/` (launcher-owned; the agent is denied
writing there by the scope gate + settings deny rules):
  approvals.json          = {"approved": [<fingerprint>, ...]}   — the hook reads this
  approvals_pending.json  = [{fingerprint, tool_name, summary, deferred_at}, ...]

A deferral the hook raised lands in pending; `redstrike approve` moves chosen ones into
approvals; on `--resume` the hook sees the fingerprint and lets that exact call run.
"""
from __future__ import annotations

import datetime as _dt
import json
import re
from pathlib import Path

from .hooks.scope_gate import fingerprint  # identical to the hook's — must match


# --- obfuscation annotator (HITL safety add — WARNING ONLY) -------------------
# A deferred command is shown to the operator truncated (~140 chars). A command wrapped in
# base64 / `bash -c '…'` / `curl … | sh` / hex escapes / nested encodings can authorize
# something the operator never actually read on a rubber-stamp approve. `annotate_risk` is a
# PURE, read-only tagger: it NEVER decodes to act, NEVER decides, NEVER blocks or approves —
# it only names the obfuscation SHAPES it sees so the display can warn "DECODE before
# approving". It cannot weaken any gate; the operator still decides. False positives on benign
# long tokens are acceptable (warn, don't block).

# Long base64/opaque-token run — mirrors the redaction pattern in notifier.py (copied minimally
# so this lane stays self-contained and does not depend on a private module-internal list).
_B64_BLOB_RE = re.compile(r"[A-Za-z0-9+/=_-]{40,}")
# An explicit base64 decode invocation (short blobs the length rule above would miss).
_B64_DECODE_RE = re.compile(r"(?i)\bbase64\b[^|;&\n]*\s-(?:-decode\b|[A-Za-z]*[dD])")
# `| sh` / `| bash` / `curl … | sh` — piping into a shell/interpreter.
_PIPE_TO_SHELL_RE = re.compile(r"\|\s*(?:sudo\s+)?(?:\S*/)?(?:ba|z|k|da)?sh\b"
                               r"|\|\s*(?:sudo\s+)?(?:python[0-9.]*|perl|ruby|node)\b")
# `bash -c` / `sh -c` / `python -c` — inline code string passed to an interpreter.
_SHELL_C_RE = re.compile(r"(?i)\b(?:ba|z|k|da)?sh\s+-[a-z]*c\b"
                         r"|\b(?:python[0-9.]*|perl|ruby|node|php)\s+-[a-z]*(?:c|e)\b")
# Hex / unicode escape runs (e.g. \x41\x42 or \u0041), incl. $'…' ANSI-C quoting.
_HEX_ESCAPE_RE = re.compile(r"(?:\\x[0-9A-Fa-f]{2}){2,}|(?:\\u[0-9A-Fa-f]{4}){2,}|\$'[^']*\\x")
# Decode/eval stages — two or more layered ⇒ a nested/multi-layer encoding.
_DECODE_STAGE_RE = re.compile(
    r"(?i)\bbase64\b|\bxxd\b|\bopenssl\s+enc\b|\buudecode\b|\bgunzip\b|\bgzip\s+-d\b"
    r"|\batob\s*\(|fromCharCode|\bunescape\s*\(|decodeURIComponent\s*\(|\brev\b|\btr\s+")
_EVAL_RE = re.compile(r"(?i)\beval\b|\bexec\b|\biex\b|Invoke-Expression")
# Destructive verbs the operator must not rubber-stamp blind.
_DESTRUCTIVE_RE = re.compile(
    r"(?i)\brm\s+-[a-z]*[rf][a-z]*\b|\bDROP\s+(?:TABLE|DATABASE|SCHEMA)\b|\bTRUNCATE\b"
    r"|\bDELETE\s+FROM\b|(?<![A-Za-z])DELETE(?![A-Za-z])|\bshutdown\b|\breboot\b|\bmkfs\b"
    r"|\bdd\s+if=|\b:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:")


def annotate_risk(command: str) -> list[str]:
    """Tag the obfuscation/risk SHAPES present in a (possibly truncated) command string.

    PURE and read-only — detection only. Returns a de-duped, order-stable list of tags, e.g.
    ``["base64-blob", "pipe-to-shell"]``; an empty list means nothing stood out. This is a
    SAFETY ADD that can never weaken a gate: it only enables a warning, it does not decide."""
    s = command if isinstance(command, str) else ("" if command is None else str(command))
    if not s:
        return []
    tags: list[str] = []

    if _B64_DECODE_RE.search(s) or _B64_BLOB_RE.search(s):
        tags.append("base64-blob")
    if _PIPE_TO_SHELL_RE.search(s):
        tags.append("pipe-to-shell")
    if _SHELL_C_RE.search(s):
        tags.append("shell-c")
    if _HEX_ESCAPE_RE.search(s):
        tags.append("hex-escape")
    # Nested/multi-layer encoding: ≥2 decode stages, or an eval/exec wrapping a decode stage.
    decode_hits = len(_DECODE_STAGE_RE.findall(s))
    if decode_hits >= 2 or (_EVAL_RE.search(s) and decode_hits >= 1):
        tags.append("nested-encode")
    if _DESTRUCTIVE_RE.search(s):
        tags.append("destructive-verb")

    # De-dupe while preserving first-seen order.
    seen: set[str] = set()
    return [t for t in tags if not (t in seen or seen.add(t))]


def warning_line(item: dict) -> str | None:
    """The operator-facing warning MESSAGE for a pending item carrying obfuscation tags, or None
    when it carries none. Message text only (no glyph/colour) — the caller wraps it in ``ui.warn``
    so the rendered line reads ``⚠ obfuscated (…) — DECODE before approving``. Never decides."""
    tags = (item or {}).get("obfuscated") or []
    if not tags:
        return None
    return f"obfuscated ({', '.join(str(t) for t in tags)}) — DECODE before approving"


def _load(path: str | Path, default):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:
        return default


def _save(path: str | Path, data) -> None:
    Path(path).write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def ensure_files(approvals_path: str | Path, pending_path: str | Path) -> None:
    if not Path(approvals_path).exists():
        _save(approvals_path, {"approved": []})
    if not Path(pending_path).exists():
        _save(pending_path, [])


def _summary(name: str, inp: dict) -> str:
    inp = inp or {}
    for k in ("command", "url", "file_path", "description"):
        if inp.get(k):
            return f"{name}: {str(inp[k])[:140]}"
    return name


def record_deferred(pending_path: str | Path, deferred_items) -> int:
    """Merge deferred_tool_use items into pending (dedupe by fingerprint). Returns # added."""
    pending = _load(pending_path, [])
    have = {p.get("fingerprint") for p in pending}
    now = _dt.datetime.now(_dt.timezone.utc).isoformat()
    added = 0
    for d in deferred_items or []:
        name = (d or {}).get("name", "")
        inp = (d or {}).get("input", {}) or {}
        fp = fingerprint(name, inp)
        if fp in have:
            continue
        command = inp.get("command") or inp.get("url") or ""
        # Annotate obfuscation shapes over the FULL (untruncated) relevant input — not the
        # 140-char summary — so a payload that hides past the truncation is still flagged.
        annotate_src = " ".join(str(inp.get(k)) for k in ("command", "url", "file_path", "description")
                                if inp.get(k))
        pending.append({"fingerprint": fp, "tool_name": name, "command": command,
                        "summary": _summary(name, inp), "obfuscated": annotate_risk(annotate_src),
                        "deferred_at": now})
        have.add(fp)
        added += 1
    _save(pending_path, pending)
    return added


def list_pending(pending_path: str | Path) -> list[dict]:
    return _load(pending_path, [])


def approve(approvals_path: str | Path, pending_path: str | Path, fingerprints) -> list[dict]:
    """Move the given fingerprints from pending → approved. Also queue the commands for the
    next --resume (so the launcher can tell the model exactly what it may re-run). The hook
    only reads `approved`; `resume_queue` is the launcher's. Returns the moved entries."""
    pending = _load(pending_path, [])
    appr = _load(approvals_path, {"approved": []})
    approved_set = set(appr.get("approved", []) or [])
    queue = list(appr.get("resume_queue", []) or [])
    want = set(fingerprints)
    moved, remaining = [], []
    for p in pending:
        if p.get("fingerprint") in want:
            approved_set.add(p.get("fingerprint"))
            queue.append({"fingerprint": p.get("fingerprint"), "command": p.get("command", ""),
                          "summary": p.get("summary", ""), "obfuscated": p.get("obfuscated", [])})
            moved.append(p)
        else:
            remaining.append(p)
    appr["approved"] = sorted(approved_set)
    appr["resume_queue"] = queue
    _save(approvals_path, appr)
    _save(pending_path, remaining)
    return moved


def take_resume_queue(approvals_path: str | Path) -> list[dict]:
    """Return and CLEAR the queue of approved-but-not-yet-resumed actions."""
    appr = _load(approvals_path, {"approved": []})
    q = list(appr.get("resume_queue", []) or [])
    if q:
        appr["resume_queue"] = []
        _save(approvals_path, appr)
    return q
