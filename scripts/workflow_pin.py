#!/usr/bin/env python3
"""workflow_pin.py -- engagement-start SHA-256 pin over the skills / agents / policy workflow (P2).

The methodology an engagement runs on is a set of markdown prompts, schemas, routing maps, and gate
scripts under ``skills/``, ``.claude/agents/``, ``.claude/skills/`` and selected ``scripts/``. Those
files live in a git repo the operator may pull/upgrade mid-engagement -- and an agent inside the
engagement can edit its own skill or reviewer prompt. Neither is visible after the fact unless the
workflow content the engagement STARTED on is pinned.

This module snapshots a sha256 per workflow file into ``<engagement>/runtime/workflow_pin.json`` once
(at engagement start, via ``launch.prepare_runtime``) and verifies the pin later:

  * resume (``launch.prepare_runtime(resume=True)``) -> drift warning on ``Prepared.workflow_pin_warning``;
  * post-run / close (``runloop`` teardown, ``scripts/close.py``, completion gate) -> drift recorded in
    ``runtime/workflow_pin_check.json`` and surfaced by ``verify_completion.py`` (warn mid-hunt, HARD once
    the gates arm);
  * CLI visibility: ``redstrike workflow verify <eng>`` and ``redstrike doctor --engagement <eng>``.

Drift is *changed*, *missing*, or *added* content relative to the pin. The pin never auto-rewrites: an
intentional upgrade is re-pinned explicitly by the operator (``redstrike workflow pin <eng> --force``),
so an upgrade cannot silently slide past the drift check.

Stdlib only. CLI:
  python scripts/workflow_pin.py pin    --engagement <dir> [--repo <repo>] [--force]
  python scripts/workflow_pin.py verify --engagement <dir> [--repo <repo>] [--json]
  python scripts/workflow_pin.py selftest
"""
from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCHEMA_VERSION = 1
PIN_REL = "runtime/workflow_pin.json"
CHECK_REL = "runtime/workflow_pin_check.json"

# Governance / gate scripts whose behaviour is part of the pinned workflow. Missing files are skipped
# (a stripped checkout or a temp test repo simply pins what it has).
WORKFLOW_SCRIPTS = (
    "scripts/coverage.py",
    "scripts/evidence_score.py",
    "scripts/cvss.py",
    "scripts/recall_audit.py",
    "scripts/evidence_seal.py",
    "scripts/provenance.py",
    "scripts/objective_dag.py",
    "scripts/mcp_pin.py",
    "scripts/workflow_pin.py",
    "scripts/close.py",
)

# Directories walked recursively for the skills + agent/skill bindings.
_WALK_ROOTS = ("skills", ".claude/agents", ".claude/skills")
_SKIP_PARTS = {"__pycache__", ".git", ".pytest_cache", ".mypy_cache"}
_SKIP_SUFFIXES = (".pyc", ".pyo")


def _utcnow() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def pin_path(engagement_dir) -> Path:
    return Path(engagement_dir) / PIN_REL


def check_path(engagement_dir) -> Path:
    return Path(engagement_dir) / CHECK_REL


def sha256_file(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _category(rel: str) -> str:
    if rel.startswith("skills/_contract/"):
        return "schema" if rel.endswith(".schema.json") else "policy"
    if rel.startswith("skills/"):
        return "skill"
    if rel.startswith(".claude/agents/"):
        return "agent"
    if rel.startswith(".claude/skills/"):
        return "skill-binding"
    if rel.startswith("scripts/"):
        return "workflow"
    return "other"


def _should_skip(rel_parts: tuple[str, ...], name: str) -> bool:
    if any(p in _SKIP_PARTS for p in rel_parts):
        return True
    if name.endswith(_SKIP_SUFFIXES):
        return True
    # skills/_contract/tests holds the framework unit tests, not workflow content.
    if "tests" in rel_parts:
        return True
    return False


def collect_workflow_files(repo_root) -> dict:
    """Return {rel_posix_path: {sha256, bytes, category}} for the workflow content under `repo_root`.

    Deterministic (sorted), read-only, and safe on a stripped/partial checkout: missing roots are skipped.
    """
    repo = Path(repo_root).resolve()
    files: dict[str, dict] = {}
    seen: set[str] = set()
    for root_rel in _WALK_ROOTS:
        root = repo / root_rel
        if not root.is_dir():
            continue
        for p in sorted(root.rglob("*")):
            if not p.is_file():
                continue
            try:
                rel_parts = p.relative_to(repo).parts
            except ValueError:
                continue
            if _should_skip(rel_parts[:-1], p.name):
                continue
            rel = "/".join(rel_parts)
            if rel in seen:
                continue
            seen.add(rel)
            try:
                files[rel] = {
                    "sha256": sha256_file(p),
                    "bytes": p.stat().st_size,
                    "category": _category(rel),
                }
            except OSError:
                continue
    for rel in WORKFLOW_SCRIPTS:
        if rel in seen:
            continue
        p = repo / rel
        if not p.is_file():
            continue
        seen.add(rel)
        try:
            files[rel] = {
                "sha256": sha256_file(p),
                "bytes": p.stat().st_size,
                "category": _category(rel),
            }
        except OSError:
            continue
    return {k: files[k] for k in sorted(files)}


def _counts(files: dict) -> dict:
    out: dict[str, int] = {}
    for meta in files.values():
        cat = str((meta or {}).get("category") or "other")
        out[cat] = out.get(cat, 0) + 1
    return dict(sorted(out.items()))


def snapshot(engagement_dir, repo_root, *, now: str | None = None) -> dict:
    """Build (but do not write) a workflow pin document for the engagement vs the repo's current tree."""
    eng = Path(engagement_dir).resolve()
    repo = Path(repo_root).resolve()
    files = collect_workflow_files(repo)
    return {
        "version": SCHEMA_VERSION,
        "engagement": eng.name,
        "created_at": now or _utcnow(),
        "hash_alg": "sha256",
        "file_count": len(files),
        "counts": _counts(files),
        "files": files,
    }


def load_pin(engagement_dir):
    """Return the pin document, or None when absent/unreadable/invalid."""
    p = pin_path(engagement_dir)
    if not p.is_file():
        return None
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return None
    if not isinstance(doc, dict) or not isinstance(doc.get("files"), dict):
        return None
    return doc


def write_pin(engagement_dir, repo_root, *, force: bool = False, now: str | None = None) -> tuple[dict, bool]:
    """Write the baseline pin. Returns (document, created_bool). An existing pin is preserved unless
    `force=True` (explicit operator re-pin)."""
    eng = Path(engagement_dir).resolve()
    p = pin_path(eng)
    if p.is_file() and not force:
        existing = load_pin(eng)
        if existing is not None:
            return existing, False
    doc = snapshot(eng, repo_root, now=now)
    _atomic_write(p, json.dumps(doc, indent=2, sort_keys=True) + "\n")
    return doc, True


def verify_pin(engagement_dir, repo_root) -> dict:
    """Compare the pinned workflow against the current tree. Never raises; returns a result dict."""
    eng = Path(engagement_dir).resolve()
    repo = Path(repo_root).resolve()
    pin = load_pin(eng)
    if pin is None:
        return {
            "present": False, "ok": True, "pin_version": None, "pinned_at": None,
            "file_count": 0, "changed": [], "missing": [], "added": [],
            "drift": [], "reason": "no workflow pin (legacy engagement or launcher did not pin it)",
        }
    pinned = pin.get("files") or {}
    current = collect_workflow_files(repo)
    changed, missing, added = [], [], []
    for rel in sorted(pinned):
        meta = pinned.get(rel) or {}
        old_sha = str(meta.get("sha256") or "")
        cur = current.get(rel)
        if cur is None:
            missing.append({"path": rel, "expected_sha256": old_sha, "actual_sha256": None})
        elif str(cur.get("sha256") or "") != old_sha:
            changed.append({"path": rel, "expected_sha256": old_sha,
                            "actual_sha256": cur.get("sha256")})
    for rel in sorted(current):
        if rel not in pinned:
            added.append({"path": rel, "expected_sha256": None,
                          "actual_sha256": current[rel].get("sha256")})
    drift = changed + missing + added
    return {
        "present": True,
        "ok": not drift,
        "pin_version": pin.get("version"),
        "pinned_at": pin.get("created_at"),
        "file_count": len(pinned),
        "current_file_count": len(current),
        "changed": changed,
        "missing": missing,
        "added": added,
        "drift": drift,
        "reason": ("workflow matches the engagement-start pin" if not drift else
                   f"workflow drifted from the engagement-start pin: {len(changed)} changed, "
                   f"{len(missing)} missing, {len(added)} added"),
    }


def format_drift(result: dict, *, limit: int = 6) -> str:
    """One-line human summary of a verify_pin result (safe on absent/ok)."""
    if not result.get("present"):
        return str(result.get("reason") or "no workflow pin")
    if result.get("ok"):
        return (f"workflow pin verified: {result.get('file_count', 0)} file(s) match the "
                f"engagement-start snapshot ({result.get('pinned_at') or '?'})")
    bits = []
    for label, key in (("changed", "changed"), ("missing", "missing"), ("added", "added")):
        rows = result.get(key) or []
        if rows:
            names = ", ".join(str(r.get("path")) for r in rows[:limit])
            more = f" (+{len(rows) - limit} more)" if len(rows) > limit else ""
            bits.append(f"{label}: {names}{more}")
    return "workflow pin DRIFT -- " + "; ".join(bits)


def record_verification(engagement_dir, repo_root) -> dict:
    """Verify the pin and persist the result to runtime/workflow_pin_check.json (best-effort)."""
    res = verify_pin(engagement_dir, repo_root)
    doc = dict(res)
    doc["checked_at"] = _utcnow()
    try:
        _atomic_write(check_path(engagement_dir),
                      json.dumps(doc, indent=2, sort_keys=True) + "\n")
    except Exception:  # noqa: BLE001 - recording must never break a run/close
        pass
    return res


def ensure_at_start(engagement_dir, repo_root) -> dict:
    """Engagement-start hook: create the pin if absent, else verify it. Returns a small summary:
    {created, ok, warning, pin_path, file_count, drift[]}."""
    eng = Path(engagement_dir).resolve()
    if pin_path(eng).is_file():
        res = verify_pin(eng, repo_root)
        warning = "" if res.get("ok") else format_drift(res)
        return {
            "created": False, "ok": bool(res.get("ok")), "warning": warning,
            "pin_path": str(pin_path(eng)), "file_count": res.get("file_count", 0),
            "drift": res.get("drift") or [],
        }
    doc, created = write_pin(eng, repo_root)
    return {
        "created": created, "ok": True, "warning": "",
        "pin_path": str(pin_path(eng)), "file_count": int(doc.get("file_count") or 0),
        "drift": [],
    }


def selftest() -> int:
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        repo = root / "repo"
        eng = root / "eng"
        (repo / "skills" / "_contract").mkdir(parents=True)
        (repo / "skills" / "xss-reflected").mkdir(parents=True)
        (repo / ".claude" / "agents").mkdir(parents=True)
        (repo / "skills" / "_contract" / "verify-base.md").write_text("v1\n", encoding="utf-8")
        (repo / "skills" / "xss-reflected" / "SKILL.md").write_text("skill v1\n", encoding="utf-8")
        (repo / ".claude" / "agents" / "xss-reflected-verify.md").write_text("agent v1\n", encoding="utf-8")
        (eng / "runtime").mkdir(parents=True)
        res = ensure_at_start(eng, repo)
        assert res["created"] and res["ok"], res
        assert pin_path(eng).is_file()
        assert verify_pin(eng, repo)["ok"]
        (repo / "skills" / "xss-reflected" / "SKILL.md").write_text("skill v2\n", encoding="utf-8")
        v = verify_pin(eng, repo)
        assert not v["ok"] and len(v["changed"]) == 1, v
        # existing pin is not silently overwritten
        again = ensure_at_start(eng, repo)
        assert not again["created"] and not again["ok"] and again["warning"], again
        print("workflow_pin.py selftest: OK")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Engagement-start SHA-256 pin for skills/agents/policy workflow.")
    ap.add_argument("action", choices=["pin", "verify", "selftest"])
    ap.add_argument("--engagement")
    ap.add_argument("--repo", default=str(REPO_ROOT))
    ap.add_argument("--force", action="store_true", help="pin: re-pin over an existing baseline")
    ap.add_argument("--json", action="store_true", dest="as_json")
    args = ap.parse_args(argv)
    if args.action == "selftest":
        return selftest()
    if not args.engagement:
        ap.error("--engagement is required")
    eng = Path(args.engagement)
    if not eng.is_dir():
        print(f"error: engagement dir not found: {eng}", file=sys.stderr)
        return 2
    if args.action == "pin":
        doc, created = write_pin(eng, args.repo, force=args.force)
        out = {"created": created, "pin_path": str(pin_path(eng)),
               "file_count": int(doc.get("file_count") or 0),
               "pinned_at": doc.get("created_at")}
        print(json.dumps(out, indent=2) if args.as_json else
              f"workflow pin {'written' if created else 'exists (use --force to re-pin)'}: "
              f"{out['file_count']} file(s) -> {out['pin_path']}")
        return 0
    res = verify_pin(eng, args.repo)
    if args.as_json:
        print(json.dumps(res, indent=2))
    else:
        print(format_drift(res))
    return 0 if res.get("ok") else 3


if __name__ == "__main__":
    raise SystemExit(main())
