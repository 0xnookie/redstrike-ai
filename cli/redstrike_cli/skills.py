"""Skill contract linting, testing, listing, and portable Agent Skill packaging.

Canonical skills live under ``<repo>/skills/<name>/`` (SKILL.md + checklist.md + review.md, plus verify.md
for findings producers). This module validates that contract without importing the heavyweight framework
validator, packages a validated skill as a portable Agent Skill under the installed-skills directory
(``$REDSTRIKE_SKILLS_DIR`` or ``~/.redstrike/skills/<name>/``), and runs the real completion gate when an
output directory is supplied.
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from . import __version__

FM_RE = re.compile(r"^---\s*\n(.*?)\n---\s*\n", re.DOTALL)
FENCE_RE = re.compile(r"```json\s*(\{.*?\})\s*```", re.DOTALL)
ARTIFACT_TYPES = frozenset({"text", "json", "jsonl", "dir", "glob"})
FINDINGS_VERDICTS = ("accepted", "blocked", "rejected", "needs-evidence")
_IGNORE_NAMES = frozenset({".git", "__pycache__", ".DS_Store", "skill-package.json", ".pytest_cache"})


class SkillError(Exception):
    """A user-facing skill operation error."""


def utc_now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def installed_skills_dir(override: str | Path | None = None) -> Path:
    if override:
        return Path(override).expanduser().resolve()
    env = os.environ.get("REDSTRIKE_SKILLS_DIR")
    if env:
        return Path(env).expanduser().resolve()
    return (Path.home() / ".redstrike" / "skills").resolve()


def parse_frontmatter(text: str) -> dict | None:
    m = FM_RE.match(text or "")
    if not m:
        return None
    out: dict = {}
    for line in m.group(1).splitlines():
        if not line or line.startswith((" ", "\t", "#")) or ":" not in line:
            continue
        k, v = line.split(":", 1)
        k, v = k.strip(), v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
            v = v[1:-1]
        out[k] = v
    return out


def strip_frontmatter(text: str) -> str:
    m = FM_RE.match(text or "")
    return text[m.end():] if m else (text or "")


def load_manifest(review_path: Path) -> tuple[dict | None, str | None]:
    if not review_path.is_file():
        return None, f"missing {review_path.name}"
    text = review_path.read_text(encoding="utf-8", errors="replace")
    for m in FENCE_RE.finditer(text):
        try:
            obj = json.loads(m.group(1))
        except json.JSONDecodeError as e:
            return None, f"invalid JSON manifest: {e}"
        if isinstance(obj, dict) and "artifacts" in obj:
            return obj, None
    return None, "no JSON manifest with 'artifacts'"


def _safe_artifact_path(rel: str, *, allow_parent: bool = False) -> str | None:
    p = str(rel or "").strip()
    if not p:
        return "empty artifact path"
    if p.startswith(("/", "\\", "~")) or ":" in p.split("/", 1)[0]:
        return f"artifact path '{p}' must be relative"
    parts = Path(p.replace("\\", "/")).parts
    if any(part == ".." for part in parts) and not allow_parent:
        return f"artifact path '{p}' escapes the output directory"
    return None


def _description_fallback(skill_md_text: str) -> str:
    body = strip_frontmatter(skill_md_text)
    for line in body.splitlines():
        s = line.strip().lstrip(">").strip()
        if not s or s.startswith("#") or s.startswith("-") or s.startswith("```"):
            continue
        return s[:500]
    return ""


def _binding_description(repo: Path, name: str) -> str:
    b = repo / ".claude" / "skills" / f"redstrike-{name}" / "SKILL.md"
    if b.is_file():
        fm = parse_frontmatter(b.read_text(encoding="utf-8", errors="replace"))
        if fm and fm.get("description"):
            return fm["description"]
    return ""


def skill_description(repo: Path, path: Path) -> str:
    md = path / "SKILL.md"
    if not md.is_file():
        return ""
    text = md.read_text(encoding="utf-8", errors="replace")
    fm = parse_frontmatter(text)
    if fm and fm.get("description"):
        return fm["description"]
    return _binding_description(repo, path.name) or _description_fallback(text)


def is_canonical_dir(repo: Path, path: Path) -> bool:
    try:
        return path.resolve().parent == (Path(repo) / "skills").resolve()
    except OSError:
        return False


def resolve_skill(repo: Path, ref: str, *, installed_dir: Path | None = None) -> Path | None:
    repo = Path(repo).resolve()
    raw = str(ref or "").strip()
    if not raw:
        return None
    cand = Path(raw).expanduser()
    if cand.is_dir() and (cand / "SKILL.md").is_file():
        return cand.resolve()
    for root in (repo / "skills", repo / ".claude" / "skills", installed_dir or installed_skills_dir()):
        p = root / raw
        if p.is_dir() and (p / "SKILL.md").is_file():
            return p.resolve()
        if not raw.startswith("redstrike-"):
            alt = root / f"redstrike-{raw}"
            if alt.is_dir() and (alt / "SKILL.md").is_file():
                return alt.resolve()
    return None


def lint_skill(path: str | Path, repo: str | Path) -> dict:
    """Validate one skill directory against the framework contract. Returns {ok, errors, warnings, ...}."""
    repo = Path(repo).resolve()
    p = Path(path).resolve()
    errors: list[str] = []
    warnings: list[str] = []
    info: dict = {
        "ok": False, "skill": p.name, "path": str(p), "kind": "portable",
        "errors": errors, "warnings": warnings, "manifest": None,
        "artifacts": 0, "has_verify": False,
    }
    if not p.is_dir():
        errors.append(f"skill directory not found: {p}")
        return info
    canonical = is_canonical_dir(repo, p)
    info["kind"] = "canonical" if canonical else "portable"
    md = p / "SKILL.md"
    if not md.is_file():
        errors.append("missing SKILL.md")
        return info
    md_text = md.read_text(encoding="utf-8", errors="replace")
    if not md_text.strip():
        errors.append("SKILL.md is empty")
    fm = parse_frontmatter(md_text)
    if canonical:
        if fm is not None:
            for k in ("name", "description"):
                if not fm.get(k):
                    errors.append(f"SKILL.md frontmatter missing '{k}'")
            if fm.get("name") and fm["name"] != p.name:
                errors.append(f"SKILL.md frontmatter name '{fm['name']}' != directory '{p.name}'")
    else:
        if fm is None:
            errors.append("portable skill SKILL.md needs YAML frontmatter with name + description")
        else:
            for k in ("name", "description"):
                if not fm.get(k):
                    errors.append(f"SKILL.md frontmatter missing '{k}'")
            if fm.get("name") and fm["name"] != p.name:
                errors.append(f"SKILL.md frontmatter name '{fm['name']}' != directory '{p.name}'")

    checklist = p / "checklist.md"
    review = p / "review.md"
    verify = p / "verify.md"
    info["has_verify"] = verify.is_file()
    if canonical or review.is_file() or checklist.is_file():
        if not checklist.is_file():
            errors.append("missing checklist.md")
        elif not checklist.read_text(encoding="utf-8", errors="replace").strip():
            errors.append("checklist.md is empty")
        if not review.is_file():
            errors.append("missing review.md (mechanical gate manifest)")
    if review.is_file():
        manifest, problem = load_manifest(review)
        if problem:
            errors.append(f"review.md: {problem}")
        else:
            info["manifest"] = manifest
            arts = manifest.get("artifacts")
            if not isinstance(arts, list) or not arts:
                errors.append("review.md: manifest 'artifacts' must be a non-empty list")
                arts = []
            info["artifacts"] = len(arts)
            seen_ids: set = set()
            findings_declared = False
            for i, a in enumerate(arts):
                if not isinstance(a, dict):
                    errors.append(f"review.md: artifact #{i + 1} must be an object")
                    continue
                aid = str(a.get("id") or "").strip()
                rel = str(a.get("path") or "").strip()
                typ = str(a.get("type") or "text").strip()
                if not aid:
                    errors.append(f"review.md: artifact #{i + 1} missing 'id'")
                elif aid in seen_ids:
                    errors.append(f"review.md: duplicate artifact id '{aid}'")
                seen_ids.add(aid)
                # Canonical skills may reference a parent ledger (e.g. code-audit -> ../surface_ledger.json);
                # portable packages must stay strictly inside their output dir.
                bad = _safe_artifact_path(rel, allow_parent=canonical)
                if bad:
                    errors.append(f"review.md: artifact '{aid or '?'}': {bad}")
                if typ not in ARTIFACT_TYPES:
                    errors.append(f"review.md: artifact '{aid or rel or '?'}' has unknown type '{typ}'")
                if "required" in a and not isinstance(a["required"], bool):
                    errors.append(f"review.md: artifact '{aid or rel or '?'}' required must be boolean")
                if "schema" in a:
                    ref = a.get("schema")
                    if not (isinstance(ref, str) and ref.startswith("skills/_contract/")
                            and ref.endswith(".schema.json")):
                        errors.append(f"review.md: artifact '{aid or rel or '?'}' schema ref '{ref}' "
                                      "is not a skills/_contract/*.schema.json path")
                    elif not (repo / ref).is_file():
                        errors.append(f"review.md: artifact '{aid or rel or '?'}' references missing "
                                      f"schema '{ref}'")
                    if rel == "findings.json" and ref != "skills/_contract/finding.schema.json":
                        errors.append("review.md: findings.json artifact must declare schema "
                                      "skills/_contract/finding.schema.json")
                if rel == "findings.json":
                    findings_declared = True
                    if a.get("schema") != "skills/_contract/finding.schema.json":
                        errors.append("review.md: findings.json artifact must declare schema "
                                      "skills/_contract/finding.schema.json")
                if rel == "findings_consolidated.json" and not a.get("schema"):
                    errors.append("review.md: findings_consolidated.json artifact must declare a schema ref")
                if "must_contain" in a and not isinstance(a["must_contain"], str):
                    errors.append(f"review.md: artifact '{aid or rel or '?'}' must_contain must be a string")
            if findings_declared and not verify.is_file():
                errors.append("manifest declares findings.json but the skill has no verify.md")
    if verify.is_file():
        if not review.is_file():
            errors.append("verify.md present without review.md")
        vtext = verify.read_text(encoding="utf-8", errors="replace")
        if "verify-base.md" not in vtext:
            errors.append("verify.md: must reference verify-base.md")
        if not re.search(r"(?mi)^#+ .*gauntlet", vtext):
            errors.append("verify.md: missing a false-positive gauntlet heading")
        for verdict in FINDINGS_VERDICTS:
            if verdict not in vtext:
                errors.append(f"verify.md: verdict template is missing the '{verdict}' verdict")
        if "roe-gate.md" not in md_text:
            errors.append("SKILL.md: findings producer must reference roe-gate.md")
        if canonical and not (repo / ".claude" / "agents" / f"{p.name}-verify.md").is_file():
            errors.append(f"binding: missing reviewer agent .claude/agents/{p.name}-verify.md")
    info["ok"] = not errors
    return info


def describe_skill(repo: Path, path: Path, source: str) -> dict:
    lint = lint_skill(path, repo)
    return {
        "name": path.name,
        "source": source,
        "path": str(path),
        "description": skill_description(repo, path),
        "has_verify": (path / "verify.md").is_file(),
        "has_review": (path / "review.md").is_file(),
        "artifacts": lint.get("artifacts", 0),
        "kind": lint.get("kind", "portable"),
        "ok": lint.get("ok", False),
        "errors": lint.get("errors", []),
    }


def list_skills(repo: str | Path, *, installed_dir: str | Path | None = None,
                include_installed: bool = True) -> list[dict]:
    repo = Path(repo).resolve()
    out: list[dict] = []
    skills_dir = repo / "skills"
    if skills_dir.is_dir():
        for p in sorted(x for x in skills_dir.iterdir() if x.is_dir() and x.name != "_contract"):
            out.append(describe_skill(repo, p, "repo"))
    if include_installed:
        inst = installed_skills_dir(installed_dir)
        if inst.is_dir():
            for p in sorted(x for x in inst.iterdir() if x.is_dir() and (x / "SKILL.md").is_file()):
                out.append(describe_skill(repo, p, "installed"))
    return out


def lint_all(repo: str | Path, *, installed_dir: str | Path | None = None) -> list[dict]:
    repo = Path(repo).resolve()
    results = []
    skills_dir = repo / "skills"
    if skills_dir.is_dir():
        for p in sorted(x for x in skills_dir.iterdir() if x.is_dir() and x.name != "_contract"):
            results.append(lint_skill(p, repo))
    inst = installed_skills_dir(installed_dir)
    if inst.is_dir():
        for p in sorted(x for x in inst.iterdir() if x.is_dir() and (x / "SKILL.md").is_file()):
            results.append(lint_skill(p, repo))
    return results


def _sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _copy_tree_filtered(src: Path, dst: Path) -> list[str]:
    rels: list[str] = []
    for dirpath, dirnames, filenames in os.walk(src):
        dirnames[:] = sorted(d for d in dirnames if d not in _IGNORE_NAMES)
        for name in sorted(filenames):
            if name in _IGNORE_NAMES or name.endswith((".pyc", ".pyo")):
                continue
            sp = Path(dirpath) / name
            rel = sp.relative_to(src)
            dp = dst / rel
            dp.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(sp, dp)
            rels.append(rel.as_posix())
    return rels


def add_skill(repo: str | Path, source_ref: str, *, installed_dir: str | Path | None = None,
              name: str = "", force: bool = False) -> dict:
    """Validate and package a full-contract skill as an Agent Skill under the installed skills dir."""
    repo = Path(repo).resolve()
    inst = installed_skills_dir(installed_dir)
    src = resolve_skill(repo, source_ref, installed_dir=inst)
    if src is None:
        raise SkillError(f"skill not found: {source_ref!r}")
    lint = lint_skill(src, repo)
    if not lint["ok"]:
        raise SkillError("skill failed contract lint: " + "; ".join(lint["errors"]))
    if not (src / "checklist.md").is_file() or not (src / "review.md").is_file():
        raise SkillError("skill add requires the full contract (SKILL.md + checklist.md + review.md)")
    md_text = (src / "SKILL.md").read_text(encoding="utf-8", errors="replace")
    src_fm = parse_frontmatter(md_text) or {}
    if name:
        pkg_name = name.strip()
    elif src_fm.get("name"):
        pkg_name = str(src_fm["name"]).strip()
    elif src.name.startswith("redstrike-"):
        pkg_name = src.name
    else:
        pkg_name = f"redstrike-{src.name}"
    if not re.match(r"^[a-z0-9][a-z0-9-]*$", pkg_name):
        raise SkillError(f"invalid skill package name {pkg_name!r} (use lowercase letters, digits, hyphens)")
    desc = skill_description(repo, src) or src_fm.get("description") or _description_fallback(md_text)
    if not desc:
        raise SkillError("could not determine a description for the Agent Skill package")
    desc = desc.replace("\n", " ").strip()
    target = (inst / pkg_name).resolve()
    if target == src:
        raise SkillError("source and destination are the same directory")
    if target.exists() and not force:
        raise SkillError(f"skill package already installed at {target} (use --force to replace)")
    inst.mkdir(parents=True, exist_ok=True)
    tmp_root = Path(tempfile.mkdtemp(prefix=f".{pkg_name}.", dir=str(inst)))
    try:
        pkg = tmp_root / pkg_name
        pkg.mkdir(parents=True, exist_ok=True)
        files = _copy_tree_filtered(src, pkg)
        # portable Agent Skill frontmatter (name + description) on the copied SKILL.md
        body = strip_frontmatter(md_text)
        fm_block = f"---\nname: {pkg_name}\ndescription: {desc}\n---\n"
        (pkg / "SKILL.md").write_text(fm_block + ("\n" if body and not body.startswith("\n") else "") + body,
                                      encoding="utf-8")
        if "SKILL.md" not in files:
            files.append("SKILL.md")
        manifest = {
            "schema": "redstrike-skill-package/v1",
            "name": pkg_name,
            "version": __version__,
            "source": str(src),
            "packaged_at": utc_now(),
            "files": {rel: _sha256_file(pkg / rel) for rel in sorted(set(files)) if (pkg / rel).is_file()},
        }
        (pkg / "skill-package.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        post = lint_skill(pkg, repo)
        if not post["ok"]:
            raise SkillError("packaged skill failed lint: " + "; ".join(post["errors"]))
        if target.exists():
            shutil.rmtree(target)
        os.replace(pkg, target)
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)
    return {
        "ok": True, "name": pkg_name, "path": str(target), "source": str(src),
        "files": len(manifest["files"]), "description": desc,
        "manifest": str(target / "skill-package.json"),
    }


def _load_verify_completion(repo: Path):
    import importlib.util

    p = repo / "skills" / "_contract" / "verify_completion.py"
    if not p.is_file():
        raise SkillError(f"verify_completion.py not found at {p}")
    spec = importlib.util.spec_from_file_location("rs_skill_test_verify_completion", p)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return p, mod


def test_skill(repo: str | Path, ref: str, *, installed_dir: str | Path | None = None,
               out: str | Path | None = None) -> tuple[int, dict]:
    """Contract-test a skill. With --out, runs the real completion gate and returns its exit code."""
    repo = Path(repo).resolve()
    inst = installed_skills_dir(installed_dir)
    path = resolve_skill(repo, ref, installed_dir=inst)
    if path is None:
        return 2, {"ok": False, "mode": "contract", "skill": ref, "errors": [f"skill not found: {ref!r}"]}
    lint = lint_skill(path, repo)
    result = {"ok": False, "skill": path.name, "path": str(path), "kind": lint.get("kind"),
              "mode": "contract", "errors": list(lint["errors"]), "warnings": list(lint["warnings"])}
    if not lint["ok"]:
        return 1, result
    try:
        vc_path, vc = _load_verify_completion(repo)
    except SkillError as e:
        result["errors"].append(str(e))
        return 2, result
    if not (path / "review.md").is_file():
        result["ok"] = True
        result["artifacts"] = 0
        result["checked"] = ["SKILL.md", "frontmatter"]
        return 0, result
    try:
        manifest = vc.load_manifest(path / "review.md")
    except SystemExit as e:  # load_manifest exits on a bad/missing manifest
        result["errors"].append(f"verify_completion rejected the manifest: {e}")
        return 1, result
    result["artifacts"] = len(manifest.get("artifacts") or [])
    result["checked"] = ["lint", "manifest", "artifact-types", "schema-refs"]
    if out is None:
        # contract mode: proof the verifier understands the manifest + every artifact type is wired
        unsupported = sorted({str(a.get("type", "text")) for a in manifest.get("artifacts") or []
                              if a.get("type", "text") not in ARTIFACT_TYPES})
        if unsupported:
            result["errors"].append("unsupported artifact type(s): " + ", ".join(unsupported))
            return 1, result
        result["ok"] = True
        return 0, result
    out_dir = Path(out).expanduser().resolve()
    proc = subprocess.run(
        [sys.executable, str(vc_path), "--skill", str(path), "--out", str(out_dir), "--json"],
        cwd=str(repo), capture_output=True, text=True, timeout=120, check=False,
    )
    result["mode"] = "gate"
    result["checked"].append("verify_completion")
    result["exit_code"] = proc.returncode
    try:
        result["gate"] = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError:
        result["gate_stdout"] = (proc.stdout or "")[-2000:]
    result["gate_stderr"] = (proc.stderr or "")[-2000:] if proc.stderr else ""
    result["ok"] = proc.returncode == 0
    if proc.returncode != 0 and not result["errors"]:
        result["errors"].append(f"verify_completion gate failed (exit {proc.returncode})")
    return proc.returncode, result
