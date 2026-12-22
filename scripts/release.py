#!/usr/bin/env python3
"""release.py -- deterministic release tooling (semver check, changelog notes, CycloneDX SBOM, checksums).

Used by `.github/workflows/release.yml` and runnable locally; stdlib only, no network:

  python scripts/release.py check --tag v0.1.0
  python scripts/release.py notes --tag v0.1.0 --out release-notes.md
  python scripts/release.py sbom --tag v0.1.0 --out dist/sbom.cdx.json
  python scripts/release.py checksums --dir dist
  python scripts/release.py verify-checksums --file dist/SHA256SUMS --dir dist
  python scripts/release.py selftest

Release rules:
  * annotated/lightweight tag must be strict SemVer 2.0 with a leading `v` and equal the package
    `__version__` in `cli/redstrike_cli/__init__.py`;
  * release notes come from the matching `CHANGELOG.md` section when present, else from git log since the
    previous tag (merge commits excluded, plain subject lines -- no generated trailers);
  * the CycloneDX 1.5 SBOM is deterministic for a given repo + tag (UUIDv5 serial, sorted components);
  * SHA256SUMS lists every artifact in the dist directory (itself excluded) so consumers can verify.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCHEMA_TAG = "v"
_SEMVER_RE = re.compile(
    r"^v(?P<major>0|[1-9]\d*)\.(?P<minor>0|[1-9]\d*)\.(?P<patch>0|[1-9]\d*)"
    r"(?:-(?P<pre>[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+(?P<build>[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)
_VERSION_RE = re.compile(r"""^__version__\s*=\s*["']([^"']+)["']""", re.M)
_CHANGELOG_HEAD_RE = re.compile(r"""^##\s+\[?(?P<ver>[^\]\s]+)\]?(?:\s+-\s+.*)?\s*$""")


class ReleaseError(Exception):
    """User-facing release tooling error."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".{uuid.uuid4().hex[:8]}.tmp")
    tmp.write_text(text, encoding="utf-8", newline="\n")
    tmp.replace(path)


# --------------------------------- semver --------------------------------- #
def parse_semver(tag: str) -> dict:
    """Parse a strict SemVer tag with leading `v` (build metadata allowed). Raises ReleaseError."""
    s = str(tag or "").strip()
    m = _SEMVER_RE.match(s)
    if not m:
        raise ReleaseError(f"invalid release tag {tag!r}: expected SemVer like v1.2.3 or v1.2.3-rc.1")
    pre = m.group("pre") or ""
    if pre:
        for ident in pre.split("."):
            if ident.isdigit() and len(ident) > 1 and ident.startswith("0"):
                raise ReleaseError(f"invalid prerelease identifier {ident!r}: numeric identifiers must not "
                                   "have leading zeros")
    ver = f"{m.group('major')}.{m.group('minor')}.{m.group('patch')}"
    if pre:
        ver += f"-{pre}"
    return {
        "tag": s,
        "version": ver,
        "major": int(m.group("major")),
        "minor": int(m.group("minor")),
        "patch": int(m.group("patch")),
        "prerelease": pre or None,
        "build": m.group("build") or None,
        "is_prerelease": bool(pre),
    }


def read_version(version_file: str | Path) -> str:
    p = Path(version_file)
    if not p.is_file():
        raise ReleaseError(f"version file not found: {p}")
    m = _VERSION_RE.search(p.read_text(encoding="utf-8"))
    if not m:
        raise ReleaseError(f"could not find __version__ in {p}")
    return m.group(1).strip()


def check_tag(repo: str | Path, tag: str, *, version_file: str | Path | None = None) -> dict:
    repo = Path(repo).resolve()
    vf = Path(version_file) if version_file else repo / "cli" / "redstrike_cli" / "__init__.py"
    errors: list[str] = []
    try:
        sem = parse_semver(tag)
    except ReleaseError as e:
        return {"ok": False, "tag": tag, "version": None, "errors": [str(e)]}
    try:
        version = read_version(vf)
    except ReleaseError as e:
        return {"ok": False, "tag": tag, "version": sem["version"], "errors": [str(e)]}
    if version != sem["version"]:
        errors.append(f"tag {tag} (version {sem['version']}) does not match package __version__ {version} "
                      f"in {vf}")
    try:
        pkg = parse_semver(SCHEMA_TAG + version)
    except ReleaseError as e:
        errors.append(f"package __version__ {version!r} is not valid SemVer: {e}")
    return {"ok": not errors, "tag": tag, "version": version, "prerelease": sem["is_prerelease"],
            "errors": errors}


# -------------------------------- changelog -------------------------------- #
def extract_changelog_section(text: str, version: str) -> str | None:
    """Return the markdown body under `## [<version>]` (or `## <version>`) up to the next `## ` heading."""
    if not text:
        return None
    lines = text.splitlines()
    start = None
    for i, line in enumerate(lines):
        m = _CHANGELOG_HEAD_RE.match(line.strip())
        if not m:
            continue
        ver = m.group("ver").strip().lstrip("v")
        if ver == version:
            start = i + 1
            break
    if start is None:
        return None
    body: list[str] = []
    for line in lines[start:]:
        if re.match(r"^##\s+", line):
            break
        body.append(line)
    section = "\n".join(body).strip()
    return section or None


def _git(repo: Path, *args: str, timeout: float = 30.0) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True,
                          timeout=timeout, check=False)


def previous_tag(repo: str | Path, tag: str) -> str:
    try:
        proc = _git(Path(repo), "describe", "--tags", "--abbrev=0", f"{tag}^")
    except Exception:  # noqa: BLE001
        return ""
    return proc.stdout.strip() if proc.returncode == 0 else ""


def git_commits(repo: str | Path, tag: str, prev_tag: str = "") -> list[str]:
    rng = f"{prev_tag}..{tag}" if prev_tag else tag
    tried = [rng, "HEAD"]
    for r in tried:
        try:
            proc = _git(Path(repo), "log", "--no-merges", "--pretty=format:%s", r)
        except Exception:  # noqa: BLE001
            continue
        if proc.returncode == 0:
            out = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
            seen: list[str] = []
            for ln in out:
                if ln not in seen:
                    seen.append(ln)
            if seen:
                return seen
    return []


def build_notes(repo: str | Path, tag: str, *, version: str | None = None,
                commits: list[str] | None = None, prev_tag: str | None = None,
                changelog_path: str | Path | None = None,
                changelog_text: str | None = None) -> dict:
    """Build release-notes markdown from CHANGELOG (preferred) or git commits since the previous tag."""
    sem = parse_semver(tag)
    ver = version or sem["version"]
    repo = Path(repo).resolve()
    text = changelog_text
    if text is None:
        cp = Path(changelog_path) if changelog_path else repo / "CHANGELOG.md"
        text = cp.read_text(encoding="utf-8", errors="replace") if cp.is_file() else ""
    section = extract_changelog_section(text, ver)
    prev = prev_tag
    if prev is None:
        prev = previous_tag(repo, tag) if commits is None else ""
    if section:
        markdown = section.strip()
        source = "changelog"
        used_commits: list[str] = []
    else:
        used = list(commits) if commits is not None else git_commits(repo, tag, prev)
        cleaned: list[str] = []
        for c in used:
            s = str(c or "").strip().splitlines()[0].strip() if str(c or "").strip() else ""
            if s and not s.lower().startswith(("merge ", "merge:")) and s not in cleaned:
                cleaned.append(s)
        if not cleaned:
            raise ReleaseError(f"no release notes: CHANGELOG.md has no section for {ver} and no git "
                               "commits were found since the previous tag")
        markdown = "## Changes\n\n" + "\n".join(f"- {c}" for c in cleaned)
        source = "git"
        used_commits = cleaned
    if source == "git" and prev:
        markdown += (f"\n\n**Full Changelog**: https://github.com/0xnookie/redstrike-ai/compare/"
                     f"{prev}...{tag}")
    return {"tag": tag, "version": ver, "source": source, "previous_tag": prev or None,
            "commits": used_commits, "markdown": markdown.rstrip() + "\n"}


# ---------------------------------- SBOM ----------------------------------- #
def _skill_dirs(repo: Path) -> list[Path]:
    sd = repo / "skills"
    if not sd.is_dir():
        return []
    return sorted(p for p in sd.iterdir() if p.is_dir() and p.name != "_contract" and (p / "SKILL.md").is_file())


def build_sbom(repo: str | Path, version: str, tag: str | None = None, *, now: str | None = None,
               include_skills: bool = True) -> dict:
    """Deterministic CycloneDX 1.5 JSON SBOM for the release (root app + CLI + packaged skills)."""
    repo = Path(repo).resolve()
    tag = tag or f"v{version}"
    serial = uuid.uuid5(uuid.NAMESPACE_URL, f"https://github.com/0xnookie/redstrike-ai@{tag}")
    root_ref = f"redstrike-ai@{version}"
    components: list[dict] = [{
        "type": "library",
        "bom-ref": "redstrike-cli",
        "name": "redstrike-cli",
        "group": "redstrike",
        "version": version,
        "description": "Stdlib-only launcher that runs Claude Code as a scoped, gated pentest engine.",
        "purl": f"pkg:pypi/redstrike-cli@{version}",
        "properties": [
            {"name": "redstrike:asset:path", "value": "cli"},
            {"name": "redstrike:runtime:dependencies", "value": "none (python stdlib only)"},
        ],
    }]
    deps: list[str] = ["redstrike-cli"]
    if include_skills:
        for sk in _skill_dirs(repo):
            ref = f"skill:{sk.name}"
            components.append({
                "type": "data",
                "bom-ref": ref,
                "name": f"redstrike-skill-{sk.name}",
                "group": "redstrike",
                "version": version,
                "description": f"Redstrike Agent Skill payload: skills/{sk.name}",
                "purl": f"pkg:generic/redstrike-skill-{sk.name}@{version}",
                "properties": [{"name": "redstrike:asset:path", "value": f"skills/{sk.name}"}],
            })
            deps.append(ref)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{serial}",
        "version": 1,
        "metadata": {
            "timestamp": now or _utc_now(),
            "tools": [{"vendor": "redstrike", "name": "release.py", "version": "1"}],
            "component": {
                "type": "application",
                "bom-ref": root_ref,
                "name": "redstrike-ai",
                "version": version,
                "description": "Redstrike AI -- scoped, gated offensive-security framework.",
                "purl": f"pkg:github/0xnookie/redstrike-ai@{tag}",
            },
            "properties": [
                {"name": "redstrike:release:tag", "value": tag},
                {"name": "redstrike:release:notes", "value": "CHANGELOG.md"},
            ],
        },
        "components": components,
        "dependencies": [
            {"ref": root_ref, "dependsOn": deps},
            {"ref": "redstrike-cli", "dependsOn": []},
        ],
    }


def validate_sbom(doc: dict) -> list[str]:
    errs: list[str] = []
    if not isinstance(doc, dict):
        return ["SBOM is not a JSON object"]
    if doc.get("bomFormat") != "CycloneDX":
        errs.append("bomFormat must be CycloneDX")
    if doc.get("specVersion") != "1.5":
        errs.append("specVersion must be 1.5")
    if not str(doc.get("serialNumber", "")).startswith("urn:uuid:"):
        errs.append("serialNumber must be a urn:uuid")
    meta = doc.get("metadata") or {}
    comp = meta.get("component") or {}
    for k in ("name", "version", "type"):
        if not comp.get(k):
            errs.append(f"metadata.component missing {k}")
    if not isinstance(comp.get("purl"), str) or not comp["purl"].startswith("pkg:"):
        errs.append("metadata.component.purl must be a package URL")
    comps = doc.get("components")
    if not isinstance(comps, list) or not comps:
        errs.append("components must be a non-empty list")
    else:
        refs = set()
        for c in comps:
            if not isinstance(c, dict):
                errs.append("component must be an object")
                continue
            for k in ("type", "name", "version"):
                if not c.get(k):
                    errs.append(f"component missing {k}: {c.get('name') or c}")
            if not str(c.get("purl", "")).startswith("pkg:"):
                errs.append(f"component {c.get('name')} missing valid purl")
            ref = c.get("bom-ref")
            if not ref:
                errs.append(f"component {c.get('name')} missing bom-ref")
            elif ref in refs:
                errs.append(f"duplicate bom-ref {ref}")
            refs.add(ref)
        root_ref = comp.get("bom-ref")
        dep_refs = {d.get("ref") for d in doc.get("dependencies") or [] if isinstance(d, dict)}
        if root_ref not in dep_refs:
            errs.append("dependencies missing root component entry")
        for d in doc.get("dependencies") or []:
            if isinstance(d, dict):
                for t in d.get("dependsOn") or []:
                    if t not in refs and t != root_ref:
                        errs.append(f"dependency target {t} has no component")
    return errs


# -------------------------------- checksums -------------------------------- #
def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with Path(path).open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def write_checksums(dist_dir: str | Path, out: str | Path | None = None) -> list[dict]:
    d = Path(dist_dir).resolve()
    if not d.is_dir():
        raise ReleaseError(f"dist directory not found: {d}")
    out_path = Path(out).resolve() if out else d / "SHA256SUMS"
    rows = []
    for p in sorted((x for x in d.rglob("*") if x.is_file() and x.resolve() != out_path),
                    key=lambda x: x.relative_to(d).as_posix()):
        rel = p.relative_to(d).as_posix()
        rows.append({"file": rel, "sha256": sha256_file(p)})
    if not rows:
        raise ReleaseError(f"no artifacts found under {d}")
    text = "".join(f"{r['sha256']}  {r['file']}\n" for r in rows)
    _atomic_write(out_path, text)
    return rows


def verify_checksums(checksum_file: str | Path, dist_dir: str | Path | None = None) -> list[str]:
    cf = Path(checksum_file)
    if not cf.is_file():
        return [f"checksum file not found: {cf}"]
    d = Path(dist_dir).resolve() if dist_dir else cf.parent.resolve()
    errors: list[str] = []
    seen = 0
    for i, line in enumerate(cf.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        m = re.match(r"^([0-9a-f]{64})  (.+)$", line)
        if not m:
            errors.append(f"line {i}: malformed (expected '<sha256>  <file>')")
            continue
        seen += 1
        digest, rel = m.group(1), m.group(2)
        if rel.startswith("/") or ".." in Path(rel).parts:
            errors.append(f"line {i}: unsafe path {rel!r}")
            continue
        target = d / rel
        if not target.is_file():
            errors.append(f"{rel}: missing")
        elif sha256_file(target) != digest:
            errors.append(f"{rel}: checksum mismatch")
    if seen == 0:
        errors.append("checksum file lists no artifacts")
    return errors


# ---------------------------------- CLI ------------------------------------ #
def selftest() -> int:
    assert parse_semver("v1.2.3")["version"] == "1.2.3"
    assert parse_semver("v2.0.0-rc.1")["is_prerelease"] is True
    assert parse_semver("v1.2.3+build.5")["build"] == "build.5"
    for bad in ("1.2.3", "v1.2", "v01.2.3", "v1.2.3-01", "v1.2.3-", "latest", ""):
        try:
            parse_semver(bad)
        except ReleaseError:
            pass
        else:
            raise AssertionError(f"parse_semver accepted invalid tag {bad!r}")
    text = "# Changelog\n\n## [Unreleased]\n\n## [1.2.3] - 2026-01-01\n\n### Added\n- a thing\n\n## [1.0.0]\n- old\n"
    sec = extract_changelog_section(text, "1.2.3")
    assert sec and "a thing" in sec and "old" not in sec, sec
    assert extract_changelog_section(text, "9.9.9") is None
    notes = build_notes(ROOT, "v1.2.3", version="1.2.3", changelog_text=text)
    assert notes["source"] == "changelog" and "a thing" in notes["markdown"]
    notes2 = build_notes(ROOT, "v1.2.3", version="1.2.3", changelog_text="# empty\n",
                         commits=["feat: x", "fix: y", "Merge branch 'x'", "feat: x"], prev_tag="v1.2.2")
    assert notes2["source"] == "git" and notes2["commits"] == ["feat: x", "fix: y"]
    assert notes2["markdown"].count("- feat: x") == 1 and "- Merge" not in notes2["markdown"]
    try:
        build_notes(ROOT, "v1.2.3", version="1.2.3", changelog_text="", commits=[])
    except ReleaseError:
        pass
    else:
        raise AssertionError("build_notes must fail with no section and no commits")
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        (tmp / "skills" / "alpha").mkdir(parents=True)
        (tmp / "skills" / "alpha" / "SKILL.md").write_text("# Alpha\n", encoding="utf-8")
        (tmp / "skills" / "_contract").mkdir(parents=True)
        sb = build_sbom(tmp, "1.2.3", "v1.2.3", now="2026-01-01T00:00:00Z")
        assert validate_sbom(sb) == [], validate_sbom(sb)
        assert sb == build_sbom(tmp, "1.2.3", "v1.2.3", now="2026-01-01T00:00:00Z")
        names = [c["name"] for c in sb["components"]]
        assert "redstrike-cli" in names and "redstrike-skill-alpha" in names, names
        dist = tmp / "dist"
        dist.mkdir()
        (dist / "a.whl").write_bytes(b"wheel")
        (dist / "b.tar.gz").write_bytes(b"tar")
        rows = write_checksums(dist)
        assert [r["file"] for r in rows] == ["a.whl", "b.tar.gz"]
        assert verify_checksums(dist / "SHA256SUMS", dist) == []
        (dist / "b.tar.gz").write_bytes(b"tampered")
        assert any("mismatch" in e for e in verify_checksums(dist / "SHA256SUMS", dist))
        (dist / "b.tar.gz").unlink()
        assert any("missing" in e for e in verify_checksums(dist / "SHA256SUMS", dist))
    print("release.py selftest: OK")
    return 0


def main(argv=None) -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:  # noqa: BLE001
        pass
    ap = argparse.ArgumentParser(description="Deterministic release tooling (semver/changelog/SBOM/checksums).")
    sub = ap.add_subparsers(dest="cmd")
    c = sub.add_parser("check", help="verify a release tag (strict SemVer) matches package __version__")
    c.add_argument("--repo", default=str(ROOT))
    c.add_argument("--tag", required=True)
    c.add_argument("--version-file", default=None)
    c.add_argument("--json", action="store_true", dest="as_json")

    n = sub.add_parser("notes", help="generate release notes from CHANGELOG.md or git history")
    n.add_argument("--repo", default=str(ROOT))
    n.add_argument("--tag", required=True)
    n.add_argument("--out", default=None, help="write notes markdown here (default: stdout)")
    n.add_argument("--json", action="store_true", dest="as_json")

    s = sub.add_parser("sbom", help="write a deterministic CycloneDX 1.5 SBOM")
    s.add_argument("--repo", default=str(ROOT))
    s.add_argument("--tag", required=True)
    s.add_argument("--version", default=None, help="override package version (default: tag's SemVer)")
    s.add_argument("--out", required=True)

    ck = sub.add_parser("checksums", help="write SHA256SUMS for a dist directory")
    ck.add_argument("--dir", required=True)
    ck.add_argument("--out", default=None)

    vc = sub.add_parser("verify-checksums", help="verify SHA256SUMS against a dist directory")
    vc.add_argument("--file", required=True)
    vc.add_argument("--dir", default=None)

    sub.add_parser("selftest", help="offline release tooling self-check")

    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args(argv)
    try:
        if args.selftest or args.cmd == "selftest":
            return selftest()
        if args.cmd == "check":
            res = check_tag(args.repo, args.tag, version_file=args.version_file)
            if args.as_json:
                print(json.dumps(res, indent=2))
            elif res["ok"]:
                print(f"release tag OK: {res['tag']} == package version {res['version']}"
                      + (" (prerelease)" if res.get("prerelease") else ""))
            else:
                for e in res["errors"]:
                    print(f"[!] {e}", file=sys.stderr)
            return 0 if res["ok"] else 1
        if args.cmd == "notes":
            notes = build_notes(args.repo, args.tag)
            if args.out:
                _atomic_write(Path(args.out), notes["markdown"])
            if args.as_json:
                print(json.dumps(notes, indent=2))
            elif args.out:
                print(f"release notes ({notes['source']}) -> {args.out}")
            else:
                print(notes["markdown"], end="")
            return 0
        if args.cmd == "sbom":
            sem = parse_semver(args.tag)
            version = args.version or sem["version"]
            doc = build_sbom(args.repo, version, args.tag)
            errs = validate_sbom(doc)
            if errs:
                for e in errs:
                    print(f"[!] SBOM invalid: {e}", file=sys.stderr)
                return 1
            _atomic_write(Path(args.out), json.dumps(doc, indent=2, sort_keys=True) + "\n")
            print(f"CycloneDX {doc['specVersion']} SBOM -> {args.out} "
                  f"({len(doc['components'])} component(s), serial {doc['serialNumber']})")
            return 0
        if args.cmd == "checksums":
            rows = write_checksums(args.dir, args.out)
            print(f"SHA256SUMS -> {Path(args.out).resolve() if args.out else Path(args.dir).resolve() / 'SHA256SUMS'} "
                  f"({len(rows)} artifact(s))")
            return 0
        if args.cmd == "verify-checksums":
            errs = verify_checksums(args.file, args.dir)
            if errs:
                for e in errs:
                    print(f"[!] {e}", file=sys.stderr)
                return 1
            print("checksums OK")
            return 0
    except ReleaseError as e:
        print(f"[!] {e}", file=sys.stderr)
        return 2
    ap.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
