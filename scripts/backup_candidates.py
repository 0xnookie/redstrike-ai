#!/usr/bin/env python3
"""
backup_candidates.py -- derive BACKUP / SWAP / SOURCE-ARCHIVE candidate paths from discovered files + dirs.

WHY THIS EXISTS (the recall leak it closes):
  Recon discovers a live FILE (`/js/app.js`, `/config.php`) or DIR (`/uploads/`), but the single most common
  class of accidental exposure is the TWIN of that resource an operator left behind: an editor swap file
  (`app.js~`, `.config.php.swp`), a suffix backup (`config.php.bak`, `app.js.old`), a source archive
  (`app.zip`, `backup.sql`), a dotfiled copy (`.env`), or a VCS/metadata leak inside a directory
  (`/uploads/.git/HEAD`, `/uploads/.DS_Store`). Those twins are NEVER linked, so a crawl never finds them --
  yet they sit one deterministic string-permutation away from a file we already know exists. This turns each
  discovered file/dir into the bounded set of backup/source permutations for the fuzzer to probe.

WHAT IT DOES:
  Reads the discovered endpoints/crawl (content-discovery endpoints.txt / crawl.txt / historical URLs +
  content.json routes + js-analysis endpoints), de-scopes to the in-scope hosts, classifies each path as a
  FILE (has an extension / is a dotfile) or a DIR, and emits the backup/swap/archive permutation set for
  each -- plus the once-per-host root-level full-app archives (`<host>.zip`, `backup.zip`, `backup.sql`,
  `backup_<YYYY>.zip`). De-duped and capped per run so a probe sweep stays WAF-safe. Writes:
    * backup_candidates.json -- {candidates:[{value,kind,source,rationale}], surface_items:[...], count:N}
    * backup_candidates.txt  -- one candidate path per line (`#`-comments allowed), for a raw fuzzer feed.

WHAT IT IS NOT:
  Not a finding and not a confirmation. Every emitted path is a LEAD -- it asserts NOTHING about whether the
  backup exists; the exposed-surface / fuzzing executor must still fetch it and confirm a real exposure by a
  response-body signature. Deterministic: filesystem in, JSON out. Stdlib only, `python -I` safe.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
import posixpath
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

# --------------------------------------------------------------------------- permutation banks
# Suffix backups appended to the FULL filename (`config.php` + `.bak` -> `config.php.bak`). The lone
# underscore form (`_bak`) is appended without a dot, matching the `file.ext_bak` convention.
SUFFIX_BACKUPS = (
    ".bak", ".old", ".orig", ".save", ".saved", ".backup", ".bkp", ".bk", ".tmp", ".temp", ".copy",
    ".1", ".2", ".new", ".dist", ".sample", ".example", ".inc", ".disabled", "_bak",
)
# Basename-swap archives: strip the file's extension, replace it with an archive/backup extension
# (`app.js` -> `app.zip`). The classic "they zipped the whole file under its base name" permutation.
BASENAME_SWAP_ARCHIVES = (".bak", ".zip", ".tar.gz", ".tgz", ".rar", ".7z")
# Archive-OF-file: keep the full name, append an archive extension (`app.js` -> `app.js.zip`).
ARCHIVE_OF_FILE = (".zip", ".gz", ".tar.gz")
# Literal root-level, once-per-host full-app archives (host-less, served at `/`).
ROOT_LITERAL_ARCHIVES = ("www.zip", "html.zip", "public_html.tar.gz", "webroot.zip", "backup.zip", "backup.sql")

MAX_CANDIDATES = 2000  # global cap per run so a probe sweep stays WAF-safe


# --------------------------------------------------------------------------- scope helpers (mirror redirect_candidates)
def _norm_domains(scope_domains) -> list:
    out = []
    for d in scope_domains or []:
        d = str(d or "").strip().lower().lstrip("*.").rstrip(".")
        if d:
            out.append(d)
    return out


def _host_in_scope(host, scope_domains) -> bool:
    """A candidate LIVES on this host. No scope known or a host-less/relative path -> keep (bare paths are
    in-scope by construction)."""
    doms = _norm_domains(scope_domains)
    h = str(host or "").strip().lower().split(":", 1)[0]
    if not doms or not h:
        return True
    return any(h == d or h.endswith("." + d) for d in doms)


def _scope_domains(eng: Path) -> list:
    for name in ("scope.yaml", "scope.yml"):
        p = eng / name
        if not p.is_file():
            continue
        doms, in_block = [], False
        for ln in p.read_text(encoding="utf-8", errors="replace").splitlines():
            st = ln.strip()
            if re.match(r"^(in_scope|out_of_scope)\s*:", st):
                in_block = st.startswith("in_scope")
                continue
            if in_block:
                m = re.match(r"^-\s*(['\"]?)([A-Za-z0-9.*_-]+)\1\s*$", st)
                if m:
                    doms.append(m.group(2))
        if doms:
            return doms
    return []


# --------------------------------------------------------------------------- url -> (host, path)
def _host_and_path(u) -> tuple:
    """(host, path) from a URL/endpoint string, tolerant of a scheme-less 'host/path' and a bare '/path'.
    Query + fragment are dropped (a backup permutation is of the RESOURCE, not its query)."""
    s = str(u or "").strip()
    if not s:
        return "", ""
    if "://" in s or s.startswith("//"):
        url = s
    elif s.startswith("/"):
        url = s
    elif re.match(r"^[a-z0-9.\-]+\.[a-z]", s, re.I):
        url = "//" + s  # scheme-less 'host[/path]'
    else:
        url = s
    parts = urlsplit(url)
    host = (parts.netloc or "").lower()
    if parts.scheme or parts.netloc:
        path = parts.path or "/"
    else:
        path = s.split("?", 1)[0].split("#", 1)[0] or "/"
    if not path.startswith("/"):
        path = "/" + path
    return host, path


# --------------------------------------------------------------------------- file / dir classification
def is_file_segment(name: str) -> bool:
    """A path's last segment names a FILE if it has an extension OR is a dotfile (`.env`, `.htaccess`)."""
    if not name:
        return False
    _stem, ext = os.path.splitext(name)
    if ext:
        return True
    return name.startswith(".") and len(name) > 1


def _join(parent: str, child: str) -> str:
    if parent in ("", "/"):
        return "/" + child
    return parent.rstrip("/") + "/" + child


# --------------------------------------------------------------------------- permutation generators
def file_perms(path: str) -> list:
    """(candidate_path, rationale) backup/swap/archive permutations for a discovered FILE path."""
    rp = path.rstrip("/")
    name = posixpath.basename(rp)
    parent = posixpath.dirname(rp)
    stem, ext = os.path.splitext(name)
    ext_l = ext.lower()
    out = []

    def add(child, why):
        out.append((_join(parent, child), why))

    # editor / swap files
    add(name + "~", f"editor backup (~) of file {path}")
    add("." + name + ".swp", f"vim swap file of {path}")
    add("." + name + ".swo", f"vim swap file of {path}")
    add(name + ".swp", f"vim swap file of {path}")
    # suffix backups
    for suf in SUFFIX_BACKUPS:
        add(name + suf, f"suffix backup '{suf}' of {path}")
    # basename-swap archives (strip ext)
    for arc in BASENAME_SWAP_ARCHIVES:
        add(stem + arc, f"archive of {path} with extension swapped for '{arc}'")
    # archive-of-file (keep full name)
    for arc in ARCHIVE_OF_FILE:
        add(name + arc, f"archive of {path} ('{arc}')")
    # dotfile-hide
    add("." + name, f"dotfile-hidden copy of {path}")
    # source maps for client assets
    if ext_l in (".js", ".css"):
        add(name + ".map", f"source map for {path}")
    # config-specific permutations
    nl = name.lower()
    if nl in ("config.php", "wp-config.php"):
        for suf in (".bak", ".old", ".save", ".txt"):
            add(name + suf, f"config backup '{suf}' of {path}")
        add(name + "~", f"config editor backup (~) of {path}")
    elif nl == "web.config":
        for suf in (".bak", ".old"):
            add(name + suf, f"config backup '{suf}' of {path}")
    elif nl in (".env.example", ".env.sample"):
        for e in (".env", ".env.local", ".env.prod", ".env.dev", ".env.backup"):
            add(e, f"environment file derived from template {path}")
    return out


def dir_perms(path: str) -> list:
    """(candidate_path, rationale) backup/archive/metadata permutations for a discovered DIR path."""
    dirp = path.rstrip("/") or "/"
    if dirp == "/":
        return []  # web root -> covered by root_archives
    name = posixpath.basename(dirp)
    parent = posixpath.dirname(dirp)
    out = [
        (dirp + ".zip", f"archive of directory {path}"),
        (dirp + ".tar.gz", f"archive of directory {path}"),
        (_join(parent, name + "_old") + "/", f"backup sibling of directory {path}"),
        (_join(parent, name + "-backup") + "/", f"backup sibling of directory {path}"),
        (dirp + "/.DS_Store", f"macOS directory metadata inside {path}"),
        (dirp + "/.git/HEAD", f"exposed VCS metadata inside {path}"),
    ]
    return out


def _site_label(host: str) -> str:
    parts = [p for p in str(host or "").split(".") if p]
    if parts and parts[0] == "www":
        parts = parts[1:]
    return parts[0] if parts else ""


def _recent_years(ref_year=None, n: int = 2) -> list:
    if ref_year is None:
        ref_year = _dt.datetime.now(_dt.timezone.utc).year
    return [ref_year - i for i in range(n)]


def root_archives(hosts, ref_year=None) -> list:
    """Once-per-host root-level full-app archive candidates (served at `/`)."""
    out = []
    for lit in ROOT_LITERAL_ARCHIVES:
        out.append(("/" + lit, f"root-level full-app archive '{lit}'"))
    for y in _recent_years(ref_year):
        out.append((f"/backup_{y}.zip", f"root-level dated backup archive for {y}"))
    seen = set()
    for h in sorted({str(x or "").lower().split(":", 1)[0] for x in hosts if x}):
        if not h or h in seen:
            continue
        seen.add(h)
        out.append((f"/{h}.zip", f"root-level full-app archive named after host '{h}'"))
        label = _site_label(h)
        if label and label != h:
            out.append((f"/{label}.zip", f"root-level full-app archive named after site '{label}'"))
    return out


def permutations_for(path: str) -> list:
    """All backup permutations for one discovered path (FILE or DIR), as (candidate_path, rationale)."""
    name = posixpath.basename(path.rstrip("/"))
    if not name:
        return []
    return file_perms(path) if is_file_segment(name) else dir_perms(path)


# --------------------------------------------------------------------------- core build
def harvest(endpoints, scope_domains=None, ref_year=None, max_candidates=MAX_CANDIDATES) -> list:
    """Turn discovered endpoint strings into de-duped, capped backup candidates. Out-of-scope hosts are
    dropped; the discovered paths themselves are never re-emitted as 'candidates'."""
    known_paths, hosts, pairs = set(), [], []
    for ep in endpoints:
        host, path = _host_and_path(ep)
        if not path:
            continue
        if not _host_in_scope(host, scope_domains):
            continue
        known_paths.add(path.rstrip("/") or "/")
        if host:
            hosts.append(host)
        pairs.append(path)

    best = {}  # value -> (kind, source, rationale)
    order = []
    for path in sorted(set(pairs)):
        for value, why in permutations_for(path):
            v = value.strip()
            if not v or v.rstrip("/") in known_paths:
                continue
            if v not in best:
                best[v] = ("endpoint", "content-discovery", why)
                order.append(v)
    for value, why in root_archives(hosts, ref_year):
        v = value.strip()
        if not v or v.rstrip("/") in known_paths:
            continue
        if v not in best:
            best[v] = ("endpoint", "content-discovery", why)
            order.append(v)

    out = []
    for v in order[:max_candidates]:
        kind, source, why = best[v]
        out.append({"value": v, "kind": kind, "source": source, "rationale": why})
    return out


def to_surface_items(candidates) -> list:
    """`{kind, value}` surface items for surface.py's loader (de-duped by value)."""
    items, seen = [], set()
    for c in candidates:
        v = c.get("value")
        if not v or v in seen:
            continue
        seen.add(v)
        items.append({"kind": c.get("kind", "endpoint"), "value": v})
    return items


# --------------------------------------------------------------------------- sources
def _read_lines(p: Path) -> list:
    try:
        return [ln.strip() for ln in p.read_text(encoding="utf-8", errors="replace").splitlines()
                if ln.strip() and not ln.strip().startswith("#")]
    except OSError:
        return []


def gather_endpoints(eng, extra_files, extra_urls) -> tuple:
    """Collect discovered endpoint strings (content-discovery + js-analysis + operator leads)."""
    eps, sources = [], []
    if eng:
        cd = eng / "content-discovery"
        for name in ("endpoints.txt", "crawl.txt", "urls.txt", "historical.txt", "gau.txt",
                     "wayback.txt", "redirect_leads.txt"):
            p = cd / name
            if p.is_file():
                eps += _read_lines(p)
                sources.append(str(p))
        cj = cd / "content.json"
        if cj.is_file():
            try:
                data = json.loads(cj.read_text(encoding="utf-8", errors="replace"))
                for r in (data.get("routes") or []) if isinstance(data, dict) else []:
                    if isinstance(r, dict) and r.get("path"):
                        eps.append(str(r["path"]))
                sources.append(str(cj))
            except (ValueError, OSError):
                pass
        for base in (eng / "js-analysis", eng):
            for findings in sorted(base.glob("out/*/findings")):
                ep = findings / "endpoints.jsonl"
                if ep.is_file():
                    for ln in _read_lines(ep):
                        try:
                            o = json.loads(ln)
                            v = (o.get("url") or o.get("path")) if isinstance(o, dict) else o
                            if v:
                                eps.append(v)
                        except (ValueError, TypeError):
                            continue
                    sources.append(str(ep))
    for f in extra_files or []:
        p = Path(f)
        if p.is_file():
            eps += _read_lines(p)
            sources.append(str(p))
    eps += list(extra_urls or [])
    if extra_urls:
        sources.append("--url")
    seen, uniq = set(), []
    for e in eps:
        if e not in seen:
            seen.add(e)
            uniq.append(e)
    return uniq, sources


def build(eng, extra_files=None, extra_urls=None, max_candidates=MAX_CANDIDATES, ref_year=None) -> dict:
    eng = Path(eng) if eng else None
    endpoints, sources = gather_endpoints(eng, extra_files, extra_urls)
    scope = _scope_domains(eng) if eng else []
    cands = harvest(endpoints, scope, ref_year=ref_year, max_candidates=max_candidates)
    return {
        "generated_at": _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "engagement": eng.name if eng else None,
        "sources": sources,
        "scope_domains": scope,
        "endpoint_count": len(endpoints),
        "candidates": cands,
        "surface_items": to_surface_items(cands),
        "count": len(cands),
    }


def _write_txt(path: Path, candidates) -> None:
    lines = ["# backup/source candidate paths -- one per line; LEADS for the fuzzer, not confirmations.",
             "# generated by scripts/backup_candidates.py"]
    lines += [c["value"] for c in candidates]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser(description="Derive backup/source/archive candidate paths from discovered files + dirs.")
    ap.add_argument("--engagement", help="engagement dir; reads content-discovery/* + js-analysis + writes backup_candidates.{json,txt}")
    ap.add_argument("--crawl", action="append", default=[], metavar="FILE", help="extra endpoint/crawl file (repeatable)")
    ap.add_argument("--url", action="append", default=[], metavar="URL", help="operator-surfaced endpoint (repeatable)")
    ap.add_argument("--out", help="output JSON path (default: <engagement>/content-discovery/backup_candidates.json)")
    ap.add_argument("--max", type=int, default=MAX_CANDIDATES, help=f"max candidates (default {MAX_CANDIDATES})")
    ap.add_argument("--json", action="store_true", dest="as_json", help="print the result to stdout")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()

    if args.selftest:
        selftest()
        return 0

    eng = Path(args.engagement) if args.engagement else None
    if not (eng or args.crawl or args.url):
        ap.error("need --engagement, --crawl, or --url")
    result = build(eng, args.crawl, args.url, max_candidates=args.max)

    out = Path(args.out) if args.out else (eng / "content-discovery" / "backup_candidates.json" if eng else None)
    if out:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        _write_txt(out.with_name("backup_candidates.txt"), result["candidates"])
        print(f"wrote {out}: {result['count']} candidate(s) from {result['endpoint_count']} endpoint(s)")
    if args.as_json or not out:
        print(json.dumps(result, indent=2))
    return 0


def selftest() -> None:
    # file vs dir classification
    assert is_file_segment("app.js")
    assert is_file_segment("config.php")
    assert is_file_segment(".env")           # dotfile
    assert is_file_segment(".env.example")
    assert not is_file_segment("uploads")
    assert not is_file_segment("")

    # app.js -> suffix backup .bak AND the source map
    vals = {v for v, _ in file_perms("/js/app.js")}
    assert "/js/app.js.bak" in vals, vals
    assert "/js/app.js.map" in vals, vals
    assert "/js/app.js~" in vals, vals
    assert "/js/app.zip" in vals, vals           # basename-swap archive
    assert "/js/.app.js.swp" in vals, vals       # vim swap
    assert "/js/.app.js" in vals, vals           # dotfile-hide
    # a .css asset gets a .css.map, a .js does too, but a .png does NOT
    assert "/a/style.css.map" in {v for v, _ in file_perms("/a/style.css")}
    assert not any(v.endswith(".map") for v, _ in file_perms("/a/logo.png"))

    # config.php -> the config-specific .bak AND the php-only .txt rename
    cvals = {v for v, _ in file_perms("/config.php")}
    assert "/config.php.bak" in cvals, cvals
    assert "/config.php.txt" in cvals, cvals     # config-specific, not in the generic set
    # .env.example -> derives the real env files
    evals = {v for v, _ in file_perms("/.env.example")}
    assert "/.env" in evals and "/.env.prod" in evals, evals

    # a directory -> archive + sibling backup dir + VCS/metadata leak
    dvals = {v for v, _ in dir_perms("/uploads/")}
    assert "/uploads.zip" in dvals, dvals
    assert "/uploads_old/" in dvals, dvals
    assert "/uploads/.git/HEAD" in dvals, dvals
    assert "/uploads/.DS_Store" in dvals, dvals

    # root archives once per host (pinned year so the check is deterministic)
    rvals = {v for v, _ in root_archives(["www.example.com"], ref_year=2026)}
    assert "/backup.zip" in rvals and "/backup.sql" in rvals, rvals
    assert "/backup_2026.zip" in rvals and "/backup_2025.zip" in rvals, rvals
    assert "/www.example.com.zip" in rvals, rvals
    assert "/example.zip" in rvals, rvals         # site-label archive

    # end-to-end harvest de-scopes + never re-emits a discovered path
    cands = harvest([
        "https://www.example.com/js/app.js",
        "https://www.example.com/uploads/",
        "https://evil-oos.example/secret.php",     # out of scope -> dropped
    ], scope_domains=["www.example.com"], ref_year=2026)
    cvals2 = {c["value"] for c in cands}
    assert "/js/app.js.bak" in cvals2, cvals2
    assert "/uploads.zip" in cvals2, cvals2
    assert not any(c["value"].startswith("/secret") for c in cands), "OOS host leaked"
    assert "/js/app.js" not in cvals2, "a discovered path must not be re-emitted as a candidate"
    assert all(c["kind"] == "endpoint" for c in cands)

    items = to_surface_items(cands)
    assert all(it["kind"] == "endpoint" and it["value"] for it in items)
    assert len(items) == len({it["value"] for it in items})  # de-duped

    # the cap is honored
    capped = harvest(["https://www.example.com/js/app.js"], scope_domains=["www.example.com"],
                     ref_year=2026, max_candidates=5)
    assert len(capped) == 5, len(capped)

    print("backup_candidates selftest OK")


if __name__ == "__main__":
    sys.exit(main())
