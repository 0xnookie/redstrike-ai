"""Optional SQLite durable cross-engagement target-knowledge store (P1.3).

Engagements keep their authoritative state on disk under ``engagements/<id>/``. This module adds an
OPT-IN shared SQLite store (enabled by ``REDSTRIKE_STATE_DB`` / ``--state-db PATH``) that remembers
non-secret summaries across engagements:

  * ``engagements`` -- engagement id, scope hash, coverage profile/mission, updated timestamp;
  * ``targets``    -- hosts seen in scope/findings/surfaces per engagement;
  * ``findings``   -- finding id, host, category, severity, status/verdict, title (truncated),
                      updated timestamp (NO evidence bodies / credentials / raw traffic).

``sync_engagement(eng_dir)`` upserts one engagement's summary; ``lookup_target(host)`` returns what
other engagements recorded for a host; ``prior_knowledge(eng_dir)`` returns prior findings whose host
matches this engagement's in-scope domains/URLs (read-only context for the fresh-context handoff,
never a substitute for re-verification). Disabled (no file I/O) when no db path is configured.

Stdlib only (sqlite3).
"""
from __future__ import annotations

import datetime as _dt
import fnmatch
import hashlib
import json
import os
import sqlite3
from pathlib import Path
from urllib.parse import urlsplit

ENV_DB = "REDSTRIKE_STATE_DB"
DEFAULT_REL = "state/redstrike.sqlite3"
SCHEMA_VERSION = 1


def _utcnow() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def default_db_path(env=None) -> Path | None:
    """Explicit ``REDSTRIKE_STATE_DB`` env path, else the default under ~/.redstrike/state/. The
    store is opt-in at the integration layer (callers only open it when a path is configured or an
    explicit --state-db is passed)."""
    e = env if env is not None else os.environ
    v = str(e.get(ENV_DB, "") or "").strip()
    if v:
        return Path(v).expanduser()
    return Path.home() / ".redstrike" / DEFAULT_REL


def _resolve_db(db_path=None) -> Path:
    if db_path is not None and str(db_path).strip():
        return Path(db_path).expanduser()
    p = default_db_path()
    assert p is not None
    return p


def connect(db_path=None) -> sqlite3.Connection:
    """Open/create the SQLite store and ensure schema. Caller closes."""
    p = _resolve_db(db_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(p), timeout=10.0)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
    except Exception:
        pass
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
        CREATE TABLE IF NOT EXISTS engagements (
            engagement_id TEXT PRIMARY KEY,
            scope_sha256 TEXT,
            coverage_profile TEXT,
            mission TEXT,
            updated_at TEXT
        );
        CREATE TABLE IF NOT EXISTS targets (
            engagement_id TEXT NOT NULL,
            host TEXT NOT NULL,
            source TEXT,
            first_seen TEXT,
            last_seen TEXT,
            PRIMARY KEY (engagement_id, host)
        );
        CREATE TABLE IF NOT EXISTS findings (
            engagement_id TEXT NOT NULL,
            finding_id TEXT NOT NULL,
            host TEXT,
            category TEXT,
            severity TEXT,
            status TEXT,
            verdict TEXT,
            title TEXT,
            updated_at TEXT,
            PRIMARY KEY (engagement_id, finding_id)
        );
        CREATE INDEX IF NOT EXISTS idx_findings_host ON findings(host);
        CREATE INDEX IF NOT EXISTS idx_targets_host ON targets(host);
        """
    )
    try:
        conn.execute("INSERT OR IGNORE INTO meta(key, value) VALUES('schema_version', ?)",
                     (str(SCHEMA_VERSION),))
        conn.commit()
    except Exception:
        pass
    return conn


def _load_json(path: Path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:
        return None


def _load_scope(eng: Path) -> dict:
    s = _load_json(eng / "runtime" / "scope.json")
    if isinstance(s, dict):
        return s
    try:
        from . import yamlio
        d = yamlio.load(eng / "scope.yaml")
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def _host_of(value) -> str:
    s = str(value or "").strip().lower()
    if not s:
        return ""
    if "://" in s:
        try:
            return (urlsplit(s).hostname or "").strip().lower()
        except Exception:
            return ""
    s = s.split("/", 1)[0].split("?", 1)[0]
    if s.startswith("[") and "]" in s:
        s = s[1:s.index("]")]
    if s.count(":") == 1:
        s = s.split(":", 1)[0]
    return s


def _discover_findings(eng: Path) -> list[dict]:
    seen, out = set(), []
    docs = []
    root = eng / "findings.json"
    if root.is_file():
        docs.append(root)
    docs.extend(sorted(eng.glob("*/findings.json")))
    cons = eng / "report" / "findings_consolidated.json"
    if cons.is_file():
        docs.append(cons)
    for p in docs:
        doc = _load_json(p)
        if isinstance(doc, list):
            items = doc
        elif isinstance(doc, dict):
            items = list(doc.get("findings") or []) + list(doc.get("attack_chains") or [])
        else:
            continue
        for f in items:
            if not isinstance(f, dict):
                continue
            fid = str(f.get("id") or "")
            if not fid or fid in seen:
                continue
            seen.add(fid)
            out.append(f)
    return out


def _category(f: dict) -> str:
    c = f.get("category")
    if isinstance(c, dict):
        for k in ("cwe", "owasp", "wstg", "id", "name"):
            if c.get(k):
                return str(c[k])[:80]
    if isinstance(c, str) and c.strip():
        return c.strip()[:80]
    for k in ("class", "vuln_class"):
        if f.get(k):
            return str(f[k])[:80]
    return ""


def _scope_hosts(scope: dict) -> set:
    out = set()
    ins = scope.get("in_scope") or {}
    for d in ins.get("domains") or []:
        h = _host_of(str(d).replace("*.", ""))
        if h:
            out.add(h)
    for u in ins.get("urls") or []:
        h = _host_of(u)
        if h:
            out.add(h)
    return out


def _surface_hosts(eng: Path) -> set:
    out = set()
    led = _load_json(eng / "surface_ledger.json")
    surfaces = led.get("surfaces") if isinstance(led, dict) else None
    if isinstance(surfaces, list):
        for s in surfaces:
            if not isinstance(s, dict):
                continue
            h = _host_of(s.get("value") or s.get("url") or s.get("host") or "")
            if h:
                out.add(h)
    return out


def _scope_hash(eng: Path) -> str:
    for rel in ("scope.yaml", "runtime/scope.json"):
        p = eng / rel
        if p.is_file():
            try:
                return hashlib.sha256(p.read_bytes()).hexdigest()
            except OSError:
                pass
    return ""


def sync_engagement(eng_dir, db_path=None) -> dict:
    """Upsert one engagement's non-secret summary into the SQLite store. Idempotent. Returns counts
    {engagement_id, targets, findings}. Never raises on malformed engagement artifacts (treats as empty)."""
    eng = Path(eng_dir).resolve()
    eid = eng.name
    scope = _load_scope(eng)
    led = _load_json(eng / "coverage_ledger.json") or {}
    cov_profile = str((led.get("coverage_profile") if isinstance(led, dict) else "") or
                      scope.get("coverage_profile") or "full")
    mission = str(scope.get("mission") or "")
    now = _utcnow()
    findings = _discover_findings(eng)
    hosts: dict[str, str] = {}
    for h in _scope_hosts(scope):
        hosts.setdefault(h, "scope")
    for h in _surface_hosts(eng):
        hosts.setdefault(h, "surface")
    rows = []
    for f in findings:
        host = _host_of(f.get("asset") or f.get("host") or f.get("url") or f.get("endpoint") or "")
        if host:
            hosts.setdefault(host, "finding")
        verdict = str((f.get("review") or {}).get("verdict") or "")[:32]
        rows.append((eid, str(f.get("id") or "")[:80], host, _category(f),
                     str(f.get("severity") or "")[:24], str(f.get("status") or "")[:32], verdict,
                     str(f.get("title") or "")[:200], now))
    conn = connect(db_path)
    try:
        with conn:
            conn.execute(
                "INSERT INTO engagements(engagement_id, scope_sha256, coverage_profile, mission, updated_at) "
                "VALUES(?,?,?,?,?) ON CONFLICT(engagement_id) DO UPDATE SET "
                "scope_sha256=excluded.scope_sha256, coverage_profile=excluded.coverage_profile, "
                "mission=excluded.mission, updated_at=excluded.updated_at",
                (eid, _scope_hash(eng), cov_profile, mission, now))
            for host, src in hosts.items():
                conn.execute(
                    "INSERT INTO targets(engagement_id, host, source, first_seen, last_seen) VALUES(?,?,?,?,?) "
                    "ON CONFLICT(engagement_id, host) DO UPDATE SET source=excluded.source, "
                    "last_seen=excluded.last_seen",
                    (eid, host, src, now, now))
            for row in rows:
                conn.execute(
                    "INSERT INTO findings(engagement_id, finding_id, host, category, severity, status, "
                    "verdict, title, updated_at) VALUES(?,?,?,?,?,?,?,?,?) "
                    "ON CONFLICT(engagement_id, finding_id) DO UPDATE SET host=excluded.host, "
                    "category=excluded.category, severity=excluded.severity, status=excluded.status, "
                    "verdict=excluded.verdict, title=excluded.title, updated_at=excluded.updated_at", row)
    finally:
        conn.close()
    return {"engagement_id": eid, "targets": len(hosts), "findings": len(rows)}


def lookup_target(host, db_path=None) -> dict:
    """Return the store's recorded targets + findings for one exact host (across engagements)."""
    h = _host_of(host) or str(host or "").strip().lower()
    out = {"host": h, "engagements": [], "targets": [], "findings": []}
    if not h:
        return out
    conn = connect(db_path)
    try:
        for r in conn.execute(
                "SELECT engagement_id, scope_sha256, coverage_profile, mission, updated_at FROM engagements "
                "WHERE engagement_id IN (SELECT engagement_id FROM targets WHERE host=? "
                "UNION SELECT engagement_id FROM findings WHERE host=?) ORDER BY updated_at DESC",
                (h, h)):
            out["engagements"].append(dict(r))
        for r in conn.execute(
                "SELECT engagement_id, host, source, first_seen, last_seen FROM targets WHERE host=? "
                "ORDER BY last_seen DESC", (h,)):
            out["targets"].append(dict(r))
        for r in conn.execute(
                "SELECT engagement_id, finding_id, host, category, severity, status, verdict, title, updated_at "
                "FROM findings WHERE host=? ORDER BY updated_at DESC", (h,)):
            out["findings"].append(dict(r))
    finally:
        conn.close()
    return out


def _host_matches(host: str, pattern: str) -> bool:
    h, p = _host_of(host), _host_of(pattern)
    if not h or not p:
        return False
    if h == p:
        return True
    return h.endswith("." + p) or fnmatch.fnmatch(h, p)


def _in_scope_patterns(scope: dict) -> list[str]:
    ins = scope.get("in_scope") or {}
    pats = []
    for d in ins.get("domains") or []:
        s = str(d).strip().lower()
        if s:
            pats.append(s[2:] if s.startswith("*.") else s)
    for u in ins.get("urls") or []:
        h = _host_of(u)
        if h:
            pats.append(h)
    return pats


def prior_knowledge(eng_dir, db_path=None, *, max_items: int = 20) -> list[dict]:
    """Prior findings recorded by OTHER engagements for hosts matching this engagement's in-scope
    domains/URLs. Read-only context for the fresh-context handoff; never includes evidence/credentials.
    Returns [] when the store does not exist or has no prior rows (never creates a DB)."""
    db = _resolve_db(db_path)
    if not db.is_file():
        return []
    eng = Path(eng_dir).resolve()
    scope = _load_scope(eng)
    pats = _in_scope_patterns(scope)
    if not pats:
        return []
    out, seen = [], set()
    conn = connect(db)
    try:
        rows = conn.execute(
            "SELECT f.engagement_id, f.finding_id, f.host, f.category, f.severity, f.status, "
            "f.verdict, f.title, f.updated_at FROM findings f JOIN targets t ON t.engagement_id=f.engagement_id "
            "AND t.host=f.host WHERE f.engagement_id != ? ORDER BY f.updated_at DESC", (eng.name,))
        for r in rows:
            d = dict(r)
            host = d.get("host") or ""
            if not any(_host_matches(host, p) for p in pats):
                continue
            key = (host, d.get("category"), d.get("title"), d.get("engagement_id"))
            if key in seen:
                continue
            seen.add(key)
            out.append(d)
            if len(out) >= max_items:
                break
    finally:
        conn.close()
    return out


def list_engagements(db_path=None) -> list[dict]:
    """All synced engagement summaries (newest first). Returns [] when the store has no file."""
    db = _resolve_db(db_path)
    if not db.is_file():
        return []
    conn = connect(db)
    try:
        return [dict(r) for r in conn.execute(
            "SELECT engagement_id, scope_sha256, coverage_profile, mission, updated_at FROM engagements "
            "ORDER BY updated_at DESC")]
    finally:
        conn.close()
