#!/usr/bin/env python3
"""
scan_import.py -- import a STATIC offline scanner run into the engagement's recon surface. Stdlib only.

WHY THIS EXISTS:
  Operators routinely run large offline sweeps with standard tooling -- an nmap service scan, an httpx
  liveness/enrichment pass, an ffuf content brute-force, a nuclei template run. Those outputs hold hosts,
  ports, live URLs and content paths (and, for nuclei, candidate weaknesses) that the LLM executor cannot
  cheaply re-derive -- a 50k-line sweep would blow the context window and expose the model to target-authored
  text. Before this module there was no way to fold that output into the hunt, so every locus beyond what the
  model happened to re-crawl was silently lost. `scan_import` parses the native output DETERMINISTICALLY
  (no LLM), extracts ONLY typed fields, and writes:
    * recon-import/scan_surface.json  -- discovered endpoints/hosts/params -> `surface.load_recon_surfaces`
      folds them into the coverage ledger so the hunt MUST account for them (SURFACE only, never a finding).
    * recon-import/scan_leads.jsonl   -- UNVERIFIED scanner matches (nuclei) as leads the executor must
      RE-CONFIRM through the normal gated executor + reviewer pipeline. A scanner match is a LEAD, not a
      finding, and never becomes one here.

TYPED-FIELDS-ONLY (anti-prompt-injection):
  Only typed fields are read and used for routing/scope: host, port, url, path, scheme, status, method,
  template-id, scanner-reported severity. Every TARGET-AUTHORED free-text field (a banner, page title, a
  nuclei match name/description, extracted results) is kept ONLY as one inert, length-capped string on the
  lead -- it is never parsed, never used for scope, routing or an action. A scanner-reported severity is
  recorded as `reported_severity` and is advisory: the real severity is set by the executor + CVSS after
  confirmation, never trusted from the scanner.

SAFETY:
  Redaction is NON-OPTIONAL -- every URL/path and the inert note are run through the SAME `redact_text` choke
  point the proxy-context path uses before anything is written. nmap XML is parsed with no DOCTYPE/entity
  expansion (DOCTYPE is rejected) so a crafted scan file can't XML-bomb the importer. The ingest adds SURFACE
  + unverified LEADS only; scope is enforced downstream (the surface ledger + the scope gate), exactly as for
  an imported proxy capture.

FORMATS (autodetected):
  * nmap XML (`nmap -oX`)          -- open ports + services; http(s) services become URL endpoints.
  * nuclei JSONL (`-jsonl`)        -- one match per line -> an endpoint (matched-at) + an unverified lead.
  * httpx JSON/JSONL (`-json`)     -- live URLs (+ status/title/tech as inert context) -> endpoints.
  * ffuf JSON (`-o out.json`)      -- discovered content paths -> endpoints.

`python scripts/scan_import.py <scan-file> --engagement <dir>`   imports a scan.
`python scripts/scan_import.py <scan-file> --dry-run`            prints the parsed surface + leads as JSON.
`python scripts/scan_import.py --selftest`                       runs the self-test (no network, no writes).
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import hashlib
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit, parse_qsl

# atomic_write (sibling): resolve the same way proxy_import.py / surface.py do, so this runs both as
# `python scripts/scan_import.py` and when imported with scripts/ on sys.path (the CLI loader).
try:
    from atomicio import atomic_write
except ImportError:  # pragma: no cover - only under path-based loading without scripts/ on sys.path
    import importlib.util as _ilu
    _aspec = _ilu.spec_from_file_location("atomicio", str(Path(__file__).resolve().parent / "atomicio.py"))
    _amod = _ilu.module_from_spec(_aspec)
    _aspec.loader.exec_module(_amod)
    atomic_write = _amod.atomic_write


def _load_redact():
    """Load `redact_text` from cli/redstrike_cli/audit.py -- THE non-optional redaction choke point (the
    same one the live proxy-context export uses). Prefers the package import, falls back to a path-load so a
    standalone `python scripts/scan_import.py` run (and the unit tests) still resolve it."""
    try:
        mod = __import__("redstrike_cli.audit", fromlist=["redact_text"])
        return getattr(mod, "redact_text")
    except Exception:
        pass
    import importlib.util as _ilu
    p = Path(__file__).resolve().parents[1] / "cli" / "redstrike_cli" / "audit.py"
    spec = _ilu.spec_from_file_location("_rs_scanimport_audit", str(p))
    mod = _ilu.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return getattr(mod, "redact_text")


redact_text = _load_redact()

_NOTE_CAP = 300          # inert free-text note length cap (target-authored text, never parsed)
_HTTP_SVCS = {"http", "https", "http-alt", "http-proxy", "https-alt", "ssl/http", "http-mgmt", "websocket"}


# ------------------------------- small helpers ------------------------------- #
def _utc_now_str(now: datetime | None = None) -> str:
    return (now or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _inert(s, cap: int = _NOTE_CAP) -> str:
    """A TARGET-AUTHORED free-text value reduced to one inert, redacted, length-capped single-line string.
    Never parsed, never routed on -- only carried for operator context on a lead."""
    t = ("" if s is None else str(s)).replace("\r", " ").replace("\n", " ").strip()
    t = re.sub(r"\s+", " ", t)
    if len(t) > cap:
        t = t[:cap] + "…"
    return redact_text(t) if t else ""


def _norm_url(url: str) -> str:
    """Redacted, trimmed URL string (query values are redacted by redact_text; structure kept)."""
    return redact_text(str(url or "").strip())


def _params_from_url(url: str):
    """Observed query param NAMES from a URL (names only -- never values, safe before/after redaction)."""
    names, seen = [], set()
    try:
        q = urlsplit(str(url or "")).query
    except Exception:
        q = ""
    for k, _v in parse_qsl(q or "", keep_blank_values=True):
        if k and k not in seen:
            seen.add(k)
            names.append(k)
    return names


# ------------------------------- nmap XML ------------------------------- #
def parse_nmap_xml(text: str) -> dict:
    """nmap `-oX`: open ports + services. http(s) services -> URL endpoints; other open ports -> service
    leads (inert). Returns {endpoints, hosts, leads}."""
    if re.search(r"<!DOCTYPE", text or "", re.IGNORECASE):
        raise ValueError("DOCTYPE/entity declarations are not allowed in an imported scan XML")
    try:
        root = ET.fromstring(text)
    except ET.ParseError as e:
        raise ValueError(f"malformed nmap XML: {e}")
    endpoints, hosts, leads = [], [], []
    for host in root.iter("host"):
        # prefer a resolved hostname, else the IP address
        name = ""
        hn = host.find("hostnames/hostname")
        if hn is not None and hn.get("name"):
            name = hn.get("name")
        if not name:
            addr = host.find("address")
            name = addr.get("addr") if addr is not None else ""
        if not name:
            continue
        hosts.append(name)
        for port in host.iter("port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            portid = port.get("portid") or ""
            svc = port.find("service")
            svc_name = (svc.get("name") if svc is not None else "") or ""
            is_tls = bool(svc is not None and (svc.get("tunnel") == "ssl")) or svc_name in ("https", "ssl/http")
            if svc_name in _HTTP_SVCS or portid in ("80", "443", "8080", "8443", "8000"):
                scheme = "https" if (is_tls or portid in ("443", "8443")) else "http"
                default = (scheme == "https" and portid == "443") or (scheme == "http" and portid == "80")
                url = f"{scheme}://{name}" + ("" if default else f":{portid}") + "/"
                endpoints.append(url)
            elif portid:
                # a non-HTTP open port is a service lead (inert) -- surface for the operator, not a finding
                prod = _inert(" ".join(x for x in [svc_name,
                               (svc.get("product") if svc is not None else ""),
                               (svc.get("version") if svc is not None else "")] if x))
                leads.append({"scanner": "nmap", "type": "open-port", "host": name, "port": portid,
                              "reported_severity": "info", "note": prod})
    return {"endpoints": endpoints, "hosts": hosts, "leads": leads}


# ------------------------------- nuclei JSONL ------------------------------- #
def parse_nuclei(rows: list) -> dict:
    """nuclei `-jsonl`: one match per object. matched-at -> endpoint; the match -> an UNVERIFIED lead."""
    endpoints, leads = [], []
    for o in rows:
        if not isinstance(o, dict):
            continue
        tid = o.get("template-id") or o.get("templateID") or o.get("template_id")
        matched = o.get("matched-at") or o.get("matched_at") or o.get("host") or ""
        if not (tid or matched):
            continue
        info = o.get("info") if isinstance(o.get("info"), dict) else {}
        sev = str(info.get("severity") or o.get("severity") or "unknown").lower()
        url = _norm_url(matched)
        if url and "://" in url:
            endpoints.append(url)
        note_src = info.get("name") or info.get("description") or o.get("matcher-name") or ""
        leads.append({
            "scanner": "nuclei",
            "type": "template-match",
            "template_id": _inert(tid, 120),
            "host": _inert(o.get("host") or urlsplit(url).netloc, 120),
            "url": url,
            "reported_severity": sev if sev in ("info", "low", "medium", "high", "critical") else "unknown",
            "note": _inert(note_src),
        })
    return {"endpoints": endpoints, "hosts": [], "leads": leads}


# ------------------------------- httpx JSON/JSONL ------------------------------- #
def parse_httpx(rows: list) -> dict:
    """httpx `-json`: live URLs (+ status/title/webserver/tech as inert context). Pure surface -> endpoints."""
    endpoints, leads = [], []
    for o in rows:
        if not isinstance(o, dict):
            continue
        url = o.get("url") or o.get("input") or ""
        if not url:
            continue
        nurl = _norm_url(url)
        endpoints.append(nurl)
        # a light lead carrying inert liveness context (status/title/tech) -- never routed, operator context
        status = o.get("status-code") or o.get("status_code") or o.get("status")
        tech = o.get("tech") or o.get("technologies") or []
        bits = []
        if status is not None:
            bits.append(f"status={status}")
        if o.get("title"):
            bits.append(f"title={o.get('title')}")
        if o.get("webserver"):
            bits.append(f"server={o.get('webserver')}")
        if tech:
            bits.append("tech=" + ",".join(str(t) for t in (tech if isinstance(tech, list) else [tech]))[:120])
        if bits:
            leads.append({"scanner": "httpx", "type": "live-host", "url": nurl,
                          "reported_severity": "info", "note": _inert(" · ".join(bits))})
    return {"endpoints": endpoints, "hosts": [], "leads": leads}


# ------------------------------- ffuf JSON ------------------------------- #
def parse_ffuf(data: dict) -> dict:
    """ffuf `-o out.json`: discovered content paths -> endpoints (content-discovery surface)."""
    endpoints = []
    for r in (data.get("results") or []):
        if not isinstance(r, dict):
            continue
        url = r.get("url") or ""
        if url:
            endpoints.append(_norm_url(url))
    return {"endpoints": endpoints, "hosts": [], "leads": []}


# ------------------------------- autodetect + normalize ------------------------------- #
def _iter_jsonl(text: str) -> list:
    """Parse JSONL (one object per line); tolerant of blank lines + a trailing newline."""
    out = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            out.append(json.loads(line))
        except Exception:
            continue
    return out


def detect_format(text: str) -> str:
    """Autodetect: nmap XML vs ffuf JSON vs nuclei/httpx JSONL. Raises ValueError on unrecognized."""
    s = (text or "").lstrip("﻿ \t\r\n")
    if not s:
        raise ValueError("empty input -- no scan output to import")
    if s[0] == "<":
        if "<nmaprun" in s[:400] or "<host" in s[:2000]:
            return "nmap"
        raise ValueError("XML input is not an nmap -oX run (no <nmaprun>)")
    # whole-document JSON: ffuf is an object with a results[] array; a single httpx object is also valid JSON
    if s[0] == "{":
        try:
            data = json.loads(s)
        except Exception:
            data = None
        if isinstance(data, dict):
            if isinstance(data.get("results"), list):
                return "ffuf"
            if data.get("url") or data.get("template-id") or data.get("template_id"):
                return "nuclei" if (data.get("template-id") or data.get("template_id")) else "httpx"
    # line-delimited JSON: nuclei (template-id present) vs httpx (url without template-id)
    rows = _iter_jsonl(s)
    if rows:
        first = rows[0] if isinstance(rows[0], dict) else {}
        if first.get("template-id") or first.get("templateID") or first.get("template_id"):
            return "nuclei"
        if first.get("url") or first.get("input") or first.get("host"):
            return "httpx"
    raise ValueError("unrecognized scan format (expected nmap -oX, nuclei -jsonl, httpx -json, or ffuf JSON)")


def normalize(text: str, fmt: str | None = None) -> dict:
    """Autodetect (or use `fmt`) and parse scan output to {endpoints, hosts, leads} (already redacted)."""
    fmt = fmt or detect_format(text)
    if fmt == "nmap":
        return parse_nmap_xml(text)
    if fmt == "ffuf":
        return parse_ffuf(json.loads(text))
    if fmt == "nuclei":
        s = text.lstrip("﻿ \t\r\n")
        rows = [json.loads(s)] if s[:1] == "{" and "\n" not in s.strip() else _iter_jsonl(text)
        return parse_nuclei(rows)
    if fmt == "httpx":
        s = text.lstrip("﻿ \t\r\n")
        rows = [json.loads(s)] if s[:1] == "{" and "\n" not in s.strip() else _iter_jsonl(text)
        return parse_httpx(rows)
    raise ValueError(f"unknown scan format: {fmt}")


# ------------------------------- merge / idempotency ------------------------------- #
def _dedup(seq):
    out, seen = [], set()
    for v in seq or []:
        k = v if isinstance(v, str) else json.dumps(v, sort_keys=True)
        if k not in seen:
            seen.add(k)
            out.append(v)
    return out


def _lead_key(ld: dict):
    """Identity of a lead for idempotent append: scanner + type + template/host/url/port."""
    return (str(ld.get("scanner", "")), str(ld.get("type", "")), str(ld.get("template_id", "")),
            str(ld.get("host", "")), str(ld.get("url", "")), str(ld.get("port", "")))


def _lead_id(ld: dict) -> str:
    return "lead-" + hashlib.sha1("\x00".join(_lead_key(ld)).encode("utf-8", "replace")).hexdigest()[:10]


def build_surface(parsed: dict, *, engagement_id: str, existing: dict | None = None,
                  now: datetime | None = None) -> dict:
    """The recon-import/scan_surface.json object: union of discovered endpoints/hosts (idempotent)."""
    existing = existing or {}
    endpoints = _dedup(list(existing.get("endpoints") or []) + list(parsed.get("endpoints") or []))
    hosts = _dedup(list(existing.get("hosts") or []) + list(parsed.get("hosts") or []))
    return {
        "engagement": engagement_id or existing.get("engagement") or "",
        "generated_at": _utc_now_str(now),
        "source": "scan-import",
        "endpoints": endpoints,
        "hosts": hosts,
    }


def merge_leads(existing: list, incoming: list):
    """Append each incoming lead not already present (by `_lead_key`). Returns (merged, added)."""
    out = [l for l in (existing or []) if isinstance(l, dict)]
    seen = {_lead_key(l) for l in out}
    added = 0
    for ld in incoming or []:
        k = _lead_key(ld)
        if k in seen:
            continue
        seen.add(k)
        ld = dict(ld)
        ld.setdefault("id", _lead_id(ld))
        ld.setdefault("verified", False)       # a scanner match is a LEAD until an executor+reviewer confirm it
        out.append(ld)
        added += 1
    return out, added


def _read_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def import_scan(src_file, eng_dir, *, engagement_id: str | None = None,
                now: datetime | None = None, write: bool = True) -> dict:
    """Import a scanner output file into <eng_dir>/recon-import/{scan_surface.json,scan_leads.jsonl}
    (redacted, idempotent). `write=False` does everything but the write (dry run)."""
    eng_dir = Path(eng_dir)
    text = Path(src_file).read_text(encoding="utf-8", errors="replace")
    fmt = detect_format(text)
    parsed = normalize(text, fmt)

    out_dir = eng_dir / "recon-import"
    surf_path = out_dir / "scan_surface.json"
    leads_path = out_dir / "scan_leads.jsonl"

    existing_surf = _read_json(surf_path) or {}
    surface = build_surface(parsed, engagement_id=engagement_id or eng_dir.name,
                            existing=existing_surf, now=now)

    existing_leads = []
    if leads_path.is_file():
        for line in leads_path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if line:
                try:
                    existing_leads.append(json.loads(line))
                except Exception:
                    pass
    merged_leads, added_leads = merge_leads(existing_leads, parsed.get("leads") or [])

    if write:
        atomic_write(surf_path, json.dumps(surface, indent=2) + "\n")
        atomic_write(leads_path, "".join(json.dumps(l) + "\n" for l in merged_leads))
    return {
        "format": fmt,
        "endpoints": len(surface.get("endpoints") or []),
        "hosts": len(surface.get("hosts") or []),
        "leads_added": added_leads,
        "leads_total": len(merged_leads),
        "surface_path": str(surf_path),
        "leads_path": str(leads_path),
        "surface": surface,
        "leads": merged_leads,
    }


# ------------------------------- selftest + CLI ------------------------------- #
_SAMPLE_NMAP = (
    '<?xml version="1.0"?>\n<nmaprun scanner="nmap">\n'
    '<host><address addr="1.2.3.4" addrtype="ipv4"/>'
    '<hostnames><hostname name="app.example.com" type="user"/></hostnames>'
    '<ports>'
    '<port protocol="tcp" portid="443"><state state="open"/>'
    '<service name="https" product="nginx" tunnel="ssl"/></port>'
    '<port protocol="tcp" portid="22"><state state="open"/>'
    '<service name="ssh" product="OpenSSH" version="8.9"/></port>'
    '<port protocol="tcp" portid="3306"><state state="closed"/><service name="mysql"/></port>'
    '</ports></host></nmaprun>\n'
)
_SAMPLE_NUCLEI = (
    json.dumps({"template-id": "tech-detect", "info": {"name": "Nginx", "severity": "info"},
                "host": "app.example.com", "matched-at": "https://app.example.com/"}) + "\n"
    + json.dumps({"template-id": "exposed-git", "info": {"name": ".git exposed", "severity": "medium"},
                  "host": "app.example.com",
                  "matched-at": "https://app.example.com/.git/config?token=SECRET123456789abcdef"}) + "\n"
)
_SAMPLE_HTTPX = (
    json.dumps({"url": "https://app.example.com/", "status-code": 200, "title": "Home",
                "webserver": "nginx", "tech": ["Nginx", "React"]}) + "\n"
    + json.dumps({"url": "https://admin.example.com/login", "status_code": 401, "title": "Admin"}) + "\n"
)
_SAMPLE_FFUF = json.dumps({"results": [
    {"url": "https://app.example.com/admin", "status": 200, "input": {"FUZZ": "admin"}},
    {"url": "https://app.example.com/backup.zip", "status": 200, "input": {"FUZZ": "backup.zip"}}]})


def selftest() -> None:
    # nmap: https:443 -> one URL endpoint (no :443 suffix); ssh:22 -> a service lead; closed 3306 skipped.
    nm = normalize(_SAMPLE_NMAP)
    assert nm["endpoints"] == ["https://app.example.com/"], nm["endpoints"]
    assert "app.example.com" in nm["hosts"], nm["hosts"]
    ssh = [l for l in nm["leads"] if l.get("port") == "22"]
    assert ssh and ssh[0]["type"] == "open-port" and "ssh" in ssh[0]["note"].lower(), nm["leads"]
    assert not any(l.get("port") == "3306" for l in nm["leads"]), "closed port must not be a lead"

    # nuclei: two matches -> two leads + the matched-at URLs as endpoints; the token in the URL is redacted.
    nu = normalize(_SAMPLE_NUCLEI)
    assert len(nu["leads"]) == 2, nu["leads"]
    git = [l for l in nu["leads"] if l["template_id"] == "exposed-git"][0]
    assert git["reported_severity"] == "medium", git
    blob = json.dumps(nu)
    assert "SECRET123456789abcdef" not in blob, "nuclei matched-at token leaked"
    assert "[REDACTED" in blob, "nuclei redaction did not fire"
    assert all(l.get("verified") is not True for l in nu["leads"])  # leads are unverified at parse time

    # httpx: live URLs -> endpoints; status/title/tech carried as an inert note.
    hx = normalize(_SAMPLE_HTTPX)
    assert "https://app.example.com/" in hx["endpoints"] and "https://admin.example.com/login" in hx["endpoints"], hx
    assert any("status=200" in (l.get("note") or "") for l in hx["leads"]), hx["leads"]

    # ffuf: discovered content paths -> endpoints; no leads.
    ff = normalize(_SAMPLE_FFUF)
    assert "https://app.example.com/admin" in ff["endpoints"], ff
    assert ff["leads"] == [], ff

    # idempotent lead merge: re-merging the same incoming adds nothing; ids + verified:false stamped.
    merged, a1 = merge_leads([], nu["leads"])
    _, a2 = merge_leads(merged, nu["leads"])
    assert a1 == 2 and a2 == 0, (a1, a2)
    assert all(m.get("id", "").startswith("lead-") and m["verified"] is False for m in merged), merged

    # surface union is idempotent (a re-import adds no duplicate endpoint).
    s1 = build_surface(nm, engagement_id="e")
    s2 = build_surface(nm, engagement_id="e", existing=s1)
    assert s1["endpoints"] == s2["endpoints"], (s1["endpoints"], s2["endpoints"])

    # detection errors are explicit.
    for bad in ("", "not a scan at all", "<notnmap/>"):
        try:
            detect_format(bad)
            raise AssertionError(f"expected ValueError for {bad!r}")
        except ValueError:
            pass

    print("scan_import selftest: OK")


def main(argv=None) -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
    except Exception:
        pass
    ap = argparse.ArgumentParser(
        description="Import a static scanner run (nmap -oX / nuclei -jsonl / httpx -json / ffuf JSON) into "
                    "recon-import/ as redacted, coverage-tracked surface + unverified leads.")
    ap.add_argument("file", nargs="?", help="the scan output file (format autodetected)")
    ap.add_argument("--engagement", metavar="DIR", help="engagement directory to merge the scan into")
    ap.add_argument("--dry-run", action="store_true", help="print the parsed surface + leads as JSON; write nothing")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args(argv)

    if args.selftest:
        selftest()
        return 0
    if not args.file:
        ap.error("need a scan output <file> (or --selftest)")
    src = Path(args.file)
    if not src.is_file():
        print(f"[!] scan file not found: {src}")
        return 2
    try:
        if args.dry_run or not args.engagement:
            text = src.read_text(encoding="utf-8", errors="replace")
            fmt = detect_format(text)
            parsed = normalize(text, fmt)
            print(json.dumps({"format": fmt, "endpoints": parsed["endpoints"],
                              "hosts": parsed["hosts"], "leads": parsed["leads"]}, indent=2))
            if not args.engagement:
                print("# dry run: pass --engagement <dir> to merge into recon-import/", file=sys.stderr)
            return 0
        res = import_scan(str(src), args.engagement, engagement_id=Path(args.engagement).name)
    except ValueError as e:
        print(f"[!] could not import scan: {e}")
        return 2
    print(f"# scan import -- {res['format'].upper()}: {res['endpoints']} endpoint(s), {res['hosts']} host(s), "
          f"+{res['leads_added']} new lead(s) of {res['leads_total']} -> {res['surface_path']} "
          f"(redacted · source=scan-import · leads UNVERIFIED)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
