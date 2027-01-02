#!/usr/bin/env python3
"""infra_map.py -- the post-recon TARGET-INFRASTRUCTURE graph aggregator.

See skills/_contract/target_infrastructure.schema.json. After recon, this reads the feeder
artifacts an engagement has gathered and ASSEMBLES one <engagement>/target_infrastructure.json:
a single unified, typed node/edge graph of the target's whole infrastructure -- hosts / IPs /
netblocks -> open ports & services -> tech stack -> known CVEs, plus web endpoints, DNS records,
cloud assets, and TLS certs, each fact carrying PROVENANCE and a stable, joinable id. The console's
Infrastructure view renders it.

WHAT IT IS NOT:
  * It is NOT a ledger. coverage.py is the SOLE ledger owner; this writes target_infrastructure.json
    only, never a coverage/surface ledger, never a floor. `ledger_owner` is a const marker.
  * It is NOT a finding producer. Like a recon feeder, every node here is CONTEXT (a fact a feeder
    asserted), never proof of a flaw.

STABLE IDS (deterministic, joinable across artifacts):
  host:<fqdn> . ip:<addr> . net:<cidr> . svc:<host>:<port>/<proto> . tech:<name>@<version> .
  cve:<CVE-ID>@<tech-id> . ep:<host><path> . dns:<type>:<name> . cloud:<provider>:<service>:<name> .
  cert:<host>:<port> . find:<id>. Endpoint nodes carry `surface_ref` back to the surface ledger id,
  so the infra graph and the coverage ledger stay consistent.

ROBUSTNESS:
  Every feeder is OPTIONAL and read best-effort; a missing or malformed file is skipped, never fatal.
  The 4 non-web feeders (service-enum, cloud, tls-attacks, subdomain-takeover) are read with tolerant
  readers that try common shapes and no-op when absent. An engagement with only host-discovery yields
  a host/ip/service/tech/cve graph; one with no feeders still writes a valid (near-empty) document.
  Stdlib only. Idempotent: --plan recomputes the derived graph.

    python scripts/infra_map.py --plan --engagement engagements/<id>   # assemble target_infrastructure.json
    python scripts/infra_map.py --selftest
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

TI_NAME = "target_infrastructure.json"

NODE_KINDS = ("host", "ip", "net", "service", "tech", "cve", "endpoint", "dns", "cloud_asset", "cert", "finding")
EDGE_RELS = ("resolves_to", "in_range", "exposes", "runs", "secured_by", "affected_by", "serves",
             "has_record", "owned_by", "has_finding")


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _read_json(p):
    if not p:
        return None
    try:
        return json.loads(Path(p).read_text(encoding="utf-8"))
    except Exception:
        return None


def _read_jsonl(p) -> list:
    out: list = []
    if not p:
        return out
    try:
        for line in Path(p).read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except Exception:
                pass
    except Exception:
        pass
    return out


def _first(eng: Path, *names: str):
    """Shallowest existing file among candidate names (direct child first, then rglob)."""
    for n in names:
        direct = eng / n
        if direct.exists():
            return direct
        try:
            hits = sorted((h for h in eng.rglob(n) if h.is_file()), key=lambda x: len(x.parts))
        except Exception:
            hits = []
        if hits:
            return hits[0]
    return None


def _host_of(url_or_host) -> str:
    """The bare FQDN from a url or a host string (strips scheme, port, path)."""
    s = str(url_or_host or "").strip()
    if not s:
        return ""
    if "://" in s:
        try:
            h = urlsplit(s).hostname or ""
            return h.lower()
        except Exception:
            s = s.split("://", 1)[1]
    s = s.split("/", 1)[0]
    s = s.rsplit("@", 1)[-1]           # strip any userinfo
    if s.startswith("[") and "]" in s:  # [ipv6]:port
        return s[1:s.index("]")].lower()
    s = s.split(":", 1)[0]             # strip :port
    return s.strip().lower()


def _split_tech(s):
    """('Next.js 14.1.0') -> ('Next.js', '14.1.0'); ('nginx') -> ('nginx', ''). A trailing token that
    looks like a version (starts with a digit or 'v<digit>') is peeled off."""
    s = str(s or "").strip()
    if not s:
        return None
    parts = s.split()
    if len(parts) >= 2 and re.match(r"^v?\d", parts[-1]):
        return " ".join(parts[:-1]).strip(), parts[-1].lstrip("vV")
    return s, ""


def _tech_id(name, version="") -> str:
    name = str(name or "").strip()
    if not name:
        return ""
    ver = str(version or "").strip()
    return f"tech:{name}@{ver}" if ver else f"tech:{name}"


# --------------------------------------------------------------------------- graph primitives
class _Graph:
    """Insertion-ordered node/edge accumulator. add_node merges (attrs updated, provenance de-duped);
    add_edge de-dupes by (source, target, rel) and only links ids that are real nodes."""

    def __init__(self):
        self.nodes: dict = {}   # id -> node dict (insertion-ordered)
        self.edges: list = []
        self._eseen: set = set()

    def add_node(self, nid, kind, value=None, scope=None, attrs=None, provenance=None, surface_ref=None):
        nid = str(nid or "").strip()
        if not nid or kind not in NODE_KINDS:
            return ""
        n = self.nodes.get(nid)
        if n is None:
            n = {"id": nid, "kind": kind}
            self.nodes[nid] = n
        if value and not n.get("value"):
            n["value"] = str(value)[:300]
        if scope and (n.get("scope") in (None, "unknown")):
            n["scope"] = scope
        if surface_ref and not n.get("surface_ref"):
            n["surface_ref"] = str(surface_ref)[:200]
        if attrs:
            a = n.setdefault("attrs", {})
            for k, v in attrs.items():
                if v is not None and v != "" and k not in a:
                    a[k] = v
        for pr in (provenance or []):
            if not isinstance(pr, dict):
                continue
            plist = n.setdefault("provenance", [])
            if not any(p.get("source") == pr.get("source") and p.get("artifact") == pr.get("artifact")
                       for p in plist):
                plist.append({k: pr[k] for k in ("source", "artifact") if pr.get(k)})
        return nid

    def add_edge(self, source, target, rel):
        source, target = str(source or ""), str(target or "")
        if rel not in EDGE_RELS or not source or not target:
            return
        if source not in self.nodes or target not in self.nodes:
            return
        key = (source, target, rel)
        if key in self._eseen:
            return
        self._eseen.add(key)
        self.edges.append({"source": source, "target": target, "rel": rel})


def _prov(source, artifact):
    return [{"source": source, "artifact": artifact}]


# --------------------------------------------------------------------------- per-feeder readers
def _add_tech_chain(g: _Graph, host_id, svc_id, raw, source, artifact):
    """Add a tech node for `raw` (e.g. 'nginx 1.18.0') and link host/service --runs--> tech."""
    nv = _split_tech(raw)
    if not nv:
        return ""
    tid = _tech_id(*nv)
    if not tid:
        return ""
    attrs = {"name": nv[0]}
    if nv[1]:
        attrs["version"] = nv[1]
    g.add_node(tid, "tech", value=raw, attrs=attrs, provenance=_prov(source, artifact))
    if host_id:
        g.add_edge(host_id, tid, "runs")
    if svc_id:
        g.add_edge(svc_id, tid, "runs")
    return tid


def _read_host_discovery(g: _Graph, eng: Path, inputs):
    f = _first(eng, "host_discovery.json")
    d = _read_json(f)
    if not isinstance(d, dict):
        return
    inputs.append("host_discovery.json")
    art = str(f.relative_to(eng)) if f else "host_discovery.json"
    prov = _prov("host-discovery", art)
    hosts = d.get("live_hosts") or d.get("hosts") or []
    out_hosts = {_host_of(x if isinstance(x, str) else (x.get("host") or x.get("url")))
                 for x in (d.get("out_of_scope") or []) if x}
    for h in hosts:
        if not isinstance(h, dict):
            continue
        fqdn = _host_of(h.get("host") or h.get("url"))
        if not fqdn:
            continue
        hid = f"host:{fqdn}"
        fp = h.get("fingerprint") if isinstance(h.get("fingerprint"), dict) else {}
        attrs = {"status": h.get("status"), "server": h.get("server") or fp.get("server"),
                 "title": h.get("title"), "tier": h.get("tier"), "app": h.get("app"),
                 "cdn": h.get("cdn"), "waf": fp.get("waf"),
                 "security_headers": h.get("security_headers_present") or fp.get("security_headers")}
        g.add_node(hid, "host", value=fqdn, scope="in", attrs=attrs, provenance=prov)
        # ip + resolves_to
        ip = str(h.get("ip") or "").strip()
        if ip:
            iid = f"ip:{ip}"
            g.add_node(iid, "ip", value=ip, provenance=prov)
            g.add_edge(hid, iid, "resolves_to")
        # the web service (top-level scheme/port) + nested port rows
        proto = "tcp"
        web_port = h.get("port")
        if web_port:
            sid = f"svc:{fqdn}:{web_port}/{proto}"
            g.add_node(sid, "service", value=f"{web_port}/{proto}",
                       attrs={"service": h.get("scheme") or "http", "product": h.get("server")},
                       provenance=prov)
            g.add_edge(hid, sid, "exposes")
            for raw in ([h.get("app")] + list(h.get("stack") or []) + list(h.get("tech") or [])):
                _add_tech_chain(g, hid, sid, raw, "host-discovery", art)
        else:
            for raw in ([h.get("app")] + list(h.get("stack") or []) + list(h.get("tech") or [])):
                _add_tech_chain(g, hid, "", raw, "host-discovery", art)
        for p in (h.get("ports") or []):
            if not isinstance(p, dict) or not p.get("port"):
                continue
            sid = f"svc:{fqdn}:{p['port']}/{proto}"
            g.add_node(sid, "service", value=f"{p['port']}/{proto}",
                       attrs={"service": p.get("service"), "version": p.get("version"),
                              "state": p.get("state")}, provenance=prov)
            g.add_edge(hid, sid, "exposes")
        # a TLS summary in the fingerprint -> a cert node
        tls = fp.get("tls")
        if tls and web_port:
            cid = f"cert:{fqdn}:{web_port}"
            g.add_node(cid, "cert", value=str(tls)[:200], attrs={"summary": str(tls)[:200]}, provenance=prov)
            g.add_edge(hid, cid, "secured_by")
    # out-of-scope hosts recorded with scope=out
    for oh in out_hosts:
        if oh:
            g.add_node(f"host:{oh}", "host", value=oh, scope="out", provenance=prov)
    # api endpoints
    for ep in (d.get("api_endpoints") or []):
        if not isinstance(ep, dict):
            continue
        fqdn = _host_of(ep.get("host") or ep.get("url"))
        path = str(ep.get("path") or "").strip()
        if not fqdn or not path:
            continue
        eid = f"ep:{fqdn}{path}"
        g.add_node(eid, "endpoint", value=path,
                   attrs={"method": ep.get("method"), "evidence": ep.get("evidence"),
                          "type": ep.get("type")}, provenance=prov)
        g.add_edge(f"host:{fqdn}", eid, "serves")


def _read_cve_intel(g: _Graph, eng: Path, inputs):
    f = _first(eng, "cve_intel.json")
    d = _read_json(f)
    if not isinstance(d, dict):
        return
    inputs.append("cve_intel.json")
    art = str(f.relative_to(eng)) if f else "cve_intel.json"
    prov = _prov("cve-intelligence", art)
    for c in (d.get("components") or []):
        if isinstance(c, dict) and c.get("name"):
            _add_tech_chain(g, "", "", f"{c['name']} {c.get('version','')}".strip(),
                            "cve-intelligence", art)
    for cv in (d.get("cves") or []):
        if not isinstance(cv, dict) or not cv.get("cve"):
            continue
        tid = _tech_id(cv.get("component"), cv.get("version"))
        cid = f"cve:{cv['cve']}@{tid}" if tid else f"cve:{cv['cve']}"
        g.add_node(cid, "cve", value=cv["cve"],
                   attrs={"cvss": cv.get("cvss"), "kev": cv.get("kev"), "epss": cv.get("epss"),
                          "reachable": cv.get("reachable"), "confidence": cv.get("confidence"),
                          "priority_rank": cv.get("priority_rank"),
                          "exploit_available": cv.get("exploit_available"), "title": cv.get("title")},
                   provenance=prov)
        if tid:
            g.add_node(tid, "tech", value=(cv.get("component") or ""), provenance=prov)
            g.add_edge(tid, cid, "affected_by")


def _read_service_enum(g: _Graph, eng: Path, inputs):
    """Non-HTTP services (SMB/SSH/DB/LDAP/SNMP/...). Tolerant: services[] | a bare list | {results:[]}."""
    f = _first(eng, "services.json")
    d = _read_json(f)
    rows = []
    if isinstance(d, dict):
        rows = d.get("services") or d.get("results") or d.get("entries") or []
    elif isinstance(d, list):
        rows = d
    if not rows:
        return
    inputs.append("service-enum/services.json")
    art = str(f.relative_to(eng)) if f else "service-enum/services.json"
    prov = _prov("service-enum", art)
    for r in rows:
        if not isinstance(r, dict):
            continue
        fqdn = _host_of(r.get("host") or r.get("url") or r.get("ip"))
        port = r.get("port")
        if not fqdn or not port:
            continue
        proto = str(r.get("proto") or r.get("protocol") or "tcp").lower()
        hid = f"host:{fqdn}"
        g.add_node(hid, "host", value=fqdn, provenance=prov)
        sid = f"svc:{fqdn}:{port}/{proto}"
        g.add_node(sid, "service", value=f"{port}/{proto}",
                   attrs={"service": r.get("service") or r.get("name"),
                          "product": r.get("product"), "version": r.get("version"),
                          "banner": str(r.get("banner") or "")[:160] or None}, provenance=prov)
        g.add_edge(hid, sid, "exposes")
        prod = r.get("product") or r.get("service")
        if prod:
            _add_tech_chain(g, hid, sid, f"{prod} {r.get('version','')}".strip(), "service-enum", art)


def _read_cloud(g: _Graph, eng: Path, inputs):
    """Cloud assets (buckets / metadata / mgmt). Tolerant: assets[] | resources[] | buckets[] | list."""
    f = _first(eng, "cloud_enum.json")
    d = _read_json(f)
    rows = []
    if isinstance(d, dict):
        rows = d.get("assets") or d.get("resources") or d.get("buckets") or d.get("entries") or []
    elif isinstance(d, list):
        rows = d
    if not rows:
        return
    inputs.append("cloud/cloud_enum.json")
    art = str(f.relative_to(eng)) if f else "cloud/cloud_enum.json"
    prov = _prov("cloud", art)
    for r in rows:
        if not isinstance(r, dict):
            continue
        provider = str(r.get("provider") or r.get("cloud") or "cloud").lower()
        service = str(r.get("service") or r.get("type") or r.get("kind") or "asset").lower()
        name = str(r.get("name") or r.get("bucket") or r.get("resource") or r.get("id") or "").strip()
        if not name:
            continue
        cid = f"cloud:{provider}:{service}:{name}"
        g.add_node(cid, "cloud_asset", value=name, scope=r.get("scope"),
                   attrs={"provider": provider, "service": service,
                          "exposure": r.get("exposure") or r.get("access"),
                          "region": r.get("region"), "account": r.get("account")}, provenance=prov)
        owner = _host_of(r.get("host") or r.get("owner_host") or r.get("url"))
        if owner and f"host:{owner}" in g.nodes:
            g.add_edge(cid, f"host:{owner}", "owned_by")


def _read_tls(g: _Graph, eng: Path, inputs):
    """TLS/cert facts. Tolerant jsonl rows: {host,port,issuer,not_after,weak_protocols,...}."""
    f = _first(eng, "tls_tests.jsonl")
    rows = _read_jsonl(f)
    if not rows:
        return
    inputs.append("tls-attacks/tls_tests.jsonl")
    art = str(f.relative_to(eng)) if f else "tls-attacks/tls_tests.jsonl"
    prov = _prov("tls-attacks", art)
    for r in rows:
        if not isinstance(r, dict):
            continue
        fqdn = _host_of(r.get("host") or r.get("url") or r.get("endpoint"))
        if not fqdn:
            continue
        port = r.get("port") or 443
        cid = f"cert:{fqdn}:{port}"
        g.add_node(cid, "cert", value=f"{fqdn}:{port}",
                   attrs={"issuer": r.get("issuer"), "not_after": r.get("not_after") or r.get("expiry"),
                          "self_signed": r.get("self_signed"),
                          "weak_protocols": r.get("weak_protocols") or r.get("protocols"),
                          "issue": r.get("issue") or r.get("name")}, provenance=prov)
        if f"host:{fqdn}" in g.nodes:
            g.add_edge(f"host:{fqdn}", cid, "secured_by")


def _read_dns(g: _Graph, eng: Path, inputs):
    """DNS records + dangling pointers. Tolerant: {records:[{type,name,target,...}]} | list."""
    f = _first(eng, "dns_records.json")
    d = _read_json(f)
    rows = []
    if isinstance(d, dict):
        rows = d.get("records") or d.get("dns") or d.get("entries") or []
    elif isinstance(d, list):
        rows = d
    if not rows:
        return
    inputs.append("subdomain-takeover/dns_records.json")
    art = str(f.relative_to(eng)) if f else "subdomain-takeover/dns_records.json"
    prov = _prov("subdomain-takeover", art)
    for r in rows:
        if not isinstance(r, dict):
            continue
        name = _host_of(r.get("name") or r.get("host") or r.get("fqdn"))
        rtype = str(r.get("type") or r.get("rtype") or "A").upper()
        if not name:
            continue
        nid = f"dns:{rtype}:{name}"
        g.add_node(nid, "dns", value=f"{rtype} {name}",
                   attrs={"type": rtype, "target": r.get("target") or r.get("value") or r.get("data"),
                          "dangling": r.get("dangling") or r.get("takeover"),
                          "severity": r.get("severity")}, provenance=prov)
        if f"host:{name}" in g.nodes:
            g.add_edge(f"host:{name}", nid, "has_record")


def _read_surface_ledger(g: _Graph, eng: Path, inputs):
    """Cross-link endpoint/api-operation surface elements to their infra endpoint node (surface_ref),
    so the infra graph and the coverage ledger stay consistent."""
    f = _first(eng, "surface_ledger.json")
    d = _read_json(f)
    if not isinstance(d, dict):
        return
    surfaces = d.get("surfaces") or []
    if not surfaces:
        return
    inputs.append("surface_ledger.json")
    art = str(f.relative_to(eng)) if f else "surface_ledger.json"
    prov = _prov("surface", art)
    for s in surfaces:
        if not isinstance(s, dict) or s.get("kind") not in ("endpoint", "api-operation"):
            continue
        val = str(s.get("value") or "").strip()
        sid = s.get("id")
        if not val or not sid:
            continue
        fqdn = _host_of(val) if "://" in val or "/" not in val else ""
        path = val if val.startswith("/") else (urlsplit(val).path if "://" in val else val)
        # attach to an existing endpoint node whose id ends with this path, else create a light node
        attached = False
        for nid, n in g.nodes.items():
            if n["kind"] == "endpoint" and nid.endswith(path) and path:
                n.setdefault("surface_ref", str(sid))
                attached = True
                break
        if not attached:
            eid = f"ep:{fqdn}{path}" if fqdn else f"ep:{val}"
            g.add_node(eid, "endpoint", value=val, surface_ref=str(sid),
                       attrs={"status": s.get("status")}, provenance=prov)
            if fqdn and f"host:{fqdn}" in g.nodes:
                g.add_edge(f"host:{fqdn}", eid, "serves")


def _read_findings(g: _Graph, eng: Path, inputs):
    """Overlay accepted findings as finding nodes linked to their host (best-effort host match)."""
    f = _first(eng, "findings_consolidated.json")
    d = _read_json(f)
    if not isinstance(d, dict):
        return
    findings = d.get("findings") or []
    if not findings:
        return
    inputs.append("findings_consolidated.json")
    art = str(f.relative_to(eng)) if f else "findings_consolidated.json"
    prov = _prov("reporting", art)
    for fi in findings:
        if not isinstance(fi, dict):
            continue
        fid = fi.get("id")
        if not fid:
            continue
        nid = f"find:{fid}"
        g.add_node(nid, "finding", value=str(fi.get("title") or fid)[:200],
                   attrs={"severity": fi.get("severity"), "category": fi.get("category"),
                          "status": fi.get("status") or fi.get("verdict")}, provenance=prov)
        asset = (fi.get("asset") or fi.get("host") or fi.get("url") or fi.get("affected_url")
                 or (fi.get("location") or {}).get("url" if isinstance(fi.get("location"), dict) else ""))
        host = _host_of(asset)
        path = urlsplit(str(asset)).path if asset and "://" in str(asset) else ""
        # prefer the specific endpoint node, else the host
        eid = f"ep:{host}{path}" if host and path else ""
        if eid and eid in g.nodes:
            g.add_edge(eid, nid, "has_finding")
        if host and f"host:{host}" in g.nodes:
            g.add_edge(f"host:{host}", nid, "has_finding")


def _read_netblocks(g: _Graph, eng: Path, inputs):
    """Derive netblock membership from scope.json cidrs (the only source of CIDR truth). Best-effort."""
    d = _read_json(_first(eng, "scope.json"))
    if not isinstance(d, dict):
        return
    cidrs = []
    for key in ("cidrs", "networks", "in_scope_cidrs", "ip_ranges"):
        v = d.get(key)
        if isinstance(v, list):
            cidrs += [str(x) for x in v]
    nets = []
    for c in cidrs:
        try:
            nets.append((c, ipaddress.ip_network(c, strict=False)))
        except Exception:
            pass
    if not nets:
        return
    ip_nodes = [n for n in g.nodes.values() if n["kind"] == "ip"]
    for c, net in nets:
        g.add_node(f"net:{c}", "net", value=c, provenance=_prov("scope", "scope.json"))
    for n in ip_nodes:
        try:
            addr = ipaddress.ip_address(n.get("value") or n["id"].split(":", 1)[1])
        except Exception:
            continue
        for c, net in nets:
            if addr in net:
                g.add_edge(n["id"], f"net:{c}", "in_range")


# --------------------------------------------------------------------------- assemble
def assemble(eng: Path) -> dict:
    """Read every feeder present under `eng` and assemble the infrastructure graph. Only reads the
    engagement dir (no writes); never raises on a missing/garbled feeder."""
    g = _Graph()
    inputs: list = []
    # host-discovery is the backbone; read it first so later feeders can attach to its host nodes.
    _read_host_discovery(g, eng, inputs)
    _read_cve_intel(g, eng, inputs)
    _read_service_enum(g, eng, inputs)
    _read_cloud(g, eng, inputs)
    _read_tls(g, eng, inputs)
    _read_dns(g, eng, inputs)
    _read_surface_ledger(g, eng, inputs)
    _read_findings(g, eng, inputs)
    _read_netblocks(g, eng, inputs)

    graph = {
        "version": 1,
        "engagement": eng.name,
        "generated_at": _now(),
        "ledger_owner": "coverage.py",
        "nodes": list(g.nodes.values()),
        "edges": g.edges,
    }
    if inputs:
        graph["inputs_seen"] = inputs
    graph["notes"] = _notes(inputs, g)
    return graph


def _notes(inputs, g: _Graph) -> str:
    if not inputs:
        return ("No recon feeders present yet -- target_infrastructure is near-empty. Re-run after "
                "host-discovery / service-enum / cloud / tls-attacks / subdomain-takeover / "
                "cve-intelligence. This graph is recon CONTEXT only; coverage.py owns the ledger.")
    kinds: dict = {}
    for n in g.nodes.values():
        kinds[n["kind"]] = kinds.get(n["kind"], 0) + 1
    summ = ", ".join(f"{kinds[k]} {k}" for k in NODE_KINDS if kinds.get(k))
    return (f"Derived from {len(inputs)} feeder(s): {summ}; {len(g.edges)} edge(s). Recon CONTEXT "
            f"only -- every node carries provenance; coverage.py owns the ledger.")


# --------------------------------------------------------------------------- schema validation (optional)
def validate_against_schema(model: dict, contract_dir: Path):
    """(ok, violations) using the repo's stdlib structvalidate -- IF the schema file exists. Returns
    (True, []) when the schema is absent, so --plan never fails for its absence."""
    schema_path = contract_dir / "target_infrastructure.schema.json"
    if not schema_path.is_file():
        return True, []
    try:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import structvalidate  # noqa: E402
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        violations = structvalidate.validate(model, schema)
        return (len(violations) == 0), violations
    except Exception as e:  # noqa: BLE001 -- validation must never take --plan down
        return True, [{"path": "$", "expected": "validatable", "got": f"validator error: {e}"}]


# --------------------------------------------------------------------------- selftest
def _selftest() -> int:
    import tempfile
    # primitives
    assert _host_of("https://api.example.test:443/orders") == "api.example.test"
    assert _host_of("Api.Example.Test") == "api.example.test"
    assert _split_tech("Next.js 14.1.0") == ("Next.js", "14.1.0")
    assert _split_tech("nginx") == ("nginx", "")
    assert _tech_id("nginx", "1.18.0") == "tech:nginx@1.18.0"

    with tempfile.TemporaryDirectory() as td:
        eng = Path(td) / "acme-2026-12"
        eng.mkdir(parents=True)
        (eng / "host_discovery.json").write_text(json.dumps({
            "target": "acme.example", "generated": _now(),
            "live_hosts": [
                {"url": "https://www.acme.test", "ip": "203.0.113.10", "port": 443, "scheme": "https",
                 "app": "Next.js", "stack": ["Next.js 14.1.0", "nginx 1.18.0"], "server": "nginx",
                 "status": 200, "tier": 1, "fingerprint": {"tls": "LetsEncrypt / TLS1.3", "waf": "cloudflare"}},
            ],
            "api_endpoints": [{"host": "api.acme.test", "path": "/orders/{id}", "method": "GET",
                               "evidence": "order detail"}]}), encoding="utf-8")
        (eng / "cve_intel.json").write_text(json.dumps({
            "components": [{"name": "Next.js", "version": "14.1.0"}],
            "cves": [{"cve": "CVE-2025-29927", "component": "Next.js", "version": "14.1.0",
                      "cvss": "9.1", "kev": True, "epss": 0.9, "reachable": "yes"}]}), encoding="utf-8")
        svc_dir = eng / "service-enum"; svc_dir.mkdir()
        (svc_dir / "services.json").write_text(json.dumps({
            "services": [{"host": "db.acme.test", "port": 5432, "service": "postgresql",
                          "product": "PostgreSQL", "version": "14.2"}]}), encoding="utf-8")
        cl_dir = eng / "cloud"; cl_dir.mkdir()
        (cl_dir / "cloud_enum.json").write_text(json.dumps({
            "assets": [{"provider": "aws", "service": "s3", "name": "acme-backups",
                        "exposure": "public-read", "host": "www.acme.test"}]}), encoding="utf-8")
        st_dir = eng / "subdomain-takeover"; st_dir.mkdir()
        (st_dir / "dns_records.json").write_text(json.dumps({
            "records": [{"type": "CNAME", "name": "www.acme.test", "target": "acme.pages.dev",
                         "dangling": True, "severity": "high"}]}), encoding="utf-8")
        tls_dir = eng / "tls-attacks"; tls_dir.mkdir()
        (tls_dir / "tls_tests.jsonl").write_text(
            json.dumps({"host": "www.acme.test", "port": 443, "issuer": "Let's Encrypt",
                        "weak_protocols": ["TLS1.1"]}) + "\n", encoding="utf-8")
        (eng / "scope.json").write_text(json.dumps({"cidrs": ["203.0.113.0/24"]}), encoding="utf-8")

        m = assemble(eng)
        for k in ("engagement", "generated_at", "nodes", "edges"):
            assert k in m, f"missing {k}"
        assert m["ledger_owner"] == "coverage.py"
        ids = {n["id"] for n in m["nodes"]}
        kinds = {n["id"]: n["kind"] for n in m["nodes"]}
        # backbone
        assert "host:www.acme.test" in ids
        assert "ip:203.0.113.10" in ids
        assert "svc:www.acme.test:443/tcp" in ids
        assert "tech:nginx@1.18.0" in ids
        assert "tech:Next.js@14.1.0" in ids
        # cve linked to its tech
        assert "cve:CVE-2025-29927@tech:Next.js@14.1.0" in ids
        assert any(e["rel"] == "affected_by" and e["target"].startswith("cve:") for e in m["edges"])
        # non-HTTP service from service-enum (the previously-invisible inventory)
        assert "svc:db.acme.test:5432/tcp" in ids and kinds["svc:db.acme.test:5432/tcp"] == "service"
        # cloud asset + owned_by edge (explicit host present)
        assert "cloud:aws:s3:acme-backups" in ids
        assert any(e["rel"] == "owned_by" for e in m["edges"])
        # dns record + dangling + has_record edge
        assert "dns:CNAME:www.acme.test" in ids
        assert any(e["rel"] == "has_record" for e in m["edges"])
        # cert + secured_by
        assert any(n["kind"] == "cert" for n in m["nodes"])
        assert any(e["rel"] == "secured_by" for e in m["edges"])
        # netblock membership
        assert "net:203.0.113.0/24" in ids
        assert any(e["rel"] == "in_range" for e in m["edges"])
        # api endpoint
        assert any(n["kind"] == "endpoint" for n in m["nodes"])
        # every edge references real nodes; every node has a valid kind
        for e in m["edges"]:
            assert e["source"] in ids and e["target"] in ids, e
            assert e["rel"] in EDGE_RELS
        for n in m["nodes"]:
            assert n["kind"] in NODE_KINDS

        # schema validation, if the schema exists
        ok, viol = validate_against_schema(m, Path(__file__).resolve().parents[1] / "skills" / "_contract")
        assert ok, f"assembled graph violates target_infrastructure.schema.json: {viol}"

        # idempotent: a second assemble yields the same nodes/edges (modulo generated_at)
        m2 = assemble(eng)
        assert [n["id"] for n in m2["nodes"]] == [n["id"] for n in m["nodes"]]
        assert m2["edges"] == m["edges"]

        # ROBUSTNESS: an empty engagement still yields a valid, near-empty graph
        empty = Path(td) / "empty-eng"
        empty.mkdir()
        me = assemble(empty)
        assert me["engagement"] == "empty-eng" and me["nodes"] == [] and me["edges"] == []
        assert "No recon feeders" in me.get("notes", "")

    print("infra_map.py selftest: OK (typed infra graph: host/ip/net/service/tech/cve/endpoint/dns/"
          "cloud/cert; stable ids + provenance; tolerant of missing feeders; schema-clean; idempotent)")
    return 0


# --------------------------------------------------------------------------- main
def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Assemble the post-recon target-infrastructure graph "
                                             "(target_infrastructure.json).")
    ap.add_argument("--plan", action="store_true", help="assemble/refresh <eng>/target_infrastructure.json")
    ap.add_argument("--engagement", help="engagement directory")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args(argv)

    if args.selftest:
        return _selftest()
    if args.plan:
        if not args.engagement:
            ap.error("--plan needs --engagement")
        eng = Path(args.engagement)
        if not eng.is_dir():
            ap.error(f"engagement dir not found: {eng}")
        model = assemble(eng)
        out = eng / TI_NAME
        out.write_text(json.dumps(model, indent=2) + "\n", encoding="utf-8")
        ok, viol = validate_against_schema(model, Path(__file__).resolve().parents[1] / "skills" / "_contract")
        nodes, edges = model.get("nodes", []), model.get("edges", [])
        kinds: dict = {}
        for n in nodes:
            kinds[n["kind"]] = kinds.get(n["kind"], 0) + 1
        print(f"[+] {out} . {len(nodes)} node(s) / {len(edges)} edge(s) . "
              + ", ".join(f"{kinds[k]} {k}" for k in NODE_KINDS if kinds.get(k)))
        if not ok:
            print(f"[!] target_infrastructure.json has {len(viol)} schema violation(s): "
                  f"{json.dumps(viol[:5])}", file=sys.stderr)
        print("    (recon CONTEXT only -- coverage.py owns the ledger; this graph never skips a class "
              "or lowers a floor)")
        return 0
    ap.error("choose one of --plan / --selftest")
    return 2


if __name__ == "__main__":
    sys.exit(main())
