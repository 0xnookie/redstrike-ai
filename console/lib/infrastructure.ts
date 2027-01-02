// Infrastructure view builder — turns the engine-emitted target_infrastructure.json (a typed
// node/edge graph) into a host-rooted inventory + KPI rollup the Infrastructure page renders.
// Pure + deterministic (no React, no DOM) so it is unit-testable and the view stays a thin renderer.
//
// The graph is already assembled server-side by scripts/infra_map.py (stable joinable ids + per-fact
// provenance); this walks its edges to group every fact under the host it belongs to:
//   host --resolves_to--> ip · --exposes--> service · (host|service) --runs--> tech --affected_by--> cve
//   host --serves--> endpoint · --has_record--> dns · --secured_by--> cert · --has_finding--> finding
//   cloud_asset --owned_by--> host
// Facts with no host anchor (an orphan cloud asset, an unlinked finding/DNS record) are surfaced
// separately so nothing the engine found is silently dropped.

import type { InfraNode, InfraEdge, InfraNodeKind, TargetInfrastructure } from "./types";

export interface HostRollup {
  id: string;
  host: string;
  scope?: string;
  node: InfraNode;
  ips: InfraNode[];
  services: InfraNode[];
  tech: InfraNode[];
  cves: InfraNode[];
  endpoints: InfraNode[];
  dns: InfraNode[];
  certs: InfraNode[];
  cloud: InfraNode[];
  findings: InfraNode[];
  /** worst CVE weight under this host (KEV > reachable > epss), for sorting most-exposed first. */
  risk: number;
}

export interface InfraKpis {
  hosts: number;
  ips: number;
  services: number;
  tech: number;
  cves: number;
  kev: number;
  endpoints: number;
  dns: number;
  danglingDns: number;
  cloud: number;
  certs: number;
  findings: number;
}

export interface InfraView {
  hosts: HostRollup[];
  kpis: InfraKpis;
  orphanCloud: InfraNode[];
  orphanFindings: InfraNode[];
  orphanDns: InfraNode[];
  nodeCount: number;
  edgeCount: number;
  generatedAt?: string;
  inputsSeen: string[];
}

const truthy = (v: unknown): boolean =>
  v === true || v === "true" || v === "yes" || v === 1 || v === "1";

/** CVE exposure weight for ordering: KEV dominates, then reachable, then EPSS, then any CVE. */
export function cveRisk(n: InfraNode): number {
  const a = n.attrs ?? {};
  let w = 1;
  if (truthy(a.kev)) w += 100;
  if (a.reachable === "yes") w += 40;
  const epss = typeof a.epss === "number" ? a.epss : parseFloat(String(a.epss ?? "0"));
  if (!Number.isNaN(epss)) w += Math.round(epss * 20);
  return w;
}

export function buildInfraView(infra: TargetInfrastructure | undefined | null): InfraView {
  const empty: InfraView = {
    hosts: [], kpis: { hosts: 0, ips: 0, services: 0, tech: 0, cves: 0, kev: 0, endpoints: 0, dns: 0,
      danglingDns: 0, cloud: 0, certs: 0, findings: 0 },
    orphanCloud: [], orphanFindings: [], orphanDns: [], nodeCount: 0, edgeCount: 0, inputsSeen: [],
  };
  if (!infra || !Array.isArray(infra.nodes) || !Array.isArray(infra.edges)) return empty;

  const byId = new Map<string, InfraNode>();
  for (const n of infra.nodes) if (n && typeof n.id === "string" && n.id) byId.set(n.id, n);

  // adjacency: out-edges (source -> [{rel,target}]) and reverse for owned_by
  const out = new Map<string, InfraEdge[]>();
  for (const e of infra.edges) {
    if (!e || !byId.has(e.source) || !byId.has(e.target)) continue;
    (out.get(e.source) ?? out.set(e.source, []).get(e.source)!).push(e);
  }
  const targets = (id: string, rel: InfraEdge["rel"]): InfraNode[] =>
    (out.get(id) ?? []).filter((e) => e.rel === rel).map((e) => byId.get(e.target)!).filter(Boolean);
  const uniqNodes = (ns: InfraNode[]): InfraNode[] => {
    const seen = new Set<string>(); const o: InfraNode[] = [];
    for (const n of ns) if (n && !seen.has(n.id)) { seen.add(n.id); o.push(n); }
    return o;
  };

  // cloud_asset --owned_by--> host : index owner -> cloud assets
  const cloudByHost = new Map<string, InfraNode[]>();
  const ownedCloud = new Set<string>();
  for (const e of infra.edges) {
    if (e?.rel !== "owned_by") continue;
    const cloud = byId.get(e.source); const host = byId.get(e.target);
    if (cloud?.kind === "cloud_asset" && host) {
      (cloudByHost.get(host.id) ?? cloudByHost.set(host.id, []).get(host.id)!).push(cloud);
      ownedCloud.add(cloud.id);
    }
  }

  const linkedFindings = new Set<string>();
  const linkedDns = new Set<string>();
  const hosts: HostRollup[] = [];

  for (const n of infra.nodes) {
    if (n?.kind !== "host") continue;
    const ips = targets(n.id, "resolves_to").filter((x) => x.kind === "ip");
    const services = targets(n.id, "exposes").filter((x) => x.kind === "service");
    const endpoints = targets(n.id, "serves").filter((x) => x.kind === "endpoint");
    const dns = targets(n.id, "has_record").filter((x) => x.kind === "dns");
    const certs = targets(n.id, "secured_by").filter((x) => x.kind === "cert");
    // tech = host's own runs ∪ each service's runs
    let tech = targets(n.id, "runs").filter((x) => x.kind === "tech");
    for (const s of services) tech = tech.concat(targets(s.id, "runs").filter((x) => x.kind === "tech"));
    tech = uniqNodes(tech);
    // cves = affected_by off each tech node
    let cves: InfraNode[] = [];
    for (const t of tech) cves = cves.concat(targets(t.id, "affected_by").filter((x) => x.kind === "cve"));
    cves = uniqNodes(cves).sort((a, b) => cveRisk(b) - cveRisk(a));
    // findings = host's own has_finding ∪ each endpoint's has_finding
    let findings = targets(n.id, "has_finding").filter((x) => x.kind === "finding");
    for (const ep of endpoints) findings = findings.concat(targets(ep.id, "has_finding").filter((x) => x.kind === "finding"));
    findings = uniqNodes(findings);
    for (const fn of findings) linkedFindings.add(fn.id);
    for (const dn of dns) linkedDns.add(dn.id);

    hosts.push({
      id: n.id, host: n.value || n.id.replace(/^host:/, ""), scope: n.scope, node: n,
      ips, services, tech, cves, endpoints, dns, certs,
      cloud: cloudByHost.get(n.id) ?? [], findings,
      risk: cves.reduce((m, c) => Math.max(m, cveRisk(c)), 0),
    });
  }

  // in-scope + most-exposed first, then alpha
  hosts.sort((a, b) => {
    const sa = a.scope === "in" ? 0 : 1, sb = b.scope === "in" ? 0 : 1;
    return sa - sb || b.risk - a.risk || a.host.localeCompare(b.host);
  });

  const kind = (k: InfraNodeKind) => infra.nodes.filter((n) => n?.kind === k);
  const cveNodes = kind("cve");
  const dnsNodes = kind("dns");
  const kpis: InfraKpis = {
    hosts: kind("host").length,
    ips: kind("ip").length,
    services: kind("service").length,
    tech: kind("tech").length,
    cves: cveNodes.length,
    kev: cveNodes.filter((c) => truthy(c.attrs?.kev)).length,
    endpoints: kind("endpoint").length,
    dns: dnsNodes.length,
    danglingDns: dnsNodes.filter((d) => truthy(d.attrs?.dangling)).length,
    cloud: kind("cloud_asset").length,
    certs: kind("cert").length,
    findings: kind("finding").length,
  };

  return {
    hosts, kpis,
    orphanCloud: kind("cloud_asset").filter((c) => !ownedCloud.has(c.id)),
    orphanFindings: kind("finding").filter((f) => !linkedFindings.has(f.id)),
    orphanDns: dnsNodes.filter((d) => !linkedDns.has(d.id)),
    nodeCount: byId.size,
    edgeCount: infra.edges.filter((e) => e && byId.has(e.source) && byId.has(e.target)).length,
    generatedAt: infra.generated_at,
    inputsSeen: Array.isArray(infra.inputs_seen) ? infra.inputs_seen : [],
  };
}
