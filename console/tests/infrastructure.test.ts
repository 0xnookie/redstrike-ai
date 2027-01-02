// Unit tests for the Infrastructure view builder (lib/infrastructure.ts).
// Runnable with Node's built-in runner + native TS type-stripping (no extra deps):
//   cd console && node --test tests/infrastructure.test.ts

import { test } from "node:test";
import assert from "node:assert/strict";
import { buildInfraView, cveRisk } from "../lib/infrastructure.ts";
import type { TargetInfrastructure } from "../lib/types.ts";

const GRAPH: TargetInfrastructure = {
  engagement: "acme-2026-12",
  generated_at: "2026-12-24T00:00:00Z",
  ledger_owner: "coverage.py",
  inputs_seen: ["host_discovery.json", "cve_intel.json", "service-enum/services.json"],
  nodes: [
    { id: "host:www.acme.test", kind: "host", value: "www.acme.test", scope: "in",
      attrs: { status: 200, server: "nginx" } },
    { id: "host:db.acme.test", kind: "host", value: "db.acme.test", scope: "in", attrs: {} },
    { id: "ip:203.0.113.10", kind: "ip", value: "203.0.113.10" },
    { id: "svc:www.acme.test:443/tcp", kind: "service", value: "443/tcp", attrs: { service: "https" } },
    { id: "svc:db.acme.test:5432/tcp", kind: "service", value: "5432/tcp", attrs: { service: "postgresql" } },
    { id: "tech:nginx@1.18.0", kind: "tech", value: "nginx 1.18.0" },
    { id: "tech:Next.js@14.1.0", kind: "tech", value: "Next.js 14.1.0" },
    { id: "cve:CVE-2025-29927@tech:Next.js@14.1.0", kind: "cve", value: "CVE-2025-29927",
      attrs: { cvss: "9.1", kev: true, reachable: "yes" } },
    { id: "ep:www.acme.test/login", kind: "endpoint", value: "/login", attrs: { method: "POST" } },
    { id: "dns:CNAME:www.acme.test", kind: "dns", value: "CNAME www.acme.test", attrs: { dangling: true } },
    { id: "cert:www.acme.test:443", kind: "cert", value: "LE" },
    { id: "cloud:aws:s3:acme-backups", kind: "cloud_asset", value: "acme-backups", attrs: { exposure: "public-read" } },
    { id: "cloud:aws:s3:orphan-bucket", kind: "cloud_asset", value: "orphan-bucket" },
    { id: "find:RS-2026-001", kind: "finding", value: "SQLi", attrs: { severity: "high" } },
    { id: "find:RS-2026-009", kind: "finding", value: "orphan", attrs: { severity: "low" } },
  ],
  edges: [
    { source: "host:www.acme.test", target: "ip:203.0.113.10", rel: "resolves_to" },
    { source: "host:www.acme.test", target: "svc:www.acme.test:443/tcp", rel: "exposes" },
    { source: "host:db.acme.test", target: "svc:db.acme.test:5432/tcp", rel: "exposes" },
    { source: "host:www.acme.test", target: "tech:nginx@1.18.0", rel: "runs" },
    { source: "svc:www.acme.test:443/tcp", target: "tech:Next.js@14.1.0", rel: "runs" },
    { source: "tech:Next.js@14.1.0", target: "cve:CVE-2025-29927@tech:Next.js@14.1.0", rel: "affected_by" },
    { source: "host:www.acme.test", target: "ep:www.acme.test/login", rel: "serves" },
    { source: "host:www.acme.test", target: "dns:CNAME:www.acme.test", rel: "has_record" },
    { source: "host:www.acme.test", target: "cert:www.acme.test:443", rel: "secured_by" },
    { source: "cloud:aws:s3:acme-backups", target: "host:www.acme.test", rel: "owned_by" },
    { source: "ep:www.acme.test/login", target: "find:RS-2026-001", rel: "has_finding" },
  ],
};

test("buildInfraView — rolls every fact up under its host", () => {
  const v = buildInfraView(GRAPH);
  assert.equal(v.hosts.length, 2);
  const www = v.hosts.find((h) => h.host === "www.acme.test")!;
  assert.ok(www);
  assert.equal(www.ips.length, 1);
  assert.equal(www.services.length, 1);
  // tech = host's own (nginx) ∪ its service's (Next.js)
  assert.deepEqual(www.tech.map((t) => t.id).sort(), ["tech:Next.js@14.1.0", "tech:nginx@1.18.0"]);
  // cve reached via tech --affected_by-->
  assert.equal(www.cves.length, 1);
  assert.equal(www.endpoints.length, 1);
  assert.equal(www.dns.length, 1);
  assert.equal(www.certs.length, 1);
  assert.equal(www.cloud.length, 1);          // owned_by edge
  assert.equal(www.findings.length, 1);       // via its endpoint
});

test("buildInfraView — KPIs count the whole graph", () => {
  const k = buildInfraView(GRAPH).kpis;
  assert.equal(k.hosts, 2);
  assert.equal(k.services, 2);
  assert.equal(k.cves, 1);
  assert.equal(k.kev, 1);
  assert.equal(k.danglingDns, 1);
  assert.equal(k.cloud, 2);
});

test("buildInfraView — surfaces orphans (nothing dropped)", () => {
  const v = buildInfraView(GRAPH);
  assert.deepEqual(v.orphanCloud.map((c) => c.id), ["cloud:aws:s3:orphan-bucket"]);
  assert.deepEqual(v.orphanFindings.map((f) => f.id), ["find:RS-2026-009"]);
});

test("buildInfraView — in-scope + most-exposed host sorts first", () => {
  const v = buildInfraView(GRAPH);
  assert.equal(v.hosts[0].host, "www.acme.test"); // carries the KEV CVE
});

test("cveRisk — KEV dominates reachable + epss", () => {
  const kev = cveRisk({ id: "a", kind: "cve", attrs: { kev: true } });
  const plain = cveRisk({ id: "b", kind: "cve", attrs: {} });
  assert.ok(kev > plain);
});

test("buildInfraView — empty / missing graph is safe", () => {
  assert.equal(buildInfraView(undefined).hosts.length, 0);
  assert.equal(buildInfraView({ nodes: [], edges: [] } as TargetInfrastructure).nodeCount, 0);
});
