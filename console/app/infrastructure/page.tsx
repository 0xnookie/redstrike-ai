"use client";

import { useMemo, useState } from "react";
import { Server, Globe, Network, Cpu, ShieldAlert, Radio, Cloud, Lock, Bug } from "lucide-react";
import { useConsole } from "@/lib/store";
import { cx } from "@/lib/format";
import { Card, PageHeader, Kpi, Pill, EmptyState } from "@/components/ui/primitives";
import { buildInfraView, type HostRollup } from "@/lib/infrastructure";
import type { InfraNode } from "@/lib/types";

type Layer = "services" | "tech" | "cves" | "endpoints" | "dns" | "cloud" | "certs" | "findings";
const LAYERS: { key: Layer; label: string; color: string }[] = [
  { key: "services", label: "Services", color: "#38bdf8" },
  { key: "tech", label: "Tech", color: "#a78bfa" },
  { key: "cves", label: "CVEs", color: "#f43f5e" },
  { key: "endpoints", label: "Endpoints", color: "#22c55e" },
  { key: "dns", label: "DNS", color: "#eab308" },
  { key: "cloud", label: "Cloud", color: "#fb923c" },
  { key: "certs", label: "Certs", color: "#14b8a6" },
  { key: "findings", label: "Findings", color: "#ef4444" },
];
const SEV: Record<string, string> = {
  critical: "#dc2626", high: "#f43f5e", medium: "#f59e0b", low: "#3b82f6", info: "#94a3b8",
};

const attr = (n: InfraNode, k: string): string | undefined => {
  const v = n.attrs?.[k];
  return v === undefined || v === null || v === "" ? undefined : String(v);
};
const truthy = (v: unknown) => v === true || v === "true" || v === "yes" || v === 1 || v === "1";

export default function InfrastructurePage() {
  const { infrastructure, findings, openHost, openEndpoint, openFinding } = useConsole();
  const view = useMemo(() => buildInfraView(infrastructure), [infrastructure]);
  const findingById = useMemo(() => new Map(findings.map((f) => [f.id, f])), [findings]);
  const [on, setOn] = useState<Record<Layer, boolean>>(
    () => Object.fromEntries(LAYERS.map((l) => [l.key, true])) as Record<Layer, boolean>,
  );
  const toggle = (key: Layer) => setOn((s) => ({ ...s, [key]: !s[key] }));
  const openFindingById = (nodeId: string) => {
    const f = findingById.get(nodeId.replace(/^find:/, ""));
    if (f) openFinding(f);
  };

  if (!view.nodeCount) {
    return (
      <>
        <PageHeader
          title="Infrastructure"
          subtitle="The target's whole infrastructure — hosts, services, tech, CVEs, DNS, cloud and certs as one map."
        />
        <EmptyState
          icon={<Server size={28} />}
          title="No infrastructure graph yet"
          hint="Run recon (host-discovery + service-enum / cloud / tls-attacks / subdomain-takeover), then `python scripts/infra_map.py --plan --engagement <dir>` to emit target_infrastructure.json."
        />
      </>
    );
  }

  const k = view.kpis;
  return (
    <>
      <PageHeader
        title="Infrastructure"
        subtitle={`${k.hosts} host(s) · ${view.nodeCount} nodes / ${view.edgeCount} edges`
          + (view.generatedAt ? ` · assembled ${view.generatedAt}` : "")}
      />

      <div className="mb-5 grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
        <Kpi label="Hosts" value={k.hosts} icon={<Globe size={15} />} />
        <Kpi label="Open ports" value={k.services} icon={<Network size={15} />} />
        <Kpi label="Tech" value={k.tech} icon={<Cpu size={15} />} />
        <Kpi label="CVEs" value={k.cves} color={k.kev ? "#f43f5e" : undefined}
          sub={k.kev ? `${k.kev} KEV` : undefined} icon={<ShieldAlert size={15} />} />
        <Kpi label="DNS" value={k.dns} color={k.danglingDns ? "#eab308" : undefined}
          sub={k.danglingDns ? `${k.danglingDns} dangling` : undefined} icon={<Radio size={15} />} />
        <Kpi label="Cloud" value={k.cloud} icon={<Cloud size={15} />} />
      </div>

      <div className="mb-4 flex flex-wrap gap-2">
        {LAYERS.map((l) => (
          <button
            key={l.key}
            onClick={() => toggle(l.key)}
            className={cx(
              "flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs transition",
              on[l.key] ? "border-fg/30 text-fg-strong" : "border-border/60 text-muted/60",
            )}
          >
            <span className="inline-block h-2 w-2 rounded-full"
              style={{ background: on[l.key] ? l.color : "transparent", border: `1px solid ${l.color}` }} />
            {l.label}
          </button>
        ))}
      </div>

      <div className="flex flex-col gap-3">
        {view.hosts.map((h) => (
          <HostCard key={h.id} h={h} on={on}
            openHost={openHost} openEndpoint={openEndpoint} openFinding={openFindingById} />
        ))}
      </div>

      {(view.orphanCloud.length + view.orphanFindings.length + view.orphanDns.length) > 0 && (
        <Card className="mt-4 p-4">
          <div className="mb-2 text-sm font-semibold text-fg-strong">Unlinked (no host anchor)</div>
          <div className="flex flex-col gap-2 text-sm">
            {on.cloud && view.orphanCloud.map((c) => (
              <Row key={c.id} icon={<Cloud size={13} />} label={c.value || c.id}
                tag={attr(c, "exposure")} tagColor="#fb923c" />
            ))}
            {on.dns && view.orphanDns.map((d) => (
              <Row key={d.id} icon={<Radio size={13} />} label={d.value || d.id}
                tag={truthy(d.attrs?.dangling) ? "dangling" : undefined} tagColor="#eab308" />
            ))}
            {on.findings && view.orphanFindings.map((f) => (
              <button key={f.id} onClick={() => openFindingById(f.id)} className="text-left">
                <Row icon={<Bug size={13} />} label={f.value || f.id}
                  tag={attr(f, "severity")} tagColor={SEV[String(f.attrs?.severity ?? "").toLowerCase()] || "#94a3b8"} />
              </button>
            ))}
          </div>
        </Card>
      )}
    </>
  );
}

function Row({ icon, label, sub, tag, tagColor }: {
  icon?: React.ReactNode; label: string; sub?: string; tag?: string; tagColor?: string;
}) {
  return (
    <div className="flex items-center gap-2">
      {icon && <span className="text-muted/70">{icon}</span>}
      <span className="truncate text-fg">{label}</span>
      {sub && <span className="truncate text-xs text-muted">{sub}</span>}
      {tag && <Pill label={tag} color={tagColor} className="ml-auto shrink-0" />}
    </div>
  );
}

function Section({ title, color, children }: { title: string; color: string; children: React.ReactNode }) {
  return (
    <div>
      <div className="mb-1 flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wide text-muted">
        <span className="inline-block h-1.5 w-1.5 rounded-full" style={{ background: color }} />
        {title}
      </div>
      <div className="flex flex-col gap-1 pl-3">{children}</div>
    </div>
  );
}

function HostCard({ h, on, openHost, openEndpoint, openFinding }: {
  h: HostRollup;
  on: Record<Layer, boolean>;
  openHost: (host: string) => void;
  openEndpoint: (path: string) => void;
  openFinding: (nodeId: string) => void;
}) {
  const [open, setOpen] = useState(true);
  const worstKev = h.cves.some((c) => truthy(c.attrs?.kev));
  return (
    <Card className="p-0">
      <div className="flex items-center gap-2 px-4 py-3">
        <button onClick={() => openHost(h.host)} className="flex min-w-0 items-center gap-2 text-left">
          <Server size={15} className="shrink-0 text-muted" />
          <span className="truncate font-semibold text-fg-strong hover:underline">{h.host}</span>
        </button>
        {h.scope === "out" && <Pill label="out of scope" color="#94a3b8" />}
        {attr(h.node, "tier") && <Pill label={`tier ${attr(h.node, "tier")}`} color="#64748b" />}
        {worstKev && <Pill label="KEV" color="#f43f5e" />}
        <div className="ml-auto flex items-center gap-2 text-xs text-muted">
          {h.ips.map((ip) => <span key={ip.id} className="font-mono">{ip.value}</span>)}
          <button onClick={() => setOpen((o) => !o)} className="text-muted/70 hover:text-fg">
            {open ? "collapse" : "expand"}
          </button>
        </div>
      </div>

      {open && (
        <div className="grid grid-cols-1 gap-4 border-t border-border/50 px-4 py-3 md:grid-cols-2">
          {on.services && h.services.length > 0 && (
            <Section title={`Services (${h.services.length})`} color="#38bdf8">
              {h.services.map((s) => (
                <Row key={s.id} icon={<Network size={13} />} label={s.value || s.id}
                  sub={[attr(s, "service"), attr(s, "product"), attr(s, "version")].filter(Boolean).join(" · ") || undefined} />
              ))}
            </Section>
          )}
          {on.tech && h.tech.length > 0 && (
            <Section title={`Tech (${h.tech.length})`} color="#a78bfa">
              <div className="flex flex-wrap gap-1">
                {h.tech.map((t) => <Pill key={t.id} label={t.value || t.id.replace(/^tech:/, "")} color="#a78bfa" />)}
              </div>
            </Section>
          )}
          {on.cves && h.cves.length > 0 && (
            <Section title={`CVEs (${h.cves.length})`} color="#f43f5e">
              {h.cves.map((c) => (
                <Row key={c.id} icon={<ShieldAlert size={13} />} label={c.value || c.id}
                  sub={[attr(c, "cvss") && `CVSS ${attr(c, "cvss")}`, attr(c, "reachable") && `reachable:${attr(c, "reachable")}`].filter(Boolean).join(" · ") || undefined}
                  tag={truthy(c.attrs?.kev) ? "KEV" : undefined} tagColor="#f43f5e" />
              ))}
            </Section>
          )}
          {on.endpoints && h.endpoints.length > 0 && (
            <Section title={`Endpoints (${h.endpoints.length})`} color="#22c55e">
              {h.endpoints.map((e) => (
                <button key={e.id} onClick={() => openEndpoint(e.value || "")} className="text-left">
                  <Row label={e.value || e.id} sub={attr(e, "method")} />
                </button>
              ))}
            </Section>
          )}
          {on.dns && h.dns.length > 0 && (
            <Section title={`DNS (${h.dns.length})`} color="#eab308">
              {h.dns.map((d) => (
                <Row key={d.id} icon={<Radio size={13} />} label={d.value || d.id}
                  sub={attr(d, "target")} tag={truthy(d.attrs?.dangling) ? "dangling" : undefined} tagColor="#eab308" />
              ))}
            </Section>
          )}
          {on.cloud && h.cloud.length > 0 && (
            <Section title={`Cloud (${h.cloud.length})`} color="#fb923c">
              {h.cloud.map((c) => (
                <Row key={c.id} icon={<Cloud size={13} />} label={c.value || c.id}
                  tag={attr(c, "exposure")} tagColor="#fb923c" />
              ))}
            </Section>
          )}
          {on.certs && h.certs.length > 0 && (
            <Section title={`Certs (${h.certs.length})`} color="#14b8a6">
              {h.certs.map((c) => (
                <Row key={c.id} icon={<Lock size={13} />} label={c.value || c.id}
                  sub={[attr(c, "issuer"), attr(c, "not_after") && `exp ${attr(c, "not_after")}`].filter(Boolean).join(" · ") || undefined}
                  tag={attr(c, "weak_protocols")} tagColor="#f59e0b" />
              ))}
            </Section>
          )}
          {on.findings && h.findings.length > 0 && (
            <Section title={`Findings (${h.findings.length})`} color="#ef4444">
              {h.findings.map((f) => (
                <button key={f.id} onClick={() => openFinding(f.id)} className="text-left">
                  <Row icon={<Bug size={13} />} label={f.value || f.id}
                    tag={attr(f, "severity")} tagColor={SEV[String(f.attrs?.severity ?? "").toLowerCase()] || "#94a3b8"} />
                </button>
              ))}
            </Section>
          )}
        </div>
      )}
    </Card>
  );
}
