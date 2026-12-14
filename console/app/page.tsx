"use client";

import { useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { Plus, ArrowUpRight, Bug, Workflow, Network, ShieldCheck, ShieldAlert, AlertTriangle, X } from "lucide-react";
import { useConsole } from "@/lib/store";
import { reportable, severityCounts, severityChartData, groupByCategory, groupByAsset, verificationStats, maxCvss } from "@/lib/stats";
import { SEVERITY, VERDICT, TRANSPORT, sevMeta, verdictMeta, hexA } from "@/lib/theme";
import { ErrorBoundary } from "@/components/ui/ErrorBoundary";
import { fmtDate, relTime, cx } from "@/lib/format";
import { cvssScore } from "@/lib/cvss";
import { fetchDiagnostics, latestRun } from "@/lib/data";
import type { Diagnostics } from "@/lib/types";
import { Panel, PanelHeader, PanelBody, Kpi, ViewHead, LivePill, SeverityBadge, Pill } from "@/components/ui/primitives";
import { AreaLine, Donut, Legend, Progress } from "@/components/ui/charts";
import { CyberFeed } from "@/components/dashboard/CyberFeed";
import { ReliabilityPanel } from "@/components/dashboard/ReliabilityPanel";
import { ReconCompleteness } from "@/components/dashboard/ReconCompleteness";

export default function DashboardPage() {
  const { activeEngagement, activeId, findings, chains, assets, activity, cveFeed, cveLive, openFinding, freshFindingIds } = useConsole();
  const [range, setRange] = useState<"all" | "window">("all");
  // runtime/diagnostics.json is component-local (not carried by the shared store): fetch it for the
  // active engagement so the reliability banner reflects the latest run.
  const [diagnostics, setDiagnostics] = useState<Diagnostics | undefined>(undefined);
  // the stale-run NOTE (shown when findings are loaded but the latest diagnostics run is degraded)
  // is dismissible; reset the dismissal when the active engagement changes.
  const [noteDismissed, setNoteDismissed] = useState(false);
  useEffect(() => {
    let live = true;
    setNoteDismissed(false);
    fetchDiagnostics(activeId).then((d) => { if (live) setDiagnostics(d); });
    return () => { live = false; };
  }, [activeId]);
  const [sevHover, setSevHover] = useState<string | null>(null); // shared by the donut + its legend

  const rep = reportable(findings);
  const counts = severityCounts(rep);
  const sevData = severityChartData(rep);
  const vstats = verificationStats(findings.filter((f) => !f.composite));
  const inScopeAssets = assets.filter((a) => a.scope === "in").length;
  const running = activeEngagement.status === "running";

  // cumulative reportable findings by reviewer-acceptance date (ISO days sort correctly;
  // the days double as the chart's hover labels)
  const cumulative = useMemo(() => {
    const byDay = new Map<string, number>();
    rep.forEach((f) => {
      const d = fmtDate(f.review?.reviewed_at);
      if (d === "—") return;
      byDay.set(d, (byDay.get(d) || 0) + 1);
    });
    const days = [...byDay.entries()].sort();
    let run = 0;
    return { points: days.map(([, v]) => (run += v)), labels: days.map(([d]) => d) };
  }, [rep]);

  const topIssues = useMemo(
    () => [...rep].sort((a, b) => (cvssScore(b.cvss_vector) ?? 0) - (cvssScore(a.cvss_vector) ?? 0)).slice(0, 6),
    [rep],
  );
  const exposed = useMemo(() => groupByAsset(rep).slice(0, 6), [rep]);
  const cats = useMemo(() => groupByCategory(rep).slice(0, 5), [rep]);
  const feed = useMemo(() => activity.slice().reverse().slice(0, 7), [activity]);

  // Reliability banner (runtime/diagnostics.json): a degraded/blocked run must NOT read as a green 100%.
  // Shown only when the LATEST run (latestRun → runs[runs.length-1]) is degraded/failed/transport-blocked.
  // Reconciled with the actually-loaded findings: the latest diagnostics entry can be a stale CLI-init run
  // (degraded-empty, findings_count 0) while findings_consolidated.json already carries results from a later
  // completed pass. Two tones:
  //   • "alert" — genuinely empty (NO loaded findings): the real red/amber "produced nothing / inconclusive"
  //               banner, so an empty degraded run never reads as a clean bill of health.
  //   • "note"  — findings ARE loaded: demote to a muted, amber, dismissible note — never "produced nothing".
  const reliability = useMemo(() => {
    const run = latestRun(diagnostics);
    if (!run) return null;
    const overall = run.transport_health?.overall;
    const transportBlocked = overall?.status === "blocked";
    const outcome = run.outcome;
    if (!(transportBlocked || outcome === "degraded-empty" || outcome === "failed")) return null;

    // Findings loaded from findings_consolidated.json → the latest degraded diagnostics run is stale,
    // not an empty assessment. Demote to a muted amber note (findings_count 0 AND no loaded findings
    // is what keeps the real "produced nothing" banner).
    if (findings.length > 0) {
      const kind = transportBlocked ? "transport-blocked" : outcome === "failed" ? "failed" : "degraded/empty";
      return {
        tone: "note" as const,
        color: TRANSPORT.degraded.color,
        headline: "Latest diagnostics run is stale",
        detail: `findings shown are from a later completed pass (latest run: ${kind})`,
      };
    }

    const color = transportBlocked ? TRANSPORT.blocked.color : outcome === "failed" ? "#ef4444" : TRANSPORT.degraded.color;
    const headline = transportBlocked
      ? "Transport blocked — produced nothing"
      : outcome === "failed" ? "Run failed — produced nothing" : "Assessment degraded — produced nothing";
    const reason = run.degraded_reason || "the run produced no findings for an environmental reason";
    const meta = transportBlocked && overall?.worst_host
      ? `${overall.worst_host}${overall.block_rate != null ? ` · ${Math.round((overall.block_rate ?? 0) * 100)}% blocked` : ""}`
      : "";
    return { tone: "alert" as const, color, headline, detail: meta ? `${reason} — ${meta}` : reason };
  }, [diagnostics, findings]);

  return (
    <>
      <ViewHead
        crumb={`redstrike / ${activeEngagement.target || "security"}`}
        title="Security Overview"
        live={running}
        sub={`${activeEngagement.name} · ${rep.length} reportable · ${chains.length} chains · ${inScopeAssets} assets in scope`}
        actions={
          <>
            <Segmentedish value={range} onChange={setRange} />
            <Link
              href="/engagements"
              className="inline-flex h-10 items-center gap-2 rounded-full bg-brand px-4 text-sm font-medium text-brand-fg transition hover:brightness-110"
            >
              <Plus size={15} /> New engagement
            </Link>
          </>
        }
      />

      {/* Reliability banner — an EMPTY degraded/blocked run says "produced nothing", never a false green 100% */}
      {reliability && reliability.tone === "alert" && (
        <div
          className="mt-4 flex items-start gap-3 rounded-xl border px-4 py-3"
          style={{ borderColor: hexA(reliability.color, "66"), background: hexA(reliability.color, "14") }}
          role="status"
        >
          <ShieldAlert size={18} className="mt-0.5 shrink-0" style={{ color: reliability.color }} />
          <div className="min-w-0">
            <div className="text-sm font-semibold" style={{ color: reliability.color }}>{reliability.headline}</div>
            <div className="mt-0.5 text-[13px] text-muted">
              {reliability.detail} — results are inconclusive, not a clean bill of health.
            </div>
          </div>
        </div>
      )}

      {/* Stale-run note — findings ARE loaded, so the degraded latest run is just stale: muted, amber, dismissible */}
      {reliability && reliability.tone === "note" && !noteDismissed && (
        <div
          className="mt-4 flex items-start gap-3 rounded-xl border px-4 py-2.5"
          style={{ borderColor: hexA(reliability.color, "40"), background: hexA(reliability.color, "0d") }}
          role="status"
        >
          <AlertTriangle size={15} className="mt-0.5 shrink-0" style={{ color: reliability.color }} />
          <div className="min-w-0 flex-1 text-[13px] text-muted">
            <span className="font-medium text-fg">{reliability.headline}</span> — {reliability.detail}.
          </div>
          <button
            onClick={() => setNoteDismissed(true)}
            className="shrink-0 rounded p-0.5 text-faint transition hover:text-fg"
            aria-label="Dismiss"
          >
            <X size={14} />
          </button>
        </div>
      )}

      {/* Recon completeness — the run engine's recon_completeness rollup (gate_summary of the latest
          diagnostics run): "recon N% complete; these sources NOT run", with ran-but-empty sources flagged
          as the false-green risk. A PARTLY-run recon must not read as a clean green. Renders nothing when
          the block is absent (older / not-yet-run engagements). */}
      <ReconCompleteness diagnostics={diagnostics} />

      {/* Reliability / diagnostics drill-down — the rich per-run record (tool failures, exceptions,
          per-host transport, toolchain health, run history, and the structured stop-reason), beyond
          the one-line banner above. Renders nothing until diagnostics are served. */}
      <ReliabilityPanel diagnostics={diagnostics} engagementId={activeId} />

      {/* KPI tiles */}
      <div className="grid grid-cols-2 gap-3.5 sm:grid-cols-3 lg:grid-cols-5">
        <Kpi label="Reportable" value={rep.length} icon={<Bug size={16} />} note={`${vstats.accepted} accepted · ${vstats.blocked} limited`} />
        <Kpi label="Critical" value={counts.critical} color={SEVERITY.critical.color} note="open" />
        <Kpi label="High" value={counts.high} color={SEVERITY.high.color} note="open" />
        <Kpi label="Attack chains" value={chains.length} icon={<Workflow size={16} />} note="validated paths" />
        <Kpi label="Assets" value={inScopeAssets} icon={<Network size={16} />} note="in scope" />
      </div>

      {/* findings-over-time · severity · review outcomes */}
      <div className="mt-5 grid gap-5 lg:grid-cols-3">
        <Panel>
          <PanelHeader title="Findings over time" sub="cumulative, reportable" />
          <PanelBody>
            <div className="mb-2 flex items-end justify-between gap-3">
              <div className="flex items-baseline gap-2">
                <span className="text-[30px] font-semibold leading-none tracking-tight tabular-nums text-fg-strong">{rep.length}</span>
                <span className="text-[13px] text-faint">reportable</span>
              </div>
              <span className="font-mono text-xs text-faint">max CVSS {maxCvss(rep).toFixed(1)}</span>
            </div>
            <div className="text-fg">
              <AreaLine points={cumulative.points} labels={cumulative.labels} valueLabel="Reportable" />
            </div>
          </PanelBody>
        </Panel>

        <Panel>
          <PanelHeader title="Severity breakdown" sub="open" />
          <PanelBody>
            <div className="flex items-center gap-4">
              <Donut data={sevData} centerSub="findings" active={sevHover} onActive={setSevHover} />
              <Legend data={sevData} active={sevHover} onActive={setSevHover} />
            </div>
          </PanelBody>
        </Panel>

        <Panel>
          <PanelHeader title="Two-altitude review" icon={<ShieldCheck size={15} className="text-brand" />} />
          <PanelBody>
            <p className="mb-3 text-xs text-muted">Every finding re-judged by an independent reviewer agent.</p>
            <div className="space-y-3 text-sm">
              <OutcomeRow label="Accepted" value={vstats.accepted} total={vstats.total} color={VERDICT.accepted.color} />
              <OutcomeRow label="Demonstration-limited" value={vstats.blocked} total={vstats.total} color={VERDICT.blocked.color} />
              <OutcomeRow label="Rejected" value={vstats.rejected} total={vstats.total} color={VERDICT.rejected.color} />
            </div>
            <div className="mt-3 flex items-center justify-between border-t border-line pt-3 text-xs text-muted">
              <span>{vstats.total} findings judged</span>
              <span className="tabular-nums">{cats.length} categories</span>
            </div>
          </PanelBody>
        </Panel>
      </div>

      {/* top issues · most exposed assets · agent activity */}
      <ErrorBoundary fallback={<div className="mt-5 rounded-xl border border-line p-6 text-center text-sm text-muted">A panel on this row hit a malformed finding field and was skipped.</div>}>
      <div className="mt-5 grid gap-5 lg:grid-cols-3">
        <Panel>
          <PanelHeader
            title="Top issues"
            actions={<Link href="/findings" className="inline-flex items-center gap-1 text-[13px] text-faint transition hover:text-fg">View all <ArrowUpRight size={13} /></Link>}
          />
          <ul className="flex-1">
            {topIssues.length === 0 && <li className="px-5 py-10 text-center text-xs text-muted">No reportable findings yet.</li>}
            {topIssues.map((f) => {
              const score = cvssScore(f.cvss_vector);
              return (
                <li key={f.id} className={cx("border-t border-line/70", freshFindingIds.has(f.id) && "row-flash")}>
                  <button onClick={() => openFinding(f)} className="flex w-full items-center gap-3 px-5 py-3 text-left transition hover:bg-fg/[0.03]">
                    <SeverityBadge severity={f.severity} dot />
                    <div className="min-w-0 flex-1">
                      <div className="truncate text-sm text-fg">{f.title}</div>
                      <div className="truncate font-mono text-[11px] text-faint">{f.id} · {f.asset}</div>
                    </div>
                    {score !== null && <span className="shrink-0 tabular-nums text-sm" style={{ color: sevMeta(f.severity).color }}>{score.toFixed(1)}</span>}
                  </button>
                </li>
              );
            })}
          </ul>
        </Panel>

        <Panel>
          <PanelHeader
            title="Most exposed assets"
            actions={<Link href="/assets" className="inline-flex items-center gap-1 text-[13px] text-faint transition hover:text-fg">View all <ArrowUpRight size={13} /></Link>}
          />
          <ul className="flex-1">
            {exposed.length === 0 && <li className="px-5 py-10 text-center text-xs text-muted">No asset findings yet.</li>}
            {exposed.map((a) => {
              const max = exposed[0]?.value || 1;
              return (
                <li key={a.label} className="flex items-center gap-3 border-t border-line/70 px-5 py-3">
                  <Network size={15} className="shrink-0 text-muted" />
                  <div className="min-w-0 flex-1">
                    <div className="truncate text-sm text-fg">{a.label}</div>
                    <div className="mt-1.5 h-1 w-full overflow-hidden rounded-full bg-line">
                      <div className="h-full rounded-full bg-fg/60" style={{ width: `${(a.value / max) * 100}%` }} />
                    </div>
                  </div>
                  <span className="shrink-0 font-mono text-xs text-muted">{a.value}</span>
                </li>
              );
            })}
          </ul>
        </Panel>

        <Panel>
          <PanelHeader title="Agent activity" actions={running ? <LivePill /> : undefined} />
          <ul className="flex-1">
            {feed.length === 0 && <li className="px-5 py-10 text-center text-xs text-muted">No activity yet.</li>}
            {feed.map((e) => (
              <li key={e.id} className="border-t border-line/70 px-5 py-2.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="inline-flex items-center gap-2 font-mono text-[12.5px] text-fg">
                    <span className="h-1.5 w-1.5 rounded-full" style={{ background: e.severity ? sevMeta(e.severity).color : "rgb(var(--muted))" }} />
                    {e.kind}
                  </span>
                  <time className="font-mono text-[11px] text-faint">{relTime(e.ts)}</time>
                </div>
                <div className="mt-0.5 flex items-center justify-between gap-2">
                  <span className="truncate text-[13px] text-muted">{e.title}</span>
                  {e.verdict ? (
                    <Pill label={verdictMeta(e.verdict).label} color={verdictMeta(e.verdict).color} />
                  ) : (
                    <span className="shrink-0 font-mono text-[11px] text-faint">{e.actor}</span>
                  )}
                </div>
              </li>
            ))}
          </ul>
        </Panel>
      </div>
      </ErrorBoundary>

      {/* what's new in cyber — global CVE feed + spinning globe */}
      <div className="mt-5">
        <CyberFeed feed={cveFeed} live={cveLive} />
      </div>
    </>
  );
}

function OutcomeRow({ label, value, total, color }: { label: string; value: number; total: number; color: string }) {
  return (
    <div>
      <div className="mb-1 flex items-center justify-between">
        <span className="flex items-center gap-2 text-xs"><span className="h-2 w-2 rounded-full" style={{ background: color }} />{label}</span>
        <span className="tabular-nums text-xs text-muted">{value}</span>
      </div>
      <Progress value={value} max={Math.max(1, total)} color={color} />
    </div>
  );
}

/* pill-style range toggle matching the console's segmented control */
function Segmentedish({ value, onChange }: { value: "all" | "window"; onChange: (v: "all" | "window") => void }) {
  const opts: { v: "all" | "window"; label: string }[] = [
    { v: "all", label: "All time" },
    { v: "window", label: "Window" },
  ];
  return (
    <div className="inline-flex rounded-full border border-line bg-card2 p-0.5">
      {opts.map((o) => (
        <button
          key={o.v}
          onClick={() => onChange(o.v)}
          className={cx(
            "rounded-full px-3 py-1.5 text-[13px] font-medium transition",
            value === o.v ? "bg-brand text-brand-fg" : "text-muted hover:text-fg",
          )}
        >
          {o.label}
        </button>
      ))}
    </div>
  );
}
