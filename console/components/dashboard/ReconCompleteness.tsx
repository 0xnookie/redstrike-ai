"use client";

import { useState } from "react";
import { Radar, ChevronDown, ChevronRight, AlertTriangle } from "lucide-react";
import type { Diagnostics } from "@/lib/types";
import { reconView } from "@/lib/recon";
import { Card, Pill } from "@/components/ui/primitives";
import { Progress } from "@/components/ui/charts";
import { hexA } from "@/lib/theme";

/**
 * Recon-completeness indicator (dashboard). The reliability banner only caught a run that produced
 * NOTHING; a run where recon only PARTLY ran — some OSINT / host- / content-discovery sources never
 * fired, or fired and returned suspiciously empty — still read as a clean green. This compact card
 * surfaces the run engine's recon_completeness rollup (folded into the latest diagnostics run's
 * gate_summary): a pct meter + headline, expandable to the exact sources that did NOT run, with the
 * "ran but empty" sources flagged as a WARNING — that's the false green that hides a real gap.
 * Read-only; renders nothing when no recon_completeness is served (older / not-yet-run engagements).
 */
const RISK = "#ea580c";   // suspicious-empty: a source ran but returned nothing — the false green
const WARN = "#f59e0b";   // incomplete: a declared source never ran
const OK = "#22c55e";     // fully complete, nothing suspicious

export function ReconCompleteness({ diagnostics }: { diagnostics?: Diagnostics }) {
  const [open, setOpen] = useState(false);
  const rv = reconView(diagnostics);
  if (!rv) return null;

  const tone = rv.hasRisk ? RISK : rv.incomplete ? WARN : OK;
  const notRunCount = rv.sourcesNotRun.length;

  return (
    <Card className="mt-4 flex flex-col">
      <button onClick={() => setOpen((v) => !v)} className="flex items-center gap-2 px-4 py-2.5 text-left">
        {open ? <ChevronDown size={14} className="text-muted" /> : <ChevronRight size={14} className="text-muted" />}
        <Radar size={15} style={{ color: tone }} />
        <span className="text-sm font-semibold">Recon completeness</span>
        {/* compact meter + pct, always visible (even when collapsed) */}
        <span className="ml-1 hidden w-24 sm:inline-block align-middle"><Progress value={rv.pct} color={tone} /></span>
        <span className="font-mono text-[12px] tabular-nums" style={{ color: tone }}>{rv.pct}%</span>
        {rv.hasRisk && (
          <span
            className="inline-flex items-center gap-1 text-[11px] font-medium"
            style={{ color: RISK }}
            title="sources that ran but returned nothing — a false green"
          >
            <AlertTriangle size={12} /> {rv.suspiciousEmpty.length} suspicious-empty
          </span>
        )}
        {notRunCount > 0 && <span className="ml-auto font-mono text-[11px] text-muted">{notRunCount} not run</span>}
      </button>

      {open && (
        <div className="space-y-3 border-t border-line p-4 text-sm">
          <p className="text-[13px] text-muted">{rv.headline}</p>

          {/* suspicious-empty — the important signal: a source RAN but returned nothing (styled as a warning) */}
          {rv.suspiciousEmpty.length > 0 && (
            <div className="rounded-lg border px-3 py-2" style={{ borderColor: hexA(RISK, "55"), background: hexA(RISK, "14") }}>
              <div className="mb-1 flex items-center gap-1.5 text-xs font-semibold" style={{ color: RISK }}>
                <AlertTriangle size={13} /> Ran but returned nothing ({rv.suspiciousEmpty.length})
              </div>
              <p className="mb-1.5 text-[11px] text-muted">
                These sources executed yet produced no data — a likely silent failure, not a clean negative. Don&apos;t read them as green.
              </p>
              <div className="flex flex-wrap gap-1.5">
                {rv.suspiciousEmpty.map((s) => <Pill key={s} label={s} color={RISK} />)}
              </div>
            </div>
          )}

          {/* sources_not_run — declared recon sources that never fired */}
          {rv.sourcesNotRun.length > 0 && (
            <div>
              <h3 className="mb-1.5 text-xs font-semibold">Sources not run ({rv.sourcesNotRun.length})</h3>
              <div className="flex flex-wrap gap-1.5">
                {rv.sourcesNotRun.map((s) => <Pill key={s} label={s} color={WARN} />)}
              </div>
            </div>
          )}

          {/* per-feeder tallies + mini meters */}
          {rv.feeders.length > 0 && (
            <div>
              <h3 className="mb-1.5 text-xs font-semibold">Feeders</h3>
              <ul className="space-y-2">
                {rv.feeders.map((f) => (
                  <li key={f.name} className="text-xs">
                    <div className="mb-1 flex items-center justify-between gap-2">
                      <span className="font-mono text-fg">{f.name}</span>
                      <span className="tabular-nums text-muted">{f.tally || "—"}</span>
                    </div>
                    {f.ratio != null && (
                      <Progress value={Math.round(f.ratio * 100)} color={f.suspiciousEmpty.length ? RISK : f.notRun.length ? WARN : OK} />
                    )}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}
    </Card>
  );
}
