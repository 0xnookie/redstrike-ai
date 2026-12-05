"use client";

import { useState } from "react";
import { Activity, ChevronDown, ChevronRight, FileText, AlertTriangle, Wrench, ShieldAlert } from "lucide-react";
import type { Diagnostics, DiagnosticsRun } from "@/lib/types";
import { latestRun } from "@/lib/data";
import { Card } from "@/components/ui/primitives";
import { TRANSPORT } from "@/lib/theme";
import { fmtDateTime, cx } from "@/lib/format";

/**
 * Reliability / diagnostics DRILL-DOWN (Wave 3). The dashboard's one-line reliability banner only ever
 * said "degraded / blocked"; the rich per-run record (tool_failures, exceptions, per-host transport,
 * tooling-degraded capabilities, the runs[] history, and the Wave-2 structured loop_reason/redrivable)
 * was surfaced NOWHERE. This collapsible panel renders all of it for the latest run + the run history,
 * and links the human runtime/error.log the console now serves — so an operator can see WHY a run
 * stopped and whether it is resumable. Read-only; renders nothing when no diagnostics are served.
 */
export function ReliabilityPanel({ diagnostics, engagementId }: { diagnostics?: Diagnostics; engagementId: string }) {
  const [open, setOpen] = useState(false);
  const runs = diagnostics?.runs ?? [];
  const run = latestRun(diagnostics);
  if (!run) return null;

  const outcomeColor =
    run.outcome === "produced-findings" ? "#34d399"
    : run.outcome === "clean-tested" ? "#60a5fa"
    : run.outcome === "failed" ? "#ef4444"
    : TRANSPORT.degraded.color;

  const toolFailures = run.tool_failures ?? [];
  const exceptions = run.exceptions ?? [];
  const degradedCaps = (run.tooling_health?.capabilities ?? []).filter((c) => c.status === "degraded");
  const hosts = run.transport_health?.hosts ?? [];
  const resumable = (run.redrivable ?? 0) > 0 && run.loop_reason !== "done" && run.loop_reason !== "budget-exhausted";

  return (
    <Card className="mt-4 flex flex-col">
      <button onClick={() => setOpen((v) => !v)} className="flex items-center gap-2 px-4 py-2.5 text-left">
        {open ? <ChevronDown size={14} className="text-muted" /> : <ChevronRight size={14} className="text-muted" />}
        <Activity size={15} className="text-brand" />
        <span className="text-sm font-semibold">Run diagnostics</span>
        <span className="rounded-full px-2 py-0.5 text-[11px] font-medium" style={{ color: outcomeColor, background: `${outcomeColor}1f` }}>
          {run.outcome ?? "run"}
        </span>
        {run.loop_reason && <span className="font-mono text-[11px] text-muted">stop: {run.loop_reason}</span>}
        {!open && runs.length > 1 && <span className="text-[11px] text-faint">· {runs.length} runs</span>}
        <a
          href={`/e/${engagementId}/runtime/error.log`}
          target="_blank"
          rel="noreferrer"
          onClick={(e) => e.stopPropagation()}
          className="ml-auto inline-flex items-center gap-1 text-[11px] text-muted transition hover:text-fg"
          title="Open the human reliability log (runtime/error.log)"
        >
          <FileText size={12} /> error.log
        </a>
      </button>

      {open && (
        <div className="space-y-4 border-t border-line p-4 text-sm">
          {/* latest-run summary + the structured stop-reason / resumable hint */}
          <div className="grid grid-cols-2 gap-x-4 gap-y-1.5 sm:grid-cols-3">
            <Kv label="Outcome" value={run.outcome ?? "—"} />
            <Kv label="Mode" value={run.mode ?? "—"} />
            <Kv label="Findings" value={String(run.findings_count ?? 0)} />
            <Kv label="Engine rc" value={String(run.engine_rc ?? "—")} />
            <Kv label="Gate rc" value={run.gate_rc == null ? "—" : String(run.gate_rc)} />
            <Kv label="Ended" value={fmtDateTime(run.ended)} />
            {run.loop_reason && <Kv label="Stop reason" value={run.loop_reason} />}
            {run.redrivable != null && (
              <Kv
                label="Re-drivable"
                value={`${run.redrivable} categor${run.redrivable === 1 ? "y" : "ies"}${resumable ? " · resume to continue" : ""}`}
                tone={resumable ? "warn" : undefined}
              />
            )}
          </div>
          {run.degraded_reason && (
            <div className="rounded-lg border border-line bg-card2 px-3 py-2 text-[13px] text-muted">
              <span className="font-medium text-fg">Reason. </span>{run.degraded_reason}
            </div>
          )}

          {/* tool failures */}
          {toolFailures.length > 0 && (
            <Section icon={<Wrench size={13} className="text-amber-400" />} title={`Tool failures (${toolFailures.length})`}>
              <table className="w-full text-left text-xs">
                <thead className="text-faint">
                  <tr><th className="pb-1 pr-3 font-medium">Tool</th><th className="pb-1 pr-3 font-medium">Exit</th><th className="pb-1 pr-3 font-medium">Phase</th><th className="pb-1 font-medium">Count</th></tr>
                </thead>
                <tbody className="font-mono">
                  {toolFailures.map((t, i) => (
                    <tr key={i} className="border-t border-line/60">
                      <td className="py-1 pr-3 text-fg">{t.tool}</td>
                      <td className="py-1 pr-3 text-muted">{t.exit_code ?? "—"}</td>
                      <td className="py-1 pr-3 text-muted">{t.phase ?? "—"}</td>
                      <td className="py-1 tabular-nums text-muted">{t.count}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </Section>
          )}

          {/* exceptions */}
          {exceptions.length > 0 && (
            <Section icon={<AlertTriangle size={13} className="text-amber-400" />} title={`Exceptions (${exceptions.length})`}>
              <ul className="space-y-1 font-mono text-xs">
                {exceptions.map((e, i) => (
                  <li key={i} className="text-muted"><span className="text-fg">{e.where}</span> :: {e.message}</li>
                ))}
              </ul>
            </Section>
          )}

          {/* degraded toolchain capabilities */}
          {degradedCaps.length > 0 && (
            <Section icon={<Wrench size={13} className="text-amber-400" />} title={`Toolchain degraded (${degradedCaps.length})`}>
              <ul className="space-y-1 text-xs">
                {degradedCaps.map((c, i) => (
                  <li key={i} className="text-muted">
                    <span className="font-mono text-fg">{c.capability}</span> — primary <span className="font-mono">{c.primary}</span> absent
                    {c.fallback ? <> · fell back to <span className="font-mono">{c.fallback}</span></> : <> · no fallback</>}
                  </li>
                ))}
              </ul>
            </Section>
          )}

          {/* per-host transport health */}
          {hosts.length > 0 && (
            <Section icon={<ShieldAlert size={13} className="text-muted" />} title="Transport health (per host)">
              <table className="w-full text-left text-xs">
                <thead className="text-faint">
                  <tr><th className="pb-1 pr-3 font-medium">Host</th><th className="pb-1 pr-3 font-medium">Requests</th><th className="pb-1 pr-3 font-medium">Blocked</th><th className="pb-1 pr-3 font-medium">WAF/CDN</th><th className="pb-1 font-medium">Class</th></tr>
                </thead>
                <tbody className="font-mono">
                  {hosts.map((h, i) => {
                    const cl = TRANSPORT[h.classification]?.color ?? "#94a3b8";
                    return (
                      <tr key={i} className="border-t border-line/60">
                        <td className="py-1 pr-3 text-fg">{h.host}</td>
                        <td className="py-1 pr-3 tabular-nums text-muted">{h.requests ?? 0}</td>
                        <td className="py-1 pr-3 tabular-nums text-muted">{Math.round((h.block_rate ?? 0) * 100)}%</td>
                        <td className="py-1 pr-3 text-muted">{h.waf ?? "—"}</td>
                        <td className="py-1" style={{ color: cl }}>{h.classification}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </Section>
          )}

          {/* run history timeline */}
          {runs.length > 1 && (
            <Section icon={<Activity size={13} className="text-muted" />} title={`Run history (${runs.length})`}>
              <ul className="space-y-1 text-xs">
                {runs.slice().reverse().map((r, i) => <RunRow key={i} r={r} />)}
              </ul>
            </Section>
          )}
        </div>
      )}
    </Card>
  );
}

function Kv({ label, value, tone }: { label: string; value: string; tone?: "warn" }) {
  return (
    <div className="flex flex-col">
      <span className="text-[10px] uppercase tracking-wide text-faint">{label}</span>
      <span className={cx("font-mono text-[13px]", tone === "warn" ? "text-amber-400" : "text-fg")}>{value}</span>
    </div>
  );
}

function Section({ icon, title, children }: { icon: React.ReactNode; title: string; children: React.ReactNode }) {
  return (
    <div>
      <h3 className="mb-1.5 flex items-center gap-1.5 text-xs font-semibold">{icon} {title}</h3>
      {children}
    </div>
  );
}

function RunRow({ r }: { r: DiagnosticsRun }) {
  const color =
    r.outcome === "produced-findings" ? "#34d399"
    : r.outcome === "clean-tested" ? "#60a5fa"
    : r.outcome === "failed" ? "#ef4444"
    : TRANSPORT.degraded.color;
  return (
    <li className="flex items-center gap-2 font-mono text-muted">
      <span className="h-1.5 w-1.5 shrink-0 rounded-full" style={{ background: color }} />
      <span className="text-fg">{r.outcome ?? "run"}</span>
      <span className="text-faint">{r.mode ?? ""}</span>
      {r.loop_reason && <span className="text-faint">· {r.loop_reason}</span>}
      <span className="ml-auto text-faint">{fmtDateTime(r.ended)}</span>
    </li>
  );
}
