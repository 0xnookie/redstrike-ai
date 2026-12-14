"use client";

import { useEffect, useMemo, useState } from "react";
import { ListChecks, Search, ChevronRight, ShieldQuestion, Workflow, FlagTriangleRight } from "lucide-react";
import { useConsole } from "@/lib/store";
import { cx, fmtDateTime, relTime } from "@/lib/format";
import { SEVERITY, VERDICT, TASK_STATUS, taskStatusMeta, verdictMeta } from "@/lib/theme";
import type { CoverageStatus, TaskItem, TaskFindings, TaskReview } from "@/lib/types";
import { latestModel, taskPhases, filterTasks, runStatusLine } from "@/lib/tasks";
import { Kpi, Pill, ViewHead, Panel, PanelHeader, EmptyState, Select } from "@/components/ui/primitives";

const STATUS_ORDER: CoverageStatus[] = ["pending", "attempted", "blocked", "skipped", "pipeline", "n/a"];

/* task-status badge — colour comes from the central theme (never hardcoded here). */
function StatusBadge({ status }: { status: string }) {
  const m = taskStatusMeta(status);
  return <Pill label={m.label} color={m.color} dot />;
}

/* C/H/M/L finding segments — coloured when non-zero, muted when 0 (reference look). */
function SevSegments({ f }: { f: TaskFindings }) {
  if (!f || (f.total ?? 0) === 0) return <span className="text-faint">—</span>;
  const segs: [string, number, string][] = [
    ["C", f.critical ?? 0, SEVERITY.critical.color],
    ["H", f.high ?? 0, SEVERITY.high.color],
    ["M", f.medium ?? 0, SEVERITY.medium.color],
    ["L", f.low ?? 0, SEVERITY.low.color],
  ];
  return (
    <span className="inline-flex items-center gap-1.5 font-mono text-[11px] tabular-nums">
      {segs.map(([k, n, c]) => (
        <span key={k} style={n ? { color: c } : undefined} className={cx(!n && "text-faint/50")} title={`${n} ${k}`}>{k}{n}</span>
      ))}
    </span>
  );
}

/* reviewer tally a/r/p — accepted green, rejected red, pending muted (colours from theme). */
function ReviewCell({ r }: { r: TaskReview }) {
  if (!r) return <span className="text-faint">—</span>;
  return (
    <span className="inline-flex items-center gap-1.5 font-mono text-[11px] tabular-nums">
      <span style={r.accepted ? { color: VERDICT.accepted.color } : undefined} className={cx(!r.accepted && "text-faint/50")} title="accepted">{r.accepted ?? 0}a</span>
      <span style={r.rejected ? { color: VERDICT.rejected.color } : undefined} className={cx(!r.rejected && "text-faint/50")} title="rejected">{r.rejected ?? 0}r</span>
      <span className="text-muted" title="pending">{r.pending ?? 0}p</span>
    </span>
  );
}

export default function TasksPage() {
  const { tasks: board, activeEngagement: eng, activeId } = useConsole();
  const [phase, setPhase] = useState("all");
  const [status, setStatus] = useState("all");
  const [q, setQ] = useState("");
  const [open, setOpen] = useState<Set<string>>(new Set());

  useEffect(() => { setOpen(new Set()); }, [activeId]);

  const allTasks = useMemo(() => board?.tasks ?? [], [board]);
  const phases = useMemo(() => taskPhases(allTasks), [allTasks]);
  const presentStatuses = useMemo(() => {
    const present = new Set(allTasks.map((t) => t.status));
    return STATUS_ORDER.filter((s) => present.has(s));
  }, [allTasks]);
  const rows = useMemo(() => filterTasks(allTasks, { phase, status, q }), [allTasks, phase, status, q]);

  if (!board) {
    return (
      <>
        <ViewHead crumb="redstrike / tasks" title="Tasks" sub={eng.name} />
        <Panel tall>
          <EmptyState
            icon={<ListChecks size={28} />}
            title="No task board for this engagement"
            hint="The task board (tasks.json) is a run-centric roll-up of every routed category — its attempt/finding/review state, the models that touched it, the surfaces routed to it, and the operator lanes. redstrike run writes it; or drop tasks.json here."
          />
        </Panel>
      </>
    );
  }

  const totals = board.totals ?? { tasks: 0, open: 0, attempted: 0, blocked: 0, findings: 0 };
  const rs = board.run_status;
  const lanes = board.lanes;
  const toggle = (id: string) => setOpen((prev) => { const n = new Set(prev); n.has(id) ? n.delete(id) : n.add(id); return n; });

  return (
    <>
      <ViewHead
        crumb="redstrike / tasks"
        title="Tasks"
        live={eng.status === "running"}
        sub={runStatusLine(rs) || eng.name}
      />

      {/* KPI strip */}
      <div className="grid grid-cols-2 gap-3.5 sm:grid-cols-3 lg:grid-cols-5">
        <Kpi label="Tasks" value={totals.tasks} icon={<ListChecks size={16} />} />
        <Kpi label="Open" value={totals.open} color={totals.open ? TASK_STATUS.pending.color : undefined} note="not yet run" />
        <Kpi label="Attempted" value={totals.attempted} color={TASK_STATUS.attempted.color} />
        <Kpi label="Blocked" value={totals.blocked} color={totals.blocked ? TASK_STATUS.blocked.color : undefined} />
        <Kpi label="Findings" value={totals.findings} color={totals.findings ? SEVERITY.critical.color : undefined} />
      </div>

      {/* filters */}
      <div className="mt-5 flex flex-wrap items-center gap-2.5">
        <Select value={phase} onChange={(e) => setPhase(e.target.value)} aria-label="Phase">
          <option value="all">All phases</option>
          {phases.map((p) => <option key={p} value={p}>{p}</option>)}
        </Select>
        <Select value={status} onChange={(e) => setStatus(e.target.value)} aria-label="Status">
          <option value="all">All statuses</option>
          {presentStatuses.map((s) => <option key={s} value={s}>{taskStatusMeta(s).label}</option>)}
        </Select>
        <label className="relative ml-auto block w-full sm:w-64">
          <Search size={14} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-muted" />
          <input
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="Search tasks…"
            className="h-9 w-full rounded-full border border-line bg-card2 pl-9 pr-3 text-sm text-fg outline-none transition placeholder:text-muted focus:border-fg/40"
          />
        </label>
      </div>

      {/* task table */}
      <Panel className="mt-4">
        <PanelHeader title="Task board" sub={`${rows.length} of ${allTasks.length}`} />
        <div className="scroll-thin max-h-[560px] overflow-auto">
          <table className="w-full border-collapse text-sm">
            <thead className="sticky top-0 z-[1] bg-card">
              <tr className="border-b border-line text-left text-[11px] uppercase tracking-wider text-faint">
                <th className="w-8 px-2 py-2.5" />
                <th className="px-3 py-2.5 font-medium">Category</th>
                <th className="px-3 py-2.5 font-medium">Phase</th>
                <th className="px-3 py-2.5 font-medium">Status</th>
                <th className="px-3 py-2.5 font-medium">Findings</th>
                <th className="px-3 py-2.5 font-medium">Model</th>
                <th className="px-3 py-2.5 text-right font-medium">Attempts</th>
                <th className="px-3 py-2.5 font-medium">Review</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((t) => (
                <TaskRow key={t.id} t={t} open={open.has(t.id)} onToggle={() => toggle(t.id)} />
              ))}
            </tbody>
          </table>
          {rows.length === 0 && <div className="py-10 text-center text-sm text-muted">No tasks match these filters.</div>}
        </div>
      </Panel>

      {/* queues */}
      <div className="mt-4 grid grid-cols-1 gap-4 lg:grid-cols-3">
        {/* awaiting approval */}
        <Panel>
          <PanelHeader
            title="Awaiting approval"
            icon={<ShieldQuestion size={15} className="text-amber-500" />}
            actions={<span className="font-mono text-xs text-faint">{lanes?.awaiting_approval?.length ?? 0}</span>}
          />
          <div className="space-y-2 px-[22px] pb-4">
            {(lanes?.awaiting_approval ?? []).length === 0 ? (
              <p className="py-4 text-center text-xs text-muted">Nothing deferred for approval.</p>
            ) : (
              lanes!.awaiting_approval.map((a) => (
                <div key={a.fingerprint} className="rounded-lg border border-line bg-card2 px-3 py-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-[12px] font-medium text-fg">{a.tool_name}</span>
                    {a.deferred_at && <span className="shrink-0 font-mono text-[10px] text-faint" title={fmtDateTime(a.deferred_at)}>{relTime(a.deferred_at)}</span>}
                  </div>
                  {a.summary && <p className="mt-0.5 text-xs leading-relaxed text-muted">{a.summary}</p>}
                </div>
              ))
            )}
          </div>
        </Panel>

        {/* awaiting chain */}
        <Panel>
          <PanelHeader
            title="Awaiting chain"
            icon={<Workflow size={15} className="text-violet-400" />}
            actions={<span className="font-mono text-xs text-faint">{lanes?.awaiting_chain?.length ?? 0}</span>}
          />
          <div className="space-y-2 px-[22px] pb-4">
            {(lanes?.awaiting_chain ?? []).length === 0 ? (
              <p className="py-4 text-center text-xs text-muted">No findings parked for chaining.</p>
            ) : (
              lanes!.awaiting_chain.map((c) => (
                <div key={c.id} className="rounded-lg border border-line bg-card2 px-3 py-2">
                  <div className="truncate text-sm font-medium text-fg" title={c.title}>{c.title}</div>
                  <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-[11px] text-muted">
                    {c.class && <Pill label={c.class} color="#a78bfa" />}
                    {c.asset && <span className="truncate font-mono" title={c.asset}>{c.asset}</span>}
                  </div>
                </div>
              ))
            )}
          </div>
        </Panel>

        {/* final gate */}
        <Panel>
          <PanelHeader title="Final gate" icon={<FlagTriangleRight size={15} className="text-emerald-500" />} />
          <div className="space-y-3 px-[22px] pb-4">
            <div className="flex items-center gap-2">
              {lanes?.final_gate?.verdict
                ? <Pill label={verdictMeta(lanes.final_gate.verdict).label} color={verdictMeta(lanes.final_gate.verdict).color} dot />
                : <span className="text-sm text-muted">Not yet reviewed</span>}
            </div>
            <dl className="space-y-1.5 text-xs">
              <div className="flex justify-between gap-3">
                <dt className="text-muted">Gaps</dt>
                <dd className="font-mono tabular-nums" style={{ color: (lanes?.final_gate?.gaps ?? 0) > 0 ? SEVERITY.high.color : undefined }}>{lanes?.final_gate?.gaps ?? 0}</dd>
              </div>
              <div className="flex justify-between gap-3">
                <dt className="text-muted">Reviewed</dt>
                <dd className="font-mono text-faint">{lanes?.final_gate?.reviewed_at ? fmtDateTime(lanes.final_gate.reviewed_at) : "—"}</dd>
              </div>
            </dl>
          </div>
        </Panel>
      </div>
    </>
  );
}

function TaskRow({ t, open, onToggle }: { t: TaskItem; open: boolean; onToggle: () => void }) {
  const model = latestModel(t.models ?? []);
  const surfaces = t.surfaces ?? [];
  const chained = t.lane === "awaiting-chain";
  return (
    <>
      <tr
        onClick={onToggle}
        className={cx("cursor-pointer border-t border-line/70 transition", open ? "bg-brand/[0.06]" : "hover:bg-fg/[0.03]")}
      >
        <td className="px-2 py-2.5 text-center">
          <ChevronRight size={14} className={cx("inline text-muted transition", surfaces.length ? "" : "opacity-20", open && "rotate-90")} />
        </td>
        <td className="px-3 py-2.5">
          <div className="flex min-w-0 flex-wrap items-center gap-2">
            <span className="font-mono text-sm font-medium text-fg">{t.name || t.id}</span>
            {chained && <Pill label="awaiting chain" color="#a78bfa" dot />}
          </div>
          {t.reason && <p className="mt-0.5 max-w-xl truncate text-[11px] text-muted" title={t.reason}>{t.reason}</p>}
        </td>
        <td className="px-3 py-2.5"><span className="text-[11px] uppercase tracking-wide text-muted">{t.phase}</span></td>
        <td className="px-3 py-2.5"><StatusBadge status={t.status} /></td>
        <td className="px-3 py-2.5"><SevSegments f={t.findings} /></td>
        <td className="px-3 py-2.5">
          {model ? <span className="font-mono text-[11px] text-muted" title={model.role ? `${model.role} · ${fmtDateTime(model.ts)}` : undefined}>{model.model}</span> : <span className="text-faint">—</span>}
        </td>
        <td className="px-3 py-2.5 text-right font-mono text-xs tabular-nums text-muted">{t.attempts ?? 0}</td>
        <td className="px-3 py-2.5"><ReviewCell r={t.review} /></td>
      </tr>
      {open && surfaces.length > 0 && (
        <tr className="border-t border-line/40 bg-card2/40">
          <td />
          <td colSpan={7} className="px-3 py-2">
            <div className="space-y-1">
              {surfaces.map((s) => (
                <div key={s.id} className="flex items-center gap-2 pl-3 text-[12px]">
                  <span className="rounded bg-card px-1.5 py-0.5 font-mono text-[10px] text-muted">{s.kind}</span>
                  <span className="min-w-0 flex-1 truncate font-mono text-muted" title={s.value}>{s.value}</span>
                  <span className="shrink-0 font-mono text-[10px] text-faint">{s.status}</span>
                </div>
              ))}
            </div>
          </td>
        </tr>
      )}
    </>
  );
}
