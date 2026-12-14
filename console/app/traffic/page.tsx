"use client";

import { useEffect, useMemo, useState } from "react";
import { ArrowLeftRight, Download, Search, X, Globe, Radio, AlertTriangle } from "lucide-react";
import { useConsole } from "@/lib/store";
import { useToast } from "@/components/ui/Toast";
import { cx, fmtDateTime } from "@/lib/format";
import { fmtBytes } from "@/lib/notebook";
import { SEVERITY } from "@/lib/theme";
import { codeColor, CapturedExchange } from "@/components/traffic/HttpExchangeView";
import {
  exchangeStats, filterExchanges, sortExchanges, exchangeMethods, exchangesToCsv,
  type ExchangeSortKey,
} from "@/lib/traffic";
import { Kpi, Pill, ViewHead, Panel, PanelHeader, EmptyState, Segmented, Select } from "@/components/ui/primitives";

/* sortable columns (only time / status / size sort; the rest are display-only) */
type Col = { k: ExchangeSortKey | null; label: string; num?: boolean };
const COLS: Col[] = [
  { k: "time", label: "Time" }, { k: null, label: "Host" }, { k: null, label: "Method" },
  { k: null, label: "URL" }, { k: "status", label: "Status", num: true }, { k: null, label: "Type" },
  { k: "size", label: "Size", num: true }, { k: null, label: "ms", num: true },
];

const STATUS_OPTS = [
  { value: "all", label: "All" }, { value: "2xx", label: "2xx" }, { value: "3xx", label: "3xx" },
  { value: "4xx", label: "4xx" }, { value: "5xx", label: "5xx" },
];

export default function TrafficPage() {
  // traffic is the real folded log; history is the proxy-export fallback (same shape).
  const { traffic, history, activeEngagement: eng, activeId } = useConsole();
  const toast = useToast();
  const log = traffic ?? history;
  const exchanges = useMemo(() => log?.exchanges ?? [], [log]);

  const [host, setHost] = useState("");
  const [method, setMethod] = useState("all");
  const [statusClass, setStatusClass] = useState("all");
  const [q, setQ] = useState("");
  const [sort, setSort] = useState<{ k: ExchangeSortKey; dir: 1 | -1 }>({ k: "time", dir: -1 });
  const [sel, setSel] = useState<string | null>(null);

  // reset selection + filters' selection when switching engagement
  useEffect(() => { setSel(null); }, [activeId]);
  // ESC closes the detail slide-over
  useEffect(() => {
    if (!sel) return;
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && setSel(null);
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [sel]);

  const stats = useMemo(() => exchangeStats(exchanges), [exchanges]);
  const methods = useMemo(() => exchangeMethods(exchanges), [exchanges]);
  const rows = useMemo(
    () => sortExchanges(filterExchanges(exchanges, { host, method, statusClass, q }), sort.k, sort.dir),
    [exchanges, host, method, statusClass, q, sort],
  );
  const selected = sel ? rows.find((e) => e.id === sel) ?? exchanges.find((e) => e.id === sel) ?? null : null;

  const onSort = (k: ExchangeSortKey) =>
    setSort((s) => (s.k === k ? { k, dir: (s.dir * -1) as 1 | -1 } : { k, dir: -1 }));

  const exportCsv = () => {
    const blob = new Blob([exchangesToCsv(rows)], { type: "text/csv" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url; a.download = `${activeId || "engagement"}-traffic.csv`; a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    toast(`Exported ${rows.length} exchange${rows.length === 1 ? "" : "s"}`);
  };

  if (exchanges.length === 0) {
    return (
      <>
        <ViewHead crumb="redstrike / traffic" title="Traffic" sub={eng.name} />
        <Panel tall>
          <EmptyState
            icon={<ArrowLeftRight size={28} />}
            title="No captured traffic yet"
            hint="Traffic is the engagement's folded HTTP log (traffic.json), exported from the connected interception proxy (proxy-context's http_history.json) with secrets redacted. Run the proxy-context feeder — or drop traffic.json / http_history.json here."
          />
        </Panel>
      </>
    );
  }

  return (
    <>
      <ViewHead
        crumb="redstrike / traffic"
        title="Traffic"
        live={eng.status === "running"}
        sub={`${stats.total} exchange${stats.total === 1 ? "" : "s"} · ${stats.hosts} host${stats.hosts === 1 ? "" : "s"}${log?.source ? ` · ${log.source}` : ""}`}
        actions={<button onClick={exportCsv} className="btn-ghost"><Download size={14} /> Export CSV</button>}
      />

      {/* KPI strip */}
      <div className="grid grid-cols-2 gap-3.5 sm:grid-cols-3">
        <Kpi label="Exchanges" value={stats.total} icon={<Radio size={16} />} note="captured" />
        <Kpi label="Hosts" value={stats.hosts} icon={<Globe size={16} />} note="distinct" />
        <Kpi
          label="4xx / 5xx"
          value={`${stats.errorPct}%`}
          color={stats.errorPct ? SEVERITY.high.color : undefined}
          icon={<AlertTriangle size={16} />}
          note="of status-carrying exchanges"
        />
      </div>

      {/* filters */}
      <div className="mt-5 flex flex-wrap items-center gap-2.5">
        <label className="relative block w-full sm:w-48">
          <Globe size={14} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-muted" />
          <input
            value={host}
            onChange={(e) => setHost(e.target.value)}
            placeholder="Host…"
            className="h-9 w-full rounded-full border border-line bg-card2 pl-9 pr-3 text-sm text-fg outline-none transition placeholder:text-muted focus:border-fg/40"
          />
        </label>
        <Select value={method} onChange={(e) => setMethod(e.target.value)} aria-label="Method">
          <option value="all">All methods</option>
          {methods.map((m) => <option key={m} value={m}>{m}</option>)}
        </Select>
        <Segmented value={statusClass} onChange={setStatusClass} options={STATUS_OPTS} />
        <label className="relative ml-auto block w-full sm:w-64">
          <Search size={14} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-muted" />
          <input
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="Search traffic…"
            className="h-9 w-full rounded-full border border-line bg-card2 pl-9 pr-3 text-sm text-fg outline-none transition placeholder:text-muted focus:border-fg/40"
          />
        </label>
      </div>

      {/* table */}
      <Panel className="mt-4">
        <PanelHeader
          title="Exchanges"
          sub={log?.source ? `source: ${log.source}` : undefined}
          actions={<span className="font-mono text-xs text-faint">{rows.length} item{rows.length === 1 ? "" : "s"}</span>}
        />
        <div className="scroll-thin max-h-[620px] overflow-auto">
          <table className="w-full border-collapse text-sm">
            <thead className="sticky top-0 z-[1] bg-card">
              <tr className="border-b border-line text-left text-[11px] uppercase tracking-wider text-faint">
                {COLS.map((c) => {
                  const on = c.k && sort.k === c.k;
                  return (
                    <th key={c.label} className={cx("px-3 py-2.5 font-medium", c.num && "text-right")}>
                      {c.k ? (
                        <button onClick={() => onSort(c.k as ExchangeSortKey)} className={cx("inline-flex items-center gap-1 hover:text-fg", c.num && "flex-row-reverse")}>
                          {c.label}
                          <span className="text-[9px]">{on ? (sort.dir < 0 ? "▼" : "▲") : ""}</span>
                        </button>
                      ) : c.label}
                    </th>
                  );
                })}
              </tr>
            </thead>
            <tbody>
              {rows.map((ex) => (
                <tr
                  key={ex.id}
                  onClick={() => setSel(ex.id)}
                  className={cx("cursor-pointer border-t border-line/70 transition", ex.id === sel ? "bg-brand/[0.08]" : "hover:bg-fg/[0.03]")}
                >
                  <td className="px-3 py-2 font-mono text-[11px] text-muted">{ex.ts ? fmtDateTime(ex.ts) : "—"}</td>
                  <td className="px-3 py-2"><span className="block max-w-[180px] truncate font-mono text-[12px] text-muted" title={ex.host}>{ex.host}</span></td>
                  <td className="px-3 py-2"><span className="rounded bg-card2 px-1.5 py-0.5 font-mono text-[11px] font-medium">{ex.method ?? "GET"}</span></td>
                  <td className="px-3 py-2">
                    <span className="block max-w-[340px] truncate font-mono text-[12.5px] text-fg" title={`${ex.host}${ex.path}`}>{ex.path}</span>
                    {ex.params && ex.params.length > 0 && <span className="text-[10px] text-faint">{ex.params.length} param{ex.params.length === 1 ? "" : "s"}</span>}
                  </td>
                  <td className="px-3 py-2 text-right">
                    {ex.status != null ? (
                      <span className="font-mono text-xs font-medium" style={{ color: codeColor(ex.status) }}>{ex.status}</span>
                    ) : <span className="text-faint">—</span>}
                  </td>
                  <td className="px-3 py-2"><span className="font-mono text-[11px] text-muted">{ex.mime ?? "—"}</span></td>
                  <td className="px-3 py-2 text-right font-mono text-[11px] text-muted">{ex.length != null ? fmtBytes(ex.length) : "—"}</td>
                  <td className="px-3 py-2 text-right font-mono text-[11px] text-muted">{ex.ms != null ? ex.ms : "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {rows.length === 0 && <div className="py-10 text-center text-sm text-muted">No exchanges match these filters.</div>}
        </div>
      </Panel>

      {/* right-hand slide-over detail */}
      {selected && (
        <>
          <div className="fixed inset-0 z-40 bg-black/50 backdrop-blur-sm animate-fade-in" onClick={() => setSel(null)} />
          <aside className="scroll-thin drawer-edge fixed inset-y-0 right-0 z-50 w-full max-w-xl animate-slide-in overflow-y-auto border-l border-line bg-card p-5">
            <div className="mb-4 flex items-start justify-between gap-4">
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="rounded bg-card2 px-1.5 py-0.5 font-mono text-[11px] font-medium text-fg-strong">{selected.method ?? "GET"}</span>
                  {selected.status != null && <Pill label={`HTTP ${selected.status}`} color={codeColor(selected.status)} dot />}
                  {selected.mime && <span className="font-mono text-[11px] text-muted">{selected.mime}</span>}
                </div>
                <h2 className="mt-2 break-all font-mono text-sm text-fg-strong">{selected.host}{selected.path}</h2>
                <div className="mt-1 flex flex-wrap items-center gap-2 font-mono text-[11px] text-faint">
                  {selected.ts && <span>{fmtDateTime(selected.ts)}</span>}
                  {selected.length != null && <span>{fmtBytes(selected.length)}</span>}
                  {selected.ms != null && <span>{selected.ms} ms</span>}
                </div>
              </div>
              <button onClick={() => setSel(null)} aria-label="Close" className="grid h-8 w-8 shrink-0 place-items-center rounded-lg border border-line text-muted transition hover:text-fg">
                <X size={16} />
              </button>
            </div>
            {selected.note && <div className="mb-3 rounded-lg border border-line bg-card2 px-3 py-2 text-xs text-muted">{selected.note}</div>}
            <CapturedExchange exchanges={[selected]} />
          </aside>
        </>
      )}
    </>
  );
}
