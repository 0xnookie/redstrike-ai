"use client";

// Fleet view — run K engagements CONCURRENTLY, fire-and-forget, under one GLOBAL budget + egress
// governor. This is the browser side of the control plane's /api/queue routes (see scripts/
// console_control.py). It is additive and self-contained: it reads the token + the engagement list
// from the shared control context, but keeps its own queue-poll state so it never perturbs the
// single-engagement run stream. Offline (read-only console) ⇒ it explains how to bring the plane up.

import { useCallback, useEffect, useMemo, useState } from "react";
import { Rocket, CircleStop, ShieldCheck, Gauge, Layers } from "lucide-react";
import { useControl } from "@/components/control/ControlProvider";
import { getQueue, enqueueFleet, stopFleet, ControlError } from "@/lib/control";
import type { FleetSnapshot, FleetTargetView, EnqueueBody } from "@/lib/control";
import { Panel, PanelHeader, PanelBody, Kpi, ViewHead } from "@/components/ui/primitives";
import { cx } from "@/lib/format";

const STATUS_TONE: Record<string, string> = {
  running: "bg-emerald-500/[0.12] text-emerald-500",
  blocked: "bg-amber-500/[0.12] text-amber-500",
  queued: "bg-sky-500/[0.12] text-sky-500",
  done: "bg-zinc-500/[0.12] text-zinc-400",
  failed: "bg-rose-500/[0.12] text-rose-500",
  stopped: "bg-zinc-500/[0.12] text-zinc-400",
};

function StatusBadge({ status }: { status: string }) {
  return (
    <span className={cx("inline-flex items-center rounded-full px-2 py-0.5 font-mono text-[11px] font-medium",
      STATUS_TONE[status] ?? "bg-card2 text-faint")}>
      {status}
    </span>
  );
}

const fieldCls = "h-9 w-full rounded-lg border border-line bg-card2 px-2.5 text-sm text-fg outline-none focus:border-fg/30";
const lblCls = "mb-1 block text-[11px] font-medium uppercase tracking-wider text-muted/80";

function toList(s: string): string[] {
  return s.split(/[,\s]+/).map((x) => x.trim()).filter(Boolean);
}

export function FleetPanel() {
  const { conn, token, engagements } = useControl();
  const [snap, setSnap] = useState<FleetSnapshot | null>(null);
  const [selected, setSelected] = useState<Record<string, boolean>>({});
  const [budget, setBudget] = useState("40");
  const [concurrency, setConcurrency] = useState("2");
  const [globalRps, setGlobalRps] = useState("4");
  const [allow, setAllow] = useState("");
  const [preAuth, setPreAuth] = useState("");
  const [preAuthPaths, setPreAuthPaths] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");

  const active = !!snap?.active;

  const refresh = useCallback(async () => {
    if (conn !== "ready" || !token) return;
    try {
      setSnap(await getQueue(token));
    } catch (e) {
      if (!(e instanceof ControlError && e.kind === "offline")) {
        /* keep the last snapshot on a transient error */
      }
    }
  }, [conn, token]);

  // poll the queue while the plane is reachable (a touch faster while a fleet is active)
  useEffect(() => {
    if (conn !== "ready") return;
    void refresh();
    const t = setInterval(() => void refresh(), active ? 2000 : 5000);
    return () => clearInterval(t);
  }, [conn, refresh, active]);

  const chosen = useMemo(() => engagements.filter((e) => selected[e]), [engagements, selected]);

  const launch = useCallback(async () => {
    if (!chosen.length) {
      setErr("Select at least one engagement to enqueue.");
      return;
    }
    setBusy(true);
    setErr("");
    const body: EnqueueBody = {
      ids: chosen,
      max_budget: Number(budget) || 40,
      max_concurrency: Number(concurrency) || 2,
      global_rps: Number(globalRps) || 0,
      allow: toList(allow),
      pre_auth: toList(preAuth),
      pre_auth_paths: toList(preAuthPaths),
    };
    try {
      const r = await enqueueFleet(token, body);
      if (r.ok === false) setErr((r as any).error || "enqueue failed");
      else setSnap(r);
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }, [chosen, budget, concurrency, globalRps, allow, preAuth, preAuthPaths, token]);

  const stop = useCallback(async () => {
    setBusy(true);
    try {
      setSnap(await stopFleet(token));
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }, [token]);

  const counts = snap?.counts ?? {};
  const targets: FleetTargetView[] = snap?.targets ?? [];

  if (conn !== "ready") {
    return (
      <>
        <ViewHead crumb="redstrike / fleet" title="Fleet" sub="control plane offline — bring it up to run a fleet" />
        <Panel>
          <PanelBody>
            <p className="text-sm text-muted">
              The fleet runs K engagements concurrently, fire-and-forget, under one global budget and egress
              governor. Start the control plane to use it:
            </p>
            <pre className="mt-3 overflow-x-auto rounded-lg bg-card2 p-3 font-mono text-xs text-faint">
              python scripts/console_control.py --enable-control
            </pre>
          </PanelBody>
        </Panel>
      </>
    );
  }

  return (
    <>
      <ViewHead
        crumb="redstrike / fleet"
        title="Fleet"
        live={active}
        sub={active ? `supervising ${targets.length} engagement(s)` : "run K engagements concurrently, fire-and-forget"}
        actions={active ? (
          <button onClick={stop} disabled={busy}
            className="inline-flex h-10 items-center gap-2 rounded-full border border-rose-500/30 px-4 text-sm font-medium text-rose-500 transition hover:bg-rose-500/[0.08] disabled:opacity-50">
            <CircleStop size={16} /> Stop fleet
          </button>
        ) : undefined}
      />

      <div className="mb-6 grid grid-cols-2 gap-3 sm:grid-cols-4">
        <Kpi label="Global budget" value={`$${(snap?.global_budget ?? (Number(budget) || 0)).toFixed(0)}`}
          icon={<Layers size={16} />} note={`${snap?.max_concurrency ?? concurrency} at once`} />
        <Kpi label="Per-run rps cap" value={snap?.per_run_rps_cap ?? "—"} icon={<Gauge size={16} />}
          note={snap?.global_rps ? `global ${snap.global_rps} rps split` : "per-run scope rps"} />
        <Kpi label="Running" value={counts.running ?? 0} color="#22c55e" note={`${counts.queued ?? 0} queued`} />
        <Kpi label="Done" value={counts.done ?? 0} note={`${counts.blocked ?? 0} blocked · ${counts.failed ?? 0} failed`} />
      </div>

      <div className="grid gap-5 lg:grid-cols-[minmax(0,1fr)_340px]">
        <Panel>
          <PanelHeader title="Queue" sub={snap?.started_at ? `since ${new Date(snap.started_at).toLocaleString()}` : "no fleet yet"} />
          <PanelBody flush>
            {targets.length === 0 ? (
              <div className="p-6 text-sm text-muted">No fleet running. Select engagements and launch one.</div>
            ) : (
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b border-line text-left text-[11px] uppercase tracking-wider text-muted/80">
                    <th className="px-4 py-2 font-medium">Engagement</th>
                    <th className="px-4 py-2 font-medium">Status</th>
                    <th className="px-4 py-2 font-medium">Budget</th>
                    <th className="px-4 py-2 font-medium">rps cap</th>
                    <th className="px-4 py-2 font-medium">Note</th>
                  </tr>
                </thead>
                <tbody>
                  {targets.map((t) => (
                    <tr key={t.id} className="border-b border-line/60">
                      <td className="px-4 py-2 font-mono text-[12.5px] text-fg">{t.id}</td>
                      <td className="px-4 py-2"><StatusBadge status={t.status} /></td>
                      <td className="px-4 py-2 tabular-nums text-faint">${t.budget.toFixed(2)}</td>
                      <td className="px-4 py-2 tabular-nums text-faint">{t.rps_cap ?? "—"}</td>
                      <td className="px-4 py-2 text-[12px] text-muted">{t.reason}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </PanelBody>
        </Panel>

        <Panel>
          <PanelHeader title="Launch a fleet" icon={<Rocket size={16} />} />
          <PanelBody>
            <div className="mb-3">
              <span className={lblCls}>Engagements</span>
              <div className="max-h-40 space-y-1 overflow-y-auto rounded-lg border border-line bg-card2 p-2">
                {engagements.length === 0 ? (
                  <div className="px-1 py-1 text-xs text-faint">no engagements</div>
                ) : engagements.map((e) => (
                  <label key={e} className="flex cursor-pointer items-center gap-2 px-1 py-0.5 text-[12.5px] text-fg">
                    <input type="checkbox" checked={!!selected[e]}
                      onChange={(ev) => setSelected((s) => ({ ...s, [e]: ev.target.checked }))} />
                    <span className="truncate font-mono">{e}</span>
                  </label>
                ))}
              </div>
            </div>

            <div className="grid grid-cols-3 gap-2">
              <div><span className={lblCls}>Budget $</span><input className={fieldCls} value={budget} onChange={(e) => setBudget(e.target.value)} inputMode="decimal" /></div>
              <div><span className={lblCls}>Concurrency</span><input className={fieldCls} value={concurrency} onChange={(e) => setConcurrency(e.target.value)} inputMode="numeric" /></div>
              <div><span className={lblCls}>Global rps</span><input className={fieldCls} value={globalRps} onChange={(e) => setGlobalRps(e.target.value)} inputMode="decimal" /></div>
            </div>

            <div className="mt-3">
              <span className={lblCls}>Allow (comma)</span>
              <input className={fieldCls} value={allow} onChange={(e) => setAllow(e.target.value)} placeholder="Bash(nmap *), Bash(curl *)" />
            </div>
            <div className="mt-3">
              <span className={lblCls}>Pre-authorize BENIGN classes (comma)</span>
              <input className={fieldCls} value={preAuth} onChange={(e) => setPreAuth(e.target.value)} placeholder="csrf, open-redirect, cors" />
              <p className="mt-1 flex items-center gap-1 text-[11px] text-faint">
                <ShieldCheck size={12} className="text-emerald-500" />
                destructive classes stay operator-gated (hard-refused)
              </p>
            </div>
            <div className="mt-3">
              <span className={lblCls}>Pre-auth path prefixes (comma)</span>
              <input className={fieldCls} value={preAuthPaths} onChange={(e) => setPreAuthPaths(e.target.value)} placeholder="/api" />
            </div>

            {err && <p className="mt-3 text-xs text-rose-500">{err}</p>}

            <button onClick={launch} disabled={busy || active || !chosen.length}
              className="mt-4 inline-flex h-10 w-full items-center justify-center gap-2 rounded-full bg-brand px-4 text-sm font-medium text-white transition hover:opacity-90 disabled:opacity-50">
              <Rocket size={16} /> {active ? "Fleet running…" : `Launch ${chosen.length || ""} engagement(s)`}
            </button>
          </PanelBody>
        </Panel>
      </div>
    </>
  );
}
