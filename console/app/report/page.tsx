"use client";

import { useEffect, useMemo, useState } from "react";
import { Printer, FileDown, ShieldCheck, FileText, FileCode, Ticket, Download, RotateCcw } from "lucide-react";
import { useConsole } from "@/lib/store";
import { useControl } from "@/components/control/ControlProvider";
import { generateReport } from "@/lib/control";
import { useToast } from "@/components/ui/Toast";
import { reportable, severityCounts, maxCvss } from "@/lib/stats";
import { SEVERITY, SEVERITY_ORDER, sevMeta, feasMeta } from "@/lib/theme";
import { ErrorBoundary } from "@/components/ui/ErrorBoundary";
import { cvssScore, cvssRating } from "@/lib/cvss";
import { fmtDate, verdictOf, cx } from "@/lib/format";
import type { Finding, Deliverables, RetestReport, RetestVerdict } from "@/lib/types";
import { fetchDeliverables, fetchRetest } from "@/lib/data";
import { Card, PageHeader, Pill, SeverityBadge } from "@/components/ui/primitives";
import { RichText } from "@/components/ui/RichText";
export default function ReportPage() {
  const { activeEngagement: eng, activeId, findings, chains, openFinding } = useConsole();
  // The control plane (if reachable) runs the report renderer server-side; conn:"ready" ⇒ we can
  // generate the PDF on demand, otherwise (read-only viewer) we degrade to a page print.
  const { conn, token } = useControl();
  const toast = useToast();

  // Terminal deliverables (PDF + SARIF/JUnit/issues) + the retest/remediation-delta loop, served by
  // scripts/console.py for this engagement. Both are component-local (not in the shared store): fetch
  // them for the active engagement. Absent (read-only data-source load, or not produced yet) ⇒ the
  // download block + retest panel simply stay hidden.
  const [deliverables, setDeliverables] = useState<Deliverables | undefined>(undefined);
  const [retest, setRetest] = useState<RetestReport | undefined>(undefined);
  const [generating, setGenerating] = useState(false);
  useEffect(() => {
    let live = true;
    setDeliverables(undefined);
    setRetest(undefined);
    fetchDeliverables(activeId).then((d) => { if (live) setDeliverables(d); });
    fetchRetest(activeId).then((r) => { if (live) setRetest(r); });
    return () => { live = false; };
  }, [activeId]);
  const dlUrl = (sub?: string) => (sub ? `/e/${activeId}/${sub}` : "#");
  const hasExports = !!deliverables && (deliverables.pdf || deliverables.sarif || deliverables.junit || deliverables.issues);
  const hasRetest = !!retest && (retest.verdicts.length > 0 || !!retest.scan_diff_summary || (retest.rollup?.overdue?.length ?? 0) > 0);

  const rep = reportable(findings);
  const counts = severityCounts(rep);
  const ordered = useMemo(
    () => [...rep].sort((a, b) => sevMeta(b.severity).rank - sevMeta(a.severity).rank || (cvssScore(b.cvss_vector) ?? 0) - (cvssScore(a.cvss_vector) ?? 0)),
    [rep]
  );
  const blocked = rep.filter((f) => verdictOf(f) === "blocked");
  const headline = ordered.filter((f) => verdictOf(f) === "accepted").slice(0, 5);

  // W0.3: the critical-issue clause is driven by the ACTUAL critical findings' titles, not a hardcoded
  // "full database access and administrator takeover" claim that was false for any other critical.
  const criticalTitles = useMemo(
    () => rep.filter((f) => f.severity === "critical").map((f) => (f.title || "").trim()).filter(Boolean),
    [rep]
  );

  const posture = counts.critical > 0 ? "critical" : counts.high > 0 ? "high" : counts.medium > 0 ? "elevated" : "low";

  const exportJson = () => {
    const blob = new Blob([JSON.stringify(rep, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url; a.download = "findings_consolidated.json"; a.click();
    URL.revokeObjectURL(url);
    toast(`Downloaded ${rep.length} finding${rep.length === 1 ? "" : "s"} as JSON`);
  };

  // Generate the client-grade PDF on demand: the control plane runs the report renderer server-side,
  // then we re-fetch the deliverables so the real "Download report PDF" control replaces this one.
  // If reportlab is missing the renderer degrades the PDF to a print-ready HTML and the manifest
  // won't carry `pdf` — surfaced honestly (not claimed as a PDF).
  const generatePdf = async () => {
    if (!token || !activeId) return;
    setGenerating(true);
    try {
      const r = await generateReport(token, activeId);
      if (!r.ok) {
        toast((r.stderr || r.error || "Report render failed").trim());
        return;
      }
      const d = await fetchDeliverables(activeId);
      setDeliverables(d);
      toast(d?.pdf ? "Report PDF generated" : "Rendered a print-ready HTML (PDF needs reportlab on the control plane)");
    } catch (e) {
      toast(e instanceof Error ? e.message : "Report render failed");
    } finally {
      setGenerating(false);
    }
  };

  return (
    <>
      <PageHeader
        title="Report"
        subtitle="Client-ready view assembled from accepted findings — risk-ordered, with CVSS and attack chains."
        actions={
          <>
            <button onClick={exportJson} className="inline-flex h-9 items-center gap-1.5 rounded-lg border border-line bg-card px-3 text-sm font-medium transition hover:border-brand/40">
              <FileDown size={15} /> Export JSON
            </button>
            {/* When the real client-grade PDF exists, the primary control DOWNLOADS it — never a
                browser print (which would hand over the wrong artifact). When it doesn't yet AND the
                control plane is reachable, the primary control GENERATES it on demand (runs the report
                renderer server-side) then reveals the download. With no control plane (read-only
                viewer) there is no backend to run the renderer, so it degrades to a page print. */}
            {deliverables?.pdf ? (
              <a
                href={dlUrl(deliverables.paths.pdf)}
                download
                className="inline-flex h-9 items-center gap-1.5 rounded-lg bg-brand px-3 text-sm font-medium text-brand-fg transition hover:brightness-110"
              >
                <FileText size={15} /> Download report PDF
              </a>
            ) : conn === "ready" ? (
              <button
                onClick={generatePdf}
                disabled={generating || !activeId}
                className="inline-flex h-9 items-center gap-1.5 rounded-lg bg-brand px-3 text-sm font-medium text-brand-fg transition hover:brightness-110 disabled:cursor-not-allowed disabled:opacity-60"
              >
                <FileText size={15} /> {generating ? "Generating…" : "Generate report PDF"}
              </button>
            ) : (
              <button
                onClick={() => window.print()}
                title="Generating a PDF runs the report renderer on the control plane, which isn't running — printing the page instead."
                className="inline-flex h-9 items-center gap-1.5 rounded-lg bg-brand px-3 text-sm font-medium text-brand-fg transition hover:brightness-110"
              >
                <Printer size={15} /> Print page
              </button>
            )}
          </>
        }
      />

      {/* Deliverables — the actual client-grade PDF + the machine-interchange exports the pipeline
          produced, for download (not a browser print). Hidden until console.py serves them. */}
      {hasExports && (
        <Card className="mb-3 p-5">
          <h2 className="text-sm font-semibold">Deliverables</h2>
          <p className="mt-1 text-xs text-muted">
            Download the client-grade report and the machine-interchange exports the reporting pipeline produced.
          </p>
          <div className="mt-3 flex flex-wrap gap-2">
            {deliverables!.pdf && <DownloadLink href={dlUrl(deliverables!.paths.pdf)} icon={<FileText size={14} />} label="Report PDF" primary />}
            {deliverables!.sarif && <DownloadLink href={dlUrl(deliverables!.paths.sarif)} icon={<FileCode size={14} />} label="SARIF 2.1.0" />}
            {deliverables!.junit && <DownloadLink href={dlUrl(deliverables!.paths.junit)} icon={<FileCode size={14} />} label="JUnit XML" />}
            {deliverables!.issues && <DownloadLink href={dlUrl(deliverables!.paths.issues)} icon={<Ticket size={14} />} label="Issues (tracker)" />}
          </div>
        </Card>
      )}

      {/* Retest / remediation delta — new/fixed/unchanged since the last assessment + overdue
          remediations + per-finding re-proof verdicts. Hidden until a retest/baseline exists. */}
      {hasRetest && <RetestPanel retest={retest!} onOpen={(id) => { const f = findings.find((x) => x.id === id); if (f) openFinding(f); }} />}

      {/* executive summary */}
      <Card className="mb-3 p-5">
        <h2 className="text-sm font-semibold">Executive summary</h2>
        <div className="mt-3 grid grid-cols-1 gap-4 sm:grid-cols-2">
          <div className="space-y-1.5 text-sm">
            <Meta label="Engagement" value={eng.name} />
            <Meta label="Target" value={eng.target} />
            <Meta label="Window" value={`${fmtDate(eng.window.start)} → ${fmtDate(eng.window.end)}`} />
            <Meta label="Authorized by" value={eng.authorized_by} />
            <Meta label="Methodology" value="PTES · OWASP WSTG / Top 10 · MITRE ATT&CK" />
          </div>
          <div>
            <p className="text-sm leading-relaxed">
              The assessment identified <strong>{rep.length}</strong> reportable finding{rep.length === 1 ? "" : "s"} across{" "}
              {eng.target}. Overall risk posture is <strong style={{ color: sevMeta(posture === "elevated" ? "medium" : posture === "critical" ? "critical" : posture === "high" ? "high" : "low").color }}>{posture}</strong>
              {counts.critical > 0 ? `, driven by ${counts.critical} critical issue${counts.critical === 1 ? "" : "s"}${criticalTitles.length ? ` (${criticalTitles.slice(0, 3).join("; ")}${criticalTitles.length > 3 ? "; …" : ""})` : ""}.` : "."} Peak severity scored{" "}
              <strong className="tabular-nums">{maxCvss(rep).toFixed(1)}</strong> (CVSS 3.1).
            </p>
            {/* severity table */}
            <div className="mt-3 grid grid-cols-5 gap-2">
              {SEVERITY_ORDER.map((k) => (
                <div key={k} className="rounded-lg border border-line bg-card2 p-2 text-center">
                  <div className="text-lg font-semibold tabular-nums" style={{ color: SEVERITY[k].color }}>{counts[k]}</div>
                  <div className="text-[10px] uppercase tracking-wide text-muted">{SEVERITY[k].label}</div>
                </div>
              ))}
            </div>
          </div>
        </div>
        <div className="mt-4 flex items-center gap-2 border-t border-line pt-3 text-xs text-muted">
          <ShieldCheck size={14} className="text-brand" />
          Every finding was re-judged by an independent reviewer agent; rejected and unverified items are excluded.
        </div>
      </Card>

      {/* headline findings */}
      {headline.length > 0 && (
        <Card className="mb-3 p-5">
          <h2 className="mb-3 text-sm font-semibold">Headline findings</h2>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            {headline.map((f) => {
              const s = cvssScore(f.cvss_vector);
              return (
                <button key={f.id} onClick={() => openFinding(f)} className="flex items-center gap-3 rounded-lg border border-line bg-card2 p-3 text-left transition hover:border-fg/30">
                  <SeverityBadge severity={f.severity} />
                  <div className="min-w-0 flex-1">
                    <div className="truncate text-sm font-medium">{f.title}</div>
                    <div className="truncate font-mono text-[11px] text-muted">{f.id} · {f.asset}</div>
                  </div>
                  {s !== null && <span className="tabular-nums text-sm font-semibold" style={{ color: sevMeta(f.severity).color }}>{s.toFixed(1)}</span>}
                </button>
              );
            })}
          </div>
        </Card>
      )}

      {/* full findings, risk-ordered */}
      <ErrorBoundary label="A finding in this report has a malformed field">
      <Card className="mb-3">
        <div className="border-b border-line p-4"><h2 className="text-sm font-semibold">Findings detail</h2></div>
        <div className="divide-y divide-line">
          {ordered.map((f) => <ReportFinding key={f.id} finding={f} onOpen={() => openFinding(f)} />)}
        </div>
      </Card>
      </ErrorBoundary>

      {/* demonstration-limited */}
      {blocked.length > 0 && (
        <Card className="mb-3 p-5">
          <h2 className="text-sm font-semibold">Confirmed — demonstration limited</h2>
          <p className="mt-1 text-xs text-muted">Confirmed real, but full demonstration was prevented by target/environment state. Shown with demonstrated vs. potential severity.</p>
          <ul className="mt-3 space-y-2">
            {blocked.map((f) => (
              <li key={f.id} className="flex items-center gap-3 text-sm">
                <SeverityBadge severity={f.severity} dot={false} />
                {f.potential_severity && <span className="text-xs text-muted">potential <SeverityBadge severity={f.potential_severity} dot={false} /></span>}
                <span className="font-medium">{f.title}</span>
                <span className="font-mono text-[11px] text-muted">{f.id}</span>
              </li>
            ))}
          </ul>
        </Card>
      )}

      {/* attack chains */}
      {chains.length > 0 && (
        <Card className="p-5">
          <h2 className="mb-3 text-sm font-semibold">Attack chains</h2>
          <div className="space-y-3">
            {chains.map((c) => (
              <div key={c.id} className="rounded-lg border border-line bg-card2 p-3">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-sm font-medium">{c.title}</span>
                  {c.feasibility && <Pill label={feasMeta(c.feasibility).label} color={feasMeta(c.feasibility).color} dot />}
                </div>
                <div className="mt-1.5 flex flex-wrap items-center gap-1 font-mono text-[11px] text-muted">
                  {c.steps.map((s, i) => (
                    <span key={i}>{i > 0 && <span className="mx-1">→</span>}{s.finding_id}<span className="text-muted/60"> ({s.role})</span></span>
                  ))}
                </div>
                {c.impact && <p className="mt-2 text-sm text-muted">{c.impact}</p>}
              </div>
            ))}
          </div>
        </Card>
      )}
    </>
  );
}

function ReportFinding({ finding: f, onOpen }: { finding: Finding; onOpen: () => void }) {
  const s = cvssScore(f.cvss_vector);
  return (
    <div className="p-4">
      <div className="flex flex-wrap items-center gap-2">
        <SeverityBadge severity={f.severity} />
        <button onClick={onOpen} className="text-sm font-semibold hover:text-brand">{f.title}</button>
        <span className="font-mono text-[11px] text-muted">{f.id}</span>
        <span className="ml-auto text-xs text-muted">
          {s !== null && <span className="tabular-nums" style={{ color: sevMeta(f.severity).color }}>{s.toFixed(1)} {cvssRating(s)}</span>}
        </span>
      </div>
      <div className="mt-1.5 flex flex-wrap gap-1.5">
        {f.category?.cwe && <Pill label={f.category.cwe} color="#f472b6" />}
        {f.category?.owasp && <Pill label={`OWASP ${f.category.owasp}`} color="#60a5fa" />}
        <code className="rounded bg-card2 px-1.5 py-0.5 text-[11px] text-muted">{f.asset}</code>
      </div>
      {f.impact && <p className="mt-2 text-sm text-muted"><span className="font-medium text-fg">Impact. </span><RichText text={f.impact} /></p>}
      {f.remediation && <p className="mt-1 text-sm text-muted"><span className="font-medium text-fg">Remediation. </span><RichText text={f.remediation} /></p>}
    </div>
  );
}

function Meta({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex gap-2">
      <span className="w-28 shrink-0 text-[11px] font-medium uppercase tracking-wide text-muted">{label}</span>
      <span className="flex-1">{value}</span>
    </div>
  );
}

/* a styled download anchor (native `download` so the browser saves the served file, not print) */
function DownloadLink({ href, icon, label, primary = false }: { href: string; icon: React.ReactNode; label: string; primary?: boolean }) {
  return (
    <a
      href={href}
      download
      className={cx(
        "inline-flex h-9 items-center gap-1.5 rounded-lg px-3 text-sm font-medium transition",
        primary
          ? "bg-brand text-brand-fg hover:brightness-110"
          : "border border-line bg-card hover:border-brand/40",
      )}
    >
      {icon} {label}
      <Download size={13} className={cx("ml-0.5", primary ? "opacity-80" : "text-muted")} />
    </a>
  );
}

/* --- Retest / remediation-delta panel (W3.4) ------------------------------------------------ */
const RETEST_META: Record<string, { label: string; color: string }> = {
  "still-open-fresh-evidence": { label: "Still open", color: "#f87171" },
  "fixed": { label: "Fixed", color: "#34d399" },
  "changed": { label: "Severity changed", color: "#fbbf24" },
  "needs-engine": { label: "Deferred (no engine)", color: "#94a3b8" },
};
const retestMeta = (s: string) => RETEST_META[s] ?? { label: s, color: "#94a3b8" };

function RetestPanel({ retest, onOpen }: { retest: RetestReport; onOpen: (findingId: string) => void }) {
  const sd = retest.scan_diff_summary;
  const overdue = retest.rollup?.overdue ?? [];
  const delta: { label: string; value: number; color?: string }[] = sd
    ? [
        { label: "New", value: sd.new ?? 0, color: "#f87171" },
        { label: "Fixed", value: sd.fixed ?? 0, color: "#34d399" },
        { label: "Unchanged", value: sd.unchanged ?? 0 },
        { label: "Severity changed", value: sd.severity_changed ?? 0, color: "#fbbf24" },
      ]
    : [];
  return (
    <Card className="mb-3 p-5">
      <div className="flex items-center gap-2">
        <RotateCcw size={15} className="text-brand" />
        <h2 className="text-sm font-semibold">Retest / remediation delta</h2>
      </div>
      <p className="mt-1 text-xs text-muted">
        Changes since the last assessment, overdue remediations, and the fresh re-proof verdict for each re-tested finding.
      </p>

      {/* scan-diff delta since the baseline */}
      {sd && (
        <div className="mt-3 grid grid-cols-2 gap-2 sm:grid-cols-5">
          {delta.map((d) => (
            <div key={d.label} className="rounded-lg border border-line bg-card2 p-2 text-center">
              <div className="text-lg font-semibold tabular-nums" style={d.color ? { color: d.color } : undefined}>{d.value}</div>
              <div className="text-[10px] uppercase tracking-wide text-muted">{d.label}</div>
            </div>
          ))}
          <div className="rounded-lg border border-line bg-card2 p-2 text-center">
            <div className="text-lg font-semibold tabular-nums">{(sd.net_delta ?? 0) > 0 ? `+${sd.net_delta}` : sd.net_delta ?? 0}</div>
            <div className="text-[10px] uppercase tracking-wide text-muted">Net delta</div>
          </div>
        </div>
      )}

      {/* overdue remediations (past-due, not yet closed) */}
      {overdue.length > 0 && (
        <div className="mt-4">
          <h3 className="text-xs font-semibold text-amber-400">Overdue remediations ({overdue.length})</h3>
          <ul className="mt-2 space-y-1">
            {overdue.map((o) => (
              <li key={o.finding_id} className="flex items-center gap-2 text-sm">
                {o.severity && <SeverityBadge severity={o.severity as Finding["severity"]} dot={false} />}
                <button onClick={() => onOpen(o.finding_id)} className="font-mono text-[11px] text-fg hover:text-brand">{o.finding_id}</button>
                <span className="text-xs text-muted">due {o.due}{o.status ? ` · ${o.status}` : ""}</span>
              </li>
            ))}
          </ul>
        </div>
      )}

      {/* per-finding re-proof verdicts */}
      {retest.verdicts.length > 0 && (
        <div className="mt-4">
          <h3 className="text-xs font-semibold">Re-proof verdicts ({retest.verdicts.length})</h3>
          <div className="mt-2 divide-y divide-line rounded-lg border border-line">
            {retest.verdicts.map((v) => <RetestRow key={v.finding_id} v={v} onOpen={onOpen} />)}
          </div>
        </div>
      )}
    </Card>
  );
}

function RetestRow({ v, onOpen }: { v: RetestVerdict; onOpen: (id: string) => void }) {
  const m = retestMeta(v.status);
  const title = v.baseline?.title || v.finding_id;
  return (
    <div className="flex flex-wrap items-center gap-2 p-3 text-sm">
      <Pill label={m.label} color={m.color} dot />
      <button onClick={() => onOpen(v.finding_id)} className="font-medium hover:text-brand">{title}</button>
      <span className="font-mono text-[11px] text-muted">{v.finding_id}</span>
      {v.class && <span className="font-mono text-[11px] text-faint">{v.class}</span>}
      {v.retest?.capability_only && <span className="text-[11px] text-amber-400">capability-only</span>}
      {v.baseline?.severity && <span className="ml-auto text-[11px] text-muted">baseline {v.baseline.severity}{v.retest?.fresh_severity && v.retest.fresh_severity !== v.baseline.severity ? ` → now ${v.retest.fresh_severity}` : ""}</span>}
    </div>
  );
}
