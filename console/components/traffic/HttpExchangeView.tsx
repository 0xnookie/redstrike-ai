"use client";

// Shared captured-request/response viewer. Lifted verbatim out of the Site Map so the
// Traffic view and the Site Map render identical raw HTTP (same redaction highlighting,
// same status/colour conventions). No behaviour change to either caller — this is a
// relocation of the Site Map's exchange-viewer pieces into one reusable module.

import { useState } from "react";
import { Copy, Check, Radio } from "lucide-react";
import { cx } from "@/lib/format";
import type { HttpExchange } from "@/lib/types";

/* ── status + colour ────────────────────────────────────────────────────── */
export const codeColor = (s?: number): string =>
  s == null ? "#64748b" : s >= 500 ? "#f43f5e" : s >= 400 ? "#facc15" : s >= 300 ? "#38bdf8" : "#22c55e";

export const STATUS_TEXT: Record<number, string> = {
  200: "OK", 201: "Created", 202: "Accepted", 204: "No Content", 301: "Moved Permanently", 302: "Found",
  304: "Not Modified", 307: "Temporary Redirect", 308: "Permanent Redirect", 400: "Bad Request",
  401: "Unauthorized", 403: "Forbidden", 404: "Not Found", 405: "Method Not Allowed", 409: "Conflict",
  422: "Unprocessable Entity", 429: "Too Many Requests", 500: "Internal Server Error", 502: "Bad Gateway",
  503: "Service Unavailable",
};

/* ── copy button ────────────────────────────────────────────────────────── */
export function CopyBtn({ text, label }: { text: string; label: string }) {
  const [done, setDone] = useState(false);
  return (
    <button
      onClick={() => { navigator.clipboard?.writeText(text); setDone(true); setTimeout(() => setDone(false), 1200); }}
      className="btn-ghost"
      title={`Copy ${label}`}
    >
      {done ? <Check size={13} /> : <Copy size={13} />} {done ? "Copied" : label}
    </button>
  );
}

/* Highlight ‹redacted› markers the feeder wrote so a viewer can't mistake a stripped
   secret for real content (and so nothing sensitive is ever shown). */
export function Redacted({ text }: { text: string }) {
  return (
    <>
      {text.split(/(‹[^›]*›)/).filter(Boolean).map((p, i) =>
        /^‹.*›$/.test(p)
          ? <span key={i} className="rounded bg-amber-500/15 px-1 text-amber-500/90" title="redacted on export">{p}</span>
          : <span key={i}>{p}</span>,
      )}
    </>
  );
}

/* ── captured request/response viewer (real proxy history) ──────────────── */
export function RawHttp({ kind, ex }: { kind: "req" | "res"; ex: HttpExchange }) {
  const m = kind === "req" ? ex.req : ex.res;
  if (!m && kind === "res") return <div className="rounded-lg border border-dashed border-line px-3 py-3 text-xs text-muted">No response captured for this exchange.</div>;
  if (!m && kind === "req") return <div className="rounded-lg border border-dashed border-line px-3 py-3 text-xs text-muted">No request body captured for this exchange.</div>;
  const start = kind === "req"
    ? `${ex.method ?? "GET"} ${ex.path} HTTP/1.1`
    : `HTTP/1.1 ${ex.status ?? ""} ${ex.status != null ? (STATUS_TEXT[ex.status] ?? "") : ""}`.trim();
  const headers = m?.headers ?? [];
  // synthesize a Host header on requests that don't carry one (so the line reads like a real request)
  const hostH: [string, string][] = kind === "req" && !headers.some(([h]) => h.toLowerCase() === "host") ? [["Host", ex.host]] : [];
  const allH = [...hostH, ...headers];
  const body = m?.body ?? "";
  const text = [start, ...allH.map(([k, v]) => `${k}: ${v}`), "", body].join("\n").trimEnd();
  return (
    <div className="overflow-hidden rounded-lg border border-line bg-card2">
      <div className="flex items-center justify-between border-b border-line px-2.5 py-1.5">
        <span className="font-mono text-[10px] uppercase tracking-wide text-muted">{kind === "req" ? "raw request" : "raw response"}</span>
        <CopyBtn text={text} label="Copy" />
      </div>
      <pre className="scroll-thin max-h-60 overflow-auto px-3 py-2 font-mono text-[11.5px] leading-relaxed">
        <div className="font-medium" style={kind === "res" ? { color: codeColor(ex.status) } : { color: "rgb(var(--fg-strong))" }}>{start}</div>
        {allH.map(([k, v], i) => (
          <div key={i}><span className="text-sky-400/80">{k}</span><span className="text-muted">: </span><Redacted text={v} /></div>
        ))}
        {body && (
          <>
            <div className="h-2" />
            {body.split("\n").map((l, i) => <div key={i} className="whitespace-pre-wrap break-all text-fg"><Redacted text={l} /></div>)}
          </>
        )}
      </pre>
    </div>
  );
}

export function CapturedExchange({ exchanges }: { exchanges: HttpExchange[] }) {
  const [idx, setIdx] = useState(0);
  const [tab, setTab] = useState<"req" | "res">("req");
  const ex = exchanges[Math.min(idx, exchanges.length - 1)];
  return (
    <DetailBlock icon={<Radio size={13} className="text-emerald-500" />} title="Captured exchange" count={exchanges.length > 1 ? exchanges.length : undefined}>
      {exchanges.length > 1 && (
        <div className="mb-2 flex flex-wrap gap-1.5">
          {exchanges.map((e, i) => (
            <button
              key={e.id ?? i}
              onClick={() => setIdx(i)}
              aria-pressed={i === idx}
              className={cx("rounded-full border px-2 py-0.5 font-mono text-[10px] transition",
                i === idx ? "border-brand/50 bg-brand/10 text-brand" : "border-line text-muted hover:text-fg")}
            >
              {e.method ?? "GET"} {e.status ?? "—"}
            </button>
          ))}
        </div>
      )}
      <div className="mb-2 inline-flex rounded-full border border-line bg-card2 p-0.5">
        {(["req", "res"] as const).map((k) => (
          <button
            key={k}
            onClick={() => setTab(k)}
            className={cx("rounded-full px-2.5 py-1 text-xs font-medium transition", tab === k ? "bg-brand text-brand-fg shadow-sm" : "text-muted hover:text-fg")}
          >
            {k === "req" ? "Request" : "Response"}
          </button>
        ))}
      </div>
      <RawHttp kind={tab} ex={ex} />
      {(ex.mime || ex.length != null || ex.ms != null) && (
        <div className="mt-1.5 flex flex-wrap gap-2 font-mono text-[10px] text-faint">
          {ex.mime && <span>{ex.mime}</span>}
          {ex.length != null && <span>{ex.length} B</span>}
          {ex.ms != null && <span>{ex.ms} ms</span>}
        </div>
      )}
    </DetailBlock>
  );
}

export function DetailBlock({ icon, title, count, children }: { icon: React.ReactNode; title: string; count?: number; children: React.ReactNode }) {
  return (
    <section>
      <div className="mb-2 flex items-center gap-2 text-[11px] font-semibold uppercase tracking-wide text-muted">
        <span className="text-muted/80">{icon}</span>
        {title}
        {count != null && <span className="rounded-full bg-card2 px-1.5 py-0.5 text-[10px] tabular-nums text-muted">{count}</span>}
      </div>
      {children}
    </section>
  );
}
