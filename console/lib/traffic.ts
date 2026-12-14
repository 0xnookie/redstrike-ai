// Pure transforms for the Traffic view (captured HTTP exchanges). Kept framework-free and
// dependency-light (type-only imports) so they're unit-testable in isolation.

import type { HttpExchange } from "./types";

/** The status class bucket an exchange falls in (for the status-class filter). */
export function statusClassOf(status?: number | null): "1xx" | "2xx" | "3xx" | "4xx" | "5xx" | "other" | "none" {
  if (status == null) return "none";
  if (status >= 500) return "5xx";
  if (status >= 400) return "4xx";
  if (status >= 300) return "3xx";
  if (status >= 200) return "2xx";
  if (status >= 100) return "1xx";
  return "other";
}

export interface ExchangeStats {
  total: number;
  hosts: number;      // distinct hosts
  errorPct: number;   // % of status-carrying exchanges that are 4xx/5xx (0 when none carry a status)
}

/** KPI roll-up over a set of exchanges. */
export function exchangeStats(exchanges: HttpExchange[]): ExchangeStats {
  const hosts = new Set<string>();
  let statused = 0;
  let errors = 0;
  for (const ex of exchanges) {
    if (ex.host) hosts.add(ex.host);
    if (typeof ex.status === "number") {
      statused++;
      if (ex.status >= 400) errors++;
    }
  }
  return { total: exchanges.length, hosts: hosts.size, errorPct: statused ? Math.round((errors / statused) * 100) : 0 };
}

export interface ExchangeFilter { host?: string; method?: string; statusClass?: string; q?: string; }

/** Apply the Traffic view's filters (host substring, method, status-class, free text). */
export function filterExchanges(exchanges: HttpExchange[], f: ExchangeFilter): HttpExchange[] {
  const host = (f.host ?? "").trim().toLowerCase();
  const method = (f.method ?? "all").toLowerCase();
  const sc = f.statusClass ?? "all";
  const q = (f.q ?? "").trim().toLowerCase();
  return exchanges.filter((ex) => {
    if (host && !(ex.host ?? "").toLowerCase().includes(host)) return false;
    if (method !== "all" && (ex.method ?? "GET").toLowerCase() !== method) return false;
    if (sc !== "all" && statusClassOf(ex.status) !== sc) return false;
    if (q) {
      const hay = `${ex.method ?? "GET"} ${ex.host ?? ""}${ex.path ?? ""} ${ex.mime ?? ""} ${(ex.params ?? []).join(" ")}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
}

export type ExchangeSortKey = "time" | "status" | "size";

/** Stable sort by time / status / size (ascending for dir=1), path-tiebroken. Does not mutate. */
export function sortExchanges(exchanges: HttpExchange[], key: ExchangeSortKey, dir: 1 | -1): HttpExchange[] {
  const val = (ex: HttpExchange): number | string => {
    if (key === "time") return ex.ts ?? "";
    if (key === "status") return ex.status ?? -1;
    return ex.length ?? -1; // size
  };
  return [...exchanges].sort((a, b) => {
    const x = val(a);
    const y = val(b);
    const c = typeof x === "string" ? x.localeCompare(y as string) : (x as number) - (y as number);
    return c * dir || (a.path ?? "").localeCompare(b.path ?? "");
  });
}

/** Distinct HTTP methods present, in first-seen order (for the method filter). */
export function exchangeMethods(exchanges: HttpExchange[]): string[] {
  const seen: string[] = [];
  for (const ex of exchanges) {
    const m = ex.method ?? "GET";
    if (!seen.includes(m)) seen.push(m);
  }
  return seen;
}

/** CSV of the given exchanges (same escaping convention as the Site Map export). */
export function exchangesToCsv(exchanges: HttpExchange[]): string {
  const esc = (v: unknown) => `"${String(v ?? "").replace(/"/g, '""')}"`;
  const lines = ["time,host,method,path,status,mime,length,ms"];
  for (const ex of exchanges) {
    lines.push([ex.ts ?? "", ex.host ?? "", ex.method ?? "GET", ex.path ?? "", ex.status ?? "", ex.mime ?? "", ex.length ?? "", ex.ms ?? ""].map(esc).join(","));
  }
  return lines.join("\n");
}
