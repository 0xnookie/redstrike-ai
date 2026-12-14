// Pure helpers for the recon-completeness indicator (dashboard). The run engine folds a
// `recon_completeness` block into the LATEST diagnostics run's gate_summary; this normalizes that block
// (loose — every field optional) into a display-ready view, and returns undefined when there's nothing
// usable so the UI simply renders nothing. No React / no fetch here (types-only import, like the other
// tested lib helpers) — unit-tested in tests/recon.test.ts.
import type { Diagnostics, ReconCompleteness, ReconFeeder } from "./types";

export interface ReconFeederView {
  name: string;
  /** "N/M sources" for source-list feeders, "N/M hosts mapped (· R/T rungs)" for content-discovery. */
  tally: string;
  notRun: string[];
  suspiciousEmpty: string[];
  /** fraction 0..1 of this feeder that ran (for a per-feeder mini-meter), or null when not computable. */
  ratio: number | null;
}

export interface ReconView {
  pct: number;                 // clamped 0..100, rounded for display
  headline: string;
  sourcesNotRun: string[];
  suspiciousEmpty: string[];   // flattened across feeders — the "false green" risk
  feeders: ReconFeederView[];
  incomplete: boolean;         // pct < 100 OR a declared source did not run
  hasRisk: boolean;            // any suspicious_empty (ran but returned nothing — looks green, isn't)
}

const clampPct = (n: unknown): number => {
  const v = typeof n === "number" && isFinite(n) ? n : 0;
  return Math.max(0, Math.min(100, Math.round(v)));
};

const strList = (x: unknown): string[] =>
  Array.isArray(x) ? x.filter((s): s is string => typeof s === "string") : [];

function feederView(name: string, f: ReconFeeder): ReconFeederView {
  const notRun = strList(f?.not_run);
  const suspiciousEmpty = strList(f?.suspicious_empty);
  // source-list feeder (osint / host-discovery)
  if (typeof f?.sources_total === "number") {
    const total = f.sources_total;
    const run = typeof f.sources_run === "number" ? f.sources_run : 0;
    return { name, tally: `${run}/${total} sources`, notRun, suspiciousEmpty, ratio: total > 0 ? run / total : null };
  }
  // content-discovery feeder (host/rung coverage, not a named-source list)
  if (typeof f?.hosts_total === "number") {
    const total = f.hosts_total;
    const mapped = typeof f.hosts_mapped === "number" ? f.hosts_mapped : 0;
    const rungs = typeof f.rungs_run === "number" && typeof f.rungs_total === "number"
      ? ` · ${f.rungs_run}/${f.rungs_total} rungs` : "";
    return { name, tally: `${mapped}/${total} hosts mapped${rungs}`, notRun, suspiciousEmpty, ratio: total > 0 ? mapped / total : null };
  }
  return { name, tally: "", notRun, suspiciousEmpty, ratio: null };
}

/** Normalize a raw recon_completeness block into a display view, or undefined when there's nothing
 *  usable to show (absent block, or no pct AND no not-run list AND no feeders). */
export function buildReconView(rc?: ReconCompleteness | null): ReconView | undefined {
  if (!rc || typeof rc !== "object") return undefined;
  const feedersObj = rc.feeders && typeof rc.feeders === "object" ? rc.feeders : {};
  const feeders = Object.entries(feedersObj).map(([name, f]) => feederView(name, (f ?? {}) as ReconFeeder));
  const sourcesNotRun = strList(rc.sources_not_run);
  const suspiciousEmpty = feeders.flatMap((f) => f.suspiciousEmpty);
  const hasPct = typeof rc.pct === "number" && isFinite(rc.pct);
  if (!hasPct && sourcesNotRun.length === 0 && feeders.length === 0) return undefined;

  const pct = clampPct(rc.pct);
  const headline = typeof rc.headline === "string" && rc.headline.trim()
    ? rc.headline.trim()
    : `recon ${pct}% complete; ${sourcesNotRun.length} source${sourcesNotRun.length === 1 ? "" : "s"} not run`;

  return {
    pct,
    headline,
    sourcesNotRun,
    suspiciousEmpty,
    feeders,
    incomplete: pct < 100 || sourcesNotRun.length > 0,
    hasRisk: suspiciousEmpty.length > 0,
  };
}

/** Pull recon_completeness from the LATEST diagnostics run's gate_summary (the contract: use the last
 *  runs[] entry) and normalize it. Returns undefined when diagnostics / the block is absent. */
export function reconView(diag?: Diagnostics): ReconView | undefined {
  const runs = diag?.runs;
  const last = Array.isArray(runs) && runs.length ? runs[runs.length - 1] : undefined;
  return buildReconView(last?.gate_summary?.recon_completeness);
}
