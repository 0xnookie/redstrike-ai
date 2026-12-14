// Unit tests for the recon-completeness view helpers (lib/recon.ts).
// Runnable with Node's built-in runner + native TS type-stripping (no extra deps):
//   cd console && node --test tests/recon.test.ts

import { test } from "node:test";
import assert from "node:assert/strict";
import { buildReconView, reconView } from "../lib/recon.ts";
import type { Diagnostics, ReconCompleteness } from "../lib/types.ts";

const RC: ReconCompleteness = {
  pct: 62.4,
  headline: "recon 62% complete; 3 sources not run",
  sources_not_run: ["osint.ct_transparency", "host-discovery.subdomain_enum", "content-discovery.rung3"],
  feeders: {
    osint: { declared: true, sources_total: 4, sources_run: 3, not_run: ["ct_transparency"], suspicious_empty: ["dns_bruteforce"] },
    "host-discovery": { declared: true, sources_total: 3, sources_run: 2, not_run: ["subdomain_enum"], suspicious_empty: [] },
    "content-discovery": { hosts_total: 5, hosts_mapped: 4, rungs_run: 2, rungs_total: 3 },
  },
};

test("buildReconView — normalizes pct, headline, sources, feeders", () => {
  const rv = buildReconView(RC)!;
  assert.ok(rv);
  assert.equal(rv.pct, 62);                            // rounded
  assert.equal(rv.headline, "recon 62% complete; 3 sources not run");
  assert.deepEqual(rv.sourcesNotRun, ["osint.ct_transparency", "host-discovery.subdomain_enum", "content-discovery.rung3"]);
  assert.equal(rv.incomplete, true);
  assert.equal(rv.hasRisk, true);                      // osint.dns_bruteforce ran-but-empty
  assert.deepEqual(rv.suspiciousEmpty, ["dns_bruteforce"]);
  assert.equal(rv.feeders.length, 3);
});

test("buildReconView — source-list vs content-discovery feeder tallies", () => {
  const rv = buildReconView(RC)!;
  const osint = rv.feeders.find((f) => f.name === "osint")!;
  assert.equal(osint.tally, "3/4 sources");
  assert.equal(osint.ratio, 3 / 4);
  const cd = rv.feeders.find((f) => f.name === "content-discovery")!;
  assert.equal(cd.tally, "4/5 hosts mapped · 2/3 rungs");
  assert.equal(cd.ratio, 4 / 5);
});

test("buildReconView — clamps pct and synthesizes a headline when missing", () => {
  const rv = buildReconView({ pct: 140, sources_not_run: ["osint.x"] })!;
  assert.equal(rv.pct, 100);                           // clamped to 0..100
  assert.equal(rv.headline, "recon 100% complete; 1 source not run"); // singular, synthesized
  const neg = buildReconView({ pct: -10 })!;
  assert.equal(neg.pct, 0);
});

test("buildReconView — complete + clean has no risk and is not incomplete", () => {
  const rv = buildReconView({ pct: 100, sources_not_run: [], feeders: { osint: { sources_total: 2, sources_run: 2 } } })!;
  assert.equal(rv.incomplete, false);
  assert.equal(rv.hasRisk, false);
});

test("buildReconView — returns undefined for absent / empty blocks (graceful degrade)", () => {
  assert.equal(buildReconView(undefined), undefined);
  assert.equal(buildReconView(null), undefined);
  assert.equal(buildReconView({}), undefined);          // no pct, no sources, no feeders
});

test("buildReconView — tolerates malformed fields without throwing", () => {
  // every field the wrong type — must not crash, must drop junk
  const junk = { pct: "nope", sources_not_run: [1, "osint.ok", null], feeders: { bad: null } } as unknown as ReconCompleteness;
  const rv = buildReconView(junk)!;
  assert.ok(rv);                                        // feeders present → still shows
  assert.equal(rv.pct, 0);                              // non-numeric pct → 0
  assert.deepEqual(rv.sourcesNotRun, ["osint.ok"]);     // non-strings filtered out
  assert.equal(rv.feeders.length, 1);
  assert.equal(rv.feeders[0].tally, "");                // null feeder → empty tally, no throw
});

test("reconView — reads the LATEST diagnostics run's gate_summary", () => {
  const diag: Diagnostics = {
    runs: [
      { gate_summary: { recon_completeness: { pct: 10 } } },
      { gate_summary: { recon_completeness: RC } },     // latest wins
    ],
  };
  assert.equal(reconView(diag)!.pct, 62);
  assert.equal(reconView({ runs: [] }), undefined);     // no runs → nothing
  assert.equal(reconView(undefined), undefined);
  assert.equal(reconView({ runs: [{}] }), undefined);   // run without gate_summary → nothing
});
