// Unit tests for the Traffic view's pure helpers (lib/traffic.ts).
// Runnable with Node's built-in runner + native TS type-stripping (no extra deps):
//   cd console && node --test tests/traffic.test.ts
// This dir is excluded from tsconfig (the .ts-extension imports Node needs would otherwise
// trip the bundler-resolution type gate); the helpers themselves are type-checked under lib/.

import { test } from "node:test";
import assert from "node:assert/strict";
import {
  statusClassOf, exchangeStats, filterExchanges, sortExchanges, exchangeMethods, exchangesToCsv,
} from "../lib/traffic.ts";
import type { HttpExchange } from "../lib/types.ts";

const EX: HttpExchange[] = [
  { id: "e1", host: "api.example.com", method: "GET", path: "/v1/users", status: 200, mime: "application/json", length: 512, ms: 42, ts: "2026-12-10T10:00:00Z", params: ["page"] },
  { id: "e2", host: "api.example.com", method: "POST", path: "/v1/login", status: 403, mime: "application/json", length: 90, ms: 120, ts: "2026-12-10T10:01:00Z" },
  { id: "e3", host: "www.example.com", method: "GET", path: "/assets/app.js", status: 304, mime: "text/javascript", length: 0, ms: 8, ts: "2026-12-10T10:02:00Z" },
  { id: "e4", host: "www.example.com", method: "GET", path: "/search", status: 500, mime: "text/html", length: 2048, ms: 300, ts: "2026-12-10T10:03:00Z", params: ["q"] },
  { id: "e5", host: "cdn.example.com", method: "GET", path: "/ping", ts: "2026-12-10T10:04:00Z" }, // no status
];

test("statusClassOf buckets by hundreds", () => {
  assert.equal(statusClassOf(200), "2xx");
  assert.equal(statusClassOf(304), "3xx");
  assert.equal(statusClassOf(403), "4xx");
  assert.equal(statusClassOf(500), "5xx");
  assert.equal(statusClassOf(undefined), "none");
  assert.equal(statusClassOf(null), "none");
});

test("exchangeStats counts distinct hosts and error %", () => {
  const s = exchangeStats(EX);
  assert.equal(s.total, 5);
  assert.equal(s.hosts, 3);                 // api, www, cdn
  // 4xx/5xx = e2 (403) + e4 (500) = 2 of 4 status-carrying exchanges = 50%
  assert.equal(s.errorPct, 50);
  assert.equal(exchangeStats([]).errorPct, 0); // no divide-by-zero
});

test("filterExchanges — host substring, method, status class, free text", () => {
  assert.deepEqual(filterExchanges(EX, { host: "api" }).map((e) => e.id), ["e1", "e2"]);
  assert.deepEqual(filterExchanges(EX, { method: "post" }).map((e) => e.id), ["e2"]);
  assert.deepEqual(filterExchanges(EX, { statusClass: "5xx" }).map((e) => e.id), ["e4"]);
  assert.deepEqual(filterExchanges(EX, { q: "login" }).map((e) => e.id), ["e2"]);
  // free text matches the mined param
  assert.deepEqual(filterExchanges(EX, { q: "page" }).map((e) => e.id), ["e1"]);
  // "all"/empty are no-ops
  assert.equal(filterExchanges(EX, { host: "", method: "all", statusClass: "all", q: "" }).length, 5);
});

test("sortExchanges — by status/size/time, non-mutating", () => {
  const byStatusDesc = sortExchanges(EX, "status", -1).map((e) => e.id);
  assert.equal(byStatusDesc[0], "e4"); // 500 highest; e5 (no status => -1) last
  assert.equal(byStatusDesc[byStatusDesc.length - 1], "e5");
  const bySizeDesc = sortExchanges(EX, "size", -1).map((e) => e.id);
  assert.equal(bySizeDesc[0], "e4"); // 2048 largest
  const byTimeAsc = sortExchanges(EX, "time", 1).map((e) => e.id);
  assert.deepEqual(byTimeAsc, ["e1", "e2", "e3", "e4", "e5"]);
  // original array order is preserved (pure)
  assert.equal(EX[0].id, "e1");
});

test("exchangeMethods — distinct, first-seen order", () => {
  assert.deepEqual(exchangeMethods(EX), ["GET", "POST"]);
});

test("exchangesToCsv — header + one row per exchange, escaped", () => {
  const csv = exchangesToCsv(EX.slice(0, 1));
  const lines = csv.split("\n");
  assert.equal(lines[0], "time,host,method,path,status,mime,length,ms");
  assert.equal(lines.length, 2);
  assert.ok(lines[1].includes('"/v1/users"'));
  assert.ok(lines[1].includes('"200"'));
});
