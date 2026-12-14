// Unit tests for the Tasks view's pure helpers (lib/tasks.ts).
// Runnable with Node's built-in runner + native TS type-stripping (no extra deps):
//   cd console && node --test tests/tasks.test.ts

import { test } from "node:test";
import assert from "node:assert/strict";
import { latestModel, taskPhases, filterTasks, runStatusLine } from "../lib/tasks.ts";
import type { TaskItem, TaskRunStatus } from "../lib/types.ts";

const mkTask = (over: Partial<TaskItem>): TaskItem => ({
  id: "t", name: "task", phase: "web-vuln", status: "pending", attempts: 0, reason: null,
  findings: { total: 0, critical: 0, high: 0, medium: 0, low: 0 },
  models: [], review: { accepted: 0, rejected: 0, pending: 0 }, surfaces: [], lane: null,
  ...over,
});

const TASKS: TaskItem[] = [
  mkTask({
    id: "xss-reflected", name: "XSS (reflected)", phase: "web-vuln", status: "attempted", attempts: 2,
    findings: { total: 1, critical: 0, high: 1, medium: 0, low: 0 },
    models: [
      { role: "executor", model: "opus", ts: "2026-12-10T10:00:00Z" },
      { role: "reviewer", model: "sonnet", ts: "2026-12-10T10:05:00Z" },
    ],
    review: { accepted: 1, rejected: 0, pending: 0 },
    surfaces: [{ id: "s1", kind: "param", value: "q @ /search", status: "tested" }],
  }),
  mkTask({ id: "idor", name: "IDOR", phase: "web-vuln", status: "blocked", reason: "needs two identities", lane: "awaiting-chain" }),
  mkTask({ id: "osint", name: "OSINT", phase: "recon", status: "attempted" }),
  mkTask({ id: "cloud", name: "Cloud", phase: "post-exploitation", status: "skipped", reason: "out of scope" }),
];

test("latestModel — the most recent model entry by ts", () => {
  const m = latestModel(TASKS[0].models);
  assert.equal(m?.model, "sonnet");
  assert.equal(m?.role, "reviewer");
  assert.equal(latestModel([]), undefined);
});

test("taskPhases — distinct phases in first-seen order", () => {
  assert.deepEqual(taskPhases(TASKS), ["web-vuln", "recon", "post-exploitation"]);
});

test("filterTasks — phase, status, free text (incl. surfaces + reason)", () => {
  assert.deepEqual(filterTasks(TASKS, { phase: "web-vuln" }).map((t) => t.id), ["xss-reflected", "idor"]);
  assert.deepEqual(filterTasks(TASKS, { status: "attempted" }).map((t) => t.id), ["xss-reflected", "osint"]);
  assert.deepEqual(filterTasks(TASKS, { q: "/search" }).map((t) => t.id), ["xss-reflected"]); // matches a surface value
  assert.deepEqual(filterTasks(TASKS, { q: "out of scope" }).map((t) => t.id), ["cloud"]);    // matches reason
  assert.equal(filterTasks(TASKS, { phase: "all", status: "all", q: "" }).length, 4);
});

test("runStatusLine — joins mode/outcome/findings/failures/degraded", () => {
  const rs: TaskRunStatus = {
    mode: "autonomous", outcome: "produced-findings", started: "2026-12-10T09:00:00Z", ended: "2026-12-10T11:00:00Z",
    findings_count: 3, degraded_reason: null, tool_failures: 0,
  };
  assert.equal(runStatusLine(rs), "autonomous · produced-findings · 3 findings");
  const degraded: TaskRunStatus = { ...rs, findings_count: 1, tool_failures: 2, degraded_reason: "transport blocked" };
  assert.equal(runStatusLine(degraded), "autonomous · produced-findings · 1 finding · 2 tool failures · transport blocked");
  assert.equal(runStatusLine(undefined), "");
});
