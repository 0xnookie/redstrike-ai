// Pure transforms for the Tasks view (engagement task board). Kept framework-free and
// dependency-light (type-only imports) so they're unit-testable in isolation.

import type { TaskItem, TaskModel, TaskRunStatus } from "./types";

/** The most recent model entry (by ts) that touched a task, or undefined when none. */
export function latestModel(models: TaskModel[]): TaskModel | undefined {
  if (!Array.isArray(models) || models.length === 0) return undefined;
  return models.reduce((best, m) => ((m.ts ?? "") >= (best.ts ?? "") ? m : best));
}

/** Distinct phases present, in first-seen order (for the phase filter). */
export function taskPhases(tasks: TaskItem[]): string[] {
  const seen: string[] = [];
  for (const t of tasks) if (t.phase && !seen.includes(t.phase)) seen.push(t.phase);
  return seen;
}

export interface TaskFilter { phase?: string; status?: string; q?: string; }

/** Apply the Tasks view's filters (phase, status, free text over name/id/phase/reason/surfaces). */
export function filterTasks(tasks: TaskItem[], f: TaskFilter): TaskItem[] {
  const phase = f.phase ?? "all";
  const status = f.status ?? "all";
  const q = (f.q ?? "").trim().toLowerCase();
  return tasks.filter((t) => {
    if (phase !== "all" && t.phase !== phase) return false;
    if (status !== "all" && t.status !== status) return false;
    if (q) {
      const hay = `${t.name} ${t.id} ${t.phase} ${t.reason ?? ""} ${(t.surfaces ?? []).map((s) => s.value).join(" ")}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
}

/** The run-status header line: "mode · outcome · N findings · [tool failures] · [degraded reason]". */
export function runStatusLine(rs?: TaskRunStatus): string {
  if (!rs) return "";
  const parts: string[] = [];
  if (rs.mode) parts.push(rs.mode);
  if (rs.outcome) parts.push(rs.outcome);
  const n = rs.findings_count ?? 0;
  parts.push(`${n} finding${n === 1 ? "" : "s"}`);
  if (rs.tool_failures) parts.push(`${rs.tool_failures} tool failure${rs.tool_failures === 1 ? "" : "s"}`);
  if (rs.degraded_reason) parts.push(rs.degraded_reason);
  return parts.join(" · ");
}
