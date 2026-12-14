// Pure merge for the unified operator↔engine transcript (ChatPanel). It folds three live sources
// into ONE time-ordered list, framework-free and dependency-light (type-only imports) so it's
// unit-testable in isolation:
//   (1) chat.jsonl rows      — operator messages + engine steer-consumption acks (carry a real `ts`)
//   (2) run-stream events    — the engine's orchestration feed (leg transitions, dispatches,
//                              findings/results). RunEvent carries NO timestamp — it is a LIVE feed,
//                              so each event sorts to the tail ("happening now"), in arrival order.
//   (3) pending approvals    — the governance gate; sort by `deferred_at` when present, else the tail.
//
// Honesty note this ordering encodes: a chat message is a governed STEER folded into the engine's
// NEXT leg — it never interrupts the current one — so a freshly-sent operator message (real `ts` ≈ now)
// lands just above the continuing live engine feed, and the engine's later "steer-consumed" ack
// (a timestamped chat row) appears below it when the leg turns over. Approvals stay the sole
// execution gate; they merely render inline here, they are not a new authority.

import type { ChatMessage, RunEvent, PendingItem } from "./control";

// Un-timestamped / live rows sort to the tail. Below Number.MAX_SAFE_INTEGER so a (hypothetical)
// future real timestamp could still sort after them; in practice real `ts` values are "now"-ish.
const LIVE = Number.MAX_SAFE_INTEGER;

function epoch(ts?: string): number {
  if (!ts) return LIVE;
  const t = Date.parse(ts);
  return Number.isNaN(t) ? LIVE : t;
}

export type TranscriptSource = "chat" | "event" | "approval";

// One row of the merged transcript. Exactly one of chat / event / approval is set, keyed by `kind`.
export interface TranscriptEntry {
  id: string;                 // stable React key (ev.key / fingerprint / chat index+ts)
  kind: TranscriptSource;
  role: "operator" | "engine" | "system"; // operator → right-aligned; engine/system → left-aligned
  ts?: string;                // original timestamp if the source carried one
  sort: number;               // epoch ms, or LIVE for un-timestamped live rows
  seq: number;                // stable tiebreak within an equal `sort` (preserves arrival order)
  chat?: ChatMessage;
  event?: RunEvent;
  approval?: PendingItem;
}

/**
 * Merge the three transcript sources into one list sorted by `ts` (ascending — oldest first, the
 * live feed last). Pure and deterministic: equal timestamps keep arrival order via `seq`. Does not
 * mutate its inputs. Pass only the run events worth narrating (the caller filters out raw tool
 * noise); this function merges whatever events it is given.
 */
export function mergeTranscript(
  chat: ChatMessage[],
  events: RunEvent[],
  pending: PendingItem[],
): TranscriptEntry[] {
  const out: TranscriptEntry[] = [];
  let seq = 0;

  for (let i = 0; i < chat.length; i++) {
    const m = chat[i];
    out.push({
      id: `chat:${i}:${m.ts}`,
      kind: "chat",
      role: m.role === "operator" ? "operator" : m.role === "engine" ? "engine" : "system",
      ts: m.ts,
      sort: epoch(m.ts),
      seq: seq++,
      chat: m,
    });
  }

  for (const ev of events) {
    out.push({
      id: `event:${ev.key}`,
      kind: "event",
      role: ev.kind === "system" ? "system" : "engine",
      sort: LIVE, // run events carry no ts — they are the live feed, pinned to the tail in order
      seq: seq++,
      event: ev,
    });
  }

  for (const p of pending) {
    out.push({
      id: `approval:${p.fingerprint}`,
      kind: "approval",
      role: "system",
      ts: p.deferred_at,
      sort: epoch(p.deferred_at),
      seq: seq++,
      approval: p,
    });
  }

  out.sort((a, b) => a.sort - b.sort || a.seq - b.seq);
  return out;
}
