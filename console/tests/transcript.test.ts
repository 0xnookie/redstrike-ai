// Unit tests for the unified-transcript merge (lib/transcript.ts) — the pure sort/merge behind the
// operator↔engine ChatPanel. Runnable with Node's built-in runner + native TS type-stripping:
//   cd console && node --test tests/transcript.test.ts
// (transcript.ts has only type-only imports, so it loads standalone — no React / no control.ts runtime.)

import { test } from "node:test";
import assert from "node:assert/strict";
import { mergeTranscript } from "../lib/transcript.ts";
import type { ChatMessage, RunEvent, PendingItem } from "../lib/control.ts";

// ---- fixture: two timestamped chat rows, two un-timestamped live events, and two approvals
// (one timestamped, one not) — enough to exercise every ordering rule at once. ----
const chatA: ChatMessage = { ts: "2026-12-14T10:00:00Z", role: "operator", kind: "message", text: "focus on the admin API" };
const chatB: ChatMessage = { ts: "2026-12-14T10:02:00Z", role: "engine", kind: "steer-consumed", text: "folded your steer", meta: { leg: 4, steer_kind: "focus" } };
const ev1: RunEvent = { key: "ev1", kind: "step", text: "recon", tone: "cyan" };
const ev2: RunEvent = { key: "ev2", kind: "result", text: "invocation success", tone: "ok" };
const sys: RunEvent = { key: "ev3", kind: "system", text: "engine up" };
const pTimed: PendingItem = { fingerprint: "fp1", tool_name: "Bash", command: "id", deferred_at: "2026-12-14T10:01:00Z" };
const pLive: PendingItem = { fingerprint: "fp2", tool_name: "Write", command: "touch marker" };

test("mergeTranscript — sorts by ts; un-timestamped live rows go to the tail in arrival order", () => {
  const chat = [chatA, chatB];
  const events = [ev1, ev2];
  const pending = [pTimed, pLive];
  const out = mergeTranscript(chat, events, pending);

  // chatA(10:00) < pTimed(10:01) < chatB(10:02) < [live tail: ev1, ev2, pLive by seq]
  assert.deepEqual(
    out.map((e) => e.id),
    ["chat:0:2026-12-14T10:00:00Z", "approval:fp1", "chat:1:2026-12-14T10:02:00Z", "event:ev1", "event:ev2", "approval:fp2"],
  );
  assert.deepEqual(out.map((e) => e.kind), ["chat", "approval", "chat", "event", "event", "approval"]);
});

test("mergeTranscript — roles drive alignment (operator vs engine/system)", () => {
  const out = mergeTranscript([chatA, chatB], [ev1, sys], [pTimed]);
  const role = (id: string) => out.find((e) => e.id === id)?.role;
  assert.equal(role("chat:0:2026-12-14T10:00:00Z"), "operator"); // right-aligned
  assert.equal(role("chat:1:2026-12-14T10:02:00Z"), "engine");   // steer-consumed ack, left-aligned
  assert.equal(role("event:ev1"), "engine");                     // a run event
  assert.equal(role("event:ev3"), "system");                     // system events map to "system"
  assert.equal(role("approval:fp1"), "system");                  // approval card
});

test("mergeTranscript — carries the original payloads and stable ids", () => {
  const out = mergeTranscript([chatB], [ev2], [pTimed]);
  const chatRow = out.find((e) => e.kind === "chat");
  const evRow = out.find((e) => e.kind === "event");
  const apRow = out.find((e) => e.kind === "approval");
  assert.equal(chatRow?.chat, chatB);     // same reference, not a copy
  assert.equal(evRow?.event, ev2);
  assert.equal(apRow?.approval, pTimed);
  assert.equal(evRow?.id, "event:ev2");   // event id = ev.key (stable React key)
  assert.equal(apRow?.id, "approval:fp1"); // approval id = fingerprint
});

test("mergeTranscript — a freshly-sent operator message sorts ABOVE the live engine feed", () => {
  // the honesty ordering: a message (real ts) lands just above the continuing live run events
  const now = new Date().toISOString();
  const fresh: ChatMessage = { ts: now, role: "operator", kind: "note", text: "add staging.acme.com" };
  const out = mergeTranscript([fresh], [ev1, ev2], []);
  assert.deepEqual(out.map((e) => e.kind), ["chat", "event", "event"]);
});

test("mergeTranscript — empty inputs, determinism and non-mutation", () => {
  assert.deepEqual(mergeTranscript([], [], []), []);

  const chat = [chatA, chatB];
  const events = [ev1, ev2];
  const pending = [pTimed, pLive];
  const first = mergeTranscript(chat, events, pending).map((e) => e.id);
  const second = mergeTranscript(chat, events, pending).map((e) => e.id);
  assert.deepEqual(first, second); // deterministic

  // inputs untouched (sort is on an internal copy)
  assert.deepEqual(chat, [chatA, chatB]);
  assert.deepEqual(events, [ev1, ev2]);
  assert.deepEqual(pending, [pTimed, pLive]);
});
