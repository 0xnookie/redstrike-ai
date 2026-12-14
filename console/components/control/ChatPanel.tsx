"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import Link from "next/link";
import {
  MessagesSquare, Send, Loader2, Info, ShieldQuestion, Check, Play, Cpu,
  ArrowRight, CornerDownLeft, ListChecks, CircleCheck, CircleAlert, ChevronRight,
} from "lucide-react";
import { useControl, useRunStream, useChat } from "./ControlProvider";
import { Card, Select, LivePill, EmptyState } from "@/components/ui/primitives";
import { useToast } from "@/components/ui/Toast";
import { cx, relTime } from "@/lib/format";
import { mergeTranscript, type TranscriptEntry } from "@/lib/transcript";
import type { RunEvent, ChatMessage, PendingItem, SteerKind } from "@/lib/control";

/**
 * ChatPanel — the unified operator↔engine transcript. It supersedes the bare steer composer: a chat
 * message IS a steer (it rides the same mid-run inbox). The feed is built CLIENT-SIDE by merging three
 * live sources by `ts` (see lib/transcript.ts): the chat.jsonl rows (operator messages + the engine's
 * steer-consumption acks), the run-stream orchestration events, and the pending approvals. It is honest
 * about the engine's leg granularity — a message can't interrupt the current leg, only shape the next —
 * and it adds NO new authority: approvals stay the sole execution gate, reached only through the existing
 * doApprove / doResume plumbing.
 */

// which run-stream events are woven into the transcript: the orchestration narration (leg
// transitions, dispatches, findings/results) — NOT the raw file-read/grep tool spam, which belongs
// in the Raw engine log. Mirrors the Orchestration dispatch-log's ORCH_KINDS.
const NARRATED = new Set<RunEvent["kind"]>(["dispatch", "return", "step", "result", "error", "run", "system"]);

// composer kinds: "message" is the default and sends as a benign "note"; the rest map 1:1 to the
// engine's steer kinds (the same governed directives the steer composer offered).
const CHAT_KINDS: { v: string; label: string }[] = [
  { v: "message", label: "Message" },
  { v: "focus", label: "Focus" },
  { v: "deprioritize", label: "Deprioritize" },
  { v: "note", label: "Note" },
  { v: "enablement", label: "Enablement" },
  { v: "scope-fact", label: "Scope fact" },
];

export function ChatPanel() {
  const { conn, engagements, activeId, running, pending } = useControl();
  const { events } = useRunStream();
  const { chat } = useChat();

  const known = engagements.includes(activeId);

  // only the orchestration-level events are narrated into the transcript (tool spam stays in the raw log)
  const narrated = useMemo(() => events.filter((e) => NARRATED.has(e.kind)), [events]);
  const transcript = useMemo(() => mergeTranscript(chat, narrated, pending), [chat, narrated, pending]);

  // autoscroll while the operator is pinned to the bottom (respects scrolling up to read history)
  const scrollRef = useRef<HTMLDivElement>(null);
  const atBottom = useRef(true);
  useEffect(() => {
    const el = scrollRef.current;
    if (el && atBottom.current) el.scrollTop = el.scrollHeight;
  }, [transcript.length]);
  const onScroll = () => {
    const el = scrollRef.current;
    if (el) atBottom.current = el.scrollHeight - el.scrollTop - el.clientHeight < 60;
  };

  // offline / gating hints — reuse LiveRun's exact wording so the chat route reads the same
  if (conn !== "ready") {
    return (
      <p className="rounded-lg border border-dashed border-line bg-card2 px-3 py-2.5 text-xs text-muted">
        Connect the control plane in{" "}
        <Link href="/settings" className="text-fg underline-offset-2 hover:underline">
          Settings → Agent runtimes
        </Link>{" "}
        to message and steer the engine from here.
      </p>
    );
  }
  if (!known) {
    return (
      <p className="rounded-lg border border-dashed border-line bg-card2 px-3 py-2.5 text-xs text-muted">
        This engagement isn’t on the connected control plane, so it can’t be steered from here. Scaffold it with
        “New engagement”, or load its data for a read-only view.
      </p>
    );
  }

  return (
    <Card className="flex flex-col">
      <header className="flex items-center gap-2 border-b border-line px-4 py-2.5">
        <MessagesSquare size={15} className="text-brand" />
        <h2 className="text-sm font-semibold">Operator ↔ engine</h2>
        {running ? <LivePill label="run live" /> : <span className="text-[11px] text-muted">no run live</span>}
        <span className="ml-auto truncate font-mono text-[11px] text-faint" title={activeId}>{activeId}</span>
      </header>

      <div className="flex flex-col gap-3 p-3">
        <LegBanner />

        <div
          ref={scrollRef}
          onScroll={onScroll}
          className="scroll-thin flex max-h-[min(58vh,620px)] min-h-[15rem] flex-col gap-2 overflow-y-auto pr-1"
        >
          {transcript.length === 0 ? (
            <EmptyState
              icon={<MessagesSquare size={22} />}
              title="No messages yet"
              hint="Send a steer below — it folds into the engine’s next leg. Leg transitions, dispatches and findings also appear here as the run streams."
            />
          ) : (
            transcript.map((e) => <TranscriptRow key={e.id} entry={e} />)
          )}
        </div>

        <Composer canSend={running} />
      </div>
    </Card>
  );
}

/* ---- the required honesty banner (always visible) ---- */
function LegBanner() {
  return (
    <div className="flex items-start gap-2 rounded-lg border border-line bg-card2 px-3 py-2 text-[11.5px] leading-snug text-muted">
      <Info size={13} className="mt-0.5 shrink-0 text-brand" />
      <p>
        Messages are folded into the engine’s <span className="font-medium text-fg">next leg</span> (~minutes) — they
        shape it, they don’t interrupt the current one. Approvals remain the only execution gate.
      </p>
    </div>
  );
}

/* ---- one transcript row: operator message / engine-or-system row / approval card ---- */
function TranscriptRow({ entry }: { entry: TranscriptEntry }) {
  if (entry.kind === "chat" && entry.chat) return <ChatBubble msg={entry.chat} />;
  if (entry.kind === "approval" && entry.approval) return <ApprovalRow item={entry.approval} />;
  if (entry.kind === "event" && entry.event) return <EventLine ev={entry.event} />;
  return null;
}

// operator → right-aligned bubble (brand); engine / system (incl. steer-consumed acks) → left-aligned
function ChatBubble({ msg }: { msg: ChatMessage }) {
  const operator = msg.role === "operator";
  const ack = msg.kind === "steer-consumed";
  const who = operator ? "You" : msg.role === "engine" ? "Engine" : "System";
  return (
    <div className={cx("flex", operator ? "justify-end" : "justify-start")}>
      <div
        className={cx(
          "max-w-[82%] rounded-2xl px-3 py-2 text-sm",
          operator ? "bg-brand text-brand-fg" : "border border-line bg-card2 text-fg",
        )}
      >
        <div className={cx("mb-0.5 flex items-center gap-2 text-[10.5px]", operator ? "text-brand-fg/70" : "text-faint")}>
          <span className="font-medium uppercase tracking-wide">{who}</span>
          {ack && (
            <span className={cx("rounded-full px-1.5 py-px font-mono", operator ? "bg-brand-fg/15" : "bg-card text-muted")}>
              steer folded{msg.meta?.leg != null ? ` · leg ${msg.meta.leg}` : ""}
            </span>
          )}
          {!ack && msg.meta?.steer_kind && (
            <span className="rounded-full bg-card px-1.5 py-px font-mono text-muted">{msg.meta.steer_kind}</span>
          )}
          {msg.ts && <span className="ml-auto whitespace-nowrap">{relTime(msg.ts)}</span>}
        </div>
        <p className="whitespace-pre-wrap break-words leading-snug">{msg.text}</p>
      </div>
    </div>
  );
}

const EV_TONE: Record<string, string> = {
  ok: "text-emerald-400", warn: "text-amber-400", cyan: "text-cyan-400", muted: "text-muted",
};
function EvIcon({ kind, tone }: { kind: RunEvent["kind"]; tone?: RunEvent["tone"] }) {
  const toned = tone === "warn" ? "text-amber-400" : tone === "ok" ? "text-emerald-400" : "text-cyan-400";
  if (kind === "dispatch") return <ArrowRight size={11} className="mt-[3px] shrink-0 text-cyan-400" />;
  if (kind === "return") return <CornerDownLeft size={11} className={cx("mt-[3px] shrink-0", tone === "warn" ? "text-amber-400" : "text-emerald-400")} />;
  if (kind === "step") return <ListChecks size={11} className={cx("mt-[3px] shrink-0", toned)} />;
  if (kind === "result") return <CircleCheck size={11} className={cx("mt-[3px] shrink-0", tone === "warn" ? "text-amber-400" : "text-emerald-400")} />;
  if (kind === "error") return <CircleAlert size={11} className="mt-[3px] shrink-0 text-amber-400" />;
  if (kind === "system") return <Cpu size={11} className="mt-[3px] shrink-0 text-cyan-400" />;
  return <ChevronRight size={11} className="mt-[3px] shrink-0 text-muted" />;
}

// a run-stream event woven inline (left-aligned, compact mono) — the engine "speaking" in the feed
function EventLine({ ev }: { ev: RunEvent }) {
  const named = ev.kind === "dispatch" || ev.kind === "return" || ev.kind === "step";
  return (
    <div className="flex items-start gap-2 pl-1 font-mono text-[11px]">
      <EvIcon kind={ev.kind} tone={ev.tone} />
      <div className="min-w-0 flex-1 leading-snug">
        <span className={cx(EV_TONE[ev.tone ?? "muted"], (named || ev.kind === "tool") && "font-medium text-fg")}>
          {ev.text}
          {ev.kind === "return" && ev.tone !== "warn" ? " returned" : ""}
        </span>
        {ev.detail && <span className="text-muted"> · {ev.detail}</span>}
      </div>
    </div>
  );
}

// a pending approval rendered inline as a distinct card. Approve / Approve+Resume go ONLY through the
// existing control plumbing (doApprove / doResume) — the chat adds no new approval path.
function ApprovalRow({ item }: { item: PendingItem }) {
  const { busy, running, doApprove, doResume } = useControl();
  const toast = useToast();
  const approve = async () => {
    if (await doApprove([item.fingerprint])) toast("Approved — resume to run it");
  };
  const approveResume = async () => {
    if (await doApprove([item.fingerprint])) {
      if (await doResume()) toast("Approved + resumed");
    }
  };
  return (
    <div className="rounded-xl border border-amber-500/30 bg-amber-500/[0.06] p-3">
      <div className="mb-1.5 flex items-center gap-2">
        <ShieldQuestion size={14} className="shrink-0 text-amber-400" />
        <span className="text-xs font-semibold text-amber-300">Approval required</span>
        <span className="rounded bg-card2 px-1.5 py-0.5 font-mono text-[10px] text-muted">{item.tool_name || "tool"}</span>
        {item.deferred_at && <span className="ml-auto whitespace-nowrap text-[10.5px] text-muted">{relTime(item.deferred_at)}</span>}
      </div>
      <code className="block break-all font-mono text-[11.5px] text-fg">{item.command || item.summary || item.fingerprint}</code>
      <div className="mt-2.5 flex flex-wrap items-center gap-2">
        <button
          onClick={() => void approve()}
          disabled={busy}
          className={cx(
            "inline-flex h-8 items-center gap-1.5 rounded-lg border border-line bg-card px-3 text-xs font-medium transition hover:border-brand/40",
            busy && "cursor-not-allowed opacity-60",
          )}
        >
          <Check size={13} /> Approve
        </button>
        <button
          onClick={() => void approveResume()}
          disabled={busy || running}
          title={running ? "A run is already in progress" : "Approve this action, then resume the run so it executes"}
          className={cx(
            "inline-flex h-8 items-center gap-1.5 rounded-lg bg-brand px-3 text-xs font-medium text-brand-fg transition hover:brightness-110",
            (busy || running) && "cursor-not-allowed opacity-60",
          )}
        >
          {busy ? <Loader2 size={13} className="animate-spin" /> : <Play size={13} />} Approve + Resume
        </button>
      </div>
    </div>
  );
}

/* ---- composer: clone of SteerComposer (textarea + ⌘/Ctrl+Enter + kind selector + Send) ---- */
function Composer({ canSend }: { canSend: boolean }) {
  const { doChat } = useChat();
  const { busy } = useControl();
  const toast = useToast();
  const [text, setText] = useState("");
  const [kind, setKind] = useState("message");
  const [sending, setSending] = useState(false);

  const send = async () => {
    const t = text.trim();
    if (!t || sending || !canSend) return;
    setSending(true);
    const k = (kind === "message" ? "note" : kind) as SteerKind;
    const ok = await doChat(t, k);
    setSending(false);
    if (ok) {
      setText("");
      toast("Message sent — folds into the next leg of the run");
    }
  };

  return (
    <div className="flex flex-col gap-2 rounded-xl border border-line bg-card2/60 p-2.5">
      <textarea
        value={text}
        onChange={(e) => setText(e.target.value)}
        onKeyDown={(e) => {
          // ⌘/Ctrl+Enter sends (plain Enter keeps a newline for multi-line guidance)
          if ((e.metaKey || e.ctrlKey) && e.key === "Enter") { e.preventDefault(); void send(); }
        }}
        rows={2}
        placeholder='Message the engine — e.g. "focus on the admin API, it is the crown jewel" · "staging.acme.com is in scope"'
        className="w-full resize-y rounded-lg border border-line bg-card2 px-3 py-2 text-sm text-fg outline-none transition placeholder:text-faint focus:border-brand/40"
      />
      <div className="flex flex-wrap items-center gap-2">
        <Select value={kind} onChange={(e) => setKind(e.target.value)} wrapperClassName="min-w-[11rem]" aria-label="Message kind">
          {CHAT_KINDS.map((k) => (
            <option key={k.v} value={k.v}>{k.label}</option>
          ))}
        </Select>
        {!canSend && <span className="text-[11px] text-muted">launch a run to steer the engine</span>}
        <button
          onClick={() => void send()}
          disabled={sending || busy || !text.trim() || !canSend}
          className="ml-auto inline-flex h-9 items-center gap-1.5 rounded-lg bg-brand px-3 text-sm font-medium text-brand-fg transition hover:brightness-110 disabled:cursor-not-allowed disabled:opacity-60"
        >
          {sending ? <Loader2 size={14} className="animate-spin" /> : <Send size={14} />} Send
        </button>
      </div>
    </div>
  );
}
