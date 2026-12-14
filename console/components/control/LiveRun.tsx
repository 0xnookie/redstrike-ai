"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { Radio, Rocket, Square, Loader2, Compass, Send, Cpu, ShieldCheck, FlaskConical } from "lucide-react";
import { useControl } from "./ControlProvider";
import { ApprovalsPanel } from "./ApprovalsPanel";
import { ChatPanel } from "./ChatPanel";
import { RunStream } from "./RunStream";
import { Card, Select } from "@/components/ui/primitives";
import { useToast } from "@/components/ui/Toast";
import { cx } from "@/lib/format";
import type { SteerKind } from "@/lib/control";

/**
 * Live-run steering for a single engagement, shown inside the engagement detail.
 * Keeps the control plane's active engagement in sync with the one on screen, then
 * surfaces run status + the approvals queue + the raw run log. Degrades to a hint
 * when the control plane is offline or the engagement isn't one it can run.
 */
export function LiveRun({ engagementId, onLaunch }: { engagementId: string; onLaunch: () => void }) {
  const { conn, engagements, activeId, setActiveId, running, busy, pending, doStop } = useControl();
  const known = engagements.includes(engagementId);

  useEffect(() => {
    if (known && engagementId && engagementId !== activeId) setActiveId(engagementId);
  }, [known, engagementId, activeId, setActiveId]);

  if (conn !== "ready") {
    return (
      <p className="rounded-lg border border-dashed border-line bg-card2 px-3 py-2.5 text-xs text-muted">
        Connect the control plane in{" "}
        <Link href="/settings" className="text-fg underline-offset-2 hover:underline">
          Settings → Agent runtimes
        </Link>{" "}
        to launch and steer runs from here.
      </p>
    );
  }

  if (!known) {
    return (
      <p className="rounded-lg border border-dashed border-line bg-card2 px-3 py-2.5 text-xs text-muted">
        This engagement isn’t on the connected control plane, so it can’t be run from here. Scaffold it with
        “New engagement”, or load its data for a read-only view.
      </p>
    );
  }

  return (
    <div className="space-y-3">
      <EngineBadge />
      <div className="flex items-center gap-2">
        {running ? (
          <>
            <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-400">
              <Radio size={12} className="animate-pulse" /> Run in progress
            </span>
            <button
              onClick={() => void doStop()}
              disabled={busy}
              className="ml-auto inline-flex h-8 items-center gap-1.5 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 text-xs font-medium text-rose-400 transition hover:bg-rose-500/20 disabled:opacity-60"
            >
              {busy ? <Loader2 size={13} className="animate-spin" /> : <Square size={12} />} Stop
            </button>
          </>
        ) : (
          <>
            <span className="text-xs text-muted">Idle — no run in progress.</span>
            <button
              onClick={onLaunch}
              className="ml-auto inline-flex h-8 items-center gap-1.5 rounded-lg bg-brand px-3 text-xs font-medium text-brand-fg transition hover:brightness-110"
            >
              <Rocket size={13} /> Launch run
            </button>
          </>
        )}
      </div>

      {(running || pending.length > 0) && <ApprovalsPanel />}
      {/* The unified chat panel supersedes the bare steer composer — a chat message IS a steer, and it
          weaves the engine's own run-stream + pending approvals into one honest, leg-granular transcript.
          It renders whether or not a run is live (the transcript still shows; the composer gates sending). */}
      <ChatPanel />
      <RunStream />
    </div>
  );
}

/**
 * Which engine the launched runs will use, with an honest safety badge: Claude is live-safe (the
 * trust anchor), while a Shape-A third-party model (OpenRouter / DeepSeek pointed at via
 * ANTHROPIC_BASE_URL) is lab-only / unproven. Derived purely from the /api/auth snapshot's
 * engine_target + that provider's third_party flag — renders nothing until the snapshot loads, so
 * the default view is unchanged when no third-party provider is active.
 */
function EngineBadge() {
  const { auth } = useControl();
  if (!auth) return null;
  const target = auth.engine_target ?? "claude";
  const p = auth.providers?.[target];
  const thirdParty = !!p?.third_party;
  const name = p?.label ?? target;
  const model = p?.model;
  return (
    <div className="flex flex-wrap items-center gap-2 rounded-lg border border-line bg-card2/60 px-3 py-2 text-[11px]">
      <span className="inline-flex items-center gap-1.5 text-muted">
        <Cpu size={12} /> engine
      </span>
      <code className="text-fg">
        {name}
        {model ? ` · ${model}` : ""}
      </code>
      <span
        className={cx(
          "ml-auto inline-flex items-center gap-1 rounded-full px-2 py-0.5 font-medium",
          thirdParty
            ? "border border-amber-500/30 bg-amber-500/10 text-amber-400"
            : "border border-emerald-500/30 bg-emerald-500/10 text-emerald-400",
        )}
      >
        {thirdParty ? (
          <>
            <FlaskConical size={11} /> lab-only (unproven)
          </>
        ) : (
          <>
            <ShieldCheck size={11} /> live-safe (Claude)
          </>
        )}
      </span>
    </div>
  );
}

/**
 * Free-text mid-run STEERING composer. Sends an operator directive to the running engagement's steering
 * inbox (through the control plane's bearer-gated /api/.../steer route → `redstrike steer`); the
 * autonomous loop folds it at its NEXT leg boundary — no stop/relaunch. It is ORDER + context ONLY
 * (fed to the strategist re-rank): it can never skip a class, lower the recall floor, or pre-approve a
 * gated exploit — approvals stay the sole gate (the runloop enforces that invariant).
 */
const STEER_KINDS: { v: SteerKind; label: string }[] = [
  { v: "focus", label: "Focus (hunt sooner/deeper)" },
  { v: "deprioritize", label: "Deprioritize (sample later)" },
  { v: "note", label: "Note (context)" },
  { v: "scope-fact", label: "Scope fact" },
  { v: "enablement", label: "Enablement (capability)" },
];

function SteerComposer() {
  const { doSteer, busy } = useControl();
  const toast = useToast();
  const [text, setText] = useState("");
  const [kind, setKind] = useState<SteerKind>("focus");
  const [sending, setSending] = useState(false);

  const send = async () => {
    const t = text.trim();
    if (!t || sending) return;
    setSending(true);
    const ok = await doSteer({ text: t, kind });
    setSending(false);
    if (ok) {
      setText("");
      toast("Steer sent — folds into the next leg of the run");
    }
  };

  return (
    <Card className="flex flex-col">
      <div className="flex items-center gap-2 border-b border-line px-4 py-2.5">
        <Compass size={15} className="text-brand" />
        <h2 className="text-sm font-semibold">Steer the run</h2>
        <span className="text-[11px] text-muted">folds into the next leg — no stop/relaunch</span>
      </div>
      <div className="flex flex-col gap-2 p-3">
        <textarea
          value={text}
          onChange={(e) => setText(e.target.value)}
          onKeyDown={(e) => {
            // ⌘/Ctrl+Enter sends (newline stays the plain Enter behavior for multi-line guidance)
            if ((e.metaKey || e.ctrlKey) && e.key === "Enter") { e.preventDefault(); void send(); }
          }}
          rows={2}
          placeholder='e.g. "focus on the admin API — it is the crown jewel" · "add host staging.acme.com"'
          className="w-full resize-y rounded-lg border border-line bg-card2 px-3 py-2 text-sm text-fg outline-none transition placeholder:text-faint focus:border-brand/40"
        />
        <div className="flex flex-wrap items-center gap-2">
          <Select value={kind} onChange={(e) => setKind(e.target.value as SteerKind)} wrapperClassName="min-w-[14rem]">
            {STEER_KINDS.map((k) => (
              <option key={k.v} value={k.v}>{k.label}</option>
            ))}
          </Select>
          <span className="hidden text-[11px] text-muted sm:inline">ORDER + context only — never skips a class or approves an exploit</span>
          <button
            onClick={() => void send()}
            disabled={sending || busy || !text.trim()}
            className="ml-auto inline-flex h-9 items-center gap-1.5 rounded-lg bg-brand px-3 text-sm font-medium text-brand-fg transition hover:brightness-110 disabled:cursor-not-allowed disabled:opacity-60"
          >
            {sending ? <Loader2 size={14} className="animate-spin" /> : <Send size={14} />} Send steer
          </button>
        </div>
      </div>
    </Card>
  );
}
