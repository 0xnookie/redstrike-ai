"use client";

import Link from "next/link";
import { Rocket } from "lucide-react";
import { useControl } from "@/components/control/ControlProvider";
import { ChatPanel } from "@/components/control/ChatPanel";
import { ViewHead, LivePill } from "@/components/ui/primitives";

/**
 * /chat — a full-height operator↔engine chat over the ACTIVE engagement. The transcript, composer and
 * offline/gating hints all live in <ChatPanel/> (shared with the engagement detail's LiveRun), so this
 * route is just a header + the panel. A chat message is a governed steer folded into the engine's next
 * leg — never an interrupt, never a new authority (approvals stay the sole execution gate).
 */
export default function ChatPage() {
  const { conn, activeId, engagements, running } = useControl();
  const known = engagements.includes(activeId);
  const offline = conn !== "ready";
  const sub = offline
    ? "Control plane not connected"
    : !activeId
    ? "No engagement selected"
    : !known
    ? "Not on this control plane"
    : `${activeId}${running ? " · run live" : " · idle"}`;

  return (
    <div className="flex min-h-[calc(100vh-10rem)] flex-col">
      <ViewHead
        crumb="redstrike / chat"
        title="Engine chat"
        live={running}
        sub={sub}
        actions={
          running ? (
            <LivePill label="run live" />
          ) : (
            <Link
              href="/engagements"
              className="inline-flex h-10 items-center gap-2 rounded-full border border-line px-4 text-sm font-medium text-fg transition hover:border-fg/30"
            >
              <Rocket size={15} /> Launch a run
            </Link>
          )
        }
      />
      <ChatPanel />
    </div>
  );
}
