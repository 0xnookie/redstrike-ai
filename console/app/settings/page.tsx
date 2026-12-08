"use client";

import { useEffect, useRef, useState } from "react";
import { useTheme } from "next-themes";
import { Sun, Moon, Monitor, Upload, RotateCcw, PlugZap, ArrowRight } from "lucide-react";
import Link from "next/link";
import { useConsole } from "@/lib/store";
import { cx } from "@/lib/format";
import { Card, PageHeader } from "@/components/ui/primitives";

export default function SettingsPage() {
  const { theme, setTheme } = useTheme();
  const { mode, clearData, loadFiles } = useConsole();
  const [mounted, setMounted] = useState(false);
  const fileRef = useRef<HTMLInputElement>(null);
  useEffect(() => setMounted(true), []);

  const themes = [
    { value: "light", label: "Light", icon: Sun },
    { value: "dark", label: "Dark", icon: Moon },
    { value: "system", label: "System", icon: Monitor },
  ];

  return (
    <>
      <PageHeader title="Settings" subtitle="Connections, appearance, data source and engagement rules." />

      <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
        {/* agent runtimes & control plane — now their own view */}
        <Link
          href="/connections"
          className="group flex items-center gap-3 rounded-2xl border border-line bg-card p-4 transition hover:border-brand/40 lg:col-span-2"
        >
          <span className="grid h-10 w-10 shrink-0 place-items-center rounded-xl bg-brand/10 text-brand">
            <PlugZap size={19} />
          </span>
          <div className="min-w-0 flex-1">
            <h2 className="text-sm font-semibold">Agent runtimes &amp; control plane</h2>
            <p className="mt-0.5 text-xs text-muted">
              Connect the opt-in control plane and give the launched agents an engine — Claude Code (live-safe), or the
              same engine pointed at an OpenRouter / DeepSeek model via an API key (Shape A: lab-only / unproven, gated on
              a data-egress consent). Codex, Gemini and Grok can be stored too. Now on the Connections view.
            </p>
          </div>
          <ArrowRight size={17} className="shrink-0 text-muted transition group-hover:translate-x-0.5 group-hover:text-fg" />
        </Link>

        {/* appearance */}
        <Card className="p-5">
          <h2 className="text-sm font-semibold">Appearance</h2>
          <p className="mb-3 text-xs text-muted">Choose the console theme. System follows your OS.</p>
          <div className="grid grid-cols-3 gap-2">
            {themes.map((t) => {
              const Icon = t.icon;
              const active = mounted && theme === t.value;
              return (
                <button
                  key={t.value}
                  onClick={() => setTheme(t.value)}
                  className={cx(
                    "flex flex-col items-center gap-2 rounded-xl border p-4 text-sm transition",
                    active ? "border-brand/60 bg-brand/10 text-brand" : "border-line text-muted hover:text-fg"
                  )}
                >
                  <Icon size={20} />
                  {t.label}
                </button>
              );
            })}
          </div>
        </Card>

        {/* data source */}
        <Card className="p-5">
          <h2 className="text-sm font-semibold">Data source</h2>
          <p className="mb-3 text-xs text-muted">
            The console reads the engagement JSON the Redstrike skills emit — usually via
            <code className="mx-1 rounded bg-card2 px-1 py-0.5 text-[11px]">python scripts/console.py</code>
            (serves every engagement under <code className="mx-1 rounded bg-card2 px-1 py-0.5 text-[11px]">engagements/</code>; switch from the Engagements page or ⌘K).
            You can also load files here for the active engagement: a
            <code className="mx-1 rounded bg-card2 px-1 py-0.5 text-[11px]">findings_consolidated.json</code>,
            <code className="mx-1 rounded bg-card2 px-1 py-0.5 text-[11px]">host_discovery.json</code>,
            <code className="mx-1 rounded bg-card2 px-1 py-0.5 text-[11px]">chains.json</code> or
            <code className="mx-1 rounded bg-card2 px-1 py-0.5 text-[11px]">scope.json</code>.
          </p>
          <div className="flex items-center gap-2">
            <span
              className="inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-medium"
              style={{
                color: mode === "empty" ? "#9ca3af" : "#22c55e",
                background: (mode === "empty" ? "#9ca3af" : "#22c55e") + "1f",
                border: `1px solid ${(mode === "empty" ? "#9ca3af" : "#22c55e") + "55"}`,
              }}
            >
              <span className="h-1.5 w-1.5 rounded-full" style={{ background: mode === "empty" ? "#9ca3af" : "#22c55e" }} />
              {mode === "empty" ? "No data loaded" : "Live engagement"}
            </span>
          </div>
          <div className="mt-3 flex items-center gap-2">
            <button onClick={() => fileRef.current?.click()} className="inline-flex h-9 items-center gap-1.5 rounded-lg bg-brand px-3 text-sm font-medium text-brand-fg transition hover:brightness-110">
              <Upload size={15} /> Load JSON
            </button>
            {mode === "live" && (
              <button onClick={clearData} className="inline-flex h-9 items-center gap-1.5 rounded-lg border border-line bg-card px-3 text-sm font-medium transition hover:border-brand/40">
                <RotateCcw size={15} /> Clear data
              </button>
            )}
            <input ref={fileRef} type="file" accept=".json,application/json" multiple className="hidden" onChange={(e) => e.target.files && loadFiles(e.target.files)} />
          </div>
          <p className="mt-3 text-xs text-muted">Files are parsed in the browser and never leave this machine.</p>
        </Card>

        {/* about */}
        <Card className="p-5 lg:col-span-2">
          <h2 className="text-sm font-semibold">About</h2>
          <p className="mt-2 text-sm text-muted">
            Redstrike Console is a frontend-only view over the engagement data model — the same
            findings, attack chains and scope the framework&apos;s skills produce. It computes CVSS 3.1
            base scores in-browser with the same formula as the engagement&apos;s authoritative scorer, and
            keeps composite kill-chains out of the severity counts. Engagement data is sensitive and
            git-ignored; keep it local and deliver through the agreed channel.
          </p>
        </Card>
      </div>
    </>
  );
}
