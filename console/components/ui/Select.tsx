"use client";

import { Children, isValidElement, useEffect, useMemo, useRef, useState } from "react";
import { Check, ChevronDown } from "lucide-react";
import { cx } from "@/lib/format";

/**
 * Select — a design-system dropdown that matches the rest of the console
 * (the EngagementSwitcher-style floating listbox) instead of the browser's
 * native option popup. API-compatible with the old native `<select>` wrapper:
 * same `value` + `onChange(e.target.value)` + `<option>` children, so existing
 * call sites need no change.
 *
 * `native` (or a childless Select) falls back to a real `<select>` for the one
 * consumer that drives the element imperatively (SubdomainMap's data-mm engine).
 */

type Opt = { value: string; label: React.ReactNode; disabled?: boolean };

export interface SelectProps extends React.SelectHTMLAttributes<HTMLSelectElement> {
  wrapperClassName?: string;
  /** Render a real <select> (for consumers that manipulate the DOM node directly). */
  native?: boolean;
}

function extractOptions(children: React.ReactNode): Opt[] {
  const out: Opt[] = [];
  Children.toArray(children).forEach((c) => {
    if (isValidElement(c) && c.type === "option") {
      const p = c.props as { value?: unknown; children?: React.ReactNode; disabled?: boolean };
      out.push({ value: String(p.value ?? ""), label: p.children ?? String(p.value ?? ""), disabled: !!p.disabled });
    }
  });
  return out;
}

export function Select({
  className, wrapperClassName, children, native, value, onChange, disabled, ...rest
}: SelectProps) {
  const opts = useMemo(() => extractOptions(children), [children]);
  const ref = useRef<HTMLDivElement>(null);
  const [open, setOpen] = useState(false);
  const [hi, setHi] = useState(0);

  const selectedIdx = Math.max(0, opts.findIndex((o) => String(o.value) === String(value ?? "")));
  const current = opts[selectedIdx];

  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => { if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false); };
    document.addEventListener("mousedown", onDown);
    return () => document.removeEventListener("mousedown", onDown);
  }, [open]);

  // NATIVE fallback: unchanged <select> for DOM-driven consumers / childless selects.
  if (native || opts.length === 0) {
    return (
      <div className={cx("relative inline-flex", wrapperClassName)}>
        <select
          className={cx(
            "h-9 w-full cursor-pointer appearance-none rounded-full border border-line bg-card2 pl-3 pr-8 text-sm text-fg outline-none transition focus:border-fg/40",
            className,
          )}
          value={value} onChange={onChange} disabled={disabled} {...rest}
        >
          {children}
        </select>
        <ChevronDown size={14} className="pointer-events-none absolute right-3 top-1/2 -translate-y-1/2 text-muted" />
      </div>
    );
  }

  const ariaLabel = (rest as Record<string, unknown>)["aria-label"] as string | undefined;
  const id = (rest as Record<string, unknown>).id as string | undefined;

  const commit = (v: string) => {
    setOpen(false);
    if (String(v) !== String(value ?? "")) {
      onChange?.({ target: { value: v } } as unknown as React.ChangeEvent<HTMLSelectElement>);
    }
  };

  const move = (delta: number) => {
    setHi((h) => {
      let n = h;
      for (let i = 0; i < opts.length; i++) {
        n = (n + delta + opts.length) % opts.length;
        if (!opts[n].disabled) break;
      }
      return n;
    });
  };

  const onKeyDown = (e: React.KeyboardEvent) => {
    if (!open) {
      if (e.key === "ArrowDown" || e.key === "ArrowUp" || e.key === "Enter" || e.key === " ") {
        e.preventDefault(); setHi(selectedIdx); setOpen(true);
      }
      return;
    }
    if (e.key === "Escape") { e.preventDefault(); setOpen(false); }
    else if (e.key === "ArrowDown") { e.preventDefault(); move(1); }
    else if (e.key === "ArrowUp") { e.preventDefault(); move(-1); }
    else if (e.key === "Home") { e.preventDefault(); setHi(0); }
    else if (e.key === "End") { e.preventDefault(); setHi(opts.length - 1); }
    else if (e.key === "Enter" || e.key === " ") { e.preventDefault(); const o = opts[hi]; if (o && !o.disabled) commit(o.value); }
  };

  return (
    <div ref={ref} className={cx("relative inline-flex", wrapperClassName)}>
      <button
        type="button" id={id} aria-label={ariaLabel} aria-haspopup="listbox" aria-expanded={open}
        disabled={disabled} onClick={() => !disabled && setOpen((o) => !o)} onKeyDown={onKeyDown}
        className={cx(
          "flex h-9 w-full cursor-pointer items-center justify-between gap-2 rounded-full border border-line bg-card2 pl-3 pr-3 text-sm text-fg outline-none transition focus:border-fg/40 disabled:cursor-not-allowed disabled:opacity-50",
          className,
        )}
      >
        <span className="truncate">{current?.label}</span>
        <ChevronDown size={14} className={cx("shrink-0 text-muted transition", open && "rotate-180")} />
      </button>

      {open && (
        <div
          role="listbox" aria-label={ariaLabel}
          className="absolute left-0 top-full z-50 mt-1.5 min-w-full overflow-hidden rounded-xl border border-line bg-card shadow-lg"
        >
          <div className="scroll-thin max-h-72 overflow-y-auto p-1">
            {opts.map((o, i) => {
              const active = String(o.value) === String(value ?? "");
              const hl = i === hi;
              return (
                <button
                  key={`${o.value}-${i}`} type="button" role="option" aria-selected={active}
                  disabled={o.disabled} onClick={() => !o.disabled && commit(o.value)}
                  onMouseEnter={() => setHi(i)}
                  className={cx(
                    "flex w-full items-center gap-2 whitespace-nowrap rounded-lg px-2 py-1.5 text-left text-sm transition",
                    active ? "bg-brand/10 text-brand" : hl ? "bg-card2 text-fg" : "text-fg",
                    o.disabled && "cursor-not-allowed opacity-40",
                  )}
                >
                  <span className="min-w-0 flex-1 truncate">{o.label}</span>
                  {active && <Check size={14} className="shrink-0 text-brand" />}
                </button>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}
