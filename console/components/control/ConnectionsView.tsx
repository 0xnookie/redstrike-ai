"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import {
  KeyRound, PlugZap, Unplug, Loader2, CheckCircle2, LogIn, ExternalLink, X,
  ShieldCheck, Terminal, AlertTriangle, FlaskConical, Globe,
} from "lucide-react";
import { useControl } from "./ControlProvider";
import type { ProviderAuth, SetAuthBody, LoginStatus } from "@/lib/control";
import { getProviderModels } from "@/lib/control";
import { Select } from "@/components/ui/primitives";
import { cx } from "@/lib/format";
import { hexA } from "@/lib/theme";

/* ============================================================================
   Per-provider presentation — vendor, logo mono + tint, and a one-line blurb.
   The backend (`console_control.py` -> /api/auth) is the source of truth for
   which providers exist and whether each is a LIVE engine; this map only adds
   the visual identity. An unknown id falls back to a neutral card so a provider
   added server-side still renders.
   ========================================================================== */
interface ProviderMeta { vendor: string; mono: string; tint: string; blurb: string; }
const PROVIDER_META: Record<string, ProviderMeta> = {
  claude: {
    vendor: "Anthropic", mono: "CC", tint: "#d97757",
    blurb: "Agentic coding tool that lives in the terminal and drives the whole engagement. The live engine today.",
  },
  codex: {
    vendor: "OpenAI", mono: "CX", tint: "#10a37f",
    blurb: "Lightweight coding agent from OpenAI. Store a key now; it becomes a live engine once wired in.",
  },
  gemini: {
    vendor: "Google", mono: "G", tint: "#4285f4",
    blurb: "Google's open-source agent that brings Gemini models into the terminal. Stored for lab use.",
  },
  grok: {
    vendor: "xAI", mono: "Gk", tint: "#14b8a6",
    blurb: "xAI's Grok models, including the agentic grok-code-fast-1 coding model. Stored for lab use.",
  },
  openrouter: {
    vendor: "Model gateway", mono: "OR", tint: "#7c6cf0",
    blurb: "Routes the SAME Claude Code engine to OpenRouter models via an API key (Shape A). Lab-only · unproven — sends the engagement context to the gateway.",
  },
  deepseek: {
    vendor: "DeepSeek", mono: "DS", tint: "#4d6bfe",
    blurb: "Points the same engine at DeepSeek's Anthropic-compatible endpoint via an API key. Lab-only · unproven — sends the engagement context to DeepSeek.",
  },
  opencode: {
    vendor: "opencode", mono: "OC", tint: "#f59e0b",
    blurb: "Open-source terminal agent driven by Redstrike's second live-safe engine. Connect to activate opencode, then pick any model from its catalog (bundled free models need no key).",
  },
  ollama: {
    vendor: "Local models", mono: "OL", tint: "#10b981",
    blurb: "Local Ollama over loopback (http://127.0.0.1:11434). Runs through the gated opencode engine; loopback-only by default, no cloud egress.",
  },
  vllm: {
    vendor: "Local models", mono: "VL", tint: "#22c55e",
    blurb: "Local vLLM OpenAI-compatible server over loopback (http://127.0.0.1:8000/v1). Runs through the gated opencode engine; loopback-only by default.",
  },
};
function metaFor(id: string, label: string): ProviderMeta {
  return PROVIDER_META[id] ?? {
    vendor: label, mono: label.slice(0, 2).toUpperCase(), tint: "#8a8f98",
    blurb: "External coding-agent runtime.",
  };
}

/* ---- real brand marks (single-path, 24×24; rendered in the provider's tint) --------------
   Claude · OpenAI · Google Gemini · OpenRouter · DeepSeek are the official simple-icons glyphs; Grok is xAI's mark.
   Keyed by the backend provider id (so `codex` shows the OpenAI logo, `grok` the xAI one). */
interface BrandLogo { path: string; fillRule?: "evenodd" | "nonzero"; }
const BRAND_LOGO: Record<string, BrandLogo> = {
  claude: {
    path: "m4.7144 15.9555 4.7174-2.6471.079-.2307-.079-.1275h-.2307l-.7893-.0486-2.6956-.0729-2.3375-.0971-2.2646-.1214-.5707-.1215-.5343-.7042.0546-.3522.4797-.3218.686.0608 1.5179.1032 2.2767.1578 1.6514.0972 2.4468.255h.3886l.0546-.1579-.1336-.0971-.1032-.0972L6.973 9.8356l-2.55-1.6879-1.3356-.9714-.7225-.4918-.3643-.4614-.1578-1.0078.6557-.7225.8803.0607.2246.0607.8925.686 1.9064 1.4754 2.4893 1.8336.3643.3035.1457-.1032.0182-.0728-.164-.2733-1.3539-2.4467-1.445-2.4893-.6435-1.032-.17-.6194c-.0607-.255-.1032-.4674-.1032-.7285L6.287.1335 6.6997 0l.9957.1336.419.3642.6192 1.4147 1.0018 2.2282 1.5543 3.0296.4553.8985.2429.8318.091.255h.1579v-.1457l.1275-1.706.2368-2.0947.2307-2.6957.0789-.7589.3764-.9107.7468-.4918.5828.2793.4797.686-.0668.4433-.2853 1.8517-.5586 2.9021-.3643 1.9429h.2125l.2429-.2429.9835-1.3053 1.6514-2.0643.7286-.8196.85-.9046.5464-.4311h1.0321l.759 1.1293-.34 1.1657-1.0625 1.3478-.8804 1.1414-1.2628 1.7-.7893 1.36.0729.1093.1882-.0183 2.8535-.607 1.5421-.2794 1.8396-.3157.8318.3886.091.3946-.3278.8075-1.967.4857-2.3072.4614-3.4364.8136-.0425.0304.0486.0607 1.5482.1457.6618.0364h1.621l3.0175.2247.7892.522.4736.6376-.079.4857-1.2142.6193-1.6393-.3886-3.825-.9107-1.3113-.3279h-.1822v.1093l1.0929 1.0686 2.0035 1.8092 2.5075 2.3314.1275.5768-.3218.4554-.34-.0486-2.2039-1.6575-.85-.7468-1.9246-1.621h-.1275v.17l.4432.6496 2.3436 3.5214.1214 1.0807-.17.3521-.6071.2125-.6679-.1214-1.3721-1.9246L14.38 17.959l-1.1414-1.9428-.1397.079-.674 7.2552-.3156.3703-.7286.2793-.6071-.4614-.3218-.7468.3218-1.4753.3886-1.9246.3157-1.53.2853-1.9004.17-.6314-.0121-.0425-.1397.0182-1.4328 1.9672-2.1796 2.9446-1.7243 1.8456-.4128.164-.7164-.3704.0667-.6618.4008-.5889 2.386-3.0357 1.4389-1.882.929-1.0868-.0062-.1579h-.0546l-6.3385 4.1164-1.1293.1457-.4857-.4554.0608-.7467.2307-.2429 1.9064-1.3114Z",
  },
  codex: {
    path: "M22.2819 9.8211a5.9847 5.9847 0 0 0-.5157-4.9108 6.0462 6.0462 0 0 0-6.5098-2.9A6.0651 6.0651 0 0 0 4.9807 4.1818a5.9847 5.9847 0 0 0-3.9977 2.9 6.0462 6.0462 0 0 0 .7427 7.0966 5.98 5.98 0 0 0 .511 4.9107 6.051 6.051 0 0 0 6.5146 2.9001A5.9847 5.9847 0 0 0 13.2599 24a6.0557 6.0557 0 0 0 5.7718-4.2058 5.9894 5.9894 0 0 0 3.9977-2.9001 6.0557 6.0557 0 0 0-.7475-7.0729zm-9.022 12.6081a4.4755 4.4755 0 0 1-2.8764-1.0408l.1419-.0804 4.7783-2.7582a.7948.7948 0 0 0 .3927-.6813v-6.7369l2.02 1.1686a.071.071 0 0 1 .038.052v5.5826a4.504 4.504 0 0 1-4.4945 4.4944zm-9.6607-4.1254a4.4708 4.4708 0 0 1-.5346-3.0137l.142.0852 4.783 2.7582a.7712.7712 0 0 0 .7806 0l5.8428-3.3685v2.3324a.0804.0804 0 0 1-.0332.0615L9.74 19.9502a4.4992 4.4992 0 0 1-6.1408-1.6464zM2.3408 7.8956a4.485 4.485 0 0 1 2.3655-1.9728V11.6a.7664.7664 0 0 0 .3879.6765l5.8144 3.3543-2.0201 1.1685a.0757.0757 0 0 1-.071 0l-4.8303-2.7865A4.504 4.504 0 0 1 2.3408 7.872zm16.5963 3.8558L13.1038 8.364 15.1192 7.2a.0757.0757 0 0 1 .071 0l4.8303 2.7913a4.4944 4.4944 0 0 1-.6765 8.1042v-5.6772a.79.79 0 0 0-.407-.667zm2.0107-3.0231l-.142-.0852-4.7735-2.7818a.7759.7759 0 0 0-.7854 0L9.409 9.2297V6.8974a.0662.0662 0 0 1 .0284-.0615l4.8303-2.7866a4.4992 4.4992 0 0 1 6.6802 4.66zM8.3065 12.863l-2.02-1.1638a.0804.0804 0 0 1-.038-.0567V6.0742a4.4992 4.4992 0 0 1 7.3757-3.4537l-.142.0805L8.704 5.459a.7948.7948 0 0 0-.3927.6813zm1.0976-2.3654l2.602-1.4998 2.6069 1.4998v2.9994l-2.5974 1.4997-2.6067-1.4997Z",
  },
  gemini: {
    path: "M11.04 19.32Q12 21.51 12 24q0-2.49.93-4.68.96-2.19 2.58-3.81t3.81-2.55Q21.51 12 24 12q-2.49 0-4.68-.93a12.3 12.3 0 0 1-3.81-2.58 12.3 12.3 0 0 1-2.58-3.81Q12 2.49 12 0q0 2.49-.96 4.68-.93 2.19-2.55 3.81a12.3 12.3 0 0 1-3.81 2.58Q2.49 12 0 12q2.49 0 4.68.96 2.19.93 3.81 2.55t2.55 3.81",
  },
  grok: {
    fillRule: "evenodd",
    path: "M9.27 15.29l7.978-5.897c.391-.29.95-.177 1.137.272.98 2.369.542 5.215-1.41 7.169-1.951 1.954-4.667 2.382-7.149 1.406l-2.711 1.257c3.889 2.661 8.611 2.003 11.562-.953 2.341-2.344 3.066-5.539 2.388-8.42l.006.007c-.983-4.232.242-5.924 2.75-9.383.06-.082.12-.164.179-.248l-3.301 3.305v-.01L9.267 15.292M7.623 16.723c-2.792-2.67-2.31-6.801.071-9.184 1.761-1.763 4.647-2.483 7.166-1.425l2.705-1.25a7.808 7.808 0 00-1.829-1A8.975 8.975 0 005.984 5.83c-2.533 2.536-3.33 6.436-1.962 9.764 1.022 2.487-.653 4.246-2.34 6.022-.599.63-1.199 1.259-1.682 1.925l7.62-6.815",
  },
  openrouter: {
    path: "M16.778 1.844v1.919q-.569-.026-1.138-.032-.708-.008-1.415.037c-1.93.126-4.023.728-6.149 2.237-2.911 2.066-2.731 1.95-4.14 2.75-.396.223-1.342.574-2.185.798-.841.225-1.753.333-1.751.333v4.229s.768.108 1.61.333c.842.224 1.789.575 2.185.799 1.41.798 1.228.683 4.14 2.75 2.126 1.509 4.22 2.11 6.148 2.236.88.058 1.716.041 2.555.005v1.918l7.222-4.168-7.222-4.17v2.176c-.86.038-1.611.065-2.278.021-1.364-.09-2.417-.357-3.979-1.465-2.244-1.593-2.866-2.027-3.68-2.508.889-.518 1.449-.906 3.822-2.59 1.56-1.109 2.614-1.377 3.978-1.466.667-.044 1.418-.017 2.278.02v2.176L24 6.014Z",
  },
  deepseek: {
    path: "M23.748 4.651c-.254-.124-.364.113-.512.233-.051.04-.094.09-.137.137-.372.397-.806.657-1.373.626-.829-.046-1.537.214-2.163.848-.133-.782-.575-1.248-1.247-1.548-.352-.155-.708-.311-.955-.65-.172-.24-.219-.509-.305-.774-.055-.16-.11-.323-.293-.35-.2-.031-.278.136-.356.276-.313.572-.434 1.202-.422 1.84.027 1.436.633 2.58 1.838 3.393.137.094.172.187.129.323-.082.28-.18.553-.266.833-.055.179-.137.218-.328.14a5.5 5.5 0 0 1-1.737-1.179c-.857-.828-1.631-1.743-2.597-2.46a12 12 0 0 0-.689-.47c-.985-.957.13-1.743.387-1.836.27-.098.094-.433-.778-.428-.872.003-1.67.295-2.687.685a3 3 0 0 1-.465.136 9.6 9.6 0 0 0-2.883-.101c-1.885.21-3.39 1.1-4.497 2.622C.082 8.776-.231 10.854.152 13.02c.403 2.284 1.568 4.175 3.36 5.653 1.857 1.533 3.997 2.284 6.438 2.14 1.482-.085 3.132-.284 4.994-1.86.47.234.962.328 1.78.398.629.058 1.235-.031 1.705-.129.735-.155.684-.836.418-.961-2.155-1.004-1.682-.595-2.112-.926 1.095-1.295 2.768-3.598 3.284-6.733.05-.346.115-.834.108-1.114-.004-.171.035-.238.23-.257a4.2 4.2 0 0 0 1.545-.475c1.397-.763 1.96-2.016 2.093-3.517.02-.23-.004-.467-.247-.588M11.58 18.168c-2.088-1.642-3.101-2.183-3.52-2.16-.39.024-.32.472-.234.763.09.288.207.487.371.74.114.167.192.416-.113.603-.673.416-1.842-.14-1.897-.168-1.361-.801-2.5-1.86-3.301-3.306-.775-1.393-1.225-2.888-1.299-4.482-.02-.385.094-.522.477-.592a4.7 4.7 0 0 1 1.53-.038c2.131.311 3.946 1.264 5.467 2.774.868.86 1.525 1.887 2.202 2.89.72 1.066 1.494 2.082 2.48 2.915.348.291.626.513.892.677-.802.09-2.14.109-3.055-.615zm1.001-6.44a.306.306 0 0 1 .415-.287.3.3 0 0 1 .113.074.3.3 0 0 1 .086.214c0 .17-.136.307-.308.307a.303.303 0 0 1-.306-.307m3.11 1.596c-.2.081-.4.151-.591.16a1.25 1.25 0 0 1-.798-.254c-.274-.23-.47-.358-.551-.758a1.7 1.7 0 0 1 .015-.588c.07-.327-.007-.537-.238-.727-.188-.156-.426-.199-.689-.199a.6.6 0 0 1-.254-.078.253.253 0 0 1-.114-.358 1 1 0 0 1 .192-.21c.356-.202.767-.136 1.146.016.352.144.618.408 1.001.782.392.451.462.576.685.915.176.264.336.536.446.848.066.194-.02.353-.25.45",
  },
};

/* The tinted logo tile — real brand mark when we have one, 2-char fallback otherwise. */
function ProviderLogo({ id, meta }: { id: string; meta: ProviderMeta }) {
  const brand = BRAND_LOGO[id];
  return (
    <span
      aria-hidden
      className="grid h-11 w-11 shrink-0 place-items-center rounded-[13px]"
      style={{ color: meta.tint, background: hexA(meta.tint, "1f"), border: `1px solid ${hexA(meta.tint, "55")}` }}
    >
      {brand ? (
        <svg viewBox="0 0 24 24" width="23" height="23" fill="currentColor" fillRule={brand.fillRule ?? "nonzero"} aria-hidden>
          <path d={brand.path} />
        </svg>
      ) : (
        <span className="font-mono text-[13px] font-semibold">{meta.mono}</span>
      )}
    </span>
  );
}

const METHOD_LABEL: Record<string, string> = {
  oauth_token: "OAuth token",
  api_key: "API key",
  login: "browser login",
  engine: "engine",
};
const METHOD_ICON: Record<string, typeof KeyRound> = {
  oauth_token: ShieldCheck,
  api_key: KeyRound,
  login: Terminal,
  engine: PlugZap,
};
const CUSTOM = "__custom__";

/* Public gateway ROOT URLs for the Shape-A third-party providers (non-secret; Claude Code appends
   /v1/messages). Used as a read-only fallback so the card can show the endpoint even before the
   snapshot reports `base_url`. Must match the locked provider data table. */
const GATEWAY_BASE_URL: Record<string, string> = {
  openrouter: "https://openrouter.ai/api",
  deepseek: "https://api.deepseek.com/anthropic",
};

function firstUrl(s: string | undefined): string | null {
  const m = s?.match(/https?:\/\/[^\s"']+/);
  return m ? m[0] : null;
}

/* ---- model dropdown (shown once connected) ----
   For a catalog-backed provider (OpenRouter) the options come from the live catalog the plane
   fetches server-side (GET /api/auth/<id>/models); it degrades to the provider's seed list on any
   error, and the Custom… escape hatch always stays. Non-catalog providers behave exactly as before. */
function ModelSelect({ id, p }: { id: string; p: ProviderAuth }) {
  const { setModel, token } = useControl();
  const [catalog, setCatalog] = useState<string[] | null>(null);

  useEffect(() => {
    const backed = id === "openrouter" || !!p.catalog_url || !!p.catalog || !!p.authless;
    if (!backed || !token) return;
    let alive = true;
    void (async () => {
      try {
        const m = await getProviderModels(token, id);
        if (alive && m.length) setCatalog(m);
      } catch {
        /* degrade to the seed list */
      }
    })();
    return () => {
      alive = false;
    };
  }, [id, p.catalog_url, p.catalog, p.authless, token]);

  const options = catalog ?? p.models;
  const current = p.model ?? "";
  const known = current && options.includes(current);
  const [sel, setSel] = useState(known ? current : current ? CUSTOM : (options[0] ?? CUSTOM));
  const [custom, setCustom] = useState(known ? "" : current);

  const apply = (v: string) => {
    if (v.trim()) void setModel(id, v.trim());
  };

  // keep the selected value present as an option even if the just-loaded catalog omits it
  const shown = sel && sel !== CUSTOM && !options.includes(sel) ? [sel, ...options] : options;

  return (
    <div className="flex flex-wrap items-center gap-2">
      <span className="text-[11px] text-muted">model</span>
      <Select
        value={sel}
        onChange={(e) => {
          const v = e.target.value;
          setSel(v);
          if (v !== CUSTOM) apply(v);
        }}
        className="h-8 bg-card pr-7 text-xs"
      >
        {shown.map((m) => (
          <option key={m} value={m}>
            {m}
          </option>
        ))}
        <option value={CUSTOM}>Custom…</option>
      </Select>
      {sel === CUSTOM && (
        <input
          value={custom}
          onChange={(e) => setCustom(e.target.value)}
          onKeyDown={(e) => e.key === "Enter" && apply(custom)}
          onBlur={() => apply(custom)}
          placeholder="model id"
          className="h-8 w-44 rounded-lg border border-line bg-card px-2 text-xs outline-none placeholder:text-muted focus:border-brand/50"
        />
      )}
    </div>
  );
}

/* ---- browser-login flow (click connect) ---- */
function LoginFlow({ id, onDone }: { id: string; onDone: () => void }) {
  const { startLogin, pollLogin, submitLoginCode } = useControl();
  const [st, setSt] = useState<LoginStatus | null>(null);
  const [code, setCode] = useState("");
  const [sending, setSending] = useState(false);
  const [sent, setSent] = useState(false);
  const [stopped, setStopped] = useState(false); // login ended without connecting (do NOT auto-respawn)
  const onDoneRef = useRef(onDone);
  onDoneRef.current = onDone;
  const timer = useRef<ReturnType<typeof setInterval> | null>(null);
  const aliveRef = useRef(true);

  const clear = () => {
    if (timer.current) {
      clearInterval(timer.current);
      timer.current = null;
    }
  };

  // Start (or restart) the login ONCE — never from an effect that re-runs on every parent
  // render. A login that ends without connecting sets `stopped` and waits for an explicit
  // retry, so a failed/expired code can't spin up an endless chain of fresh logins.
  const begin = useCallback(() => {
    setStopped(false);
    setSent(false);
    setCode("");
    setSt(null);
    void (async () => {
      const s = await startLogin(id);
      if (aliveRef.current) setSt(s);
    })();
    clear();
    timer.current = setInterval(async () => {
      const s = await pollLogin(id);
      if (!aliveRef.current) return;
      if (s) setSt(s);
      if (s && s.connected) {
        clear();
        onDoneRef.current();
      } else if (s && !s.running) {
        clear();
        setStopped(true);
      }
    }, 2000);
  }, [id, startLogin, pollLogin]);

  useEffect(() => {
    aliveRef.current = true;
    begin();
    return () => {
      aliveRef.current = false;
      clear();
    };
  }, [begin]);

  // Prefer the backend's clean extracted URL; fall back to scraping the output.
  const url = st?.url ?? firstUrl(st?.output);
  const failed = st && st.ok === false;

  const send = async () => {
    if (!code.trim()) return;
    setSending(true);
    const ok = await submitLoginCode(id, code.trim());
    setSending(false);
    if (ok) {
      setCode("");
      setSent(true);
    }
  };

  return (
    <div className="mt-3 rounded-lg border border-line bg-card2/60 p-3 text-xs">
      {stopped ? (
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="text-amber-400">The login ended before completing.</span>
          <button
            onClick={begin}
            className="inline-flex h-7 items-center gap-1.5 rounded-lg border border-brand/40 bg-brand/10 px-2.5 text-xs font-medium text-fg transition hover:brightness-110"
          >
            <LogIn size={12} /> Try again
          </button>
        </div>
      ) : (
        <div className="flex items-center gap-2 text-muted">
          <Loader2 size={13} className="animate-spin text-brand" />
          {url
            ? "Open the authorization page, approve, then paste the code it shows back here."
            : "Starting the provider login…"}
        </div>
      )}
      {!stopped && url && (
        <a
          href={url}
          target="_blank"
          rel="noreferrer"
          className="mt-2 inline-flex items-center gap-1.5 rounded-lg border border-brand/40 bg-brand/10 px-2.5 py-1 text-xs font-medium text-fg transition hover:brightness-110"
        >
          <ExternalLink size={12} /> Open authorization page
        </a>
      )}
      {!stopped && url && (
        <div className="mt-2 flex flex-col gap-2 sm:flex-row">
          <input
            value={code}
            onChange={(e) => setCode(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && void send()}
            placeholder="Paste the code from the authorization page"
            autoComplete="off"
            spellCheck={false}
            className="h-8 flex-1 rounded-lg border border-line bg-card px-2 text-xs outline-none placeholder:text-muted focus:border-brand/50"
          />
          <button
            onClick={() => void send()}
            disabled={sending || !code.trim()}
            className={cx(
              "inline-flex h-8 items-center justify-center gap-1.5 rounded-lg bg-brand px-3 text-xs font-medium text-brand-fg transition hover:brightness-110",
              (sending || !code.trim()) && "cursor-not-allowed opacity-60",
            )}
          >
            {sending ? <Loader2 size={13} className="animate-spin" /> : <PlugZap size={13} />} Submit code
          </button>
        </div>
      )}
      {!stopped && sent && !st?.connected && (
        <p className="mt-2 text-muted">Code submitted — finishing the handshake…</p>
      )}
      {st?.output && (
        <pre className="scroll-thin mt-2 max-h-28 overflow-auto whitespace-pre-wrap rounded bg-card p-2 text-[11px] text-muted">
          {st.output}
        </pre>
      )}
      {failed && (
        <p className="mt-2 text-amber-400">
          The CLI login couldn’t start here. Use a key instead, or run the login once in a terminal — the console
          auto-detects it.
        </p>
      )}
    </div>
  );
}

/* ---- key / token entry ---- */
function KeyForm({ id, p, onDone }: { id: string; p: ProviderAuth; onDone: () => void }) {
  const { setProviderAuth } = useControl();
  const [method, setMethod] = useState(p.methods[0]);
  const [value, setValue] = useState("");
  const [working, setWorking] = useState(false);
  const thirdParty = !!p.third_party;
  const [consent, setConsent] = useState(false);

  // A third-party (OpenRouter/DeepSeek) connect is gated on explicit data-egress consent.
  const canSubmit = !!value.trim() && (!thirdParty || consent);

  const submit = async () => {
    if (!value.trim()) return;
    if (thirdParty && !consent) return; // Connect stays disabled until consent is checked
    setWorking(true);
    // third-party activation REQUIRES consent:true (the plane refuses otherwise). Native connects
    // never send it, so the default path is byte-identical.
    const body: SetAuthBody = thirdParty
      ? { method, value: value.trim(), consent: true }
      : { method, value: value.trim() };
    const ok = await setProviderAuth(id, body);
    setWorking(false);
    if (ok) {
      setValue("");
      onDone();
    }
  };

  return (
    <div className="mt-3 flex flex-col gap-2">
      {thirdParty && (
        <div className="flex flex-col gap-2 rounded-xl border border-amber-500/25 bg-amber-500/[0.06] p-3 text-[12px] leading-relaxed text-amber-400/90">
          <div className="flex flex-wrap items-center gap-2">
            <span className="inline-flex items-center gap-1 rounded-full border border-amber-500/40 bg-amber-500/15 px-2 py-0.5 text-[10.5px] font-semibold text-amber-300">
              <FlaskConical size={11} /> lab-only · unproven model
            </span>
            <span className="text-amber-400/80">same engine, different model — not live-eligible by default</span>
          </div>
          <p>
            Connecting points the engine’s base URL at <strong className="text-amber-300">{p.label}</strong>, so the{" "}
            <strong className="text-amber-300">whole engagement context is sent to that endpoint</strong>. Your key is held
            only in the control-plane process and never written to disk.
          </p>
          <p>
            Cross-model verification may be reduced (a reviewer can share the executor’s vendor) — findings carry that
            caveat. Use only against authorized lab targets.
          </p>
          <label className="mt-0.5 flex cursor-pointer items-start gap-2 text-[12px] text-fg">
            <input
              type="checkbox"
              checked={consent}
              onChange={(e) => setConsent(e.target.checked)}
              className="mt-0.5 h-3.5 w-3.5 shrink-0 accent-amber-500"
            />
            <span>I authorize sending engagement data to this third-party endpoint (lab / authorized-testing use only).</span>
          </label>
        </div>
      )}
      {p.methods.length > 1 && (
        <div className="flex gap-1">
          {p.methods.map((m) => (
            <button
              key={m}
              onClick={() => setMethod(m)}
              className={cx(
                "h-7 rounded-lg border px-2.5 text-[11px] font-medium transition",
                method === m ? "border-brand/50 bg-brand/10 text-fg" : "border-line bg-card text-muted hover:text-fg",
              )}
            >
              {METHOD_LABEL[m] ?? m}
            </button>
          ))}
        </div>
      )}
      <div className="flex flex-col gap-2 sm:flex-row">
        <div className="relative flex-1">
          <KeyRound size={14} className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-muted" />
          <input
            type="password"
            value={value}
            onChange={(e) => setValue(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && void submit()}
            placeholder={METHOD_LABEL[method] ?? "secret"}
            autoComplete="off"
            className="h-9 w-full rounded-lg border border-line bg-card pl-8 pr-2 text-sm outline-none placeholder:text-muted focus:border-brand/50"
          />
        </div>
        <button
          onClick={() => void submit()}
          disabled={working || !canSubmit}
          title={thirdParty && !consent ? "Confirm the data-egress consent to connect" : undefined}
          className={cx(
            "inline-flex h-9 items-center justify-center gap-1.5 rounded-lg bg-brand px-4 text-sm font-medium text-brand-fg transition hover:brightness-110",
            (working || !canSubmit) && "cursor-not-allowed opacity-60",
          )}
        >
          {working ? <Loader2 size={14} className="animate-spin" /> : <PlugZap size={14} />} Connect
        </button>
      </div>
    </div>
  );
}

/* ---- the dashboard-style runtime card ---- */
function ProviderCard({ id, p }: { id: string; p: ProviderAuth }) {
  const { disconnectProvider, setProviderAuth } = useControl();
  const [mode, setMode] = useState<"none" | "login" | "key">("none");
  const [working, setWorking] = useState(false);
  const meta = metaFor(id, p.label);
  const thirdParty = !!p.third_party;
  const authless = !!p.authless;
  const baseUrl = p.base_url ?? GATEWAY_BASE_URL[id];

  // "needs attention" == connected through a CLI login we don't own (can't disconnect here)
  const attention = p.connected && !p.can_disconnect;
  const MethodIcon = METHOD_ICON[p.via ?? "api_key"] ?? KeyRound;

  const disconnect = async () => {
    setWorking(true);
    await disconnectProvider(id);
    setWorking(false);
    setMode("none");
  };

  const connectEngine = async () => {
    setWorking(true);
    await setProviderAuth(id, {});
    setWorking(false);
    setMode("none");
  };

  return (
    <div
      className={cx(
        "relative flex min-w-0 flex-col gap-3.5 rounded-[18px] border p-[18px] transition",
        p.connected
          ? "busy-top border-emerald-500/30 bg-emerald-500/[0.03]"
          : "border-fg/10 hover:border-fg/25",
      )}
    >
      {/* top: logo · name/vendor · status pill */}
      <div className="flex items-center gap-3">
        <ProviderLogo id={id} meta={meta} />
        <div className="min-w-0 flex-1">
          <div className="truncate text-[15px] font-medium text-fg-strong">{p.label}</div>
          <div className="truncate text-[12.5px] text-muted">{meta.vendor}</div>
        </div>
        {p.connected ? (
          <span
            className={cx(
              "inline-flex shrink-0 items-center gap-1.5 rounded-full px-2.5 py-0.5 text-[11px] font-medium",
              attention
                ? "border border-amber-500/30 bg-amber-500/10 text-amber-400"
                : "border border-emerald-500/30 bg-emerald-500/10 text-emerald-400",
            )}
          >
            {attention ? <AlertTriangle size={12} /> : <CheckCircle2 size={12} />}
            {attention ? "Detected" : "Connected"}
          </span>
        ) : (
          <span className="inline-flex shrink-0 items-center gap-1.5 rounded-full border border-line bg-card2 px-2.5 py-0.5 text-[11px] font-medium text-muted">
            Not connected
          </span>
        )}
      </div>

      {/* description */}
      <p className="line-clamp-2 min-h-[40px] text-[13px] leading-relaxed text-muted">{meta.blurb}</p>

      {/* third-party gateway endpoint (read-only; ROOT url — Claude Code appends /v1/messages) */}
      {(thirdParty || p.local) && baseUrl && (
        <div className="flex items-center gap-1.5 rounded-lg border border-line bg-card2/50 px-2.5 py-1.5 text-[11px] text-muted">
          <Globe size={12} className="shrink-0" />
          <span className="min-w-0 truncate">
            {p.local ? "local endpoint" : "gateway"} <code className="text-fg">{baseUrl}</code>
          </span>
        </div>
      )}

      {/* connected → the credential facts, dashboard-style stat tiles */}
      {p.connected && (
        <div className="grid grid-cols-3 gap-2">
          <div className="min-w-0 rounded-xl border border-line px-2.5 py-2">
            <b className="block truncate text-sm font-semibold text-fg-strong">{METHOD_LABEL[p.via ?? ""] ?? "—"}</b>
            <span className="text-[11px] text-muted">auth method</span>
          </div>
          <div className="min-w-0 rounded-xl border border-line px-2.5 py-2">
            <b className="block truncate font-mono text-sm font-semibold text-fg-strong">{p.masked ?? (p.via === "login" ? "CLI" : p.authless ? (p.local ? "loopback" : "no key") : "-")}</b>
            <span className="text-[11px] text-muted">credential</span>
          </div>
          <div className="min-w-0 rounded-xl border border-line px-2.5 py-2">
            <b className="block truncate text-sm font-semibold text-fg-strong">{p.source ?? "—"}</b>
            <span className="text-[11px] text-muted">source</span>
          </div>
        </div>
      )}

      {/* connected via a CLI login we don't own → honest hint instead of a dead Disconnect */}
      {attention && (
        <div className="flex items-start gap-2 rounded-xl border border-amber-500/25 bg-amber-500/[0.06] px-3 py-2 text-[12px] leading-relaxed text-amber-400/90">
          <AlertTriangle size={14} className="mt-0.5 shrink-0" />
          <span>
            Connected via the {p.label} CLI’s own login (detected on disk). The console never deletes CLI credentials —
            to disconnect, log out with the {p.label} CLI or unmount its config directory.
          </span>
        </div>
      )}

      {/* connected → model dropdown */}
      {p.connected && (p.models.length > 0 || authless || !!p.catalog) && <ModelSelect id={id} p={p} />}

      {/* footer: method + engine chips · action */}
      <div className="mt-auto flex flex-wrap items-center justify-between gap-2.5 pt-1">
        <div className="flex min-w-0 flex-wrap items-center gap-1.5">
          <span className="inline-flex items-center gap-1 rounded-md border border-line bg-card2 px-1.5 py-0.5 text-[10.5px] font-medium text-muted">
            <MethodIcon size={11} /> {p.connected ? METHOD_LABEL[p.via ?? ""] ?? "connected" : authless ? "no key required" : p.methods.map((m) => METHOD_LABEL[m] ?? m).join(" / ")}
          </span>
          <span
            className={cx(
              "rounded-md px-1.5 py-0.5 text-[10.5px] font-medium",
              // a third-party model is runnable but UNPROVEN ⇒ honestly amber, never "live engine"
              p.live && !thirdParty ? "bg-emerald-500/15 text-emerald-400" : "bg-amber-500/15 text-amber-400",
            )}
          >
            {thirdParty ? "lab-only / unproven" : p.live ? (p.local ? "local / live" : "live engine") : "lab only"}
          </span>
        </div>

        {p.connected ? (
          p.can_disconnect ? (
            <button
              onClick={() => void disconnect()}
              disabled={working}
              className="inline-flex h-8 shrink-0 items-center gap-1.5 rounded-lg border border-line bg-card px-3 text-xs font-medium text-muted transition hover:border-brand/40 hover:text-fg disabled:opacity-50"
            >
              {working ? <Loader2 size={13} className="animate-spin" /> : <Unplug size={13} />} Disconnect
            </button>
          ) : null
        ) : authless ? (
          <button
            onClick={() => void connectEngine()}
            disabled={working}
            className="inline-flex h-8 shrink-0 items-center gap-1.5 rounded-lg border border-brand/40 bg-brand/10 px-3 text-xs font-medium text-fg transition hover:brightness-110 disabled:opacity-50"
          >
            {working ? <Loader2 size={13} className="animate-spin" /> : <PlugZap size={13} />} Connect
          </button>
        ) : (
          <div className="flex shrink-0 items-center gap-1.5">
            {p.can_login && (
              <button
                onClick={() => setMode((m) => (m === "login" ? "none" : "login"))}
                className={cx(
                  "inline-flex h-8 items-center gap-1.5 rounded-lg border px-3 text-xs font-medium transition",
                  mode === "login" ? "border-brand/50 bg-brand/10 text-fg" : "border-line bg-card text-fg hover:border-brand/40",
                )}
              >
                <LogIn size={13} /> Log in
              </button>
            )}
            <button
              onClick={() => setMode((m) => (m === "key" ? "none" : "key"))}
              className={cx(
                "inline-flex h-8 items-center gap-1.5 rounded-lg border px-3 text-xs font-medium transition",
                mode === "key" ? "border-brand/50 bg-brand/10 text-fg" : "border-line bg-card text-muted hover:text-fg",
              )}
            >
              <KeyRound size={13} /> Use a key
            </button>
            {mode !== "none" && (
              <button onClick={() => setMode("none")} className="grid h-8 w-8 place-items-center rounded-lg text-muted hover:text-fg">
                <X size={14} />
              </button>
            )}
          </div>
        )}
      </div>

      {/* not connected → the chosen flow */}
      {!p.connected && mode === "login" && <LoginFlow id={id} onDone={() => setMode("none")} />}
      {!p.connected && mode === "key" && <KeyForm id={id} p={p} onDone={() => setMode("none")} />}
    </div>
  );
}

/* ---- the provider grid (dashboard g-conn layout) ---- */
export function ConnectionsGrid() {
  const { auth } = useControl();
  const providers = Object.entries(auth?.providers ?? {});

  if (providers.length === 0) {
    return <p className="text-sm text-muted">Loading providers…</p>;
  }

  return (
    <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2 lg:grid-cols-3">
      {providers.map(([id, p]) => (
        <ProviderCard key={id} id={id} p={p} />
      ))}
    </div>
  );
}
