# Traffic Identity — tag authorized-research traffic (imported by every web-touching skill)

Bug-bounty and pentest programs (HackerOne, Bugcrowd, Intigriti, YesWeHack, and most client RoEs)
**require testers to IDENTIFY their traffic** so the program's WAF/SOC can attribute authorized
research instead of blocking it — or mistaking it for a real attack. The marker is a program-specified
value carried on every request to in-scope assets, in one of two shapes (a program wants one, the
other, or both):

- a **`User-Agent`** string (or a token appended to the UA), and/or
- a dedicated **identifier header** — a `Name: Value` the program dictates (often an `X-…` carrying
  your handle or a per-program token).

**The exact string comes from the program's policy page.** Redstrike does not invent it; the operator
supplies it.

## The privacy exception (read this)

The framework's standing rule is to **never leak the operator's identity outbound** (no name, email,
or project in any request). The traffic identity is the **one sanctioned exception**: it is
**operator-CHOSEN and intentionally identifying**, declared for exactly this purpose. It is therefore
**opt-in** — redstrike never derives it from the operator's email/handle automatically, and an
engagement that declares none sends the generic client UA as before.

## 0. Engagement-start: ask for it (do this at intake)

**At intake — alongside scope, authorization, the rate cap, and the proxy ask (`roe-gate.md` §3,
`proxy.md` §0) — ASK the operator:** *"Does the program require a research identifier? Give me the
User-Agent and/or the header (Name: Value) from the policy, and I'll stamp it on every in-scope
request."* The ask is **mandatory**; providing a value is **optional** (the operator may be on an
engagement that doesn't require one). The `redstrike` CLI asks this in the interactive intake and
persists the answer to `scope.yaml`.

## 1. Where it lives

- **Durable store — `scope.yaml`** (part of the signed RoE):
  ```yaml
  traffic_identity:
    user_agent: "redstrike-h1-<handle>/1"
    header: "X-Bug-Bounty: <handle>"
  ```
- **Runtime channel — the environment.** At `redstrike run`, the launcher exports the resolved marker
  to **`$RS_USER_AGENT`** and **`$RS_ID_HEADER`** (`Name: Value`) before any engine spawn, so the whole
  worker tree and every shell inherit it. Precedence per field: the `--user-agent` / `--id-header`
  flag ▸ an already-exported env var ▸ the `scope.yaml` block.

## 2. Stamp it on EVERY surface

One marker, every egress path — a marker on a third of the traffic is the gap that gets you flagged:

- **Bespoke probes (`scripts/rs_http.py`)** — automatic. It reads `$RS_USER_AGENT` / `$RS_ID_HEADER`
  (then the scope block) and stamps both, unless the caller set a header of that name explicitly.
- **curl / scanners** — add `-A "$RS_USER_AGENT"` and `-H "$RS_ID_HEADER"` (nuclei `-H`, ffuf `-H`,
  httpx `-H`, katana `-H`, sqlmap `--user-agent` / `--headers`). See `anti-automation-ladder.md`.
- **Browser rungs (headless / driven)** — set the same `User-Agent` on the browser context
  (`browser-session.md`); the identifier header rides via the context's extra headers where supported.
- **Interception proxy** — when connected (`proxy.md`), the marker is on the requests it records too,
  so History shows exactly what the program will see.

## 3. Discipline

- **Only identify in-scope traffic.** The marker is for authorized assets; it is not sent off-scope
  (it never should be — off-scope requests don't happen).
- **The header is validated.** A `Name: Value` with no colon, an empty/non-token name, or any CR/LF
  (a header-injection guard) is **dropped, never sent** (a bad `--id-header` flag aborts the run
  fail-closed). Keep the value a single line.
- **Don't confuse it with evasion.** This is the opposite of stealth — the point is to be *attributable*.
  WAF-bypass / UA-rotation tradecraft (`waf-bypass`) is a separate, approval-gated activity and never
  overrides a declared research identity on in-scope traffic.
