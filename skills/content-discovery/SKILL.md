# Content Discovery

> TIER-1 recon feeder. Per live host: crawl + historical URLs + **custom wordlist building** +
> directory/file brute-force + parameter discovery. Builds a TARGET-SPECIFIC wordlist from OSINT +
> crawl + JS. ACTIVE → honors `_contract/roe-gate.md`. Emits NO findings → `review.md` only.

## Interview
- **STEPS:** ingest live hosts + any provided identities → crawl **unauth AND authenticated (per identity)** → historical URLs → BUILD custom wordlist (osint terms + crawl + js) → directory/file brute-force → parameter discovery → **method-matrix** (swap GET/POST/PUT/PATCH/DELETE/OPTIONS across discovered routes — a route that 404s on GET can expose data/an action on another verb; `OPTIONS`/`Allow` enumerates permitted verbs) → **authed-vs-unauth surface diff + multi-step flow map** → virtual-host/bucket check → consolidate → review.
- **AUTHENTICATED & STATE-AWARE (don't leave the post-login surface unmapped):** most access-control, BOLA/BFLA, workflow and business-logic bugs live *behind auth* and *across steps*. With provided credentials (or self-registered test accounts), **log in and crawl the authenticated surface**, then **diff authed-vs-unauth** to surface role-gated/hidden endpoints, and **map multi-step workflows** (checkout, password-reset, upload, admin, cart/coupon) as state transitions. Unauth-only recon starves `authz-context`/`api-context` and misses that surface entirely. Use TEST accounts only; never authenticate with found/real creds. **Persist the session** — save the
authenticated cookie jar to a file (e.g. a Netscape/`MozillaCookieJar`) so multi-step authed crawling +
every later executor reuse the SAME login instead of re-authenticating per request (re-login per step is
slow, noisy, and lockout-risky). Log in once, save, reuse. **Declare the authed rungs** per host in
`recon_depth.json` (`authenticated_crawl` + `state_flow_map`) — each RAN with evidence, or an explicit blocker
(login failed / step unreachable in-scope). When identities exist the completion gate HARD-fails a host whose
authed surface is unmapped (`authed-surface-unmapped`); with **no identity available it is a recorded blocker,
not a silent skip** (there is no authed surface to map, so the authed rungs are not required).
- **TOOLS:** `katana`/`hakrawler`/`gospider` (crawl), `gau`/`waymore` (historical), `cewl` + synth (wordlist), `ffuf`/`feroxbuster`/`gobuster`/`dirsearch` (brute-force), `arjun`/`paramspider`/`x8` (params), `wafw00f` (WAF fingerprint); `scripts/spa_filter.py <ffuf.json|httpx.jsonl>` (drop SPA/wildcard-routing false positives — paths sharing one status+length signature across many routes are the catch-all shell, not hits — run it over the brute-force output before harvesting leads). Tool-first — `_contract/tooling.md`.
- **SPEC-EXPLOSION (make the recall denominator honest):** when the crawl/build-artifact probe discovers a
  machine-readable API spec — an OpenAPI/Swagger document (`/openapi.json`, `/swagger.json`, `/v3/api-docs`,
  `/api-docs`, a `*.yaml`), or a GraphQL schema (an introspection result from a `{__schema{...}}` query, or an
  SDL file) — **save it under `api_specs/`** (prefer the JSON form; `graphql_introspection.json` for a dump).
  `scripts/surface.py --plan` auto-loads it and EXPLODES every documented operation × method × parameter
  (+ role/scope) into the surface ledger, so the BOLA/BFLA/injection/authz gates test the WHOLE spec'd surface
  (often 10–100× the crawlable surface), not just the endpoints the crawler happened to reach. Do not hand-copy
  the operations into `content.json` — emitting the raw spec is enough; the ledger does the explosion.
- **GOAL:** Produce the content map per host — crawled + brute-forced endpoints, discovered params, a **custom
  wordlist**, any discovered **API spec**, and a **per-host recon-depth declaration** — feeding js-analysis,
  surface.py and the vuln agents. Done = checklist `- [x]`, review passes.
- **OUTPUT:** `crawl.txt`, `endpoints.txt`, `params.txt`, `custom_wordlist.txt`, `content.json`, `summary.md`,
  `logs/`, `recon_depth.json` (per-host discovery-rung + authed-surface declaration), `api_specs/` (any
  discovered OpenAPI/GraphQL spec, for surface explosion).
- **DATA / RAG:** inputs = `<engagement>/host-discovery/host_discovery.json` (live hosts) + `<engagement>/osint/terms.txt` + `js-analysis/out/<site>/findings/{endpoints,params}.jsonl` (if run) + `scope.yaml`. `refs/` = `content_discovery_refs.md`. Chains FROM `host-discovery`, `osint`; chains TO `js-analysis` + every vuln feeder (endpoints/params/wordlist) + the **notebook** (`content.json` → content `recon_intel`, via `scripts/notebook.py --plan`). Canonical order: content-discovery PRECEDES js-analysis; the `js-analysis/*` inputs above are consumed ONLY on an OPTIONAL second enrichment pass, so recon stays acyclic.
- **DECOMPOSITION:** n/a (recon feeder). Includes wordlist building.

## Goal
Produce the content map + a target-specific wordlist. DONE = `checklist.md` `- [x]` · `review.md` PASS.

## What do we want
- Crawled URLs (spider, incl. JS-rendered) + historical URLs (Wayback/gau)
- A **custom wordlist** built from OSINT terms + crawled paths + JS strings (beats a generic list)
- Brute-forced directories/files (with the custom + a standard list)
- Discovered parameters (from crawl + active mining)

## Discover smart, not loud (do this BEFORE mega-list brute-force)
Brute-force is the *last*, noisiest rung — and it only finds paths you guessed. Three higher-yield,
lower-noise sources come first (they matter double under a stealth/rate cap):
1. **Proxy sitemap/history** (`_contract/proxy.md` §7) — real traffic reveals mounts/sub-apps/API bases a
   wordlist can't guess, at **zero extra requests**. Ingest it first; seed `routes[]` + the wordlist from it.
2. **Build/deploy artifacts** that enumerate the app in a handful of requests — check for each explicitly:
   `asset-manifest.json` / `manifest.json` (SPA build → every chunk + page), `**/*.js.map` source maps
   (→ full source + routes, via `js-analysis`), **directory listings / index pages**, `robots.txt`,
   `sitemap.xml`, `/.well-known/` (incl. `openid-configuration`), and framework JSON error shapes (fingerprint
   the backend). One `asset-manifest.json` can map an entire embedded app that no wordlist contains.
   **MINE these, don't just check existence** — parse robots `Disallow`/`Allow` (the highest-signal admin/hidden
   hints), sitemap `<loc>` (+ recurse a `<sitemapindex>`), and `.well-known/*` into wordlist tokens AND candidate
   routes (`refs/` §robots / sitemap / .well-known MINING). Tie the brute wordlist + extensions to the
   fingerprinted stack (`refs/` §fingerprint → wordlist + extension decision table) so you don't fuzz `.php` on a
   Node app.
3. **Recurse into every discovered mount.** A newly-found path prefix (a sub-app, an SPA mount, an embedded
   third-party **widget/chatbot**, an API base) is a **new discovery root** — crawl it, pull *its*
   manifests/source-maps, and wordlist it. Do not stop at the top level; the interesting app is often one the
   host embeds, not the one it is.

## Steps  (action · tool · output)
1. Ingest live hosts + osint terms · `jq host_discovery.json` + `terms.txt` · (seed)
2. Crawl each live host (passive + JS-aware) · `katana -jc`/`hakrawler` · `crawl.txt`
3. Historical URLs · `gau`/`waymore` · `crawl.txt` (merged)
4. **Build custom wordlist** (osint terms + crawl path-segments + js strings + a base list) · `cewl` + synth · `custom_wordlist.txt`
5. Directory/file brute-force (custom + standard list, rate-limited) · `ffuf`/`feroxbuster` · `endpoints.txt`
   **Next.js / app-router targets:** (a) enumerate pages from the client bundle — each rendered page references
   its own chunk `/_next/static/chunks/app/<route>/page-*.js`, so grep the HTML/JS for `app/.../page` to recover
   hidden routes (e.g. `/adminpanel`, `/adminpanel/profile`) a wordlist might also carry; (b) a **server-component
   page returns a tiny client chunk + a 307 without the auth cookie** — re-request it WITH the session cookie/JWT
   to actually render it (and its data); (c) Next.js issues **308 trailing-slash redirects**, so `ffuf -fc 404`
   alone surfaces junk 308 hits — filter 308 too (`-fc 404,308`) or verify each hit's exact final path.
5r. **Resume-safe long sweeps (don't re-pay after an interruption)** · `scripts/scan_checkpoint.py` · (resume index)
    A wordlist brute-force or param sweep issues thousands of requests; a process death, a turn/budget cap, or a
    rate-cap / WAF-egress-breaker HALT mid-sweep otherwise forces re-issuing every already-completed request. As the
    sweep runs, record each completed SAFE-method item (`--record --engagement <dir> --job content-discovery:<list>
    --item <path>`); on resume, ask `--remaining` (feed it the wordlist via `--items-file`) for the not-yet-done
    items and start there instead of from the top. The index is **advisory + scope-fingerprinted + fail-open**, and
    accepts **GET/HEAD/OPTIONS only** — a state-changing probe is never checkpoint-skipped, so a resumed run always
    re-issues it. It is a MECHANICAL resume index, NOT coverage: a positive hit still flows to `surface.py` /
    `content.json`, and it never marks a ledger or feeds a close-gate. Complements `scripts/probe_journal.py`
    (route/class-grain negative-probe resume).
6. Parameter discovery (from crawl + active mining) · `arjun`/`x8` + `grep` · `params.txt`
6b. **Naming-convention sibling extrapolation** — for each discovered route/param, REASON about siblings in the
    same convention instead of stopping at the one found: detect casing, split verb+object, swap the verb across
    a CRUD/action bank + the object across the target's OWN discovered-noun bank, apply antonym pairs, re-apply
    the casing, vary the base path — PLUS a domain-commonsense layer the mechanical generator can't (a devtools
    API → `evaluateScript`/`captureScreenshot`; an auth API → `resetPassword`/`verifyEmail`). Siblings are
    CANDIDATES — fuzzed (rate-capped, soft-404-calibrated) then confirmed by request, never assumed. Mechanized
    by `scripts/route_siblings.py` reading `refs/route_vocab.txt`; see `refs/` §naming-convention sibling
    extrapolation · `scripts/route_siblings.py` → fuzzer · `endpoints.txt`
7. **Harvest redirect candidates** (params flagged by NAME *or* URL-ish VALUE, re-joined to their route) · `scripts/redirect_candidates.py --engagement <dir>` · `redirect_candidates.json`
8. Consolidate · synth · `content.json`
9. Emit summary · synth · `summary.md`
10. /REVIEW SKILL · `review.md`

> **KEEP `crawl.txt` RAW.** It is the lossless source the surface ledger (`surface.py --plan`) reads to
> guarantee no discovered param escapes coverage. NEVER pre-template paths (`/go/launch` →
> `/go/{action}`) or strip query strings/values in `crawl.txt` — do that only in the *consolidated*
> `endpoints.txt`/`content.json`. A param's VALUE (an absolute URL) is itself a lead and must survive.
> **Operator-surfaced leads:** any URL you find out-of-band (a pasted Katana/Burp line recon's own crawl
> never reached) goes one-per-line in `content-discovery/redirect_leads.txt` — it is harvested and enters
> the surface ledger as first-class surface, so it can never be silently lost.

## Tools
- `katana`/`hakrawler`/`gospider` (crawl), `gau`/`waymore` (historical), `cewl` + synth (wordlist), `ffuf`/`feroxbuster`/`gobuster`/`dirsearch`/`dirb` (brute-force), `arjun`/`paramspider`/`x8` (params), `wafw00f` (WAF fingerprint)
- **Tool-first rule + roster:** `_contract/tooling.md` — never hand-roll a crawler/brute-forcer when these exist.
- **Fetch ladder:** `_contract/anti-automation-ladder.md`

## Inputs
- `<engagement>/host-discovery/host_discovery.json` (live hosts), `<engagement>/osint/terms.txt`
- `js-analysis/out/<site>/findings/{endpoints,params}.jsonl` (if already run), `scope.yaml`
- `refs/content_discovery_refs.md`

## Outputs
`crawl.txt` (RAW, lossless) · `redirect_candidates.json` · `endpoints.txt` · `params.txt` · `custom_wordlist.txt` · `content.json` · `summary.md` · `logs/` ·
`recon_depth.json` (per-host discovery rungs + authed-surface rungs) · `api_specs/` (discovered OpenAPI/GraphQL
spec(s) → `scripts/surface.py --plan` explodes every operation × method × parameter into the surface ledger)

### `content.json` shape (the consolidated content map)
`content.json` is the structured map the surface/site-map views + downstream feeders read, so emit a
**per-route record**, not a flat URL list. Stay tolerant — `path` is the only required field; emit every
other field you ACTUALLY observed and omit (never guess) the rest. Shape:
```jsonc
{
  "engagement": "<id>", "target": "<host | host:port>", "generated_at": "<ISO-8601>",
  "crawl_method": "<how the map was built — tools used + any manual notes>",
  "routes": [
    { "path": "/checkout",          // REQUIRED — pathname (+ query when it's meaningful)
      "status": 200,                 // HTTP status ACTUALLY observed (omit if never requested)
      "type": "html",               // html|form|json|graphql|graphql-ide|websocket|xml|script|css|…
      "methods": ["GET", "POST"],  // verbs seen (defaults to GET)
      "params": ["coupon", "qty"], // parameters this route accepts
      "note": "coupon applied here", // short recon note
      "js": "applyCoupon [logic]" }  // JS-origin hint, when the route came from js-analysis
  ],
  "params_discovered": ["id", "q", "…"],              // the mined parameter union
  "notable_sinks": { "<vuln-class>": ["sink(id)", "…"] } // interpreter/authz sinks worth routing
}
```
**Record `status` + `type` per route whenever it was actually fetched** — those two drive the surface
map's status-code and type facets; a route with neither still maps, but loses that fidelity. A legacy flat
list is parsed tolerantly, but prefer the `routes[]` record above.

## Signals emitted  (fold these into the engagement `signals.json`)
Content-discovery is the authoritative producer for the **`flow:*` routing family**. If you map the
surface but emit none of these, the deterministic coverage plan can't route the auth/authz/workflow
classes and the orchestrator's §1 two-identity provisioning never triggers. For each signal you
ACTUALLY observe, record it in `signals.json` (closed vocabulary — `_contract/signals.schema.json`;
optionally attach a short note under `signal_evidence`). Emit only what you saw — never guess:
- **`flow:registration`** — a reachable public self-service signup/registration form or route (e.g.
  `/register`, `/signup`, or a registration server-action). This is the one that STARVES IDOR/BOLA when
  missed: it tells the orchestrator to self-provision two TEST accounts (`redstrike` §1).
- **`flow:login-form`** + **`flow:auth`** — a login form / session flow exists.
- **`flow:password-reset`** — a forgot/reset-password flow exists.
- **`flow:state-change`** — cookie-authenticated state-changing actions exist.
- **`flow:multi-step`** / **`action:limited-state-change`** — multi-step workflows / single-use or
  quota-limited actions (checkout, coupon, vote, withdraw) → `business-logic` / `race-condition`.

## Phases
- **Phase 1 (generic):** crawl + historical + custom-wordlist build.
- **Phase 2 (target-specific):** brute-force + parameter discovery + consolidation.

## Safety
Active crawling + brute-forcing — **rate-limit** (respect `scope.yaml` `rate_limit_rps`); in-scope hosts
only; no aggressive threading that could disrupt; honor `no_dos`. Prefer the custom wordlist (fewer, smarter
requests) over mega-lists on prod. Audit-log.

## Coverage — a host is not "mapped" (and never "exhausted") until:
A premature "host mapped / nothing left / hardened" is the costly failure here — it ends the hunt on the
*linked* surface and misses embedded apps. Do **not** emit that verdict until, for each live host:
(1) the **proxy sitemap** was mined (`proxy.md` §7); (2) **build artifacts** were checked — `asset-manifest`,
source maps, directory listings, `robots`/`sitemap`/`.well-known` (above); (3) real content-discovery tools
actually **ran** (not a hand-typed list, and not from a shell where they only *appeared* missing —
`tooling.md` §Preflight); and (4) **every discovered mount was recursed into**. Honest negatives are fine
*after* that bar; a negative before it is a coverage gap, not a result.
