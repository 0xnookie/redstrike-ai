# Open Redirect Agent

> ATOMIC single agent (no feeder) — one confirmation: a request param drives a redirect to an
> attacker-controlled EXTERNAL destination.
> ACTIVE + findings-producing → imports `_contract/roe-gate.md`; carries `review.md` + `verify.md`.

## Interview
- **STEPS:** collect redirect params (candidates harvester + crawl-with-values + js groups + operator leads) → probe redirect behavior → test payloads + allowlist bypass → confirm external redirect (server 3xx OR client-side/DOM sink) → note impact chains → rate → emit → review → verify.
- **TOOLS:** `curl -I`/`httpx` (follow + inspect `Location`), `chrome-devtools-mcp` for client-side redirects, interceptor; `jq`; `scripts/redirect_candidates.py` (harvest leads by param NAME *or* URL-ish VALUE from raw crawl + operator leads); `scripts/redirect_matrix.py --url <endpoint> --param <name> --attacker <oob-host>` (generate the full payload×placement bypass matrix — query/path/header/cookie, mirrors `refs/redirect_payloads.md` — for a harvested param; sends nothing, drive each case through the authed session for a post-auth `return_to`).
- **GOAL:** Confirm open redirect — a param sends the browser to an attacker-chosen external origin (server 3xx or client-side) — and flag impact chains (SSO/OAuth token leak, SSRF, `javascript:`→XSS). Done = checklist `- [x]`, review passes, findings accepted.
- **OUTPUT:** `redirect_params.json`, `redirect_tests.jsonl`, `findings.json`, `poc/`, `report.md`, `curl_commands.sh`, `logs/`.
- **DATA / RAG:** inputs = `content-discovery/redirect_candidates.json` (**run `scripts/redirect_candidates.py --engagement <dir>` first** — value-aware leads + operator-surfaced URLs), `content-discovery/{crawl.txt,redirect_leads.txt}` (raw URLs WITH values — a param's value being an absolute URL is itself a lead, regardless of its name), `js-analysis/out/<site>/findings/{params,endpoints}.jsonl`, `scope.yaml`. `refs/` = `redirect_payloads.md` + `_contract/injection-surfaces.md` (test the redirect sink across ALL carriers — query/body/path redirect params + `Host`/`X-Forwarded-Host`/`Referer` headers, not just GET). Chains FROM `content-discovery`/`js-analysis`; chains TO `reporting` (and flags for SSRF/XSS agents).
- **DECOMPOSITION:** n/a (atomic). Often a *primitive* for other bugs — cross-reference SSRF, XSS (`javascript:`), and auth (token leak).

## Goal
Find params that redirect to attacker-controlled external destinations; confirm and rate (with chain
impact). Emit `findings.json` (`_contract/finding.schema.json`).
DONE = `checklist.md` all `- [x]` · `review.md` PASS · every finding accepted.

## What do we want
- Redirect-driving params (`redirect`, `next`, `url`, `return`, `callback`, …)
- Redirect mechanism: server `Location` 3xx / JS `location` / `meta refresh`
- Which payloads bypass any allowlist; what the redirect enables downstream

## Steps  (action · tool · output)
1. Collect redirect params — harvest leads (NAME *or* URL-ish VALUE) from the raw crawl + operator leads, then add js groups + observed · `scripts/redirect_candidates.py --engagement <dir>` + `jq` · `redirect_params.json`
2. Probe mechanism per param · `curl -I` + `chrome-devtools-mcp` · (into tests)
3. Test payloads + allowlist bypass · `refs/redirect_payloads.md` · `redirect_tests.jsonl`
4. Confirm external redirect (Location/host = attacker) · `curl`/browser · `poc/<id>/`
5. Note impact chains (OAuth/SSO token leak, SSRF, `javascript:`→XSS) · synth · (into findings)
6. Rate (CVSS) + write finding · synth · `findings.json`
7. Emit report + curl · synth · `report.md`, `curl_commands.sh`
8. /REVIEW · `review.md` · 9. /VERIFY · `verify.md`

## Tools
- **Probe/confirm:** `curl -I`, `httpx`, `chrome-devtools-mcp` (client-side), interceptor
- **Fetch ladder:** `_contract/anti-automation-ladder.md`

## Inputs
- `content-discovery/redirect_candidates.json` (harvested leads — **the primary candidate source**), `content-discovery/{crawl.txt,redirect_leads.txt}` (raw URLs + values)
- `js-analysis/`: `params.txt`, `endpoints_*.txt`
- `scope.yaml`, `refs/redirect_payloads.md`

## Detection discipline (both are MANDATORY — these are the two ways this bug class gets MISSED)
- **A URL-valued param is a lead by its VALUE, not only its name.** Any param whose value is / can be an
  absolute URL, `//host`, `/\host`, or their encoded forms is a redirect candidate even when its name is
  not in the catalog. `redirect_candidates.py` flags these; do not rely on name-matching alone.
- **Never generalize NOT_VULN from one synthetic value on a templated route.** A route like `/go/{action}`
  returning a fixed catch-all for `/cmd/test` proves NOTHING — the real redirect lives on a REAL segment
  value (`/go/launch?url=…`). Enumerate the concrete segment values seen in the crawl and
  test each WITH the redirect param before you may mark the route not-vulnerable.
- **Reflection without a `Location` header ⇒ you MUST run the browser/DOM check.** If the param value is
  reflected into the response body or JS state (e.g. `__NEXT_DATA__`, an inline script, a data attribute)
  but there is no 3xx `Location`, the sink is almost certainly client-side (`window.location.href` /
  `location.assign` / `location.replace` / router `.push`). `curl -I` is BLIND to it. Confirm or refute
  with `chrome-devtools-mcp` before emitting a verdict — a `curl`-only NOT_VULN here is invalid.

## Outputs
`redirect_params.json` · `redirect_tests.jsonl` · `findings.json` · `poc/` · `report.md` · `curl_commands.sh` · `logs/`

## Phases
- **Phase 1 (generic):** collect params + mechanism probe.
- **Phase 2 (target-specific):** payload/allowlist-bypass + external-redirect confirmation + chain impact + rating.

## Safety
Low-impact, non-destructive probing — but redirect payloads leave scope by definition (they point
off-site to YOUR host). Use your own OOB/benign host; scope-gate the target requests; audit-log.
