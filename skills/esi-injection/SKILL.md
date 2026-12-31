# ESI Injection Agent

> ATOMIC single agent (no feeder) — one confirmation: an attacker-supplied Edge-Side-Includes (ESI) tag
> is PARSED by a surrogate/edge cache (Varnish, Akamai, Fastly, Squid, Oracle Traffic Server, …) that sits
> between the client and the origin — proven by a benign ESI primitive that ONLY an ESI processor performs
> (a variable that resolves, the tag consumed/stripped from the served body, or an attributable OOB from
> `esi:include`), NOT mere reflection of `<esi:…>` as literal text.
> ACTIVE, findings-producing → imports `_contract/roe-gate.md`. Carries `review.md` + `verify.md`.
> OWNS "the surrogate parsed attacker ESI"; the detonation (SSRF / XSS+cookie-theft / cache poisoning /
> XXE·RCE) is HANDED OFF to the owning class, never double-claimed.

## Interview
- **STEPS:** find reflected inputs on edge-cached responses — across ALL surfaces (query/body/JSON/path, **request headers** UA/Referer/XFF/Host/Cookie/custom, and stored inputs), not just GET params (§0.5) → fingerprint the surrogate / ESI capability (`Surrogate-Control: content="ESI/1.0"`, `Surrogate-Capability`, CDN banner) → inject a BENIGN ESI primitive and prove it was PROCESSED (var resolves / tag stripped / OOB from include) → map the reachable sink (include-SSRF, vars-cookie/XSS, cached-fragment, xslt) → hand the detonation to the owning class → rate → cleanup → review → verify.
- **TOOLS:** `curl` / `rs_http` (ESI probes + cache-busters), the scope OOB collaborator (for `esi:include` SSRF), cache-header analysis (`Surrogate-Control`, `X-Cache`, `Age`), `jq`.
- **GOAL:** Confirm ESI injection — an attacker-controlled ESI directive that the surrogate actually parses — with a benign primitive, then route the concrete impact (SSRF via `esi:include`, httpOnly-cookie read / HTML injection via `esi:vars`, cache poisoning of the processed fragment, or XXE/RCE in an XSLT-capable engine) to its owning class. Done = checklist `- [x]`, review passes, findings accepted.
- **OUTPUT:** `esi_map.json`, `esi_tests.jsonl`, `findings.json`, `poc/`, `report.md`, `curl_commands.sh`, `cleanup.md`, `logs/`.
- **DATA / RAG:** inputs = `host-discovery/host_discovery.json` (CDN/cache fingerprint), `js-analysis/out/<site>/findings/endpoints.jsonl`, `scope.yaml` (`oob.collaborator`). `refs/` = `esi_techniques.md`. Chains FROM `host-discovery`, `js-analysis`, `cache-poisoning`; chains TO `ssrf-blind`/`ssrf-inband`/`ssrf-cloud`, `xss-reflected`/`xss-stored`, `cache-poisoning`, `xxe-blind` (the detonation), and `reporting`.
- **DECOMPOSITION:** n/a (atomic). De-dup — OWNS the "surrogate parsed attacker ESI" proof; a plain reflected `<script>` with no ESI processing → `xss-*`; an unkeyed-input cross-user cache hit with no ESI tag → `cache-poisoning`; a CR/LF header split → `crlf-injection`.

## Goal
Find an input reflected into an edge-cached response whose surrogate processes ESI, confirm a BENIGN ESI
primitive was actually parsed, map the reachable impact, and rate. Emit `findings.json`
(`_contract/finding.schema.json`). DONE = `checklist.md` all `- [x]` · `review.md` PASS · every finding accepted.

## What do we want
- A surrogate/edge-cache layer in front of the app (CDN banner, `Via`, `X-Cache`, `Surrogate-Control`)
- An ESI capability signal: `Surrogate-Control: content="ESI/1.0"` in a response, or the app honors a
  `Surrogate-Capability: <token>="ESI/1.0"` request header
- A reflected input that lands in an ESI-processed response — from ANY surface: query/body/JSON/path, a
  **request header** (`User-Agent`/`Referer`/`X-Forwarded-Host`/`X-Forwarded-For`/`Host`/`Origin`/`Cookie`/
  custom `X-*`), or a stored field rendered onto a cached page (§0.5 — enumerate all, not just GET params)
- A BENIGN primitive proving the ESI engine PARSED attacker markup, by any of:
  - **var substitution** — `<esi:vars>$(HTTP_HOST)</esi:vars>` (or `$(QUERY_STRING{p})`) resolves to a
    surrogate-computed value the origin would not have produced
  - **tag consumption** — the `<esi:comment>`/`<esi:remove>` block (or an `<esi:vars>` wrapper) is
    STRIPPED from the served body while an equivalent inert tag (`<b>`) survives
  - **include OOB** — `<esi:include src="//<oob-collaborator>/esi-<nonce>"/>` triggers an attributable
    callback FROM the surrogate egress (this is also the SSRF primitive → route to `ssrf-*`)

## Steps  (action · tool · output)
1. Map edge-cached responses + surrogate fingerprint (CDN/`Via`/`X-Cache`/`Surrogate-Control`) · `rs_http`/`curl` · `esi_map.json`
2. Probe ESI capability — look for `Surrogate-Control: content="ESI/1.0"`, or send `Surrogate-Capability: rs="ESI/1.0"` and diff · `rs_http` · `esi_tests.jsonl`
3. Inject a BENIGN ESI primitive into each reflected input on an edge-cached response — across EVERY surface (query · body/JSON · path · request headers UA/Referer/XFF/Host/Origin/Cookie/custom · stored), §0.5 (use a unique cache-buster path you own) · `rs_http` · `esi_tests.jsonl`
4. CONFIRM the engine parsed it — var resolves / tag stripped (vs an inert control tag) / `esi:include` OOB callback fires · `curl` + OOB collaborator · `poc/<id>/`
5. Map the reachable sink (include→SSRF · vars→cookie/HTML · cached fragment→poisoning · `dca="xslt"`→XXE/RCE) and HAND the detonation to its owning class · synth · (into findings + re-convergence inbox)
6. Rate (CVSS) + write finding · synth · `findings.json`
7. Record cleanup — ESI probes scoped to your buster / short TTL; purge any cached fragment · synth · `cleanup.md`
8. Emit report + curl · synth · `report.md`, `curl_commands.sh`
9. /REVIEW · `review.md` · 10. /VERIFY · `verify.md`

## Tools
- **Fingerprint/confirm:** `rs_http`/`curl` with cache-busters (`?cb=`), response-header analysis
  (`Surrogate-Control`, `Surrogate-Capability`, `Via`, `X-Cache`, `Age`), the scope OOB collaborator for
  `esi:include` callbacks.
- **Fetch ladder:** `_contract/anti-automation-ladder.md`

## Inputs
- `host-discovery/host_discovery.json` (CDN/cache fingerprint), `js-analysis/out/<site>/findings/endpoints.jsonl`
- `scope.yaml` (incl. `oob.collaborator` — WITHOUT it the `esi:include` SSRF proof is limited to var/strip modes), `refs/esi_techniques.md`

## Outputs
`esi_map.json` · `esi_tests.jsonl` · `findings.json` · `poc/` · `report.md` · `curl_commands.sh` · `cleanup.md` · `logs/`

## Phases
- **Phase 1 (generic):** surrogate + ESI-capability fingerprint, benign primitive injection, parse-proof
  (cache-busted, no shared impact).
- **Phase 2 (target-specific):** sink mapping + detonation hand-off (SSRF/XSS/cache/XXE) + impact + rating
  (OOB/shared-cache impact is approval-gated via the owning class).

## Safety
ESI runs at the EDGE, so a careless `esi:include` can reach internal infrastructure or poison a shared
cached fragment that hits real users. Keep every primitive BENIGN (a nonce var / a collaborator callback —
never an internal exfil or a live-service include); **scope ESI probes to a unique cache-buster path/param
you control** so a processed fragment is never cached onto the real page; use the scope OOB collaborator for
includes; get **approval** before any include that reaches an internal target or any shared-cache impact;
prefer short-TTL / request purge; record in `cleanup.md`. Per `_contract/roe-gate.md`.
