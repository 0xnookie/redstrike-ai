# Content Discovery — completion review (MECHANICAL gate)
# Inherits _contract/review-base.md. Run: python skills/_contract/verify_completion.py --skill skills/content-discovery --out <out_dir>
# Recon feeder → liveness only, no verify.md.

- [ ] A — Crawl
  - [ ] A.1 `crawl.txt` non-zero
- [ ] B — Endpoints
  - [ ] B.1 `endpoints.txt` non-zero
- [ ] C — Params
  - [ ] C.1 `params.txt` non-zero
  - [ ] C.2 `redirect_candidates.json` valid JSON (redirect leads harvested by NAME *or* URL-ish VALUE; optional — absent only when the crawl yielded zero URLs)
- [ ] D — Custom wordlist
  - [ ] D.1 `custom_wordlist.txt` non-zero
- [ ] E — Consolidated
  - [ ] E.1 `content.json` valid JSON
- [ ] F — Summary
  - [ ] F.1 `summary.md` non-zero
- [ ] G — Logs
  - [ ] G.1 `logs/` populated
- [ ] H — Recon-depth DECLARATION (discovery-completeness floor) — **per live host**
  - [ ] H.1 `recon_depth.json` declares, for EACH live host in `host-discovery/host_discovery.json`, that
        every discovery RUNG either RAN (with evidence) or recorded an explicit blocker/skip reason:
        `dir_file_bruteforce` · `build_artifact_probe` · `historical_urls` · `param_mining` · `recursive_mount` ·
        `method_matrix` (per-route GET/POST/PUT/PATCH/DELETE/OPTIONS — a GET-only map misses the method-gated
        POST/PUT/DELETE handlers that feed BOLA/BFLA/forbidden-bypass).
        A crawl-only pass with an absent/shallow declaration is INCOMPLETE recon, **not a mapped host** — the
        engagement completion gate (`verify_completion.py --engagement`) HARD-fails a live host whose rungs
        neither ran nor blocked (symmetric to the white-box app-model gate). This is the forcing function
        that stops a shallow crawl from reading 100% green while most of the surface goes undiscovered.
  - [ ] H.2 **AUTHED-SURFACE rungs — required per host WHEN test identities exist** (authz-context /
        api-context declares an identity, or accounts were self-provisioned). The post-login surface is where
        most access-control/BOLA/workflow/business-logic bugs live, so `recon_depth.json` must ALSO declare —
        per live host — that `authenticated_crawl` (log in per identity, crawl the post-login surface) and
        `state_flow_map` (map multi-step flows + an authed-vs-unauth diff) each RAN (with evidence) or recorded
        an explicit blocker (a login that failed, a step unreachable in-scope). With identities in hand, the
        completion gate HARD-fails a host whose authed surface is unmapped (`authed-surface-unmapped`). With
        **no identity available it is a recorded blocker, not a silent skip** — there is no authed surface to
        map, so these rungs are not required.
- [ ] I — API-SPEC artifact (surface-explosion feeder) — **when a machine-readable API spec is discovered**
  - [ ] I.1 Any in-scope OpenAPI/Swagger (v2/v3; `/openapi.json`, `/swagger.json`, `/v3/api-docs`, …) or
        GraphQL schema (introspection JSON or an SDL file) discovered during the crawl/build-artifact probe is
        SAVED under `api_specs/` (prefer the JSON form). `scripts/surface.py --plan` LOADS it and EXPLODES
        every documented operation × method × parameter (+ role/scope) into first-class surface elements — so
        the BOLA/BFLA/injection/authz gates see the full spec'd surface (often 10–100× the crawlable surface),
        not just the handful of endpoints the crawler reached. Emitting the spec is the forcing function that
        makes the recall denominator honest. (Optional — a spec-less target has none.)
- [ ] J — /REVIEW SKILL → any unchecked ⇒ re-run

<!--
recon_depth.json shape (per live host, one record each) — a rung is SATISFIED when it RAN with evidence, or
carries an explicit blocker/skip reason (an honest "couldn't, because X"). The AUTHED-SURFACE rungs
(authenticated_crawl / state_flow_map) are REQUIRED only when test identities exist; with no identity they are
not required (there is no authed surface to map):
{
  "engagement": "<id>",
  "hosts": [
    { "host": "app.example.com",
      "rungs": {
        "dir_file_bruteforce":  { "ran": true,  "evidence": "ffuf custom+raft, 5k reqs, 12 hits" },
        "build_artifact_probe": { "ran": true,  "evidence": "asset-manifest 404, robots 200, sitemap 404, /.well-known 404, source-maps none, /openapi.json 200 -> saved to api_specs/" },
        "historical_urls":      { "ran": true,  "evidence": "gau 318 urls merged into crawl.txt" },
        "param_mining":         { "ran": true,  "evidence": "arjun on 8 endpoints, 3 new params" },
        "recursive_mount":      { "ran": true,  "evidence": "recursed /app SPA mount + /widget" },
        "method_matrix":        { "ran": true,  "evidence": "swapped GET/POST/PUT/PATCH/DELETE/OPTIONS across 41 routes; OPTIONS enumerated allowed verbs; found PUT /api/orders/{id} + DELETE /api/users/{id}" },
        "authenticated_crawl":  { "ran": true,  "evidence": "logged in as low-user + admin (persisted cookie jar), 64 post-login urls crawled" },
        "state_flow_map":       { "ran": true,  "evidence": "mapped checkout/coupon/reset flows; authed-vs-unauth diff surfaced /admin/* + /api/orders" }
      } },
    { "host": "static.example.com",
      "rungs": {
        "dir_file_bruteforce":  { "blocked": "WAF blocked 100% of brute-force requests (transport)" },
        "build_artifact_probe": { "ran": true, "evidence": "robots 200, no manifests" },
        "historical_urls":      { "ran": true, "evidence": "gau 0 urls" },
        "param_mining":         { "skipped": "static asset host, no params/forms" },
        "recursive_mount":      { "ran": true, "evidence": "no sub-mounts found" },
        "method_matrix":        { "ran": true, "evidence": "OPTIONS on 3 static routes; only GET/HEAD allowed, no state-changing verbs" },
        "authenticated_crawl":  { "skipped": "no identity available for this host (recorded blocker, not a silent skip)" },
        "state_flow_map":       { "skipped": "static asset host, no authed workflow" }
      } }
  ]
}

api_specs/ (surface-explosion feeder): save every discovered machine-readable API spec here, preferring its
JSON form; scripts/surface.py --plan auto-loads + explodes them into the surface ledger:
  api_specs/openapi.json          (OpenAPI v3 / Swagger v2 — the whole paths × methods × parameters surface)
  api_specs/swagger.json          (Swagger v2 alternative name)
  api_specs/schema.graphql        (GraphQL SDL — every Query/Mutation/Subscription field + args)
  api_specs/graphql_introspection.json  (a {__schema{...}} introspection result)
A YAML spec is parsed when PyYAML is present (else a minimal stdlib subset); emit the JSON form when in doubt.
-->

<!-- machine-readable manifest for verify_completion.py -->
```json
{
  "manifest_version": 1,
  "skill": "content-discovery",
  "artifacts": [
    { "id": "A.1", "path": "crawl.txt", "type": "text" },
    { "id": "B.1", "path": "endpoints.txt", "type": "text" },
    { "id": "C.1", "path": "params.txt", "type": "text" },
    { "id": "C.2", "path": "redirect_candidates.json", "type": "json", "required": false },
    { "id": "D.1", "path": "custom_wordlist.txt", "type": "text" },
    { "id": "E.1", "path": "content.json", "type": "json" },
    { "id": "F.1", "path": "summary.md", "type": "text" },
    { "id": "G.1", "path": "logs", "type": "dir" },
    { "id": "H.1", "path": "recon_depth.json", "type": "json", "required": false },
    { "id": "I.1", "path": "api_specs/*", "type": "glob", "min_matches": 1, "required": false }
  ]
}
```
