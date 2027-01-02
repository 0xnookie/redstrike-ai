# Changelog

All notable changes to Redstrike AI are documented here. Releases follow [Semantic Versioning](https://semver.org/)
and tags are `vMAJOR.MINOR.PATCH`; the release workflow verifies the tag against `cli/redstrike_cli/__init__.py`
and extracts the matching section below for GitHub Release notes.

## [Unreleased]

### Added

- **Prototype-pollution & business-logic depth (PortSwigger audit, Tier-2 batch 5 — closes Tier-2).**
  **Prototype pollution** (`skills/prototype-pollution/refs/prototype_pollution_payloads.md`): two server-side
  blind-SSPP detection oracles — **JSON-spaces override** (`{"__proto__":{"json spaces":10}}` → indented
  `res.json()` output) and **charset/status/content-type override** — plus **PP-via-browser-API gadgets**
  (`Object.defineProperty` descriptor pollution; `fetch()` request-init pollution injecting method/headers/body).
  **Business logic** (`skills/business-logic/refs/logic_flaw_patterns.md`): a new **email-handling-invariants**
  section — domain-allowlist bypass via parser discrepancies (`a@evil.com@company.com`, encoded-word, comment,
  quoted local part, length-truncation), register-then-change-email, and sub-addressing/unicode collisions —
  explicitly distinguished from the SMTP/CRLF `email-injection` skill (this is email validation/identity logic).
- **Protocol / request-layer depth (PortSwigger audit, Tier-2 batch 4).** Three gaps, ref/checklist additions:
  **GraphQL alias / array-batch brute-force** (pack N aliased guarded calls in one request to bypass a
  per-request rate limit — distinct from the existing alias-for-authz and DoS-feasibility stances; bounded/benign,
  impact routed to `auth-bypass`/`credential-access` — `skills/graphql/refs/graphql_techniques.md`);
  **Host-header connection-state attack** (first-request routing trusted across a reused keep-alive connection
  — distinct from request smuggling; no desync — plus a Host-trusted-auth-bypass note — `skills/host-header/refs/host_header_payloads.md`);
  and **WebSocket handshake manipulation** (the `Upgrade` is an HTTP GET, so a spoofable trusted header —
  `X-Forwarded-For`/custom — bypasses a handshake access decision; + a 5th trust-model point + XXE added to the
  frame-injection sinks — `skills/websocket/refs/websocket.md` + checklist).
- **Upload & deserialization depth (PortSwigger audit, Tier-2 batch 3).** Two gaps: **upload race condition
  (TOCTOU)** — a new step in `skills/upload-rce/SKILL.md` + checklist for the validate→delete window
  (parallel-burst the stored path via single-packet/last-byte sync, or brute a URL-upload temp dir), cross-ref
  the `race-condition` skill; and **deserialization "exploit via the app's own functionality"** (the non-gadget
  technique) — `skills/deserialization/SKILL.md`: when a serialized object carries a filesystem/command FIELD
  the app's own magic-method op acts on, re-typing it to an attacker path is arbitrary file read/delete/write
  with NO gadget chain (benign read first; destructive variants approval-gated; cross-ref `code-audit` §3g).
- **Injection arsenals deepened (PortSwigger audit, Tier-2 batch 2).** Closes three technique gaps the swarm
  found, all ref-content additions (the matching escalation rungs shipped earlier): **NoSQL unknown field-NAME
  enumeration** (`$where`+`Object.keys(this)` bounded char-walk + `$exists` dictionary probe —
  `skills/nosql-injection/refs/nosql_payloads.md`) which the `$regex` value-extraction never covered;
  **OS-command output-redirection to a web-served file** (`; id > <webroot>/rs_<rand>.txt` then GET it — the
  channel for no-output + no-egress but a writable web dir; `skills/injection-context/refs/injection_payloads.md`);
  and **SQLi WAF bypass via XML / numeric character-reference encoding** (`&#x53;ELECT` inside an XML/SOAP body
  that the parser decodes after the WAF inspects it — `skills/sqli-context/refs/sqli_payloads.md`).
- **Authentication coverage deepened (PortSwigger audit, Tier-2 batch 1) — `skills/auth-context/refs/auth_techniques.md`
  + `skills/auth-bypass/checklist.md` + `scripts/escalation.py`.** Adds the auth-hardening-bypass techniques
  the swarm found missing: **flawed brute-force-protection bypass** (multiple-credentials-per-request JSON
  array; lockout/IP-counter reset via a spoofed forwarding header; lockout-message enumeration — detection-only,
  confirm-then-stop), **2FA flawed verification logic** (code not bound to the account → verify your own OTP,
  swap the victim's account id mid-flow), **username-enumeration oracles** expanded to four (message / response
  / timing / account-lock), and **"remember me" cookie cracking** (decode `base64(user:hash)` → offline-crack
  or forge). The `auth` escalation ladder gains `mfa-logic-swap` / `brute-force-protection-bypass` /
  `remember-me-crack` rungs + a `rate-limited`→bypass promotion. All benign/test-account-scoped (no real
  brute-force); no new skill or executor.
- **Target-infrastructure graph (`scripts/infra_map.py` → `target_infrastructure.json`) — the backend for a
  unified "whole infrastructure of a target" console view.** A post-recon aggregator (mirroring
  `target_model.py` / `notebook.py --plan`: idempotent, best-effort, `inputs_seen` audit, `ledger_owner`
  const — NOT a ledger, NOT a finding producer) that stitches the recon feeders into ONE typed node/edge
  graph with stable, joinable ids and per-fact provenance: `host`/`ip`/`net` → `service` (port) → `tech` →
  `cve`, plus `endpoint` (with `surface_ref` back to the surface ledger), `dns`, `cloud_asset`, `cert` and
  `finding` nodes. Crucially it folds in the recon facts that previously never reached the console at all —
  non-HTTP services (`service-enum/services.json`), cloud assets (`cloud/cloud_enum.json`), TLS/cert facts
  (`tls-attacks/tls_tests.jsonl`) and full DNS records (`subdomain-takeover/dns_records.json`) — via tolerant
  readers that no-op when a feeder is absent. New `skills/_contract/target_infrastructure.schema.json`;
  `scripts/console.py` now serves + lenient-validates `target_infrastructure.json`.
- **Console Infrastructure view (`console/app/infrastructure`)** — renders `target_infrastructure.json` as a
  single "whole infrastructure of a target" page: a KPI strip (hosts / open ports / tech / CVEs+KEV /
  DNS+dangling / cloud), per-layer filter toggles, and a host-rooted inventory where each in-scope host
  (most-exposed first) expands to its IPs, services, tech, matched CVEs (KEV-flagged), endpoints, DNS records
  (dangling-flagged), certs, cloud assets and findings — every row cross-linking into the existing host /
  endpoint / finding drawers. Facts with no host anchor (orphan cloud assets / unlinked findings / DNS) are
  surfaced separately so nothing the engine found is dropped. New pure, unit-tested `console/lib/infrastructure.ts`
  builder; wired into the store + nav (Sidebar + command palette).

### Fixed

- **Escalation ladders: fixed four still-mis-routed classes + thickened seven to match their refs
  (`scripts/escalation.py`; PortSwigger coverage-audit follow-up).** `crlf-injection` & `esi-injection`
  resolved to the **SQL** family (their names contain the `"injection"` substring), `host-header` fell through
  to the **vacuous generic** ladder, and `parameter-pollution` got the **authz/IDOR** ladder — so the recall
  gate's `shallow-clear` remediation handed them nonsense techniques. Each now has its own grounded ladder
  (`crlf` / `esi` / `host-header` / `hpp`). Separately, seven existing ladders were thinner than the arsenals
  they gate and now carry the techniques they lacked: `command` (+output-redirection-to-web-file), `xxe`
  (+XInclude, +local-DTD-reuse), `nosql` (+syntax-injection, +time-based, +field-name-enum via `Object.keys`),
  `smuggling` (+CL.0/0.CL, +discrepancy-first), `cache` (+unkeyed-cookie, +parameter-cloaking), `race`
  (+partial-construction, +session-token-per-request, +connection-warming), `proto` (+browser-API gadgets,
  +constructor-bypass, +SSPP oracle) — plus new blocker→technique promotions. Recall-positive only (a
  longer/correct ladder can only add honest work, never hide it); selftest + `test_escalation.py` extended.
- **Escalation ladders are now class-specific — `command-injection` / `ssti` / `deserialization` / `xxe*` /
  `prototype-pollution` / `nosql-injection` / `ldap-injection` / `path-traversal-lfi` were all mis-routed to the
  SQL family** in `scripts/escalation.py`, so the recall gate's `shallow-clear` remediation handed (for example) a
  command-injection hunter SQL-UNION column-derivation and SQL WAF-toggle advice. Each now has its own grounded
  ladder (command-separators / `${IFS}` / time-based-blind / arg-injection for command-injection; engine-fingerprint
  + sandbox-escape for SSTI; parameter-entities + OOB-external-DTD for XXE; etc.). Additionally `ssrf`,
  `request-smuggling`, `cache-poisoning`, `open-redirect` and `race-condition` — which previously fell through to
  the vacuous 3-step `generic` ladder — get real class-specific ladders (SSRF: protocol-smuggling / IP-encoding /
  DNS-rebinding / cloud-metadata; smuggling: CL.TE–TE.CL variants + safe timing-self-canary; etc.), with
  family-appropriate blocker→technique promotions. Recall-positive only: a longer ladder can move a class from
  `clear` to `escalate` (more honest work), never the reverse.

### Changed

- **Depth-substance bar raised for the hard parser/desync classes** (`skills/_contract/routing-map.json`): `xxe`
  and `request-smuggling` now require `min_attempts: 5` (was the default 4), matching `sqli`/`xss`, so a shallow
  4-attempt clear on these high-difficulty classes can no longer masquerade as exhaustive.

## [0.6.0] - 2027-01-01

### Changed

- **`code-audit` novel-logic depth — four new compositional bug families seeded (`refs/code_audit.md`
  §3e–§3h).** Continues the `code-audit` novel-logic elevation begun by §3d (validation/execution desync):
  adds **§3e application object/request-cache poisoning** (poison an app-INTERNAL object/request cache a
  privileged reader trusts — distinct from the HTTP/edge shared cache owned by `cache-poisoning`),
  **§3f dynamic dispatch / variable action-name** (an attacker-assembled hook/callback/method/dispatch name
  steering execution to an unintended privileged handler — the sink is *selected* by data, so taint-to-sink is
  blind), **§3g privilege-gadget chains** (escalate an under-powered primitive — read-only SQLi / single write /
  cache poison — via the app's own privileged ops with no textbook escalation; each leg a confirmed finding,
  seeds `attack-chain-discovery`), and **§3h dependency/vendored-source descent** (descend into in-tree library
  source for sink reachability; a clean version-match is not a refutation). Each is a reasoning-not-grep pattern
  over the *existing* white-box surface (no new surface-element type, schema, routing, or reviewer change), worked
  against the same GPT-5.6 WordPress-RCE chain as §3d. Wired into `SKILL.md` step 7 + the non-grep class list +
  DATA/RAG, and `checklist.md`. Refs + template only; `validate.py` PASS, reviewer-discipline 105/105, SCOREBOARD
  + lure-suite no drift.
- **`code-audit` activation de-gated — new `source:obtainable` signal lets the white-box novel-logic engine run
  on a BLACK-BOX target whose source is public.** Previously `code-audit` triggered only on `source:available`,
  whose sole producer is `operator` (a human source handoff) — so on a black-box target running public OSS
  (e.g. WordPress core) it never fired, leaving the signature layer and the novel-logic engine disconnected
  islands. Adds the signal **`source:obtainable`** ("a fingerprinted known-OSS stack whose source is publicly
  fetchable") to the closed vocabulary (`routing-map.json` + `signals.schema.json`), produced by the fingerprint
  layer (`cve-intelligence` + `host-discovery`) — the signature→novel-logic edge. `code-audit` now triggers on
  `source:available` **OR** `source:obtainable`; on obtainable-only it runs an **approval-gated + in-scope-gated
  acquisition** (fetch/ingest the fingerprinted OSS at its pinned version into `engagements/<id>/source/`,
  obtainable→available) before auditing — the engine **never auto-fetches source without that gate** (the safe
  default; full auto-acquire is a deliberate non-default), and a declined approval is a gated skip. Wired into
  the orchestrator's white-box path, `code-audit` SKILL/refs (acquisition gate + precondition), and the two
  producer feeders. `validate.py` PASS (`signal_provenance` 67→68), full scripts test-suite green (2260
  passed / 8 skipped), SCOREBOARD + lure-suite no drift.
- **`code-audit` compositional families promoted to FIRST-CLASS enumerated surface elements (the completeness gate
  now forces their closure).** Increment C of the novel-logic elevation. §3d/§3e/§3f were reasoning lenses the
  executor could skip; this makes three of them enumerated `surface.py` work-lists like `state-op`/`authz-route`,
  so the completeness / exhaustion / recall gate HARD-FAILS on an un-examined one instead of letting it pass
  silently. Adds three surface kinds — **`multiplex-seam`** (§3d: a batch/multiplex/middleware seam + its
  validate-key vs execute-key), **`dispatch-site`** (§3f: a computed hook/callback/method/route dispatch + its
  name source), **`cache-rw`** (§3e: an app-internal object/request-cache setter↔privileged-reader pair) — to
  `surface_ledger.schema.json` (the `kind` enum) and `surface.py` (`KIND_ROUTES`, all routed to `code-audit`, plus
  `load_source_surfaces` emission from the new `app_model.multiplex_seams` / `dispatch_sites` / `cache_ops` arrays)
  with selftest coverage. §3g (privilege-gadget chains) and §3h (dependency-source descent) deliberately get NO new
  kind — §3g is composition over the already-enumerated `priv-op` `source-lead`s (gated by `chains.jsonl` /
  `attack-chain-discovery`), §3h records the vendored high-risk dep file as a `high-risk-file` element; a new
  work-list there would be over-engineering. This supersedes the "no new surface-element type" note above for
  §3d/§3e/§3f. Wired into `code-audit` SKILL (model step, surface inventory, discipline, steps 2–3),
  `refs/code_audit.md` (§1 app_model shape, §1b enumerate, §3d–§3h closure lines + §3g/§3h fold notes) and
  `checklist.md`. `validate.py` PASS (the `VALID_KINDS` ↔ schema-enum drift guard stays in sync),
  `surface.py --selftest` OK, full scripts test-suite green (2260 passed / 8 skipped), verify-completion 214/214,
  reviewer-discipline 105/105, SCOREBOARD + lure-suite no drift. **Completes the `code-audit` novel-logic
  hunt-mode elevation (backlog #1 — increments A + B + C).**

## [0.5.0] - 2026-12-31

### Added

- **`service-enum` — non-web service enumeration recon feeder (closes the internal/network footprinting
  gap).** The interrogation layer below `host-discovery`'s port/banner detection: for each non-web service
  host-discovery surfaces (SMB/LDAP/SNMP/NFS/FTP/SMTP/DB/Kerberos/SSH/RDP), it runs the safe, read-only,
  scope-gated probe — SMB null-session + share list, LDAP anonymous bind, SNMP default-community system walk,
  NFS `showmount`, FTP-anon, SMTP VRFY/EXPN + relay self-test, DB version ping, Kerberos pre-auth user-enum.
  It **consumes** the service inventory (does NOT re-scan ports), emits `services.json` + `service_leads.json`
  + `source_provenance.json`, and **routes leads** to their owning executors
  (`exposed-surface`/`credential-access`/`ad-initial-access`/`ldap-injection`/`nosql-injection`) while emitting
  `tech:ldap`/`tech:nosql`/`asset:idp-tenant`/`endpoint:api` from *confirmed* evidence — zero new signal
  vocabulary. The feeder **routes, never detonates** (no crack/brute/dump/mount/write/query/inject here).
  CONDITIONAL — skips with an explicit N/A note on a pure-web target. Recon feeder (SKILL.md + checklist.md +
  review.md + refs, no reviewer); added to `routing-map.json` signal_sources and the orchestrator recon chain;
  README counts updated (139 skills / 34 review-only feeders).
- **`esi-injection` — Edge-Side Includes (ESI) injection hunt (new vuln class).** Closes a real web-class
  gap: an attacker input reflected into a response that an ESI-capable surrogate/edge cache
  (Varnish/Akamai/Fastly/Squid/Oracle) parses, so attacker `<esi:…>` markup executes at the edge. Full
  quint (`SKILL.md` + `checklist.md` + `review.md` + `verify.md` + `refs/esi_techniques.md`) with its own
  independent **`esi-injection-verify`** reviewer agent and Claude Code binding. Routed deterministically on
  the `infra:cache-cdn` signal (produced by `host-discovery`), phase `web`. The class **OWNS the "surrogate
  parsed attacker ESI" proof** — a benign primitive only an ESI processor performs (a resolved `esi:vars`
  value / an `esi` tag stripped vs an inert control tag / an attributable `esi:include` OOB callback) plus a
  causal `esi`-token-break differential, never mere literal reflection — and **routes the detonation** to its
  owning class: `ssrf-*` (`esi:include`), `xss-*` (`esi:vars`→cookie/HTML), `cache-poisoning` (cross-user
  fragment), `xxe-*` (`dca="xslt"`). De-duped vs `xss-*` (literal reflection), `cache-poisoning` (no ESI tag)
  and `crlf-injection` (header split). Added to `routing-map.json` + `vuln-catalog.md`; README counts updated
  (138 skills / 105 executors / 105 reviewers).

### Changed

- **New shared contract `_contract/injection-surfaces.md` — the canonical "cover all carriers" standard for
  injection/reflection executors.** Defines the carrier catalog (query · POST/form body · JSON/XML body incl.
  nested/array + content-type pivot · URL path segment · request headers `UA`/`Referer`/`X-Forwarded-*`/`Host`/
  `Origin`/custom `X-*` · cookies · stored/second-order), the directive to consume the feeders' existing
  per-param `kind` tag (`js-analysis params.jsonl`, `*_context.json`, `x8` header/body mining) rather than
  re-discover, the discipline (same payload family across every carrier before concluding "not injectable"; a
  clean GET probe is an `open-proof-gap` on the other carriers, not a clean negative), and a per-class
  highest-yield-carrier table. Widens WHERE to inject without relaxing any class's proof bar. Pilot-wired into
  `sqli-inband` and `xss-reflected` (the two archetypes — server-side injection + reflection, both previously
  GET-centric); the remaining injection executors are wired in follow-up batches. No routing/reviewer/schema
  change; `validate.py` does not gate `_contract/*.md`.
- **Injection-surfaces rollout, batch 2 — server-side injection family.** Wired `sqli-blind`,
  `command-injection`, `ldap-injection`, and `nosql-injection` to the `_contract/injection-surfaces.md`
  standard (DATA-RAG refs + a carrier checklist line each), each with its class-specific highest-yield carriers
  (SQLi → body/JSON/cookie/path-id/`X-Forwarded-For`; command-injection → body/JSON + `UA`/`Referer`/
  `X-Forwarded-For` into log/shell tools + upload filename; LDAP → login/search FORM fields + query; NoSQL →
  body/JSON operator injection + the form↔JSON content-type pivot). Template wiring only.
- **Injection-surfaces rollout, batch 3 — SSRF / XXE family.** Wired `ssrf-inband`, `ssrf-blind`,
  `ssrf-cloud`, `xxe-inband`, and `xxe-blind` to the `_contract/injection-surfaces.md` standard (DATA-RAG refs
  + a carrier checklist line each). SSRF → the URL can arrive on any carrier (query/body/JSON/path +
  `X-Forwarded-Host`/`Forwarded`/`Referer` headers + webhook/callback config fields); XXE → any XML-parsed body
  (request body/SOAP + SVG/XLSX/DOCX uploads + the form↔XML content-type pivot). Template wiring only.
- **Injection-surfaces rollout, batch 4 (final) — template / path / redirect family.** Wired `ssti`,
  `path-traversal-lfi`, `crlf-injection`, and `open-redirect` to the `_contract/injection-surfaces.md`
  standard (DATA-RAG refs + a carrier checklist line each): SSTI → body/JSON + `UA`/`Referer` into
  server-rendered error/email templates; path-traversal-lfi → path segment + filename/download params +
  `X-Forwarded-*`/`Referer` log-poison; crlf-injection → every carrier reaching a response-header sink; 
  open-redirect → query/body/path redirect params + `Host`/`X-Forwarded-Host`/`Referer`. **This completes the
  framework-wide "cover all injection surfaces" pass** — every injection/reflection executor now tests the full
  carrier set (query/body/JSON/path/headers/cookies/stored), not just GET params. Template wiring only.
- **`esi-injection` now enumerates ALL injection surfaces, not just GET params.** Added `esi_techniques.md`
  §0.5 (injection surfaces — where to place the ESI payload): query/body/JSON/path, **request headers**
  (`User-Agent`/`Referer`/`X-Forwarded-Host`/`X-Forwarded-For`/`Host`/`Origin`/`Cookie`/custom `X-*`, the
  high-yield often-missed surface reflected into error/debug/analytics/admin-log pages), and stored inputs
  rendered onto a cached page (stored-ESI). Previously the methodology named header *values as ESI variables*
  (`$(HTTP_HOST)`) but never directed placing the `<esi:>` payload *through* a header. Each surface keeps the
  `<esiX:>` causality control + benign-primitive + cache-buster discipline, with extra shared-cache gating for
  header/stored vectors. Wired into `SKILL.md` (STEPS + what-we-want + step 3) and the `checklist.md` discover
  ledger. Refs + template only — no routing/reviewer/schema change.
- **`code-audit` seeded with a validation/execution-desync bug family (§3d).** Added a compositional bug-class
  pattern to `refs/code_audit.md` for the "validated on A, executed on B" invariant — the app-layer analog of
  HTTP request-smuggling, which no executor hunted (only transport-layer smuggling + a CTF playbook existed).
  It teaches `code-audit` to hunt the invariant at batch/multiplex endpoints (REST `/batch`, GraphQL
  batching/aliases, JSON-RPC arrays), middleware-vs-handler route-match divergence (the CVE-2025-29927 shape),
  intra-app parse/re-parse desync, and idempotency/cache-key-vs-execution-key drift — by naming the validate-key
  vs the execute-key and tracing both through every error/`continue`/retry branch where they diverge (the
  WordPress `/batch/v1` `$matches`-not-reset-on-`continue` archetype, the seam that opened the GPT-found pre-auth
  core chain). The confirmed desync is owned as the root-cause invariant break and routes its downstream reach
  (pre-auth injection / privileged handler / authz bypass) as a separate chained leg. Wired into `SKILL.md`
  (step 7 + the non-grep class list + DATA-RAG) and the `checklist.md` reasoning ledger. Refs + template only —
  no new surface-element type, routing, signal, reviewer, or schema change; `validate.py` PASS, SCOREBOARD +
  LURE no drift. First grounded increment of the broader code-audit-as-novel-logic-hunt-mode direction.
- **Reviewer-discipline coverage reaches 100% (104/105 → 105/105).** The `esi-injection-verify` reviewer
  (added with the ESI class) had no entry in the reviewer-gate discipline suite, so coverage sat at 104/105.
  Added an `esi-injection` spec to `scripts/gen_reviewer_fixtures.py` (the `reflection-not-execution`
  archetype — the textbook ESI false positive: `<esi:…>` echoed as literal text, never parsed by a
  surrogate — vs a true-positive where the surrogate resolves `esi:vars`/strips an `esi` tag with a causal
  token-break differential), **appended last** to keep every existing `RS-RD-*` fixture id stable. Its
  discipline rule is extracted verbatim from `skills/esi-injection/verify.md` ("ESI was PARSED, not
  reflected"). Regenerated the stamped `fp`/`tp` fixtures + `manifest.json` and the benchmark SCOREBOARD
  (now **105/105**, 100%). Pure test-coverage: no runtime/skill/routing change; `gen_reviewer_fixtures.py
  --check` clean, benchmark gauntlet + `validate.py` reviewer-count reconcile green.
- **`credential-access` deepened to post-ex-neighbour depth (no new class).** The hunt was thin against its
  direct post-exploitation siblings (`linux-privesc`/`windows-privesc` each ship a *collection/enumeration
  spine* feeding a *vector playbook*; `credential-access` had only the playbook half). Added the missing
  **collection spine** `refs/credential_collection.md` — the lowest-risk-first, EDR-aware methodology for
  locating and SAFELY collecting hash/ticket/token material (Linux shadow/SSSD/keyring, Windows/AD
  SAM/LSA/DCC2 offline-export, Kerberos ccache/keytab, app/CI config secrets, cloud/token caches, browser &
  OS secret managers) with a strict redact-fingerprint / delete-after / one-benign-proof discipline and an
  explicit collection→crack/guess feed contract (`cred_enum.json` / `cred_tests.jsonl` shapes). Expanded
  `refs/credential_access.md` with three extended-arsenal sections it lacked: a **hash-identification fast
  path** (identify the format before burning the crack budget), **ticket & token reuse** (pass-the-hash
  /-ticket /-cookie /-token as capability-only, proven-live-then-handed-off, never operated here), and the
  **cross-protocol credential-reuse matrix** (the pivot: a credential recovered in one place → where it
  likely reuses → one benign proof → hand to the owning skill). Wired both refs into `SKILL.md`
  (steps/tools/DATA-RAG) and the `checklist.md` ledger. Refs-only + template wiring — no routing, signal,
  artifact-manifest, reviewer, or finding-schema change; the published `.claude/skills` pointer already
  references `skills/credential-access/refs/` generically.
- **CLI `__main__.py` split into a `commands/` package (behaviour-preserving refactor).** The ~5,000-line
  launcher monolith is decomposed by concern: argument parsing moves to `_parser.py`, the lazy-import proxies
  + shared launcher helpers to `_common.py`, and the 42 command handlers into `commands/`
  (`providers`, `run`, `setup`, `fleet_ops`, `data_sources`, `engagement_ops`, `integrations`, `graph_ops`,
  `basic`). `__main__.py` is now the entry/dispatch layer (parser + `_DISPATCH` + the home/engagement
  glue + `main`) and re-exports the handlers so the historical `redstrike_cli.__main__.<name>` import surface
  is unchanged. No behaviour change: the hot-path lazy-import hygiene (a trivial command never imports the
  autonomous stack) is preserved and still guarded by `tests/test_lazy_imports.py`; the full `cli/tests`
  suite passes unchanged.

## [0.4.0] - 2026-12-29

### Added

- **`redstrike poc-capture` — deliverable-PoC capture-on-confirmation, wired end-to-end.** Builds on the
  video-evidence foundation so a CONFIRMED finding ships human-readable proof. New deterministic engine
  `scripts/poc_capture.py` + `redstrike poc-capture <eng> [--strict] [--plans] [--package] [--json]`
  classifies each confirmed finding as browser-renderable (XSS/clickjacking/CSRF/open-redirect/CORS — wants
  a screenshot + a full PoC video) or terminal (a request/response transcript / recorded cast suffices),
  AUDITS which browser findings still lack their screenshot+video, emits a ready browser-driver capture-plan
  skeleton per gap (`--plans`, `record_video` preset), and writes a delivery manifest for reporting
  (`--package`). Advisory by default (a finding that couldn't be filmed is a recoverable gap — surfaced,
  never a silent "no video"); `--strict` makes it a gate. Wired into the **orchestrator** (new §3.6, before
  reporting), **`browser-exploit`** (sets `record_video: true` + a screenshot action when confirming a
  browser-renderable finding), and **`reporting`** (embeds the screenshot still + references the video in
  the evidence appendix, indexed by the delivery manifest).

- **PoC `video` + `terminal_cast` evidence (deliverable proof — foundation).** Adds two first-class
  evidence artifact types so a confirmed finding can ship a human-readable PoC: `video` (a browser
  screencast of the exploit — e.g. an XSS `alert()` firing — finalized to `.mp4`, else `.webm`) and
  `terminal_cast` (a recorded shell session for a non-visual PoC). Wired through `evidence_capture.py`
  (sealed + custody-stamped like any artifact; non-dynamic, so no execution receipt), the
  `finding.schema.json` evidence enum, the `evidence_ref_gate` artifact allowlist, and `evidence_score.py`
  (a PoC video earns the browser-verification component + counts as independent corroboration; a terminal
  cast counts as independent). The `browser_driver` Playwright backend now records a screencast
  (`record_video` plan flag), transcodes `.webm`→`.mp4` via a feature-detected ffmpeg (degrades to `.webm`
  when ffmpeg is absent — never installs), and deposits BOTH the screenshot and the video as sealed
  evidence on the finding. (The capture-on-confirmation orchestration + delivery packaging follow.)

- **`redstrike digest` command + full resume-first wiring.** Promotes the engagement resume briefing
  (`scripts/engagement_digest.py`) to a first-class CLI command — `redstrike digest <eng> [--host H]
  [--json]` — so the per-host "already probed / observed / found" summary is one command on resume instead
  of a bare script. Broadens the resume-first protocol beyond hunters / bug-bounty to the **orchestrator**
  (`.claude/skills/redstrike` §1) and the **framework executors** (`_contract/framework-base.md`), so every
  engagement path reads the digest first after a session start or context compaction and records recon
  observations as it goes. Completes the resume-dedup work from the prior release.

## [0.3.0] - 2026-12-29

### Added

- **Engagement resume briefing (`scripts/engagement_digest.py`) + recon observations in the probe
  journal.** Fixes re-discovering the same negatives (security.txt, `.well-known`, CORS, already-walked
  endpoints) every time a session starts fresh or the context compacts. Two parts: (1) `probe_journal.py`
  gains a second record kind — recon **observations** (`--observe --host h --path /.well-known/security.txt
  --status 200 --observation standard_file`) with a before-probe lookup (`--check-observed`), host-scoped
  and carrying no verdict so the negative-probe firewall is untouched; (2) a new read-only aggregator,
  `engagement_digest.py`, assembles a compact per-host "already probed / observed / found" briefing from the
  records that already exist (probe journal, `rs_http` `http_log.jsonl`, the proxy Site Map,
  findings, the coverage ledger) — it owns no new log, so it can't drift from or duplicate them. The
  `hunter-base` and `bug-bounty` contracts now tell the agent to read the digest first on resume, record
  observations as it goes, and drive manual/degraded probes through `rs_http` (not raw `curl`) so they feed
  the digest. Advisory only — deprioritizes re-work, never gates or marks coverage.
- **Governed kill-chain / attack-path recorder (`redstrike kill-chain`).** During an authorized
  engagement, record post-exploitation progression as an append-only, **secret-redacted**
  `runtime/kill_chain.jsonl` and **project it onto the objective DAG** as a chain of nodes — so a
  multi-step compromise (recon → privesc → lateral-movement → … ) becomes an auditable attack path
  tied to confirmed findings. Subcommands: `record` / `list` / `summary` / `project`; phases follow
  the ATT&CK enterprise tactic order; every entry point refuses without a signed `scope.yaml`. Adds
  `kill-chain` as a first-class objective-DAG node kind (`scripts/kill_chain.py`,
  `scripts/objective_dag.py`).
- **Console kill-chain panel (data layer).** The read-only console serves a new
  `/e/<id>/kill_chain.json` route (summary + redacted steps) via `console.kill_chain_report(...)`,
  ready for the front-end panel. *(The React bundle under `console/` still needs a `npm run build`
  to render the panel visually; the data endpoint is live now.)*
- **Isolated lab-network containment (`redstrike isolated-net`).** Create/list/remove an
  **egress-blocked** (`docker network --internal`) per-engagement network for authorized lab targets,
  so a compromised target has no route off the host. Reuses the hardened-runner posture (no docker
  socket, no `--privileged`, no host networking); dry-run by default, `--run` to execute, scope-gated
  (`scripts/isolated_net.py`).
- **Governed range / workload control plane (`redstrike range`).** A scope-bound, allowlisted,
  audited lifecycle manager for opt-in hardened lab fixtures on an engagement's egress-blocked
  network: `list`, `plan`, `up`, `down`, `status`, `teardown`. Fixed in-code catalog
  (`web-fixture`, `redis-fixture`) only; every container runs read-only, `--cap-drop ALL`,
  `no-new-privileges`, non-root, tmpfs-only, with CPU/memory/PID caps and no host ports/bind mounts/
  docker socket; dry-run by default (`--run` executes docker); ownership-checked teardown; audit log
  at `runtime/range_control.jsonl` and state at `runtime/range_state.json`. Explicitly not a C2 or
  attack-execution orchestrator (`scripts/range_control.py`, `cli/RANGE-CONTROL.md`).
- **More session-import sources (`redstrike session import --from-burp / --from-jar`).** The
  authenticated-session importer now ingests a session the operator acquired by hand as a **Burp/Caido
  "save items" XML export** (Cookie/Authorization lifted from the base64 request blocks) or a **Mozilla/
  Netscape cookie-jar file** (browser-extension / `curl -c` export), in addition to the existing browser
  "Copy as cURL" paste. All three flow through the same gitignored creds store + `auth.env` materialize +
  JWT/live liveness, so CAPTCHA/SSO-gated targets the loop can't log into itself become testable from an
  operator-supplied session (`cli/redstrike_cli/session_sources.py`).
- **SPA / wildcard-routing false-positive filter (`scripts/spa_filter.py`).** Content-discovery over a
  single-page-app / CDN-fronted host returns the same `200` + body size for every path (the catch-all
  shell), turning one wall into dozens of phantom "hits." This groups discovered paths by response
  signature (status, length[, title]) and marks any signature shared across ≥ N distinct paths as
  wildcard noise — reading ffuf / httpx / feroxbuster / generic JSONL / TSV, with a `--tolerance` for
  near-equal sizes. Referenced from the `content-discovery` skill.
- **OAuth/OIDC discovery surface mapper (`scripts/oidc_discover.py`).** Parses a fetched
  `.well-known/openid-configuration` or `oauth-authorization-server` document into the advertised
  endpoints, grant/response types, PKCE methods and client-auth methods, and flags probe candidates
  (public-client, PKCE-unenforced, implicit/hybrid, device flow, `alg:none`) — each naming the
  `oauth`-skill oracle that confirms it live. Engagement-generic (Ory/Entra/Okta/Auth0/Keycloak share
  the shape); parse-only, sends nothing. Referenced from the `oauth` skill.
- **Open-redirect / `return_to` bypass matrix (`scripts/redirect_matrix.py`).** Turns the hand-rolled
  "six curl variants" into one deterministic invocation: for a target URL + redirect param it emits
  every bypass family (slash/scheme obfuscation, encoding tricks, userinfo-`@` and host-embedded
  allowlist bypasses, optional client-sink and CRLF) across the placements a `return_to` can ride
  (query / path / header / cookie), mirroring the `open-redirect` skill's `redirect_payloads.md` and
  emitting its record schema. Sends nothing; drive each case through the authed session for a post-auth
  `return_to`. Referenced from the `open-redirect` skill.

## [0.2.0] - 2026-12-28

### Added

- **Zero-config Windows/macOS Docker path.** When an autonomous run auto-routes into the Kali image, it
  now (a) **offers to build the image** if it isn't present yet — a y/N prompt on an interactive run, or
  a one-line build hint on a headless one (never a silent heavy build) — and adds **`redstrike container
  build`** (wraps `docker compose -f docker/docker-compose.yml build`); and (b) **reuses the engine auth
  you already have** — any `CLAUDE_CODE_OAUTH_TOKEN` / `ANTHROPIC_API_KEY` / `ANTHROPIC_AUTH_TOKEN` /
  `ANTHROPIC_BASE_URL` / `ANTHROPIC_MODEL` in your shell is forwarded into the container **by name**
  (Docker inherits the value at runtime; the secret never appears in the argv, process list, or printed
  plan), so `docker/.env` is optional. A Linux/Kali host still needs none of this — it runs locally. New
  probe `preflight.docker_image_present()`; `engage_container.build_run_argv(passthrough_env=…)`.
- **Auto-containment for autonomous runs on hosts without an OS sandbox (3-tier launch policy).** An
  autonomous `redstrike run` now follows: **(1)** a live OS sandbox (WSL2/Linux with bwrap + socat) runs
  the engagement locally, confined, as before; **(2)** on a host with no OS sandbox that is *not* Linux
  (e.g. native Windows / macOS), the run **auto-routes into the hardened Kali Docker image**
  (`redstrike-ai:latest`) — the full tool roster and the engine are baked in, so a Windows operator needs
  only Docker Desktop, not a WSL2/Linux install; **(3)** if Docker is unavailable, the run proceeds
  locally **unconfined** with a loud warning (the scope gate is the only boundary). Native Windows
  autonomous runs are therefore no longer fail-closed-refused by default. A `require_confinement`
  engagement is unchanged — it still refuses unless `--allow-no-sandbox` records an audited override
  (Docker does not substitute for the required OS network boundary). New flags: `--no-container` (opt out
  of the auto-route; run locally unconfined) and `--container-env-file PATH` (engine auth for the routed
  container; defaults to `docker/.env` if present). The routed container is stamped
  `REDSTRIKE_IN_CONTAINER=1` so it never nests a second container. New preflight probes:
  `preflight.on_linux()`, `preflight.docker_available()` (a read-only `docker info` check), and
  `preflight.in_container()`.
- Interactive **console** for the home screen (bare `redstrike` on a TTY), modeled on a chat-style
  TUI: a **slash-command palette** (type `/` for a live, filterable list — `/open /new /status
  /verify /doctor /models /onboard /console /refresh /help /quit`; `/doctor`, `/status <id>`,
  `/verify <id>`, `/models` and `/console` run the matching subcommand in-process), a persistent
  **status footer** (`redstrike · N engagements · engine · model`), and command history (↑/↓).
  Raw-key mode is used only on a real terminal and auto-falls back to the existing line-based menu
  when a tty/termios is unavailable or `REDSTRIKE_NO_RAW=1` is set — the slash commands also work by
  typing them (`/doctor`↵) in line mode.
- `redstrike onboard` — guided first-run setup: pick the engine, run the `doctor` preflight (engine ·
  auth · platform · tools), and choose + persist a default model. Also reachable as `/onboard` in the
  console. It never authorizes a test — every engagement still needs its own signed scope.
- `redstrike completion <bash|zsh|fish>` — shell tab-completion. A thin stub delegates to a hidden
  `__complete` resolver that introspects the parser for subcommand names, per-command flags, and
  positional `choices`, and completes live engagement ids from `engagements/`.
- `redstrike --version` / `-V` (root alias; the rich `version` subcommand stays).
- `redstrike status --json` — machine-readable scope + findings summary (mirrors the human view).
- Global `--debug` flag (and `REDSTRIKE_DEBUG=1`): print the full traceback on an unexpected error.

### Changed

- `--help` is grouped by area with a readable usage line (the 35-subcommand brace dump is collapsed to `<command>`).

### Fixed

- **Autonomous money-burn loop on repeated approvals.** An autonomous run could resume indefinitely —
  deferring a slightly-different command each leg and spending its whole `--max-budget-usd` for zero
  coverage — because a newly-queued operator approval was counted as "progress" (`made_progress`),
  defeating the no-progress and blocked-on-approval breakers. A deferral is now treated as *pending
  work*, not advancement: a leg whose only output is a deferral correctly parks the run as
  `blocked-on-approval` (and the `--auto-resume` supervisor holds for `redstrike approve`) instead of
  looping.
- **Passive DNS recon deferred for approval in autonomous mode.** `dig` / `host` / `nslookup` against
  an in-scope host now PASS the scope gate in defer mode (they are read-only, reach only a resolver,
  and mutate nothing) instead of stalling the hunt before recon could start. The strict segment
  discipline still defers any compound that mixes in a non-passive head, and out-of-scope / mutating
  commands still take precedence.
- `redstrike doctor` tool roster rendered mojibake (`âœ—`/`âœ“`) on Windows — the shelled-out
  `doctor.sh` output is now decoded as UTF-8.
- **`redstrike doctor` / `redstrike install` leaked a raw `execvpe(/bin/bash) failed` WSL error on
  native Windows** when `bash` resolved to the WSL relay shim but no WSL Linux distro was installed.
  Both now probe whether the found `bash` can actually run a shell (`preflight.bash_usable`); on native
  Windows with no usable bash they skip the local roster path and point the operator at the hardened
  Kali Docker image (build it, then autonomous runs auto-route into it) instead of surfacing the WSL
  error. A working bash (git-bash / WSL distro / Linux) still runs the roster as before.
- Unexpected handler errors and Ctrl-C now produce a clean one-line message + conventional exit code
  (130 on interrupt) instead of a raw Python traceback.

## [0.1.0] - 2026-12-22

### Added

- **Scoped, gated engagement launcher** (`redstrike`): interactive and autonomous Claude Code runs with an
  authorization record, scope projection, PreToolUse scope gate, OS network-confinement preflight, approval
  defer/approve/resume loop, fleet supervision, and diagnostics.
- **Trust and provenance spine**: deterministic completion and coverage gates, per-class independent reviewers,
  finding contract (positive PoC + equivalent negative control + expected-vs-observed + CVSS 3.1), objective DAG,
  engagement-start workflow/skill/agent pinning, and MCP server config/tool-descriptor pinning.
- **Engagement intelligence**: multi-provider model selection and failover pool, cost/token attribution, adaptive
  coverage profiles, fresh-context handoff, durable state store, local loopback models, and the read-only web
  console with an opt-in localhost control plane.
- **Vulnerability coverage**: skills and reviewer agents across web, API, cloud, Active Directory, container,
  mobile, wireless, IoT, AI-agent, and smart-contract classes, with context feeders and a deterministic routing map.
- **Benchmark proof**: contamination-resistant flag-oracle labs, FP-trap false-positive discipline fixture,
  XBEN scorecard and protocol cards, CVE-Bench solver bridge and runbook, and a stdlib flag-oracle harness.
- **Security boundary**: `doctor --security`, loopback bind guards, first-class `container`/`egress` wrappers,
  and the lure-resistance suite.
- **Turnkey demo + agent surfaces**: `redstrike demo` offline fixture engagement, `redstrike mcp serve` scoped
  stdio MCP server with audit logging, and `redstrike skill list|lint|test|add` Agent Skill packaging.
- **CI/CD**: reusable `redstrike-scan` GitHub Action wrapping diff-scoped CI mode with SARIF/JUnit exports and
  severity/new-finding/wall-clock budgets, SemVer release workflow with changelog notes, SHA256SUMS, and a
  CycloneDX 1.5 SBOM, plus console unit tests in CI.
