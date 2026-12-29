# Vuln Category Catalog — every category gets its own agent

The rule: **every vulnerability category has its own agent.** No monolithic "web scanner."
An agent owns one coherent way of *confirming* a bug, so its `verify.md` gauntlet stays sharp
and its false-positive checks are specific. Generalize the XSS pattern across the catalog.

## The split rule (family vs. single agent)

A category is built one of two ways:

- **Compound → a family:** a shared `<class>-context` feeder + one agent per variant, when the
  variants need **different confirmation methods** but **share recon/attack surface**. XSS is the
  archetype (`xss-context` → reflected / stored / dom / blind — four different confirmations, one
  injection-surface analysis). Build the feeder first; each variant chains FROM it.
- **Atomic → a single agent:** one quad/quint, no feeder, when **one confirmation method** covers
  the category (e.g. CSRF, open redirect, clickjacking).

Decision test: *do the variants confirm differently but recon the same?* → family. Otherwise single.

## Two-tier recon

```
GLOBAL surface recon (once/engagement, IN ORDER)          PER-CLASS context feeders    VARIANT / CATEGORY agents
osint ─▶ host-discovery ─▶ content-discovery ─▶ js-analysis*  ─▶  <class>-context  ─▶  <class>-<variant>
                                                                      (recon: review.md only) (findings: review.md + verify.md)
```

\* **`js-analysis` is CONDITIONAL and DOWNSTREAM, not parallel.** Run it only when the target serves
client-side JS; for a pure API / JS-less target, skip it with an explicit N/A note (as recon still covers
the surface via host + content discovery). It consumes host-discovery (live hosts) and content-discovery
(crawled JS URLs). Its extracted endpoints/params MAY re-enrich content-discovery's `custom_wordlist.txt`
on an OPTIONAL second pass — an enrichment, **not** a precedence, so recon stays acyclic.

Global recon runs once per engagement. Each `<class>-context` feeder specializes that surface for
its class (injectable params, URL-fetching sinks, object references, XML endpoints, …). Variant
agents consume the feeder and produce findings. The **orchestrator** routes targets to the relevant
class feeders **deterministically** from [`routing-map.json`](routing-map.json) — each category declares
the recon signals that trigger it — and `scripts/coverage.py --plan` records the result in a per-engagement
`coverage_ledger.json`, so every category is `attempted` / `skipped (reason)` / `n/a` and **none is skipped
silently**. See **Deterministic routing & coverage ledger** below.

## Contract

Every agent — feeder or variant, every category — is built on `_contract/README.md`:
interview header, `checklist.md` (load-bearing), `review.md` (+ manifest, `verify_completion.py`),
and `verify.md` **iff** it emits `findings.json`. Active categories import `_contract/roe-gate.md`.
Findings use `_contract/finding.schema.json`; feeders define a `<class>_context.schema.json`.

## Deterministic routing & coverage ledger

Routing is a function, not a judgment call. [`routing-map.json`](routing-map.json) is the single source of
truth: each catalog category declares the recon **signals** that route it, its **phase** (`web` / `ai-llm` /
`web3` / `internal-ad` / `post-exploitation` / `cloud` / …), and whether it is **baseline** (always run).
[`scripts/coverage.py`](../../scripts/coverage.py):

- `--plan --signals <file|-> --phases web[,…] --engagement <dir>` → writes `<dir>/coverage_ledger.json`
  (schema: [`coverage_ledger.schema.json`](coverage_ledger.schema.json)). Every category becomes `pending`
  (routed → must run), `skipped` (no trigger matched — **with a stated reason**), or `n/a` (phase out of
  scope). No signals ⇒ attempt everything in scope (recall-safe default). This wired the formerly
  un-triggered executors — `nosql-injection`, `ldap-injection`, `prototype-pollution`, `race-condition`,
  `parameter-pollution`, `crypto-attacks`, `tls-attacks`, `supply-chain`, `ci-cd-exploitation` — into real triggers.
- `--validate --engagement <dir>` → **fails** if any map category is missing from the ledger or left
  `pending` (a routed class that never ran). `verify_completion.py --engagement` also surfaces gaps as
  warnings; `scripts/validate.py` (CI) keeps the map in sync with the skill set and runs the self-test.

The rule: **"not attempted" is a first-class, visible state.** A class that never ran and a class that
ran-and-found-nothing must not look the same.

## Catalog (OWASP-aligned)

Legend: Pattern = family (feeder+variants) or single. Status: ✅ built · ◻ planned.

| Category | OWASP | Pattern | Feeder | Agents | Status |
|---|---|---|---|---|---|
| **XSS** | A03 Injection | family | `xss-context` ✅ | `xss-reflected` ✅ · `xss-stored` ✅ · `xss-dom` ✅ · `xss-blind` ✅ | ✅ complete |
| **SQL injection** | A03 | family | `sqli-context` ✅ (injectable params, DBMS fingerprint, query context) | `sqli-inband` ✅ (error+union) · `sqli-blind` ✅ (boolean+time+oob) | ✅ |
| **Command / code / template injection** | A03 | family | `injection-context` ✅ (reflective sinks + tech fingerprint) | `ssti` ✅ · `command-injection` ✅ · `deserialization` ✅ (code-injection via ssti/cmdi) | ✅ |
| **SSRF** | A10 | family | `ssrf-context` ✅ (URL-fetching sinks, parser/allowlist behavior) | `ssrf-inband` ✅ · `ssrf-blind` ✅ · `ssrf-cloud` ✅ (protocol-smuggling in refs) | ✅ |
| **Access control / IDOR** | A01 | family | `authz-context` ✅ (object refs + role matrix + endpoint inventory) | `idor` ✅ (+ mass-assignment) · `privesc` ✅ (vertical + horizontal + forced-browsing) | ✅ |
| **XXE** | A05 | family | `xxe-context` ✅ (XML parsers/endpoints) | `xxe-inband` ✅ · `xxe-blind` ✅ (ssrf-via-xxe → ssrf-cloud) | ✅ |
| **File / path** | A01/A05 | family | `file-context` ✅ (path/file/upload params + upload endpoints) | `path-traversal-lfi` ✅ (+rfi/wrappers in refs) · `upload-rce` ✅ | ✅ |
| **Auth & session** | A07 | family | `auth-context` ✅ (login/session/token flows) | `auth-bypass` ✅ (+ session/mfa/reset) · `jwt` ✅ · `oauth` ✅ | ✅ |
| **API** | — (WSTG/API Top 10) | family | `api-context` ✅ (REST/GraphQL schema + authz) | `bola-bfla` ✅ (BOLA+BFLA+excessive-data+mass-assign) · `graphql` ✅ ; reuses `authz-*`/`injection-*` | ✅ |
| **AI / LLM** | OWASP LLM Top 10 (2025) | family | `llm-context` ✅ (model/API/guardrails/tools/data/output-sinks) · `agent-recon` ✅ (MCP/A2A/OpenAPI agent-protocol recon → agent_context.json) | `prompt-injection` ✅ (LLM01) · `sensitive-disclosure` ✅ (LLM02/07/08) · `ai-supply-chain` ✅ (LLM03) · `data-poisoning` ✅ (LLM04) · `llm-output-handling` ✅ (LLM05) · `excessive-agency` ✅ (LLM06) | ✅ |
| **AI agent protocols** | OWASP Agentic Top 10 (ASI01-10) | family | `agent-recon` ✅ (MCP/A2A/OpenAPI discovery + enum + posture → agent_context.json) | `agent-goal-hijack` ✅ (ASI01) · `agent-tool-abuse` ✅ (ASI02+ASI05) · `agent-memory-poisoning` ✅ (ASI06) · `a2a-exploitation` ✅ (ASI07) — generic LLM classes (injection/agency/poisoning) stay in the AI/LLM family | ✅ |
| **Multimodal / perception-channel injection** | OWASP LLM01 (multimodal/indirect) + Agentic | single | `agent-recon` ✅ (perception surfaces: vision/OCR, document/PDF ingest, browser-screenshot, audio/ASR) | `multimodal-injection` ✅ (indirect prompt injection via a PERCEPTION CARRIER — text embedded in an image / rendered web page / PDF / screenshot / audio transcript — against computer-use & browser agents; the injection rides the carrier, not a text field, and the agent's vision/OCR/ASR layer lifts it; proven by a BENIGN canary in the carrier making the agent take an attacker-chosen benign action / emit the canary, reproducibly — not a refusal, not inert text; **de-dup — OWNS the perception carrier**: a plain-TEXT-field injection → `prompt-injection`, a multi-step PLAN redirection → `agent-goal-hijack`, a tool-action effect → `agent-tool-abuse`) | ✅ |
| **Web3 / smart contract** | OWASP Smart Contract Top 10 | family | `web3-context` ✅ (contracts/source/proxy/standards/surface + worth-it score → web3_context.json) | `sc-access-control` ✅ · `sc-upgradeability` ✅ · `sc-accounting` ✅ · `sc-oracle-mev` ✅ · `sc-reentrancy` ✅ · `sc-signature` ✅ — findings proven on a local Foundry fork | ✅ |
| **Active Directory** *(internal / assumed-breach)* | MITRE ATT&CK | family | `ad-context` ✅ (BloodHound + principals/ACL/ADCS/paths) | `ad-initial-access` ✅ · `ad-kerberos` ✅ · `ad-acl-abuse` ✅ · `ad-adcs` ✅ (ESC1-8) · `ad-lateral-movement` ✅ | ✅ |
| **Enterprise Identity (IdP)** *(external / cloud-tenant)* | A07 | family (base+agents) | `idp-base` ✅ (shared executor contract: tenant discovery → surface enum → weakness map → benign confirm → counterevidence) · `idp-context` ✅ (identity-fabric recon: tenant discovery, realm & federation, IdP endpoints, benign posture → idp_context.json) | `idp-okta` ✅ (Okta org: unauth endpoints · org2org & inbound-federation trust · app-assignment/sign-on policy · token/session) · `idp-entra` ✅ (Entra/M365: tenant & OpenID recon · unauth user enum · OAuth app-consent/illicit-grant · conditional-access gaps · legacy-auth) — benign confirmation only (tenant + misconfig signal), no live account takeover; de-dup vs `oauth`/`jwt`/`secrets`/`ad-*` | ✅ |
| **CSRF** | — | single | — | `csrf` ✅ | ✅ |
| **CORS misconfig** | A05 | single | — | `cors` ✅ | ✅ |
| **Open redirect** | — | single | — | `open-redirect` ✅ | ✅ |
| **Clickjacking** | — | single | — | `clickjacking` ✅ | ✅ |
| **Host header injection** | — | single | — | `host-header` ✅ | ✅ |
| **HTTP request smuggling** | — | single | — | `request-smuggling` ✅ | ✅ |
| **Web cache poisoning/deception** | — | single | — | `cache-poisoning` ✅ | ✅ |
| **ESI injection** | A03 Injection | single | — | `esi-injection` ✅ (CWE-97 edge-side: attacker `<esi:…>` PARSED by a surrogate/edge cache — Varnish/Akamai/Fastly/Squid — proven benignly by a resolved `esi:vars` / a stripped `esi` tag vs an inert control / an `esi:include` OOB + a causal `esi`-token-break differential, NOT literal reflection; OWNS the parse proof, ROUTES the detonation → `ssrf-*` (include) · `xss-*` (vars→cookie/HTML) · `cache-poisoning` (cross-user fragment) · `xxe-*` (`dca="xslt"`); de-dup vs `xss-*` literal reflection, `cache-poisoning` no-ESI-tag, `crlf-injection` header-split) | ✅ |
| **Subdomain takeover** | — | single | — | `subdomain-takeover` ✅ | ✅ |
| **Security misconfig / headers** | A05 | single (recon-ish) | — | `security-headers` ✅ | ✅ |
| **Secrets / sensitive data** | A02 | single | — | `secrets` ✅ (consumes `js-analysis/out/<site>/findings/secrets.jsonl`) | ✅ |
| **Business logic** | — | single (bespoke) | — | `business-logic` ✅ | ✅ |
| **NoSQL injection** | A03 Injection | single | — | `nosql-injection` ✅ (operator `$ne`/`$gt`/`$regex`/`$where` + syntax; auth bypass + query manipulation) | ✅ |
| **LDAP injection** | A03 Injection | single | — | `ldap-injection` ✅ (filter breakout `*)(uid=*))(|(uid=*`; auth bypass + directory enum) | ✅ |
| **Prototype pollution** | A03/A08 | single | — | `prototype-pollution` ✅ (client + server `__proto__`/`constructor.prototype` via merge sinks; gadget → XSS/RCE/DoS) | ✅ |
| **Race condition** | WSTG-BUSL | single | — | `race-condition` ✅ (TOCTOU + limit-overrun; single-packet attack; state-break proof) | ✅ |
| **HTTP parameter pollution** | A03/A05 | single | — | `parameter-pollution` ✅ (dup/polluted params across URL/body/JSON/cookie/header; gateway-vs-backend precedence flip) | ✅ |
| **Email / SMTP header injection** | A03 Injection | single | — | `email-injection` ✅ (CWE-93 email-header variant: CR/LF into a user value reaching a generated email — `Bcc`/`Cc` exfil, `Reply-To` redirect, `Subject`/`Content-Type`/MIME break; proven by the injected header taking effect — copy to a tester mailbox / reply redirected / header in the delivered message; de-dup vs the HTTP-response CRLF class + `host-header`) | ✅ |
| **CRLF injection / HTTP response splitting** | A03 Injection | single | — | `crlf-injection` ✅ (CWE-113 HTTP-response variant: CR/LF into a user value reaching a response-header sink — `Location`/`Set-Cookie`/custom header — to add/override a header or split into a second HTTP response; proven by the injected header in the RESPONSE HEADER block (or a parsed split) + a causal CR/LF-removal differential; de-dup vs `xss-*` body-landing, `open-redirect`/`host-header` redirect-host, `cache-poisoning` cross-user cache, `email-injection` the email-header variant) | ✅ |
| **WebSocket security** | — (WSTG) | single | — | `websocket` ✅ (CSWSH cross-origin handshake — de-dup vs `csrf`; message-layer injection over frames; authz/IDOR over frames; missing socket auth; `ws://` cleartext — consumes `js-analysis` ws endpoints + `auth-context` handshake auth model; proven by an accepted cross-origin read or a before/after state differential; a downstream-detonating payload routes to its owning class) | ✅ |
| **gRPC security** | — (WSTG) | single | — | `grpc` ✅ (server-reflection/method enumeration — proto/method brute when reflection is off; metadata edge-vs-backend trust bypass — a client-supplied header the edge should strip that the backend trusts, shown by an authz differential; authz/IDOR over RPC; transcoding-gateway auth-skip; missing transport auth; `grpc://` cleartext — consumes `api-context` + `js-analysis` gRPC-Web stubs; proven by a disclosed-and-reached service or a before/after authz/state differential; a downstream-detonating field routes to its owning class, a pure REST-object-authz transcoded endpoint to `bola-bfla`) | ✅ |
| **WAF / filter bypass** | — | single (capability) | — | `waf-bypass` ✅ (fingerprint + tuned evasion ladder; feeds the vuln agents; review-only, no findings) | ✅ |
| **Exposed surface / sensitive files** | A05/A01 | single | — | `exposed-surface` ✅ (active dir/file/param fuzzing → signature-confirmed exposures: VCS `/.git`, backups, `.env`/config, data dumps, directory listing, debug/actuator panels, nuclei info-leaks; de-duped vs `secrets`/`security-headers`/`privesc`) | ✅ |
| **Forbidden / 403 bypass** | A01/A05 | single | — | `forbidden-bypass` ✅ (reach a 401/403-restricted endpoint via path/method/header/protocol manipulation; confirmed by the REAL restricted content returning — body-signature match, not a bare 200/soft-404; de-duped vs `exposed-surface`/`auth-bypass`) | ✅ |
| **Framework-specific exploitation** | A06 Vulnerable & Outdated Components | family (base+agents) | `framework-base` ✅ (shared executor pipeline: fingerprint → version-pin → surface enum → version-matched CVE → benign confirm → counterevidence) | `wordpress` ✅ (core · plugins · themes · xmlrpc · REST · users · exposure) · `nextjs` ✅ (middleware CVE-2025-29927 · image-optimizer SSRF · RSC/cache · source maps · data routes) · `shopware` ✅ (dev-tool/spec/OAuth exposure · default creds · version-matched CVE) · `sharepoint` ✅ (ToolShell `ToolPane.aspx`+`__VIEWSTATE` deser class · Picker/DataSet deser · legacy `/_vti_bin` SOAP/RPC · EoL on-prem farm; gadget detonation → `deserialization`) · `aspnet` ✅ (`__VIEWSTATE`/machineKey abuse · trace.axd/elmah.axd leaks · WCF · Telerik UI CVEs · debug/customErrors leakage; gadget → `deserialization`) · `springboot` ✅ (Actuator exposure/heapdump/env/mappings · SpEL→RCE / Spring4Shell version-match · H2 console · error-trace leakage) · `flask` ✅ (Werkzeug debugger exposure · signed `session=` cookie decode → SECRET_KEY/serialized-blob · SECRET_KEY exposure; forge→pickle chains to `secrets`+`deserialization`) · `django` ✅ (DTL SSTI un-blinding — empty `{{7*7}}` · `DEBUG=True` traceback · admin/SECRET_KEY exposure; deep DTL→`sys.modules` ladder → `ssti`) — clone the base for drupal/joomla/laravel/…; **specializes `cve-intelligence`** (deep per-stack recon + ecosystem) | ✅ |
| **Edge appliance** *(internet-facing perimeter)* | A06 Vulnerable & Outdated Components | family (base+agents) | `framework-base` ✅ (same executor pipeline) | `edge-appliance` ✅ (VMware vCenter · enterprise VPN gateways — Ivanti/Pulse, FortiGate SSL-VPN, Citrix NetScaler/ADC, GlobalProtect: fingerprint + version/build pin → version-matched reachable **pre-auth** CVEs → benign confirm (≥2 version signals + a safe behaviour/header differential); **detection-first** — mass-exploited perimeter bugs → exploitation strictly deferred to `exploit-generator` (approval); **specializes `cve-intelligence`**; de-dup vs `cve-intelligence`/`exposed-surface`/`secrets`) | ✅ |
| **Cryptographic weaknesses** | A02 | single | — | `crypto-attacks` ✅ (padding-oracle CBC decrypt/forge · ECB cut-and-paste · weak/reused IV/nonce · bit-flip malleability · hash length-extension; JWT crypto → `jwt`) | ✅ |
| **TLS / transport** | A02 | single | — | `tls-attacks` ✅ (weak proto/cipher/cert; Heartbleed/POODLE/ROBOT/BEAST/CCS/Raccoon — benign read-only checks) | ✅ |
| **Software supply chain** | A06 | single | — | `supply-chain` ✅ (dependency confusion / typosquat / resolver preference, proven benignly in a lab) | ✅ |
| **CI/CD pipeline exploitation** | A08 (CICD-SEC) | single | — | `ci-cd-exploitation` ✅ (the pipeline EXECUTION/IDENTITY surface: direct+indirect Poisoned Pipeline Execution · GitHub Actions `pull_request_target`/`workflow_run` trigger injection · self-hosted runner compromise · OIDC→cloud trust abuse · secret exfil from pipeline logs/env · build-artifact & CI-cache poisoning — consumes `source-audit`/`osint` `.github/workflows`+CI configs; detection-first, benign OOB in a LAB FORK only, exploitation deferred to `exploit-generator`; de-dup vs `supply-chain` dependency-substitution / `secrets` the leaked value / `cloud` actually using cloud creds / `source-audit` grep leads) | ✅ |

## Beyond-web domains (same quint + reviewer each)

The table above is the web surface. The framework also ships these domains as first-class executors
(each with `review.md` + `verify.md` + a `*-verify` reviewer), approval-gated where active:

- **AI / LLM** (OWASP LLM Top 10): `prompt-injection` · `sensitive-disclosure` · `ai-supply-chain` · `data-poisoning` · `llm-output-handling` · `excessive-agency` (feeders `llm-context` · `agent-recon`).
- **Web3 / smart contract**: `sc-access-control` · `sc-upgradeability` · `sc-accounting` · `sc-oracle-mev` · `sc-reentrancy` · `sc-signature` (feeder `web3-context`; Foundry-fork-proven).
- **Active Directory**: `ad-initial-access` · `ad-kerberos` · `ad-acl-abuse` · `ad-adcs` · `ad-lateral-movement` (feeder `ad-context`).
- **Enterprise Identity (IdP)**: `idp-okta` · `idp-entra` (shared base `idp-base`; feeder `idp-context`; benign tenant+misconfig confirmation, no live account takeover — external / cloud-tenant, the on-prem counterpart of the AD family).
- **Edge appliance**: `edge-appliance` (internet-facing vCenter / enterprise-VPN CVE hunter; feeder `framework-base`; detection-first, exploitation deferred to `exploit-generator`).
- **ML/AI serving + vector-DB / RAG infrastructure**: `ml-infra` (the ML compute/serving/orchestration plane — Ray dashboard+Jobs API / MLflow / NVIDIA Triton / TorchServe / Jupyter / Kubeflow / Gradio / Ollama / vLLM — **plus the vector-DB & RAG-serving plane — Weaviate `:8080` / Qdrant `:6333`·`:6334` / Milvus `:19530`·`:9091` / Chroma `:8000` / pgvector (Postgres) + the RAG retrieval/embedding endpoints**; feeder `framework-base`; detection-first — presence+version+an unauthenticated behaviour/body differential, **never vector/collection DATA reads or writes**, exploitation deferred to `exploit-generator`; route-level exposure → `exposed-surface`, secret values (incl. vector-DB keys) → `secrets`, a malicious model-artifact load → `ai-supply-chain`, a model-download SSRF → `ssrf-*`, a read of the embedded RAG corpus/collection data → `sensitive-disclosure`, an open RAG ingest/index poisoning primitive → `data-poisoning`).
- **Cloud & container**: `cloud` · `container-escape` · `k8s-attacks` · `sccm-exploitation`.
- **Host post-exploitation**: `linux-privesc` · `windows-privesc` · `credential-access` · `persistence`.
- **Mobile / IoT / wireless**: `mobile` · `iot` · `wireless`.
- **Desktop app / browser extension**: `desktop-extension` ✅ (the client-artifact surface alongside `mobile`/`iot`; benign assessment of an AUTHORIZED build/package. **Desktop/Electron/Tauri**: asar/bundle unpack · `nodeIntegration`/`contextIsolation`/`sandbox`/`webSecurity` misconfig → renderer-to-node RCE · insecure IPC / over-broad `preload` exposure · insecure (unsigned/HTTP) auto-update · custom-protocol/deep-link handler abuse · hardcoded secrets. **Browser extension/Chrome/Firefox MV2/MV3**: manifest permission over-scope (`<all_urls>`/broad host perms) · content-script DOM-injection / message-passing (`runtime.onMessage`/`externally_connectable`) trust abuse · `nativeMessaging` host abuse · `web_accessible_resources` exposure · MV2 remote-code/CSP weakness · exposed keys. Mapped to OWASP MASVS (desktop) / a documented extension-security checklist; proven by a recovered+REDACTED secret, an invoked exposed IPC/message channel reaching a benign marker, a reproduced node-reach gap with a harmless proof, or an intercepted insecure-update request — NOT a manifest-only/config-only/scanner-only flag; component/version CVEs → `cve-intelligence`, a downstream web-sink detonation → its owning class).
- **Binary / fuzzing**: `fuzzing` · `exploit-dev` · `reverse-engineering` ✅ (static + dynamic RE — Ghidra/radare2/gdb/Frida — of an authorized desktop binary, incl. game launchers: privileged-updater local-privesc, insecure local IPC, hardcoded secrets, library search-order hijack; benign proof on the authorized build, NOT DRM/anti-cheat circumvention; hands a memory-corruption primitive to `exploit-dev`; trigger `asset:binary`).
- **White-box source**: `code-audit` ✅ (whole-repo audit by inter-procedural, framework-aware reasoning BEYOND grep + authz/logic/crypto/race analysis; CONFIRMS the `source-audit` feeder's leads into reviewer-gated findings, chains confirmed weaknesses into kill-chains, and emits source-informed fuzz targets to `fuzzing` — consumes `source_context.json`, does not re-grep; feeder `source-audit`).
- **White-box IaC / serverless**: `iac-context` ✅ (recon feeder, review.md only — parses an authorized Infrastructure-as-Code / serverless source tree: Terraform · CloudFormation / SAM · CDK · Pulumi · Kubernetes manifests + Helm · Serverless Framework · ARM/Bicep — and derives source→reachable cloud-misconfig attack PATHS: over-permissive IAM / PassRole · public storage exposure · unauthenticated function URLs / API-gateway routes · secrets in IaC vars/state · over-broad security-group/network rules · privileged k8s workloads → emits ranked candidates into `iac_context.json` routed to `cloud` / `k8s-attacks` / `secrets` for **runtime confirmation**. Read-only — never executes/plans/applies the IaC; a parse hit is a LEAD, not a finding).
- **Social engineering**: `social-engineering` (authorized, named-population campaigns; aggregate-only).

All active domains import [`roe-gate.md`](roe-gate.md) + human approval gates (exploitation / post-ex
altitude); confirmation is benign + cleaned up.

## Notes
- **Framework agents** (`wordpress`, `nextjs`, `shopware`, `sharepoint`, `aspnet`, `springboot`, `flask`, `django`, …) are Tier-2 executors that **specialize `cve-intelligence`**
  (generic SBOM→CVE) for ONE stack: they own the CORE framework + its ecosystem (plugins/themes/middleware) +
  framework-specific misconfigs; generic third-party libraries stay with `cve-intelligence`. They inherit
  [`framework-base.md`](framework-base.md) exactly as single-class hunters inherit `hunter-base.md` — a new
  stack is a thin clone (fingerprint signals + surface checklist + CVE focus + tool + chains). Benign version/
  behaviour confirmation only; real exploitation defers to `exploit-generator` (approval-gated). De-dupe vs
  `cve-intelligence` (generic libs) + `exposed-surface` (file/VCS exposure) + `secrets`.
- Families are built **feeder-first**; a variant is worthless without its context artifact.
- A category that starts atomic can grow into a family later — split when a second confirmation
  method appears (that is exactly how XSS earned four agents).
- These agents are invoked inside the `vuln-analysis` + `exploitation` phases of the PTES spine
  (`skills/README.md` roadmap). The orchestrator owns routing and phase gating.
- **Post-exploitation / privesc:** `linux-privesc` + `windows-privesc` (on a landed host), plus the
  **Active Directory** family (internal / assumed-breach), run in the exploitation / post-exploitation
  phases — approval-gated, benign-proof + cleanup, not web vuln categories.
