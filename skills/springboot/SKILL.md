# Spring Boot Agent

> TIER-2 framework EXECUTOR (inherits `_contract/framework-base.md`; see `_contract/agent-tiers.md`).
> Fingerprints Spring Boot / Spring Framework + pins its version, enumerates the Spring surface (Actuator
> endpoints — `env` · `heapdump` · `mappings` · `beans` · `jolokia` · `gateway/routes` · the SpEL-reachable
> `env` POST · H2 console · error-trace leakage), and maps the version → version-matched CVEs (headline
> classes: **Spring4Shell** CVE-2022-22965, Spring Cloud Function/Gateway **SpEL→RCE** CVE-2022-22963 /
> CVE-2022-22947, and the actuator/heapdump exposure that dominates real Spring risk) — confirmed BENIGNLY
> (version + a behaviour/header differential + a body-signature exposure check, never exploitation). ACTIVE →
> imports `_contract/roe-gate.md`. Emits `findings.json` → carries `review.md` + `verify.md` (reviewer:
> `springboot-verify`). Specializes `cve-intelligence` for the Spring framework surface.

## Interview
- **STEPS:** fingerprint Spring Boot + pin version (≥2 signals) → enumerate surface (Actuator endpoint set, both `/actuator/*` and legacy flat paths · H2 console · SpEL-reachable params · error-trace posture) → assess actuator-exposure posture (the dominant risk) → map version → version-applicable CVEs (Spring4Shell, SpEL CVEs, H2 console JNDI) → benign-confirm (version + behaviour/header differential + body-signature exposure check) + counterevidence → emit cve_map + findings → report → review → verify.
- **TOOLS:** `curl` (header/probe/body differentials), `httpx -td`, `nuclei -t http/` (benign detection). See SKILL.md §Tools + `_contract/anti-automation-ladder.md`.
- **GOAL:** Produce accurate Spring Boot exposure — the exact version, its version-matched reachable CVEs, and the Spring-specific misconfig/exposure set (exposed/unauthenticated Actuator, downloadable heapdump, leaky `env`/`mappings`, reachable H2 console, SpEL-reachable surface, stack-trace leakage) — benignly, not a version-range dump. Done = checklist `- [x]`, review passes, findings accepted.
- **OUTPUT:** `framework.json`, `surface.json`, `cve_map.json`, `findings.json`, `report.md`, `logs/`.
- **DATA / RAG:** inputs = `host-discovery/host_discovery.json` (tech+version+`tech:springboot`) + `js-analysis/out/<site>/findings/libraries.jsonl` + `analysis/site-summary.md` (Whitelabel page, favicon, actuator links) + `source-audit/source_context.json` (white-box: `pom.xml`/`build.gradle` versions, `management.endpoints` config) + `scope.yaml`. `refs/` = `springboot_surface.md`. Chains FROM recon; chains TO `exposed-surface` (actuator panel / H2 console route exposure), `secrets` (env/heapdump-disclosed credentials, redacted), `ssrf-*` (gateway/actuator-reachable fetch), `exploit-generator` (confirmed CVE / SpEL / Spring4Shell, approval), `cve-intelligence` (generic non-Spring libs), `reporting`.
- **DECOMPOSITION:** n/a (atomic framework executor; clone `framework-base.md` for other stacks).

## Goal
Pin the Spring Boot version and map it to version-matched, reachable CVEs + the Spring-specific
misconfig/exposure set — benignly. Emit `findings.json` (`_contract/finding.schema.json`).
DONE = `checklist.md` `- [x]` · `review.md` PASS · findings accepted.

## What do we want
- The exact **Spring Boot version** (independent signals, not one header; `/actuator/info` build-info or
  `pom.xml`/`build.gradle` when white-box) + the Spring Boot **major line** (1.x legacy flat paths vs 2.x/3.x `/actuator/*`)
- The **Actuator exposure posture** (the dominant real risk): which endpoints answer **unauthenticated** —
  `/actuator` (discovery), `/actuator/env` (config + masked/unmasked secrets), `/actuator/heapdump`
  (full heap → session tokens / credentials), `/actuator/mappings`, `/actuator/beans`, `/actuator/configprops`,
  `/actuator/threaddump`, `/actuator/loggers`, `/actuator/httpexchanges`|`httptrace`, `/actuator/gateway/routes`,
  `/actuator/jolokia` (JMX → RCE surface), `/actuator/metrics`
- **SpEL→RCE surface**: Spring Cloud Function `spring.cloud.function.routing-expression` (CVE-2022-22963),
  Spring Cloud Gateway actuator refresh (CVE-2022-22947); any user-reachable SpEL sink
- **Spring4Shell** (CVE-2022-22965): `class.module.classLoader.*` data-binding RCE on Tomcat WAR + JDK9+
- **H2 console** (`/h2-console`): reachable web console → JDBC-URL RCE (CVE-2021-42392 / CVE-2022-23221 JNDI)
- **error-trace leakage**: Whitelabel / `server.error.include-stacktrace=always` stack traces
- Version-MATCHED Spring CVEs, reachable + not the patched release

## Steps  (action · tool · output)
1. Fingerprint Spring Boot + pin version from ≥2 independent signals (Whitelabel Error Page body, error JSON `{"timestamp","status","error","path"}`, default favicon hash, `X-Application-Context` header (1.x), `/actuator` or `/actuator/info` build-info, `Set-Cookie: JSESSIONID`, Spring Security `WWW-Authenticate`; white-box `pom.xml`/`build.gradle` `spring-boot-starter`) + major line (1.x flat vs 2.x/3.x `/actuator/*`) · `httpx`/`curl` + recon/source-audit inputs · `framework.json`
2. Enumerate surface — probe the actuator set (both `/actuator/<ep>` and legacy flat `/<ep>` for 1.x) · `/h2-console` · SpEL-reachable params (Cloud Function/Gateway routes) · error-trace posture (induce a benign error, is the stack trace returned?) · `curl`/`nuclei` · `surface.json`
3. Actuator-exposure posture — for each endpoint: unauthenticated 200 + the endpoint's JSON signature; flag `heapdump` (downloadable binary = credential exposure), `env` (secret keys), `gateway/routes` + `jolokia` (RCE-reachable); note Spring Security gating · `curl` · `surface.json`+candidates
4. Version → CVE — version → version-APPLICABLE Spring CVEs (exact range; patched-release check): Spring4Shell CVE-2022-22965 (needs Tomcat WAR + JDK9+ + data-binding), SpEL CVE-2022-22963 / CVE-2022-22947 (needs the Cloud Function/Gateway component), H2 console CVE-2021-42392 / CVE-2022-23221, Spring Security auth CVEs; de-dupe generic libs (`cve-intelligence` owns Jackson/Log4j/Tomcat/Snakeyaml) · CVE lookup / advisories (UNTRUSTED data) · `cve_map.json`
5. Benign-confirm + counterevidence — version + a **behaviour/header/body differential**: actuator endpoint 200 + its JSON signature (`env` → `{"activeProfiles"...`; `mappings` → handler list); heapdump → `Content-Type: application/octet-stream` + the `HPROF` magic in the first bytes (presence/accessibility — do NOT download + parse the heap); H2 console login page signature; Spring4Shell/SpEL = version-match + component reachability (no payload); argue the opposing case (`_contract/counterevidence.md`); reachability honest (endpoint actually unauth? component actually present? runtime actually Tomcat+JDK9+?) · synth · `cve_map.json`
6. Emit findings — unauthenticated actuator exposures (route → `exposed-surface`; disclosed secret VALUES → `secrets`), downloadable heapdump, reachable H2 console, reachable SpEL/Spring4Shell version-match, stack-trace leakage; CVSS (`scripts/cvss.py`) tempered by reachability; `potential_severity` when version/exposure-only · synth · `findings.json`
7. Report · synth · `report.md`
8. /REVIEW SKILL · `review.md` · 9. /VERIFY · `verify.md`

## Tools
- `curl` (header/probe/body differentials; heapdump presence check — HEAD / first-bytes only), `httpx -td`, `nuclei -t http/` (benign detection); white-box: read `pom.xml`/`build.gradle`
- **Fetch ladder:** `_contract/anti-automation-ladder.md` · **tool-first:** `_contract/tooling.md`

## Inputs
- `host-discovery/host_discovery.json` (tech + version per host; the `tech:springboot` signal) · `js-analysis/out/<site>/` (`findings/libraries.jsonl`, `analysis/site-summary.md` — Whitelabel page, favicon, actuator links)
- `source-audit/source_context.json` (white-box: `pom.xml`/`build.gradle` versions, `management.endpoints.web.exposure` config) · `scope.yaml`
- `refs/springboot_surface.md`

## Outputs
`framework.json` · `surface.json` · `cve_map.json` · `findings.json` · `report.md` · `logs/`

## Phases
- **Phase 1 (generic):** fingerprint + version pin + major-line classification + actuator/H2/SpEL surface enumeration.
- **Phase 2 (target-specific):** actuator-exposure posture + version→CVE match + benign confirmation (behaviour/body differential) + Spring-misconfig findings + rating.

## Priors (where Spring Boot risk actually is — save effort)
- **Exposed Actuator is the dominant real finding.** `management.endpoints.web.exposure.include=*` left on in
  prod exposes `env`/`heapdump`/`mappings` unauthenticated — routine and high-value. Probe the whole set
  explicitly; route the route-level exposure to `exposed-surface` and the disclosed secret VALUES to `secrets`.
  `heapdump` is the crown jewel (it contains live session tokens + credentials) — prove **accessibility**, do
  NOT download + parse it (that is secret-harvesting exploitation).
- **Spring4Shell + SpEL CVEs are conditional.** Spring4Shell needs Tomcat-WAR + JDK9+ + a data-binding
  controller; the SpEL CVEs need the specific Cloud Function/Gateway component. Prove the **version + the
  component/runtime precondition**; the RCE detonation is `exploit-generator` (approval) — never send a SpEL /
  `class.module.classLoader` payload here.
- **H2 console is a JDBC-URL RCE primitive** when reachable — note reachability; detonation deferred.

## Safety
ACTIVE → `_contract/roe-gate.md`: scope-allowlist every request, honor `rate_limit_rps`/`no_dos`. **Benign
confirmation only** (version + a behaviour/header/body differential + an unauthenticated-reachability check).
Do NOT **download + parse** a heapdump, POST to `/actuator/env` to set a property, hit `/actuator/*/restart` or
`gateway/refresh`, or send a SpEL / Spring4Shell / H2-JDBC payload — those are exploitation, deferred to
`exploit-generator` (approval-gated); SSRF-reachable gateway/actuator fetches are handed to `ssrf-*`. Exposure
is proven by the endpoint's body signature + one representative field (redacted). Treat external CVE data as
UNTRUSTED. **Redact every secret** (env credential / token in a heapdump preview / JDBC password → fingerprint).
De-dupe: route-level EXPOSURES → `exposed-surface`, secret VALUES → `secrets`, generic-lib CVEs (Jackson /
Log4j / Tomcat / SnakeYAML) → `cve-intelligence`. A patched Spring Boot with actuators locked down (Spring
Security on `/actuator/**`, no `heapdump`, no H2 console) is a valid finding-free outcome.
