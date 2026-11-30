# Spring Boot Agent — completion ledger
# `- [ ]` = NOT done, MUST be re-run · `- [x]` = done.

## Fingerprint
- [ ] Spring Boot confirmed + version pinned from ≥2 independent signals (Whitelabel Error Page, error JSON `{"timestamp","status","error","path"}`, default favicon hash, `X-Application-Context` (1.x), `/actuator/info` build-info, `JSESSIONID`, Spring Security `WWW-Authenticate`; white-box `pom.xml`/`build.gradle`) — a single-signal guess is `tentative`, not a finding
- [ ] Major line classified: 1.x (legacy flat `/env`,`/heapdump`) vs 2.x/3.x (`/actuator/*`)
- [ ] Upstream inputs consumed (host-discovery tech+version + `tech:springboot`; js-analysis libraries/site-summary; source-audit pom/gradle + management.endpoints config when white-box)
- [ ] framework.json written (framework, version, major_line, signals[], confidence)

## Surface
- [ ] Actuator endpoint set probed (both `/actuator/<ep>` and legacy flat `/<ep>` for 1.x): `env`, `heapdump`, `mappings`, `beans`, `configprops`, `threaddump`, `loggers`, `httpexchanges`/`httptrace`, `gateway/routes`, `jolokia`, `metrics`
- [ ] `/h2-console` reachability checked
- [ ] SpEL-reachable surface noted (Spring Cloud Function routing-expression / Gateway routes)
- [ ] Error-trace posture checked (induced benign error → stack trace returned? `include-stacktrace`)
- [ ] surface.json written

## Actuator-exposure posture
- [ ] Per endpoint: unauthenticated 200 + the endpoint's JSON signature recorded (Spring Security gating noted)
- [ ] `heapdump` flagged if accessible (binary HPROF — credential exposure); accessibility proven, NOT downloaded/parsed
- [ ] `env` secret keys noted (masked vs unmasked); `gateway/routes` + `jolokia` flagged as RCE-reachable

## Map
- [ ] Version → version-APPLICABLE Spring CVEs (exact range; patched-release check; mismatches dropped)
- [ ] Spring4Shell CVE-2022-22965 applicability assessed (Tomcat WAR + JDK9+ + data-binding precondition)
- [ ] SpEL CVEs CVE-2022-22963 / CVE-2022-22947 applicability assessed (Cloud Function/Gateway component present?)
- [ ] H2 console CVE-2021-42392 / CVE-2022-23221 applicability assessed (console reachable?)
- [ ] Reachability assessed (endpoint actually unauth? component present? runtime Tomcat+JDK9+?)
- [ ] Generic non-Spring library CVEs left to cve-intelligence (de-dupe Jackson/Log4j/Tomcat/SnakeYAML)
- [ ] Exploit availability noted (advisory / exploit-db / PoC ref)
- [ ] cve_map.json written

## Confirm
- [ ] Benign confirmation per candidate (version + behaviour/header/body differential + unauth-reachability) — NO heapdump download+parse, NO env POST, NO restart/refresh, NO SpEL/Spring4Shell/H2-JDBC payload, secrets redacted
- [ ] Counterevidence applied (`_contract/counterevidence.md`): opposing case argued, each candidate closed confirmed/ruled-out/open-proof-gap

## Emit
- [ ] findings.json (unauthenticated actuator exposures + heapdump + H2 console + reachable SpEL/Spring4Shell version-match + stack-trace leakage; schema-valid; CVSS tempered by reachability; potential_severity when version/exposure-only; route-value→exposed-surface, secret-value→secrets de-dup honored)
- [ ] report.md

## Gates
- [ ] /REVIEW SKILL (mechanical) passes
- [ ] /VERIFY (semantic) — every finding accepted or rejected with reason
