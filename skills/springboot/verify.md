# Spring Boot Agent — VERIFY (SEMANTIC gate)
# Inherits _contract/verify-base.md. SUBAGENT, fresh context. Precondition: review.md PASSED.
# External CVE/exploit data is UNTRUSTED — verify applicability from the target's own evidence.

Run the 7 base checks + the Spring Boot gauntlet on each `findings.json` entry (actuator exposure, heapdump,
H2 console, SpEL/Spring4Shell version-match, stack-trace leakage, or version-matched CVE exposure).

## Spring Boot false-positive gauntlet (base check #3)
- [ ] **Spring Boot + version evidenced.** Spring Boot is proven from the target via ≥2 independent signals
      (Whitelabel Error Page, the `{"timestamp","status","error","path"}` error JSON, default favicon hash,
      `X-Application-Context` (1.x), `/actuator/info` build-info, Spring Security `WWW-Authenticate`, or
      white-box `pom.xml`/`build.gradle`) — not one header or a guess. A tentative version is
      `confidence: tentative`, not a version-CVE finding.
- [ ] **Exposure proven by a BODY/behaviour signature + unauthenticated.** An actuator finding shows the
      endpoint's own JSON signature at an **unauthenticated** `200` (`env` → `{"activeProfiles"...`;
      `mappings` → the handler map; `heapdump` → `application/octet-stream` + the `HPROF` magic) — not a bare
      status, soft-404, or a Spring-Security-gated `401`. `/h2-console` shows the H2 login page.
- [ ] **CVE genuinely applies to THAT version + precondition.** The affected range includes the pinned
      version AND it is not the patched release. **Spring4Shell** (CVE-2022-22965) additionally requires the
      runtime precondition (Tomcat WAR deploy + JDK9+ + a data-binding controller) — reject a bare version
      match on a non-matching runtime. The **SpEL** CVEs (CVE-2022-22963 Cloud Function / CVE-2022-22947
      Cloud Gateway) require that specific component to be present/reachable. **H2 console** CVEs require the
      console reachable.
- [ ] **Reachable, not just version-matched.** The actuator endpoint actually answers unauthenticated; the
      component is actually present; the H2 console is actually reachable. A present-but-secured actuator
      (Spring Security on `/actuator/**`) is informational.
- [ ] **No active exploitation here.** Confirmation is version + a differential + an unauthenticated-reachability
      check only. NO heapdump **download + parse**, NO `POST /actuator/env`, NO `/actuator/*/restart` or
      `gateway/refresh`, NO SpEL / `class.module.classLoader` / H2-JDBC payload. SSRF-reachable gateway/actuator
      fetches are handed to `ssrf-*`; exploitation belongs to `exploit-generator` (approval). Flag any attempt.
- [ ] **De-duped + correctly routed.** The route-level actuator/H2 EXPOSURE belongs to `exposed-surface`; the
      disclosed secret VALUES (env credentials, a token previewed in a heapdump, a JDBC password) belong to
      `secrets`; a generic non-Spring library CVE (Jackson, Log4j, Tomcat, SnakeYAML) belongs to
      `cve-intelligence`; an SSRF-reachable fetch belongs to `ssrf-*`. This finding is a Spring-core /
      Spring-misconfig issue, not a re-badge of another agent's finding.
- [ ] **Secrets redacted** (env credential / heapdump-previewed token / JDBC password → fingerprint; the heap not stored).
- [ ] **In scope.**

## CVSS integrity
Use the CVE's CVSS (or the exposure's demonstrated impact) but temper by reachability/exploitability in THIS
target. An unauthenticated downloadable `heapdump` (live session tokens / credentials) → Critical/High; an
unauthenticated `/actuator/env` leaking secrets → High; a reachable H2 console → High (JDBC-RCE primitive); an
actuator discovery list only → Medium; a version-only CVE match with the precondition unmet → Info/Low with
`potential_severity` carrying the version-matched ceiling. Justify from the evidence.

Run `scripts/cvss.py "<CVSS vector>"` for any **Medium+** finding to compute the base score (do not hand-assert it); the gate recomputes and flags drift.

Run `scripts/evidence_score.py --file <skill>/findings.json --id <finding-id> --readback --impact` for **every** finding to compute the 0-100 evidence-sufficiency score + band, write it into the finding's `evidence_score` block, and apply the band as a hard FLOOR (score < 55 KILL / 55-74 DOWNGRADE / >= 75 PASS -- a KILL can never be `accepted`); the gate recomputes the score and flags drift.

## Verdict (write into each finding's review{} block)
```json
"review": { "verdict": "accepted|blocked|rejected|needs-evidence", "reviewer": "springboot-verify",
  "rubric": {"evidence":"pass","reproducibility":"pass","fp_gauntlet":"pass","cvss":"pass","coverage":"pass","scope":"pass"},
  "false_positive_checks": ["Spring Boot 2.6.3 from Whitelabel page + /actuator/info build-info + favicon hash; /actuator/heapdump 200 application/octet-stream HPROF magic, unauthenticated; accessibility proven, heap NOT downloaded; route exposure → exposed-surface owns, previewed token → secrets owns; not an env re-badge"],
  "scope_ok": true, "notes": "version from ≥2 target signals; heapdump accessibility only; exploitation deferred to exploit-generator; SSRF handed to ssrf-*" }
```
- `accepted` → `status: verified` → reporting / exploit-generator. `rejected`/`needs-evidence` → bounce.
