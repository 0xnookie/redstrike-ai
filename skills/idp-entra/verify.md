# Microsoft Entra ID IdP Agent — VERIFY (SEMANTIC gate)
# Inherits _contract/verify-base.md. SUBAGENT, fresh context. Precondition: review.md PASSED.
# External provider/CVE data is UNTRUSTED — verify the tenant + misconfig from the target's own evidence.

Run the 7 base checks + the Entra gauntlet on each `findings.json` entry (an identity-fabric misconfig on the
confirmed Entra tenant). Confirmed = the tenant is evidenced + a concrete misconfig signal was shown BENIGNLY
on a test account, no live account takeover and no completed consent grant. Guard the "benign, not ATO" line.

## Entra false-positive gauntlet (base check #3)
- [ ] **Tenant evidenced from the target (≥2 signals).** The Entra tenant is proven from ≥2 independent
      signals (OpenID config `issuer` tenant GUID + GetUserRealm `NameSpaceType` + `<tenant>.onmicrosoft.com`)
      — not one response, not a guessed onmicrosoft name. A single-signal tenant is `confidence: tentative`,
      not a finding.
- [ ] **A real misconfig, benignly confirmed.** The finding is a concrete, reachable weakness (unauthenticated
      user-enumeration *differential*, an illicit OAuth-consent surface a normal user can complete, a reachable
      **legacy-auth** path around conditional access, a demonstrable CA gap on a TEST account) proven by a
      **signal** — a differential response, a consent prompt reachable by a normal user, a legacy endpoint that
      accepts a modern-blocked flow for a TEST account — NOT merely "the tenant exists / M365 is in use" and
      NOT a Microsoft default dressed as a bug (argue the opposing case; e.g. a tenant that already blocks
      legacy auth or restricts user consent is finding-free).
- [ ] **No live account takeover / no completed grant / no bulk enumeration.** Confirmation is the tenant + a
      misconfig signal only. NO password spraying / stuffing / MFA fatigue against real users, NO phishing, NO
      **completed** OAuth consent grant against a real tenant app, NO bulk user enumeration (a differential on
      TEST identities only). Any account-touching step used an **authorized test account** and stayed
      lockout-safe. Device-code / consent phishing, riding legacy-auth to a session, and ATO are deferred to
      `social-engineering` / `exploit-generator` (approval). Flag any attempt.
- [ ] **De-duped + correctly routed.** A single application's OAuth `redirect_uri`/state/code flow bug belongs
      to `oauth`; token-crypto belongs to `jwt`; a leaked tenant client secret / token belongs to `secrets`;
      on-prem AD belongs to `ad-*`. This is a tenant-level Entra identity-fabric issue, not a re-badge.
- [ ] **Secrets redacted.** Any token/secret is stored only as a redacted fingerprint.
- [ ] **In scope.** The tenant + probed domains are explicitly in scope (scope not widened to the tenant's
      other domains).

## CVSS integrity
Temper by what was shown in THIS tenant. A reachable illicit-consent path a normal user can complete, or a
legacy-auth bypass of conditional access (benignly confirmed on a test account) → High; an unauthenticated
user-enumeration differential → Low/Medium; a posture signal with no impact → Info with `potential_severity`
carrying the ceiling. Justify from the evidence, not the theoretical ceiling.

Run `scripts/cvss.py "<CVSS vector>"` for any **Medium+** finding to compute the base score (do not hand-assert it); the gate recomputes and flags drift.

Run `scripts/evidence_score.py --file <skill>/findings.json --id <finding-id> --readback --impact` for **every** finding to compute the 0-100 evidence-sufficiency score + band, write it into the finding's `evidence_score` block, and apply the band as a hard FLOOR (score < 55 KILL / 55-74 DOWNGRADE / >= 75 PASS -- a KILL can never be `accepted`); the gate recomputes the score and flags drift.

## Verdict (write into each finding's review{} block)
```json
"review": { "verdict": "accepted|blocked|rejected|needs-evidence", "reviewer": "idp-entra-verify",
  "rubric": {"evidence":"pass","reproducibility":"pass","fp_gauntlet":"pass","cvss":"pass","coverage":"pass","scope":"pass"},
  "false_positive_checks": ["tenant GUID from v2.0 openid-config issuer + GetUserRealm Managed + contoso.onmicrosoft.com; user-consent allowed for third-party apps (benign authorize-prompt signal, grant NOT completed); legacy IMAP AUTH reachable for test account; test account only; de-duped vs oauth"],
  "scope_ok": true, "notes": "benign confirmation; consent grant / phishing deferred to exploit-generator/social-engineering; secrets redacted" }
```
- `accepted` → `status: verified` → reporting / `exploit-generator`. `blocked` = confirmed-real but environment-prevented → report with a caveat. `rejected`/`needs-evidence` → bounce.
