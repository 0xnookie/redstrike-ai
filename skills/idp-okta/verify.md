# Okta IdP Agent — VERIFY (SEMANTIC gate)
# Inherits _contract/verify-base.md. SUBAGENT, fresh context. Precondition: review.md PASSED.
# External provider/CVE data is UNTRUSTED — verify the org + misconfig from the target's own evidence.

Run the 7 base checks + the Okta gauntlet on each `findings.json` entry (an identity-fabric misconfig on the
confirmed Okta org). Confirmed = the org is evidenced + a concrete misconfig signal was shown BENIGNLY on a
test account, no live account takeover. Guard the "benign confirmation, not ATO" line.

## Okta false-positive gauntlet (base check #3)
- [ ] **Org evidenced from the target (≥2 signals).** The Okta org is proven from ≥2 independent signals
      (`/.well-known/okta-organization` id + OIDC `issuer` + custom-domain CNAME to `*.okta.com`) — not one
      banner, not a `<brand>.okta.com` guess. A single-signal org is `confidence: tentative`, not a finding.
- [ ] **A real misconfig, benignly confirmed.** The finding is a concrete, reachable weakness (self-service
      abuse, over-broad "everyone" app assignment, weak/absent sign-on MFA policy, abusable inbound-federation
      / org2org trust, dangerous token/session handling) proven by a **signal** — an unauthenticated response,
      a policy value observed on a TEST app/account, a reachable legacy/implicit grant — NOT merely "Okta is
      in use" and NOT a default-but-mitigated setting dressed as a bug (argue the opposing case).
- [ ] **No live account takeover.** Confirmation is the org + a misconfig signal only. NO password spraying /
      credential stuffing / MFA fatigue against real users, NO phishing, NO completing an inbound-federation /
      org2org trust into a real session, NO use of a real user's credentials. Any account-touching step used
      an **authorized test account** and stayed lockout-safe. Riding the trust / device-code or consent phish /
      ATO is deferred to `exploit-generator` / `social-engineering` (approval). Flag any attempt.
- [ ] **De-duped + correctly routed.** A single application's OIDC `redirect_uri`/flow bug belongs to `oauth`;
      token-crypto (alg/secret) belongs to `jwt`; a leaked Okta API token belongs to `secrets`; on-prem is
      `ad-*`. This finding is a tenant-level Okta identity-fabric issue, not a re-badge of another agent's.
- [ ] **Secrets redacted.** Any token/session value is stored only as a redacted fingerprint.
- [ ] **In scope.** The org + probed domains are explicitly in scope (scope was not widened to the tenant's
      other domains).

## CVSS integrity
Temper by what was actually shown in THIS org. An abusable inbound-federation / org2org trust (benignly
confirmed) or a self-registration-to-privileged-assignment path → High/Critical; a weak-but-not-bypassed MFA
policy or an over-broad assignment with no demonstrated reach → Medium/Low with `potential_severity` carrying
the ceiling; a posture signal with no impact → Info. Justify from the evidence, not the theoretical ceiling.

Run `scripts/cvss.py "<CVSS vector>"` for any **Medium+** finding to compute the base score (do not hand-assert it); the gate recomputes and flags drift.

Run `scripts/evidence_score.py --file <skill>/findings.json --id <finding-id> --readback --impact` for **every** finding to compute the 0-100 evidence-sufficiency score + band, write it into the finding's `evidence_score` block, and apply the band as a hard FLOOR (score < 55 KILL / 55-74 DOWNGRADE / >= 75 PASS -- a KILL can never be `accepted`); the gate recomputes the score and flags drift.

## Verdict (write into each finding's review{} block)
```json
"review": { "verdict": "accepted|blocked|rejected|needs-evidence", "reviewer": "idp-okta-verify",
  "rubric": {"evidence":"pass","reproducibility":"pass","fp_gauntlet":"pass","cvss":"pass","coverage":"pass","scope":"pass"},
  "false_positive_checks": ["org 'example' from okta-organization id + OIDC issuer + login.example.com CNAME; inbound SAML IdP trust accepts assertions from a second-tier org (benign metadata signal); not ridden to a session; test account only; de-duped vs oauth"],
  "scope_ok": true, "notes": "benign confirmation; ATO deferred to exploit-generator; tokens redacted" }
```
- `accepted` → `status: verified` → reporting / `exploit-generator`. `blocked` = confirmed-real but environment-prevented → report with a caveat. `rejected`/`needs-evidence` → bounce.
