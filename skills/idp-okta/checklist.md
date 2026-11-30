# Okta IdP Agent — completion ledger
# `- [ ]` = NOT done, MUST be re-run · `- [x]` = done.

## Confirm
- [ ] Okta org confirmed from ≥2 independent signals (org-metadata id · OIDC issuer · custom-domain CNAME) — single-signal = tentative, not a finding
- [ ] Upstream `idp_context.json` consumed (Okta tenants/endpoints/posture/apps)
- [ ] Authorized test account(s) identified for any account-touching probe (lockout-safe)
- [ ] tenant.json written (org, org_id, host, custom domains, signals[], confidence)

## Surface
- [ ] Unauthenticated endpoints enumerated (`/.well-known/okta-organization`, OIDC well-known, default auth server, reachable `/api/v1/*`)
- [ ] Inbound-federation / org2org trust surface mapped (inbound SAML/OIDC IdP, delegated authentication)
- [ ] SSO app assignment reviewed (over-broad "everyone"/all-users assignment)
- [ ] Sign-on / MFA policy reviewed (no MFA / weak factors / ThreatInsight off / long session) on a TEST app/account
- [ ] Token/session handling reviewed (grant types, implicit enabled, session-cookie scope, refresh rotation)
- [ ] surface.json written

## Map
- [ ] Each surface observation tied to a concrete weakness class (self-service abuse · over-broad assignment · weak/absent MFA · abusable inbound trust · token/session)
- [ ] De-duped: a single app's OIDC `redirect_uri`/flow bug → `oauth`; token crypto → `jwt`; leaked API token → `secrets`
- [ ] idp_map.json written

## Confirm (benign)
- [ ] Benign confirmation per candidate (org exists + a concrete misconfig signal; test account only) — NO live account takeover, NO spraying, NO phishing
- [ ] Counterevidence applied (`_contract/counterevidence.md`): opposing case argued (default-and-mitigated vs exploitable); each candidate closed confirmed/ruled-out/open-proof-gap

## Emit
- [ ] findings.json (schema-valid; CVSS via `scripts/cvss.py` tempered by what was shown; potential_severity when signal-only)
- [ ] report.md

## Gates
- [ ] /REVIEW SKILL (mechanical) passes
- [ ] /VERIFY (semantic) — every finding accepted or rejected with reason
