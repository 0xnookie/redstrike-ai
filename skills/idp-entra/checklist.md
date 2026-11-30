# Microsoft Entra ID IdP Agent — completion ledger
# `- [ ]` = NOT done, MUST be re-run · `- [x]` = done.

## Confirm
- [ ] Entra tenant confirmed from ≥2 independent signals (OpenID config tenant GUID · GetUserRealm · `<tenant>.onmicrosoft.com`) — single-signal = tentative, not a finding
- [ ] Upstream `idp_context.json` consumed (Entra tenants/endpoints/posture/apps)
- [ ] Authorized test account(s) identified for any account-touching probe (lockout-safe)
- [ ] tenant.json written (tenant GUID, onmicrosoft, realm, domains, signals[], confidence)

## Surface
- [ ] OpenID config endpoints enumerated (authorize / token / **device-code**), realm + branding recorded
- [ ] Unauthenticated user/membership enumeration differential observed on TEST identities (GetCredentialType `IfExistsResult`, autologon) — differential only, NO bulk enumeration
- [ ] OAuth app-consent / illicit-grant surface mapped (normal-user consent allowed? risky first-party/multitenant app? device-code endpoint present?)
- [ ] Conditional-access gaps + legacy-auth reachability observed (Basic/legacy endpoints accepting a modern-blocked flow for a TEST account)
- [ ] surface.json written

## Map
- [ ] Each surface observation tied to a concrete weakness class (user enumeration · illicit-consent surface · CA gap · legacy-auth bypass)
- [ ] De-duped: a single app's OAuth flow bug → `oauth`; token crypto → `jwt`; leaked tenant secret → `secrets`
- [ ] idp_map.json written

## Confirm (benign)
- [ ] Benign confirmation per candidate (tenant exists + a concrete misconfig signal; test account only) — NO live account takeover, NO completed consent grant, NO spraying, NO phishing, NO bulk enumeration
- [ ] Counterevidence applied (`_contract/counterevidence.md`): opposing case argued (default-and-mitigated vs exploitable); each candidate closed confirmed/ruled-out/open-proof-gap

## Emit
- [ ] findings.json (schema-valid; CVSS via `scripts/cvss.py` tempered by what was shown; potential_severity when signal-only)
- [ ] report.md

## Gates
- [ ] /REVIEW SKILL (mechanical) passes
- [ ] /VERIFY (semantic) — every finding accepted or rejected with reason
