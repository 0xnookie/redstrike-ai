# IdP Context — completion ledger
# `- [ ]` = NOT done, MUST be re-run · `- [x]` = done.

## Seed
- [ ] In-scope email/UPN domains collected from scope.yaml + osint (tenant-discovery seeds)
- [ ] Authorized test accounts (if any) noted as redacted refs — NO credentials stored in idp_context.json

## Discover
- [ ] IdP tenants discovered + each pinned from ≥2 independent signals (single-signal = tentative, not confirmed)
- [ ] Realm classified per tenant (managed / federated)
- [ ] Federation / inbound-trust surface mapped (org2org / inbound-SAML IdP where present)
- [ ] tenants.json written

## Enumerate
- [ ] Reachable unauthenticated IdP endpoints enumerated (openid-config / authorize / token / device-code / saml / scim / credential-type / user-realm)
- [ ] endpoints.json written

## Posture (benign, lockout-safe, test identities only)
- [ ] Self-registration state observed (enabled/disabled/unknown)
- [ ] User-enumeration differential observed on TEST identities (differential/uniform/unknown) — no bulk enumeration
- [ ] Legacy-auth reachability observed (yes/no/unknown)
- [ ] User-consent policy observed where visible (Entra) (allowed/restricted/unknown)
- [ ] SSO apps / OAuth clients recorded

## Emit
- [ ] idp_context.json consolidated + schema-valid (`_contract/idp_context.schema.json`)
- [ ] summary.md written

## Gates
- [ ] /REVIEW SKILL (mechanical) passes — recon feeder, no verify.md
