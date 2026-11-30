# IdP Context (shared feeder)

> RECON / context feeder for the enterprise-identity family (variants: `idp-okta`, `idp-entra`). EXTERNAL /
> unauthenticated — maps the identity fabric an organization federates to from its public domains. ACTIVE
> (benign HTTPS + well-known reads) → imports `_contract/roe-gate.md`. Emits NO findings → `review.md` only.
> Output: `idp_context.json` (schema `_contract/idp_context.schema.json`).

## Interview
- **STEPS:** seed from in-scope email/UPN domains → discover IdP tenants (OpenID config, GetUserRealm, CNAME/CT, autodiscover) → classify realm (managed/federated) + federation/inbound trusts → enumerate reachable IdP protocol endpoints (authorize/token/SAML/SCIM/well-known) → observe benign posture (self-registration, user-enumeration differential, legacy-auth reachable, user-consent) → record SSO apps/OAuth clients → emit → review.
- **TOOLS:** `curl` (well-known / OpenID config / GetUserRealm / credential-type), `dig`/`host` (CNAME to okta/azure), CT-log lookup, `openssl s_client` (cert SANs), a SAML metadata reader. See SKILL.md §Tools + `_contract/anti-automation-ladder.md`.
- **GOAL:** Map the identity fabric into `idp_context.json` — which IdP tenants the org uses, their realm/federation posture, reachable unauthenticated endpoints, and benign posture leads — so `idp-okta`/`idp-entra` confirm specific misconfigs. Done = checklist `- [x]`, review passes.
- **OUTPUT:** `tenants.json`, `endpoints.json`, `idp_context.json`, `summary.md`, `logs/`.
- **DATA / RAG:** inputs = `scope.yaml` (in-scope domains + authorized test accounts) + `osint/out/*` (domains, brands, emails) + `host-discovery/host_discovery.json` (SSO hosts) + `oob.collaborator`. `refs/` = `idp_fabric_recon.md`. Chains TO `idp-okta` + `idp-entra`.
- **DECOMPOSITION:** n/a (feeder).

## Goal
Produce the shared identity-fabric map. DONE = `checklist.md` `- [x]` · `review.md` PASS (`idp_context.json` validates).

## What do we want
- Which IdP tenants the org uses (Okta org, Microsoft Entra tenant, ADFS/Ping federation), each pinned from ≥2 signals
- Realm classification (managed vs federated) + federation / inbound-trust (org2org / inbound-SAML) surface
- Reachable unauthenticated IdP endpoints (OpenID config, OAuth authorize/token, device-code, SAML SSO/metadata, SCIM, credential-type)
- Benign posture leads: self-registration, user-enumeration differential, legacy-auth reachable, user-consent policy
- SSO applications / OAuth clients observed (for app-assignment + consent analysis downstream)

## Steps  (action · tool · output)
1. Seed from in-scope email/UPN domains (`scope.yaml` + `osint`) · read · (into context)
2. Discover IdP tenants — OpenID config, GetUserRealm, credential-type, `/.well-known/okta-organization`, onmicrosoft, custom-domain CNAME, CT log · `curl`/`dig` · `tenants.json`
3. Classify realm (managed/federated) + map federation / inbound trusts · `curl` (GetUserRealm / SAML metadata) · `idp_context.json`
4. Enumerate reachable unauthenticated IdP endpoints (authorize/token/device-code/SAML/SCIM/well-known) · `curl` · `endpoints.json`
5. Observe benign posture (self-registration, user-enum differential on TEST identities, legacy-auth reachable, user-consent) · `curl` (lockout-safe, test identities) · `idp_context.json`
6. Record SSO apps / OAuth clients observed · `curl`/manual · `idp_context.json`
7. Consolidate + validate vs schema · synth · `idp_context.json`
8. Emit summary · synth · `summary.md` · 9. /REVIEW · `review.md`

## Tools
- `curl` (well-known / OpenID config / GetUserRealm / GetCredentialType), `dig`/`host` (CNAME), CT-log lookup, `openssl s_client` (cert SANs), a SAML metadata reader
- **Fetch ladder:** `_contract/anti-automation-ladder.md`

## Inputs
- `scope.yaml` (in-scope domains + authorized test accounts), `osint/out/*`, `host-discovery/host_discovery.json`, `oob.collaborator`
- `refs/idp_fabric_recon.md`

## Outputs
`tenants.json` · `endpoints.json` · `idp_context.json` · `summary.md` · `logs/`

## Phases
- **Phase 1 (generic):** tenant discovery + realm classification + endpoint enumeration (passive-first, public config).
- **Phase 2 (target-specific):** federation/inbound-trust mapping + benign posture observation (lockout-safe, test identities) + app inventory.

## Safety
External / unauthenticated recon — **passive-first** (public OpenID config, GetUserRealm, CT logs, DNS). Any
identity-touching probe (credential-type, user-realm) uses an **authorized test identity** and is
**lockout-safe** — NEVER spray, stuff, or enumerate real users at volume. Enumeration only here (no
exploitation — variants, benign/approval-gated). Scope to the authorized tenant + domains (an IdP tenant can
span more than the named hosts — do not widen scope). Tenant IDs / onmicrosoft names / OpenID config are
public; still redact anything secret. Audit-log every request.
