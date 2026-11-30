# Identity-fabric recon — tenant discovery, realm & federation, endpoint enumeration

The feeder's job: from an organization's public domains, map **which enterprise IdP tenants it uses**, how
they are configured (realm / federation), and which **unauthenticated** endpoints are reachable — so the
`idp-okta` / `idp-entra` executors confirm specific misconfigs instead of re-discovering the fabric. Passive
and benign-first. Everything here is public config; still, any *identity-touching* probe uses an authorized
test identity and stays lockout-safe (never spray or bulk-enumerate real users).

## 0. Seeds
- In-scope email / UPN domains (from `scope.yaml` + `osint`): `example.com`, acquired brands, regional domains.
- Brand names (for `<brand>.okta.com`, `<brand>.onmicrosoft.com` guesses — confirm, never assume).
- Authorized test accounts (redacted refs only).

## 1. Provider fingerprinting (which IdP?)
Confirm each tenant from **≥2 independent signals**. Single-signal = `tentative`.

### Microsoft Entra ID (Azure AD / M365)
- **GetUserRealm** (classifies managed vs federated, reveals tenant brand):
  `curl -s "https://login.microsoftonline.com/getuserrealm.srf?login=user@example.com&xml=1"`
  → `NameSpaceType=Managed|Federated`, `FederationBrandName`, `AuthURL` (the federated IdP, e.g. ADFS/Okta).
- **OpenID configuration** (pins the tenant GUID):
  `curl -s "https://login.microsoftonline.com/example.com/v2.0/.well-known/openid-configuration"`
  → `issuer` contains the tenant GUID; `authorization_endpoint`, `token_endpoint`, `device_authorization_endpoint`.
- **onmicrosoft name**: from the tenant, `<tenant>.onmicrosoft.com` (often the brand). Confirms M365 usage.
- **autodiscover / MX**: `*.mail.protection.outlook.com` MX, `autodiscover.example.com → autodiscover.outlook.com` CNAME.
- **GetCredentialType** (benign, test identity only — reveals IfExistsResult / federation redirect):
  `POST https://login.microsoftonline.com/common/GetCredentialType` with `{"Username":"<test>@example.com"}`.

### Okta
- **Org host**: `<org>.okta.com` / `<org>.oktapreview.com` / `<org>.okta-emea.com`; or a **custom domain**
  (`login.example.com`) whose CNAME points at `*.okta.com` / `*.oktacdn.com` — `dig login.example.com CNAME`.
- **Org metadata (unauthenticated)**: `curl -s "https://<org>.okta.com/.well-known/okta-organization"`
  → `id`, `pipeline` (`idx`/`v1`). Public, confirms the org id.
- **OIDC well-known**: `curl -s "https://<org>.okta.com/.well-known/openid-configuration"` and the default
  authorization server: `https://<org>.okta.com/oauth2/default/.well-known/openid-configuration`.
- **CT logs / cert SANs**: `*.okta.com` SANs and custom-domain certs in CT (crt.sh) corroborate the org.

### ADFS / PingOne / OneLogin / Google Workspace (federated upstreams)
- ADFS: `https://sts.example.com/adfs/.well-known/openid-configuration`, `/FederationMetadata/2007-06/FederationMetadata.xml`.
- PingOne: `*.pingone.com` / `*.pingidentity.com`; `/as/authorization.oauth2`, `/idp/startSSO.ping`.
- Google: GetUserRealm `AuthURL` → `accounts.google.com`; `*.l.google.com` MX.
- These usually appear as the **federated IdP** behind an Entra/Okta tenant (the inbound-trust surface).

## 2. Realm & federation classification
- **Managed** — the IdP authenticates directly (cloud-native). Weakness focus = tenant policy, consent, legacy-auth.
- **Federated** — auth is delegated to an upstream IdP (ADFS/Okta/Ping). Weakness focus = the **trust**:
  inbound-SAML / org2org trust, token-signing, the `AuthURL`. A misconfigured inbound trust lets an attacker
  who controls (or forges assertions from) a trusted IdP authenticate — the highest-value identity-fabric bug.
- Record `federation.idp`, `federation.protocol`, and any `inbound_trusts` (org2org / inbound SAML IdPs the
  tenant accepts) into `idp_context.json`.

## 3. Endpoint enumeration (reachable WITHOUT a credential)
Record each as `endpoints[]` with `kind` + `auth` (`none` / `unauthenticated-info` / `authenticated`):
- OpenID config (`openid-config`), OAuth `authorize` / `token` / `device-code`, SAML `sso` / `metadata`, SCIM,
  `credential-type` / `user-realm`, generic `well-known`.
- **Device-code** endpoint present (`device_authorization_endpoint`) → note it (device-code phishing surface;
  confirmation stays benign + the actual phish is `social-engineering`, approval-gated).
- **SCIM** base URL reachable unauthenticated → high-value lead (user provisioning); confirm auth posture only.

## 4. Benign posture observations (leads, NOT findings)
Lockout-safe, test identities only — these *steer* the executors; the executors confirm them as findings.
- **Self-registration** — is a public sign-up / self-service flow enabled on the tenant?
- **User-enumeration differential** — does GetCredentialType / GetUserRealm / the Okta primary-auth response
  differ for a valid vs invalid *test* identity? (`IfExistsResult`, distinct error, timing). Do NOT bulk-run.
- **Legacy-auth reachable** — are Basic-auth / legacy protocol endpoints (EWS, IMAP/POP/SMTP AUTH,
  `autodiscover` basic, Okta legacy API tokens) reachable, i.e. a path around modern conditional access?
- **User-consent** (Entra) — can a normal user consent to a third-party OAuth app (the illicit-consent surface)?

## 5. What NOT to do here
- No password spraying / credential stuffing / MFA fatigue. No bulk user enumeration. No phishing.
- No completing an OAuth consent grant or riding a federation trust (that is the executors — benign — or
  `exploit-generator` / `social-engineering`, approval-gated).
- Do not widen scope: an IdP tenant can serve domains beyond the named hosts; only probe what scope authorizes.

## Output → `idp_context.json`
`tenants[]` (provider, tenant_id, realm, federation, confidence, signals), `endpoints[]`, `apps[]`,
`posture{}`, `test_accounts[]` (redacted refs). Validates against `_contract/idp_context.schema.json`.
Feeds `idp-okta` and `idp-entra`.
