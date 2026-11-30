# Microsoft Entra ID (M365) tenant surface — benign enumeration & misconfig confirmation

The Entra variant owns ONE Microsoft Entra **tenant**. Everything here is benign and detection-first; any
account-touching probe uses an authorized **test account** and stays lockout-safe (Entra Smart Lockout + real
users). Completing a consent grant, phishing, or riding legacy-auth to a session is deferred to
`exploit-generator` / `social-engineering` (approval-gated).

## 1. Tenant confirmation (≥2 signals)
- **OpenID configuration** (pins the tenant GUID):
  `curl -s "https://login.microsoftonline.com/example.com/v2.0/.well-known/openid-configuration"`
  → `issuer` = `https://login.microsoftonline.com/<tenant-guid>/v2.0`; `authorization_endpoint`,
  `token_endpoint`, `device_authorization_endpoint`, `end_session_endpoint`, `jwks_uri`.
- **GetUserRealm** (realm + brand):
  `curl -s "https://login.microsoftonline.com/getuserrealm.srf?login=user@example.com&xml=1"`
  → `NameSpaceType=Managed|Federated`, `FederationBrandName`, `AuthURL` (federated upstream).
- **onmicrosoft** — `<tenant>.onmicrosoft.com` (from branding / OSINT). MX `*.mail.protection.outlook.com`,
  `autodiscover.example.com → autodiscover.outlook.com` corroborate M365.
- Two agreeing = `confirmed`; one = `tentative`.

## 2. Realm & federation
- **Managed** — Entra authenticates directly → focus on consent, CA, legacy-auth.
- **Federated** — delegated to `AuthURL` (ADFS/Okta/Ping) → focus on the trust / token-signing (and route the
  federated-IdP specifics to `idp-okta` or an ADFS note). Record `federation.idp` / `.protocol`.

## 3. Unauthenticated user / membership enumeration (differential, NOT bulk)
- **GetCredentialType** (benign, TEST identities only):
  `POST https://login.microsoftonline.com/common/GetCredentialType` `{"Username":"<test>@example.com"}`
  → `IfExistsResult` (0 = exists, 1 = not / throttled), `ThrottleStatus`, `Credentials.FederationRedirectUrl`.
  A clean valid-vs-invalid **differential** is a user-enumeration finding. Observe on a couple of TEST
  identities to establish the differential — do **not** enumerate real users or run a wordlist (that is
  spraying-adjacent and lockout-risky).
- **autologon / legacy credential endpoints** — presence of `autologon.microsoftazuread-sso.com` (Seamless
  SSO) or `/common/oauth2/token` (v1 ROPC) indicates enumeration/validation surface; posture-note only.

## 4. OAuth app-consent / illicit-grant surface
The classic cloud-tenant bug: a normal user can **consent** to a third-party (multitenant) OAuth app that
then holds delegated Graph scopes (mail, files) — the illicit-consent / "consent phishing" surface.
- **User-consent policy** — from `idp_context.posture.user_consent` + a benign authorize request for a
  test multitenant app: does Entra show a user-consent prompt (allowed) or require admin consent (restricted)?
  `allowed` = the finding (surface); **do NOT complete the grant** against a real tenant app — the prompt
  reachability is the benign signal, the actual grant is `social-engineering` / `exploit-generator` (approval).
- **Device-code** — `device_authorization_endpoint` present → device-code phishing surface. Benign
  confirmation = the endpoint issues a code for a first-party client; the phish itself is approval-gated.
- **Risky apps** — over-privileged first-party app ids reachable, or a registered multitenant app with broad
  delegated scopes; note the client_id + scopes, redact nothing public but do not exercise the grant.

## 5. Conditional-access gaps & legacy authentication
- **Legacy auth** — Basic-auth / legacy protocols bypass most modern CA + MFA. Benignly probe (TEST account)
  whether a legacy path is reachable and accepts a modern-blocked flow:
  - **ROPC v1** `POST https://login.microsoftonline.com/common/oauth2/token` (resource owner password) — if it
    returns a token for a TEST account where interactive sign-in requires MFA, CA is bypassable via legacy.
  - **EWS / ActiveSync / IMAP/POP/SMTP AUTH** endpoints (`outlook.office365.com/EWS/Exchange.asmx`, IMAP AUTH)
    reachable and accepting Basic auth for a TEST account.
  - **autodiscover** basic-auth.
  A legacy path that works for a TEST account where modern sign-in is MFA-gated = a conditional-access gap
  (High). Use the **test account only**; never spray.
- **CA gaps** — observe (test account) whether sensitive flows lack MFA / device / location controls. Confirm
  by the control *behaviour* on the test account, not by attacking a real one.

## 6. De-dupe / routing
- A single application's OAuth `redirect_uri`/state/code bug → `oauth`. Token signature/claims → `jwt`.
- A leaked tenant **client secret** / Graph token in a bundle/response → `secrets` (validate there, redacted).
- On-prem AD / ADFS host → `ad-*`.
- Completing a consent grant, device-code / consent **phishing** of real users, riding legacy-auth to a real
  session → `social-engineering` / `exploit-generator` (approval-gated).

## Output → `findings.json`
Tenant-level Entra identity-fabric weaknesses, each benignly confirmed (tenant + misconfig signal), CVSS via
`scripts/cvss.py` tempered by what was demonstrated, `potential_severity` when signal-only, secrets redacted.

## 7. SCIM provisioning abuse (token → auto-provision / escalate)
Entra provisions identities over SCIM in both directions, and each is a high-authority write surface guarded by a
single bearer token:
- **Outbound (Entra → app):** an enterprise app's **Provisioning** config holds a **Secret Token** (a SCIM bearer)
  + a **Tenant URL** (`https://<app>/scim/v2/`). Entra writes users/groups to that SCIM server with the token. If
  the token leaks (a config export, a bundle, a response) or the app's SCIM endpoint accepts a weak/guessable/absent
  token, an attacker writes directly into the app's identity store — create/reactivate a user, PATCH an attribute
  that feeds an entitlement, add a user to a privileged group — with NO Entra sign-in, no MFA, no Conditional Access.
- **Inbound (HR / API-driven → Entra):** **API-driven inbound provisioning** and **Entra Cloud Sync** expose a
  bulk-upload / SCIM inbound endpoint (a provisioning app with its own `/synchronization/jobs/.../bulkUpload`
  surface + a service-principal credential). An over-trusted or credential-leaked inbound source can create an
  Entra user that, via **dynamic-group membership / group-based app-role or license assignment / administrative-
  unit scoping**, auto-lands in a privileged group or an app role — the self-escalation is the mapping (see §4's
  dynamic-group awareness), not the create.

### Benign confirmation (detection-first, TEST principal, revert)
- **SCIM-server reachability + auth-required** (outbound target): `GET /scim/v2/ServiceProviderConfig` and
  `GET /scim/v2/Users?count=1` — a `200` without a token, or with a leaked/guessed one, is the serious lead
  (record the path, redact the token to a fingerprint, read ONE row only — never enumerate).
```bash
curl -s https://<app>/scim/v2/ServiceProviderConfig                       # auth scheme + schemas (often unauth-readable)
curl -s "https://<app>/scim/v2/Users?startIndex=1&count=1" -H "Authorization: Bearer <REDACTED-token>"
```
- **Write proof on a TEST object only:** with a token in hand, create one clearly-marked TEST user (or PATCH a
  TEST user you own), read it back, then deactivate/delete it (cleanup.md). create+readback+delete proves the
  provisioning-write primitive without touching a real identity.
- **Inbound side (read-only confirmation):** enumerate provisioning apps + their sync jobs read-only and note an
  API-driven inbound job + whether its service-principal credential is over-scoped / leak-exposed:
```bash
az rest --method GET --url "https://graph.microsoft.com/v1.0/servicePrincipals?\$filter=startswith(displayName,'')&\$select=displayName,id,appId"
az rest --method GET --url "https://graph.microsoft.com/v1.0/servicePrincipals/<spId>/synchronization/jobs"   # provisioning jobs (read)
#   a bulkUpload POST that creates a real Entra user = CATALOGUED / approval-gated; confirm the job EXISTS + the
#   mapping that would escalate it, do NOT provision a real principal.
```
- **Escalation is CATALOGUED, not auto-fired:** adding the test user to an admin/role-bearing group, assigning an
  app role, or PATCHing an attribute a dynamic-group rule escalates on = APPROVAL-GATED + reverted. Demonstrate the
  mapping EXISTS (read dynamic-group rules / group-based assignments / AU scoping) and that the write primitive
  works; never self-grant into a real privileged group.
- **Honesty:** a reachable SCIM endpoint that REQUIRES a token you don't have is a posture note; the finding is a
  token that WORKS (leaked/weak/absent) + a TEST-object write demonstrated, or a confirmed self-escalating inbound
  mapping. Rate to what was demonstrated; `potential_severity` when token-signal-only.

### De-dupe / routing (SCIM)
- A leaked SCIM Secret Token / provisioning SP credential found in a bundle/response/config → `secrets`
  (validate there, redacted).
- Provisioning a real privileged principal / riding the token into a real session → `exploit-generator` /
  `social-engineering` (approval-gated).
- A SCIM endpoint that is actually an unauthenticated REST API with no SCIM semantics → `bola-bfla` (API authz).
- Keep the Entra-side identity-fabric finding (over-scoped provisioning token, SCIM server missing token auth, a
  self-escalating inbound mapping) HERE; a single-app OAuth/redirect bug stays `oauth`, token signature/claims `jwt`.
