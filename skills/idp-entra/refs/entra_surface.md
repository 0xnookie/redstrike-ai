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
