# Okta org surface — benign enumeration & misconfig confirmation

The Okta variant owns ONE Okta **org** (tenant). Everything here is benign and detection-first; any
account-touching probe uses an authorized **test account** and stays lockout-safe (Okta sign-on policies can
lock real users — never risk that). Real takeover is deferred to `exploit-generator` / `social-engineering`.

## 1. Org confirmation (≥2 signals)
- **Org metadata (unauthenticated, public):**
  `curl -s "https://<org>.okta.com/.well-known/okta-organization"` → `{"id":"00o...","pipeline":"idx"}`.
- **OIDC well-known:** `https://<org>.okta.com/.well-known/openid-configuration` and the default auth server
  `https://<org>.okta.com/oauth2/default/.well-known/openid-configuration` → `issuer`, `authorization_endpoint`,
  `token_endpoint`, `jwks_uri`, supported `grant_types_supported` / `response_types_supported`.
- **Custom domain:** `dig +short login.example.com CNAME` → `*.okta.com` / `*.customdomains.okta.com` /
  `*.oktacdn.com`. Cert SANs (CT / `openssl s_client`) corroborate.
- Cells: `<org>.okta.com` (prod), `<org>.oktapreview.com` (preview), `<org>.okta-emea.com` (EMEA).
- Two of the above agreeing = `confirmed`. One = `tentative` (not a finding on its own).

## 2. Unauthenticated surface
- `/.well-known/okta-organization`, OIDC/OAuth well-known (above).
- **API reachability** — probe benignly whether any `/api/v1/*` responds without a token. Most require an
  SSWS/Bearer token and return `401 E0000011`; a `200` from an unauthenticated `/api/v1/*` is a serious lead
  (misconfigured API access) — record the exact path + response, redact anything sensitive, do NOT enumerate.
- **IdP metadata** — `/app/<app>/<id>/sso/saml/metadata`, `/oauth2/<as>/v1/keys` (public JWKS).
- **Sign-in widget / interaction code** — `pipeline` (`idx` vs `v1`) from org metadata tells you the auth
  model (Identity Engine vs Classic), which changes the sign-on-policy and factor surface.

## 3. Inbound-federation / org2org trust (highest value)
Okta can **accept** authentication from an upstream IdP (inbound SAML/OIDC Identity Provider) or another Okta
org (**org2org**), and can use **delegated authentication** to an on-prem AD agent. A misconfigured inbound
trust = an attacker who controls or can forge assertions from a trusted IdP authenticates into this org.
- Enumerate inbound IdPs from SAML/OIDC metadata and any `idp=` routing parameters observed in the authorize
  flow. Record the trusted issuer, the ACS, and the signing-cert posture.
- **Benign confirmation:** the trust *exists and is reachable* (metadata + an authorize request that offers
  the external IdP) — do NOT forge an assertion or complete the flow into a real session. If a tester-owned
  IdP is in scope as an authorized test, a benign round-trip with a **test** principal demonstrates reach;
  otherwise it is a metadata-level lead with `potential_severity`. Riding it = `exploit-generator` (approval).
- Weak signals: inbound trust accepting unsigned/weakly-signed assertions, wildcard audience, no issuer
  pinning, a second-tier/partner org trusted at the same level as employees.

## 4. App assignment & sign-on policy
- **Over-broad assignment** — an SSO app assigned to the "Everyone" group (all users, including low-trust /
  self-registered) when it should be team-scoped. Observe via the authorize flow / app catalog where visible;
  benign.
- **Sign-on policy** — on a **TEST app/account**, observe whether a sensitive app enforces MFA, which factors
  are allowed (SMS/Email = weak; a policy with no factor challenge is the finding), whether **ThreatInsight**
  is off (no reputation blocking), and the **session lifetime** (very long / no re-auth). Confirm by the
  policy *behaviour* on the test account, not by brute-forcing a real one.
- **Self-service** — self-registration enabled + an over-broad assignment = unauthenticated path to an app.

## 5. Token / session handling
- **Grant types** — `grant_types_supported` / `response_types_supported`: **implicit** (`token`/`id_token`
  in the fragment) enabled on a default auth server is a weak/legacy posture; note PKCE support.
- **Session cookie** — scope/flags of the Okta session cookie (`sid`/`idx`), whether it is host-scoped vs
  broadly reachable; benign observation only.
- **Refresh tokens** — rotation on/off (a non-rotating refresh token is a weaker posture). Observe from a
  benign TEST-account OIDC flow; redact every token to a fingerprint.

## 6. De-dupe / routing
- A single application's OIDC `redirect_uri` / state / code bug → `oauth`. Token signature/secret → `jwt`.
- A leaked Okta API token (SSWS) found in a bundle/response → `secrets` (validate there, redacted).
- On-prem AD / the delegated-auth **agent host** itself → `ad-*`.
- Device-code or consent **phishing** of real users, or riding a trust into a real session → `social-engineering`
  / `exploit-generator` (approval-gated).

## Output → `findings.json`
Tenant-level Okta identity-fabric weaknesses, each benignly confirmed (org + misconfig signal), CVSS via
`scripts/cvss.py` tempered by what was demonstrated, `potential_severity` when signal-only, secrets redacted.

## 7. SCIM provisioning abuse (token → auto-provision / escalate)
SCIM (`/scim/v2/`) is the provisioning API that creates, updates, deactivates and GROUP-maps accounts between
Okta and the apps it provisions. Its authority is enormous — write access to the user/group lifecycle — and it is
usually guarded by a SINGLE long-lived bearer/OAuth token (or Basic creds) configured in the app connector. A
leaked or over-scoped SCIM token is a direct auto-provision/escalate primitive that bypasses the login UI, MFA,
and the sign-on policy entirely. Two directions, both in scope:
- **Outbound (Okta → app):** the downstream app runs a SCIM SERVER (`https://<app>/scim/v2/Users`,
  `/Groups`, `/ServiceProviderConfig`). Okta authenticates to it with the connector token. If that token leaks
  (a bundle, a connector export, a response) or the SCIM endpoint accepts a weak/guessable/absent token, an
  attacker writes directly into the app's identity store — create a user, reactivate a disabled one, PATCH an
  attribute that feeds a role/entitlement, add a user to a privileged group — with NO Okta login.
- **Inbound (app/HR → Okta):** an inbound SCIM/JIT source provisions INTO the Okta org. A forgeable or
  over-trusted inbound source can create an Okta user that, via **group push / group-rule membership / profile-
  mapping**, auto-lands in a privileged group or an admin-assigned app. The escalation is the mapping, not the
  create: a self-settable attribute (department, title, costCenter) that a group rule keys on = self-escalation.

### Benign confirmation (detection-first, TEST principal, revert)
- **Reachability + auth-required:** `GET /scim/v2/ServiceProviderConfig` and `GET /scim/v2/Users?count=1` — a
  `200` WITHOUT a token, or with a guessed/leaked token, is the serious lead (record the exact path + redact the
  token to a fingerprint; do NOT enumerate the user base — `count=1` is enough to prove reach).
```bash
curl -s https://<app>/scim/v2/ServiceProviderConfig                       # schema/auth scheme (often unauth-readable)
curl -s "https://<app>/scim/v2/Users?count=1" -H "Authorization: Bearer <REDACTED-token>"   # reach proof, 1 row
```
- **Write proof on a TEST object only:** if a token is in hand, create a clearly-marked TEST user (or PATCH a
  TEST user you own), read it back to confirm the write took, then DEACTIVATE/DELETE it (cleanup.md). That single
  create+readback+delete proves the provisioning-write primitive without touching a real identity.
```bash
# BENIGN: create one marked TEST user, confirm, then delete (cleanup). Never touch a real account.
curl -s -X POST https://<app>/scim/v2/Users -H "Authorization: Bearer <REDACTED>" \
  -H 'content-type: application/scim+json' \
  --data '{"userName":"redstrike-scim-test@example.com","active":true,"name":{"givenName":"RS","familyName":"Test"}}'
```
- **Escalation is CATALOGUED, not auto-fired:** adding the test user to an admin group / granting a privileged
  role / PATCHing an attribute that a group rule escalates on = APPROVAL-GATED and reverted — demonstrate the
  mapping EXISTS (read the group rules / role assignments) and that the write primitive works; do NOT self-grant
  into a real privileged group. A SCIM `PATCH` with a role/`groups` op on a real admin group is the impact —
  describe its feasibility, confirm reachability, gate the execution.
- **Honesty:** a reachable SCIM endpoint that REQUIRES a token you don't have is a posture note, not a finding;
  the finding is a token that WORKS (leaked/weak/absent) + the write primitive demonstrated on a TEST object, or
  a confirmed self-escalating mapping. Rate to what was demonstrated; `potential_severity` when token-signal-only.

### De-dupe / routing (SCIM)
- A leaked SCIM bearer/Basic/OAuth token found in a bundle/response → `secrets` (validate there, redacted).
- Riding the token into a real privileged session / provisioning a real admin → `exploit-generator` /
  `social-engineering` (approval-gated).
- A SCIM endpoint that is really just an unauthenticated REST API with no SCIM semantics → `bola-bfla` (API authz).
- Keep the Okta-side identity-fabric finding (over-scoped connector token, missing token auth on the SCIM server,
  a self-escalating inbound mapping) HERE; the single-app OAuth/redirect bug stays `oauth`, token signature `jwt`.
