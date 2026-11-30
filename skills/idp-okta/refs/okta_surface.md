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
