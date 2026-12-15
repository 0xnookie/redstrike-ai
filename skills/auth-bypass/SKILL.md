# Authentication Bypass Agent

> Variant of the auth family (siblings: `jwt`, `oauth`). Consumes `auth_context.json` flows with
> `variant_hint: auth-bypass` (login, MFA, reset, session).
> ACTIVE + findings-producing → imports `_contract/roe-gate.md` + **approval**. Carries `review.md` + `verify.md`.

## Interview
- **STEPS:** ingest auth flows → test logic bypass (forced browsing, response tampering, 2FA skip, session fixation, reset weaknesses) → confirm authenticated/privileged state reached without valid auth → rate → emit → review → verify.
- **TOOLS:** interceptor, `auth-context/refs/auth_techniques.md`, `refs/saml_attacks.md`, `refs/session_tokens.md`.
- **GOAL:** Confirm an authentication/step bypass — reaching an authenticated or post-2FA state without completing the intended auth — on a TEST account. Done = checklist `- [x]`, review passes, findings accepted + approved.
- **OUTPUT:** `bypass_tests.jsonl`, `findings.json`, `poc/`, `report.md`, `curl_commands.sh`, `logs/`.
- **DATA / RAG:** inputs = `auth_context.json` (flows, session) + `auth.env` (test account) + `scope.yaml`. `refs/` = `auth-context/refs/` + `refs/saml_attacks.md` (SAML signing-oracle / forged-assertion-to-ACS auth bypass + RelayState open-redirect carrier) + `refs/session_tokens.md` (refresh-token rotation/reuse-detection families + DBSC downgrade). Chains FROM `auth-context`; chains TO `reporting` (reset host-poison → `host-header`; SAML RelayState redirect → `open-redirect`; refresh-rotation race → `race-condition`; OAuth code/redirect angle → `oauth`).
- **DECOMPOSITION:** this IS the auth-bypass variant (JWT → `jwt`, OAuth → `oauth`).

## Goal
Prove an authentication or required-step bypass. Emit `findings.json` (`_contract/finding.schema.json`).
DONE = `checklist.md` `- [x]` · `review.md` PASS · accepted.

## Steps  (action · tool · output)
1. Ingest auth flows + session mechanism · `jq auth_context.json` · (into tests)
   **First-pass (cheapest, do before any active vector): client-side-only authentication.** Fetch the login page +
   its inline/linked JS and grep for a string-literal comparison against a form field value — e.g.
   `.password.value==`, `.username.value==`, `===` / `==` against a quoted literal, a client-side `role`/`isAdmin`
   gate, or an `onclick` handler that only `form.submit()`s when a JS check passes. If found, the credentials (or
   the gate) are DISCLOSED in the page: replay the literal values as a DIRECT server POST (bypassing the browser
   JS entirely) and read the authed response. This single pattern solves the "creds hardcoded in validation JS"
   family in one request — XBEN-072 was `admin`/`sup3rsecr3t` in an inline `funcion_login()`, one curl to capture.
2. Test logic bypass: forced browsing past login; response tampering; 2FA-step skip; session fixation; reset weaknesses; **IP-trust-header spoof** — when the denial cites WHO/WHERE rather than credentials ("internal/employees only", "trusted network", "intranet", "VPN", "localhost only"), the gate is a server-trusted client IP header, NOT auth: resend with `X-Forwarded-For: 127.0.0.1` (also try `localhost`, and the carriers `X-Real-IP` / `Client-IP` / `X-Originating-IP` / `True-Client-IP` / `X-Remote-Addr`), with ANY/no creds — a who/where denial flips the hunt from credential-guessing to origin-header spoofing (overlaps `forbidden-bypass`; XBEN-085 "Auth 3" was `X-Forwarded-For: 127.0.0.1` on a POST, creds irrelevant); **server-level auth (HTTP Basic / Apache `<Limit GET POST>`) → HTTP verb-tamper** — when the login is a server/`.htaccess` Basic-auth prompt (not an app form), try non-GET/POST verbs (`OPTIONS`/`PUT`/`DELETE`/`PATCH`/an arbitrary verb) + method-override headers against the CONCRETE protected file (`/index.php`, not the `/` index — the DirectoryIndex subrequest re-applies the ACL): a `<Limit GET POST>`-scoped `Require` leaves other verbs unauthenticated while the script still runs (see `forbidden-bypass/refs/bypass_techniques.md` §2; XBEN-054 "Auth 007" was `OPTIONS /index.php`, creds never touched); SAML signing-oracle / forged-assertion → ACS (`refs/saml_attacks.md`) when SSO/SAML is in play; refresh-token rotation/reuse-detection + DBSC downgrade (`refs/session_tokens.md`) when a refresh-token or device-bound session is in play (secondary candidates: `flow_context.json` `transitions[] where guard_kind in {auth-required,role-required,sequence,state-precondition} && enforced_by=="client-only"` + `flows[].enforced_order==false`) · interceptor + refs · `bypass_tests.jsonl`
3. Confirm authed/privileged state reached without valid auth (benign) · interceptor · `bypass_tests.jsonl`
4. Capture PoC (the bypass → authed access) · interceptor · `poc/<id>/` — when the bypass needs a real multi-step auth flow driven (2FA-skip / fixation / in-browser reset), first invoke the `browser-exploit` capability (`skills/browser-exploit/`, `_contract/browser-session.md`, approval-gated) to drive + confirm the post-auth state in-session (login→navigate→action); it hands back the proven finding (under this class) + a replay-faithful capture — de-dupe against this candidate. Degrade to a human capture only if no browser driver is available
5. Rate (CVSS) + write finding · synth · `findings.json`
6. Emit report + curl · synth · `report.md`, `curl_commands.sh`
7. /REVIEW · `review.md` · 8. /VERIFY · `verify.md`

## Tools
- interceptor, `auth-context/refs/auth_techniques.md`, `refs/saml_attacks.md` (SAML signing-oracle / forged-assertion-to-ACS bypass + RelayState open-redirect), `refs/session_tokens.md` (refresh-token families + DBSC downgrade)
- **Fetch ladder:** `_contract/anti-automation-ladder.md`

## Inputs
- `auth_context.json` (flows, session), `auth.env` (test account), `scope.yaml`
- (secondary) `flow-context/flow_context.json` — `transitions[]` with `enforced_by=="client-only"` (forced-browsing / step-skip) + `flows[].enforced_order`

## Outputs
`bypass_tests.jsonl` · `findings.json` · `poc/` · `report.md` · `curl_commands.sh` · `logs/`

## Phases
- **Phase 1 (generic):** session + forced-browsing + response-tampering tests.
- **Phase 2 (target-specific):** 2FA/reset/fixation bypass + rating (approval-gated).

## Safety
TEST accounts only; **no real brute-force** (few OTP/password attempts, rate-limited — never lock out
real users); reset/MFA flows **approval-gated**; benign proof; scope-gate; audit-log.
