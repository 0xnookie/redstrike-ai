# Account pre-hijacking / registration-collision (pre-ATO before the victim ever registers)

The attacker acts on the victim's identifier (email/phone) BEFORE the victim creates an account, then regains
access AFTER the victim signs up — the app merges, or fails to re-validate, at the second step. Needs TWO tester
identities (attacker + "victim"), both yours. Distinct from classic ATO (victim already has an account) and from
OAuth account-link CSRF.

## The five variants (pre-hijacking taxonomy)
| variant | attacker's pre-step | what the victim does | the flaw |
|---|---|---|---|
| Classic-federated merge | create a password account with `victim@` (verification deferred) | later "Sign in with Google" as `victim@` | the IdP login MERGES into the pre-made account → attacker's password still works |
| Unexpired-session | register `victim@`, stay logged in | victim "resets password" to claim it | the reset does NOT kill the attacker's live session |
| Trojan-identifier | register `victim@` + attach attacker's OWN federated id / secondary email / phone / API key | victim resets password | the attached identifier/2FA survives the reset → re-entry |
| Unexpired-email-change | start an email-change TO `victim@` (pending confirmation) on an attacker account | victim registers `victim@` | the later-confirmed change collides / takes over |
| Non-verifying-IdP | use an IdP that asserts `victim@` without verifying it | — | the RP trusts the unverified asserted email → instant access |

## Test method (two testers)
```
# 1. attacker pre-creates with the victim's identifier — does it allow unverified? does it hold a session?
POST /register  email=victim@tester  password=ATTACKER
# 2. "victim" now onboards normally (SSO sign-up, OR password-reset-to-claim)
# 3. the test: does the ATTACKER's original credential / session / attached identifier STILL grant access?
GET /me   # with attacker's old cookie/password -> still 200 as victim's account = pre-hijack confirmed
```
Confirmed = after the victim legitimately owns the account, an attacker artefact created BEFORE signup still
authenticates or retains a foothold. Control: a fresh attacker account with a NON-colliding email must NOT get in.

## Fix / routing
Proper fix = verify the identifier BEFORE any account state is created; on reset/claim invalidate ALL sessions +
detach all secondary identifiers; never merge a federated login into an unverified pre-existing account. The
session-not-invalidated case (`refs/session_tokens.md`) is the single-account cut; this is the
pre-registration-collision cut. The federated-merge / non-verifying-IdP variants cross-ref `oauth`.
Benign: two tester identities, tester-owned mailboxes, no real users.
