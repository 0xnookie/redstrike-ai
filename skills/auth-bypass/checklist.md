# Authentication Bypass — completion ledger
# `- [ ]` = NOT done, MUST be re-run · `- [x]` = done.

## Ingest
- [ ] Auth flows + session mechanism ingested from auth_context.json
- [ ] Approval obtained (RoE); test account prepared

## Test (scope-gated, no real brute-force)
- [ ] Forced browsing past login
- [ ] Response/flag tampering (client-side gates)
- [ ] 2FA/MFA step skip
- [ ] 2FA flawed verification logic — code not bound to the account (swap the account id between the password step and the verify step; 2 test accounts); see refs/auth_techniques.md
- [ ] Flawed brute-force-protection bypass (detection-only) — multiple-credentials-per-request array / IP-counter reset via spoofed forwarding header / lockout-message enumeration; confirm defeatable then STOP
- [ ] Username enumeration oracles — message diff / response diff / timing / account-lock differential
- [ ] "Remember me" / stay-logged-in cookie cracked or forged (decode structure → offline-crack the hash or forge) on a TEST account
- [ ] Session fixation
- [ ] Password-reset weaknesses (predictable token / reuse / no expiry)
- [ ] Session/token invalidation on security event tested — password change / reset / MFA toggle / logout-all / revoke actually kills EXISTING sessions on EVERY channel (cookie, API/JWT, GraphQL, WebSocket, refresh token); a stale session that still acts after the event is the finding; see refs/session_tokens.md
- [ ] Account pre-hijacking / registration-collision tested: an attacker artefact created BEFORE the victim registers (pre-made unverified account / pending email-change / attached federated-id) still authenticates or retains a foothold AFTER the victim legitimately claims the identifier — needs 2 testers; see refs/account_prehijacking.md
- [ ] Authed/privileged state reached without valid auth — confirmed
- [ ] CVSS rated

## Emit
- [ ] findings.json (schema-valid)
- [ ] poc/ per finding
- [ ] report.md
- [ ] curl_commands.sh

## Gates
- [ ] /REVIEW SKILL (mechanical) passes
- [ ] /VERIFY (semantic) — every finding accepted or rejected with reason
