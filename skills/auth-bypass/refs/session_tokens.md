# Session tokens — refresh-token families (rotation / reuse-detection) + DBSC downgrade
# Authorized, in-scope. TEST accounts; benign proof (reach/keep a TEST-only session you should NOT still have,
# then stop + log out). The auth-bypass angle: a token that grants access it shouldn't — AFTER it should be
# dead, on a device it isn't bound to, or that a theft-detection should have revoked.

## Refresh-token rotation & the token family (reuse-detection)
OAuth/OIDC refresh tokens SHOULD rotate on every use (Refresh Token Rotation, RTR): using RT1 returns RT2 and
invalidates RT1; the chain RT1→RT2→RT3… is one **token family** (a lineage tied to the original grant). The
security property is **theft detection via reuse**: if an already-rotated token is presented again, the server
must assume it was stolen and **revoke the WHOLE family** (both the thief's and the victim's). Test each layer —
all with your OWN test account's tokens:

1. **Does the refresh token rotate at all?** Call the token endpoint with your RT:
```
curl -s -X POST https://TARGET/oauth/token \
  -d grant_type=refresh_token -d refresh_token=<RT1> -d client_id=<cid>
```
   - Same RT back / RT reusable indefinitely → **no rotation**: a captured refresh token is a session that never
     dies (steal once, use forever). That is the finding, even without the rest.
2. **Reuse-detection on a rotated token.** Rotate once (RT1→RT2). Then replay the OLD **RT1**:
   - RT1 **accepted** → no reuse detection: a stolen token keeps working even after the victim legitimately
     refreshed (the worst case).
   - RT1 **rejected but RT2 still works** → partial: reuse detected but the family was NOT revoked (a thief who
     races the victim still wins one side).
   - RT1 rejected AND RT2/the whole family revoked → correct (the baseline you compare against).
3. **Logout / revocation actually kills the refresh token.** Log out (or revoke the session), then replay the
   refresh token → it should be dead. A refresh token that survives logout is a bypass.
4. **Rotation race (hand concurrency to `race-condition`).** Fire two parallel refreshes with the SAME RT — does
   one succeed and leave the other's old token live, forking into two live families? Prove against a serial
   baseline that does not reproduce it.
5. **Lifetimes.** A short access-token TTL is negated by a long/absolute-expiry-less refresh token; check the
   absolute family lifetime and sliding-window extension. Access vs refresh asymmetry is the real session length.
- **Benign proof:** with your TEST account, show a replayed/rotated-away or post-logout refresh token still
  mints a valid access token (a session that should be dead). Redact tokens to `REDACTED (len N, prefix 4)`;
  never use another user's token; revoke the test grant after.

## DBSC (Device Bound Session Credentials) downgrade
DBSC binds a web session to the device via a hardware/TPM key: the browser registers a device key, the server
issues SHORT-lived cookies, and the browser periodically proves possession of the device key (a signed assertion
over a server challenge) to refresh them. The attack is a **downgrade** — force the session OFF the device
binding and back to a plain, exfiltratable bearer cookie that replays on another device.

- **Is binding ENFORCED or negotiated?** Strip/decline the DBSC registration on login (omit the
  `Sec-Session-Registration` / registration-response headers, or advertise "no DBSC support"). Does the server
  still issue a **plain, device-unbound session cookie** as a fallback? A fallback to an unbound cookie defeats
  the whole control.
- **Cookie-alone continuation.** Establish a session UNDER DBSC, then continue it from a different context with
  ONLY the session cookie and NO device-key proof. If the cookie alone is accepted (cross-context, no signed
  assertion), the binding is advisory, not enforced → a stolen cookie replays off-device.
- **Refresh gated on a valid proof?** When the short-lived cookie expires, is the refresh actually gated on a
  VALID signed assertion over the registered device key — or does a missing/expired/invalid proof still refresh
  the cookie? An unverified refresh is the binding bypassed.
- **Challenge replay / key confusion.** Is the challenge single-use and bound to the session, or can a captured
  assertion/challenge be replayed? Does the server pin the EXPECTED device public key, or accept any key for the
  session?
- **Benign proof:** show a DBSC-bound TEST session continuing (a protected read succeeds) from a second context
  with only the cookie and no device key — i.e. the binding did not prevent off-device reuse. Test account only;
  stop at the proof; log out.

## Session not invalidated on a security event
CLASS: a credential / security-state change that SHOULD invalidate existing sessions/tokens but doesn't — the
server changes the fact (new password, MFA on, role downgraded) but leaves the OLD sessions alive. All proofs on
your OWN two test sessions.

- **Triggers to test:** password change · password reset · MFA enable/disable · email change · explicit "log out
  all devices" / session revoke · role / permission downgrade · account deactivation.
- **Core test.** Establish session **S1** (note its tokens on EVERY channel it holds). Trigger the event from a
  SECOND session **S2** (or an admin). Then confirm **S1 still performs an authenticated action** afterward
  (before/after: a protected read or a benign state-change that only a live session can do). If S1 keeps working,
  the event did not invalidate it.
- **Cross-channel variant (high-value).** An app usually exposes MULTIPLE session surfaces — cookie/REST,
  Bearer/JWT API, GraphQL, WebSocket, a mobile refresh token, an OAuth access token. Revoking / logging out ONE
  channel often leaves the OTHERS alive: a password change kills the web cookie but the GraphQL/API token keeps
  working; "logout" clears the cookie but the refresh token still mints new access tokens (see the refresh-token
  family section above). **Test EACH channel independently after the event** — enumerate every surface the test
  account holds and replay on each. (The GraphQL-session-survives-REST-logout case cross-refs the `graphql`
  skill; the refresh-token leg is the family section above.)
- **JWT-specific.** A stateless JWT CANNOT be revoked without a denylist, a short TTL + rotation, or a
  token-version / `password_changed_at` check the server enforces on each request. So a long-lived JWT survives a
  password change **BY DESIGN** unless the server tracks that state. Test whether an OLD token still validates
  after the credential change — if it does and there's no revocation mechanism, that's the finding. (Token
  structure / signature angles cross-ref the `jwt` skill.)
- **Benign proof.** Two test sessions; trigger the event; show the STALE session still works (before/after on
  every channel it held). Redact tokens to `REDACTED (len N, prefix 4)`; no real data harmed; log out / revoke
  at the end.

## Hand-back
A reusable/undying/unrevoked refresh token, or a DBSC session that works without its device binding, is an
**auth-bypass** finding (access granted the session should not still have). Rate by what the retained session
grants; capture the request/response pair; a concurrency/race leg hands to `race-condition`; an OAuth
redirect_uri/code-leak angle hands to `oauth`. All proofs on tokens/accounts you own, benign, cleaned up.
