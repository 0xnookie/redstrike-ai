# GraphQL — technique refinements (field-authz bypass · GET-mutation CSRF · cost-model · cross-channel session)
# TEST accounts only, benign proofs, before/after. These COMPLEMENT the SKILL's introspection + alias/batch-DoS
# coverage — they do not repeat it. The skill's DoS stance stands: ASSESS + REPORT feasibility, never EXECUTE an
# amplified query. Route each proven impact to its owning class (csrf / auth-bypass / idor).

## 1. Operation-name / `__schema`-prefix authz bypass (per-operation vs per-resolver)
Some servers enforce authorization by the OPERATION NAME, or by a naive "is this introspection?" string check,
instead of enforcing field-level authz at each RESOLVER. That filter is bypassable by changing the name the
request presents while the private FIELD underneath is unchanged:
- **Prepend an introspection-looking name:** name a private operation `__schema...` (or `IntrospectionQuery`) so a
  filter that allowlists introspection-looking names waves it through.
- **Rename / alias the operation:** give the operation an unusual name, or wrap a private field under an alias, so
  a name-matching deny rule misses it.
- **Alias the private field itself:** `query { a: privateField { ... } }` — the data still comes back if authz is
  only at the operation level.
```graphql
# the SAME private field under three disguises — does field-level authz actually fire, or only an operation check?
query __schema { me: adminStats { secretMetric } }       # introspection-looking name
query Harmless { x: adminStats { secretMetric } }         # renamed operation + aliased field
```
- **TEST:** request a private field under an alias / an unusual operation name / an introspection-looking name as a
  low-priv identity. **CONFIRM** whether authz is enforced per RESOLVER (the field is still denied under every
  disguise) vs merely per operation-name (the field returns data it shouldn't under one of them). A field returning
  data it shouldn't = a field-authz bypass finding (sibling: the SKILL's step-2 field-authz test). Baseline = the
  same field denied under its ordinary operation name.

## 1b. Alias / array-batch brute-force — per-request rate-limit bypass
Rate limiting is usually enforced PER HTTP REQUEST; GraphQL lets one request carry MANY operations, so N guesses
in a single POST bypass a per-request throttle entirely. DISTINCT from the cost-model/DoS stance in §3 — this is
a credential/OTP/code attack carried in one request, and it IS actively executed (bounded, benign, TEST values),
then the auth impact routes to `auth-bypass` / `credential-access`.
- **Aliases:** pack many aliased copies of the same guarded mutation/query into one operation:
```graphql
mutation { a1: login(user:"me", pw:"0001"){token}  a2: login(user:"me", pw:"0002"){token}  a3: login(...){token} }
# or an OTP / discount-code check: v1: verifyOtp(code:"0000")  v2: verifyOtp(code:"0001")  ...
```
- **Array batching:** where the server supports batched requests, send a JSON ARRAY of operations
  `[{"query":"mutation{login(...)...}"},{"query":"..."}]` — same effect, different transport.
- **TEST (bounded, benign):** against your OWN test account, send a small aliased batch of the guarded call with
  KNOWN test values (your real OTP plus a few wrong ones) and confirm ALL N are processed in the one request
  while N serial requests would be throttled/locked. Confirm the bypass, then STOP — never run a real
  credential/OTP brute-force. The transport bypass is the GraphQL finding; the takeover impact routes to
  `auth-bypass` / `credential-access`. (Ladder rung `brute-force-protection-bypass`; see scripts/escalation.py.)

## 2. GET-based mutation CSRF
If the server executes MUTATIONS over HTTP GET (`?query=mutation...`), the mutation becomes CSRF-able: a GET carries
no preflight, embeds in an `<img>`/link, and the browser auto-sends the session cookie cross-origin.
- **TEST:** send a (harmless) mutation as a GET — `GET /graphql?query=mutation{...}` — and check it actually runs
  (state changed), not just that POST works.
- **If GET executes the mutation → it is CSRF-exploitable.** This is a CSRF finding: cross-reference the `csrf`
  skill (effective anti-CSRF token / SameSite / preflight analysis lives there — hand the cross-origin proof to it).
- **Benign proof:** a HARMLESS mutation (flip a test-account display-name to a marker, then revert) triggered via
  GET from a cross-origin context, your OWN test account, before/after. No destructive or value-moving mutation —
  money-movement mutations stay on the `refs/fintech_money_movement.md` + `race-condition` path.

## 3. Negative / zero-cost query (cost-model bypass) — FEASIBILITY ONLY
A query-cost limiter is only as sound as its weights. If a field can carry a NEGATIVE or ZERO cost, an attacker
accumulates budget to run an otherwise-blocked expensive query:
- a field annotated with a negative cost, a connection whose `first: -1` (or `first: 0`) under-counts, or a
  mis-weighted/un-weighted field that nets the running cost DOWN.
- **ASSESS as rate-limit / DoS FEASIBILITY ONLY.** Reason about the weighting from the schema + a single small
  probe and REPORT that the cost model is bypassable — **never execute an amplified query.** This is consistent
  with the skill's existing DoS stance (assess + report, never run a DoS query). A negative/zero-weight path that
  would let the limiter be defeated is reported as a feasibility finding, not demonstrated by overload.

## 4. Cross-channel session survival (GraphQL vs REST credential events)
A GraphQL session/token frequently survives a credential event raised on ANOTHER channel. After a REST (or UI)
logout, password change, or session-revocation, test whether the GraphQL session still answers AUTHENTICATED
queries:
- log in, capture the GraphQL auth material (cookie / bearer), trigger a credential event on the OTHER channel
  (REST logout / password change), then replay a benign authenticated GraphQL query (`query { me { id } }`).
- **If GraphQL still returns the authenticated identity after the credential event → sessions are not invalidated
  across channels.** This is the reciprocal of the `auth-bypass` session-invalidation check — cross-reference it
  (and hand the proof there for rating). Benign, TEST account, redact identity fields.
```graphql
# after a REST logout / password change on the same test account:
query { me { id email } }   # still authenticated? → cross-channel session survival
```
