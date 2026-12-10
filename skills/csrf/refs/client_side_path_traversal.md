# Client-Side Path Traversal (CSPT / CSPT2CSRF)
# Authorized, in-scope. TEST accounts; benign proof (own-account before/after state, benign marker, REVERT,
# redact). The CSRF angle: a same-origin request the app's own JS issues gets redirected — by a `../` the
# front end never stripped — onto an UNINTENDED, state-changing endpoint, carrying the victim's real token +
# cookies. The token is present and valid, so every classic anti-CSRF check PASSES; that is the point.

## Root cause
Front-end JS builds a request URL/path by concatenating attacker-influenceable input — a path parameter, a
saved profile field, `location.hash` / `location.pathname`, a `next` / `redirect` value, an id read from the
DOM — WITHOUT stripping `../`. The BROWSER then issues an AUTHENTICATED same-origin `fetch` / XHR to a path the
developer never intended. The attacker controls only the **path**, not the body or the headers:

```js
// vulnerable shape — id flows unsanitised into the path segment
fetch(`/api/v1/orders/${orderId}/items`, { method: 'POST', headers: { 'X-CSRF-Token': token } })
//                     ^^^^^^^  orderId = "../../account/email" → POST /api/v1/account/email
```

## Why it defeats CSRF defenses
The request is **same-origin**, so the application's own JS attaches the real CSRF token + cookies + the
normal custom headers. Token validation, `SameSite`, and Origin/Referer checks all **PASS** — they were
designed to stop a request from *another* origin, and this one isn't. This is the key distinction:
- from **classic CSRF**, which FAILS the moment a valid token is required (here the token is supplied by the
  victim's own page, correctly);
- from **server-side `path-traversal-lfi`**, which reads files on the SERVER. CSPT never reads a server file —
  it redirects a CLIENT request onto a different same-origin endpoint. Keep the two straight when routing (see
  `../../path-traversal-lfi/checklist.md`).

## CSPT2CSRF chain (discover by reading client code, not by server fuzzing)
1. **Map the sinks.** From `js-analysis` output, list client-side `fetch` / XHR / `axios` / `$.ajax` calls whose
   URL is built with interpolated input — template literals like `` fetch(`/api/v1/${x}/...`) ``, string
   concatenation into a path, or a path assembled from `location.hash` / a DOM value. Note each call's HTTP
   method.
2. **Confirm the traversal.** Inject `../` into that input — and the encoded forms `..%2f` and double-encoded
   `..%252f` for sinks that decode once — and confirm in a proxy / devtools that the authenticated request is
   REDIRECTED to a different path. Observe the actual request line, not just the app's reaction.
3. **Find a reachable GADGET.** Locate a state-changing endpoint at the traversed path (POST / PUT / DELETE —
   email change, role grant, delete, token mint). The **sink's HTTP method constrains which gadgets are
   reachable**: a `fetch(..., {method:'POST'})` sink can only reach POST gadgets. Prioritise sinks that already
   issue a non-GET method — they open the state-changing gadget space directly.
4. **Deliver.** Drive the victim to the trigger: a link/param they open (**reflected CSPT**), a value you
   stored that their page later reads back into the sink (**stored CSPT**), or `location.hash` their page
   consumes (**DOM CSPT**).

## Variants
- **Reflected** — the injectable input arrives in a URL/param the victim opens.
- **Stored** — a saved field (profile, settings, a note) is read back into the request-building sink later.
- **DOM-sourced** — `location.hash` / `pathname` / a DOM-read value feeds the sink with no server round-trip.
- **CSPT → info-leak / XSS** — when the traversed endpoint's RESPONSE is reflected back into the DOM, the
  redirect becomes a read primitive or a script-execution carrier (route the DOM-sink execution leg to
  `xss-dom`).

## Benign proof
Show, on your OWN test accounts, BOTH halves:
1. the authenticated request's path was redirected to the unintended endpoint (proxy/devtools request line,
   before/after the `../` is added — removing the traversal restores the intended path);
2. the gadget's state change actually occurred (before/after state on the test object, a benign marker value).
Then REVERT the state change. Redact tokens/cookies to `REDACTED (len N, prefix 4)`. Never touch a real
user's object; test accounts only.

## Routing / hand-back
Report under **csrf (CSPT2CSRF)** when the redirected request yields a state change. The same primitive can
also land on an object-scoped endpoint and read/alter another identity's data with the victim's session — that
is an authorization/data impact, so cross-ref `../../idor/checklist.md`. The primitive is DISCOVERED by reading
`js-analysis` client code (the interpolated request builder), not by fuzzing the server. All proofs benign, on
accounts you own, reverted.
