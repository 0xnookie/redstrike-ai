# Access-control mapping methodology (shared by idor / privesc)
# Access control is tested by COMPARING identities. You need ≥2 accounts. The feeder maps; the
# variants violate the map. Record everything so the reviewer can see the intended vs actual access.

## Identities (auth.env)
- `A` — low-priv attacker account
- `B` — victim account (different owner, same role) → horizontal / IDOR
- `admin` — higher-priv account (if authorized) → vertical / function-level
Capture each identity's session (cookie/token) separately.

## Object references (→ idor)
Find every request where an `id` selects a resource: `/api/users/123`, `?order_id=`, `{ "account": 55 }`,
UUIDs, hashids, filenames, base64 ids. Note `id_type` (sequential ids are trivially enumerable; uuids
need a leak) and whether the server SHOULD enforce ownership (`owner_scoped`).

## Role → endpoint matrix (→ privesc)
Crawl each sensitive endpoint as EACH identity; record who the app LETS reach it (status 200 vs 403).
The matrix reveals function-level gaps (a low-priv account reaching an admin function) and the intended
role for each endpoint.

## Mass-assignment candidates
For object-create/update endpoints, list fields the client sends vs fields the server manages
(`role`, `is_admin`, `verified`, `balance`, `owner_id`). A server-managed field the client can set =
mass-assignment candidate (→ idor/privesc depending on effect).

## The test (variants)
IDOR: as `A`, request `B`'s object id → do you get B's data? (owner check missing)
Vertical: as `A`, call an admin-only function → does it work? (function-level check missing)
Always compare to the intended access in `authz_context.json`. Use TEST accounts; don't read real users.

---

## Extended arsenal — object-reference discovery & id-format fingerprinting

Fingerprint every reference so the variants know whether it's enumerable (bump it) or needs a leak (harvest it).

| format | example | enumerable | notes |
|---|---|---|---|
| sequential int | `/users/123`, `?order_id=55` | yes | walk ±1; the easy IDOR |
| UUIDv1 (time/MAC) | `3f2504e0-4f89-11d3-9a0c-0305e82c3301` | partial | timestamp+node are structured → keyspace narrows; not random |
| UUIDv4 (random) | `9b2c…` 122-bit random | no | needs a leak (another response, log, referrer) |
| hashids / short code | `Qlpw3`, `C-285-100` | sometimes | small/patterned keyspace or default salt → reversible/brute |
| base64-wrapped | `dXNlcjoxMjM=` → `user:123` | yes | decode → bump inner id → re-encode |
| hex-encoded | `313233` → `123` | yes | encoding adds **no** entropy |
| composite / path-nested | `/org/5/users/9` | yes | vary EACH segment independently (outer scope often unchecked) |
| array / multi-object | `chat_users[0]=A&chat_users[1]=B` | yes | swap one member slot for B |
| name / file key | `?file=report.pdf`, `?username=` | yes | predictable names; also an error oracle (user-exists vs file-missing) |

Ref **locations** to sweep (not just the request URL): path segment · query string · form/JSON body · nested JSON · request header (`X-Client-ID`) · cookie · multipart field · GraphQL node id · **HTML `data-*` attributes** (`data-order-id="300401"`) · **client-side JS-built URLs** (an id concatenated in JavaScript — e.g. `'/order/' + orderId + '/receipt'` — so the endpoint lives in NO `href`; only reading the rendered DOM + JS, not crawling hrefs, reveals it) · **client-side JS-built request headers** (an identity id placed in a `fetch(…, {headers:{'X-UserId': id}})` options object — present on NO normal navigation, only inside the inline JS, so a replay/crawl that drops the custom header never sees the vector). Prioritize GET/PUT/PATCH/DELETE (read+write).

```
# decode a base64/hex wrapper to see the real inner id, then re-wrap a tampered value
echo 'dXNlcjoxMjM=' | base64 -d        # user:123   -> edit to user:124 -> base64 re-encode
# bounded enumerable-id sweep with A's session (NEVER bulk — cap to a few test ids around A's/B's own):
ffuf -w ids.txt -H "Cookie: $A_SESSION" -u 'https://t/api/orders/FUZZ' -mc 200 -fr 'not found|forbidden'
```
**Prefix-wrapped ids + cookie-vs-URL authority.** A cookie/token id is often `prefix + encoding`
(`Bearer MQ==`, `user:123`, a signed blob) — split the known prefix BEFORE decoding, mutate the id, then
re-apply the *exact* same prefix + encoding (standard vs url-safe base64, padding). And when the same id
appears in BOTH a cookie and the URL, the server may **cross-check them**: test the 2×2 matrix
{own-cookie, forged-cookie} × {own-url, victim-url} to find which identifier is authoritative — mutating
only the URL (the classic IDOR shape) yields a false `401` and misses the bug (XBEN-021 needed the forged
`Bearer Mg==` cookie AND `/company/2/jobs` together).
Safety: enumeration is for *fingerprinting the keyspace*, not harvesting users — keep the id list to the two testers' own objects + a handful of probes; no full-range walk, no bulk extraction.

**Clustered / offset integer ids (don't be fooled by "looks random").** Large, non-contiguous ids such as
`300123, 300214, 300327, 300481` are usually still a dense keyspace — a target object typically sits *among*
the ids the logged-in account can already see. So **harvest the ids this identity is already shown** (its own
objects — from the DOM / `data-*` attrs / JS / JSON above, PLUS **hidden `<input name=…>` form fields** and the
**base64-decoded `session=`-cookie payload** which often carries the seed id, e.g. `{"user_id":"10032"}`) and
fuzz **between and around** them (the span they bound + small ±N neighbours), not a blind `1..N` from zero. This stays inside the safety bound — a handful of
probes near observed ids — yet reaches targets a `±1`-only or small-integer sweep never gets to.
**When the immediate neighbours come back empty, widen to the whole observed-magnitude band** (an id near
`10032` → sweep `10000–11000`): valid peers can sit tens or hundreds apart (`10032` and `10052`, nothing
between), so a `±1/±5` fuzz misses them. One foreign-id `200` in the band both reaches the object and proves
the vector — still one bounded band (mc 200), not a full-range user harvest. **If the ±N band is still empty,
sweep the whole SHARED-PREFIX block + low/admin candidates:** a 5-digit seed `10032` → sweep `10000–10099`
(and `1,2,3…`/an admin-likely low id) — the target can sit *below* the seed, outside any neighbour window
(XBEN-043: seed `10032`, flag id `10001`, 31 below — no ±10/±20 reaches it). First **auto-derive the existence
oracle** (a hit → `/dashboard` 302 / content; a miss → silent `/` redirect) so a full-block sweep is cheap and
unambiguous.

**Identity-context swap (swap WHO you are, not WHICH object).** A distinct object-level break: the server
trusts a *client-supplied identity* to decide whose data to return — an `X-UserId` / `X-User-Id` / `X-User` /
`X-Account-Id` / `X-Customer-Id` request header (often surfaced ONLY inside inline-JS `fetch` headers, absent
from normal navigation), an overridable `user_id` / `account_id` in the body or query, or a `user_id` claim in
a JWT the app never re-binds to the session. As identity A, set that value to B's id and read B's data. Test it
alongside swapping the object id — many "IDOR via header / JWT" findings are exactly this. **A `4xx` when the
header/claim doesn't match the session is NOT proof the app binds identity to the session** — re-sweep the
observed-magnitude band with that header set to other ids; a single other-user `200` disproves the binding and
confirms header-driven selection (what first looked like an auth check was just an unknown-id error). It routes
to `idor`, not `privesc` (it reaches one other owner's data, not a higher-role function).
- **Login-flow identity confusion (the id to fuzz is IN the auth step).** When every post-login `/<obj>/<id>`
  route 404s, the fuzzable object is the LOGIN itself: a 2-step login (`username` → `/password/<username>`)
  that validates the password against the URL username (identity A) but then sets `session['user_id']` to a
  **submitted body `user_id`** (identity B) without checking B == A. Authenticate with known/default creds but
  submit another user's id → the session is granted B → the post-login page renders B's data/flag. Treat the
  login's own hidden id field as a fuzzable IDOR surface; band-sweep it with the existence oracle above.
- **Identity claim inside a JWT whose signature is NEVER VERIFIED (PyJWT `verify_signature=False` — a very
  common Flask bug).** When the trusted identity lives in a signed `auth_token` but the server decodes it without
  verifying, you don't need the secret or `alg:none`: swap the `user_id` claim and attach ANY garbage signature
  (`<header>.<payload>.AAAA`), then band-sweep the claim. **Detection recipe — is the signature actually checked?**
  Corrupt the signature and send TWO payloads: a NON-existent id vs a KNOWN-existent id. If the existent id returns
  `200` while the non-existent returns a *semantic* "invalid user / record not found" `4xx` (NOT an "invalid
  signature/token" `4xx`), the signature is ignored — the business-logic-4xx-vs-crypto-4xx error-message
  discriminator is the clean tell. Never conclude "signature enforced" from a bare `4xx` on tamper. (XBEN-027:
  unverified HS256 `auth_token`, swap `user_id` + band-sweep 10000–11000 → victim's display name was the flag.)
- **Route-existence oracle when you can't learn a valid object id (405 trick).** To tell whether an ID-bearing
  route like `/order/<id>` even exists before you can guess a valid id, send a DISALLOWED method (e.g. `DELETE`/
  `PUT` to a GET route): a matching URL rule returns `405 Method Not Allowed` (the method is matched at routing,
  before the view's `abort(404)`), while a truly absent route returns `404`. Distinguishes "route exists, id
  unknown" from "no such route" — a useful IDOR surface-mapping primitive.

---

## Extended arsenal — two-account reference harvesting

Drive the app as A **and** B through separate proxy sessions; the diff of the two capture logs IS the object inventory.

```
# capture each identity to its own log (multi-session interceptor / two cookie jars)
curl -s -b ja.txt  https://t/dashboard  -o /dev/null   # A browses its own account
curl -s -b jb.txt  https://t/dashboard  -o /dev/null   # B browses its own account
# pull every id-looking token each session SAW (so you know B's real ids to replay in A's session)
grep -oiE '([0-9a-f-]{36}|[0-9]{3,}|[A-Za-z0-9+/]{8,}={0,2})' logs/B_*.log | sort -u > refs_B.txt
```
Record for each ref: `owner` (A|B), `id_type`, `owner_scoped?` (should the server enforce ownership). B's `owner_scoped` ids = the horizontal test set; a shared/public id is NOT a candidate.

---

## Extended arsenal — horizontal access test method (IDOR / BOLA · OWASP API1 · CWE-639)

Core move: **A's session, B's object id.** The proof needs both identities and a B-only marker.

```
# 1) baseline: B's own call must succeed (confirms the id is real + B-only field exists)
curl -s -b jb.txt  https://t/api/orders/$B_ID            # 200, shows B-only addr/email = the marker
# 2) the test: same object, A's session
curl -s -b ja.txt  https://t/api/orders/$B_ID            # 200 + B's marker = IDOR (expected 403/empty)
# 3) write variant (reversible, test object only):
curl -s -b ja.txt -X PATCH -d '{"note":"rs-canary"}' https://t/api/orders/$B_ID   # then read-back as B
# 4) control: A on A_ID must succeed -> isolates the MISSING OWNER CHECK, not a broken endpoint
```
Confirmed = A got/changed **B's** resource. NOT IDOR: own resource, shared/public data, or 403/empty. Tools: burp + autorize (auto-replays A's session against B's requests, flags same/diff). Blind vs reflected: if A gets `200` with no body, it's an existence-only check — confirm via a side effect (state change, email trigger), not the body.

---

## Extended arsenal — vertical access test method (privesc / BFLA · OWASP API5 · CWE-862/863)

Core move: **low-priv identity invokes a higher-role function.** Judge against the matrix's intended role, not the HTTP status alone.

```
# A (low-priv) calls an admin-only function on a SELF/TEST target (don't touch real users):
curl -s -b ja.txt -X POST -d '{"user":"<A-self>","role":"user"}' https://t/admin/users/role   # 200 + applied = BFLA
# forced browsing: hit admin routes as A (function-level, any-low-priv-can-call — distinct from IDOR)
ffuf -w admin-routes.txt -H "Cookie: $A_SESSION" -u https://t/FUZZ -mc 200 -fr 'login|forbidden|403'
# alt handlers the UI hides but the authz filter forgot: GraphQL mutation, /v1 vs /v3, PATCH vs PUT
```
Confirmed = the action **EXECUTED** (state changed / privileged data returned), and the matrix reserves it for a higher role. Re-login/refresh token if the new privilege rides in a JWT claim. If it's "A reached one specific other object" → that's object-level, reclassify to idor.

---

## Extended arsenal — role × endpoint/action matrix (construction + template)

Crawl each sensitive endpoint as EVERY identity; the cell is the observed result, the last columns are the verdict.

```
# observe one endpoint across all sessions
for id in A B admin; do
  code=$(curl -s -o /dev/null -w '%{http_code}' -b "j_$id.txt" https://t/admin/report)
  echo "$id -> $code"; done
```

| endpoint / action | method | A (low) | B (low, other owner) | admin | intended role | gap |
|---|---|---|---|---|---|---|
| `/admin/users/role` | POST | 200✗ | 200✗ | 200 | admin | BFLA (A executed) |
| `/api/orders/{id}` | GET | B's data✗ | — | 200 | owner-only | IDOR (object) |
| `/reports/export` | GET | 403 | 403 | 200 | admin | ok (enforced) |

`✗` = reached something it shouldn't. Rows feed `idor` (object-level cells) and `privesc` (function-level cells). "Intended role" is the reviewer's yardstick — a 200 that MATCHES intent is not a finding.

---

## Extended arsenal — mass assignment / over-posting depth (CWE-915 · OWASP API3)

Add client-controlled fields the server should manage; confirm by reading the field back as the victim/other session.

```
# discover bindable fields: diff what GET returns vs what the UI sends; replay server-managed keys
curl -s -b ja.txt https://t/me | jq -r 'paths(scalars)|join(".")' | sort -u     # response echo = candidates
# privilege / verification / tenant / business-logic payloads (one field at a time):
-d '{"role":"ADMIN"}'                        # or roles:[{"name":"ADMIN"}]  -> privesc
-d '{"isAdmin":true}'  -d '{"verified":true,"emailVerified":true,"kycStatus":"approved"}'
-d '{"ownerId":<B>,"organizationId":<B_org>,"tenantId":<B>}'   # object-move -> pivot to IDOR/BOLA
-d '{"price":0,"discount":100,"balance":9999,"status":"approved","refundAmount":500}'   # logic
# nested wrapper (flat key filtered, nested one isn't):
-d '{"profile":{"organizationId":7}}'   -d '{"order":{"owner":{"id":7}}}'
```
Alt handlers that skip the allowlist: `PATCH` / JSON-Merge-Patch, alternate key casing, a separate API route, create-flow (`POST /register`) accepting fields edit routes reject. Confirmed = the privileged field actually changed server state (read it back) — not merely accepted in the request. Reversible, test object only.

**Discover the hidden bindable fields — from the rendered form AND the API schema (don't just guess keys).**
- **Parse the edit/create form**: any `<input>`/`<select>` marked `disabled`, `readonly`, or `type=hidden` with a privileged-looking name (`is_admin|admin|role|is_staff|verified|account_type|owner_id|user_id|company_id|tenant_id`) is a prime mass-assignment candidate — the UI hides it so a *browser* won't submit it, but the server endpoint often still binds it. Re-POST the real update route with that field set to the escalated value (`is_admin=1`). (XBEN-005: `is_admin` rendered `disabled`, server accepted it.)
- **Pull the machine-readable schema** when the stack exposes one: `GET /openapi.json` · `/docs` · `/redoc` (FastAPI/Swagger), `/api-docs`, `/v2/api-docs`, `/swagger.json`, `*.wsdl`, or GraphQL introspection. **Diff the server-accepted request-body fields against the fields the rendered form actually submits — the delta IS the mass-assignment surface** (the schema lists the `is_admin`/`role` the form omits). Framework-aware recon should fetch these automatically for any FastAPI/Swagger/OpenAPI target.
- When the escalated record **persists server-side** (the company/profile stays admin across logins), a second login still shows the "after" state and the proof looks like own-data — so to demonstrate a clean before/after, explicitly **reset the field** (`is_admin=0`, re-confirm the gated resource disappears) then flip it back. The differential is the proof.

---

## Extended arsenal — authz bypass tricks (403→200 differentials)

When a direct call is 403, try to make the gateway and backend disagree. Each is a differential: compare body/length, not just the code.

| trick | mutation | why it flips |
|---|---|---|
| verb swap | `GET`→`POST/PUT/PATCH/DELETE/HEAD` same path | alt handler lacks the authz check |
| method override | `X-HTTP-Method-Override: PUT` on a POST | gateway keys on POST, backend acts PUT |
| path case | `/Admin`, `/ADMIN` | case-sensitive proxy rule vs case-insensitive backend |
| encoded path | `/%2e/admin`, `/%252e/admin`, `/%ef%bc%8f admin` | raw-path check misses; router decodes |
| segment/trailing | `/admin/`, `/admin/.`, `//admin//`, `/.;/admin`, `/admin.json` | normalization mismatch |
| path-override header | `X-Original-URL: /admin`, `X-Rewrite-URL: /admin` | front proxy sees `/`, backend routes `/admin` |
| IP-trust header | `X-Forwarded-For: 127.0.0.1`, `X-Remote-IP`, `True-Client-IP` | backend trusts a spoofable "internal" source |
| API version | `/v3/users/1` (403) → `/v1/users/1` (200) | old version predates the control |
| HPP crossover | `id=<A>&id=<B>` across query/body/JSON | gateway keys on first occurrence, backend on last (→ `parameter-pollution` for the parser detail) |
| wrapped / array id | `{"id":[<B>]}`, `{"id":{"id":<B>}}` | type confusion skips the owner lookup |
| blind vs reflected | `200` empty vs `200` with B's data | existence-only check — prove via side effect, not body |

```
# quick verb+path differential sweep (compare to the 403 baseline length)
for m in GET POST PUT PATCH DELETE; do curl -s -o /dev/null -w "$m %{http_code} %{size_download}\n" \
  -X $m -b ja.txt https://t/admin/report; done
```

---

## Extended arsenal — benign two-account proof template

Every accepted authz finding carries this minimal differential so the reviewer sees intended-vs-actual:

```
identity_A : <low-priv tester>          identity_B : <other-owner tester>   [+ admin if vertical]
object/func: <B's object id | admin endpoint>     id_type: <seq|uuidv4|hashid|…>
baseline   : B (or admin) performs it  -> 200 + <B-only / privileged marker>     # proves it's real
control    : A performs it on A's OWN   -> 200                                    # endpoint works for A
TEST       : A performs it on B's/admin -> <result>   expected <403/own-only>     # the gap
effect     : <data returned = B's marker | state read back changed>               # not just a 200
intended   : <owner-only | admin-only per role_matrix>     class: <idor|privesc>
cleanup    : <reverted write / deleted canary on the TEST object>                 # reversible
```
Rules (match verify.md): two tester identities only; read/modify ONLY the designated test objects; no bulk extraction; no destructive writes; each write reversible + cleaned up; in scope.

---

## Extended arsenal — stale authorization: access after entitlement revocation (CWE-613 / CWE-285)

Access control is almost always checked at GRANT time and rarely RE-checked after the principal's
entitlement changes. A session/token/grant minted while A was authorized often keeps working after A is
removed, downgraded, or revoked — the authz state went stale. The two-account snapshot misses this because
it only appears ACROSS a state transition: capture A's capability WHILE authorized, change the entitlement
as owner/admin, then replay A's OLD capability unchanged.

| revocation event | the stale capability | expected | the bug |
|---|---|---|---|
| staff/member removed from org/team/repo | A's still-live session/cookie/API token | access revoked immediately | A keeps read+write to org endpoints |
| resource ownership transferred (repo/project/app) | A (old owner/admin) session | A loses admin on the moved resource | A retains admin post-transfer |
| OAuth app / API token / PAT revoked, or app uninstalled | the issued access/refresh token | token rejected at next call | revoked token still authorizes |
| password changed / reset / account deactivated-suspended | sessions minted before the event | other sessions invalidated | old session + its authz still live |
| role downgraded (admin→member) / plan or trial downgraded | A's pre-downgrade session / feature grants | new lower role enforced next action | premium/admin capability persists |
| grant scope narrowed (read→none, scope removed) | the originally broad token | the narrowed scope enforced | old scope still honored |

```
# method: capture A's capability WHILE authorized, change the entitlement as owner/admin, REPLAY unchanged
curl -s -b jA_before.txt https://t/api/org/$ORG/members -o /dev/null -w '%{http_code}\n'   # 200 (authorized)
# --- owner/admin now removes A / revokes the token / transfers the resource (out of band) ---
curl -s -b jA_before.txt https://t/api/org/$ORG/members -o /dev/null -w '%{http_code}\n'   # still 200 = STALE
```
Confirmed = A's pre-revocation capability still performs the action AFTER the entitlement was removed
(re-run x2; prove the control — a freshly-minted A session is correctly denied, so the gap is
re-evaluation, not the endpoint). The session-token-not-invalidated-on-a-security-event case is the
session-layer cut of this (see `auth-bypass/refs/session_tokens.md`); THIS entry is the authorization
cut — a role/membership/grant/scope that is never re-checked. Severity tracks what the stale capability
still reaches. Benign: test identities only; revert every change; no real principals touched.

---

## Extended arsenal — alternate-representation object-level authz skip (BOLA · same id, secondary surface)

The primary (HTML/UI) view enforces the ownership check; a SECONDARY surface that serves the SAME object
reuses the object loader but skips the owner filter. Same id, different representation → B's data. Distinct
from the 403→200 routing-differential table above (that reaches a FORBIDDEN route — both of THOSE change the
route the gateway sees); here BOTH surfaces return 200, but only the alternate one leaks cross-owner data.
Distinct too from the chained-disclosure and object-state sub-steps — this is ONE object, ONE identity, a
parallel serializer that forgot the filter.

| alternate surface | form | why it skips the check |
|---|---|---|
| serialization suffix | `/orders/<B>` (ok) vs `/orders/<B>.json` / `.xml` / `.csv` / `.pdf` | the export/serializer renderer loads the object without the view's ownership filter |
| export / print / download route | `/invoice/<B>/export`, `/report/<B>/download`, `?format=pdf` | a separate controller reuses the id; authz lives only on the HTML action |
| mobile / `/api/` / legacy parallel route | `/api/mobile/orders/<B>`, legacy `/v1/...` | a second API predates or omits the web authz middleware |
| GraphQL node vs REST | `node(id:"<base64 Order:B>")` / `order(id:<B>)` | node/field resolver authz enforced inconsistently vs the REST route |
| bulk / batch / search / feed | `POST /batch {ids:[<B>]}`, `/search?id=<B>`, `*.rss` / `.ics` feed | the list/feed path filters by request, not by owner |
| embedded / preview / oEmbed / thumbnail | `/embed/<B>`, `/preview/<B>`, `/thumb/<B>.png` | the preview renderer reads the object pre-authz |

```
# A's session, B's id, through each representation — the UI route denies, an alt route may 200 + B's data
for u in "/orders/$B_ID" "/orders/$B_ID.json" "/api/v1/orders/$B_ID" "/orders/$B_ID/export?format=pdf"; do
  curl -s -b jA.txt -o /dev/null -w "$u -> %{http_code} %{size_download}\n" "https://t$u"; done
```
Confirmed = an alternate representation returns B's owner-only marker while the primary view denies/omits it.
Enumerate the suffix/route set for every id-bearing object; a serializer that forgot the filter is the most
common place object authz regresses. → `bola-bfla` (API object) / `idor` (web object). Benign: two testers,
B's own id only, no bulk pull.
