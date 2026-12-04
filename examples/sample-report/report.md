# Penetration Test Report — Northwind Store (Illustrative Sample)

**Client:** Northwind Store (fictional) · **Engagement:** sample-report-demo · **Target:** https://shop.northwind.example · **Window:** 2026-05-04 → 2026-05-15 · **Classification:** ILLUSTRATIVE SAMPLE · **Methodology:** PTES / OWASP WSTG / OWASP API Security Top 10 / MITRE ATT&CK

## Executive Summary

> **This is an illustrative SAMPLE report.** "Northwind Store", its hosts (`shop.northwind.example`,
> `api.northwind.example`), user accounts, order numbers, findings and every request/response shown here are
> **entirely fictional**. The document exists only to demonstrate what a Redstrike AI deliverable looks like.
> It is **not** a real engagement, a real target, or a real vulnerability disclosure. Do not act on any
> "finding" below — none of it is real.

Redstrike AI performed a time-boxed, authorized black-box and authenticated web-application penetration test of
**Northwind Store**, a fictional direct-to-consumer e-commerce platform, across its storefront
(`shop.northwind.example`) and its JSON API (`api.northwind.example`). The assessment exercised the full web and
API attack surface — authentication, session management, object- and function-level authorization, injection,
server-side request forgery, business logic, and client-side execution — with two test identities provisioned
by the owner (a standard customer and a back-office staff account).

**Overall risk posture: HIGH.** Northwind Store gets the fundamentals mostly right — parameterized queries, a
modern framework with sane defaults, and CSRF tokens on state-changing form posts. The risk concentrates in
**authorization**: the JSON API trusts the caller-supplied object identifier instead of the session, so one
unauthenticated request reads and modifies any customer's order. That single defect (RS-2026-001) is the most
serious issue and, combined with a stored cross-site scripting flaw in product reviews (RS-2026-002) and a
server-side request forgery in the admin image importer (RS-2026-003), composes into a full
customer-to-administrator takeover (see §Attack Chains).

### Severity counts

| Severity | Count |
|---|---|
| Critical | 1 |
| High | 2 |
| Medium | 1 |
| Low | 1 |
| Informational | 1 |
| **Total validated findings** | **6** |

> Counts cover the six validated findings, each at its demonstrated severity. The composite kill chain
> **RS-2026-050** (Critical) is written up under §Attack Chains and is **excluded from the counts above** — it
> re-states already-counted components (RS-2026-002 + RS-2026-003 + RS-2026-001) rather than adding a new issue.

### Headline findings

1. **RS-2026-001 — Critical (9.1):** The order API (`/api/v2/orders/{orderId}`) performs no ownership check on
   either read or update. Any party who can guess or enumerate a sequential order id reads full customer PII and
   can rewrite the shipping address — an unauthenticated broken-object-level-authorization (BOLA / IDOR) defect.
2. **RS-2026-002 — High (7.6):** A product review stores attacker HTML verbatim; it is rendered **unescaped** in
   the back-office moderation queue, executing attacker JavaScript in a staff session (stored XSS, cross-user).
3. **RS-2026-003 — High (7.9):** The admin "import product image from URL" feature fetches arbitrary
   attacker-supplied URLs server-side with no allow-list, reaching the internal cloud metadata endpoint and
   returning short-lived instance credentials (SSRF).
4. **RS-2026-004 — Medium (6.4):** Promotional coupons stack without a floor, so an order total can be driven to
   a negative value that is credited back to the account as store credit (business-logic / price manipulation).
5. **RS-2026-005 — Low (4.3):** The login `returnUrl` parameter redirects to arbitrary external origins
   (open redirect), usable to lend a phishing page the trust of the Northwind domain.

## Scope & Methodology

**In scope.** The storefront web application `https://shop.northwind.example`, the JSON API
`https://api.northwind.example` (v2), and the authenticated back-office at `https://shop.northwind.example/admin`.
Two owner-provisioned test identities were used throughout: `shopper-a@northwind.example` (standard customer)
and `staff-b@northwind.example` (back-office order moderator). Destructive testing, denial-of-service, and any
traffic against third-party payment processors were explicitly out of scope.

**Approach.** Testing followed the PTES lifecycle and mapped each finding to OWASP WSTG, the OWASP API Security
Top 10, and MITRE ATT&CK. Work proceeded recon → context mapping → per-class exploitation → chaining →
consolidation. Every finding was produced by a category executor and then independently re-judged against its
evidence by a dedicated reviewer in a fresh context; each Critical/High finding received a second, cross-model
adversarial review. All target traffic was routed through a logging proxy; out-of-band confirmation used a
test-owned listener. Exploitation was benign and reversible — proof-of-concept payloads were inert markers, and
all test artifacts (reviews, redirected orders, planted store credit) were removed at the end of the window.

> Because this is a synthetic sample, the "evidence" shown in each finding is fabricated to illustrate the
> report format. Request/response captures, tokens and hostnames are invented and do not correspond to any real
> system.

## Detailed Findings

### [Critical] Unauthenticated IDOR in the Orders API — read and rewrite any customer's order (RS-2026-001)

- **CVSS:** CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N (9.1) · **CWE:** CWE-639 (Authorization Bypass Through User-Controlled Key) · **WSTG:** WSTG-ATHZ-04 · **OWASP:** API1:2023 Broken Object Level Authorization · **ATT&CK:** T1190
- **Attack type:** Broken object-level authorization (IDOR / BOLA)
- **Affected:** `GET|PUT https://api.northwind.example/api/v2/orders/{orderId}`
- **Status:** Confirmed — validated by the idor reviewer and cross-model adversarial review
- **Summary:** The order-detail endpoint authorizes on the caller-supplied `orderId` alone. No session is
  required and the server never checks that the order belongs to the requester, so any sequential id (orders are
  numbered `NW-100000`, `NW-100001`, …) discloses full customer PII and accepts attacker-supplied updates.
- **Impact:** An attacker with no account enumerates the entire order history of the store: customer names,
  email addresses, postal addresses, phone numbers, line items and the last four digits of the payment card.
  Because the same route accepts `PUT`, the attacker can also rewrite the shipping address on a pending order and
  have paid goods redirected. With ~20,000 orders in the fictional dataset, a single overnight enumeration run
  would exfiltrate the whole customer base.
- **Reproduction:** Request a second customer's order with the first customer's session (or no session at all).
  The ownership check is absent, so the record is returned in full; a follow-up `PUT` rewrites the ship-to
  address.

  ```Reproduction — commands
  $ # authenticated as shopper-a; request an order that belongs to a DIFFERENT customer
  $ curl -s https://api.northwind.example/api/v2/orders/NW-100492 \
      -H "Authorization: Bearer <shopper-a-session-token>"

  $ # the same record is returned with NO session at all — ownership is never checked
  $ curl -s https://api.northwind.example/api/v2/orders/NW-100492

  $ # and the ship-to address can be rewritten by the same unauthorized caller
  $ curl -s -X PUT https://api.northwind.example/api/v2/orders/NW-100492 \
      -H "Content-Type: application/json" \
      -d '{"shipTo":{"name":"Sample Tester","line1":"1 Example Way","city":"Demoville"}}'
  ```

  ```Captured response (synthetic)
  HTTP/1.1 200 OK
  Content-Type: application/json

  {
    "orderId": "NW-100492",
    "status": "AWAITING_FULFILMENT",
    "customer": {
      "name": "Dana Rivera",
      "email": "d.rivera@customer.example",
      "phone": "+1-555-0100"
    },
    "shipTo": { "line1": "742 Sample Avenue", "city": "Demoville", "postcode": "00000" },
    "items": [ { "sku": "NW-MUG-01", "qty": 2 }, { "sku": "NW-TEE-03", "qty": 1 } ],
    "payment": { "brand": "visa", "last4": "4242" },
    "total": "48.00"
  }
  ```
- **Evidence:** The record for `NW-100492` (owned by a different test customer) was returned to both the
  `shopper-a` session and an anonymous client, byte-for-byte identical, confirming the authorization decision is
  made on the URL id only. The `PUT` changed the stored ship-to address, re-read by the owning account on the
  next page load. All test modifications were reverted.
- **Remediation:** Enforce an ownership (and role) check on every object access: resolve the order from the
  authenticated principal's own scope, and return `404` for ids the caller does not own. Do not expose sequential
  identifiers — use unguessable opaque references (UUIDv4). Add per-account rate limiting and anomaly alerting on
  bulk order reads.

### [High] Stored XSS in product reviews executes in the back-office moderation queue (RS-2026-002)

- **CVSS:** CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N (7.6) · **CWE:** CWE-79 (Improper Neutralization of Input During Web Page Generation) · **WSTG:** WSTG-INPV-02 · **OWASP:** A03:2021 Injection · **ATT&CK:** T1059.007
- **Attack type:** Stored cross-site scripting (cross-user)
- **Affected:** `POST https://shop.northwind.example/products/{sku}/reviews` → rendered at `/admin/moderation`
- **Status:** Confirmed — validated by the xss-stored reviewer and cross-model adversarial review
- **Summary:** The review `body` field is persisted verbatim and rendered **without output encoding** in the
  staff moderation queue. A review submitted by an anonymous shopper therefore runs attacker-controlled
  JavaScript in the browser of any staff member who opens the queue.
- **Impact:** The payload executes in a privileged `/admin` origin, so it can read the moderator's session,
  issue authenticated admin API calls on their behalf, or silently approve further malicious content. This is
  the client-side foothold that opens the customer-to-admin chain in §Attack Chains.
- **Reproduction:** Post a review containing an inert marker payload, then observe it execute when the
  moderation queue is opened by `staff-b`. (The live assessment used a non-alerting beacon to a test listener;
  the marker below is shown benign.)

  ```Stored payload (benign marker)
  POST /products/NW-MUG-01/reviews HTTP/1.1
  Host: shop.northwind.example
  Content-Type: application/json

  { "rating": 5, "body": "<img src=x onerror=\"/* Redstrike sample marker — benign, no-op */\">" }
  ```

  In the rendered moderation queue the stored value is emitted inside the row markup with no escaping:

  ```Rendered sink at /admin/moderation (synthetic)
  <td class="review-body">
    <img src=x onerror="/* Redstrike sample marker — benign, no-op */">
  </td>
  ```
- **Evidence:** The marker fired exactly once per queue load in the `staff-b` session and never in the
  submitting shopper's own session, confirming cross-user execution in the privileged origin. Output in the
  public product page was correctly escaped — only the moderation view is vulnerable.
- **Remediation:** Contextually output-encode the review body everywhere it is rendered (the admin view is not a
  trusted surface). Apply a strict `Content-Security-Policy` that forbids inline event handlers, and sanitize
  stored HTML on input with an allow-list. Treat the moderation UI with the same rigor as any other
  authenticated surface.

### [High] SSRF in the admin image importer reaches the cloud metadata service (RS-2026-003)

- **CVSS:** CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:N (7.9) · **CWE:** CWE-918 (Server-Side Request Forgery) · **WSTG:** WSTG-INPV-19 · **OWASP:** API7:2023 Server Side Request Forgery · **ATT&CK:** T1190
- **Attack type:** Server-side request forgery (SSRF)
- **Affected:** `POST https://shop.northwind.example/admin/catalog/images/import`
- **Status:** Confirmed — validated by the ssrf-inband reviewer and cross-model adversarial review
- **Summary:** The "import product image from URL" tool fetches the supplied URL server-side and returns the
  fetched body to the caller. There is no allow-list, no scheme restriction, and no block on link-local or
  private address ranges, so it can be pointed at internal services — including the cloud instance metadata
  endpoint.
- **Impact:** A low-privilege back-office user retrieves short-lived instance credentials from the metadata
  service and pivots to the cloud account. In the §Attack Chains scenario the admin context is supplied by the
  stored-XSS foothold (RS-2026-002), making this reachable without any legitimate admin.
- **Reproduction:** Point the importer at the link-local metadata address; the response body is reflected back
  verbatim.

  ```Reproduction — SSRF to metadata (synthetic)
  $ curl -s -X POST https://shop.northwind.example/admin/catalog/images/import \
      -H "Cookie: nw_admin_session=<captured-staff-session>" \
      -d 'sourceUrl=http://169.254.169.254/latest/meta-data/iam/security-credentials/nw-store-role'

  HTTP/1.1 200 OK
  Content-Type: application/json

  {
    "imported": false,
    "fetchedBody": "{\"AccessKeyId\":\"AKIA-SAMPLE-DO-NOT-USE\",\"Expiration\":\"2026-05-10T00:00:00Z\"}"
  }
  ```
- **Evidence:** The importer returned the (synthetic) metadata document, proving the server performed an
  attacker-directed request to an internal address and disclosed the response. A benign out-of-band callback to
  a test listener confirmed the server-side fetch independently of the reflected body.
- **Remediation:** Resolve and validate the destination before fetching: enforce an allow-list of permitted
  hosts, reject non-public IP ranges (including `169.254.169.254` and IPv6 link-local), disable redirects, and
  require IMDSv2 / a hop-limit of 1 at the infrastructure layer. Fetch through an egress proxy that cannot reach
  the metadata service.

### [Medium] Coupon stacking drives order totals negative into store credit (RS-2026-004)

- **CVSS:** CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N (6.4) · **CWE:** CWE-840 (Business Logic Errors) · **WSTG:** WSTG-BUSL-01 · **OWASP:** A04:2021 Insecure Design · **ATT&CK:** T1565
- **Attack type:** Business-logic / price manipulation
- **Affected:** `POST https://api.northwind.example/api/v2/cart/coupons`
- **Status:** Confirmed — validated by the business-logic reviewer
- **Summary:** The cart applies every submitted coupon additively with no check that the running total stays at
  or above zero. Stacking several percentage and fixed-amount coupons produces a negative total, which the
  checkout records as a positive store-credit balance on the customer's account.
- **Impact:** A customer mints arbitrary store credit at no cost and spends it on real goods. Though it requires
  a logged-in account (PR:L) and touches integrity rather than confidentiality, the direct financial loss makes
  it a meaningful business risk.
- **Reproduction:** Apply three stackable coupons to a low-value cart. The computed total goes below zero and the
  surplus is written to the account as credit; no server-side floor rejects it.
- **Evidence:** A cart with a 48.00 subtotal, after stacking `WELCOME20`, `SAVE15` and a `FLAT40` fixed coupon,
  settled at a total of `-22.40`, and the account's store-credit balance increased by the same amount. The test
  credit was removed afterward.
- **Remediation:** Enforce server-side invariants on the order total: clamp at zero, cap the number and
  combinable classes of coupons per order, and re-validate each coupon's stackability flag at checkout rather
  than at apply-time. Never convert a negative order total into a credit.

### [Low] Open redirect via the login `returnUrl` parameter (RS-2026-005)

- **CVSS:** CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:N/A:N (4.3) · **CWE:** CWE-601 (URL Redirection to Untrusted Site) · **WSTG:** WSTG-CLNT-04 · **OWASP:** A01:2021 Broken Access Control · **ATT&CK:** T1566
- **Attack type:** Open redirect
- **Affected:** `GET https://shop.northwind.example/login?returnUrl=`
- **Status:** Confirmed — validated by the open-redirect reviewer
- **Summary:** After a successful login the application redirects to the value of `returnUrl` without verifying
  it points to a same-origin path, so an attacker-crafted link on the trusted Northwind domain can forward the
  user to an arbitrary external site.
- **Impact:** Chiefly a phishing amplifier — a victim who checks the hostname sees `shop.northwind.example` and
  trusts the link, then lands on an attacker-controlled look-alike login page. It also weakens defenses that rely
  on trusted-origin redirects.
- **Reproduction:** Visit `https://shop.northwind.example/login?returnUrl=https://northwind.evil.example/phish`
  and complete login; the browser is redirected to the external origin.
- **Evidence:** The post-login `302` carried `Location: https://northwind.evil.example/phish` unchanged.
  Relative-path `returnUrl` values behaved correctly; only absolute external URLs were mishandled.
- **Remediation:** Accept only relative paths for `returnUrl`, or match the destination against an allow-list of
  same-origin paths. Reject or strip any value containing a scheme or host. Default to a safe landing page when
  validation fails.

### [Info] Missing and weak HTTP security headers (RS-2026-006)

- **CVSS:** None (informational) · **CWE:** CWE-693 (Protection Mechanism Failure) · **WSTG:** WSTG-CONF-07 · **OWASP:** A05:2021 Security Misconfiguration
- **Attack type:** Security misconfiguration (defense-in-depth)
- **Affected:** `https://shop.northwind.example/` (all responses)
- **Status:** Confirmed — informational, no direct exploit
- **Summary:** Storefront responses omit several recommended security headers: there is no
  `Content-Security-Policy`, no `Strict-Transport-Security`, and no `X-Content-Type-Options: nosniff`. These are
  defense-in-depth controls; their absence does not by itself constitute a vulnerability but it widens the blast
  radius of other issues (notably the stored XSS in RS-2026-002).
- **Impact:** Without a CSP, an injected script faces no secondary barrier; without HSTS, a first-visit user is
  exposed to TLS-stripping on a hostile network; without `nosniff`, content-type confusion is possible on
  user-supplied files.
- **Evidence:** Response headers were captured across the storefront and admin surfaces; none of the three
  headers was present on any route. `X-Frame-Options` / frame-ancestors were correctly set, so clickjacking is
  not in scope here.
- **Remediation:** Add a strict `Content-Security-Policy` (default-src 'self', no inline script), send
  `Strict-Transport-Security: max-age=63072000; includeSubDomains; preload`, and set
  `X-Content-Type-Options: nosniff` on all responses. Roll out CSP in report-only mode first to tune it.

## Attack Chains

### [Critical] Anonymous shopper to store administrator and cloud foothold (RS-2026-050)

- **CVSS:** CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N (9.7) · **CWE:** CWE-639; CWE-79; CWE-918 · **OWASP:** A01:2021 Broken Access Control · **ATT&CK:** T1190; T1059.007; T1552.005
- **Attack type:** Composite kill chain (RS-2026-002 → RS-2026-003 → RS-2026-001)
- **Affected:** `shop.northwind.example` storefront + admin, `api.northwind.example`
- **Status:** Confirmed — each leg independently validated; composite re-reproduced in a fresh context
- **Summary:** Three individually-confirmed findings compose into a complete compromise that begins with an
  anonymous shopper and ends in control of the store and a foothold in the cloud account. The chain adds no new
  defect; it demonstrates the real-world impact of the three it reuses, which is why it is excluded from the
  severity counts.
- **Impact:** Full confidentiality and integrity loss across the customer base and the back office, plus
  short-lived cloud credentials — reachable with **no valid administrator** at any step.
- **Reproduction:** The legs execute in sequence; each hands its product to the next.

  ```Kill chain — step by step
  [1] Stored XSS  (RS-2026-002)  anonymous shopper posts a review with a beacon payload
                                 -> fires in the staff moderation queue, captures the admin session
  [2] SSRF        (RS-2026-003)  replaying the captured session, drive the image importer at
                                 http://169.254.169.254/... -> recover short-lived instance credentials
  [3] IDOR/BOLA   (RS-2026-001)  with or without the session, enumerate /api/v2/orders/NW-1xxxxx
                                 -> exfiltrate the full customer order base and rewrite ship-to addresses
  ```
- **Evidence:** Step 1's marker executed in the `staff-b` origin; step 2 returned the synthetic metadata
  document using the captured session; step 3 read and modified an order owned by neither test identity. Each
  decisive fact was independently re-reproduced by the cross-model adversarial reviewer before the chain was
  accepted. All artifacts were reverted.
- **Remediation:** Fixing any single leg breaks the end-to-end chain, but all three should be remediated per
  their individual write-ups. Prioritize the IDOR (RS-2026-001) and the SSRF (RS-2026-003), then the stored XSS
  (RS-2026-002) and a strict CSP (RS-2026-006) as compounding defense-in-depth.

## Coverage & Limitations

The following classes were exercised and **confirmed defended** on the tested surface: SQL and NoSQL injection
(parameterized data layer), reflected and DOM cross-site scripting (the stored variant in RS-2026-002 is the
only XSS that landed), CSRF on state-changing form posts (anti-forgery tokens present and validated), JWT
handling (`alg:none` and key-confusion rejected), path traversal / local file inclusion, XML external entities
(no XML parser in the request path), and host-header injection. These clean results are genuine results on the
tested surface — not the artifact of a blocked run.

**Representative, not exhaustive.** The authenticated admin API exposes a large parameter space; it was tested
**representatively** at the function and object level rather than exhaustively per parameter. Absence of a
finding on an untested parameter is not proof that it is secure.

**Scope boundaries.** Denial-of-service, destructive writes, and third-party payment-processor traffic were out
of scope by agreement. Where a proof-of-concept would otherwise require a destructive or weaponized final step
(for example turning the SSRF-recovered credentials into live cloud API calls), proof was carried only to the
capability level and the owner self-runs any final action.

**Synthetic-sample note.** Every figure, capture, token and hostname in this document is fabricated for
demonstration. In a real Redstrike AI deliverable this section is generated from the engagement's own machine
artifacts (the coverage ledger, the recall-audit verdict, and the run diagnostics) so that the stated coverage
is backed by evidence rather than assertion.

## Appendix — Disproved Candidates

For transparency, the assessment also investigated and **ruled out** several candidate issues. These are
recorded so a reader can see the negative space was tested, not merely skipped.

| Candidate | Why it was ruled out |
|---|---|
| SQL injection in product search | Data layer uses parameterized queries; error-based, boolean and time-based probes all negative. |
| JWT `alg:none` forgery | Server rejects unsigned and algorithm-swapped tokens; signature strictly verified. |
| CSRF on the address-book update | A per-session anti-forgery token is required and validated; `SameSite=Lax` cookies. |
| Reflected XSS in the search box | Output is contextually encoded; no reflection executed in a real browser. |
| Clickjacking of the checkout | `X-Frame-Options: DENY` and a `frame-ancestors 'none'` directive are present. |

> End of illustrative sample report. Northwind Store is fictional; nothing in this document describes a real
> system or a real vulnerability.
