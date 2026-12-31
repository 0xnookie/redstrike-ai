# Injection surfaces — the carriers an injection/reflection class MUST test (not just GET params)

Shared contract for every injection / reflection executor (sqli-*, xss-*, command-injection, ssti,
ldap-injection, nosql-injection, xxe-*, ssrf-*, path-traversal-lfi, crlf-injection, open-redirect, esi-injection,
…). The **injection surface** is not "the query string" — it is EVERY carrier that delivers attacker-controlled
input to the sink. A filter applied to a GET param is routinely absent on the same value arriving in a header,
a cookie, a JSON field, or the URL path. Stopping at `?param=` is the single most common recall gap for these
classes: a clean GET probe is NOT a clean class.

## Consume the carriers the recon layer already found
The feeders tag every input by carrier — DON'T re-discover, INGEST:
- `js-analysis/out/<site>/findings/params.jsonl` — each row has `kind ∈ {query, body, form, header, cookie,
  storage, data-attr}`. Test the point on the `kind` it was seen as, AND re-test it on the other carriers the
  sink reads (servers often accept the same name from several carriers).
- `*_context.json` (injection_context / sqli_context / xss_context / ssrf_context / xxe_context) — `method`
  (GET/POST/PUT/PATCH/DELETE) + a free-text `carrier` field (e.g. a signed-cookie wrapper) when the point is
  not a plain param.
- `content-discovery/params.txt` + actively-mined params (`arjun`/`x8`/`paramspider`). `x8` in particular mines
  header and body params, not just query — use it for the non-GET carriers.

Then ADD the standard header/cookie set below even when no feeder flagged it: error, debug, trace, analytics
and admin-log pages reflect `User-Agent` / `Referer` / `X-Forwarded-*` that a normal page never echoes.

## The carrier catalog (test each that the sink can read)
1. **Query / GET parameters** — the baseline (including any cache-buster param you add).
2. **POST / form-body parameters** — `application/x-www-form-urlencoded` AND `multipart/form-data` fields.
3. **Structured body fields** — JSON / XML / other, including NESTED keys and ARRAY items (not only top-level).
   Try a **content-type pivot** (form↔JSON, add/drop `[]`, send `application/json` to a form endpoint) where the
   server is lenient — a sink reached only via one body shape is still a finding.
4. **URL path segments** — REST path params (`/users/<id>/…`) and the path reflected into a 404 / error / "page
   not found: `<path>`" template.
5. **Request headers** — the high-yield, often-missed surface:
   - `User-Agent`, `Referer` — analytics blurbs, "you came from" text, debug/trace & error pages, log viewers.
   - `X-Forwarded-Host`, `X-Forwarded-For`, `X-Real-IP`, `Forwarded`, `True-Client-IP` — "your IP" / debug
     banners, link & redirect builders, SSRF-relevant routing.
   - `Host` — generated links, canonical tags, password-reset links, cache keys, vhost error pages
     (coordinate with `host-header`).
   - `Origin`, `Accept-Language`, `X-Requested-With`, `Content-Type`, `Range`, and arbitrary custom `X-*`
     (e.g. `X-Request-ID`) — echoed verbatim by some apps into error / debug responses.
6. **Cookies** — each cookie name/value (reflected into personalized pages; also a second-order vector).
7. **Stored / second-order** — a value persisted by one request (profile, display name, filename, note) then
   RENDERED or USED by another request / another user / a background job. The injection fires at the READ site,
   not the write site — test the downstream render/use, and coordinate with the stored variant of the class.

## Discipline (adds surfaces — does NOT relax any class's proof rules)
- Run the SAME payload family across every carrier the sink reads before concluding "not injectable". An
  exhausted GET param is an `open-proof-gap` on the other carriers, not a clean negative
  (`_contract/counterevidence.md`).
- Keep each class's own confirmation bar (benign marker, causality control, two-identity, OOB, etc.) unchanged —
  this contract widens WHERE you inject, not WHAT counts as proof.
- Respect encoding/parse per carrier: a header can't hold a raw CRLF the same way a body can; a path segment is
  URL-decoded once more than a query value; a JSON string escapes differently than a form field. Adjust the
  payload to the carrier, not the other way round.
- Record which carriers were tested per point (so a skipped carrier is a visible RECALL GAP, not a silent miss).

## Per-class highest-yield carriers (start here, then widen)
| Class | Carriers that most often matter beyond GET |
|---|---|
| sqli-* / nosql-injection | body/JSON fields (API endpoints), cookies (session/pref), path id, `X-Forwarded-For` into logging/analytics SQL |
| command-injection | body/JSON, `User-Agent`/`Referer`/`X-Forwarded-For` reflected into a shell (log processors, `ping`/`host` tools), filename on upload |
| ssti | body/JSON, `User-Agent`/`Referer` into server-rendered error/email templates, path segment |
| ldap-injection | login/search FORM fields + query params (the classic auth-bypass surface) |
| xxe-* | the XML/SOAP/SVG/XLSX **body** + `Content-Type` pivot (send XML to a JSON-or-XML endpoint) |
| ssrf-* | ANY URL-valued input across carriers — body/JSON, `X-Forwarded-Host`/`Forwarded`, `Referer`, webhook/callback fields |
| path-traversal-lfi | path segment + filename/download params + `X-Forwarded-*`/`Referer` logged-then-included |
| xss-reflected | query + path + `User-Agent`/`Referer`/`Cookie` reflected into error/search pages |
| crlf-injection / open-redirect | redirect/`next`/`url` params, `Host`/`X-Forwarded-Host`, `Referer` |
| esi-injection | all of the above landing in an edge-processed response (see `esi-injection/refs/esi_techniques.md` §0.5) |

Each citing skill names its own highest-yield carriers in-line; this table is the quick-start, the catalog
above is the full set.
