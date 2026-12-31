# Open Redirect — completion ledger
# `- [ ]` = NOT done, MUST be re-run · `- [x]` = done.

## Collect
- [ ] `redirect_candidates.py` run — leads harvested from raw crawl by NAME *and* URL-ish VALUE
- [ ] Operator-surfaced leads folded in (`content-discovery/redirect_leads.txt`, pasted Katana URLs)
- [ ] Redirect params collected (candidates + crawl-with-values + js-analysis groups + observed)
- [ ] Templated routes (`/x/{seg}`) expanded to their REAL crawl segment values (no synthetic-value generalization)

## Probe
- [ ] Redirect sink tested across ALL carriers (query/body/path redirect params + `Host`/`X-Forwarded-Host`/`Referer` headers) per `_contract/injection-surfaces.md`, not only GET
- [ ] Mechanism per param (Location 3xx / JS location / meta refresh)
- [ ] Reflection-without-`Location` escalated to a browser/DOM check (never a curl-only NOT_VULN)
- [ ] Payloads tested
  - [ ] scheme-relative // and absolute
  - [ ] allowlist bypass (pre/post-domain, @, \, #, unicode, CRLF)
  - [ ] javascript: (client-side sinks)

## Confirm
- [ ] External redirect to attacker host confirmed
- [ ] Impact chain assessed (OAuth/SSO token leak / SSRF / XSS)
- [ ] CVSS rated

## Emit
- [ ] findings.json (schema-valid)
- [ ] poc/ per finding
- [ ] report.md
- [ ] curl_commands.sh

## Gates
- [ ] /REVIEW SKILL (mechanical) passes
- [ ] /VERIFY (semantic) — every finding accepted or rejected with reason
