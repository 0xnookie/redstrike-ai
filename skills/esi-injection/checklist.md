# ESI Injection — completion ledger
# `- [ ]` = NOT done, MUST be re-run · `- [x]` = done.

## Map
- [ ] Edge-cached responses identified (CDN / `Via` / `X-Cache` / `Age`)
- [ ] Surrogate / ESI capability fingerprinted
  - [ ] `Surrogate-Control: content="ESI/1.0"` response header observed, OR
  - [ ] `Surrogate-Capability: <tok>="ESI/1.0"` request header honored (behaviour diff)

## Discover
- [ ] Reflected inputs on ESI-processed responses enumerated across ALL surfaces (§0.5), not just GET params
  - [ ] query/GET params + POST/form body + JSON/XML body fields
  - [ ] URL path segments (404 / error templates)
  - [ ] request headers — `User-Agent` / `Referer` / `X-Forwarded-Host` / `X-Forwarded-For` / `Host` / `Origin` / `Cookie` / custom `X-*`
  - [ ] stored inputs that render onto a cached page (stored-ESI; coordinate with xss-stored)
- [ ] Benign ESI primitive injected per reflected input (cache-buster scoped)
  - [ ] `<esi:vars>` variable-substitution probe
  - [ ] `<esi:comment>`/`<esi:remove>` tag-consumption probe (vs an inert control tag)
  - [ ] `<esi:include src="//<oob>/…">` probe (only with a scope OOB collaborator)

## Confirm (scope-gated, buster-scoped)
- [ ] ESI PARSE proven by at least one primitive
  - [ ] var resolved to a surrogate-computed value, OR
  - [ ] ESI tag consumed/stripped while the inert control tag survived, OR
  - [ ] attributable `esi:include` OOB callback from the surrogate egress
- [ ] Literal-reflection ruled out (the `<esi:…>` is NOT merely echoed as text)
- [ ] Reachable sink mapped (include→SSRF · vars→cookie/HTML · cached-fragment · xslt→XXE/RCE)
- [ ] Detonation handed to the owning class (ssrf-* / xss-* / cache-poisoning / xxe-*); re-convergence inbox appended
- [ ] CVSS rated

## Emit
- [ ] findings.json (schema-valid)
- [ ] poc/ per finding
- [ ] cleanup.md (probes buster-scoped / fragment purged)
- [ ] report.md
- [ ] curl_commands.sh

## Gates
- [ ] /REVIEW SKILL (mechanical) passes
- [ ] /VERIFY (semantic) — every finding accepted or rejected with reason
