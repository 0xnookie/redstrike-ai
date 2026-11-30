# Host Discovery — completion ledger
# `- [ ]` = NOT done, MUST be re-run · `- [x]` = done.

## Enumerate
- [ ] Scope + OSINT subs ingested
- [ ] Scope-ownership gate — each non-literal host carries ownership evidence or is recorded `out_of_scope` (NOT hunted)
- [ ] Active subdomain enum (in-scope only)
- [ ] Resolved + deduped (CNAME/A/NS)
- [ ] Dangling-DNS triage run (`scripts/dangling_dns.py`) → `asset:dangling-dns` emitted if a takeover candidate surfaced

## Probe (scope-gated, rate-limited)
- [ ] Live hosts probed (status / title / tech)
- [ ] Port/service scan (scoped, top-ports-first, rate-limited)
- [ ] T0 state-change fingerprint captured per live host (`fingerprint` block → `mid-engagement-ir.md` / `surface_diff.py`)
- [ ] Out-of-scope subs reported (NOT probed)

## Emit
- [ ] subdomains.txt
- [ ] hosts.json
- [ ] host_discovery.json
- [ ] dangling_dns.json (+ `asset:dangling-dns` signal when a candidate surfaced)
- [ ] summary.md
- [ ] /REVIEW SKILL passes
