# Host Discovery — completion ledger
# `- [ ]` = NOT done, MUST be re-run · `- [x]` = done.

## Enumerate
- [ ] Scope + OSINT subs ingested
- [ ] Scope-ownership gate — each non-literal host carries ownership evidence or is recorded `out_of_scope` (NOT hunted)
- [ ] Active subdomain enum (in-scope only) — **"don't miss a subdomain" DoD sub-gates (all, or an explicit blocker each):**
  - [ ] Passive sources all hit (incl. keyless fallbacks: crt.sh / certSpotter / urlscan.io / web-archive CDX / FDNS)
  - [ ] Resolvers validated + fresh this engagement (`dnsvalidator`) — poisoned/stale dropped
  - [ ] Wildcard detected + answer-set SUBTRACTED before trusting brute/perm output (no phantom hosts)
  - [ ] Permutations generated AND mass-resolved (wildcard-safe)
  - [ ] Recursive / iterative pass ran (new apexes + deeper labels re-fed to a bounded-depth fixpoint)
  - [ ] AXFR (per in-scope NS) + NSEC/NSEC3 walk attempted
  - [ ] VHOST sweep attempted (names × resolved IPs + ASN CIDRs; WAF-safe, halt-on-estate-403)
  - [ ] PTR / reverse-DNS swept over in-scope CIDRs
  - [ ] Scope-ownership gate passed before any candidate becomes a hunt target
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
