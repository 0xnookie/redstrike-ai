# OSINT — completion ledger
# `- [ ]` = NOT done, MUST be re-run · `- [x]` = done.

## Enumerate (passive)
- [ ] Domains + subdomains (passive DNS + certificate transparency)
- [ ] Keyless passive fallbacks run (crt.sh JSON · certSpotter API · urlscan.io domain search · web-archive CDX `*.TARGET` · FDNS/passive-DNS) — a keyless subfinder is NOT passive-exhausted; union + dedupe
- [ ] Ownership attribution seeded (ASN/CIDR + WHOIS/RDAP org + CT cert issuer) → `ownership_signals` per asset
- [ ] Emails / employees / usernames + naming convention
- [ ] Public leaks / secrets (GitHub dorks, pastes, breach refs) — RECORDED, not used
- [ ] Cloud assets (buckets, apps)
- [ ] Tech/stack + dork hits
- [ ] Data-sensitivity classified from PUBLIC signals → neutral `data_sensitivity` tokens into osint.json (ORDER-only value hint for target_model.py; never skips a class or lowers the floor)
- [ ] T0 public-posture snapshot recorded (cert issuer / exposed assets / tech) for `surface_diff` re-run diffing

## Build
- [ ] Wordlist terms extracted (products / paths / handles) → terms.txt

## Emit
- [ ] osint.json
- [ ] terms.txt
- [ ] summary.md
- [ ] /REVIEW SKILL passes
